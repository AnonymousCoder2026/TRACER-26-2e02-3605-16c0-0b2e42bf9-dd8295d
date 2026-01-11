// tracer_cpu_mt.c
// macOS / Apple Silicon (M4 Pro):
//   clang -O3 -march=armv8.5-a+simd -mcpu=native -std=c11 tracer_cpu_mt.c -o tracer_cpu_mt.bin
//
// Usage:
//   ./tracer_cpu_mt.bin <input_exec_sequences.txt> <malicious_sequences.txt> <num_threads>
//
// Notes:
// - Builds two compact structures:
//     (1) InputTree     : trie over sequences as-is (forward order)
//     (2) MaliciousTree : reverse-trie over sequences REVERSED per line
//                        (used as a DFA-like structure; missing transition => stay in state)
// - Multi-threaded search:
//     threads take leaf nodes from InputTree and walk upward (leaf->root),
//     while simultaneously attempting transitions in MaliciousTree from its root.
//   Match condition:
//     - when the MaliciousTree reaches a TERMINAL node (end of a malicious pattern), match found
//
// - Added measurements/statistics:
//   (a) number of leaf nodes in the malicious tree
//   (b) payload memory used by each data structure (nodes, packedSyms, bitmaps, seqdb pools,
//       seqdb refs, order arrays, input leaf list), plus totals

#define _POSIX_C_SOURCE 200809L
#include <sys/types.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <ctype.h>
#include <time.h>
#include <pthread.h>
#include <stdatomic.h>

#ifndef likely
#define likely(x)   __builtin_expect(!!(x), 1)
#define unlikely(x) __builtin_expect(!!(x), 0)
#endif

// -------------------- Node layouts --------------------
// Input trie nodes need parent refs for leaf->root traversal.
// Malicious DFA nodes/states do NOT need parent refs.

typedef struct {
    uint32_t childOffset;   // index in nodeStack where children begin
    uint32_t bitmapOffset;  // meaning depends on level (and childCount==1 special-case)
    uint32_t parentIdx;     // parent node index (root has parentIdx = UINT32_MAX)
    uint16_t childCount;    // number of children
    uint16_t parentSym;     // symbol labeling edge parent -> this node (root undefined)
    uint8_t  flags;         // bits 0..2 level; bit3 leaf; bit4 terminal
    uint8_t  _pad;          // keep size even; not required for correctness
} TrieNode;

typedef struct {
    uint32_t childOffset;   // index in nodeStack where children begin
    uint32_t bitmapOffset;  // meaning depends on level (and childCount==1 special-case)
    uint32_t parentIdx;     // parent state index (root has parentIdx = UINT32_MAX)
    uint16_t childCount;    // number of children
    uint8_t  flags;         // bits 0..2 level; bit4 terminal
    uint8_t  _pad;          // keep size even
} DFANode;

enum {
    LEVEL_MASK    = 0x7u,        // bits 0..2
    FLAG_LEAF     = 1u << 3,     // node has no children
    FLAG_TERMINAL = 1u << 4      // a sequence ends at this node (important for malicious match)
};

// -------------------- Packed symbol stacks for levels 2..7 --------------------
// Store arrays of uint16_t symbols. Each allocation is rounded to the level size.
// level L stores up to 2^L symbols (L=2..7 => 4..128).

typedef struct {
    uint16_t *data;
    size_t    size;   // used in uint16_t
    size_t    cap;    // capacity in uint16_t
} U16Stack;

static void u16stack_init(U16Stack *s) { s->data = NULL; s->size = s->cap = 0; }

static uint32_t u16stack_alloc_pow2(U16Stack *s, unsigned level, const uint16_t *src, uint16_t count) {
    const size_t need = (size_t)1u << level;
    if (s->size + need > s->cap) {
        size_t newCap = s->cap ? s->cap : 1024;
        while (newCap < s->size + need) newCap *= 2;
        uint16_t *p = (uint16_t*)realloc(s->data, newCap * sizeof(uint16_t));
        if (!p) { perror("realloc"); exit(1); }
        s->data = p;
        s->cap = newCap;
    }
    uint32_t idx = (uint32_t)s->size;
    for (size_t i = 0; i < need; i++) {
        s->data[s->size + i] = (i < count) ? src[i] : (uint16_t)0xFFFFu;
    }
    s->size += need;
    return idx;
}

// -------------------- Bitmap stack for level 0 (4096 bits) --------------------
// 4096 bits = 512 bytes = 64 uint64_t

typedef struct {
    uint64_t *data;
    size_t    size; // number of bitmaps
    size_t    cap;
} BitmapStack;

static void bmpstack_init(BitmapStack *b) { b->data = NULL; b->size = b->cap = 0; }

static uint32_t bmpstack_alloc(BitmapStack *b) {
    if (b->size + 1 > b->cap) {
        size_t newCap = b->cap ? b->cap : 128;
        while (newCap < b->size + 1) newCap *= 2;
        uint64_t *p = (uint64_t*)realloc(b->data, newCap * 64ull * sizeof(uint64_t));
        if (!p) { perror("realloc"); exit(1); }
        b->data = p;
        b->cap = newCap;
    }
    uint32_t idx = (uint32_t)b->size;
    memset(&b->data[idx * 64ull], 0, 64ull * sizeof(uint64_t));
    b->size++;
    return idx;
}

static inline void bmp_set(uint64_t *bmp64, uint16_t sym) {
    uint32_t w = (uint32_t)(sym >> 6);     // /64
    uint32_t b = (uint32_t)(sym & 63);
    bmp64[w] |= (1ull << b);
}

static inline int bmp_test(const uint64_t *bmp64, uint16_t sym) {
    uint32_t w = (uint32_t)(sym >> 6);
    uint32_t b = (uint32_t)(sym & 63);
    return (int)((bmp64[w] >> b) & 1u);
}

// rank: number of 1-bits in bitmap for symbols < sym
static inline uint32_t bmp_rank_lt(const uint64_t *bmp64, uint16_t sym) {
    uint32_t w = (uint32_t)(sym >> 6);
    uint32_t b = (uint32_t)(sym & 63);
    uint32_t r = 0;
    for (uint32_t i = 0; i < w; i++) r += (uint32_t)__builtin_popcountll(bmp64[i]);
    if (b) {
        uint64_t mask = (b == 64) ? ~0ull : ((1ull << b) - 1ull);
        r += (uint32_t)__builtin_popcountll(bmp64[w] & mask);
    }
    return r;
}

// -------------------- Sequence storage (CSR-like) --------------------

typedef struct {
    uint32_t off;
    uint16_t len;
} SeqRef;

typedef struct {
    uint16_t *pool;    // concatenated symbols
    size_t    poolSz;
    size_t    poolCap;

    SeqRef   *seqs;
    size_t    nSeq;
    size_t    seqCap;

    uint32_t  maxLen;
} SeqDB;

static void seqdb_init(SeqDB *db) {
    db->pool = NULL; db->poolSz = db->poolCap = 0;
    db->seqs = NULL; db->nSeq = db->seqCap = 0;
    db->maxLen = 0;
}

static void seqdb_push_seq(SeqDB *db, const uint16_t *tmp, uint16_t len) {
    if (len == 0) return;

    if (db->nSeq + 1 > db->seqCap) {
        size_t nc = db->seqCap ? db->seqCap * 2 : 1024;
        SeqRef *p = (SeqRef*)realloc(db->seqs, nc * sizeof(SeqRef));
        if (!p) { perror("realloc"); exit(1); }
        db->seqs = p; db->seqCap = nc;
    }
    if (db->poolSz + len > db->poolCap) {
        size_t nc = db->poolCap ? db->poolCap * 2 : 4096;
        while (nc < db->poolSz + len) nc *= 2;
        uint16_t *p = (uint16_t*)realloc(db->pool, nc * sizeof(uint16_t));
        if (!p) { perror("realloc"); exit(1); }
        db->pool = p; db->poolCap = nc;
    }

    uint32_t off = (uint32_t)db->poolSz;
    memcpy(&db->pool[db->poolSz], tmp, (size_t)len * sizeof(uint16_t));
    db->poolSz += len;

    db->seqs[db->nSeq].off = off;
    db->seqs[db->nSeq].len = len;
    db->nSeq++;

    if (len > db->maxLen) db->maxLen = len;
}

static inline const uint16_t* seq_ptr(const SeqDB *db, size_t i) {
    return &db->pool[db->seqs[i].off];
}

static inline const char* parse_u16_0_4095(const char* p, uint16_t* out) {
    uint32_t v = 0;
    if ((unsigned)(*p - '0') > 9) return NULL;
    do {
        v = v * 10 + (uint32_t)(*p - '0');
        if (v > 4095u) return (const char*)-1;
        p++;
    } while ((unsigned)(*p - '0') <= 9);
    *out = (uint16_t)v;
    return p;
}

// -------------------- Parsing --------------------
// Delimiters: spaces, tabs, commas, semicolons, etc.
// We treat any non-digit as separator.
static void load_sequences_from_file(SeqDB *db, const char *path, int reverse_each_line) {
    FILE *f = fopen(path, "rb");
    if (!f) { perror("fopen"); exit(1); }

    char *line = NULL;
    size_t cap = 0;

    uint16_t *tmp = (uint16_t*)malloc(8192 * sizeof(uint16_t));
    if (!tmp) { perror("malloc"); exit(1); }

    ssize_t n;
    while ((n = getline(&line, &cap, f)) > 0) {
        (void)n;
        uint16_t len = 0;
        const char *p = line;

        while (*p) {
            while (*p && (unsigned)(*p - '0') > 9) p++;
            if (!*p) break;

            uint16_t v16;
            const char* np = parse_u16_0_4095(p, &v16);
            if (np == (const char*)-1) { /* out of range */ exit(1); }
            if (!np) { p++; continue; }

            // NOTE: original code uses fixed tmp[8192]; keep behavior.
            tmp[len++] = v16;
            p = np;
        }

        if (reverse_each_line && len > 1) {
            for (uint16_t i = 0, j = (uint16_t)(len - 1); i < j; i++, j--) {
                uint16_t t = tmp[i]; tmp[i] = tmp[j]; tmp[j] = t;
            }
        }

        seqdb_push_seq(db, tmp, len);
    }

    free(tmp);
    free(line);
    fclose(f);
}

// -------------------- Lexicographic sort of sequences --------------------
static const SeqDB *g_db = NULL;
static int cmp_seq_idx(const void *a, const void *b) {
    size_t ia = *(const size_t*)a;
    size_t ib = *(const size_t*)b;

    const SeqRef *ra = &g_db->seqs[ia];
    const SeqRef *rb = &g_db->seqs[ib];

    const uint16_t *A = &g_db->pool[ra->off];
    const uint16_t *B = &g_db->pool[rb->off];

    uint16_t la = ra->len, lb = rb->len;
    uint16_t m = (la < lb) ? la : lb;

    for (uint16_t i = 0; i < m; i++) {
        if (A[i] < B[i]) return -1;
        if (A[i] > B[i]) return  1;
    }
    return (la < lb) ? -1 : (la > lb);
}

// -------------------- Build frames (explicit stack) --------------------
typedef struct {
    uint32_t nodeIdx;
    uint32_t depth;
    uint32_t lo, hi;
} Frame;

// -------------------- Node stacks --------------------
typedef struct {
    TrieNode *nodes;
    size_t    sz;
    size_t    cap;
} TrieNodeStack;

typedef struct {
    DFANode *nodes;
    size_t   sz;
    size_t   cap;
} DFANodeStack;

static void trienodestack_init(TrieNodeStack *ns) { ns->nodes = NULL; ns->sz = ns->cap = 0; }
static void dfanodestack_init(DFANodeStack *ns) { ns->nodes = NULL; ns->sz = ns->cap = 0; }

static uint32_t trienodestack_reserve(TrieNodeStack *ns, size_t count) {
    if (ns->sz + count > ns->cap) {
        size_t nc = ns->cap ? ns->cap : 1024;
        while (nc < ns->sz + count) nc *= 2;
        TrieNode *p = (TrieNode*)realloc(ns->nodes, nc * sizeof(TrieNode));
        if (!p) { perror("realloc"); exit(1); }
        ns->nodes = p;
        ns->cap = nc;
    }
    uint32_t base = (uint32_t)ns->sz;
    memset(&ns->nodes[ns->sz], 0, count * sizeof(TrieNode));
    ns->sz += count;
    return base;
}

static uint32_t dfanodestack_reserve(DFANodeStack *ns, size_t count) {
    if (ns->sz + count > ns->cap) {
        size_t nc = ns->cap ? ns->cap : 1024;
        while (nc < ns->sz + count) nc *= 2;
        DFANode *p = (DFANode*)realloc(ns->nodes, nc * sizeof(DFANode));
        if (!p) { perror("realloc"); exit(1); }
        ns->nodes = p;
        ns->cap = nc;
    }
    uint32_t base = (uint32_t)ns->sz;
    memset(&ns->nodes[ns->sz], 0, count * sizeof(DFANode));
    ns->sz += count;
    return base;
}

static inline uint16_t symbol_at_sorted(const SeqDB *db, const size_t *order, uint32_t ordPos, uint32_t depth) {
    size_t si = order[ordPos];
    uint16_t len = db->seqs[si].len;
    if (depth >= len) return 0xFFFFu; // sentinel = "sequence ended"
    return seq_ptr(db, si)[depth];
}

// Choose a level based on childCount (your scheme).
static inline unsigned choose_level(uint16_t childCount) {
    if (childCount > 128) return 0;
    if (childCount <= 2)  return 1;
    unsigned L = 2;
    while (L < 7 && ((1u << L) < childCount)) L++;
    return L;
}

// Pack child symbols for a node (and optionally build bitmap if L==0).
static void finalize_trie_node(TrieNode *n,
                              const uint16_t *childSyms, uint16_t childCount,
                              U16Stack *packedSyms, BitmapStack *bmpStack) {
    n->childCount = childCount;

    if (childCount == 0) {
        n->flags |= FLAG_LEAF;
        n->bitmapOffset = 0;
        return;
    }

    // Special case: store the only symbol in bitmapOffset (low16) for max speed.
    if (childCount == 1) {
        uint32_t sym = (uint32_t)childSyms[0] & 0xFFFFu;
        n->bitmapOffset = sym;                 // low16 = sym
        n->flags = (uint8_t)((n->flags & ~LEVEL_MASK) | 1u);
        return;
    }

    unsigned level = choose_level(childCount);
    n->flags = (uint8_t)((n->flags & ~LEVEL_MASK) | (uint8_t)(level & LEVEL_MASK));

    if (level == 0) {
        uint32_t bidx = bmpstack_alloc(bmpStack);
        n->bitmapOffset = bidx;
        uint64_t *bmp64 = &bmpStack->data[(size_t)bidx * 64ull];
        for (uint16_t i = 0; i < childCount; i++) bmp_set(bmp64, childSyms[i]);
        return;
    }

    if (level == 1) {
        uint32_t lo = (uint32_t)childSyms[0];
        uint32_t hi = (uint32_t)childSyms[1];
        n->bitmapOffset = (hi << 16) | lo;
        return;
    }

    uint32_t idx = u16stack_alloc_pow2(packedSyms, level, childSyms, childCount);
    n->bitmapOffset = idx;
}

static void finalize_dfa_node(DFANode *n,
                             const uint16_t *childSyms, uint16_t childCount,
                             U16Stack *packedSyms, BitmapStack *bmpStack) {
    n->childCount = childCount;

    if (childCount == 0) {
        n->flags |= FLAG_LEAF;
        n->bitmapOffset = 0;
        return;
    }

    if (childCount == 1) {
        uint32_t sym = (uint32_t)childSyms[0] & 0xFFFFu;
        n->bitmapOffset = sym;
        n->flags = (uint8_t)((n->flags & ~LEVEL_MASK) | 1u);
        return;
    }

    unsigned level = choose_level(childCount);
    n->flags = (uint8_t)((n->flags & ~LEVEL_MASK) | (uint8_t)(level & LEVEL_MASK));

    if (level == 0) {
        uint32_t bidx = bmpstack_alloc(bmpStack);
        n->bitmapOffset = bidx;
        uint64_t *bmp64 = &bmpStack->data[(size_t)bidx * 64ull];
        for (uint16_t i = 0; i < childCount; i++) bmp_set(bmp64, childSyms[i]);
        return;
    }

    if (level == 1) {
        uint32_t lo = (uint32_t)childSyms[0];
        uint32_t hi = (uint32_t)childSyms[1];
        n->bitmapOffset = (hi << 16) | lo;
        return;
    }

    uint32_t idx = u16stack_alloc_pow2(packedSyms, level, childSyms, childCount);
    n->bitmapOffset = idx;
}

// -------------------- Timing helper --------------------
static inline uint64_t now_ns(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        perror("clock_gettime");
        exit(1);
    }
    return (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
}

// -------------------- Tree wrappers --------------------
typedef struct {
    SeqDB         db;
    size_t       *order;
    TrieNodeStack ns;
    U16Stack      packedSyms;
    BitmapStack   bmpStack;
} TrieTree;

typedef struct {
    SeqDB        db;
    size_t      *order;
    DFANodeStack ns;
    U16Stack     packedSyms;
    BitmapStack  bmpStack;
} DFATree;

// -------------------- Build from sorted sequences --------------------
// Also sets:
// - parentIdx / parentSym for each child
// - FLAG_TERMINAL for nodes where any sequence ends
static void build_trie_tree(const SeqDB *db, const size_t *order, TrieNodeStack *ns,
                            U16Stack *packedSyms, BitmapStack *bmpStack) {
    trienodestack_reserve(ns, 1);
    ns->nodes[0].childOffset  = 0;
    ns->nodes[0].bitmapOffset = 0;
    ns->nodes[0].childCount   = 0;
    ns->nodes[0].flags        = 0;
    ns->nodes[0].parentIdx    = UINT32_MAX;
    ns->nodes[0].parentSym    = 0;
    ns->nodes[0]._pad         = 0;

    Frame *st = (Frame*)malloc(db->nSeq * sizeof(Frame));
    if (!st) { perror("malloc"); exit(1); }
    uint32_t sp = 0;

    st[sp++] = (Frame){ .nodeIdx = 0, .depth = 0, .lo = 0, .hi = (uint32_t)db->nSeq };

    uint16_t *childSyms = (uint16_t*)malloc(4096 * sizeof(uint16_t));
    if (!childSyms) { perror("malloc"); exit(1); }

    while (sp) {
        Frame fr = st[--sp];
        TrieNode *n = &ns->nodes[fr.nodeIdx];

        // Mark terminal if any sequence ends exactly here within [lo,hi)
        {
            uint32_t t = fr.lo;
            int any_end = 0;
            while (t < fr.hi) {
                if (symbol_at_sorted(db, order, t, fr.depth) == 0xFFFFu) { any_end = 1; break; }
                t++;
            }
            if (any_end) n->flags |= FLAG_TERMINAL;
        }

        // gather distinct next symbols
        uint32_t i = fr.lo;
        uint16_t cc = 0;

        while (i < fr.hi) {
            uint16_t sym = symbol_at_sorted(db, order, i, fr.depth);
            if (sym == 0xFFFFu) { i++; continue; }

            childSyms[cc++] = sym;

            uint32_t j = i + 1;
            while (j < fr.hi && symbol_at_sorted(db, order, j, fr.depth) == sym) j++;
            i = j;
        }

        if (cc == 0) {
            finalize_trie_node(n, NULL, 0, packedSyms, bmpStack);
            continue;
        }

        uint32_t childBase = trienodestack_reserve(ns, cc);
        n = &ns->nodes[fr.nodeIdx];   // re-acquire after possible realloc
        n->childOffset = childBase;

        // Set parent refs for children
        for (uint16_t k = 0; k < cc; k++) {
            TrieNode *ch = &ns->nodes[childBase + k];
            ch->parentIdx = fr.nodeIdx;
            ch->parentSym = childSyms[k];
        }

        finalize_trie_node(n, childSyms, cc, packedSyms, bmpStack);

        // push children frames
        for (int k = (int)cc - 1; k >= 0; k--) {
            uint16_t sym = childSyms[k];

            uint32_t lo2 = fr.lo;
            while (lo2 < fr.hi) {
                uint16_t s = symbol_at_sorted(db, order, lo2, fr.depth);
                if (s == sym) break;
                lo2++;
            }
            uint32_t hi2 = lo2;
            while (hi2 < fr.hi && symbol_at_sorted(db, order, hi2, fr.depth) == sym) hi2++;

            uint32_t childNodeIdx = childBase + (uint32_t)k;
            st[sp++] = (Frame){ .nodeIdx = childNodeIdx, .depth = fr.depth + 1, .lo = lo2, .hi = hi2 };
        }
    }

    free(childSyms);
    free(st);
}

// Malicious reverse-trie / DFA states:
// - no parent fields
// - FLAG_TERMINAL marks accepting states
static void build_dfa_tree(const SeqDB *db, const size_t *order, DFANodeStack *ns,
                           U16Stack *packedSyms, BitmapStack *bmpStack) {
    dfanodestack_reserve(ns, 1);
    ns->nodes[0].childOffset  = 0;
    ns->nodes[0].bitmapOffset = 0;
    ns->nodes[0].parentIdx    = UINT32_MAX;
    ns->nodes[0].childCount   = 0;
    ns->nodes[0].flags        = 0;
    ns->nodes[0]._pad         = 0;

    Frame *st = (Frame*)malloc(db->nSeq * sizeof(Frame));
    if (!st) { perror("malloc"); exit(1); }
    uint32_t sp = 0;

    st[sp++] = (Frame){ .nodeIdx = 0, .depth = 0, .lo = 0, .hi = (uint32_t)db->nSeq };

    uint16_t *childSyms = (uint16_t*)malloc(4096 * sizeof(uint16_t));
    if (!childSyms) { perror("malloc"); exit(1); }

    while (sp) {
        Frame fr = st[--sp];
        DFANode *n = &ns->nodes[fr.nodeIdx];

        // accepting/terminal if any sequence ends here
        {
            uint32_t t = fr.lo;
            int any_end = 0;
            while (t < fr.hi) {
                if (symbol_at_sorted(db, order, t, fr.depth) == 0xFFFFu) { any_end = 1; break; }
                t++;
            }
            if (any_end) n->flags |= FLAG_TERMINAL;
        }

        uint32_t i = fr.lo;
        uint16_t cc = 0;

        while (i < fr.hi) {
            uint16_t sym = symbol_at_sorted(db, order, i, fr.depth);
            if (sym == 0xFFFFu) { i++; continue; }

            childSyms[cc++] = sym;

            uint32_t j = i + 1;
            while (j < fr.hi && symbol_at_sorted(db, order, j, fr.depth) == sym) j++;
            i = j;
        }

        if (cc == 0) {
            finalize_dfa_node(n, NULL, 0, packedSyms, bmpStack);
            continue;
        }

        uint32_t childBase = dfanodestack_reserve(ns, cc);
        n = &ns->nodes[fr.nodeIdx];
        n->childOffset = childBase;

        // Set parent refs for children (needed for antichain subsequence matching)
        for (uint16_t k = 0; k < cc; k++) {
            DFANode *ch = &ns->nodes[childBase + k];
            ch->parentIdx = fr.nodeIdx;
        }

        finalize_dfa_node(n, childSyms, cc, packedSyms, bmpStack);

        for (int k = (int)cc - 1; k >= 0; k--) {
            uint16_t sym = childSyms[k];

            uint32_t lo2 = fr.lo;
            while (lo2 < fr.hi) {
                uint16_t s = symbol_at_sorted(db, order, lo2, fr.depth);
                if (s == sym) break;
                lo2++;
            }
            uint32_t hi2 = lo2;
            while (hi2 < fr.hi && symbol_at_sorted(db, order, hi2, fr.depth) == sym) hi2++;

            uint32_t childNodeIdx = childBase + (uint32_t)k;
            st[sp++] = (Frame){ .nodeIdx = childNodeIdx, .depth = fr.depth + 1, .lo = lo2, .hi = hi2 };
        }
    }

    free(childSyms);
    free(st);
}

// -------------------- Transition lookup in compact structures --------------------
// returns child node index, or UINT32_MAX if not found.
static inline uint32_t trie_child_trie(const TrieNodeStack *ns,
                                      const U16Stack *packed,
                                      const BitmapStack *bmps,
                                      uint32_t nodeIdx,
                                      uint16_t sym) {
    const TrieNode *n = &ns->nodes[nodeIdx];
    if (n->childCount == 0) return UINT32_MAX;

    if (n->childCount == 1) {
        uint16_t only = (uint16_t)(n->bitmapOffset & 0xFFFFu);
        return (only == sym) ? n->childOffset : UINT32_MAX;
    }

    unsigned level = (unsigned)(n->flags & LEVEL_MASK);

    if (level == 1) {
        uint16_t lo = (uint16_t)(n->bitmapOffset & 0xFFFFu);
        uint16_t hi = (uint16_t)((n->bitmapOffset >> 16) & 0xFFFFu);
        if (sym == lo) return n->childOffset + 0;
        if (sym == hi) return n->childOffset + 1;
        return UINT32_MAX;
    }

    if (level == 0) {
        const uint64_t *bmp64 = &bmps->data[(size_t)n->bitmapOffset * 64ull];
        if (!bmp_test(bmp64, sym)) return UINT32_MAX;
        uint32_t r = bmp_rank_lt(bmp64, sym);
        if (r >= n->childCount) return UINT32_MAX;
        return n->childOffset + r;
    }

    const uint16_t *arr = &packed->data[(size_t)n->bitmapOffset];
    const uint32_t cap = 1u << level;
    for (uint32_t i = 0; i < cap; i++) {
        uint16_t v = arr[i];
        if (v == 0xFFFFu) break;
        if (v == sym) {
            if (i < n->childCount) return n->childOffset + i;
            return UINT32_MAX;
        }
    }
    return UINT32_MAX;
}

static inline uint32_t trie_child_dfa(const DFANodeStack *ns,
                                     const U16Stack *packed,
                                     const BitmapStack *bmps,
                                     uint32_t nodeIdx,
                                     uint16_t sym) {
    const DFANode *n = &ns->nodes[nodeIdx];
    if (n->childCount == 0) return UINT32_MAX;

    if (n->childCount == 1) {
        uint16_t only = (uint16_t)(n->bitmapOffset & 0xFFFFu);
        return (only == sym) ? n->childOffset : UINT32_MAX;
    }

    unsigned level = (unsigned)(n->flags & LEVEL_MASK);

    if (level == 1) {
        uint16_t lo = (uint16_t)(n->bitmapOffset & 0xFFFFu);
        uint16_t hi = (uint16_t)((n->bitmapOffset >> 16) & 0xFFFFu);
        if (sym == lo) return n->childOffset + 0;
        if (sym == hi) return n->childOffset + 1;
        return UINT32_MAX;
    }

    if (level == 0) {
        const uint64_t *bmp64 = &bmps->data[(size_t)n->bitmapOffset * 64ull];
        if (!bmp_test(bmp64, sym)) return UINT32_MAX;
        uint32_t r = bmp_rank_lt(bmp64, sym);
        if (r >= n->childCount) return UINT32_MAX;
        return n->childOffset + r;
    }

    const uint16_t *arr = &packed->data[(size_t)n->bitmapOffset];
    const uint32_t cap = 1u << level;
    for (uint32_t i = 0; i < cap; i++) {
        uint16_t v = arr[i];
        if (v == 0xFFFFu) break;
        if (v == sym) {
            if (i < n->childCount) return n->childOffset + i;
            return UINT32_MAX;
        }
    }
    return UINT32_MAX;
}

// -------------------- Collect leaf nodes (InputTree) --------------------
typedef struct {
    uint32_t *data;
    size_t    size;
    size_t    cap;
} U32Vec;

static void u32vec_init(U32Vec *v) { v->data = NULL; v->size = v->cap = 0; }
static void u32vec_push(U32Vec *v, uint32_t x) {
    if (v->size + 1 > v->cap) {
        size_t nc = v->cap ? v->cap * 2 : 1024;
        uint32_t *p = (uint32_t*)realloc(v->data, nc * sizeof(uint32_t));
        if (!p) { perror("realloc"); exit(1); }
        v->data = p; v->cap = nc;
    }
    v->data[v->size++] = x;
}

static void collect_leaves_trie(const TrieNodeStack *ns, U32Vec *leaves) {
    for (uint32_t i = 0; i < (uint32_t)ns->sz; i++) {
        if (ns->nodes[i].childCount == 0) u32vec_push(leaves, i);
    }
}

static uint64_t count_leaves_dfa(const DFANodeStack *ns) {
    uint64_t c = 0;
    for (uint32_t i = 0; i < (uint32_t)ns->sz; i++) {
        if (ns->nodes[i].childCount == 0) c++;
    }
    return c;
}

// -------------------- Multi-threaded search --------------------
typedef struct {
    const TrieNodeStack  *inputNS;
    const DFANodeStack   *malNS;
    const U16Stack       *malPacked;
    const BitmapStack    *malBmps;

    const uint32_t *leaves;
    size_t          nLeaves;

    atomic_size_t  *nextLeaf;
    atomic_int     *found;        // 0/1
} SearchCtx;

// --- Malicious subsequence matcher (antichain frontier) ---
// Maintains a small set of active malicious-trie states to avoid false negatives
// when multiple patterns share prefixes.
// -------------------- Frontier representation (correct subsequence-NFA semantics) --------------------
//
// The paper's Algorithm 2 describes a frontier update as:
//
//   F' = {root} ∪ F                     (restart + "skip")
//   F' = F' ∪ { g(u,a) | u ∈ F }        ("advance")
//   return AC(F')                        (antichain compression)
//
// However, compressing under the *ancestor/prefix* order can drop states that are still
// needed when the malicious trie branches (it can introduce false negatives).
//
// For correctness in all cases (resilience to arbitrarily interposed calls), we keep the
// full NFA frontier and only deduplicate identical states.
//
// To keep this fast, we use a per-thread "epoch marking" table to implement O(1) membership.
typedef struct {
    uint32_t *mark;     // mark[node] == epoch  => node already in this frontier
    uint32_t  epoch;
    uint32_t  nNodes;
} MarkTable;

static inline int marktable_init(MarkTable *t, uint32_t nNodes) {
    t->mark = (uint32_t*)calloc((size_t)nNodes, sizeof(uint32_t));
    if (!t->mark) return 0;
    t->epoch  = 1;
    t->nNodes = nNodes;
    return 1;
}

static inline void marktable_free(MarkTable *t) {
    free(t->mark);
    t->mark = NULL;
    t->epoch = 0;
    t->nNodes = 0;
}

static inline void marktable_next_epoch(MarkTable *t) {
    // Advance epoch; on wrap we clear the table (rare).
    t->epoch++;
    if (t->epoch == 0) {
        memset(t->mark, 0, (size_t)t->nNodes * sizeof(uint32_t));
        t->epoch = 1;
    }
}

static inline int marktable_test_set(MarkTable *t, uint32_t node) {
    // Returns 1 if already present, 0 if newly inserted.
    // (Defensive bounds check; node indices are expected to be valid.)
    if (node >= t->nNodes) return 1;
    if (t->mark[node] == t->epoch) return 1;
    t->mark[node] = t->epoch;
    return 0;
}

static inline void frontier_add_unique(uint32_t *arr, uint32_t *n, uint32_t node, MarkTable *mt) {
    if (node == UINT32_MAX) return;
    if (marktable_test_set(mt, node)) return; // already present
    arr[(*n)++] = node;
}

static void* worker_fn(void *arg) {
    SearchCtx *ctx = (SearchCtx*)arg;

    // Per-thread buffers (avoid fixed-cap truncation).
    // For correctness, we keep the full NFA frontier (deduplicated) rather than pruning by ancestor/prefix.
    size_t nMalSz = ctx->malNS->sz;
    if (nMalSz == 0 || nMalSz > UINT32_MAX) {
        fprintf(stderr, "Invalid malicious trie size: %zu\n", nMalSz);
        atomic_store_explicit(ctx->found, 1, memory_order_relaxed);
        return NULL;
    }
    uint32_t nMal = (uint32_t)nMalSz;

    uint32_t *frontierA = (uint32_t*)malloc((size_t)nMal * sizeof(uint32_t));
    uint32_t *frontierB = (uint32_t*)malloc((size_t)nMal * sizeof(uint32_t));

    MarkTable mt;
    mt.mark = NULL; mt.epoch = 0; mt.nNodes = 0;

    if (!frontierA || !frontierB || !marktable_init(&mt, nMal)) {
        fprintf(stderr, "Out of memory in worker_fn (nMal=%u)\n", nMal);
        free(frontierA);
        free(frontierB);
        if (mt.mark) marktable_free(&mt);
        atomic_store_explicit(ctx->found, 1, memory_order_relaxed);
        return NULL;
    }

    uint32_t *frontier = frontierA;
    uint32_t *nextFrontier = frontierB;

    while (atomic_load_explicit(ctx->found, memory_order_relaxed) == 0) {
        size_t idx = atomic_fetch_add_explicit(ctx->nextLeaf, 1, memory_order_relaxed);
        if (idx >= ctx->nLeaves) break;

        uint32_t inputNode = ctx->leaves[idx];

        // Initial frontier: only malicious root is active.
        uint32_t fN = 1;
        frontier[0] = 0;

        // Walk InputTree upward (leaf -> root), while updating the malicious frontier on each symbol.
        while (inputNode != 0 && atomic_load_explicit(ctx->found, memory_order_relaxed) == 0) {
            const TrieNode *in = &ctx->inputNS->nodes[inputNode];
            uint16_t a = in->parentSym;
            uint32_t parent = in->parentIdx;
            if (parent == UINT32_MAX) break;

            // Input step upwards
            inputNode = parent;

            // Begin next frontier (fresh membership epoch).
            marktable_next_epoch(&mt);
            uint32_t nfN = 1;
            nextFrontier[0] = 0;
            mt.mark[0] = mt.epoch; // ensure root is marked as present

            // Skip-case: keep all currently reached states (except root, already present).
            for (uint32_t i = 1; i < fN; i++) {
                frontier_add_unique(nextFrontier, &nfN, frontier[i], &mt);
            }

            // Advance-case: from each active state, follow outgoing transition labeled 'a' if it exists.
            for (uint32_t i = 0; i < fN; i++) {
                uint32_t u = frontier[i];
                uint32_t v = trie_child_dfa(ctx->malNS, ctx->malPacked, ctx->malBmps, u, a);
                if (v != UINT32_MAX) {
                    if (ctx->malNS->nodes[v].flags & FLAG_TERMINAL) {
                        atomic_store_explicit(ctx->found, 1, memory_order_relaxed);
                        marktable_free(&mt);
                        free(frontierA);
                        free(frontierB);
                        return NULL;
                    }
                    frontier_add_unique(nextFrontier, &nfN, v, &mt);
                }
            }

            // Swap frontiers (no copy).
            uint32_t *tmp = frontier;
            frontier = nextFrontier;
            nextFrontier = tmp;
            fN = nfN;
        }
    }

    marktable_free(&mt);
    free(frontierA);
    free(frontierB);
    return NULL;
}

// -------------------- Tree build helpers --------------------
static void trietree_init(TrieTree *t) {
    seqdb_init(&t->db);
    t->order = NULL;
    trienodestack_init(&t->ns);
    u16stack_init(&t->packedSyms);
    bmpstack_init(&t->bmpStack);
}

static void dfatree_init(DFATree *t) {
    seqdb_init(&t->db);
    t->order = NULL;
    dfanodestack_init(&t->ns);
    u16stack_init(&t->packedSyms);
    bmpstack_init(&t->bmpStack);
}

static void trietree_free(TrieTree *t) {
    free(t->bmpStack.data);
    free(t->packedSyms.data);
    free(t->ns.nodes);
    free(t->order);
    free(t->db.pool);
    free(t->db.seqs);
}

static void dfatree_free(DFATree *t) {
    free(t->bmpStack.data);
    free(t->packedSyms.data);
    free(t->ns.nodes);
    free(t->order);
    free(t->db.pool);
    free(t->db.seqs);
}

static void trietree_build(TrieTree *t, const char *path, int reverse_each_line, uint64_t *out_build_ns) {
    load_sequences_from_file(&t->db, path, reverse_each_line);

    if (t->db.nSeq == 0) {
        fprintf(stderr, "No sequences loaded for InputTree.\n");
        exit(1);
    }

    t->order = (size_t*)malloc(t->db.nSeq * sizeof(size_t));
    if (!t->order) { perror("malloc"); exit(1); }
    for (size_t i = 0; i < t->db.nSeq; i++) t->order[i] = i;

    g_db = &t->db;
    qsort(t->order, t->db.nSeq, sizeof(size_t), cmp_seq_idx);

    uint64_t t0 = now_ns();
    build_trie_tree(&t->db, t->order, &t->ns, &t->packedSyms, &t->bmpStack);
    uint64_t t1 = now_ns();
    if (out_build_ns) *out_build_ns = (t1 - t0);
}

static void dfatree_build(DFATree *t, const char *path, int reverse_each_line, uint64_t *out_build_ns) {
    load_sequences_from_file(&t->db, path, reverse_each_line);

    if (t->db.nSeq == 0) {
        fprintf(stderr, "No sequences loaded for MaliciousTree.\n");
        exit(1);
    }

    t->order = (size_t*)malloc(t->db.nSeq * sizeof(size_t));
    if (!t->order) { perror("malloc"); exit(1); }
    for (size_t i = 0; i < t->db.nSeq; i++) t->order[i] = i;

    g_db = &t->db;
    qsort(t->order, t->db.nSeq, sizeof(size_t), cmp_seq_idx);

    uint64_t t0 = now_ns();
    build_dfa_tree(&t->db, t->order, &t->ns, &t->packedSyms, &t->bmpStack);
    uint64_t t1 = now_ns();
    if (out_build_ns) *out_build_ns = (t1 - t0);
}

// -------------------- Stats / memory --------------------
static void print_seq_prefix(const uint16_t *seq, uint16_t len, uint16_t max_print) {
    uint16_t m = (len < max_print) ? len : max_print;
    for (uint16_t i = 0; i < m; i++) {
        printf("%u", (unsigned)seq[i]);
        if (i + 1 < m) printf(" ");
    }
    if (len > m) printf(" ...");
}

static void print_order_confirmation(const TrieTree *inputTree, const DFATree *malTree) {
    return;
    printf("=== Sequence order confirmation (a) ===\n");
    printf("InputTree:     forward order (\"1 2 3\" inserted as \"1 2 3\")\n");
    printf("MaliciousTree: reversed order per line (\"1 2 3\" inserted as \"3 2 1\")\n");

    if (inputTree->db.nSeq > 0) {
        const uint16_t *s = seq_ptr(&inputTree->db, 0);
        uint16_t len = inputTree->db.seqs[0].len;
        printf("Example InputTree seq[0] stored: ");
        print_seq_prefix(s, len, 12);
        printf("\n");
    }

    if (malTree->db.nSeq > 0) {
        const uint16_t *s = seq_ptr(&malTree->db, 0);
        uint16_t len = malTree->db.seqs[0].len;
        printf("Example MaliciousTree seq[0] stored (reversed): ");
        print_seq_prefix(s, len, 12);
        printf("\n");

        // Show what the original line order would be (reverse of stored)
        printf("Example MaliciousTree seq[0] original (unreversed): ");
        uint16_t m = (len < 12) ? len : 12;
        for (uint16_t i = 0; i < m; i++) {
            uint16_t v = s[len - 1 - i];
            printf("%u", (unsigned)v);
            if (i + 1 < m) printf(" ");
        }
        if (len > m) printf(" ...");
        printf("\n");
    }

    printf("\n");
}

static inline uint64_t bytes_nodes_trie(const TrieTree *t) { return (uint64_t)t->ns.sz * (uint64_t)sizeof(TrieNode); }
static inline uint64_t bytes_nodes_dfa (const DFATree *t)  { return (uint64_t)t->ns.sz * (uint64_t)sizeof(DFANode); }
static inline uint64_t bytes_packed(const U16Stack *s)     { return (uint64_t)s->size * 2ull; }
static inline uint64_t bytes_bitmaps(const BitmapStack *b) { return (uint64_t)b->size * 512ull; }
static inline uint64_t bytes_seq_pool(const SeqDB *db)     { return (uint64_t)db->poolSz * 2ull; }
static inline uint64_t bytes_seq_refs(const SeqDB *db)     { return (uint64_t)db->nSeq * (uint64_t)sizeof(SeqRef); }
static inline uint64_t bytes_order(const SeqDB *db)        { return (uint64_t)db->nSeq * (uint64_t)sizeof(size_t); }

static void print_bytes_line(const char *label, uint64_t bytes) {
    printf("  %-28s %12llu bytes (%.2f KB, %.2f MB)\n",
           label,
           (unsigned long long)bytes,
           bytes / 1024.0,
           bytes / (1024.0 * 1024.0));
}

static void print_memory_breakdown(const TrieTree *inputTree, const DFATree *malTree, const U32Vec *inputLeaves) {
    printf("=== Memory breakdown [payload bytes actually used] ===\n");

    uint64_t in_nodes   = bytes_nodes_trie(inputTree);
    uint64_t in_packed  = bytes_packed(&inputTree->packedSyms);
    uint64_t in_bitmaps = bytes_bitmaps(&inputTree->bmpStack);
    uint64_t in_pool    = bytes_seq_pool(&inputTree->db);
    uint64_t in_refs    = bytes_seq_refs(&inputTree->db);
    uint64_t in_order   = bytes_order(&inputTree->db);
    uint64_t in_leaves  = (uint64_t)inputLeaves->size * (uint64_t)sizeof(uint32_t);

    uint64_t mal_nodes   = bytes_nodes_dfa(malTree);
    uint64_t mal_packed  = bytes_packed(&malTree->packedSyms);
    uint64_t mal_bitmaps = bytes_bitmaps(&malTree->bmpStack);
    uint64_t mal_pool    = bytes_seq_pool(&malTree->db);
    uint64_t mal_refs    = bytes_seq_refs(&malTree->db);
    uint64_t mal_order   = bytes_order(&malTree->db);

    printf("InputTree components:\n");
    print_bytes_line("Input nodes (TrieNode)", in_nodes);
    print_bytes_line("Input packedSyms",        in_packed);
    print_bytes_line("Input bitmaps",           in_bitmaps);
    print_bytes_line("Input SeqDB pool",        in_pool);
    print_bytes_line("Input SeqDB refs",        in_refs);
    print_bytes_line("Input order[]",           in_order);
    print_bytes_line("Input leaf list",         in_leaves);

    printf("\nMaliciousTree components:\n");
    print_bytes_line("Malicious states (DFANode)", mal_nodes);
    print_bytes_line("Malicious packedSyms",        mal_packed);
    print_bytes_line("Malicious bitmaps",           mal_bitmaps);
    print_bytes_line("Malicious SeqDB pool",        mal_pool);
    print_bytes_line("Malicious SeqDB refs",        mal_refs);
    print_bytes_line("Malicious order[]",           mal_order);

    uint64_t total =
        in_nodes + in_packed + in_bitmaps + in_pool + in_refs + in_order + in_leaves +
        mal_nodes + mal_packed + mal_bitmaps + mal_pool + mal_refs + mal_order;

    printf("\n");
    print_bytes_line("TOTAL", total);
    printf("\n");
}

// -------------------- Main --------------------
int main(int argc, char **argv) {
    if (argc != 4) {
        fprintf(stderr,
                "Usage: %s <input_exec_sequences.txt> <malicious_sequences.txt> <num_threads>\n",
                argv[0]);
        return 1;
    }

    const char *inputPath = argv[1];
    const char *malPath   = argv[2];
    long nThreadsLong = strtol(argv[3], NULL, 10);
    if (nThreadsLong <= 0 || nThreadsLong > 100000) {
        fprintf(stderr, "Invalid num_threads: %ld\n", nThreadsLong);
        return 1;
    }
    const int nThreads = (int)nThreadsLong;

    TrieTree inputTree;
    DFATree  malTree;
    trietree_init(&inputTree);
    dfatree_init(&malTree);

    uint64_t pre0 = now_ns();

    uint64_t inputBuildNs = 0, malBuildNs = 0;
    // InputTree is forward; MaliciousTree is reversed per line.
    trietree_build(&inputTree, inputPath, /*reverse=*/0, &inputBuildNs);
    dfatree_build(&malTree,    malPath,   /*reverse=*/1, &malBuildNs);

    uint64_t pre1 = now_ns();
    uint64_t totalPreNs = pre1 - pre0;

    // (a) confirm reversal policy + show examples
    print_order_confirmation(&inputTree, &malTree);

    // Build leaf pool from InputTree
    U32Vec leaves; u32vec_init(&leaves);
    collect_leaves_trie(&inputTree.ns, &leaves);

    // (b) malicious leaf nodes
    uint64_t malLeafCount = count_leaves_dfa(&malTree.ns);

    printf("=== Preprocessing ===\n");
    printf("InputTree:     nodes=%zu (TrieNode=%zu bytes), build=%.3f ms\n",
           inputTree.ns.sz,
           sizeof(TrieNode),
           (double)inputBuildNs / 1e6);

    printf("MaliciousTree: nodes=%zu (DFANode=%zu bytes), build=%.3f ms\n",
           malTree.ns.sz,
           sizeof(DFANode),
           (double)malBuildNs / 1e6);

    printf("Total preprocessing time (Input+Malicious): %.3f ms\n\n", (double)totalPreNs / 1e6);

    printf("=== Malicious tree leaves ===\n");
    printf("MaliciousTree leaf nodes (childCount==0): %llu\n\n", (unsigned long long)malLeafCount);

    // memory breakdown including leaves list
    print_memory_breakdown(&inputTree, &malTree, &leaves);

    printf("=== Search ===\n");
    printf("Threads: %d\n", nThreads);
    printf("InputTree leaf nodes: %zu\n", leaves.size);

    if (leaves.size == 0) {
        printf("No leaf nodes found; nothing to search.\n");
        trietree_free(&inputTree);
        dfatree_free(&malTree);
        free(leaves.data);
        return 0;
    }

    uint64_t s0 = now_ns();

    atomic_size_t nextLeaf = 0;
    atomic_int found = 0;

    SearchCtx ctx = {
        .inputNS   = &inputTree.ns,
        .malNS     = &malTree.ns,
        .malPacked = &malTree.packedSyms,
        .malBmps   = &malTree.bmpStack,
        .leaves    = leaves.data,
        .nLeaves   = leaves.size,
        .nextLeaf  = &nextLeaf,
        .found     = &found
    };

    pthread_t *threads = (pthread_t*)malloc((size_t)nThreads * sizeof(pthread_t));
    if (!threads) { perror("malloc"); exit(1); }

    for (int i = 0; i < nThreads; i++) {
        if (pthread_create(&threads[i], NULL, worker_fn, &ctx) != 0) {
            perror("pthread_create");
            exit(1);
        }
    }

    for (int i = 0; i < nThreads; i++) {
        pthread_join(threads[i], NULL);
    }

    uint64_t s1 = now_ns();
    double searchMs = (double)(s1 - s0) / 1e6;

    int foundMatch = atomic_load_explicit(&found, memory_order_relaxed);
    printf("Match found: %s\n", foundMatch ? "YES" : "NO");
    printf("Total search time: %.3f ms\n", searchMs);

    // cleanup
    free(threads);
    free(leaves.data);
    trietree_free(&inputTree);
    dfatree_free(&malTree);
    return 0;
}
