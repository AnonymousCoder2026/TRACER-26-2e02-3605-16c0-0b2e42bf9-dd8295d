// tracer_cpu_gpu.m
// Compile:
//   clang -O3 -std=c11 -Wall -Wextra tracer_cpu_gpu.m -o tracer_cpu_gpu.bin \
//     -framework Metal -framework Foundation

#import <Foundation/Foundation.h>
#import <Metal/Metal.h>

#include <ctype.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#ifndef likely
#define likely(x)   __builtin_expect(!!(x), 1)
#define unlikely(x) __builtin_expect(!!(x), 0)
#endif

// Must match MAX_FRONTIER in tracer_cpu_gpu.metal.
#define GPU_MAX_FRONTIER 256u

static int cmp_u32_qsort(const void *a, const void *b) {
    const uint32_t A = *(const uint32_t *)a;
    const uint32_t B = *(const uint32_t *)b;
    return (A < B) ? -1 : (A > B);
}

static uint32_t percentile_nearest_u32(const uint32_t *vals, size_t n, double p) {
    if (n == 0) return 0u;
    if (n == 1) return vals[0];
    double pos = p * (double)(n - 1);
    size_t idx = (size_t)(pos + 0.5);
    if (idx >= n) idx = n - 1;
    return vals[idx];
}

// -------------------- Node layouts (MUST match tracer_cpu_gpu.metal) --------------------
// Input trie nodes need parent linkage for leaf-up traversal.
typedef struct {
    uint32_t childOffset;
    uint32_t bitmapOffset;
    uint32_t parentIdx;
    uint16_t childCount;
    uint8_t  flags;
    uint16_t parentSym;
} TrieNode;

// Malicious DFA states do NOT need parent linkage (root-down traversal only).
typedef struct {
    uint32_t childOffset;   // index in nodeStack where children begin
    uint32_t bitmapOffset;  // meaning depends on level (and childCount==1 special-case)
    // NOTE: In the "fixed" implementation we do NOT use parent linkage.
    // We store a terminal signature id (0-based) for FLAG_TERMINAL nodes;
    // non-terminal nodes store UINT32_MAX.
    uint32_t sigId;
    uint16_t childCount;    // number of children
    uint8_t  flags;         // bits 0..2 level; bit4 terminal
    uint8_t  _pad;          // keep size even
} DFANode;

enum {
    LEVEL_MASK    = 0x7u,
    FLAG_LEAF     = 1u << 3,
    FLAG_TERMINAL = 1u << 4
};

// -------------------- CPU verification (exact frontier, no antichain pruning) --------------------
// Used only when the GPU per-leaf frontier overflows its fixed capacity.

static inline int bmp_test_cpu(const uint64_t *bmp64, uint16_t sym) {
    const uint32_t w = (uint32_t)(sym >> 6);
    const uint32_t b = (uint32_t)(sym & 63);
    return (int)((bmp64[w] >> b) & 1ull);
}

static inline uint32_t bmp_rank_lt_cpu(const uint64_t *bmp64, uint16_t sym) {
    const uint32_t w = (uint32_t)(sym >> 6);
    const uint32_t b = (uint32_t)(sym & 63);
    uint32_t r = 0;
    for (uint32_t i = 0; i < w; i++) r += (uint32_t)__builtin_popcountll(bmp64[i]);
    if (b != 0) {
        const uint64_t mask = (b == 64) ? ~0ull : ((1ull << b) - 1ull);
        r += (uint32_t)__builtin_popcountll(bmp64[w] & mask);
    }
    return r;
}

static inline uint32_t dfa_child_cpu(const DFANode *nodes,
                                    const uint16_t *packedSyms,
                                    const uint64_t *bitmapStack,
                                    uint32_t nodeIdx,
                                    uint16_t sym) {
    const DFANode *n = &nodes[nodeIdx];
    if (n->childCount == 0) return UINT32_MAX;

    if (n->childCount == 1) {
        const uint16_t only = (uint16_t)(n->bitmapOffset & 0xFFFFu);
        return (only == sym) ? n->childOffset : UINT32_MAX;
    }

    const uint32_t level = (uint32_t)(n->flags & LEVEL_MASK);

    if (level == 1) {
        const uint16_t lo = (uint16_t)(n->bitmapOffset & 0xFFFFu);
        const uint16_t hi = (uint16_t)((n->bitmapOffset >> 16) & 0xFFFFu);
        if (sym == lo) return n->childOffset + 0u;
        if (sym == hi) return n->childOffset + 1u;
        return UINT32_MAX;
    }

    if (level == 0) {
        const uint64_t *bmp64 = bitmapStack + (uint64_t)n->bitmapOffset * 64ull;
        if (!bmp_test_cpu(bmp64, sym)) return UINT32_MAX;
        const uint32_t r = bmp_rank_lt_cpu(bmp64, sym);
        if (r >= n->childCount) return UINT32_MAX;
        return n->childOffset + r;
    }

    // levels 2..7: packed symbol block padded to 2^level, sentinel 0xFFFF
    const uint16_t *arr = packedSyms + (uint64_t)n->bitmapOffset;
    const uint32_t cap = 1u << level;
    for (uint32_t i = 0; i < cap; i++) {
        const uint16_t v = arr[i];
        if (v == 0xFFFFu) break;
        if (v == sym) {
            return (i < n->childCount) ? (n->childOffset + i) : UINT32_MAX;
        }
    }
    return UINT32_MAX;
}

static inline void frontier_add_unique_epoch(uint32_t *arr,
                                             uint32_t *n,
                                             uint32_t node,
                                             uint32_t *marks,
                                             uint32_t epoch) {
    if (node == UINT32_MAX) return;
    if (marks[node] == epoch) return;
    marks[node] = epoch;
    arr[(*n)++] = node;
}

// Exact subsequence/NFA matcher for a single input leaf.
// Returns the matched signature id (0-based) if any terminal state is reached;
// returns UINT32_MAX if no match.
static uint32_t cpu_match_leaf_exact_sig(const TrieNode *inputNodes,
                                        uint32_t leafIdx,
                                        const DFANode *malNodes,
                                        size_t malN,
                                        const uint16_t *malPackedSyms,
                                        const uint64_t *malBitmapStack,
                                        uint32_t *frontierA,
                                        uint32_t *frontierB,
                                        uint32_t *marks,
                                        uint32_t *epoch) {
    (void)malN;

    uint32_t fN = 1;
    frontierA[0] = 0u; // root

    uint32_t v = leafIdx;
    while (v != 0u) {
        const TrieNode in = inputNodes[v];
        const uint16_t a = in.parentSym;
        v = in.parentIdx;

        (*epoch)++;
        uint32_t e = *epoch;
        uint32_t nfN = 0;

        // Root restart.
        frontier_add_unique_epoch(frontierB, &nfN, 0u, marks, e);

        // Skip-case.
        for (uint32_t i = 0; i < fN; i++) {
            frontier_add_unique_epoch(frontierB, &nfN, frontierA[i], marks, e);
        }

        // Advance-case.
        for (uint32_t i = 0; i < fN; i++) {
            const uint32_t u = frontierA[i];
            const uint32_t nxt = dfa_child_cpu(malNodes, malPackedSyms, malBitmapStack, u, a);
            if (nxt != UINT32_MAX) {
                if (malNodes[nxt].flags & FLAG_TERMINAL) return malNodes[nxt].sigId;
                frontier_add_unique_epoch(frontierB, &nfN, nxt, marks, e);
            }
        }

        // swap
        uint32_t *tmp = frontierA;
        frontierA = frontierB;
        frontierB = tmp;
        fN = nfN;
    }
    return UINT32_MAX;
}

// -------------------- Packed symbol stacks for levels 2..7 --------------------
typedef struct {
    uint16_t *data;
    size_t    size;
    size_t    cap;
} U16Stack;

static void u16stack_init(U16Stack *s) {
    s->data = NULL;
    s->size = 0;
    s->cap  = 0;
}

static uint32_t u16stack_alloc_pow2(U16Stack *s, unsigned level, const uint16_t *src, uint16_t count) {
    const size_t need = (size_t)1u << level;

    if (s->size + need > s->cap) {
        size_t newCap = s->cap ? s->cap : 1024;
        while (newCap < s->size + need) newCap *= 2;

        uint16_t *p = (uint16_t *)realloc(s->data, newCap * sizeof(uint16_t));
        if (!p) { perror("realloc"); exit(1); }
        s->data = p;
        s->cap  = newCap;
    }

    const uint32_t idx = (uint32_t)s->size;
    for (size_t i = 0; i < need; i++) {
        s->data[s->size + i] = (i < count) ? src[i] : (uint16_t)0xFFFFu;
    }
    s->size += need;
    return idx;
}

// -------------------- Bitmap stack for level 0 (4096 bits) --------------------
typedef struct {
    uint64_t *data;
    size_t    size;
    size_t    cap;
} BitmapStack;

static void bmpstack_init(BitmapStack *b) {
    b->data = NULL;
    b->size = 0;
    b->cap  = 0;
}

static uint32_t bmpstack_alloc(BitmapStack *b) {
    if (b->size + 1 > b->cap) {
        size_t newCap = b->cap ? b->cap : 128;
        while (newCap < b->size + 1) newCap *= 2;

        uint64_t *p = (uint64_t *)realloc(b->data, newCap * 64ull * sizeof(uint64_t));
        if (!p) { perror("realloc"); exit(1); }
        b->data = p;
        b->cap  = newCap;
    }

    const uint32_t idx = (uint32_t)b->size;
    memset(&b->data[(size_t)idx * 64ull], 0, 64ull * sizeof(uint64_t));
    b->size++;
    return idx;
}

static inline void bmp_set(uint64_t *bmp64, uint16_t sym) {
    const uint32_t w = (uint32_t)(sym >> 6);
    const uint32_t b = (uint32_t)(sym & 63);
    bmp64[w] |= (1ull << b);
}

// -------------------- Sequence storage (CSR-like) --------------------
typedef struct { uint32_t off; uint16_t len; } SeqRef;

typedef struct {
    uint16_t *pool;
    size_t    poolSz, poolCap;
    SeqRef   *seqs;
    size_t    nSeq, seqCap;
    uint32_t  maxLen;
} SeqDB;

static void seqdb_init(SeqDB *db) {
    db->pool    = NULL; db->poolSz = 0; db->poolCap = 0;
    db->seqs    = NULL; db->nSeq   = 0; db->seqCap  = 0;
    db->maxLen  = 0;
}

static void seqdb_push_seq(SeqDB *db, const uint16_t *tmp, uint16_t len) {
    if (len == 0) return;

    if (db->nSeq + 1 > db->seqCap) {
        size_t nc = db->seqCap ? db->seqCap * 2 : 1024;
        SeqRef *p = (SeqRef *)realloc(db->seqs, nc * sizeof(SeqRef));
        if (!p) { perror("realloc"); exit(1); }
        db->seqs   = p;
        db->seqCap = nc;
    }

    if (db->poolSz + len > db->poolCap) {
        size_t nc = db->poolCap ? db->poolCap * 2 : 4096;
        while (nc < db->poolSz + len) nc *= 2;

        uint16_t *p = (uint16_t *)realloc(db->pool, nc * sizeof(uint16_t));
        if (!p) { perror("realloc"); exit(1); }
        db->pool    = p;
        db->poolCap = nc;
    }

    const uint32_t off = (uint32_t)db->poolSz;
    memcpy(&db->pool[db->poolSz], tmp, (size_t)len * sizeof(uint16_t));
    db->poolSz += len;

    db->seqs[db->nSeq].off = off;
    db->seqs[db->nSeq].len = len;
    db->nSeq++;

    if (len > db->maxLen) db->maxLen = len;
}

static inline const uint16_t *seq_ptr(const SeqDB *db, size_t i) {
    return &db->pool[db->seqs[i].off];
}

// Parses an unsigned decimal integer at p.
// Returns pointer to first char after the number.
// Returns NULL if there is no digit at p.
// Returns (const char*)-1 if value exceeds 4095.
static inline const char *parse_u12_0_4095(const char *p, uint16_t *out) {
    unsigned c = (unsigned)(unsigned char)*p;
    if ((unsigned)(c - '0') > 9u) return NULL;

    uint32_t v = 0;
    do {
        v = v * 10u + (uint32_t)(c - '0');
        if (v > 4095u) return (const char *)-1;
        p++;
        c = (unsigned)(unsigned char)*p;
    } while ((unsigned)(c - '0') <= 9u);

    *out = (uint16_t)v;
    return p;
}

// ---- Loader (dynamic tmp growth; supports very long sequences) ----
static void load_sequences_from_file(SeqDB *db, const char *path, int reverse_each_line) {
    FILE *f = fopen(path, "rb");
    if (!f) { perror("fopen"); exit(1); }

    char  *line = NULL;
    size_t cap  = 0;

    size_t    tmpCap = 1024;
    uint16_t *tmp    = (uint16_t *)malloc(tmpCap * sizeof(uint16_t));
    if (!tmp) { perror("malloc"); exit(1); }

    ssize_t n;
    while ((n = getline(&line, &cap, f)) > 0) {
        (void)n;

        uint16_t    len = 0;
        const char *p   = line;

        while (*p) {
            // Skip non-digits quickly (avoids locale isdigit)
            while (*p && (unsigned)((unsigned char)*p - '0') > 9u) p++;
            if (!*p) break;

            uint16_t     v16;
            const char  *end = parse_u12_0_4095(p, &v16);
            if (end == (const char *)-1) {
                fprintf(stderr, "Symbol out of range [0..4095]\n");
                exit(1);
            }
            if (!end) {
                p++;
                continue;
            }

            if (unlikely((size_t)len >= tmpCap)) {
                size_t    newCap = tmpCap * 2;
                uint16_t *np     = (uint16_t *)realloc(tmp, newCap * sizeof(uint16_t));
                if (!np) { perror("realloc"); exit(1); }
                tmp    = np;
                tmpCap = newCap;
            }

            tmp[len++] = v16;
            p = end;
        }

        if (reverse_each_line && len > 1) {
            for (uint16_t i = 0, j = (uint16_t)(len - 1); i < j; i++, j--) {
                uint16_t t = tmp[i];
                tmp[i] = tmp[j];
                tmp[j] = t;
            }
        }

        seqdb_push_seq(db, tmp, len);
    }

    free(tmp);
    free(line);
    fclose(f);
}

// -------------------- Sort --------------------
static const SeqDB *g_db = NULL;

static int cmp_seq_idx(const void *a, const void *b) {
    const size_t ia = *(const size_t *)a;
    const size_t ib = *(const size_t *)b;

    const SeqRef *ra = &g_db->seqs[ia];
    const SeqRef *rb = &g_db->seqs[ib];

    const uint16_t *A = &g_db->pool[ra->off];
    const uint16_t *B = &g_db->pool[rb->off];

    const uint16_t la = ra->len, lb = rb->len;
    const uint16_t m  = (la < lb) ? la : lb;

    for (uint16_t i = 0; i < m; i++) {
        if (A[i] < B[i]) return -1;
        if (A[i] > B[i]) return  1;
    }
    return (la < lb) ? -1 : (la > lb);
}

// -------------------- Node stacks + build --------------------
typedef struct { TrieNode *nodes; size_t sz, cap; } TrieNodeStack;
typedef struct { DFANode  *nodes; size_t sz, cap; } DFANodeStack;

static void trienodestack_init(TrieNodeStack *ns) { ns->nodes = NULL; ns->sz = 0; ns->cap = 0; }
static void dfanodestack_init(DFANodeStack *ns)   { ns->nodes = NULL; ns->sz = 0; ns->cap = 0; }

static uint32_t trienodestack_reserve(TrieNodeStack *ns, size_t count) {
    if (ns->sz + count > ns->cap) {
        size_t nc = ns->cap ? ns->cap : 1024;
        while (nc < ns->sz + count) nc *= 2;

        TrieNode *p = (TrieNode *)realloc(ns->nodes, nc * sizeof(TrieNode));
        if (!p) { perror("realloc"); exit(1); }
        ns->nodes = p;
        ns->cap   = nc;
    }

    const uint32_t base = (uint32_t)ns->sz;
    memset(&ns->nodes[ns->sz], 0, count * sizeof(TrieNode));
    ns->sz += count;
    return base;
}

static uint32_t dfanodestack_reserve(DFANodeStack *ns, size_t count) {
    if (ns->sz + count > ns->cap) {
        size_t nc = ns->cap ? ns->cap : 1024;
        while (nc < ns->sz + count) nc *= 2;

        DFANode *p = (DFANode *)realloc(ns->nodes, nc * sizeof(DFANode));
        if (!p) { perror("realloc"); exit(1); }
        ns->nodes = p;
        ns->cap   = nc;
    }

    const uint32_t base = (uint32_t)ns->sz;
    memset(&ns->nodes[ns->sz], 0, count * sizeof(DFANode));
    ns->sz += count;
    return base;
}

typedef struct { uint32_t nodeIdx, depth, lo, hi; } Frame;

static inline uint16_t symbol_at_sorted(const SeqDB *db, const size_t *order, uint32_t ordPos, uint32_t depth) {
    const size_t   si  = order[ordPos];
    const uint16_t len = db->seqs[si].len;
    if (depth >= len) return 0xFFFFu;
    return seq_ptr(db, si)[depth];
}

static inline unsigned choose_level(uint16_t childCount) {
    if (childCount > 128) return 0;
    if (childCount <= 2)  return 1;

    unsigned L = 2;
    while (L < 7 && ((1u << L) < childCount)) L++;
    return L;
}

static void finalize_trienode(TrieNode *n,
                              const uint16_t *childSyms, uint16_t childCount,
                              U16Stack *packedSyms, BitmapStack *bmpStack) {
    n->childCount = childCount;

    if (childCount == 0) {
        n->flags |= FLAG_LEAF;
        n->bitmapOffset = 0;
        return;
    }

    if (childCount == 1) {
        n->bitmapOffset = (uint32_t)childSyms[0];
        n->flags = (n->flags & ~LEVEL_MASK) | 1u;
        return;
    }

    const unsigned level = choose_level(childCount);
    n->flags = (n->flags & ~LEVEL_MASK) | (uint8_t)(level & LEVEL_MASK);

    if (level == 0) {
        const uint32_t bidx = bmpstack_alloc(bmpStack);
        n->bitmapOffset = bidx;

        uint64_t *bmp64 = &bmpStack->data[(size_t)bidx * 64ull];
        for (uint16_t i = 0; i < childCount; i++) bmp_set(bmp64, childSyms[i]);
        return;
    }

    if (level == 1) {
        const uint32_t lo = (uint32_t)childSyms[0];
        const uint32_t hi = (uint32_t)childSyms[1];
        n->bitmapOffset = (hi << 16) | lo;
        return;
    }

    n->bitmapOffset = u16stack_alloc_pow2(packedSyms, level, childSyms, childCount);
}

static void finalize_dfanode(DFANode *n,
                            const uint16_t *childSyms, uint16_t childCount,
                            U16Stack *packedSyms, BitmapStack *bmpStack) {
    n->childCount = childCount;

    if (childCount == 0) {
        n->flags |= FLAG_LEAF;
        n->bitmapOffset = 0;
        return;
    }

    if (childCount == 1) {
        n->bitmapOffset = (uint32_t)childSyms[0];
        n->flags = (n->flags & ~LEVEL_MASK) | 1u;
        return;
    }

    const unsigned level = choose_level(childCount);
    n->flags = (n->flags & ~LEVEL_MASK) | (uint8_t)(level & LEVEL_MASK);

    if (level == 0) {
        const uint32_t bidx = bmpstack_alloc(bmpStack);
        n->bitmapOffset = bidx;

        uint64_t *bmp64 = &bmpStack->data[(size_t)bidx * 64ull];
        for (uint16_t i = 0; i < childCount; i++) bmp_set(bmp64, childSyms[i]);
        return;
    }

    if (level == 1) {
        const uint32_t lo = (uint32_t)childSyms[0];
        const uint32_t hi = (uint32_t)childSyms[1];
        n->bitmapOffset = (hi << 16) | lo;
        return;
    }

    n->bitmapOffset = u16stack_alloc_pow2(packedSyms, level, childSyms, childCount);
}

static inline uint64_t now_ns(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) { perror("clock_gettime"); exit(1); }
    return (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
}

typedef struct {
    SeqDB          db;
    size_t        *order;
    TrieNodeStack  ns;
    U16Stack       packedSyms;
    BitmapStack    bmpStack;
} InputTree;

typedef struct {
    SeqDB          db;
    size_t        *order;
    DFANodeStack   ns;
    U16Stack       packedSyms;
    BitmapStack    bmpStack;
} MalTree;

static void inputtree_init(InputTree *t) {
    seqdb_init(&t->db);
    t->order = NULL;
    trienodestack_init(&t->ns);
    u16stack_init(&t->packedSyms);
    bmpstack_init(&t->bmpStack);
}

static void maltree_init(MalTree *t) {
    seqdb_init(&t->db);
    t->order = NULL;
    dfanodestack_init(&t->ns);
    u16stack_init(&t->packedSyms);
    bmpstack_init(&t->bmpStack);
}

static void inputtree_free(InputTree *t) {
    free(t->bmpStack.data);
    free(t->packedSyms.data);
    free(t->ns.nodes);
    free(t->order);
    free(t->db.pool);
    free(t->db.seqs);
}

static void maltree_free(MalTree *t) {
    free(t->bmpStack.data);
    free(t->packedSyms.data);
    free(t->ns.nodes);
    free(t->order);
    free(t->db.pool);
    free(t->db.seqs);
}

static void build_input_trie(const SeqDB *db, const size_t *order, TrieNodeStack *ns,
                             U16Stack *packedSyms, BitmapStack *bmpStack) {
    trienodestack_reserve(ns, 1);
    ns->nodes[0].parentIdx = UINT32_MAX;

    Frame *st = (Frame *)malloc(db->nSeq * sizeof(Frame));
    if (!st) { perror("malloc"); exit(1); }

    uint32_t sp = 0;
    st[sp++] = (Frame){ .nodeIdx = 0, .depth = 0, .lo = 0, .hi = (uint32_t)db->nSeq };

    uint16_t *childSyms = (uint16_t *)malloc(4096 * sizeof(uint16_t));
    if (!childSyms) { perror("malloc"); exit(1); }

    while (sp) {
        const Frame fr = st[--sp];
        TrieNode *n = &ns->nodes[fr.nodeIdx];

        // Mark terminal if any sequence ends at this prefix.
        for (uint32_t t = fr.lo; t < fr.hi; t++) {
            if (symbol_at_sorted(db, order, t, fr.depth) == 0xFFFFu) {
                n->flags |= FLAG_TERMINAL;
                break;
            }
        }

        uint32_t i  = fr.lo;
        uint16_t cc = 0;

        while (i < fr.hi) {
            const uint16_t sym = symbol_at_sorted(db, order, i, fr.depth);
            if (sym == 0xFFFFu) { i++; continue; }

            childSyms[cc++] = sym;

            uint32_t j = i + 1;
            while (j < fr.hi && symbol_at_sorted(db, order, j, fr.depth) == sym) j++;
            i = j;
        }

        if (cc == 0) {
            finalize_trienode(n, NULL, 0, packedSyms, bmpStack);
            continue;
        }

        const uint32_t childBase = trienodestack_reserve(ns, cc);
        n = &ns->nodes[fr.nodeIdx]; // re-acquire after reserve
        n->childOffset = childBase;

        for (uint16_t k = 0; k < cc; k++) {
            TrieNode *ch = &ns->nodes[childBase + k];
            ch->parentIdx = fr.nodeIdx;
            ch->parentSym = childSyms[k];
        }

        finalize_trienode(n, childSyms, cc, packedSyms, bmpStack);

        for (int k = (int)cc - 1; k >= 0; k--) {
            const uint16_t sym = childSyms[k];

            uint32_t lo2 = fr.lo;
            while (lo2 < fr.hi) {
                if (symbol_at_sorted(db, order, lo2, fr.depth) == sym) break;
                lo2++;
            }
            uint32_t hi2 = lo2;
            while (hi2 < fr.hi && symbol_at_sorted(db, order, hi2, fr.depth) == sym) hi2++;

            const uint32_t childNodeIdx = childBase + (uint32_t)k;
            st[sp++] = (Frame){ .nodeIdx = childNodeIdx, .depth = fr.depth + 1, .lo = lo2, .hi = hi2 };
        }
    }

    free(childSyms);
    free(st);
}

static void build_mal_dfa(const SeqDB *db, const size_t *order, DFANodeStack *ns,
                          U16Stack *packedSyms, BitmapStack *bmpStack) {
    dfanodestack_reserve(ns, 1);
    ns->nodes[0].sigId = UINT32_MAX; // root

    Frame *st = (Frame *)malloc(db->nSeq * sizeof(Frame));
    if (!st) { perror("malloc"); exit(1); }

    uint32_t sp = 0;
    st[sp++] = (Frame){ .nodeIdx = 0, .depth = 0, .lo = 0, .hi = (uint32_t)db->nSeq };

    uint16_t *childSyms = (uint16_t *)malloc(4096 * sizeof(uint16_t));
    if (!childSyms) { perror("malloc"); exit(1); }

    while (sp) {
        const Frame fr = st[--sp];
        DFANode *n = &ns->nodes[fr.nodeIdx];

        // Terminal: store a representative signature id (0-based, original line index).
        // If duplicates exist, keep the smallest id for determinism.
        n->sigId = UINT32_MAX;
        uint32_t bestSig = UINT32_MAX;
        for (uint32_t t = fr.lo; t < fr.hi; t++) {
            if (symbol_at_sorted(db, order, t, fr.depth) == 0xFFFFu) {
                const uint32_t sid = (uint32_t)order[t];
                bestSig = (sid < bestSig) ? sid : bestSig;
            }
        }
        if (bestSig != UINT32_MAX) {
            n->flags |= FLAG_TERMINAL;
            n->sigId = bestSig;
        }

        uint32_t i  = fr.lo;
        uint16_t cc = 0;

        while (i < fr.hi) {
            const uint16_t sym = symbol_at_sorted(db, order, i, fr.depth);
            if (sym == 0xFFFFu) { i++; continue; }

            childSyms[cc++] = sym;

            uint32_t j = i + 1;
            while (j < fr.hi && symbol_at_sorted(db, order, j, fr.depth) == sym) j++;
            i = j;
        }

        if (cc == 0) {
            finalize_dfanode(n, NULL, 0, packedSyms, bmpStack);
            continue;
        }

        const uint32_t childBase = dfanodestack_reserve(ns, cc);
        n = &ns->nodes[fr.nodeIdx];
        n->childOffset = childBase;

        finalize_dfanode(n, childSyms, cc, packedSyms, bmpStack);

        for (int k = (int)cc - 1; k >= 0; k--) {
            const uint16_t sym = childSyms[k];

            uint32_t lo2 = fr.lo;
            while (lo2 < fr.hi) {
                if (symbol_at_sorted(db, order, lo2, fr.depth) == sym) break;
                lo2++;
            }
            uint32_t hi2 = lo2;
            while (hi2 < fr.hi && symbol_at_sorted(db, order, hi2, fr.depth) == sym) hi2++;

            const uint32_t childNodeIdx = childBase + (uint32_t)k;
            st[sp++] = (Frame){ .nodeIdx = childNodeIdx, .depth = fr.depth + 1, .lo = lo2, .hi = hi2 };
        }
    }

    free(childSyms);
    free(st);
}

static void inputtree_build(InputTree *t, const char *path) {
    load_sequences_from_file(&t->db, path, 0);
    if (t->db.nSeq == 0) { fprintf(stderr, "No sequences loaded: %s\n", path); exit(1); }

    t->order = (size_t *)malloc(t->db.nSeq * sizeof(size_t));
    if (!t->order) { perror("malloc"); exit(1); }
    for (size_t i = 0; i < t->db.nSeq; i++) t->order[i] = i;

    g_db = &t->db;
    qsort(t->order, t->db.nSeq, sizeof(size_t), cmp_seq_idx);

    build_input_trie(&t->db, t->order, &t->ns, &t->packedSyms, &t->bmpStack);
}

static void maltree_build(MalTree *t, const char *path) {
    load_sequences_from_file(&t->db, path, 1);
    if (t->db.nSeq == 0) { fprintf(stderr, "No sequences loaded: %s\n", path); exit(1); }

    t->order = (size_t *)malloc(t->db.nSeq * sizeof(size_t));
    if (!t->order) { perror("malloc"); exit(1); }
    for (size_t i = 0; i < t->db.nSeq; i++) t->order[i] = i;

    g_db = &t->db;
    qsort(t->order, t->db.nSeq, sizeof(size_t), cmp_seq_idx);

    build_mal_dfa(&t->db, t->order, &t->ns, &t->packedSyms, &t->bmpStack);
}

typedef struct { uint32_t *data; size_t size, cap; } U32Vec;

static void u32vec_init(U32Vec *v) {
    v->data = NULL;
    v->size = 0;
    v->cap  = 0;
}

static void u32vec_push(U32Vec *v, uint32_t x) {
    if (v->size + 1 > v->cap) {
        size_t nc = v->cap ? v->cap * 2 : 1024;
        uint32_t *p = (uint32_t *)realloc(v->data, nc * sizeof(uint32_t));
        if (!p) { perror("realloc"); exit(1); }
        v->data = p;
        v->cap  = nc;
    }
    v->data[v->size++] = x;
}

static void collect_input_leaves(const TrieNodeStack *ns, U32Vec *leaves) {
    for (uint32_t i = 0; i < (uint32_t)ns->sz; i++) {
        if (ns->nodes[i].childCount == 0) u32vec_push(leaves, i);
    }
}

static inline uint64_t inputtree_core_bytes(const InputTree *t) {
    return (uint64_t)(t->ns.sz * sizeof(TrieNode)) +
           (uint64_t)(t->packedSyms.size * sizeof(uint16_t)) +
           (uint64_t)(t->bmpStack.size * 512ull);
}

static inline uint64_t maltree_core_bytes(const MalTree *t) {
    return (uint64_t)(t->ns.sz * sizeof(DFANode)) +
           (uint64_t)(t->packedSyms.size * sizeof(uint16_t)) +
           (uint64_t)(t->bmpStack.size * 512ull);
}

static size_t count_mal_leaves(const MalTree *t) {
    size_t c = 0;
    for (uint32_t i = 0; i < (uint32_t)t->ns.sz; i++) {
        if (t->ns.nodes[i].childCount == 0) c++;
    }
    return c;
}

// -------------------- Main (GPU match) --------------------
int main(int argc, char **argv) {
    if (argc != 3) {
        fprintf(stderr, "Usage: %s <input_exec_sequences.txt> <malicious_sequences.txt>\n", argv[0]);
        return 1;
    }

    const char *inputPath = argv[1];
    const char *malPath   = argv[2];

    @autoreleasepool {
        InputTree inputTree;
        MalTree   malTree;
        inputtree_init(&inputTree);
        maltree_init(&malTree);

        const uint64_t pre0 = now_ns();
        inputtree_build(&inputTree, inputPath);
        maltree_build(&malTree, malPath);
        const uint64_t pre1 = now_ns();

        U32Vec leaves;
        u32vec_init(&leaves);
        collect_input_leaves(&inputTree.ns, &leaves);

        const size_t malLeafCount = count_mal_leaves(&malTree);

        printf("=== Preprocessing (CPU) ===\n");
        printf("InputTree:     nodes=%zu, leaves=%zu, core_mem=%.2f MB\n",
               inputTree.ns.sz, leaves.size, inputtree_core_bytes(&inputTree) / (1024.0 * 1024.0));
        printf("MaliciousTree: nodes=%zu, leaves=%zu, core_mem=%.2f MB\n",
               malTree.ns.sz, malLeafCount, maltree_core_bytes(&malTree) / (1024.0 * 1024.0));
        printf("Total preprocessing time: %.3f ms\n\n", (double)(pre1 - pre0) / 1e6);

        // --- Memory accounting (payload bytes actually used) ---
        const uint64_t in_nodes_b   = (uint64_t)inputTree.ns.sz * sizeof(TrieNode);
        const uint64_t in_packed_b  = (uint64_t)inputTree.packedSyms.size * sizeof(uint16_t);
        const uint64_t in_bmp_b     = (uint64_t)inputTree.bmpStack.size * 64ull * sizeof(uint64_t);
        const uint64_t in_pool_b    = (uint64_t)inputTree.db.poolSz * sizeof(uint16_t);
        const uint64_t in_seqs_b    = (uint64_t)inputTree.db.nSeq   * sizeof(SeqRef);
        const uint64_t in_order_b   = (uint64_t)inputTree.db.nSeq   * sizeof(size_t);
        const uint64_t in_leaves_b  = (uint64_t)leaves.size         * sizeof(uint32_t);

        const uint64_t mal_nodes_b  = (uint64_t)malTree.ns.sz * sizeof(DFANode);
        const uint64_t mal_packed_b = (uint64_t)malTree.packedSyms.size * sizeof(uint16_t);
        const uint64_t mal_bmp_b    = (uint64_t)malTree.bmpStack.size * 64ull * sizeof(uint64_t);
        const uint64_t mal_pool_b   = (uint64_t)malTree.db.poolSz * sizeof(uint16_t);
        const uint64_t mal_seqs_b   = (uint64_t)malTree.db.nSeq   * sizeof(SeqRef);
        const uint64_t mal_order_b  = (uint64_t)malTree.db.nSeq   * sizeof(size_t);

        const uint64_t cpu_total_b =
            in_nodes_b + in_packed_b + in_bmp_b + in_pool_b + in_seqs_b + in_order_b + in_leaves_b +
            mal_nodes_b + mal_packed_b + mal_bmp_b + mal_pool_b + mal_seqs_b + mal_order_b;

        printf("=== Memory (CPU payload bytes used) ===\n");
        printf("InputTree.nodes:         %12llu bytes\n", (unsigned long long)in_nodes_b);
        printf("InputTree.packedSyms:    %12llu bytes\n", (unsigned long long)in_packed_b);
        printf("InputTree.bitmapStack:   %12llu bytes\n", (unsigned long long)in_bmp_b);
        printf("InputTree.seqPool:       %12llu bytes\n", (unsigned long long)in_pool_b);
        printf("InputTree.seqRefs:       %12llu bytes\n", (unsigned long long)in_seqs_b);
        printf("InputTree.order:         %12llu bytes\n", (unsigned long long)in_order_b);
        printf("InputTree.leafIndices:   %12llu bytes\n", (unsigned long long)in_leaves_b);
        printf("MaliciousDFA.nodes:      %12llu bytes\n", (unsigned long long)mal_nodes_b);
        printf("MaliciousDFA.packedSyms: %12llu bytes\n", (unsigned long long)mal_packed_b);
        printf("MaliciousDFA.bitmapStack:%12llu bytes\n", (unsigned long long)mal_bmp_b);
        printf("MaliciousDFA.seqPool:    %12llu bytes\n", (unsigned long long)mal_pool_b);
        printf("MaliciousDFA.seqRefs:    %12llu bytes\n", (unsigned long long)mal_seqs_b);
        printf("MaliciousDFA.order:      %12llu bytes\n", (unsigned long long)mal_order_b);
        printf("CPU TOTAL (payload):     %12llu bytes (%.2f MB)\n\n",
               (unsigned long long)cpu_total_b, cpu_total_b / (1024.0 * 1024.0));

        if (leaves.size == 0) {
            printf("No leaves in InputTree. Nothing to scan.\n");
            inputtree_free(&inputTree);
            maltree_free(&malTree);
            free(leaves.data);
            return 0;
        }

        // --- Metal setup ---
        id<MTLDevice> device = MTLCreateSystemDefaultDevice();
        if (!device) { fprintf(stderr, "No Metal device.\n"); exit(1); }

        NSError  *err     = nil;
        NSString *libPath = @"tracer_cpu_gpu.metallib";
        id<MTLLibrary> lib = [device newLibraryWithFile:libPath error:&err];
        if (!lib) {
            fprintf(stderr, "Failed to load metallib '%s': %s\n",
                    libPath.UTF8String, err.localizedDescription.UTF8String);
            exit(1);
        }

        id<MTLFunction> fn = [lib newFunctionWithName:@"match_from_leaves"];
        if (!fn) { fprintf(stderr, "Kernel function not found.\n"); exit(1); }

        id<MTLComputePipelineState> pso = [device newComputePipelineStateWithFunction:fn error:&err];
        if (!pso) {
            fprintf(stderr, "Failed to create pipeline: %s\n", err.localizedDescription.UTF8String);
            exit(1);
        }

        id<MTLCommandQueue> q = [device newCommandQueue];
        if (!q) { fprintf(stderr, "Failed to create command queue.\n"); exit(1); }

        // --- Upload buffers ---
        id<MTLBuffer> inputNodesBuf =
            [device newBufferWithBytes:inputTree.ns.nodes
                                length:inputTree.ns.sz * sizeof(TrieNode)
                               options:MTLResourceStorageModeShared];

        id<MTLBuffer> leafBuf =
            [device newBufferWithBytes:leaves.data
                                length:leaves.size * sizeof(uint32_t)
                               options:MTLResourceStorageModeShared];

        id<MTLBuffer> malNodesBuf =
            [device newBufferWithBytes:malTree.ns.nodes
                                length:malTree.ns.sz * sizeof(DFANode)
                               options:MTLResourceStorageModeShared];

        id<MTLBuffer> malPackedBuf =
            [device newBufferWithBytes:malTree.packedSyms.data
                                length:malTree.packedSyms.size * sizeof(uint16_t)
                               options:MTLResourceStorageModeShared];

        id<MTLBuffer> malBitmapBuf =
            [device newBufferWithBytes:malTree.bmpStack.data
                                length:malTree.bmpStack.size * 64ull * sizeof(uint64_t)
                               options:MTLResourceStorageModeShared];

        // bestLeaf is atomically minimized on GPU; bestSig stores the signature id
        // for the winning leaf. UINT32_MAX means "no match".
        const uint32_t bestLeafInit = UINT32_MAX;
        const uint32_t bestSigInit  = UINT32_MAX;
        id<MTLBuffer> bestLeafBuf =
            [device newBufferWithBytes:&bestLeafInit
                                length:sizeof(uint32_t)
                               options:MTLResourceStorageModeShared];
        id<MTLBuffer> bestSigBuf =
            [device newBufferWithBytes:&bestSigInit
                                length:sizeof(uint32_t)
                               options:MTLResourceStorageModeShared];

        // Per-leaf overflow flags. The GPU kernel sets overflowFlags[gid]=1
        // if the exact frontier would exceed its fixed capacity.
        id<MTLBuffer> overflowBuf =
            [device newBufferWithLength:leaves.size * sizeof(uint8_t)
                               options:MTLResourceStorageModeShared];
        memset(overflowBuf.contents, 0, overflowBuf.length);

        // Per-leaf maximum frontier width (max |F_t|) reported by the GPU.
        // UINT32_MAX means "not scanned" (e.g., early-out after another gid match).
        // GPU_MAX_FRONTIER+1 means "> capacity".
        id<MTLBuffer> maxFrontierBuf =
            [device newBufferWithLength:leaves.size * sizeof(uint32_t)
                               options:MTLResourceStorageModeShared];
        for (size_t i = 0; i < leaves.size; i++) ((uint32_t *)maxFrontierBuf.contents)[i] = UINT32_MAX;

        // Per-leaf frontier metrics (cheap counters gathered during scanning):
        //   sumFrontier:  Σ_t |F_t|      ("frontier work")
        //   sumAdvance:   Σ_t #{u in F_t : g(u,a_t) != ⟂}  (activation count)
        //   sumNew:       Σ_t (# new unique nonterminal states added by advances)
        //   steps:        number of consumed symbols (path length)
        id<MTLBuffer> sumFrontierBuf =
            [device newBufferWithLength:leaves.size * sizeof(uint64_t)
                               options:MTLResourceStorageModeShared];
        id<MTLBuffer> sumAdvanceBuf =
            [device newBufferWithLength:leaves.size * sizeof(uint64_t)
                               options:MTLResourceStorageModeShared];
        id<MTLBuffer> sumNewBuf =
            [device newBufferWithLength:leaves.size * sizeof(uint64_t)
                               options:MTLResourceStorageModeShared];
        id<MTLBuffer> stepsBuf =
            [device newBufferWithLength:leaves.size * sizeof(uint32_t)
                               options:MTLResourceStorageModeShared];
        memset(sumFrontierBuf.contents, 0, sumFrontierBuf.length);
        memset(sumAdvanceBuf.contents,  0, sumAdvanceBuf.length);
        memset(sumNewBuf.contents,      0, sumNewBuf.length);
        memset(stepsBuf.contents,       0, stepsBuf.length);

        const uint32_t leafCount32 = (uint32_t)leaves.size;
        id<MTLBuffer> leafCountBuf =
            [device newBufferWithBytes:&leafCount32
                                length:sizeof(uint32_t)
                               options:MTLResourceStorageModeShared];

        // GPU buffer payload bytes (additional copies when using newBufferWithBytes)
        const uint64_t gpu_input_nodes_b = (uint64_t)inputNodesBuf.length;
        const uint64_t gpu_leaf_idx_b    = (uint64_t)leafBuf.length;
        const uint64_t gpu_mal_nodes_b   = (uint64_t)malNodesBuf.length;
        const uint64_t gpu_mal_packed_b  = (uint64_t)malPackedBuf.length;
        const uint64_t gpu_mal_bmp_b     = (uint64_t)malBitmapBuf.length;
        const uint64_t gpu_best_leaf_b  = (uint64_t)bestLeafBuf.length;
        const uint64_t gpu_best_sig_b   = (uint64_t)bestSigBuf.length;
        const uint64_t gpu_leafcnt_b     = (uint64_t)leafCountBuf.length;
        const uint64_t gpu_overflow_b    = (uint64_t)overflowBuf.length;
        const uint64_t gpu_maxfrontier_b = (uint64_t)maxFrontierBuf.length;
        const uint64_t gpu_sumfrontier_b = (uint64_t)sumFrontierBuf.length;
        const uint64_t gpu_sumadvance_b  = (uint64_t)sumAdvanceBuf.length;
        const uint64_t gpu_sumnew_b      = (uint64_t)sumNewBuf.length;
        const uint64_t gpu_steps_b       = (uint64_t)stepsBuf.length;

        const uint64_t gpu_total_b = gpu_input_nodes_b + gpu_leaf_idx_b + gpu_mal_nodes_b +
                                     gpu_mal_packed_b + gpu_mal_bmp_b + gpu_best_leaf_b +
                                     gpu_best_sig_b + gpu_leafcnt_b + gpu_overflow_b + gpu_maxfrontier_b +
                                     gpu_sumfrontier_b + gpu_sumadvance_b + gpu_sumnew_b + gpu_steps_b;

        printf("=== Memory (GPU buffer payload bytes) ===\n");
        printf("inputNodesBuf:    %12llu bytes\n", (unsigned long long)gpu_input_nodes_b);
        printf("leafIndicesBuf:   %12llu bytes\n", (unsigned long long)gpu_leaf_idx_b);
        printf("malNodesBuf:      %12llu bytes\n", (unsigned long long)gpu_mal_nodes_b);
        printf("malPackedBuf:     %12llu bytes\n", (unsigned long long)gpu_mal_packed_b);
        printf("malBitmapBuf:     %12llu bytes\n", (unsigned long long)gpu_mal_bmp_b);
        printf("bestLeafBuf:      %12llu bytes\n", (unsigned long long)gpu_best_leaf_b);
        printf("bestSigBuf:       %12llu bytes\n", (unsigned long long)gpu_best_sig_b);
        printf("leafCountBuf:     %12llu bytes\n", (unsigned long long)gpu_leafcnt_b);
        printf("overflowFlagsBuf: %12llu bytes\n", (unsigned long long)gpu_overflow_b);
        printf("maxFrontierBuf:   %12llu bytes\n", (unsigned long long)gpu_maxfrontier_b);
        printf("sumFrontierBuf:   %12llu bytes\n", (unsigned long long)gpu_sumfrontier_b);
        printf("sumAdvanceBuf:    %12llu bytes\n", (unsigned long long)gpu_sumadvance_b);
        printf("sumNewBuf:        %12llu bytes\n", (unsigned long long)gpu_sumnew_b);
        printf("stepsBuf:         %12llu bytes\n", (unsigned long long)gpu_steps_b);
        printf("GPU TOTAL (payload): %9llu bytes (%.2f MB)\n\n",
               (unsigned long long)gpu_total_b, gpu_total_b / (1024.0 * 1024.0));

        // --- Dispatch ---
        const uint64_t s0 = now_ns();

        id<MTLCommandBuffer> cb = [q commandBuffer];
        id<MTLComputeCommandEncoder> enc = [cb computeCommandEncoder];
        [enc setComputePipelineState:pso];

        [enc setBuffer:inputNodesBuf offset:0 atIndex:0];
        [enc setBuffer:leafBuf       offset:0 atIndex:1];
        [enc setBuffer:malNodesBuf   offset:0 atIndex:2];
        [enc setBuffer:malPackedBuf  offset:0 atIndex:3];
        [enc setBuffer:malBitmapBuf  offset:0 atIndex:4];
        [enc setBuffer:bestLeafBuf   offset:0 atIndex:5];
        [enc setBuffer:bestSigBuf    offset:0 atIndex:6];
        [enc setBuffer:leafCountBuf  offset:0 atIndex:7];
        [enc setBuffer:overflowBuf   offset:0 atIndex:8];
        [enc setBuffer:maxFrontierBuf offset:0 atIndex:9];
        [enc setBuffer:sumFrontierBuf offset:0 atIndex:10];
        [enc setBuffer:sumAdvanceBuf  offset:0 atIndex:11];
        [enc setBuffer:sumNewBuf      offset:0 atIndex:12];
        [enc setBuffer:stepsBuf       offset:0 atIndex:13];

        const NSUInteger tg = 256;
        const MTLSize threadsPerThreadgroup = MTLSizeMake(tg, 1, 1);

        const uint32_t grid = ((leafCount32 + (uint32_t)tg - 1u) / (uint32_t)tg) * (uint32_t)tg;
        const MTLSize threadsPerGrid = MTLSizeMake(grid, 1, 1);

        [enc dispatchThreads:threadsPerGrid threadsPerThreadgroup:threadsPerThreadgroup];
        [enc endEncoding];

        [cb commit];
        [cb waitUntilCompleted];

        const uint64_t s1 = now_ns();

        uint32_t bestGid = *(uint32_t *)bestLeafBuf.contents;
        uint32_t bestSig = *(uint32_t *)bestSigBuf.contents;
        printf("=== GPU Search ===\n");
        printf("GPU threads launched: %u (1 per leaf, rounded)\n", (uint32_t)threadsPerGrid.width);
        printf("Match found: %s\n", (bestGid != UINT32_MAX) ? "YES" : "NO");
        if (bestGid != UINT32_MAX && bestGid < leaves.size) {
            printf("First match (by leaf order): leafGid=%u leafNode=%u sigId=%u\n",
                   bestGid, leaves.data[bestGid], bestSig);
        }
        printf("Total GPU search time (submit+wait): %.3f ms\n", (double)(s1 - s0) / 1e6);


        // --- Frontier width distribution (GPU) ---
        {
            const uint32_t *mx = (const uint32_t *)maxFrontierBuf.contents;

            size_t scanned = 0;
            size_t overflowed = 0;

            // Collect non-overflow widths for percentiles.
            uint32_t *vals = (uint32_t *)malloc(leaves.size * sizeof(uint32_t));
            if (!vals) { fprintf(stderr, "alloc failed (frontier stats)\n"); exit(1); }
            size_t nvals = 0;

            // Buckets: <=16, <=32, <=64, <=128, <=256, >256
            size_t b16=0, b32=0, b64=0, b128=0, b256=0, bgt=0;

            double sum = 0.0;

            for (size_t i = 0; i < leaves.size; i++) {
                uint32_t v = mx[i];
                if (v == UINT32_MAX) continue; // not scanned (early-out)
                scanned++;
                if (v > GPU_MAX_FRONTIER) {
                    overflowed++;
                    bgt++;
                    continue;
                }
                // non-overflow
                vals[nvals++] = v;
                sum += (double)v;

                if (v <= 16u) b16++;
                else if (v <= 32u) b32++;
                else if (v <= 64u) b64++;
                else if (v <= 128u) b128++;
                else b256++; // v <= 256
            }

            printf("\n=== Frontier width distribution (GPU) ===\n");
            printf("Leaves: total=%zu  scanned=%zu  not_scanned(early-out)=%zu\n",
                   leaves.size, scanned, (leaves.size - scanned));
            printf("Overflowed (|F_t| > %u): %zu (%.2f%% of scanned)\n",
                   (unsigned)GPU_MAX_FRONTIER,
                   overflowed,
                   (scanned ? (100.0 * (double)overflowed / (double)scanned) : 0.0));

            if (nvals == 0) {
                printf("No non-overflow leaves to summarize.\n");
            } else {
                qsort(vals, nvals, sizeof(uint32_t), cmp_u32_qsort);

                const uint32_t p50 = percentile_nearest_u32(vals, nvals, 0.50);
                const uint32_t p95 = percentile_nearest_u32(vals, nvals, 0.95);
                const uint32_t p99 = percentile_nearest_u32(vals, nvals, 0.99);
                const uint32_t vmax = vals[nvals - 1];
                const double mean = sum / (double)nvals;

                printf("Max frontier width (excluding overflows):\n");
                printf("  p50=%u  p95=%u  p99=%u  max=%u  mean=%.2f  (n=%zu)\n",
                       p50, p95, p99, vmax, mean, nvals);

                printf("Bucket counts (excluding overflows):\n");
                printf("  [1..16]=%zu  [17..32]=%zu  [33..64]=%zu  [65..128]=%zu  [129..256]=%zu\n",
                       b16, b32, b64, b128, b256);
                printf("  (>256)= %zu  (from overflowed leaves)\n", bgt);
            }

            free(vals);
        }

        // --- Frontier dynamics metrics (GPU) ---
        // These metrics are cheap to collect (a few counters per step) and are
        // meaningful even when there are no frontier overflows.
        {
            const uint32_t *mx    = (const uint32_t *)maxFrontierBuf.contents;
            const uint64_t *sumF  = (const uint64_t *)sumFrontierBuf.contents;
            const uint64_t *sumA  = (const uint64_t *)sumAdvanceBuf.contents;
            const uint64_t *sumN  = (const uint64_t *)sumNewBuf.contents;
            const uint32_t *steps = (const uint32_t *)stepsBuf.contents;

            size_t usable = 0;
            uint64_t totSteps = 0, totF = 0, totA = 0, totN = 0;

            // Per-leaf derived metrics stored as scaled uint32 for fast percentiles.
            //  - avgF_x100:      mean |F| = (Σ|F| / steps) * 100
            //  - actPct_x100:    activation% = (Σadv / Σ|F|) * 10000  -> (% * 100)
            //  - newPerStep_x100: new states per step = (Σnew / steps) * 100
            uint32_t *avgF_x100 = (uint32_t *)malloc(leaves.size * sizeof(uint32_t));
            uint32_t *actPct_x100 = (uint32_t *)malloc(leaves.size * sizeof(uint32_t));
            uint32_t *newPerStep_x100 = (uint32_t *)malloc(leaves.size * sizeof(uint32_t));
            if (!avgF_x100 || !actPct_x100 || !newPerStep_x100) {
                fprintf(stderr, "alloc failed (frontier dynamics stats)\n");
                exit(1);
            }

            double sumAvgF = 0.0;
            double sumActPct = 0.0;
            double sumNewPerStep = 0.0;
            uint32_t maxAvgF_x100 = 0, maxActPct_x100 = 0, maxNewPerStep_x100 = 0;

            for (size_t i = 0; i < leaves.size; i++) {
                if (mx[i] == UINT32_MAX) continue;          // not scanned (early-out)
                if (mx[i] > GPU_MAX_FRONTIER) continue;     // overflowed (exclude from exact metrics)
                if (steps[i] == 0) continue;
                if (sumF[i] == 0) continue;

                const double avgF = (double)sumF[i] / (double)steps[i];
                const double act  = (double)sumA[i] / (double)sumF[i];      // 0..1
                const double newPS = (double)sumN[i] / (double)steps[i];    // new states per step

                const uint32_t af = (uint32_t)llround(avgF * 100.0);
                const uint32_t ap = (uint32_t)llround(act * 10000.0);        // (% * 100)
                const uint32_t np = (uint32_t)llround(newPS * 100.0);

                avgF_x100[usable] = af;
                actPct_x100[usable] = ap;
                newPerStep_x100[usable] = np;

                sumAvgF += avgF;
                sumActPct += act * 100.0;
                sumNewPerStep += newPS;

                if (af > maxAvgF_x100) maxAvgF_x100 = af;
                if (ap > maxActPct_x100) maxActPct_x100 = ap;
                if (np > maxNewPerStep_x100) maxNewPerStep_x100 = np;

                usable++;
                totSteps += (uint64_t)steps[i];
                totF     += sumF[i];
                totA     += sumA[i];
                totN     += sumN[i];
            }

            printf("\n=== Frontier dynamics metrics (GPU) ===\n");
            printf("Usable leaves (scanned, non-overflow): %zu\n", usable);
            if (usable == 0 || totSteps == 0 || totF == 0) {
                printf("No usable leaves to summarize.\n");
            } else {
                const double w_avgF = (double)totF / (double)totSteps;
                const double w_act  = (double)totA / (double)totF;          // 0..1
                const double w_newPS = (double)totN / (double)totSteps;
                const double w_newPF = (double)totN / (double)totF;

                printf("Weighted (global) averages:\n");
                printf("  avg |F| = %.3f\n", w_avgF);
                printf("  activation = %.2f%%  (successful transitions / frontier work)\n", w_act * 100.0);
                printf("  new states / step = %.3f\n", w_newPS);
                printf("  new states / |F| = %.5f\n", w_newPF);

                // Percentiles across leaves (unweighted)
                qsort(avgF_x100, usable, sizeof(uint32_t), cmp_u32_qsort);
                qsort(actPct_x100, usable, sizeof(uint32_t), cmp_u32_qsort);
                qsort(newPerStep_x100, usable, sizeof(uint32_t), cmp_u32_qsort);

                const uint32_t af50 = percentile_nearest_u32(avgF_x100, usable, 0.50);
                const uint32_t af95 = percentile_nearest_u32(avgF_x100, usable, 0.95);
                const uint32_t af99 = percentile_nearest_u32(avgF_x100, usable, 0.99);
                const double   afMean = sumAvgF / (double)usable;

                const uint32_t ap50 = percentile_nearest_u32(actPct_x100, usable, 0.50);
                const uint32_t ap95 = percentile_nearest_u32(actPct_x100, usable, 0.95);
                const uint32_t ap99 = percentile_nearest_u32(actPct_x100, usable, 0.99);
                const double   apMean = sumActPct / (double)usable;

                const uint32_t np50 = percentile_nearest_u32(newPerStep_x100, usable, 0.50);
                const uint32_t np95 = percentile_nearest_u32(newPerStep_x100, usable, 0.95);
                const uint32_t np99 = percentile_nearest_u32(newPerStep_x100, usable, 0.99);
                const double   npMean = sumNewPerStep / (double)usable;

                printf("Per-leaf distributions (p50/p95/p99/max/mean):\n");
                printf("  mean |F| = %.2f / %.2f / %.2f / %.2f / %.2f\n",
                       af50 / 100.0, af95 / 100.0, af99 / 100.0, maxAvgF_x100 / 100.0, afMean);
                printf("  activation%% = %.2f / %.2f / %.2f / %.2f / %.2f\n",
                       ap50 / 100.0, ap95 / 100.0, ap99 / 100.0, maxActPct_x100 / 100.0, apMean);
                printf("  new states/step = %.2f / %.2f / %.2f / %.2f / %.2f\n",
                       np50 / 100.0, np95 / 100.0, np99 / 100.0, maxNewPerStep_x100 / 100.0, npMean);
            }

            free(avgF_x100);
            free(actPct_x100);
            free(newPerStep_x100);
        }

        // If the GPU frontier overflowed for any leaf, verify those leaves on CPU
        // using the exact (no-pruning) frontier algorithm.
        // IMPORTANT: Even if the GPU found a match, we must still verify overflowed
        // leaves with smaller gid, since those could contain an earlier match.
        {
            const uint8_t *ov = (const uint8_t *)overflowBuf.contents;
            size_t ovCountAll = 0;
            for (size_t i = 0; i < leaves.size; i++) ovCountAll += (ov[i] != 0);

            const size_t limit = (bestGid == UINT32_MAX) ? leaves.size : (size_t)bestGid;
            size_t ovCountChecked = 0;
            for (size_t i = 0; i < limit; i++) ovCountChecked += (ov[i] != 0);

            if (ovCountChecked != 0) {
                const uint64_t c0 = now_ns();

                const size_t malN = malTree.ns.sz;
                uint32_t *marks = (uint32_t *)calloc(malN, sizeof(uint32_t));
                uint32_t *frontA = (uint32_t *)malloc(malN * sizeof(uint32_t));
                uint32_t *frontB = (uint32_t *)malloc(malN * sizeof(uint32_t));
                if (!marks || !frontA || !frontB) { fprintf(stderr, "CPU verify alloc failed\n"); exit(1); }
                uint32_t epoch = 0;

                uint32_t cpuBestGid = UINT32_MAX;
                uint32_t cpuBestSig = UINT32_MAX;
                for (size_t i = 0; i < limit; i++) {
                    if (!ov[i]) continue;
                    const uint32_t sig = cpu_match_leaf_exact_sig(inputTree.ns.nodes,
                                                                  leaves.data[i],
                                                                  malTree.ns.nodes,
                                                                  malN,
                                                                  malTree.packedSyms.data,
                                                                  malTree.bmpStack.data,
                                                                  frontA, frontB, marks, &epoch);
                    if (sig != UINT32_MAX) {
                        cpuBestGid = (uint32_t)i;
                        cpuBestSig = sig;
                        break; // earliest leaf by increasing gid
                    }
                }

                free(frontB);
                free(frontA);
                free(marks);

                const uint64_t c1 = now_ns();

                printf("CPU verification triggered for %zu/%zu leaves (GPU frontier overflow).\n",
                       ovCountChecked, leaves.size);
                if (cpuBestGid != UINT32_MAX) {
                    printf("CPU verification found earlier match: leafGid=%u leafNode=%u sigId=%u\n",
                           cpuBestGid, leaves.data[cpuBestGid], cpuBestSig);
                } else {
                    printf("CPU verification result: no earlier match in overflowed leaves < limit=%zu\n", limit);
                }
                printf("CPU verification time: %.3f ms\n", (double)(c1 - c0) / 1e6);

                // Merge results: CPU may beat GPU if it finds a match at smaller gid.
                if (cpuBestGid != UINT32_MAX) {
                    bestGid = cpuBestGid;
                    bestSig = cpuBestSig;
                    *(uint32_t *)bestLeafBuf.contents = bestGid;
                    *(uint32_t *)bestSigBuf.contents  = bestSig;
                }
            }
        }

        // Final summary (after possible CPU refinement).
        printf("=== Final Result ===\n");
        if (bestGid != UINT32_MAX && bestGid < leaves.size) {
            printf("First match: leafGid=%u leafNode=%u sigId=%u\n",
                   bestGid, leaves.data[bestGid], bestSig);
        } else {
            printf("No match found.\n");
        }

        // Cleanup
        inputtree_free(&inputTree);
        maltree_free(&malTree);
        free(leaves.data);
    }

    return 0;
}
