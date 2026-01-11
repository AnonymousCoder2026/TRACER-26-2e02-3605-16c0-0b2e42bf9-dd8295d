// remove.c
//
// Reads API sequences (one per line) from an input file (tokens separated by spaces, commas,
// tabs, or dots). Removes any sequence that has a STRICTLY SHORTER sequence as a subsequence,
// keeping only the shorter one(s). (I.e., discards supersequences.)
// Output is written as space-separated integers, one sequence per line.
//
// This avoids O(N^2) pairwise checks by maintaining an incremental trie of kept sequences
// and running an exact subsequence frontier simulation (NFA-style) to test whether any kept
// shorter signature is a subsequence of the current signature.
//
// Build:
//   gcc -O2 -std=c11 -Wall -Wextra -o remove.bin remove.c
//
// Run:
//   ./filter_subseq -i input.txt -o output.txt
//
// Notes:
// - Alphabet assumed 0..4095. Tokens outside this range are mapped mod 4096 with a warning.
// - Empty/garbage-only lines are ignored.
// - Duplicates (equal-length identical sequences) are NOT removed by default (because the
//   request only removes the longer sequence). You can add dedup later if desired.

#define _POSIX_C_SOURCE 200809L
#include <errno.h>
#include <inttypes.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void usage(const char *prog) {
  fprintf(stderr,
          "Usage: %s -i <input.txt> -o <output.txt>\n"
          "\n"
          "Input: one sequence per line; integers separated by spaces, commas, tabs, or dots.\n"
          "Output: sequences after removing any sequence that contains a strictly shorter\n"
          "        sequence as a subsequence.\n",
          prog);
}

static bool is_delim(char c) {
  return (c == ' ' || c == '\t' || c == ',' || c == '.' || c == '\r' || c == '\n');
}

/* ------------------- Sequence storage ------------------- */

typedef struct {
  uint16_t *tok;
  uint32_t n;
  uint32_t orig_idx;
  bool drop;
} Seq;

typedef struct {
  uint16_t *v;
  size_t n, cap;
} VecU16;

static void vec_clear(VecU16 *x) { x->n = 0; }
static void vec_free(VecU16 *x) { free(x->v); x->v = NULL; x->n = x->cap = 0; }

static void vec_push(VecU16 *x, uint16_t a) {
  if (x->n == x->cap) {
    size_t nc = (x->cap == 0) ? 64 : (x->cap * 2);
    uint16_t *p = (uint16_t *)realloc(x->v, nc * sizeof(uint16_t));
    if (!p) {
      perror("realloc vec");
      exit(1);
    }
    x->v = p;
    x->cap = nc;
  }
  x->v[x->n++] = a;
}

static bool parse_line_to_tokens(const char *line, VecU16 *tmp, int line_no) {
  vec_clear(tmp);
  const char *p = line;

  while (*p) {
    while (*p && is_delim(*p)) p++;
    if (!*p) break;

    errno = 0;
    char *end = NULL;
    long v = strtol(p, &end, 10);
    if (end == p) {
      // Skip unexpected char
      fprintf(stderr, "[warn] line %d: skipping unexpected character '%c'\n", line_no, *p);
      p++;
      continue;
    }
    if (errno == ERANGE) {
      fprintf(stderr, "[warn] line %d: integer out of range near '%.16s'\n", line_no, p);
      p = end;
      continue;
    }
    if (v < 0 || v > 4095) {
      fprintf(stderr, "[warn] line %d: token %ld outside [0,4095] (kept mod 4096)\n", line_no, v);
      long m = v % 4096;
      if (m < 0) m += 4096;
      v = m;
    }
    vec_push(tmp, (uint16_t)v);
    p = end;
  }

  return tmp->n > 0;
}

/* ------------------- Trie for kept sequences ------------------- */

typedef struct {
  uint16_t sym;
  uint32_t to;
} Edge;

typedef struct {
  Edge *e;
  uint32_t deg;
  uint32_t cap;

  uint32_t depth;     // depth from root
  uint8_t out;        // terminal
  uint32_t mark;      // used for per-scan membership marking
} Node;

typedef struct {
  Node *nodes;
  uint32_t n_nodes;
  uint32_t cap_nodes;
} Trie;

static void trie_init(Trie *T) {
  T->nodes = NULL;
  T->n_nodes = 0;
  T->cap_nodes = 0;

  // root
  T->cap_nodes = 1024;
  T->nodes = (Node *)calloc(T->cap_nodes, sizeof(Node));
  if (!T->nodes) {
    perror("calloc trie nodes");
    exit(1);
  }
  T->n_nodes = 1;
  T->nodes[0].depth = 0;
  T->nodes[0].out = 0;
  T->nodes[0].mark = 0;
}

static void trie_free(Trie *T) {
  if (!T->nodes) return;
  for (uint32_t i = 0; i < T->n_nodes; i++) {
    free(T->nodes[i].e);
  }
  free(T->nodes);
  T->nodes = NULL;
  T->n_nodes = 0;
  T->cap_nodes = 0;
}

static uint32_t trie_new_node(Trie *T, uint32_t depth) {
  if (T->n_nodes == T->cap_nodes) {
    uint32_t nc = (T->cap_nodes < 1024) ? 1024 : (T->cap_nodes * 2);
    Node *p = (Node *)realloc(T->nodes, (size_t)nc * sizeof(Node));
    if (!p) {
      perror("realloc trie nodes");
      exit(1);
    }
    // Zero-initialize the new region
    memset(p + T->cap_nodes, 0, (size_t)(nc - T->cap_nodes) * sizeof(Node));
    T->nodes = p;
    T->cap_nodes = nc;
  }
  uint32_t id = T->n_nodes++;
  T->nodes[id].depth = depth;
  T->nodes[id].out = 0;
  T->nodes[id].mark = 0;
  return id;
}

static int edge_sym_cmp_u16(const void *a, const void *b) {
  const Edge *x = (const Edge *)a;
  const Edge *y = (const Edge *)b;
  return (int)x->sym - (int)y->sym;
}

static uint32_t trie_go(const Trie *T, uint32_t u, uint16_t sym) {
  const Node *nd = &T->nodes[u];
  // binary search in sorted edge list
  uint32_t lo = 0, hi = nd->deg;
  while (lo < hi) {
    uint32_t mid = lo + (hi - lo) / 2;
    uint16_t ms = nd->e[mid].sym;
    if (ms < sym) lo = mid + 1;
    else hi = mid;
  }
  if (lo < nd->deg && nd->e[lo].sym == sym) return nd->e[lo].to;
  return UINT32_MAX;
}

static uint32_t trie_add_child(Trie *T, uint32_t u, uint16_t sym) {
  Node *nd = &T->nodes[u];

  // Find insertion point / existing edge
  uint32_t lo = 0, hi = nd->deg;
  while (lo < hi) {
    uint32_t mid = lo + (hi - lo) / 2;
    uint16_t ms = nd->e[mid].sym;
    if (ms < sym) lo = mid + 1;
    else hi = mid;
  }
  if (lo < nd->deg && nd->e[lo].sym == sym) return nd->e[lo].to;

  // Need to insert new edge
  if (nd->deg == nd->cap) {
    uint32_t nc = (nd->cap == 0) ? 4 : (nd->cap * 2);
    Edge *p = (Edge *)realloc(nd->e, (size_t)nc * sizeof(Edge));
    if (!p) {
      perror("realloc trie edges");
      exit(1);
    }
    nd->e = p;
    nd->cap = nc;
  }

  // Shift edges to make room
  for (uint32_t i = nd->deg; i > lo; i--) nd->e[i] = nd->e[i - 1];

  uint32_t v = trie_new_node(T, T->nodes[u].depth + 1);
  nd = &T->nodes[u]; // refresh pointer (realloc may have moved nodes array)
  nd->e[lo].sym = sym;
  nd->e[lo].to  = v;
  nd->deg++;

  return v;
}

static void trie_insert(Trie *T, const uint16_t *seq, uint32_t n) {
  uint32_t u = 0;
  for (uint32_t i = 0; i < n; i++) {
    u = trie_add_child(T, u, seq[i]);
  }
  T->nodes[u].out = 1;
}

/* ------------------- Subsequence check: does any kept SHORTER pattern match? ------------------- */

typedef struct {
  uint32_t *v;
  size_t n, cap;
} VecU32;

static void v32_clear(VecU32 *x) { x->n = 0; }
static void v32_free(VecU32 *x) { free(x->v); x->v = NULL; x->n = x->cap = 0; }
static void v32_push(VecU32 *x, uint32_t a) {
  if (x->n == x->cap) {
    size_t nc = (x->cap == 0) ? 1024 : (x->cap * 2);
    uint32_t *p = (uint32_t *)realloc(x->v, nc * sizeof(uint32_t));
    if (!p) {
      perror("realloc frontier");
      exit(1);
    }
    x->v = p;
    x->cap = nc;
  }
  x->v[x->n++] = a;
}

// Returns true iff there exists a stored pattern P with |P| < |S| such that P is a subsequence of S.
static bool has_shorter_subseq(Trie *T, const uint16_t *S, uint32_t nS, uint32_t scan_id, VecU32 *frontier) {
  if (T->n_nodes == 1) return false; // only root
  if (nS == 0) return false;

  v32_clear(frontier);

  // Start frontier = {root}
  T->nodes[0].mark = scan_id;
  v32_push(frontier, 0);

  // If empty pattern existed we'd handle it, but we never insert empty patterns.

  for (uint32_t t = 0; t < nS; t++) {
    uint16_t a = S[t];
    size_t m = frontier->n; // snapshot: only process existing states for this symbol

    for (size_t i = 0; i < m; i++) {
      uint32_t u = frontier->v[i];
      uint32_t v = trie_go(T, u, a);
      if (v == UINT32_MAX) continue;

      if (T->nodes[v].mark != scan_id) {
        T->nodes[v].mark = scan_id;
        v32_push(frontier, v);

        // If we reached an accepting node with strictly smaller depth, we can discard immediately.
        if (T->nodes[v].out && T->nodes[v].depth < nS) {
          return true;
        }
      }
    }
    // Root remains in frontier automatically (skip semantics), no need to re-add.
  }

  return false;
}

/* ------------------- Sorting helper ------------------- */

static int cmp_len_then_idx(const void *pa, const void *pb, void *ctx) {
  const Seq *seqs = (const Seq *)ctx;
  uint32_t ia = *(const uint32_t *)pa;
  uint32_t ib = *(const uint32_t *)pb;
  uint32_t la = seqs[ia].n;
  uint32_t lb = seqs[ib].n;
  if (la < lb) return -1;
  if (la > lb) return 1;
  // stable-ish: by original index
  if (seqs[ia].orig_idx < seqs[ib].orig_idx) return -1;
  if (seqs[ia].orig_idx > seqs[ib].orig_idx) return 1;
  return 0;
}

static void qsort_r_compat(uint32_t *a, size_t n, Seq *seqs) {
#if defined(__GLIBC__)
  qsort_r(a, n, sizeof(uint32_t), cmp_len_then_idx, seqs);
#else
  // Portable fallback: wrap context in a global (single-threaded tool)
  // If you're on macOS/BSD, qsort_r has different signature; easiest is this fallback.
  // We'll do a simple stable insertion sort for portability (O(n^2) but OK for moderate sizes).
  for (size_t i = 1; i < n; i++) {
    uint32_t key = a[i];
    size_t j = i;
    while (j > 0) {
      uint32_t prev = a[j - 1];
      uint32_t lprev = seqs[prev].n, lkey = seqs[key].n;
      bool swap = (lkey < lprev) || (lkey == lprev && seqs[key].orig_idx < seqs[prev].orig_idx);
      if (!swap) break;
      a[j] = a[j - 1];
      j--;
    }
    a[j] = key;
  }
#endif
}

/* ------------------- Main ------------------- */

int main(int argc, char **argv) {
  const char *in_path = NULL;
  const char *out_path = NULL;

  for (int i = 1; i < argc; i++) {
    if (!strcmp(argv[i], "-i") && i + 1 < argc) {
      in_path = argv[++i];
    } else if (!strcmp(argv[i], "-o") && i + 1 < argc) {
      out_path = argv[++i];
    } else if (!strcmp(argv[i], "-h") || !strcmp(argv[i], "--help")) {
      usage(argv[0]);
      return 0;
    } else {
      fprintf(stderr, "Unknown arg: %s\n", argv[i]);
      usage(argv[0]);
      return 1;
    }
  }

  if (!in_path || !out_path) {
    usage(argv[0]);
    return 1;
  }

  FILE *in = fopen(in_path, "rb");
  if (!in) {
    perror("fopen input");
    return 1;
  }

  // Read all sequences
  Seq *seqs = NULL;
  size_t nseq = 0, capseq = 0;

  char *line = NULL;
  size_t cap = 0;
  ssize_t nread;
  int line_no = 0;
  VecU16 tmp = {0};

  while ((nread = getline(&line, &cap, in)) != -1) {
    (void)nread;
    line_no++;
    if (!parse_line_to_tokens(line, &tmp, line_no)) continue;

    if (nseq == capseq) {
      size_t nc = (capseq == 0) ? 1024 : (capseq * 2);
      Seq *p = (Seq *)realloc(seqs, nc * sizeof(Seq));
      if (!p) {
        perror("realloc seqs");
        return 1;
      }
      seqs = p;
      capseq = nc;
    }

    Seq *s = &seqs[nseq];
    s->n = (uint32_t)tmp.n;
    s->tok = (uint16_t *)malloc(tmp.n * sizeof(uint16_t));
    if (!s->tok) {
      perror("malloc seq tokens");
      return 1;
    }
    memcpy(s->tok, tmp.v, tmp.n * sizeof(uint16_t));
    s->orig_idx = (uint32_t)nseq;
    s->drop = false;

    nseq++;
  }

  free(line);
  vec_free(&tmp);
  fclose(in);

  if (nseq == 0) {
    // Create empty output
    FILE *out = fopen(out_path, "wb");
    if (!out) { perror("fopen output"); return 1; }
    fclose(out);
    fprintf(stderr, "[info] no valid sequences found; wrote empty output.\n");
    return 0;
  }

  // Sort indices by length ascending
  uint32_t *order = (uint32_t *)malloc(nseq * sizeof(uint32_t));
  if (!order) { perror("malloc order"); return 1; }
  for (size_t i = 0; i < nseq; i++) order[i] = (uint32_t)i;

  qsort_r_compat(order, nseq, seqs);

  // Build incremental trie of kept sequences; discard any sequence that contains a shorter subsequence
  Trie T;
  trie_init(&T);

  VecU32 frontier = {0};
  uint32_t scan_id = 1;

  size_t kept = 0, dropped = 0;

  for (size_t oi = 0; oi < nseq; oi++) {
    uint32_t si = order[oi];
    Seq *s = &seqs[si];

    // If any kept shorter pattern is a subsequence of s -> drop s
    bool drop = has_shorter_subseq(&T, s->tok, s->n, scan_id++, &frontier);

    // Avoid scan_id wrap-around (unlikely); reset marks if it happens
    if (scan_id == 0) {
      scan_id = 1;
      for (uint32_t ni = 0; ni < T.n_nodes; ni++) T.nodes[ni].mark = 0;
    }

    if (drop) {
      s->drop = true;
      dropped++;
      continue;
    }

    // Keep it and insert into trie
    trie_insert(&T, s->tok, s->n);
    kept++;
  }

  // Write output in ORIGINAL order (input order), skipping dropped
  FILE *out = fopen(out_path, "wb");
  if (!out) {
    perror("fopen output");
    return 1;
  }

  for (size_t i = 0; i < nseq; i++) {
    if (seqs[i].drop) continue;
    for (uint32_t k = 0; k < seqs[i].n; k++) {
      if (k) fputc(' ', out);
      fprintf(out, "%u", (unsigned)seqs[i].tok[k]);
    }
    fputc('\n', out);
  }

  fclose(out);

  fprintf(stderr, "==== filter_subseq summary ====\n");
  fprintf(stderr, "input sequences : %zu\n", nseq);
  fprintf(stderr, "kept            : %zu\n", kept);
  fprintf(stderr, "dropped         : %zu\n", dropped);
  fprintf(stderr, "output          : %s\n", out_path);

  // cleanup
  v32_free(&frontier);
  trie_free(&T);
  free(order);
  for (size_t i = 0; i < nseq; i++) free(seqs[i].tok);
  free(seqs);

  return 0;
}
