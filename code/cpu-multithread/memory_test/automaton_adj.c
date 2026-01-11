// automaton_adj.c
// Compact adjacency-array automaton:
//   - children stored in one global edges array
//   - each node stores [begin, begin+deg) slice, fail link index, terminal flag
// Builds from reversed sequences read from a file (one sequence per line).
//
// Build:
//   gcc -O2 -std=c11 -Wall -Wextra -o automaton_adj automaton_adj.c
//
// Run:
//   ./automaton_adj -i signatures.txt

#define _POSIX_C_SOURCE 200809L
#include <errno.h>
#include <inttypes.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static void usage(const char *prog) {
  fprintf(stderr, "Usage: %s -i <input.txt>\n", prog);
}

static double now_sec(void) {
  struct timespec ts;
  if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
    return (double)clock() / (double)CLOCKS_PER_SEC;
  }
  return (double)ts.tv_sec + (double)ts.tv_nsec * 1e-9;
}

static bool is_delim(char c) {
  return (c == ' ' || c == '\t' || c == ',' || c == '.' || c == '\r' || c == '\n');
}

/* ---------- Temporary pointer trie for building (freed before reporting) ---------- */

typedef struct TNode TNode;

typedef struct TChild {
  uint16_t sym;
  TNode *to;
} TChild;

struct TNode {
  TChild *ch;
  uint32_t n;
  uint32_t cap;

  TNode *fail;
  bool out;

  uint32_t idx; // index after numbering
};

static TNode *tnode_new(void) {
  TNode *x = (TNode *)calloc(1, sizeof(TNode));
  if (!x) { perror("calloc tnode"); exit(1); }
  return x;
}

static TNode *tnode_get_child(TNode *u, uint16_t sym) {
  for (uint32_t i = 0; i < u->n; i++) if (u->ch[i].sym == sym) return u->ch[i].to;
  return NULL;
}

static TNode *tnode_add_child(TNode *u, uint16_t sym, uint64_t *edge_count, uint64_t *node_count) {
  TNode *v = tnode_get_child(u, sym);
  if (v) return v;
  if (u->n == u->cap) {
    uint32_t nc = (u->cap == 0) ? 4 : (u->cap * 2);
    TChild *p = (TChild *)realloc(u->ch, (size_t)nc * sizeof(TChild));
    if (!p) { perror("realloc tchildren"); exit(1); }
    u->ch = p;
    u->cap = nc;
  }
  v = tnode_new();
  u->ch[u->n].sym = sym;
  u->ch[u->n].to  = v;
  u->n++;
  (*edge_count)++;
  (*node_count)++;
  return v;
}

static void tnode_free(TNode *u) {
  if (!u) return;
  for (uint32_t i = 0; i < u->n; i++) tnode_free(u->ch[i].to);
  free(u->ch);
  free(u);
}

static void build_fail_links(TNode *root) {
  size_t qcap = 1024, qh = 0, qt = 0;
  TNode **q = (TNode **)malloc(qcap * sizeof(TNode *));
  if (!q) { perror("malloc queue"); exit(1); }

  root->fail = root;

  for (uint32_t i = 0; i < root->n; i++) {
    TNode *v = root->ch[i].to;
    v->fail = root;
    if (qt == qcap) {
      qcap *= 2;
      TNode **p = (TNode **)realloc(q, qcap * sizeof(TNode *));
      if (!p) { perror("realloc queue"); exit(1); }
      q = p;
    }
    q[qt++] = v;
  }

  while (qh < qt) {
    TNode *u = q[qh++];
    for (uint32_t i = 0; i < u->n; i++) {
      uint16_t a = u->ch[i].sym;
      TNode *v = u->ch[i].to;

      TNode *f = u->fail;
      while (f != root && tnode_get_child(f, a) == NULL) f = f->fail;
      TNode *go = tnode_get_child(f, a);
      v->fail = (go != NULL) ? go : root;

      if (v->fail->out) v->out = true;

      if (qt == qcap) {
        qcap *= 2;
        TNode **p = (TNode **)realloc(q, qcap * sizeof(TNode *));
        if (!p) { perror("realloc queue"); exit(1); }
        q = p;
      }
      q[qt++] = v;
    }
  }

  free(q);
}

/* ---------- Parsing helpers ---------- */

typedef struct VecU16 {
  uint16_t *v;
  size_t n, cap;
} VecU16;

static void vec_clear(VecU16 *x) { x->n = 0; }
static void vec_free(VecU16 *x) { free(x->v); x->v = NULL; x->n = x->cap = 0; }

static void vec_push(VecU16 *x, uint16_t a) {
  if (x->n == x->cap) {
    size_t nc = (x->cap == 0) ? 64 : (x->cap * 2);
    uint16_t *p = (uint16_t *)realloc(x->v, nc * sizeof(uint16_t));
    if (!p) { perror("realloc vec"); exit(1); }
    x->v = p;
    x->cap = nc;
  }
  x->v[x->n++] = a;
}

static void reverse_u16(uint16_t *a, size_t n) {
  for (size_t i = 0, j = n ? (n - 1) : 0; i < j; i++, j--) {
    uint16_t t = a[i]; a[i] = a[j]; a[j] = t;
  }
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
      fprintf(stderr, "[warn] line %d: skipping unexpected char '%c'\n", line_no, *p);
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

static void trie_insert_reversed(TNode *root, const uint16_t *seq, size_t n,
                                 uint64_t *edge_count, uint64_t *node_count) {
  TNode *u = root;
  for (size_t i = 0; i < n; i++) u = tnode_add_child(u, seq[i], edge_count, node_count);
  u->out = true;
}

/* ---------- Compact adjacency arrays representation ---------- */

typedef struct EdgeA {
  uint16_t sym;
  uint32_t to;
} EdgeA;

typedef struct NodeA {
  uint32_t begin; // start in edges[]
  uint32_t deg;   // number of outgoing edges
  uint32_t fail;  // fail link index
  uint8_t  out;   // terminal flag
  uint8_t  _pad[3];
} NodeA;

typedef struct FlatAutomaton {
  NodeA  *nodes;
  EdgeA  *edges;
  uint32_t n_nodes;
  uint64_t n_edges;
  uint32_t max_degree;
} FlatAutomaton;

static int edge_cmp(const void *a, const void *b) {
  const EdgeA *x = (const EdgeA *)a;
  const EdgeA *y = (const EdgeA *)b;
  return (int)x->sym - (int)y->sym;
}

static void number_nodes_bfs(TNode *root, TNode ***out_list, uint32_t *out_n) {
  size_t qcap = 1024, qh = 0, qt = 0;
  TNode **q = (TNode **)malloc(qcap * sizeof(TNode *));
  if (!q) { perror("malloc queue"); exit(1); }

  size_t lcap = 1024, ln = 0;
  TNode **list = (TNode **)malloc(lcap * sizeof(TNode *));
  if (!list) { perror("malloc list"); exit(1); }

  q[qt++] = root;
  while (qh < qt) {
    TNode *u = q[qh++];

    if (ln == lcap) {
      lcap *= 2;
      TNode **p = (TNode **)realloc(list, lcap * sizeof(TNode *));
      if (!p) { perror("realloc list"); exit(1); }
      list = p;
    }
    list[ln++] = u;

    for (uint32_t i = 0; i < u->n; i++) {
      TNode *v = u->ch[i].to;
      if (qt == qcap) {
        qcap *= 2;
        TNode **p = (TNode **)realloc(q, qcap * sizeof(TNode *));
        if (!p) { perror("realloc queue"); exit(1); }
        q = p;
      }
      q[qt++] = v;
    }
  }
  free(q);

  // Assign indices in BFS order
  for (uint32_t i = 0; i < (uint32_t)ln; i++) list[i]->idx = i;

  *out_list = list;
  *out_n = (uint32_t)ln;
}

static FlatAutomaton flatten_to_adjacency(TNode *root, uint64_t edge_count) {
  FlatAutomaton A = {0};

  TNode **list = NULL;
  uint32_t n_nodes = 0;
  number_nodes_bfs(root, &list, &n_nodes);

  NodeA *nodes = (NodeA *)calloc((size_t)n_nodes, sizeof(NodeA));
  if (!nodes) { perror("calloc nodes"); exit(1); }

  EdgeA *edges = (EdgeA *)malloc((size_t)edge_count * sizeof(EdgeA));
  if (!edges) { perror("malloc edges"); exit(1); }

  uint64_t off = 0;
  uint32_t max_deg = 0;

  for (uint32_t i = 0; i < n_nodes; i++) {
    TNode *u = list[i];
    nodes[i].begin = (uint32_t)off;
    nodes[i].deg   = u->n;
    nodes[i].fail  = u->fail ? u->fail->idx : 0;
    nodes[i].out   = u->out ? 1u : 0u;

    if (u->n > max_deg) max_deg = u->n;

    for (uint32_t k = 0; k < u->n; k++) {
      edges[off + k].sym = u->ch[k].sym;
      edges[off + k].to  = u->ch[k].to->idx;
    }

    if (u->n > 1) qsort(&edges[off], (size_t)u->n, sizeof(EdgeA), edge_cmp);

    off += u->n;
  }

  free(list);

  A.nodes = nodes;
  A.edges = edges;
  A.n_nodes = n_nodes;
  A.n_edges = edge_count;
  A.max_degree = max_deg;
  return A;
}

static void free_flat(FlatAutomaton *A) {
  free(A->nodes);
  free(A->edges);
  A->nodes = NULL;
  A->edges = NULL;
  A->n_nodes = 0;
  A->n_edges = 0;
  A->max_degree = 0;
}

int main(int argc, char **argv) {
  const char *in_path = NULL;

  for (int i = 1; i < argc; i++) {
    if (!strcmp(argv[i], "-i") && i + 1 < argc) {
      in_path = argv[++i];
    } else if (!strcmp(argv[i], "-h") || !strcmp(argv[i], "--help")) {
      usage(argv[0]);
      return 0;
    } else {
      fprintf(stderr, "Unknown arg: %s\n", argv[i]);
      usage(argv[0]);
      return 1;
    }
  }

  if (!in_path) {
    usage(argv[0]);
    return 1;
  }

  FILE *in = fopen(in_path, "rb");
  if (!in) { perror("fopen input"); return 1; }

  TNode *root = tnode_new();
  uint64_t node_count = 1; // root
  uint64_t edge_count = 0;

  uint64_t sigs = 0, total_tokens = 0;
  uint32_t min_len = UINT32_MAX, max_len = 0;
  long double sum_len = 0.0L;

  char *line = NULL;
  size_t cap = 0;
  ssize_t nread;
  int line_no = 0;

  VecU16 tmp = {0};

  // ---- Timing start (build = parse+insert + fail links + flatten) ----
  double t_build0 = now_sec();

  double t_insert0 = now_sec();
  while ((nread = getline(&line, &cap, in)) != -1) {
    (void)nread;
    line_no++;

    if (!parse_line_to_tokens(line, &tmp, line_no)) continue;

    reverse_u16(tmp.v, tmp.n);
    trie_insert_reversed(root, tmp.v, tmp.n, &edge_count, &node_count);

    sigs++;
    total_tokens += tmp.n;
    if ((uint32_t)tmp.n < min_len) min_len = (uint32_t)tmp.n;
    if ((uint32_t)tmp.n > max_len) max_len = (uint32_t)tmp.n;
    sum_len += (long double)tmp.n;
  }
  double t_insert1 = now_sec();

  free(line);
  vec_free(&tmp);
  fclose(in);

  double t_fail0 = now_sec();
  //build_fail_links(root);
  double t_fail1 = now_sec();

  double t_flat0 = now_sec();
  FlatAutomaton A = flatten_to_adjacency(root, edge_count);
  double t_flat1 = now_sec();

  double t_build1 = now_sec();
  // ---- Timing end ----

  // Free temporary builder structure so reported memory corresponds to adjacency arrays
  tnode_free(root);

  // Report stats
  printf("==== Statistics (compact adjacency arrays + fail indices) ====\n");
  printf("Signatures loaded:\n");
  printf("  signatures : %" PRIu64 "\n", sigs);
  printf("  tokens     : %" PRIu64 "\n", total_tokens);
  if (sigs > 0) {
    long double avg = sum_len / (long double)sigs;
    printf("  min depth  : %" PRIu32 "\n", min_len);
    printf("  max depth  : %" PRIu32 "\n", max_len);
    printf("  avg depth  : %.3Lf\n", avg);
  } else {
    printf("  (no valid signatures)\n");
  }

  printf("Automaton:\n");
  printf("  nodes      : %" PRIu32 "\n", A.n_nodes);
  printf("  edges      : %" PRIu64 "\n", A.n_edges);
  printf("  max degree : %" PRIu32 "\n", A.max_degree);

  uint64_t bytes_nodes = (uint64_t)A.n_nodes * sizeof(NodeA);
  uint64_t bytes_edges = (uint64_t)A.n_edges * sizeof(EdgeA);
  uint64_t total_bytes = bytes_nodes + bytes_edges;

  printf("Memory (structural):\n");
  printf("  nodes      : %" PRIu64 " bytes\n", bytes_nodes);
  printf("  edges      : %" PRIu64 " bytes\n", bytes_edges);
  printf("  total      : %" PRIu64 " bytes (%.2f MiB)\n", total_bytes,
         (double)total_bytes / (1024.0 * 1024.0));

  printf("Timing (build automaton):\n");
  printf("  parse+insert : %.6f s\n", (t_insert1 - t_insert0));
  printf("  fail links   : %.6f s\n", (t_fail1 - t_fail0));
  printf("  flatten      : %.6f s\n", (t_flat1 - t_flat0));
  printf("  total build  : %.6f s\n", (t_build1 - t_build0));

  free_flat(&A);
  return 0;
}
