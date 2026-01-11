// automaton_ptr.c
// Classic pointer-based trie with per-node dynamic vector of children + pointer fail link.
// [Commented] Builds Aho–Corasick failure links over reversed sequences read from a file (one sequence per line).
//
// Build:
//   gcc -O2 -std=c11 -Wall -Wextra -o automaton_ptr automaton_ptr.c
//
// Run:
//   ./automaton_ptr -i signatures.txt
//
// Input format:
//   One signature per line; tokens are integers (typically 0..4095) separated by spaces, tabs, commas, or dots.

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
    // Fallback (should be rare on POSIX); still provide something
    return (double)clock() / (double)CLOCKS_PER_SEC;
  }
  return (double)ts.tv_sec + (double)ts.tv_nsec * 1e-9;
}

static bool is_delim(char c) {
  return (c == ' ' || c == '\t' || c == ',' || c == '.' || c == '\r' || c == '\n');
}

typedef struct Node Node;

typedef struct Child {
  uint16_t sym; // 0..4095 fits
  Node *to;
} Child;

struct Node {
  Child *ch;
  uint32_t n;
  uint32_t cap;

  Node *fail;   // failure link
  bool out;     // terminal (accepting)
};

static Node *node_new(void) {
  Node *x = (Node *)calloc(1, sizeof(Node));
  if (!x) {
    perror("calloc node");
    exit(1);
  }
  return x;
}

static Node *node_get_child(Node *u, uint16_t sym) {
  // classic baseline: linear search over vector
  for (uint32_t i = 0; i < u->n; i++) {
    if (u->ch[i].sym == sym) return u->ch[i].to;
  }
  return NULL;
}

static Node *node_add_child(Node *u, uint16_t sym, uint64_t *edge_count, uint64_t *node_count) {
  Node *v = node_get_child(u, sym);
  if (v) return v;

  if (u->n == u->cap) {
    uint32_t newcap = (u->cap == 0) ? 4 : (u->cap * 2);
    Child *p = (Child *)realloc(u->ch, (size_t)newcap * sizeof(Child));
    if (!p) {
      perror("realloc children");
      exit(1);
    }
    u->ch = p;
    u->cap = newcap;
  }

  v = node_new();
  u->ch[u->n].sym = sym;
  u->ch[u->n].to  = v;
  u->n++;

  (*edge_count)++;
  (*node_count)++;
  return v;
}

static void free_trie(Node *u) {
  if (!u) return;
  for (uint32_t i = 0; i < u->n; i++) {
    free_trie(u->ch[i].to);
  }
  free(u->ch);
  free(u);
}

static void build_fail_links(Node *root) {
  // BFS over trie
  size_t qcap = 1024;
  size_t qh = 0, qt = 0;
  Node **q = (Node **)malloc(qcap * sizeof(Node *));
  if (!q) {
    perror("malloc queue");
    exit(1);
  }

  root->fail = root;

  // init: children of root fail to root
  for (uint32_t i = 0; i < root->n; i++) {
    Node *v = root->ch[i].to;
    v->fail = root;
    if (qt == qcap) {
      qcap *= 2;
      Node **p = (Node **)realloc(q, qcap * sizeof(Node *));
      if (!p) {
        perror("realloc queue");
        exit(1);
      }
      q = p;
    }
    q[qt++] = v;
  }

  while (qh < qt) {
    Node *u = q[qh++];

    for (uint32_t i = 0; i < u->n; i++) {
      uint16_t a = u->ch[i].sym;
      Node *v = u->ch[i].to;

      Node *f = u->fail;
      while (f != root && node_get_child(f, a) == NULL) {
        f = f->fail;
      }
      Node *go = node_get_child(f, a);
      v->fail = (go != NULL) ? go : root;

      // standard AC output propagation (optional but common)
      if (v->fail->out) v->out = true;

      if (qt == qcap) {
        qcap *= 2;
        Node **p = (Node **)realloc(q, qcap * sizeof(Node *));
        if (!p) {
          perror("realloc queue");
          exit(1);
        }
        q = p;
      }
      q[qt++] = v;
    }
  }

  free(q);
}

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
    if (!p) {
      perror("realloc vec");
      exit(1);
    }
    x->v = p;
    x->cap = nc;
  }
  x->v[x->n++] = a;
}

static void reverse_u16(uint16_t *a, size_t n) {
  for (size_t i = 0, j = n ? (n - 1) : 0; i < j; i++, j--) {
    uint16_t t = a[i];
    a[i] = a[j];
    a[j] = t;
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

static void trie_insert_reversed(Node *root, const uint16_t *seq, size_t n,
                                 uint64_t *edge_count, uint64_t *node_count) {
  Node *u = root;
  for (size_t i = 0; i < n; i++) {
    u = node_add_child(u, seq[i], edge_count, node_count);
  }
  u->out = true;
}

static void collect_memory_stats(Node *u, uint64_t *nodes, uint64_t *edges,
                                 uint64_t *bytes_nodes, uint64_t *bytes_children,
                                 uint32_t *max_degree) {
  (*nodes)++;
  (*bytes_nodes) += sizeof(Node);
  (*edges) += u->n;
  if (u->cap) (*bytes_children) += (uint64_t)u->cap * sizeof(Child);
  if (u->n > *max_degree) *max_degree = u->n;

  for (uint32_t i = 0; i < u->n; i++)
    collect_memory_stats(u->ch[i].to, nodes, edges, bytes_nodes, bytes_children, max_degree);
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
  if (!in) {
    perror("fopen input");
    return 1;
  }

  Node *root = node_new();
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

  // ---- Timing start (build = parse+insert + fail links) ----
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

  double t_build1 = now_sec();
  // ---- Timing end ----

  // structural memory stats
  uint64_t nodes2 = 0, edges2 = 0, bytes_nodes = 0, bytes_children = 0;
  uint32_t max_degree = 0;
  collect_memory_stats(root, &nodes2, &edges2, &bytes_nodes, &bytes_children, &max_degree);

  // report
  printf("==== Statistics (pointer-based trie + fail pointers) ====\n");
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
  printf("  nodes      : %" PRIu64 "\n", nodes2);
  printf("  edges      : %" PRIu64 "\n", edges2);
  printf("  max degree : %" PRIu32 "\n", max_degree);

  uint64_t total_bytes = bytes_nodes + bytes_children;
  printf("Memory (structural, excludes allocator overhead):\n");
  printf("  nodes      : %" PRIu64 " bytes\n", bytes_nodes);
  printf("  children   : %" PRIu64 " bytes\n", bytes_children);
  printf("  total      : %" PRIu64 " bytes (%.2f MiB)\n", total_bytes,
         (double)total_bytes / (1024.0 * 1024.0));

  printf("Timing (build automaton):\n");
  printf("  parse+insert : %.6f s\n", (t_insert1 - t_insert0));
  printf("  fail links   : %.6f s\n", (t_fail1 - t_fail0));
  printf("  total build  : %.6f s\n", (t_build1 - t_build0));

  free_trie(root);
  return 0;
}
