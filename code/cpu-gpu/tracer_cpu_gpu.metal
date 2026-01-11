#include <metal_stdlib>
using namespace metal;

// Node layouts must match tracer_cpu_gpu.m
struct TrieNode {
    uint   childOffset;
    uint   bitmapOffset;
    uint   parentIdx;   // input-tree parent pointer (for leaf->root traversal)
    ushort childCount;
    uchar  flags;
    ushort parentSym;   // symbol on edge (parent -> this)
};

struct DFANode {
    uint   childOffset;
    uint   bitmapOffset;
    uint   sigId;       // terminal signature id (0-based) if FLAG_TERMINAL, else 0xFFFFFFFF
    ushort childCount;
    uchar  flags;
    uchar  _pad;
};

constant uchar LEVEL_MASK    = 0x7;
constant uchar FLAG_TERMINAL = (1u << 4);

// Frontier capacity per leaf-thread.
// GPU keeps an exact frontier (skip+advance) with de-dup only as long as it fits.
// If it overflows, the leaf is flagged for CPU verification.
#define MAX_FRONTIER 256u

inline bool frontier_add_unique(thread uint* arr, thread uint& n, uint node) {
    // Root is handled separately; UINT32_MAX is "no node".
    if (node == 0u || node == 0xFFFFFFFFu) return true;

    // De-dup only (NO antichain pruning).
    for (uint i = 1u; i < n; i++) {
        if (arr[i] == node) return true;
    }
    if (n < MAX_FRONTIER) {
        arr[n++] = node;
        return true;
    }
    return false;
}

// bitmap is stored as 64x uint64 per bitmap (4096 bits)
inline bool bmp_test(const device ulong* bmp64, ushort sym) {
    uint w = uint(sym >> 6);
    uint b = uint(sym & 63);
    return ((bmp64[w] >> b) & 1ul) != 0;
}

inline uint bmp_rank_lt(const device ulong* bmp64, ushort sym) {
    uint w = uint(sym >> 6);
    uint b = uint(sym & 63);
    uint r = 0;
    for (uint i = 0; i < w; i++) r += popcount(bmp64[i]);
    if (b != 0) {
        ulong mask = (b == 64) ? ~0ul : ((1ul << b) - 1ul);
        r += popcount(bmp64[w] & mask);
    }
    return r;
}

// Returns child node index or 0xFFFFFFFF if not found
inline uint trie_child(const device DFANode* nodes,
                       const device ushort* packedSyms,
                       const device ulong* bitmapStack,
                       uint nodeIdx,
                       ushort sym) {
    const device DFANode& n = nodes[nodeIdx];
    if (n.childCount == 0) return 0xFFFFFFFFu;

    if (n.childCount == 1) {
        ushort only = ushort(n.bitmapOffset & 0xFFFFu);
        return (only == sym) ? n.childOffset : 0xFFFFFFFFu;
    }

    uint level = uint(n.flags & LEVEL_MASK);

    if (level == 1) {
        ushort lo = ushort(n.bitmapOffset & 0xFFFFu);
        ushort hi = ushort((n.bitmapOffset >> 16) & 0xFFFFu);
        if (sym == lo) return n.childOffset + 0;
        if (sym == hi) return n.childOffset + 1;
        return 0xFFFFFFFFu;
    }

    if (level == 0) {
        // bitmapOffset indexes bitmaps; each bitmap is 64 ulongs
        const device ulong* bmp64 = bitmapStack + (ulong(n.bitmapOffset) * 64ul);
        if (!bmp_test(bmp64, sym)) return 0xFFFFFFFFu;
        uint r = bmp_rank_lt(bmp64, sym);
        if (r >= n.childCount) return 0xFFFFFFFFu;
        return n.childOffset + r;
    }

    // levels 2..7: packed symbol block padded to 2^level, sentinel 0xFFFF
    const device ushort* arr = packedSyms + ulong(n.bitmapOffset);
    uint cap = 1u << level;
    for (uint i = 0; i < cap; i++) {
        ushort v = arr[i];
        if (v == 0xFFFFu) break;
        if (v == sym) {
            if (i < n.childCount) return n.childOffset + i;
            return 0xFFFFFFFFu;
        }
    }
    return 0xFFFFFFFFu;
}

// We keep "first match" as the smallest leaf gid.
// Use 32-bit atomics for broad Metal compatibility (some toolchains do not
// support 64-bit atomic load/CAS on device memory).
kernel void match_from_leaves(
    const device TrieNode*    inputNodes       [[buffer(0)]],
    const device uint*        leafIndices      [[buffer(1)]],
    const device DFANode*     malNodes         [[buffer(2)]],
    const device ushort*      malPackedSyms    [[buffer(3)]],
    const device ulong*       malBitmapStack   [[buffer(4)]],
    device atomic_uint*       bestLeaf         [[buffer(5)]],
    device atomic_uint*       bestSig          [[buffer(6)]],
    constant uint&            leafCount        [[buffer(7)]],
    device uchar*             overflowFlags    [[buffer(8)]],
    device uint*              maxFrontierOut   [[buffer(9)]],
    device ulong*             sumFrontierOut   [[buffer(10)]],
    device ulong*             sumAdvanceOut    [[buffer(11)]],
    device ulong*             sumNewOut        [[buffer(12)]],
    device uint*              stepsOut         [[buffer(13)]],
    uint gid [[thread_position_in_grid]]
) {
    if (gid >= leafCount) return;

    overflowFlags[gid] = 0;
    // UINT32_MAX means "not scanned" (e.g., early-out due to an earlier gid match).
    maxFrontierOut[gid] = 0xFFFFFFFFu;

    // Frontier metrics (per-leaf): initialized for "not scanned" case.
    // - sumFrontierOut:  sum_t |F_t|  (frontier work)
    // - sumAdvanceOut:   sum_t |{u in F_t : g(u,a_t) != ⟂}|  (activation count)
    // - sumNewOut:       sum_t (# new unique nonterminal states added by advances)
    // - stepsOut:        number of consumed symbols (path length)
    sumFrontierOut[gid] = 0ul;
    sumAdvanceOut[gid]  = 0ul;
    sumNewOut[gid]      = 0ul;
    stepsOut[gid]       = 0u;

    // Global early-out: if an earlier (smaller gid) match is already recorded,
    // this thread cannot improve it.
    uint bestLeaf0 = atomic_load_explicit(bestLeaf, memory_order_relaxed);
    if (bestLeaf0 <= gid) return;

    uint v = leafIndices[gid];

    thread uint frontierA[MAX_FRONTIER];
    thread uint frontierB[MAX_FRONTIER];
    thread uint* frontier = frontierA;
    thread uint* nextFrontier = frontierB;

    uint fN = 1u;
    frontier[0] = 0u; // malicious root always active
    uint maxFN = fN;  // track max |F_t|

    ulong sumFrontier = 0ul;
    ulong sumAdvance  = 0ul;
    ulong sumNew      = 0ul;
    uint  steps       = 0u;

    // Walk InputTree upward until root (node 0)
    while (v != 0u) {
        // Re-check bestLeaf for early-out during long paths.
        uint bestLeafNow = atomic_load_explicit(bestLeaf, memory_order_relaxed);
        if (bestLeafNow <= gid) return;

        const device TrieNode& in = inputNodes[v];
        ushort a = in.parentSym;
        v = in.parentIdx;

        // One consumed symbol per loop.
        steps++;
        sumFrontier += (ulong)fN;

        // Next frontier starts with root (enables matches starting at any position).
        uint nfN = 1u;
        nextFrontier[0] = 0u;

        // Skip-case: keep all currently reached states (except root, already present).
        for (uint i = 1u; i < fN; i++) {
            if (!frontier_add_unique(nextFrontier, nfN, frontier[i])) {
                overflowFlags[gid] = 1;
                maxFrontierOut[gid] = MAX_FRONTIER + 1u; // > capacity
                // publish partial metrics
                sumFrontierOut[gid] = sumFrontier;
                sumAdvanceOut[gid]  = sumAdvance;
                sumNewOut[gid]      = sumNew;
                stepsOut[gid]       = steps;
                return;
            }
        }

        // Advance-case: follow outgoing transition labeled 'a' from each active state.
        uint bestSigStep = 0xFFFFFFFFu;
        for (uint i = 0u; i < fN; i++) {
            uint u = frontier[i];
            uint nxt = trie_child(malNodes, malPackedSyms, malBitmapStack, u, a);
            if (nxt != 0xFFFFFFFFu) {
                sumAdvance++;
                if ((malNodes[nxt].flags & FLAG_TERMINAL) != 0) {
                    bestSigStep = min(bestSigStep, malNodes[nxt].sigId);
                    continue;
                }
                uint before = nfN;
                if (!frontier_add_unique(nextFrontier, nfN, nxt)) {
                    overflowFlags[gid] = 1;
                    maxFrontierOut[gid] = MAX_FRONTIER + 1u; // > capacity
                    // publish partial metrics
                    sumFrontierOut[gid] = sumFrontier;
                    sumAdvanceOut[gid]  = sumAdvance;
                    sumNewOut[gid]      = sumNew;
                    stepsOut[gid]       = steps;
                    return;
                }
                if (nfN > before) sumNew++;
            }
        }

        maxFN = max(maxFN, nfN);

        if (bestSigStep != 0xFFFFFFFFu) {
            maxFrontierOut[gid] = maxFN;
            sumFrontierOut[gid] = sumFrontier;
            sumAdvanceOut[gid]  = sumAdvance;
            sumNewOut[gid]      = sumNew;
            stepsOut[gid]       = steps;
            // Try to publish this leaf as the earliest match.
            // (1 thread per leaf gid, so tie on gid cannot happen.)
            uint cur = atomic_load_explicit(bestLeaf, memory_order_relaxed);
            while (gid < cur) {
                uint expected = cur;
                if (atomic_compare_exchange_weak_explicit(bestLeaf, &expected, gid,
                                                         memory_order_relaxed,
                                                         memory_order_relaxed)) {
                    atomic_store_explicit(bestSig, bestSigStep, memory_order_relaxed);
                    return;
                }
                cur = expected; // updated with current bestLeaf
            }
            return;
        }

        // Swap frontiers (avoid per-step copy)
        fN = nfN;
        thread uint* tmp = frontier;
        frontier = nextFrontier;
        nextFrontier = tmp;
    }

    // Completed scan with no match.
    maxFrontierOut[gid] = maxFN;
    sumFrontierOut[gid] = sumFrontier;
    sumAdvanceOut[gid]  = sumAdvance;
    sumNewOut[gid]      = sumNew;
    stepsOut[gid]       = steps;
}
