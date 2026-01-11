#!/usr/bin/env python3
import argparse
import re
from dataclasses import dataclass, field
from typing import Dict, Iterable, List, Tuple

# Split on commas or any whitespace (space/tab/etc.)
SPLIT_RE = re.compile(r"[,\s]+")


@dataclass
class TrieNode:
    children: Dict[int, "TrieNode"] = field(default_factory=dict)


def parse_line_to_ints(line: str) -> List[int]:
    """
    Parse a line containing integers separated by commas and/or whitespace.
    Ignores empty tokens. Raises ValueError if a token is not an integer.
    """
    line = line.strip()
    if not line:
        return []
    tokens = [t for t in SPLIT_RE.split(line) if t != ""]
    if not tokens:
        return []
    return [int(t) for t in tokens]


def insert_sequence(root: TrieNode, seq: Iterable[int]) -> None:
    node = root
    for x in seq:
        nxt = node.children.get(x)
        if nxt is None:
            nxt = TrieNode()
            node.children[x] = nxt
        node = nxt


def iter_nodes(root: TrieNode) -> Iterable[TrieNode]:
    stack = [root]
    while stack:
        node = stack.pop()
        yield node
        # extend with children nodes
        stack.extend(node.children.values())


def compute_stats(root: TrieNode) -> Tuple[int, dict, int]:
    """
    Returns:
      total_nodes,
      histogram dict for child-count buckets,
      leaf_nodes
    """
    buckets = {
        "1": 0,
        "2": 0,
        "<=4": 0,
        "<=8": 0,
        "<=16": 0,
        "<=32": 0,
        "<=64": 0,
        "<=128": 0,
        ">128": 0,
    }

    total_nodes = 0
    leaf_nodes = 0

    for node in iter_nodes(root):
        total_nodes += 1
        c = len(node.children)

        if c == 0:
            leaf_nodes += 1

        # Histogram excludes 0 by your spec; leafs are reported separately.
        if c == 1:
            buckets["1"] += 1
        elif c == 2:
            buckets["2"] += 1
        elif 3 <= c <= 4:
            buckets["<=4"] += 1
        elif 5 <= c <= 8:
            buckets["<=8"] += 1
        elif 9 <= c <= 16:
            buckets["<=16"] += 1
        elif 17 <= c <= 32:
            buckets["<=32"] += 1
        elif 33 <= c <= 64:
            buckets["<=64"] += 1
        elif 65 <= c <= 128:
            buckets["<=128"] += 1
        elif c > 128:
            buckets[">128"] += 1

    return total_nodes, buckets, leaf_nodes


def main() -> int:
    ap = argparse.ArgumentParser(
        description="Build a trie from integer sequences and print node/child-count stats."
    )
    ap.add_argument("input_file", help="Text file: one sequence per line (ints separated by commas/whitespace).")
    args = ap.parse_args()

    root = TrieNode()
    total_sequences = 0
    total_nonempty_tokens = 0  # sum of sequence lengths
    min_seq_len = None
    max_seq_len = 0

    with open(args.input_file, "r", encoding="utf-8", errors="replace") as f:
        for lineno, line in enumerate(f, 1):
            line = line.strip()
            if not line:
                continue

            try:
                seq = parse_line_to_ints(line)
            except ValueError as e:
                print(f"[!] Parse error on line {lineno}: {e}")
                print(f"    Line content: {line}")
                return 2

            if not seq:
                continue

            total_sequences += 1
            seq_len = len(seq)
            total_nonempty_tokens += seq_len
            if min_seq_len is None or seq_len < min_seq_len:
                min_seq_len = seq_len
            if seq_len > max_seq_len:
                max_seq_len = seq_len
            insert_sequence(root, seq)

    total_nodes, buckets, leaf_nodes = compute_stats(root)

    print("=== Trie Statistics ===")
    print(f"Total sequences read: {total_sequences}")
    if total_sequences:
        avg_seq_len = total_nonempty_tokens / total_sequences
        print(f"Min sequence length:  {min_seq_len}")
        print(f"Max sequence length:  {max_seq_len}")
        print(f"Avg sequence length:  {avg_seq_len:.2f}")
    else:
        print("Min sequence length:  n/a")
        print("Max sequence length:  n/a")
        print("Avg sequence length:  n/a")
    print(f"Total trie nodes:     {total_nodes}")
    print(f"Leaf nodes:           {leaf_nodes}")
    print()
    print("Nodes by number of children:")
    print(f"  1 child:            {buckets['1']}")
    print(f"  2 children:         {buckets['2']}")
    print(f"  <= 4 children:      {buckets['<=4']}")
    print(f"  <= 8 children:      {buckets['<=8']}")
    print(f"  <= 16 children:     {buckets['<=16']}")
    print(f"  <= 32 children:     {buckets['<=32']}")
    print(f"  <= 64 children:     {buckets['<=64']}")
    print(f"  <= 128 children:    {buckets['<=128']}")
    print(f"  > 128 children:     {buckets['>128']}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
