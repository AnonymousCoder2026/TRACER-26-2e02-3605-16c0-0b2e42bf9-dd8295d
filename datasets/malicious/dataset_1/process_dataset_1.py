#!/usr/bin/env python3
import csv
import argparse
import re
import hashlib

SEQ_SPLIT_RE = re.compile(r"\s*(?:,|;|\||\t|->|→)\s*")

def normalize_api(s: str) -> str:
    return s.strip()

def extract_sequence(row, packed_delims=True):
    """Return list of APIs from columns 3..end (or split if packed in one cell)."""
    if len(row) < 3:
        return []
    seq_cells = row[2:]
    seq_cells = [normalize_api(x) for x in seq_cells if (x or "").strip()]
    if not seq_cells:
        return []

    if packed_delims and len(seq_cells) == 1:
        cell = seq_cells[0]
        if any(d in cell for d in [",", ";", "|", "\t", "->", "→"]):
            seq_cells = [x for x in (normalize_api(p) for p in SEQ_SPLIT_RE.split(cell)) if x]
    return seq_cells

def fingerprint_sequence(seq):
    """
    Stable fingerprint for a sequence. Hashing avoids storing giant tuples in the set.
    If you prefer no hashing, you can use tuple(seq) directly.
    """
    joined = "\n".join(seq).encode("utf-8", errors="replace")
    return hashlib.sha256(joined).hexdigest()

def main():
    ap = argparse.ArgumentParser(description="Encode API sequences from CSV, removing duplicate sequences (rows).")
    ap.add_argument("input_csv", help="Input CSV file path")
    ap.add_argument("-o", "--output", default="encoded_sequences.txt", help="Output text file path")
    ap.add_argument("--encoding", default="utf-8-sig",
                    help="CSV text encoding (try: utf-8-sig, latin-1, cp1252). Default: utf-8-sig")
    ap.add_argument("--delimiter", default=",", help="CSV delimiter. Default: ','")
    ap.add_argument("--no-packed-split", action="store_true",
                    help="Disable splitting when the 3rd column contains a packed list.")
    ap.add_argument("--save-dictionary", default=None,
                    help="Optional: save API->ID mapping as TSV (id<TAB>api).")
    ap.add_argument("--keep-first", action="store_true",
                    help="If duplicates exist, keep the first occurrence (default behavior).")
    args = ap.parse_args()

    api_to_id = {}
    next_id = 0

    seen_sequences = set()   # fingerprints of sequences we've already written
    encoded_lines = []
    lengths = []

    total_rows_with_seq = 0
    dropped_duplicates = 0

    with open(args.input_csv, "r", encoding=args.encoding, newline="") as f:
        reader = csv.reader(f, delimiter=args.delimiter)

        for row_idx, row in enumerate(reader, start=1):
            if not row or all(not (c or "").strip() for c in row):
                continue

            # Skip header heuristically
            if row_idx == 1 and len(row) >= 2:
                c1 = (row[0] or "").lower()
                c2 = (row[1] or "").lower()
                if "class" in c1 or "sha" in c2 or "sha256" in c2:
                    continue

            seq = extract_sequence(row, packed_delims=not args.no_packed_split)
            if not seq:
                continue

            total_rows_with_seq += 1

            fp = fingerprint_sequence(seq)
            if fp in seen_sequences:
                dropped_duplicates += 1
                continue
            seen_sequences.add(fp)

            # Encode sequence (no intra-sequence dedup!)
            enc = []
            for api in seq:
                if api not in api_to_id:
                    api_to_id[api] = next_id
                    next_id += 1
                enc.append(str(api_to_id[api]))

            encoded_lines.append(" ".join(enc))
            lengths.append(len(enc))

    # Write output
    with open(args.output, "w", encoding="utf-8", newline="\n") as out:
        for line in encoded_lines:
            out.write(line + "\n")

    # Optional dictionary dump
    if args.save_dictionary:
        inv = sorted(((i, api) for api, i in api_to_id.items()), key=lambda t: t[0])
        with open(args.save_dictionary, "w", encoding="utf-8", newline="\n") as d:
            for i, api in inv:
                d.write(f"{i}\t{api}\n")

    longest = max(lengths) if lengths else 0
    avg = (sum(lengths) / len(lengths)) if lengths else 0.0

    print(f"Rows with sequences read: {total_rows_with_seq}")
    print(f"Duplicate sequences dropped: {dropped_duplicates}")
    print(f"Unique sequences written: {len(encoded_lines)}")
    print(f"Unique APIs encoded: {len(api_to_id)} (IDs 0..{max(len(api_to_id)-1, 0)})")
    print(f"Longest sequence length: {longest}")
    print(f"Average sequence length: {avg:.4f}")

if __name__ == "__main__":
    main()
