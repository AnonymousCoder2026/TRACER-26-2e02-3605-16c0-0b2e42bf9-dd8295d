#!/usr/bin/env python3
"""
process_dataset_2.py

Usage:
  ./process_dataset_2.py <input.csv> <output.csv>

Rules:
- Eliminates the first row (assumed header).
- Ignores the first column (hash).
- Processes a row only if last column ("malware") == 1.
- Middle columns are integer sequences.
- Output contains only non-duplicate sequences.
- Output sequences are written as they appear in the original file (no re-encoding).
- No header is written to the output file.

Stats printed to stdout:
- Unique integers found (across processed, malware==1 rows)
- Duplicate sequences removed
- Non-duplicate lines written
"""

import csv
import sys
from pathlib import Path


def die(msg: str, code: int = 2) -> None:
    print(f"Error: {msg}", file=sys.stderr)
    sys.exit(code)


def main() -> None:
    if len(sys.argv) != 3:
        print("Usage: process_dataset_2.py <input.csv> <output.csv>", file=sys.stderr)
        sys.exit(2)

    input_csv = Path(sys.argv[1])
    output_csv = Path(sys.argv[2])

    if not input_csv.exists():
        die(f"Input file not found: {input_csv}")

    seen_sequences = set()   # dedupe by canonical integer tuple
    unique_ints = set()      # count unique integer values across kept+skipped processed rows
    output_rows = []         # original string cells (trimmed) to write

    duplicates_removed = 0
    processed_rows = 0  # rows that passed malware==1 and basic shape checks

    with input_csv.open("r", newline="") as f:
        reader = csv.reader(f)

        # (a) remove first row (header)
        try:
            _ = next(reader)
        except StopIteration:
            die("CSV is empty")

        for row_num, row in enumerate(reader, start=2):
            if not row:
                continue

            if len(row) < 3:
                die(f"CSV row {row_num} must have at least 3 columns (hash + ints + malware)")

            # (b) malware must be 1
            if row[-1].strip() != "1":
                continue

            seq_cells = row[1:-1]  # ignore hash and malware
            if not seq_cells:
                continue

            # Canonical integer tuple for dedupe + unique-int counting
            try:
                canonical = tuple(int(x.strip()) for x in seq_cells)
            except ValueError:
                die(f"Non-integer value found in sequence at CSV row {row_num}")

            processed_rows += 1
            unique_ints.update(canonical)

            if canonical in seen_sequences:
                duplicates_removed += 1
                continue

            seen_sequences.add(canonical)

            # Write sequence as it appears (we strip whitespace only)
            output_rows.append([x.strip() for x in seq_cells])

    # Write output CSV (no header)
    output_csv.parent.mkdir(parents=True, exist_ok=True)
    with output_csv.open("w", newline="") as f:
        writer = csv.writer(f)
        writer.writerows(output_rows)

    non_duplicate_lines = len(output_rows)
    unique_integer_values = len(unique_ints)

    # Print stats
    print(f"Unique integer values found: {unique_integer_values}")
    print(f"Duplicate sequences removed: {duplicates_removed}")
    print(f"Non-duplicate lines written: {non_duplicate_lines}")


if __name__ == "__main__":
    main()
