#!/bin/bash
set -euo pipefail

SRC="tracer_cpu_mt.c"
BIN="tracer_cpu_mt.bin"

SCENARIO=""
MALDATASET=""
THREADS=""
DO_COMPILE=0

usage() {
  cat <<EOF
Usage:
  $0 [-c] -m <M> -t <T>

Description: Uses as input the malicious dataset without subsequences (80/20 or 20/80) documented in the paper.

Options:
  -c         Compile first, then run
  -m <M>     Malicious dataset distribution (1..2) --> 1 means 80% (train)+20% (test) and 2 means 20% (train)+80% (test)
  -t <T>     Number of threads (T >= 1)

Resolved files:
  scenario input:   ../../datasets/execution-path-trees/scenario_malicious_nosub_<M>.dat
  malicious input:  ../../datasets/malicious/dataset_malicious_nosub_<M>.dat
EOF
}

# Parse flags
while getopts ":cm:t:h" opt; do
  case "$opt" in
    c) DO_COMPILE=1 ;;
    m) MALDATASET="$OPTARG" ;;
    t) THREADS="$OPTARG" ;;
    h) usage; exit 0 ;;
    :)
      echo "[!] Error: -$OPTARG requires an argument."
      usage
      exit 1
      ;;
    \?)
      echo "[!] Error: unknown option -$OPTARG"
      usage
      exit 1
      ;;
  esac
done

# Require mandatory args
if [[ -z "${MALDATASET}" || -z "${THREADS}" ]]; then
  echo "[!] Error: missing required option(s)."
  usage
  exit 1
fi

if ! [[ "$MALDATASET" =~ ^[1-2]$ ]]; then
  echo "[!] Error: -m <M> must be 1-2 (got: $MALDATASET)"
  exit 1
fi

if ! [[ "$THREADS" =~ ^[0-9]+$ ]]; then
  echo "[!] Error: -t <T> must be an integer (got: $THREADS)"
  exit 1
fi

if (( THREADS < 1 )); then
  echo "[!] Error: -t <T> must be at least 1 (got: $THREADS)"
  exit 1
fi

INPUT_EXEC="./../../datasets/execution-path-trees/scenario_malicious_nosub_${MALDATASET}.dat"
MALICIOUS="./../../datasets/malicious/dataset_malicious_nosub_${MALDATASET}.dat"

# Compile if requested
if (( DO_COMPILE == 1 )); then
  echo "[*] Compiling $SRC -> $BIN"
  clang -O3 -std=c11 -Wall -Wextra -march=armv8.5-a+simd -mcpu=native "$SRC" -o "$BIN" -pthread
fi

# Ensure binary exists
if [[ ! -x "./$BIN" ]]; then
  echo "[!] Error: binary '$BIN' not found or not executable."
  echo "    Run with: $0 -c -m <1..2> -t <>=1"
  exit 1
fi

# Ensure input files exist
if [[ ! -f "$INPUT_EXEC" ]]; then
  echo "[!] Error: scenario input file not found: $INPUT_EXEC"
  exit 1
fi

if [[ ! -f "$MALICIOUS" ]]; then
  echo "[!] Error: malicious dataset file not found: $MALICIOUS"
  exit 1
fi

echo "[*] Running: ./$BIN \"$INPUT_EXEC\" \"$MALICIOUS\" \"$THREADS\""
./"$BIN" "$INPUT_EXEC" "$MALICIOUS" "$THREADS"
