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
  $0 [-c] -s <N> -m <M> -t <T>

Options:
  -c         Compile first, then run
  -s <N>     Scenario number (1..3)
  -m <M>     Malicious dataset number (1..2)
  -t <T>     Number of threads (T >= 1)

Resolved files:
  scenario input:   ../../datasets/execution-path-trees/scenario_<N>.dat
  malicious input:  ../../datasets/malicious/dataset_<M>.dat
EOF
}

# Parse flags
while getopts ":cs:m:t:h" opt; do
  case "$opt" in
    c) DO_COMPILE=1 ;;
    s) SCENARIO="$OPTARG" ;;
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
if [[ -z "${SCENARIO}" || -z "${MALDATASET}" || -z "${THREADS}" ]]; then
  echo "[!] Error: missing required option(s)."
  usage
  exit 1
fi

# Validate numeric ranges
if ! [[ "$SCENARIO" =~ ^[1-3]$ ]]; then
  echo "[!] Error: -s <N> must be 1-3 (got: $SCENARIO)"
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

INPUT_EXEC="./../../datasets/execution-path-trees/scenario_${SCENARIO}.dat"
MALICIOUS="./../../datasets/malicious/dataset_${MALDATASET}.dat"

# Compile if requested
if (( DO_COMPILE == 1 )); then
  echo "[*] Compiling $SRC -> $BIN"
  clang -O3 -std=c11 -Wall -Wextra -march=armv8.5-a+simd -mcpu=native "$SRC" -o "$BIN" -pthread
fi

# Ensure binary exists
if [[ ! -x "./$BIN" ]]; then
  echo "[!] Error: binary '$BIN' not found or not executable."
  echo "    Run with: $0 -c -s <1..3> -m <1..2> -t <>=1"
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
