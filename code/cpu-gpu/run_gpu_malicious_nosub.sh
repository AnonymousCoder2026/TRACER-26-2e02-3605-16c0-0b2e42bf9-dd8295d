#!/bin/bash
set -euo pipefail

SRC_HOST="tracer_cpu_gpu.m"
SRC_METAL="tracer_cpu_gpu.metal"
BIN="tracer_cpu_gpu.bin"
METALLIB="tracer_cpu_gpu.metallib"
TOOLCHAIN="XcodeDefault.xctoolchain"

SCENARIO=""
MALDATASET=""
THREADS=""
DO_COMPILE=0

usage() {
  cat <<EOF
Usage:
  $0 [-c] -m <M>

Description: Uses as input the malicious dataset with no subsequences (80/20 or 20/80) documented in the paper.

Options:
  -c         Compile first, then run
  -m <M>     Malicious dataset distribution (1..2) --> 1 means 80% (train)+20% (test) and 2 means 20% (train)+80% (test)

Resolved files:
  scenario input:   ../../datasets/execution-path-trees/scenario_malicious_nosub_<M>.dat
  malicious input:  ../../datasets/malicious/dataset_malicious_nosub_<M>.dat
EOF
}

# Parse flags
while getopts ":cm:h" opt; do
  case "$opt" in
    c) DO_COMPILE=1 ;;
    m) MALDATASET="$OPTARG" ;;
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
if [[ -z "${MALDATASET}" ]]; then
  echo "[!] Error: missing required option(s)."
  usage
  exit 1
fi

if ! [[ "$MALDATASET" =~ ^[1-2]$ ]]; then
  echo "[!] Error: -m <M> must be 1-2 (got: $MALDATASET)"
  exit 1
fi

INPUT_EXEC="./../../datasets/execution-path-trees/scenario_malicious_nosub_${MALDATASET}.dat"
MALICIOUS="./../../datasets/malicious/dataset_malicious_nosub_${MALDATASET}.dat"

# Compile if requested (-c)
if (( DO_COMPILE == 1 )); then
  # Ensure we use the same toolchain for metal
  METALC="$(xcrun --toolchain "${TOOLCHAIN}" --sdk macosx -find metal 2>/dev/null || true)"
  if [[ -z "${METALC}" ]]; then
    echo "[!] metal compiler not found via xcrun."
    echo "    Try: sudo xcode-select -s /Applications/Xcode.app/Contents/Developer"
    exit 1
  fi

  echo "[*] Compiling Metal kernel -> ${METALLIB}"
  # Compile directly to .metallib (avoids metallib toolchain issues)
  "${METALC}" -O3 "${SRC_METAL}" -o "${METALLIB}"

  echo "[*] Compiling host -> ${BIN}"
  clang -O3 -std=c11 -Wall -Wextra "${SRC_HOST}" -o "${BIN}" \
    -framework Metal -framework Foundation
fi

# Ensure binary exists
if [[ ! -x "./${BIN}" ]]; then
  echo "[!] Error: binary '${BIN}' not found or not executable."
  echo "    Run with: $0 -c -m <1..2>"
  exit 1
fi

# Ensure metallib exists
if [[ ! -f "${METALLIB}" ]]; then
  echo "[!] Error: '${METALLIB}' not found."
  echo "    Run with: $0 -c -m <1..2> "
  exit 1
fi

# Ensure input files exist
if [[ ! -f "${INPUT_EXEC}" ]]; then
  echo "[!] Error: scenario input file not found: ${INPUT_EXEC}"
  exit 1
fi

if [[ ! -f "${MALICIOUS}" ]]; then
  echo "[!] Error: malicious dataset file not found: ${MALICIOUS}"
  exit 1
fi

# Note: current gpu_tracer takes only 2 args; we accept -t for symmetry/validation.
echo "[*] Running: ./${BIN} \"${INPUT_EXEC}\" \"${MALICIOUS}\""
./"${BIN}" "${INPUT_EXEC}" "${MALICIOUS}"
