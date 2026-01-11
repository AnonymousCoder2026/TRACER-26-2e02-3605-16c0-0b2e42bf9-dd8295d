#!/usr/bin/env bash
# run.sh
#
# Wrapper for remove.c
#  - If -c is present: compiles remove.c -> ./remove.bin
#  - Forwards all other args unchanged to ./remove.bin
#
# Examples:
#   ./run.sh -c -i input.txt -o output.txt
#   ./run.sh -i input.txt -o output.txt
#
# Make executable:
#   chmod +x run.sh

set -euo pipefail

SRC="remove.c"
BIN="./remove.bin"
CC="${CC:-cc}"
CFLAGS=(-O2 -std=c11 -Wall -Wextra)

do_compile=0
run_args=()

usage() {
  cat <<EOF
Usage:
  $0 [-c] <args forwarded to ${BIN}>

Options:
  -c         Compile ${SRC} into ${BIN} before running.
  -h,--help  Show this help.

Forwarded args (examples):
  -i input.txt -o output.txt
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    -c)
      do_compile=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      run_args+=("$1")
      shift
      ;;
  esac
done

if [[ $do_compile -eq 1 ]]; then
  if [[ ! -f "$SRC" ]]; then
    echo "[!] Source not found: $SRC" >&2
    exit 1
  fi
  echo "[*] Compiling $SRC -> $BIN"
  "$CC" "${CFLAGS[@]}" -o "$BIN" "$SRC"
fi

if [[ ! -x "$BIN" ]]; then
  echo "[!] Binary not found/executable: $BIN" >&2
  echo "    Run with -c to compile first, e.g.:" >&2
  echo "    $0 -c -i input.txt -o output.txt" >&2
  exit 1
fi

exec "$BIN" "${run_args[@]}"
