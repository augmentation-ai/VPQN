#!/usr/bin/env bash
# Run a lab suite and keep a receipt: receipts/<UTC time>-<suite>/ with the full log, the
# start and end times, the commit and dirty state, and sha256 of every binary used.
# Usage: lab/receipt.sh e2e-reliability.sh   (on a fresh `lab.sh reset && lab.sh up`)
set -uo pipefail
LAB="$(cd "$(dirname "$0")" && pwd)"; ROOT="$(cd "$LAB/.." && pwd)"
BIN="${VPQN_BIN:-$HOME/vpqn-lab/bin}"; suite="$1"
dir="$ROOT/receipts/$(date -u +%Y%m%dT%H%M%SZ)-${suite%.sh}"; mkdir -p "$dir"
{ echo "suite: $suite"; echo "start_utc: $(date -u +%FT%TZ)"
  echo "commit: $(git -C "$ROOT" rev-parse HEAD)"; echo "dirty_files: $(git -C "$ROOT" status --porcelain -- . ':!receipts' | wc -l)"
  echo "port_offset: ${VPQN_PORT_OFFSET:-0}"; } > "$dir/receipt.txt"
(cd "$BIN" && sha256sum vpqn vpqn-admit vpqn-enroll headscale tailscale tailscaled derper) > "$dir/binaries.sha256"
# Mask addresses and local paths: receipts are committed to a public-bound repository.
"$LAB/$suite" 2>&1 | sed -E -e "s|$ROOT|<repo>|g" -e "s|$HOME|~|g" -e 's/\b([0-9]{1,3}\.){3}[0-9]{1,3}\b/<ip>/g' | tee "$dir/run.log"; rc=${PIPESTATUS[0]}
{ echo "end_utc: $(date -u +%FT%TZ)"; echo "exit_code: $rc"
  echo "result: $(grep -E 'RESULT' "$dir/run.log" | tail -1)"; } >> "$dir/receipt.txt"
(cd "$dir" && sha256sum run.log binaries.sha256 > SHA256SUMS)
echo "receipt: $dir"; exit "$rc"
