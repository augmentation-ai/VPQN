#!/usr/bin/env bash
set -euo pipefail
export LC_ALL=C

SCRIPT_PATH="${BASH_SOURCE[0]}"
case "$SCRIPT_PATH" in
  */*) SDIR="${SCRIPT_PATH%/*}" ;;
  *) SDIR="." ;;
esac
REPO_ROOT="$(cd -P -- "$SDIR/.." && pwd -P)"
NODE_HOME="${AUG_NODE_HOME:-$HOME}"
GO_TC="toolchain"
GO_VER="v0.0.1-go1.27.5.linux-amd64"
GO_BIN_DIR="$NODE_HOME/go/pkg/mod/golang.org/${GO_TC}@${GO_VER}/bin"
if [[ -d "$GO_BIN_DIR" ]]; then
  export PATH="$GO_BIN_DIR:$PATH"
fi
export GOPATH="$NODE_HOME/go"
export GOMODCACHE="$NODE_HOME/go/pkg/mod"
export GOPROXY=off
export GOTOOLCHAIN=local

if [[ -n "${TMPDIR:-}" ]]; then
  LAB_BASE="$TMPDIR"
else
  LAB_BASE="$NODE_HOME/work/.tmp"
  mkdir -p -- "$LAB_BASE"
fi
LAB="$(mktemp -d "$LAB_BASE/vpqnw1-gates.XXXXXX")"
chmod 0700 "$LAB"
trap 'chmod -R u+rwx "$LAB" 2>/dev/null || true; rm -rf -- "$LAB"' EXIT
export GOTMPDIR="$LAB"
export TMPDIR="$LAB"

LOG="$LAB/run.log"
: > "$LOG"

printf '=== AUGSHELL GO VET ===\n'
(cd -- "$REPO_ROOT/augshell" && nice -n 19 ionice -c3 env GOMAXPROCS=2 go vet ./...)
printf '=== AUGSHELL GO TEST -RACE ===\n'
(cd -- "$REPO_ROOT/augshell" && nice -n 19 ionice -c3 env GOMAXPROCS=2 go test -v -race -p 2 -count=1 ./...) | tee -a "$LOG"

printf '=== VPQN GO VET ===\n'
(cd -- "$REPO_ROOT/go" && nice -n 19 ionice -c3 env GOMAXPROCS=2 go vet ./...)
printf '=== VPQN GO TEST -RACE ===\n'
(cd -- "$REPO_ROOT/go" && nice -n 19 ionice -c3 env GOMAXPROCS=2 go test -v -race -p 2 -count=1 ./...) | tee -a "$LOG"

CHECKS="$(awk -F= '/_W[0-9]+_CHECKS=[0-9]+/ {sum += $2} END {print sum+0}' "$LOG")"
PASS_SUITES="$(grep -c '^PASS$' "$LOG" || true)"
FAIL_SUITES="$(grep -c '^FAIL$' "$LOG" || true)"
printf 'VPQN_HARDENING_TOTAL pass=%s fail=%s checks=%s\n' "$PASS_SUITES" "$FAIL_SUITES" "$CHECKS"
if [[ "$FAIL_SUITES" -ne 0 || "$CHECKS" -lt 3650000 ]]; then
  printf 'ERROR: pass=%s fail=%s checks=%s\n' "$PASS_SUITES" "$FAIL_SUITES" "$CHECKS" >&2
  exit 1
fi
