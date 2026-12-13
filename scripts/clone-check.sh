#!/usr/bin/env bash
# Proves a fresh clone of one immutable commit builds and passes vet: catches files hidden by .gitignore.
set -euo pipefail
root=$(git rev-parse --show-toplevel)
rev=$(git -C "$root" rev-parse --verify "${1:-HEAD}^{commit}")
tmp=$(mktemp -d "${TMPDIR:-/tmp}/vpqn-clone.XXXXXX")
trap 'rm -rf "$tmp"' EXIT
git clone -q --no-checkout "$root" "$tmp/r"
git -C "$tmp/r" checkout -q --detach "$rev"
cd "$tmp/r/go"
go build ./... || exit $?
go vet ./... || exit $?
cd "$tmp/r/augshell"
go build ./... || exit $?
go vet ./... || exit $?
echo "clone-check: PASS (${rev:0:7})"
