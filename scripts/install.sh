#!/usr/bin/env bash
set -euo pipefail
here=$(cd -P -- "$(dirname -- "$0")" && pwd)
exec python3 -IB "$here/../python/src/vpqn/cli.py" --install-dir "${PREFIX:-$HOME/.local/bin}" "$@"
