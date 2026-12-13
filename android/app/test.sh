#!/usr/bin/env bash
# Runs pure-JVM unit tests (zero Android device or SDK download required).
set -euo pipefail
APP="$(cd "$(dirname "$0")" && pwd -P)"
ROOT="$(cd "$APP/.." && pwd -P)"
H="${HOME:-}"
CAND_TC="$(cd "$ROOT/../.." 2>/dev/null && pwd -P)/swg-toolchain"
JDK="${JDK_HOME:-${JAVA_HOME:-$H/swg-toolchain/jdk17}}"
[ -x "$JDK/bin/javac" ] || JDK="$CAND_TC/jdk17"
if [ ! -x "$JDK/bin/javac" ]; then
  javac_bin="$(command -v javac 2>/dev/null || true)"
  [ -n "$javac_bin" ] && JDK="$(dirname "$(dirname "$javac_bin")")"
fi
[ -x "$JDK/bin/javac" ] || { echo "MISSING JDK javac (set JDK_HOME or JAVA_HOME)" >&2; exit 2; }
WORK_PARENT="$(cd "$ROOT/.." 2>/dev/null && pwd -P)"
export TMPDIR="${TMPDIR:-$WORK_PARENT/.tmp}"
mkdir -p "$TMPDIR"
OUT="$(mktemp -d "$TMPDIR/vpqn_jvm_test.XXXXXX")"
trap 'rm -rf -- "$OUT"' EXIT

"$JDK/bin/javac" -J-Xmx1g -J-Djava.io.tmpdir="$TMPDIR" --release 11 -encoding UTF-8 -d "$OUT" \
  "$APP"/src/com/augmentationai/vpqn/core/*.java \
  "$APP"/test/com/augmentationai/vpqn/test/*.java

"$JDK/bin/java" -Xmx512m -Djava.io.tmpdir="$TMPDIR" -cp "$OUT" com.augmentationai.vpqn.test.VpqnClientTests
