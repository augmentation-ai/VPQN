#!/usr/bin/env bash
# Builds vpqn.aar (Android library) from go/mobile with gomobile.
# x/mobile is added in a scratch copy so the repo's go.mod stays pinned to
# Tailscale's dependency versions. Needs: Go 1.27.4, JDK 17, Android SDK + NDK.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
OUT="${1:-$PWD/vpqn.aar}"
: "${ANDROID_HOME:?set ANDROID_HOME to the Android SDK}" "${JAVA_HOME:?set JAVA_HOME to a JDK 17}"
export ANDROID_NDK_HOME="${ANDROID_NDK_HOME:-$ANDROID_HOME/ndk/28.1.13356709}"
export GOTOOLCHAIN=local GOFLAGS=-p=4
GOBIN="${GOBIN:-$HOME/.cache/vpqn-gobin}"; export GOBIN
export PATH="$GOBIN:$JAVA_HOME/bin:$PATH"
# Private scratch (mkdtemp: 0700, owned by us) directly under /tmp: Go records
# gomobile's replace target in the library, so the path must say nothing about
# the build host. The library is validated before it is published to OUT.
W="$(mktemp -d /tmp/vpqn-aar.XXXXXXXX)"   # source only (small)
V="$(mktemp -d)"                            # build output and checks (large; TMPDIR)
trap 'rm -rf "$W" "$V"' EXIT
# Build exactly one immutable committed go/ tree, and record its exact tree SHA:
# the pre-ship gate only accepts a library whose recorded tree matches the gated commit.
[ -z "$(git -C "$HERE" status --porcelain -- go)" ] || { echo "go/ has uncommitted changes: commit first (stop)"; exit 3; }
REV="$(git -C "$HERE" rev-parse --verify "${REV:-HEAD}^{commit}")"
TREE="$(git -C "$HERE" rev-parse --verify "${REV}:go")"
git -C "$HERE" archive "$REV" go | tar -x -C "$W" --strip-components=1
cd "$W"
go install golang.org/x/mobile/cmd/gomobile@v0.0.0-20261202152028-1141fba19917 golang.org/x/mobile/cmd/gobind@v0.0.0-20261202152028-1141fba19917
go get golang.org/x/mobile/bind@v0.0.0-20261202152028-1141fba19917
gomobile bind -target=android/arm64,android/amd64 -androidapi 26 -javapkg vpqn \
  -trimpath -ldflags='-s -w' -o "$V/out.aar" ./mobile
# Validate: every expected library present, each scanned in full (no early-exit pipes).
for abi in arm64-v8a x86_64; do
  unzip -p "$V/out.aar" "jni/$abi/libgojni.so" > "$V/lib-$abi.so" || { echo "missing jni/$abi/libgojni.so (stop)"; exit 3; }
  [ -s "$V/lib-$abi.so" ] || { echo "empty jni/$abi/libgojni.so (stop)"; exit 3; }
  strings "$V/lib-$abi.so" > "$V/strings-$abi.txt"
  if grep -nE '/srv/|/home/|/Users/|[A-Za-z]:\\Users' "$V/strings-$abi.txt" > "$V/leak-$abi.txt"; then
    echo "build host path in jni/$abi/libgojni.so: $(wc -l < "$V/leak-$abi.txt") line(s) (stop)"; exit 3
  fi
done
# Compile-check the documented Android quickstart API against classes.jar inside the built AAR.
unzip -q "$V/out.aar" classes.jar -d "$V" || { echo "missing classes.jar in out.aar (stop)"; exit 3; }
cat > "$V/AarApiSmoke.java" <<'EOF'
import vpqn.mobile.Mobile;
public final class AarApiSmoke {
  public static void check(String stateDir, String joinKeyOrEmpty) throws Exception {
    Mobile.start(stateDir, "https://coord.example.com", joinKeyOrEmpty, "android-phone", "");
    String h = Mobile.healthJSON();
    String d = Mobile.devicesJSON(true);
    String doc = Mobile.doctorJSON();
    Mobile.stop();
    Mobile.leave();
    Mobile.forget(stateDir);
    if (h == null || d == null || doc == null) throw new IllegalStateException();
  }
}
EOF
javac -cp "$V/classes.jar" -d "$V" "$V/AarApiSmoke.java" || { echo "AAR API compile check failed (stop)"; exit 3; }
SUM="$(sha256sum "$V/out.aar" | cut -d' ' -f1)"
mv "$V/out.aar" "$OUT"
printf 'go-tree %s\nsha256 %s\n' "$TREE" "$SUM" > "$OUT.source"
echo "$SUM  $OUT (go tree $TREE)"
