#!/usr/bin/env bash
# Offline Android SDK build for standalone VPQN client (com.augmentationai.vpqn).
# Outputs both unsigned aligned APK and TEST-ONLY debug-signed APK, then runs aapt2 checks.
set -euo pipefail

APP="$(cd "$(dirname "$0")" && pwd -P)"
ROOT="$(cd "$APP/.." && pwd -P)"
H="${HOME:-}"
CAND_TC="$(cd "$ROOT/../.." 2>/dev/null && pwd -P)/swg-toolchain"
TC="${SWG_TOOLCHAIN:-$H/swg-toolchain}"
[ -d "$TC" ] || TC="$CAND_TC"
JDK="${JAVA_HOME:-$TC/jdk17}"
[ -x "$JDK/bin/javac" ] || JDK="$(dirname "$(dirname "$(command -v javac)")")"
SDK="${ANDROID_HOME:-$TC/android-sdk}"
BT="$SDK/build-tools/35.0.1"
PLATFORM="$SDK/platforms/android-35/android.jar"

for t in "$JDK/bin/javac" "$JDK/bin/keytool" "$BT/aapt2" "$BT/d8" "$BT/zipalign" "$BT/apksigner" "$PLATFORM"; do
  [ -e "$t" ] || { echo "MISSING toolchain tool: $t" >&2; exit 2; }
done

AAR="$APP/libs/vpqn.aar"
AAR_GZ="$APP/libs/vpqn.aar.gz"
PIN="$APP/libs/vpqn.aar.sha256"
[ -f "$PIN" ] || { echo "MISSING: $PIN" >&2; exit 2; }
if [ ! -f "$AAR" ]; then
  [ -f "$AAR_GZ" ] || { echo "MISSING: $AAR or $AAR_GZ" >&2; exit 2; }
fi

VER="$(grep -o 'versionName="[^"]*"' "$APP/AndroidManifest.xml" | cut -d\" -f2)"
WORK_PARENT="$(cd "$ROOT/.." 2>/dev/null && pwd -P)"
WORK_TMP="${TMPDIR:-$WORK_PARENT/.tmp}"
mkdir -p "$WORK_TMP"
export JAVA_HOME="$JDK" PATH="$JDK/bin:$PATH"
BUILD_ROOT="${VPQN_BUILD_OUT:-$APP/out}"
mkdir -p "$BUILD_ROOT"
B="$(mktemp -d "$WORK_TMP/vpqn_apk_build.XXXXXX")"
trap 'rm -rf -- "$B"' EXIT
mkdir -p "$B/gen" "$B/classes" "$B/dex" "$B/aar" "$B/apicheck"

AAR_USE="$AAR"
if [ ! -f "$AAR_USE" ]; then
  AAR_USE="$B/vpqn.aar"
  gzip -dc "$AAR_GZ" > "$AAR_USE"
fi
[ "$(sha256sum "$AAR_USE" | cut -c1-64)" = "$(cut -c1-64 "$PIN")" ] || {
  echo "WRONG AAR: vpqn.aar checksum mismatch against vpqn.aar.sha256" >&2; exit 2
}

python3 -I -c 'import sys, zipfile; zipfile.ZipFile(sys.argv[1]).extractall(sys.argv[2])' "$AAR_USE" "$B/aar"

echo "== aapt2 compile"
"$BT/aapt2" compile --dir "$APP/res" -o "$B/res.zip"

echo "== aapt2 link"
"$BT/aapt2" link -I "$PLATFORM" --manifest "$APP/AndroidManifest.xml" \
  --java "$B/gen" -o "$B/base.apk" "$B/res.zip"

echo "== javac --release 11"
find "$APP/src" "$B/gen" -name '*.java' | sort > "$B/sources.txt"
"$JDK/bin/javac" -J-Xmx1g -J-Djava.io.tmpdir="$WORK_TMP" --release 11 \
  -classpath "$PLATFORM:$B/aar/classes.jar" -proc:none -encoding UTF-8 -Werror -d "$B/classes" @"$B/sources.txt"

echo "== javac android.jar API check"
"$JDK/bin/javac" -J-Xmx1g -J-Djava.io.tmpdir="$WORK_TMP" -source 8 -target 8 \
  -bootclasspath "$PLATFORM:$BT/core-lambda-stubs.jar" -classpath "$B/aar/classes.jar" \
  -proc:none -Xlint:-options -encoding UTF-8 -nowarn -d "$B/apicheck" @"$B/sources.txt"

echo "== d8"
find "$B/classes" -name '*.class' | sort > "$B/classes.txt"
"$BT/d8" -JXmx1g -JDjava.io.tmpdir="$WORK_TMP" --release --min-api 26 --lib "$PLATFORM" \
  --output "$B/dex" @"$B/classes.txt" "$B/aar/classes.jar"

echo "== package APK + jni/libgojni.so"
python3 -I - "$B/base.apk" "$B/dex/classes.dex" "$B/unaligned.apk" "$B/aar/jni" <<'PY'
import sys, zipfile, os
src, dex, dst, aar_jni = sys.argv[1:5]
with zipfile.ZipFile(src) as zin, zipfile.ZipFile(dst, "w") as zout:
    for info in zin.infolist():
        zout.writestr(info, zin.read(info.filename), compress_type=info.compress_type)
    zout.write(dex, "classes.dex", compress_type=zipfile.ZIP_DEFLATED)
    for abi in ("arm64-v8a", "x86_64"):
        so = os.path.join(aar_jni, abi, "libgojni.so")
        assert os.path.isfile(so), f"missing {so}"
        zout.write(so, f"lib/{abi}/libgojni.so", compress_type=zipfile.ZIP_DEFLATED)
PY

echo "== zipalign"
UNSIGNED="$BUILD_ROOT/vpqn-android-$VER-unsigned.apk"
"$BT/zipalign" -p -f 4 "$B/unaligned.apk" "$UNSIGNED"

DEBUG_APK="$BUILD_ROOT/vpqn-android-$VER-debug.apk"
KS="$B/test-only-debug.keystore"
KSPASS="$B/test-only-debug.pass"
printf 'test-only-debug-pass' > "$KSPASS"
"$JDK/bin/keytool" -genkeypair -keystore "$KS" -storepass:file "$KSPASS" -keypass:file "$KSPASS" \
  -alias vpqndebug -keyalg RSA -keysize 3072 -validity 3650 \
  -dname "CN=VPQN Open Source TEST ONLY Debug, O=VPQN Contributors" >/dev/null 2>&1

"$BT/apksigner" -JXmx512m sign --ks "$KS" --ks-pass "file:$KSPASS" --ks-key-alias vpqndebug \
  --out "$DEBUG_APK" "$UNSIGNED"
rm -f "$DEBUG_APK.idsig"
"$BT/apksigner" -JXmx512m verify --print-certs "$DEBUG_APK" | grep -E "Signer #1 certificate (DN|SHA-256)"

echo "UNSIGNED_APK=$UNSIGNED sha256=$(sha256sum "$UNSIGNED" | cut -d' ' -f1)"
echo "DEBUG_APK=$DEBUG_APK sha256=$(sha256sum "$DEBUG_APK" | cut -d' ' -f1)"

bash "$ROOT/tools/aapt2_verify.sh" "$DEBUG_APK"
