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
# Inject android.permission.INTERNET into the AAR AndroidManifest.xml so Android Gradle Plugin
# merges the required socket permission automatically into host apps that embed vpqn.aar.
python3 -I - "$V/out.aar" <<'PY'
import sys, zipfile, xml.etree.ElementTree as ET, os

aar_path = sys.argv[1]
tmp_path = aar_path + ".manifest-patched"
perm_line = '    <uses-permission android:name="android.permission.INTERNET" />\n'

with zipfile.ZipFile(aar_path, "r") as zin, zipfile.ZipFile(tmp_path, "w") as zout:
    saw_manifest = False
    for info in zin.infolist():
        data = zin.read(info.filename)
        if info.filename == "AndroidManifest.xml":
            saw_manifest = True
            text = data.decode("utf-8")
            if "android.permission.INTERNET" not in text:
                idx = text.rfind("</manifest>")
                if idx == -1:
                    raise SystemExit("AndroidManifest.xml missing </manifest> closing tag")
                prefix = text[:idx]
                if not prefix.endswith("\n"):
                    prefix += "\n"
                text = prefix + perm_line + text[idx:]
            # Verify valid XML and android.permission.INTERNET attribute
            root = ET.fromstring(text)
            ns_name = "{http://schemas.android.com/apk/res/android}name"
            perms = [el.attrib.get(ns_name) for el in root.findall("uses-permission")]
            if "android.permission.INTERNET" not in perms:
                raise SystemExit("failed to verify android.permission.INTERNET in AAR AndroidManifest.xml")
            data = text.encode("utf-8")
        zout.writestr(info, data, compress_type=info.compress_type)
    if not saw_manifest:
        raise SystemExit("AndroidManifest.xml missing from built AAR")

os.replace(tmp_path, aar_path)
PY
# Validate: AAR AndroidManifest.xml declares INTERNET, and every expected library is present & clean.
unzip -p "$V/out.aar" AndroidManifest.xml | grep -q 'android.permission.INTERNET' || { echo "missing android.permission.INTERNET in AAR AndroidManifest.xml (stop)"; exit 3; }
for abi in arm64-v8a x86_64; do
  unzip -p "$V/out.aar" "jni/$abi/libgojni.so" > "$V/lib-$abi.so" || { echo "missing jni/$abi/libgojni.so (stop)"; exit 3; }
  [ -s "$V/lib-$abi.so" ] || { echo "empty jni/$abi/libgojni.so (stop)"; exit 3; }
  strings "$V/lib-$abi.so" > "$V/strings-$abi.txt"
  if grep -nE '/srv/|/home/|/Users/|[A-Za-z]:\\Users' "$V/strings-$abi.txt" > "$V/leak-$abi.txt"; then
    echo "build host path in jni/$abi/libgojni.so: $(wc -l < "$V/leak-$abi.txt") line(s) (stop)"; exit 3
  fi
done
# Compile-check the documented INSTALL.md Android quickstart sample against classes.jar inside the built AAR.
unzip -q "$V/out.aar" classes.jar -d "$V" || { echo "missing classes.jar in out.aar (stop)"; exit 3; }
cat > "$V/AarApiSmoke.java" <<'EOF'
import java.io.File;
import vpqn.mobile.Mobile;
public final class AarApiSmoke {
  public static void check(File noBackupFilesDir, String joinKeyOrEmpty) throws Exception {
    File dir = new File(noBackupFilesDir, "vpqn");
    dir.mkdirs();
    String stateDir = dir.getAbsolutePath();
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
# If Android build-tools (aapt2 + d8) and android.jar are available, verify manifest merge + dexing cleanly.
BT_DIR="$(ls -d "$ANDROID_HOME/build-tools/"* 2>/dev/null | sort -V | tail -n1 || true)"
PLAT_JAR="$(ls "$ANDROID_HOME/platforms/"android-*/android.jar 2>/dev/null | sort -V | tail -n1 || true)"
if [ -n "$BT_DIR" ] && [ -x "$BT_DIR/aapt2" ] && [ -x "$BT_DIR/d8" ] && [ -f "$PLAT_JAR" ]; then
  mkdir -p "$V/blank-app/dex"
  unzip -p "$V/out.aar" AndroidManifest.xml > "$V/blank-app/aar-manifest.xml"
  python3 -I - "$V/blank-app/aar-manifest.xml" "$V/blank-app/merged-manifest.xml" <<'PY'
import sys, xml.etree.ElementTree as ET
aar_root = ET.parse(sys.argv[1]).getroot()
ns = "{http://schemas.android.com/apk/res/android}"
perms = [el.attrib.get(ns + "name") for el in aar_root.findall("uses-permission") if el.attrib.get(ns + "name")]
perm_xml = "".join(f'    <uses-permission android:name="{p}" />\n' for p in perms)
host = (
    '<?xml version="1.0" encoding="utf-8"?>\n'
    '<manifest xmlns:android="http://schemas.android.com/apk/res/android"\n'
    '    package="com.example.vpqnsmoke">\n'
    '    <uses-sdk android:minSdkVersion="26" android:targetSdkVersion="35" />\n'
    + perm_xml +
    '    <application android:label="VPQN Smoke" />\n'
    '</manifest>\n'
)
with open(sys.argv[2], "w", encoding="utf-8") as f:
    f.write(host)
PY
  "$BT_DIR/aapt2" link -I "$PLAT_JAR" --manifest "$V/blank-app/merged-manifest.xml" -o "$V/blank-app/smoke.apk" || { echo "aapt2 link blank test app failed (stop)"; exit 3; }
  "$BT_DIR/aapt2" dump badging "$V/blank-app/smoke.apk" | grep -q "uses-permission: name='android.permission.INTERNET'" || { echo "merged blank test APK missing android.permission.INTERNET (stop)"; exit 3; }
  "$BT_DIR/d8" --min-api 26 --lib "$PLAT_JAR" --output "$V/blank-app/dex" "$V/AarApiSmoke.class" "$V/classes.jar" || { echo "d8 dexing of INSTALL.md sample + AAR classes.jar failed (stop)"; exit 3; }
  [ -s "$V/blank-app/dex/classes.dex" ] || { echo "d8 produced empty classes.dex (stop)"; exit 3; }
fi
SUM="$(sha256sum "$V/out.aar" | cut -d' ' -f1)"
mv "$V/out.aar" "$OUT"
printf 'go-tree %s\nsha256 %s\n' "$TREE" "$SUM" > "$OUT.source"
echo "$SUM  $OUT (go tree $TREE)"
