#!/usr/bin/env bash
# Manifest, native libs, and zero-WebView bytecode verification via aapt2 & dexdump.
set -euo pipefail

APK="${1:-}"
[ -n "$APK" ] && [ -f "$APK" ] || { echo "usage: $0 PATH_TO_APK" >&2; exit 2; }

ROOT="$(cd "$(dirname "$0")/.." && pwd -P)"
H="${HOME:-}"
CAND_TC="$(cd "$ROOT/../.." 2>/dev/null && pwd -P)/swg-toolchain"
SDK="${ANDROID_HOME:-$H/swg-toolchain/android-sdk}"
[ -d "$SDK" ] || SDK="$CAND_TC/android-sdk"
BT="$SDK/build-tools/35.0.1"
AAPT2="$BT/aapt2"
DEXDUMP="$BT/dexdump"

badging="$("$AAPT2" dump badging "$APK")"
xml="$("$AAPT2" dump xmltree "$APK" --file AndroidManifest.xml)"

grep -q "package: name='com.augmentationai.vpqn'" <<< "$badging" || { echo "FAIL: wrong package name" >&2; exit 1; }
grep -q "minSdkVersion:'26'" <<< "$badging" || { echo "FAIL: missing minSdkVersion 26" >&2; exit 1; }
grep -q "targetSdkVersion:'35'" <<< "$badging" || { echo "FAIL: missing targetSdkVersion 35" >&2; exit 1; }
grep -q "android.permission.BIND_VPN_SERVICE" <<< "$xml" || { echo "FAIL: missing BIND_VPN_SERVICE" >&2; exit 1; }
grep -q "android.permission.FOREGROUND_SERVICE_SPECIAL_USE" <<< "$xml" || { echo "FAIL: missing FOREGROUND_SERVICE_SPECIAL_USE" >&2; exit 1; }
grep -q "android.app.PROPERTY_SPECIAL_USE_FGS_SUBTYPE" <<< "$xml" || { echo "FAIL: missing PROPERTY_SPECIAL_USE_FGS_SUBTYPE" >&2; exit 1; }
grep -q "android.net.VpnService" <<< "$xml" || { echo "FAIL: missing VpnService intent filter" >&2; exit 1; }

# Verify BootReceiver is NOT exported (android:exported=false)
if ! awk -v full_br="com.augmentationai.vpqn.BootReceiver" '
  /A:.*:name\(.*\)=/ && (index($0, "\".BootReceiver\"") || index($0, "\"" full_br "\"")) { in_br=1; saw_false=0; next }
  in_br && /E: (receiver|service|activity|provider)/ { exit (saw_false ? 0 : 1) }
  in_br && /A:.*:exported\(.*\)=.*(false|0x0)/ { saw_false=1 }
  END { exit (saw_false ? 0 : 1) }
' <<< "$xml"; then
  echo "FAIL: BootReceiver must have android:exported=false" >&2
  exit 1
fi

unzip -Z1 "$APK" | grep -qx "lib/arm64-v8a/libgojni.so" || { echo "FAIL: missing arm64-v8a libgojni.so" >&2; exit 1; }
unzip -Z1 "$APK" | grep -qx "lib/x86_64/libgojni.so" || { echo "FAIL: missing x86_64 libgojni.so" >&2; exit 1; }

# Verify zero WebView / browser bloat in compiled DEX
T="$(mktemp -d "${TMPDIR:-/tmp}/vpqn_dexcheck.XXXXXX")"
trap 'rm -rf -- "$T"' EXIT
unzip -q -o "$APK" classes.dex -d "$T"
if "$DEXDUMP" -f "$T/classes.dex" | grep -q "android/webkit/WebView"; then
  echo "FAIL: WebView found in classes.dex (must be zero WebView bloat)" >&2
  exit 1
fi

echo "AAPT2_VERIFY_PASS pkg=com.augmentationai.vpqn targetSdk=35 minSdk=26 specialUseFGS=ok zeroWebView=ok"
