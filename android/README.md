# VPQN Standalone Android Client (`com.augmentationai.vpqn`)

Lightweight, pure-native open-source VPQN client for Android (`minSdk 26`, `targetSdk 35`) with post-quantum `X25519MLKEM768` WireGuard transport (`vpqn.aar`), OS split-route `VpnService` (`100.64.0.0/10`), configurable Split-DNS with public-DNS fallback, Wi-Fi/5G roam healing, and zero WebView bloat.

Licensed under **GNU AGPL-3.0-or-later** or an optional **Commercial License** (see [LICENSING.md](../LICENSING.md)).

## Features

- **1-Tap Connect / Disconnect Toggle:** Native dashboard button + persistent notification actions (`Connect`, `Disconnect`, `Heal`), cleanly yielding to any active external VPN.
- **Control URL + Pre-Auth Key / QR Paste Enrollment:** Configure any self-hosted Tailscale-compatible / VPQN coordinator (e.g., `https://vpn.example.com`) with a pre-auth key token or paste a `vpqn://enroll?...` / JSON invite payload directly from clipboard.
- **Live Status Card:** Real-time VPQN IPv4 (`100.x.y.z`), interface (`tun0`), transport path (`P2P Direct` vs `DERP Relay`), Split-DNS / Fallback health (`:53` & DoT `:853`), and `PQ X25519MLKEM768` handshake badge.
- **Peer List & Exit Node Support:** View online/offline mesh peers, transport path, latency, PQ verification status, run per-peer PQ checks, or select an advertised exit node.
- **Persistent Notification Toggle:** Configure persistent status notification visibility when idle; active OS TUN sessions maintain a single Android 14+ compliant `specialUse` foreground service notification.

## Build & Verify Offline

Run from the repository root with `JAVA_HOME` pointing to JDK 17 and `ANDROID_HOME` to the Android SDK with platform 35 and build-tools 35.0.1. The build verifies the pinned library before use.

```bash
# Run pure-JVM unit tests (policy, roam, split-DNS, enrollment & input validation, status formatting)
bash android/app/test.sh

# Build offline unsigned + debug APKs and run aapt2 manifest checks
bash android/app/build.sh
```

The debug APK is for local testing only. The release workflow accepts desktop archives only. The client uses Android's underlying network DNS servers for bootstrap and keeps Cloudflare and Quad9 as fallbacks while socket protection is active.

To rebuild the bundled library from the repository root, set `JAVA_HOME` and `ANDROID_HOME` for JDK 17, Android SDK 35 and NDK 28.1.13356709. Use Go 1.27.5. Run `bash android-aar.sh "$PWD/vpqn.aar"` with a clean committed Go tree. The script records the source tree and SHA-256 in `vpqn.aar.source`. Verify both native libraries before refreshing the bundle.

```bash
set -e
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
for abi in arm64-v8a x86_64; do
  unzip -p vpqn.aar "jni/$abi/libgojni.so" > "$work/$abi.so"
  go version -m "$work/$abi.so"
  govulncheck -mode=binary "$work/$abi.so"
done
gzip -n -9 -c vpqn.aar > android/app/libs/vpqn.aar.gz
sha256sum vpqn.aar > android/app/libs/vpqn.aar.sha256
bash android/app/test.sh
bash android/app/build.sh
```
