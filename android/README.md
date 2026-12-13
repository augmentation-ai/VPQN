# VPQN Standalone Android Client (`com.augmentationai.vpqn`)

Lightweight, pure-native open-source VPQN client for Android (`minSdk 26`, `targetSdk 35`) with post-quantum `X25519MLKEM768` WireGuard transport (`vpqn.aar`), OS split-route `VpnService` (`100.64.0.0/10`), configurable Split-DNS with public-DNS fallback, Wi-Fi/5G roam healing, and zero WebView bloat.

Licensed under **GNU AGPL-3.0-or-later** or an optional **Commercial License** (see [LICENSING.md](LICENSING.md)).

## Features

- **1-Tap Connect / Disconnect Toggle:** Native dashboard button + persistent notification actions (`Connect`, `Disconnect`, `Heal`), cleanly yielding to any active external VPN.
- **Control URL + Pre-Auth Key / QR Paste Enrollment:** Configure any self-hosted Tailscale-compatible / VPQN coordinator (e.g., `https://vpn.example.com`) with an auth key (`tskey-auth-...`) or paste a `vpqn://enroll?...` / JSON invite payload directly from clipboard.
- **Live Status Card:** Real-time VPQN IPv4 (`100.x.y.z`), interface (`tun0`), transport path (`P2P Direct` vs `DERP Relay`), Split-DNS / Fallback health (`:53` & DoT `:853`), and `PQ X25519MLKEM768` handshake badge.
- **Peer List & Exit Node Support:** View online/offline mesh peers, transport path, latency, PQ verification status, run per-peer PQ checks, or select an advertised exit node.
- **Persistent Notification Toggle:** Configure persistent status notification visibility when idle; active OS TUN sessions maintain a single Android 14+ compliant `specialUse` foreground service notification.

## Build & Verify Offline

```bash
# Run pure-JVM unit tests (policy, roam, split-DNS, enrollment & input validation, status formatting)
bash app/test.sh

# Build offline unsigned + debug APKs and run aapt2 manifest checks
bash app/build.sh

# Run strict public-scrub audit across source + built APK
bash tools/scrub_gate.sh app/out/vpqn-android-1.0.0-debug.apk

# Full offline verification suite (unit tests, APK build, aapt2, scrub, APPLY/ROLLBACK, mutants)
bash tools/run_all.sh
```
