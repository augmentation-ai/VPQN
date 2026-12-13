# Security & Hardening Notes

1. **Zero Telemetry / Zero Hardcoded Coordinators:** All control-plane URLs, pre-auth keys, and optional Split-DNS / DoT endpoints are configured explicitly by the user or imported via QR/URI invite (`vpqn://enroll?...`). No internal endpoints, keys, or tracking SDKs exist in the APK.
2. **Split-Route Only (`100.64.0.0/10`):** The VPN tunnel adds only the RFC 6598 CGNAT mesh route and rejects `0.0.0.0/0` / `::/0` full-device traffic hijacking unless an authorized mesh exit node is explicitly selected inside the Go engine.
3. **Socket Loop Defense:** Control and encrypted overlay sockets are protected via `VpnService.protect(fd)` registered with `vpqn.mobile.Mobile.setSocketProtector`, preventing routing loops over `tun0`, while non-VPN underlay DNS servers are supplied via `Mobile.setBootstrapDNS`.
4. **Post-Quantum Verification (`X25519MLKEM768`):** The UI displays a verified PQ badge strictly when the local node's live session reports `post-quantum` encryption or a bounded 24-hour handshake check (`Mobile.pqCheckJSON`) succeeds against the peer's current node key.
5. **External VPN Yield:** If another Android VPN holds `TRANSPORT_VPN`, `VpqnVpnService` yields cleanly rather than fighting for the TUN slot and falls back to userspace mesh operation when desired.
