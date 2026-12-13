<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# AugShell Threat Model (`v0.1.0-alpha`)

## Assets Protected
1. Fleet execution integrity (preventing unauthorized commands, deploys, or APK installs).
2. Post-quantum session confidentiality against harvest-now-decrypt-later adversaries.
3. Audit log integrity (detecting post-compromise tampering or cover-up).
4. Mobile device debug interfaces (eliminating exposed Wi-Fi TCP `:5555` ADB listeners).

## Threats & Mitigations

| Threat | Mitigation in AugShell Phase 1 |
|---|---|
| Static SSH key theft / stale `authorized_keys` | Eliminated: ephemeral 5-15m X.509 certs minted per session; serial revocation checked on handshake. |
| Harvest-now-decrypt-later quantum eavesdropping | Mandatory TLS 1.3 `X25519MLKEM768` + hybrid `ML-KEM-768 + X25519` KEM; classical-only clients fail closed. |
| Compromised agent escalating to root / deploy / `adb install` | (r4: ADB is refused by default until the delivered bytes can be bound to the approved operation) Capability tokens restrict agents to least-privilege scopes; privileged scopes require hardware biometric step-up bound to exact command/APK SHA-256 + 60s TTL + single-use nonce. |
| Replay of captured biometric approval | Single-use 128-bit nonce replay cache + strict `<= 60s` TTL + target node & exact SHA-256 hash binding. |
| Rogue Wi-Fi attacker connecting to ADB `:5555` | Native Auto-ADB binds strictly to `127.0.0.1:<ephemeral>` (non-loopback refused fail-closed) over PQ mTLS. |
| Mid-transfer corruption or dropped mobile connection | Per-chunk SHA-256 + whole-file manifest verification before atomic finalize; resumable partial store. |
| Audit log tampering / deletion | Append-only chained SHA-256 JSONL receipts (`prev_hash -> hash`), `0600` non-symlink file, deterministic `VerifyChain`. |
| Lockout during coordinator outage | Break-Glass Policy: OpenSSH remains untouched and independent as emergency fallback. |

## Explicit Non-Goals & Pre-Audit Disclosure
- AugShell `v0.1.0-alpha` is **pre-external-audit**. Do not replace break-glass OpenSSH or rely on it for regulated/life-safety workloads prior to an independent cryptographic audit.
- Phase 1 ships the pure-Go protocol core, reference CLI/daemon, and full test suite; OS-native Android Keystore / WebAuthn / `augvaultd` IPC adapters land in Phase 2.
