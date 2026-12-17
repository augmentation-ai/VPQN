<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# AugShell Architecture

## Package Map (`github.com/augmentation-ai/augshell`, Pure Go 1.27.5 Stdlib)

```text
augshell/
  LICENSE                  # Verbatim GNU AGPL-3.0 text (AGPL-3.0-or-later)
  README.md                # Overview & quickstart
  SPEC.md                  # Wire protocol & security invariants
  THREAT-MODEL.md          # Adversary & mitigation matrix
  ARCHITECTURE.md          # Package layout & roadmap
  SECURITY.md              # Disclosure & pre-audit notice
  CHANGELOG.md             # Release history
  go.mod                   # Zero external dependencies (Go 1.27.5 stdlib only)
  pkg/
    pq/                    # ML-KEM-768 + X25519 hybrid KEM & mandatory X25519MLKEM768 mTLS
    cert/                  # Ephemeral 5-15m CA, clock-skew guard, revocation & auto-rotator
    capability/            # Ed25519-signed least-privilege capability tokens
    biometric/             # 60s TTL, exact command/APK SHA-256 & replay-protected hardware assertions
    audit/                 # Append-only chained SHA-256 JSONL receipt logger & chain verifier
    blake3/                # Pure Go stdlib BLAKE3-256 (official test vectors, hash.Hash)
    transfer/              # Chunked 64 KiB dual SHA-256 + BLAKE3 delta-dedupe, parallel flate & resume
    sandbox/               # os.Root path confinement + hardlink refusal + exec.readonly allowlist + scrubbed env + pgid kill
    vault/                 # Local augvaultd / Hardware Keystore / WebAuthn AF_UNIX & loopback broker
    fleet/                 # VPQN 100.64.0.0/10 fleet manifest validator & vpqn status --json discovery
    adb/                   # Native Auto-ADB over VPQN loopback proxy & adb.* policy gate
    proto/                 # PQ-mTLS augshelld RPC server (strict dual BLAKE3) + parallel multiplexed augsh client
  cmd/
    augsh/                 # Operator & agent CLI (info, cert-demo, hash-cmd, hash-file, hash-blake3, transfer-plan, fleet-check, sandbox-check, audit-verify, adb, exec, transfer)
    augshelld/             # Remote node daemon (serve, check-listen, check-sandbox, strictly non-port-22, OpenSSH side-by-side)
  deploy/
    augshelld.service.example # Hardened reference systemd unit (strictly side-by-side with sshd)
```

## Control & Data Flow
1. **Enrollment / Cert Mint:** Coordinator/vault CA (`pkg/cert`) mints a 5-15m X.509 cert bound to `spiffe://vpqn.local/node/<node-id>`. `AutoRotator` rotates before expiry.
2. **Transport:** `augsh` connects to `augshelld` over mandatory TLS 1.3 `X25519MLKEM768` (`pkg/pq`). Both sides verify peer CA signature, SAN node identity, expiry, and revocation.
3. **Authorization & Step-Up:** Each RPC carries a signed `capability.Token`. If `capability.RequiresBiometric(scope)` is true, `augshelld` also verifies a fresh `biometric.Assertion` (`<= 60s` TTL, unused nonce, exact normalized command/APK SHA-256, matching target node & scope).
4. **Audit:** Every allow and deny decision is committed to the chained SHA-256 JSONL audit log (`pkg/audit`).
5. **Auto-ADB (`augsh adb`):** Opens `127.0.0.1:<ephemeral>`, forwards over PQ mTLS to the device's `augshelld`, and gates `adb.logcat`/`adb.dumpsys` vs biometric-protected `adb.install`/`adb.shell`.
