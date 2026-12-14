<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# AugShell (`augsh` / `augshelld`)

**License:** Dual-licensed: GNU AGPL-3.0-or-later ([LICENSE](./LICENSE)) + Commercial License ([LICENSING.md](./LICENSING.md), matching [VPQN LICENSING.md](https://github.com/augmentation-ai/VPQN/blob/v0.2.0/LICENSING.md)) | **Toolchain:** Pure Go `1.27.4+` stdlib (`0` external dependencies; tested on Go `1.27.5`) | **Version:** `0.2.0` (bundled in [VPQN `v0.2.0`](https://github.com/augmentation-ai/VPQN/releases/tag/v0.2.0), pre-external-audit)

**AugShell** is a post-quantum, ephemeral-certificate, capability-scoped remote shell, resumable content-addressed file transfer, and native Auto-ADB toolkit designed to run over [VPQN](https://github.com/augmentation-ai/VPQN) peer identities -- side-by-side with OpenSSH as an independent break-glass fallback.

## 30-Second Quickstart (Binary Release or From Source)

Download the matching `augshell-v0.2.0-*` archive from [VPQN `v0.2.0`](https://github.com/augmentation-ai/VPQN/releases/tag/v0.2.0), verify against `SHA256SUMS`, and check capabilities:

```bash
ARCH=$([ "$(uname -m)" = "aarch64" ] && echo "aarch64-unknown-linux-gnu" || echo "x86_64-unknown-linux-gnu")
curl -fsSLO "https://github.com/augmentation-ai/VPQN/releases/download/v0.2.0/augshell-v0.2.0-${ARCH}.tar.gz"
curl -fsSLO "https://github.com/augmentation-ai/VPQN/releases/download/v0.2.0/SHA256SUMS"
grep -F "augshell-v0.2.0-${ARCH}.tar.gz" SHA256SUMS | sha256sum -c -
tar -xzf "augshell-v0.2.0-${ARCH}.tar.gz"
"./augshell-v0.2.0-${ARCH}/augsh" info
```

Or build offline from source (requires **Go `1.27.4+`**, zero third-party modules or `go.sum`):

```bash
go vet ./...
go test -race -count=1 ./...
mkdir -p ./dist
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w -buildid=" -o ./dist/ ./cmd/augsh ./cmd/augshelld ./cmd/augsh-ops
./dist/augsh version
```

## Why AugShell

- **Zero static SSH keys, zero port 22, zero `known_hosts`:** Peer identity is authenticated over mandatory TLS 1.3 with hybrid post-quantum **`X25519MLKEM768`** (`crypto/tls` + `crypto/mlkem` FIPS 203 in Go `1.27.4`) bound to VPQN/AugNet node identities and short-lived **5-15 minute auto-rotating ephemeral certificates** minted via the local `augvaultd` / coordinator CA broker (`pkg/vault`).
- **Biometric step-up bound to exact hash + 60s TTL + replay protection:** Routine read-only operations (`exec.readonly`, `fs.read`, `svc.status`, `adb.logcat`, `adb.dumpsys`) rotate silently, while privileged or mutating operations (`fs.put`, `deploy.bundle`, `adb.install`, `adb.shell`, `exec.privileged`) require an Ed25519 hardware/biometric assertion (Hardware Keystore / WebAuthn via `pkg/vault` + `pkg/biometric`) bound strictly to the exact normalized command or APK/bundle SHA-256 hash, a `<= 60s` TTL, and a single-use replay-protected nonce.
- **OS-confined capability sandboxing + immutable SHA-256 audit receipts:** Least-privilege capability tokens enforce explicit per-operation scopes backed by `pkg/sandbox` (`os.Root` path jail refusing symlinks, hardlinks `st_nlink != 1`, FIFOs, and traversal; strict `exec.readonly` binary allowlist; scrubbed minimal environment; process-group timeout termination; bounded output), and every allow/deny decision appends to an immutable chained SHA-256 JSONL audit log (`augsh audit-verify`).
- **Resumable chunked strict dual BLAKE3-256 + SHA-256 delta-dedupe + parallel multiplexed transfer:** Pure-stdlib BLAKE3-256 (`pkg/blake3`, verified against official BLAKE3 test vectors) + SHA-256 deterministic 64 KiB chunking with strict dual verification (`AssembleStrict` / `--require-dual-blake3`), duplicate/present chunk deduplication, parallel multiplexed PQ-mTLS chunk streams (`compress/flate`), and instant resume across Wi-Fi/5G drops (zero external dependencies).
- **Fleet peer discovery & hardened daemon (`pkg/fleet`, `augshelld serve`, `deploy/augshelld.service.example`):** Clean-room VPQN `100.64.0.0/10` fleet registry (`augsh fleet-check`), `vpqn status --json` peer discovery, `augshelld serve` real PQ-mTLS listener with graceful shutdown, and a hardened reference systemd unit that runs strictly side-by-side with OpenSSH.
- **Native Auto-ADB over VPQN (`augsh adb`):** Zero USB cables and zero exposed Wi-Fi `:5555`. Binds strictly to `127.0.0.1:<ephemeral-port>`, tunnels over PQ mTLS to the device's VPQN peer identity, enforces `adb.*` scopes, and requires a 60s APK-SHA-256 biometric assertion for `adb.install`.
- **Break-Glass Policy:** AugShell runs strictly side-by-side with OpenSSH and never disables, replaces, or modifies existing OpenSSH break-glass access.

## Requirements & Quick Start (Offline Pure-Go Build & Test)

Requires **Go `1.27.4`** (no third-party modules or `go.sum` required).

```bash
go vet ./...
go test -race -count=1 ./...
CGO_ENABLED=0 go build ./cmd/augsh ./cmd/augshelld
./augsh info
```

## Live CLI (Phase 5)

```bash
# daemon: leaf certificates come from augvaultd (`AF_UNIX` `0600` socket with `SO_PEERCRED` check; token file must be `0600`/`0400`),
# and certificates auto-rotate every 10 minutes with zero dropped connections.
# Bind strictly to your node's VPQN overlay IP (`100.64.0.0/10`, shown below as `<VPQN_NODE_IP>`).
augshelld serve --listen <VPQN_NODE_IP>:8443 --node-id node-a --sandbox-root /var/lib/augshell/sandbox \
  --vault-unix /run/augshell/vault.sock --vault-token-file /etc/augshell/vault.token \
  --ca-cert /run/augshell/ca.pem --issuer-pub /etc/augshell/issuer.pub --bio-pub /etc/augshell/bio.pub

# client: same vault, scoped capability token + optional 60s biometric step-up
augsh whoami   --addr <VPQN_NODE_IP>:8443 --server-id node-a --vault-unix /run/augshell/vault.sock --vault-token-file ~/.augshell/vault.token \
  --ca-cert /run/augshell/ca.pem --issuer-pub ~/.augshell/issuer.pub
augsh run      --addr <VPQN_NODE_IP>:8443 --server-id node-a --vault-unix ... --vault-token-file ... --ca-cert ... --issuer-pub ... -- uname -a
augsh transfer --addr ... --server-id ... --src ./bundle.tgz --dest incoming/bundle.tgz --scope fs.put --bio-approve
augsh adb      --addr ... --server-id ... --action logcat --listen 127.0.0.1:0
```

## License

AugShell is dual-licensed: free software under the **GNU Affero General Public License v3.0 or later** (`AGPL-3.0-or-later`; see [LICENSE](./LICENSE)), or under an optional commercial license matching [VPQN LICENSING.md](https://github.com/augmentation-ai/VPQN/blob/v0.2.0/LICENSING.md) (see [LICENSING.md](./LICENSING.md)). Every source file carries an `SPDX-License-Identifier: AGPL-3.0-or-later` header. Versions already released under MIT (`v0.1.0-alpha` through `v0.4.0-alpha`) stay MIT for those copies.

## Documentation

- [SPEC.md](./SPEC.md) -- Wire protocol, PQ handshake, ephemeral cert lifecycle, biometric assertion format, capability model, transfer framing, and Auto-ADB tunnel spec.
- [THREAT-MODEL.md](./THREAT-MODEL.md) -- Adversaries, security invariants, and OpenSSH break-glass isolation.
- [ARCHITECTURE.md](./ARCHITECTURE.md) -- Package layout, control/data planes, and Phase 2 hardware integration roadmap.
- [SECURITY.md](./SECURITY.md) -- Pre-external-audit disclosure and vulnerability reporting.
- [CHANGELOG.md](./CHANGELOG.md) -- Release history.
