# AugShell (`augshell/`): Post-Quantum Remote Shell & File Transfer

[AugShell](https://github.com/augmentation-ai/VPQN/blob/v0.2.0/augshell/README.md) is bundled directly under `augshell/` as a standalone, zero-third-party-dependency Go `1.27.5+` stdlib sub-package of VPQN, dual-licensed under the **GNU AGPL v3.0 or later** and the Augmentation AI **Commercial License** matching [VPQN LICENSING.md](https://github.com/augmentation-ai/VPQN/blob/v0.2.0/LICENSING.md) (see [augshell/LICENSING.md](https://github.com/augmentation-ai/VPQN/blob/v0.2.0/augshell/LICENSING.md)).

OpenSSH (`sshd.service` on TCP port `22`) is **never** modified, disabled, or replaced; AugShell runs side-by-side as an overlay-only control plane.

## Key Security Properties

- **Mandatory `X25519MLKEM768` PQ-mTLS (`pkg/pq`, `pkg/proto`):** Connects exclusively over TLS 1.3 with hybrid post-quantum key exchange (`crypto/tls` + `crypto/mlkem` FIPS 203). Listeners must bind explicitly to a VPQN overlay IP (`100.64.0.0/10`, default TCP port `8443`) or strict loopback (`127.0.0.1` / `::1`) for self-tests. Wildcard `0.0.0.0` binds, port `22`, and port `5555` are refused fail-closed.
- **`SO_PEERCRED`-Verified Ephemeral Vault & 10-Minute Auto-Rotation (`pkg/vault`, `pkg/cert`):** Leaf certificates are never stored long-term on disk. Both `augshelld` and `augsh` dial the local vault broker over a `0600` symlink-refusing `AF_UNIX` socket (`SO_PEERCRED` UID and parent directory checks on every connection) with `O_NOFOLLOW` descriptor-verified token reads and auto-rotate certificates every 10 minutes with zero dropped connections.
- **Scoped Capabilities & Biometric Step-Up (`pkg/capability`, `pkg/biometric`):** Routine read-only operations (`exec.readonly`, `fs.read`, `svc.status`, `adb.logcat`) run under short-lived signed capability tokens. Mutating or privileged actions (`fs.put`, `deploy.bundle`, `adb.install`, `exec.privileged`) additionally require an Ed25519 biometric/hardware assertion (`<= 60s` TTL, nonce-protected, pinned to exact command bytes or payload BLAKE3-256 hash).
- **Tamper-Evident Hash-Chained Audit Log (`pkg/audit`):** Every allow and deny decision appends a single-line JSON record linked by SHA-256 hash chain; verify integrity anytime with `augsh audit-verify /var/lib/augshell/audit.jsonl`.
- **Dual-Hash Content-Addressed Transfers (`pkg/blake3`, `pkg/transfer`, `pkg/sandbox`):** Pure-stdlib BLAKE3-256 + SHA-256 64 KiB chunk verification (`--require-dual-blake3`) inside `os.Root`-confined sandbox paths refusing symlinks, hardlinks (`st_nlink != 1`), and path traversal.

## Build & Verify Offline (Zero External Dependencies)

```bash
cd augshell
go vet ./...
go test -race -count=1 ./...
mkdir -p ../dist
CGO_ENABLED=0 go build -trimpath -o ../dist/ ./cmd/augsh ./cmd/augshelld ./cmd/augsh-ops
```

## Generic Systemd & Vault Templates (`augshell/deploy/`)

All reference configurations in `augshell/deploy/` use strictly generic placeholders (`<VPQN_NODE_IP>`, `<NODE_ID>`, `/etc/augshell`, `/var/lib/augshell`, `/run/augshell`):

1. Install binaries (`augsh`, `augshelld`, `augsh-ops`) into `/usr/local/bin/` and create a locked service account (`augshell`).
2. Initialize the Ed25519 capability issuer keypair and grants:
   - `augsh-ops init-issuer --out-key /etc/augshell/issuer.key --out-pub /etc/augshell/issuer.pub`
   - Adapt [augshell/deploy/grants.example.json](https://github.com/augmentation-ai/VPQN/blob/v0.2.0/augshell/deploy/grants.example.json) -> `/etc/augshell/grants.json` (`0600`)
   - Adapt [augshell/deploy/fleet.example.json](https://github.com/augmentation-ai/VPQN/blob/v0.2.0/augshell/deploy/fleet.example.json) -> `/etc/augshell/fleet.json` (`0600`)
3. Install [augshell-vault.service.example](https://github.com/augmentation-ai/VPQN/blob/v0.2.0/augshell/deploy/augshell-vault.service.example) and [augshelld.service.example](https://github.com/augmentation-ai/VPQN/blob/v0.2.0/augshell/deploy/augshelld.service.example) (`ProtectSystem=strict`, `ProtectHome=yes`, `NoNewPrivileges=yes`, `CapabilityBoundingSet=`).
4. Verify end-to-end health over VPQN:

```bash
augsh whoami --addr <VPQN_NODE_IP>:8443 --server-id <NODE_ID> \
  --vault-unix /run/augshell/vault.sock --vault-token-file /etc/augshell/vault-operator.token \
  --ca-cert /run/augshell/ca.pem --issuer-pub /etc/augshell/issuer.pub

augsh audit-verify /var/lib/augshell/audit.jsonl
```

## Generic Linux `ts-input` & Firewall Coexistence

When running VPQN (`vpqn0`) concurrently with a stock Tailscale client (`tailscale0`), Tailscale's `ts-input` filter chain drops `100.64.0.0/10` packets arriving on any non-`tailscale0` interface (`iptables -A ts-input -s 100.64.0.0/10 ! -i tailscale0 -j DROP`).

To allow VPQN peers and AugShell without disabling `ts-input`:

1. Insert explicit `RETURN` rules for verified VPQN peer IPs on the VPQN interface ahead of the catch-all `DROP`, plus `100.64.0.0/10` on loopback `lo`.
2. Reconcile automatically across `tailscaled` interface restarts via a `systemd` drop-in (`ExecStartPost`) or periodic health timer so rules survive flushes.
3. Scope host firewall rules (`ufw` or `nftables`) strictly to verified peer IPs on TCP `8443` over `vpqn0`.

See the dry-run reference script [vpqn-firewall-coexistence.sh.example](https://github.com/augmentation-ai/VPQN/blob/v0.2.0/augshell/deploy/vpqn-firewall-coexistence.sh.example).
