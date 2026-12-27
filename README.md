# VPQN: Virtual Post-Quantum Network

[![VPQN v0.2.1](https://img.shields.io/badge/VPQN-v0.2.1-1967ac.svg)](https://github.com/augmentation-ai/VPQN/releases/tag/v0.2.1)
[![Verification Briefs](https://img.shields.io/badge/Verification-Briefs-1967ac.svg)](https://augmentationai.com/security/#verification)

[Linux quickstart](#linux-quickstart) | [Read the pre-audit limitations](SECURITY.md)

**Connect the devices you manage.** Run the coordinator and relays yourself, join from the Android client and use AugShell for remote commands or file transfers.

VPQN adds hybrid post-quantum TLS between VPQN peers (`X25519MLKEM768`) plus standalone **AugShell** (`augsh` / `augshelld`) for passwordless ephemeral-cert remote execution & chunked resumable transfers. Stock Tailscale clients can join the same network over WireGuard. See [protocol details](DESIGN.md), [AugShell deployment](https://github.com/augmentation-ai/VPQN/blob/v0.2.1/docs/AUGSHELL.md), and [lab results](BUILD-LOG.md).

**v0.2.1 is pre-audit open-source release candidate software.** See [SECURITY.md](SECURITY.md) before production deployment.

> Star **Building a self-hosted post-quantum mesh?** Please [**drop us a star on GitHub**](https://github.com/augmentation-ai/VPQN) - it helps other builders discover VPQN and AugShell.

## Choose a component

| Component | Purpose | First local check |
| --- | --- | --- |
| VPQN v0.2.1 | Connect devices over a self-hosted mesh. | `vpqn --help` |
| AugShell v0.2.1 | Run approved remote commands and transfer files. | `augsh info` |

The Waves 1-42 rollup uses Go 1.27.5. Both projects are pre-external-audit. Review [security boundaries](SECURITY.md) before connecting devices.

## Try both clients on Linux

```bash
set -eu
# 1. Install VPQN CLI (Linux x86_64; see INSTALL.md for arm64, macOS, Windows & SHA256SUMS check)
mkdir -p "$HOME/.vpqn" "$HOME/.local/bin" && cd "$HOME/.vpqn"
base="https://github.com/augmentation-ai/VPQN/releases/download/v0.2.1"
curl -fsSLO "$base/SHA256SUMS"
echo "e15e663955bd6281198e7004d308672835ea81492b75c525f0b22b3f7950094b  SHA256SUMS" | sha256sum -c -
pkg="vpqn-v0.2.1-x86_64-unknown-linux-gnu" && curl -fsSLO "$base/$pkg.tar.gz"
grep -F "  $pkg.tar.gz" SHA256SUMS | sha256sum -c -
tar -xzf "$pkg.tar.gz" && install -Dm755 "$pkg/vpqn" "$HOME/.local/bin/vpqn"

# 2. Install AugShell CLI & daemon side-by-side (zero third-party Go dependencies)
as_pkg="augshell-v0.2.1-x86_64-unknown-linux-gnu" && curl -fsSLO "$base/$as_pkg.tar.gz"
grep -F "  $as_pkg.tar.gz" SHA256SUMS | sha256sum -c -
tar -xzf "$as_pkg.tar.gz" && install -Dm755 "$as_pkg/augsh" "$HOME/.local/bin/augsh" && install -Dm755 "$as_pkg/augshelld" "$HOME/.local/bin/augshelld"

# 3. Verify locally without joining a network yet
"$HOME/.local/bin/vpqn" --help && "$HOME/.local/bin/augsh" info
```

## Where the mesh fits

These are application demos from the wider Augmentation AI stack. They illustrate how devices could share work. Neither film is a protocol test.

## Demo showcase

[![Six models repair one Rust bug](https://i.ytimg.com/vi/JrXZK6kx014/hqdefault.jpg)](https://youtu.be/JrXZK6kx014)

**[Six models repair one Rust bug](https://youtu.be/JrXZK6kx014)**  
Augur, Neon, MiniMax, Z.ai, Astra and DeepSeek work through a packet rollover bug. Follow a changed rule into the fix, 12 passing tests and an independent check of 458,752 cases.

[![One bakery, four assistants](https://i.ytimg.com/vi/M8pCfC6Hpy8/hqdefault.jpg)](https://youtu.be/M8pCfC6Hpy8)

**[One bakery, four assistants](https://youtu.be/M8pCfC6Hpy8)**  
Save a flower preference and a flour order, change both, then open a fresh chat. Watch it find white orchids and Valley Flour and decline to invent a phone number.

[Original v0.1.0 Live Hub Demo](https://github.com/augmentation-ai/augmem/releases/download/v0.1.0/augmem-v0.1.0-live-hub-demo.mp4) | Three clients share a store and revisit a decision.

The films replay isolated work in the Console. The bakery uses synthetic data and a relevance filter. Reminders, messages, sign-in and the device map are illustrations. The Rust repair is a learning candidate. The films do not measure network speed or train model weights.

If this saves you setup time, [star VPQN on GitHub](https://github.com/augmentation-ai/VPQN) and share your use case.

## Linux quickstart

Use two Linux x86_64 clients. Replace all example domains and addresses with your own.

1. **Start your coordinator.** Follow the [Headscale setup](SELFHOST.md#2-configure-the-coordinator-headscale). Set your HTTPS URL, point the relay map at your servers and leave upstream relay URLs empty.
2. **Start your relay.** Run [derper and vpqn-admit](SELFHOST.md#3-deploy-a-fail-closed-relay-derper--vpqn-admit) on the relay host. Configure your own hostname, certificate and coordinator verification URL. Use only the regions you operate in the map.
3. **Join two clients.** Install the CLI below on both machines. Create a separate single-use key for each client on your coordinator just before joining. Follow [Join both clients](#join-both-clients) and leave each process running.
4. **Verify the connection.** Run [the peer check](#verify-a-hybrid-handshake-over-a-relay) from a second terminal. Check the negotiated protocol and path separately.

### Install

Use Bash on x86_64 Linux with curl, tar, gzip, sha256sum and cmp. If needed, install prerequisites as root on Debian or Ubuntu.

```bash
apt-get update && apt-get install -y --no-install-recommends ca-certificates curl tar gzip diffutils
```

As your regular user, download the Linux archive from the [GitHub release](https://github.com/augmentation-ai/VPQN/releases/tag/v0.2.1), check the archive against [SHA256SUMS](https://github.com/augmentation-ai/VPQN/releases/download/v0.2.1/SHA256SUMS) and install the CLI.

```bash
(mkdir -p "$HOME/.vpqn" && cd "$HOME/.vpqn" && base=https://github.com/augmentation-ai/VPQN/releases/download/v0.2.1 && pkg=vpqn-v0.2.1-x86_64-unknown-linux-gnu && curl -fsSLO "$base/$pkg.tar.gz" && curl -fsSLO "$base/SHA256SUMS" && echo "e15e663955bd6281198e7004d308672835ea81492b75c525f0b22b3f7950094b  SHA256SUMS" | sha256sum -c - && grep -F "  $pkg.tar.gz" SHA256SUMS | sha256sum -c - && tar -xzf "$pkg.tar.gz" && install -Dm755 "$pkg/vpqn" "$HOME/.local/bin/vpqn")
```

### Try it

List the available commands without joining a network.

```bash
"$HOME/.local/bin/vpqn" --help
```

### Check the evidence

Recheck the downloaded archive and compare the installed executable with its contents.

```bash
(cd "$HOME/.vpqn" && grep -F '  vpqn-v0.2.1-x86_64-unknown-linux-gnu.tar.gz' SHA256SUMS | sha256sum -c - && tar -xOf vpqn-v0.2.1-x86_64-unknown-linux-gnu.tar.gz vpqn-v0.2.1-x86_64-unknown-linux-gnu/vpqn | cmp - "$HOME/.local/bin/vpqn")
```

### Join both clients

On each client, set `CONTROL_URL` to your coordinator's HTTPS URL and `NODE_NAME` to a distinct name such as `client-a` or `client-b`. Use a private `join-key.txt` file with mode `0600` for that device. See [client setup](INSTALL.md) for other platforms.

```bash
install -d -m 700 "$HOME/.local/share/vpqn" && "$HOME/.local/bin/vpqn" up --dir "$HOME/.local/share/vpqn" --control "${CONTROL_URL:?Set your coordinator URL}" --authkey-file ./join-key.txt --hostname "${NODE_NAME:?Set a unique client name}" --pq require
```

### Verify a hybrid handshake over a relay

On client A, set `PEER` to client B's mesh IPv4 address. Run the following in a second terminal. For a relay test, use a pair with a known relayed path as in the [two-region lab](https://github.com/augmentation-ai/VPQN/blob/v0.2.1/lab/e2e.sh).

```bash
"$HOME/.local/bin/vpqn" devices --dir "$HOME/.local/share/vpqn" --probe && "$HOME/.local/bin/vpqn" pqcheck --dir "$HOME/.local/share/vpqn" "${PEER:?Set PEER to your relayed peer address}:8443"
```

Confirm `"pq": true` and `X25519MLKEM768` in the handshake response. For the relay test, also confirm `"path": "relay"` for client B and check the relay region. A direct path does not demonstrate relay traversal. See the [lab checks](https://github.com/augmentation-ai/VPQN/blob/v0.2.1/lab/e2e.sh) and [setup guide for additional platforms](INSTALL.md).

## Scale & Security Posture

| Property | Measured / Verified Behavior |
|---|---|
| **Post-quantum transport** | Hybrid `ML-KEM-768 + X25519` WireGuard on compatible clients and `X25519MLKEM768` post-quantum TLS (`--pq require`) |
| **Relay admission** | Self-hosted `derper` + fail-closed `vpqn-admit` cache survives coordinator outages while refusing revoked keys |
| **Zero third-party relays** | Configure Headscale with your own DERP map and no upstream relay URLs |
| **Embeddable runtime** | User-space `tsnet` CLI (`vpqn`) + Android `vpqn.aar` & native VPN client (`android/`) - no root VPN driver required |
| **Post-quantum remote execution (`augshell/`)** | Pure Go `1.27.5+` stdlib (`0` third-party deps): `X25519MLKEM768` mTLS, `AF_UNIX` `SO_PEERCRED` 10-min auto-rotating ephemeral certs, capability scopes + hardware biometric step-up, SHA-256 hash-chained audit log |
| **Release gate** | `scripts/preship.sh --root` (`go vet`, full `go test`, standalone boundary, bound `.aar` parity) |

## AugShell: Post-Quantum mTLS Remote Shell & File Transfer (`augshell/`)

VPQN `v0.2.1` ships [AugShell](https://github.com/augmentation-ai/VPQN/blob/v0.2.1/augshell/README.md) (`augshell/`), a zero-dependency Go `1.27.5+` stdlib remote shell, chunked transfer, and Auto-ADB suite (`0.2.1`, replacing pre-release `0.5.0-alpha`) designed to run side-by-side with OpenSSH over VPQN peer identities (while keeping OpenSSH intact on port `22` as an independent break-glass path):

- **Post-quantum `X25519MLKEM768` mTLS (`pkg/pq`, `pkg/proto`):** Mandatory TLS 1.3 (`crypto/tls` + FIPS 203 `crypto/mlkem`) bound to VPQN overlay peers (`shared address space under RFC 6598` or loopback self-test) with classical fallback disabled and non-SSH/ADB ports (`8443` instead of `22` or `5555`).
- **`SO_PEERCRED`-verified ephemeral certs with 10-minute auto-rotation (`pkg/vault`, `pkg/cert`):** `augsh` and `augshelld` obtain short-lived X.509 leaf certificates from a local `0600` `AF_UNIX` vault broker verified on every connection with kernel `SO_PEERCRED` + socket ownership checks; `AutoRotator` refreshes certificates every 10 minutes with zero dropped connections.
- **Least-privilege capabilities, biometric step-up & tamper-evident audit (`pkg/capability`, `pkg/biometric`, `pkg/audit`):** Read-only scopes (`exec.readonly`, `fs.read`, `svc.status`) rotate automatically while privileged mutations (`fs.put`, `deploy.bundle`, `adb.install`, `exec.privileged`) require a `<= 60s` replay-protected Ed25519 biometric/hardware assertion pinned to the exact command or BLAKE3-256 payload digest. Every allow/deny event appends to an immutable SHA-256 hash-chained JSONL log (`augsh audit-verify`).
- **Dual-licensed, zero external dependencies:** Nested module [augshell/go.mod](https://github.com/augmentation-ai/VPQN/blob/v0.2.1/augshell/go.mod) depends solely on the Go `1.27.5+` standard library and ships under the same Dual License (`AGPL-3.0-or-later` + Commercial License; see [augshell/LICENSING.md](https://github.com/augmentation-ai/VPQN/blob/v0.2.1/augshell/LICENSING.md) and [LICENSING.md](LICENSING.md)).

See **[docs/AUGSHELL.md](https://github.com/augmentation-ai/VPQN/blob/v0.2.1/docs/AUGSHELL.md)** and **[augshell/deploy/](https://github.com/augmentation-ai/VPQN/tree/v0.2.1/augshell/deploy)** for hardened systemd/vault templates and Linux firewall/`ts-input` coexistence setup.

## Why VPQN

- **Your server, your relays.** Stock [headscale](https://github.com/juanfont/headscale) coordination server plus your
  own `derper` relays guarded by `vpqn-admit` (fail-closed admission cache that stays up through coordinator outages
  while continuing to refuse strangers and revoked keys). Zero third-party relays.
- **Check post-quantum negotiation per peer.**
  - Live WireGuard post-quantum verification badge (hybrid `ML-KEM-768 + X25519` on current clients).
  - Post-quantum TLS (`X25519MLKEM768`) between VPQN devices, with classical fallback disabled via `--pq require`.
- **Stock Tailscale clients join out of the box.** Phones, TVs, and workstations already running the stock Tailscale
  client can join your VPQN coordinator directly via `tailscale up --login-server="$COORDINATOR_URL"`.
- **Self-healing user-space client (`vpqn`).** Built on `tsnet` (no system VPN driver required): automatic recovery
  after Wi-Fi/cellular changes, sleep, or stuck paths; multi-region relay failover; cached-map reconnection during
  coordinator outages; devices/health API; plain-language `vpqn doctor`; tamper-evident event log; optional exit node
  and SOCKS5 proxy (both off by default); and zero-touch enrolment (`vpqn-enroll`, `linknet.Handler`).

## Documentation Map

| Guide | What it covers |
|---|---|
| **[INSTALL.md](INSTALL.md)** | Copy-paste download, SHA-256 verification, install, and quick-start for **Linux**, **Windows PC**, **macOS**, **Android (`.aar`)**, and **stock Tailscale clients** |
| **[SELFHOST.md](SELFHOST.md)** | Step-by-step self-hosting for your coordinator (`headscale`), fail-closed relays (`derper` + `vpqn-admit`), `vpqn-enroll`, firewall ports, Linux `ts-input` coexistence, and `vpqn doctor` checks |
| **[docs/AUGSHELL.md](https://github.com/augmentation-ai/VPQN/blob/v0.2.1/docs/AUGSHELL.md)** | Hardened deployment for AugShell (`augshell/`): `X25519MLKEM768` mTLS, `SO_PEERCRED` 10-min auto-rotating ephemeral certs, tamper-evident audit verification, and Linux firewall templates |
| **[DESIGN.md](DESIGN.md)** | Architecture, threat model, PQ TLS & WireGuard verification, and roadmap |
| **[BUILD-LOG.md](BUILD-LOG.md)** | Lab proofs, reliability runs, and real-phone test receipts |
| **[SECURITY.md](SECURITY.md)** | Private vulnerability reporting and security assumptions |

## Platforms

| Platform | Artifact (`v0.2.1`) | Status |
|---|---|---|
| **Linux (`x86_64`, `arm64`)** | `vpqn-v0.2.1-{x86_64,aarch64}-unknown-linux-gnu.tar.gz` + `augshell-v0.2.1-{x86_64,aarch64}-unknown-linux-gnu.tar.gz` | Static stripped binaries (`vpqn`, `vpqn-admit`, `vpqn-enroll`, `augsh`, `augshelld`, `augsh-ops`), verified `-trimpath` |
| **Windows PC (`x86_64`)** | `vpqn-v0.2.1-x86_64-pc-windows-msvc.zip` | Stripped `vpqn.exe`, `vpqn-admit.exe`, `vpqn-enroll.exe` (cross-built; see `INSTALL.md`; AugShell requires POSIX `O_NOFOLLOW`/process-group confinement) |
| **macOS (Apple Silicon & Intel)** | `vpqn-v0.2.1-{aarch64,x86_64}-apple-darwin.tar.gz` + `augshell-v0.2.1-{aarch64,x86_64}-apple-darwin.tar.gz` | Stripped CLI/daemon targets (cross-built; see `INSTALL.md` quarantine note) |
| **Android (`arm64-v8a`, `x86_64`)** | Standalone client (`android/`) + `vpqn.aar` (`android/app/libs/vpqn.aar.gz`) | `gomobile` library (`arm64-v8a`, `x86_64`) + standalone native Android VPN app (`targetSdk 35`, zero WebView) |
| **Stock Tailscale clients** | Standard Tailscale app / CLI | Joins any VPQN coordinator with `--login-server="$COORDINATOR_URL"` |

## Build Into Your App

- **Desktop / Server:** run the `vpqn` binary as a local sidecar and talk to its authenticated loopback API (`api.addr`
  + `api.token` inside `--dir`) or SOCKS5 proxy, and pair nodes with `augsh` / `augshelld`.
- **Android:** use the standalone client in **[android/](android/README.md)** or embed `vpqn.aar` (`go/mobile`; see **[INSTALL.md](INSTALL.md#android-vpqnaar--standalone-app)**).
- **Zero-touch enrolment:** mount `linknet.Handler` on your device-link server or run `vpqn-enroll` so users never see
  or type a pre-auth key; unlinking removes the node cleanly.

The core has zero product coupling (`scripts/preship.sh` enforces the `standalone` gate).

## Tests & Pre-Ship Gate

```bash
set -eu
mkdir -p dist
(cd go && go vet ./... && go test ./... -count=1 && go build -o ../dist/ ./cmd/vpqn ./cmd/vpqn-admit ./cmd/vpqn-enroll)    # unit tests
(cd augshell && go vet ./... && go test -race -count=1 ./... && CGO_ENABLED=0 go build -o ../dist/ ./cmd/augsh ./cmd/augshelld ./cmd/augsh-ops)
```

Use Go 1.27.5 and a C compiler for the race tests. Run the separate network lab only on a disposable test host. Tear it down after each scenario.

```bash
lab/lab.sh up && lab/e2e.sh                        # rootless lab: coordinator, relay, 3 stock clients
lab/e2e-step0.sh                                   # device link = network join (fresh lab)
lab/e2e-step1.sh                                   # relay admission cache through coordinator outage
lab/e2e-reliability.sh                             # drops, sleep, doze, reboots, relay failover, exit node
lab/lab.sh down
```

Before every publish or AAR handoff, run `scripts/preship.sh --root` (or `<last released commit>`) with a bound AAR from
`./android-aar.sh` (`PRESHIP: PASS`, exit `0`).

## License & Ecosystem

VPQN is free software under the **GNU Affero General Public License v3.0** (`LICENSE`). If you run a modified VPQN as a
network service, the AGPL asks you to offer your users the source of your version.

**Commercial licensing:** if the AGPL does not fit your product, Augmentation AI offers VPQN under a commercial license
as well. See `LICENSING.md`.

Third-party code retains its own licenses (`THIRD_PARTY_NOTICES.md`). `headscale` and the Tailscale clients are
BSD-3-Clause and are installed separately. Contributions are welcome under the Contributor License Agreement
(`CONTRIBUTING.md`, `CLA.md`) and the code of conduct (`CODE_OF_CONDUCT.md`). Security issues: `SECURITY.md`.

## Support the project

If VPQN or AugShell is useful in your stack, please [**drop us a star on GitHub**](https://github.com/augmentation-ai/VPQN).

## Community and related projects

[Website](https://augmentationai.com/) | [Docs](https://augmentationai.com/docs/) | [Changelog](https://augmentationai.com/changelog/) | [X @Augmemory](https://x.com/Augmemory) | [YouTube @AugTeam-v5z](https://www.youtube.com/@AugTeam-v5z)

[augmem](https://github.com/augmentation-ai/augmem) | [Augur](https://github.com/augmentation-ai/Augur) | [MCP Registry](https://registry.modelcontextprotocol.io/v0.1/servers/io.github.augmentation-ai%2Faugmem/versions/latest) | [GitHub MCP](https://github.com/mcp) | [PyPI client](https://pypi.org/project/augmem/) | [CI](https://github.com/augmentation-ai/VPQN/actions/workflows/ci.yml) | [License](LICENSE)
