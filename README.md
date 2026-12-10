# VPQN: Virtual Post-Quantum Network

[![CI](https://github.com/augmentation-ai/VPQN/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/augmentation-ai/VPQN/actions/workflows/ci.yml)
[![Release: v0.1.1](https://img.shields.io/badge/release-v0.1.1-2ea043.svg)](https://github.com/augmentation-ai/VPQN/releases/tag/v0.1.1)
[![License: AGPL-3.0](https://img.shields.io/badge/license-AGPL--3.0-blue.svg)](LICENSE)
[![Go](https://img.shields.io/badge/go-1.27.4-00add8.svg)](go/go.mod)
[![Platforms](https://img.shields.io/badge/platforms-Linux%20%7C%20Windows%20%7C%20macOS%20%7C%20Android-1f6feb.svg)](https://github.com/augmentation-ai/VPQN/releases/tag/v0.1.1)

A private, self-hosted device network with post-quantum encryption on every link. You run the coordinator and the
relays yourself; no third party sees your traffic or your device list. Run it standalone on Linux, Windows, macOS, or
embed it directly into an Android app.

> **Companion open-source project:** Pair VPQN with [**augmem**](https://github.com/augmentation-ai/augmem) — our single-binary local-first Rust
> long-term memory engine for AI agents, published by [Augmentation AI](https://augmentationai.com) in the same
> GitHub organization.

> **Status (`v0.1.1`):** pre-external-audit, lab-proven release (see `BUILD-LOG.md`). Every bug class found during
> development and multi-model security review is enforced automatically by `scripts/preship.sh`. Do not rely on `v0.1.1`
> for life-safety or regulated workloads until an independent external security audit is completed.

## 60-Second 1-Line Quick Install (Linux `x86_64`)

```bash
mkdir -p ~/.vpqn && cd ~/.vpqn && curl -fLO https://github.com/augmentation-ai/VPQN/releases/download/v0.1.1/vpqn-v0.1.1-x86_64-unknown-linux-gnu.tar.gz && curl -fLO https://github.com/augmentation-ai/VPQN/releases/download/v0.1.1/SHA256SUMS && sha256sum -c --ignore-missing SHA256SUMS && tar -xzf vpqn-v0.1.1-x86_64-unknown-linux-gnu.tar.gz && ./vpqn-v0.1.1-x86_64-unknown-linux-gnu/vpqn --help
```

- **Windows PC / macOS / Android (`.aar`) / Stock Tailscale:** copy-paste commands in **[INSTALL.md](INSTALL.md)** (`Get-FileHash -Algorithm SHA256` on PowerShell, `shasum -a 256` on macOS, Gradle `.aar` for Android).
- **Pairing with AI Agents (1-line MCP memory):** pair VPQN's private post-quantum mesh with [**augmem**](https://github.com/augmentation-ai/augmem) (`13.9 MB` native Rust binary, `0 MB` idle RAM, `1 ms` opens, `8–25 MiB` active RAM, `~37 ms` exact scan at `1.03M x 384`, zero LLM calls in memory/retrieval):
  ```bash
  claude mcp add augmem -- ~/.augmem/augmem --mcp --store ~/.augmem/memory.store
  # Also works 1-line in Codex CLI (`codex mcp add`), Gemini CLI (`gemini mcp add`), Cursor, and Windsurf
  ```

## Scale & Security Posture

| Property | Measured / Verified Behavior |
|---|---|
| **Post-quantum transport** | Hybrid `ML-KEM-768 + X25519` WireGuard + `X25519MLKEM768` post-quantum TLS (`--pq require`) |
| **Relay admission** | Self-hosted `derper` + fail-closed `vpqn-admit` cache survives coordinator outages while refusing revoked keys |
| **Zero third-party relays** | 100% self-hosted (`headscale` + your own relays); no third party sees traffic or device lists |
| **Embeddable runtime** | User-space `tsnet` CLI (`vpqn`) + Android `vpqn-v0.1.1.aar` — no root VPN driver required |
| **Release gate** | `scripts/preship.sh --root` (`go vet`, full `go test`, standalone boundary, bound `.aar` parity) |

## Built Into Connector Apps (Zero User Setup) vs. Developer & Self-Hosted Use

VPQN is designed to disappear inside connector apps so end users never have to think about VPNs or networking:

- **End users (zero setup):** When VPQN is embedded inside a product's connector apps — such as Augmentation AI's
  Android and PC connector apps using `vpqn.aar` + the `vpqn` sidecar and `linknet.Handler` — **users never download,
  install, or configure VPQN**. Signing into the connector app automatically enrolls and links their devices on their
  private post-quantum network, and unlinking removes the node cleanly.
- **Developers & self-hosters (reference below):** The prebuilt CLI binaries, **[INSTALL.md](INSTALL.md)**, and
  **[SELFHOST.md](SELFHOST.md)** below are the **Developer Embed & Standalone Self-Host Reference** for engineers
  embedding VPQN into their own apps or running their own coordinator and relays.

## Why VPQN

- **Your server, your relays.** Stock [headscale](https://github.com/juanfont/headscale) coordination server plus your
  own `derper` relays guarded by `vpqn-admit` (fail-closed admission cache that stays up through coordinator outages
  while continuing to refuse strangers and revoked keys). Zero third-party relays.
- **Post-quantum encryption on every link.**
  - Live WireGuard post-quantum verification badge (hybrid `ML-KEM-768 + X25519` on current clients).
  - Post-quantum TLS (`X25519MLKEM768`) between VPQN devices, with classical fallback disabled via `--pq require`.
- **Stock Tailscale clients join out of the box.** Phones, TVs, and workstations already running the stock Tailscale
  client can join your VPQN coordinator directly via `tailscale up --login-server=https://coord.example.com`.
- **Self-healing user-space client (`vpqn`).** Built on `tsnet` (no system VPN driver required): automatic recovery
  after Wi-Fi/cellular changes, sleep, or stuck paths; multi-region relay failover; cached-map reconnection during
  coordinator outages; devices/health API; plain-language `vpqn doctor`; tamper-evident event log; optional exit node
  and SOCKS5 proxy (both off by default); and zero-touch enrolment (`vpqn-enroll`, `linknet.Handler`).

## Documentation Map

| Guide | What it covers |
|---|---|
| **[INSTALL.md](INSTALL.md)** | Copy-paste download, SHA-256 verification, install, and quick-start for **Linux**, **Windows PC**, **macOS**, **Android (`.aar`)**, and **stock Tailscale clients** |
| **[SELFHOST.md](SELFHOST.md)** | Step-by-step self-hosting for your coordinator (`headscale`), fail-closed relays (`derper` + `vpqn-admit`), `vpqn-enroll`, firewall ports, and `vpqn doctor` checks |
| **[DESIGN.md](DESIGN.md)** | Architecture, threat model, PQ TLS & WireGuard verification, and roadmap |
| **[BUILD-LOG.md](BUILD-LOG.md)** | Lab proofs, reliability runs, and real-phone test receipts |
| **[SECURITY.md](SECURITY.md)** | Private vulnerability reporting and security assumptions |

## Platforms

| Platform | Artifact (`v0.1.1`) | Status |
|---|---|---|
| **Linux (`x86_64`)** | `vpqn-v0.1.1-x86_64-unknown-linux-gnu.tar.gz` | Tested on `amd64` (`vpqn`, `vpqn-admit`, `vpqn-enroll`). CI also cross-builds `linux/arm64`; that archive is not in the release |
| **Windows PC (`x86_64`)** | `vpqn-v0.1.1-x86_64-pc-windows-msvc.zip` | Stripped `vpqn.exe`, `vpqn-admit.exe`, `vpqn-enroll.exe` (cross-built; see `INSTALL.md`) |
| **macOS (Apple Silicon & Intel)** | `vpqn-v0.1.1-aarch64-apple-darwin.tar.gz`, `vpqn-v0.1.1-x86_64-apple-darwin.tar.gz` | Stripped CLI targets (cross-built; see `INSTALL.md` quarantine note) |
| **Android (`arm64-v8a`, `x86_64`)** | `vpqn-v0.1.1.aar` | `gomobile` library built by `android-aar.sh` (`arm64-v8a` and `x86_64`), tested on real Android hardware |
| **Stock Tailscale clients** | Standard Tailscale app / CLI | Joins any VPQN coordinator with `--login-server=https://coord.example.com` |

## 60-Second Quick Start (Linux)

Download the prebuilt archive, verify its SHA-256 checksum, and join your coordinator (see **[INSTALL.md](INSTALL.md)**
for Windows PowerShell, macOS, Android Gradle, and stock Tailscale instructions):

```bash
mkdir -p vpqn-v0.1.1 && cd vpqn-v0.1.1
curl -fLO https://github.com/augmentation-ai/VPQN/releases/download/v0.1.1/vpqn-v0.1.1-x86_64-unknown-linux-gnu.tar.gz
curl -fLO https://github.com/augmentation-ai/VPQN/releases/download/v0.1.1/SHA256SUMS
sha256sum -c --ignore-missing SHA256SUMS
tar -xzf vpqn-v0.1.1-x86_64-unknown-linux-gnu.tar.gz
cd vpqn-v0.1.1-x86_64-unknown-linux-gnu

# Join your coordinator with post-quantum TLS required
./vpqn up --dir ~/.local/share/vpqn \
          --control https://coord.example.com \
          --authkey-file ./join-key.txt \
          --hostname laptop \
          --pq require

# Inspect peers, health, diagnostics, and optional exit nodes (off by default)
./vpqn devices    --dir ~/.local/share/vpqn
./vpqn health     --dir ~/.local/share/vpqn
./vpqn doctor     --dir ~/.local/share/vpqn
./vpqn exit-nodes --dir ~/.local/share/vpqn
./vpqn exit-node  --dir ~/.local/share/vpqn home-pc   # omit name to turn off
```

## Build Into Your App

- **Desktop / Server:** run the `vpqn` binary as a local sidecar and talk to its authenticated loopback API (`api.addr`
  + `api.token` inside `--dir`) or SOCKS5 proxy.
- **Android:** embed `vpqn-v0.1.1.aar` (`go/mobile`; see **[INSTALL.md](INSTALL.md#android-vpqn-v011aar)**).
- **Zero-touch enrolment:** mount `linknet.Handler` on your device-link server or run `vpqn-enroll` so users never see
  or type a pre-auth key; unlinking removes the node cleanly.

The core has zero product coupling (`scripts/preship.sh` enforces the `standalone` gate).

## Tests & Pre-Ship Gate

```bash
cd go && go vet ./... && go test ./... -count=1    # unit tests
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

VPQN is built and maintained by [Augmentation AI](https://augmentationai.com) (see also our companion open-source
local-first memory engine, [**augmem**](https://github.com/augmentation-ai/augmem), published in the same GitHub organization).
