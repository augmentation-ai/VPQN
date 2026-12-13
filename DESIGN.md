# vpqn design (public)

## 1. Goals
1. **Operate your own network.** Join clients to your coordinator with individual keys or your own enrolment service.
2. **Works with stock clients.** Any Tailscale client can join (WireGuard). Devices that run vpqn also get
   post-quantum TLS on top.
3. **Self-hostable end to end.** You can run the coordinator, the relays and enrolment yourself. Nothing phones home,
   there are no third-party relays, and client logging to third parties is off.
4. **Product-agnostic core.** Any app can embed it: a desktop sidecar, an Android library, or the enrolment handler.
   You supply the identity provider and device-link flow if your application needs them.
5. **Resilient.** It keeps working when the coordinator is down, when the network changes, and when a relay
   restarts.
6. **Lawful.** There are no features designed to hide unlawful activity or to evade a specific court order. Operators
   keep the minimum records they need (accounts, device names, public keys and timestamps) and are responsible for
   their own legal duties.

## 2. Parts

| Part | What | Stock or ours |
|---|---|---|
| Coordinator | headscale: node keys, the policy (groups and ACLs in HuJSON), MagicDNS, and OIDC sign-in | stock |
| Relays | derper on machines other than the coordinator; `-verify-client-url`, fail-closed | stock |
| `vpqn-admit` | relay admission cache (section 5) | ours |
| `vpqn-enroll` | single-use join keys for verified users and devices, plus removal (section 4) | ours |
| `vpqn` client | tsnet node with a local API: devices, doctor, events, pqcheck, fetch, leave | ours |
| `augshell` | Zero-dependency PQ `X25519MLKEM768` mTLS remote execution, file transfer, vault CA & hash-chained audit (`augshell/`) | ours |
| `go/mobile` | gomobile API for Android apps | ours |
| `linknet` | enrolment handler a product mounts on its own device-link server | ours |

## 3. Paths and encryption
- **Transport.** Direct peer-to-peer WireGuard after NAT traversal. When that is impossible, traffic goes through
  the operator's own relays. Relays only forward encrypted packets.
- **Post-quantum WireGuard.** Current Tailscale clients (1.9x and later, including the `tsnet` inside vpqn) run a
  hybrid WireGuard handshake (ML-KEM-768 + X25519) on their own when both peers support it, through a stock
  headscale coordinator. Older clients fall back to classical WireGuard. The devices view reads the protocol of the
  **live** session (`encryption`: `post-quantum`, `classical`, or `no-session` before any traffic), never a guess,
  and the doctor flags online classical peers.
- **Post-quantum layer.** Between vpqn devices, application traffic runs inside TLS 1.3 with **X25519MLKEM768**
  (Go `crypto/tls`).
  - `--pq require` refuses classical-only peers. `--pq prefer` allows a classical fallback.
  - The devices view shows a **verified** PQ badge only after a successful handshake check (`pqcheck`). The badge is
    never assumed.
  - Stock clients use WireGuard. Check the negotiated session separately from VPQN’s application TLS.
- **Planned for server-to-server links:** Rosenpass (post-quantum PSK rotation for WireGuard).

## 4. Enrolment
- **Optional application enrolment.** An app that has already verified the user calls `vpqn-enroll` over an
  authenticated service-to-service channel. `vpqn-enroll` answers with a **single-use, short-lived** pre-auth key
  bound to that user. The client joins with it and throws it away.
  - Enroll is rate-limited per account.
  - A device id owned by another account is refused (409).
- **Link device = network join.** With `linknet.Handler`, a product's existing per-device link token is the network
  identity:
  - `POST /net/enroll` derives the account from the token and never from the request body;
  - unlinking the device deletes its node;
  - if enroll is down, the link stays intact and the client retries with backoff (1 s, doubling to 60 s).
- **OIDC.** A user can also sign in to the coordinator directly with any OpenID Connect provider (PKCE).
- **Planned renewal.** Nodes expire, and the client re-enrolls ahead of expiry with the same credential it joined
  with, without asking the user.

## 5. Relay admission
- Relays admit only nodes the coordinator knows.
- `vpqn-admit` sits between each relay and the coordinator:
  1. It **always asks the coordinator first**, so a revocation there takes effect at once.
  2. Only when the coordinator cannot be reached does it answer from its cache:
     - a key admitted within the TTL (default 7 days) stays admitted;
     - unknown keys are refused;
     - keys revoked through `/v1/revoke` (bearer secret) are refused.
  3. A revoke that lands while an upstream "allow" is still in flight wins over that allow.
- The cache stores node public keys and times only, in a file with mode 0600.
- Each relay runs its own cache. One cache per relay means that cache is a single point of failure **for that
  relay's admissions** during a coordinator outage. Peer-to-peer paths that already exist are not affected.

## 6. Groups and sharing
- Coordinator policy: groups (e.g. owners, family, team), tags for shared devices (e.g. `tag:tv`), and a tag for app
  instances (`tag:app`).
- Each account is isolated by default (`autogroup:self`). Sharing is an explicit ACL rule.

## 7. Client API (local, token-protected)
`GET /v1/devices[?probe=1]`, `GET /v1/doctor`, `GET /v1/events`, `GET /v1/verify-log`, `GET /v1/self`,
`GET /v1/health`, `POST /v1/heal`, `GET /v1/exit-nodes`, `POST /v1/exit-node`, `POST /v1/proxy`,
`POST /v1/pqcheck`, `POST /v1/fetch`, `POST /v1/leave`.
- **Supervisor.** Every few seconds the node judges its own health (running, homed on a relay). After two bad checks
  in a row it re-binds its sockets and re-probes NAT and relays, with backoff (10 s doubling to 5 min within one
  episode). A tick that arrives far too late means the device slept, and it heals at once. Apps call `heal` from
  the OS's network-change and wake callbacks. Healing never re-enrols and never touches keys. A coordinator outage
  alone is not unhealthy: existing paths keep working, and nodes cache their network map so a reboot during the
  outage still reconnects (coordinator node attribute `cache-network-maps`).
- **Relays.** Run at least two relay regions; devices move to another region by themselves when theirs is down.
- **Exit node and proxy (off by default).** `exit-nodes` lists the devices that offer to carry internet traffic
  (for example a home machine tagged `tag:exit`, approved by the policy's `autoApprovers`). The user picks one with
  `exit-node NAME` and turns it off with an empty name. `proxy` starts a loopback SOCKS5 proxy whose traffic goes
  over the network (and through the exit node when one is picked); it also stays off until asked for.
- The **doctor** is deterministic rules. It produces findings with a plain-language fix, for example:
  - relayed only because UDP is blocked;
  - a key that expires soon;
  - a peer that is not post-quantum.
- The **event log** is hash-chained, so editing, deleting, reordering or truncating it is detected.
- The event log is also the hook for an optional local watcher.

## 8. Remote execution & audit (AugShell)
- **PQ mTLS daemon & client (`augshell/`):** Runs strictly side-by-side with OpenSSH over VPQN overlay peers (`100.64.0.0/10`) using pure Go `1.27.4` stdlib TLS 1.3 (`X25519MLKEM768` required; ports `22` and `5555` refused).
- **Short-lived `SO_PEERCRED` certificates:** `augsh` and `augshelld` request ephemeral X.509 leaf certificates from a local `0600` `AF_UNIX` vault broker checked per connection via kernel `SO_PEERCRED`, rotating every 10 minutes with zero dropped connections.
- **Capabilities, biometric step-up & tamper-evident log:** Read-only scopes rotate silently; mutating operations require an Ed25519 hardware/biometric assertion (`<= 60s`, replay-protected, bound to command or BLAKE3 payload hash); every decision is written to a SHA-256 hash-chained JSONL log (`augsh audit-verify`).

## 9. Roadmap (in order)
1. ~~Supervisor: auto-heal, relay failover, verified PQ badge, exit node picker~~ (done, `lab/e2e-reliability.sh`).
2. OIDC enrolment with silent renewal and revocation.
3. A standalone client with a UI on each platform: a Linux/Windows/macOS tray app and an Android app.
4. `vpqn server init`: a one-command self-hosted coordinator, relay and enroll, plus moving an account between
   servers.
5. Per-device access switches (SSH, ADB) that host products map onto their own grant model.
6. A client-version compatibility matrix in CI, and a coordinator standby.
7. Rosenpass for server-to-server links.
