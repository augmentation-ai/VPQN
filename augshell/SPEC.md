<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# AugShell Protocol & Capability Specification (`v0.4.0-alpha`)

## 1. Transport & Post-Quantum Identity (`pkg/pq`)

1. **Mandatory PQ TLS 1.3:** Both `augshelld` and `augsh` enforce `tls.VersionTLS13` with `CurvePreferences = [tls.X25519MLKEM768]`. Classical-only peers (`X25519`, `P-256`) are refused fail-closed during handshake.
2. **Direct Hybrid KEM Primitive:** `pkg/pq` also provides standalone hybrid `ML-KEM-768` (NIST FIPS 203 via Go `1.27.4` `crypto/mlkem`) + `X25519` (`crypto/ecdh`) encapsulation combined through a domain-separated SHA-256 KDF bound to `(initiatorNodeID, responderNodeID, mlkemCT, x25519Pub)`.
3. **Zero Static Keys / Zero Port 22 / Zero `known_hosts`:** Peer identity is encoded in the ephemeral X.509 certificate URI SAN `spiffe://vpqn.local/node/<node-id>` signed by the coordinator/vault CA. No TOFU `known_hosts` file is used.

## 2. Ephemeral Certificates (`pkg/cert`)

- **TTL Bounds:** Every minted certificate MUST satisfy `5m <= TTL <= 15m` (`MinTTL = 5m`, `MaxTTL = 15m`). Requests outside `[5m, 15m]` fail closed.
- **Clock Skew:** Verification allows at most `30s` clock skew (`NotBefore - 30s <= now <= NotAfter + 30s`).
- **Auto-Rotation:** `AutoRotator` refreshes certificates automatically before `NotAfter - renewLead` (default 2 minutes prior to expiry) with zero dropped connections.
- **Revocation:** The CA maintains a serial revocation set checked on every TLS handshake and RPC validation.

## 3. Agent-Native Scoped Capability Tokens (`pkg/capability`)

Supported explicit scopes (unknown scopes are rejected fail-closed):
- **Routine scopes (no biometric step-up):** `exec.readonly`, `fs.read`, `svc.status`, `adb.logcat`, `adb.dumpsys`.
- **Privileged scopes (biometric step-up MANDATORY):** `fs.put`, `deploy.bundle`, `adb.install`, `adb.shell`, `exec.privileged`.

Every `Token` is Ed25519-signed over canonical length-prefixed fields `(tokenID, principal, nodeID, targetNodeID, sortedScopes, issuedAtUnix, expiresAtUnix, nonceHex)` with `TTL <= 15m`.

- **Trust Anchor & Optional `--fleet-policy` Ceiling (`pkg/fleet`, `pkg/proto`, `augshelld serve`):** Signed `capability.Token` credentials (plus `biometric.Assertion` for privileged scopes) are the primary cryptographic trust anchor. When `augshelld serve --fleet-policy <fleet.json>` is configured, the daemon loads the verified manifest via `fleet.LoadManifestFile` (refusing symlinks, hardlinks, >1 MiB inputs, unknown fields, and trailing tokens) and enforces an additional fail-closed peer lookup (by exact mTLS SPIFFE `node_id`) plus scope intersection against `peer.allowed_scopes`. Unknown peers or scopes outside `peer.allowed_scopes` are denied and recorded in the chained audit log.
- **Measured Negotiated Curve Evidence (`WhoAmI`):** `MethodWhoAmI` reads the actual negotiated `tls.ConnectionState().CurveID` via `proto.FormatCurveID` (`X25519MLKEM768` for `0x11ec`, or explicit curve/hex reporting) rather than returning a hardcoded string.

## 4. Biometric Step-Up Assertions (`pkg/biometric`)

Privileged operations require a signed hardware/biometric `Assertion` (Ed25519 key representing Android Keystore / WebAuthn hardware token) bound strictly to:
- `Scope`: exact capability scope being invoked.
- `TargetNodeID`: exact destination node identity.
- `TargetHash`: exact lowercase 64-hex SHA-256 of either:
  - normalized command (`NormalizeCommand(argv)` length-prefixed UTF-8 args), or
  - exact APK / deployment bundle payload bytes.
- `TTL`: `1s <= (ExpiresAt - IssuedAt) <= 60s` (`MaxBiometricTTL = 60s`).
- `Nonce`: 128-bit single-use random hex nonce tracked in a replay-protection cache (any second use is rejected fail-closed).

## 5. Immutable Chained SHA-256 Audit Receipts (`pkg/audit`)

Every allow and deny decision appends a single-line JSON record to a `0600` regular file (symlinks refused):
- `seq`: strictly monotonic `1, 2, ...`
- `prev_hash`: `0000...0000` (64 zeros) for `seq == 1`, otherwise previous record's `hash`.
- `hash`: SHA-256 over canonical JSON of all fields excluding `hash`.
- Any modification, truncation, deletion, or reordering fails `VerifyChain` with `ErrChainTampered`.

## 6. Resumable Chunked Dual BLAKE3-256 + SHA-256 File Transfer (`pkg/blake3`, `pkg/transfer`)

- **Chunking & Strict Dual Hashes:** Deterministic fixed `64 KiB` chunks addressed and verified by **both** SHA-256 and pure-stdlib BLAKE3-256 (`pkg/blake3`, verified against official BLAKE3 test vectors). `ChunkStore.AssembleStrict` (enabled by default in `augshelld serve --require-dual-blake3`) fails closed with `ErrMissingBLAKE3` if `FileBLAKE3` or any chunk `BLAKE3` is empty, preventing silent degradation to SHA-256-only; legacy `Assemble` retains backward compatibility for Phase 1 manifests.
- **Delta-Dedupe & Parallel Multiplexed Streams:** Receiver reports present chunk digests; sender skips duplicates and already-present chunks, compresses and uploads missing chunks across bounded parallel multiplexed streams (`TransferFileParallel`, `compress/flate`), and writes atomically after dual whole-file manifest verification.
- **Wi-Fi / 5G Resume:** Interrupted transfers resume from the persisted partial chunk store with zero re-transmission of already-verified chunks.

## 7. OS-Confined Capability Sandbox (`pkg/sandbox`)

- **Path Jail (`ConfinedFS`):** Backed by Go `os.OpenRoot` (`*os.Root`) with lexical traversal refusal, per-component symlink checks, `st_nlink == 1` hardlink refusal (`ErrHardlinkRefused`), `O_NOFOLLOW | O_NONBLOCK` opens, regular-file enforcement (refusing FIFOs/devices), and strict `maxBytes` caps. Wired to `fs_read` RPC (`fs.read` scope).
- **Execution Sandbox (`ExecSandbox`):** `exec.readonly` and `svc.status` commands must pass a strict allowlist (zero shells, zero absolute binary paths, zero mutating `systemctl` subcommands, zero shell metacharacters). Every child runs with a scrubbed minimal environment (`PATH=/usr/bin:/bin`, `LANG=C`, `LC_ALL=C`, `TZ=UTC`), process-group isolation (`Setpgid: true`) killed on timeout, and bounded `stdout`/`stderr` capture.

## 8. Local `augvaultd` / Hardware Biometric Broker (`pkg/vault`)

- Connects `augsh` / `augshelld` to `augvaultd` / Hardware Keystore / WebAuthn strictly over a `0600` symlink-free `AF_UNIX` socket or loopback-only (`127.0.0.1` / `::1`) HTTP with constant-time Bearer token auth and redirect refusal (`http.ErrUseLastResponse`):
  - `POST /v1/augshell/mint-cert` -- mints `5-15m` ephemeral X.509 certificate + key.
  - `POST /v1/augshell/biometric-approve` -- requests `<=60s` single-use command/APK-bound Ed25519 hardware assertion (fails closed on denial).
  - `POST /v1/augshell/audit-receipt` -- forwards chained SHA-256 audit receipts.
- **Grants, not a shared secret (r2).** Each bearer token maps to a `Grant`: one caller node ID plus the exact principals, target node IDs, scopes, mint node IDs and maximum TTL it may use. The server refuses (`403`, `ErrGrantDenied`) any `issue-token`, `mint-cert` or `biometric-approve` outside the caller's own grant, so one stolen token cannot mint another node's identity or an `exec.privileged` token for any target. The issuer and biometric private keys must differ.
- **Independent trust (r2).** Clients and daemons pin the CA certificate, the capability-issuer public key and (for step-up) the biometric public key themselves. `ca-info` is compared with those pins and a mismatch is fatal (`ErrTrustMismatch`); it is never a source of trust. Minted leaves are verified against the pinned CA.
- **Credential files (r2).** One `open(2)` with `O_NOFOLLOW`, then every check on that descriptor: regular file, mode exactly 0400/0600 for secrets, owner is the effective user, no additional hard links, at most 64 KiB, mode re-checked after the read. Trust pins (CA, leaf certificate, issuer and biometric keys) are read the same way (r3): regular file, no group/other write bit, owned by the caller or root, no extra hard links.
- **Broker authentication before the bearer, per connection (r4; r3 did it once per client).** Inside the transport's dial, on every NEW connection, the client sends `GET /v1/augshell/hello?n=<24 random bytes>` (no credential) and accepts the broker only if one returned proof equals `HMAC-SHA256(bearer, "augshell-vault-hello/1" 0x00 nonce 0x00 binding)`; only then does a request carrying the bearer leave the client on that connection. `binding` is `c=<client addr>|s=<server addr>` for loopback TCP (both ends compute it from the connection's own address pair, so a relay that opens a second connection to the real broker cannot reuse a proof) and the fixed string `unix` on AF_UNIX, where the per-connection checks below carry the binding. There is no TLS on loopback in this revision. The answer lists at least 8 proofs (random padding) so the number of grants is not disclosed. A broker that cannot prove knowledge of the bearer receives zero bearer bytes (`ErrServerAuth`).
- **Supported transports (r5).** AF_UNIX and plain `http` on `127.0.0.1` or `::1`. `https://` broker URLs are refused at construction (`ErrHTTPSUnsupported`): the broker does not serve TLS and the hello would be sent before any certificate could be checked. The client reads at most 8 KiB of response headers and 16 KiB of body from a broker that has not yet proved itself, counted before parsing; a broker may carry at most 64 grants.
- **Loopback means exactly two addresses (r6).** Every loopback check (vault URL and listener, `augsh --listen`, `augshelld --adb-target`, the daemon's ADB bind, the fleet peer policy) accepts only the numeric hosts `127.0.0.1` and `::1`, decided in one place (`pkg/netaddr`). Other `127.0.0.0/8` addresses, IPv4-mapped and zoned forms and names are refused.
- **Shutdown & Slowloris DoS Bounds (r6, r7).** `Server.Close` cancels the server context, which also expires the deadline of every open connection, so a client that is idle (or has sent half a frame) cannot keep the daemon from stopping. **r7:** `acceptLoop` gates concurrency with a bounded connection semaphore (`DefaultMaxConns = 64`), `handleConn` enforces a PQ-mTLS handshake timeout (`DefaultHandshakeTimeout = 3s`), and both `handleConn` and `readFrame` enforce a bounded per-frame read deadline (`DefaultFrameReadTimeout = 6s`).
- **Authorized Byte-Capped Transfer Sessions (`r7`).** `handleTransferPlan` validates manifest geometry (`FileSize <= DefaultMaxTransferBytes` = 64 MiB, `MaxManifestChunks = 16384`) and issues a single-caller, scope-pinned `TransferSessionID` capped strictly to the sum of missing manifest chunk bytes. `handleTransferPut` enforces `s.authorize()` (capability token + fleet policy + 60s biometric step-up bound to `FileSHA256`, plus single-tap continuation checks within the active session), verifies chunk membership in the manifest session, caps `DecompressChunk` to the declared chunk byte size, and decrements remaining session budget atomically before persisting to `ChunkStore`; sessions expire at TTL (`DefaultTransferSessionTTL = 5m`) and are deleted on commit.
- **Availability Bounds (`r8`, `r10`):** at most `MaxPreAuthPerIP` (default 8) connections per source IP before the peer certificate is verified (closed at accept beyond that); every response frame to an authenticated peer is written under `FrameWriteTimeout` (default 30 s per whole frame; the largest `fs_read` (4 MiB of data, about 5.6 MB (5.33 MiB) as a base64 frame) therefore needs a link of at least about 190 KB/s and a frame at the 8 MiB ceiling about 280 KB/s; a slower peer is dropped at the deadline; raise `ServerConfig.FrameWriteTimeout` for slow links); `adb_connect` keeps its read and write deadlines through the policy checks and the local dial and clears them only just before `adb.BridgeContext`; one capability token holds at most `MaxSessionsPerToken` (default 4) open manifest sessions. `r10`: the AST write guard also flags stored method/function values, method expressions, parenthesized calls, and package-level variable initializers referencing `writeFrame` or write/copy/fprint selectors.
- **AF_UNIX trust, per connection (r4).** Before each dial the socket and its parent directory must be owned by the caller or root and have no group/other write bit (`ErrSocketLocation`); after connecting, `SO_PEERCRED` must report the caller's uid or root (`ErrPeerUntrusted`; other platforms fail closed).
- **TTL seconds (r4).** `ttl_seconds` is range-checked as an integer against the grant ceiling before it is multiplied into a `time.Duration` (`403`); this applies to `issue-token`, `mint-cert` and `biometric-approve`.
- **Prompt discipline (r3).** `biometric-approve` validates every field first (TTL non-negative and at most `min(60 s, grant MaxTTL)`, 64-hex target); an omitted TTL means that ceiling. One prompt in flight per grant, at most `ApproveMax` (6) per `ApproveWindow` (1 min) per grant, else `429`. The broker keeps at most `MaxReceipts` (10000) audit receipts, oldest dropped first.
- **ADB is refused by default (r4).** `adb_connect` passes the capability, biometric and audit gate for the operation the caller declares, but the stream that follows is opaque adb-protocol bytes: the approved action, target and payload digest are not bound to what reaches the device. `ServerConfig.ADBOpaqueStream` is false by default and then `adb_connect` is refused (`ErrADBOpaque`, audited `DENY`, local adb server never dialled). `augshelld --adb-lab-opaque-stream` (with `--adb-target`) is a lab switch that re-enables the unenforced stream; do not use it with real devices until operation-level enforcement exists (a parser of the adb service requests and, for installs, a digest of the delivered bytes at the device boundary).
- **Cancellable bridges (r3, r4).** `adb.BridgeContext` closes both ends when its context ends, so SIGINT/SIGTERM in `augsh adb` and `Server.Close` in the daemon end idle bridges at once. r4: one close path (`closeAll`, called once at the end of the one flow, both Close calls in parallel, each bounded by the grace) serves cancellation and the normal end; each endpoint is closed exactly once and the call returns within about 3 x grace even when an endpoint's Close blocks.

## 9. Native Auto-ADB over VPQN (`pkg/adb`)
 **r4: the daemon refuses `adb_connect` unless the lab switch `--adb-lab-opaque-stream` is set, because the biometric and scope checks do not yet bind the delivered bytes (see "ADB is refused by default").**
- `augsh adb <device>` resolves `<device>` via the VPQN peer registry, binds a local TCP listener strictly to **`127.0.0.1:0`** (refusing any non-loopback bind address), dials the device's `augshelld` over PQ mTLS (`X25519MLKEM768`), enforces `adb.*` capability scopes, requires a 60s APK-SHA-256 biometric assertion for `adb.install` (or command-hash assertion for `adb.shell`), logs chained audit receipts, and forwards ADB stream bytes cleanly with zero exposed Wi-Fi `:5555`.

## 10. Fleet Peer Discovery & Overlay Validation (`pkg/fleet`)

- Validates fleet manifests (`LoadManifestFile`, refusing symlinks, hardlinks, non-regular files, and `>1 MiB` payloads) and `vpqn status --json` peer lists (`ParseVPQNStatusJSON`).
- Enforces VPQN CGNAT overlay IPs (`100.64.0.0/10`) or loopback (`127.0.0.1` / `::1`) exclusively, refusing public/link-local/unspecified IPs and forbidding ports `22` and `5555`.

## 11. Break-Glass Policy (OpenSSH Coexistence)

AugShell is designed to run strictly side-by-side with OpenSSH (`sshd`). AugShell never modifies `/etc/ssh/sshd_config`, never disables `sshd.service`, and never removes emergency OpenSSH keys or firewall rules. If the coordinator CA or VPQN overlay is unavailable, operators retain independent OpenSSH break-glass access.
