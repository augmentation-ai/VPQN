# Self-Hosting VPQN (Coordinator + Fail-Closed Relays)

VPQN runs entirely on infrastructure you control:

1. **Coordinator:** stock [headscale](https://github.com/juanfont/headscale) (`examples/selfhost/headscale.yaml`)
2. **Relay:** stock `derper` paired with `vpqn-admit` (`examples/selfhost/derper.service`,
   `examples/selfhost/vpqn-admit.service`, `examples/selfhost/derp-map.yaml`)
3. **Optional zero-touch enrolment:** `vpqn-enroll` (issues short-lived single-use join keys to your app backend)
4. **Clients:** `vpqn` (`examples/selfhost/vpqn.service`) and/or stock Tailscale clients

Nothing in VPQN connects to third-party coordination servers or third-party DERP relays.

---

## 1. Required Firewall Ports

Open only the ports needed on your public coordinator and relay host(s):

| Port / Protocol | Service | Purpose |
|---|---|---|
| `TCP 80` | Relay `derper`, and the coordinator if it uses HTTP-01 | Let's Encrypt HTTP-01 certificate challenge (optional if using DNS-01) |
| `TCP 443` | Coordinator reverse proxy on the coordinator host; `derper` on each relay host | Control plane HTTPS, and the encrypted relay. These are different machines |
| `UDP 3478` | Relay (`derper` STUN) | NAT traversal for direct peer-to-peer WireGuard |
| `UDP 41641` | Clients / peer hosts (optional) | Direct WireGuard UDP listening port when reachable |

Keep `headscale` metrics/gRPC, `vpqn-admit` (`127.0.0.1`), and `vpqn-enroll` (`127.0.0.1`) bound strictly to loopback
(`127.0.0.1`) — never expose them to the public internet.

---

## 2. Configure the Coordinator (`headscale`)

Start from `examples/selfhost/headscale.yaml` and `examples/selfhost/derp-map.yaml`.
The coordinator commands below match Headscale 0.29 (`users create`, `preauthkeys create`).

1. Set `server_url: https://coord.example.com` and your TLS reverse proxy (Caddy/nginx) forwarding to `headscale`.
   Leave the example's `oidc:` block commented out unless you have a real identity provider. Headscale 0.29
   discovers `oidc.issuer` at startup and, with `only_start_if_oidc_is_available: true`, exits if that issuer
   is missing or unreachable.
2. Disable upstream public DERP maps (`derp.urls: []`) and point `derp.paths` at your own
   `/etc/headscale/derp-map.yaml`. Copy `examples/selfhost/derp-map.yaml` (two regions, both
   `derpport: 443` and `stunport: 3478`) and fill in each relay's hostname and address. The first region looks like this:

```yaml
regions:
  901:
    regionid: 901
    regioncode: r1
    regionname: Relay 1
    nodes:
      - name: 901a
        regionid: 901
        hostname: relay1.example.net
        ipv4: 203.0.113.10
        stunport: 3478
        derpport: 443
```

3. Start `headscale` and create a user. Once your relay is ready, run the final command separately for each client just before joining.
   `--user` is the numeric user id from `headscale users list`, not the username. On a new server the first user is `1`:

```bash
headscale users create primary
headscale users list
headscale preauthkeys create --user 1 --expiration 15m
```

---

## 3. Deploy a Fail-Closed Relay (`derper` + `vpqn-admit`)

`vpqn-admit` sits on loopback beside `derper` and enforces **fail-closed admission**:
- Only nodes registered with your coordinator are allowed to relay traffic.
- During a coordinator outage, `vpqn-admit` continues admitting previously verified devices from its on-disk cache
  (mode `0600`; node public keys and times only) while still refusing strangers and revoked keys.

1. Install `vpqn-admit` from the `v0.2.0` Linux archive and copy the example systemd units:

```bash
sudo install -m 0755 vpqn-admit /usr/local/bin/vpqn-admit
sudo cp examples/selfhost/vpqn-admit.service /etc/systemd/system/
sudo cp examples/selfhost/derper.service /etc/systemd/system/
```

2. Edit the copied units. Point `vpqn-admit`'s `-upstream` at your coordinator's verify URL
   (`https://coord.example.com/verify`). Headscale answers `POST /verify` with no API key. Create
   `/etc/vpqn-admit/revoke.secret` yourself (mode `0600`); that file is the bearer for `vpqn-admit`'s
   `/v1/revoke`, not a Headscale API key. Set `RELAY_HOSTNAME` in `/etc/default/vpqn-relay` to your relay’s DNS name. The example
   already points `-verify-client-url` at `vpqn-admit`'s loopback endpoint and passes `-verify-client-url-fail-open=false`.

3. Enable and start both services:

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now vpqn-admit.service derper.service
```

4. Verify strangers are refused (from another host with `derpprobe` built from `go/cmd/derpprobe`):

```bash
# A random unregistered key MUST be refused by your relay
derpprobe --host relay1.example.net --port 443
```

---

## 4. Optional: Zero-Touch Enrolment (`vpqn-enroll`)

If you want users to link devices without ever seeing or typing a pre-auth key:

- Run `vpqn-enroll` on loopback beside your coordinator (or embed `go/linknet.Handler` in your app's device-link
  server).
- Your authenticated app backend requests a single-use, short-lived join key from `vpqn-enroll`, delivers it over TLS to
  the newly linked device, and revokes the node when the device is unlinked.

---

## 5. Run a Client & Verify End-to-End Health

On a Linux host, install `vpqn` and copy `examples/selfhost/vpqn.service` (or run interactively):

```bash
vpqn up --dir ~/.local/share/vpqn \
        --control https://coord.example.com \
        --authkey-file ./join-key.txt \
        --hostname server-1 \
        --pq require
```

Run the built-in health and diagnostic commands:

```bash
vpqn health  --dir ~/.local/share/vpqn    # healthy=true, active relay region, exit node status
vpqn devices --dir ~/.local/share/vpqn    # direct vs relayed path, live PQ WireGuard status per peer
vpqn doctor  --dir ~/.local/share/vpqn    # plain-language findings with actionable fixes
vpqn events  --dir ~/.local/share/vpqn    # tamper-evident event log
vpqn verify-log ~/.local/share/vpqn/events.jsonl  # verify the hash chain; this command takes the log file, not --dir
```

To validate your setup locally without root or public servers, run the built-in rootless lab:

```bash
lab/lab.sh up && lab/e2e.sh && lab/lab.sh down
```

---

## 6. Post-Quantum Remote Shell (AugShell) & Linux Firewall Coexistence

Once two Linux peers are connected over VPQN, you can optionally enable **AugShell** (`augshell/`) side-by-side with OpenSSH (`sshd.service` stays untouched on port `22` as an independent break-glass fallback):

1. Build pure-stdlib static binaries (`augshell/` has zero third-party Go module dependencies; requires Go `1.27.5`):

```bash
(cd augshell && CGO_ENABLED=0 go build -trimpath ./cmd/augsh ./cmd/augshelld ./cmd/augsh-ops)
```

2. Deploy from the hardened sanitized reference units in `augshell/deploy/`:
   - `augshell/deploy/augshell-vault.service.example` runs `augsh-ops serve-vault` on a local `0600` `AF_UNIX` socket verified via kernel `SO_PEERCRED`, minting 10-minute auto-rotating ephemeral mTLS certificates from `grants.example.json`.
   - `augshell/deploy/augshelld.service.example` binds `augshelld serve` strictly to `<VPQN_NODE_IP>:8443` (inside `100.64.0.0/10`, never `0.0.0.0`, port `22`, or port `5555`), enables capability sandboxing and dual BLAKE3-256 + SHA-256 transfer verification (`--require-dual-blake3`), and appends every allow/deny record to a tamper-evident hash-chained JSONL log (`augsh audit-verify`).

3. **Generic Linux `ts-input` / firewall coexistence notes:**
   When a Linux host runs `vpqn` (`vpqn0`) alongside an existing Tailscale interface (`tailscale0`), Tailscale's `ts-input` iptables chain drops `100.64.0.0/10` packets arriving on any interface other than `tailscale0`:
   - Insert per-peer `RETURN` rules for your verified VPQN peer IPs on the VPQN interface (`vpqn0`) **before** the catch-all `DROP` inside `ts-input`, plus a loopback `100.64.0.0/10 -i lo -j RETURN` rule when local tools connect via `lo`.
   - Keep `ufw` (or `nftables`) ingress to TCP port `8443` scoped strictly to the VPQN interface and authorized peer IPs, and persist peer `RETURN` rules with a systemd drop-in or helper script when `tailscaled` flushes `ts-input`. See `augshell/deploy/vpqn-firewall-coexistence.sh.example` and `docs/AUGSHELL.md` for a dry-run reference template.
