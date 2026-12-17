#!/usr/bin/env bash
# End-to-end lab test. Needs `lab.sh up` first. Prints one PASS/FAIL line per
# check and exits non-zero on any FAIL. Starts three app instances (the same
# code the apps embed) and stops only the PIDs it started.
set -uo pipefail
LAB="$(cd "$(dirname "$0")" && pwd)"
BIN="${VPQN_BIN:-$HOME/vpqn-lab/bin}"
RUN="${VPQN_RUN:-$HOME/vpqn-lab/run}"
OFF="${VPQN_PORT_OFFSET:-0}"   # shift every lab port so several labs can run side by side
L="$LAB/lab.sh"
GO="${GO:-go}"
export GOTOOLCHAIN="${GOTOOLCHAIN:-local}"
[ -x "$GO" ] || { echo "FAIL  no Go 1.27.5 toolchain (set GO=/path/to/go)"; exit 1; }
fails=0
check() { local name="$1"; shift; if "$@" >/dev/null 2>&1; then echo "PASS  $name"; else echo "FAIL  $name"; fails=$((fails+1)); fi; }
show() { echo "----- $*"; }
owner_id=$($L hs users list -o json | python3 -c "import json,sys;print([u['id'] for u in json.load(sys.stdin) if u['name']=='owner'][0])")

start_app() { # name [env...]
  local n="$1"; shift; local d="$RUN/apps/$n"; mkdir -p "$d"; chmod 700 "$d"
  [ -f "$d/tsnet/tailscaled.state" ] || { umask 077; $L hs preauthkeys create --user "$owner_id" --tags tag:app --expiration 10m -o json \
      | python3 -c "import json,sys;print(json.load(sys.stdin)['key'])" > "$d/authkey"; }
  rm -f "$d/api.addr"
  local kf=(); [ -f "$d/authkey" ] && kf=(--authkey-file "$d/authkey")   # rejoin from saved state needs no key
  env "$@" setsid nohup "$BIN/vpqn" up --dir "$d" --control http://127.0.0.1:$((18080+OFF)) "${kf[@]}" \
      --hostname "$n" --pq require > "$RUN/logs/app-$n.log" 2>&1 < /dev/null &
  echo $! > "$RUN/pids/app-$n.pid"
}
stop_apps() { for f in "$RUN"/pids/app-*.pid; do [ -f "$f" ] && kill "$(cat "$f")" 2>/dev/null; rm -f "$f"; done; }
stop_apps; sleep 1
[ "${KEEP_APPS:-0}" = 1 ] || trap stop_apps EXIT
start_app app-1
start_app app-2
start_app app-relayed TS_DEBUG_ALWAYS_USE_DERP=true
for _ in $(seq 60); do [ -f "$RUN/apps/app-1/api.addr" ] && [ -f "$RUN/apps/app-2/api.addr" ] && [ -f "$RUN/apps/app-relayed/api.addr" ] && break; sleep 0.5; done
rm -f "$RUN"/apps/*/authkey   # single-use keys; not needed after join
for n in app-1 app-2 app-relayed; do   # no vacuous passes: every app must be up
  [ -f "$RUN/apps/$n/api.addr" ] || { echo "FAIL  $n did not start:"; tail -3 "$RUN/logs/app-$n.log"; exit 1; }; done
A="$BIN/vpqn"; A1=(--dir "$RUN/apps/app-1")
sleep 3

show "coordination server: nodes"
$L hs nodes list -o json | python3 -c "import json,sys
for n in json.load(sys.stdin): print(' ', n['id'], n['given_name'], n.get('tags') or n['user']['name'], n['ip_addresses'][0], 'online' if n.get('online') else 'offline')"
check "stock Tailscale clients joined our server (3 online)" bash -c "$L hs nodes list -o json | python3 -c \"import json,sys;ns=json.load(sys.stdin);assert sum(1 for n in ns if n['given_name'] in ('owner-laptop','kid-phone','living-room-tv') and n.get('online'))==3\""
check "test apps joined (3 app instances online)" bash -c "$L hs nodes list -o json | python3 -c \"import json,sys;ns=json.load(sys.stdin);assert sum(1 for n in ns if n['given_name'].startswith('app') and n.get('online'))==3\""

show "what the client on app-1 can reach (devices --probe)"
"$A" devices "${A1[@]}" --probe > "$RUN/devices.json"
python3 -c "import json;[print('  %-16s %-8s %-9s %-10s reachable=%s %s'%(d['name'],d['kind'],d['path'],d.get('endpoint','') if d['path']=='direct' else d.get('relay',''),d['reachable'],d.get('probe_error',''))) for d in json.load(open('$RUN/devices.json'))]"
# Invoked indirectly by a trap or callback.
# shellcheck disable=SC2329
dev() { python3 -c "import json,sys;d={x['name']:x for x in json.load(open('$RUN/devices.json'))};x=d['$1'];sys.exit(0 if $2 else 1)"; }
check "client sees the TV and it is reachable" dev living-room-tv "x['reachable'] and x['kind']=='tv'"
check "client sees the owner's laptop and it is reachable" dev owner-laptop "x['reachable']"
check "direct peer-to-peer path to the TV" dev living-room-tv "x['path']=='direct'"
check "relay-forced app is reached through the lab relays (vpqn-lab or vpqn-lab-2)" dev app-relayed "x['path']=='relay' and x['relay'] in ('vpqn-lab','vpqn-lab-2') and x['reachable']"
check "kid's phone is not reachable by the client (no ACL rule)" bash -c "! python3 -c \"import json,sys;d={x['name']:x for x in json.load(open('$RUN/devices.json'))};sys.exit(0 if d.get('kid-phone',{}).get('reachable') else 1)\""

show "client fetches a service on the TV through the network"
"$A" fetch "${A1[@]}" http://100.64.0.3:18510/ | tee "$RUN/fetch.json" | sed 's/^/  /'
check "client fetched the TV's service" grep -q "hello from the lab service" "$RUN/fetch.json"
check "client cannot fetch from the kid's phone" bash -c '! "$@"' _ "$A" fetch "${A1[@]}" http://100.64.0.2:18510/

show "post-quantum layer: app to app"
ip2=$($L hs nodes list -o json | python3 -c "import json,sys;print([n['ip_addresses'][0] for n in json.load(sys.stdin) if n['given_name']=='app-2'][0])")
iprel=$($L hs nodes list -o json | python3 -c "import json,sys;print([n['ip_addresses'][0] for n in json.load(sys.stdin) if n['given_name']=='app-relayed'][0])")
"$A" pqcheck "${A1[@]}" "$ip2:8443" | tee "$RUN/pq.json" | sed 's/^/  /'
check "app-to-app handshake is X25519MLKEM768 (PQ hybrid)" grep -q '"pq": true' "$RUN/pq.json"
"$A" pqcheck "${A1[@]}" "$iprel:8443" > "$RUN/pq-relay.json"
check "PQ layer also works over the lab relay" grep -q '"pq": true' "$RUN/pq-relay.json"

show "post-quantum layer: stock device (owner-laptop, OpenSSL $(openssl version | cut -d' ' -f2)) to the app"
curl -sk --http0.9 -m 8 --socks5-hostname 127.0.0.1:$((18601+OFF)) "https://$ip2:8443/" -o "$RUN/pq-stock.txt" 2>/dev/null; sed 's/^/  /' "$RUN/pq-stock.txt"
check "stock device gets PQ hybrid from the app" grep -q "X25519MLKEM768 (post-quantum hybrid)" "$RUN/pq-stock.txt"
# Same client, same path, only the key exchange differs: curl exit 35 = TLS handshake refused.
check "classical-only client is refused (PQ required)" bash -c "curl -sk --http0.9 -m 8 --curves X25519 --socks5-hostname 127.0.0.1:$((18601+OFF)) https://$ip2:8443/; [ \$? -eq 35 ]"
check "TV cannot reach the app's PQ port (ACL)" bash -c "! curl -sk --http0.9 -m 6 --socks5-hostname 127.0.0.1:$((18603+OFF)) https://$ip2:8443/"

show "diagnostics: doctor on app-1"
"$A" doctor "${A1[@]}" | python3 -c "import json,sys;[print('  [%s] %s  %s -> %s'%(f['severity'],f['code'],f['says'],f.get('fix',''))) for f in json.load(sys.stdin)]"

show "protective-watcher hook: tamper-evident event log"
log1="$RUN/apps/app-1/events.jsonl"
"$A" verify-log "$log1" | sed 's/^/  /'
check "event log verifies" "$A" verify-log "$log1"
cp "$log1" "$RUN/tampered.jsonl"; sed -i '1s/device-joined/device-left/' "$RUN/tampered.jsonl"
"$A" verify-log "$RUN/tampered.jsonl" | sed 's/^/  /'
check "edited log is detected" bash -c '! "$@"' _ "$A" verify-log "$RUN/tampered.jsonl"
show "relay admission: a client the coordination server does not know"
d0=$(grep -c upstream-deny "$RUN/logs/admit.log" 2>/dev/null); "$BIN/derpprobe-unknown" -port $((13340+OFF)) > "$RUN/probe.out" 2>&1; pr=$?; sed 's/^/  the lab relay: /' "$RUN/probe.out"
check "the lab relay refuses an unknown node key" bash -c "[ $pr = 0 ] && grep -q '^refused' '$RUN/probe.out'"
# Evidence of the admission decision itself, so a failed relay handshake cannot pass as a refusal.
check "the refusal was the admission check's decision (upstream-deny in its log)" bash -c "[ \$(grep -c upstream-deny '$RUN/logs/admit.log') -gt ${d0:-0} ]"
# Control: the same probe against a relay with no admission check must be admitted,
# so the check above cannot pass for the wrong reason.
setsid nohup "$BIN/derper" -a 127.0.0.1:$((13341+OFF)) -stun=false -http-port -1 -certmode manual -certdir "$RUN/derpcert" \
    -hostname 127.0.0.1 -c "$RUN/derper-ctl.json" > "$RUN/logs/derper-control.log" 2>&1 < /dev/null &
ctl=$!; sleep 1.5
"$BIN/derpprobe-unknown" -port $((13341+OFF)) | sed 's/^/  control relay (no admission): /'
check "control: a relay without admission admits it (probe is honest)" bash -c "$BIN/derpprobe-unknown -port $((13341+OFF)) | grep -q '^ADMITTED'"
kill $ctl

show "the Android app's API (go/mobile: Start, DevicesJSON, DoctorJSON, Stop) against this lab"
mk="$RUN/mobile.key"; ( umask 077; $L hs preauthkeys create --user "$owner_id" --tags tag:app --expiration 10m -o json \
    | python3 -c "import json,sys;print(json.load(sys.stdin)['key'])" > "$mk" )
( cd "$LAB/../go" && VPQN_LAB_CONTROL=http://127.0.0.1:$((18080+OFF)) VPQN_LAB_KEYFILE="$mk" GOFLAGS=-p=4 \
    "$GO" test -count=1 -v -run TestMobileAgainstLab ./mobile/ ) > "$RUN/mobile-test.log" 2>&1
grep -E "device |--- " "$RUN/mobile-test.log" | sed 's/^/  /'; rm -f "$mk"
check "mobile API joins, lists reachable devices, hides the kid's phone" grep -q -- "--- PASS: TestMobileAgainstLab" "$RUN/mobile-test.log"

show "privacy: nothing goes to Tailscale Inc"
check "relay map holds only the lab relays (regions 900, 901), no Tailscale Inc relays" bash -c "$L ts owner-laptop debug derp-map | python3 -c \"import json,sys;m=json.load(sys.stdin);assert sorted(m['Regions'])==['900','901'],m['Regions'].keys()\""

echo; [ $fails -eq 0 ] && echo "E2E RESULT: PASS (all checks)" || echo "E2E RESULT: FAIL ($fails checks failed)"
exit $fails
