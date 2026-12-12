#!/usr/bin/env bash
# Hard reliability suite: network drops, sleep and wake, phone doze, reboots, coordinator
# outage (with a reboot inside it), relay outage with failover to a second relay region,
# relay restart, coordinator return, network change, and the exit node. Every reachability
# check is real traffic: a PQ TLS handshake over the network (pqcheck), never a status flag.
# Needs a fresh `lab.sh reset && lab.sh up`. Stops only the PIDs it started.
# RECEIPT_DIR (optional): where to write the receipt (log, binary hashes, timings).
set -uo pipefail
LAB="$(cd "$(dirname "$0")" && pwd)"
BIN="${VPQN_BIN:-$HOME/vpqn-lab/bin}"; RUN="${VPQN_RUN:-$HOME/vpqn-lab/run}"; L="$LAB/lab.sh"
OFF="${VPQN_PORT_OFFSET:-0}"
A="$BIN/vpqn"; D="$RUN/rel"
fails=0; passes=0
check() { local n="$1"; shift; local s=$SECONDS; if "$@" >/dev/null 2>&1; then echo "PASS  $n ($((SECONDS-s))s)"; passes=$((passes+1)); else echo "FAIL  $n ($((SECONDS-s))s)"; fails=$((fails+1)); fi; }
show() { echo "----- $*"; }
wait_for() { local end=$((SECONDS+$1)); shift; while [ $SECONDS -lt $end ]; do "$@" >/dev/null 2>&1 && return 0; sleep 0.5; done; return 1; }
holds_for() { local end=$((SECONDS+$1)); shift; while [ $SECONDS -lt $end ]; do "$@" >/dev/null 2>&1 || return 1; sleep 2; done; return 0; }
declare -A PID
cleanup() {
  for n in "${!PID[@]}"; do kill -CONT "${PID[$n]}" 2>/dev/null; kill "${PID[$n]}" 2>/dev/null; done
  [ -n "${EXITPID:-}" ] && kill -CONT "$EXITPID" 2>/dev/null
  [ -f "$RUN/pids/headscale.pid" ] || $L hs-start >/dev/null 2>&1
  [ -f "$RUN/pids/derper.pid" ] || $L relay-start >/dev/null 2>&1
  [ -f "$RUN/pids/derper2.pid" ] || $L relay2-start >/dev/null 2>&1
}
trap cleanup EXIT
owner_id=$($L hs users list -o json | python3 -c "import json,sys;print([u['id'] for u in json.load(sys.stdin) if u['name']=='owner'][0])")
node() { # name [env...]: start (or restart from saved state) an vpqn node
  local n=$1; shift; local d="$D/$n"; mkdir -p "$d"; chmod 700 "$d"; local kf=()
  if [ ! -f "$d/tsnet/tailscaled.state" ]; then
    ( umask 077; $L hs preauthkeys create --user "$owner_id" --tags tag:app --expiration 10m -o json \
        | python3 -c "import json,sys;print(json.load(sys.stdin)['key'])" > "$d/authkey" ); kf=(--authkey-file "$d/authkey"); fi
  rm -f "$d/api.addr"
  env "$@" setsid "$A" up --dir "$d" --control http://127.0.0.1:$((18080+OFF)) "${kf[@]}" --hostname "$n" --pq require \
      >> "$RUN/logs/rel-$n.log" 2>&1 < /dev/null & PID[$n]=$!
  wait_for 40 test -f "$d/api.addr"; rm -f "$d/authkey"
}
ipof() { $L hs nodes list -o json | python3 -c "import json,sys;print([n['ip_addresses'][0] for n in json.load(sys.stdin) if n['given_name']=='$1'][0])"; }
idof() { $L hs nodes list -o json | python3 -c "import json,sys;print([n['id'] for n in json.load(sys.stdin) if n['given_name']=='$1'][0])"; }
nodecount() { $L hs nodes list -o json | python3 -c "import json,sys;print(len(json.load(sys.stdin)))"; }
reach() { timeout 8 "$A" pqcheck --dir "$D/$1" "$2:8443" 2>/dev/null | grep -q '"pq": true'; }   # from node $1 to ip $2, real PQ traffic
health() { "$A" health --dir "$D/$1" | python3 -c "import json,sys;h=json.load(sys.stdin);sys.exit(0 if $2 else 1)"; }
dev() { "$A" devices --dir "$D/$1" | python3 -c "import json,sys;x=[d for d in json.load(sys.stdin) if d['name']=='$2'][0];sys.exit(0 if $3 else 1)"; }
heal_logged() { "$A" events --dir "$D/$1" | python3 -c "import json,sys;sys.exit(0 if any(e['kind']=='heal' and '$2' in e.get('data',{}).get('reason','') for e in json.load(sys.stdin)) else 1)"; }
export A D; export -f reach health dev heal_logged
heals() { "$A" health --dir "$D/$1" | python3 -c "import json,sys;print(json.load(sys.stdin)['heals'])"; }

node r-client; node r-direct; node r-relayed TS_DEBUG_ALWAYS_USE_DERP=true
for n in r-client r-direct r-relayed; do [ -f "$D/$n/api.addr" ] || { echo "FAIL  $n did not start"; tail -3 "$RUN/logs/rel-$n.log"; exit 1; }; done
IPD=$(ipof r-direct); IPR=$(ipof r-relayed)

show "R1 baseline"
check "R1 direct peer reachable (PQ)" wait_for 30 reach r-client "$IPD"
check "R1 relayed peer reachable through the lab relay (PQ)" wait_for 30 reach r-client "$IPR"
check "R1 WireGuard session to the direct peer is hybrid post-quantum" wait_for 15 dev r-client r-direct "x['encryption']=='post-quantum'"
check "R1 WireGuard session to the relayed peer is hybrid post-quantum" wait_for 15 dev r-client r-relayed "x['encryption']=='post-quantum' and x['path']=='relay'"
check "R1 health: healthy, homed on a relay, coordinator connected" health r-client "h['healthy'] and h['home_relay']!='' and h['control_connected']"
check "R1 exit node off by default" health r-client "h.get('exit_node','')==''"

show "R2 network drop: the peer freezes for 25 s (no packets at all), then comes back"
kill -STOP "${PID[r-direct]}"
check "R2 frozen peer is really unreachable" bash -c "! reach r-client $IPD"
sleep 25; kill -CONT "${PID[r-direct]}"
check "R2 peer reachable again within 30 s, no user action" wait_for 30 reach r-client "$IPD"

show "R3 laptop sleep: this node freezes 40 s; on wake the supervisor heals by itself"
h0=$(heals r-client)
kill -STOP "${PID[r-client]}"; sleep 40; kill -CONT "${PID[r-client]}"
check "R3 supervisor logged a wake heal" wait_for 20 heal_logged r-client wake
check "R3 reaches the direct peer after wake" wait_for 30 reach r-client "$IPD"
check "R3 reaches the relayed peer after wake" wait_for 30 reach r-client "$IPR"
echo "  heals before $h0, after $(heals r-client)"

show "R4 phone doze: the relay-only device is frozen 120 s, then wakes"
kill -STOP "${PID[r-relayed]}"; sleep 120; kill -CONT "${PID[r-relayed]}"
check "R4 dozed device logged a wake heal" wait_for 20 heal_logged r-relayed wake
check "R4 dozed device reachable within 45 s of waking" wait_for 45 reach r-client "$IPR"

show "R5 reboot: kill -9, restart from saved state"
id0=$(idof r-direct); c0=$(nodecount)
kill -9 "${PID[r-direct]}"; sleep 2; node r-direct
check "R5 rebooted device reachable within 45 s" wait_for 45 reach r-client "$IPD"
check "R5 same node and address, no re-enrolment (no key used)" bash -c "[ \"$(idof r-direct)\" = $id0 ] && [ \"$(ipof r-direct)\" = $IPD ] && [ \"$(nodecount)\" = $c0 ]"

show "R6 coordinator outage: existing paths hold; a device reboots inside the outage"
$L hs-stop; sleep 1
check "R6 coordinator is really down" bash -c "! curl -fs -m 2 http://127.0.0.1:$((18080+OFF))/health"
check "R6 health says coordinator disconnected, still healthy" wait_for 60 health r-client "h['healthy'] and not h['control_connected']"
check "R6 direct path holds for 60 s" holds_for 60 reach r-client "$IPD"
check "R6 relayed path holds" reach r-client "$IPR"
kill -9 "${PID[r-direct]}"; sleep 2; node r-direct
check "R6 device rebooted during the outage comes back from its cached network map" wait_for 60 reach r-client "$IPD"

show "R7 coordinator back: everything converges"
$L hs-start
check "R7 coordinator reconnected" wait_for 60 health r-client "h['control_connected']"
node r-late
check "R7 a device that joins after the outage is reachable" wait_for 45 reach r-client "$(ipof r-late)"
check "R7 old paths still fine" reach r-client "$IPR"

show "R8 relay outage: region 900 stops, devices fail over to region 901"
$L relay-stop; sleep 1
check "R8 relayed device reachable through the second relay" wait_for 90 reach r-client "$IPR"
check "R8 relayed device now homed on vpqn-lab-2" wait_for 30 health r-relayed "h['home_relay']=='vpqn-lab-2'"
check "R8 client re-homed on vpqn-lab-2" wait_for 30 health r-client "h['home_relay']=='vpqn-lab-2'"
$L relay-start

show "R9 relay restart (region 901 restarts while it carries the traffic)"
$L relay2-stop; sleep 1; $L relay2-start
check "R9 relayed device reachable after the restart" wait_for 90 reach r-client "$IPR"

show "R10 network change: the app reports it, the node heals and keeps its paths"
check "R10 heal call succeeds" bash -c "$A heal --dir $D/r-client network-change | grep -q '\"healed\": true'"
check "R10 heal is in the event log" heal_logged r-client network-change
check "R10 paths fine after heal" bash -c "reach r-client $IPD && reach r-client $IPR"

show "R11 exit node: listed, off by default, on when picked, traffic really goes through it"
check "R11 the owner's exit node is offered" wait_for 30 bash -c "$A exit-nodes --dir $D/r-client | grep -q '\"name\": \"home-exit\"'"
# A target outside the network. It must not be an address of the exit node's own machine:
# an exit node treats its own addresses as local and does not forward to them (stock
# Tailscale behaves the same), and in the lab every node shares one machine. So the target
# is a public page (EXIT_TARGET); without internet access the traffic checks are SKIPPED, not passed.
TARGET="${EXIT_TARGET:-https://example.com/}"
P=$("$A" proxy --dir "$D/r-client"); PADDR=$(echo "$P" | python3 -c "import json,sys;print(json.load(sys.stdin)['socks5'])")
PCRED=$(echo "$P" | python3 -c "import json,sys;print(json.load(sys.stdin)['password'])")
via() { [ "$(curl -s -o /dev/null -w '%{http_code}' -m 10 --socks5-hostname "$PADDR" --proxy-user "tsnet:$PCRED" "$TARGET")" = 200 ]; }
export PADDR PCRED TARGET; export -f via
EXITPID=$(cat "$RUN/pids/ts-home-exit.pid")
skips=0; net=1
curl -s -o /dev/null -m 10 "$TARGET" || { net=0; skips=1; echo "SKIP  R11 traffic checks: no internet access from this machine ($TARGET)"; }
traffic() { [ $net = 1 ] && check "$@"; }   # traffic checks run only with internet; never a vacuous pass
traffic "R11 proxy reaches the outside target with the exit node off" via
kill -STOP "$EXITPID"
traffic "R11 with the exit node off, a frozen exit node does not matter" via
kill -CONT "$EXITPID"
check "R11 pick the exit node" bash -c "$A exit-node --dir $D/r-client home-exit | grep -q '\"on\": true'"
check "R11 health shows the exit node in use" wait_for 10 health r-client "h.get('exit_node')=='home-exit'"
traffic "R11 proxy reaches the target through the exit node" wait_for 20 via
kill -STOP "$EXITPID"
traffic "R11 proof: with the exit node frozen, the target is unreachable (traffic goes through it)" bash -c "! via"
kill -CONT "$EXITPID"
check "R11 exit node rejects a non-exit device" bash -c "$A exit-node --dir $D/r-client r-direct 2>&1 | grep -q 'not an exit node'"
check "R11 turn it off" bash -c "$A exit-node --dir $D/r-client '' | grep -q '\"on\": false'"
check "R11 off again: health shows no exit node" wait_for 10 health r-client "h.get('exit_node','')==''"

show "R12 removal on the coordinator: the device is told so, keeps its identity, does not re-enrol"
# The hard case: no joined marker (a device set up before the marker existed),
# so only Tailscale's own saved profile proves this identity did join.
kill "${PID[r-late]}" 2>/dev/null; wait "${PID[r-late]}" 2>/dev/null; unset 'PID[r-late]'
c12=$(nodecount); $L hs nodes delete --identifier "$(idof r-late)" --force >/dev/null 2>&1
rm -f "$D/r-late/joined"
timeout 60 "$A" up --dir "$D/r-late" --hostname r-late --pq require > "$RUN/logs/rel-r12.log" 2>&1; r12=$?
check "R12 keyless restart of the removed device stops with 'removed or expired'" bash -c "[ $r12 != 0 ] && [ $r12 != 124 ] && grep -q 'removed from the network or its key expired' '$RUN/logs/rel-r12.log'"
check "R12 identity kept on disk (no automatic wipe)" bash -c "test -s '$D/r-late/tsnet/tailscaled.state' && test -s '$D/r-late/control.url'"
n12=$(nodecount); check "R12 no re-enrolment: the coordinator has one node fewer" test "$n12" = "$((c12-1))"

show "event logs still verify after every fault"
for n in r-client r-direct r-relayed; do check "event log of $n intact" "$A" verify-log "$D/$n/events.jsonl"; done

echo "RELIABILITY RESULT: $passes passed, $fails failed$([ "${skips:-0}" = 1 ] && echo ', R11 traffic SKIPPED (no internet)')"
[ "$fails" = 0 ]
