#!/usr/bin/env bash
# Step 1 (DESIGN.md "Relay admission"): relays keep working for known devices when the
# coordination server is down, and still refuse strangers and revoked keys.
# Needs `lab.sh up`. Restarting the relay forces every device to re-ask admission.
set -uo pipefail
LAB="$(cd "$(dirname "$0")" && pwd)"
BIN="${VPQN_BIN:-$HOME/vpqn-lab/bin}"; RUN="${VPQN_RUN:-$HOME/vpqn-lab/run}"; L="$LAB/lab.sh"
OFF="${VPQN_PORT_OFFSET:-0}"   # shift every lab port so several labs can run side by side
fails=0
check() { local n="$1"; shift; if "$@" >/dev/null 2>&1; then echo "PASS  $n"; else echo "FAIL  $n"; fails=$((fails+1)); fi; }
show() { echo "----- $*"; }
# Both helpers are bounded by wall-clock seconds, not attempts (a failing probe can take seconds each).
wait_for() { local end=$((SECONDS+$1)); shift; while [ "$SECONDS" -lt "$end" ]; do "$@" >/dev/null 2>&1 && return 0; sleep 0.5; done; return 1; }
# Invoked indirectly by a trap or callback.
# shellcheck disable=SC2329
stays_down() { local end=$((SECONDS+$1)); shift; while [ "$SECONDS" -lt "$end" ]; do "$@" >/dev/null 2>&1 && return 1; sleep 0.5; done; return 0; }
pids=()
# Invoked indirectly by a trap or callback.
# shellcheck disable=SC2329
cleanup() {
  local p
  for p in "${pids[@]}"; do kill "$p" 2>/dev/null; done
  [ -f "$RUN/pids/headscale.pid" ] || "$L" hs-start >/dev/null 2>&1
}
trap cleanup EXIT
owner_id=$($L hs users list -o json | python3 -c "import json,sys;print([u['id'] for u in json.load(sys.stdin) if u['name']=='owner'][0])")
app() { # name [env...]: a tagged app instance from a single-use key
  local n=$1; shift; local d="$RUN/step1/$n"; rm -rf "$d"; mkdir -p "$d"; chmod 700 "$d"
  ( umask 077; $L hs preauthkeys create --user "$owner_id" --tags tag:app --expiration 10m -o json \
      | python3 -c "import json,sys;print(json.load(sys.stdin)['key'])" > "$d/authkey" )
  env "$@" setsid "$BIN/vpqn" up --dir "$d" --control http://127.0.0.1:$((18080+OFF)) --authkey-file "$d/authkey" --hostname "$n" \
      > "$RUN/logs/step1-$n.log" 2>&1 < /dev/null & pids+=($!)
}
app s1-client
app s1-relayed TS_DEBUG_ALWAYS_USE_DERP=true
wait_for 30 test -f "$RUN/step1/s1-client/api.addr"; wait_for 30 test -f "$RUN/step1/s1-relayed/api.addr"; rm -f "$RUN"/step1/*/authkey
ip=$($L hs nodes list -o json | python3 -c "import json,sys;print([n['ip_addresses'][0] for n in json.load(sys.stdin) if n['given_name']=='s1-relayed'][0])")
nk=$($L hs nodes list -o json | python3 -c "import json,sys;print([n['node_key'] for n in json.load(sys.stdin) if n['given_name']=='s1-relayed'][0])")
# Invoked indirectly by a trap or callback.
# shellcheck disable=SC2329
through_relay() { local s=$SECONDS; timeout 8 "$BIN/vpqn" pqcheck --dir "$RUN/step1/s1-client" "$ip:8443" > "$RUN/pq-last.json" 2>&1; local rc=$?; echo "    [probe $((SECONDS-s))s rc=$rc $(grep -o '"pq": [a-z]*\|"error": "[^"]*' "$RUN/pq-last.json" | head -1)]" >> "$RUN/logs/step1-probes.log"; grep -q '"pq": true' "$RUN/pq-last.json"; }

show "baseline: coordination server up"
check "relayed device reachable through the lab relay (PQ)" wait_for 30 through_relay
"$BIN/vpqn" devices --dir "$RUN/step1/s1-client" --probe > "$RUN/step1-devices.json"
python3 -c "import json;[print('  s1-client sees %-12s path=%s relay=%s'%(d['name'],d['path'],d.get('relay',''))) for d in json.load(open('$RUN/step1-devices.json')) if d['name']=='s1-relayed']"
check "it really is on the relay path" python3 -c "import json,sys;d=[x for x in json.load(open('$RUN/step1-devices.json')) if x['name']=='s1-relayed'][0];sys.exit(0 if d['path']=='relay' else 1)"
homed_relay=$(python3 -c "import json;d=[x for x in json.load(open('$RUN/step1-devices.json')) if x['name']=='s1-relayed'][0];print(d.get('relay',''))" 2>/dev/null || true)
relay_probe_port=$((13340+OFF))
case "$homed_relay" in
  *901*|*lab2*) relay_probe_port=$((13342+OFF)) ;;
esac
echo "  active relay detected: ${homed_relay:-default} (probe port $relay_probe_port; restarts cover both lab regions 900 & 901)"

show "OUTAGE: coordination server stopped, relays restarted (every device must be re-admitted)"
$L hs-stop; sleep 1
check "coordination server is really down" bash -c "! curl -fs -m 2 http://127.0.0.1:$((18080+OFF))/health"
$L relays-restart
check "known device is re-admitted from the cache and reachable" wait_for 60 through_relay
check "admission came from the cache (outage-cached in the log)" bash -c "[ \$(grep -c outage-cached $RUN/logs/admit.log) -ge 1 ]"
"$BIN/derpprobe-unknown" -port "$relay_probe_port" | sed 's/^/  stranger: /'
check "a stranger's key is still refused during the outage" bash -c "out=\$($BIN/derpprobe-unknown -port $relay_probe_port); [ \$? = 0 ] && echo \"\$out\" | grep -q '^refused'"
check "refusal came from the cache (outage-unknown in the log)" bash -c "[ \$(grep -c outage-unknown $RUN/logs/admit.log) -ge 1 ]"

show "cache survives its own restart during the outage"
kill "$(cat "$RUN/pids/admit.pid")"; sleep 0.5
setsid nohup "$BIN/vpqn-admit" -listen 127.0.0.1:$((18096+OFF)) -upstream http://127.0.0.1:$((18080+OFF))/verify -state "$RUN/admit-cache.json" \
   -secret-file "$RUN/secrets/admit" >> "$RUN/logs/admit.log" 2>&1 < /dev/null & echo $! > "$RUN/pids/admit.pid"
sleep 1; $L relays-restart
check "known device re-admitted after cache restart" wait_for 60 through_relay

show "CONTROL: same outage, relays ask the coordination server directly (no cache)"
RELAY_VERIFY_URL=http://127.0.0.1:$((18080+OFF))/verify $L relays-restart
check "without the cache the known device is cut off (single point of failure shown)" stays_down 25 through_relay
RELAY_VERIFY_URL='' $L relays-restart
check "back on the cache: reachable again" wait_for 60 through_relay

show "revocation during the outage"
code=$(curl -s -o /dev/null -w '%{http_code}' -X POST -H "Authorization: Bearer wrong" -d '{"node_keys":["'"$nk"'"]}' http://127.0.0.1:$((18096+OFF))/v1/revoke)
check "revoke without the secret is refused (401)" test "$code" = 401
curl -s -X POST -H "Authorization: Bearer $(cat "$RUN/secrets/admit")" -d '{"node_keys":["'"$nk"'"]}' http://127.0.0.1:$((18096+OFF))/v1/revoke | sed 's/^/  /'
$L relays-restart
check "revoked device is refused by the relay during the outage" stays_down 25 through_relay
check "refusal came from the revocation (outage-revoked in the log)" bash -c "[ \$(grep -c outage-revoked $RUN/logs/admit.log) -ge 1 ]"

show "coordination server back: it is the authority again"
$L hs-start; $L relays-restart
check "device the server still knows is admitted again" wait_for 90 through_relay

show "unlink pushes revocation to the relay cache (step 0 + step 1)"
d="$RUN/step1/s1-linked"; rm -rf "$d"
# Mint a fresh single-use enrollment code on every run so step1 works standalone, after step0, and on retests.
s1_raw="S1$(openssl rand -hex 3 | tr '[:lower:]' '[:upper:]')"
s1_code="${s1_raw:0:4}-${s1_raw:4:4}"
printf '%s alice\n' "$s1_raw" >> "$RUN/link-codes"
setsid "$BIN/vpqn" link --dir "$d" --link-base http://127.0.0.1:$((18095+OFF)) --allow-insecure-loopback --code "$s1_code" --hostname s1-linked > "$RUN/logs/step1-linked.log" 2>&1 < /dev/null & pids+=($!)
wait_for 30 "$BIN/vpqn" devices --dir "$d"
before=$(grep -c 'revoked 1 node keys' "$RUN/logs/admit.log")
"$BIN/vpqn" unlink --dir "$d" >/dev/null
check "unlink told the relay cache (revoked 1 node keys)" wait_for 10 bash -c "[ \$(grep -c 'revoked 1 node keys' $RUN/logs/admit.log) -gt $before ]"
check "cache file holds node keys and times only (0600)" bash -c "[ \$(stat -c %a $RUN/admit-cache.json) = 600 ] && python3 -c \"import json;f=json.load(open('$RUN/admit-cache.json'));assert set(f)=={'seen','revoked'};assert all(k.startswith('nodekey:') for m in f.values() for k in m)\""

echo; [ $fails -eq 0 ] && echo "STEP1 RESULT: PASS (all checks)" || echo "STEP1 RESULT: FAIL ($fails checks failed)"
exit $fails
