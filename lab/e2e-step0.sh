#!/usr/bin/env bash
# Step 0 (DESIGN.md "Enrolment"): link device = network join. Needs `lab.sh up`.
# A customer ("alice") links a PC and a phone with link codes; nothing else.
set -uo pipefail
LAB="$(cd "$(dirname "$0")" && pwd)"
BIN="${VPQN_BIN:-$HOME/vpqn-lab/bin}"; RUN="${VPQN_RUN:-$HOME/vpqn-lab/run}"; L="$LAB/lab.sh"
OFF="${VPQN_PORT_OFFSET:-0}"   # shift every lab port so several labs can run side by side
LINK=http://127.0.0.1:$((18095+OFF))
fails=0
check() { local n="$1"; shift; if "$@" >/dev/null 2>&1; then echo "PASS  $n"; else echo "FAIL  $n"; fails=$((fails+1)); fi; }
show() { echo "----- $*"; }
pids=()
# Invoked indirectly by a trap or callback.
# shellcheck disable=SC2329
cleanup() { for p in "${pids[@]}"; do kill "$p" 2>/dev/null; done; }
trap cleanup EXIT
link() { # name code -> starts `vpqn link` in the background
  local d="$RUN/link/$1"; rm -rf "$d"; mkdir -p "$d"
  setsid "$BIN/vpqn" link --dir "$d" --link-base "$LINK" --allow-insecure-loopback --code "$2" --hostname "$1" --pq require > "$RUN/logs/link-$1.log" 2>&1 < /dev/null &
  pids+=($!)
}
# Invoked indirectly by a trap or callback.
# shellcheck disable=SC2329
running() { "$BIN/vpqn" devices --dir "$RUN/link/$1" >/dev/null 2>&1; }
hsnodes() { $L hs nodes list -o json; }
wait_for() { local t=$1; shift; for _ in $(seq $((t*5))); do "$@" >/dev/null 2>&1 && return 0; sleep 0.2; done; return 1; }

show "alice links her PC with code AAAA-2222 (the existing link step, nothing else)"
t0=$(date +%s.%N); link alice-pc AAAA-2222
wait_for 30 running alice-pc; t1=$(date +%s.%N)
secs=$(python3 -c "print(round($t1-$t0,1))"); echo "  code -> node up and local API answering: ${secs} s"
check "PC joined the network after the link step alone" running alice-pc
check "under 10 seconds from code to connected" python3 -c "import sys;sys.exit(0 if $secs<10 else 1)"
check "link credential stored 0600, no network key left anywhere on disk" bash -c "[ \$(stat -c %a $RUN/link/alice-pc/link.json) = 600 ] && ! grep -rqs hskey- $RUN/link/alice-pc"

show "alice links her phone with code BBBB-3333"
link alice-phone BBBB-3333; wait_for 30 running alice-phone
check "phone joined" running alice-phone
sleep 3
hsnodes | python3 -c "import json,sys
for n in json.load(sys.stdin):
  if n['user']['name']=='alice': print('  coordination server: node', n['given_name'], 'user', n['user']['name'], 'tags', n.get('tags') or '-', 'online' if n.get('online') else 'offline')"
check "both nodes belong to alice's network user, untagged" bash -c "$L hs nodes list -o json | python3 -c \"import json,sys;a=[n for n in json.load(sys.stdin) if n['user']['name']=='alice'];assert len(a)==2 and all(not n.get('tags') for n in a)\""
"$BIN/vpqn" devices --dir "$RUN/link/alice-pc" --probe > "$RUN/alice-devices.json"
python3 -c "import json;[print('  alice-pc sees: %-14s path=%-6s reachable=%s'%(d['name'],d['path'],d['reachable'])) for d in json.load(open('$RUN/alice-devices.json'))]"
check "alice's PC sees and reaches her phone" python3 -c "import json,sys;d={x['name']:x for x in json.load(open('$RUN/alice-devices.json'))};sys.exit(0 if d.get('alice-phone',{}).get('reachable') else 1)"
check "alice sees none of the owner's devices (accounts are separate)" python3 -c "import json,sys;n={x['name'] for x in json.load(open('$RUN/alice-devices.json'))};sys.exit(0 if n<={'alice-pc','alice-phone'} else 1)"
check "the owner's laptop does not see alice's devices" bash -c "! $L ts owner-laptop status | grep -q alice"
ip=$($L hs nodes list -o json | python3 -c "import json,sys;print([n['ip_addresses'][0] for n in json.load(sys.stdin) if n['given_name']=='alice-phone'][0])")
"$BIN/vpqn" pqcheck --dir "$RUN/link/alice-pc" "$ip:8443" > "$RUN/alice-pq.json"; grep -o '"handshake": "[^"]*"' "$RUN/alice-pq.json" | sed 's/^/  /'
check "PC to phone is post-quantum (X25519MLKEM768)" grep -q '"pq": true' "$RUN/alice-pq.json"

show "alice unlinks her phone"
t0=$(date +%s); "$BIN/vpqn" unlink --dir "$RUN/link/alice-phone" > "$RUN/unlink.out" 2>&1; ul=$?; sed 's/^/  /' "$RUN/unlink.out"
check "unlink succeeds and the node confirms it left" bash -c "[ $ul = 0 ] && grep -q '\"left\": true' '$RUN/unlink.out'"
# Invoked indirectly by a trap or callback.
# shellcheck disable=SC2329
gone() { ! $L hs nodes list -o json | python3 -c "import json,sys;sys.exit(0 if any(n['given_name']=='alice-phone' for n in json.load(sys.stdin)) else 1)"; }
wait_for 60 gone; echo "  node removed from the coordination server after $(( $(date +%s)-t0 )) s"
check "unlink removed the phone's node within 60 s" gone
check "the phone's network state is wiped" bash -c "[ ! -e $RUN/link/alice-phone/tsnet ] && [ ! -e $RUN/link/alice-phone/link.json ]"
check "alice's PC no longer lists the phone (and still lists itself)" wait_for 30 bash -c "o=\$($BIN/vpqn devices --dir $RUN/link/alice-pc) && grep -q alice-pc <<<\"\$o\" && ! grep -q alice-phone <<<\"\$o\""

show "enrolment service down while alice links a tablet: the link must still succeed and heal by itself"
kill "$(cat "$RUN/pids/enroll.pid")"; sleep 1
link alice-tablet CCCC-4444
check "link succeeded during the outage (device credential stored)" wait_for 15 test -s "$RUN/link/alice-tablet/link.json"
check "not on the network yet, and retrying" wait_for 15 grep -q "retrying" "$RUN/logs/link-alice-tablet.log"
t0=$(date +%s)
setsid nohup "$BIN/vpqn-enroll" -listen 127.0.0.1:$((18090+OFF)) -headscale-bin "$BIN/headscale" -headscale-config "$RUN/hs/config.yaml" \
  -control-url http://127.0.0.1:$((18080+OFF)) -secret-file "$RUN/secrets/enroll" -state "$RUN/enroll-state.json" \
  >> "$RUN/logs/enroll.log" 2>&1 < /dev/null & echo $! > "$RUN/pids/enroll.pid"
wait_for 90 running alice-tablet; echo "  joined $(( $(date +%s)-t0 )) s after the service came back"
check "tablet joined by itself once enrolment was back" running alice-tablet

show "a wrong code joins nothing"
link mallory-pc ZZZZ-9999; sleep 3
check "wrong code: link refused, no node" bash -c "grep -q 'link failed' $RUN/logs/link-mallory-pc.log && ! $L hs nodes list -o json | grep -q mallory"

echo; [ $fails -eq 0 ] && echo "STEP0 RESULT: PASS (all checks)" || echo "STEP0 RESULT: FAIL ($fails checks failed)"
exit $fails
