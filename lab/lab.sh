#!/usr/bin/env bash
# vpqn lab: local coordination server (headscale), lab relay
# (derper, TLS), and stock Tailscale clients in userspace mode. No root, no TUN, no
# host network changes. Everything lives under $RUN; "down" stops only our PIDs.
set -euo pipefail
LAB="$(cd "$(dirname "$0")" && pwd)"
BIN="${VPQN_BIN:-$HOME/vpqn-lab/bin}"
RUN="${VPQN_RUN:-$HOME/vpqn-lab/run}"
OFF="${VPQN_PORT_OFFSET:-0}"   # shift every lab port so several labs can run side by side
HS=("$BIN/headscale" -c "$RUN/hs/config.yaml")
NODES="owner-laptop:owner:18601 kid-phone:kid:18602 living-room-tv:@tv:18603 home-exit:@exit:18604"

render() { # template -> stdout: @RUN@/@LAB@ filled in, every lab port (13000-19999) shifted by OFF
  python3 -c 'import re,sys;off=int(sys.argv[2]);s=open(sys.argv[1]).read().replace("@RUN@",sys.argv[3]).replace("@LAB@",sys.argv[4]);print(re.sub(r"\b1[3-9][0-9]{3}\b",lambda m:str(int(m.group())+off),s),end="")' "$1" "$OFF" "$RUN" "$LAB"
}
start() { # name, logfile, cmd...
  local n="$1" log="$2"; shift 2
  setsid nohup "$@" >"$log" 2>&1 < /dev/null &
  echo $! > "$RUN/pids/$n.pid"
}

ports_free() { # refuse to start a lab whose shifted ports are taken (another lab, another offset)
  python3 - "$OFF" "$LAB" <<'PY'
import re,socket,sys,glob
off=int(sys.argv[1]); lab=sys.argv[2]
skip={18510,8443}   # mesh-only ports, never bound on the host
ports=set()
for f in glob.glob(lab+"/*.sh")+glob.glob(lab+"/*.tmpl")+glob.glob(lab+"/*.yaml"):
    ports|={int(p) for p in re.findall(r"\b1[3-9][0-9]{3}\b",open(f).read())}
busy=[]
for p in sorted(ports-skip):
    s=socket.socket(); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
    try: s.bind(("127.0.0.1",p+off))
    except OSError: busy.append(p+off)
    finally: s.close()
if busy: sys.exit("lab ports already in use with offset %d: %s (pick another VPQN_PORT_OFFSET, e.g. a multiple of 100 that is not a multiple of 1000)"%(off,busy))
PY
}
up() {
  ports_free
  mkdir -p "$RUN"/{hs,pids,logs,ts}
  render "$LAB/headscale.yaml.tmpl" > "$RUN/hs/config.yaml"; render "$LAB/derp.yaml" > "$RUN/derp.yaml"
  start headscale "$RUN/logs/headscale.log" "${HS[@]}" serve
  for _ in $(seq 50); do curl -fs http://127.0.0.1:$((18080+OFF))/health >/dev/null && break; sleep 0.2; done
  mkdir -p "$RUN/secrets"; chmod 700 "$RUN/secrets"
  for f in enroll admit; do [ -f "$RUN/secrets/$f" ] || ( umask 077; openssl rand -hex 32 > "$RUN/secrets/$f" ); done
  # Relay admission cache (DESIGN.md "Relay admission"): relay -> cache -> coordination server /verify.
  start admit "$RUN/logs/admit.log" "$BIN/vpqn-admit" -listen 127.0.0.1:$((18096+OFF)) \
      -upstream http://127.0.0.1:$((18080+OFF))/verify -state "$RUN/admit-cache.json" -secret-file "$RUN/secrets/admit"
  # Relay: only clients the coordination server vouches for may use it.
  # Lab relay cert (self-signed; clients skip verification only because the DERP
  # map marks this node insecurefortests). Production relays use ACME.
  if [ ! -f "$RUN/derpcert/127.0.0.1.crt" ]; then mkdir -p "$RUN/derpcert"
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 30 -subj /CN=127.0.0.1 \
      -addext subjectAltName=IP:127.0.0.1 -keyout "$RUN/derpcert/127.0.0.1.key" -out "$RUN/derpcert/127.0.0.1.crt" 2>/dev/null; fi
  start_relay
  for u in owner kid dev; do "${HS[@]}" users create "$u" >/dev/null 2>&1 || true; done
  for spec in $NODES; do
    IFS=: read -r name user port <<<"$spec"
    d="$RUN/ts/$name"; mkdir -p "$d"
    start "ts-$name" "$RUN/logs/ts-$name.log" "$BIN/tailscaled" --tun=userspace-networking \
        --statedir="$d" --socket="$d/ts.sock" --port=0 --no-logs-no-support \
        --socks5-server="127.0.0.1:$((port+OFF))"
  done
  sleep 2
  for spec in $NODES; do
    IFS=: read -r name user port <<<"$spec"
    if [[ $user == @* ]]; then   # tagged device: owned by the owner group, no user identity
      key=$("${HS[@]}" preauthkeys create --user "$(uid owner)" --tags "tag:${user#@}" --expiration 1h -o json | key_of)
    else
      key=$("${HS[@]}" preauthkeys create --user "$(uid "$user")" --expiration 1h -o json | key_of)
    fi
    local extra=()
    if [ "$name" = home-exit ]; then extra+=(--advertise-exit-node); fi
    "$BIN/tailscale" --socket="$RUN/ts/$name/ts.sock" up --login-server=http://127.0.0.1:$((18080+OFF)) \
        --authkey="$key" --hostname="$name" --accept-dns=false --timeout=30s \
        "${extra[@]}"
  done
  # Enrolment service (next to headscale) and a stand-in for the host product's link server.
  [ -f "$RUN/link-codes" ] || printf 'AAAA2222 alice\nBBBB3333 alice\nCCCC4444 alice\n' > "$RUN/link-codes"
  start enroll "$RUN/logs/enroll.log" "$BIN/vpqn-enroll" -listen 127.0.0.1:$((18090+OFF)) -headscale-bin "$BIN/headscale" \
      -headscale-config "$RUN/hs/config.yaml" -control-url http://127.0.0.1:$((18080+OFF)) -secret-file "$RUN/secrets/enroll" \
      -state "$RUN/enroll-state.json" -admit-urls "${ADMIT_URLS:-http://127.0.0.1:$((18096+OFF))}" -admit-secret-file "$RUN/secrets/admit"
  start linklab "$RUN/logs/linklab.log" "$BIN/linklab" -listen 127.0.0.1:$((18095+OFF)) -codes "$RUN/link-codes" \
      -enroll-url http://127.0.0.1:$((18090+OFF)) -enroll-secret-file "$RUN/secrets/enroll"
  # A lab service on the host, shared on the mesh by the TV and the kid's phone (port 18510).
  mkdir -p "$RUN/www"; echo "hello from the lab service" > "$RUN/www/index.html"
  start www "$RUN/logs/www.log" python3 -m http.server $((18500+OFF)) --bind 127.0.0.1 --directory "$RUN/www"
  for n in living-room-tv kid-phone; do ts "$n" serve --bg --tcp 18510 tcp://127.0.0.1:$((18500+OFF)) >/dev/null; done
}
start_relay() { start_relay1; start_relay2; }
start_relay2() {   # second relay region (901): clients fail over to it when 900 is down
  start derper2 "$RUN/logs/derper2.log" "$BIN/derper" -a 127.0.0.1:$((13342+OFF)) -stun-port $((13479+OFF)) -http-port -1 \
      -certmode manual -certdir "$RUN/derpcert" -hostname 127.0.0.1 -c "$RUN/derper2.json" -verify-client-url "${RELAY_VERIFY_URL:-http://127.0.0.1:$((18096+OFF))/}" -verify-client-url-fail-open=false
}
start_relay1() {
  start derper "$RUN/logs/derper.log" "$BIN/derper" -a 127.0.0.1:$((13340+OFF)) -stun-port $((13478+OFF)) -http-port -1 \
      -certmode manual -certdir "$RUN/derpcert" -hostname 127.0.0.1 -c "$RUN/derper.json" -verify-client-url "${RELAY_VERIFY_URL:-http://127.0.0.1:$((18096+OFF))/}" -verify-client-url-fail-open=false
}
uid() { "${HS[@]}" users list -o json | python3 -c "import json,sys;print([u['id'] for u in json.load(sys.stdin) if u['name']=='$1'][0])"; }
key_of() { python3 -c "import json,sys;print(json.load(sys.stdin)['key'])"; }

down() { # stop only our PIDs, and wait until they are gone so their ports are free
  local ps=()
  for f in "$RUN"/pids/*.pid; do [ -f "$f" ] || continue
    p=$(cat "$f"); kill "$p" 2>/dev/null && ps+=("$p"); rm -f "$f"; done
  for p in "${ps[@]}"; do for _ in $(seq 50); do kill -0 "$p" 2>/dev/null || break; sleep 0.2; done
    kill -0 "$p" 2>/dev/null && kill -9 "$p" 2>/dev/null; done; return 0
}
ts() { local n="$1"; shift; "$BIN/tailscale" --socket="$RUN/ts/$n/ts.sock" "$@"; }

stop_pid() {
  local pf="$RUN/pids/$1.pid"
  [ -f "$pf" ] || return 0
  local p; p=$(cat "$pf")
  kill "$p" 2>/dev/null || true
  for _ in $(seq 30); do kill -0 "$p" 2>/dev/null || break; sleep 0.1; done
  kill -0 "$p" 2>/dev/null && kill -9 "$p" 2>/dev/null || true
  rm -f "$pf"
}
case "${1:-}" in
  up) up ;; down) down ;;
  ts) shift; ts "$@" ;;
  hs) shift; "${HS[@]}" "$@" ;;
  reset) down; rm -rf "$RUN" ;;
  relay-restart) stop_pid derper; start_relay1 ;;
  relay2-restart) stop_pid derper2; start_relay2 ;;
  relays-restart) stop_pid derper; stop_pid derper2; start_relay1; start_relay2 ;;
  relay-stop) stop_pid derper ;;
  relay-start) start_relay1 ;;
  relay2-stop) stop_pid derper2 ;;
  relay2-start) start_relay2 ;;   # RELAY_VERIFY_URL picks the admission path
  hs-stop) kill "$(cat "$RUN/pids/headscale.pid")"; rm -f "$RUN/pids/headscale.pid" ;;
  hs-start) start headscale "$RUN/logs/headscale.log" "${HS[@]}" serve
            for _ in $(seq 50); do curl -fs http://127.0.0.1:$((18080+OFF))/health >/dev/null && break; sleep 0.2; done ;;
  *) echo "usage: $0 up|down|reset|relay-restart|relay2-restart|relays-restart|relay-stop|relay-start|relay2-stop|relay2-start|hs-stop|hs-start|ts <node> <args>|hs <args>"; exit 2 ;;
esac
