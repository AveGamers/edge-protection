#!/usr/bin/env bash
#
# End-to-end test on a disposable Debian/Ubuntu host (run as root).
#
# Installs a release, configures it through the API like an operator would,
# and checks Minecraft Java and Bedrock through a WireGuard tunnel, including
# that the backend sees the client's real address.
#
#   e2e.sh install <dist-dir> <version>
#   e2e.sh upgrade <dist-dir> <version> <from-version>
#
# <dist-dir> holds edge-protection-<version>.tar.gz(.sha256), as `make
# package-only` writes it. "upgrade" installs <from-version> from GitHub first,
# checks it, then runs edge-update to <version> and checks again.
#
# Topology (network namespaces, so the host's own uplink is never touched):
#   client 203.0.113.2 --(wan0)-- edge 203.0.113.1      "internet"
#   edge 10.99.0.1 --(bk0)-- backend 10.99.0.2           backend's uplink
#   edge wg0 10.66.0.1 ==== backend 10.66.0.2            WireGuard tunnel

set -Eeuo pipefail

MODE=${1:?mode}
DIST=$(realpath "${2:?dist dir}")
VERSION=${3:?version}
FROM=${4:-}
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
WORK=$(mktemp -d)
B=https://127.0.0.1
J="$WORK/jar"
PW="e2e-$(head -c 12 /dev/urandom | od -An -tx1 | tr -d ' \n')"
CSRF=""

step() { printf '\n==> %s\n' "$*"; }
pass() { printf '  ok  %s\n' "$*"; }
dump() {
  set +e
  echo "---- diagnostics"
  for u in edged gate edge-sentry caddy edge-xdp; do echo "$u: $(systemctl is-active "$u")"; done
  journalctl -u edged -u gate -u edge-sentry --no-pager -n 60
  nft list ruleset | head -120
  ip netns exec backend wg show
  cat "$WORK/fake.log" 2>/dev/null
}
fail() { echo "E2E FAIL: $*" >&2; dump >&2; exit 1; }
trap 'fail "command failed at line $LINENO"' ERR

api() { # METHOD PATH [curl args]
  local m=$1 p=$2
  shift 2
  curl --fail-with-body -sSk -b "$J" -c "$J" -X "$m" -H "X-CSRF-Token: $CSRF" -H 'Content-Type: application/json' "$@" "$B$p"
}
login() {
  CSRF=$(jq -n --arg p "$1" '{username:"admin",password:$p}' |
    curl -fsSk -c "$J" -H 'Content-Type: application/json' -d @- "$B/api/login" | jq -r .csrfToken)
  [ -n "$CSRF" ] && [ "$CSRF" != null ] || fail "login failed"
}
in_client() { ip netns exec client "$@"; }
wait_for() { # SECONDS CMD...
  local n=$1
  shift
  for _ in $(seq "$n"); do "$@" >/dev/null 2>&1 && return 0; sleep 1; done
  return 1
}

network() {
  step "Test network"
  ip netns add client
  ip netns add backend
  ip link add wan0 type veth peer name cli0
  ip link set cli0 netns client
  ip addr add 203.0.113.1/24 dev wan0
  ip link set wan0 up
  ip -n client addr add 203.0.113.2/24 dev cli0
  ip -n client link set cli0 up
  ip -n client link set lo up
  ip -n client route add default via 203.0.113.1
  ip addr add fd00:203::1/64 dev wan0 nodad
  ip -n client addr add fd00:203::2/64 dev cli0 nodad
  ip -n client -6 route add default via fd00:203::1
  ip link add bk0 type veth peer name bk1
  ip link set bk1 netns backend
  ip addr add 10.99.0.1/30 dev bk0
  ip link set bk0 up
  ip -n backend addr add 10.99.0.2/30 dev bk1
  ip -n backend link set bk1 up
  ip -n backend link set lo up
  ip -n backend route add default via 10.99.0.1
  # The XDP filter attaches to the test WAN, not the host's uplink. The
  # installer keeps an existing xdp.conf.
  mkdir -p /etc/edge-protection
  sed 's/^IFACE=.*/IFACE="wan0"/' "$ROOT/deploy/xdp.conf.example" > /etc/edge-protection/xdp.conf
  pass "namespaces client and backend"
}

release_server() {
  step "Local release server for ${VERSION}"
  local r="$WORK/rel/api/v4/projects/1/packages/generic/edge-protection"
  mkdir -p "$r/$VERSION" "$r/latest"
  cp "$DIST/edge-protection-${VERSION}.tar.gz" "$DIST/edge-protection-${VERSION}.tar.gz.sha256" "$r/$VERSION/"
  echo "$VERSION" > "$r/latest/version.txt"
  (cd "$WORK/rel" && exec python3 -m http.server 8099 --bind 127.0.0.1 >/dev/null 2>&1) &
  wait_for 20 curl -fs "http://127.0.0.1:8099/api/v4/projects/1/packages/generic/edge-protection/latest/version.txt" ||
    fail "release server did not start"
  pass "http://127.0.0.1:8099"
}
LOCAL_SOURCE=(EDGE_RELEASE_SOURCE=gitlab EDGE_GITLAB_URL=http://127.0.0.1:8099 EDGE_PROJECT_ID=1 EDGE_DEPLOY_TOKEN=local)

install_release() { # VERSION SOURCE(local|github)
  step "Install $1 (${2})"
  local log="$WORK/install-$1.log" script="$ROOT/install.sh"
  if [ "$2" = github ]; then
    script="$WORK/install-$1.sh"
    curl -fsSLo "$script" "https://raw.githubusercontent.com/AveGamers/edge-protection/$1/install.sh"
    EDGE_VERSION="$1" bash "$script" > "$log" 2>&1 || { tail -40 "$log"; fail "install $1"; }
  else
    env "${LOCAL_SOURCE[@]}" EDGE_VERSION="$1" bash "$script" > "$log" 2>&1 || { tail -40 "$log"; fail "install $1"; }
  fi
  grep -q "Installation complete ($1)" "$log" || { tail -40 "$log"; fail "install $1 did not complete"; }
  if grep -q "Observability incomplete" "$log"; then grep "Observability incomplete" "$log"; fail "observability incomplete"; fi
  OTP=$(sed -r 's/\x1b\[[0-9;]*m//g' "$log" | awk '/Password/{print $2}' | tail -1)
  [ -n "$OTP" ] || fail "no one-time password in the install output"
  pass "installed $1"
}

configure() {
  step "Configure through the API"
  wait_for 60 curl -fsk "$B/api/health" || fail "dashboard not reachable"
  login "$OTP"
  jq -n --arg c "$OTP" --arg n "$PW" '{current:$c,new:$n}' | api POST /api/me/password -d @- >/dev/null
  login "$PW"
  pass "admin password changed"

  api GET /api/services | jq '.WAN = "wan0" | .PublicAddrs = ["203.0.113.1", "fd00:203::1"]' | api PUT /api/node -d @- >/dev/null
  pass "node WAN wan0, public addresses 203.0.113.1 and fd00:203::1"

  # Dual-stack tunnel and wildcard UDP ports exist from v0.2.0-rc5; older releases get the plain tunnel.
  local tunnel='{"name":"wg0","address":"10.66.0.1/24","port":51820,"endpoint":"10.99.0.1"}'
  [ "$1" = new ] && tunnel='{"name":"wg0","address":"10.66.0.1/24","address6":"fd66::1/64","port":51820,"endpoint":"10.99.0.1","udpPorts":[19134]}'
  api POST /api/wg/backends -d "$tunnel" | jq -r .backendConfig > "$WORK/edge.conf"
  grep -q '^\[Peer\]' "$WORK/edge.conf" || fail "no backend config returned"
  # wg-quick reads only /etc/wireguard (AppArmor on Ubuntu); the name "bk"
  # keeps it apart from the edge's own wg0.conf.
  install -m 600 "$WORK/edge.conf" /etc/wireguard/bk.conf
  ip netns exec backend wg-quick up bk > "$WORK/wg-quick.log" 2>&1 || { cat "$WORK/wg-quick.log"; fail "wg-quick up in the backend namespace"; }
  # Gone right away: the edge's installer brings up every config in
  # /etc/wireguard, which would put the backend's address on the edge itself.
  rm -f /etc/wireguard/bk.conf
  pass "tunnel wg0 created, backend side up"

  api GET /api/services | jq --arg mode "$1" '.Services = [
    {name:"java", enabled:true, protocol:"minecraft-java", listen:[{port:25565}], hostnames:["mc.e2e.test"],
     endpoints:[{name:"b1", host:"10.66.0.2", port:25565, transport:"wireguard", tunnel:"wg0", proxyProtocol:true}]},
    {name:"bedrock", enabled:true, protocol:"minecraft-bedrock", listen:[{port:19132}],
     endpoints:([{name:"b1", host:"10.66.0.2", port:19132, transport:"wireguard", tunnel:"wg0", proxyProtocol:false}]
       + (if $mode == "new" then [{name:"b1v6", host:"fd66::2", port:19132, transport:"wireguard", tunnel:"wg0", proxyProtocol:false}] else [] end))}
  ] + (if $mode == "new" then [
    {name:"wild", enabled:true, protocol:"minecraft-bedrock", listen:[{port:19134}],
     endpoints:[{name:"v4", host:"10.66.0.2", port:19134, transport:"wireguard", tunnel:"wg0", proxyProtocol:false},
                {name:"v6", host:"fd66::2", port:19134, transport:"wireguard", tunnel:"wg0", proxyProtocol:false}]}
  ] else [] end)' | api PUT /api/services -d @- >/dev/null
  api POST /api/services/validate | jq -e .ok >/dev/null || fail "services did not validate"
  api POST /api/services/apply >/dev/null
  local id
  id=$(api POST /api/services/firewall/apply | jq -r .id)
  [ -n "$id" ] && [ "$id" != null ] || fail "firewall apply returned no id"
  api POST /api/services/firewall/confirm -d "{\"id\":\"$id\"}" | jq -e '.status == "confirmed"' >/dev/null
  api POST /api/setup/done >/dev/null
  pass "services applied, firewall confirmed, setup done"
}

backend() {
  step "Backend"
  local v6=""
  ip -n backend -6 addr show dev bk | grep -q fd66::2 && v6=fd66::2
  ip netns exec backend python3 -I "$ROOT/test/e2e/fakebackend.py" 10.66.0.2 $v6 > "$WORK/fake.log" 2>&1 &
  wait_for 30 bash -c "ip netns exec backend wg show bk latest-handshakes | awk '{exit !(\$2 > 0)}'" ||
    fail "no WireGuard handshake"
  pass "fake backend on 10.66.0.2, tunnel handshake done"
}

checks() { # LABEL
  step "Checks ($1)"
  for u in edged caddy gate edge-sentry edge-xdp crowdsec; do
    systemctl is-active --quiet "$u" || fail "$u is not active"
  done
  if [ "${EDGE_ENABLE_OBSERVABILITY:-y}" = y ]; then
    for u in prometheus prometheus-alertmanager edge-node-exporter loki alloy grafana-server; do
      systemctl is-active --quiet "$u" || fail "$u is not active"
    done
  fi
  pass "units active"

  local out
  out=$(wait_for 20 in_client python3 -I "$ROOT/deploy/mc-probe.py" mc.e2e.test --addr 203.0.113.1 && in_client python3 -I "$ROOT/deploy/mc-probe.py" mc.e2e.test --addr 203.0.113.1) ||
    fail "Java status through the edge failed"
  grep -q "client=203.0.113.2" <<<"$out" || { echo "$out"; fail "Java backend did not see the client address"; }
  pass "Java status via sentry -> gate -> tunnel, backend saw 203.0.113.2 (PROXY v2)"

  if in_client python3 -I "$ROOT/deploy/mc-probe.py" unknown.e2e.test --addr 203.0.113.1 >/dev/null 2>&1; then
    fail "unknown hostname was not rejected"
  fi
  pass "unknown hostname rejected"

  out=$(in_client python3 -I "$ROOT/deploy/bedrock-probe.py" 203.0.113.1 --kind ping --count 2) || true
  grep -q "client=203.0.113.2" <<<"$out" || { echo "$out"; fail "Bedrock ping did not reach the backend with the client address"; }
  pass "Bedrock RakNet via DNAT + tunnel, backend saw 203.0.113.2"

  [ "$(in_client curl -s -o /dev/null -w '%{http_code}' -m 5 http://203.0.113.1:19132/)" = 404 ] ||
    fail "TCP on the Bedrock port (NetherNet signaling) not forwarded"
  pass "TCP 19132 forwarded (NetherNet signaling)"

  # Self-backups (timer + dashboard state) exist from the release that ships edge-backup.timer.
  if [ -f /etc/systemd/system/edge-backup.timer ]; then
    systemctl is-enabled --quiet edge-backup.timer || fail "edge-backup.timer not enabled"
    systemctl start edge-backup.service
    [ -d /var/backups/edge-protection/latest/etc/var/lib/edge-protection ] || fail "backup lacks the dashboard state"
    pass "self-backup timer enabled, snapshot contains the dashboard state"
  else
    backup.sh >/dev/null
    pass "backup.sh runs (release without self-backups)"
  fi

  login "$PW"
  [ "$(api GET /api/version | jq -r .version)" = "$1" ] || fail "running version is not $1"
  pass "running $1"
}

ping_raknet() { # HOST PORT -> prints the pong's MOTD field
  in_client python3 -I - "$1" "$2" <<'PY'
import socket, struct, sys, time
magic = bytes.fromhex("00ffff00fefefefefdfdfdfd12345678")
host, port = sys.argv[1], int(sys.argv[2])
fam = socket.AF_INET6 if ":" in host else socket.AF_INET
s = socket.socket(fam, socket.SOCK_DGRAM)
s.settimeout(3)
for _ in range(3):
    s.sendto(b"\x01" + struct.pack(">q", int(time.time() * 1000)) + magic + b"\x00" * 8, (host, port))
    try:
        print(s.recvfrom(2048)[0][35:].decode().split(";")[1])
        break
    except socket.timeout:
        pass
PY
}

checks_new() {
  step "Checks for features of this release"
  [ "$(ping_raknet fd00:203::1 19132)" = "client=fd00:203::2" ] || fail "Bedrock over IPv6 did not reach the IPv6 backend with the client address"
  pass "Bedrock over IPv6 via dnat ip6 + dual-stack tunnel, backend saw fd00:203::2"
  [ "$(sysctl -n net.ipv6.conf.all.forwarding)" = 1 ] && [ "$(sysctl -n net.ipv6.conf.wan0.accept_ra)" = 2 ] ||
    fail "IPv6 forwarding with accept_ra=2 not enabled"
  pass "IPv6 forwarding on, accept_ra=2 on the WAN"
  [ "$(ping_raknet 203.0.113.1 19134)" = "client=203.0.113.2" ] || fail "wildcard UDP server (IPv4) not answered through the tunnel"
  [ "$(ping_raknet fd00:203::1 19134)" = "client=fd00:203::2" ] || fail "wildcard UDP server (IPv6) not answered through the tunnel"
  pass "UDP server on a wildcard socket answers through the tunnel (udpPorts), IPv4 and IPv6"

  login "$PW"
  systemctl restart edged
  wait_for 60 curl -fsk "$B/api/health" || fail "edged did not come back"
  [ "$(api GET /api/me | jq -r .username)" = admin ] || fail "session did not survive a planned edged restart"
  pass "session survives a planned edged restart"
  [ ! -e /var/lib/edge-protection/sessions.json ] || fail "sessions.json must be consumed on start"
  api GET '/api/system/update?check=1' | jq -e '.latest != null and (.error | not)' >/dev/null || fail "update check failed"
  pass "update check answers"
}

update_to() { # VERSION
  step "edge-update to $1"
  local env="$WORK/update.env"
  cp /etc/edge-protection/install.env "$env"
  printf '%s\n' "${LOCAL_SOURCE[@]}" >> "$env"
  EDGE_ENV_FILE="$env" edge-update "$1" > "$WORK/update.log" 2>&1 || { tail -40 "$WORK/update.log"; fail "edge-update failed"; }
  grep -q "succeeded and is healthy" "$WORK/update.log" || { tail -40 "$WORK/update.log"; fail "update not healthy"; }
  wait_for 60 curl -fsk "$B/api/health" || fail "dashboard not back after the update"
  pass "updated to $1"
}

[ "$(id -u)" = 0 ] || fail "run as root"
for c in jq curl python3 ip; do command -v "$c" >/dev/null || fail "$c missing"; done
network
release_server
case "$MODE" in
  install)
    install_release "$VERSION" local
    configure new
    backend
    checks "$VERSION"
    checks_new
    ;;
  upgrade)
    [ -n "$FROM" ] || fail "upgrade needs <from-version>"
    install_release "$FROM" github
    configure old
    backend
    checks "$FROM"
    update_to "$VERSION"
    checks "$VERSION"
    ;;
  *) fail "mode must be install or upgrade" ;;
esac
printf '\nE2E PASSED (%s %s)\n' "$MODE" "$VERSION"
