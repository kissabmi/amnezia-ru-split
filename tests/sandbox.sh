#!/bin/bash
# Sandbox test for amnezia-ru-split. Runs in a throw-away user+net+mount namespace
# (dummy interfaces, its own iptables, tmpfs over /etc and /run): nothing on the host is touched.
#   tests/sandbox.sh [path/to/amnezia-ru-split]
set -u
if [ -z "${IN_NS:-}" ]; then
  IN_NS=1 exec unshare --user --map-root-user --net --mount "$0" "$@"
fi

HERE=$(cd "$(dirname "$0")" && pwd)
SCRIPT=${1:-$HERE/../amnezia-ru-split}
WORK=$(mktemp -d)
STATE=$WORK/state
ENDPOINT=9.9.9.9   # any public address; only used for a host route inside the namespace
ENDPOINT2=9.9.9.10
FAILS=0

# Test prefix list: the example routes plus two /32 (ip prints /32 routes without the mask)
python3 - "$HERE/../examples/routes.example.json" "$WORK/routes.json" <<'EOF'
import json, sys
routes = json.load(open(sys.argv[1]))
routes += [{"hostname": "52.57.8.173/32", "ip": ""}, {"hostname": "3.69.86.174/32", "ip": ""}]
json.dump(routes, open(sys.argv[2], "w"))
EOF
PREFIXES=$(python3 -c "import json;print(len(json.load(open('$WORK/routes.json'))))")

mount -t tmpfs tmpfs /etc && mkdir -p /etc/amnezia-ru-split /etc/systemd/system /etc/NetworkManager/dispatcher.d || exit 2
mount -t tmpfs tmpfs /run || exit 2
if [ -d /usr/local/libexec ]; then mount -t tmpfs tmpfs /usr/local/libexec || exit 2; fi
echo "$ENDPOINT" > /etc/amnezia-ru-split/vpn-endpoints

ip link set lo up
ip link add eth0 type dummy; ip addr add 10.99.0.2/24 dev eth0; ip link set eth0 up
ip route add default via 10.99.0.1 dev eth0 metric 600
ip link add amn0 type dummy; ip addr add 10.8.1.2/32 dev amn0; ip link set amn0 up
ip route add 0.0.0.0/1 dev amn0 metric 1; ip route add 128.0.0.0/1 dev amn0 metric 1

run() { python3 "$SCRIPT" "$1" --routes "$WORK/routes.json" --state "$STATE" >"$WORK/out" 2>&1; }
n186() { ip -4 route show proto 186 | wc -l; }
endpoint_route() { ip -4 route show "${1:-$ENDPOINT}/32"; }
rules() { iptables -w 3 -S amnvpn.110.allowNets | grep -c ryoku-ru-split; }
events() { # route change events while running a sync
  ip -4 monitor route >"$WORK/ev" & local mp=$!; sleep 0.4
  run sync; sleep 0.4; kill "$mp" 2>/dev/null; wait "$mp" 2>/dev/null
  grep -c . "$WORK/ev"
}
check() { # check "description" "actual" "expected"
  if [ "$2" = "$3" ]; then echo "PASS  $1"; else echo "FAIL  $1 (got '$2', want '$3')"; FAILS=$((FAILS + 1)); fi
}

echo "== VPN off (no Amnezia firewall chain)"
run sync; check "sync succeeds without the firewall chain" "$?" 0
check "direct routes + server route installed" "$(n186)" "$((PREFIXES + 1))"
check "server route goes through the physical gateway" "$(endpoint_route | grep -c 'via 10.99.0.1 dev eth0')" 1
check "second sync changes nothing" "$(events)" 0

echo "== VPN on (chain present)"
iptables -w 3 -N amnvpn.110.allowNets
run sync; check "sync succeeds with the chain" "$?" 0
check "firewall rules (tcp+udp per prefix, none for the server)" "$(rules)" "$((PREFIXES * 2))"
check "second sync changes nothing" "$(events)" 0

echo "== gateway changes"
ip route replace default via 10.99.0.9 dev eth0 metric 600
run sync
check "server route follows the new gateway" "$(endpoint_route | grep -c 'via 10.99.0.9')" 1
check "direct routes follow the new gateway" "$(ip -4 route show 77.88.0.0/18 | grep -c 'via 10.99.0.9')" 1

echo "== no physical default route"
ip route del default
run sync; check "sync does not fail" "$?" 0
check "server route is kept" "$(endpoint_route | grep -c 'via 10.99.0.9')" 1
ip route add default via 10.99.0.9 dev eth0 metric 600

echo "== hand-made route to the server is adopted"
ip route del "$ENDPOINT/32"; ip route add "$ENDPOINT/32" via 10.99.0.9 dev eth0
run sync; check "route is now tagged proto 186" "$(ip -4 route show "$ENDPOINT/32" proto 186 | wc -l)" 1

echo "== VPN server IP rotation (stale IP cleanup)"
echo "$ENDPOINT2" > /etc/amnezia-ru-split/vpn-endpoints
run sync; check "sync after IP change succeeds" "$?" 0
check "new server route installed" "$(ip -4 route show "$ENDPOINT2/32" proto 186 | grep -c 'via 10.99.0.9')" 1
check "old server route removed (no leak)" "$(endpoint_route "$ENDPOINT" | wc -l)" 0
echo "$ENDPOINT" > /etc/amnezia-ru-split/vpn-endpoints
run sync; check "sync back to original IP succeeds" "$?" 0
check "rotated-out IP removed" "$(endpoint_route "$ENDPOINT2" | wc -l)" 0

echo "== clear with active amn0 (VPN stays connected)"
run clear; check "clear succeeds" "$?" 0
check "nothing tagged proto 186 is left" "$(n186)" 0
check "firewall rules cleared" "$(rules)" 0
check "server route handed over to proto static" "$(endpoint_route | grep -c 'via 10.99.0.9 dev eth0 proto static')" 1
check "server still bypasses amn0" "$(ip -4 route get "$ENDPOINT" | grep -c 'dev eth0')" 1

echo "== clear with VPN off (amn0 routes absent)"
ip route del 0.0.0.0/1 dev amn0; ip route del 128.0.0.0/1 dev amn0
run sync; check "sync with VPN off succeeds" "$?" 0
run clear; check "clear with VPN off succeeds" "$?" 0
check "nothing tagged proto 186 is left (VPN off)" "$(n186)" 0
check "server route deleted when VPN is off" "$(endpoint_route | wc -l)" 0
ip route add 0.0.0.0/1 dev amn0 metric 1; ip route add 128.0.0.0/1 dev amn0 metric 1

echo "== uninstall with active amn0, missing units, missing owned.json"
cp "$WORK/routes.json" /etc/amnezia-ru-split/routes.json
python3 "$SCRIPT" sync --state "$STATE" >"$WORK/out" 2>&1
check "sync with default /etc routes succeeds" "$?" 0
rm -f "$STATE/owned.json"
python3 "$SCRIPT" uninstall --state "$STATE" >"$WORK/out" 2>&1
check "uninstall succeeds without systemd units or owned.json" "$?" 0
check "uninstall removes proto 186 routes" "$(n186)" 0
check "uninstall removes firewall rules" "$(rules)" 0
check "uninstall keeps server route via eth0 while amn0 is active" "$(ip -4 route get "$ENDPOINT" | grep -c 'dev eth0')" 1
check "uninstall removes /etc/amnezia-ru-split/routes.json" "$([ ! -e /etc/amnezia-ru-split/routes.json ] && echo 1 || echo 0)" 1
check "uninstall preserves user /etc/amnezia-ru-split/vpn-endpoints" "$([ -f /etc/amnezia-ru-split/vpn-endpoints ] && echo 1 || echo 0)" 1
python3 "$SCRIPT" sync --state "$STATE" >"$WORK/out" 2>&1
check "queued sync after uninstall is a clean no-op" "$?" 0
check "queued sync resurrects zero routes" "$(n186)" 0

echo "== rejected non-public / overlapping / malformed CIDRs"
for bad_json in \
  '[{"hostname":"224.0.0.0/12"}]' \
  '[{"hostname":"192.160.0.0/12"}]' \
  '[{"hostname":"169.240.0.0/12"}]' \
  '[{"hostname":"100.64.0.0/12"}]' \
  '[{"hostname":12345678}]' \
  '["77.88.0.0/18"]'
do
  printf '%s\n' "$bad_json" > "$WORK/bad.json"
  python3 "$SCRIPT" plan --routes "$WORK/bad.json" >"$WORK/out" 2>&1
  rc=$?
  check "rejects $bad_json" "$([ "$rc" -ne 0 ] && echo 1 || echo 0)" 1
done

echo "== why the server route is needed (Amnezia reads routes into 8 KiB)"
python3 "$SCRIPT" sync --routes "$HERE/../examples/routes.ru-sites.json" --state "$STATE" >/dev/null 2>&1
check "full example list sync succeeds" "$?" 0
check "full example list installs all 324 firewall rules" "$(rules)" 324
python3 "$HERE/../tools/netlink-check.py" >/dev/null; check "full example list overflows the 8 KiB reader" "$?" 1
python3 "$SCRIPT" clear --routes "$HERE/../examples/routes.ru-sites.json" --state "$STATE" >/dev/null 2>&1
check "full example list clear succeeds" "$?" 0
check "full example list clears all firewall rules" "$(rules)" 0
python3 "$HERE/../tools/netlink-check.py" >/dev/null; check "small table fits again after clear" "$?" 0

rm -rf "$WORK"
[ "$FAILS" = 0 ] && { echo "ALL PASSED"; exit 0; }
echo "$FAILS FAILED"; exit 1
