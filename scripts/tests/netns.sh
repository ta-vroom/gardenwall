#!/usr/bin/env bash
# All writes happen in a fresh network namespace. Never fall back to host networking.
set -euo pipefail
GARDENWALL_PARENT_NETNS=$(readlink /proc/self/ns/net)
export GARDENWALL_PARENT_NETNS
exec unshare --user --map-root-user --net bash -eu -o pipefail <<'TEST'
ip link set lo up
ip link add eth0 type dummy
ip link add eth1 type dummy
cargo test --offline --locked -p routerd --test netns -- --ignored
ip route get 203.0.113.1 | grep -q 'dev eth0'
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
cargo build --offline --locked -p routerctl
cp config/*.pkl "$tmp/"
target/debug/routerctl validate "$tmp/router.pkl" --format nft >"$tmp/base"
nft --check -f "$tmp/base"
nft -f "$tmp/base"
nft list table ip gardenwall_nat | grep -q masquerade
ping -c1 -W1 127.0.0.1 >/dev/null
# Simulate a bad candidate in a managed chain, then restore using the generated script.
nft insert rule inet gardenwall_filter input icmp type echo-request drop
if ping -c1 -W1 127.0.0.1 >/dev/null; then exit 1; fi
nft -f "$tmp/base"
ping -c1 -W1 127.0.0.1 >/dev/null
# Install a dual-stack appliance policy, then remove the forward on rollback.
cp image/factory/*.pkl "$tmp/"
target/debug/routerctl validate "$tmp/router.pkl" --format nft >"$tmp/managed"
sed -i '$d' "$tmp/router.pkl"
cat >>"$tmp/router.pkl" <<'PKL'
  ipv6 = new {
    new { interface = "wan0"; acceptRa = true }
    new { interface = "lan0"; advertise = true; upstream = "wan0" }
  }
  forwards = new {
    new { wan = "wan0"; lan = "lan0"; protocol = "tcp"; port = 8443; target = "10.10.0.5"; targetPort = 443 }
  }
}
PKL
target/debug/routerctl validate "$tmp/router.pkl" --format nft >"$tmp/forward"
nft --check -f "$tmp/forward"
nft -f "$tmp/forward"
nft list table ip gardenwall_nat | grep -q 'dnat to 10.10.0.5:443'
# Exercise DNAT with fresh connections from a WAN host to a LAN listener.
# All three network namespaces are disposable.
ip link del eth0
ip link del eth1
unshare --net sleep 60 &
wan=$!
unshare --net sleep 60 &
lan=$!
trap 'kill "$wan" "$lan" ${server:-} 2>/dev/null || true; rm -rf "$tmp"' EXIT
for pid in "$wan" "$lan"; do
    for attempt in {1..50}; do
        [[ $(readlink "/proc/$pid/ns/net") != $(readlink /proc/self/ns/net) ]] && break
        sleep 0.02
    done
    [[ $(readlink "/proc/$pid/ns/net") != $(readlink /proc/self/ns/net) ]]
done
ip link add eth0 type veth peer name uplink netns "$wan"
ip link add eth1 type veth peer name client netns "$lan"
ip addr add 203.0.113.2/30 dev eth0
ip addr add 10.10.0.1/24 dev eth1
ip link set eth0 up
ip link set eth1 up
sysctl -qw net.ipv4.ip_forward=1
nsenter -t "$wan" -n ip addr add 203.0.113.1/30 dev uplink
nsenter -t "$wan" -n ip link set uplink up
nsenter -t "$lan" -n ip addr add 10.10.0.5/24 dev client
nsenter -t "$lan" -n ip link set client up
nsenter -t "$lan" -n ip route add default via 10.10.0.1
echo forwarded > "$tmp/index.html"
nsenter -t "$lan" -n python3 -m http.server 443 --bind 10.10.0.5 --directory "$tmp" &
server=$!
probe() {
    nsenter -t "$wan" -n curl --noproxy '*' -fs --max-time 2 http://203.0.113.2:8443/
}
for attempt in {1..20}; do
    if probe >"$tmp/result"; then break; fi
    sleep 0.1
done
grep -qx forwarded "$tmp/result"
nft -f "$tmp/managed"
if probe; then exit 1; fi
if nft list table ip gardenwall_nat | grep -q 'dnat to'; then exit 1; fi
TEST
