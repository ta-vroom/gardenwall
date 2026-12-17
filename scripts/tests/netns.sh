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
cp config/*.pkl "$tmp/"
target/debug/routerd validate "$tmp/router.pkl" --format nft >"$tmp/base"
nft --check -f "$tmp/base"
nft -f "$tmp/base"
nft list table ip gardenwall_nat | grep -q masquerade
ping -c1 -W1 127.0.0.1 >/dev/null
# Simulate a bad candidate in a managed chain, then restore using the generated script.
nft insert rule inet gardenwall_filter input icmp type echo-request drop
if ping -c1 -W1 127.0.0.1 >/dev/null; then exit 1; fi
nft -f "$tmp/base"
ping -c1 -W1 127.0.0.1 >/dev/null
TEST
