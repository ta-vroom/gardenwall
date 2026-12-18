#!/usr/bin/env bash
# Test-only image. Never add the test service to the normal image overlay.
set -euo pipefail
version=0.0.1
work="$PWD/target/gardenwall-test"
mkdir -p "$work/image" "$work/scripts"
cp -a image/{mkosi.conf,mkosi.configure,mkosi.extra,mkosi.finalize,mkosi.images,mkosi.postinst-gardenwall.chroot,mkosi.profiles,mkosi.repart,mkosi.sandbox,mkosi.slot-size.conf,iota} "$work/image/"
cp scripts/run-vm.sh "$work/scripts/"
tree="$work/image/mkosi.extra"
units="$tree/usr/lib/systemd/system"
mkdir -p "$units/multi-user.target.wants" "$units/gardenwall-routerd.service.d"
install -Dm644 scripts/tests/vm-guest.py "$tree/usr/libexec/gardenwall-test.py"
cat >"$units/gardenwall-routerd.service.d/test.conf" <<'UNIT'
[Service]
Environment=ROUTERD_UNIX_SOCKET=/run/gardenwall/test.sock
Environment=ROUTERD_EXTRA_ARGS=--no-auth
RuntimeDirectoryMode=0700
ExecCondition=/usr/bin/grep -qv ^GardenwallClient$ /sys/class/dmi/id/product_name
UNIT
mkdir -p "$units/gardenwall-network.service.d"
cat >"$units/gardenwall-network.service.d/client.conf" <<'UNIT'
[Service]
ExecCondition=/usr/bin/grep -qv ^GardenwallClient$ /sys/class/dmi/id/product_name
UNIT
cat >"$units/gardenwall-test.service" <<'UNIT'
[Unit]
After=gardenwall-routerd.service systemd-networkd.service systemd-resolved.service kea-dhcp4.service unbound.service
Wants=gardenwall-routerd.service
[Service]
Type=oneshot
TimeoutStartSec=360
ExecStart=/usr/bin/python3 /usr/libexec/gardenwall-test.py
StandardOutput=tty
StandardError=tty
TTYPath=/dev/ttyS0
ExecStartPost=/usr/bin/echo GARDENWALL_VM_PASS
ExecStopPost=-/usr/bin/journalctl -u gardenwall-routerd -u systemd-sysupdated -u frr -u chronyd -u kea-dhcp6 -u kea-dhcp4 -u unbound -u unbound-anchor -u gardenwall-unbound-state -u gardenwall-network -u systemd-networkd --no-pager -n 60
ExecStopPost=/usr/bin/systemctl --no-block poweroff
UNIT
# A login prompt taking ownership of ttyS0 hangs up the test's stdout.
ln -sfn /dev/null "$units/serial-getty@ttyS0.service"
ln -sfn ../gardenwall-test.service "$units/multi-user.target.wants/"
GARDENWALL_IMAGE_DIR="$work/image" GARDENWALL_REQUIRE_EBPF=1 GARDENWALL_IMAGE_VERSION="$version" ./scripts/stage-image.sh
if [[ ! -e "$work/image/mkosi.key" ]]; then mkosi -C "$work/image" genkey; fi
mkosi -C "$work/image" --image-version="$version" --force build
python3 scripts/tests/vm-host.py "$work" "$version"
