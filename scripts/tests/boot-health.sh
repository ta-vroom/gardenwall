#!/usr/bin/env bash
# Run the installed health decision logic with all host interactions stubbed.
set -euo pipefail
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
sed -e 's|/usr/lib/systemd/systemd-bless-boot|mock_bless|g' \
    -e 's|/dev/console|/dev/null|g' \
    -e 's|/usr/lib/gardenwall/health.conf|/dev/null|g' \
    -e 's|HEALTH_TIMEOUT_SEC=30|HEALTH_TIMEOUT_SEC=0|' \
    image/mkosi.extra/usr/libexec/gardenwall-boot-health >"$tmp/gate"
check_slot() (
    slot=$1
    mock_bless() { echo "$slot"; }
    systemctl() {
        if [[ $1 == is-active ]]; then [[ $slot == healthy ]]; return; fi
        [[ $* == "--no-block reboot" ]] && touch "$tmp/reboot"
    }
    nft() { return 0; }
    ip() { echo default; }
    curl() { return 0; }
    source "$tmp/gate"
)
check_slot healthy
if check_slot good; then exit 1; fi
test ! -e "$tmp/reboot"
if check_slot indeterminate; then exit 1; fi
test -e "$tmp/reboot"
