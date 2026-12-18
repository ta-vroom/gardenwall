# Gardenwall roadmap

The image runs Kea DHCPv4 and Unbound on the factory LAN. Routerd persists authenticated configuration generations, but the DHCP pool, DNS listener, networkd settings and perimeter rules still come from the image. Rolling back a generation currently leaves those settings unchanged.

## 1. Make routerd the source of truth for networking

- [ ] Add typed DHCP and DNS configuration to Pkl and Rust. Refer to logical interfaces, derive subnets and gateways from their addresses, and migrate existing installations without changing their active ports.
- [ ] Render Kea subnets, lease times, pools, options and reservations. Reject overlapping pools, conflicting addresses and accidental DHCP exposure on WAN.
- [ ] Render Unbound listeners, client access rules, DNSSEC settings, recursion or forwarding, and local A and PTR records. Register static DHCP reservations. Define how the router itself resolves names during boot and recovery.
- [ ] Generate WAN DHCP and LAN networkd settings alongside nftables service rules. Retain a minimal default-deny firewall before routerd starts.
- [ ] Validate all affected files before activation with native checks including `kea-dhcp4 -t`, `unbound-checkconf` and `nft --check`. Apply changes in dependency order, reload only affected services and restore the previous configuration on failure or timeout.
- [ ] Keep leases, trust anchors and host keys outside generations. Detect configuration drift and report DHCP and DNS health in the API and console.

**Acceptance test** — Change the LAN subnet, pool and DNS records through routerd. Have the second QEMU guest renew its lease and verify forward and reverse DNS, WAN connectivity and firewall isolation. Repeat after a timed rollback, a failed reload and a reboot. Exercise recursive DNS and DNSSEC against a controlled upstream.

## 2. Make generation recovery safe across OS updates

- [ ] Associate each A/B slot with a compatible confirmed generation. Migrate schemas into new generations and test fallback to the older slot. Legacy releases still read the last JSON checkpoint.
- [ ] Add consistent backup, verification, export and rescue restore commands. Test interrupted writes, disk exhaustion, missing chunks and recovery with a replacement device.
- [ ] Add generation pinning, retention limits and garbage collection. Preserve authenticated history across pruning and protect active, pending, pinned and slot-required generations.
- [ ] Separate secrets from configuration snapshots and Git exports. Define key backup and rotation, optional TPM protection and an external rollback counter. A local MAC cannot detect replay of an entire valid store.
- [ ] Record actor and activation outcomes, including automatic rollback. Provide generation comparisons and history pagination.

## 3. Extend administration and client coverage

- [ ] Add CLI and web controls for DHCP reservations, active leases, DNS overrides and resolver statistics. Preserve user-authored Pkl modules when editing managed settings.
- [ ] Test multiple LANs and VLANs, reservation collisions and WAN-side rejection. Add dynamic lease registration with expiration and conflict handling.
- [ ] Add IPv6 router advertisements, DHCPv6 and corresponding firewall and DNS policies.
