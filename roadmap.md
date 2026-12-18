# Gardenwall roadmap

New installations use managed networking. The image provides bootstrap networking for early boot and legacy generations. Routerd applies managed network and service settings with each generation.

## P0 essentials

- [x] Manage DHCP and DNS through routerd as detailed below.
- [x] Support static IPv4 and IPv6 routes independently of dynamic routing. Expose gateways and static routes in Easy mode.
- [x] Manage VLAN interfaces and per-VLAN firewall zones. Support IPv6 prefix delegation, router advertisements, DHCPv6 and matching firewall and DNS policies.
- [x] Manage outbound NAT and port forwarding with rollback tests.
- [x] Synchronize the appliance clock over NTP and allow administrators to serve time on selected LANs.

## P1 everyday networking

- [x] WireGuard with per-peer routes, a WAN listener and explicit LAN access.
- [x] PPPoE WAN with reconnection, DNS and masquerading on the session.
- [x] Dynamic DNS using signed RFC 2136 updates on WAN address changes.
- [x] Smart Queue Management with CAKE in both directions.
- [x] Per-interface traffic rates, byte counts, packet counts, drops and errors.
- [x] Authenticated ping, traceroute, DNS lookup and route lookup.

Next verification work

- [ ] Exercise PPPoE session establishment, DNS changes and reconnection against an access concentrator.
- [ ] Verify a WireGuard handshake, LAN access restrictions and key rotation from a remote peer.
- [ ] Measure queue latency under saturation and test RFC 2136 updates against an authoritative server through an address change.

## Native service and network interfaces

The [migration plan](migration.md) tracks implementation details, prerequisites and tests. These priorities cover the control plane separately from the networking feature priorities.

- [x] P0 — Use typed zbus calls for service, socket and timer jobs, daemon reloads, extension service restarts and logind reboot scheduling. Verify completion and unit state.
- [x] P0 — Use rtnetlink for interface reconciliation, route diagnostics, WAN address discovery, IFB management and kernel drift checks. Subscribe to systemd properties and link, address and route events with periodic reconciliation.
- [x] P1 — Discover update targets and versions over sysupdate1. Download, verify and install the selected version. Show progress, support cancellation and check the installed inventory.
- [x] P1 — Refresh signed system and configuration extensions through systemd units and read merged image metadata. Reload networkd through network1 and delete obsolete virtual links through rtnetlink. Read the selected EFI boot entry directly.
- [ ] P1 — Exercise signed OS and extension updates on both architectures. Test interruption, recovery of pending updates and rollback after a failed trial boot. Preserve independent boot health checks.
- [ ] P1 — Add WireGuard Generic Netlink state, Netfilter connection tracking and NIC capabilities and counters through ethtool and routing Netlink.
- [ ] P2 — Evaluate native nftables transactions, then migrate traffic control and CAKE while preserving atomic policy application, queue ownership and rollback.

## Dynamic routing and forwarding performance

- [x] Keep FRR installed and make BGP opt-in in Expert mode. Keep saved peers dormant by default. Skip reloads when rendered and running state match.
- [x] Report drift in FRR files, daemon state, running configuration, static routes, VLANs and static IPv6 addresses.
- [ ] Test enabled BGP across OS upgrades, cold boot and timed rollback with a live peer.
- [ ] Compare ordinary forwarding, nftables flowtables and XDP on the same hardware. Measure packets per second, latency under load and CPU use with small packets and mixed traffic. Verify firewall drops, NAT, counters and policy changes on established flows before enabling acceleration.

## 1. Make routerd the source of truth for networking

- [x] Add typed DHCP and DNS configuration to Pkl and Rust. Refer to logical interfaces and derive subnets and gateways from their addresses.
- [ ] Automate migration of legacy generations while preserving active ports and custom schemas.
- [x] Render Kea subnets, lease times, pools, options and reservations. Reject overlapping pools, conflicting addresses and accidental DHCP exposure on WAN.
- [x] Render Unbound listeners, client access rules, DNSSEC settings, recursion or forwarding, and local A and PTR records. Register static DHCP reservations. Define how the router itself resolves names during boot and recovery.
- [x] Generate WAN DHCP and LAN networkd settings alongside nftables service rules. Retain a minimal default-deny firewall before routerd starts.
- [ ] Validate all affected files before activation with native checks including `kea-dhcp4 -t`, `unbound-checkconf` and `nft --check`. Apply changes in dependency order, reload only affected services and restore the previous configuration on failure or timeout.
- [ ] Keep leases, trust anchors and host keys outside generations. Detect configuration drift and report DHCP and DNS health in the API and console.

**Acceptance test** — Change the LAN subnet, pool and DNS records through routerd. Have the second QEMU guest renew its lease and verify forward and reverse DNS, WAN connectivity and firewall isolation. Repeat after a timed rollback, a failed reload and a reboot. Exercise recursive DNS and DNSSEC against a controlled upstream.

### Proposed routerd service lifecycle

routerd owns the desired state for each managed service. systemd supervises processes, enforces resource limits and handles bounded crash retries. The console and CLI submit changes through the same routerd transaction.

1. **Recover on boot.** Establish the minimum firewall and management path. Load the last confirmed generation before starting optional listeners. Discard an unconfirmed change after a power loss.
2. **Plan.** Compare each service's desired enablement, rendered files and dependencies with its installed files, unit state and effective configuration. Show the proposed actions and any expected interruption before commit.
3. **Validate.** Stage files privately, run native configuration checks and reject conflicting listeners or missing credentials. Preserve leases, keys and trust anchors across generations.
4. **Apply.** Close obsolete firewall openings, prepare interfaces and install validated files atomically. Start required services, reload changed settings where supported and stop disabled services and their activation sockets or timers. Skip unchanged services.
5. **Verify and confirm.** Check listeners, live state and local probes such as a DNS lookup. Keep the previous generation available until confirmation. On failure or timeout restore it and verify recovery. Report failed recovery separately.
6. **Monitor.** Report drift, readiness, the last action and the affected generation per service. Distinguish configuration changes from upstream outages. Offer explicit repair and allow automatic repair only under a configured retry policy.

**Acceptance test** — Change a DNS record while a BGP session is established. Verify the new answer, unchanged BGP session uptime and uninterrupted DHCP leases. Break the DNS configuration outside routerd, verify the drift report and repair it. Exercise timeout, daemon crash, reboot during confirmation and unsuccessful rollback.

## 2. Make generation recovery safe across OS updates

- [ ] Associate each A/B slot with a compatible confirmed generation. Migrate schemas into new generations and test fallback to the older slot.
- [ ] Add consistent backup, verification, export and rescue restore commands. Test interrupted writes, disk exhaustion, missing chunks and recovery with a replacement device.
- [ ] Add generation pinning, retention limits and garbage collection. Preserve authenticated history across pruning and protect active, pending, pinned and slot-required generations.
- [ ] Separate secrets from configuration snapshots and Git exports. Define key backup and rotation, optional TPM protection and an external rollback counter. A local MAC cannot detect replay of an entire valid store.
- [ ] Record actor and activation outcomes, including automatic rollback. Provide generation comparisons and history pagination.

## 3. Extend administration and client coverage

- [ ] Add CLI and web controls for DHCP reservations, active leases, DNS overrides and resolver statistics.
- [ ] Test multiple LANs and VLANs, reservation collisions and WAN-side rejection. Add dynamic lease registration with expiration and conflict handling.

## 4. Add an Anaconda-derived graphical installer

- [ ] Build a Gardenwall wizard on the AlmaLinux Anaconda runtime. Reuse the existing deployment code and preserve the signed, immutable A/B partition layout.
- [ ] Guide users through blank disk selection, WAN and LAN assignment, root console password setup, encryption, hardware unlock options and recovery key confirmation.
- [ ] Show an installation summary, require typed disk erase confirmation and display installation and verification progress.
- [ ] Keep local text and serial console installation available. Test all three paths offline in UEFI virtual machines, including cancellation before any disk writes.

## Acceleration technologies to explore

Use identical workloads and hardware for comparisons. Record throughput, packets per second, p99 latency, CPU per core, drops and memory. Test NAT, policy updates, accounting and fallback on unsupported NICs.

| Priority | Technology | Experiment |
| --- | --- | --- |
| P0 | Native XDP | Compare driver and generic mode for early drops |
| P0 | nftables flowtables | Measure established TCP/UDP forwarding with NAT |
| P0 | BPF LPM trie | Measure lookup cost as the existing blocklist grows |
| P0 | RSS | Check receive queue distribution across cores |
| P0 | IRQ affinity | Compare queue placement with irqbalance |
| P1 | XDP DEVMAP | Compare batched redirects with bpf_redirect |
| P1 | Per-CPU BPF maps | Measure counter contention and aggregation cost |
| P1 | TC eBPF | Profile classification and accounting |
| P1 | XDP CPUMAP | Evaluate software receive steering |
| P2 | AF_XDP | Compare copy and zero-copy userspace processing |
| P2 | Hardware flow offload | Verify NIC capacity and software fallback |
| Experimental | DPDK / VPP | Compare dedicated forwarding cores with the Linux baseline |
