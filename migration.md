# Gardenwall native interface migration

This plan covers routerd's Linux service and networking integrations. Priorities here describe migration order independently of the [feature roadmap](roadmap.md). Checked items are implemented. Unchecked items remain proposals.

routerd owns desired configuration and rollback. systemd supervises processes. Give each managed resource one writer, even when both the old and new implementations can read it. Measure configuration latency, CPU use, subprocess count and drift detection delay separately from packet forwarding throughput.

## P0 — Service control and network state

- [x] **Native service control.** [routerd’s systemd client](crates/routerd/src/systemd.rs) shares a zbus connection for service, socket and timer state. Typed units and modes map to systemd names internally. routerd subscribes before submitting a job, matches its completion path and checks managed unit state. The timeout is 15 seconds. Extension updates use names from installed manifests and allow successful oneshot jobs to exit. Reboot scheduling uses logind.
- [x] **Native routing operations.** [Drift checks and route diagnostics](crates/routerd/src/network/drift.rs) use rtnetlink. The [WAN code](crates/routerd/src/network/access.rs) reads global IPv4 addresses and manages the shaping interface. Networkd retains ownership of configured VLANs, addresses and static routes.
- [x] **Event-driven drift detection.** [The monitor](crates/routerd/src/commit.rs) listens for systemd property changes and routing Netlink link, address and route notifications. Bursts are coalesced. Reopening a subscription requests a fresh snapshot. A 15-second fallback catches missed events and changes to files. Learned routes and dynamic addresses remain outside static drift checks.

**Verification.** `just integration` uses a private `dbus-daemon` to test immediate completion, failed jobs, timeout and disconnection. `just vm-test` stops and starts Chrony, deletes a managed route, exercises both route families and checks rollback, IFB cleanup and FRR reload behavior.

**Remaining commands.** The independent boot recovery script retains `systemctl` so it can operate if routerd fails. FRR incremental reloads, native validators, traffic shaping, DNS publication and nftables still use their existing tools.

## P1 — System utilities

- [x] **System updates.** [The sysupdate client](crates/routerd/src/systemd/sysupdate.rs) uses the systemd 262 `org.freedesktop.sysupdate1` interface. Discover the host and named components with `ListTargets`, check `GetVersion` and `CheckNew`, then pin the chosen version across `Acquire` and `Install`. Subscribe before submission, match both ID and path on `JobRemoved`, report job progress and check the offline version list. Never retry a submitted installation through a shell command.
- [x] **Cancellation.** The console posts to `/api/v1/system/updates/{id}/cancel` with authentication. Only the current Gardenwall job can request cancellation. The service receives `Cancel` on the matching sysupdate job. Cancellation is best effort. A completed installation can win the race. Consult the terminal job result before retrying.
- [x] **System and configuration extensions.** Use `org.freedesktop.systemd1.Manager.ReloadOrRestartUnit` for `systemd-sysext.service` and `systemd-confext.service`. Their image drop-ins enforce `root=signed`. Read merged names from the systemd metadata in `/usr`, `/opt` and `/etc`. The image provides no dedicated sysext or confext D-Bus service.
- [x] **Network configuration.** Call `org.freedesktop.network1.Manager.Reload` once after changing network files or WireGuard key material. Remove obsolete managed VLANs and WireGuard devices through rtnetlink.
- [x] **Boot and reboot.** Decode the selected entry from the read-only EFI `LoaderEntrySelected` variable. Report unknown on systems without that information. Keep `systemd-bless-boot status` for the boot health decision and use logind for scheduled reboot.
- [ ] **Recovery.** Reconstruct pending versions and interrupted jobs after routerd restarts. Validate signed A/B installation, trial boot and fallback on x86_64 and ARM64.

**Verification.** Use the private D-Bus service for cancellation, mismatched job IDs, failure and offline inventory checks. The disposable VM substitutes local regular files for production transfers, checks the installed contents and leaves the ESP and root partitions untouched. Test signed sysext and confext images separately.

## P1 — WireGuard, connection tracking and NIC telemetry

- [ ] **WireGuard via Generic Netlink** (medium). Read peer state and handshake counters first. Keep networkd responsible for configuration until an explicit ownership handoff. Exclude private and preshared keys from logs and API responses.
- [ ] **Connection tracking via Netfilter Netlink** (medium). Use ctnetlink for bounded snapshots and flow events. Resynchronize after event loss and cap memory use under high connection churn.
- [ ] **NIC statistics and capabilities** (medium). Use routing Netlink for link counters and ethtool Generic Netlink for supported driver features. Report unavailable capabilities separately from zero counters or disabled features.

**Verify** with a WireGuard handshake, NAT flow creation and expiry, a burst of short connections and NICs with different driver capabilities. Compare results against independent command-line observations.

## P2 — Firewall and traffic control

- [ ] **Evaluate native nftables management** (high). Compare Netfilter Netlink bindings such as nftnl with the [current nft implementation](crates/routerd/src/nftables.rs). Start with read-only inspection and set updates. A JSON renderer alone can still require the nft executable. Retain the existing backend until validation, atomic batches, rule ordering, counters, NAT, sets, maps, flowtables and rollback have equivalent behavior for supported features.
- [ ] **Migrate tc and CAKE operations to routing Netlink** (high). Cover ingress redirection, filters, IFB devices and both shaping directions. Preserve unrelated queues and remove only Gardenwall-owned resources.

**Verify** in isolated namespaces and two-guest VM tests. Reject an invalid firewall batch without changing active policy. Check established flows, NAT, management access, blocklist updates, bidirectional shaping and cleanup after rollback.

## Rollout

For each migration, compare native reads with the existing implementation before switching writes. Keep command-line tools available for independent diagnostics. Test on x86_64 and repeat on ARM64 when an appliance image is available. Record any remaining subprocesses and the reason each is retained.
