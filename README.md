# Gardenwall

Gardenwall is a Linux router and firewall distribution built in Rust, eBPF/XDP (`aya`), `rtnetlink`, `nftables`, and FRRouting (`frr`), paired with a zero-dependency TypeScript web console.

## Architecture & Workspace Layout

```text
gardenwall/
├── Cargo.toml                  # Cargo workspace (crates/routerd-ebpf excluded from default builds)
├── config/                     # Optional declarative examples for routerctl
│   ├── schema.pkl              # Typed Pkl schema & validation constraints
│   ├── router.pkl              # Site entrypoint (amends schema.pkl, imports modules)
│   ├── interfaces.pkl          # Interface & zone definitions
│   ├── routing.pkl             # BGP ASN, router ID, neighbors & routing policy
│   └── firewall.pkl            # XDP blocklist, nftables filter & SNAT rules
├── crates/
│   ├── routerctl/              # Client with local Pkl evaluation and CBOR import/export
│   ├── routerd-common/         # #![no_std] shared eBPF map types & incremental checksum helpers
│   │   └── src/lib.rs
│   ├── routerd-ebpf/           # Kernel XDP fast-path program (aya-ebpf, bpfel-unknown-none)
│   │   └── src/main.rs
│   └── routerd/                # Control-plane daemon, Axum REST/WS API, CLI, & dataplane reconcilers
│       ├── build.rs            # Optional aya-build integration behind --features embed-ebpf
│       └── src/
│           ├── types.rs        # Shared config/telemetry types & DataplaneBackend trait
│           ├── config.rs       # Rust validation, CBOR snapshots and diffing
│           ├── commit.rs       # Candidate/Running store, history, commit-confirm rollback
│           ├── dataplane.rs    # RealDataplane & stateful MockDataplane
│           ├── ebpf.rs         # Aya XDP attach/link-pinning & LPM blocklist diff-sync
│           ├── netlink.rs      # rtnetlink VRF, link, and IPv4 address reconciliation
│           ├── nftables.rs     # Atomic nftables NAT/filter script generator & applier
│           ├── frr.rs          # FRR BGP / prefix-list / route-map generator & reload
│           ├── api.rs          # Axum REST/WebSocket API, Bearer auth, static UI serving
│           ├── cli.rs          # serve, validate, and ctl commands
│           └── main.rs         # CLI entrypoint wiring
├── image/                      # mkosi image definitions, iota submodule, initrd, profiles, and overlays
└── ui/                         # Zero-npm TypeScript SPA compiled via Node v26 stripTypeScriptTypes
    ├── build.mjs               # Compiles ui/src/**/*.ts -> ui/dist/
    ├── index.html
    ├── styles.css
    ├── src/
    └── test/ui.test.mjs
```

## Quick Start (Mock Dataplane Mode)

Run the full control plane, commit-confirm state machine, packet simulator, and Web UI without root privileges or kernel eBPF:

```bash
# 1. Build the Web UI (requires Node >= 22.6 / v26 with stripTypeScriptTypes)
node ui/build.mjs

# 2. Validate config & inspect rendered FRR / nftables outputs
cargo run --offline -p routerctl -- validate config/router.pkl
cargo run --offline -p routerctl -- validate config/router.pkl --format frr
cargo run --offline -p routerctl -- validate config/router.pkl --format nft

# 3. Start routerd in mock mode (generates an ephemeral Bearer token unless --auth-token or --no-auth is set)
cargo run --offline -p routerd -- serve --mock --no-auth --bind 127.0.0.1:8080
```

Then open `http://127.0.0.1:8080` in a browser, or drive the daemon via `routerctl`:

```bash
cargo run --offline -p routerctl -- status
cargo run --offline -p routerctl -- stage config/router.pkl
cargo run --offline -p routerctl -- diff
cargo run --offline -p routerctl -- commit --confirm-timeout 60 --message "apply site policy"
cargo run --offline -p routerctl -- confirm
cargo run --offline -p routerctl -- history
```

## Configuration interfaces

Use the web console or `routerctl` for everyday administration. Both send structured configuration over the JSON HTTP API. Rust validates the full configuration before staging or applying it. The daemon stores CBOR snapshots and never evaluates Pkl.

For declarative workflows, keep your modules in your own repository. `routerctl` evaluates a trusted local `.pkl` file and its imports on the client. Only the resulting settings go to the router. Later web edits leave those files untouched. Applying a file replaces the full configuration, so review the diff first.

```bash
routerctl validate config/router.pkl
routerctl diff config/router.pkl
routerctl apply config/router.pkl --confirm-timeout 60
# After verifying connectivity
routerctl confirm

# Protect exports because they can contain password hashes.
umask 077
routerctl export > router.cbor
routerctl validate router.cbor
routerctl diff router.cbor
```

`diff FILE` compares with the running settings without staging. `apply FILE` runs a single commit transaction and refuses to overwrite a staged candidate. Use `stage FILE`, `diff`, and `commit` for a separate review step, or `discard` to clear the candidate. To compile a snapshot offline, use `routerctl validate config/router.pkl --format cbor > router.cbor`.

## Applying and recovering configuration

**Automatic** is the default in Easy mode, Expert mode, the CLI and the API. At commit time, routerd compares the staged configuration with the running revision. A change that needs verification gets a **120-second rollback timer**. If access disappears, leave the revision unconfirmed and reconnect using the previous settings after the timer expires.

| Policy returned by `POST /api/v1/commit` | Changes | What happens |
| --- | --- | --- |
| `immediate` | Firewall rule names, BGP neighbor descriptions and BGP settings while BGP stays disabled | Saved on successful apply |
| `auto_verify` | NTP server changes and appended port forwards | Routerd confirms if the dataplane drift check passes within five seconds |
| `reconnect_and_verify` | TCP input rules scoped to the console’s own listening port | The console silently reconnects and requests confirmation of that revision. Routerd checks the connection was accepted after apply and checks for drift |
| `manual_confirm` | Other changes, including LAN addressing, DHCP, DNS, VLANs, active routing, SNAT, forwarding policy, XDP and SSH | Check access from an affected LAN client, then choose **Confirm Commit** or run `routerctl confirm` |

The structured diff and automatic commit policy use the same Rust `ConfigChange` enum. The `changes` array in the diff groups edits by affected setting, such as `{"kind":"dns_forwarders"}` or `{"kind":"tcp_input","port":8080}`. The console lists these under **Affected settings**. Adding an enum variant requires an explicit policy in the exhaustive Rust match.

A mixed commit that includes any manual change requires manual confirmation. **Reaching the console only verifies the management path.** Before confirming network changes, open a new session, resolve a hostname and load an external site from the affected LAN. For DHCP changes, test a new lease on a second client. Drift checks inspect applied state and do not test end-to-end internet access.

The console uses an authenticated request with the configured credentials and leaves the page open. If a browser reuses an older socket or verification fails, the timer stays armed. On a reverse proxy, routerd sees the proxy connection. Use an explicit manual timer if the browser does not connect directly. Unix socket commits cannot use browser verification.

For scripts, omit `confirm_timeout_secs` to select automatic policy and inspect `pending_confirm` in the response. A non-null value requires confirmation. Send `{"revision": 2}` to `POST /api/v1/confirm` with the actual pending revision to avoid confirming a newer change. The console also sends `"reconnect": true` for automatic reconnect checks. An empty confirmation body still confirms the current pending revision manually.

To override automatic policy, choose a timeout in Expert mode or pass `--confirm-timeout 60` to the CLI (`"confirm_timeout_secs": 60` in JSON). A positive timeout always requires manual confirmation. **Immediate** or an explicit zero disables the rollback timer, even for changes that could lock you out.

### Configuration generations

The appliance keeps immutable revisions in `/var/lib/gardenwall/generations/`. First boot uses the [Rust factory settings](crates/routerd/src/config/defaults.rs) with the selected WAN and LAN devices. Restarts load the confirmed generation. The current format requires a fresh store and has no migration from the earlier source bundles.

A successful commit stores the validated configuration. A timed commit leaves the previous revision selected for startup until confirmation. If it expires or routerd restarts, the unconfirmed revision remains visible in history and cannot be activated by rollback. Confirming or rolling back appends an activation record and preserves the original revision ID and hash. New commits always get a new ID. Use `routerctl history` or `GET /api/v1/history` to inspect the full `generation_hash`. The UI shows its prefix.

Routerd encodes each configuration as CBOR with stable field and map ordering. FastCDC splits it into 1–16 KiB chunks with a 4 KiB target. Each unique BLAKE3 digest addresses one Zstandard level 3 compressed chunk in SQLite. Each manifest includes the ordered chunk digests, revision metadata, confirmed selection and previous record hash. The generation ID in the API is numeric and its hash is the BLAKE3 digest of the original manifest. Identical configurations committed twice can have different generation hashes. SQLite commits the chunks, record and authenticated head together with full synchronization.

Routerd checks keyed BLAKE3 authentication on the record chain and head at startup. It checks individual chunks and validates the configuration when loading a revision. Keep the private `manifest.key` and `history.db` together in a protected backup made while routerd is stopped. If validation fails, restore the directory from a trusted backup. Losing the key prevents recovery from that database. The database contains sensitive historical data and has no automatic pruning. Use encrypted storage where appropriate. Local authentication cannot detect replacement of both files or replay of a complete older database. There is no TPM or external rollback counter.

For standalone use, pass `--generation-store DIR` with a fresh directory name under an existing private parent. Add `--checkpoint PATH` for one-time CBOR import. Using only `--checkpoint PATH` maintains one atomic CBOR snapshot. Standalone `--config PATH` accepts a CBOR snapshot for initial settings. Optional Git history records `router.cbor` and rendered artifacts on a best-effort basis. Set `ROUTERD_GIT_HISTORY=1` on the image to enable it, or use `--no-git-history` to disable it when running standalone.

When a timed rollback fails the console reports degraded status and retries every five seconds. Confirmations are blocked after expiry. For other application failures routerd attempts to reapply the running configuration. If that fails, check `journalctl -u gardenwall-routerd` and explicitly reapply a known good revision. Linux subsystem changes can take effect independently.

The System tab shows the latest apply stages, failed stages and last successful application time. Routerd listens for systemd property changes over D-Bus and for link, address and route events over routing Netlink. It groups bursts of notifications and repeats the check after 15 seconds of quiet. See the [native interface migration](migration.md) for scope and tests. Routerd checks link state, VRF membership, IPv4 addresses, configured IPv6 addresses, VLAN IDs and parents, expected static routes, managed nftables tables, XDP maps, managed service files and FRR daemon and running configuration state. Learned routes and dynamically assigned IPv6 addresses are ignored. These checks do not establish BGP peer connectivity or SSH reachability. Detection reports differences without automatically applying changes. The API publishes these results at `/api/v1/status` and reports `degraded` at `/api/v1/health` during drift or failed recovery.

### System updates

The System tab uses routerd’s authenticated update API. Check for updates with `POST /api/v1/system/updates/check`, submit a component and optional version to `POST /api/v1/system/updates/apply`, and read `active_job` from `GET /api/v1/system/updates`. Request cancellation with `POST /api/v1/system/updates/{id}/cancel` using the returned Gardenwall job ID. A cancellation request can race with completion. Wait for the final job state before retrying.

Gardenwall targets systemd 262 with the [sysupdate1 D-Bus API](https://www.freedesktop.org/software/systemd/man/latest/org.freedesktop.sysupdate1.html). routerd acquires the selected release, installs it and checks local inventory before reporting success. Host updates require a reboot. The existing signed-image policies still apply to extension refreshes. See the [migration plan](migration.md) for recovery limitations.

### BGP and FRR changes

In Expert mode, open Routing, select **Enable BGP**, provide a local ASN and IPv4 router ID, then stage, commit and confirm. Pkl uses `routing.bgpEnabled = true`. When the flag is absent or false, routerd stops bgpd and omits BGP policy, neighbors and generated TCP/179 allowances. Saved peers and policies remain in the configuration. **Upgrades with existing peers require explicit opt-in.** The launcher upgrades recognized stock schemas. Merge the new RoutingConfig fields into customized schemas before enabling BGP.

routerd owns `/etc/frr/daemons` and `/etc/frr/frr.conf`. It compares rendered input and live FRR output against a fingerprint saved after successful application. An unrelated commit leaves a matching runtime alone. A changed configuration file alone is restored on apply. A changed daemon set restarts the FRR service and briefly interrupts its daemons, while routing changes use the FRR reload helper. A missing fingerprint can require one reload for an enabled BGP configuration.

## Testing & Linting

Run `just verify` for formatting, lint, Rust and UI tests, eBPF host checks and integration checks. The latter require Linux user and network namespaces, Python 3, dbus-daemon, curl, iproute2, nftables and ping. The network test exits if isolation fails. The boot test stubs host commands and never schedules a real reboot.

Run `just vm-test` for a separate mkosi test image under `target/gardenwall-test`. It requires the image build dependencies below, QEMU, OVMF, zstd, systemd-repart, xfsprogs and the kernel eBPF object or its build tools. It exercises timed rollback and restart over a root-only Unix socket, then boots a second copy with a separate disk and a single NIC connected to the router LAN. The client checks its Kea lease, default route, advertised resolver, UDP and TCP DNS, ping, SSH, a blocked listener and an HTTP request through the WAN to a temporary host server. Reserve localhost ports 12345 (overridable with `LAN_PORT`) and 18087. Guest logs are in `target/gardenwall-test/{log,client.log}`. Keep this test image out of deployment. Use `just vm` for the interactive VM. It keeps a separate 512 MiB XFS state disk for each version. Setting `VM_RESET=1` replaces the writable OS disk, the state disk and UEFI variables.

Individual checks can also run independently.


```bash
cargo test --offline --workspace
cargo clippy --offline --workspace --all-targets -- -D warnings
cargo check --manifest-path crates/routerd-ebpf/Cargo.toml --offline
node ui/build.mjs && node --test ui/test/ui.test.mjs
```

## Production Deployment Notes

- **Build kernel XDP bytecode:** `routerd-ebpf` is excluded from default workspace builds because it requires `bpf-linker` and the pinned nightly (`rustup toolchain install "$(cat crates/routerd-ebpf/toolchain)" --profile minimal --component rust-src`). On a host with both installed, build the eBPF object or enable `--features embed-ebpf`.
- **Pin both maps and XDP links:** `EbpfController` pins maps and XDP `FdLink` handles under `--bpf-pin-path` (default `/sys/fs/bpf/gardenwall`) so restarts do not drop XDP attachments.
- **Pkl evaluation** runs in `routerctl` with local file access. Use only trusted modules. Build `cargo build -p routerd` for a daemon without the evaluator.
- **API authentication & binding:** Mutating routes (`POST/DELETE /api/v1/candidate`, `POST /api/v1/commit`, `POST /api/v1/confirm`, `POST /api/v1/rollback`) require `Authorization: Bearer <token>` whenever `--no-auth` is not set. Prefer `--unix-socket /run/gardenwall/routerd.sock` or binding `--bind` to a dedicated `mgmt`-zone address.
- **IPv4 forwarding & BGP policies:** Ensure `net.ipv4.ip_forward=1` is enabled on the router host, and configure `prefixLists` / `routeMaps` on eBGP neighbors before peering with transit upstreams.

## OS Image Build (`mkosi`)

Gardenwall ships a `mkosi` build system under `image/` (use `mkosi -C image`), modeled after `ParticleOS` and inheriting from the [`iota`](image/iota/) AlmaLinux 10 base image:

- **Immutable A/B layout:** Read-only `erofs` + signed `dm-verity` root slots (`ROOT_SLOT_SIZE_MIB=2048` in `image/mkosi.slot-size.conf`), Unified Kernel Images (`systemd-boot`), and `systemd-sysupdate` transfers in `image/mkosi.extra/usr/lib/sysupdate.d/` (point `Path=` to your release artifact URL).
- **Stateless `/etc`, persistent `/var`:** Custom `initrd` (`image/mkosi.images/initrd/`) mounts `/sysroot/var` (`PARTLABEL=var`) and overlays a volatile `tmpfs` over `/sysroot/etc`, binding persistent `/var/lib/iota/machine-id` and `/var/lib/credstore.encrypted`.
- **Router runtime wiring:** `gardenwall-routerd.service` runs `/usr/libexec/gardenwall-routerd-launch`, reading the installer’s port selections on first boot, maintaining generation history in `/var/lib/gardenwall/generations`, managing `nftables` directly (`firewalld` is removed), and managing FRR with Zebra and staticd available by default. Optional overrides can be placed in `/var/lib/gardenwall/routerd.env` (`GARDENWALL_AUTH_TOKEN`, `ROUTERD_BIND`, `ROUTERD_UNIX_SOCKET`, `ROUTERD_MOCK`, `ROUTERD_EXTRA_ARGS`).
- **Health gate & SSH:** `gardenwall-boot-health.service` checks SSH, `nft list ruleset`, default route, and outbound connectivity before `boot-complete.target` blesses an unblessed A/B slot. SSH listens on port `2222` with persistent host keys in `/var/lib/ssh`.

### Factory IPv4 network

On a fresh installation networkd obtains a WAN lease and upstream DNS by DHCP. An empty WAN address list tells routerd to leave addresses to networkd. The installer saves the chosen WAN and LAN names in `/var/lib/gardenwall/ports`. The QEMU launcher uses `enp0s2` and `enp0s3` respectively.

Kea serves 12-hour leases from `10.10.0.100` through `10.10.0.199` on the LAN. The gateway and recursive DNS resolver (Unbound) are both `10.10.0.1`. Unbound serves `router.home.arpa` and its reverse record on the LAN. The appliance uses systemd-resolved with WAN DNS for its own lookups. Attach a client VM using `-netdev socket,id=lan,connect=127.0.0.1:12345 -device virtio-net-pci,netdev=lan,mac=52:54:00:47:57:03`. Use key-based SSH on LAN port 2222. The launcher no longer forwards SSH or the UI through the WAN.

The image installs a default-deny `inet gardenwall_edge` perimeter before networkd starts. On managed installations routerd replaces it in the same nftables transaction as filtering and NAT. The perimeter allows LAN internet access, return traffic, required control traffic, selected LAN services and explicit port forwards. VLANs are isolated from each other. The separate filter table can restrict traffic further. SSH is limited to the primary LAN (`lan0`) and management interfaces. The factory Chrony client uses `pool.ntp.org` and does not serve time to clients.

### Managed networking

New installations use [the factory network configuration](crates/routerd/src/config/defaults.rs). Existing generations without a `network` block retain the image's bootstrap services. To opt in, use the updated [schema](config/schema.pkl) and stage a complete network block against the installation's logical interface names. Keep the existing physical port mapping. Use a timed commit and verify management access before confirming. Omitting the block returns to the boot defaults.

Use **Static routes** in Easy mode to add or remove IPv4 and IPv6 routes. Use routerctl for the other settings and Config Studio for review. Preview the generated networkd, Kea, Unbound and Chrony files with `routerctl validate path/to/router.pkl --format network`. A null service file indicates a stopped service. Use `--format nft` to review the perimeter, port forwards and masquerade rules.

This example adds a tagged guest LAN, static routes, IPv6 delegation and a WAN port forward. Add the guest entry to the existing interfaces mapping and replace the factory network block. Add a corresponding `snatRules` entry for `10.20.0.0/24` on `wan0` for guest IPv4 internet access.

```pkl
// Inside interfaces
["guest"] { device = "eth1.20"; addresses = new { "10.20.0.1/24" }; zone = "lan" }
```

```pkl
network = new {
  vlans = new { new { interface = "guest"; parent = "lan0"; id = 20 } }
  routes = new {
    new { interface = "lan0"; destination = "172.18.1.0/24"; gateway = "10.10.0.2" }
    new { interface = "guest"; destination = "fd13::/64"; gateway = "fd12::2" }
  }
  ipv6 = new {
    new { interface = "wan0"; acceptRa = true }
    new { interface = "guest"; address = "fd12::1/64"; advertise = true; upstream = "wan0"; subnetId = 0 }
  }
  pools = new {
    new {
      interface = "lan0"; start = "10.10.0.100"; end = "10.10.0.199"
      reservations = new {
        new { mac = "02:00:00:00:00:05"; address = "10.10.0.5"; hostname = "nas.home.arpa" }
      }
    }
    new { interface = "guest"; start = "10.20.0.100"; end = "10.20.0.199"; lease = 3600 }
    new { interface = "guest"; start = "fd12::10"; end = "fd12::ff" }
  }
  dns = new { "lan0"; "guest" }
  records = new { new { hostname = "router.home.arpa"; address = "10.10.0.1" } }
  ntpServers = new { "pool.ntp.org" }
  ntpLan = new { "lan0" }
  forwards = new {
    new { wan = "wan0"; lan = "lan0"; protocol = "tcp"; port = 8443; target = "10.10.0.5"; targetPort = 443 }
  }
}
```

The first IPv4 address and the static IPv6 address define service subnets. Configure one pool per family per LAN. Reserve addresses outside the dynamic range. DHCPv6 needs a static advertised /64. Prefix delegation uses SLAAC for the delegated prefix and requires upstream support. Give each downstream link a distinct subnet ID within the delegation. DNS uses recursive resolution and DNSSEC by default. Supply `forwarders` with upstream IP addresses for forwarding. Empty `ntpServers` stops Chrony. Managed interfaces require `fastPath = false` so forwarded traffic passes through conntrack, NAT and firewall policy.

### Optional WAN and VPN services

Configure these in the managed `network` block. All four are off when omitted. The example uses a separate LAN-zone `vpn` interface with device `wg0` and address `10.22.0.1/24`. The physical or tagged WAN must have an empty IPv4 address list for PPPoE. Omit the PPPoE entry to use DHCP instead.

```pkl
access = new {
  wireguard = new {
    interface = "vpn"
    wan = "wan0"
    privateKey = "vpn-key"
    port = 51820
    peers = new {
      new {
        publicKey = "I3O5z2jCoIYutpqEp124xpgt1IKRddOF7I36uElzHvU="
        allowedIps = new { "10.22.0.2/32" }
      }
    }
    lanAccess = new { "lan0" }
  }
  pppoe = new { interface = "wan0"; username = "user@example.net"; password = "isp-key" }
  ddns = new {
    interface = "wan0"
    zone = "example.net"
    hostname = "gw.example.net"
    server = "192.0.2.5"
    key = "update-key"
    ttl = 300
  }
  sqm = new { interface = "wan0"; uploadKbps = 20000; downloadKbps = 100000 }
}
```

Replace the example peer public key and addresses before deploying. Store credential files under `/var/lib/gardenwall/secrets` with root ownership, directory mode 0700 and file mode 0600. The configuration contains file names only. Use separate files for the base64 WireGuard private key, the single-line PPP password and a BIND TSIG key authorized for the chosen DNS record. Back up those files separately. Use a new name when rotating keys so previous generations can still be restored.

WireGuard installs routes for non-overlapping peer prefixes. Optional peer fields include `endpoint` (IP and port) and `keepalive` (seconds). The WAN allows UDP on the tunnel port. Only listed LANs accept connections initiated from the VPN. PPPoE uses `gwppp0`, a 1492-byte MTU, the ISP's IPv4 default route and peer DNS. Static routes and IPv6 on the PPPoE uplink are unsupported. Dynamic DNS checks the interface IPv4 address every minute, sending a signed RFC 2136 A-record replacement when it changes. Behind carrier NAT this address may be private. Disabling updates leaves the published record in place.

SQM manages the selected WAN's root and ingress queues and uses `gwifb0` for downloads. Start with rates below measured link capacity, then check latency under load. The Overview shows per-device receive and transmit rates and cumulative counters. Run diagnostics there or use `routerctl telemetry`, `routerctl diagnose ping 10.10.0.1`, `routerctl diagnose route 2001:db8::1`, `routerctl diagnose traceroute 192.0.2.1` and `routerctl diagnose dns example.net`. The diagnostic endpoint uses the same authorization as configuration changes.

### Building an Image

1. Install a musl C compiler for bundled SQLite and Zstandard (`musl` on Arch or `musl-tools` on Ubuntu, providing `musl-gcc`). Install the static musl Rust target once so `routerd` builds cleanly across host/guest glibc versions (e.g. Arch host targeting AlmaLinux 10):
   ```bash
   rustup target add x86_64-unknown-linux-musl
   ```
   (On an AlmaLinux 10 host without musl, set `GARDENWALL_ALLOW_HOST_GLIBC=1`.)
2. Stage artifacts (`routerd`, `routerctl`, `ui/dist`, and optional `routerd-ebpf` into `image/.mkosi.stage/`) and build the image:
   ```bash
   just build-image
   # Or with an explicit version or optional SSH-unlocked LUKS /var profile:
   just build-image 1.0.0 --profile=ssh-var-luks
   ```

## Install with AlmaLinux Anaconda

Run `just installer /path/to/AlmaLinux-10-x86_64-boot.iso 1.0.0` after building a signed image with eBPF. The [installer guide](installer/README.md) covers preparing the ISO, selecting a blank target, configuring network interfaces and testing first boot in QEMU. See [Secure Boot and LUKS key management](installer/keys.md) to add signing certificates and unlock credentials.

## License

- **Gardenwall (`routerd`, `ui/`, `config/`, `image/`):** Licensed under the GNU General Public License v3.0 or later ([LICENSE](LICENSE)).
- **`crates/routerd-common`:** Licensed under the GNU General Public License v2.0 or later ([crates/routerd-common/LICENSE](crates/routerd-common/LICENSE)).
- **`crates/routerd-ebpf`:** Licensed under the GNU General Public License v2.0 only ([crates/routerd-ebpf/LICENSE](crates/routerd-ebpf/LICENSE)) for Linux kernel eBPF verifier compatibility.

## Signed example plugin

[GardenTools](https://github.com/ta-vroom/gardentools) maintains the example
plugin, its verification test and release build. Gardenwall ships two independent
sysupdate components. The latest GardenTools GitHub release must contain the
compressed images, `SHA256SUMS` and `SHA256SUMS.gpg`. The appliance must trust
the release GPG key and the dm-verity signer.

On a test appliance, install the UI and optionally the login notice, then reboot.

```sh
/usr/lib/systemd/systemd-sysupdate --component=gardenwall-plugin-example update
# Optional login notice
/usr/lib/systemd/systemd-sysupdate --component=gardenwall-plugin-example-config update
```

After boot, check `systemd-sysext status` and `systemd-confext status`, then open
Example Plugin in the console. Boot and routerd refresh request signed root
partitions for **all** extension images. Check existing images before upgrading.
Only trust publishers allowed to run privileged code on the appliance.
