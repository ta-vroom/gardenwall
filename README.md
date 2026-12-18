# Gardenwall

Gardenwall is a Linux router and firewall distribution built in Rust, eBPF/XDP (`aya`), Apple Pkl (`pklr`), `rtnetlink`, `nftables`, and FRRouting (`frr`), paired with a zero-dependency TypeScript web console.

## Architecture & Workspace Layout

```text
gardenwall/
├── Cargo.toml                  # Cargo workspace (crates/routerd-ebpf excluded from default builds)
├── config/
│   ├── schema.pkl              # Typed Pkl schema & validation constraints
│   ├── router.pkl              # Site entrypoint (amends schema.pkl, imports modules)
│   ├── interfaces.pkl          # Interface & zone definitions
│   ├── routing.pkl             # BGP ASN, router ID, neighbors & routing policy
│   └── firewall.pkl            # XDP blocklist, nftables filter & SNAT rules
├── crates/
│   ├── routerd-common/         # #![no_std] shared eBPF map types & incremental checksum helpers
│   │   └── src/lib.rs
│   ├── routerd-ebpf/           # Kernel XDP fast-path program (aya-ebpf, bpfel-unknown-none)
│   │   └── src/main.rs
│   └── routerd/                # Control-plane daemon, Axum REST/WS API, CLI, & dataplane reconcilers
│       ├── build.rs            # Optional aya-build integration behind --features embed-ebpf
│       └── src/
│           ├── types.rs        # Shared config/telemetry types & DataplaneBackend trait
│           ├── config.rs       # pklr evaluation, path containment, Rust validation, diffing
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

Run the full control plane, Pkl evaluator, commit-confirm state machine, packet simulator, and Web UI without root privileges or kernel eBPF:

```bash
# 1. Build the Web UI (requires Node >= 22.6 / v26 with stripTypeScriptTypes)
node ui/build.mjs

# 2. Validate config & inspect rendered FRR / nftables outputs
cargo run --offline -p routerd -- validate config/router.pkl --format json
cargo run --offline -p routerd -- validate config/router.pkl --format frr
cargo run --offline -p routerd -- validate config/router.pkl --format nft

# 3. Start routerd in mock mode (generates an ephemeral Bearer token unless --auth-token or --no-auth is set)
cargo run --offline -p routerd -- serve --mock --no-auth --bind 127.0.0.1:8080
```

Then open `http://127.0.0.1:8080` in a browser, or drive the daemon via `routerd ctl`:

```bash
cargo run --offline -p routerd -- ctl --url http://127.0.0.1:8080 status
cargo run --offline -p routerd -- ctl --url http://127.0.0.1:8080 stage config/router.pkl
cargo run --offline -p routerd -- ctl --url http://127.0.0.1:8080 diff
cargo run --offline -p routerd -- ctl --url http://127.0.0.1:8080 commit --confirm-timeout 60 --message "enable fastpath"
cargo run --offline -p routerd -- ctl --url http://127.0.0.1:8080 confirm
cargo run --offline -p routerd -- ctl --url http://127.0.0.1:8080 history
```

## Applying and recovering configuration

Easy mode starts a 60-second confirmation timer. Check connectivity from a second session before confirming. Advanced mode lets you change the timeout or commit immediately. API clients must supply `confirm_timeout_secs` to request a timer.

The installed image seeds `/var/lib/gardenwall/confirmed.json` on first boot. A confirmed commit, immediate commit or successful manual rollback replaces that file atomically. A restart during a pending change restores the previous checkpoint. Protect it like the original configuration because it can contain account data. The Git repository holds a separate audit log. Revision numbers and interactive rollback history restart with the daemon.

For standalone deployments, pass `--checkpoint PATH` to opt in. Create the parent directory first. Startup validates the saved configuration and stops if it is invalid. Restore a trusted backup while the daemon is stopped. Once a checkpoint exists it takes precedence over `--config`. Stage edits to the original Pkl files through the CLI or API. The recovered editor source is regenerated from the saved values, so comments and imports may differ.

When a timed rollback fails the console reports degraded status and retries every five seconds. Confirmations are blocked after expiry. For other application failures routerd attempts to reapply the running configuration. If that fails, check `journalctl -u gardenwall-routerd` and explicitly reapply a known good revision. Linux subsystem changes can take effect independently.

The System tab shows the latest apply stages, failed stages and last successful application time. About every 15 seconds the live backend checks link state, VRF membership, IPv4 addresses, managed nftables tables, XDP maps and generated FRR and SSH files. File checks do not establish BGP session health or SSH reachability. The API publishes these results at `/api/v1/status` and reports `degraded` at `/api/v1/health` during drift or failed recovery.

## Testing & Linting

Run `just verify` for formatting, lint, Rust and UI tests, eBPF host checks and integration checks. The latter require Linux user and network namespaces, Python 3, curl, iproute2, nftables and ping. The network test exits if isolation fails. The boot test stubs host commands and never schedules a real reboot.

Run `just vm-test` for a separate mkosi test image under `target/gardenwall-test`. It requires the image build dependencies below, QEMU, OVMF, zstd, systemd-repart, xfsprogs and the kernel eBPF object or its build tools. It exercises timed rollback and restart over a root-only Unix socket, then boots a second copy with a separate disk and a single NIC connected to the router LAN. The client checks its Kea lease, default route, advertised resolver, UDP and TCP DNS, ping, SSH, a blocked listener and an HTTP request through the WAN to a temporary host server. Reserve localhost ports 12345 (overridable with `LAN_PORT`) and 18087. Guest logs are in `target/gardenwall-test/{log,client.log}`. Keep this test image out of deployment. Use `just vm` for the interactive VM. It keeps a separate 512 MiB XFS state disk for each version. Setting `VM_RESET=1` replaces the writable OS disk, the state disk and UEFI variables.

Individual checks can also run independently.


```bash
cargo test --offline --workspace
cargo clippy --offline --workspace --all-targets -- -D warnings
cargo check --manifest-path crates/routerd-ebpf/Cargo.toml --offline
node ui/build.mjs && node --test ui/test/ui.test.mjs
```

## Production Deployment Notes

- **Build kernel XDP bytecode:** `routerd-ebpf` is excluded from default workspace builds because it requires `bpf-linker` and nightly `rust-src`. On a host with both installed, build the eBPF object or enable `--features embed-ebpf`.
- **Pin both maps and XDP links:** `EbpfController` pins maps and XDP `FdLink` handles under `--bpf-pin-path` (default `/sys/fs/bpf/gardenwall`) so restarts do not drop XDP attachments.
- **Pkl evaluation security:** `pklr` is compiled with `default-features = false, features = ["native-io"]` (no `http` feature) so policies cannot fetch remote modules. Keep `--config-dir` (`/var/lib/gardenwall/config` on the image) root-owned; `RouterConfig` canonicalizes paths and rejects traversal outside `--config-dir`.
- **API authentication & binding:** Mutating routes (`POST/DELETE /api/v1/candidate`, `POST /api/v1/commit`, `POST /api/v1/confirm`, `POST /api/v1/rollback`) require `Authorization: Bearer <token>` whenever `--no-auth` is not set. Prefer `--unix-socket /run/gardenwall/routerd.sock` or binding `--bind` to a dedicated `mgmt`-zone address.
- **IPv4 forwarding & BGP policies:** Ensure `net.ipv4.ip_forward=1` is enabled on the router host, and configure `prefixLists` / `routeMaps` on eBGP neighbors before peering with transit upstreams.

## OS Image Build (`mkosi`)

Gardenwall ships a `mkosi` build system under `image/` (use `mkosi -C image`), modeled after `dmfl-node` and inheriting from the [`iota`](image/iota/) AlmaLinux 10 base image:

- **Immutable A/B layout:** Read-only `erofs` + signed `dm-verity` root slots (`ROOT_SLOT_SIZE_MIB=2048` in `image/mkosi.slot-size.conf`), Unified Kernel Images (`systemd-boot`), and `systemd-sysupdate` transfers in `image/mkosi.extra/usr/lib/sysupdate.d/` (point `Path=` to your release artifact URL).
- **Stateless `/etc`, persistent `/var`:** Custom `initrd` (`image/mkosi.images/initrd/`) mounts `/sysroot/var` (`PARTLABEL=var`) and overlays a volatile `tmpfs` over `/sysroot/etc`, binding persistent `/var/lib/iota/machine-id` and `/var/lib/credstore.encrypted`.
- **Router runtime wiring:** `gardenwall-routerd.service` runs `/usr/libexec/gardenwall-routerd-launch`, seeding `/var/lib/gardenwall/config` from `/usr/share/gardenwall/config/*.pkl` on first boot, maintaining git history in `/var/lib/gardenwall/history`, managing `nftables` directly (`firewalld` is removed), and reloading `frr.service` (`bgpd` + `staticd` enabled in `/etc/frr/daemons`). Optional overrides can be placed in `/var/lib/gardenwall/routerd.env` (`GARDENWALL_AUTH_TOKEN`, `ROUTERD_BIND`, `ROUTERD_UNIX_SOCKET`, `ROUTERD_MOCK`, `ROUTERD_EXTRA_ARGS`).
- **Health gate & SSH:** `gardenwall-boot-health.service` checks SSH, `nft list ruleset`, default route, and outbound connectivity before `boot-complete.target` blesses an unblessed A/B slot. SSH listens on port `2222` with persistent host keys in `/var/lib/ssh`.

### Factory IPv4 network

The image overlays the sample Pkl configuration with [image/factory](image/factory). On a fresh installation networkd obtains a WAN lease and upstream DNS by DHCP. An empty WAN address list tells routerd to leave addresses to networkd. The installer saves the chosen WAN and LAN names in `/var/lib/gardenwall/ports`. The QEMU launcher uses `enp0s2` and `enp0s3` respectively.

Kea serves 12-hour leases from `10.10.0.100` through `10.10.0.199` on the LAN. The gateway and recursive DNS resolver (Unbound) are both `10.10.0.1`. Unbound serves `router.home.arpa` and its reverse record on the LAN. The appliance uses systemd-resolved with WAN DNS for its own lookups. Attach a client VM using `-netdev socket,id=lan,connect=127.0.0.1:12345 -device virtio-net-pci,netdev=lan,mac=52:54:00:47:57:03`. Use key-based SSH on LAN port 2222. The launcher no longer forwards SSH or the UI through the WAN.

The image loads the `inet gardenwall_edge` nftables table before networkd. It permits DHCP, LAN DNS, ping and SSH, LAN-to-WAN IPv4 traffic and return traffic. Routerd manages masquerading and can further restrict traffic. The perimeter rules, networkd configuration, DNS listener and Kea pool are image defaults independent of routerd commits. Change them together when customizing ports or subnets. Existing checkpoints retain their previous addressing.

### Building an Image

1. Install the static musl Rust target once so `routerd` builds cleanly across host/guest glibc versions (e.g. Arch host targeting AlmaLinux 10):
   ```bash
   rustup target add x86_64-unknown-linux-musl
   ```
   (On an AlmaLinux 10 host without musl, set `GARDENWALL_ALLOW_HOST_GLIBC=1`.)
2. Stage artifacts (`routerd`, `ui/dist`, `config/*.pkl`, and optional `routerd-ebpf` into `image/.mkosi.stage/`) and build the image:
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
