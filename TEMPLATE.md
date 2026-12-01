# gardenwall: Rust/eBPF/Pkl router template (revised)

## Workspace Layout

Organize the system as a Cargo workspace alongside the Pkl policy modules and web frontend. Shared map value structs live in a `#![no_std]` crate so userspace and kernel eBPF bytecode agree on memory layout.

```text
gardenwall/
├── Cargo.toml                  # Workspace (routerd-ebpf is EXCLUDED from default builds)
├── config/
│   ├── schema.pkl              # Typed Pkl schema & validation constraints
│   └── router.pkl              # Site configuration (amends schema.pkl)
├── routerd-common/             # #![no_std] shared eBPF map value types
│   └── src/lib.rs
├── routerd-ebpf/               # Kernel XDP program (aya-ebpf); built for bpfel-unknown-none
│   └── src/main.rs             # (build via routerd/build.rs + aya-build, needs bpf-linker)
├── routerd/                    # Control-plane daemon (pklr + aya + FRR + nftables + Axum API)
│   └── src/
│       ├── main.rs
│       ├── config.rs           # pklr evaluation -> typed, validated Rust structs
│       ├── commit.rs           # Candidate/Running store + commit-confirm rollback
│       ├── dataplane.rs        # eBPF map diff-sync, FRR reload, nftables apply
│       └── api.rs              # REST/WebSocket API for the Web UI & CLI
└── ui/                         # SPA frontend (TypeScript / Preact / React)
```

Cargo notes:

- `routerd-common`: `[features] user = ["dep:aya"]`, `aya = { version = "0.13", optional = true }`. Enable `user` only from `routerd`, never from `routerd-ebpf`.
- Pin `aya`, `aya-ebpf` and `network-types` versions. Header field types and bindgen union field names differ between releases.

---

## 1. Pkl Schema & Site Policy (config/)

pklr evaluates the module in-process before any commit touches the kernel. pklr implements a subset of Pkl, so treat Pkl-side constraints as a first line of defense only; `RouterConfig::validate()` in Rust re-checks everything that reaches the dataplane.

### config/schema.pkl

```pkl
module gardenwall.schema

typealias Port = UInt16(this > 0)
typealias IpV4 = String(matches(Regex(#"((25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)"#)))
typealias CidrV4 = String(matches(Regex(#"((25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)/([0-9]|[12]\d|3[0-2])"#)))
typealias Name = String(matches(Regex(#"[A-Za-z0-9_-]{1,32}"#)))

class Interface {
  device: String
  vrf: String?
  addresses: Listing<CidrV4>
  zone: "wan" | "lan" | "mgmt"
  /// XDP forwarding bypasses conntrack/NAT/nftables. Only enable on
  /// interfaces whose traffic needs none of those.
  fastPath: Boolean = false
}

class BgpNeighbor {
  peerIp: IpV4
  remoteAsn: UInt32
  description: Name = "unnamed"
}

class RoutingConfig {
  asn: UInt32
  routerId: IpV4
  neighbors: Listing<BgpNeighbor> = new {}
}

class FirewallRule {
  name: Name
  chain: "input" | "forward" = "forward"
  action: "accept" | "drop"
  srcCidr: CidrV4
  dstPort: Port?
  protocol: "tcp" | "udp" | "icmp" | "any" = "any"
}

class NatRule {
  outboundInterface: String   // key in `interfaces`, validated in Rust
  srcCidr: CidrV4
}

interfaces: Mapping<String, Interface>
routing: RoutingConfig
xdpBlocklist: Listing<CidrV4> = new {}
firewallRules: Listing<FirewallRule> = new {}
snatRules: Listing<NatRule> = new {}
```

### config/router.pkl

```pkl
amends "schema.pkl"

interfaces {
  ["wan0"] {
    device = "eth0"
    addresses = new { "203.0.113.2/30" }
    zone = "wan"
  }
  ["lan0"] {
    device = "eth1"
    addresses = new { "10.10.0.1/24" }
    zone = "lan"
  }
}

routing {
  asn = 65001
  routerId = "10.10.0.1"
  neighbors = new {
    new { peerIp = "203.0.113.1"; remoteAsn = 64512; description = "Upstream-Transit" }
  }
}

xdpBlocklist = new {
  "198.51.100.0/24"
  "192.0.2.0/24"
}

firewallRules = new {
  // Traffic TO the router itself is the `input` chain, not `forward`.
  new { name = "allow-mgmt-ssh"; chain = "input"; action = "accept"; srcCidr = "10.10.0.0/24"; dstPort = 22; protocol = "tcp" }
}

snatRules = new {
  new { outboundInterface = "wan0"; srcCidr = "10.10.0.0/24" }
}
```

---

## 2. Shared Kernel/Userspace Types (routerd-common/src/lib.rs)

aya's `Key<K>` already carries `prefix_len`, so the LPM key data is just `[u8; 4]` (network order). No custom key struct is needed.

```rust
#![no_std]

pub const VERDICT_DROP: u32 = 1;

/// Value stored in the blocklist. Explicit padding: no implicit holes,
/// which would make `aya::Pod` unsound.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct PolicyAction {
    pub verdict: u32,
    pub _pad: u32,
    pub hit_count: u64,
}

#[cfg(feature = "user")]
unsafe impl aya::Pod for PolicyAction {}
```

---

## 3. eBPF Fast Path (routerd-ebpf/src/main.rs)

The program always enforces the stateless CIDR blocklist. FIB-based forwarding is **opt-in per ingress interface** (`FASTPATH_IFACES`), because XDP-forwarded packets skip conntrack, nftables and NAT. Everything else is passed to the kernel stack.

```rust
#![no_std]
#![no_main]

use aya_ebpf::{
    bindings::{bpf_fib_lookup as FibParams, xdp_action},
    helpers::{bpf_fib_lookup, bpf_redirect},
    macros::{map, xdp},
    maps::{lpm_trie::Key, HashMap, LpmTrie},
    programs::XdpContext,
};
use core::{mem, sync::atomic::{AtomicU64, Ordering}};
use network_types::{eth::{EthHdr, EtherType}, ip::Ipv4Hdr};
use routerd_common::{PolicyAction, VERDICT_DROP};

const BPF_F_NO_PREALLOC: u32 = 1;   // mandatory for LPM tries
const FIB_SUCCESS: i64 = 0;         // BPF_FIB_LKUP_RET_SUCCESS

#[map]
static XDP_BLOCKLIST: LpmTrie<[u8; 4], PolicyAction> =
    LpmTrie::with_max_entries(65536, BPF_F_NO_PREALLOC);

/// ifindex -> 1 for interfaces opted into XDP forwarding.
#[map]
static FASTPATH_IFACES: HashMap<u32, u8> = HashMap::with_max_entries(64, 0);

#[xdp]
pub fn router_xdp(ctx: XdpContext) -> u32 {
    try_router_xdp(&ctx).unwrap_or(xdp_action::XDP_PASS)
}

fn try_router_xdp(ctx: &XdpContext) -> Result<u32, ()> {
    let eth = ptr_at::<EthHdr>(ctx, 0)?;
    if unsafe { (*eth).ether_type } != EtherType::Ipv4 {
        return Ok(xdp_action::XDP_PASS);
    }
    let ip = ptr_at::<Ipv4Hdr>(ctx, EthHdr::LEN)?;
    let src = unsafe { (*ip).src_addr };
    let dst = unsafe { (*ip).dst_addr };

    // 1. Stateless blocklist (applies on every XDP-attached interface).
    let key = Key::new(32, src.to_ne_bytes());
    if let Some(p) = XDP_BLOCKLIST.get(&key) {
        if p.verdict == VERDICT_DROP {
            unsafe { AtomicU64::from_ptr(&p.hit_count as *const u64 as *mut u64) }
                .fetch_add(1, Ordering::Relaxed);
            return Ok(xdp_action::XDP_DROP);
        }
    }

    // 2. Fast-path forwarding only on opted-in interfaces.
    let ifindex = unsafe { (*ctx.ctx).ingress_ifindex };
    if unsafe { FASTPATH_IFACES.get(&ifindex) }.is_none() {
        return Ok(xdp_action::XDP_PASS);
    }
    // TTL expiry / IP options: let the stack handle it (ICMP time exceeded etc.).
    if unsafe { (*ip).ttl } <= 1 || unsafe { (*ip).ihl() } != 5 {
        return Ok(xdp_action::XDP_PASS);
    }

    let mut fib: FibParams = unsafe { mem::zeroed() };
    fib.family = 2; // AF_INET
    fib.l4_protocol = unsafe { (*ip).proto } as u8;
    fib.ifindex = ifindex;
    // NOTE: bindgen union field names (__bindgen_anon_N) and Ipv4Hdr field
    // types vary by aya/network-types version; adjust to your pinned versions.
    fib.__bindgen_anon_1.tot_len = u16::from_be(unsafe { (*ip).tot_len });
    fib.__bindgen_anon_3.ipv4_src = src;
    fib.__bindgen_anon_4.ipv4_dst = dst;

    let rc = unsafe {
        bpf_fib_lookup(ctx.ctx as *mut _, &mut fib, mem::size_of::<FibParams>() as i32, 0)
    };
    if rc != FIB_SUCCESS {
        return Ok(xdp_action::XDP_PASS); // local delivery, no neighbor, blackhole...
    }

    unsafe {
        // Decrement TTL and fix the checksum incrementally (as in kernel xdp_fwd sample).
        (*ip).ttl -= 1;
        let c = (*ip).check as u32 + 0x0100u32.to_be();
        (*ip).check = (c + (c >= 0xFFFF) as u32) as u16;

        (*eth).dst_addr = fib.dmac;
        (*eth).src_addr = fib.smac;
        Ok(bpf_redirect(fib.ifindex, 0) as u32)
    }
}

#[inline(always)]
fn ptr_at<T>(ctx: &XdpContext, offset: usize) -> Result<*mut T, ()> {
    let start = ctx.data();
    if start + offset + mem::size_of::<T>() > ctx.data_end() {
        return Err(());
    }
    Ok((start + offset) as *mut T)
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! { loop {} }
```

Later improvement: replace `bpf_redirect` with `bpf_redirect_map` on a `DevMap` for batched transmit.

---

## 4. Userspace Control Plane (routerd/)

### config.rs: pklr evaluation + validation

pklr's API is synchronous (`pklr::eval_to_json`), so it runs on the blocking pool.

```rust
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, net::Ipv4Addr, path::Path};

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Zone { Wan, Lan, Mgmt }
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Action { Accept, Drop }
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Proto { Tcp, Udp, Icmp, Any }
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Chain { Input, Forward }

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RouterConfig {
    pub interfaces: BTreeMap<String, InterfaceCfg>,
    pub routing: RoutingCfg,
    pub xdp_blocklist: Vec<String>,
    pub firewall_rules: Vec<FirewallRuleCfg>,
    pub snat_rules: Vec<NatRuleCfg>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct InterfaceCfg {
    pub device: String,
    pub vrf: Option<String>,
    pub addresses: Vec<String>,
    pub zone: Zone,
    pub fast_path: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RoutingCfg {
    pub asn: u32,
    pub router_id: String,
    pub neighbors: Vec<BgpNeighborCfg>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BgpNeighborCfg {
    pub peer_ip: String,
    pub remote_asn: u32,
    pub description: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct FirewallRuleCfg {
    pub name: String,
    pub chain: Chain,
    pub action: Action,
    pub src_cidr: String,
    pub dst_port: Option<u16>,
    pub protocol: Proto,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct NatRuleCfg {
    pub outbound_interface: String,
    pub src_cidr: String,
}

/// Parse "a.b.c.d/len" into (masked network address, len).
pub fn parse_cidr(s: &str) -> Result<(Ipv4Addr, u32)> {
    let (ip, len) = s.split_once('/').with_context(|| format!("bad CIDR {s}"))?;
    let ip: Ipv4Addr = ip.parse().with_context(|| format!("bad IPv4 in {s}"))?;
    let len: u32 = len.parse().with_context(|| format!("bad prefix in {s}"))?;
    if len > 32 { bail!("prefix length > 32 in {s}"); }
    let mask = if len == 0 { 0 } else { u32::MAX << (32 - len) };
    Ok((Ipv4Addr::from(u32::from(ip) & mask), len))
}

fn check_name(what: &str, s: &str) -> Result<()> {
    if s.is_empty() || s.len() > 32
        || !s.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        bail!("{what} {s:?} must match [A-Za-z0-9_-]{{1,32}}");
    }
    Ok(())
}

impl RouterConfig {
    pub async fn load_from_pkl(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref().to_path_buf();
        // pklr's API is synchronous; keep it off the async workers.
        let json = tokio::task::spawn_blocking({
            let p = path.clone();
            move || pklr::eval_to_json(&p).map_err(|e| anyhow::anyhow!("{e}"))
        })
        .await?
        .with_context(|| format!("pklr failed to evaluate {}", path.display()))?;

        let cfg: RouterConfig = serde_json::from_value(json)
            .context("evaluated Pkl output failed RouterConfig mapping")?;
        cfg.validate()?;
        Ok(cfg)
    }

    /// Defense in depth: don't rely solely on Pkl-side constraints.
    pub fn validate(&self) -> Result<()> {
        for i in self.interfaces.values() {
            for a in &i.addresses { parse_cidr(a)?; }
        }
        for c in &self.xdp_blocklist { parse_cidr(c)?; }
        self.routing.router_id.parse::<Ipv4Addr>().context("bad routerId")?;
        for n in &self.routing.neighbors {
            n.peer_ip.parse::<Ipv4Addr>().context("bad peerIp")?;
            check_name("neighbor description", &n.description)?;
        }
        for r in &self.firewall_rules {
            parse_cidr(&r.src_cidr)?;
            check_name("rule name", &r.name)?;
            if r.dst_port.is_some() && !matches!(r.protocol, Proto::Tcp | Proto::Udp) {
                bail!("rule {}: dstPort requires tcp or udp", r.name);
            }
        }
        for s in &self.snat_rules {
            parse_cidr(&s.src_cidr)?;
            if !self.interfaces.contains_key(&s.outbound_interface) {
                bail!("snat references unknown interface {}", s.outbound_interface);
            }
        }
        Ok(())
    }
}
```

### commit.rs: candidate/running with commit-confirm rollback

```rust
use crate::{config::RouterConfig, dataplane::DataplaneReconciler};
use anyhow::{bail, Result};
use std::{sync::Arc, time::Duration};
use tokio::sync::{oneshot, Mutex};

const MAX_HISTORY: usize = 50;

pub struct CommitManager {
    state: Arc<Mutex<CommitState>>,
    reconciler: Arc<DataplaneReconciler>,
}

struct CommitState {
    running: RouterConfig,
    candidate: Option<RouterConfig>,
    history: Vec<RouterConfig>,
    confirm_tx: Option<oneshot::Sender<()>>,
}

impl CommitManager {
    pub fn new(initial: RouterConfig, reconciler: Arc<DataplaneReconciler>) -> Self {
        Self {
            state: Arc::new(Mutex::new(CommitState {
                running: initial, candidate: None, history: Vec::new(), confirm_tx: None,
            })),
            reconciler,
        }
    }

    /// Stage a Pkl file into the candidate buffer without affecting traffic.
    pub async fn stage_pkl(&self, pkl_path: &str) -> Result<()> {
        let parsed = RouterConfig::load_from_pkl(pkl_path).await?;
        self.state.lock().await.candidate = Some(parsed);
        Ok(())
    }

    /// Apply the candidate; optionally roll back automatically unless `confirm()` arrives in time.
    pub async fn commit(&self, confirm_timeout: Option<Duration>) -> Result<()> {
        let mut st = self.state.lock().await;
        if st.confirm_tx.as_ref().is_some_and(|tx| !tx.is_closed()) {
            bail!("an unconfirmed commit is pending; confirm it or wait for rollback");
        }
        let next = st.candidate.take().ok_or_else(|| anyhow::anyhow!("no candidate staged"))?;

        if let Err(e) = self.reconciler.apply(&next).await {
            // Dataplane may be half-applied: converge back to running, keep candidate.
            if let Err(e2) = self.reconciler.apply(&st.running).await {
                tracing::error!("restoring running config failed: {e2:#}");
            }
            st.candidate = Some(next);
            return Err(e);
        }

        let previous = std::mem::replace(&mut st.running, next);
        st.history.push(previous);
        if st.history.len() > MAX_HISTORY { st.history.remove(0); }

        if let Some(timeout) = confirm_timeout {
            let (tx, rx) = oneshot::channel();
            st.confirm_tx = Some(tx);
            let (state, rec) = (Arc::clone(&self.state), Arc::clone(&self.reconciler));
            tokio::spawn(async move {
                tokio::select! {
                    _ = rx => {}                       // confirmed
                    _ = tokio::time::sleep(timeout) => {
                        // From here on the rollback always runs to completion.
                        let mut st = state.lock().await;
                        if let Some(good) = st.history.pop() {
                            match rec.apply(&good).await {
                                Ok(()) => tracing::warn!("commit-confirm expired; rolled back"),
                                Err(e) => tracing::error!("rollback failed: {e:#}"),
                            }
                            st.running = good;
                        }
                        st.confirm_tx = None;
                    }
                }
            });
        }
        Ok(())
    }

    pub async fn confirm(&self) -> Result<()> {
        let mut st = self.state.lock().await;
        match st.confirm_tx.take() {
            Some(tx) if tx.send(()).is_ok() => Ok(()),
            Some(_) => bail!("rollback already in progress"),
            None => bail!("no unconfirmed commit pending"),
        }
    }
}
```

### dataplane.rs: diff-based reconciler

```rust
use crate::config::*;
use anyhow::{bail, Context, Result};
use aya::{maps::{lpm_trie::Key, LpmTrie, MapData}, Ebpf};
use routerd_common::{PolicyAction, VERDICT_DROP};
use std::{collections::BTreeSet, process::Stdio, sync::Mutex};
use tokio::{io::AsyncWriteExt, process::Command};

pub struct DataplaneReconciler {
    bpf: Mutex<Ebpf>,
}

/// Run a command, optionally feeding stdin, and fail on non-zero exit.
async fn run(cmd: &str, args: &[&str], stdin: Option<&str>) -> Result<()> {
    let mut c = Command::new(cmd);
    c.args(args);
    if stdin.is_some() { c.stdin(Stdio::piped()); }
    let mut child = c.spawn().with_context(|| format!("spawn {cmd}"))?;
    if let (Some(data), Some(mut si)) = (stdin, child.stdin.take()) {
        si.write_all(data.as_bytes()).await?;
    }
    let st = child.wait().await?;
    if !st.success() { bail!("{cmd} exited with {st}"); }
    Ok(())
}

impl DataplaneReconciler {
    pub fn new(bpf: Ebpf) -> Self { Self { bpf: Mutex::new(bpf) } }

    pub async fn apply(&self, cfg: &RouterConfig) -> Result<()> {
        // TODO: interfaces/VRFs/addresses via rtnetlink must run first (see notes).
        self.sync_ebpf_maps(cfg)?;
        self.sync_nftables(cfg).await?;
        self.sync_frr(cfg).await?;
        Ok(())
    }

    fn sync_ebpf_maps(&self, cfg: &RouterConfig) -> Result<()> {
        let mut bpf = self.bpf.lock().unwrap();
        let map = bpf.map_mut("XDP_BLOCKLIST").context("XDP_BLOCKLIST missing")?;
        let mut trie: LpmTrie<&mut MapData, [u8; 4], PolicyAction> = LpmTrie::try_from(map)?;

        let want: BTreeSet<(u32, [u8; 4])> = cfg.xdp_blocklist.iter()
            .map(|c| parse_cidr(c).map(|(ip, len)| (len, ip.octets())))
            .collect::<Result<_>>()?;
        let have: BTreeSet<(u32, [u8; 4])> = trie.keys()
            .filter_map(|k| k.ok())
            .map(|k| (k.prefix_len(), k.data()))
            .collect();

        // Insert first, remove second: no window where a replaced range is open.
        // Existing entries are untouched, so hit counters survive reconciles.
        for (len, addr) in want.difference(&have) {
            trie.insert(
                &Key::new(*len, *addr),
                PolicyAction { verdict: VERDICT_DROP, _pad: 0, hit_count: 0 },
                0,
            )?;
        }
        for (len, addr) in have.difference(&want) {
            trie.remove(&Key::new(*len, *addr))?;
        }
        // TODO: sync FASTPATH_IFACES from interfaces[*].fast_path (device -> ifindex).
        Ok(())
    }

    async fn sync_frr(&self, cfg: &RouterConfig) -> Result<()> {
        let r = &cfg.routing;
        let mut c = format!(
            "frr defaults traditional\nservice integrated-vtysh-config\n!\n\
             router bgp {}\n bgp router-id {}\n", r.asn, r.router_id);
        for n in &r.neighbors {
            c += &format!(" neighbor {} remote-as {}\n neighbor {} description {}\n",
                n.peer_ip, n.remote_asn, n.peer_ip, n.description);
        }
        c += " !\n address-family ipv4 unicast\n";
        for n in &r.neighbors { c += &format!("  neighbor {} activate\n", n.peer_ip); }
        // NOTE: eBGP in FRR exchanges no routes without in/out policy. Add
        // prefix-list/route-map support to the schema rather than blanket-disabling
        // `ebgp-requires-policy` on a transit-facing router.
        c += " exit-address-family\nexit\n";

        // Reload the running daemons from a staged file; promote it to
        // frr.conf only after the reload succeeded.
        tokio::fs::write("/etc/frr/frr.conf.new", &c).await?;
        run("/usr/lib/frr/frr-reload.py",
            &["--reload", "/etc/frr/frr.conf.new"], None).await?;
        tokio::fs::rename("/etc/frr/frr.conf.new", "/etc/frr/frr.conf").await?;
        Ok(())
    }

    async fn sync_nftables(&self, cfg: &RouterConfig) -> Result<()> {
        // One script == one atomic nft transaction. add+flush makes it idempotent.
        let mut s = String::from(
            "add table ip gardenwall_nat\nflush table ip gardenwall_nat\n\
             add table inet gardenwall_filter\nflush table inet gardenwall_filter\n");

        s += "table ip gardenwall_nat {\n chain postrouting {\n  \
              type nat hook postrouting priority srcnat; policy accept;\n";
        for n in &cfg.snat_rules {
            // snat refers to the logical interface name; nft needs the device name.
            let dev = &cfg.interfaces[&n.outbound_interface].device; // validated
            s += &format!("  ip saddr {} oifname \"{}\" masquerade\n", n.src_cidr, dev);
        }
        s += " }\n}\n";

        s += "table inet gardenwall_filter {\n";
        for name in ["input", "forward"] {
            s += &format!(
                " chain {name} {{\n  type filter hook {name} priority filter; policy accept;\n  \
                 ct state established,related accept\n  ct state invalid drop\n");
            if name == "input" { s += "  iifname \"lo\" accept\n"; }
            for r in cfg.firewall_rules.iter().filter(|r| match r.chain {
                Chain::Input => name == "input",
                Chain::Forward => name == "forward",
            }) {
                let proto = match (r.protocol, r.dst_port) {
                    (Proto::Any, _) => String::new(),
                    (Proto::Icmp, _) => "meta l4proto icmp ".into(),
                    (p, Some(port)) => format!("{} dport {port} ", if p == Proto::Tcp { "tcp" } else { "udp" }),
                    (p, None) => format!("meta l4proto {} ", if p == Proto::Tcp { "tcp" } else { "udp" }),
                };
                let verdict = if r.action == Action::Accept { "accept" } else { "drop" };
                s += &format!("  ip saddr {} {proto}{verdict} comment \"{}\"\n", r.src_cidr, r.name);
            }
            s += " }\n";
        }
        s += "}\n";

        run("nft", &["-f", "-"], Some(&s)).await
    }
}
```

Both filter chains are left at `policy accept` so a first commit cannot lock you out. Moving to default-drop is a deliberate follow-up; do it with a commit-confirm timer armed. Also set `net.ipv4.ip_forward=1`.

---

## 5. Operational Notes for Production Deployment

- **Pin the XDP link, not just the maps.** Pinning maps (`EbpfLoader::new().map_pin_path("/sys/fs/bpf/routerd")`) preserves data but does not keep the program attached. When routerd exits, the XDP attachment goes away unless the bpf link is also pinned (`take_link` then `FdLink::pin`). Without link pinning, zero-drop restarts do not hold.
- **Atomic blocklist swaps.** The diff sync is safe but not atomic across many entries. For a true atomic swap use `ARRAY_OF_MAPS` / `HASH_OF_MAPS` and replace the inner trie in one update.
- **Interface & VRF reconciliation (rtnetlink).** Before `sync_frr()`, create missing VRF master devices (`ip link add <vrf> type vrf table <id>`), enslave interfaces (`set_master`), and assign addresses so FRR binds to live interfaces. Also populate `FASTPATH_IFACES` with the ifindex of every interface that has `fastPath = true`.
- **Pkl evaluation executes config.** Pkl can import modules and read resources. Load only from a root-owned directory (for example `/etc/gardenwall/`) and build pklr with `default-features = false` (no `http` feature) so a config cannot fetch remote modules.
- **API (api.rs).** Expose `/api/v1/candidate`, `/api/v1/diff`, `/api/v1/commit`, `/api/v1/confirm` over Axum so the CLI and web UI drive the same state machine. Bind to a unix socket or the mgmt-zone address and require authentication on `/commit`: whoever can commit can reconfigure the router.
- **Still to add in XDP:** VLAN-tagged frames, IPv6, and the attach step for each ingress interface.
- **BGP policy.** Add prefix-list / route-map support to the schema before peering with a real upstream.
