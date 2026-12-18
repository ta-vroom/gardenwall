use crate::{
    ebpf::EbpfController,
    frr, netlink, nftables,
    system::{self, SystemPaths},
    types::{
        parse_cidr, ApplyReport, BlocklistEntryStat, BoxFuture, DataplaneBackend, DataplaneMode,
        DataplaneTelemetry, FastpathIfaceStatus, PacketSimRequest, PacketSimResult,
        PermitRootLogin, RenderedArtifacts, RouterConfig, XdpStatsSnapshot,
    },
};
use anyhow::{bail, Context, Result};
use routerd_common::{PolicyAction, VERDICT_DROP};
use std::{
    collections::{BTreeMap, BTreeSet},
    net::Ipv4Addr,
    path::PathBuf,
};
use tokio::sync::Mutex;

fn collect_config_warnings(cfg: &RouterConfig) -> Vec<String> {
    let mut warnings = Vec::new();
    for n in &cfg.routing.neighbors {
        if cfg.routing.bgp_enabled
            && n.remote_asn != cfg.routing.asn
            && (n.import_policy.is_none() || n.export_policy.is_none())
        {
            warnings.push(format!(
                "eBGP neighbor {} (AS {}) lacks full import/export route-map policy; FRR will not exchange routes for omitted directions",
                n.peer_ip, n.remote_asn
            ));
        }
    }
    if !cfg.system.ssh.enabled {
        warnings.push("SSH access is disabled (system.ssh.enabled = false)".to_string());
    }
    if cfg.system.ssh.permit_root_login == PermitRootLogin::No && cfg.system.users.is_empty() {
        warnings.push(
            "system.ssh.permitRootLogin is \"no\" and system.users is empty; no SSH user will be able to log in"
                .to_string(),
        );
    }
    warnings
}

fn build_apply_report(
    mode: DataplaneMode,
    cfg: &RouterConfig,
    warnings: Vec<String>,
) -> ApplyReport {
    ApplyReport {
        mode,
        interfaces_synced: cfg.interfaces.len(),
        blocklist_entries: cfg.xdp_blocklist.len(),
        fastpath_ifaces: cfg.interfaces.values().filter(|i| i.fast_path).count(),
        firewall_rules: cfg.firewall_rules.len(),
        snat_rules: cfg.snat_rules.len(),
        bgp_neighbors: if cfg.routing.bgp_enabled {
            cfg.routing.neighbors.len()
        } else {
            0
        },
        users_synced: cfg.system.users.len(),
        ssh_port: cfg.system.ssh.port,
        warnings,
    }
}

/// Live Linux dataplane backed by rtnetlink, Aya XDP eBPF, nftables, FRR, and system sshd/users.
pub struct RealDataplane {
    ebpf: EbpfController,
    frr_dir: PathBuf,
    system_paths: SystemPaths,
    last_state: Mutex<Option<Applied>>,
    stages: std::sync::Mutex<crate::health::Checks>,
}

#[derive(Clone)]
struct Applied {
    config: RouterConfig,
    indices: BTreeMap<String, u32>,
    rules: Vec<u8>,
    frr_baseline: String,
}

impl RealDataplane {
    async fn stage<T>(
        &self,
        name: &str,
        operation: impl std::future::Future<Output = Result<T>>,
    ) -> Result<T> {
        self.stages
            .lock()
            .unwrap()
            .insert(name.into(), "running".into());
        let result = operation.await;
        self.stages.lock().unwrap().insert(
            name.into(),
            if result.is_ok() { "ok" } else { "failed" }.into(),
        );
        result.with_context(|| format!("{name} failed"))
    }

    /// Load the eBPF ELF object with pinned maps and initialize the live dataplane controller.
    pub fn new(ebpf_obj: PathBuf, bpf_pin_path: PathBuf, frr_dir: PathBuf) -> anyhow::Result<Self> {
        let ebpf = EbpfController::load(&ebpf_obj, &bpf_pin_path)?;
        Ok(Self {
            ebpf,
            frr_dir,
            system_paths: SystemPaths::default(),
            last_state: Mutex::new(None),
            stages: Default::default(),
        })
    }
}

impl DataplaneBackend for RealDataplane {
    fn stages(&self) -> crate::health::Checks {
        self.stages.lock().unwrap().clone()
    }

    fn drift(&self) -> BoxFuture<'_, crate::health::Checks> {
        Box::pin(async move {
            let Some(last) = self.last_state.lock().await.clone() else {
                return Default::default();
            };
            let xdp = self.ebpf.read_telemetry(&last.config, &last.indices);
            crate::health::inspect(
                &last.config,
                &last.rules,
                &last.frr_baseline,
                &self.frr_dir,
                &self.system_paths,
                xdp,
            )
            .await
        })
    }

    fn mode(&self) -> DataplaneMode {
        DataplaneMode::Real
    }

    fn apply<'a>(&'a self, cfg: &'a RouterConfig) -> BoxFuture<'a, Result<ApplyReport>> {
        Box::pin(async move {
            self.stages.lock().unwrap().clear();
            let validate_frr = cfg.routing.bgp_enabled
                && self
                    .last_state
                    .lock()
                    .await
                    .as_ref()
                    .is_none_or(|old| old.config.routing != cfg.routing);
            self.stage("preflight", crate::health::preflight(cfg, validate_frr))
                .await
                .context(crate::health::PreflightError)?;
            self.stage("networkd", crate::network::apply::links(cfg))
                .await?;
            let indices = self
                .stage("interfaces", netlink::reconcile_interfaces(cfg))
                .await?;
            self.stage("XDP", async {
                self.ebpf.attach_interfaces(&indices)?;
                self.ebpf.sync_maps(cfg, &indices)
            })
            .await?;
            let rules = self
                .stage("nftables", async {
                    nftables::sync_nftables(cfg).await?;
                    crate::health::rules(cfg).await
                })
                .await?;
            self.stage("network services", crate::network::apply::sync(cfg))
                .await?;
            let (frr_baseline, action) =
                self.stage("FRR", frr::sync_frr(cfg, &self.frr_dir)).await?;
            self.stages
                .lock()
                .unwrap()
                .insert("FRR".into(), action.into());
            self.stage(
                "users and SSH",
                system::sync_system(cfg, &self.system_paths),
            )
            .await?;
            *self.last_state.lock().await = Some(Applied {
                config: cfg.clone(),
                indices,
                rules,
                frr_baseline,
            });

            let mut warnings = collect_config_warnings(cfg);
            if !netlink::check_ip_forward().await {
                warnings.push(
                    "kernel net.ipv4.ip_forward is not set to 1; IPv4 packet forwarding may be disabled".to_string(),
                );
            }

            Ok(build_apply_report(DataplaneMode::Real, cfg, warnings))
        })
    }

    fn preview(&self, cfg: &RouterConfig) -> Result<RenderedArtifacts> {
        Ok(RenderedArtifacts {
            frr_conf: frr::render_frr_config(cfg),
            nftables_script: nftables::render_nftables_script(cfg),
            sshd_conf: system::render_sshd_config(cfg),
            sshd_socket_dropin: system::render_sshd_socket_dropin(cfg),
        })
    }

    fn telemetry<'a>(&'a self) -> BoxFuture<'a, Result<DataplaneTelemetry>> {
        Box::pin(async move {
            let guard = self.last_state.lock().await;
            match guard.as_ref() {
                Some(last) => self.ebpf.read_telemetry(&last.config, &last.indices),
                None => bail!("no configuration has been applied to RealDataplane yet"),
            }
        })
    }

    fn simulate_packet<'a>(
        &'a self,
        _req: PacketSimRequest,
    ) -> BoxFuture<'a, Result<PacketSimResult>> {
        Box::pin(async move {
            bail!("packet simulation is only supported in mock dataplane mode; live mode uses kernel XDP")
        })
    }
}

#[derive(Debug)]
struct MockState {
    fail_next_apply: Option<String>,
    blocklist: BTreeMap<(u32, [u8; 4]), PolicyAction>,
    ifindex_by_device: BTreeMap<String, u32>,
    next_ifindex: u32,
    fastpath_ifaces: BTreeMap<u32, u8>,
    xdp_stats: XdpStatsSnapshot,
    applied_config: Option<RouterConfig>,
    artifacts: RenderedArtifacts,
}

impl Default for MockState {
    fn default() -> Self {
        Self {
            fail_next_apply: None,
            blocklist: BTreeMap::new(),
            ifindex_by_device: BTreeMap::new(),
            next_ifindex: 2,
            fastpath_ifaces: BTreeMap::new(),
            xdp_stats: XdpStatsSnapshot::default(),
            applied_config: None,
            artifacts: RenderedArtifacts::default(),
        }
    }
}

/// Stateful in-memory dataplane simulator for development, CI, and commit-confirm tests.
#[derive(Debug, Default)]
pub struct MockDataplane {
    state: Mutex<MockState>,
}

impl MockDataplane {
    /// Create a new empty `MockDataplane`.
    pub fn new() -> Self {
        Self::default()
    }

    /// Test hook: inject an error to be returned on the next `apply()` call (one-shot).
    pub async fn set_fail_next_apply(&self, err: Option<String>) {
        self.state.lock().await.fail_next_apply = err;
    }
}

fn ipv4_prefix_mask(prefix_len: u32) -> u32 {
    if prefix_len == 0 {
        0
    } else {
        u32::MAX << (32 - prefix_len)
    }
}

impl DataplaneBackend for MockDataplane {
    fn mode(&self) -> DataplaneMode {
        DataplaneMode::Mock
    }

    fn apply<'a>(&'a self, cfg: &'a RouterConfig) -> BoxFuture<'a, Result<ApplyReport>> {
        Box::pin(async move {
            let mut st = self.state.lock().await;

            if let Some(err_msg) = st.fail_next_apply.take() {
                bail!("{err_msg}");
            }

            // Parse blocklist CIDRs up front so validation errors never leave partial state.
            let want_blocklist: BTreeSet<(u32, [u8; 4])> = cfg
                .xdp_blocklist
                .iter()
                .map(|c| parse_cidr(c).map(|(ip, len)| (len, ip.octets())))
                .collect::<Result<_>>()?;

            // Assign deterministic ifindices (eth0 -> 2, eth1 -> 3, ...) sorted by device name.
            let devices: BTreeSet<String> = cfg
                .interfaces
                .values()
                .map(|iface| iface.device.clone())
                .collect();
            for dev in devices {
                if !st.ifindex_by_device.contains_key(&dev) {
                    let idx = st.next_ifindex;
                    st.next_ifindex += 1;
                    st.ifindex_by_device.insert(dev, idx);
                }
            }

            // Sync FASTPATH_IFACES.
            st.fastpath_ifaces.clear();
            for iface in cfg.interfaces.values() {
                if iface.fast_path {
                    if let Some(&idx) = st.ifindex_by_device.get(&iface.device) {
                        st.fastpath_ifaces.insert(idx, 1);
                    }
                }
            }

            // Diff-sync XDP_BLOCKLIST: insert missing first, remove stale second so hit_count survives.
            for key in &want_blocklist {
                st.blocklist.entry(*key).or_insert(PolicyAction {
                    verdict: VERDICT_DROP,
                    _pad: 0,
                    hit_count: 0,
                });
            }
            st.blocklist.retain(|k, _| want_blocklist.contains(k));

            st.artifacts = RenderedArtifacts {
                frr_conf: frr::render_frr_config(cfg),
                nftables_script: nftables::render_nftables_script(cfg),
                sshd_conf: system::render_sshd_config(cfg),
                sshd_socket_dropin: system::render_sshd_socket_dropin(cfg),
            };
            st.applied_config = Some(cfg.clone());

            let warnings = collect_config_warnings(cfg);
            Ok(build_apply_report(DataplaneMode::Mock, cfg, warnings))
        })
    }

    fn preview(&self, cfg: &RouterConfig) -> Result<RenderedArtifacts> {
        Ok(RenderedArtifacts {
            frr_conf: frr::render_frr_config(cfg),
            nftables_script: nftables::render_nftables_script(cfg),
            sshd_conf: system::render_sshd_config(cfg),
            sshd_socket_dropin: system::render_sshd_socket_dropin(cfg),
        })
    }

    fn telemetry<'a>(&'a self) -> BoxFuture<'a, Result<DataplaneTelemetry>> {
        Box::pin(async move {
            let st = self.state.lock().await;

            let blocklist_entries = st
                .blocklist
                .iter()
                .map(|(&(prefix_len, octets), action)| BlocklistEntryStat {
                    cidr: format!("{}/{}", Ipv4Addr::from(octets), prefix_len),
                    prefix_len,
                    verdict: if action.verdict == VERDICT_DROP {
                        "drop".to_string()
                    } else {
                        format!("verdict({})", action.verdict)
                    },
                    hit_count: action.hit_count,
                })
                .collect();

            let fastpath_interfaces = match &st.applied_config {
                Some(cfg) => cfg
                    .interfaces
                    .iter()
                    .map(|(name, iface)| {
                        let ifindex = st
                            .ifindex_by_device
                            .get(&iface.device)
                            .copied()
                            .unwrap_or(0);
                        let enabled =
                            ifindex != 0 && st.fastpath_ifaces.get(&ifindex).copied() == Some(1);
                        FastpathIfaceStatus {
                            name: name.clone(),
                            device: iface.device.clone(),
                            ifindex,
                            enabled,
                        }
                    })
                    .collect(),
                None => Vec::new(),
            };

            Ok(DataplaneTelemetry {
                traffic: None,
                mode: DataplaneMode::Mock,
                xdp_stats: st.xdp_stats.clone(),
                blocklist_entries,
                fastpath_interfaces,
                artifacts: st.artifacts.clone(),
            })
        })
    }

    fn simulate_packet<'a>(
        &'a self,
        req: PacketSimRequest,
    ) -> BoxFuture<'a, Result<PacketSimResult>> {
        Box::pin(async move {
            let src_ip: Ipv4Addr = req
                .src_ip
                .parse()
                .with_context(|| format!("invalid src_ip {:?}", req.src_ip))?;
            let dst_ip: Ipv4Addr = req
                .dst_ip
                .parse()
                .with_context(|| format!("invalid dst_ip {:?}", req.dst_ip))?;

            let mut st = self.state.lock().await;
            let cfg = st
                .applied_config
                .as_ref()
                .context("no configuration has been applied to MockDataplane yet")?
                .clone();

            // Resolve ingress interface by either logical name ("wan0") or Linux device ("eth0").
            let (iface_name, iface_cfg) = cfg
                .interfaces
                .get_key_value(&req.ingress_interface)
                .or_else(|| {
                    cfg.interfaces
                        .iter()
                        .find(|(_, icfg)| icfg.device == req.ingress_interface)
                })
                .with_context(|| {
                    format!("unknown ingress_interface {:?}", req.ingress_interface)
                })?;

            let ifindex = st
                .ifindex_by_device
                .get(&iface_cfg.device)
                .copied()
                .with_context(|| format!("missing ifindex for device {:?}", iface_cfg.device))?;

            st.xdp_stats.rx_packets += 1;
            if req.vlan_id.is_some() {
                st.xdp_stats.xdp_pass_vlan += 1;
            }

            // 1. Longest-prefix-match lookup in XDP_BLOCKLIST.
            let src_u32 = u32::from(src_ip);
            let best_key = st
                .blocklist
                .keys()
                .filter(|&&(prefix_len, net_octets)| {
                    let mask = ipv4_prefix_mask(prefix_len);
                    (src_u32 & mask) == u32::from_be_bytes(net_octets)
                })
                .max_by_key(|&&(prefix_len, _)| prefix_len)
                .copied();

            if let Some(key) = best_key {
                let (prefix_len, net_octets) = key;
                let entry = st.blocklist.get_mut(&key).expect("key exists");
                if entry.verdict == VERDICT_DROP {
                    entry.hit_count += 1;
                    let hits = entry.hit_count;
                    st.xdp_stats.xdp_drop_blocklist += 1;
                    let matched_cidr = format!("{}/{}", Ipv4Addr::from(net_octets), prefix_len);
                    return Ok(PacketSimResult {
                        action: "XDP_DROP".to_string(),
                        reason: format!("matched XDP blocklist entry {matched_cidr}"),
                        matched_cidr: Some(matched_cidr),
                        new_ttl: None,
                        hit_count: Some(hits),
                    });
                }
            }

            // 2. Fast-path FIB forwarding check.
            let fastpath_enabled = st.fastpath_ifaces.get(&ifindex).copied() == Some(1);
            if !fastpath_enabled {
                st.xdp_stats.xdp_pass_stack += 1;
                return Ok(PacketSimResult {
                    action: "XDP_PASS".to_string(),
                    reason: format!(
                        "fast-path disabled on {iface_name} ({}); passing to kernel stack",
                        iface_cfg.device
                    ),
                    matched_cidr: None,
                    new_ttl: None,
                    hit_count: None,
                });
            }

            if req.ttl <= 1 {
                st.xdp_stats.xdp_pass_stack += 1;
                return Ok(PacketSimResult {
                    action: "XDP_PASS".to_string(),
                    reason: format!(
                        "TTL {} <= 1 on {iface_name} ({}); passing to kernel stack for ICMP time-exceeded",
                        req.ttl, iface_cfg.device
                    ),
                    matched_cidr: None,
                    new_ttl: None,
                    hit_count: None,
                });
            }

            st.xdp_stats.xdp_redirect_fastpath += 1;
            Ok(PacketSimResult {
                action: "XDP_REDIRECT".to_string(),
                reason: format!(
                    "XDP fast-path FIB redirect from {iface_name} ({}, ifindex={ifindex}) toward {dst_ip}",
                    iface_cfg.device
                ),
                matched_cidr: None,
                new_ttl: Some(req.ttl - 1),
                hit_count: None,
            })
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{DefaultPolicy, InterfaceCfg, RoutingCfg, SystemCfg, Zone};

    fn test_config(blocklist: Vec<&str>, wan_fastpath: bool) -> RouterConfig {
        let mut interfaces = BTreeMap::new();
        interfaces.insert(
            "wan0".to_string(),
            InterfaceCfg {
                device: "eth0".to_string(),
                vrf: None,
                addresses: vec!["203.0.113.2/30".to_string()],
                zone: Zone::Wan,
                fast_path: wan_fastpath,
            },
        );
        interfaces.insert(
            "lan0".to_string(),
            InterfaceCfg {
                device: "eth1".to_string(),
                vrf: None,
                addresses: vec!["10.10.0.1/24".to_string()],
                zone: Zone::Lan,
                fast_path: false,
            },
        );
        RouterConfig {
            network: None,
            interfaces,
            routing: RoutingCfg {
                bgp_enabled: true,
                asn: 65001,
                router_id: "10.10.0.1".to_string(),
                neighbors: vec![],
                prefix_lists: vec![],
                route_maps: vec![],
            },
            xdp_blocklist: blocklist.into_iter().map(String::from).collect(),
            firewall_rules: vec![],
            snat_rules: vec![],
            default_input_policy: DefaultPolicy::Accept,
            default_forward_policy: DefaultPolicy::Accept,
            system: SystemCfg::default(),
        }
    }

    #[tokio::test]
    async fn lpm_longest_prefix_wins_and_hit_counts_survive_reconciles() {
        let dp = MockDataplane::new();
        let cfg1 = test_config(
            vec!["198.51.0.0/16", "198.51.100.0/24", "192.0.2.0/24"],
            false,
        );
        let report = dp.apply(&cfg1).await.expect("apply should succeed");
        assert_eq!(report.blocklist_entries, 3);
        assert_eq!(report.interfaces_synced, 2);

        // Packet from 198.51.100.42 matches both /16 and /24; longest (/24) must win.
        let res1 = dp
            .simulate_packet(PacketSimRequest {
                src_ip: "198.51.100.42".to_string(),
                dst_ip: "10.10.0.5".to_string(),
                ingress_interface: "wan0".to_string(),
                ttl: 64,
                vlan_id: None,
            })
            .await
            .unwrap();
        assert_eq!(res1.action, "XDP_DROP");
        assert_eq!(res1.matched_cidr.as_deref(), Some("198.51.100.0/24"));
        assert_eq!(res1.hit_count, Some(1));

        // Second hit on /24 increments to 2, while /16 stays 0.
        let res2 = dp
            .simulate_packet(PacketSimRequest {
                src_ip: "198.51.100.99".to_string(),
                dst_ip: "10.10.0.5".to_string(),
                ingress_interface: "eth0".to_string(),
                ttl: 64,
                vlan_id: None,
            })
            .await
            .unwrap();
        assert_eq!(res2.hit_count, Some(2));

        // Reconcile: keep 198.51.100.0/24, drop 192.0.2.0/24, add 203.0.113.128/25.
        let cfg2 = test_config(
            vec!["198.51.0.0/16", "198.51.100.0/24", "203.0.113.128/25"],
            false,
        );
        dp.apply(&cfg2).await.unwrap();

        let tel = dp.telemetry().await.unwrap();
        let entry_24 = tel
            .blocklist_entries
            .iter()
            .find(|e| e.cidr == "198.51.100.0/24")
            .expect("surviving /24 entry");
        assert_eq!(
            entry_24.hit_count, 2,
            "hit_count must survive diff-sync reconcile"
        );
        assert!(tel
            .blocklist_entries
            .iter()
            .all(|e| e.cidr != "192.0.2.0/24"));
        assert!(tel
            .blocklist_entries
            .iter()
            .any(|e| e.cidr == "203.0.113.128/25"));
    }

    #[tokio::test]
    async fn fastpath_toggle_ttl_vlan_and_ifindex_assignment() {
        let dp = MockDataplane::new();
        let cfg_off = test_config(vec![], false);
        dp.apply(&cfg_off).await.unwrap();

        let tel1 = dp.telemetry().await.unwrap();
        let wan = tel1
            .fastpath_interfaces
            .iter()
            .find(|i| i.name == "wan0")
            .unwrap();
        let lan = tel1
            .fastpath_interfaces
            .iter()
            .find(|i| i.name == "lan0")
            .unwrap();
        assert_eq!(wan.device, "eth0");
        assert_eq!(wan.ifindex, 2);
        assert!(!wan.enabled);
        assert_eq!(lan.device, "eth1");
        assert_eq!(lan.ifindex, 3);

        // Fast-path off -> XDP_PASS.
        let p1 = dp
            .simulate_packet(PacketSimRequest {
                src_ip: "1.1.1.1".to_string(),
                dst_ip: "10.10.0.10".to_string(),
                ingress_interface: "wan0".to_string(),
                ttl: 64,
                vlan_id: Some(100),
            })
            .await
            .unwrap();
        assert_eq!(p1.action, "XDP_PASS");
        assert_eq!(p1.new_ttl, None);

        // Toggle fast-path on for wan0.
        let cfg_on = test_config(vec![], true);
        dp.apply(&cfg_on).await.unwrap();

        // TTL > 1 -> XDP_REDIRECT with new_ttl = ttl - 1.
        let p2 = dp
            .simulate_packet(PacketSimRequest {
                src_ip: "1.1.1.1".to_string(),
                dst_ip: "10.10.0.10".to_string(),
                ingress_interface: "wan0".to_string(),
                ttl: 64,
                vlan_id: None,
            })
            .await
            .unwrap();
        assert_eq!(p2.action, "XDP_REDIRECT");
        assert_eq!(p2.new_ttl, Some(63));

        // TTL == 1 -> XDP_PASS to kernel stack.
        let p3 = dp
            .simulate_packet(PacketSimRequest {
                src_ip: "1.1.1.1".to_string(),
                dst_ip: "10.10.0.10".to_string(),
                ingress_interface: "wan0".to_string(),
                ttl: 1,
                vlan_id: None,
            })
            .await
            .unwrap();
        assert_eq!(p3.action, "XDP_PASS");

        let tel2 = dp.telemetry().await.unwrap();
        assert_eq!(tel2.xdp_stats.rx_packets, 3);
        assert_eq!(tel2.xdp_stats.xdp_pass_vlan, 1);
        assert_eq!(tel2.xdp_stats.xdp_redirect_fastpath, 1);
        assert_eq!(tel2.xdp_stats.xdp_pass_stack, 2);
        assert!(tel2.artifacts.frr_conf.contains("router bgp 65001"));
        assert!(tel2.artifacts.nftables_script.contains("gardenwall_filter"));
    }

    #[tokio::test]
    async fn fail_next_apply_hook_injects_one_shot_error_without_mutating_state() {
        let dp = MockDataplane::new();
        let cfg1 = test_config(vec!["198.51.100.0/24"], false);
        dp.apply(&cfg1).await.unwrap();

        dp.set_fail_next_apply(Some("simulated netlink failure".to_string()))
            .await;

        let cfg2 = test_config(vec!["192.0.2.0/24"], true);
        let err = dp
            .apply(&cfg2)
            .await
            .expect_err("injected failure should fail apply");
        assert!(err.to_string().contains("simulated netlink failure"));

        // Previous state must remain untouched.
        let tel = dp.telemetry().await.unwrap();
        assert_eq!(tel.blocklist_entries.len(), 1);
        assert_eq!(tel.blocklist_entries[0].cidr, "198.51.100.0/24");

        // Hook was one-shot: next apply succeeds.
        dp.apply(&cfg2)
            .await
            .expect("subsequent apply should succeed");
        let tel_after = dp.telemetry().await.unwrap();
        assert_eq!(tel_after.blocklist_entries[0].cidr, "192.0.2.0/24");
    }
}
