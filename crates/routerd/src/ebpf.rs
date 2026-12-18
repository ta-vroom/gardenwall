use crate::types::{
    parse_cidr, BlocklistEntryStat, DataplaneMode, DataplaneTelemetry, FastpathIfaceStatus,
    RenderedArtifacts, RouterConfig, XdpStatsSnapshot,
};
use anyhow::{Context, Result};
use aya::{
    maps::{lpm_trie::Key, HashMap, LpmTrie, MapData, PerCpuArray},
    programs::{
        links::{FdLink, PinnedLink},
        xdp::{Xdp, XdpLink, XdpMode},
    },
    Ebpf, EbpfLoader,
};
use routerd_common::{PolicyAction, XdpStats, VERDICT_DROP};
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::CString,
    net::Ipv4Addr,
    path::{Path, PathBuf},
    sync::Mutex,
};

/// Controller for the kernel XDP eBPF program (`router_xdp`) and pinned maps.
pub struct EbpfController {
    bpf: Mutex<Ebpf>,
    pin_path: PathBuf,
    attached_ifaces: Mutex<BTreeMap<String, u32>>,
}

impl EbpfController {
    /// Load the eBPF ELF object, reuse/pin maps under `pin_path`, and load `router_xdp`.
    pub fn load(obj_path: impl AsRef<Path>, pin_path: impl AsRef<Path>) -> Result<Self> {
        let obj_path = obj_path.as_ref();
        let pin_path = pin_path.as_ref().to_path_buf();

        std::fs::create_dir_all(&pin_path).with_context(|| {
            format!("failed to create BPF pin directory {}", pin_path.display())
        })?;

        let mut bpf = EbpfLoader::new()
            .default_map_pin_directory(&pin_path)
            .load_file(obj_path)
            .with_context(|| {
                format!(
                    "failed to load eBPF ELF {} with pin path {}",
                    obj_path.display(),
                    pin_path.display()
                )
            })?;

        let prog: &mut Xdp = bpf
            .program_mut("router_xdp")
            .context("eBPF object missing XDP program 'router_xdp'")?
            .try_into()
            .context("'router_xdp' is not an XDP program")?;
        prog.load()
            .context("failed to load 'router_xdp' into kernel")?;

        Ok(Self {
            bpf: Mutex::new(bpf),
            pin_path,
            attached_ifaces: Mutex::new(BTreeMap::new()),
        })
    }

    /// Ensure `router_xdp` is attached (and its BPF link pinned) on every configured interface.
    pub fn attach_interfaces(&self, indices: &BTreeMap<String, u32>) -> Result<()> {
        let mut attached = self
            .attached_ifaces
            .lock()
            .map_err(|_| anyhow::anyhow!("attached_ifaces mutex poisoned"))?;
        let mut bpf = self
            .bpf
            .lock()
            .map_err(|_| anyhow::anyhow!("ebpf mutex poisoned"))?;

        let prog: &mut Xdp = bpf
            .program_mut("router_xdp")
            .context("eBPF object missing XDP program 'router_xdp'")?
            .try_into()
            .context("'router_xdp' is not an XDP program")?;

        // A recreated VLAN or tunnel can reuse its name with a different index.
        for (dev, index) in attached.iter() {
            if indices.get(dev) != Some(index) {
                let pin = self.pin_path.join(format!("xdp_link_{dev}"));
                if pin.exists() {
                    std::fs::remove_file(pin)?;
                }
            }
        }
        attached.retain(|dev, index| indices.get(dev) == Some(index));
        for (dev, index) in indices {
            if attached.get(dev) == Some(index) {
                continue;
            }

            let link_pin_path = self.pin_path.join(format!("xdp_link_{dev}"));

            // Attempt zero-drop atomic link replacement when a pinned link already exists.
            if link_pin_path.exists() {
                match PinnedLink::from_pin(&link_pin_path)
                    .map(FdLink::from)
                    .and_then(XdpLink::try_from)
                {
                    Ok(existing_link) => match prog.attach_to_link(existing_link) {
                        Ok(link_id) => {
                            let _ = prog.take_link(link_id)?;
                            tracing::info!(
                                "updated pinned XDP link on {dev} at {}",
                                link_pin_path.display()
                            );
                            attached.insert(dev.clone(), *index);
                            continue;
                        }
                        Err(e) => {
                            tracing::warn!(
                                "failed updating pinned XDP link for {dev} ({}); re-attaching",
                                e
                            );
                            let _ = std::fs::remove_file(&link_pin_path);
                        }
                    },
                    Err(e) => {
                        tracing::warn!(
                            "stale pinned XDP link at {} ({}); removing and re-attaching",
                            link_pin_path.display(),
                            e
                        );
                        let _ = std::fs::remove_file(&link_pin_path);
                    }
                }
            }

            let dev_cstr = CString::new(dev.as_str())
                .with_context(|| format!("interface device {dev:?} contains interior NUL"))?;
            let link_id = match prog.attach(dev_cstr.as_c_str(), XdpMode::Driver) {
                Ok(id) => {
                    tracing::info!("attached router_xdp to {dev} in driver mode");
                    id
                }
                Err(drv_err) => {
                    tracing::warn!(
                        "XDP driver-mode attach failed on {dev} ({drv_err}); falling back to SKB mode"
                    );
                    prog.attach(dev_cstr.as_c_str(), XdpMode::Skb)
                        .with_context(|| {
                            format!("failed to attach router_xdp to {dev} in SKB mode")
                        })?
                }
            };

            let link = prog
                .take_link(link_id)
                .with_context(|| format!("failed to take XDP link ownership for {dev}"))?;
            match FdLink::try_from(link) {
                Ok(fd_link) => {
                    fd_link.pin(&link_pin_path).with_context(|| {
                        format!(
                            "failed to pin XDP link for {dev} at {}",
                            link_pin_path.display()
                        )
                    })?;
                }
                Err(e) => {
                    tracing::warn!(
                        "cannot pin XDP link for {dev} (kernel < 5.9 netlink link): {e}"
                    );
                }
            }

            attached.insert(dev.clone(), *index);
        }

        Ok(())
    }

    /// Diff-sync `XDP_BLOCKLIST` (insert missing before removing stale) and `FASTPATH_IFACES`.
    pub fn sync_maps(&self, cfg: &RouterConfig, ifindex_map: &BTreeMap<String, u32>) -> Result<()> {
        let mut bpf = self
            .bpf
            .lock()
            .map_err(|_| anyhow::anyhow!("ebpf mutex poisoned"))?;

        // 1. XDP_BLOCKLIST LpmTrie diff-sync: insert first, remove second so hit_count survives.
        {
            let map = bpf
                .map_mut("XDP_BLOCKLIST")
                .context("XDP_BLOCKLIST map missing")?;
            let mut trie: LpmTrie<&mut MapData, [u8; 4], PolicyAction> = LpmTrie::try_from(map)?;

            let want: BTreeSet<(u32, [u8; 4])> = cfg
                .xdp_blocklist
                .iter()
                .map(|c| parse_cidr(c).map(|(ip, len)| (len, ip.octets())))
                .collect::<Result<_>>()?;

            let have: BTreeSet<(u32, [u8; 4])> = trie
                .keys()
                .filter_map(|k| k.ok())
                .map(|k| (k.prefix_len(), k.data()))
                .collect();

            for (len, addr) in want.difference(&have) {
                trie.insert(
                    &Key::new(*len, *addr),
                    &PolicyAction {
                        verdict: VERDICT_DROP,
                        _pad: 0,
                        hit_count: 0,
                    },
                    0,
                )
                .with_context(|| {
                    format!(
                        "failed inserting blocklist CIDR {}/{}",
                        Ipv4Addr::from(*addr),
                        len
                    )
                })?;
            }

            for (len, addr) in have.difference(&want) {
                trie.remove(&Key::new(*len, *addr)).with_context(|| {
                    format!(
                        "failed removing stale blocklist CIDR {}/{}",
                        Ipv4Addr::from(*addr),
                        len
                    )
                })?;
            }
        }

        // 2. FASTPATH_IFACES HashMap<u32, u8> sync from interfaces[*].fast_path.
        {
            let fp_map = bpf
                .map_mut("FASTPATH_IFACES")
                .context("FASTPATH_IFACES map missing")?;
            let mut fp: HashMap<&mut MapData, u32, u8> = HashMap::try_from(fp_map)?;

            let mut want_fp = BTreeSet::new();
            for iface in cfg.interfaces.values() {
                if iface.fast_path {
                    let idx = *ifindex_map.get(&iface.device).with_context(|| {
                        format!("missing ifindex for fast-path device {:?}", iface.device)
                    })?;
                    want_fp.insert(idx);
                }
            }

            let have_fp: BTreeSet<u32> = fp.keys().filter_map(|k| k.ok()).collect();

            for idx in want_fp.difference(&have_fp) {
                fp.insert(idx, &1u8, 0)
                    .with_context(|| format!("failed enabling fast-path for ifindex {idx}"))?;
            }
            for idx in have_fp.difference(&want_fp) {
                fp.remove(idx)
                    .with_context(|| format!("failed disabling fast-path for ifindex {idx}"))?;
            }
        }

        Ok(())
    }

    /// Read live XDP blocklist counters, per-CPU XDP stats, and fast-path interface states.
    pub fn read_telemetry(
        &self,
        cfg: &RouterConfig,
        ifindex_map: &BTreeMap<String, u32>,
    ) -> Result<DataplaneTelemetry> {
        let bpf = self
            .bpf
            .lock()
            .map_err(|_| anyhow::anyhow!("ebpf mutex poisoned"))?;

        let mut blocklist_entries = {
            let bl_map = bpf
                .map("XDP_BLOCKLIST")
                .context("XDP_BLOCKLIST map missing")?;
            let trie: LpmTrie<&MapData, [u8; 4], PolicyAction> = LpmTrie::try_from(bl_map)?;
            let mut entries = Vec::new();
            for item in trie.iter() {
                let (key, val) = item.context("failed reading XDP_BLOCKLIST entry")?;
                let ip = Ipv4Addr::from(key.data());
                let prefix_len = key.prefix_len();
                let verdict = if val.verdict == VERDICT_DROP {
                    "drop".to_string()
                } else {
                    format!("verdict({})", val.verdict)
                };
                entries.push(BlocklistEntryStat {
                    cidr: format!("{ip}/{prefix_len}"),
                    prefix_len,
                    verdict,
                    hit_count: val.hit_count,
                });
            }
            entries
        };
        blocklist_entries.sort_by(|a, b| a.prefix_len.cmp(&b.prefix_len).then(a.cidr.cmp(&b.cidr)));

        let xdp_stats = {
            let stats_map = bpf.map("XDP_STATS").context("XDP_STATS map missing")?;
            let stats_arr: PerCpuArray<&MapData, XdpStats> = PerCpuArray::try_from(stats_map)?;
            let per_cpu = stats_arr
                .get(&0, 0)
                .context("failed reading per-CPU XDP_STATS[0]")?;
            let mut sum = XdpStatsSnapshot::default();
            for cpu in per_cpu.iter() {
                sum.rx_packets += cpu.rx_packets;
                sum.xdp_drop_blocklist += cpu.xdp_drop_blocklist;
                sum.xdp_redirect_fastpath += cpu.xdp_redirect_fastpath;
                sum.xdp_pass_stack += cpu.xdp_pass_stack;
                sum.xdp_pass_vlan += cpu.xdp_pass_vlan;
                sum.xdp_pass_ipv6 += cpu.xdp_pass_ipv6;
            }
            sum
        };

        let fastpath_interfaces = {
            let fp_map = bpf
                .map("FASTPATH_IFACES")
                .context("FASTPATH_IFACES map missing")?;
            let fp: HashMap<&MapData, u32, u8> = HashMap::try_from(fp_map)?;
            let mut list = Vec::with_capacity(cfg.interfaces.len());
            for (name, iface) in &cfg.interfaces {
                let ifindex = ifindex_map.get(&iface.device).copied().unwrap_or(0);
                let enabled = ifindex != 0 && fp.get(&ifindex, 0).is_ok_and(|v| v != 0);
                list.push(FastpathIfaceStatus {
                    name: name.clone(),
                    device: iface.device.clone(),
                    ifindex,
                    enabled,
                });
            }
            list
        };

        let artifacts = RenderedArtifacts {
            frr_conf: crate::frr::render_frr_config(cfg),
            nftables_script: crate::nftables::render_nftables_script(cfg),
            sshd_conf: crate::system::render_sshd_config(cfg),
            sshd_socket_dropin: crate::system::render_sshd_socket_dropin(cfg),
        };

        Ok(DataplaneTelemetry {
            traffic: crate::network::monitor::sample(cfg),
            mode: DataplaneMode::Real,
            xdp_stats,
            blocklist_entries,
            fastpath_interfaces,
            artifacts,
        })
    }
}
