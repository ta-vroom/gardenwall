use crate::types::{
    parse_cidr, Action, BgpNeighborCfg, BgpPolicyAction, Chain, DefaultPolicy, FirewallRuleCfg,
    InterfaceCfg, NatRuleCfg, Proto, RouterConfig, Zone,
};
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeSet,
    fmt::Write as _,
    fs::OpenOptions,
    io::Write,
    net::Ipv4Addr,
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
};

static TEMP_PKL_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct InterfaceChange {
    pub name: String,
    pub before: InterfaceCfg,
    pub after: InterfaceCfg,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct InterfacesDiff {
    pub added: Vec<String>,
    pub removed: Vec<String>,
    pub modified: Vec<InterfaceChange>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct RoutingDiff {
    pub changed: bool,
    pub asn_changed: Option<(u32, u32)>,
    pub router_id_changed: Option<(String, String)>,
    pub neighbors_added: Vec<BgpNeighborCfg>,
    pub neighbors_removed: Vec<BgpNeighborCfg>,
    pub prefix_lists_changed: bool,
    pub route_maps_changed: bool,
    pub summary: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ListDiff<T> {
    pub added: Vec<T>,
    pub removed: Vec<T>,
}

impl<T> Default for ListDiff<T> {
    fn default() -> Self {
        Self {
            added: Vec::new(),
            removed: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FirewallRuleChange {
    pub name: String,
    pub before: FirewallRuleCfg,
    pub after: FirewallRuleCfg,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct FirewallDiff {
    pub added: Vec<FirewallRuleCfg>,
    pub removed: Vec<FirewallRuleCfg>,
    pub modified: Vec<FirewallRuleChange>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PolicyChange {
    pub before: DefaultPolicy,
    pub after: DefaultPolicy,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ConfigDiff {
    pub has_changes: bool,
    pub interfaces: InterfacesDiff,
    pub routing: RoutingDiff,
    pub xdp_blocklist: ListDiff<String>,
    pub firewall_rules: FirewallDiff,
    pub snat_rules: ListDiff<NatRuleCfg>,
    pub default_input_policy: Option<PolicyChange>,
    pub default_forward_policy: Option<PolicyChange>,
    pub summary: String,
}

/// RAII cleanup guard for temporary `.pkl` files written inside `allowed_dir`.
struct TempPklGuard {
    path: PathBuf,
}

impl TempPklGuard {
    fn create_in(dir: &Path, pkl_source: &str) -> Result<Self> {
        let pid = std::process::id();
        for _ in 0..16 {
            let seq = TEMP_PKL_SEQ.fetch_add(1, Ordering::Relaxed);
            let candidate = dir.join(format!(".gardenwall_tmp_{pid}_{seq}.pkl"));
            match OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&candidate)
            {
                Ok(mut file) => {
                    if let Err(e) = file.write_all(pkl_source.as_bytes()).and_then(|_| file.flush())
                    {
                        let _ = std::fs::remove_file(&candidate);
                        return Err(e).with_context(|| {
                            format!("failed writing temp Pkl file {}", candidate.display())
                        });
                    }
                    return Ok(Self { path: candidate });
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => {
                    return Err(e).with_context(|| {
                        format!(
                            "failed creating temp Pkl file in {}",
                            dir.display()
                        )
                    });
                }
            }
        }
        bail!("exhausted attempts creating unique temp Pkl file in {}", dir.display())
    }
}

impl Drop for TempPklGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

fn check_name(what: &str, s: &str) -> Result<()> {
    if s.is_empty()
        || s.len() > 32
        || !s
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        bail!("{what} {s:?} must match [A-Za-z0-9_-]{{1,32}}");
    }
    Ok(())
}

fn check_safe_iface_ident(what: &str, s: &str) -> Result<()> {
    if s.is_empty()
        || s.len() > 32
        || !s
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | ':' | '-'))
    {
        bail!("{what} {s:?} must match [A-Za-z0-9_.:-]{{1,32}}");
    }
    Ok(())
}

fn resolve_contained_path(path: &Path, allowed_dir: &Path) -> Result<PathBuf> {
    let canonical_dir = std::fs::canonicalize(allowed_dir).with_context(|| {
        format!(
            "failed to canonicalize allowed config directory {}",
            allowed_dir.display()
        )
    })?;

    let candidate = if path.is_absolute() {
        path.to_path_buf()
    } else {
        let joined = canonical_dir.join(path);
        if joined.exists() {
            joined
        } else {
            path.to_path_buf()
        }
    };

    let canonical_path = std::fs::canonicalize(&candidate)
        .with_context(|| format!("failed to canonicalize config path {}", path.display()))?;

    if !canonical_path.starts_with(&canonical_dir) {
        bail!(
            "config path {} resolves outside allowed directory {}",
            canonical_path.display(),
            canonical_dir.display()
        );
    }
    if !canonical_path.is_file() {
        bail!("config path {} is not a regular file", canonical_path.display());
    }
    Ok(canonical_path)
}

impl RouterConfig {
    /// Synchronously canonicalize `path` inside `allowed_dir`, evaluate with `pklr`, and validate.
    pub fn load_from_pkl_sync(
        path: impl AsRef<Path>,
        allowed_dir: impl AsRef<Path>,
    ) -> Result<(Self, String)> {
        let canonical_path = resolve_contained_path(path.as_ref(), allowed_dir.as_ref())?;
        let source = std::fs::read_to_string(&canonical_path)
            .with_context(|| format!("failed to read Pkl file {}", canonical_path.display()))?;
        let json = pklr::eval_to_json(&canonical_path)
            .map_err(|e| anyhow::anyhow!("{e}"))
            .with_context(|| format!("pklr failed to evaluate {}", canonical_path.display()))?;
        let cfg: RouterConfig = serde_json::from_value(json)
            .context("evaluated Pkl output failed RouterConfig deserialization")?;
        cfg.validate()?;
        Ok((cfg, source))
    }

    /// Load and validate a `RouterConfig` from a `.pkl` file inside `allowed_dir`.
    pub async fn load_from_pkl(
        path: impl AsRef<Path>,
        allowed_dir: impl AsRef<Path>,
    ) -> Result<Self> {
        let (cfg, _) = Self::load_from_pkl_with_source(path, allowed_dir).await?;
        Ok(cfg)
    }

    /// Load and validate a `RouterConfig` along with its raw Pkl source text.
    pub async fn load_from_pkl_with_source(
        path: impl AsRef<Path>,
        allowed_dir: impl AsRef<Path>,
    ) -> Result<(Self, String)> {
        let path = path.as_ref().to_path_buf();
        let allowed_dir = allowed_dir.as_ref().to_path_buf();
        tokio::task::spawn_blocking(move || Self::load_from_pkl_sync(path, allowed_dir))
            .await
            .context("pkl evaluation task panicked")?
    }

    /// Evaluate raw Pkl source text by writing a temporary `.pkl` inside `allowed_dir`
    /// (with RAII cleanup) so relative `amends "schema.pkl"` resolves safely.
    pub async fn load_from_pkl_text(
        pkl_source: &str,
        allowed_dir: impl AsRef<Path>,
    ) -> Result<Self> {
        let source = pkl_source.to_string();
        let allowed_dir = allowed_dir.as_ref().to_path_buf();
        tokio::task::spawn_blocking(move || {
            let canonical_dir = std::fs::canonicalize(&allowed_dir).with_context(|| {
                format!(
                    "failed to canonicalize allowed config directory {}",
                    allowed_dir.display()
                )
            })?;
            let guard = TempPklGuard::create_in(&canonical_dir, &source)?;
            let json = pklr::eval_to_json(&guard.path)
                .map_err(|e| anyhow::anyhow!("{e}"))
                .context("pklr failed to evaluate Pkl source")?;
            let cfg: RouterConfig = serde_json::from_value(json)
                .context("evaluated Pkl output failed RouterConfig deserialization")?;
            cfg.validate()?;
            Ok(cfg)
        })
        .await
        .context("pkl text evaluation task panicked")?
    }

    /// Defense-in-depth validation of every field before anything reaches the dataplane.
    pub fn validate(&self) -> Result<()> {
        if self.interfaces.is_empty() {
            bail!("interfaces must not be empty");
        }

        for (name, iface) in &self.interfaces {
            check_safe_iface_ident("interface name", name)?;
            check_safe_iface_ident("interface device", &iface.device)?;
            if let Some(vrf) = &iface.vrf {
                check_safe_iface_ident("interface vrf", vrf)?;
            }
            for addr in &iface.addresses {
                parse_cidr(addr)?;
            }
        }

        for cidr in &self.xdp_blocklist {
            parse_cidr(cidr)?;
        }

        self.routing
            .router_id
            .parse::<Ipv4Addr>()
            .context("bad routing.routerId")?;

        let mut prefix_list_names = BTreeSet::new();
        for pl in &self.routing.prefix_lists {
            check_name("prefix list name", &pl.name)?;
            if !prefix_list_names.insert(pl.name.as_str()) {
                bail!("duplicate prefix list {:?}", pl.name);
            }
            for entry in &pl.entries {
                let (_, plen) = parse_cidr(&entry.prefix)?;
                if let Some(ge) = entry.ge {
                    if u32::from(ge) > 32 || u32::from(ge) < plen {
                        bail!(
                            "prefix list {} seq {}: ge ({ge}) must be between prefix len ({plen}) and 32",
                            pl.name,
                            entry.seq
                        );
                    }
                }
                if let Some(le) = entry.le {
                    if u32::from(le) > 32 || u32::from(le) < plen {
                        bail!(
                            "prefix list {} seq {}: le ({le}) must be between prefix len ({plen}) and 32",
                            pl.name,
                            entry.seq
                        );
                    }
                }
                if let (Some(ge), Some(le)) = (entry.ge, entry.le) {
                    if ge > le {
                        bail!(
                            "prefix list {} seq {}: ge ({ge}) cannot exceed le ({le})",
                            pl.name,
                            entry.seq
                        );
                    }
                }
            }
        }

        let mut route_map_names = BTreeSet::new();
        for rm in &self.routing.route_maps {
            check_name("route map name", &rm.name)?;
            if !route_map_names.insert(rm.name.as_str()) {
                bail!("duplicate route map {:?}", rm.name);
            }
            for rule in &rm.rules {
                if let Some(pl_ref) = &rule.match_prefix_list {
                    if !prefix_list_names.contains(pl_ref.as_str()) {
                        bail!(
                            "route map {} seq {} references unknown prefix list {:?}",
                            rm.name,
                            rule.seq,
                            pl_ref
                        );
                    }
                }
            }
        }

        for n in &self.routing.neighbors {
            n.peer_ip.parse::<Ipv4Addr>().context("bad neighbor peerIp")?;
            check_name("neighbor description", &n.description)?;
            if let Some(imp) = &n.import_policy {
                if !route_map_names.contains(imp.as_str()) {
                    bail!(
                        "neighbor {} references unknown importPolicy route map {:?}",
                        n.peer_ip,
                        imp
                    );
                }
            }
            if let Some(exp) = &n.export_policy {
                if !route_map_names.contains(exp.as_str()) {
                    bail!(
                        "neighbor {} references unknown exportPolicy route map {:?}",
                        n.peer_ip,
                        exp
                    );
                }
            }
        }

        for r in &self.firewall_rules {
            check_name("firewall rule name", &r.name)?;
            parse_cidr(&r.src_cidr)?;
            if let Some(port) = r.dst_port {
                if port == 0 {
                    bail!("firewall rule {}: dstPort must be > 0", r.name);
                }
                if !matches!(r.protocol, Proto::Tcp | Proto::Udp) {
                    bail!("firewall rule {}: dstPort requires tcp or udp", r.name);
                }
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

    /// Serialize this configuration into deterministic Pkl source amending `"schema.pkl"`.
    pub fn to_pkl(&self) -> String {
        fn pkl_str(s: &str) -> String {
            let mut out = String::with_capacity(s.len() + 2);
            out.push('"');
            for c in s.chars() {
                match c {
                    '\\' => out.push_str("\\\\"),
                    '"' => out.push_str("\\\""),
                    '\n' => out.push_str("\\n"),
                    '\r' => out.push_str("\\r"),
                    '\t' => out.push_str("\\t"),
                    _ => out.push(c),
                }
            }
            out.push('"');
            out
        }

        let mut out = String::from("amends \"schema.pkl\"\n\n");

        out.push_str("interfaces {\n");
        for (name, iface) in &self.interfaces {
            let zone = match iface.zone {
                Zone::Wan => "wan",
                Zone::Lan => "lan",
                Zone::Mgmt => "mgmt",
            };
            let _ = writeln!(out, "  [{}] {{", pkl_str(name));
            let _ = writeln!(out, "    device = {}", pkl_str(&iface.device));
            if let Some(vrf) = &iface.vrf {
                let _ = writeln!(out, "    vrf = {}", pkl_str(vrf));
            }
            let addrs: Vec<String> = iface.addresses.iter().map(|a| pkl_str(a)).collect();
            let _ = writeln!(out, "    addresses = new {{ {} }}", addrs.join("; "));
            let _ = writeln!(out, "    zone = {}", pkl_str(zone));
            if iface.fast_path {
                out.push_str("    fastPath = true\n");
            }
            out.push_str("  }\n");
        }
        out.push_str("}\n\n");

        out.push_str("routing {\n");
        let _ = writeln!(out, "  asn = {}", self.routing.asn);
        let _ = writeln!(out, "  routerId = {}", pkl_str(&self.routing.router_id));
        if !self.routing.neighbors.is_empty() {
            out.push_str("  neighbors = new {\n");
            for n in &self.routing.neighbors {
                let mut fields = vec![
                    format!("peerIp = {}", pkl_str(&n.peer_ip)),
                    format!("remoteAsn = {}", n.remote_asn),
                    format!("description = {}", pkl_str(&n.description)),
                ];
                if let Some(imp) = &n.import_policy {
                    fields.push(format!("importPolicy = {}", pkl_str(imp)));
                }
                if let Some(exp) = &n.export_policy {
                    fields.push(format!("exportPolicy = {}", pkl_str(exp)));
                }
                let _ = writeln!(out, "    new {{ {} }}", fields.join("; "));
            }
            out.push_str("  }\n");
        }
        if !self.routing.prefix_lists.is_empty() {
            out.push_str("  prefixLists = new {\n");
            for pl in &self.routing.prefix_lists {
                out.push_str("    new {\n");
                let _ = writeln!(out, "      name = {}", pkl_str(&pl.name));
                out.push_str("      entries = new {\n");
                for e in &pl.entries {
                    let act = match e.action {
                        BgpPolicyAction::Permit => "permit",
                        BgpPolicyAction::Deny => "deny",
                    };
                    let mut fields = vec![
                        format!("seq = {}", e.seq),
                        format!("action = {}", pkl_str(act)),
                        format!("prefix = {}", pkl_str(&e.prefix)),
                    ];
                    if let Some(ge) = e.ge {
                        fields.push(format!("ge = {ge}"));
                    }
                    if let Some(le) = e.le {
                        fields.push(format!("le = {le}"));
                    }
                    let _ = writeln!(out, "        new {{ {} }}", fields.join("; "));
                }
                out.push_str("      }\n");
                out.push_str("    }\n");
            }
            out.push_str("  }\n");
        }
        if !self.routing.route_maps.is_empty() {
            out.push_str("  routeMaps = new {\n");
            for rm in &self.routing.route_maps {
                out.push_str("    new {\n");
                let _ = writeln!(out, "      name = {}", pkl_str(&rm.name));
                out.push_str("      rules = new {\n");
                for r in &rm.rules {
                    let act = match r.action {
                        BgpPolicyAction::Permit => "permit",
                        BgpPolicyAction::Deny => "deny",
                    };
                    let mut fields = vec![
                        format!("seq = {}", r.seq),
                        format!("action = {}", pkl_str(act)),
                    ];
                    if let Some(pl) = &r.match_prefix_list {
                        fields.push(format!("matchPrefixList = {}", pkl_str(pl)));
                    }
                    if let Some(lp) = r.set_local_pref {
                        fields.push(format!("setLocalPref = {lp}"));
                    }
                    let _ = writeln!(out, "        new {{ {} }}", fields.join("; "));
                }
                out.push_str("      }\n");
                out.push_str("    }\n");
            }
            out.push_str("  }\n");
        }
        out.push_str("}\n");

        if !self.xdp_blocklist.is_empty() {
            out.push_str("\nxdpBlocklist = new {\n");
            for cidr in &self.xdp_blocklist {
                let _ = writeln!(out, "  {}", pkl_str(cidr));
            }
            out.push_str("}\n");
        }

        if !self.firewall_rules.is_empty() {
            out.push_str("\nfirewallRules = new {\n");
            for r in &self.firewall_rules {
                let chain = match r.chain {
                    Chain::Input => "input",
                    Chain::Forward => "forward",
                };
                let action = match r.action {
                    Action::Accept => "accept",
                    Action::Drop => "drop",
                };
                let proto = match r.protocol {
                    Proto::Tcp => "tcp",
                    Proto::Udp => "udp",
                    Proto::Icmp => "icmp",
                    Proto::Any => "any",
                };
                let mut fields = vec![
                    format!("name = {}", pkl_str(&r.name)),
                    format!("chain = {}", pkl_str(chain)),
                    format!("action = {}", pkl_str(action)),
                    format!("srcCidr = {}", pkl_str(&r.src_cidr)),
                ];
                if let Some(port) = r.dst_port {
                    fields.push(format!("dstPort = {port}"));
                }
                fields.push(format!("protocol = {}", pkl_str(proto)));
                let _ = writeln!(out, "  new {{ {} }}", fields.join("; "));
            }
            out.push_str("}\n");
        }

        if !self.snat_rules.is_empty() {
            out.push_str("\nsnatRules = new {\n");
            for s in &self.snat_rules {
                let _ = writeln!(
                    out,
                    "  new {{ outboundInterface = {}; srcCidr = {} }}",
                    pkl_str(&s.outbound_interface),
                    pkl_str(&s.src_cidr)
                );
            }
            out.push_str("}\n");
        }

        if self.default_input_policy != DefaultPolicy::Accept {
            out.push_str("\ndefaultInputPolicy = \"drop\"\n");
        }
        if self.default_forward_policy != DefaultPolicy::Accept {
            out.push_str("\ndefaultForwardPolicy = \"drop\"\n");
        }

        out
    }
}

/// Compute a structured diff between `running` and `candidate` router configurations.
pub fn compute_diff(running: &RouterConfig, candidate: &RouterConfig) -> ConfigDiff {
    // Interfaces diff
    let mut interfaces = InterfacesDiff::default();
    for (name, after) in &candidate.interfaces {
        match running.interfaces.get(name) {
            None => interfaces.added.push(name.clone()),
            Some(before) if before != after => {
                interfaces.modified.push(InterfaceChange {
                    name: name.clone(),
                    before: before.clone(),
                    after: after.clone(),
                });
            }
            _ => {}
        }
    }
    for name in running.interfaces.keys() {
        if !candidate.interfaces.contains_key(name) {
            interfaces.removed.push(name.clone());
        }
    }

    // Routing diff
    let asn_changed = if running.routing.asn != candidate.routing.asn {
        Some((running.routing.asn, candidate.routing.asn))
    } else {
        None
    };
    let router_id_changed = if running.routing.router_id != candidate.routing.router_id {
        Some((
            running.routing.router_id.clone(),
            candidate.routing.router_id.clone(),
        ))
    } else {
        None
    };
    let neighbors_added: Vec<BgpNeighborCfg> = candidate
        .routing
        .neighbors
        .iter()
        .filter(|n| !running.routing.neighbors.contains(n))
        .cloned()
        .collect();
    let neighbors_removed: Vec<BgpNeighborCfg> = running
        .routing
        .neighbors
        .iter()
        .filter(|n| !candidate.routing.neighbors.contains(n))
        .cloned()
        .collect();
    let prefix_lists_changed = running.routing.prefix_lists != candidate.routing.prefix_lists;
    let route_maps_changed = running.routing.route_maps != candidate.routing.route_maps;
    let routing_changed = running.routing != candidate.routing;

    let mut routing_parts = Vec::new();
    if let Some((a, b)) = asn_changed {
        routing_parts.push(format!("asn {a}->{b}"));
    }
    if let Some((ref a, ref b)) = router_id_changed {
        routing_parts.push(format!("router-id {a}->{b}"));
    }
    if !neighbors_added.is_empty() || !neighbors_removed.is_empty() {
        routing_parts.push(format!(
            "neighbors +{}/-{}",
            neighbors_added.len(),
            neighbors_removed.len()
        ));
    }
    if prefix_lists_changed {
        routing_parts.push("prefix-lists updated".to_string());
    }
    if route_maps_changed {
        routing_parts.push("route-maps updated".to_string());
    }
    let routing_summary = if routing_parts.is_empty() {
        "unchanged".to_string()
    } else {
        routing_parts.join(", ")
    };

    let routing = RoutingDiff {
        changed: routing_changed,
        asn_changed,
        router_id_changed,
        neighbors_added,
        neighbors_removed,
        prefix_lists_changed,
        route_maps_changed,
        summary: routing_summary,
    };

    // Blocklist diff (preserve deterministic order)
    let xdp_blocklist = ListDiff {
        added: candidate
            .xdp_blocklist
            .iter()
            .filter(|c| !running.xdp_blocklist.contains(c))
            .cloned()
            .collect(),
        removed: running
            .xdp_blocklist
            .iter()
            .filter(|c| !candidate.xdp_blocklist.contains(c))
            .cloned()
            .collect(),
    };

    // Firewall rules diff (match by rule name when unique, else exact equality)
    let mut firewall_rules = FirewallDiff::default();
    let mut matched_running = vec![false; running.firewall_rules.len()];
    for cand_rule in &candidate.firewall_rules {
        if let Some((idx, run_rule)) = running
            .firewall_rules
            .iter()
            .enumerate()
            .find(|(i, r)| !matched_running[*i] && r.name == cand_rule.name)
        {
            matched_running[idx] = true;
            if run_rule != cand_rule {
                firewall_rules.modified.push(FirewallRuleChange {
                    name: cand_rule.name.clone(),
                    before: run_rule.clone(),
                    after: cand_rule.clone(),
                });
            }
        } else {
            firewall_rules.added.push(cand_rule.clone());
        }
    }
    for (idx, run_rule) in running.firewall_rules.iter().enumerate() {
        if !matched_running[idx] {
            firewall_rules.removed.push(run_rule.clone());
        }
    }

    // SNAT rules diff
    let snat_rules = ListDiff {
        added: candidate
            .snat_rules
            .iter()
            .filter(|s| !running.snat_rules.contains(s))
            .cloned()
            .collect(),
        removed: running
            .snat_rules
            .iter()
            .filter(|s| !candidate.snat_rules.contains(s))
            .cloned()
            .collect(),
    };

    // Default policies
    let default_input_policy = if running.default_input_policy != candidate.default_input_policy {
        Some(PolicyChange {
            before: running.default_input_policy,
            after: candidate.default_input_policy,
        })
    } else {
        None
    };
    let default_forward_policy =
        if running.default_forward_policy != candidate.default_forward_policy {
            Some(PolicyChange {
                before: running.default_forward_policy,
                after: candidate.default_forward_policy,
            })
        } else {
            None
        };

    let has_changes = !interfaces.added.is_empty()
        || !interfaces.removed.is_empty()
        || !interfaces.modified.is_empty()
        || routing.changed
        || !xdp_blocklist.added.is_empty()
        || !xdp_blocklist.removed.is_empty()
        || !firewall_rules.added.is_empty()
        || !firewall_rules.removed.is_empty()
        || !firewall_rules.modified.is_empty()
        || !snat_rules.added.is_empty()
        || !snat_rules.removed.is_empty()
        || default_input_policy.is_some()
        || default_forward_policy.is_some();

    let mut summary_parts = Vec::new();
    if !interfaces.added.is_empty()
        || !interfaces.removed.is_empty()
        || !interfaces.modified.is_empty()
    {
        summary_parts.push(format!(
            "interfaces +{}/-{}/~{}",
            interfaces.added.len(),
            interfaces.removed.len(),
            interfaces.modified.len()
        ));
    }
    if routing.changed {
        summary_parts.push(format!("routing ({})", routing.summary));
    }
    if !xdp_blocklist.added.is_empty() || !xdp_blocklist.removed.is_empty() {
        summary_parts.push(format!(
            "blocklist +{}/-{}",
            xdp_blocklist.added.len(),
            xdp_blocklist.removed.len()
        ));
    }
    if !firewall_rules.added.is_empty()
        || !firewall_rules.removed.is_empty()
        || !firewall_rules.modified.is_empty()
    {
        summary_parts.push(format!(
            "firewall +{}/-{}/~{}",
            firewall_rules.added.len(),
            firewall_rules.removed.len(),
            firewall_rules.modified.len()
        ));
    }
    if !snat_rules.added.is_empty() || !snat_rules.removed.is_empty() {
        summary_parts.push(format!(
            "snat +{}/-{}",
            snat_rules.added.len(),
            snat_rules.removed.len()
        ));
    }
    if default_input_policy.is_some() {
        summary_parts.push("default_input_policy changed".to_string());
    }
    if default_forward_policy.is_some() {
        summary_parts.push("default_forward_policy changed".to_string());
    }

    let summary = if summary_parts.is_empty() {
        "no changes".to_string()
    } else {
        summary_parts.join("; ")
    };

    ConfigDiff {
        has_changes,
        interfaces,
        routing,
        xdp_blocklist,
        firewall_rules,
        snat_rules,
        default_input_policy,
        default_forward_policy,
        summary,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{
        Action, BgpPolicyAction, BgpPrefixEntryCfg, BgpPrefixListCfg, BgpRouteMapCfg,
        BgpRouteMapRuleCfg, Chain, Zone,
    };

    fn config_dir() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .join("config")
    }

    #[tokio::test]
    async fn load_router_pkl_and_source() {
        let dir = config_dir();
        let (cfg, src) = RouterConfig::load_from_pkl_with_source(dir.join("router.pkl"), &dir)
            .await
            .expect("should load router.pkl");
        assert!(cfg.interfaces.contains_key("wan0"));
        assert!(cfg.interfaces.contains_key("lan0"));
        assert_eq!(cfg.routing.asn, 65001);
        assert!(src.contains("amends \"schema.pkl\""));
    }

    #[tokio::test]
    async fn load_from_pkl_text_amends_schema_and_cleans_up() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().to_path_buf();
        std::fs::copy(config_dir().join("schema.pkl"), dir.join("schema.pkl")).unwrap();
        let source = r#"
amends "schema.pkl"

interfaces {
  ["wan0"] {
    device = "eth0"
    addresses = new { "203.0.113.2/30" }
    zone = "wan"
    fastPath = true
  }
}

routing {
  asn = 65100
  routerId = "203.0.113.2"
}
"#;
        let cfg = RouterConfig::load_from_pkl_text(source, &dir)
            .await
            .expect("valid inline pkl should evaluate");
        assert_eq!(cfg.routing.asn, 65100);
        assert!(cfg.interfaces["wan0"].fast_path);

        // Ensure no temp `.gardenwall_tmp_*` files remain.
        let leftover = std::fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .any(|e| e.file_name().to_string_lossy().starts_with(".gardenwall_tmp_"));
        assert!(!leftover, "temporary pkl file was not cleaned up");
    }

    #[tokio::test]
    async fn rejects_path_traversal_outside_allowed_dir() {
        let tmp = tempfile::tempdir().unwrap();
        let allowed = tmp.path().join("allowed");
        let outside = tmp.path().join("outside");
        std::fs::create_dir_all(&allowed).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        let secret = outside.join("secret.pkl");
        std::fs::write(&secret, "x = 1").unwrap();

        let err = RouterConfig::load_from_pkl("../outside/secret.pkl", &allowed)
            .await
            .expect_err("path traversal should fail");
        assert!(
            err.to_string().contains("outside allowed directory"),
            "unexpected error: {err:#}"
        );
    }

    #[test]
    fn validate_rejects_bad_configs() {
        let mut base = RouterConfig::load_from_pkl_sync(
            config_dir().join("router.pkl"),
            config_dir(),
        )
        .unwrap()
        .0;

        // 1. Empty interfaces
        let mut empty_if = base.clone();
        empty_if.interfaces.clear();
        assert!(empty_if.validate().is_err());

        // 2. Bad device name
        let mut bad_dev = base.clone();
        bad_dev.interfaces.get_mut("wan0").unwrap().device = "eth0;rm -rf /".into();
        assert!(bad_dev.validate().is_err());

        // 3. Unknown SNAT outbound interface
        let mut bad_snat = base.clone();
        bad_snat.snat_rules[0].outbound_interface = "nonexistent".into();
        assert!(bad_snat.validate().is_err());

        // 4. Firewall dst_port on icmp or port 0
        let mut bad_fw_proto = base.clone();
        bad_fw_proto.firewall_rules.push(FirewallRuleCfg {
            name: "bad-icmp-port".into(),
            chain: Chain::Input,
            action: Action::Drop,
            src_cidr: "10.0.0.0/8".into(),
            dst_port: Some(80),
            protocol: Proto::Icmp,
        });
        assert!(bad_fw_proto.validate().is_err());

        let mut bad_fw_port0 = base.clone();
        bad_fw_port0.firewall_rules[0].dst_port = Some(0);
        assert!(bad_fw_port0.validate().is_err());

        // 5. Unknown route-map reference on neighbor
        let mut bad_rm_ref = base.clone();
        bad_rm_ref.routing.neighbors[0].import_policy = Some("MISSING_RM".into());
        assert!(bad_rm_ref.validate().is_err());

        // 6. Unknown prefix-list reference in route-map
        let mut bad_pl_ref = base.clone();
        bad_pl_ref.routing.route_maps.push(BgpRouteMapCfg {
            name: "RM_IN".into(),
            rules: vec![BgpRouteMapRuleCfg {
                seq: 10,
                action: BgpPolicyAction::Permit,
                match_prefix_list: Some("MISSING_PL".into()),
                set_local_pref: Some(200),
            }],
        });
        assert!(bad_pl_ref.validate().is_err());

        // 7. Valid prefix-list + route-map + neighbor policy ref succeeds
        base.routing.prefix_lists.push(BgpPrefixListCfg {
            name: "PL_IN".into(),
            entries: vec![BgpPrefixEntryCfg {
                seq: 10,
                action: BgpPolicyAction::Permit,
                prefix: "0.0.0.0/0".into(),
                le: Some(24),
                ge: Some(8),
            }],
        });
        base.routing.route_maps.push(BgpRouteMapCfg {
            name: "RM_IN".into(),
            rules: vec![BgpRouteMapRuleCfg {
                seq: 10,
                action: BgpPolicyAction::Permit,
                match_prefix_list: Some("PL_IN".into()),
                set_local_pref: Some(200),
            }],
        });
        base.routing.neighbors[0].import_policy = Some("RM_IN".into());
        base.validate().expect("valid policy references should pass");
    }

    #[test]
    fn compute_diff_detects_all_sections() {
        let running = RouterConfig::load_from_pkl_sync(
            config_dir().join("router.pkl"),
            config_dir(),
        )
        .unwrap()
        .0;

        let same_diff = compute_diff(&running, &running);
        assert!(!same_diff.has_changes);
        assert_eq!(same_diff.summary, "no changes");

        let mut candidate = running.clone();
        candidate.interfaces.get_mut("lan0").unwrap().fast_path = true;
        candidate.interfaces.insert(
            "mgmt0".into(),
            InterfaceCfg {
                device: "eth2".into(),
                vrf: Some("vrf-mgmt".into()),
                addresses: vec!["192.168.10.1/24".into()],
                zone: Zone::Mgmt,
                fast_path: false,
            },
        );
        candidate.xdp_blocklist.push("203.0.113.128/25".into());
        candidate.default_input_policy = DefaultPolicy::Drop;
        candidate.routing.asn = 65002;
        candidate.firewall_rules[0].dst_port = Some(2222);

        let diff = compute_diff(&running, &candidate);
        assert!(diff.has_changes);
        assert_eq!(diff.interfaces.added, vec!["mgmt0"]);
        assert_eq!(diff.interfaces.modified.len(), 1);
        assert_eq!(diff.xdp_blocklist.added, vec!["203.0.113.128/25"]);
        assert!(diff.routing.changed);
        assert_eq!(diff.routing.asn_changed, Some((65001, 65002)));
        assert_eq!(diff.firewall_rules.modified.len(), 1);
        assert!(diff.default_input_policy.is_some());
        assert!(diff.default_forward_policy.is_none());
    }

    #[tokio::test]
    async fn to_pkl_round_trips_through_pklr() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().to_path_buf();
        std::fs::copy(config_dir().join("schema.pkl"), dir.join("schema.pkl")).unwrap();

        let mut cfg = RouterConfig::load_from_pkl_sync(
            config_dir().join("router.pkl"),
            config_dir(),
        )
        .unwrap()
        .0;

        cfg.interfaces.insert(
            "mgmt0".into(),
            InterfaceCfg {
                device: "eth2".into(),
                vrf: Some("vrf-mgmt".into()),
                addresses: vec!["192.168.50.1/24".into()],
                zone: Zone::Mgmt,
                fast_path: true,
            },
        );
        cfg.routing.prefix_lists.push(BgpPrefixListCfg {
            name: "PL_OUT".into(),
            entries: vec![BgpPrefixEntryCfg {
                seq: 10,
                action: BgpPolicyAction::Permit,
                prefix: "10.10.0.0/24".into(),
                le: Some(24),
                ge: Some(24),
            }],
        });
        cfg.routing.route_maps.push(BgpRouteMapCfg {
            name: "RM_OUT".into(),
            rules: vec![BgpRouteMapRuleCfg {
                seq: 10,
                action: BgpPolicyAction::Permit,
                match_prefix_list: Some("PL_OUT".into()),
                set_local_pref: Some(150),
            }],
        });
        cfg.routing.neighbors[0].export_policy = Some("RM_OUT".into());
        cfg.default_input_policy = DefaultPolicy::Drop;
        cfg.default_forward_policy = DefaultPolicy::Drop;

        let pkl = cfg.to_pkl();
        let parsed = RouterConfig::load_from_pkl_text(&pkl, &dir)
            .await
            .expect("to_pkl output should evaluate cleanly through pklr");
        assert_eq!(parsed, cfg);
    }
}
