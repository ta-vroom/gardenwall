mod changes;
mod defaults;
use crate::types::{
    parse_cidr, BgpNeighborCfg, DefaultPolicy, FirewallRuleCfg, InterfaceCfg, NatRuleCfg, Proto,
    RouterConfig,
};
use anyhow::{bail, Context, Result};
pub use changes::ConfigChange;
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    net::Ipv4Addr,
};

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
    pub bgp_enabled_changed: Option<(bool, bool)>,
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

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct SystemDiff {
    pub changed: bool,
    pub ssh_changed: bool,
    pub users_added: Vec<String>,
    pub users_removed: Vec<String>,
    pub users_modified: Vec<String>,
    pub summary: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ConfigDiff {
    #[serde(default)]
    pub changes: Vec<ConfigChange>,
    pub has_changes: bool,
    pub interfaces: InterfacesDiff,
    pub routing: RoutingDiff,
    pub xdp_blocklist: ListDiff<String>,
    pub firewall_rules: FirewallDiff,
    pub snat_rules: ListDiff<NatRuleCfg>,
    pub default_input_policy: Option<PolicyChange>,
    pub default_forward_policy: Option<PolicyChange>,
    pub system: SystemDiff,
    pub summary: String,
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

const ALLOWED_USER_SHELLS: &[&str] = &["/bin/bash", "/usr/bin/fish", "/bin/sh", "/sbin/nologin"];

fn check_unix_username(what: &str, s: &str) -> Result<()> {
    let mut chars = s.chars();
    let Some(first) = chars.next() else {
        bail!("{what} must not be empty");
    };
    if s.len() > 32
        || !(first.is_ascii_lowercase() || first == '_')
        || !chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-')
    {
        bail!("{what} {s:?} must match [a-z_][a-z0-9_-]{{0,31}}");
    }
    Ok(())
}

fn check_authorized_key(user: &str, key: &str) -> Result<()> {
    let trimmed = key.trim();
    if trimmed.is_empty() {
        bail!("user {user:?} has an empty authorizedKey entry");
    }
    if trimmed.len() > 8192 {
        bail!("user {user:?} authorizedKey exceeds 8192 bytes");
    }
    if key
        .chars()
        .any(|c| c == '\n' || c == '\r' || c == '\0' || c.is_ascii_control())
    {
        bail!("user {user:?} authorizedKey contains invalid control characters");
    }
    Ok(())
}

fn check_password_hash(user: &str, hash: &str) -> Result<()> {
    if !hash.starts_with('$') || hash.len() < 16 {
        bail!("user {user:?} passwordHash must be a valid crypt hash starting with '$'");
    }
    if hash
        .chars()
        .any(|c| c == ':' || c.is_ascii_whitespace() || c.is_ascii_control())
    {
        bail!("user {user:?} passwordHash contains invalid characters");
    }
    Ok(())
}

impl RouterConfig {
    pub fn load_cbor(path: impl AsRef<std::path::Path>) -> Result<Self> {
        let path = path.as_ref();
        let file = std::fs::read(path).with_context(|| format!("reading {}", path.display()))?;
        Self::from_cbor(&file).with_context(|| format!("parsing {}", path.display()))
    }

    pub fn to_cbor(&self) -> Result<Vec<u8>> {
        let mut bytes = Vec::new();
        ciborium::into_writer(self, &mut bytes)?;
        Ok(bytes)
    }

    pub fn from_cbor(mut bytes: &[u8]) -> Result<Self> {
        let config: Self = ciborium::from_reader(&mut bytes)?;
        anyhow::ensure!(bytes.is_empty(), "trailing bytes in configuration");
        config.validate()?;
        Ok(config)
    }

    /// Validate the configuration before anything reaches the dataplane.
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

        if let Some(network) = &self.network {
            network.validate(self)?;
        }
        for cidr in &self.xdp_blocklist {
            parse_cidr(cidr)?;
        }

        let router_id = self
            .routing
            .router_id
            .parse::<Ipv4Addr>()
            .context("bad routing.routerId")?;
        if self.routing.bgp_enabled
            && (self.routing.asn == 0
                || self.routing.asn == u32::MAX
                || router_id.is_unspecified()
                || router_id.is_multicast()
                || router_id.is_broadcast())
        {
            bail!("enabling BGP requires a valid ASN and unicast router ID");
        }

        let mut prefix_list_names = BTreeSet::new();
        for pl in &self.routing.prefix_lists {
            check_name("prefix list name", &pl.name)?;
            if !prefix_list_names.insert(pl.name.as_str()) {
                bail!("duplicate prefix list {:?}", pl.name);
            }
            let mut seen_seqs = BTreeSet::new();
            for entry in &pl.entries {
                if !seen_seqs.insert(entry.seq) {
                    bail!("prefix list {} has duplicate seq {}", pl.name, entry.seq);
                }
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
            let mut seen_seqs = BTreeSet::new();
            for rule in &rm.rules {
                if !seen_seqs.insert(rule.seq) {
                    bail!("route map {} has duplicate seq {}", rm.name, rule.seq);
                }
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
            n.peer_ip
                .parse::<Ipv4Addr>()
                .context("bad neighbor peerIp")?;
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
            match self.interfaces.get(&s.outbound_interface) {
                None => bail!("snat references unknown interface {}", s.outbound_interface),
                Some(iface) if iface.fast_path => bail!(
                    "snat outboundInterface {} cannot have fastPath enabled",
                    s.outbound_interface
                ),
                _ => {}
            }
        }

        if self.system.ssh.port == 0 {
            bail!("system.ssh.port must be > 0");
        }
        for addr in &self.system.ssh.listen_addresses {
            addr.parse::<Ipv4Addr>()
                .with_context(|| format!("bad system.ssh.listenAddresses entry {addr:?}"))?;
        }
        for user in &self.system.ssh.allow_users {
            check_unix_username("system.ssh.allowUsers entry", user)?;
        }

        let mut seen_users = BTreeSet::new();
        let mut seen_uids = BTreeSet::new();
        for user in &self.system.users {
            check_unix_username("system.users[].name", &user.name)?;
            if user.name == "root" {
                bail!("system.users cannot manage reserved user \"root\"");
            }
            if !seen_users.insert(user.name.as_str()) {
                bail!("duplicate user {:?} in system.users", user.name);
            }
            if let Some(uid) = user.uid {
                if !(1000..=60000).contains(&uid) {
                    bail!(
                        "user {:?} uid {uid} must be in range 1000..=60000",
                        user.name
                    );
                }
                if !seen_uids.insert(uid) {
                    bail!("duplicate uid {uid} in system.users");
                }
            }
            if !ALLOWED_USER_SHELLS.contains(&user.shell.as_str()) {
                bail!(
                    "user {:?} shell {:?} must be one of {:?}",
                    user.name,
                    user.shell,
                    ALLOWED_USER_SHELLS
                );
            }
            for grp in &user.groups {
                check_unix_username("system.users[].groups entry", grp)?;
            }
            for key in &user.authorized_keys {
                check_authorized_key(&user.name, key)?;
            }
            if let Some(hash) = &user.password_hash {
                check_password_hash(&user.name, hash)?;
            }
        }

        Ok(())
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
    let bgp_enabled_changed = (running.routing.bgp_enabled != candidate.routing.bgp_enabled)
        .then_some((running.routing.bgp_enabled, candidate.routing.bgp_enabled));
    if let Some((_, on)) = bgp_enabled_changed {
        routing_parts.push(if on { "BGP enabled" } else { "BGP disabled" }.to_owned());
    }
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
        bgp_enabled_changed,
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

    // System (SSH + users) diff
    let ssh_changed = running.system.ssh != candidate.system.ssh;
    let running_users: BTreeMap<&str, &crate::types::UserCfg> = running
        .system
        .users
        .iter()
        .map(|u| (u.name.as_str(), u))
        .collect();
    let candidate_users: BTreeMap<&str, &crate::types::UserCfg> = candidate
        .system
        .users
        .iter()
        .map(|u| (u.name.as_str(), u))
        .collect();

    let mut users_added = Vec::new();
    let mut users_removed = Vec::new();
    let mut users_modified = Vec::new();

    for (name, after) in &candidate_users {
        match running_users.get(name) {
            None => users_added.push((*name).to_string()),
            Some(before) if *before != *after => users_modified.push((*name).to_string()),
            _ => {}
        }
    }
    for name in running_users.keys() {
        if !candidate_users.contains_key(name) {
            users_removed.push((*name).to_string());
        }
    }

    let network_changed = running.network != candidate.network;
    let system_changed = network_changed
        || ssh_changed
        || !users_added.is_empty()
        || !users_removed.is_empty()
        || !users_modified.is_empty();
    let mut sys_parts = Vec::new();
    if network_changed {
        sys_parts.push("network services and routes".to_string());
    }
    if ssh_changed {
        sys_parts.push("ssh".to_string());
    }
    if !users_added.is_empty() || !users_removed.is_empty() || !users_modified.is_empty() {
        sys_parts.push(format!(
            "users +{}/-{}/~{}",
            users_added.len(),
            users_removed.len(),
            users_modified.len()
        ));
    }
    let system_summary = if sys_parts.is_empty() {
        "unchanged".to_string()
    } else {
        sys_parts.join(", ")
    };
    let system = SystemDiff {
        changed: system_changed,
        ssh_changed,
        users_added,
        users_removed,
        users_modified,
        summary: system_summary,
    };

    let changes = ConfigChange::between(running, candidate);
    let has_changes = !changes.is_empty();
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
    if system.changed {
        summary_parts.push(format!("system ({})", system.summary));
    }

    if running.network != candidate.network {
        summary_parts.push("managed network changed".into());
    }
    if has_changes && summary_parts.is_empty() {
        summary_parts.push("configuration order changed".into());
    }
    let summary = if summary_parts.is_empty() {
        "no changes".to_string()
    } else {
        summary_parts.join("; ")
    };

    ConfigDiff {
        changes,
        has_changes,
        interfaces,
        routing,
        xdp_blocklist,
        firewall_rules,
        snat_rules,
        default_input_policy,
        default_forward_policy,
        system,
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

    #[test]
    fn validate_rejects_bad_configs() {
        let mut base = crate::types::RouterConfig::sample();

        // 1. Empty interfaces
        let mut empty_if = base.clone();
        empty_if.interfaces.clear();
        assert!(empty_if.validate().is_err());

        // 2. Bad device name
        let mut bad_dev = base.clone();
        bad_dev.interfaces.get_mut("wan0").unwrap().device = "eth0;rm -rf /".into();
        assert!(bad_dev.validate().is_err());

        // 3. Unknown SNAT outbound interface and fastPath + SNAT conflict
        let mut bad_snat = base.clone();
        bad_snat.snat_rules[0].outbound_interface = "nonexistent".into();
        assert!(bad_snat.validate().is_err());

        let mut bad_snat_fp = base.clone();
        bad_snat_fp.interfaces.get_mut("wan0").unwrap().fast_path = true;
        assert!(bad_snat_fp.validate().is_err());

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
        base.validate()
            .expect("valid policy references should pass");

        // 8. Duplicate seq in prefix list and route map
        let mut dup_pl_seq = base.clone();
        let entry_dup = dup_pl_seq.routing.prefix_lists[0].entries[0].clone();
        dup_pl_seq.routing.prefix_lists[0].entries.push(entry_dup);
        assert!(dup_pl_seq.validate().is_err());

        let mut dup_rm_seq = base.clone();
        let rule_dup = dup_rm_seq.routing.route_maps[0].rules[0].clone();
        dup_rm_seq.routing.route_maps[0].rules.push(rule_dup);
        assert!(dup_rm_seq.validate().is_err());
    }

    #[test]
    fn compute_diff_detects_all_sections() {
        let running = crate::types::RouterConfig::sample();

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
        candidate.firewall_rules[0].dst_port = Some(2223);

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

    #[test]
    fn validate_system_ssh_and_users() {
        use crate::types::UserCfg;

        let base = crate::types::RouterConfig::sample();

        let valid_user = UserCfg {
            name: "ops_admin".into(),
            uid: Some(1001),
            shell: "/usr/bin/fish".into(),
            groups: vec!["wheel".into()],
            authorized_keys: vec!["ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAItest ops@host".into()],
            password_hash: Some("$6$saltsalt$abcdefghijklmnop".into()),
        };

        let mut ok = base.clone();
        ok.system.ssh.port = 2200;
        ok.system.ssh.listen_addresses = vec!["10.10.0.1".into()];
        ok.system.ssh.allow_users = vec!["ops_admin".into()];
        ok.system.users.push(valid_user.clone());
        ok.validate().expect("valid system config should pass");

        // Reserved root user
        let mut root_user = base.clone();
        root_user.system.users.push(UserCfg {
            name: "root".into(),
            ..valid_user.clone()
        });
        assert!(root_user.validate().is_err());

        // Duplicate username
        let mut dup_name = base.clone();
        dup_name.system.users.push(valid_user.clone());
        dup_name.system.users.push(UserCfg {
            uid: Some(1002),
            ..valid_user.clone()
        });
        assert!(dup_name.validate().is_err());

        // Duplicate UID
        let mut dup_uid = base.clone();
        dup_uid.system.users.push(valid_user.clone());
        dup_uid.system.users.push(UserCfg {
            name: "second".into(),
            ..valid_user.clone()
        });
        assert!(dup_uid.validate().is_err());

        // UID < 1000
        let mut low_uid = base.clone();
        low_uid.system.users.push(UserCfg {
            uid: Some(500),
            ..valid_user.clone()
        });
        assert!(low_uid.validate().is_err());

        // Bad shell
        let mut bad_shell = base.clone();
        bad_shell.system.users.push(UserCfg {
            shell: "/bin/zsh".into(),
            ..valid_user.clone()
        });
        assert!(bad_shell.validate().is_err());

        // Multiline authorized key
        let mut bad_key = base.clone();
        bad_key.system.users.push(UserCfg {
            authorized_keys: vec!["ssh-ed25519 AAAA\ncommand=\"id\"".into()],
            ..valid_user.clone()
        });
        assert!(bad_key.validate().is_err());

        // Malformed password hash
        let mut bad_hash = base.clone();
        bad_hash.system.users.push(UserCfg {
            password_hash: Some("plaintext:pass".into()),
            ..valid_user.clone()
        });
        assert!(bad_hash.validate().is_err());

        // Invalid listenAddress
        let mut bad_listen = base.clone();
        bad_listen.system.ssh.listen_addresses = vec!["not-an-ip".into()];
        assert!(bad_listen.validate().is_err());
    }

    #[tokio::test]
    async fn system_config_round_trip_and_diff() {
        use crate::types::{PermitRootLogin, UserCfg};

        let base = crate::types::RouterConfig::sample();

        let mut cfg = base.clone();
        cfg.system.ssh.enabled = true;
        cfg.system.ssh.port = 22222;
        cfg.system.ssh.listen_addresses = vec!["10.10.0.1".into()];
        cfg.system.ssh.permit_root_login = PermitRootLogin::No;
        cfg.system.ssh.password_authentication = true;
        cfg.system.ssh.allow_users = vec!["admin".into(), "auditor".into()];
        cfg.system.users = vec![
            UserCfg {
                name: "admin".into(),
                uid: Some(1000),
                shell: "/usr/bin/fish".into(),
                groups: vec!["wheel".into()],
                authorized_keys: vec![
                    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIadmin admin@host".into()
                ],
                password_hash: Some("$6$saltsalt$abcdefghijklmnop".into()),
            },
            UserCfg {
                name: "auditor".into(),
                uid: None,
                shell: "/bin/bash".into(),
                groups: vec![],
                authorized_keys: vec![],
                password_hash: None,
            },
        ];

        cfg.validate().unwrap();
        let parsed: RouterConfig = RouterConfig::from_cbor(&cfg.to_cbor().unwrap()).unwrap();
        assert_eq!(parsed, cfg);

        let diff_add = compute_diff(&base, &cfg);
        assert!(diff_add.has_changes);
        assert!(diff_add.system.changed);
        assert!(diff_add.system.ssh_changed);
        assert_eq!(diff_add.system.users_added, vec!["admin", "auditor"]);
        assert!(diff_add.system.users_removed.is_empty());

        let mut cfg2 = cfg.clone();
        cfg2.system.users[0].groups.push("adm".into());
        cfg2.system.users.pop();
        let diff_mod = compute_diff(&cfg, &cfg2);
        assert!(diff_mod.system.changed);
        assert!(!diff_mod.system.ssh_changed);
        assert_eq!(diff_mod.system.users_modified, vec!["admin"]);
        assert_eq!(diff_mod.system.users_removed, vec!["auditor"]);
    }
}
