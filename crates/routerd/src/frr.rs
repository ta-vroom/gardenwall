use crate::types::{BgpPolicyAction, RouterConfig};
use anyhow::{bail, Context, Result};
use std::{fmt::Write as _, path::Path, process::Stdio};
use tokio::process::Command;

fn reload_binary() -> &'static str {
    let alma = "/usr/libexec/frr/frr-reload.py";
    if Path::new(alma).is_file() {
        alma
    } else {
        "/usr/lib/frr/frr-reload.py"
    }
}

fn policy_action_str(action: BgpPolicyAction) -> &'static str {
    match action {
        BgpPolicyAction::Permit => "permit",
        BgpPolicyAction::Deny => "deny",
    }
}

/// Render a deterministic FRR integrated configuration (`frr.conf`) from `RouterConfig`.
pub fn render_frr_config(cfg: &RouterConfig) -> String {
    let r = &cfg.routing;
    let mut out = String::new();

    let _ = writeln!(out, "frr defaults traditional");
    let _ = writeln!(out, "service integrated-vtysh-config");
    let _ = writeln!(out, "!");

    for pl in &r.prefix_lists {
        for entry in &pl.entries {
            let _ = write!(
                out,
                "ip prefix-list {} seq {} {} {}",
                pl.name,
                entry.seq,
                policy_action_str(entry.action),
                entry.prefix
            );
            if let Some(ge) = entry.ge {
                let _ = write!(out, " ge {ge}");
            }
            if let Some(le) = entry.le {
                let _ = write!(out, " le {le}");
            }
            out.push('\n');
        }
        if !pl.entries.is_empty() {
            let _ = writeln!(out, "!");
        }
    }

    for rm in &r.route_maps {
        for rule in &rm.rules {
            let _ = writeln!(
                out,
                "route-map {} {} {}",
                rm.name,
                policy_action_str(rule.action),
                rule.seq
            );
            if let Some(pl_name) = &rule.match_prefix_list {
                let _ = writeln!(out, " match ip address prefix-list {pl_name}");
            }
            if let Some(lp) = rule.set_local_pref {
                let _ = writeln!(out, " set local-preference {lp}");
            }
            let _ = writeln!(out, "!");
        }
    }

    let _ = writeln!(out, "router bgp {}", r.asn);
    let _ = writeln!(out, " bgp router-id {}", r.router_id);
    for n in &r.neighbors {
        let _ = writeln!(out, " neighbor {} remote-as {}", n.peer_ip, n.remote_asn);
        let _ = writeln!(out, " neighbor {} description {}", n.peer_ip, n.description);
    }

    let _ = writeln!(out, " !");
    let _ = writeln!(out, " address-family ipv4 unicast");
    for n in &r.neighbors {
        let _ = writeln!(out, "  neighbor {} activate", n.peer_ip);
        if let Some(import_rm) = &n.import_policy {
            let _ = writeln!(out, "  neighbor {} route-map {} in", n.peer_ip, import_rm);
        }
        if let Some(export_rm) = &n.export_policy {
            let _ = writeln!(out, "  neighbor {} route-map {} out", n.peer_ip, export_rm);
        }
        if n.import_policy.is_none() || n.export_policy.is_none() {
            let _ = writeln!(
                out,
                "  ! NOTE: FRR eBGP requires explicit in/out policy (ebgp-requires-policy); neighbor {} omits {} so eBGP will not exchange those routes until a route-map is configured.",
                n.peer_ip,
                match (&n.import_policy, &n.export_policy) {
                    (None, None) => "importPolicy and exportPolicy",
                    (None, Some(_)) => "importPolicy",
                    (Some(_), None) => "exportPolicy",
                    (Some(_), Some(_)) => unreachable!(),
                }
            );
        }
    }
    let _ = writeln!(out, " exit-address-family");
    let _ = writeln!(out, "exit");

    out
}

/// Write a staged FRR config, reload live FRR daemons, and atomically promote `frr.conf`.
pub async fn sync_frr(cfg: &RouterConfig, frr_dir: &Path) -> Result<()> {
    let rendered = render_frr_config(cfg);

    tokio::fs::create_dir_all(frr_dir)
        .await
        .with_context(|| format!("failed to create FRR directory {}", frr_dir.display()))?;

    let staged_path = frr_dir.join("frr.conf.new");
    let target_path = frr_dir.join("frr.conf");

    tokio::fs::write(&staged_path, rendered.as_bytes())
        .await
        .with_context(|| {
            format!(
                "failed to write staged FRR config {}",
                staged_path.display()
            )
        })?;

    let reload = reload_binary();
    let output = Command::new(reload)
        .arg("--reload")
        .arg(&staged_path)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .await
        .with_context(|| format!("failed to spawn {reload}"))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let stdout = String::from_utf8_lossy(&output.stdout);
        bail!(
            "{reload} --reload {} failed (status={}): stderr={} stdout={}",
            staged_path.display(),
            output.status,
            stderr.trim(),
            stdout.trim()
        );
    }

    tokio::fs::rename(&staged_path, &target_path)
        .await
        .with_context(|| {
            format!(
                "failed to promote {} -> {}",
                staged_path.display(),
                target_path.display()
            )
        })?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{
        BgpNeighborCfg, BgpPrefixEntryCfg, BgpPrefixListCfg, BgpRouteMapCfg, BgpRouteMapRuleCfg,
        DefaultPolicy, InterfaceCfg, RoutingCfg, SystemCfg, Zone,
    };
    use std::collections::BTreeMap;

    fn sample_config() -> RouterConfig {
        let mut interfaces = BTreeMap::new();
        interfaces.insert(
            "wan0".to_string(),
            InterfaceCfg {
                device: "eth0".to_string(),
                vrf: None,
                addresses: vec!["203.0.113.2/30".to_string()],
                zone: Zone::Wan,
                fast_path: false,
            },
        );
        RouterConfig {
            interfaces,
            routing: RoutingCfg {
                asn: 65001,
                router_id: "10.10.0.1".to_string(),
                neighbors: vec![
                    BgpNeighborCfg {
                        peer_ip: "203.0.113.1".to_string(),
                        remote_asn: 64512,
                        description: "Upstream-Transit".to_string(),
                        import_policy: Some("RM_IN".to_string()),
                        export_policy: Some("RM_OUT".to_string()),
                    },
                    BgpNeighborCfg {
                        peer_ip: "10.10.0.2".to_string(),
                        remote_asn: 64513,
                        description: "NoPolicy-Peer".to_string(),
                        import_policy: None,
                        export_policy: None,
                    },
                ],
                prefix_lists: vec![BgpPrefixListCfg {
                    name: "PL_IN".to_string(),
                    entries: vec![
                        BgpPrefixEntryCfg {
                            seq: 10,
                            action: BgpPolicyAction::Deny,
                            prefix: "10.0.0.0/8".to_string(),
                            ge: Some(8),
                            le: Some(32),
                        },
                        BgpPrefixEntryCfg {
                            seq: 20,
                            action: BgpPolicyAction::Permit,
                            prefix: "0.0.0.0/0".to_string(),
                            ge: None,
                            le: Some(24),
                        },
                    ],
                }],
                route_maps: vec![
                    BgpRouteMapCfg {
                        name: "RM_IN".to_string(),
                        rules: vec![BgpRouteMapRuleCfg {
                            seq: 10,
                            action: BgpPolicyAction::Permit,
                            match_prefix_list: Some("PL_IN".to_string()),
                            set_local_pref: Some(200),
                        }],
                    },
                    BgpRouteMapCfg {
                        name: "RM_OUT".to_string(),
                        rules: vec![BgpRouteMapRuleCfg {
                            seq: 10,
                            action: BgpPolicyAction::Permit,
                            match_prefix_list: None,
                            set_local_pref: None,
                        }],
                    },
                ],
            },
            xdp_blocklist: vec![],
            firewall_rules: vec![],
            snat_rules: vec![],
            default_input_policy: DefaultPolicy::Accept,
            default_forward_policy: DefaultPolicy::Accept,
            system: SystemCfg::default(),
        }
    }

    #[test]
    fn renders_prefix_lists_route_maps_and_bgp_neighbors() {
        let cfg = sample_config();
        let conf = render_frr_config(&cfg);

        assert!(conf.contains("frr defaults traditional\n"));
        assert!(conf.contains("service integrated-vtysh-config\n"));
        assert!(conf.contains("ip prefix-list PL_IN seq 10 deny 10.0.0.0/8 ge 8 le 32\n"));
        assert!(conf.contains("ip prefix-list PL_IN seq 20 permit 0.0.0.0/0 le 24\n"));
        assert!(conf.contains("route-map RM_IN permit 10\n"));
        assert!(conf.contains(" match ip address prefix-list PL_IN\n"));
        assert!(conf.contains(" set local-preference 200\n"));
        assert!(conf.contains("router bgp 65001\n"));
        assert!(conf.contains(" bgp router-id 10.10.0.1\n"));
        assert!(conf.contains(" neighbor 203.0.113.1 remote-as 64512\n"));
        assert!(conf.contains(" neighbor 203.0.113.1 description Upstream-Transit\n"));
        assert!(conf.contains("  neighbor 203.0.113.1 activate\n"));
        assert!(conf.contains("  neighbor 203.0.113.1 route-map RM_IN in\n"));
        assert!(conf.contains("  neighbor 203.0.113.1 route-map RM_OUT out\n"));
        assert!(conf.contains("  neighbor 10.10.0.2 activate\n"));
        assert!(conf.contains("FRR eBGP requires explicit in/out policy"));
        assert!(conf.contains("exit-address-family\nexit\n"));
    }
}
