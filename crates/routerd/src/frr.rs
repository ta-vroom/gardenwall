use crate::systemd::{self, State, Unit};
use crate::types::{BgpPolicyAction, RouterConfig};
use anyhow::{Context, Result};
use std::{fmt::Write as _, path::Path};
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

    if !r.bgp_enabled {
        return out;
    }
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

const DAEMONS: &str = include_str!("../../../image/mkosi.extra/etc/frr/daemons");

fn daemons(enabled: bool) -> String {
    if enabled {
        DAEMONS.replacen("bgpd=no\n", "bgpd=yes\n", 1)
    } else {
        DAEMONS.into()
    }
}

struct Live {
    bgpd: bool,
    config: String,
}

impl Live {
    fn fingerprint(&self, desired: &str) -> String {
        // FRR normalizes its input, including implicit defaults and command order.
        // Bind the verified CLI output to the exact input, not a revision number.
        let mut hash = blake3::Hasher::new();
        hash.update(desired.as_bytes());
        hash.update(&[0, self.bgpd as u8]);
        for line in self
            .config
            .lines()
            .map(str::trim_end)
            .filter(|l| !l.is_empty() && !l.trim_start().starts_with('!'))
        {
            hash.update(line.as_bytes());
            hash.update(b"\n");
        }
        hash.finalize().to_hex().to_string()
    }

    fn matches(&self, cfg: &RouterConfig) -> bool {
        let r = &cfg.routing;
        if self.bgpd != r.bgp_enabled {
            return false;
        }
        let commands: std::collections::BTreeSet<_> = self.config.lines().map(str::trim).collect();
        if !r.bgp_enabled {
            return !commands.iter().any(|l| l.starts_with("router bgp "));
        }
        commands.contains(format!("router bgp {}", r.asn).as_str())
            && commands.contains(format!("bgp router-id {}", r.router_id).as_str())
            && r.neighbors.iter().all(|n| {
                commands
                    .contains(format!("neighbor {} remote-as {}", n.peer_ip, n.remote_asn).as_str())
            })
    }
}

async fn live() -> Result<Live> {
    let daemons = crate::health::run(Command::new("vtysh").args(["-c", "show daemons"])).await?;
    let mut names = std::str::from_utf8(&daemons)?.split_whitespace();
    let bgpd = names.clone().any(|d| d == "bgpd");
    anyhow::ensure!(names.any(|d| d == "zebra"), "FRR zebra is unavailable");
    let config =
        crate::health::run(Command::new("vtysh").args(["-c", "show running-config"])).await?;
    Ok(Live {
        bgpd,
        config: String::from_utf8(config)?,
    })
}

#[derive(Debug, PartialEq, Eq)]
enum Action {
    Start,
    RestartDaemons,
    ReloadConfig,
    Unchanged,
}

fn plan(
    cfg: &RouterConfig,
    current: Option<&Live>,
    stamp: Option<&str>,
    daemon_changed: bool,
) -> Action {
    let Some(current) = current else {
        return Action::Start;
    };
    if daemon_changed || current.bgpd != cfg.routing.bgp_enabled {
        return Action::RestartDaemons;
    }
    let same = match stamp {
        Some(saved) => current.fingerprint(&render_frr_config(cfg)) == saved,
        // A fresh appliance with no BGP configuration needs no reload.
        None => {
            !cfg.routing.bgp_enabled
                && !current.config.lines().any(|line| {
                    line.starts_with("route-map ") || line.starts_with("ip prefix-list ")
                })
        }
    };
    if same && current.matches(cfg) {
        Action::Unchanged
    } else {
        Action::ReloadConfig
    }
}

pub(crate) async fn inspect(
    cfg: &RouterConfig,
    dir: &Path,
    baseline: &str,
    errors: &mut crate::health::Checks,
) {
    if tokio::fs::read_to_string(dir.join("daemons"))
        .await
        .ok()
        .as_deref()
        != Some(&daemons(cfg.routing.bgp_enabled))
    {
        errors.insert(
            "FRR daemons".into(),
            "Daemon settings changed or unreadable".into(),
        );
    }
    match live().await {
        Err(_) => {
            errors.insert("FRR runtime".into(), "Cannot read FRR running state".into());
        }
        Ok(status) if status.bgpd != cfg.routing.bgp_enabled => {
            errors.insert(
                "bgpd".into(),
                "Running daemon disagrees with BGP setting".into(),
            );
        }
        Ok(status)
            if !status.matches(cfg) || status.fingerprint(&render_frr_config(cfg)) != baseline =>
        {
            errors.insert(
                "FRR runtime".into(),
                "Running configuration differs from verified state".into(),
            );
        }
        _ => (),
    }
}

/// Return the verified live fingerprint and a description for the apply report.
pub(crate) async fn sync_frr(cfg: &RouterConfig, dir: &Path) -> Result<(String, &'static str)> {
    use crate::network::apply::install;
    use tokio::fs;
    let desired = render_frr_config(cfg);
    let target = dir.join("frr.conf");
    let daemon_file = dir.join("daemons");
    let flags = daemons(cfg.routing.bgp_enabled);
    let marker = dir.join(".gardenwall-applied");
    let saved = fs::read_to_string(&marker).await.ok();
    let current = match Unit::Frr.state().await? {
        State::Inactive | State::Failed => None,
        State::Active => Some(live().await?),
        State::Transitioning => anyhow::bail!("FRR service is transitioning"),
    };
    let changed = fs::read_to_string(&daemon_file).await.ok().as_deref() != Some(&flags);
    let action = plan(cfg, current.as_ref(), saved.as_deref(), changed);
    fs::create_dir_all(dir).await?;

    let step = match action {
        Action::Start | Action::RestartDaemons => {
            // FRR 10.6 replaces watchfrr during ExecReload. Its STOPPING
            // notification cancels the reload on systemd 262. Restart only
            // for daemon transitions, letting startup apply frr.conf once.
            install(&target, &desired).await?;
            install(&daemon_file, &flags).await?;
            Unit::Frr
                .apply(if action == Action::Start {
                    systemd::Action::Start
                } else {
                    systemd::Action::Restart
                })
                .await?;
            "daemon set applied"
        }
        Action::ReloadConfig => {
            let mut staged = tempfile::NamedTempFile::new_in(dir)?;
            std::io::Write::write_all(&mut staged, desired.as_bytes())?;
            crate::health::run(
                Command::new(reload_binary())
                    .arg("--reload")
                    .arg(staged.path()),
            )
            .await?;
            "reloaded"
        }
        Action::Unchanged => {
            let repaired = install(&target, &desired).await?;
            if repaired {
                "file restored"
            } else {
                "unchanged"
            }
        }
    };
    let after = if action == Action::Unchanged {
        current.context("missing FRR state")?
    } else {
        live().await?
    };
    anyhow::ensure!(
        after.matches(cfg),
        "FRR did not apply the requested BGP state"
    );
    if action == Action::ReloadConfig {
        install(&target, &desired).await?;
    }
    let baseline = after.fingerprint(&desired);
    install(&marker, &baseline).await?;
    Ok((baseline, step))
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
            network: None,
            interfaces,
            routing: RoutingCfg {
                bgp_enabled: true,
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

    #[test]
    fn dormant_peers_cannot_activate_bgp() {
        let mut cfg = sample_config();
        let mut json = serde_json::to_value(&cfg.routing).unwrap();
        json.as_object_mut().unwrap().remove("bgpEnabled");
        cfg.routing = serde_json::from_value(json).unwrap();
        assert!(!cfg.routing.bgp_enabled);
        assert!(!cfg.routing.neighbors.is_empty());
        let desired = render_frr_config(&cfg);
        assert_eq!(
            desired,
            "frr defaults traditional\nservice integrated-vtysh-config\n!\n"
        );
        assert!(daemons(false).starts_with("bgpd=no\n"));
        let idle = Live {
            bgpd: false,
            config: desired.clone(),
        };
        assert_eq!(plan(&cfg, Some(&idle), None, false), Action::Unchanged);
        cfg.routing.neighbors.clear();
        assert_eq!(
            plan(&cfg, Some(&idle), Some(&idle.fingerprint(&desired)), false),
            Action::Unchanged
        );
        cfg.routing.bgp_enabled = true;
        assert_eq!(plan(&cfg, Some(&idle), None, false), Action::RestartDaemons);
    }

    #[test]
    fn reload_only_when_active_routing_or_runtime_changes() {
        let mut cfg = sample_config();
        let desired = render_frr_config(&cfg);
        let mut live = Live {
            bgpd: true,
            config: desired.clone(),
        };
        let stamp = live.fingerprint(&desired);
        let action = |cfg: &RouterConfig, state: &Live| plan(cfg, Some(state), Some(&stamp), false);
        cfg.interfaces.clear();
        live.config.push_str("! comment\n");
        assert_eq!(action(&cfg, &live), Action::Unchanged);
        live.config.push_str("route-map EXTRA permit 10\n");
        assert_eq!(action(&cfg, &live), Action::ReloadConfig);
        live.config = desired;
        cfg.routing.neighbors.pop();
        assert_eq!(action(&cfg, &live), Action::ReloadConfig);
        cfg.routing.bgp_enabled = false;
        assert_eq!(action(&cfg, &live), Action::RestartDaemons);
    }
}
