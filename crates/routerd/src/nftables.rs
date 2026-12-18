use crate::types::{Action, Chain, DefaultPolicy, Proto, RouterConfig};
use anyhow::{bail, Context, Result};
use std::{fmt::Write as _, process::Stdio};
use tokio::{io::AsyncWriteExt, process::Command};

fn default_policy_str(policy: DefaultPolicy) -> &'static str {
    match policy {
        DefaultPolicy::Accept => "accept",
        DefaultPolicy::Drop => "drop",
    }
}

/// Render an atomic nftables script (`add table` + `flush table`) for SNAT and filter chains.
pub fn render_nftables_script(cfg: &RouterConfig) -> String {
    let mut s = String::from(
        "add table ip gardenwall_nat\n\
         flush table ip gardenwall_nat\n\
         add table inet gardenwall_filter\n\
         flush table inet gardenwall_filter\n",
    );

    if let Some(n) = &cfg.network {
        n.edge(cfg, &mut s);
    }
    s.push_str("table ip gardenwall_nat {\n");
    if let Some(n) = &cfg.network {
        n.dnat(cfg, &mut s);
    }
    s.push_str(" chain postrouting {\n");
    s.push_str("  type nat hook postrouting priority srcnat; policy accept;\n");
    for n in &cfg.snat_rules {
        let dev = cfg
            .interfaces
            .get(&n.outbound_interface)
            .map(|iface| {
                cfg.network
                    .as_ref()
                    .map_or(iface.device.as_str(), |network| {
                        network.wan_device(cfg, &n.outbound_interface)
                    })
            })
            .unwrap_or(n.outbound_interface.as_str());
        let _ = writeln!(
            s,
            "  ip saddr {} oifname \"{}\" masquerade",
            n.src_cidr, dev
        );
    }
    s.push_str(" }\n}\n");

    s.push_str("table inet gardenwall_filter {\n");
    for (chain_name, chain_variant, default_policy) in [
        ("input", Chain::Input, cfg.default_input_policy),
        ("forward", Chain::Forward, cfg.default_forward_policy),
    ] {
        let policy = default_policy_str(default_policy);
        let _ = writeln!(s, " chain {chain_name} {{");
        let _ = writeln!(
            s,
            "  type filter hook {chain_name} priority filter; policy {policy};"
        );
        s.push_str("  ct state established,related accept\n");
        s.push_str("  ct state invalid drop\n");
        if matches!(chain_variant, Chain::Input) {
            s.push_str("  iifname \"lo\" accept\n");
        }

        for r in cfg
            .firewall_rules
            .iter()
            .filter(|r| r.chain == chain_variant)
        {
            let proto = match (r.protocol, r.dst_port) {
                (Proto::Any, _) => String::new(),
                (Proto::Icmp, _) => "meta l4proto icmp ".to_string(),
                (Proto::Tcp, Some(port)) => format!("tcp dport {port} "),
                (Proto::Udp, Some(port)) => format!("udp dport {port} "),
                (Proto::Tcp, None) => "meta l4proto tcp ".to_string(),
                (Proto::Udp, None) => "meta l4proto udp ".to_string(),
            };
            let verdict = match r.action {
                Action::Accept => "accept",
                Action::Drop => "drop",
            };
            let _ = writeln!(
                s,
                "  ip saddr {} {proto}{verdict} comment \"{}\"",
                r.src_cidr, r.name
            );
        }
        s.push_str(" }\n");
    }
    s.push_str("}\n");

    s
}

/// Apply the rendered nftables script atomically via `nft -f -`.
pub async fn sync_nftables(cfg: &RouterConfig) -> Result<()> {
    run_nft(cfg, false).await
}

pub async fn run_nft(cfg: &RouterConfig, check: bool) -> Result<()> {
    let script = render_nftables_script(cfg);
    let mut child = Command::new("nft")
        .args(check.then_some("--check"))
        .args(["-f", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .context("failed to spawn nft")?;

    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(script.as_bytes())
            .await
            .context("failed to write nftables script to nft stdin")?;
        stdin.shutdown().await?;
    }

    let output = child
        .wait_with_output()
        .await
        .context("failed awaiting nft")?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        bail!(
            "nft -f - failed (status={}): {}",
            output.status,
            stderr.trim()
        );
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{FirewallRuleCfg, InterfaceCfg, NatRuleCfg, RoutingCfg, SystemCfg, Zone};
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
            xdp_blocklist: vec![],
            firewall_rules: vec![
                FirewallRuleCfg {
                    name: "allow-mgmt-ssh".to_string(),
                    chain: Chain::Input,
                    action: Action::Accept,
                    src_cidr: "10.10.0.0/24".to_string(),
                    dst_port: Some(22),
                    protocol: Proto::Tcp,
                },
                FirewallRuleCfg {
                    name: "allow-icmp".to_string(),
                    chain: Chain::Input,
                    action: Action::Accept,
                    src_cidr: "0.0.0.0/0".to_string(),
                    dst_port: None,
                    protocol: Proto::Icmp,
                },
                FirewallRuleCfg {
                    name: "drop-bad-fwd".to_string(),
                    chain: Chain::Forward,
                    action: Action::Drop,
                    src_cidr: "192.0.2.0/24".to_string(),
                    dst_port: None,
                    protocol: Proto::Any,
                },
            ],
            snat_rules: vec![NatRuleCfg {
                outbound_interface: "wan0".to_string(),
                src_cidr: "10.10.0.0/24".to_string(),
            }],
            default_input_policy: DefaultPolicy::Drop,
            default_forward_policy: DefaultPolicy::Accept,
            system: SystemCfg::default(),
        }
    }

    #[test]
    fn renders_atomic_nftables_script_with_nat_and_filters() {
        let cfg = sample_config();
        let script = render_nftables_script(&cfg);

        assert!(script.starts_with(
            "add table ip gardenwall_nat\nflush table ip gardenwall_nat\n\
             add table inet gardenwall_filter\nflush table inet gardenwall_filter\n"
        ));
        // Logical wan0 resolves to Linux device eth0.
        assert!(script.contains("ip saddr 10.10.0.0/24 oifname \"eth0\" masquerade\n"));
        // Input chain has policy drop + lo accept + rules.
        assert!(script.contains("type filter hook input priority filter; policy drop;\n"));
        assert!(script.contains("  ct state established,related accept\n"));
        assert!(script.contains("  ct state invalid drop\n"));
        assert!(script.contains("  iifname \"lo\" accept\n"));
        assert!(script
            .contains("  ip saddr 10.10.0.0/24 tcp dport 22 accept comment \"allow-mgmt-ssh\"\n"));
        assert!(script
            .contains("  ip saddr 0.0.0.0/0 meta l4proto icmp accept comment \"allow-icmp\"\n"));
        // Forward chain has policy accept and does not repeat iifname "lo".
        assert!(script.contains("type filter hook forward priority filter; policy accept;\n"));
        assert!(script.contains("  ip saddr 192.0.2.0/24 drop comment \"drop-bad-fwd\"\n"));
        assert_eq!(script.matches("iifname \"lo\" accept").count(), 1);
    }
}
