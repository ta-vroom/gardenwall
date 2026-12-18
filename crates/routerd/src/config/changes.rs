use crate::{
    network::Network,
    types::{Chain, FirewallRuleCfg, Proto, RouterConfig, SystemCfg, Zone},
};
use serde::{Deserialize, Serialize};

/// Semantic differences only. Never include credentials or configuration values
/// other than the port needed to evaluate a console reconnect.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ConfigChange {
    LanAddresses,
    Interfaces,
    InactiveBgp,
    BgpDescriptions,
    Routing,
    XdpBlocklist,
    FirewallNames,
    TcpInput { port: u16 },
    FirewallRules,
    Snat,
    InputPolicy,
    ForwardPolicy,
    Ssh,
    Users,
    ManagedNetwork,
    WanAccess,
    StaticRoutes,
    Vlans,
    Ipv6,
    DhcpReservations,
    DhcpPools,
    Dns,
    DnsForwarders,
    DnsRecords,
    NtpServers,
    NtpListeners,
    PortForwardsAdded,
    PortForwards,
}

impl ConfigChange {
    pub fn between(old: &RouterConfig, next: &RouterConfig) -> Vec<Self> {
        use ConfigChange::*;
        let mut changes = Vec::new();
        // Destructure without '..' so adding a configuration field requires review.
        let RouterConfig {
            network,
            interfaces,
            routing,
            xdp_blocklist,
            firewall_rules,
            snat_rules,
            default_input_policy,
            default_forward_policy,
            system,
        } = old;
        if interfaces != &next.interfaces {
            let mut rest = interfaces.clone();
            for (name, iface) in &mut rest {
                if let Some(new) = next.interfaces.get(name) {
                    if iface.zone == Zone::Lan
                        && new.zone == Zone::Lan
                        && iface.addresses != new.addresses
                    {
                        if !changes.contains(&LanAddresses) {
                            changes.push(LanAddresses);
                        }
                        iface.addresses.clone_from(&new.addresses);
                    }
                }
            }
            if rest != next.interfaces {
                changes.push(Interfaces);
            }
        }
        if routing != &next.routing {
            if !routing.bgp_enabled && !next.routing.bgp_enabled {
                changes.push(InactiveBgp);
            } else {
                let mut rest = routing.clone();
                for (a, b) in rest.neighbors.iter_mut().zip(&next.routing.neighbors) {
                    a.description.clone_from(&b.description);
                }
                changes.push(if rest == next.routing {
                    BgpDescriptions
                } else {
                    Routing
                });
            }
        }
        if xdp_blocklist != &next.xdp_blocklist {
            changes.push(XdpBlocklist);
        }
        if firewall_rules != &next.firewall_rules {
            changes.push(firewall_change(firewall_rules, &next.firewall_rules));
        }
        if snat_rules != &next.snat_rules {
            changes.push(Snat);
        }
        if default_input_policy != &next.default_input_policy {
            changes.push(InputPolicy);
        }
        if default_forward_policy != &next.default_forward_policy {
            changes.push(ForwardPolicy);
        }
        let SystemCfg { ssh, users } = system;
        if ssh != &next.system.ssh {
            changes.push(Ssh);
        }
        if users != &next.system.users {
            changes.push(Users);
        }
        match (network, &next.network) {
            (Some(a), Some(b)) => network_changes(a, b, &mut changes),
            (None, None) => {}
            _ => changes.push(ManagedNetwork),
        }
        changes
    }
}

fn firewall_change(old: &[FirewallRuleCfg], next: &[FirewallRuleCfg]) -> ConfigChange {
    use ConfigChange::*;
    let mut renamed = old.to_vec();
    for (a, b) in renamed.iter_mut().zip(next) {
        a.name.clone_from(&b.name);
    }
    if renamed == next {
        return FirewallNames;
    }

    // For a single-port edit the first mismatch must involve that port.
    // Preserve order when checking that every other rule is unchanged.
    let first = old.iter().zip(next).take_while(|(a, b)| a == b).count();
    for rule in [old.get(first), next.get(first)].into_iter().flatten() {
        if let (Chain::Input, Proto::Tcp, Some(port)) = (rule.chain, rule.protocol, rule.dst_port) {
            let other = |r: &&FirewallRuleCfg| {
                !(r.chain == Chain::Input && r.protocol == Proto::Tcp && r.dst_port == Some(port))
            };
            if old.iter().filter(other).eq(next.iter().filter(other)) {
                return TcpInput { port };
            }
        }
    }
    FirewallRules
}

fn network_changes(old: &Network, next: &Network, changes: &mut Vec<ConfigChange>) {
    use ConfigChange::*;
    let Network {
        access,
        routes,
        vlans,
        ipv6,
        pools,
        dns,
        dnssec,
        forwarders,
        records,
        ntp_servers,
        ntp_lan,
        forwards,
    } = old;
    if access != &next.access {
        changes.push(WanAccess);
    }
    if routes != &next.routes {
        changes.push(StaticRoutes);
    }
    if vlans != &next.vlans {
        changes.push(Vlans);
    }
    if ipv6 != &next.ipv6 {
        changes.push(Ipv6);
    }
    if pools != &next.pools {
        let mut rest = pools.clone();
        for (a, b) in rest.iter_mut().zip(&next.pools) {
            a.reservations.clone_from(&b.reservations);
        }
        changes.push(if rest == next.pools {
            DhcpReservations
        } else {
            DhcpPools
        });
    }
    if dns != &next.dns || dnssec != &next.dnssec {
        changes.push(Dns);
    }
    if forwarders != &next.forwarders {
        changes.push(DnsForwarders);
    }
    if records != &next.records {
        changes.push(DnsRecords);
    }
    if ntp_servers != &next.ntp_servers {
        changes.push(NtpServers);
    }
    if ntp_lan != &next.ntp_lan {
        changes.push(NtpListeners);
    }
    if forwards != &next.forwards {
        changes.push(if next.forwards.starts_with(forwards) {
            PortForwardsAdded
        } else {
            PortForwards
        });
    }
}
