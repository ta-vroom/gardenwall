use crate::config::ConfigChange;
use serde::Serialize;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CommitPolicy {
    Immediate,
    AutoVerify,
    ReconnectAndVerify,
    ManualConfirm,
}

impl CommitPolicy {
    // Variants are ordered by protection level. The strictest change wins.
    pub fn classify(changes: &[ConfigChange], console_port: Option<u16>) -> Self {
        use ConfigChange::*;
        changes
            .iter()
            .map(|change| match change {
                InactiveBgp | BgpDescriptions | FirewallNames => Self::Immediate,
                NtpServers | PortForwardsAdded => Self::AutoVerify,
                TcpInput { port } if Some(*port) == console_port => Self::ReconnectAndVerify,
                TcpInput { .. }
                | FirewallRules
                | LanAddresses
                | Interfaces
                | Routing
                | XdpBlocklist
                | Snat
                | InputPolicy
                | ForwardPolicy
                | Ssh
                | Users
                | ManagedNetwork
                | WanAccess
                | StaticRoutes
                | Vlans
                | Ipv6
                | DhcpReservations
                | DhcpPools
                | Dns
                | DnsForwarders
                | DnsRecords
                | NtpListeners
                | PortForwards => Self::ManualConfirm,
            })
            .max()
            .unwrap_or(Self::Immediate)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{config::compute_diff, types::RouterConfig};
    use ConfigChange::*;

    #[test]
    fn network_only_diff_and_policy_share_changes() {
        let mut cfg = RouterConfig::sample();
        cfg.network = Some(Default::default());
        let mut next = cfg.clone();
        let network = next.network.as_mut().unwrap();
        network.forwarders.push("192.0.2.1".parse().unwrap());
        network.ntp_servers.push("time.home.arpa".into());
        let diff = compute_diff(&cfg, &next);
        assert!(diff.has_changes);
        assert_ne!(diff.summary, "no changes");
        assert_eq!(diff.changes, [DnsForwarders, NtpServers]);
        assert_eq!(
            CommitPolicy::classify(&diff.changes, None),
            CommitPolicy::ManualConfirm
        );
        assert_eq!(
            serde_json::to_value(&diff).unwrap()["changes"][0]["kind"],
            "dns_forwarders"
        );
        next.interfaces.get_mut("lan0").unwrap().addresses.clear();
        assert!(ConfigChange::between(&cfg, &next).contains(&LanAddresses));
    }

    #[test]
    fn strongest_policy_wins_in_any_order() {
        let tcp = TcpInput { port: 8080 };
        for changes in [
            [FirewallNames, tcp, NtpServers],
            [NtpServers, tcp, FirewallNames],
        ] {
            assert_eq!(
                CommitPolicy::classify(&changes, Some(8080)),
                CommitPolicy::ReconnectAndVerify
            );
            for port in [None, Some(8081)] {
                assert_eq!(
                    CommitPolicy::classify(&changes, port),
                    CommitPolicy::ManualConfirm
                );
            }
        }
        assert_eq!(
            CommitPolicy::classify(&[tcp, DhcpReservations], Some(8080)),
            CommitPolicy::ManualConfirm
        );
    }
}
