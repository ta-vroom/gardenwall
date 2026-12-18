use crate::{
    network::{Network, Pool, Record},
    types::*,
};

impl RouterConfig {
    /// First boot on an appliance with installer-selected physical ports.
    pub fn factory(wan: &str, lan: &str) -> Self {
        let interface = |device: &str, zone, addresses| InterfaceCfg {
            device: device.into(),
            zone,
            addresses,
            vrf: None,
            fast_path: false,
        };
        Self {
            interfaces: [
                ("wan0".into(), interface(wan, Zone::Wan, vec![])),
                (
                    "lan0".into(),
                    interface(lan, Zone::Lan, vec!["10.10.0.1/24".into()]),
                ),
            ]
            .into(),
            network: Some(Network {
                pools: vec![Pool {
                    interface: "lan0".into(),
                    start: [10, 10, 0, 100].into(),
                    end: [10, 10, 0, 199].into(),
                    lease: 43200,
                    reservations: vec![],
                }],
                dns: vec!["lan0".into()],
                records: vec![Record {
                    hostname: "router.home.arpa".into(),
                    address: [10, 10, 0, 1].into(),
                }],
                ntp_servers: vec!["pool.ntp.org".into()],
                ..Default::default()
            }),
            routing: RoutingCfg {
                bgp_enabled: false,
                asn: 0,
                router_id: "0.0.0.0".into(),
                neighbors: vec![],
                prefix_lists: vec![],
                route_maps: vec![],
            },
            xdp_blocklist: vec!["198.51.100.0/24".into(), "192.0.2.0/24".into()],
            firewall_rules: vec![FirewallRuleCfg {
                name: "allow-mgmt-ssh".into(),
                chain: Chain::Input,
                action: Action::Accept,
                src_cidr: "10.10.0.0/24".into(),
                dst_port: Some(2222),
                protocol: Proto::Tcp,
            }],
            snat_rules: vec![NatRuleCfg {
                outbound_interface: "wan0".into(),
                src_cidr: "10.10.0.0/24".into(),
            }],
            default_input_policy: DefaultPolicy::Accept,
            default_forward_policy: DefaultPolicy::Accept,
            system: SystemCfg::default(),
        }
    }

    /// Static test network for mock mode and namespace tests.
    pub fn sample() -> Self {
        let mut cfg = Self::factory("eth0", "eth1");
        cfg.network = None;
        cfg.interfaces
            .get_mut("wan0")
            .unwrap()
            .addresses
            .push("203.0.113.2/30".into());
        cfg.routing.asn = 65001;
        cfg.routing.router_id = "10.10.0.1".into();
        cfg.routing.neighbors.push(BgpNeighborCfg {
            peer_ip: "203.0.113.1".into(),
            remote_asn: 64512,
            description: "Upstream-Transit".into(),
            import_policy: None,
            export_policy: None,
        });
        cfg
    }
}
