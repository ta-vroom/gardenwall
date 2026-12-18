use super::*;
use crate::nftables::render_nftables_script;
fn factory() -> RouterConfig {
    RouterConfig::factory("eth0", "eth1")
}
fn round_trip(c: &RouterConfig) -> RouterConfig {
    let config: RouterConfig = RouterConfig::from_cbor(&c.to_cbor().unwrap()).unwrap();
    config.validate().unwrap();
    config
}

#[tokio::test]
async fn managed_dual_stack_roundtrip() {
    let mut c = factory();
    let initial = c.clone();
    let mut vlan = c.interfaces["lan0"].clone();
    vlan.device = "eth1.20".into();
    vlan.addresses = vec!["10.20.0.1/24".into()];
    c.interfaces.insert("guest".into(), vlan);
    let n = c.network.as_mut().unwrap();
    n.vlans.push(Vlan {
        interface: "guest".into(),
        parent: "lan0".into(),
        id: 20,
    });
    n.ipv6.push(Ipv6Link {
        interface: "wan0".into(),
        accept_ra: true,
        address: None,
        advertise: false,
        upstream: None,
        subnet_id: 0,
    });
    n.ipv6.push(Ipv6Link {
        interface: "guest".into(),
        accept_ra: false,
        address: Some("fd12::1/64".into()),
        advertise: true,
        upstream: Some("wan0".into()),
        subnet_id: 1,
    });
    n.dns.push("guest".into());
    n.ntp_lan.push("lan0".into());
    n.pools.push(Pool {
        interface: "guest".into(),
        start: "fd12::10".parse().unwrap(),
        end: "fd12::ff".parse().unwrap(),
        lease: 3600,
        reservations: vec![],
    });
    n.pools[0].reservations.push(Reservation {
        address: "10.10.0.5".parse().unwrap(),
        mac: "02:00:00:00:00:01".into(),
        hostname: "nas.home.arpa".into(),
    });
    n.routes.push(StaticRoute {
        interface: "guest".into(),
        destination: "fd13::/64".into(),
        gateway: "fd12::2".parse().unwrap(),
        metric: 100,
    });
    n.forwards.push(Forward {
        wan: "wan0".into(),
        lan: "lan0".into(),
        protocol: "tcp".into(),
        port: 8443,
        target: "10.10.0.5".parse().unwrap(),
        target_port: 443,
    });
    c.validate().unwrap();
    let parsed = round_trip(&c);
    assert_eq!(parsed, c);
    let n = c.network.as_ref().unwrap();
    let files = n.units(&c);
    assert!(files["05-gw-eth1.network"].contains("VLAN=eth1.20"));
    let guest = &files["05-gw-eth1.20.network"];
    for part in [
        "Gateway=fd12::2",
        "Managed=true",
        "Prefix=fd12::/64",
        "UplinkInterface=eth0",
    ] {
        assert!(guest.contains(part));
    }
    assert!(n.kea(&c, true).unwrap().contains("fd12::10 - fd12::ff"));
    assert!(n.kea(&c, false).unwrap().contains("10.10.0.5"));
    assert!(n.unbound(&c).contains("10.10.0.5 nas.home.arpa."));
    assert!(n.chrony(&c).contains("allow 10.10.0.0/24"));
    let nft = render_nftables_script(&c);
    assert!(nft.contains("dnat to 10.10.0.5:443"));
    assert!(nft.contains("ct status dnat"));
    assert!(!nft.contains("iifname \"eth0\" udp dport 53"));
    assert!(!render_nftables_script(&initial).contains("dnat to"));
    assert!(crate::config::compute_diff(&initial, &c).system.changed);
}

#[test]
fn reject_unsafe_network() {
    let c = factory();
    for mutate in [
        (|n: &mut Network| n.pools[0].interface = "wan0".into()) as fn(&mut Network),
        |n| n.dns.push("wan0".into()),
        |n| n.ntp_lan.push("wan0".into()),
        |n| n.pools.push(n.pools[0].clone()),
        |n| n.pools[0].start = "10.10.0.1".parse().unwrap(),
        |n| n.ntp_servers.push("evil\nallow all".into()),
        |n| n.records[0].hostname = "evil\"".into(),
    ] {
        let mut bad = c.clone();
        mutate(bad.network.as_mut().unwrap());
        assert!(bad.validate().is_err());
    }
}

#[tokio::test]
async fn wan_services_round_trip() {
    let mut c = factory();
    let mut vpn = c.interfaces["lan0"].clone();
    vpn.device = "wg0".into();
    vpn.addresses = vec!["10.22.0.1/24".into()];
    c.interfaces.insert("vpn".into(), vpn);
    c.network.as_mut().unwrap().access = Some(serde_json::from_value(serde_json::json!({
        "wireguard":{"interface":"vpn","wan":"wan0","privateKey":"vpn-key","port":51820,
            "peers":[{"publicKey":"I3O5z2jCoIYutpqEp124xpgt1IKRddOF7I36uElzHvU=","allowedIps":["10.22.0.2/32"],"keepalive":0}],"lanAccess":["lan0"]},
        "pppoe":{"interface":"wan0","username":"user@example.net","password":"isp-key"},
        "ddns":{"interface":"wan0","zone":"example.net","hostname":"gw.example.net","server":"192.0.2.5","key":"update-key","ttl":300},
        "sqm":{"interface":"wan0","uploadKbps":20000,"downloadKbps":100000}
    })).unwrap());
    let cfg = round_trip(&c);
    let n = cfg.network.as_ref().unwrap();
    let files = n.units(&cfg);
    assert!(files["05-gw-wg0.netdev"].contains("AllowedIPs=10.22.0.2/32"));
    assert!(files["05-gw-eth0.network"].contains("DHCP=no"));
    let rules = render_nftables_script(&cfg);
    assert!(rules.contains("oifname \"gwppp0\" masquerade"));
    assert!(rules.contains("iifname \"gwppp0\" udp dport 51820 accept"));
    assert!(rules.contains("iifname \"wg0\" oifname \"eth1\" accept"));
    assert_eq!(cfg, round_trip(&cfg));
    let mut bad = cfg.clone();
    bad.network
        .as_mut()
        .unwrap()
        .access
        .as_mut()
        .unwrap()
        .wireguard
        .as_mut()
        .unwrap()
        .private_key = "../key".into();
    assert!(bad.validate().is_err());
}

#[tokio::test]
async fn bgp_requires_explicit_opt_in() {
    let mut c = factory();
    assert!(!c.routing.bgp_enabled);
    c.routing.bgp_enabled = true;
    assert!(c.validate().is_err());
    c.routing.bgp_enabled = false;
    c.routing.asn = 65001;
    c.routing.router_id = "10.10.0.1".into();
    c.routing.neighbors.push(crate::types::BgpNeighborCfg {
        peer_ip: "192.0.2.1".into(),
        remote_asn: 65002,
        description: "saved".into(),
        import_policy: None,
        export_policy: None,
    });
    c.validate().unwrap();
    assert!(!render_nftables_script(&c).contains("tcp dport 179"));
    let before = c.clone();
    c.routing.bgp_enabled = true;
    c.validate().unwrap();
    assert_eq!(
        crate::config::compute_diff(&before, &c)
            .routing
            .bgp_enabled_changed,
        Some((false, true))
    );
    assert!(render_nftables_script(&c).contains("ip saddr 192.0.2.1 tcp dport 179 accept"));
    for config in [c, before] {
        let actual = round_trip(&config);
        assert_eq!(actual.routing, config.routing);
    }
}
