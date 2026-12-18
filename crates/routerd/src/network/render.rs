use super::*;
use serde_json::json;
use std::collections::BTreeMap;

impl Network {
    pub(super) fn units(&self, c: &RouterConfig) -> BTreeMap<String, String> {
        let mut files = BTreeMap::new();
        if let Some((file, body)) = self.tunnel_unit(c) {
            files.insert(file, body);
        }
        for v in &self.vlans {
            let dev = &c.interfaces[&v.interface].device;
            files.insert(
                format!("05-gw-{dev}.netdev"),
                format!(
                    "# Parent {}\n[NetDev]\nName={dev}\nKind=vlan\n[VLAN]\nId={}\n",
                    c.interfaces[&v.parent].device, v.id
                ),
            );
        }
        for (key, i) in &c.interfaces {
            let link = self.link(key);
            let ra = link.is_some_and(|l| l.accept_ra);
            let dhcp = match (
                i.zone == Zone::Wan && i.addresses.is_empty() && !self.ppp(key),
                ra,
            ) {
                (true, true) => "yes",
                (true, false) => "ipv4",
                (false, true) => "ipv6",
                _ => "no",
            };
            let dev = &i.device;
            let mut s=format!("[Match]\nName={dev}\n[Network]\nDHCP={dhcp}\nIPv6AcceptRA={ra}\nConfigureWithoutCarrier=yes\n");
            for a in &i.addresses {
                s += &format!("Address={a}\n");
            }
            for v in self.vlans.iter().filter(|v| v.parent == *key) {
                s += &format!("VLAN={}\n", c.interfaces[&v.interface].device);
            }
            if let Some(l) = link {
                if let Some(a) = &l.address {
                    s += &format!("Address={a}\n");
                }
                if l.advertise {
                    let managed = self
                        .pools
                        .iter()
                        .any(|p| p.interface == *key && p.start.is_ipv6());
                    let pd = l.upstream.is_some();
                    s+=&format!("IPv6SendRA=yes\nDHCPPrefixDelegation={pd}\n[IPv6SendRA]\nManaged={managed}\nEmitDNS=no\n");
                    if let Ok((ip, len)) = self.address(c, key, true) {
                        if self.dns.contains(key) {
                            s += &format!("EmitDNS=yes\nDNS={ip}\n");
                        }
                        s += &format!("[IPv6Prefix]\nPrefix={}/{len}\n", subnet(ip, len).0);
                    }
                    if let Some(wan) = &l.upstream {
                        s+=&format!("[DHCPPrefixDelegation]\nUplinkInterface={}\nSubnetId={}\nAnnounce=yes\n",c.interfaces[wan].device,l.subnet_id);
                    }
                }
                if self.ipv6.iter().any(|x| x.upstream.as_ref() == Some(key)) {
                    s += "[DHCPv6]\nWithoutRA=solicit\nUseDelegatedPrefix=yes\n";
                }
            }
            for r in self.routes.iter().filter(|r| r.interface == *key) {
                s += &format!(
                    "[Route]\nDestination={}\nGateway={}\nMetric={}\n",
                    r.destination, r.gateway, r.metric
                );
            }
            files.insert(format!("05-gw-{dev}.network"), s);
        }
        files
    }

    pub(super) fn kea(&self, c: &RouterConfig, v6: bool) -> Option<String> {
        let mut interfaces = vec![];
        let mut subnets = vec![];
        let family = if v6 { "6" } else { "4" };
        for p in self.pools.iter().filter(|p| p.start.is_ipv6() == v6) {
            let dev = &c.interfaces[&p.interface].device;
            interfaces.push(dev);
            let (ip, len) = self.address(c, &p.interface, v6).unwrap();
            let mut options = vec![];
            if !v6 {
                options.push(json!({"name":"routers","data":ip}));
            }
            if self.dns.contains(&p.interface) {
                options.push(
                    json!({"name":if v6 {"dns-servers"}else{"domain-name-servers"},"data":ip}),
                );
            }
            let reservations = p
                .reservations
                .iter()
                .map(|r| json!({"hw-address":r.mac,"ip-address":r.address,"hostname":r.hostname}))
                .collect::<Vec<_>>();
            // Stable across reordering. Preserve the factory subnet's lease ID.
            let id = if p.interface == "lan0" {
                1
            } else {
                let hash = blake3::hash(p.interface.as_bytes());
                u32::from_be_bytes(hash.as_bytes()[..4].try_into().unwrap()) % 0x7fff_fffd + 2
            };
            let mut entry = json!({"id":id,"interface":dev,"subnet":format!("{}/{len}",subnet(ip,len).0),
                "valid-lifetime":p.lease,"pools":[{"pool":format!("{} - {}",p.start,p.end)}],"option-data":options});
            if v6 {
                entry["preferred-lifetime"] = json!(p.lease / 2);
            } else {
                entry["reservations"] = json!(reservations);
            }
            subnets.push(entry);
        }
        if interfaces.is_empty() {
            return None;
        }
        let data = json!({format!("Dhcp{family}"): {
            "interfaces-config":{"interfaces":interfaces},
            "lease-database":{"type":"memfile","persist":true,"name":format!("/var/lib/kea/kea-leases{family}.csv")},
            "valid-lifetime":43200, format!("subnet{family}"):subnets
        }});
        Some(serde_json::to_string_pretty(&data).unwrap())
    }

    pub(super) fn networks(&self, c: &RouterConfig, keys: &[String]) -> Vec<(IpAddr, String)> {
        keys.iter()
            .flat_map(|k| {
                [false, true].into_iter().filter_map(move |v6| {
                    let (ip, len) = self.address(c, k, v6).ok()?;
                    Some((ip, format!("{}/{len}", subnet(ip, len).0)))
                })
            })
            .collect()
    }

    pub(super) fn unbound(&self, c: &RouterConfig) -> String {
        let mut s=String::from("server:\n    ip-freebind: yes\n    access-control: 0.0.0.0/0 refuse\n    access-control: ::/0 refuse\n    local-zone: \"home.arpa.\" static\n");
        if !self.dnssec {
            s += "    module-config: \"iterator\"\n";
        }
        if self.dns.is_empty() {
            s += "    interface: 127.0.0.1\n";
        }
        for (ip, net) in self.networks(c, &self.dns) {
            s += &format!("    interface: {ip}\n    access-control: {net} allow\n");
        }
        let mut record = |host: &str, ip: IpAddr| {
            let kind = if ip.is_ipv6() { "AAAA" } else { "A" };
            s+=&format!("    local-data: \"{host}. 300 IN {kind} {ip}\"\n    local-data-ptr: \"{ip} {host}.\"\n");
        };
        for r in &self.records {
            record(&r.hostname, r.address);
        }
        for r in self.pools.iter().flat_map(|p| &p.reservations) {
            record(&r.hostname, r.address.into());
        }
        if !self.forwarders.is_empty() {
            s += "forward-zone:\n    name: \".\"\n";
            for f in &self.forwarders {
                s += &format!("    forward-addr: {f}\n");
            }
        }
        s
    }

    pub(super) fn chrony(&self, c: &RouterConfig) -> String {
        let mut s = String::from("driftfile /var/lib/chrony/drift\nmakestep 1.0 3\nrtcsync\n");
        for server in &self.ntp_servers {
            s += &format!("pool {server} iburst\n");
        }
        for (_, net) in self.networks(c, &self.ntp_lan) {
            s += &format!("allow {net}\n");
        }
        if self.ntp_lan.is_empty() {
            s += "port 0\n";
        }
        s
    }
}
