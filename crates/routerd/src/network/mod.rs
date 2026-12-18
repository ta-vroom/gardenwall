//! Managed appliance networking. All renderers consume the same validated snapshot.
use crate::types::{InterfaceCfg, RouterConfig, Zone};
use anyhow::{ensure, Context, Result};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeSet,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
};

pub mod apply;
mod drift;
mod firewall;
mod render;

macro_rules! model {
    ($name:ident { $( $(#[$attr:meta])* $field:ident : $ty:ty),* }) => {
        #[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
        #[serde(rename_all="camelCase",deny_unknown_fields)]
        pub struct $name { $( $(#[$attr])* pub $field: $ty),* }
    }
}
pub mod access;
pub mod monitor;
model!(StaticRoute {
    interface: String,
    destination: String,
    gateway: IpAddr,
    metric: u32
});
model!(Vlan {
    interface: String,
    parent: String,
    id: u16
});
model!(Ipv6Link { interface:String, address:Option<String>, accept_ra:bool, advertise:bool, upstream:Option<String>, subnet_id:u32 });
model!(Reservation {
    mac: String,
    address: Ipv4Addr,
    hostname: String
});
model!(Pool {interface:String,start:IpAddr,end:IpAddr,lease:u32,reservations:Vec<Reservation>});
model!(Record {
    hostname: String,
    address: IpAddr
});
model!(Forward {
    wan: String,
    lan: String,
    protocol: String,
    port: u16,
    target: Ipv4Addr,
    target_port: u16
});
model!(Network {
    #[serde(skip_serializing_if="Option::is_none")] access:Option<access::Access>,routes:Vec<StaticRoute>,vlans:Vec<Vlan>,ipv6:Vec<Ipv6Link>,pools:Vec<Pool>,
    dns:Vec<String>,dnssec:bool,forwarders:Vec<IpAddr>,records:Vec<Record>,
    ntp_servers:Vec<String>,ntp_lan:Vec<String>,forwards:Vec<Forward>
});

fn prefix(s: &str) -> Result<(IpAddr, u8)> {
    let (ip, len) = s.split_once('/').context("expected address/prefix")?;
    let ip: IpAddr = ip.parse()?;
    let len: u8 = len.parse()?;
    ensure!(
        len <= if ip.is_ipv4() { 32 } else { 128 } && s == format!("{ip}/{len}"),
        "invalid or noncanonical prefix {s}"
    );
    Ok((ip, len))
}

fn subnet(ip: IpAddr, len: u8) -> (IpAddr, IpAddr) {
    match ip {
        IpAddr::V4(addr) => {
            let mask = u32::MAX.checked_shr(len.into()).unwrap_or(0);
            (
                Ipv4Addr::from(u32::from(addr) & !mask).into(),
                Ipv4Addr::from(u32::from(addr) | mask).into(),
            )
        }
        IpAddr::V6(addr) => {
            let mask = u128::MAX.checked_shr(len.into()).unwrap_or(0);
            (
                Ipv6Addr::from(u128::from(addr) & !mask).into(),
                Ipv6Addr::from(u128::from(addr) | mask).into(),
            )
        }
    }
}

fn hostname(s: &str) -> bool {
    s.len() <= 253
        && s.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

impl Default for Network {
    fn default() -> Self {
        Self {
            access: None,
            routes: vec![],
            vlans: vec![],
            ipv6: vec![],
            pools: vec![],
            dns: vec![],
            dnssec: true,
            forwarders: vec![],
            records: vec![],
            ntp_servers: vec![],
            ntp_lan: vec![],
            forwards: vec![],
        }
    }
}
impl Network {
    fn address(&self, c: &RouterConfig, key: &str, v6: bool) -> Result<(IpAddr, u8)> {
        let addr = if v6 {
            self.link(key).and_then(|l| l.address.as_ref())
        } else {
            c.interfaces[key].addresses.first()
        };
        prefix(addr.with_context(|| format!("missing static address for {key}"))?)
    }
    fn link(&self, key: &str) -> Option<&Ipv6Link> {
        self.ipv6.iter().find(|l| l.interface == key)
    }
    pub fn validate(&self, c: &RouterConfig) -> Result<()> {
        let iface = |key: &str| {
            c.interfaces
                .get(key)
                .with_context(|| format!("unknown interface {key}"))
        };
        let lan = |key: &str| -> Result<&InterfaceCfg> {
            let i = iface(key)?;
            ensure!(i.zone == Zone::Lan, "{key} must be a LAN");
            Ok(i)
        };
        if let Some(a) = &self.access {
            a.validate(self, c)?;
        }
        let mut devices = BTreeSet::new();
        for i in c.interfaces.values() {
            ensure!(
                devices.insert(&i.device)
                    && i.device.len() <= 15
                    && i.device != "lo"
                    && !i.fast_path,
                "managed interfaces must be unique and use stateful forwarding"
            );
            for a in &i.addresses {
                prefix(a)?;
            }
        }
        let mut tags = BTreeSet::new();
        let mut children = BTreeSet::new();
        for v in &self.vlans {
            iface(&v.interface)?;
            iface(&v.parent)?;
            ensure!(
                (1..=4094).contains(&v.id)
                    && tags.insert((&v.parent, v.id))
                    && children.insert(&v.interface)
                    && !self.vlans.iter().any(|x| x.interface == v.parent),
                "invalid or duplicate VLAN"
            );
        }
        let mut links = BTreeSet::new();
        let mut delegated = BTreeSet::new();
        for l in &self.ipv6 {
            let i = iface(&l.interface)?;
            ensure!(
                links.insert(&l.interface)
                    && (!l.accept_ra || i.zone == Zone::Wan)
                    && (!l.advertise || i.zone == Zone::Lan),
                "invalid IPv6 link {}",
                l.interface
            );
            if let Some(a) = &l.address {
                let (ip, len) = prefix(a)?;
                ensure!(
                    ip.is_ipv6()
                        && !ip.is_unspecified()
                        && !ip.is_multicast()
                        && (!l.advertise || len == 64),
                    "invalid IPv6 address or RA prefix"
                );
            }
            if let Some(w) = &l.upstream {
                ensure!(
                    l.advertise
                        && self.link(w).is_some_and(|x| x.accept_ra)
                        && delegated.insert((w, l.subnet_id)),
                    "invalid prefix delegation"
                );
            }
            ensure!(
                !l.advertise || l.address.is_some() || l.upstream.is_some(),
                "RA needs a prefix"
            );
        }
        let mut routes = BTreeSet::new();
        for r in &self.routes {
            iface(&r.interface)?;
            let (ip, len) = prefix(&r.destination)?;
            ensure!(
                subnet(ip, len).0 == ip
                    && ip.is_ipv6() == r.gateway.is_ipv6()
                    && !r.gateway.is_unspecified()
                    && !r.gateway.is_multicast()
                    && routes.insert((&r.destination, r.metric)),
                "invalid or duplicate static route {}",
                r.destination
            );
        }
        let mut macs = BTreeSet::new();
        let mut hosts = BTreeSet::new();
        let mut ips = BTreeSet::new();
        for r in &self.records {
            ensure!(
                hostname(&r.hostname)
                    && hosts.insert(r.hostname.to_lowercase())
                    && ips.insert(r.address),
                "invalid or conflicting DNS record"
            );
        }
        let mut ranges = Vec::new();
        let mut pools = BTreeSet::new();
        for p in &self.pools {
            lan(&p.interface)?;
            let v6 = p.start.is_ipv6();
            let (ip, len) = self.address(c, &p.interface, v6)?;
            let (lo, hi) = subnet(ip, len);
            ensure!(
                pools.insert((&p.interface, v6))
                    && p.lease > 0
                    && p.end.is_ipv6() == v6
                    && lo < p.start
                    && p.start <= p.end
                    && p.end < hi
                    && !(p.start..=p.end).contains(&ip)
                    && ranges.iter().all(|&(a, b)| hi < a || lo > b),
                "invalid or overlapping DHCP pool on {}",
                p.interface
            );
            ranges.push((lo, hi));
            if v6 {
                ensure!(
                    p.reservations.is_empty()
                        && self.link(&p.interface).is_some_and(|l| l.advertise),
                    "DHCPv6 needs RA and does not support MAC reservations"
                );
            }
            for r in &p.reservations {
                let a = IpAddr::V4(r.address);
                ensure!(
                    r.mac.len() == 17
                        && r.mac
                            .split(':')
                            .all(|s| s.len() == 2 && s.bytes().all(|b| b.is_ascii_hexdigit()))
                        && macs.insert(r.mac.to_lowercase())
                        && hostname(&r.hostname)
                        && hosts.insert(r.hostname.to_lowercase())
                        && ips.insert(a)
                        && lo < a
                        && a < hi
                        && a != ip
                        && !(p.start..=p.end).contains(&a),
                    "invalid or conflicting DHCP reservation"
                );
            }
        }
        for key in self.dns.iter().chain(&self.ntp_lan) {
            lan(key)?;
            ensure!(
                self.address(c, key, false).is_ok() || self.address(c, key, true).is_ok(),
                "service needs static address on {key}"
            );
        }
        for name in &self.ntp_servers {
            ensure!(
                hostname(name) || name.parse::<IpAddr>().is_ok(),
                "invalid NTP source"
            );
        }
        ensure!(
            self.ntp_lan.is_empty() || !self.ntp_servers.is_empty(),
            "NTP server needs sources"
        );
        let mut ports = BTreeSet::new();
        for f in &self.forwards {
            lan(&f.lan)?;
            let (ip, len) = self.address(c, &f.lan, false)?;
            let (lo, hi) = subnet(ip, len);
            let target = IpAddr::V4(f.target);
            ensure!(
                iface(&f.wan)?.zone == Zone::Wan
                    && matches!(f.protocol.as_str(), "tcp" | "udp")
                    && f.port > 0
                    && f.target_port > 0
                    && ports.insert((&f.wan, &f.protocol, f.port))
                    && lo < target
                    && target < hi
                    && target != ip,
                "invalid or duplicate port forward"
            );
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
