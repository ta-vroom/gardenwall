use super::{prefix, Network, RouterConfig, StaticRoute};
use crate::health::Checks;
use anyhow::{Context, Result};
use futures::TryStreamExt;
use rtnetlink::{
    packet_route::{
        address::AddressAttribute,
        link::{InfoData, InfoVlan, LinkAttribute, LinkInfo, LinkMessage},
        route::{RouteAddress, RouteAttribute as Attr, RouteMessage},
        AddressFamily,
    },
    Handle,
};
use std::{collections::HashMap, net::IpAddr};

pub(super) fn connect() -> Result<Handle> {
    let (connection, h, _) = rtnetlink::new_connection()?;
    tokio::spawn(connection);
    Ok(h)
}

fn family(ip: IpAddr) -> AddressFamily {
    if ip.is_ipv4() {
        AddressFamily::Inet
    } else {
        AddressFamily::Inet6
    }
}

fn matches_route(row: &RouteMessage, r: &StaticRoute, index: u32) -> bool {
    let Ok((ip, len)) = prefix(&r.destination) else {
        return false;
    };
    if row.header.address_family != family(ip) || row.header.destination_prefix_length != len {
        return false;
    }
    let mut table = u32::from(row.header.table);
    let mut metric = 0;
    let mut dst = None;
    for attr in &row.attributes {
        match attr {
            Attr::Table(t) => table = *t,
            Attr::Priority(m) => metric = *m,
            Attr::Destination(addr) => dst = Some(addr),
            _ => (),
        }
    }
    let expected = if r.gateway.is_ipv6() && r.metric == 0 {
        1024
    } else {
        r.metric
    };
    table == 254
        && metric == expected
        && dst.map_or(len == 0, |a| *a == RouteAddress::from(ip))
        && row.attributes.contains(&Attr::Oif(index))
        && row.attributes.contains(&Attr::Gateway(r.gateway.into()))
}

fn vlan_matches(row: &LinkMessage, parent: u32, id: u16) -> bool {
    row.attributes.contains(&LinkAttribute::Link(parent)) && row.attributes.iter().any(|attr|
        matches!(attr,LinkAttribute::LinkInfo(infos) if infos.iter().any(|info|
            matches!(info,LinkInfo::Data(InfoData::Vlan(data)) if data.contains(&InfoVlan::Id(id))))))
}

async fn check(n: &Network, c: &RouterConfig, errors: &mut Checks) -> Result<()> {
    if n.routes.is_empty() && n.vlans.is_empty() && n.ipv6.iter().all(|l| l.address.is_none()) {
        return Ok(());
    }
    let h = connect()?;
    let mut links = HashMap::new();
    let mut stream = h.link().get().execute();
    while let Some(row) = stream.try_next().await? {
        if let Some(name) = row.attributes.iter().find_map(|a| {
            if let LinkAttribute::IfName(name) = a {
                Some(name.clone())
            } else {
                None
            }
        }) {
            links.insert(name, row);
        }
    }
    let dev = |name: &str| &c.interfaces[name].device;
    let index = |name: &str| links.get(dev(name)).map(|l| l.header.index);
    for v in &n.vlans {
        if !index(&v.parent).is_some_and(|parent| {
            links
                .get(dev(&v.interface))
                .is_some_and(|row| vlan_matches(row, parent, v.id))
        }) {
            errors.insert(
                format!("VLAN {}", v.interface),
                format!("Expected ID {} on {}", v.id, dev(&v.parent)),
            );
        }
    }
    if n.ipv6.iter().any(|l| l.address.is_some()) {
        let rows: Vec<_> = h.address().get().execute().try_collect().await?;
        for l in &n.ipv6 {
            let Some(address) = &l.address else { continue };
            let (ip, len) = prefix(address)?;
            if !rows.iter().any(|row| {
                Some(row.header.index) == index(&l.interface)
                    && row.header.prefix_len == len
                    && (row.attributes.contains(&AddressAttribute::Address(ip))
                        || row.attributes.contains(&AddressAttribute::Local(ip)))
            }) {
                errors.insert(
                    format!("IPv6 {}", l.interface),
                    format!("Missing {address}"),
                );
            }
        }
    }
    for af in [AddressFamily::Inet, AddressFamily::Inet6] {
        if !n.routes.iter().any(|r| family(r.gateway) == af) {
            continue;
        }
        let mut req = RouteMessage::default();
        req.header.address_family = af;
        let rows: Vec<_> = h.route().get(req).execute().try_collect().await?;
        for r in n.routes.iter().filter(|r| family(r.gateway) == af) {
            if !index(&r.interface)
                .is_some_and(|idx| rows.iter().any(|row| matches_route(row, r, idx)))
            {
                errors.insert(
                    format!("route {} metric {}", r.destination, r.metric),
                    format!("Expected via {} on {}", r.gateway, dev(&r.interface)),
                );
            }
        }
    }
    Ok(())
}

pub(super) async fn inspect(n: &Network, c: &RouterConfig, errors: &mut Checks) {
    if let Err(e) = check(n, c, errors).await {
        errors.insert("routing".into(), format!("Cannot read kernel state: {e}"));
    }
}

fn address(a: &RouteAddress) -> Option<IpAddr> {
    match a {
        RouteAddress::Inet(ip) => Some((*ip).into()),
        RouteAddress::Inet6(ip) => Some((*ip).into()),
        _ => None,
    }
}
pub(super) async fn lookup(ip: IpAddr) -> Result<String> {
    use std::fmt::Write;
    let h = connect()?;
    let mut req = RouteMessage::default();
    req.header.address_family = family(ip);
    req.header.destination_prefix_length = if ip.is_ipv4() { 32 } else { 128 };
    req.attributes.push(Attr::Destination(ip.into()));
    let row = h
        .route()
        .get(req)
        .execute()
        .try_next()
        .await?
        .context("no route")?;
    let mut result = ip.to_string();
    for attr in row.attributes {
        match attr {
            Attr::Gateway(a) => {
                if let Some(gw) = address(&a) {
                    write!(result, " via {gw}")?
                }
            }
            Attr::PrefSource(a) => {
                if let Some(src) = address(&a) {
                    write!(result, " src {src}")?
                }
            }
            Attr::Oif(i) => {
                let link = h
                    .link()
                    .get()
                    .match_index(i)
                    .execute()
                    .try_next()
                    .await?
                    .context("missing output interface")?;
                for a in link.attributes {
                    if let LinkAttribute::IfName(name) = a {
                        write!(result, " dev {name}")?
                    }
                }
            }
            Attr::Priority(m) => write!(result, " metric {m}")?,
            _ => (),
        }
    }
    Ok(result)
}

#[test]
fn kernel_route_forms() {
    for (dest, via, metric) in [("::/0", "fd00::1", 1024), ("10.1.1.1/32", "10.0.0.1", 0)] {
        let r = StaticRoute {
            interface: "wan".into(),
            destination: dest.into(),
            gateway: via.parse().unwrap(),
            metric: 0,
        };
        let (ip, len) = prefix(dest).unwrap();
        let mut row = RouteMessage::default();
        row.header.address_family = family(ip);
        row.header.destination_prefix_length = len;
        row.header.table = 254;
        row.attributes = vec![
            Attr::Gateway(r.gateway.into()),
            Attr::Oif(2),
            Attr::Priority(metric),
        ];
        if len > 0 {
            row.attributes.push(Attr::Destination(ip.into()))
        }
        assert!(matches_route(&row, &r, 2));
        assert!(!matches_route(&row, &r, 3));
        row.attributes.push(Attr::Table(1234));
        assert!(!matches_route(&row, &r, 2));
    }
}
