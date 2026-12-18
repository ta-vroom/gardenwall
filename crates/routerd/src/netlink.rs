use crate::types::{RouterConfig, Zone};
use anyhow::{bail, Context, Result};
use futures::stream::TryStreamExt;
use rtnetlink::{
    new_connection,
    packet_route::{
        address::{AddressAttribute, AddressMessage},
        link::{InfoData, InfoKind, InfoVrf, LinkAttribute, LinkFlags, LinkInfo, LinkMessage},
        AddressFamily,
    },
    Handle, LinkUnspec, LinkVrf,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    net::{IpAddr, Ipv4Addr},
};

const BASE_VRF_TABLE_ID: u32 = 1000;

#[derive(Debug, Clone)]
struct LinkSnapshot {
    ifindex: u32,
    master: Option<u32>,
    is_up: bool,
    vrf_table_id: Option<u32>,
}

fn parse_link(msg: &LinkMessage) -> Option<(String, LinkSnapshot)> {
    let mut name: Option<String> = None;
    let mut master: Option<u32> = None;
    let mut vrf_table_id: Option<u32> = None;

    for attr in &msg.attributes {
        match attr {
            LinkAttribute::IfName(n) => name = Some(n.clone()),
            LinkAttribute::Controller(idx) if *idx != 0 => master = Some(*idx),
            LinkAttribute::LinkInfo(infos) => {
                let mut is_vrf = false;
                let mut table_id = None;
                for info in infos {
                    match info {
                        LinkInfo::Kind(InfoKind::Vrf) => is_vrf = true,
                        LinkInfo::Data(InfoData::Vrf(vrf_attrs)) => {
                            for va in vrf_attrs {
                                if let InfoVrf::TableId(id) = va {
                                    table_id = Some(*id);
                                }
                            }
                        }
                        _ => {}
                    }
                }
                if is_vrf {
                    vrf_table_id = table_id;
                }
            }
            _ => {}
        }
    }

    let name = name?;
    Some((
        name,
        LinkSnapshot {
            ifindex: msg.header.index,
            master,
            is_up: msg.header.flags.contains(LinkFlags::Up),
            vrf_table_id,
        },
    ))
}

async fn fetch_links(handle: &Handle) -> Result<BTreeMap<String, LinkSnapshot>> {
    let mut links = BTreeMap::new();
    let mut stream = handle.link().get().execute();
    while let Some(msg) = stream
        .try_next()
        .await
        .context("netlink link dump failed")?
    {
        if let Some((name, snap)) = parse_link(&msg) {
            links.insert(name, snap);
        }
    }
    Ok(links)
}

/// Parse `"a.b.c.d/len"` preserving the host IPv4 address (unlike `parse_cidr` which masks host bits).
fn parse_interface_cidr(s: &str) -> Result<(Ipv4Addr, u8)> {
    let (ip_str, len_str) = s
        .split_once('/')
        .with_context(|| format!("invalid interface CIDR {s:?}"))?;
    let ip: Ipv4Addr = ip_str
        .parse()
        .with_context(|| format!("invalid IPv4 address in {s:?}"))?;
    let prefix_len: u8 = len_str
        .parse()
        .with_context(|| format!("invalid prefix length in {s:?}"))?;
    if prefix_len > 32 {
        bail!("prefix length > 32 in {s:?}");
    }
    Ok((ip, prefix_len))
}

pub(crate) fn extract_ipv4_addr(msg: &AddressMessage) -> Option<(Ipv4Addr, u8)> {
    if msg.header.family != AddressFamily::Inet {
        return None;
    }
    let mut local_ip = None;
    let mut addr_ip = None;
    for attr in &msg.attributes {
        match attr {
            AddressAttribute::Local(IpAddr::V4(ip)) => local_ip = Some(*ip),
            AddressAttribute::Address(IpAddr::V4(ip)) => addr_ip = Some(*ip),
            _ => {}
        }
    }
    local_ip.or(addr_ip).map(|ip| (ip, msg.header.prefix_len))
}

/// Check `net.ipv4.ip_forward` sysctl and log a warning if it is not enabled (`"1"`).
pub async fn check_ip_forward() -> bool {
    match tokio::fs::read_to_string("/proc/sys/net/ipv4/ip_forward").await {
        Ok(val) => {
            let trimmed = val.trim();
            if trimmed != "1" {
                tracing::warn!(
                    "net.ipv4.ip_forward is {:?} (expected \"1\"); IPv4 routing will not forward packets",
                    trimmed
                );
                false
            } else {
                true
            }
        }
        Err(e) => {
            tracing::warn!("unable to read /proc/sys/net/ipv4/ip_forward: {e}");
            false
        }
    }
}

/// Reconcile VRF master devices, interface enslavement, link state, and IPv4 addresses via rtnetlink.
/// Returns a mapping of Linux device name -> interface index (`ifindex`).
pub async fn reconcile_interfaces(cfg: &RouterConfig) -> Result<BTreeMap<String, u32>> {
    let (connection, handle, _) = new_connection().context("failed to open rtnetlink socket")?;
    let conn_task = tokio::spawn(connection);

    let result = reconcile_with_handle(&handle, cfg).await;
    conn_task.abort();
    result
}

async fn reconcile_with_handle(
    handle: &Handle,
    cfg: &RouterConfig,
) -> Result<BTreeMap<String, u32>> {
    let mut links = fetch_links(handle).await?;

    // 1. Ensure all configured VRF master devices exist with deterministic table IDs starting at 1000.
    let desired_vrfs: BTreeSet<String> = cfg
        .interfaces
        .values()
        .filter_map(|iface| iface.vrf.clone())
        .collect();

    if !desired_vrfs.is_empty() {
        let mut used_tables: BTreeSet<u32> = links
            .values()
            .filter_map(|snap| snap.vrf_table_id)
            .collect();
        let mut next_table = BASE_VRF_TABLE_ID;
        let mut created_any = false;

        for vrf_name in &desired_vrfs {
            if let Some(existing) = links.get(vrf_name) {
                if !existing.is_up {
                    handle
                        .link()
                        .set(LinkUnspec::new_with_index(existing.ifindex).up().build())
                        .execute()
                        .await
                        .with_context(|| format!("failed to bring VRF {vrf_name} up"))?;
                }
                continue;
            }

            while used_tables.contains(&next_table) {
                next_table += 1;
            }
            let table_id = next_table;
            used_tables.insert(table_id);
            next_table += 1;

            handle
                .link()
                .add(LinkVrf::new(vrf_name, table_id).up().build())
                .execute()
                .await
                .with_context(|| {
                    format!("failed to create VRF {vrf_name} with table {table_id}")
                })?;
            created_any = true;
        }

        if created_any {
            links = fetch_links(handle).await?;
        }
    }

    // 2. Reconcile each configured interface (enslavement, link up, IPv4 addresses).
    let mut ifindex_map = BTreeMap::new();
    for (logical_name, iface) in &cfg.interfaces {
        let snap = links.get(&iface.device).with_context(|| {
            format!(
                "configured device {:?} (for interface {:?}) does not exist",
                iface.device, logical_name
            )
        })?;
        let ifindex = snap.ifindex;
        ifindex_map.insert(iface.device.clone(), ifindex);

        let target_master = match &iface.vrf {
            Some(vrf_name) => {
                let vrf_snap = links.get(vrf_name).with_context(|| {
                    format!("VRF master device {vrf_name:?} missing after creation")
                })?;
                Some(vrf_snap.ifindex)
            }
            None => None,
        };

        // Reconcile VRF enslavement and admin UP state.
        match target_master {
            Some(vrf_idx) if snap.master != Some(vrf_idx) => {
                handle
                    .link()
                    .set(
                        LinkUnspec::new_with_index(ifindex)
                            .controller(vrf_idx)
                            .up()
                            .build(),
                    )
                    .execute()
                    .await
                    .with_context(|| {
                        format!(
                            "failed to enslave {} (ifindex={ifindex}) to VRF master ifindex={vrf_idx}",
                            iface.device
                        )
                    })?;
            }
            None if snap.master.is_some() => {
                handle
                    .link()
                    .set(
                        LinkUnspec::new_with_index(ifindex)
                            .nocontroller()
                            .up()
                            .build(),
                    )
                    .execute()
                    .await
                    .with_context(|| {
                        format!("failed to detach {} from VRF master", iface.device)
                    })?;
            }
            _ if !snap.is_up => {
                handle
                    .link()
                    .set(LinkUnspec::new_with_index(ifindex).up().build())
                    .execute()
                    .await
                    .with_context(|| format!("failed to bring link {} up", iface.device))?;
            }
            _ => {}
        }

        // An unnumbered WAN leaves IPv4 ownership to networkd (DHCP).
        if iface.zone == Zone::Wan && iface.addresses.is_empty() {
            continue;
        }
        // Reconcile IPv4 addresses: add missing, remove stale.
        let desired_addrs: BTreeSet<(Ipv4Addr, u8)> = iface
            .addresses
            .iter()
            .map(|c| parse_interface_cidr(c))
            .collect::<Result<_>>()?;

        let mut present_addrs = BTreeSet::new();
        let mut stale_msgs = Vec::new();

        let mut addr_stream = handle
            .address()
            .get()
            .set_link_index_filter(ifindex)
            .execute();
        while let Some(addr_msg) = addr_stream
            .try_next()
            .await
            .with_context(|| format!("failed listing addresses on {}", iface.device))?
        {
            if let Some(pair) = extract_ipv4_addr(&addr_msg) {
                if desired_addrs.contains(&pair) {
                    present_addrs.insert(pair);
                } else {
                    stale_msgs.push(addr_msg);
                }
            }
        }

        for (ip, prefix_len) in desired_addrs.difference(&present_addrs) {
            handle
                .address()
                .add(ifindex, IpAddr::V4(*ip), *prefix_len)
                .execute()
                .await
                .with_context(|| format!("failed to add {ip}/{prefix_len} to {}", iface.device))?;
        }

        for stale in stale_msgs {
            handle
                .address()
                .del(stale)
                .execute()
                .await
                .with_context(|| format!("failed to remove stale address from {}", iface.device))?;
        }
    }

    // 3. Warn if kernel IPv4 forwarding is disabled.
    check_ip_forward().await;

    Ok(ifindex_map)
}

pub async fn check_interfaces(cfg: &RouterConfig) -> Result<()> {
    let (connection, handle, _) = new_connection()?;
    let task = tokio::spawn(connection);
    let result = async {
        let links = fetch_links(&handle).await?;
        for iface in cfg.interfaces.values() {
            let name = &iface.device;
            let link = links.get(name).with_context(|| format!("{name} missing"))?;
            let master = iface
                .vrf
                .as_ref()
                .map(|v| links.get(v).map(|l| l.ifindex).context("VRF missing"))
                .transpose()?;
            if !link.is_up || link.master != master {
                bail!("{name} link state or VRF differs");
            }
            // An unnumbered WAN leaves IPv4 ownership to networkd (DHCP).
            if iface.zone == Zone::Wan && iface.addresses.is_empty() {
                continue;
            }
            let mut addresses = handle
                .address()
                .get()
                .set_link_index_filter(link.ifindex)
                .execute();
            let mut actual = BTreeSet::new();
            while let Some(msg) = addresses.try_next().await? {
                if let Some(addr) = extract_ipv4_addr(&msg) {
                    actual.insert(addr);
                }
            }
            let wanted = iface
                .addresses
                .iter()
                .map(|a| parse_interface_cidr(a))
                .collect::<Result<BTreeSet<_>>>()?;
            if wanted != actual {
                bail!("{name} IPv4 addresses differ");
            }
        }
        Ok(())
    }
    .await;
    task.abort();
    result
}

pub(crate) async fn watch(wake: &tokio::sync::Notify) -> Result<()> {
    use futures::StreamExt;
    use rtnetlink::MulticastGroup::{Ipv4Ifaddr, Ipv4Route, Ipv6Ifaddr, Ipv6Route, Link};
    let (driver, _handle, mut events) =
        rtnetlink::new_multicast_connection(&[Link, Ipv4Ifaddr, Ipv6Ifaddr, Ipv4Route, Ipv6Route])?;
    wake.notify_one();
    tokio::select! {
        _=driver=>bail!("routing socket closed"),
        _=async{while events.next().await.is_some(){wake.notify_one();}}=>bail!("routing event stream ended"),
    }
}
