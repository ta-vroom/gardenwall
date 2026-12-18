use super::*;
use crate::health::run;
use std::{
    io::{Seek, Write},
    net::SocketAddr,
    path::Path,
};
use tokio::process::Command;

model!(Peer {
    public_key: String,
    allowed_ips: Vec<String>,
    endpoint: Option<SocketAddr>,
    keepalive: u16
});
model!(Tunnel {
    interface: String,
    wan: String,
    private_key: String,
    port: u16,
    peers: Vec<Peer>,
    lan_access: Vec<String>
});
model!(Broadband {
    interface: String,
    username: String,
    password: String
});
model!(DynamicDns {
    interface: String,
    hostname: String,
    zone: String,
    server: IpAddr,
    key: String,
    ttl: u32
});
model!(Shaper {
    interface: String,
    upload_kbps: u32,
    download_kbps: u32
});
model!(Access {
    wireguard: Option<Tunnel>,
    pppoe: Option<Broadband>,
    ddns: Option<DynamicDns>,
    sqm: Option<Shaper>
});

fn secret(id: &str) -> Result<()> {
    ensure!(
        (1..=32).contains(&id.len())
            && id
                .bytes()
                .all(|x| x.is_ascii_alphanumeric() || matches!(x, b'-' | b'_')),
        "invalid secret name"
    );
    Ok(())
}

impl Access {
    pub(super) fn validate(&self, n: &Network, c: &RouterConfig) -> Result<()> {
        let zone = |key: &str, z: Zone| {
            c.interfaces
                .get(key)
                .is_some_and(|i| i.zone == z && i.vrf.is_none())
        };
        let wan = |key: &str| zone(key, Zone::Wan);
        if let Some(w) = &self.wireguard {
            secret(&w.private_key)?;
            ensure!(
                wan(&w.wan)
                    && zone(&w.interface, Zone::Lan)
                    && w.interface != "lan0"
                    && !w.peers.is_empty()
                    && w.port > 0,
                "WireGuard needs a separate LAN tunnel and WAN"
            );
            ensure!(
                !n.vlans
                    .iter()
                    .any(|v| v.interface == w.interface || v.parent == w.interface)
                    && !n.pools.iter().any(|p| p.interface == w.interface)
                    && !n
                        .ipv6
                        .iter()
                        .any(|l| l.interface == w.interface && l.advertise),
                "WireGuard cannot carry VLANs, DHCP or router advertisements"
            );
            ensure!(
                !n.forwards
                    .iter()
                    .any(|f| f.wan == w.wan && f.port == w.port && f.protocol == "udp"),
                "WireGuard port already forwarded"
            );
            ensure!(
                w.lan_access
                    .iter()
                    .all(|k| k != &w.interface && zone(k, Zone::Lan)),
                "invalid VPN LAN access"
            );
            let mut keys = BTreeSet::new();
            let mut ranges = Vec::new();
            for p in &w.peers {
                let k = p.public_key.as_bytes();
                ensure!(
                    k.len() == 44
                        && k[43] == b'='
                        && k[..43]
                            .iter()
                            .all(|x| x.is_ascii_alphanumeric() || matches!(x, b'+' | b'/'))
                        && keys.insert(k)
                        && !p.allowed_ips.is_empty()
                        && p.endpoint.is_none_or(|e| e.port() != 0),
                    "invalid or duplicate WireGuard peer"
                );
                for cidr in &p.allowed_ips {
                    let (ip, len) = prefix(cidr)?;
                    let (lo, hi) = subnet(ip, len);
                    ensure!(
                        len > 0 && lo == ip && ranges.iter().all(|&(a, b)| hi < a || lo > b),
                        "invalid, overlapping or default VPN route"
                    );
                    ranges.push((lo, hi));
                }
            }
        }
        if let Some(p) = &self.pppoe {
            secret(&p.password)?;
            ensure!(
                wan(&p.interface)
                    && c.interfaces[&p.interface].addresses.is_empty()
                    && !n.ipv6.iter().any(|l| l.interface == p.interface)
                    && !n.routes.iter().any(|r| r.interface == p.interface)
                    && (1..=128).contains(&p.username.len())
                    && p.username
                        .bytes()
                        .all(|x| x.is_ascii_graphic() && !matches!(x, b'"' | b'\\')),
                "PPPoE needs an unnumbered WAN and a valid username"
            );
        }
        if let Some(d) = &self.ddns {
            secret(&d.key)?;
            ensure!(
                wan(&d.interface)
                    && hostname(&d.hostname)
                    && hostname(&d.zone)
                    && (d.hostname == d.zone || d.hostname.ends_with(&format!(".{}", d.zone)))
                    && (60..=86400).contains(&d.ttl),
                "invalid dynamic DNS WAN, name, zone or TTL"
            );
        }
        if let Some(s) = &self.sqm {
            ensure!(
                wan(&s.interface)
                    && [s.upload_kbps, s.download_kbps]
                        .iter()
                        .all(|v| (64..=100_000_000).contains(v)),
                "invalid SQM WAN or bandwidth"
            );
        }
        ensure!(
            !c.interfaces
                .values()
                .any(|i| matches!(i.device.as_str(), "gwppp0" | "gwifb0")
                    || i.device.starts_with('-')),
            "reserved or invalid device name"
        );
        Ok(())
    }
}

impl Network {
    pub(crate) fn tunnel(&self) -> Option<&Tunnel> {
        self.access.as_ref()?.wireguard.as_ref()
    }
    pub(crate) fn ppp(&self, key: &str) -> bool {
        self.access
            .as_ref()
            .and_then(|a| a.pppoe.as_ref())
            .is_some_and(|p| p.interface == key)
    }
    pub(crate) fn wan_device<'a>(&self, c: &'a RouterConfig, key: &str) -> &'a str {
        if self.ppp(key) {
            "gwppp0"
        } else {
            &c.interfaces[key].device
        }
    }
    pub(super) fn virtual_links(&self) -> impl Iterator<Item = &String> {
        self.vlans
            .iter()
            .map(|v| &v.interface)
            .chain(self.tunnel().map(|w| &w.interface))
    }
    pub(super) fn tunnel_unit(&self, c: &RouterConfig) -> Option<(String, String)> {
        let w = self.tunnel()?;
        let dev = &c.interfaces[&w.interface].device;
        let mut text=format!("[NetDev]\nName={dev}\nKind=wireguard\n[WireGuard]\nPrivateKeyFile=/run/systemd/network/05-gw-{}.key\nListenPort={}\nRouteTable=main\n",w.private_key,w.port);
        for peer in &w.peers {
            text += &format!(
                "[WireGuardPeer]\nPublicKey={}\nAllowedIPs={}\nPersistentKeepalive={}\n",
                peer.public_key,
                peer.allowed_ips.join(","),
                peer.keepalive
            );
            if let Some(addr) = peer.endpoint {
                text += &format!("Endpoint={addr}\n");
            }
        }
        Some((format!("05-gw-{dev}.netdev"), text))
    }
}

// Pass only non-secret parameters. Credential files stay out of snapshots and logs.
pub(super) async fn invoke(c: &RouterConfig, phase: &str) -> Result<bool> {
    let n = c.network.as_ref();
    let access = n.and_then(|n| n.access.as_ref());
    if access.is_none() && !Path::new("/run/gardenwall-access").exists() {
        return Ok(false);
    }
    let mut file = tempfile::tempfile()?;
    let devices = c
        .interfaces
        .iter()
        .map(|(name, i)| (name, &i.device))
        .collect::<std::collections::BTreeMap<_, _>>();
    write!(
        file,
        "{}",
        serde_json::json!({"access":access,"devices":devices})
    )?;
    file.rewind()?;
    use crate::systemd::{Action, Unit};
    let ppp = access.is_some_and(|a| a.pppoe.is_some());
    let ddns = access.is_some_and(|a| a.ddns.is_some());
    if phase != "check" && !ppp && Unit::Pppoe.active().await? {
        Unit::Pppoe.apply(Action::Stop).await?;
    }
    if phase == "sync" {
        if !ddns && Unit::DdnsTimer.active().await? {
            Unit::DdnsTimer.apply(Action::Stop).await?;
        }
        if access.is_some_and(|a| a.sqm.is_some()) {
            sync_ifb(true).await?;
        }
    }
    let output = run(Command::new("/usr/libexec/gardenwall-access")
        .arg(phase)
        .stdin(file))
    .await?;
    if phase == "sync" {
        #[derive(Deserialize)]
        struct Changes {
            ppp: bool,
            ddns: bool,
        }
        let changed: Changes = serde_json::from_slice(&output)?;
        if !access.is_some_and(|a| a.sqm.is_some()) {
            sync_ifb(false).await?;
        }
        for (unit, enabled, updated) in [
            (Unit::Pppoe, ppp, changed.ppp),
            (Unit::DdnsTimer, ddns, changed.ddns),
        ] {
            if enabled {
                if updated {
                    unit.apply(Action::Restart).await?;
                } else if !unit.active().await? {
                    unit.apply(Action::Start).await?;
                }
            }
        }
    }
    Ok(phase == "prepare" && serde_json::from_slice::<bool>(&output)?)
}

use futures::TryStreamExt;
use rtnetlink::packet_route::{
    address::AddressScope,
    link::{InfoKind, LinkAttribute, LinkFlags, LinkInfo},
};

async fn sync_ifb(enabled: bool) -> Result<()> {
    use tokio::fs;
    const NAME: &str = "gwifb0";
    let owned = Path::new("/run/gardenwall-access/ifb");
    if !enabled && !owned.exists() {
        return Ok(());
    }
    let h = super::drift::connect()?;
    let link = find_link(&h, NAME).await?;
    if let Some(row) = link {
        ensure!(row.attributes.iter().any(|a|matches!(a,LinkAttribute::LinkInfo(infos) if infos.contains(&LinkInfo::Kind(InfoKind::Ifb)))),"gwifb0 is not an IFB");
        ensure!(
            owned.exists() || Path::new("/run/gardenwall-access/sqm").exists(),
            "unmanaged gwifb0"
        );
        if !enabled {
            h.link().del(row.header.index).execute().await?;
        } else if !row.header.flags.contains(LinkFlags::Up) {
            h.link()
                .set(
                    rtnetlink::LinkUnspec::new_with_index(row.header.index)
                        .up()
                        .build(),
                )
                .execute()
                .await?;
        }
    } else if enabled {
        h.link()
            .add(rtnetlink::LinkIfb::new(NAME).up().build())
            .execute()
            .await?;
        // A recreated IFB has lost its queues. Force the helper to reinstall them.
        let sqm = Path::new("/run/gardenwall-access/sqm");
        if sqm.exists() {
            fs::remove_file(sqm).await?;
        }
    }
    if enabled {
        fs::write(owned, b"").await?;
    } else {
        fs::remove_file(owned).await?;
    }
    Ok(())
}

/// Timer entry point. Prefer IFA_LOCAL for point-to-point WANs.
pub async fn publish_ddns() -> Result<()> {
    #[derive(Deserialize)]
    struct Profile {
        device: String,
    }
    let path = Path::new("/run/gardenwall-access/ddns");
    if !path.exists() {
        return Ok(());
    }
    let profile: Profile = serde_json::from_slice(&tokio::fs::read(path).await?)?;
    let h = super::drift::connect()?;
    let Some(link) = find_link(&h, &profile.device).await? else {
        return Ok(());
    };
    let mut addresses = h
        .address()
        .get()
        .set_link_index_filter(link.header.index)
        .execute();
    while let Some(row) = addresses.try_next().await? {
        if row.header.scope != AddressScope::Universe {
            continue;
        }
        if let Some((ip, _)) = crate::netlink::extract_ipv4_addr(&row) {
            run(Command::new("/usr/libexec/gardenwall-access")
                .arg("ddns")
                .arg(ip.to_string()))
            .await?;
            break;
        }
    }
    Ok(())
}

async fn find_link(
    h: &rtnetlink::Handle,
    name: &str,
) -> Result<Option<rtnetlink::packet_route::link::LinkMessage>> {
    let mut stream = h.link().get().execute();
    while let Some(row) = stream.try_next().await? {
        if row
            .attributes
            .iter()
            .any(|a| matches!(a,LinkAttribute::IfName(n) if n==name))
        {
            return Ok(Some(row));
        }
    }
    Ok(None)
}

/// network1 exposes Reload, but link removal is an RTM_DELLINK operation.
pub(super) async fn remove_virtual(name: &str) -> Result<()> {
    let h = super::drift::connect()?;
    if let Some(row) = find_link(&h, name).await? {
        let virtual_link=row.attributes.iter().any(|a|matches!(a, LinkAttribute::LinkInfo(infos)
            if infos.iter().any(|i|matches!(i,LinkInfo::Kind(InfoKind::Vlan | InfoKind::Wireguard)))));
        ensure!(virtual_link, "refusing to delete unexpected device {name}");
        h.link().del(row.header.index).execute().await?;
    }
    Ok(())
}
