use super::*;
use crate::health::{run, Checks};
use crate::systemd::{Action, Unit};
use std::{io::Write, path::Path, time::Duration};
use tokio::{fs, process::Command};

const DIR: &str = "/run/systemd/network";
const BASE: &str = "/run/gardenwall-bootstrap";

struct Service {
    unit: Unit,
    path: &'static str,
    content: Option<String>,
    check: &'static [&'static str],
}
fn services(n: &Network, c: &RouterConfig) -> [Service; 4] {
    [
        Service {
            unit: Unit::Unbound,
            path: "/etc/unbound/conf.d/gardenwall.conf",
            content: Some(n.unbound(c)),
            check: &["unbound-checkconf"],
        },
        Service {
            unit: Unit::Chrony,
            path: "/etc/chrony.conf",
            content: (!n.ntp_servers.is_empty()).then(|| n.chrony(c)),
            check: &["chronyd", "-p", "-f"],
        },
        Service {
            unit: Unit::Kea4,
            path: "/etc/kea/kea-dhcp4.conf",
            content: n.kea(c, false),
            check: &["kea-dhcp4", "-t"],
        },
        Service {
            unit: Unit::Kea6,
            path: "/etc/kea/kea-dhcp6.conf",
            content: n.kea(c, true),
            check: &["kea-dhcp6", "-t"],
        },
    ]
}

async fn validate_services(n: &Network, c: &RouterConfig, kea: bool) -> Result<()> {
    for svc in services(n, c)
        .into_iter()
        .filter(|s| matches!(s.unit, Unit::Kea4 | Unit::Kea6) == kea)
    {
        if let Some(body) = svc.content {
            let mut file = tempfile::NamedTempFile::new()?;
            file.write_all(body.as_bytes())?;
            run(Command::new(svc.check[0])
                .args(&svc.check[1..])
                .arg(file.path()))
            .await?;
        }
    }
    Ok(())
}

pub async fn preflight(c: &RouterConfig) -> Result<()> {
    let Some(n) = &c.network else { return Ok(()) };
    access::invoke(c, "check").await?;
    validate_services(n, c, false).await?;
    if n.vlans.is_empty() {
        validate_services(n, c, true).await?;
    }
    for key in n.virtual_links() {
        let dev = &c.interfaces[key].device;
        ensure!(
            !Path::new("/sys/class/net").join(dev).exists()
                || Path::new(DIR).join(format!("05-gw-{dev}.netdev")).is_file(),
            "refusing to take over existing device {dev}"
        );
    }
    Ok(())
}

// Replace a complete file, keeping package ownership and SELinux labels.
pub(crate) async fn install(path: &Path, body: &str) -> Result<bool> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    if fs::read_to_string(path).await.is_ok_and(|s| s == body) {
        return Ok(false);
    }
    let mut tmp = tempfile::NamedTempFile::new_in(path.parent().unwrap())?;
    tmp.write_all(body.as_bytes())?;
    if let Ok(meta) = fs::metadata(path).await {
        std::os::unix::fs::chown(tmp.path(), Some(meta.uid()), Some(meta.gid()))?;
        tmp.as_file().set_permissions(meta.permissions())?;
    } else {
        tmp.as_file()
            .set_permissions(std::fs::Permissions::from_mode(0o644))?;
    }
    tmp.persist(path)?;
    if path.starts_with("/etc") {
        run(Command::new("restorecon").arg(path)).await?;
    }
    Ok(true)
}

pub async fn links(c: &RouterConfig) -> Result<()> {
    let dir = Path::new(DIR);
    let base = Path::new(BASE);
    if c.network.is_none() && !base.exists() {
        return Ok(());
    }
    fs::create_dir_all(dir).await?;
    if !base.exists() {
        let tmp = tempfile::tempdir_in("/run")?;
        for svc in services(c.network.as_ref().unwrap(), c) {
            let original = fs::read(svc.path).await?;
            fs::write(
                tmp.path()
                    .join(svc.unit.name().trim_end_matches(".service")),
                original,
            )
            .await?;
        }
        fs::rename(tmp.path(), base).await?;
    }
    let mut changed = access::invoke(c, "prepare").await?;
    let files = c.network.as_ref().map(|n| n.units(c)).unwrap_or_default();
    let mut entries = fs::read_dir(dir).await?;
    while let Some(entry) = entries.next_entry().await? {
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.ends_with(".key") {
            continue;
        }
        let Some(rest) = name.strip_prefix("05-gw-") else {
            continue;
        };
        if let Some(body) = files.get(&name) {
            if fs::read_to_string(entry.path()).await? == *body {
                continue;
            }
        }
        if let Some(dev) = rest.strip_suffix(".netdev") {
            if Path::new("/sys/class/net").join(dev).exists() {
                access::remove_virtual(dev).await?;
            }
        }
        if !files.contains_key(&name) {
            fs::remove_file(entry.path()).await?;
            changed = true;
        }
    }
    for (name, body) in files {
        changed |= install(&dir.join(name), &body).await?;
    }
    if c.network.is_none() {
        run(&mut Command::new("/usr/libexec/gardenwall-network")).await?;
    }
    if changed {
        crate::systemd::reload_network().await?;
    }
    if let Some(n) = &c.network {
        for key in n.virtual_links() {
            let dev = &c.interfaces[key].device;
            tokio::time::timeout(Duration::from_secs(5), async {
                while !Path::new("/sys/class/net").join(dev).exists() {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            })
            .await
            .with_context(|| format!("waiting for VLAN {dev}"))?;
        }
        // Kea checks for real devices even in -t mode. A failed check here
        // triggers the normal transaction restore, including VLAN removal.
        if !n.vlans.is_empty() {
            validate_services(n, c, true).await?;
        }
    }
    Ok(())
}

pub async fn sync(c: &RouterConfig) -> Result<()> {
    let base = Path::new(BASE);
    if !base.exists() {
        return Ok(());
    }
    access::invoke(c, "sync").await?;
    let mut units = if let Some(n) = &c.network {
        services(n, c)
    } else {
        let mut original = services(&Network::default(), c);
        for svc in &mut original {
            svc.content = if svc.unit == Unit::Kea6 {
                None
            } else {
                Some(
                    fs::read_to_string(base.join(svc.unit.name().trim_end_matches(".service")))
                        .await?,
                )
            };
        }
        original
    };
    for svc in &mut units {
        if let Some(body) = &svc.content {
            if install(Path::new(svc.path), body).await? || !svc.unit.active().await? {
                svc.unit.apply(Action::Restart).await?;
            }
        } else if svc.unit.active().await? {
            svc.unit.apply(Action::Stop).await?;
        }
    }
    Ok(())
}

pub async fn inspect(c: &RouterConfig, errors: &mut Checks) {
    if let Some(n) = &c.network {
        super::drift::inspect(n, c, errors).await;
        for (name, body) in n.units(c) {
            if !fs::read_to_string(Path::new(DIR).join(&name))
                .await
                .is_ok_and(|s| s == body)
            {
                errors.insert(name, "networkd configuration drift".into());
            }
        }
        if let Some(a) = &n.access {
            for (unit, enabled) in [
                (Unit::Pppoe, a.pppoe.is_some()),
                (Unit::DdnsTimer, a.ddns.is_some()),
            ] {
                if !matches!(unit.active().await, Ok(active) if active==enabled) {
                    errors.insert(
                        unit.name().into(),
                        "Unexpected or unreadable service state".into(),
                    );
                }
            }
        }
        for svc in services(n, c) {
            if !matches!(svc.unit.active().await, Ok(active) if active==svc.content.is_some())
                || (svc.content.is_some() && fs::read_to_string(svc.path).await.ok() != svc.content)
            {
                errors.insert(
                    svc.unit.name().into(),
                    "Service state or configuration drift".into(),
                );
            }
        }
    }
}

/// Show the exact runtime files without applying them or requiring privileges.
pub fn preview(c: &RouterConfig) -> std::collections::BTreeMap<String, Option<String>> {
    let mut files = std::collections::BTreeMap::new();
    if let Some(n) = &c.network {
        for (name, body) in n.units(c) {
            files.insert(format!("{DIR}/{name}"), Some(body));
        }
        for svc in services(n, c) {
            files.insert(svc.path.to_owned(), svc.content);
        }
    }
    files
}
