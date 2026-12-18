use crate::{
    frr, netlink, nftables, system,
    types::{DataplaneTelemetry, RouterConfig},
};
use anyhow::{bail, Result};
use std::{
    collections::{BTreeMap, BTreeSet},
    io::Write,
    path::Path,
    time::Duration,
};
use tokio::process::Command;

#[derive(Debug)]
pub(crate) struct PreflightError;

impl std::fmt::Display for PreflightError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("preflight rejected configuration before applying changes")
    }
}

pub type Checks = BTreeMap<String, String>;

pub(crate) async fn run(command: &mut Command) -> Result<Vec<u8>> {
    let out = tokio::time::timeout(Duration::from_secs(10), command.kill_on_drop(true).output())
        .await??;
    if !out.status.success() {
        bail!(
            "{command:?} failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(out.stdout)
}

pub async fn preflight(cfg: &RouterConfig, validate_frr: bool) -> Result<()> {
    cfg.validate()?;
    crate::network::apply::preflight(cfg).await?;
    nftables::run_nft(cfg, true).await?;
    if validate_frr {
        let mut frr_file = tempfile::NamedTempFile::new()?;
        frr_file.write_all(frr::render_frr_config(cfg).as_bytes())?;
        run(Command::new("vtysh")
            .args(["-C", "-f"])
            .arg(frr_file.path()))
        .await?;
    }
    if cfg.system.ssh.enabled {
        let mut ssh = tempfile::NamedTempFile::new()?;
        ssh.write_all(system::render_sshd_config(cfg).as_bytes())?;
        run(Command::new("sshd").args(["-t", "-f"]).arg(ssh.path())).await?;
    }
    Ok(())
}

pub async fn rules(cfg: &RouterConfig) -> Result<Vec<u8>> {
    let mut rules = Vec::new();
    if cfg.network.is_some() {
        rules.extend(
            run(Command::new("nft").args(["-n", "list", "table", "inet", "gardenwall_edge"]))
                .await?,
        );
    }
    for (family, table) in [("ip", "gardenwall_nat"), ("inet", "gardenwall_filter")] {
        rules.extend(run(Command::new("nft").args(["-n", "list", "table", family, table])).await?);
    }
    Ok(rules)
}

pub async fn inspect(
    cfg: &RouterConfig,
    baseline: &[u8],
    frr_baseline: &str,
    dir: &Path,
    paths: &system::SystemPaths,
    xdp: Result<DataplaneTelemetry>,
) -> Checks {
    let mut errors = Checks::new();
    use crate::systemd::Unit;
    for (unit, expected) in [(Unit::Frr, true), (Unit::SshSocket, cfg.system.ssh.enabled)] {
        if !matches!(unit.active().await,Ok(active) if active==expected) {
            errors.insert(
                unit.name().into(),
                "Unexpected or unreadable unit state".into(),
            );
        }
    }
    frr::inspect(cfg, dir, frr_baseline, &mut errors).await;
    crate::network::apply::inspect(cfg, &mut errors).await;
    if let Err(e) = netlink::check_interfaces(cfg).await {
        errors.insert("interfaces".into(), e.to_string());
    }
    if !matches!(rules(cfg).await, Ok(actual) if actual == baseline) {
        errors.insert(
            "nftables".into(),
            "Managed tables changed or unreadable".into(),
        );
    }
    for (name, path, expected) in [
        ("FRR", dir.join("frr.conf"), frr::render_frr_config(cfg)),
        (
            "sshd",
            paths.sshd_dropin_path.clone(),
            system::render_sshd_config(cfg),
        ),
        (
            "sshd.socket",
            paths.sshd_socket_dropin_path.clone(),
            system::render_sshd_socket_dropin(cfg),
        ),
    ] {
        if !matches!(tokio::fs::read_to_string(path).await, Ok(actual) if actual == expected) {
            errors.insert(name.into(), "Managed file changed or unreadable".into());
        }
    }
    let matches = xdp.is_ok_and(|data| {
        let actual: BTreeSet<_> = data.blocklist_entries.into_iter().map(|b| b.cidr).collect();
        actual == cfg.xdp_blocklist.iter().cloned().collect()
            && data.fastpath_interfaces.iter().all(|i| {
                cfg.interfaces
                    .get(&i.name)
                    .is_some_and(|v| v.fast_path == i.enabled)
            })
    });
    if !matches {
        errors.insert("XDP".into(), "Map contents changed or unreadable".into());
    }
    errors
}
