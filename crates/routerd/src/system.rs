use crate::types::RouterConfig;
use anyhow::{bail, Context, Result};
use std::{
    collections::BTreeSet,
    fmt::Write as _,
    os::unix::fs::{chown, PermissionsExt},
    path::{Path, PathBuf},
    process::Stdio,
};
use tokio::{io::AsyncWriteExt, process::Command};

const MANAGED_HEADER: &str = "# Managed by gardenwall-routerd; do not edit manually.\n";

/// Filesystem paths used by the system (`sshd` + user account) reconciler.
#[derive(Debug, Clone)]
pub struct SystemPaths {
    pub sshd_dropin_path: PathBuf,
    pub sshd_socket_dropin_path: PathBuf,
    pub managed_users_state_path: PathBuf,
    pub home_base_dir: PathBuf,
}

impl Default for SystemPaths {
    fn default() -> Self {
        Self {
            sshd_dropin_path: PathBuf::from("/etc/ssh/sshd_config.d/10-gardenwall-managed.conf"),
            sshd_socket_dropin_path: PathBuf::from(
                "/run/systemd/system/sshd.socket.d/90-gardenwall.conf",
            ),
            managed_users_state_path: PathBuf::from("/run/gardenwall/managed-users.json"),
            home_base_dir: PathBuf::from("/var/home"),
        }
    }
}

/// Render the `sshd_config.d` drop-in (`10-gardenwall-managed.conf`, sorted before `50-gardenwall.conf`
/// because OpenSSH uses first-match-wins semantics).
pub fn render_sshd_config(cfg: &RouterConfig) -> String {
    let ssh = &cfg.system.ssh;
    let mut out = String::from(MANAGED_HEADER);

    let _ = writeln!(out, "Port {}", ssh.port);
    out.push_str("HostKey /var/lib/ssh/ssh_host_ed25519_key\n");
    let _ = writeln!(out, "PermitRootLogin {}", ssh.permit_root_login.as_str());
    let _ = writeln!(
        out,
        "PasswordAuthentication {}",
        if ssh.password_authentication {
            "yes"
        } else {
            "no"
        }
    );
    out.push_str("KbdInteractiveAuthentication no\n");
    out.push_str("PubkeyAuthentication yes\n");

    for addr in &ssh.listen_addresses {
        let _ = writeln!(out, "ListenAddress {addr}");
    }
    if !ssh.allow_users.is_empty() {
        let _ = writeln!(out, "AllowUsers {}", ssh.allow_users.join(" "));
    }

    out
}

/// Render the systemd `sshd.socket` drop-in (`90-gardenwall.conf`, last-match-wins over `50-port.conf`).
pub fn render_sshd_socket_dropin(cfg: &RouterConfig) -> String {
    let ssh = &cfg.system.ssh;
    let mut out = String::from(MANAGED_HEADER);
    out.push_str("[Socket]\n");
    out.push_str("ListenStream=\n");

    if ssh.listen_addresses.is_empty() {
        let _ = writeln!(out, "ListenStream={}", ssh.port);
    } else {
        for addr in &ssh.listen_addresses {
            let _ = writeln!(out, "ListenStream={addr}:{}", ssh.port);
        }
    }

    out
}

async fn run_cmd(program: &str, args: &[&str]) -> Result<std::process::Output> {
    Command::new(program)
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .await
        .with_context(|| format!("failed to spawn {program}"))
}

async fn lookup_user_ids(username: &str) -> Result<Option<(u32, u32)>> {
    let uid_out = run_cmd("id", &["-u", username]).await?;
    if !uid_out.status.success() {
        return Ok(None);
    }
    let gid_out = run_cmd("id", &["-g", username]).await?;
    if !gid_out.status.success() {
        bail!(
            "id -g {username} failed: {}",
            String::from_utf8_lossy(&gid_out.stderr).trim()
        );
    }
    let uid: u32 = String::from_utf8_lossy(&uid_out.stdout)
        .trim()
        .parse()
        .with_context(|| format!("invalid uid from id -u {username}"))?;
    let gid: u32 = String::from_utf8_lossy(&gid_out.stdout)
        .trim()
        .parse()
        .with_context(|| format!("invalid gid from id -g {username}"))?;
    Ok(Some((uid, gid)))
}

async fn set_password_hash(username: &str, hash: &str) -> Result<()> {
    let mut child = Command::new("chpasswd")
        .arg("-e")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .context("failed to spawn chpasswd -e")?;

    if let Some(mut stdin) = child.stdin.take() {
        let line = format!("{username}:{hash}\n");
        stdin
            .write_all(line.as_bytes())
            .await
            .context("failed writing to chpasswd stdin")?;
        stdin
            .flush()
            .await
            .context("failed flushing chpasswd stdin")?;
    }

    let output = child
        .wait_with_output()
        .await
        .context("failed waiting for chpasswd")?;
    if !output.status.success() {
        bail!(
            "chpasswd -e failed for {username} ({}): {}",
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    Ok(())
}

async fn lock_password(username: &str) -> Result<()> {
    let output = run_cmd("passwd", &["-l", username]).await?;
    if !output.status.success() {
        bail!(
            "passwd -l {username} failed ({}): {}",
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    Ok(())
}

async fn ensure_dir_owned(path: &Path, mode: u32, uid: u32, gid: u32) -> Result<()> {
    tokio::fs::create_dir_all(path)
        .await
        .with_context(|| format!("failed creating directory {}", path.display()))?;
    tokio::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
        .await
        .with_context(|| format!("failed setting mode {mode:#o} on {}", path.display()))?;
    let path_owned = path.to_path_buf();
    tokio::task::spawn_blocking(move || chown(&path_owned, Some(uid), Some(gid)))
        .await
        .context("chown task panicked")?
        .with_context(|| format!("failed setting owner {uid}:{gid} on {}", path.display()))?;
    Ok(())
}

async fn write_file_owned(
    path: &Path,
    contents: &[u8],
    mode: u32,
    uid: u32,
    gid: u32,
) -> Result<()> {
    tokio::fs::write(path, contents)
        .await
        .with_context(|| format!("failed writing {}", path.display()))?;
    tokio::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
        .await
        .with_context(|| format!("failed setting mode {mode:#o} on {}", path.display()))?;
    let path_owned = path.to_path_buf();
    tokio::task::spawn_blocking(move || chown(&path_owned, Some(uid), Some(gid)))
        .await
        .context("chown task panicked")?
        .with_context(|| format!("failed setting owner {uid}:{gid} on {}", path.display()))?;
    Ok(())
}

async fn best_effort_restorecon(path: &Path) {
    let path_str = path.to_string_lossy().into_owned();
    match Command::new("restorecon")
        .args(["-RF", &path_str])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .await
    {
        Ok(out) if !out.status.success() => {
            tracing::warn!(
                path = %path.display(),
                stderr = %String::from_utf8_lossy(&out.stderr).trim(),
                "restorecon returned non-zero status"
            );
        }
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => {
            tracing::warn!(path = %path.display(), error = %e, "failed running restorecon");
        }
    }
}

async fn load_managed_users(path: &Path) -> Result<BTreeSet<String>> {
    match tokio::fs::read_to_string(path).await {
        Ok(contents) => {
            let users: BTreeSet<String> = serde_json::from_str(&contents).with_context(|| {
                format!("failed parsing managed users state {}", path.display())
            })?;
            Ok(users)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(BTreeSet::new()),
        Err(e) => Err(e).with_context(|| format!("failed reading {}", path.display())),
    }
}

async fn save_managed_users(path: &Path, users: &BTreeSet<String>) -> Result<()> {
    if let Some(parent) = path.parent() {
        tokio::fs::create_dir_all(parent)
            .await
            .with_context(|| format!("failed creating {}", parent.display()))?;
    }
    let json = serde_json::to_string_pretty(users)?;
    tokio::fs::write(path, json.as_bytes())
        .await
        .with_context(|| format!("failed writing managed users state {}", path.display()))?;
    Ok(())
}

/// Reconcile declarative users into volatile `/etc/{passwd,shadow,group}` and persistent
/// `/var/home/<user>/.ssh/authorized_keys`.
pub async fn sync_users(cfg: &RouterConfig, paths: &SystemPaths) -> Result<()> {
    let previous_managed = load_managed_users(&paths.managed_users_state_path).await?;
    let mut desired_names = BTreeSet::new();

    for user in &cfg.system.users {
        desired_names.insert(user.name.clone());
        let groups_csv = user.groups.join(",");

        match lookup_user_ids(&user.name).await? {
            Some((existing_uid, _)) => {
                if existing_uid < 1000 {
                    bail!(
                        "refusing to modify system user {:?} with UID {} (< 1000)",
                        user.name,
                        existing_uid
                    );
                }
                let mut args: Vec<String> = vec![
                    "-s".to_string(),
                    user.shell.clone(),
                    "-G".to_string(),
                    groups_csv,
                ];
                if let Some(desired_uid) = user.uid {
                    if desired_uid != existing_uid {
                        args.push("-u".to_string());
                        args.push(desired_uid.to_string());
                    }
                }
                args.push(user.name.clone());
                let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
                let out = run_cmd("usermod", &arg_refs).await?;
                if !out.status.success() {
                    bail!(
                        "usermod failed for {:?} ({}): {}",
                        user.name,
                        out.status,
                        String::from_utf8_lossy(&out.stderr).trim()
                    );
                }
            }
            None => {
                let home_arg = format!("/home/{}", user.name);
                let mut args: Vec<String> = vec![
                    "-M".to_string(),
                    "-d".to_string(),
                    home_arg,
                    "-s".to_string(),
                    user.shell.clone(),
                ];
                if let Some(uid) = user.uid {
                    args.push("-u".to_string());
                    args.push(uid.to_string());
                }
                if !groups_csv.is_empty() {
                    args.push("-G".to_string());
                    args.push(groups_csv);
                }
                args.push(user.name.clone());
                let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
                let out = run_cmd("useradd", &arg_refs).await?;
                if !out.status.success() {
                    bail!(
                        "useradd failed for {:?} ({}): {}",
                        user.name,
                        out.status,
                        String::from_utf8_lossy(&out.stderr).trim()
                    );
                }
            }
        }

        let (uid, gid) = lookup_user_ids(&user.name)
            .await?
            .with_context(|| format!("user {:?} missing after useradd/usermod", user.name))?;

        let user_home = paths.home_base_dir.join(&user.name);
        let ssh_dir = user_home.join(".ssh");
        ensure_dir_owned(&user_home, 0o700, uid, gid).await?;
        ensure_dir_owned(&ssh_dir, 0o700, uid, gid).await?;

        if let Some(hash) = &user.password_hash {
            set_password_hash(&user.name, hash).await?;
        } else {
            lock_password(&user.name).await?;
        }

        let auth_keys_path = ssh_dir.join("authorized_keys");
        if user.authorized_keys.is_empty() {
            match tokio::fs::remove_file(&auth_keys_path).await {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => {
                    return Err(e)
                        .with_context(|| format!("failed removing {}", auth_keys_path.display()));
                }
            }
        } else {
            let mut body = String::new();
            for key in &user.authorized_keys {
                body.push_str(key.trim());
                body.push('\n');
            }
            write_file_owned(&auth_keys_path, body.as_bytes(), 0o600, uid, gid).await?;
        }

        best_effort_restorecon(&ssh_dir).await;
    }

    for stale in previous_managed.difference(&desired_names) {
        if let Some((uid, _)) = lookup_user_ids(stale).await? {
            if uid < 1000 {
                tracing::warn!(
                    user = %stale,
                    uid,
                    "skipping removal of managed user with UID < 1000"
                );
                continue;
            }
            // Remove volatile /etc account entry only; never pass -r so /var/home/<user> is preserved.
            let out = run_cmd("userdel", &["-f", stale]).await?;
            if !out.status.success() {
                bail!(
                    "userdel -f {stale} failed ({}): {}",
                    out.status,
                    String::from_utf8_lossy(&out.stderr).trim()
                );
            }
        }
    }

    save_managed_users(&paths.managed_users_state_path, &desired_names).await?;
    Ok(())
}

async fn best_effort_semanage_ssh_port(port: u16) {
    if port == 22 || port == 2222 {
        return;
    }
    let port_str = port.to_string();
    match Command::new("semanage")
        .args(["port", "-a", "-t", "ssh_port_t", "-p", "tcp", &port_str])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .await
    {
        Ok(out) if out.status.success() => {}
        Ok(_) => {
            match Command::new("semanage")
                .args(["port", "-m", "-t", "ssh_port_t", "-p", "tcp", &port_str])
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .output()
                .await
            {
                Ok(mod_out) if mod_out.status.success() => {}
                Ok(mod_out) => {
                    tracing::warn!(
                        port,
                        stderr = %String::from_utf8_lossy(&mod_out.stderr).trim(),
                        "semanage port -a/-m ssh_port_t failed"
                    );
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => tracing::warn!(port, error = %e, "failed running semanage port -m"),
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => tracing::warn!(port, error = %e, "failed running semanage port -a"),
    }
}

/// Reconcile `sshd_config.d`, `sshd.socket.d`, SELinux port context, and `sshd.socket` state.
pub async fn sync_sshd(cfg: &RouterConfig, paths: &SystemPaths) -> Result<()> {
    let previous_sshd = match tokio::fs::read(&paths.sshd_dropin_path).await {
        Ok(bytes) => Some(bytes),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => {
            return Err(e)
                .with_context(|| format!("failed reading {}", paths.sshd_dropin_path.display()));
        }
    };

    if let Some(parent) = paths.sshd_dropin_path.parent() {
        tokio::fs::create_dir_all(parent)
            .await
            .with_context(|| format!("failed creating {}", parent.display()))?;
    }

    let sshd_conf = render_sshd_config(cfg);
    let socket_dropin = render_sshd_socket_dropin(cfg);
    // Unrelated commits and automatic rollbacks must not consume systemd's
    // socket start limit. Still repair inactive sockets and changed drop-ins.
    if cfg.system.ssh.enabled
        && previous_sshd.as_deref() == Some(sshd_conf.as_bytes())
        && tokio::fs::read(&paths.sshd_socket_dropin_path)
            .await
            .as_deref()
            .ok()
            == Some(socket_dropin.as_bytes())
        && run_cmd("systemctl", &["is-active", "--quiet", "sshd.socket"])
            .await?
            .status
            .success()
    {
        return Ok(());
    }
    tokio::fs::write(&paths.sshd_dropin_path, sshd_conf.as_bytes())
        .await
        .with_context(|| format!("failed writing {}", paths.sshd_dropin_path.display()))?;
    tokio::fs::set_permissions(
        &paths.sshd_dropin_path,
        std::fs::Permissions::from_mode(0o644),
    )
    .await
    .with_context(|| {
        format!(
            "failed setting permissions on {}",
            paths.sshd_dropin_path.display()
        )
    })?;

    let test_out = run_cmd("sshd", &["-t"]).await?;
    if !test_out.status.success() {
        match previous_sshd {
            Some(prev) => {
                let _ = tokio::fs::write(&paths.sshd_dropin_path, prev).await;
            }
            None => {
                let _ = tokio::fs::remove_file(&paths.sshd_dropin_path).await;
            }
        }
        bail!(
            "sshd -t failed ({}): {}",
            test_out.status,
            String::from_utf8_lossy(&test_out.stderr).trim()
        );
    }

    if let Some(parent) = paths.sshd_socket_dropin_path.parent() {
        tokio::fs::create_dir_all(parent)
            .await
            .with_context(|| format!("failed creating {}", parent.display()))?;
    }
    tokio::fs::write(&paths.sshd_socket_dropin_path, socket_dropin.as_bytes())
        .await
        .with_context(|| format!("failed writing {}", paths.sshd_socket_dropin_path.display()))?;

    if cfg.system.ssh.enabled {
        best_effort_semanage_ssh_port(cfg.system.ssh.port).await;

        let reload_out = run_cmd("systemctl", &["daemon-reload"]).await?;
        if !reload_out.status.success() {
            bail!(
                "systemctl daemon-reload failed ({}): {}",
                reload_out.status,
                String::from_utf8_lossy(&reload_out.stderr).trim()
            );
        }
        let restart_out = run_cmd("systemctl", &["restart", "sshd.socket"]).await?;
        if !restart_out.status.success() {
            bail!(
                "systemctl restart sshd.socket failed ({}): {}",
                restart_out.status,
                String::from_utf8_lossy(&restart_out.stderr).trim()
            );
        }
    } else {
        let reload_out = run_cmd("systemctl", &["daemon-reload"]).await?;
        if !reload_out.status.success() {
            bail!(
                "systemctl daemon-reload failed ({}): {}",
                reload_out.status,
                String::from_utf8_lossy(&reload_out.stderr).trim()
            );
        }
        let stop_sock = run_cmd("systemctl", &["stop", "sshd.socket"]).await?;
        if !stop_sock.status.success() {
            bail!(
                "systemctl stop sshd.socket failed ({}): {}",
                stop_sock.status,
                String::from_utf8_lossy(&stop_sock.stderr).trim()
            );
        }
        let _ = run_cmd("systemctl", &["stop", "sshd.service"]).await;
    }

    Ok(())
}

/// Reconcile managed users first, then `sshd` and `sshd.socket`.
pub async fn sync_system(cfg: &RouterConfig, paths: &SystemPaths) -> Result<()> {
    sync_users(cfg, paths).await?;
    sync_sshd(cfg, paths).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{
        DefaultPolicy, InterfaceCfg, PermitRootLogin, RoutingCfg, SshCfg, SystemCfg, Zone,
    };
    use std::collections::BTreeMap;

    fn sample_config() -> RouterConfig {
        let mut interfaces = BTreeMap::new();
        interfaces.insert(
            "wan0".to_string(),
            InterfaceCfg {
                device: "eth0".to_string(),
                vrf: None,
                addresses: vec!["203.0.113.2/30".to_string()],
                zone: Zone::Wan,
                fast_path: false,
            },
        );
        RouterConfig {
            interfaces,
            routing: RoutingCfg {
                asn: 65001,
                router_id: "10.10.0.1".to_string(),
                neighbors: vec![],
                prefix_lists: vec![],
                route_maps: vec![],
            },
            xdp_blocklist: vec![],
            firewall_rules: vec![],
            snat_rules: vec![],
            default_input_policy: DefaultPolicy::Accept,
            default_forward_policy: DefaultPolicy::Accept,
            system: SystemCfg::default(),
        }
    }

    #[test]
    fn renders_default_sshd_and_socket_dropins() {
        let cfg = sample_config();
        let sshd = render_sshd_config(&cfg);
        assert!(sshd.contains("Port 2222\n"));
        assert!(sshd.contains("HostKey /var/lib/ssh/ssh_host_ed25519_key\n"));
        assert!(sshd.contains("PermitRootLogin prohibit-password\n"));
        assert!(sshd.contains("PasswordAuthentication no\n"));
        assert!(sshd.contains("KbdInteractiveAuthentication no\n"));
        assert!(sshd.contains("PubkeyAuthentication yes\n"));
        assert!(!sshd.contains("ListenAddress"));
        assert!(!sshd.contains("AllowUsers"));

        let sock = render_sshd_socket_dropin(&cfg);
        assert!(sock.contains("[Socket]\nListenStream=\nListenStream=2222\n"));
    }

    #[test]
    fn renders_custom_port_listen_addresses_root_login_and_allow_users() {
        let mut cfg = sample_config();
        cfg.system.ssh = SshCfg {
            enabled: true,
            port: 22022,
            listen_addresses: vec!["10.10.0.1".into(), "192.168.1.1".into()],
            permit_root_login: PermitRootLogin::No,
            password_authentication: true,
            allow_users: vec!["admin".into(), "ops".into()],
        };

        let sshd = render_sshd_config(&cfg);
        assert!(sshd.contains("Port 22022\n"));
        assert!(sshd.contains("PermitRootLogin no\n"));
        assert!(sshd.contains("PasswordAuthentication yes\n"));
        assert!(sshd.contains("ListenAddress 10.10.0.1\n"));
        assert!(sshd.contains("ListenAddress 192.168.1.1\n"));
        assert!(sshd.contains("AllowUsers admin ops\n"));

        let sock = render_sshd_socket_dropin(&cfg);
        assert!(sock.contains(
            "[Socket]\nListenStream=\nListenStream=10.10.0.1:22022\nListenStream=192.168.1.1:22022\n"
        ));

        cfg.system.ssh.permit_root_login = PermitRootLogin::Yes;
        assert!(render_sshd_config(&cfg).contains("PermitRootLogin yes\n"));
    }
}
