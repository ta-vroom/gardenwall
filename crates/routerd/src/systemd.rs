//! Shared system bus. Only this module maps managed units and job modes to wire strings.
use anyhow::{bail, ensure, Context, Result};
use futures::StreamExt;
use std::time::Duration;
use tokio::{sync::Mutex, time::timeout};
use zbus::{zvariant::OwnedObjectPath, Connection, Proxy};

const DEST: &str = "org.freedesktop.systemd1";
const LIMIT: Duration = Duration::from_secs(15);
static BUS: Mutex<Option<Connection>> = Mutex::const_new(None);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Unit {
    Frr,
    Unbound,
    Chrony,
    Kea4,
    Kea6,
    SshSocket,
    Ssh,
    Pppoe,
    DdnsTimer,
    Sysext,
    Confext,
}
impl Unit {
    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::Frr => "frr.service",
            Self::Unbound => "unbound.service",
            Self::Chrony => "chronyd.service",
            Self::Kea4 => "kea-dhcp4.service",
            Self::Kea6 => "kea-dhcp6.service",
            Self::SshSocket => "sshd.socket",
            Self::Ssh => "sshd.service",
            Self::Pppoe => "gardenwall-pppoe.service",
            Self::Sysext => "systemd-sysext.service",
            Self::Confext => "systemd-confext.service",
            Self::DdnsTimer => "gardenwall-ddns.timer",
        }
    }
    pub(crate) async fn state(self) -> Result<State> {
        timeout(LIMIT, async { state(&bus().await?, self.name()).await }).await?
    }
    pub(crate) async fn active(self) -> Result<bool> {
        Ok(self.state().await? == State::Active)
    }
    pub(crate) async fn apply(self, action: Action) -> Result<()> {
        job(self.name(), action, JobMode::Replace, true).await
    }
}

#[derive(Clone, Copy, Debug)]
pub(crate) enum Action {
    Start,
    Stop,
    Restart,
    ReloadOrRestart,
}
#[derive(Clone, Copy)]
enum JobMode {
    Replace,
    Fail,
}
impl JobMode {
    fn wire(self) -> &'static str {
        match self {
            Self::Replace => "replace",
            Self::Fail => "fail",
        }
    }
}
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum State {
    Active,
    Inactive,
    Failed,
    Transitioning,
}

async fn manager(conn: &Connection) -> Result<Proxy<'static>> {
    Ok(Proxy::new(
        conn,
        DEST,
        "/org/freedesktop/systemd1",
        "org.freedesktop.systemd1.Manager",
    )
    .await?)
}

pub(crate) async fn bus() -> Result<Connection> {
    let mut slot = BUS.lock().await;
    if let Some(c) = slot.as_ref().filter(|c| !c.is_closed()) {
        return Ok(c.clone());
    }
    let c = Connection::system().await?;
    manager(&c)
        .await?
        .call::<_, _, ()>("Subscribe", &())
        .await?;
    *slot = Some(c.clone());
    Ok(c)
}

async fn state(c: &Connection, name: &str) -> Result<State> {
    // LoadUnit also resolves installed but currently unloaded units.
    let path: OwnedObjectPath = manager(c).await?.call("LoadUnit", &(name,)).await?;
    let unit = Proxy::new(c, DEST, path, "org.freedesktop.systemd1.Unit").await?;
    let value: String = unit.get_property("ActiveState").await?;
    Ok(match value.as_str() {
        "active" => State::Active,
        "inactive" => State::Inactive,
        "failed" => State::Failed,
        _ => State::Transitioning,
    })
}

fn check_job(wanted: &OwnedObjectPath, path: &OwnedObjectPath, result: &str) -> Result<bool> {
    if wanted != path {
        return Ok(false);
    }
    ensure!(
        result == "done",
        "systemd job {path} finished with {result}"
    );
    Ok(true)
}

async fn job(name: &str, action: Action, mode: JobMode, verify: bool) -> Result<()> {
    timeout(LIMIT, async {
        let conn = bus().await?;
        let mgr = manager(&conn).await?;
        let mut events = mgr.receive_signal("JobRemoved").await?;
        let method = match action {
            Action::Start => "StartUnit",
            Action::Stop => "StopUnit",
            Action::ReloadOrRestart => "ReloadOrRestartUnit",
            Action::Restart => "RestartUnit",
        };
        let wanted: OwnedObjectPath = mgr.call(method, &(name, mode.wire())).await?;
        while let Some(msg) = events.next().await {
            let (_, path, _, result): (u32, OwnedObjectPath, String, String) =
                msg.body().deserialize()?;
            if !check_job(&wanted, &path, &result)? {
                continue;
            }
            if verify {
                let expected = if matches!(action, Action::Stop) {
                    State::Inactive
                } else {
                    State::Active
                };
                let actual = state(&conn, name).await?;
                ensure!(actual == expected, "expected {expected:?}, got {actual:?}");
            }
            return Ok(());
        }
        bail!("system bus disconnected before job completion")
    })
    .await
    .context("systemd job timeout")
    .and_then(|r| r)
    .with_context(|| format!("{action:?} {name}"))
}

// Extension manifests can include oneshot units which become inactive on success.
pub(crate) async fn restart_extension(name: &str) -> Result<()> {
    ensure!(
        name.len() <= 255
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_.@:-".contains(&b))
            && [".service", ".timer", ".socket"]
                .iter()
                .any(|suffix| name.ends_with(suffix)),
        "invalid extension unit"
    );
    job(name, Action::Restart, JobMode::Fail, false).await
}

pub(crate) async fn reload_manager() -> Result<()> {
    timeout(LIMIT, async {
        let mgr = manager(&bus().await?).await?;
        let mut events = mgr.receive_signal("Reloading").await?;
        mgr.call::<_, _, ()>("Reload", &()).await?;
        while let Some(msg) = events.next().await {
            if !msg.body().deserialize::<bool>()? {
                return Ok(());
            }
        }
        bail!("system bus disconnected while reloading units")
    })
    .await?
}

pub(crate) async fn schedule_reboot(delay: u64) -> Result<()> {
    timeout(LIMIT, async {
        let c = bus().await?;
        let login = Proxy::new(
            &c,
            "org.freedesktop.login1",
            "/org/freedesktop/login1",
            "org.freedesktop.login1.Manager",
        )
        .await?;
        let when = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?
            + Duration::from_secs(delay);
        let micros = u64::try_from(when.as_micros())?;
        login
            .call::<_, _, ()>("ScheduleShutdown", &("reboot", micros))
            .await?;
        Ok(())
    })
    .await?
}

#[test]
fn job_results_are_correlated() {
    let a = OwnedObjectPath::try_from("/job/1").unwrap();
    let b = OwnedObjectPath::try_from("/job/2").unwrap();
    assert!(!check_job(&a, &b, "failed").unwrap());
    assert!(check_job(&a, &a, "canceled").is_err());
    assert!(check_job(&a, &a, "done").unwrap());
    assert_eq!(Unit::SshSocket.name(), "sshd.socket");
    assert_eq!(Unit::DdnsTimer.name(), "gardenwall-ddns.timer");
}

/// Watch managed units only. LoadUnit on an inactive unit can itself cause
/// manager signals, so never trigger new scans for UnitNew or UnitRemoved.
pub(crate) async fn watch(wake: &tokio::sync::Notify) -> Result<()> {
    use zbus::{message::Type, MatchRule, MessageStream};
    let c = timeout(LIMIT, bus()).await??;
    let rule = MatchRule::builder()
        .msg_type(Type::Signal)
        .sender(DEST)?
        .interface("org.freedesktop.DBus.Properties")?
        .member("PropertiesChanged")?
        .path_namespace("/org/freedesktop/systemd1/unit")?
        .build();
    let mut events = MessageStream::for_match_rule(rule, &c, Some(256)).await?;
    let names = [
        Unit::Frr,
        Unit::Kea4,
        Unit::Kea6,
        Unit::Chrony,
        Unit::Unbound,
        Unit::SshSocket,
        Unit::Ssh,
        Unit::Pppoe,
        Unit::DdnsTimer,
    ]
    .map(|u| u.name().replace('-', "_2d").replace('.', "_2e"));
    wake.notify_one();
    while let Some(msg) = events.next().await {
        let msg = msg?;
        if msg
            .header()
            .path()
            .is_some_and(|p| names.iter().any(|n| p.as_str().ends_with(n)))
        {
            wake.notify_one();
        }
    }
    bail!("systemd property stream ended")
}

pub(crate) async fn reload_network() -> Result<()> {
    timeout(LIMIT, async {
        let c = bus().await?;
        let network = Proxy::new(
            &c,
            "org.freedesktop.network1",
            "/org/freedesktop/network1",
            "org.freedesktop.network1.Manager",
        )
        .await?;
        network.call::<_, _, ()>("Reload", &()).await?;
        Ok(())
    })
    .await
    .context("networkd reload timed out")?
}

pub(crate) mod sysupdate;
#[cfg(test)]
mod tests;
