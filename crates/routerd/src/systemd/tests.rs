//! An isolated bus with a fake manager. Never connect to host services.
use super::*;
use std::process::Stdio;
use tokio::{
    io::{AsyncBufReadExt, BufReader},
    process::Command,
    sync::Notify,
};

const MANAGER: &str = "/org/freedesktop/systemd1";
const UNIT: &str = "/org/freedesktop/systemd1/unit/chronyd_2eservice";

struct FakeManager;

#[zbus::interface(name = "org.freedesktop.systemd1.Manager")]
impl FakeManager {
    fn load_unit(&self, name: &str) -> OwnedObjectPath {
        assert_eq!(name, Unit::Chrony.name());
        UNIT.try_into().unwrap()
    }
    async fn start_unit(
        &self,
        name: &str,
        mode: &str,
        #[zbus(connection)] c: &Connection,
    ) -> OwnedObjectPath {
        assert_eq!(mode, "replace");
        let path = OwnedObjectPath::try_from("/job/42").unwrap();
        // Deliberately send completion before the method reply.
        c.emit_signal(
            None::<&str>,
            MANAGER,
            "org.freedesktop.systemd1.Manager",
            "JobRemoved",
            &(42u32, &path, name, "done"),
        )
        .await
        .unwrap();
        path
    }
    async fn stop_unit(
        &self,
        name: &str,
        _mode: &str,
        #[zbus(connection)] c: &Connection,
    ) -> OwnedObjectPath {
        let path = OwnedObjectPath::try_from("/job/43").unwrap();
        c.emit_signal(
            None::<&str>,
            MANAGER,
            "org.freedesktop.systemd1.Manager",
            "JobRemoved",
            &(43u32, &path, name, "failed"),
        )
        .await
        .unwrap();
        path
    }
    fn restart_unit(&self, _name: &str, _mode: &str) -> OwnedObjectPath {
        "/job/44".try_into().unwrap()
    }
}

struct FakeUnit;
#[zbus::interface(name = "org.freedesktop.systemd1.Unit")]
impl FakeUnit {
    #[zbus(property)]
    fn active_state(&self) -> &str {
        "active"
    }
}

#[tokio::test]
#[ignore = "requires dbus-daemon and private Unix sockets"]
async fn private_bus_jobs_and_disconnect() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let mut daemon = Command::new("dbus-daemon")
        .args(["--session", "--nofork", "--print-address=1"])
        .arg(format!("--address=unix:tmpdir={}", dir.path().display()))
        .stdout(Stdio::piped())
        .kill_on_drop(true)
        .spawn()?;
    let address = BufReader::new(daemon.stdout.take().unwrap())
        .lines()
        .next_line()
        .await?
        .context("no bus address")?;
    let server = zbus::connection::Builder::address(address.as_str())?
        .name(DEST)?
        .name("org.freedesktop.sysupdate1")?
        .serve_at(UPDATE, UpdateManager)?
        .serve_at(TARGET, UpdateTarget)?
        .serve_at(TASK, UpdateTask)?
        .serve_at(MANAGER, FakeManager)?
        .serve_at(UNIT, FakeUnit)?
        .build()
        .await?;
    let client = zbus::connection::Builder::address(address.as_str())?
        .build()
        .await?;
    *BUS.lock().await = Some(client);
    timeout(Duration::from_secs(8), check_sysupdate()).await??;
    let wake = std::sync::Arc::new(Notify::new());
    let watcher = tokio::spawn({
        let w = wake.clone();
        async move { watch(&w).await }
    });
    timeout(Duration::from_secs(3), wake.notified()).await?;
    Unit::Chrony.apply(Action::Start).await?;
    let failure = Unit::Chrony.apply(Action::Stop).await.unwrap_err();
    assert!(format!("{failure:#}").contains("finished with failed"));
    let changed = std::collections::HashMap::<&str, zbus::zvariant::Value<'_>>::new();
    server
        .emit_signal(
            None::<&str>,
            UNIT,
            "org.freedesktop.DBus.Properties",
            "PropertiesChanged",
            &(
                "org.freedesktop.systemd1.Unit",
                changed,
                vec!["ActiveState"],
            ),
        )
        .await?;
    timeout(Duration::from_secs(3), wake.notified()).await?;
    let result = Unit::Chrony.apply(Action::Restart).await.unwrap_err();
    assert!(format!("{result:#}").contains("job timeout"));
    daemon.kill().await?;
    assert!(timeout(Duration::from_secs(3), watcher).await??.is_err());
    BUS.lock().await.take();
    Ok(())
}

const UPDATE: &str = "/org/freedesktop/sysupdate1";
const TARGET: &str = "/org/freedesktop/sysupdate1/target/host";
const TASK: &str = "/org/freedesktop/sysupdate1/job/_1";

struct UpdateManager;
#[zbus::interface(name = "org.freedesktop.sysupdate1.Manager")]
impl UpdateManager {
    fn list_targets(&self) -> Vec<(String, String, OwnedObjectPath)> {
        vec![
            ("host".into(), "host".into(), TARGET.try_into().unwrap()),
            (
                "machine".into(),
                "unrelated".into(),
                "/other".try_into().unwrap(),
            ),
        ]
    }
}
async fn finish(c: &Connection, id: u64, status: i32) {
    let path = OwnedObjectPath::try_from(TASK).unwrap();
    c.emit_signal(
        None::<&str>,
        UPDATE,
        "org.freedesktop.sysupdate1.Manager",
        "JobRemoved",
        &(id, path, status),
    )
    .await
    .unwrap();
}
struct UpdateTarget;
#[zbus::interface(name = "org.freedesktop.sysupdate1.Target")]
impl UpdateTarget {
    fn get_version(&self) -> &str {
        "1"
    }
    fn check_new(&self) -> &str {
        "2"
    }
    fn list(&self, flags: u64) -> Vec<String> {
        assert_eq!(flags, 1);
        vec!["2".into()]
    }
    async fn acquire(
        &self,
        version: &str,
        flags: u64,
        #[zbus(connection)] c: &Connection,
    ) -> (String, u64, OwnedObjectPath) {
        assert_eq!(flags, 0);
        finish(c, 333, 1).await;
        if version != "wait" {
            finish(c, 1, if version == "broken" { 1 } else { 0 }).await;
        }
        (version.to_owned(), 1, TASK.try_into().unwrap())
    }
    async fn install(
        &self,
        version: &str,
        flags: u64,
        #[zbus(connection)] c: &Connection,
    ) -> (String, u64, OwnedObjectPath) {
        assert_eq!(flags, 0);
        finish(c, 2, 0).await;
        (version.to_owned(), 2, TASK.try_into().unwrap())
    }
}
struct UpdateTask;
#[zbus::interface(name = "org.freedesktop.sysupdate1.Job")]
impl UpdateTask {
    #[zbus(property)]
    fn progress(&self) -> u32 {
        50
    }
    async fn cancel(&self, #[zbus(connection)] c: &Connection) {
        finish(c, 1, -125).await;
    }
}

async fn check_sysupdate() -> Result<()> {
    let mut targets = sysupdate::targets().await?;
    assert_eq!(targets.len(), 1);
    let host = targets.remove("host").unwrap();
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let (cancel, signal) = tokio::sync::watch::channel(false);
    assert_eq!(host.apply(None, &tx, signal.clone()).await?, "2");
    assert!(host
        .apply(Some("broken"), &tx, signal.clone())
        .await
        .unwrap_err()
        .to_string()
        .contains("failed with status"));
    assert!(host
        .apply(Some("missing"), &tx, signal.clone())
        .await
        .unwrap_err()
        .to_string()
        .contains("offline inventory"));
    while rx.try_recv().is_ok() {}
    let (result, ()) = tokio::join!(host.apply(Some("wait"), &tx, signal), async {
        while let Some((_, msg)) = rx.recv().await {
            if msg.contains("50%") {
                cancel.send(true).unwrap();
                break;
            }
        }
    });
    assert!(result.unwrap_err().to_string().contains("canceled"));
    Ok(())
}
