//! systemd 262 sysupdate1. Never retry a submitted operation through another backend.
use super::{bus, LIMIT};
use crate::updates::UpdateCanceled;
use anyhow::{bail, ensure, Context, Result};
use futures::StreamExt;
use std::{collections::BTreeMap, time::Duration};
use tokio::{
    sync::{mpsc, watch},
    time::{interval, timeout},
};
use zbus::{zvariant::OwnedObjectPath, Proxy};

const DEST: &str = "org.freedesktop.sysupdate1";
const ROOT: &str = "/org/freedesktop/sysupdate1";
const METADATA: Duration = Duration::from_secs(120);
const JOB: Duration = Duration::from_secs(3600);
type Entry = (String, String, OwnedObjectPath);
type Progress = mpsc::UnboundedSender<(u8, String)>;

fn managed(entries: Vec<Entry>) -> Result<BTreeMap<String, OwnedObjectPath>> {
    let mut result = BTreeMap::new();
    for (class, name, path) in entries {
        // Exclude containers, portable images and unrelated mounted images.
        let key = match class.as_str() {
            "host" => "host".to_owned(),
            "component" if !name.is_empty() && name != "host" => name,
            _ => continue,
        };
        ensure!(
            result.insert(key, path).is_none(),
            "ambiguous update target"
        );
    }
    Ok(result)
}

pub(crate) async fn targets() -> Result<BTreeMap<String, Target>> {
    timeout(METADATA, async {
        let conn = bus().await?;
        let manager = Proxy::new(&conn, DEST, ROOT, "org.freedesktop.sysupdate1.Manager").await?;
        let response = manager.call_method("ListTargets", &()).await?;
        // Pin this operation to the responding daemon, even if the bus name
        // changes owners and job IDs get reused.
        let owner = response
            .header()
            .sender()
            .context("no sysupdated owner")?
            .to_owned();
        let mut targets = BTreeMap::new();
        for (key, path) in managed(response.body().deserialize()?)? {
            let proxy = Proxy::new(
                &conn,
                owner.clone(),
                path,
                "org.freedesktop.sysupdate1.Target",
            )
            .await?;
            targets.insert(key, Target(proxy));
        }
        Ok(targets)
    })
    .await
    .context("update discovery timed out")?
}

pub(crate) struct Target(Proxy<'static>);
#[derive(Clone, Copy)]
enum Phase {
    Acquire,
    Install,
}
impl Phase {
    fn method(self) -> &'static str {
        match self {
            Self::Acquire => "Acquire",
            Self::Install => "Install",
        }
    }
    fn percent(self, pct: u32) -> u8 {
        let (start, width) = match self {
            Self::Acquire => (10, 45),
            Self::Install => (55, 18),
        };
        (start + width * pct.min(100) / 100) as u8
    }
}

impl Target {
    pub(crate) async fn versions(&self) -> Result<(Option<String>, Option<String>)> {
        let current: String = timeout(LIMIT, self.0.call("GetVersion", &())).await??;
        let available: String = timeout(METADATA, self.0.call("CheckNew", &())).await??;
        Ok((
            (!current.is_empty()).then_some(current),
            (!available.is_empty()).then_some(available),
        ))
    }

    pub(crate) async fn apply(
        &self,
        requested: Option<&str>,
        progress: &Progress,
        mut cancel: watch::Receiver<bool>,
    ) -> Result<String> {
        let version = match requested {
            Some(v) if !v.is_empty() => v.to_owned(),
            _ => self
                .versions()
                .await?
                .1
                .context("no newer release available")?,
        };
        for phase in [Phase::Acquire, Phase::Install] {
            if *cancel.borrow() {
                return Err(UpdateCanceled.into());
            }
            self.run(phase, &version, progress, &mut cancel).await?;
        }
        // A job exit alone does not prove that the requested version is installed.
        let installed: Vec<String> = timeout(METADATA, self.0.call("List", &(1u64,))).await??;
        ensure!(
            installed.contains(&version),
            "version {version} missing from offline inventory after installation"
        );
        Ok(version)
    }

    async fn run(
        &self,
        phase: Phase,
        version: &str,
        tx: &Progress,
        cancel: &mut watch::Receiver<bool>,
    ) -> Result<()> {
        let conn = self.0.connection();
        let owner = self.0.destination().clone();
        let mgr = Proxy::new(
            conn,
            owner.clone(),
            ROOT,
            "org.freedesktop.sysupdate1.Manager",
        )
        .await?;
        let mut owner_changes = mgr.receive_owner_changed().await?;
        let mut done = mgr.receive_signal("JobRemoved").await?;
        let method = phase.method();
        let _ = tx.send((phase.percent(0), format!("{method} {version}")));
        let response = timeout(
            METADATA,
            self.0
                .call::<_, _, (String, u64, OwnedObjectPath)>(method, &(version, 0u64)),
        )
        .await
        .context("sysupdate job submission timed out")?;
        let (actual, id, path) = match response {
            Ok(reply) => reply,
            // A previous attempt can leave the exact version acquired or installed.
            Err(zbus::Error::MethodError(name, _, _))
                if name.as_str() == "org.freedesktop.sysupdate1.NoCandidate" =>
            {
                return Ok(())
            }
            Err(e) => return Err(e.into()),
        };
        let job = Proxy::new(conn, owner, path.clone(), "org.freedesktop.sysupdate1.Job").await?;
        let mut tick = interval(Duration::from_secs(1));
        let mut last = phase.percent(0);
        let mut stopping = false;
        let mut handled_cancel = false;
        let deadline = tokio::time::sleep(JOB);
        tokio::pin!(deadline);
        loop {
            tokio::select! {
                biased;
                msg = done.next() => {
                    let msg = msg.context("sysupdate completion stream closed")?;
                    let (n, p, status): (u64, OwnedObjectPath, i32) = msg.body().deserialize()?;
                    if n != id || p != path {
                        continue;
                    }
                    if stopping && status != 0 {
                        return Err(UpdateCanceled.into());
                    }
                    ensure!(status == 0, "{method} job {id} failed with status {status}");
                    ensure!(actual == version, "sysupdated returned unexpected version {actual}");
                    return Ok(());
                }
                _ = owner_changes.next() => {
                    bail!("sysupdated disconnected during {method} job {id}, check installed versions before retrying")
                }
                _ = cancel.changed(), if !handled_cancel => {
                    handled_cancel = true;
                    let _ = tx.send((last, "Requesting cancellation".into()));
                    // Completion may already be queued. Keep listening for the
                    // authoritative terminal signal even if the request fails.
                    match timeout(LIMIT, job.call::<_, _, ()>("Cancel", &())).await {
                        Ok(Ok(())) => stopping = true,
                        _ => {
                            let _ = tx.send((last, "Cancellation unconfirmed, waiting for job result".into()));
                        }
                    }
                }
                _ = &mut deadline => {
                    let _ = timeout(LIMIT, job.call::<_, _, ()>("Cancel", &())).await;
                    bail!("{method} job {id} timed out, check its state before retrying")
                }
                _ = tick.tick(), if !stopping => {
                    if let Ok(Ok(value)) = timeout(LIMIT, job.get_property::<u32>("Progress")).await {
                        let pct = phase.percent(value);
                        if pct > last && value <= 100 {
                            last = pct;
                            let _ = tx.send((pct, format!("{method} {version} ({value}%)")));
                        }
                    }
                }
            }
        }
    }
}
