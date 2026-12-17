mod transaction;
use crate::{
    config::{compute_diff, ConfigDiff},
    git_store::GitConfigStore,
    types::{ApplyReport, DataplaneBackend, DataplaneTelemetry, RenderedArtifacts, RouterConfig},
};
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::{
    sync::{broadcast, oneshot, Mutex},
    time::Instant,
};

pub const MAX_HISTORY: usize = 50;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PendingConfirmInfo {
    pub revision: u64,
    pub deadline_unix_ms: u64,
    pub remaining_secs: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HistorySummary {
    pub interfaces: usize,
    pub neighbors: usize,
    pub blocklist: usize,
    pub firewall_rules: usize,
    pub snat_rules: usize,
}

impl HistorySummary {
    pub fn from_config(cfg: &RouterConfig) -> Self {
        Self {
            interfaces: cfg.interfaces.len(),
            neighbors: cfg.routing.neighbors.len(),
            blocklist: cfg.xdp_blocklist.len(),
            firewall_rules: cfg.firewall_rules.len(),
            snat_rules: cfg.snat_rules.len(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HistoryEntryInfo {
    pub revision: u64,
    pub timestamp_unix_ms: u64,
    pub message: Option<String>,
    pub confirmed: bool,
    pub git_commit: Option<String>,
    pub summary: HistorySummary,
}

#[derive(Debug, Clone)]
struct HistoryEntry {
    revision: u64,
    timestamp_unix_ms: u64,
    message: Option<String>,
    confirmed: bool,
    git_commit: Option<String>,
    config: RouterConfig,
    pkl_source: String,
    pkl_files: BTreeMap<String, String>,
    summary: HistorySummary,
}

impl HistoryEntry {
    fn to_info(&self) -> HistoryEntryInfo {
        HistoryEntryInfo {
            revision: self.revision,
            timestamp_unix_ms: self.timestamp_unix_ms,
            message: self.message.clone(),
            confirmed: self.confirmed,
            git_commit: self.git_commit.clone(),
            summary: self.summary.clone(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum RouterEvent {
    CandidateStaged {
        has_changes: bool,
        summary: String,
    },
    CandidateDiscarded,
    Committed {
        revision: u64,
        message: Option<String>,
        pending_confirm: Option<PendingConfirmInfo>,
    },
    Confirmed {
        revision: u64,
    },
    RolledBack {
        revision: u64,
        reason: String,
    },
    TelemetryUpdated {
        telemetry: DataplaneTelemetry,
    },
    UpdateStarted {
        job_id: String,
        component: String,
        target_version: Option<String>,
    },
    UpdateProgress {
        job_id: String,
        component: String,
        progress_pct: u8,
        message: String,
    },
    UpdateCompleted {
        job_id: String,
        component: String,
        version: String,
        requires_reboot: bool,
    },
    UpdateFailed {
        job_id: String,
        component: String,
        error: String,
    },
    ExtensionsRefreshed {
        extensions_count: usize,
    },
    UiUpdated {
        version: String,
    },
}

#[derive(Debug, Clone)]
pub struct CommitStatus {
    pub drift: crate::health::Checks,
    pub failed_stages: crate::health::Checks,
    pub recovery_error: Option<String>,
    pub last_applied_ms: u64,
    pub revision: u64,
    pub running: RouterConfig,
    pub candidate: Option<RouterConfig>,
    pub has_candidate: bool,
    pub pending_confirm: Option<PendingConfirmInfo>,
    pub history_len: usize,
}

#[derive(Debug, Clone)]
pub struct DiffSnapshot {
    pub has_candidate: bool,
    pub diff: ConfigDiff,
    pub running_pkl: String,
    pub candidate_pkl: Option<String>,
    pub running_artifacts: RenderedArtifacts,
    pub candidate_artifacts: Option<RenderedArtifacts>,
}

#[derive(Debug, Clone)]
pub struct CommitOutcome {
    pub revision: u64,
    pub pending_confirm: Option<PendingConfirmInfo>,
    pub apply_report: ApplyReport,
}

#[derive(Clone)]
struct PendingConfirmState {
    revision: u64,
    deadline_unix_ms: u64,
    deadline: Instant,
    timer_id: u64,
    rollback_to_revision: u64,
    rollback_config: RouterConfig,
    rollback_pkl: String,
    rollback_pkl_files: BTreeMap<String, String>,
}

impl PendingConfirmState {
    fn to_info(&self) -> PendingConfirmInfo {
        let remaining_secs = self
            .deadline
            .saturating_duration_since(Instant::now())
            .as_secs();
        PendingConfirmInfo {
            revision: self.revision,
            deadline_unix_ms: self.deadline_unix_ms,
            remaining_secs,
        }
    }
}

struct CommitState {
    drift: crate::health::Checks,
    failed_stages: crate::health::Checks,
    recovery_error: Option<String>,
    last_applied_ms: u64,
    running: RouterConfig,
    running_pkl: String,
    running_pkl_files: BTreeMap<String, String>,
    current_revision: u64,
    next_revision: u64,
    next_timer_id: u64,
    candidate: Option<(RouterConfig, String, BTreeMap<String, String>)>,
    history: Vec<HistoryEntry>,
    confirm_tx: Option<oneshot::Sender<()>>,
    pending_confirm: Option<PendingConfirmState>,
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

#[derive(Clone)]
pub struct CommitManager {
    // Serialize writers across I/O. Readers only lock the last published state.
    transaction: Arc<Mutex<()>>,
    checkpoint: Option<PathBuf>,
    state: Arc<Mutex<CommitState>>,
    backend: Arc<dyn DataplaneBackend>,
    allowed_config_dir: PathBuf,
    git_store: Option<Arc<GitConfigStore>>,
    events: broadcast::Sender<RouterEvent>,
}

fn snapshot_pkl_files(
    allowed_config_dir: &Path,
    entry_pkl_source: &str,
) -> BTreeMap<String, String> {
    let mut files = crate::config::collect_pkl_files(allowed_config_dir).unwrap_or_default();
    files.insert("router.pkl".to_string(), entry_pkl_source.to_string());
    files
}

impl CommitManager {
    pub fn new(
        initial: RouterConfig,
        initial_pkl: String,
        backend: Arc<dyn DataplaneBackend>,
        allowed_config_dir: PathBuf,
    ) -> Self {
        let initial_pkl_files = snapshot_pkl_files(&allowed_config_dir, &initial_pkl);
        let initial_entry = HistoryEntry {
            revision: 1,
            timestamp_unix_ms: now_unix_ms(),
            message: Some("Initial configuration".to_string()),
            confirmed: true,
            git_commit: None,
            summary: HistorySummary::from_config(&initial),
            config: initial.clone(),
            pkl_source: initial_pkl.clone(),
            pkl_files: initial_pkl_files.clone(),
        };
        let (events, _) = broadcast::channel(128);
        Self {
            transaction: Arc::new(Mutex::new(())),
            checkpoint: None,
            state: Arc::new(Mutex::new(CommitState {
                drift: Default::default(),
                failed_stages: Default::default(),
                recovery_error: None,
                last_applied_ms: now_unix_ms(),
                running: initial,
                running_pkl: initial_pkl,
                running_pkl_files: initial_pkl_files,
                current_revision: 1,
                next_revision: 2,
                next_timer_id: 1,
                candidate: None,
                history: vec![initial_entry],
                confirm_tx: None,
                pending_confirm: None,
            })),
            backend,
            allowed_config_dir,
            git_store: None,
            events,
        }
    }

    pub async fn with_git_store(
        initial: RouterConfig,
        initial_pkl: String,
        backend: Arc<dyn DataplaneBackend>,
        allowed_config_dir: PathBuf,
        git_store: Option<Arc<GitConfigStore>>,
    ) -> Self {
        let initial_pkl_files = snapshot_pkl_files(&allowed_config_dir, &initial_pkl);
        let mut mgr = Self::new(initial.clone(), initial_pkl, backend, allowed_config_dir);
        mgr.git_store = git_store;
        mgr.record_git_for_revision(1, "Initial configuration", &initial, &initial_pkl_files)
            .await;
        mgr
    }

    async fn record_git_for_revision(
        &self,
        revision: u64,
        message: &str,
        cfg: &RouterConfig,
        pkl_files: &BTreeMap<String, String>,
    ) {
        let Some(store) = &self.git_store else {
            return;
        };
        let artifacts = match self.backend.preview(cfg) {
            Ok(a) => a,
            Err(e) => {
                tracing::warn!("failed rendering artifacts for git revision #{revision}: {e:#}");
                return;
            }
        };
        match store
            .record_revision(revision, message, pkl_files, &artifacts)
            .await
        {
            Ok(sha) => {
                let mut st = self.state.lock().await;
                if let Some(entry) = st.history.iter_mut().rev().find(|h| h.revision == revision) {
                    entry.git_commit = Some(sha);
                }
            }
            Err(e) => {
                tracing::warn!("failed recording git commit for revision #{revision}: {e:#}");
            }
        }
    }

    pub fn with_checkpoint(mut self, path: Option<PathBuf>) -> Self {
        self.checkpoint = path;
        self
    }

    pub async fn monitor(&self) {
        loop {
            let stamp = self.state.lock().await.last_applied_ms;
            let drift = self.backend.drift().await;
            let mut st = self.state.lock().await;
            if stamp == st.last_applied_ms && self.transaction.try_lock().is_ok() {
                st.drift = drift;
            }
            drop(st);
            tokio::time::sleep(Duration::from_secs(15)).await;
        }
    }

    pub fn backend(&self) -> &Arc<dyn DataplaneBackend> {
        &self.backend
    }

    pub fn allowed_config_dir(&self) -> &Path {
        &self.allowed_config_dir
    }

    pub fn subscribe_events(&self) -> broadcast::Receiver<RouterEvent> {
        self.events.subscribe()
    }

    pub fn emit_event(&self, event: RouterEvent) {
        let _ = self.events.send(event);
    }

    pub async fn degraded(&self) -> bool {
        let st = self.state.lock().await;
        st.recovery_error.is_some() || !st.drift.is_empty()
    }

    pub async fn status(&self) -> CommitStatus {
        let st = self.state.lock().await;
        CommitStatus {
            drift: st.drift.clone(),
            failed_stages: st.failed_stages.clone(),
            recovery_error: st.recovery_error.clone(),
            last_applied_ms: st.last_applied_ms,
            revision: st.current_revision,
            running: st.running.clone(),
            candidate: st.candidate.as_ref().map(|(c, _, _)| c.clone()),
            has_candidate: st.candidate.is_some(),
            pending_confirm: st
                .pending_confirm
                .as_ref()
                .map(PendingConfirmState::to_info),
            history_len: st.history.len(),
        }
    }

    pub async fn running(&self) -> (u64, RouterConfig, String) {
        let st = self.state.lock().await;
        (
            st.current_revision,
            st.running.clone(),
            st.running_pkl.clone(),
        )
    }

    pub async fn candidate(&self) -> Option<(RouterConfig, String)> {
        let st = self.state.lock().await;
        st.candidate
            .as_ref()
            .map(|(cfg, src, _)| (cfg.clone(), src.clone()))
    }

    pub async fn diff(&self) -> Result<DiffSnapshot> {
        let (running, running_pkl, candidate) = {
            let st = self.state.lock().await;
            (
                st.running.clone(),
                st.running_pkl.clone(),
                st.candidate
                    .as_ref()
                    .map(|(cfg, src, _)| (cfg.clone(), src.clone())),
            )
        };
        let running_artifacts = self.backend.preview(&running)?;
        let (has_candidate, diff, candidate_pkl, candidate_artifacts) = match candidate {
            Some((ref cand, ref cand_pkl)) => {
                let d = compute_diff(&running, cand);
                let art = self.backend.preview(cand)?;
                (true, d, Some(cand_pkl.clone()), Some(art))
            }
            None => (false, compute_diff(&running, &running), None, None),
        };
        Ok(DiffSnapshot {
            has_candidate,
            diff,
            running_pkl,
            candidate_pkl,
            running_artifacts,
            candidate_artifacts,
        })
    }

    pub async fn stage_pkl_path_with_source(
        &self,
        pkl_path: impl AsRef<Path>,
    ) -> Result<(RouterConfig, String, ConfigDiff)> {
        let (cfg, source) =
            RouterConfig::load_from_pkl_with_source(pkl_path, &self.allowed_config_dir).await?;
        let diff = self.stage_parsed(cfg.clone(), source.clone()).await?.1;
        Ok((cfg, source, diff))
    }

    pub async fn stage_pkl_source_with_source(
        &self,
        pkl_source: &str,
    ) -> Result<(RouterConfig, String, ConfigDiff)> {
        let cfg = RouterConfig::load_from_pkl_text(pkl_source, &self.allowed_config_dir).await?;
        let source = pkl_source.to_string();
        let diff = self.stage_parsed(cfg.clone(), source.clone()).await?.1;
        Ok((cfg, source, diff))
    }

    pub async fn stage_config(
        &self,
        cfg: RouterConfig,
    ) -> Result<(RouterConfig, String, ConfigDiff)> {
        cfg.validate()?;
        let pkl_source = cfg.to_pkl();
        let validated =
            RouterConfig::load_from_pkl_text(&pkl_source, &self.allowed_config_dir).await?;
        let diff = self
            .stage_parsed(validated.clone(), pkl_source.clone())
            .await?
            .1;
        Ok((validated, pkl_source, diff))
    }

    pub async fn stage_pkl_path(
        &self,
        pkl_path: impl AsRef<Path>,
    ) -> Result<(RouterConfig, ConfigDiff)> {
        let (cfg, source) =
            RouterConfig::load_from_pkl_with_source(pkl_path, &self.allowed_config_dir).await?;
        self.stage_parsed(cfg, source).await
    }

    pub async fn stage_pkl_source(&self, pkl_source: &str) -> Result<(RouterConfig, ConfigDiff)> {
        let cfg = RouterConfig::load_from_pkl_text(pkl_source, &self.allowed_config_dir).await?;
        self.stage_parsed(cfg, pkl_source.to_string()).await
    }

    async fn stage_parsed(
        &self,
        cfg: RouterConfig,
        source: String,
    ) -> Result<(RouterConfig, ConfigDiff)> {
        let pkl_files = snapshot_pkl_files(&self.allowed_config_dir, &source);
        let _writer = self.transaction.lock().await;
        let diff = {
            let mut st = self.state.lock().await;
            let diff = compute_diff(&st.running, &cfg);
            st.candidate = Some((cfg.clone(), source, pkl_files));
            diff
        };
        let _ = self.events.send(RouterEvent::CandidateStaged {
            has_changes: diff.has_changes,
            summary: diff.summary.clone(),
        });
        Ok((cfg, diff))
    }

    pub async fn discard_candidate(&self) -> Result<bool> {
        let _writer = self.transaction.lock().await;
        let had_candidate = {
            let mut st = self.state.lock().await;
            st.candidate.take().is_some()
        };
        if had_candidate {
            let _ = self.events.send(RouterEvent::CandidateDiscarded);
        }
        Ok(had_candidate)
    }

    pub async fn commit(
        &self,
        confirm_timeout: Option<Duration>,
        message: Option<String>,
    ) -> Result<CommitOutcome> {
        let _writer = self.transaction.lock().await;
        let st = self.state.lock().await;
        if st.pending_confirm.is_some() {
            bail!("an unconfirmed commit is pending; confirm or rollback first");
        }
        if confirm_timeout.is_some_and(|d| Instant::now().checked_add(d).is_none()) {
            bail!("confirmation timeout out of range");
        }
        let (next, next_pkl, next_pkl_files) = st
            .candidate
            .clone()
            .context("no candidate configuration staged")?;
        drop(st);
        let apply_report = self
            .apply_transaction(&next, confirm_timeout.is_none())
            .await?;
        let mut st = self.state.lock().await;
        st.candidate = None;
        st.recovery_error = None;
        st.drift.clear();
        st.last_applied_ms = now_unix_ms();
        let prev_revision = st.current_revision;
        let prev_config = st.running.clone();
        let prev_pkl = st.running_pkl.clone();
        let prev_pkl_files = st.running_pkl_files.clone();

        let new_rev = st.next_revision;
        st.next_revision += 1;
        st.running = next.clone();
        st.running_pkl = next_pkl.clone();
        st.running_pkl_files = next_pkl_files.clone();
        st.current_revision = new_rev;

        let confirmed_now = confirm_timeout.is_none();
        st.history.push(HistoryEntry {
            revision: new_rev,
            timestamp_unix_ms: now_unix_ms(),
            message: message.clone(),
            confirmed: confirmed_now,
            git_commit: None,
            summary: HistorySummary::from_config(&next),
            config: next.clone(),
            pkl_source: next_pkl,
            pkl_files: next_pkl_files.clone(),
        });
        if st.history.len() > MAX_HISTORY {
            let overflow = st.history.len() - MAX_HISTORY;
            st.history.drain(0..overflow);
        }

        let pending_info = if let Some(timeout) = confirm_timeout {
            let (tx, rx) = oneshot::channel();
            let timer_id = st.next_timer_id;
            st.next_timer_id += 1;
            let deadline = Instant::now() + timeout;
            let deadline_unix_ms = now_unix_ms().saturating_add(timeout.as_millis() as u64);

            let pending_state = PendingConfirmState {
                revision: new_rev,
                deadline_unix_ms,
                deadline,
                timer_id,
                rollback_to_revision: prev_revision,
                rollback_config: prev_config,
                rollback_pkl: prev_pkl,
                rollback_pkl_files: prev_pkl_files,
            };
            let info = pending_state.to_info();
            st.confirm_tx = Some(tx);
            st.pending_confirm = Some(pending_state);

            let manager = self.clone();
            tokio::spawn(async move {
                tokio::select! {
                    _ = rx => {}
                    _ = tokio::time::sleep_until(deadline) => manager.expire(timer_id).await,
                }
            });

            Some(info)
        } else {
            None
        };

        drop(st);

        if confirmed_now {
            let msg = message
                .as_deref()
                .unwrap_or("committed configuration change");
            self.record_git_for_revision(new_rev, msg, &next, &next_pkl_files)
                .await;
        }

        let _ = self.events.send(RouterEvent::Committed {
            revision: new_rev,
            message,
            pending_confirm: pending_info.clone(),
        });

        Ok(CommitOutcome {
            revision: new_rev,
            pending_confirm: pending_info,
            apply_report,
        })
    }

    pub async fn confirm(&self) -> Result<u64> {
        let _writer = self.transaction.lock().await;
        let (rev, msg, cfg, pkl_files) = {
            let st = self.state.lock().await;
            let pending = st
                .pending_confirm
                .clone()
                .context("no unconfirmed commit pending")?;
            if Instant::now() >= pending.deadline || st.recovery_error.is_some() {
                bail!("cannot confirm expired or degraded configuration");
            }
            let running = st.running.clone();
            drop(st);
            crate::recovery::save(self.checkpoint.as_deref(), &running).await?;
            let mut st = self.state.lock().await;
            st.pending_confirm = None;
            if let Some(tx) = st.confirm_tx.take() {
                let _ = tx.send(());
            }
            let mut commit_msg = String::from("confirmed configuration change");
            let mut cfg_opt = None;
            let mut pkl_files_opt = None;
            if let Some(entry) = st
                .history
                .iter_mut()
                .rev()
                .find(|h| h.revision == pending.revision)
            {
                entry.confirmed = true;
                if let Some(m) = &entry.message {
                    commit_msg = m.clone();
                }
                cfg_opt = Some(entry.config.clone());
                pkl_files_opt = Some(entry.pkl_files.clone());
            }
            (
                pending.revision,
                commit_msg,
                cfg_opt.unwrap_or_else(|| st.running.clone()),
                pkl_files_opt.unwrap_or_else(|| st.running_pkl_files.clone()),
            )
        };

        self.record_git_for_revision(rev, &msg, &cfg, &pkl_files)
            .await;
        let _ = self.events.send(RouterEvent::Confirmed { revision: rev });
        Ok(rev)
    }

    pub async fn rollback(&self, target_revision: Option<u64>) -> Result<(u64, RouterConfig)> {
        let _writer = self.transaction.lock().await;
        let st = self.state.lock().await;
        let pending = st.pending_confirm.clone();
        if pending
            .as_ref()
            .is_some_and(|p| Some(p.revision) == target_revision)
        {
            bail!("cannot roll back to the pending revision");
        }
        let (rev, cfg, pkl, pkl_files) = match target_revision {
            Some(rev) => st
                .history
                .iter()
                .rfind(|h| h.revision == rev)
                .map(|h| {
                    (
                        h.revision,
                        h.config.clone(),
                        h.pkl_source.clone(),
                        h.pkl_files.clone(),
                    )
                })
                .with_context(|| format!("revision {rev} not found in history"))?,
            None => {
                if let Some(p) = pending {
                    st.history
                        .iter()
                        .rfind(|h| h.revision == p.rollback_to_revision)
                        .map(|h| {
                            (
                                h.revision,
                                h.config.clone(),
                                h.pkl_source.clone(),
                                h.pkl_files.clone(),
                            )
                        })
                        .unwrap_or((
                            p.rollback_to_revision,
                            p.rollback_config,
                            p.rollback_pkl,
                            p.rollback_pkl_files,
                        ))
                } else {
                    let cur = st.current_revision;
                    st.history
                        .iter()
                        .rfind(|h| h.revision < cur && h.confirmed)
                        .or_else(|| st.history.iter().rfind(|h| h.revision < cur))
                        .map(|h| {
                            (
                                h.revision,
                                h.config.clone(),
                                h.pkl_source.clone(),
                                h.pkl_files.clone(),
                            )
                        })
                        .context("no previous revision available to roll back to")?
                }
            }
        };

        drop(st);
        self.apply_transaction(&cfg, true).await?;
        let mut st = self.state.lock().await;
        if let Some(tx) = st.confirm_tx.take() {
            let _ = tx.send(());
        }
        st.pending_confirm = None;
        st.recovery_error = None;
        st.drift.clear();
        st.last_applied_ms = now_unix_ms();
        st.running = cfg.clone();
        st.running_pkl = pkl;
        st.running_pkl_files = pkl_files.clone();
        st.current_revision = rev;
        drop(st);

        self.record_git_for_revision(
            rev,
            &format!("rollback to revision #{rev}"),
            &cfg,
            &pkl_files,
        )
        .await;

        let _ = self.events.send(RouterEvent::RolledBack {
            revision: rev,
            reason: "manual".to_string(),
        });

        Ok((rev, cfg))
    }

    pub async fn history(&self) -> (u64, Vec<HistoryEntryInfo>) {
        let st = self.state.lock().await;
        let entries = st.history.iter().map(HistoryEntry::to_info).collect();
        (st.current_revision, entries)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::types::{
        BoxFuture, DataplaneMode, PacketSimRequest, PacketSimResult, XdpStatsSnapshot,
    };

    pub struct TestBackend {
        pub applied: std::sync::Mutex<Vec<RouterConfig>>,
        pub fail_next_apply: std::sync::Mutex<Option<String>>,
        pause: std::sync::Mutex<Option<oneshot::Receiver<()>>>,
        fail_restore: std::sync::atomic::AtomicBool,
    }

    impl TestBackend {
        pub fn new() -> Self {
            Self {
                applied: std::sync::Mutex::new(Vec::new()),
                fail_next_apply: std::sync::Mutex::new(None),
                pause: Default::default(),
                fail_restore: Default::default(),
            }
        }

        pub fn set_fail_next(&self, err: Option<String>) {
            *self.fail_next_apply.lock().unwrap() = err;
        }
    }

    impl DataplaneBackend for TestBackend {
        fn mode(&self) -> DataplaneMode {
            DataplaneMode::Mock
        }

        fn apply<'a>(&'a self, cfg: &'a RouterConfig) -> BoxFuture<'a, Result<ApplyReport>> {
            Box::pin(async move {
                let pause = self.pause.lock().unwrap().take();
                if let Some(wait) = pause {
                    wait.await.unwrap();
                }
                if let Some(msg) = self.fail_next_apply.lock().unwrap().take() {
                    bail!("{msg}");
                }
                if self
                    .fail_restore
                    .swap(false, std::sync::atomic::Ordering::Relaxed)
                {
                    bail!("restore failed");
                }
                self.applied.lock().unwrap().push(cfg.clone());
                Ok(ApplyReport {
                    mode: DataplaneMode::Mock,
                    interfaces_synced: cfg.interfaces.len(),
                    blocklist_entries: cfg.xdp_blocklist.len(),
                    fastpath_ifaces: cfg.interfaces.values().filter(|i| i.fast_path).count(),
                    firewall_rules: cfg.firewall_rules.len(),
                    snat_rules: cfg.snat_rules.len(),
                    bgp_neighbors: cfg.routing.neighbors.len(),
                    users_synced: cfg.system.users.len(),
                    ssh_port: cfg.system.ssh.port,
                    warnings: Vec::new(),
                })
            })
        }

        fn preview(&self, cfg: &RouterConfig) -> Result<RenderedArtifacts> {
            Ok(RenderedArtifacts {
                frr_conf: format!("router bgp {}\n", cfg.routing.asn),
                nftables_script: format!(
                    "table inet gardenwall_filter {{ /* {} rules */ }}\n",
                    cfg.firewall_rules.len()
                ),
                sshd_conf: String::new(),
                sshd_socket_dropin: String::new(),
            })
        }

        fn telemetry<'a>(&'a self) -> BoxFuture<'a, Result<DataplaneTelemetry>> {
            Box::pin(async move {
                Ok(DataplaneTelemetry {
                    mode: DataplaneMode::Mock,
                    xdp_stats: XdpStatsSnapshot::default(),
                    blocklist_entries: Vec::new(),
                    fastpath_interfaces: Vec::new(),
                    artifacts: RenderedArtifacts::default(),
                })
            })
        }

        fn simulate_packet<'a>(
            &'a self,
            req: PacketSimRequest,
        ) -> BoxFuture<'a, Result<PacketSimResult>> {
            Box::pin(async move {
                Ok(PacketSimResult {
                    action: "XDP_PASS".into(),
                    reason: format!("test pass from {}", req.ingress_interface),
                    matched_cidr: None,
                    new_ttl: Some(req.ttl),
                    hit_count: None,
                })
            })
        }
    }

    fn config_dir() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .parent()
            .unwrap()
            .join("config")
    }

    fn load_base() -> (RouterConfig, String) {
        let dir = config_dir();
        RouterConfig::load_from_pkl_sync(dir.join("router.pkl"), &dir).unwrap()
    }

    #[tokio::test]
    async fn stage_commit_confirm_lifecycle() {
        let (base, base_pkl) = load_base();
        let backend = Arc::new(TestBackend::new());
        let mgr = CommitManager::new(
            base.clone(),
            base_pkl,
            Arc::clone(&backend) as Arc<dyn DataplaneBackend>,
            config_dir(),
        );
        let mut rx = mgr.subscribe_events();

        let new_pkl = r#"
amends "schema.pkl"
interfaces {
  ["wan0"] { device = "eth0"; addresses = new { "203.0.113.2/30" }; zone = "wan" }
}
routing { asn = 65099; routerId = "10.10.0.1" }
"#;
        let (staged, diff) = mgr.stage_pkl_source(new_pkl).await.unwrap();
        assert_eq!(staged.routing.asn, 65099);
        assert!(diff.has_changes);

        let outcome = mgr
            .commit(Some(Duration::from_secs(30)), Some("bump ASN".into()))
            .await
            .unwrap();
        assert_eq!(outcome.revision, 2);
        assert!(outcome.pending_confirm.is_some());

        let confirmed_rev = mgr.confirm().await.unwrap();
        assert_eq!(confirmed_rev, 2);

        let (cur_rev, hist) = mgr.history().await;
        assert_eq!(cur_rev, 2);
        assert_eq!(hist.len(), 2);
        assert!(hist[1].confirmed);

        // Verify expected events were emitted
        let mut seen = Vec::new();
        while let Ok(ev) = rx.try_recv() {
            seen.push(ev);
        }
        assert!(matches!(seen[0], RouterEvent::CandidateStaged { .. }));
        assert!(matches!(
            seen[1],
            RouterEvent::Committed { revision: 2, .. }
        ));
        assert!(matches!(seen[2], RouterEvent::Confirmed { revision: 2 }));
    }

    #[tokio::test]
    async fn commit_failure_restores_running_and_keeps_candidate() {
        let (base, base_pkl) = load_base();
        let backend = Arc::new(TestBackend::new());
        let mgr = CommitManager::new(
            base.clone(),
            base_pkl,
            Arc::clone(&backend) as Arc<dyn DataplaneBackend>,
            config_dir(),
        );

        let new_pkl = r#"
amends "schema.pkl"
interfaces {
  ["wan0"] { device = "eth0"; addresses = new { "203.0.113.2/30" }; zone = "wan" }
}
routing { asn = 65222; routerId = "10.10.0.1" }
"#;
        mgr.stage_pkl_source(new_pkl).await.unwrap();
        backend.set_fail_next(Some("simulated nft failure".into()));

        let err = mgr.commit(None, None).await.unwrap_err();
        assert!(err.to_string().contains("simulated nft failure"));

        // Running stayed at base (rev 1), candidate is still staged, and restore apply ran.
        let status = mgr.status().await;
        assert_eq!(status.revision, 1);
        assert_eq!(status.running.routing.asn, 65001);
        assert!(status.has_candidate);
        let applied = backend.applied.lock().unwrap();
        assert_eq!(applied.len(), 1);
        assert_eq!(applied[0].routing.asn, 65001);
    }

    #[tokio::test]
    async fn commit_confirm_timeout_rolls_back_atomically() {
        let (base, base_pkl) = load_base();
        let backend = Arc::new(TestBackend::new());
        let mgr = CommitManager::new(
            base.clone(),
            base_pkl,
            Arc::clone(&backend) as Arc<dyn DataplaneBackend>,
            config_dir(),
        );
        let mut rx = mgr.subscribe_events();

        let new_pkl = r#"
amends "schema.pkl"
interfaces {
  ["wan0"] { device = "eth0"; addresses = new { "203.0.113.2/30" }; zone = "wan" }
}
routing { asn = 65333; routerId = "10.10.0.1" }
"#;
        mgr.stage_pkl_source(new_pkl).await.unwrap();
        mgr.commit(Some(Duration::from_millis(60)), Some("risky".into()))
            .await
            .unwrap();
        assert_eq!(mgr.status().await.revision, 2);

        // Wait for timeout event
        let rolled_back = tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                match rx.recv().await {
                    Ok(RouterEvent::RolledBack { revision, reason }) => {
                        return (revision, reason);
                    }
                    Ok(_) => continue,
                    Err(e) => panic!("broadcast error: {e}"),
                }
            }
        })
        .await
        .expect("timed out waiting for rollback event");

        assert_eq!(rolled_back.0, 1);
        assert_eq!(rolled_back.1, "timeout");
        let st = mgr.status().await;
        assert_eq!(st.revision, 1);
        assert_eq!(st.running.routing.asn, 65001);
        assert!(st.pending_confirm.is_none());
    }

    #[tokio::test]
    async fn manual_rollback_cancels_pending_timer_without_double_rollback() {
        let (base, base_pkl) = load_base();
        let backend = Arc::new(TestBackend::new());
        let mgr = CommitManager::new(
            base.clone(),
            base_pkl,
            Arc::clone(&backend) as Arc<dyn DataplaneBackend>,
            config_dir(),
        );

        let new_pkl = r#"
amends "schema.pkl"
interfaces {
  ["wan0"] { device = "eth0"; addresses = new { "203.0.113.2/30" }; zone = "wan" }
}
routing { asn = 65444; routerId = "10.10.0.1" }
"#;
        mgr.stage_pkl_source(new_pkl).await.unwrap();
        mgr.commit(Some(Duration::from_millis(80)), None)
            .await
            .unwrap();

        let (rolled_to, running) = mgr.rollback(None).await.unwrap();
        assert_eq!(rolled_to, 1);
        assert_eq!(running.routing.asn, 65001);

        // Wait longer than the original 80ms timer and ensure apply wasn't called again.
        tokio::time::sleep(Duration::from_millis(150)).await;
        let applied = backend.applied.lock().unwrap();
        // 1 apply for rev 2 commit, 1 apply for manual rollback -> total 2 (no 3rd timeout apply)
        assert_eq!(applied.len(), 2);
    }

    #[tokio::test]
    async fn git_store_snapshots_all_modular_pkl_files() {
        let (base, base_pkl) = load_base();
        let backend = Arc::new(TestBackend::new());
        let tmp = tempfile::tempdir().unwrap();
        let git_dir = tmp.path().join("git-history");
        let store = Arc::new(GitConfigStore::init(git_dir.clone()).await.unwrap());

        let mgr =
            CommitManager::with_git_store(base, base_pkl, backend, config_dir(), Some(store)).await;

        let (_, history) = mgr.history().await;
        assert!(history[0].git_commit.is_some());

        let out = tokio::process::Command::new("git")
            .arg("-C")
            .arg(&git_dir)
            .args(["ls-tree", "-r", "--name-only", "HEAD"])
            .output()
            .await
            .unwrap();
        assert!(out.status.success());
        let tracked: Vec<&str> = std::str::from_utf8(&out.stdout).unwrap().lines().collect();
        for expected in [
            "router.pkl",
            "schema.pkl",
            "interfaces.pkl",
            "routing.pkl",
            "firewall.pkl",
            "frr.conf",
            "nftables.nft",
        ] {
            assert!(
                tracked.contains(&expected),
                "expected {expected} in git tree, got {tracked:?}"
            );
        }
    }

    #[tokio::test(start_paused = true)]
    async fn failed_rollbacks_keep_timer_and_retry_without_false_success() {
        let (mut cfg, source) = load_base();
        let backend = Arc::new(TestBackend::new());
        let mgr = CommitManager::new(cfg.clone(), source, backend.clone(), config_dir());
        cfg.routing.asn += 1;
        mgr.stage_parsed(cfg.clone(), cfg.to_pkl()).await.unwrap();
        mgr.commit(Some(Duration::from_secs(10)), None)
            .await
            .unwrap();
        let mut events = mgr.subscribe_events();
        assert!(mgr.rollback(Some(999)).await.is_err());
        backend.set_fail_next(Some("manual failure".into()));
        assert!(mgr.rollback(None).await.is_err());
        assert!(mgr.status().await.pending_confirm.is_some());

        backend.set_fail_next(Some("timeout failure".into()));
        tokio::time::advance(Duration::from_secs(11)).await;
        tokio::task::yield_now().await;
        let status = mgr.status().await;
        assert_eq!(status.revision, 2);
        assert!(status
            .recovery_error
            .unwrap()
            .contains("Automatic rollback failed"));
        assert!(events.try_recv().is_err());
        assert!(mgr.confirm().await.is_err());
        tokio::time::advance(Duration::from_secs(6)).await;
        tokio::task::yield_now().await;
        assert!(matches!(
            events.try_recv(),
            Ok(RouterEvent::RolledBack { revision: 1, .. })
        ));
        assert!(mgr.status().await.recovery_error.is_none());
    }

    #[tokio::test]
    async fn checkpoint_tracks_only_confirmed_changes_and_manual_rollback() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("confirmed.json");
        let (base, source) = load_base();
        let mgr = CommitManager::new(
            base.clone(),
            source,
            Arc::new(TestBackend::new()),
            config_dir(),
        )
        .with_checkpoint(Some(path.clone()));
        crate::recovery::save(Some(&path), &base).await.unwrap();
        let mut next = base.clone();
        next.routing.asn += 1;
        mgr.stage_config(next.clone()).await.unwrap();
        mgr.commit(Some(Duration::from_secs(60)), None)
            .await
            .unwrap();
        assert_eq!(crate::recovery::load(&path).unwrap().unwrap(), base);
        mgr.confirm().await.unwrap();
        assert_eq!(crate::recovery::load(&path).unwrap().unwrap(), next);
        mgr.rollback(None).await.unwrap();
        assert_eq!(crate::recovery::load(&path).unwrap().unwrap(), base);
        mgr.stage_config(next.clone()).await.unwrap();
        mgr.commit(None, None).await.unwrap();
        assert_eq!(crate::recovery::load(&path).unwrap().unwrap(), next);
        std::fs::write(&path, b"{").unwrap();
        assert!(crate::recovery::load(&path).is_err());
    }

    #[tokio::test]
    async fn checkpoint_failure_keeps_pending_confirmation() {
        let (base, source) = load_base();
        let dir = tempfile::tempdir().unwrap();
        let mgr = CommitManager::new(
            base.clone(),
            source,
            Arc::new(TestBackend::new()),
            config_dir(),
        )
        .with_checkpoint(Some(dir.path().join("missing/config.json")));
        mgr.stage_config(base).await.unwrap();
        mgr.commit(Some(Duration::from_secs(60)), None)
            .await
            .unwrap();
        assert!(mgr.confirm().await.is_err());
        assert!(mgr.status().await.pending_confirm.is_some());
    }

    #[tokio::test]
    async fn readers_see_last_published_revision_during_apply() {
        let (base, source) = load_base();
        let backend = Arc::new(TestBackend::new());
        let mgr = CommitManager::new(base.clone(), source, backend.clone(), config_dir());
        mgr.stage_config(base).await.unwrap();
        let (release, pause) = oneshot::channel();
        *backend.pause.lock().unwrap() = Some(pause);
        let writer = mgr.clone();
        let task = tokio::spawn(async move { writer.commit(None, None).await });
        tokio::task::yield_now().await;
        assert!(backend.pause.lock().unwrap().is_none());
        let status = tokio::time::timeout(Duration::from_secs(1), mgr.status())
            .await
            .unwrap();
        assert_eq!(status.revision, 1);
        assert!(status.has_candidate);
        release.send(()).unwrap();
        assert_eq!(task.await.unwrap().unwrap().revision, 2);
    }

    #[tokio::test]
    async fn failed_restoration_marks_degraded_until_reapplied() {
        let (base, source) = load_base();
        let backend = Arc::new(TestBackend::new());
        let mgr = CommitManager::new(base.clone(), source, backend.clone(), config_dir());
        mgr.stage_config(base).await.unwrap();
        backend.set_fail_next(Some("apply failure".into()));
        backend
            .fail_restore
            .store(true, std::sync::atomic::Ordering::Relaxed);
        assert!(mgr.commit(None, None).await.is_err());
        assert!(mgr.degraded().await);
        assert!(mgr.status().await.has_candidate);
        mgr.commit(None, None).await.unwrap();
        assert!(!mgr.degraded().await);
    }
}
