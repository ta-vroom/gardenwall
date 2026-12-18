mod generations;
mod policy;
mod transaction;
use crate::{
    config::{compute_diff, ConfigChange, ConfigDiff},
    git_store::GitConfigStore,
    types::{ApplyReport, DataplaneBackend, DataplaneTelemetry, RenderedArtifacts, RouterConfig},
};
use anyhow::{bail, Context, Result};
pub use policy::CommitPolicy;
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

pub(crate) enum Verification {
    Manual,
    Drift,
    Reconnect(Instant),
}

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
    #[serde(default)]
    pub generation_hash: Option<String>,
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
            generation_hash: None,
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
    UpdateCanceled {
        job_id: String,
        component: String,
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
    pub running_artifacts: RenderedArtifacts,
    pub candidate_artifacts: Option<RenderedArtifacts>,
}

#[derive(Debug, Clone)]
pub struct CommitOutcome {
    pub policy: CommitPolicy,
    pub revision: u64,
    pub pending_confirm: Option<PendingConfirmInfo>,
    pub apply_report: ApplyReport,
}

#[derive(Clone)]
struct PendingConfirmState {
    policy: CommitPolicy,
    applied_at: Instant,
    revision: u64,
    deadline_unix_ms: u64,
    deadline: Instant,
    timer_id: u64,
    rollback_to_revision: u64,
    rollback_config: RouterConfig,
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
    current_revision: u64,
    next_revision: u64,
    next_timer_id: u64,
    candidate: Option<RouterConfig>,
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
    generations: Option<Arc<Mutex<generations::Store>>>,
    state: Arc<Mutex<CommitState>>,
    backend: Arc<dyn DataplaneBackend>,
    git_store: Option<Arc<GitConfigStore>>,
    events: broadcast::Sender<RouterEvent>,
}

impl CommitManager {
    pub fn new(initial: RouterConfig, backend: Arc<dyn DataplaneBackend>) -> Self {
        let initial_entry = HistoryEntry {
            revision: 1,
            timestamp_unix_ms: now_unix_ms(),
            message: Some("Initial configuration".to_string()),
            confirmed: true,
            git_commit: None,
            summary: HistorySummary::from_config(&initial),
            config: initial.clone(),
        };
        let (events, _) = broadcast::channel(128);
        Self {
            transaction: Arc::new(Mutex::new(())),
            checkpoint: None,
            generations: None,
            state: Arc::new(Mutex::new(CommitState {
                drift: Default::default(),
                failed_stages: Default::default(),
                recovery_error: None,
                last_applied_ms: now_unix_ms(),
                running: initial,
                current_revision: 1,
                next_revision: 2,
                next_timer_id: 1,
                candidate: None,
                history: vec![initial_entry],
                confirm_tx: None,
                pending_confirm: None,
            })),
            backend,
            git_store: None,
            events,
        }
    }

    pub async fn with_git_store(
        initial: RouterConfig,
        backend: Arc<dyn DataplaneBackend>,
        git_store: Option<Arc<GitConfigStore>>,
    ) -> Self {
        let mut mgr = Self::new(initial.clone(), backend);
        mgr.git_store = git_store;
        mgr.record_git_for_revision(1, "Initial configuration", &initial)
            .await;
        mgr
    }

    async fn record_git_for_revision(&self, revision: u64, message: &str, cfg: &RouterConfig) {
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
            .record_revision(revision, message, cfg, &artifacts)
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

    pub(crate) fn set_git_store(&mut self, store: Option<Arc<GitConfigStore>>) {
        self.git_store = store;
    }

    pub fn with_checkpoint(mut self, path: Option<PathBuf>) -> Self {
        self.checkpoint = path;
        self
    }

    pub async fn monitor(&self) {
        // Keep subscriptions alive during slow inspections and coalesce bursts
        // into a single pending snapshot. JoinSet cancels both on shutdown.
        let wake = Arc::new(tokio::sync::Notify::new());
        let mut watchers = tokio::task::JoinSet::new();
        if self.backend.mode() == crate::types::DataplaneMode::Real {
            for network in [true, false] {
                let wake = wake.clone();
                watchers.spawn(async move {
                    loop {
                        let result = if network {
                            crate::netlink::watch(&wake).await
                        } else {
                            crate::systemd::watch(&wake).await
                        };
                        if let Err(e) = result {
                            tracing::warn!("drift subscription interrupted: {e:#}");
                        }
                        wake.notify_one();
                        tokio::time::sleep(Duration::from_secs(3)).await;
                    }
                });
            }
            // Each subscription also requests a fresh scan after reconnecting.
            let _ = tokio::time::timeout(Duration::from_secs(2), wake.notified()).await;
        }
        loop {
            let stamp = self.state.lock().await.last_applied_ms;
            let drift = self.backend.drift().await;
            let mut st = self.state.lock().await;
            if stamp == st.last_applied_ms && self.transaction.try_lock().is_ok() {
                st.drift = drift;
            }
            drop(st);
            if tokio::time::timeout(Duration::from_secs(15), wake.notified())
                .await
                .is_ok()
            {
                tokio::time::sleep(Duration::from_millis(300)).await;
            }
        }
    }

    pub fn backend(&self) -> &Arc<dyn DataplaneBackend> {
        &self.backend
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
            candidate: st.candidate.clone(),
            has_candidate: st.candidate.is_some(),
            pending_confirm: st
                .pending_confirm
                .as_ref()
                .map(PendingConfirmState::to_info),
            history_len: if self.generations.is_some() {
                (st.next_revision - 1) as usize
            } else {
                st.history.len()
            },
        }
    }

    pub async fn running(&self) -> (u64, RouterConfig) {
        let st = self.state.lock().await;
        (st.current_revision, st.running.clone())
    }

    pub async fn candidate(&self) -> Option<RouterConfig> {
        let st = self.state.lock().await;
        st.candidate.clone()
    }

    pub async fn diff(&self) -> Result<DiffSnapshot> {
        let (running, candidate) = {
            let st = self.state.lock().await;
            (st.running.clone(), st.candidate.clone())
        };
        let running_artifacts = self.backend.preview(&running)?;
        let (has_candidate, diff, candidate_artifacts) = match candidate {
            Some(ref cand) => {
                let d = compute_diff(&running, cand);
                let art = self.backend.preview(cand)?;
                (true, d, Some(art))
            }
            None => (false, compute_diff(&running, &running), None),
        };
        Ok(DiffSnapshot {
            has_candidate,
            diff,
            running_artifacts,
            candidate_artifacts,
        })
    }

    pub async fn stage_config(&self, cfg: RouterConfig) -> Result<(RouterConfig, ConfigDiff)> {
        cfg.validate()?;
        let _writer = self.transaction.lock().await;
        let diff = {
            let mut st = self.state.lock().await;
            let diff = compute_diff(&st.running, &cfg);
            st.candidate = Some(cfg.clone());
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
        self.commit_with_policy(confirm_timeout, message, None, None)
            .await
    }

    pub async fn commit_with_policy(
        &self,
        requested: Option<Duration>,
        message: Option<String>,
        port: Option<u16>,
        direct: Option<RouterConfig>,
    ) -> Result<CommitOutcome> {
        let _writer = self.transaction.lock().await;
        let st = self.state.lock().await;
        if st.pending_confirm.is_some() {
            bail!("an unconfirmed commit is pending; confirm or rollback first");
        }
        if requested.is_some_and(|d| Instant::now().checked_add(d).is_none()) {
            bail!("confirmation timeout out of range");
        }
        if let Some(config) = &direct {
            config.validate()?;
            if st.candidate.is_some() {
                bail!("candidate already staged, commit or discard it before applying a file");
            }
        }
        let next = direct
            .or_else(|| st.candidate.clone())
            .context("no candidate configuration staged")?;
        let policy = match requested {
            Some(Duration::ZERO) => CommitPolicy::Immediate,
            Some(_) => CommitPolicy::ManualConfirm,
            None => CommitPolicy::classify(&ConfigChange::between(&st.running, &next), port),
        };
        let confirm_timeout = (policy != CommitPolicy::Immediate)
            .then(|| requested.unwrap_or(Duration::from_secs(120)));
        let new_rev = st.next_revision;
        drop(st);
        let confirmed_now = confirm_timeout.is_none();
        let entry = HistoryEntry {
            revision: new_rev,
            timestamp_unix_ms: now_unix_ms(),
            message: message.clone(),
            confirmed: confirmed_now,
            git_commit: None,
            summary: HistorySummary::from_config(&next),
            config: next.clone(),
        };
        let apply_report = self.apply_transaction(&entry, true).await?;
        let mut st = self.state.lock().await;
        st.candidate = None;
        st.recovery_error = None;
        st.drift.clear();
        st.last_applied_ms = now_unix_ms();
        let prev_revision = st.current_revision;
        let prev_config = st.running.clone();

        st.next_revision += 1;
        st.running = next.clone();
        st.current_revision = new_rev;

        st.history.push(entry);
        let limit = if self.generations.is_some() && self.git_store.is_none() {
            1
        } else {
            MAX_HISTORY
        };
        if st.history.len() > limit {
            let overflow = st.history.len() - limit;
            st.history.drain(0..overflow);
        }

        let pending_info = if let Some(timeout) = confirm_timeout {
            let (tx, rx) = oneshot::channel();
            let timer_id = st.next_timer_id;
            st.next_timer_id += 1;
            let deadline = Instant::now() + timeout;
            let deadline_unix_ms = now_unix_ms().saturating_add(timeout.as_millis() as u64);

            let pending_state = PendingConfirmState {
                policy,
                applied_at: Instant::now(),
                revision: new_rev,
                deadline_unix_ms,
                deadline,
                timer_id,
                rollback_to_revision: prev_revision,
                rollback_config: prev_config,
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
            self.record_git_for_revision(new_rev, msg, &next).await;
        }

        let _ = self.events.send(RouterEvent::Committed {
            revision: new_rev,
            message,
            pending_confirm: pending_info.clone(),
        });

        drop(_writer);
        let mut pending_info = pending_info;
        if policy == CommitPolicy::AutoVerify {
            match self
                .confirm_checked(Some(new_rev), Verification::Drift)
                .await
            {
                Ok(_) => pending_info = None,
                Err(err) => tracing::warn!("Leaving revision {new_rev} pending: {err:#}"),
            }
        }
        Ok(CommitOutcome {
            policy,
            revision: new_rev,
            pending_confirm: pending_info,
            apply_report,
        })
    }

    pub async fn confirm(&self) -> Result<u64> {
        self.confirm_checked(None, Verification::Manual).await
    }

    pub(crate) async fn confirm_checked(
        &self,
        expected: Option<u64>,
        verification: Verification,
    ) -> Result<u64> {
        if !matches!(verification, Verification::Manual) {
            let drift = tokio::time::timeout(Duration::from_secs(5), self.backend.drift()).await?;
            if !drift.is_empty() {
                bail!("dataplane drift detected");
            }
        }
        let _writer = self.transaction.lock().await;
        let entry = {
            let st = self.state.lock().await;
            let pending = st
                .pending_confirm
                .clone()
                .context("no unconfirmed commit pending")?;
            if expected.is_some_and(|revision| revision != pending.revision) {
                bail!("pending revision changed");
            }
            match verification {
                Verification::Manual => {}
                Verification::Drift
                    if expected.is_some() && pending.policy == CommitPolicy::AutoVerify => {}
                Verification::Reconnect(connected)
                    if expected.is_some()
                        && pending.policy == CommitPolicy::ReconnectAndVerify
                        && connected > pending.applied_at => {}
                _ => bail!("verification requires a fresh connection for the pending revision"),
            }
            if Instant::now() >= pending.deadline || st.recovery_error.is_some() {
                bail!("cannot confirm expired or degraded configuration");
            }
            let entry = st
                .history
                .iter()
                .find(|h| h.revision == pending.revision)
                .context("pending generation missing")?
                .clone();
            drop(st);
            self.persist_revision(&entry, false).await?;
            let mut st = self.state.lock().await;
            st.pending_confirm = None;
            if let Some(tx) = st.confirm_tx.take() {
                let _ = tx.send(());
            }
            if let Some(rev) = st.history.iter_mut().find(|h| h.revision == entry.revision) {
                rev.confirmed = true;
            }
            entry
        };
        let rev = entry.revision;
        self.record_git_for_revision(
            rev,
            entry
                .message
                .as_deref()
                .unwrap_or("confirmed configuration change"),
            &entry.config,
        )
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
        let target = target_revision.or_else(|| pending.as_ref().map(|p| p.rollback_to_revision));
        let entry = if self.generations.is_some() {
            drop(st);
            self.stored_rollback(target).await?
        } else {
            let entry = match target {
                Some(id) => st.history.iter().find(|h| h.revision == id),
                None => st
                    .history
                    .iter()
                    .rfind(|h| h.revision < st.current_revision && h.confirmed),
            }
            .context("no matching revision available to roll back to")?
            .clone();
            drop(st);
            entry
        };
        self.apply_transaction(&entry, false).await?;
        let HistoryEntry {
            revision: rev,
            config: cfg,
            ..
        } = entry;
        let mut st = self.state.lock().await;
        if let Some(tx) = st.confirm_tx.take() {
            let _ = tx.send(());
        }
        st.pending_confirm = None;
        st.recovery_error = None;
        st.drift.clear();
        st.last_applied_ms = now_unix_ms();
        st.running = cfg.clone();
        st.current_revision = rev;
        drop(st);

        self.record_git_for_revision(rev, &format!("rollback to revision #{rev}"), &cfg)
            .await;

        let _ = self.events.send(RouterEvent::RolledBack {
            revision: rev,
            reason: "manual".to_string(),
        });

        Ok((rev, cfg))
    }

    pub async fn history(&self) -> (u64, Vec<HistoryEntryInfo>) {
        let _writer = self.transaction.lock().await;
        let st = self.state.lock().await;
        let entries = if let Some(store) = &self.generations {
            let mut entries = store.lock().await.history();
            for info in &mut entries {
                if let Some(entry) = st.history.iter().find(|e| e.revision == info.revision) {
                    info.git_commit = entry.git_commit.clone();
                }
            }
            entries
        } else {
            st.history.iter().map(HistoryEntry::to_info).collect()
        };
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
        drift: std::sync::Mutex<crate::health::Checks>,
        pub fail_next_apply: std::sync::Mutex<Option<String>>,
        pause: std::sync::Mutex<Option<oneshot::Receiver<()>>>,
        fail_restore: std::sync::atomic::AtomicBool,
    }

    impl TestBackend {
        pub fn new() -> Self {
            Self {
                applied: std::sync::Mutex::new(Vec::new()),
                drift: Default::default(),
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
        fn drift(&self) -> BoxFuture<'_, crate::health::Checks> {
            Box::pin(async { self.drift.lock().unwrap().clone() })
        }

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
                    traffic: None,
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

    #[tokio::test]
    async fn automatic_policy_checks_drift_and_preserves_manual_override() {
        let mut cfg = crate::types::RouterConfig::sample();
        cfg.network = Some(Default::default());
        let backend = Arc::new(TestBackend::new());
        let mgr = CommitManager::new(cfg.clone(), backend.clone());
        cfg.firewall_rules[0].name = "renamed".into();
        mgr.stage_config(cfg.clone()).await.unwrap();
        let out = mgr.commit(None, None).await.unwrap();
        assert_eq!(out.policy, CommitPolicy::Immediate);
        assert!(out.pending_confirm.is_none());

        for (host, drift) in [("ntp.home.arpa", false), ("time.home.arpa", true)] {
            if drift {
                backend
                    .drift
                    .lock()
                    .unwrap()
                    .insert("network".into(), "changed".into());
            }
            cfg.network.as_mut().unwrap().ntp_servers = vec![host.into()];
            mgr.stage_config(cfg.clone()).await.unwrap();
            let out = mgr.commit(None, None).await.unwrap();
            assert_eq!(out.policy, CommitPolicy::AutoVerify);
            assert_eq!(out.pending_confirm.is_some(), drift);
            assert_eq!(mgr.status().await.pending_confirm.is_some(), drift);
        }
        mgr.rollback(None).await.unwrap();
        cfg.snat_rules.clear();
        mgr.stage_config(cfg).await.unwrap();
        let out = mgr.commit(Some(Duration::ZERO), None).await.unwrap();
        assert_eq!(out.policy, CommitPolicy::Immediate);
        assert!(out.pending_confirm.is_none());
    }

    #[tokio::test]
    async fn stage_commit_confirm_lifecycle() {
        let base = crate::types::RouterConfig::sample();
        let backend = Arc::new(TestBackend::new());
        let mgr = CommitManager::new(
            base.clone(),
            Arc::clone(&backend) as Arc<dyn DataplaneBackend>,
        );
        let mut rx = mgr.subscribe_events();

        let mut proposed = mgr.running().await.1;
        proposed.routing.asn = 65099;
        let (staged, diff) = mgr.stage_config(proposed).await.unwrap();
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
        let base = crate::types::RouterConfig::sample();
        let backend = Arc::new(TestBackend::new());
        let mgr = CommitManager::new(
            base.clone(),
            Arc::clone(&backend) as Arc<dyn DataplaneBackend>,
        );

        let mut proposed = mgr.running().await.1;
        proposed.routing.asn = 65222;
        mgr.stage_config(proposed).await.unwrap();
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
        let base = crate::types::RouterConfig::sample();
        let backend = Arc::new(TestBackend::new());
        let mgr = CommitManager::new(
            base.clone(),
            Arc::clone(&backend) as Arc<dyn DataplaneBackend>,
        );
        let mut rx = mgr.subscribe_events();

        let mut proposed = mgr.running().await.1;
        proposed.routing.asn = 65333;
        mgr.stage_config(proposed).await.unwrap();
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
        let base = crate::types::RouterConfig::sample();
        let backend = Arc::new(TestBackend::new());
        let mgr = CommitManager::new(
            base.clone(),
            Arc::clone(&backend) as Arc<dyn DataplaneBackend>,
        );

        let mut proposed = mgr.running().await.1;
        proposed.routing.asn = 65444;
        mgr.stage_config(proposed).await.unwrap();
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
    async fn git_store_snapshots_config_and_artifacts() {
        let base = crate::types::RouterConfig::sample();
        let backend = Arc::new(TestBackend::new());
        let tmp = tempfile::tempdir().unwrap();
        let git_dir = tmp.path().join("git-history");
        let store = Arc::new(GitConfigStore::init(git_dir.clone()).await.unwrap());

        let mgr = CommitManager::with_git_store(base, backend, Some(store)).await;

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
        for expected in ["router.cbor", "frr.conf", "nftables.nft"] {
            assert!(
                tracked.contains(&expected),
                "expected {expected} in git tree, got {tracked:?}"
            );
        }
    }

    #[tokio::test(start_paused = true)]
    async fn failed_rollbacks_keep_timer_and_retry_without_false_success() {
        let mut cfg = crate::types::RouterConfig::sample();
        let backend = Arc::new(TestBackend::new());
        let mgr = CommitManager::new(cfg.clone(), backend.clone());
        cfg.routing.asn += 1;
        mgr.stage_config(cfg.clone()).await.unwrap();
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
        let path = dir.path().join("confirmed.cbor");
        let base = crate::types::RouterConfig::sample();
        let mgr = CommitManager::new(base.clone(), Arc::new(TestBackend::new()))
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
        mgr.commit(Some(Duration::ZERO), None).await.unwrap();
        assert_eq!(crate::recovery::load(&path).unwrap().unwrap(), next);
        std::fs::write(&path, b"{").unwrap();
        assert!(crate::recovery::load(&path).is_err());
    }

    #[tokio::test]
    async fn checkpoint_failure_keeps_pending_confirmation() {
        let base = crate::types::RouterConfig::sample();
        let dir = tempfile::tempdir().unwrap();
        let mgr = CommitManager::new(base.clone(), Arc::new(TestBackend::new()))
            .with_checkpoint(Some(dir.path().join("missing/config.cbor")));
        mgr.stage_config(base).await.unwrap();
        mgr.commit(Some(Duration::from_secs(60)), None)
            .await
            .unwrap();
        assert!(mgr.confirm().await.is_err());
        assert!(mgr.status().await.pending_confirm.is_some());
    }

    #[tokio::test]
    async fn readers_see_last_published_revision_during_apply() {
        let base = crate::types::RouterConfig::sample();
        let backend = Arc::new(TestBackend::new());
        let mgr = CommitManager::new(base.clone(), backend.clone());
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
        let base = crate::types::RouterConfig::sample();
        let backend = Arc::new(TestBackend::new());
        let mgr = CommitManager::new(base.clone(), backend.clone());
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
