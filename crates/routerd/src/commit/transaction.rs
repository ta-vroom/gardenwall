use super::*;

impl CommitManager {
    // Caller holds the transaction lock. Keep the published state intact until
    // both application and (for confirmed revisions) persistence succeed.
    pub(super) async fn apply_transaction(
        &self,
        next: &RouterConfig,
        persist: bool,
    ) -> Result<ApplyReport> {
        let result = async {
            let report = self.backend.apply(next).await?;
            if persist {
                crate::recovery::save(self.checkpoint.as_deref(), next).await?;
            }
            Ok::<_, anyhow::Error>(report)
        }
        .await;
        if let Err(err) = &result {
            self.state.lock().await.failed_stages = self.backend.stages();
            if err.is::<crate::health::PreflightError>() {
                return result;
            }
            let running = self.state.lock().await.running.clone();
            if let Err(restore) = self.backend.apply(&running).await {
                let message = format!("apply failed ({err:#}), restoration failed ({restore:#})");
                tracing::error!("{message}");
                self.state.lock().await.recovery_error = Some("Configuration restoration failed. Reapply a known good revision and check the routerd logs.".into());
                bail!("{message}");
            }
            let mut st = self.state.lock().await;
            st.drift.clear();
            st.last_applied_ms = now_unix_ms();
            st.recovery_error = None;
        }
        result
    }

    pub(super) async fn expire(&self, timer_id: u64) {
        loop {
            {
                let _writer = self.transaction.lock().await;
                let pending = self.state.lock().await.pending_confirm.clone();
                let Some(p) = pending.filter(|p| p.timer_id == timer_id) else {
                    return;
                };
                // Never restore the expired candidate on a partial failure.
                let result = self.backend.apply(&p.rollback_config).await;
                let mut st = self.state.lock().await;
                match result {
                    Ok(_) => {
                        st.running = p.rollback_config;
                        st.running_pkl = p.rollback_pkl;
                        st.running_pkl_files = p.rollback_pkl_files;
                        st.current_revision = p.rollback_to_revision;
                        st.drift.clear();
                        st.last_applied_ms = now_unix_ms();
                        st.recovery_error = None;
                        st.pending_confirm = None;
                        st.confirm_tx = None;
                        let _ = self.events.send(RouterEvent::RolledBack {
                            revision: st.current_revision,
                            reason: "timeout".into(),
                        });
                        return;
                    }
                    Err(err) => {
                        tracing::error!("automatic rollback failed: {err:#}");
                        st.failed_stages = self.backend.stages();
                        st.recovery_error =
                            Some("Automatic rollback failed. Retrying in 5 seconds.".into());
                    }
                }
            }
            tokio::time::sleep(Duration::from_secs(5)).await;
        }
    }
}
