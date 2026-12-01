use crate::types::RenderedArtifacts;
use anyhow::{bail, Context, Result};
use std::{
    path::{Path, PathBuf},
    process::Stdio,
};
use tokio::{process::Command, sync::Mutex};

/// Local Git repository backing Gardenwall configuration revisions.
pub struct GitConfigStore {
    repo_dir: PathBuf,
    lock: Mutex<()>,
}

async fn run_git(repo_dir: &Path, args: &[&str]) -> Result<String> {
    let output = Command::new("git")
        .arg("-C")
        .arg(repo_dir)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .await
        .with_context(|| format!("failed to spawn git {:?}", args))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let stdout = String::from_utf8_lossy(&output.stdout);
        bail!(
            "git {:?} failed ({}): {} {}",
            args,
            output.status,
            stderr.trim(),
            stdout.trim()
        );
    }

    Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
}

impl GitConfigStore {
    /// Initialize (or open) an isolated Git repository in `repo_dir`.
    pub async fn init(repo_dir: PathBuf) -> Result<Self> {
        tokio::fs::create_dir_all(&repo_dir)
            .await
            .with_context(|| format!("failed to create git state dir {}", repo_dir.display()))?;

        let git_dir = repo_dir.join(".git");
        if !git_dir.exists() {
            run_git(&repo_dir, &["init", "-b", "main"]).await?;
        }
        run_git(&repo_dir, &["config", "user.name", "gardenwall"]).await?;
        run_git(&repo_dir, &["config", "user.email", "routerd@gardenwall.local"]).await?;

        Ok(Self {
            repo_dir,
            lock: Mutex::new(()),
        })
    }

    /// Write `router.pkl`, `frr.conf`, and `nftables.nft` and create a Git commit.
    /// Returns the short 7-character commit SHA.
    pub async fn record_revision(
        &self,
        revision: u64,
        message: &str,
        pkl_source: &str,
        artifacts: &RenderedArtifacts,
    ) -> Result<String> {
        let _guard = self.lock.lock().await;

        tokio::fs::write(self.repo_dir.join("router.pkl"), pkl_source.as_bytes()).await?;
        tokio::fs::write(
            self.repo_dir.join("frr.conf"),
            artifacts.frr_conf.as_bytes(),
        )
        .await?;
        tokio::fs::write(
            self.repo_dir.join("nftables.nft"),
            artifacts.nftables_script.as_bytes(),
        )
        .await?;

        run_git(
            &self.repo_dir,
            &["add", "--", "router.pkl", "frr.conf", "nftables.nft"],
        )
        .await?;

        let clean_msg = if message.trim().is_empty() {
            format!("rev #{revision}: configuration update")
        } else {
            format!("rev #{revision}: {}", message.trim())
        };
        run_git(
            &self.repo_dir,
            &["commit", "--allow-empty", "-m", &clean_msg],
        )
        .await?;

        run_git(&self.repo_dir, &["rev-parse", "--short=7", "HEAD"]).await
    }

    pub fn repo_dir(&self) -> &Path {
        &self.repo_dir
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn init_and_record_revision_creates_isolated_git_commits() {
        let tmp = tempfile::tempdir().unwrap();
        let repo_dir = tmp.path().join("history");
        let store = GitConfigStore::init(repo_dir.clone()).await.unwrap();
        assert!(repo_dir.join(".git").is_dir());

        let art1 = RenderedArtifacts {
            frr_conf: "router bgp 65001\n".into(),
            nftables_script: "table inet gardenwall_filter {}\n".into(),
        };
        let sha1 = store
            .record_revision(1, "Initial configuration", "amends \"schema.pkl\"\n", &art1)
            .await
            .unwrap();
        assert_eq!(sha1.len(), 7);

        let art2 = RenderedArtifacts {
            frr_conf: "router bgp 65002\n".into(),
            nftables_script: "table inet gardenwall_filter {}\n".into(),
        };
        let sha2 = store
            .record_revision(2, "Update ASN", "amends \"schema.pkl\"\n// rev 2\n", &art2)
            .await
            .unwrap();
        assert_eq!(sha2.len(), 7);
        assert_ne!(sha1, sha2);

        let log = run_git(&repo_dir, &["log", "--oneline"]).await.unwrap();
        assert!(log.contains("rev #2: Update ASN"));
        assert!(log.contains("rev #1: Initial configuration"));
    }
}
