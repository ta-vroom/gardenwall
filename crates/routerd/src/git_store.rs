use crate::types::RenderedArtifacts;
use anyhow::{bail, Context, Result};
use std::{
    collections::BTreeMap,
    path::{Component, Path, PathBuf},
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

fn validate_rel_pkl_path(rel_path: &str) -> Result<PathBuf> {
    if rel_path.is_empty() {
        bail!("relative pkl path must not be empty");
    }
    let rel = Path::new(rel_path);
    if !rel.is_relative() {
        bail!("pkl path {rel_path:?} must be relative");
    }
    if rel.extension().and_then(|e| e.to_str()) != Some("pkl") {
        bail!("pkl path {rel_path:?} must end with .pkl");
    }
    for comp in rel.components() {
        match comp {
            Component::Normal(s) => {
                if s == ".git" {
                    bail!("pkl path {rel_path:?} must not reference .git");
                }
            }
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                bail!("pkl path {rel_path:?} contains invalid path component");
            }
        }
    }
    Ok(rel.to_path_buf())
}

fn remove_stale_pkl_files(
    repo_root: &Path,
    dir: &Path,
    expected: &BTreeMap<String, String>,
) -> Result<bool> {
    let mut has_entries = false;
    for entry in std::fs::read_dir(dir)
        .with_context(|| format!("failed reading git store dir {}", dir.display()))?
    {
        let entry = entry?;
        let name = entry.file_name();
        if name == ".git" {
            has_entries = true;
            continue;
        }
        let path = entry.path();
        let file_type = entry.file_type()?;
        if file_type.is_dir() {
            let child_has_entries = remove_stale_pkl_files(repo_root, &path, expected)?;
            if !child_has_entries {
                std::fs::remove_dir(&path)?;
            } else {
                has_entries = true;
            }
        } else if file_type.is_file() && path.extension().and_then(|e| e.to_str()) == Some("pkl") {
            let rel = path
                .strip_prefix(repo_root)
                .context("failed stripping repo_root prefix")?;
            let rel_key = rel
                .components()
                .map(|c| c.as_os_str().to_string_lossy().into_owned())
                .collect::<Vec<_>>()
                .join("/");
            if !expected.contains_key(&rel_key) {
                std::fs::remove_file(&path)?;
            } else {
                has_entries = true;
            }
        } else {
            has_entries = true;
        }
    }
    Ok(has_entries)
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
        run_git(
            &repo_dir,
            &["config", "user.email", "routerd@gardenwall.local"],
        )
        .await?;

        Ok(Self {
            repo_dir,
            lock: Mutex::new(()),
        })
    }

    /// Write all snapshotted `.pkl` files, `frr.conf`, and `nftables.nft` and create a Git commit.
    /// Returns the short 7-character commit SHA.
    pub async fn record_revision(
        &self,
        revision: u64,
        message: &str,
        pkl_files: &BTreeMap<String, String>,
        artifacts: &RenderedArtifacts,
    ) -> Result<String> {
        let _guard = self.lock.lock().await;

        let mut validated = Vec::with_capacity(pkl_files.len());
        for (rel_path, content) in pkl_files {
            let rel = validate_rel_pkl_path(rel_path)?;
            validated.push((rel, content));
        }

        let repo_dir = self.repo_dir.clone();
        let expected_keys = pkl_files.clone();
        tokio::task::spawn_blocking(move || {
            remove_stale_pkl_files(&repo_dir, &repo_dir, &expected_keys)
        })
        .await
        .context("stale pkl cleanup task panicked")??;

        for (rel, content) in validated {
            let dst = self.repo_dir.join(rel);
            if let Some(parent) = dst.parent() {
                tokio::fs::create_dir_all(parent).await?;
            }
            tokio::fs::write(dst, content.as_bytes()).await?;
        }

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
        tokio::fs::write(
            self.repo_dir.join("sshd_config.conf"),
            artifacts.sshd_conf.as_bytes(),
        )
        .await?;
        tokio::fs::write(
            self.repo_dir.join("sshd.socket.conf"),
            artifacts.sshd_socket_dropin.as_bytes(),
        )
        .await?;

        run_git(&self.repo_dir, &["add", "-A"]).await?;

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
            sshd_conf: "Port 2222\n".into(),
            sshd_socket_dropin: "[Socket]\nListenStream=\nListenStream=2222\n".into(),
        };
        let pkl1 = BTreeMap::from([
            (
                "router.pkl".to_string(),
                "amends \"schema.pkl\"\n".to_string(),
            ),
            (
                "firewall.pkl".to_string(),
                "firewallRules = new {}\n".to_string(),
            ),
            (
                "policies/bgp.pkl".to_string(),
                "prefixLists = new {}\n".to_string(),
            ),
        ]);
        let sha1 = store
            .record_revision(1, "Initial configuration", &pkl1, &art1)
            .await
            .unwrap();
        assert_eq!(sha1.len(), 7);

        let files_rev1 = run_git(&repo_dir, &["ls-tree", "-r", "--name-only", "HEAD"])
            .await
            .unwrap();
        assert!(files_rev1.lines().any(|l| l == "router.pkl"));
        assert!(files_rev1.lines().any(|l| l == "firewall.pkl"));
        assert!(files_rev1.lines().any(|l| l == "policies/bgp.pkl"));
        assert!(files_rev1.lines().any(|l| l == "frr.conf"));
        assert!(files_rev1.lines().any(|l| l == "nftables.nft"));
        assert!(files_rev1.lines().any(|l| l == "sshd_config.conf"));
        assert!(files_rev1.lines().any(|l| l == "sshd.socket.conf"));

        let art2 = RenderedArtifacts {
            frr_conf: "router bgp 65002\n".into(),
            nftables_script: "table inet gardenwall_filter {}\n".into(),
            sshd_conf: "Port 2222\n".into(),
            sshd_socket_dropin: "[Socket]\nListenStream=\nListenStream=2222\n".into(),
        };
        let pkl2 = BTreeMap::from([(
            "router.pkl".to_string(),
            "amends \"schema.pkl\"\n// rev 2\n".to_string(),
        )]);
        let sha2 = store
            .record_revision(2, "Update ASN", &pkl2, &art2)
            .await
            .unwrap();
        assert_eq!(sha2.len(), 7);
        assert_ne!(sha1, sha2);

        let files_rev2 = run_git(&repo_dir, &["ls-tree", "-r", "--name-only", "HEAD"])
            .await
            .unwrap();
        assert!(files_rev2.lines().any(|l| l == "router.pkl"));
        assert!(!files_rev2.lines().any(|l| l == "firewall.pkl"));
        assert!(!files_rev2.lines().any(|l| l == "policies/bgp.pkl"));

        let log = run_git(&repo_dir, &["log", "--oneline"]).await.unwrap();
        assert!(log.contains("rev #2: Update ASN"));
        assert!(log.contains("rev #1: Initial configuration"));
    }

    #[tokio::test]
    async fn record_revision_rejects_traversal_paths() {
        let tmp = tempfile::tempdir().unwrap();
        let store = GitConfigStore::init(tmp.path().join("history"))
            .await
            .unwrap();
        let art = RenderedArtifacts {
            frr_conf: String::new(),
            nftables_script: String::new(),
            sshd_conf: String::new(),
            sshd_socket_dropin: String::new(),
        };
        let bad = BTreeMap::from([("../escape.pkl".to_string(), "x = 1".to_string())]);
        let err = store
            .record_revision(1, "bad", &bad, &art)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("invalid path component"));
    }
}
