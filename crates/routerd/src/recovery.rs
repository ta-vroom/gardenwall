//! A single atomic checkpoint, independent of the best-effort Git audit log.
use crate::types::RouterConfig;
use anyhow::{Context, Result};
use std::{fs::File, io::ErrorKind, path::Path};

pub fn load(path: &Path) -> Result<Option<RouterConfig>> {
    let file = match File::open(path) {
        Ok(file) => file,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    let config: RouterConfig =
        serde_json::from_reader(file).context("invalid confirmed configuration")?;
    config.validate()?;
    Ok(Some(config))
}

pub async fn save(path: Option<&Path>, config: &RouterConfig) -> Result<()> {
    let Some(path) = path else { return Ok(()) };
    let path = path.to_owned();
    let config = config.clone();
    tokio::task::spawn_blocking(move || -> Result<()> {
        let dir = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let mut tmp = tempfile::NamedTempFile::new_in(dir)?;
        serde_json::to_writer(&mut tmp, &config)?;
        tmp.as_file().sync_all()?;
        tmp.persist(&path)?;
        // Rename has committed. Reverting the live configuration now would diverge from disk.
        if let Err(err) = File::open(dir).and_then(|d| d.sync_all()) {
            tracing::error!("checkpoint renamed but directory sync failed: {err}");
        }
        Ok(())
    })
    .await?
    .context("saving confirmed configuration")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn older_snapshot_defaults_new_fields_and_rejects_unknown_policy() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("checkpoint");
        let mut older = serde_json::json!({
            "interfaces": {"lan": {"device":"eth1","zone":"lan","addresses":["10.0.0.1/24"]}},
            "routing": {"asn":65001,"routerId":"10.0.0.1","neighbors":[]}
        });
        std::fs::write(&path, older.to_string()).unwrap();
        let cfg = load(&path).unwrap().unwrap();
        assert!(!cfg.interfaces["lan"].fast_path);
        assert_eq!(cfg.system.ssh.port, 2222);
        older["unknownPolicy"] = serde_json::json!("deny");
        std::fs::write(&path, older.to_string()).unwrap();
        assert!(load(&path).is_err());
    }
}
