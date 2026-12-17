use crate::{
    commit::{CommitManager, RouterEvent},
    types::{BoxFuture, DataplaneMode},
};
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::{
    cmp::Ordering,
    collections::{BTreeMap, HashSet},
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::{
    process::Command,
    sync::{mpsc, Mutex},
};

pub const DEFAULT_REBOOT_DELAY_SECS: u64 = 2;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum ExtensionKind {
    Sysext,
    Confext,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum BlessStatus {
    Good,
    Indeterminate,
    Dirty,
    Bad,
    Disabled,
    Unknown,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SystemSlotInfo {
    pub os_id: String,
    pub os_pretty_name: String,
    pub image_id: String,
    pub image_version: String,
    pub sysext_level: Option<String>,
    pub active_slot: String,
    pub bless_status: BlessStatus,
    pub reboot_required: bool,
    pub staged_os_version: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct InstalledExtension {
    pub name: String,
    pub kind: ExtensionKind,
    pub version: String,
    pub previous_version: Option<String>,
    pub enabled: bool,
    pub merged: bool,
    pub path: String,
    pub verified: bool,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum ComponentKind {
    Os,
    Sysext,
    Confext,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ComponentUpdateInfo {
    pub component: String,
    pub kind: ComponentKind,
    pub current_version: Option<String>,
    pub available_version: Option<String>,
    pub update_available: bool,
    pub requires_reboot: bool,
    pub description: String,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum UpdateJobState {
    Running,
    Completed,
    Failed,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UpdateJobStatus {
    pub job_id: String,
    pub component: String,
    pub target_version: Option<String>,
    pub state: UpdateJobState,
    pub progress_pct: u8,
    pub message: String,
    pub started_at_unix_ms: u64,
    pub finished_at_unix_ms: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PluginManifest {
    pub id: String,
    pub name: String,
    pub version: String,
    pub description: String,
    pub nav_label: String,
    pub ui_entry: Option<String>,
    pub min_api_version: Option<String>,
    #[serde(default)]
    pub systemd_units: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SystemStatusResponse {
    pub mode: DataplaneMode,
    pub slot: SystemSlotInfo,
    pub extensions: Vec<InstalledExtension>,
    pub active_job: Option<UpdateJobStatus>,
    pub ui_version: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SystemUpdatesResponse {
    pub checked_at_unix_ms: Option<u64>,
    pub components: Vec<ComponentUpdateInfo>,
    pub active_job: Option<UpdateJobStatus>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PluginsResponse {
    pub plugins: Vec<PluginManifest>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RebootResponse {
    pub scheduled: bool,
    pub delay_secs: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ApplyUpdateResult {
    pub component: String,
    pub version: String,
    pub requires_reboot: bool,
}

pub trait UpdateBackend: Send + Sync {
    fn mode(&self) -> DataplaneMode;

    fn plugins_dir(&self) -> Option<&Path> {
        None
    }

    fn slot_info(&self) -> BoxFuture<'_, Result<SystemSlotInfo>>;

    fn list_extensions(&self) -> BoxFuture<'_, Result<Vec<InstalledExtension>>>;

    fn check_updates(&self) -> BoxFuture<'_, Result<Vec<ComponentUpdateInfo>>>;

    fn apply_update<'a>(
        &'a self,
        component: &'a str,
        version: Option<&'a str>,
        progress_tx: mpsc::UnboundedSender<(u8, String)>,
    ) -> BoxFuture<'a, Result<ApplyUpdateResult>>;

    fn set_extension_enabled<'a>(
        &'a self,
        name: &'a str,
        enabled: bool,
    ) -> BoxFuture<'a, Result<()>>;

    fn rollback_extension<'a>(&'a self, name: &'a str) -> BoxFuture<'a, Result<()>>;

    fn schedule_reboot(&self, delay_secs: u64) -> BoxFuture<'_, Result<()>>;

    fn list_plugins(&self) -> BoxFuture<'_, Result<Vec<PluginManifest>>>;

    fn ui_version(&self) -> BoxFuture<'_, Option<String>>;
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

pub fn validate_extension_name(name: &str) -> Result<()> {
    if name.is_empty()
        || name.starts_with('.')
        || name.contains('/')
        || name.contains('\\')
        || name.contains("..")
        || name.contains('\0')
    {
        bail!("invalid extension name: {name:?}");
    }
    Ok(())
}

/// Compare version strings segment-by-segment, sorting numeric components numerically.
pub fn cmp_versions(a: &str, b: &str) -> Ordering {
    let split_parts = |s: &str| -> Vec<String> {
        s.split(['.', '-', '_', '+'])
            .filter(|p| !p.is_empty())
            .map(ToOwned::to_owned)
            .collect()
    };
    let pa = split_parts(a);
    let pb = split_parts(b);
    for (xa, xb) in pa.iter().zip(pb.iter()) {
        let ord = match (xa.parse::<u64>(), xb.parse::<u64>()) {
            (Ok(na), Ok(nb)) => na.cmp(&nb),
            _ => xa.cmp(xb),
        };
        if ord != Ordering::Equal {
            return ord;
        }
    }
    pa.len().cmp(&pb.len())
}

/// Parse `<name>.raw`, `<name>_<version>.raw`, or `<name>-<version>.raw` into `(name, Option<version>)`.
pub fn parse_raw_filename(file_name: &str) -> Option<(String, Option<String>)> {
    if file_name.starts_with('.') {
        return None;
    }
    let stem = file_name.strip_suffix(".raw")?;
    if stem.is_empty() {
        return None;
    }
    if let Some((base, ver)) = stem.rsplit_once('_') {
        if !base.is_empty() && ver.starts_with(|c: char| c.is_ascii_digit()) {
            return Some((base.to_string(), Some(ver.to_string())));
        }
    }
    if let Some((base, ver)) = stem.rsplit_once('-') {
        if !base.is_empty() && ver.starts_with(|c: char| c.is_ascii_digit()) && ver.contains('.') {
            return Some((base.to_string(), Some(ver.to_string())));
        }
    }
    Some((stem.to_string(), None))
}

fn matches_extension_file(file_name: &str, ext_name: &str) -> bool {
    parse_raw_filename(file_name).is_some_and(|(base, _)| base == ext_name)
}

#[derive(Debug, Deserialize)]
struct UiVersionFile {
    version: String,
}

pub fn read_ui_version_file(ui_dir: Option<&Path>) -> Option<String> {
    let dir = ui_dir?;
    let path = dir.join("ui-version.json");
    let raw = std::fs::read_to_string(path).ok()?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(parsed) = serde_json::from_str::<UiVersionFile>(trimmed) {
        return Some(parsed.version);
    }
    if let Ok(s) = serde_json::from_str::<String>(trimmed) {
        return Some(s);
    }
    None
}

pub fn scan_plugins_dir(dir: &Path) -> Vec<PluginManifest> {
    if !dir.is_dir() {
        return Vec::new();
    }
    let entries = match std::fs::read_dir(dir) {
        Ok(e) => e,
        Err(err) => {
            tracing::warn!(dir = %dir.display(), "failed reading plugins dir: {err}");
            return Vec::new();
        }
    };

    let mut manifests = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_dir() {
            continue;
        }
        let manifest_path = path.join("manifest.json");
        if !manifest_path.exists() {
            continue;
        }
        let raw = match std::fs::read_to_string(&manifest_path) {
            Ok(s) => s,
            Err(err) => {
                tracing::warn!(
                    path = %manifest_path.display(),
                    "failed reading plugin manifest: {err}"
                );
                continue;
            }
        };
        match serde_json::from_str::<PluginManifest>(&raw) {
            Ok(m) => manifests.push(m),
            Err(err) => {
                tracing::warn!(
                    path = %manifest_path.display(),
                    "ignoring invalid plugin manifest: {err}"
                );
            }
        }
    }
    manifests.sort_by(|a, b| a.id.cmp(&b.id));
    manifests
}

// ---------------------------------------------------------------------------
// MockUpdateBackend
// ---------------------------------------------------------------------------

struct MockUpdateState {
    slot: SystemSlotInfo,
    extensions: Vec<InstalledExtension>,
    updates: Vec<ComponentUpdateInfo>,
    reboot_scheduled: bool,
    reboot_delay_secs: Option<u64>,
    fail_next_apply: Option<String>,
}

pub struct MockUpdateBackend {
    state: Arc<Mutex<MockUpdateState>>,
    plugins_dir: Option<PathBuf>,
    ui_dir: Option<PathBuf>,
}

impl Default for MockUpdateBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl MockUpdateBackend {
    pub fn new() -> Self {
        Self::with_dirs(None, None)
    }

    pub fn with_dirs(plugins_dir: Option<PathBuf>, ui_dir: Option<PathBuf>) -> Self {
        let slot = SystemSlotInfo {
            os_id: "gardenwall".to_string(),
            os_pretty_name: "Gardenwall OS 1.0.0".to_string(),
            image_id: "gardenwall".to_string(),
            image_version: "1.0.0".to_string(),
            sysext_level: Some("1.0".to_string()),
            active_slot: "A".to_string(),
            bless_status: BlessStatus::Good,
            reboot_required: false,
            staged_os_version: None,
        };
        let extensions = vec![
            InstalledExtension {
                name: "gardenwall-ui".to_string(),
                kind: ExtensionKind::Sysext,
                version: "1.0.0".to_string(),
                previous_version: None,
                enabled: true,
                merged: true,
                path: "/var/lib/extensions/gardenwall-ui.raw".to_string(),
                verified: true,
            },
            InstalledExtension {
                name: "gardenwall-plugin-wireguard".to_string(),
                kind: ExtensionKind::Sysext,
                version: "0.2.0".to_string(),
                previous_version: Some("0.1.0".to_string()),
                enabled: true,
                merged: true,
                path: "/var/lib/extensions/gardenwall-plugin-wireguard.raw".to_string(),
                verified: true,
            },
            InstalledExtension {
                name: "confext-sysctl".to_string(),
                kind: ExtensionKind::Confext,
                version: "1.0.0".to_string(),
                previous_version: None,
                enabled: false,
                merged: false,
                path: "/var/lib/confexts/.disabled/confext-sysctl.raw".to_string(),
                verified: true,
            },
        ];
        let updates = vec![
            ComponentUpdateInfo {
                component: "host".to_string(),
                kind: ComponentKind::Os,
                current_version: Some("1.0.0".to_string()),
                available_version: Some("1.1.0".to_string()),
                update_available: true,
                requires_reboot: true,
                description: "Gardenwall base OS A/B image".to_string(),
            },
            ComponentUpdateInfo {
                component: "gardenwall-ui".to_string(),
                kind: ComponentKind::Sysext,
                current_version: Some("1.0.0".to_string()),
                available_version: Some("1.0.1".to_string()),
                update_available: true,
                requires_reboot: false,
                description: "Gardenwall Web UI system extension".to_string(),
            },
            ComponentUpdateInfo {
                component: "gardenwall-plugin-wireguard".to_string(),
                kind: ComponentKind::Sysext,
                current_version: Some("0.2.0".to_string()),
                available_version: Some("0.2.0".to_string()),
                update_available: false,
                requires_reboot: false,
                description: "WireGuard VPN plugin extension".to_string(),
            },
            ComponentUpdateInfo {
                component: "confext-sysctl".to_string(),
                kind: ComponentKind::Confext,
                current_version: Some("1.0.0".to_string()),
                available_version: Some("1.0.0".to_string()),
                update_available: false,
                requires_reboot: false,
                description: "Kernel sysctl tuning configuration extension".to_string(),
            },
        ];
        Self {
            state: Arc::new(Mutex::new(MockUpdateState {
                slot,
                extensions,
                updates,
                reboot_scheduled: false,
                reboot_delay_secs: None,
                fail_next_apply: None,
            })),
            plugins_dir,
            ui_dir,
        }
    }

    pub async fn set_fail_next_apply(&self, msg: impl Into<String>) {
        self.state.lock().await.fail_next_apply = Some(msg.into());
    }

    pub async fn is_reboot_scheduled(&self) -> bool {
        self.state.lock().await.reboot_scheduled
    }

    fn default_mock_plugins() -> Vec<PluginManifest> {
        vec![PluginManifest {
            id: "wireguard".to_string(),
            name: "WireGuard VPN".to_string(),
            version: "0.2.0".to_string(),
            description: "WireGuard mesh & site-to-site VPN tunnels".to_string(),
            nav_label: "WireGuard".to_string(),
            ui_entry: Some("/plugins/wireguard/index.js".to_string()),
            min_api_version: Some("0.1.0".to_string()),
            systemd_units: vec!["wg-quick@wg0.service".to_string()],
        }]
    }
}

impl UpdateBackend for MockUpdateBackend {
    fn mode(&self) -> DataplaneMode {
        DataplaneMode::Mock
    }

    fn plugins_dir(&self) -> Option<&Path> {
        self.plugins_dir.as_deref()
    }

    fn slot_info(&self) -> BoxFuture<'_, Result<SystemSlotInfo>> {
        Box::pin(async move { Ok(self.state.lock().await.slot.clone()) })
    }

    fn list_extensions(&self) -> BoxFuture<'_, Result<Vec<InstalledExtension>>> {
        Box::pin(async move { Ok(self.state.lock().await.extensions.clone()) })
    }

    fn check_updates(&self) -> BoxFuture<'_, Result<Vec<ComponentUpdateInfo>>> {
        Box::pin(async move { Ok(self.state.lock().await.updates.clone()) })
    }

    fn apply_update<'a>(
        &'a self,
        component: &'a str,
        version: Option<&'a str>,
        progress_tx: mpsc::UnboundedSender<(u8, String)>,
    ) -> BoxFuture<'a, Result<ApplyUpdateResult>> {
        Box::pin(async move {
            {
                let mut st = self.state.lock().await;
                if let Some(err_msg) = st.fail_next_apply.take() {
                    bail!("{err_msg}");
                }
            }

            let target = {
                let st = self.state.lock().await;
                let known = st
                    .updates
                    .iter()
                    .find(|u| u.component == component)
                    .cloned();
                let ext = st.extensions.iter().find(|e| e.name == component).cloned();
                if component != "host" && known.is_none() && ext.is_none() {
                    bail!("unknown component: {component}");
                }
                version
                    .map(ToOwned::to_owned)
                    .or_else(|| known.as_ref().and_then(|u| u.available_version.clone()))
                    .or_else(|| known.as_ref().and_then(|u| u.current_version.clone()))
                    .or_else(|| ext.map(|e| e.version))
                    .unwrap_or_else(|| "1.0.0".to_string())
            };

            let _ = progress_tx.send((25, format!("Downloading {component} {target}...")));
            tokio::time::sleep(Duration::from_millis(5)).await;
            let _ = progress_tx.send((
                60,
                format!("Verifying signature for {component} {target}..."),
            ));
            tokio::time::sleep(Duration::from_millis(5)).await;

            let requires_reboot = {
                let mut st = self.state.lock().await;
                if component == "host" {
                    st.slot.staged_os_version = Some(target.clone());
                    st.slot.reboot_required = true;
                    if let Some(u) = st.updates.iter_mut().find(|u| u.component == "host") {
                        u.update_available = u
                            .available_version
                            .as_deref()
                            .is_some_and(|avail| cmp_versions(&target, avail) == Ordering::Less);
                    }
                    true
                } else {
                    if let Some(ext) = st.extensions.iter_mut().find(|e| e.name == component) {
                        if ext.version != target {
                            ext.previous_version = Some(ext.version.clone());
                            ext.version = target.clone();
                        }
                    }
                    if let Some(u) = st.updates.iter_mut().find(|u| u.component == component) {
                        u.current_version = Some(target.clone());
                        u.update_available = u
                            .available_version
                            .as_deref()
                            .is_some_and(|avail| cmp_versions(&target, avail) == Ordering::Less);
                    }
                    false
                }
            };

            let _ = progress_tx.send((100, format!("Applied {component} {target}")));
            Ok(ApplyUpdateResult {
                component: component.to_string(),
                version: target,
                requires_reboot,
            })
        })
    }

    fn set_extension_enabled<'a>(
        &'a self,
        name: &'a str,
        enabled: bool,
    ) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move {
            validate_extension_name(name)?;
            let mut st = self.state.lock().await;
            let ext = st
                .extensions
                .iter_mut()
                .find(|e| e.name == name)
                .with_context(|| format!("unknown extension: {name}"))?;
            ext.enabled = enabled;
            ext.merged = enabled;
            let base = match ext.kind {
                ExtensionKind::Sysext => "/var/lib/extensions",
                ExtensionKind::Confext => "/var/lib/confexts",
            };
            ext.path = if enabled {
                format!("{base}/{name}.raw")
            } else {
                format!("{base}/.disabled/{name}.raw")
            };
            Ok(())
        })
    }

    fn rollback_extension<'a>(&'a self, name: &'a str) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move {
            validate_extension_name(name)?;
            let mut st = self.state.lock().await;
            let (prev_ver, new_ver) = {
                let ext = st
                    .extensions
                    .iter_mut()
                    .find(|e| e.name == name)
                    .with_context(|| format!("unknown extension: {name}"))?;
                let prev = ext.previous_version.take().with_context(|| {
                    format!("no previous version available for extension {name}")
                })?;
                ext.version = prev.clone();
                (prev.clone(), prev)
            };
            if let Some(u) = st.updates.iter_mut().find(|u| u.component == name) {
                u.current_version = Some(new_ver);
                u.update_available = u
                    .available_version
                    .as_deref()
                    .is_some_and(|avail| cmp_versions(&prev_ver, avail) == Ordering::Less);
            }
            Ok(())
        })
    }

    fn schedule_reboot(&self, delay_secs: u64) -> BoxFuture<'_, Result<()>> {
        Box::pin(async move {
            let mut st = self.state.lock().await;
            st.reboot_scheduled = true;
            st.reboot_delay_secs = Some(delay_secs);
            Ok(())
        })
    }

    fn list_plugins(&self) -> BoxFuture<'_, Result<Vec<PluginManifest>>> {
        Box::pin(async move {
            let mut plugins = self
                .plugins_dir
                .as_deref()
                .map(scan_plugins_dir)
                .unwrap_or_default();
            if plugins.is_empty() {
                let st = self.state.lock().await;
                let wg_enabled = st
                    .extensions
                    .iter()
                    .find(|e| e.name == "gardenwall-plugin-wireguard")
                    .is_none_or(|e| e.enabled);
                if wg_enabled {
                    plugins = Self::default_mock_plugins();
                }
            }
            Ok(plugins)
        })
    }

    fn ui_version(&self) -> BoxFuture<'_, Option<String>> {
        Box::pin(async move {
            let st = self.state.lock().await;
            if let Some(ext) = st.extensions.iter().find(|e| e.name == "gardenwall-ui") {
                return Some(ext.version.clone());
            }
            drop(st);
            read_ui_version_file(self.ui_dir.as_deref())
        })
    }
}

// ---------------------------------------------------------------------------
// RealUpdateBackend parsing & filesystem helpers
// ---------------------------------------------------------------------------

pub fn parse_os_release(content: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let Some((k, v)) = trimmed.split_once('=') else {
            continue;
        };
        let key = k.trim().to_string();
        let mut val = v.trim();
        if (val.starts_with('"') && val.ends_with('"') && val.len() >= 2)
            || (val.starts_with('\'') && val.ends_with('\'') && val.len() >= 2)
        {
            val = &val[1..val.len() - 1];
        }
        map.insert(key, val.replace("\\\"", "\"").replace("\\\\", "\\"));
    }
    map
}

pub fn parse_bless_status(output: &str) -> BlessStatus {
    match output.trim().to_ascii_lowercase().as_str() {
        "good" => BlessStatus::Good,
        "indeterminate" => BlessStatus::Indeterminate,
        "dirty" => BlessStatus::Dirty,
        "bad" => BlessStatus::Bad,
        "disabled" => BlessStatus::Disabled,
        _ => BlessStatus::Unknown,
    }
}

pub fn parse_bootctl_slot(json_str: &str) -> (String, Option<String>) {
    let Ok(val) = serde_json::from_str::<serde_json::Value>(json_str) else {
        return ("unknown".to_string(), None);
    };
    let entry_id = val
        .get("selectedEntry")
        .or_else(|| val.get("bootEntry"))
        .or_else(|| val.get("entry"))
        .and_then(|e| {
            e.as_str()
                .map(ToOwned::to_owned)
                .or_else(|| {
                    e.get("id")
                        .and_then(|id| id.as_str())
                        .map(ToOwned::to_owned)
                })
                .or_else(|| {
                    e.get("title")
                        .and_then(|t| t.as_str())
                        .map(ToOwned::to_owned)
                })
        })
        .or_else(|| {
            val.get("entries")
                .and_then(|arr| arr.as_array())
                .and_then(|arr| {
                    arr.iter()
                        .find(|item| {
                            item.get("isSelected")
                                .and_then(|b| b.as_bool())
                                .unwrap_or(false)
                        })
                        .and_then(|item| {
                            item.get("id")
                                .or_else(|| item.get("title"))
                                .and_then(|s| s.as_str())
                                .map(ToOwned::to_owned)
                        })
                })
        });

    let active_slot = match entry_id {
        Some(ref s) => {
            let lower = s.to_ascii_lowercase();
            if lower.contains("slot-a") || lower.contains("slot_a") || lower.ends_with("-a") {
                "A".to_string()
            } else if lower.contains("slot-b") || lower.contains("slot_b") || lower.ends_with("-b")
            {
                "B".to_string()
            } else {
                s.clone()
            }
        }
        None => "unknown".to_string(),
    };

    (active_slot, None)
}

pub fn parse_sysext_status_json(json_str: &str) -> HashSet<String> {
    let mut merged = HashSet::new();
    let Ok(val) = serde_json::from_str::<serde_json::Value>(json_str) else {
        return merged;
    };
    let Some(arr) = val.as_array() else {
        return merged;
    };
    for hierarchy in arr {
        if let Some(exts) = hierarchy.get("extensions").and_then(|e| e.as_array()) {
            for ext in exts {
                if let Some(name) = ext.as_str() {
                    if !name.is_empty() && name != "none" {
                        merged.insert(name.to_string());
                    }
                } else if let Some(name) = ext.get("name").and_then(|n| n.as_str()) {
                    if !name.is_empty() {
                        merged.insert(name.to_string());
                    }
                }
            }
        }
    }
    merged
}

pub fn parse_sysupdate_components_json(json_str: &str) -> (bool, Vec<String>) {
    let Ok(val) = serde_json::from_str::<serde_json::Value>(json_str) else {
        return (false, Vec::new());
    };
    if let Some(obj) = val.as_object() {
        let has_default = obj
            .get("default")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let comps = obj
            .get("components")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|item| {
                        item.as_str().map(ToOwned::to_owned).or_else(|| {
                            item.get("name")
                                .and_then(|n| n.as_str())
                                .map(ToOwned::to_owned)
                        })
                    })
                    .collect()
            })
            .unwrap_or_default();
        return (has_default, comps);
    }
    if let Some(arr) = val.as_array() {
        let comps = arr
            .iter()
            .filter_map(|item| {
                item.as_str().map(ToOwned::to_owned).or_else(|| {
                    item.get("name")
                        .and_then(|n| n.as_str())
                        .map(ToOwned::to_owned)
                })
            })
            .collect();
        return (false, comps);
    }
    (false, Vec::new())
}

pub fn parse_sysupdate_list_json(
    component: &str,
    kind: ComponentKind,
    json_str: &str,
) -> Result<ComponentUpdateInfo> {
    let val: serde_json::Value = serde_json::from_str(json_str)
        .with_context(|| format!("invalid JSON from systemd-sysupdate list for {component}"))?;

    let mut current_version = val
        .get("current")
        .and_then(|v| v.as_str())
        .map(ToOwned::to_owned);
    let mut available_version = val
        .get("available")
        .or_else(|| val.get("newest"))
        .and_then(|v| v.as_str())
        .map(ToOwned::to_owned);

    let versions_arr = val
        .get("versions")
        .and_then(|v| v.as_array())
        .or_else(|| val.as_array());

    if let Some(versions) = versions_arr {
        if current_version.is_none() {
            current_version = versions
                .iter()
                .find(|v| {
                    v.get("installed")
                        .and_then(|b| b.as_bool())
                        .unwrap_or(false)
                })
                .and_then(|v| v.get("version").and_then(|s| s.as_str()))
                .map(ToOwned::to_owned);
        }
        if available_version.is_none() {
            let mut candidates: Vec<String> = versions
                .iter()
                .filter(|v| {
                    v.get("available")
                        .and_then(|b| b.as_bool())
                        .unwrap_or(false)
                        || v.get("newest").and_then(|b| b.as_bool()).unwrap_or(false)
                })
                .filter_map(|v| {
                    v.get("version")
                        .and_then(|s| s.as_str())
                        .map(ToOwned::to_owned)
                })
                .collect();
            candidates.sort_by(|a, b| cmp_versions(a, b));
            available_version = candidates.pop();
        }
    }

    let update_available = match (&current_version, &available_version) {
        (Some(cur), Some(avail)) => cmp_versions(cur, avail) == Ordering::Less,
        (None, Some(_)) => true,
        _ => false,
    };

    let requires_reboot = component == "host";
    let description = match kind {
        ComponentKind::Os => "Gardenwall base OS image".to_string(),
        ComponentKind::Sysext => format!("System extension {component}"),
        ComponentKind::Confext => format!("Configuration extension {component}"),
    };

    Ok(ComponentUpdateInfo {
        component: component.to_string(),
        kind,
        current_version,
        available_version,
        update_available,
        requires_reboot,
        description,
    })
}

#[derive(Debug, Clone)]
struct RawFileEntry {
    file_name: String,
    path: PathBuf,
    version: Option<String>,
    is_symlink: bool,
    symlink_target_version: Option<String>,
}

fn collect_raw_entries(dir: &Path) -> BTreeMap<String, Vec<RawFileEntry>> {
    let mut grouped: BTreeMap<String, Vec<RawFileEntry>> = BTreeMap::new();
    let Ok(entries) = std::fs::read_dir(dir) else {
        return grouped;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Some(file_name) = path
            .file_name()
            .and_then(|n| n.to_str())
            .map(ToOwned::to_owned)
        else {
            continue;
        };
        let Some((base_name, version)) = parse_raw_filename(&file_name) else {
            continue;
        };
        let is_symlink = std::fs::symlink_metadata(&path)
            .map(|m| m.file_type().is_symlink())
            .unwrap_or(false);
        let symlink_target_version = if is_symlink {
            std::fs::read_link(&path)
                .ok()
                .and_then(|target| {
                    target
                        .file_name()
                        .and_then(|n| n.to_str())
                        .and_then(parse_raw_filename)
                })
                .and_then(|(_, v)| v)
        } else {
            None
        };
        grouped.entry(base_name).or_default().push(RawFileEntry {
            file_name,
            path,
            version,
            is_symlink,
            symlink_target_version,
        });
    }
    grouped
}

pub fn scan_extension_dir(
    dir: &Path,
    kind: ExtensionKind,
    merged_names: &HashSet<String>,
) -> Vec<InstalledExtension> {
    let enabled_map = collect_raw_entries(dir);
    let disabled_map = collect_raw_entries(&dir.join(".disabled"));

    let mut all_names: HashSet<String> = enabled_map.keys().cloned().collect();
    all_names.extend(disabled_map.keys().cloned());

    let mut result = Vec::new();
    for name in all_names {
        let enabled_entries = enabled_map.get(&name);
        let disabled_entries = disabled_map.get(&name);
        let (enabled, entries) = match enabled_entries {
            Some(e) if !e.is_empty() => (true, e),
            _ => match disabled_entries {
                Some(d) if !d.is_empty() => (false, d),
                _ => continue,
            },
        };

        let symlink_target_ver = entries
            .iter()
            .find_map(|e| e.symlink_target_version.clone());

        let mut versions: Vec<String> = entries.iter().filter_map(|e| e.version.clone()).collect();
        versions.sort_by(|a, b| cmp_versions(b, a));
        versions.dedup();

        let (version, previous_version) = if let Some(ref sym_ver) = symlink_target_ver {
            let prev = versions.iter().find(|v| *v != sym_ver).cloned();
            (sym_ver.clone(), prev)
        } else if !versions.is_empty() {
            let cur = versions[0].clone();
            let prev = versions.get(1).cloned();
            (cur, prev)
        } else {
            ("unknown".to_string(), None)
        };

        let primary_path = entries
            .iter()
            .find(|e| e.is_symlink)
            .or_else(|| {
                entries
                    .iter()
                    .find(|e| e.version.as_deref() == Some(version.as_str()))
            })
            .unwrap_or(&entries[0])
            .path
            .display()
            .to_string();

        let merged = enabled && merged_names.contains(&name);
        result.push(InstalledExtension {
            name,
            kind,
            version,
            previous_version,
            enabled,
            merged,
            path: primary_path,
            verified: merged,
        });
    }

    result.sort_by(|a, b| a.name.cmp(&b.name));
    result
}

pub fn move_extension_files(base_dir: &Path, name: &str, enabled: bool) -> Result<()> {
    validate_extension_name(name)?;
    let disabled_dir = base_dir.join(".disabled");
    let (src_dir, dst_dir) = if enabled {
        (disabled_dir.as_path(), base_dir)
    } else {
        (base_dir, disabled_dir.as_path())
    };

    let mut to_move = Vec::new();
    if let Ok(entries) = std::fs::read_dir(src_dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if let Some(fname) = path.file_name().and_then(|n| n.to_str()) {
                if matches_extension_file(fname, name) {
                    let fname_owned = fname.to_string();
                    to_move.push((path, fname_owned));
                }
            }
        }
    }

    if to_move.is_empty() {
        // Check whether files already exist in destination (idempotent) or extension doesn't exist at all.
        let exists_in_dst = std::fs::read_dir(dst_dir)
            .ok()
            .into_iter()
            .flatten()
            .flatten()
            .any(|e| {
                e.path()
                    .file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|fname| matches_extension_file(fname, name))
            });
        if exists_in_dst {
            return Ok(());
        }
        bail!("unknown extension: {name}");
    }

    std::fs::create_dir_all(dst_dir)
        .with_context(|| format!("failed creating directory {}", dst_dir.display()))?;

    for (src_path, fname) in to_move {
        let dst_path = dst_dir.join(&fname);
        std::fs::rename(&src_path, &dst_path).with_context(|| {
            format!(
                "failed moving {} to {}",
                src_path.display(),
                dst_path.display()
            )
        })?;
    }
    Ok(())
}

pub fn rollback_extension_files(base_dir: &Path, name: &str) -> Result<()> {
    validate_extension_name(name)?;
    let grouped = collect_raw_entries(base_dir);
    let entries = grouped
        .get(name)
        .with_context(|| format!("extension {name} is not enabled or not found"))?;

    let mut versioned: Vec<&RawFileEntry> =
        entries.iter().filter(|e| e.version.is_some()).collect();
    versioned.sort_by(|a, b| {
        cmp_versions(
            b.version.as_deref().unwrap_or(""),
            a.version.as_deref().unwrap_or(""),
        )
    });

    if versioned.len() < 2 {
        bail!("no previous version available for extension {name}");
    }

    if let Some(symlink_entry) = entries.iter().find(|e| e.is_symlink) {
        let current_ver = symlink_entry.symlink_target_version.as_deref();
        let previous = versioned
            .iter()
            .find(|e| e.version.as_deref() != current_ver)
            .copied()
            .context("no previous version target found for symlink")?;

        let tmp_link = base_dir.join(format!(".{name}.raw.rollback.tmp"));
        let _ = std::fs::remove_file(&tmp_link);
        #[cfg(unix)]
        std::os::unix::fs::symlink(&previous.file_name, &tmp_link).with_context(|| {
            format!(
                "failed creating rollback symlink {} -> {}",
                tmp_link.display(),
                previous.file_name
            )
        })?;
        std::fs::rename(&tmp_link, &symlink_entry.path)
            .with_context(|| format!("failed updating symlink {}", symlink_entry.path.display()))?;
        return Ok(());
    }

    // No unversioned symlink: disable the newest versioned .raw file so the previous becomes active.
    let newest = versioned[0];
    let disabled_dir = base_dir.join(".disabled");
    std::fs::create_dir_all(&disabled_dir)
        .with_context(|| format!("failed creating {}", disabled_dir.display()))?;
    let dst = disabled_dir.join(&newest.file_name);
    std::fs::rename(&newest.path, &dst).with_context(|| {
        format!(
            "failed moving {} to {}",
            newest.path.display(),
            dst.display()
        )
    })?;
    Ok(())
}

// ---------------------------------------------------------------------------
// RealUpdateBackend
// ---------------------------------------------------------------------------

#[derive(Debug)]
pub struct RealUpdateBackend {
    extensions_dir: PathBuf,
    confexts_dir: PathBuf,
    plugins_dir: PathBuf,
    ui_dir: Option<PathBuf>,
    os_release_path: PathBuf,
    staged_os_version: Mutex<Option<String>>,
}

impl RealUpdateBackend {
    pub fn new(
        extensions_dir: PathBuf,
        confexts_dir: PathBuf,
        plugins_dir: PathBuf,
        ui_dir: Option<PathBuf>,
    ) -> Self {
        Self {
            extensions_dir,
            confexts_dir,
            plugins_dir,
            ui_dir,
            os_release_path: PathBuf::from("/usr/lib/os-release"),
            staged_os_version: Mutex::new(None),
        }
    }

    pub fn default_paths(plugins_dir: PathBuf, ui_dir: Option<PathBuf>) -> Self {
        Self::new(
            PathBuf::from("/var/lib/extensions"),
            PathBuf::from("/var/lib/confexts"),
            plugins_dir,
            ui_dir,
        )
    }

    async fn run_cmd(program: &str, args: &[&str]) -> Result<String> {
        let out = Command::new(program)
            .args(args)
            .output()
            .await
            .with_context(|| format!("failed executing {program}"))?;
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr);
            bail!(
                "{program} {} exited with {}: {}",
                args.join(" "),
                out.status,
                stderr.trim()
            );
        }
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    }

    async fn find_extension_dir(&self, name: &str) -> Result<(PathBuf, ExtensionKind)> {
        validate_extension_name(name)?;
        let has_in = |dir: &Path| -> bool {
            let check = |d: &Path| {
                std::fs::read_dir(d)
                    .ok()
                    .into_iter()
                    .flatten()
                    .flatten()
                    .any(|e| {
                        e.path()
                            .file_name()
                            .and_then(|n| n.to_str())
                            .is_some_and(|fname| matches_extension_file(fname, name))
                    })
            };
            check(dir) || check(&dir.join(".disabled"))
        };

        if has_in(&self.extensions_dir) {
            return Ok((self.extensions_dir.clone(), ExtensionKind::Sysext));
        }
        if has_in(&self.confexts_dir) {
            return Ok((self.confexts_dir.clone(), ExtensionKind::Confext));
        }
        bail!("unknown extension: {name}")
    }

    async fn refresh_kind(kind: ExtensionKind) -> Result<()> {
        match kind {
            ExtensionKind::Sysext => {
                Self::run_cmd(
                    "systemd-sysext",
                    &["refresh", "--image-policy=root=verity+signed"],
                )
                .await?;
            }
            ExtensionKind::Confext => {
                Self::run_cmd("systemd-confext", &["refresh", "--mutable=auto"]).await?;
            }
        }
        Ok(())
    }

    async fn component_kind(&self, component: &str) -> ComponentKind {
        if component == "host" {
            return ComponentKind::Os;
        }
        if let Ok((_, ext_kind)) = self.find_extension_dir(component).await {
            return match ext_kind {
                ExtensionKind::Sysext => ComponentKind::Sysext,
                ExtensionKind::Confext => ComponentKind::Confext,
            };
        }
        if component.starts_with("confext") {
            ComponentKind::Confext
        } else {
            ComponentKind::Sysext
        }
    }
}

impl UpdateBackend for RealUpdateBackend {
    fn mode(&self) -> DataplaneMode {
        DataplaneMode::Real
    }

    fn plugins_dir(&self) -> Option<&Path> {
        Some(&self.plugins_dir)
    }

    fn slot_info(&self) -> BoxFuture<'_, Result<SystemSlotInfo>> {
        Box::pin(async move {
            let os_release_raw = tokio::fs::read_to_string(&self.os_release_path)
                .await
                .or(tokio::fs::read_to_string("/etc/os-release").await)
                .unwrap_or_default();
            let os = parse_os_release(&os_release_raw);
            let os_id = os
                .get("ID")
                .cloned()
                .unwrap_or_else(|| "unknown".to_string());
            let os_pretty_name = os
                .get("PRETTY_NAME")
                .cloned()
                .unwrap_or_else(|| os_id.clone());
            let image_id = os.get("IMAGE_ID").cloned().unwrap_or_else(|| os_id.clone());
            let image_version = os
                .get("IMAGE_VERSION")
                .or_else(|| os.get("VERSION_ID"))
                .cloned()
                .unwrap_or_else(|| "unknown".to_string());
            let sysext_level = os.get("SYSEXT_LEVEL").cloned();

            let bless_status =
                match Self::run_cmd("/usr/lib/systemd/systemd-bless-boot", &["status"]).await {
                    Ok(out) => parse_bless_status(&out),
                    Err(e) => {
                        tracing::debug!("systemd-bless-boot status unavailable: {e:#}");
                        BlessStatus::Unknown
                    }
                };

            let (active_slot, bootctl_staged) =
                match Self::run_cmd("bootctl", &["status", "--json=short"]).await {
                    Ok(out) => parse_bootctl_slot(&out),
                    Err(e) => {
                        tracing::debug!("bootctl status unavailable: {e:#}");
                        ("unknown".to_string(), None)
                    }
                };

            let staged_in_mem = self.staged_os_version.lock().await.clone();
            let staged_os_version = staged_in_mem.or(bootctl_staged);
            let reboot_required = staged_os_version.is_some();

            Ok(SystemSlotInfo {
                os_id,
                os_pretty_name,
                image_id,
                image_version,
                sysext_level,
                active_slot,
                bless_status,
                reboot_required,
                staged_os_version,
            })
        })
    }

    fn list_extensions(&self) -> BoxFuture<'_, Result<Vec<InstalledExtension>>> {
        Box::pin(async move {
            let sysext_merged =
                match Self::run_cmd("systemd-sysext", &["status", "--json=short"]).await {
                    Ok(out) => parse_sysext_status_json(&out),
                    Err(e) => {
                        tracing::debug!("systemd-sysext status unavailable: {e:#}");
                        HashSet::new()
                    }
                };
            let confext_merged =
                match Self::run_cmd("systemd-confext", &["status", "--json=short"]).await {
                    Ok(out) => parse_sysext_status_json(&out),
                    Err(e) => {
                        tracing::debug!("systemd-confext status unavailable: {e:#}");
                        HashSet::new()
                    }
                };

            let mut all =
                scan_extension_dir(&self.extensions_dir, ExtensionKind::Sysext, &sysext_merged);
            all.extend(scan_extension_dir(
                &self.confexts_dir,
                ExtensionKind::Confext,
                &confext_merged,
            ));
            all.sort_by(|a, b| a.name.cmp(&b.name));
            Ok(all)
        })
    }

    fn check_updates(&self) -> BoxFuture<'_, Result<Vec<ComponentUpdateInfo>>> {
        Box::pin(async move {
            let comps_out = Self::run_cmd(
                "/usr/lib/systemd/systemd-sysupdate",
                &["components", "--json=short"],
            )
            .await?;
            let (has_default, named) = parse_sysupdate_components_json(&comps_out);

            let mut results = Vec::new();
            let mut seen_host = false;

            if has_default && !named.iter().any(|c| c == "host") {
                if let Ok(out) = Self::run_cmd(
                    "/usr/lib/systemd/systemd-sysupdate",
                    &["list", "--json=short"],
                )
                .await
                {
                    if let Ok(info) = parse_sysupdate_list_json("host", ComponentKind::Os, &out) {
                        results.push(info);
                        seen_host = true;
                    }
                }
            }

            for comp in named {
                if comp == "host" && seen_host {
                    continue;
                }
                let kind = self.component_kind(&comp).await;
                let comp_flag = format!("--component={comp}");
                match Self::run_cmd(
                    "/usr/lib/systemd/systemd-sysupdate",
                    &[&comp_flag, "list", "--json=short"],
                )
                .await
                {
                    Ok(out) => match parse_sysupdate_list_json(&comp, kind, &out) {
                        Ok(info) => results.push(info),
                        Err(e) => {
                            tracing::warn!(component = %comp, "failed parsing sysupdate list: {e:#}");
                        }
                    },
                    Err(e) => {
                        tracing::warn!(component = %comp, "failed querying sysupdate list: {e:#}");
                    }
                }
            }

            Ok(results)
        })
    }

    fn apply_update<'a>(
        &'a self,
        component: &'a str,
        version: Option<&'a str>,
        progress_tx: mpsc::UnboundedSender<(u8, String)>,
    ) -> BoxFuture<'a, Result<ApplyUpdateResult>> {
        Box::pin(async move {
            let _ = progress_tx.send((10, format!("Starting update for {component}...")));

            let mut use_component_flag = true;
            if component == "host" {
                if let Ok(comps_out) = Self::run_cmd(
                    "/usr/lib/systemd/systemd-sysupdate",
                    &["components", "--json=short"],
                )
                .await
                {
                    let (has_default, named) = parse_sysupdate_components_json(&comps_out);
                    if has_default && !named.iter().any(|c| c == "host") {
                        use_component_flag = false;
                    }
                }
            }

            let mut args: Vec<String> = Vec::new();
            if use_component_flag {
                args.push(format!("--component={component}"));
            }
            args.push("update".to_string());
            if let Some(ver) = version {
                args.push(ver.to_string());
            }

            let _ = progress_tx.send((30, format!("Downloading and verifying {component}...")));
            let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
            Self::run_cmd("/usr/lib/systemd/systemd-sysupdate", &arg_refs).await?;

            // Determine applied version from sysupdate list or requested version.
            let kind = self.component_kind(component).await;
            let list_out = if use_component_flag {
                let comp_flag = format!("--component={component}");
                Self::run_cmd(
                    "/usr/lib/systemd/systemd-sysupdate",
                    &[&comp_flag, "list", "--json=short"],
                )
                .await
                .ok()
            } else {
                Self::run_cmd(
                    "/usr/lib/systemd/systemd-sysupdate",
                    &["list", "--json=short"],
                )
                .await
                .ok()
            };
            let detected_version = list_out
                .and_then(|out| parse_sysupdate_list_json(component, kind, &out).ok())
                .and_then(|info| info.current_version.or(info.available_version));
            let applied_version = version
                .map(ToOwned::to_owned)
                .or(detected_version)
                .unwrap_or_else(|| "latest".to_string());

            if component == "host" {
                *self.staged_os_version.lock().await = Some(applied_version.clone());
                let _ = progress_tx.send((
                    100,
                    format!("OS update {applied_version} staged; reboot required"),
                ));
                return Ok(ApplyUpdateResult {
                    component: "host".to_string(),
                    version: applied_version,
                    requires_reboot: true,
                });
            }

            let _ = progress_tx.send((75, format!("Refreshing {component} extension...")));
            let ext_kind = match kind {
                ComponentKind::Confext => ExtensionKind::Confext,
                ComponentKind::Sysext | ComponentKind::Os => ExtensionKind::Sysext,
            };
            Self::refresh_kind(ext_kind).await?;

            let _ = progress_tx.send((85, "Reloading systemd units...".to_string()));
            Self::run_cmd("systemctl", &["daemon-reload"]).await?;

            let plugins = scan_plugins_dir(&self.plugins_dir);
            for plugin in plugins {
                let matches_plugin = component == plugin.id
                    || component == format!("gardenwall-plugin-{}", plugin.id)
                    || component == format!("gardenwall-{}", plugin.id);
                if matches_plugin {
                    for unit in plugin.systemd_units {
                        let _ = progress_tx.send((92, format!("Restarting {unit}...")));
                        Self::run_cmd("systemctl", &["restart", &unit]).await?;
                    }
                }
            }

            let _ = progress_tx.send((100, format!("Updated {component} to {applied_version}")));
            Ok(ApplyUpdateResult {
                component: component.to_string(),
                version: applied_version,
                requires_reboot: false,
            })
        })
    }

    fn set_extension_enabled<'a>(
        &'a self,
        name: &'a str,
        enabled: bool,
    ) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move {
            let (dir, kind) = self.find_extension_dir(name).await?;
            move_extension_files(&dir, name, enabled)?;
            Self::refresh_kind(kind).await
        })
    }

    fn rollback_extension<'a>(&'a self, name: &'a str) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move {
            let (dir, kind) = self.find_extension_dir(name).await?;
            rollback_extension_files(&dir, name)?;
            Self::refresh_kind(kind).await
        })
    }

    fn schedule_reboot(&self, delay_secs: u64) -> BoxFuture<'_, Result<()>> {
        Box::pin(async move {
            let on_active = format!("--on-active={delay_secs}s");
            if Self::run_cmd("systemd-run", &[&on_active, "systemctl", "reboot"])
                .await
                .is_ok()
            {
                return Ok(());
            }
            Self::run_cmd("shutdown", &["-r", "+0"]).await?;
            Ok(())
        })
    }

    fn list_plugins(&self) -> BoxFuture<'_, Result<Vec<PluginManifest>>> {
        Box::pin(async move { Ok(scan_plugins_dir(&self.plugins_dir)) })
    }

    fn ui_version(&self) -> BoxFuture<'_, Option<String>> {
        Box::pin(async move { read_ui_version_file(self.ui_dir.as_deref()) })
    }
}

// ---------------------------------------------------------------------------
// UpdateManager
// ---------------------------------------------------------------------------

#[derive(Debug)]
pub enum ApplyStartError {
    BadRequest(String),
    NotFound(String),
    Conflict(String),
    Internal(String),
}

#[derive(Debug)]
pub enum RebootError {
    PendingConfirm,
    Internal(String),
}

struct UpdateManagerState {
    active_job: Option<UpdateJobStatus>,
    checked_at_unix_ms: Option<u64>,
    cached_components: Vec<ComponentUpdateInfo>,
    next_job_seq: u64,
}

pub struct UpdateManager {
    backend: Arc<dyn UpdateBackend>,
    commit: Arc<CommitManager>,
    state: Arc<Mutex<UpdateManagerState>>,
}

impl UpdateManager {
    pub fn new(backend: Arc<dyn UpdateBackend>, commit: Arc<CommitManager>) -> Self {
        Self {
            backend,
            commit,
            state: Arc::new(Mutex::new(UpdateManagerState {
                active_job: None,
                checked_at_unix_ms: None,
                cached_components: Vec::new(),
                next_job_seq: 1,
            })),
        }
    }

    pub fn backend(&self) -> &Arc<dyn UpdateBackend> {
        &self.backend
    }

    pub async fn status(&self) -> Result<SystemStatusResponse> {
        let slot = self.backend.slot_info().await?;
        let extensions = self.backend.list_extensions().await?;
        let ui_version = self.backend.ui_version().await;
        let active_job = self.state.lock().await.active_job.clone();
        Ok(SystemStatusResponse {
            mode: self.backend.mode(),
            slot,
            extensions,
            active_job,
            ui_version,
        })
    }

    pub async fn updates(&self) -> SystemUpdatesResponse {
        let st = self.state.lock().await;
        SystemUpdatesResponse {
            checked_at_unix_ms: st.checked_at_unix_ms,
            components: st.cached_components.clone(),
            active_job: st.active_job.clone(),
        }
    }

    pub async fn check_updates(&self) -> Result<SystemUpdatesResponse> {
        let components = self.backend.check_updates().await?;
        let checked_at = now_unix_ms();
        let mut st = self.state.lock().await;
        st.checked_at_unix_ms = Some(checked_at);
        st.cached_components = components.clone();
        Ok(SystemUpdatesResponse {
            checked_at_unix_ms: Some(checked_at),
            components,
            active_job: st.active_job.clone(),
        })
    }

    async fn is_known_component(&self, component: &str) -> Result<bool, ApplyStartError> {
        if component == "host" {
            return Ok(true);
        }
        {
            let st = self.state.lock().await;
            if st
                .cached_components
                .iter()
                .any(|c| c.component == component)
            {
                return Ok(true);
            }
        }
        if let Ok(exts) = self.backend.list_extensions().await {
            if exts.iter().any(|e| e.name == component) {
                return Ok(true);
            }
        }
        let cached_empty = self.state.lock().await.cached_components.is_empty();
        if cached_empty {
            if let Ok(comps) = self.backend.check_updates().await {
                let found = comps.iter().any(|c| c.component == component);
                let mut st = self.state.lock().await;
                st.checked_at_unix_ms = Some(now_unix_ms());
                st.cached_components = comps;
                return Ok(found);
            }
        }
        Ok(false)
    }

    pub async fn start_apply(
        &self,
        component: String,
        version: Option<String>,
    ) -> Result<UpdateJobStatus, ApplyStartError> {
        let component = component.trim().to_string();
        if component.is_empty() {
            return Err(ApplyStartError::BadRequest(
                "component must not be empty".to_string(),
            ));
        }

        if self
            .state
            .lock()
            .await
            .active_job
            .as_ref()
            .is_some_and(|j| j.state == UpdateJobState::Running)
        {
            return Err(ApplyStartError::Conflict(
                "an update job is already running".to_string(),
            ));
        }

        if !self.is_known_component(&component).await? {
            return Err(ApplyStartError::NotFound(format!(
                "unknown update component: {component}"
            )));
        }

        let job = {
            let mut st = self.state.lock().await;
            if st
                .active_job
                .as_ref()
                .is_some_and(|j| j.state == UpdateJobState::Running)
            {
                return Err(ApplyStartError::Conflict(
                    "an update job is already running".to_string(),
                ));
            }
            let seq = st.next_job_seq;
            st.next_job_seq += 1;
            let started_at = now_unix_ms();
            let job = UpdateJobStatus {
                job_id: format!("upd-{started_at}-{seq}"),
                component: component.clone(),
                target_version: version.clone(),
                state: UpdateJobState::Running,
                progress_pct: 0,
                message: format!("Queued update for {component}"),
                started_at_unix_ms: started_at,
                finished_at_unix_ms: None,
            };
            st.active_job = Some(job.clone());
            job
        };

        self.commit.emit_event(RouterEvent::UpdateStarted {
            job_id: job.job_id.clone(),
            component: component.clone(),
            target_version: version.clone(),
        });

        let backend = Arc::clone(&self.backend);
        let commit = Arc::clone(&self.commit);
        let state = Arc::clone(&self.state);
        let job_id = job.job_id.clone();

        tokio::spawn(async move {
            let (progress_tx, mut progress_rx) = mpsc::unbounded_channel::<(u8, String)>();

            let fwd_state = Arc::clone(&state);
            let fwd_commit = Arc::clone(&commit);
            let fwd_job_id = job_id.clone();
            let fwd_component = component.clone();
            let fwd_handle = tokio::spawn(async move {
                while let Some((pct, msg)) = progress_rx.recv().await {
                    let pct = pct.min(100);
                    {
                        let mut st = fwd_state.lock().await;
                        if let Some(ref mut j) = st.active_job {
                            if j.job_id == fwd_job_id {
                                j.progress_pct = pct;
                                j.message = msg.clone();
                            }
                        }
                    }
                    fwd_commit.emit_event(RouterEvent::UpdateProgress {
                        job_id: fwd_job_id.clone(),
                        component: fwd_component.clone(),
                        progress_pct: pct,
                        message: msg,
                    });
                }
            });

            let apply_res = backend
                .apply_update(&component, version.as_deref(), progress_tx)
                .await;
            let _ = fwd_handle.await;

            match apply_res {
                Ok(result) => {
                    let refreshed_updates = backend.check_updates().await.ok();
                    {
                        let mut st = state.lock().await;
                        if let Some(ref mut j) = st.active_job {
                            if j.job_id == job_id {
                                j.state = UpdateJobState::Completed;
                                j.progress_pct = 100;
                                j.message =
                                    format!("Updated {} to {}", result.component, result.version);
                                j.finished_at_unix_ms = Some(now_unix_ms());
                            }
                        }
                        if let Some(comps) = refreshed_updates {
                            st.checked_at_unix_ms = Some(now_unix_ms());
                            st.cached_components = comps;
                        }
                    }
                    commit.emit_event(RouterEvent::UpdateCompleted {
                        job_id,
                        component: result.component.clone(),
                        version: result.version.clone(),
                        requires_reboot: result.requires_reboot,
                    });
                    if let Ok(exts) = backend.list_extensions().await {
                        commit.emit_event(RouterEvent::ExtensionsRefreshed {
                            extensions_count: exts.len(),
                        });
                    }
                    if result.component == "gardenwall-ui" {
                        commit.emit_event(RouterEvent::UiUpdated {
                            version: result.version,
                        });
                    }
                }
                Err(err) => {
                    let err_msg = format!("{err:#}");
                    {
                        let mut st = state.lock().await;
                        if let Some(ref mut j) = st.active_job {
                            if j.job_id == job_id {
                                j.state = UpdateJobState::Failed;
                                j.message = err_msg.clone();
                                j.finished_at_unix_ms = Some(now_unix_ms());
                            }
                        }
                    }
                    commit.emit_event(RouterEvent::UpdateFailed {
                        job_id,
                        component,
                        error: err_msg,
                    });
                }
            }
        });

        Ok(job)
    }

    pub async fn enable_extension(&self, name: &str) -> Result<SystemStatusResponse> {
        self.backend.set_extension_enabled(name, true).await?;
        let status = self.status().await?;
        self.commit.emit_event(RouterEvent::ExtensionsRefreshed {
            extensions_count: status.extensions.len(),
        });
        if name == "gardenwall-ui" {
            if let Some(ref ver) = status.ui_version {
                self.commit.emit_event(RouterEvent::UiUpdated {
                    version: ver.clone(),
                });
            }
        }
        Ok(status)
    }

    pub async fn disable_extension(&self, name: &str) -> Result<SystemStatusResponse> {
        self.backend.set_extension_enabled(name, false).await?;
        let status = self.status().await?;
        self.commit.emit_event(RouterEvent::ExtensionsRefreshed {
            extensions_count: status.extensions.len(),
        });
        Ok(status)
    }

    pub async fn rollback_extension(&self, name: &str) -> Result<SystemStatusResponse> {
        self.backend.rollback_extension(name).await?;
        let status = self.status().await?;
        self.commit.emit_event(RouterEvent::ExtensionsRefreshed {
            extensions_count: status.extensions.len(),
        });
        if name == "gardenwall-ui" {
            if let Some(ref ver) = status.ui_version {
                self.commit.emit_event(RouterEvent::UiUpdated {
                    version: ver.clone(),
                });
            }
        }
        Ok(status)
    }

    pub async fn reboot(&self, force: bool) -> Result<RebootResponse, RebootError> {
        let commit_status = self.commit.status().await;
        if commit_status.pending_confirm.is_some() && !force {
            return Err(RebootError::PendingConfirm);
        }
        let delay_secs = DEFAULT_REBOOT_DELAY_SECS;
        self.backend
            .schedule_reboot(delay_secs)
            .await
            .map_err(|e| RebootError::Internal(format!("{e:#}")))?;
        Ok(RebootResponse {
            scheduled: true,
            delay_secs,
        })
    }

    pub async fn plugins(&self) -> Result<PluginsResponse> {
        let plugins = self.backend.list_plugins().await?;
        Ok(PluginsResponse { plugins })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        commit::tests::TestBackend,
        types::{DataplaneBackend, RouterConfig},
    };

    fn config_dir() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .parent()
            .unwrap()
            .join("config")
    }

    fn make_commit() -> Arc<CommitManager> {
        let dir = config_dir();
        let (cfg, src) = RouterConfig::load_from_pkl_sync(dir.join("router.pkl"), &dir).unwrap();
        let backend = Arc::new(TestBackend::new());
        Arc::new(CommitManager::new(
            cfg,
            src,
            backend as Arc<dyn DataplaneBackend>,
            dir,
        ))
    }

    #[test]
    fn parses_os_release_and_bless_boot_and_bootctl() {
        let os_raw = r#"
# comment
ID=gardenwall
PRETTY_NAME="Gardenwall OS 1.2.3"
IMAGE_ID="gardenwall"
IMAGE_VERSION=1.2.3
SYSEXT_LEVEL='1.2'
"#;
        let parsed = parse_os_release(os_raw);
        assert_eq!(parsed.get("ID").map(String::as_str), Some("gardenwall"));
        assert_eq!(
            parsed.get("PRETTY_NAME").map(String::as_str),
            Some("Gardenwall OS 1.2.3")
        );
        assert_eq!(
            parsed.get("IMAGE_VERSION").map(String::as_str),
            Some("1.2.3")
        );
        assert_eq!(parsed.get("SYSEXT_LEVEL").map(String::as_str), Some("1.2"));

        assert_eq!(parse_bless_status("good\n"), BlessStatus::Good);
        assert_eq!(parse_bless_status("DIRTY"), BlessStatus::Dirty);
        assert_eq!(parse_bless_status("bad"), BlessStatus::Bad);
        assert_eq!(parse_bless_status("something-else"), BlessStatus::Unknown);

        let (slot, _) = parse_bootctl_slot(r#"{"selectedEntry":{"id":"gardenwall-slot-b.conf"}}"#);
        assert_eq!(slot, "B");
        let (slot2, _) = parse_bootctl_slot("not json");
        assert_eq!(slot2, "unknown");
    }

    #[test]
    fn parses_sysext_status_and_sysupdate_json() {
        let sysext_json = r#"[{"hierarchy":"/usr","extensions":["gardenwall-ui","gardenwall-plugin-wireguard"],"since":"2026-01-01"}]"#;
        let merged = parse_sysext_status_json(sysext_json);
        assert!(merged.contains("gardenwall-ui"));
        assert!(merged.contains("gardenwall-plugin-wireguard"));
        assert_eq!(merged.len(), 2);

        let comps_json = r#"{"default":true,"components":["gardenwall-ui"]}"#;
        let (has_default, comps) = parse_sysupdate_components_json(comps_json);
        assert!(has_default);
        assert_eq!(comps, vec!["gardenwall-ui"]);

        let list_json = r#"{"current":"1.0.0","available":"1.0.2","versions":[{"version":"1.0.2","available":true,"newest":true},{"version":"1.0.0","installed":true}]}"#;
        let info =
            parse_sysupdate_list_json("gardenwall-ui", ComponentKind::Sysext, list_json).unwrap();
        assert_eq!(info.current_version.as_deref(), Some("1.0.0"));
        assert_eq!(info.available_version.as_deref(), Some("1.0.2"));
        assert!(info.update_available);
        assert!(!info.requires_reboot);
    }

    #[test]
    fn scan_enable_disable_and_rollback_extension_files_work() {
        let tmp = tempfile::tempdir().unwrap();
        let ext_dir = tmp.path().join("extensions");
        std::fs::create_dir_all(&ext_dir).unwrap();
        std::fs::write(ext_dir.join("gardenwall-ui_1.0.0.raw"), b"old").unwrap();
        std::fs::write(ext_dir.join("gardenwall-ui_1.0.1.raw"), b"new").unwrap();
        std::fs::write(ext_dir.join("other-2.raw"), b"other").unwrap();

        let mut merged = HashSet::new();
        merged.insert("gardenwall-ui".to_string());

        let exts = scan_extension_dir(&ext_dir, ExtensionKind::Sysext, &merged);
        let ui = exts.iter().find(|e| e.name == "gardenwall-ui").unwrap();
        assert_eq!(ui.version, "1.0.1");
        assert_eq!(ui.previous_version.as_deref(), Some("1.0.0"));
        assert!(ui.enabled);
        assert!(ui.merged);
        assert!(ui.verified);

        let other = exts.iter().find(|e| e.name == "other-2").unwrap();
        assert_eq!(other.version, "unknown");

        // Rollback moves newest (1.0.1) to .disabled
        rollback_extension_files(&ext_dir, "gardenwall-ui").unwrap();
        assert!(!ext_dir.join("gardenwall-ui_1.0.1.raw").exists());
        assert!(ext_dir.join(".disabled/gardenwall-ui_1.0.1.raw").exists());
        assert!(ext_dir.join("gardenwall-ui_1.0.0.raw").exists());

        let exts_after_rb = scan_extension_dir(&ext_dir, ExtensionKind::Sysext, &merged);
        let ui_rb = exts_after_rb
            .iter()
            .find(|e| e.name == "gardenwall-ui")
            .unwrap();
        assert_eq!(ui_rb.version, "1.0.0");
        assert_eq!(ui_rb.previous_version, None);

        // Disable moves remaining enabled file to .disabled
        move_extension_files(&ext_dir, "gardenwall-ui", false).unwrap();
        assert!(!ext_dir.join("gardenwall-ui_1.0.0.raw").exists());
        assert!(ext_dir.join(".disabled/gardenwall-ui_1.0.0.raw").exists());

        // Enable moves both back
        move_extension_files(&ext_dir, "gardenwall-ui", true).unwrap();
        assert!(ext_dir.join("gardenwall-ui_1.0.0.raw").exists());
        assert!(ext_dir.join("gardenwall-ui_1.0.1.raw").exists());
    }

    #[test]
    fn scans_plugins_and_ui_version_ignoring_corrupt_manifests() {
        let tmp = tempfile::tempdir().unwrap();
        let plugins_dir = tmp.path().join("plugins");
        let valid_dir = plugins_dir.join("bgp-looking-glass");
        let invalid_dir = plugins_dir.join("broken");
        std::fs::create_dir_all(&valid_dir).unwrap();
        std::fs::create_dir_all(&invalid_dir).unwrap();

        std::fs::write(
            valid_dir.join("manifest.json"),
            r#"{"id":"bgp-looking-glass","name":"BGP Looking Glass","version":"0.1.0","description":"BGP routes","nav_label":"BGP LG","ui_entry":"/plugins/bgp-looking-glass/index.js","min_api_version":"0.1.0","systemd_units":["bgplgd.service"]}"#,
        )
        .unwrap();
        std::fs::write(invalid_dir.join("manifest.json"), "{broken json").unwrap();

        let plugins = scan_plugins_dir(&plugins_dir);
        assert_eq!(plugins.len(), 1);
        assert_eq!(plugins[0].id, "bgp-looking-glass");
        assert_eq!(plugins[0].systemd_units, vec!["bgplgd.service"]);

        let ui_dir = tmp.path().join("ui");
        std::fs::create_dir_all(&ui_dir).unwrap();
        std::fs::write(ui_dir.join("ui-version.json"), r#"{"version":"2.3.4"}"#).unwrap();
        assert_eq!(
            read_ui_version_file(Some(&ui_dir)).as_deref(),
            Some("2.3.4")
        );
    }

    #[tokio::test]
    async fn mock_update_manager_apply_emits_events_and_single_flight() {
        let commit = make_commit();
        let mut rx = commit.subscribe_events();
        let backend = Arc::new(MockUpdateBackend::new());
        let mgr = UpdateManager::new(backend, Arc::clone(&commit));

        // Apply gardenwall-ui update
        let job = mgr
            .start_apply("gardenwall-ui".to_string(), None)
            .await
            .unwrap();
        assert_eq!(job.state, UpdateJobState::Running);

        // Concurrent apply must fail with Conflict
        let conflict = mgr.start_apply("host".to_string(), None).await;
        assert!(matches!(conflict, Err(ApplyStartError::Conflict(_))));

        // Wait for completion event
        let mut saw_started = false;
        let mut saw_progress = false;
        let mut saw_completed = false;
        let mut saw_refreshed = false;
        let mut saw_ui_updated = false;

        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while tokio::time::Instant::now() < deadline {
            if let Ok(Ok(event)) = tokio::time::timeout(Duration::from_millis(200), rx.recv()).await
            {
                match event {
                    RouterEvent::UpdateStarted { component, .. } => {
                        if component == "gardenwall-ui" {
                            saw_started = true;
                        }
                    }
                    RouterEvent::UpdateProgress { progress_pct, .. } => {
                        if progress_pct > 0 {
                            saw_progress = true;
                        }
                    }
                    RouterEvent::UpdateCompleted {
                        version,
                        requires_reboot,
                        ..
                    } => {
                        assert_eq!(version, "1.0.1");
                        assert!(!requires_reboot);
                        saw_completed = true;
                    }
                    RouterEvent::ExtensionsRefreshed { extensions_count } => {
                        assert_eq!(extensions_count, 3);
                        saw_refreshed = true;
                    }
                    RouterEvent::UiUpdated { version } => {
                        assert_eq!(version, "1.0.1");
                        saw_ui_updated = true;
                    }
                    _ => {}
                }
                if saw_started && saw_progress && saw_completed && saw_refreshed && saw_ui_updated {
                    break;
                }
            }
        }

        assert!(saw_started);
        assert!(saw_progress);
        assert!(saw_completed);
        assert!(saw_refreshed);
        assert!(saw_ui_updated);

        let st = mgr.status().await.unwrap();
        assert_eq!(st.ui_version.as_deref(), Some("1.0.1"));
        assert_eq!(
            st.active_job.as_ref().map(|j| j.state),
            Some(UpdateJobState::Completed)
        );
    }

    #[tokio::test]
    async fn mock_extension_enable_disable_rollback_and_host_update() {
        let commit = make_commit();
        let backend = Arc::new(MockUpdateBackend::new());
        let mgr = UpdateManager::new(backend.clone(), commit);

        // Disable then enable
        let st = mgr
            .disable_extension("gardenwall-plugin-wireguard")
            .await
            .unwrap();
        let wg = st
            .extensions
            .iter()
            .find(|e| e.name == "gardenwall-plugin-wireguard")
            .unwrap();
        assert!(!wg.enabled);
        assert!(!wg.merged);

        let st = mgr
            .enable_extension("gardenwall-plugin-wireguard")
            .await
            .unwrap();
        let wg = st
            .extensions
            .iter()
            .find(|e| e.name == "gardenwall-plugin-wireguard")
            .unwrap();
        assert!(wg.enabled);
        assert!(wg.merged);

        // Rollback wireguard 0.2.0 -> 0.1.0
        let st = mgr
            .rollback_extension("gardenwall-plugin-wireguard")
            .await
            .unwrap();
        let wg = st
            .extensions
            .iter()
            .find(|e| e.name == "gardenwall-plugin-wireguard")
            .unwrap();
        assert_eq!(wg.version, "0.1.0");
        assert_eq!(wg.previous_version, None);

        // Second rollback fails (no previous version)
        assert!(mgr
            .rollback_extension("gardenwall-plugin-wireguard")
            .await
            .is_err());

        // Host update stages OS and sets reboot_required
        mgr.start_apply("host".to_string(), None).await.unwrap();
        for _ in 0..50 {
            if mgr
                .updates()
                .await
                .active_job
                .as_ref()
                .is_some_and(|j| j.state == UpdateJobState::Completed)
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let st = mgr.status().await.unwrap();
        assert!(st.slot.reboot_required);
        assert_eq!(st.slot.staged_os_version.as_deref(), Some("1.1.0"));
    }

    #[tokio::test]
    async fn interrupted_host_update_preserves_boot_slot_and_allows_retry() {
        let backend = Arc::new(MockUpdateBackend::new());
        let mgr = UpdateManager::new(backend.clone(), make_commit());
        let before = mgr.status().await.unwrap().slot;
        backend.set_fail_next_apply("interrupted transfer").await;
        for outcome in [UpdateJobState::Failed, UpdateJobState::Completed] {
            mgr.start_apply("host".into(), None).await.unwrap();
            tokio::time::timeout(Duration::from_secs(3), async {
                while mgr.updates().await.active_job.unwrap().state == UpdateJobState::Running {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .unwrap();
            assert_eq!(mgr.updates().await.active_job.unwrap().state, outcome);
            let slot = mgr.status().await.unwrap().slot;
            assert_eq!(slot.active_slot, before.active_slot);
            assert_eq!(slot.reboot_required, outcome == UpdateJobState::Completed);
        }
    }
}
