use crate::{
    api,
    commit::CommitManager,
    git_store::GitConfigStore,
    types::{DataplaneBackend, RouterConfig},
    updates::{MockUpdateBackend, UpdateBackend, UpdateManager},
};
use anyhow::{bail, Context, Result};
use clap::{Args, Parser, Subcommand, ValueEnum};
use http::{header, Method, Request, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::Bytes;
use hyper_util::rt::TokioIo;
use serde_json::{json, Value};
use std::{
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::Arc,
};
use tokio::net::{TcpStream, UnixStream};

#[derive(Parser, Debug)]
#[command(
    name = "routerd",
    version,
    about = "Gardenwall eBPF/FRR/nftables router control plane"
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Subcommand, Debug)]
pub enum Commands {
    #[command(hide = true)]
    PublishDdns,
    /// Start the routerd control-plane daemon and HTTP/WS API
    Serve(Box<ServeArgs>),
    /// Validate a CBOR configuration file and optionally render FRR/nftables artifacts
    Validate(ValidateArgs),
    /// Control a running routerd instance via its HTTP or Unix-socket API
    Ctl(CtlArgs),
}

#[derive(Args, Debug, Clone)]
pub struct ServeArgs {
    /// Optional first-boot CBOR snapshot
    #[arg(long)]
    pub config: Option<PathBuf>,
    /// Factory WAN and LAN device names, in that order
    #[arg(long,num_args=2, conflicts_with="config",value_names=["WAN","LAN"])]
    pub ports: Option<Vec<String>>,

    /// TCP bind address for the REST/WebSocket API and Web UI
    #[arg(long, default_value = "127.0.0.1:8080")]
    pub bind: SocketAddr,

    /// Optional Unix domain socket path instead of TCP bind
    #[arg(long)]
    pub unix_socket: Option<PathBuf>,

    /// Run with an in-memory mock dataplane instead of Linux netlink/eBPF/nft/FRR
    #[arg(long)]
    pub mock: bool,

    /// Path to compiled routerd-ebpf ELF object (used in live mode)
    #[arg(long, default_value = "/usr/local/lib/gardenwall/routerd-ebpf")]
    pub ebpf_obj: PathBuf,

    /// bpffs pin path for maps and XDP links (used in live mode)
    #[arg(long, default_value = "/sys/fs/bpf/gardenwall")]
    pub bpf_pin_path: PathBuf,

    /// Directory containing FRR configuration files (used in live mode)
    #[arg(long, default_value = "/etc/frr")]
    pub frr_dir: PathBuf,

    /// Directory containing built static Web UI assets
    #[arg(long, default_value = "ui/dist")]
    pub ui_dir: Option<PathBuf>,

    /// Directory containing Gardenwall plugin manifests and UI bundles
    #[arg(long, default_value = "/usr/share/gardenwall/plugins")]
    pub plugins_dir: PathBuf,

    /// Bearer token for mutating API endpoints (falls back to GARDENWALL_AUTH_TOKEN;
    /// if unset and --no-auth is not passed, a random 32-byte hex token is generated)
    #[arg(long, env = "GARDENWALL_AUTH_TOKEN")]
    pub auth_token: Option<String>,

    /// Disable Bearer authentication on mutating endpoints
    #[arg(long)]
    pub no_auth: bool,

    /// Directory for Git-backed configuration revision history
    #[arg(long, default_value = ".gardenwall-state/history")]
    pub git_state_dir: PathBuf,

    /// Atomic confirmed configuration. When present it takes precedence over --config.
    #[arg(long)]
    pub checkpoint: Option<PathBuf>,

    /// Private generation directory. Imports --checkpoint once if present.
    #[arg(long)]
    pub generation_store: Option<PathBuf>,

    /// Disable Git-backed configuration history
    #[arg(long)]
    pub no_git_history: bool,
}

#[derive(ValueEnum, Debug, Clone, Copy, PartialEq, Eq)]
pub enum ValidateFormat {
    Check,
    Cbor,
    Frr,
    Nft,
    Network,
    Ssh,
}

#[derive(Args, Debug, Clone)]
pub struct ValidateArgs {
    /// Path to the configuration file to validate
    pub path: PathBuf,

    /// Output format
    #[arg(long, value_enum, default_value_t = ValidateFormat::Check)]
    pub format: ValidateFormat,
}

#[derive(Args, Debug, Clone)]
pub struct CtlArgs {
    /// Daemon URL (http://host:port or unix:///path/to/socket)
    #[arg(long, default_value = "http://127.0.0.1:8080", env = "GARDENWALL_URL")]
    pub url: String,

    /// Bearer token for mutating commands
    #[arg(long, env = "GARDENWALL_AUTH_TOKEN")]
    pub token: Option<String>,

    #[command(subcommand)]
    pub action: CtlAction,
}

#[derive(Subcommand, Debug, Clone)]
pub enum CtlAction {
    /// Show packet, byte, drop and error counters
    Telemetry,
    /// Run a network diagnostic against a hostname (dns) or IP address
    Diagnose {
        #[arg(value_parser=["ping","dns","traceroute","route"])]
        tool: String,
        target: String,
    },
    /// Show current daemon status, revision, and pending confirm state
    Status,
    /// Stage a local configuration file as the candidate config
    Stage {
        /// Path to the file to stage
        file: PathBuf,
    },
    /// Discard the staged candidate
    Discard,
    /// Compare a local file to running settings, or inspect the staged diff and artifacts
    Diff { file: Option<PathBuf> },
    /// Validate a local configuration and render it without contacting the daemon
    Validate(ValidateArgs),
    /// Apply a local configuration in one transaction
    Apply {
        file: PathBuf,
        #[arg(long)]
        confirm_timeout: Option<u64>,
        #[arg(long)]
        message: Option<String>,
    },
    /// Export the running configuration as CBOR
    Export,
    /// Commit the staged candidate configuration
    Commit {
        /// Automatic by default. Positive seconds require confirmation, zero disables rollback
        #[arg(long)]
        confirm_timeout: Option<u64>,
        /// Optional commit message
        #[arg(long)]
        message: Option<String>,
    },
    /// Confirm an active commit-confirm transaction
    Confirm,
    /// Roll back to the previous (or specified) revision
    Rollback {
        /// Target revision number
        #[arg(long)]
        revision: Option<u64>,
    },
    /// List configuration revision history
    History,
    /// Manage OS updates, system extensions, and reboots
    System(SystemCtlArgs),
}

#[derive(Args, Debug, Clone)]
pub struct SystemCtlArgs {
    #[command(subcommand)]
    pub action: SystemAction,
}

#[derive(Subcommand, Debug, Clone)]
pub enum SystemAction {
    /// Show current OS slot, installed extensions, and active update job
    Status,
    /// Check for available OS and extension updates
    Check,
    /// Apply an update for a component ("host" or extension name)
    Update {
        /// Component name ("host" or extension name)
        component: String,
        /// Optional target version
        version: Option<String>,
    },
    /// List installed system and configuration extensions
    Extensions,
    /// Enable an installed extension
    Enable {
        /// Extension name
        name: String,
    },
    /// Disable an installed extension
    Disable {
        /// Extension name
        name: String,
    },
    /// Roll back an extension to its previous version
    Rollback {
        /// Extension name
        name: String,
    },
    /// Reboot the system (409 if commit-confirm is pending unless --force)
    Reboot {
        /// Force reboot even if commit-confirm is pending
        #[arg(long)]
        force: bool,
    },
}

fn generate_random_hex_token() -> Result<String> {
    let mut buf = [0u8; 32];
    getrandom::fill(&mut buf).map_err(|e| anyhow::anyhow!("getrandom failed: {e}"))?;
    Ok(hex::encode(buf))
}

pub fn resolve_auth_token(args: &ServeArgs) -> Result<Option<String>> {
    if args.no_auth {
        return Ok(None);
    }
    if let Some(token) = &args.auth_token {
        if !token.is_empty() {
            return Ok(Some(token.clone()));
        }
    }
    let generated = generate_random_hex_token()?;
    tracing::info!(
        token = %generated,
        "generated ephemeral Bearer auth token (pass --auth-token or --no-auth to override)"
    );
    eprintln!("GARDENWALL_AUTH_TOKEN={generated}");
    Ok(Some(generated))
}

pub async fn run_serve(args: ServeArgs, backend: Arc<dyn DataplaneBackend>) -> Result<()> {
    let update_backend: Arc<dyn UpdateBackend> = Arc::new(MockUpdateBackend::with_dirs(
        Some(args.plugins_dir.clone()),
        args.ui_dir.clone(),
    ));
    run_serve_with_updates(args, backend, update_backend).await
}

pub async fn run_serve_with_updates(
    args: ServeArgs,
    backend: Arc<dyn DataplaneBackend>,
    update_backend: Arc<dyn UpdateBackend>,
) -> Result<()> {
    let mut existing = None;
    let existing_dir = match &args.generation_store {
        Some(dir) if dir.try_exists()? => Some(dir),
        _ => None,
    };
    let mut first_boot = false;
    let initial_cfg = if let Some(dir) = existing_dir {
        let mgr = CommitManager::restore_generations(dir.clone(), backend.clone())
            .await
            .context("opening authenticated generation store")?;
        let (revision, cfg) = mgr.running().await;
        tracing::info!(revision, "restoring confirmed generation");
        existing = Some(mgr);
        cfg
    } else if let Some(cfg) = args
        .checkpoint
        .as_deref()
        .map(crate::recovery::load)
        .transpose()?
        .flatten()
    {
        cfg
    } else {
        first_boot = true;
        let cfg = if let Some(path) = &args.config {
            RouterConfig::load_cbor(path)?
        } else if let Some(ports) = &args.ports {
            anyhow::ensure!(ports[0] != ports[1], "WAN and LAN devices must differ");
            RouterConfig::factory(&ports[0], &ports[1])
        } else if args.mock {
            RouterConfig::sample()
        } else {
            RouterConfig::factory("eth0", "eth1")
        };
        cfg.validate()?;
        cfg
    };

    let report = backend
        .apply(&initial_cfg)
        .await
        .context("failed applying initial configuration to dataplane")?;
    tracing::info!(
        mode = ?report.mode,
        interfaces = report.interfaces_synced,
        blocklist = report.blocklist_entries,
        fastpath = report.fastpath_ifaces,
        "initial configuration applied"
    );

    let auth_token = resolve_auth_token(&args)?;
    if args.generation_store.is_none() && first_boot {
        crate::recovery::save(args.checkpoint.as_deref(), &initial_cfg).await?;
    }
    let git_store = if args.no_git_history {
        None
    } else {
        match GitConfigStore::init(args.git_state_dir.clone()).await {
            Ok(store) => {
                tracing::info!(
                    dir = %store.repo_dir().display(),
                    "initialized Git-backed configuration history"
                );
                Some(Arc::new(store))
            }
            Err(e) => {
                tracing::warn!(
                    dir = %args.git_state_dir.display(),
                    "Git export unavailable: {e:#}"
                );
                None
            }
        }
    };

    let commit = Arc::new(if let Some(mut mgr) = existing {
        mgr.set_git_store(git_store);
        mgr
    } else {
        let mut mgr = CommitManager::with_git_store(initial_cfg, backend, git_store).await;
        if let Some(dir) = args.generation_store {
            mgr.initialize_generations(dir).await?;
        } else {
            mgr = mgr.with_checkpoint(args.checkpoint);
        }
        mgr
    });
    let monitor = commit.clone();
    tokio::spawn(async move { monitor.monitor().await });
    let updates = Arc::new(UpdateManager::new(update_backend, Arc::clone(&commit)));
    let router = api::build_router_with_updates(commit, updates, auth_token, args.ui_dir.clone());

    if let Some(sock_path) = args.unix_socket {
        api::serve_unix(&sock_path, router).await
    } else {
        api::serve_tcp(args.bind, router).await
    }
}

pub fn run_validate(
    args: ValidateArgs,
    render_frr: fn(&RouterConfig) -> String,
    render_nft: fn(&RouterConfig) -> String,
) -> Result<()> {
    let cfg = RouterConfig::load_cbor(&args.path)?;
    render_config(&cfg, args.format, render_frr, render_nft)
}
fn write_snapshot(cfg: &RouterConfig) -> Result<()> {
    use std::io::{IsTerminal, Write};
    let mut out = std::io::stdout().lock();
    anyhow::ensure!(!out.is_terminal(), "redirect CBOR output to a file or pipe");
    out.write_all(&cfg.to_cbor()?)?;
    Ok(())
}

fn render_config(
    cfg: &RouterConfig,
    format: ValidateFormat,
    render_frr: fn(&RouterConfig) -> String,
    render_nft: fn(&RouterConfig) -> String,
) -> Result<()> {
    match format {
        ValidateFormat::Check => {
            println!("Configuration valid");
        }
        ValidateFormat::Cbor => {
            write_snapshot(cfg)?;
        }
        ValidateFormat::Frr => {
            print!("{}", render_frr(cfg));
        }
        ValidateFormat::Network => {
            println!(
                "{}",
                serde_json::to_string_pretty(&crate::network::apply::preview(cfg))?
            );
        }
        ValidateFormat::Nft => {
            print!("{}", render_nft(cfg));
        }
        ValidateFormat::Ssh => {
            println!("# /etc/ssh/sshd_config.d/10-gardenwall-managed.conf");
            print!("{}", crate::system::render_sshd_config(cfg));
            println!("\n# /run/systemd/system/sshd.socket.d/90-gardenwall.conf");
            print!("{}", crate::system::render_sshd_socket_dropin(cfg));
        }
    }
    Ok(())
}

enum TargetTransport {
    Tcp {
        host_header: String,
        addr: String,
        base_path: String,
    },
    Unix {
        socket_path: PathBuf,
        base_path: String,
    },
}

fn parse_target_url(url: &str) -> Result<TargetTransport> {
    if let Some(rest) = url.strip_prefix("unix://") {
        if rest.is_empty() {
            bail!("empty unix:// socket path");
        }
        return Ok(TargetTransport::Unix {
            socket_path: PathBuf::from(rest),
            base_path: String::new(),
        });
    }
    if let Some(rest) = url.strip_prefix("http://") {
        let (authority, path) = match rest.find('/') {
            Some(idx) => (&rest[..idx], rest[idx..].trim_end_matches('/').to_string()),
            None => (rest, String::new()),
        };
        if authority.is_empty() {
            bail!("missing host in URL {url}");
        }
        let addr = if authority.contains(':') {
            authority.to_string()
        } else {
            format!("{authority}:80")
        };
        return Ok(TargetTransport::Tcp {
            host_header: authority.to_string(),
            addr,
            base_path: path,
        });
    }
    bail!("unsupported URL scheme in {url:?} (expected http:// or unix://)")
}

async fn send_http<I>(
    io: I,
    host_header: &str,
    method: Method,
    path: &str,
    token: Option<&str>,
    body: Option<Vec<u8>>,
) -> Result<(StatusCode, Bytes)>
where
    I: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(io))
        .await
        .context("HTTP/1 handshake failed")?;
    tokio::spawn(async move {
        if let Err(err) = conn.await {
            tracing::debug!("http client connection closed: {err:?}");
        }
    });

    let mut builder = Request::builder()
        .method(method)
        .uri(path)
        .header(header::HOST, host_header);
    if let Some(tok) = token {
        builder = builder.header(header::AUTHORIZATION, format!("Bearer {tok}"));
    }
    let body_bytes = match body {
        Some(b) => {
            builder = builder.header(header::CONTENT_TYPE, "application/json");
            Bytes::from(b)
        }
        None => Bytes::new(),
    };
    let req = builder
        .body(Full::new(body_bytes))
        .context("failed building HTTP request")?;

    let resp = sender
        .send_request(req)
        .await
        .context("failed sending HTTP request")?;
    let status = resp.status();
    let collected = resp
        .into_body()
        .collect()
        .await
        .context("failed reading HTTP response body")?
        .to_bytes();
    Ok((status, collected))
}

pub async fn execute_ctl(args: &CtlArgs) -> Result<Value> {
    execute_with_loader(args, |path| RouterConfig::load_cbor(path)).await
}
pub async fn execute_with_loader(
    args: &CtlArgs,
    load: fn(&Path) -> Result<RouterConfig>,
) -> Result<Value> {
    let (method, endpoint, body) = match &args.action {
        CtlAction::Telemetry => (Method::GET, "/api/v1/telemetry".to_string(), None),
        CtlAction::Diagnose { tool, target } => (
            Method::POST,
            "/api/v1/diagnostics".to_string(),
            Some(serde_json::to_vec(&json!({"tool":tool,"target":target}))?),
        ),
        CtlAction::Status => (Method::GET, "/api/v1/status".to_string(), None),
        CtlAction::Discard => (Method::DELETE, "/api/v1/candidate".into(), None),
        CtlAction::Stage { file } => {
            let config = load(file)?;
            (
                Method::POST,
                "/api/v1/candidate".to_string(),
                Some(serde_json::to_vec(&json!({ "config": config }))?),
            )
        }
        CtlAction::Apply {
            file,
            confirm_timeout,
            message,
        } => (
            Method::POST,
            "/api/v1/commit".into(),
            Some(serde_json::to_vec(
                &json!({"config":load(file)?,"confirm_timeout_secs":confirm_timeout,"message":message}),
            )?),
        ),
        CtlAction::Validate(v) => return Ok(serde_json::to_value(load(&v.path)?)?),
        CtlAction::Export | CtlAction::Diff { file: Some(_) } => {
            (Method::GET, "/api/v1/running".into(), None)
        }
        CtlAction::Diff { file: None } => (Method::GET, "/api/v1/diff".to_string(), None),
        CtlAction::Commit {
            confirm_timeout,
            message,
        } => (
            Method::POST,
            "/api/v1/commit".to_string(),
            Some(serde_json::to_vec(&json!({
                "confirm_timeout_secs": confirm_timeout,
                "message": message,
            }))?),
        ),
        CtlAction::Confirm => (Method::POST, "/api/v1/confirm".to_string(), None),
        CtlAction::Rollback { revision } => (
            Method::POST,
            "/api/v1/rollback".to_string(),
            Some(serde_json::to_vec(&json!({ "revision": revision }))?),
        ),
        CtlAction::History => (Method::GET, "/api/v1/history".to_string(), None),
        CtlAction::System(sys) => match &sys.action {
            SystemAction::Status | SystemAction::Extensions => {
                (Method::GET, "/api/v1/system/status".to_string(), None)
            }
            SystemAction::Check => (
                Method::POST,
                "/api/v1/system/updates/check".to_string(),
                None,
            ),
            SystemAction::Update { component, version } => (
                Method::POST,
                "/api/v1/system/updates/apply".to_string(),
                Some(serde_json::to_vec(&json!({
                    "component": component,
                    "version": version,
                }))?),
            ),
            SystemAction::Enable { name } => (
                Method::POST,
                format!("/api/v1/system/extensions/{name}/enable"),
                None,
            ),
            SystemAction::Disable { name } => (
                Method::POST,
                format!("/api/v1/system/extensions/{name}/disable"),
                None,
            ),
            SystemAction::Rollback { name } => (
                Method::POST,
                format!("/api/v1/system/extensions/{name}/rollback"),
                None,
            ),
            SystemAction::Reboot { force } => (
                Method::POST,
                "/api/v1/system/reboot".to_string(),
                Some(serde_json::to_vec(&json!({ "force": force }))?),
            ),
        },
    };

    let endpoint_ref = endpoint.as_str();
    let (status, bytes) = match parse_target_url(&args.url)? {
        TargetTransport::Tcp {
            host_header,
            addr,
            base_path,
        } => {
            let stream = TcpStream::connect(&addr)
                .await
                .with_context(|| format!("failed connecting to {addr}"))?;
            let full_path = format!("{base_path}{endpoint_ref}");
            send_http(
                stream,
                &host_header,
                method,
                &full_path,
                args.token.as_deref(),
                body,
            )
            .await?
        }
        TargetTransport::Unix {
            socket_path,
            base_path,
        } => {
            let stream = UnixStream::connect(&socket_path)
                .await
                .with_context(|| format!("failed connecting to {}", socket_path.display()))?;
            let full_path = format!("{base_path}{endpoint_ref}");
            send_http(
                stream,
                "localhost",
                method,
                &full_path,
                args.token.as_deref(),
                body,
            )
            .await?
        }
    };

    let parsed: Value = serde_json::from_slice(&bytes)
        .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&bytes).into_owned()));

    if !status.is_success() {
        let msg = parsed
            .get("error")
            .and_then(|v| v.as_str())
            .map(ToOwned::to_owned)
            .unwrap_or_else(|| parsed.to_string());
        bail!("HTTP {}: {}", status.as_u16(), msg);
    }

    if matches!(
        args.action,
        CtlAction::System(SystemCtlArgs {
            action: SystemAction::Extensions
        })
    ) {
        if let Some(exts) = parsed.get("extensions") {
            return Ok(exts.clone());
        }
    }

    match &args.action {
        CtlAction::Export => Ok(parsed["config"].clone()),
        CtlAction::Diff { file: Some(path) } => {
            let running = serde_json::from_value(parsed["config"].clone())?;
            Ok(serde_json::to_value(crate::config::compute_diff(
                &running,
                &load(path)?,
            ))?)
        }
        _ => Ok(parsed),
    }
}

pub async fn run_ctl(args: CtlArgs) -> Result<()> {
    run_with_loader(args, |path| RouterConfig::load_cbor(path)).await
}
pub async fn run_with_loader(args: CtlArgs, load: fn(&Path) -> Result<RouterConfig>) -> Result<()> {
    if let CtlAction::Validate(v) = args.action {
        return render_config(
            &load(&v.path)?,
            v.format,
            crate::frr::render_frr_config,
            crate::nftables::render_nftables_script,
        );
    }
    let val = execute_with_loader(&args, load).await?;
    if matches!(args.action, CtlAction::Export) {
        let config: RouterConfig = serde_json::from_value(val)?;
        config.validate()?;
        return write_snapshot(&config);
    }
    println!("{}", serde_json::to_string_pretty(&val)?);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::commit::tests::TestBackend;

    #[test]
    fn cli_parses_serve_validate_and_ctl() {
        let cli = Cli::try_parse_from([
            "routerd",
            "validate",
            "config/router.cbor",
            "--format",
            "ssh",
        ])
        .unwrap();
        match cli.command {
            Commands::Validate(v) => {
                assert_eq!(v.format, ValidateFormat::Ssh);
            }
            _ => panic!("expected validate"),
        }

        let cli = Cli::try_parse_from([
            "routerd",
            "serve",
            "--mock",
            "--no-auth",
            "--bind",
            "127.0.0.1:9090",
        ])
        .unwrap();
        match cli.command {
            Commands::Serve(s) => {
                assert!(s.mock);
                assert!(s.no_auth);
                assert_eq!(s.bind.to_string(), "127.0.0.1:9090");
            }
            _ => panic!("expected serve"),
        }

        let cli = Cli::try_parse_from([
            "routerd",
            "validate",
            "config/router.cbor",
            "--format",
            "ssh",
        ])
        .unwrap();
        match cli.command {
            Commands::Validate(v) => {
                assert_eq!(v.format, ValidateFormat::Ssh);
            }
            _ => panic!("expected validate"),
        }

        let cli = Cli::try_parse_from([
            "routerd",
            "validate",
            "config/router.cbor",
            "--format",
            "frr",
        ])
        .unwrap();
        match cli.command {
            Commands::Validate(v) => {
                assert_eq!(v.format, ValidateFormat::Frr);
            }
            _ => panic!("expected validate"),
        }

        let cli = Cli::try_parse_from([
            "routerd",
            "validate",
            "config/router.cbor",
            "--format",
            "ssh",
        ])
        .unwrap();
        match cli.command {
            Commands::Validate(v) => {
                assert_eq!(v.format, ValidateFormat::Ssh);
            }
            _ => panic!("expected validate"),
        }

        let cli = Cli::try_parse_from([
            "routerd",
            "ctl",
            "--url",
            "unix:///tmp/routerd.sock",
            "--token",
            "abc",
            "commit",
            "--confirm-timeout",
            "30",
            "--message",
            "hello",
        ])
        .unwrap();
        match cli.command {
            Commands::Ctl(c) => {
                assert_eq!(c.url, "unix:///tmp/routerd.sock");
                assert_eq!(c.token.as_deref(), Some("abc"));
                assert!(matches!(
                    c.action,
                    CtlAction::Commit {
                        confirm_timeout: Some(30),
                        ..
                    }
                ));
            }
            _ => panic!("expected ctl"),
        }

        let cli = Cli::try_parse_from([
            "routerd",
            "validate",
            "config/router.cbor",
            "--format",
            "ssh",
        ])
        .unwrap();
        match cli.command {
            Commands::Validate(v) => {
                assert_eq!(v.format, ValidateFormat::Ssh);
            }
            _ => panic!("expected validate"),
        }

        let cli = Cli::try_parse_from([
            "routerd",
            "ctl",
            "system",
            "update",
            "gardenwall-ui",
            "1.0.1",
        ])
        .unwrap();
        match cli.command {
            Commands::Ctl(c) => match c.action {
                CtlAction::System(s) => assert!(matches!(
                    s.action,
                    SystemAction::Update {
                        ref component,
                        version: Some(ref v),
                    } if component == "gardenwall-ui" && v == "1.0.1"
                )),
                _ => panic!("expected ctl system"),
            },
            _ => panic!("expected ctl"),
        }

        let cli = Cli::try_parse_from([
            "routerd",
            "validate",
            "config/router.cbor",
            "--format",
            "ssh",
        ])
        .unwrap();
        match cli.command {
            Commands::Validate(v) => {
                assert_eq!(v.format, ValidateFormat::Ssh);
            }
            _ => panic!("expected validate"),
        }

        let cli = Cli::try_parse_from(["routerd", "ctl", "system", "reboot", "--force"]).unwrap();
        match cli.command {
            Commands::Ctl(c) => match c.action {
                CtlAction::System(s) => {
                    assert!(matches!(s.action, SystemAction::Reboot { force: true }))
                }
                _ => panic!("expected ctl system"),
            },
            _ => panic!("expected ctl"),
        }
    }

    #[test]
    fn resolve_auth_token_handles_no_auth_explicit_and_random() {
        let mut args = ServeArgs {
            config: None,
            ports: None,
            bind: "127.0.0.1:8080".parse().unwrap(),
            unix_socket: None,
            mock: true,
            ebpf_obj: "/tmp/obj".into(),
            bpf_pin_path: "/tmp/pin".into(),
            frr_dir: "/tmp/frr".into(),
            ui_dir: None,
            plugins_dir: "/tmp/plugins".into(),
            auth_token: None,
            no_auth: true,
            git_state_dir: "/tmp/git-hist".into(),
            checkpoint: None,
            generation_store: None,
            no_git_history: false,
        };
        assert!(resolve_auth_token(&args).unwrap().is_none());

        args.no_auth = false;
        args.auth_token = Some("custom-token".into());
        assert_eq!(
            resolve_auth_token(&args).unwrap().as_deref(),
            Some("custom-token")
        );

        args.auth_token = None;
        let gen1 = resolve_auth_token(&args).unwrap().unwrap();
        let gen2 = resolve_auth_token(&args).unwrap().unwrap();
        assert_eq!(gen1.len(), 64);
        assert_ne!(gen1, gen2);
    }

    #[test]
    fn validate_subcommand_runs_with_injected_renderers() {
        fn fake_frr(cfg: &RouterConfig) -> String {
            format!("router bgp {}\n", cfg.routing.asn)
        }
        fn fake_nft(cfg: &RouterConfig) -> String {
            format!(
                "table ip gardenwall_nat {{ /* {} */ }}\n",
                cfg.snat_rules.len()
            )
        }

        let dir = tempfile::tempdir().unwrap();
        let snapshot = dir.path().join("router.cbor");
        std::fs::write(&snapshot, RouterConfig::sample().to_cbor().unwrap()).unwrap();
        run_validate(
            ValidateArgs {
                path: snapshot.clone(),
                format: ValidateFormat::Check,
            },
            fake_frr,
            fake_nft,
        )
        .unwrap();
        run_validate(
            ValidateArgs {
                path: snapshot.clone(),
                format: ValidateFormat::Frr,
            },
            fake_frr,
            fake_nft,
        )
        .unwrap();
        run_validate(
            ValidateArgs {
                path: snapshot.clone(),
                format: ValidateFormat::Nft,
            },
            fake_frr,
            fake_nft,
        )
        .unwrap();
        run_validate(
            ValidateArgs {
                path: snapshot,
                format: ValidateFormat::Ssh,
            },
            fake_frr,
            fake_nft,
        )
        .unwrap();
    }

    #[tokio::test]
    async fn ctl_communicates_over_tcp_and_unix_socket() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("router.cbor"),
            RouterConfig::sample().to_cbor().unwrap(),
        )
        .unwrap();
        let cfg = crate::types::RouterConfig::sample();
        let backend = Arc::new(TestBackend::new());
        let commit = Arc::new(CommitManager::new(
            cfg,
            backend as Arc<dyn DataplaneBackend>,
        ));
        let app = api::build_router(commit, Some("ctl-tok".into()), None);

        // TCP test
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app_tcp = app.clone();
        let tcp_srv = tokio::spawn(async move {
            axum::serve(listener, app_tcp).await.unwrap();
        });

        let status = execute_ctl(&CtlArgs {
            url: format!("http://{addr}"),
            token: None,
            action: CtlAction::Status,
        })
        .await
        .unwrap();
        assert_eq!(status["revision"], 1);

        let staged = execute_ctl(&CtlArgs {
            url: format!("http://{addr}"),
            token: Some("ctl-tok".into()),
            action: CtlAction::Stage {
                file: dir.path().join("router.cbor"),
            },
        })
        .await
        .unwrap();
        assert_eq!(staged["diff"]["has_changes"], false);

        tcp_srv.abort();

        // Unix socket test
        let tmp = tempfile::tempdir().unwrap();
        let sock = tmp.path().join("routerd.sock");
        let u_listener = tokio::net::UnixListener::bind(&sock).unwrap();
        let unix_srv = tokio::spawn(async move {
            axum::serve(u_listener, app).await.unwrap();
        });

        let history = execute_ctl(&CtlArgs {
            url: format!("unix://{}", sock.display()),
            token: Some("ctl-tok".into()),
            action: CtlAction::History,
        })
        .await
        .unwrap();
        assert_eq!(history["current_revision"], 1);

        unix_srv.abort();
    }
}
