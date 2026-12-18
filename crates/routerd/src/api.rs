use crate::{
    commit::{CommitManager, CommitPolicy, HistoryEntryInfo, PendingConfirmInfo, RouterEvent},
    config::ConfigDiff,
    types::{
        ApplyReport, DataplaneMode, DataplaneTelemetry, PacketSimRequest, PacketSimResult,
        RenderedArtifacts, RouterConfig,
    },
    updates::{
        ApplyStartError, MockUpdateBackend, PluginsResponse, RebootError, RebootResponse,
        SystemStatusResponse, SystemUpdatesResponse, UpdateBackend, UpdateJobStatus, UpdateManager,
    },
};
use anyhow::Context;
use axum::{
    body::Bytes,
    extract::{
        ws::{Message, WebSocket, WebSocketUpgrade},
        Path as ApiPath, Request, State,
    },
    http::{header, StatusCode},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::{
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
use tower_http::{
    cors::CorsLayer,
    services::{ServeDir, ServeFile},
    trace::TraceLayer,
};

#[derive(Clone)]
pub struct AppState {
    pub commit: Arc<CommitManager>,
    pub updates: Arc<UpdateManager>,
    pub auth_token: Option<String>,
}

#[derive(Debug, Serialize)]
struct ErrorResponse {
    error: String,
}

fn err_resp(status: StatusCode, msg: impl Into<String>) -> (StatusCode, Json<ErrorResponse>) {
    (status, Json(ErrorResponse { error: msg.into() }))
}

fn parse_optional_json<T: DeserializeOwned + Default>(
    bytes: &[u8],
) -> Result<T, (StatusCode, Json<ErrorResponse>)> {
    let trimmed = bytes
        .iter()
        .copied()
        .skip_while(|b| b.is_ascii_whitespace())
        .count();
    if trimmed == 0 {
        return Ok(T::default());
    }
    serde_json::from_slice(bytes)
        .map_err(|e| err_resp(StatusCode::BAD_REQUEST, format!("invalid JSON body: {e}")))
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

async fn require_auth(
    State(state): State<AppState>,
    req: Request,
    next: Next,
) -> Result<Response, (StatusCode, Json<ErrorResponse>)> {
    if let Some(expected) = &state.auth_token {
        let authorized = req
            .headers()
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| {
                s.strip_prefix("Bearer ")
                    .or_else(|| s.strip_prefix("bearer "))
            })
            .is_some_and(|token| constant_time_eq(token.as_bytes(), expected.as_bytes()));

        if !authorized {
            return Err(err_resp(StatusCode::UNAUTHORIZED, "unauthorized"));
        }
    }
    Ok(next.run(req).await)
}

#[derive(Debug, Serialize)]
struct HealthResponse {
    status: &'static str,
    version: &'static str,
    mode: DataplaneMode,
    auth_required: bool,
}

async fn get_health(State(state): State<AppState>) -> Json<HealthResponse> {
    Json(HealthResponse {
        status: if state.commit.degraded().await {
            "degraded"
        } else {
            "ok"
        },
        version: env!("CARGO_PKG_VERSION"),
        mode: state.commit.backend().mode(),
        auth_required: state.auth_token.is_some(),
    })
}

#[derive(Debug, Serialize)]
struct StatusResponse {
    recovery_error: Option<String>,
    last_applied_ms: u64,
    stages: crate::health::Checks,
    failed_stages: crate::health::Checks,
    drift: crate::health::Checks,
    mode: DataplaneMode,
    auth_required: bool,
    revision: u64,
    running: RouterConfig,
    candidate: Option<RouterConfig>,
    has_candidate: bool,
    pending_confirm: Option<PendingConfirmInfo>,
    history_len: usize,
}

async fn get_status(State(state): State<AppState>) -> Json<StatusResponse> {
    let st = state.commit.status().await;
    Json(StatusResponse {
        recovery_error: st.recovery_error,
        last_applied_ms: st.last_applied_ms,
        stages: state.commit.backend().stages(),
        failed_stages: st.failed_stages,
        drift: st.drift,
        mode: state.commit.backend().mode(),
        auth_required: state.auth_token.is_some(),
        revision: st.revision,
        running: st.running,
        candidate: st.candidate,
        has_candidate: st.has_candidate,
        pending_confirm: st.pending_confirm,
        history_len: st.history_len,
    })
}

#[derive(Debug, Serialize)]
struct RunningResponse {
    revision: u64,
    config: RouterConfig,
}

async fn get_running(State(state): State<AppState>) -> Json<RunningResponse> {
    let (revision, config) = state.commit.running().await;
    Json(RunningResponse { revision, config })
}

#[derive(Debug, Serialize)]
struct CandidateResponse {
    config: RouterConfig,
}

async fn get_candidate(
    State(state): State<AppState>,
) -> Result<Json<CandidateResponse>, (StatusCode, Json<ErrorResponse>)> {
    match state.commit.candidate().await {
        Some(config) => Ok(Json(CandidateResponse { config })),
        None => Err(err_resp(StatusCode::NOT_FOUND, "no candidate staged")),
    }
}

#[derive(Debug, Deserialize)]
struct StageCandidateRequest {
    config: Option<RouterConfig>,
}

#[derive(Debug, Serialize)]
struct StageCandidateResponse {
    config: RouterConfig,
    diff: ConfigDiff,
}

async fn post_candidate(
    State(state): State<AppState>,
    Json(req): Json<StageCandidateRequest>,
) -> Result<Json<StageCandidateResponse>, (StatusCode, Json<ErrorResponse>)> {
    let res = if let Some(cfg) = req.config {
        state.commit.stage_config(cfg).await
    } else {
        return Err(err_resp(StatusCode::BAD_REQUEST, "config is required"));
    };

    match res {
        Ok((config, diff)) => Ok(Json(StageCandidateResponse { config, diff })),
        Err(e) => Err(err_resp(StatusCode::BAD_REQUEST, format!("{e:#}"))),
    }
}

#[derive(Debug, Serialize)]
struct DiscardResponse {
    discarded: bool,
}

async fn delete_candidate(
    State(state): State<AppState>,
) -> Result<Json<DiscardResponse>, (StatusCode, Json<ErrorResponse>)> {
    state
        .commit
        .discard_candidate()
        .await
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, format!("{e:#}")))?;
    Ok(Json(DiscardResponse { discarded: true }))
}

#[derive(Debug, Serialize)]
struct DiffResponse {
    has_candidate: bool,
    diff: ConfigDiff,
    running_artifacts: RenderedArtifacts,
    candidate_artifacts: Option<RenderedArtifacts>,
}

async fn get_diff(
    State(state): State<AppState>,
) -> Result<Json<DiffResponse>, (StatusCode, Json<ErrorResponse>)> {
    let snap = state
        .commit
        .diff()
        .await
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, format!("{e:#}")))?;
    Ok(Json(DiffResponse {
        has_candidate: snap.has_candidate,
        diff: snap.diff,
        running_artifacts: snap.running_artifacts,
        candidate_artifacts: snap.candidate_artifacts,
    }))
}

#[derive(Clone)]
struct TcpConnection {
    accepted: tokio::time::Instant,
    port: Option<u16>,
}

impl
    axum::extract::connect_info::Connected<axum::serve::IncomingStream<'_, tokio::net::TcpListener>>
    for TcpConnection
{
    fn connect_info(stream: axum::serve::IncomingStream<'_, tokio::net::TcpListener>) -> Self {
        Self {
            accepted: tokio::time::Instant::now(),
            port: stream.io().local_addr().ok().map(|addr| addr.port()),
        }
    }
}

type Connection = Option<axum::Extension<axum::extract::ConnectInfo<TcpConnection>>>;

#[derive(Debug, Default, Deserialize)]
struct CommitRequest {
    config: Option<RouterConfig>,
    confirm_timeout_secs: Option<u64>,
    message: Option<String>,
}

#[derive(Debug, Serialize)]
struct CommitResponse {
    policy: CommitPolicy,
    revision: u64,
    pending_confirm: Option<PendingConfirmInfo>,
    apply_report: ApplyReport,
}

async fn post_commit(
    connection: Connection,
    State(state): State<AppState>,
    body: Bytes,
) -> Result<Response, (StatusCode, Json<ErrorResponse>)> {
    let req: CommitRequest = parse_optional_json(&body)?;
    let timeout = req.confirm_timeout_secs.map(Duration::from_secs);

    let outcome = {
        // A disconnected HTTP client must not cancel an in-flight transaction.
        let manager = state.commit.clone();
        let port = connection.and_then(|c| c.port);
        tokio::spawn(async move {
            manager
                .commit_with_policy(timeout, req.message, port, req.config)
                .await
        })
        .await
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
    }
    .map_err(|e| err_resp(StatusCode::BAD_REQUEST, format!("{e:#}")))?;

    if let Ok(telemetry) = state.commit.backend().telemetry().await {
        state
            .commit
            .emit_event(RouterEvent::TelemetryUpdated { telemetry });
    }

    let mut response = Json(CommitResponse {
        policy: outcome.policy,
        revision: outcome.revision,
        pending_confirm: outcome.pending_confirm,
        apply_report: outcome.apply_report,
    })
    .into_response();
    if outcome.policy == CommitPolicy::ReconnectAndVerify {
        response.headers_mut().insert(
            header::CONNECTION,
            header::HeaderValue::from_static("close"),
        );
    }
    Ok(response)
}

#[derive(Debug, Serialize)]
struct ConfirmResponse {
    confirmed: bool,
    revision: u64,
}

#[derive(Default, Deserialize)]
struct ConfirmRequest {
    revision: Option<u64>,
    #[serde(default)]
    reconnect: bool,
}

async fn post_confirm(
    connection: Connection,
    State(state): State<AppState>,
    body: Bytes,
) -> Result<Json<ConfirmResponse>, (StatusCode, Json<ErrorResponse>)> {
    let req: ConfirmRequest = parse_optional_json(&body)?;
    let automatic = if req.reconnect {
        let conn = connection
            .ok_or_else(|| err_resp(StatusCode::BAD_REQUEST, "TCP connection required"))?;
        crate::commit::Verification::Reconnect(conn.accepted)
    } else {
        crate::commit::Verification::Manual
    };
    let revision = {
        // A disconnected HTTP client must not cancel an in-flight transaction.
        let manager = state.commit.clone();
        tokio::spawn(async move { manager.confirm_checked(req.revision, automatic).await })
            .await
            .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
    }
    .map_err(|e| err_resp(StatusCode::BAD_REQUEST, format!("{e:#}")))?;
    Ok(Json(ConfirmResponse {
        confirmed: true,
        revision,
    }))
}

#[derive(Debug, Default, Deserialize)]
struct RollbackRequest {
    revision: Option<u64>,
}

#[derive(Debug, Serialize)]
struct RollbackResponse {
    rolled_back_to: u64,
    running: RouterConfig,
}

async fn post_rollback(
    State(state): State<AppState>,
    body: Bytes,
) -> Result<Json<RollbackResponse>, (StatusCode, Json<ErrorResponse>)> {
    let req: RollbackRequest = parse_optional_json(&body)?;
    let (rolled_back_to, running) = {
        // A disconnected HTTP client must not cancel an in-flight transaction.
        let manager = state.commit.clone();
        tokio::spawn(async move { manager.rollback(req.revision).await })
            .await
            .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
    }
    .map_err(|e| err_resp(StatusCode::BAD_REQUEST, format!("{e:#}")))?;

    if let Ok(telemetry) = state.commit.backend().telemetry().await {
        state
            .commit
            .emit_event(RouterEvent::TelemetryUpdated { telemetry });
    }

    Ok(Json(RollbackResponse {
        rolled_back_to,
        running,
    }))
}

#[derive(Debug, Serialize)]
struct HistoryResponse {
    current_revision: u64,
    revisions: Vec<HistoryEntryInfo>,
}

async fn get_history(State(state): State<AppState>) -> Json<HistoryResponse> {
    let (current_revision, revisions) = state.commit.history().await;
    Json(HistoryResponse {
        current_revision,
        revisions,
    })
}

async fn diagnostics(
    State(state): State<AppState>,
    Json(probe): Json<crate::network::monitor::Probe>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<ErrorResponse>)> {
    probe
        .validate()
        .map_err(|e| err_resp(StatusCode::BAD_REQUEST, e.to_string()))?;
    if state.commit.backend().mode() == DataplaneMode::Mock {
        return Ok(Json(
            serde_json::json!({"success":false,"output":"Network diagnostics require a real dataplane."}),
        ));
    }
    probe
        .run()
        .await
        .map(Json)
        .map_err(|e| err_resp(StatusCode::BAD_GATEWAY, e.to_string()))
}

async fn get_telemetry(
    State(state): State<AppState>,
) -> Result<Json<DataplaneTelemetry>, (StatusCode, Json<ErrorResponse>)> {
    let telemetry = state
        .commit
        .backend()
        .telemetry()
        .await
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, format!("{e:#}")))?;
    Ok(Json(telemetry))
}

async fn post_simulate_packet(
    State(state): State<AppState>,
    Json(req): Json<PacketSimRequest>,
) -> Result<Json<PacketSimResult>, (StatusCode, Json<ErrorResponse>)> {
    let res = state
        .commit
        .backend()
        .simulate_packet(req)
        .await
        .map_err(|e| err_resp(StatusCode::BAD_REQUEST, format!("{e:#}")))?;

    if let Ok(telemetry) = state.commit.backend().telemetry().await {
        state
            .commit
            .emit_event(RouterEvent::TelemetryUpdated { telemetry });
    }

    Ok(Json(res))
}

async fn get_system_status(
    State(state): State<AppState>,
) -> Result<Json<SystemStatusResponse>, (StatusCode, Json<ErrorResponse>)> {
    let status = state
        .updates
        .status()
        .await
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, format!("{e:#}")))?;
    Ok(Json(status))
}

async fn get_system_updates(State(state): State<AppState>) -> Json<SystemUpdatesResponse> {
    Json(state.updates.updates().await)
}

async fn post_system_updates_check(
    State(state): State<AppState>,
) -> Result<Json<SystemUpdatesResponse>, (StatusCode, Json<ErrorResponse>)> {
    let updates = state
        .updates
        .check_updates()
        .await
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, format!("{e:#}")))?;
    Ok(Json(updates))
}

#[derive(Debug, Deserialize)]
struct ApplyUpdateRequest {
    component: String,
    version: Option<String>,
}

#[derive(Debug, Serialize)]
struct ApplyUpdateResponse {
    job: UpdateJobStatus,
}

async fn post_system_updates_apply(
    State(state): State<AppState>,
    Json(req): Json<ApplyUpdateRequest>,
) -> Result<(StatusCode, Json<ApplyUpdateResponse>), (StatusCode, Json<ErrorResponse>)> {
    match state.updates.start_apply(req.component, req.version).await {
        Ok(job) => Ok((StatusCode::ACCEPTED, Json(ApplyUpdateResponse { job }))),
        Err(ApplyStartError::BadRequest(msg)) => Err(err_resp(StatusCode::BAD_REQUEST, msg)),
        Err(ApplyStartError::NotFound(msg)) => Err(err_resp(StatusCode::NOT_FOUND, msg)),
        Err(ApplyStartError::Conflict(msg)) => Err(err_resp(StatusCode::CONFLICT, msg)),
        Err(ApplyStartError::Internal(msg)) => {
            Err(err_resp(StatusCode::INTERNAL_SERVER_ERROR, msg))
        }
    }
}

async fn post_cancel_update(
    State(state): State<AppState>,
    ApiPath(id): ApiPath<String>,
) -> Result<(StatusCode, Json<serde_json::Value>), (StatusCode, Json<ErrorResponse>)> {
    state
        .updates
        .cancel_update(&id)
        .await
        .map_err(|e| err_resp(StatusCode::CONFLICT, e.to_string()))?;
    Ok((StatusCode::ACCEPTED, Json(serde_json::json!({"job_id":id}))))
}

fn map_extension_err(err: anyhow::Error) -> (StatusCode, Json<ErrorResponse>) {
    let msg = format!("{err:#}");
    let status = if msg.contains("unknown extension") {
        StatusCode::NOT_FOUND
    } else if msg.contains("invalid extension") || msg.contains("no previous version") {
        StatusCode::BAD_REQUEST
    } else {
        StatusCode::INTERNAL_SERVER_ERROR
    };
    err_resp(status, msg)
}

async fn post_extension_enable(
    State(state): State<AppState>,
    ApiPath(name): ApiPath<String>,
) -> Result<Json<SystemStatusResponse>, (StatusCode, Json<ErrorResponse>)> {
    let status = state
        .updates
        .enable_extension(&name)
        .await
        .map_err(map_extension_err)?;
    Ok(Json(status))
}

async fn post_extension_disable(
    State(state): State<AppState>,
    ApiPath(name): ApiPath<String>,
) -> Result<Json<SystemStatusResponse>, (StatusCode, Json<ErrorResponse>)> {
    let status = state
        .updates
        .disable_extension(&name)
        .await
        .map_err(map_extension_err)?;
    Ok(Json(status))
}

async fn post_extension_rollback(
    State(state): State<AppState>,
    ApiPath(name): ApiPath<String>,
) -> Result<Json<SystemStatusResponse>, (StatusCode, Json<ErrorResponse>)> {
    let status = state
        .updates
        .rollback_extension(&name)
        .await
        .map_err(map_extension_err)?;
    Ok(Json(status))
}

#[derive(Debug, Default, Deserialize)]
struct RebootRequest {
    #[serde(default)]
    force: bool,
}

async fn post_system_reboot(
    State(state): State<AppState>,
    body: Bytes,
) -> Result<Json<RebootResponse>, (StatusCode, Json<ErrorResponse>)> {
    let req: RebootRequest = parse_optional_json(&body)?;
    match state.updates.reboot(req.force).await {
        Ok(resp) => Ok(Json(resp)),
        Err(RebootError::PendingConfirm) => Err(err_resp(
            StatusCode::CONFLICT,
            "cannot reboot while commit-confirm is pending; confirm or pass force=true",
        )),
        Err(RebootError::Internal(msg)) => Err(err_resp(StatusCode::INTERNAL_SERVER_ERROR, msg)),
    }
}

async fn get_plugins(
    State(state): State<AppState>,
) -> Result<Json<PluginsResponse>, (StatusCode, Json<ErrorResponse>)> {
    let plugins = state
        .updates
        .plugins()
        .await
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, format!("{e:#}")))?;
    Ok(Json(plugins))
}

async fn add_no_cache_header(req: Request, next: Next) -> Response {
    let mut resp = next.run(req).await;
    resp.headers_mut().insert(
        header::CACHE_CONTROL,
        header::HeaderValue::from_static("no-cache"),
    );
    resp
}

async fn ws_handler(ws: WebSocketUpgrade, State(state): State<AppState>) -> impl IntoResponse {
    ws.on_upgrade(move |socket| handle_ws(socket, state))
}

async fn handle_ws(mut socket: WebSocket, state: AppState) {
    let mut rx = state.commit.subscribe_events();
    loop {
        tokio::select! {
            ev = rx.recv() => {
                match ev {
                    Ok(event) => {
                        match serde_json::to_string(&event) {
                            Ok(payload) => {
                                if socket.send(Message::Text(payload.into())).await.is_err() {
                                    break;
                                }
                            }
                            Err(e) => {
                                tracing::warn!("failed serializing RouterEvent: {e}");
                            }
                        }
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(skipped)) => {
                        tracing::debug!("websocket client lagged by {skipped} events");
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                }
            }
            msg = socket.recv() => {
                match msg {
                    Some(Ok(Message::Close(_))) | None | Some(Err(_)) => break,
                    Some(Ok(Message::Ping(p))) => {
                        if socket.send(Message::Pong(p)).await.is_err() {
                            break;
                        }
                    }
                    Some(Ok(_)) => {}
                }
            }
        }
    }
}

/// Build the Axum `Router` with a default `MockUpdateBackend` for tests and standalone usage.
pub fn build_router(
    commit: Arc<CommitManager>,
    auth_token: Option<String>,
    ui_dir: Option<PathBuf>,
) -> Router {
    let updates = Arc::new(UpdateManager::new(
        Arc::new(MockUpdateBackend::new()) as Arc<dyn UpdateBackend>,
        Arc::clone(&commit),
    ));
    build_router_with_updates(commit, updates, auth_token, ui_dir)
}

/// Build the Axum `Router` with REST endpoints, WebSocket events, system/update management,
/// optional Bearer auth, and optional static UI/plugin serving.
pub fn build_router_with_updates(
    commit: Arc<CommitManager>,
    updates: Arc<UpdateManager>,
    auth_token: Option<String>,
    ui_dir: Option<PathBuf>,
) -> Router {
    let plugins_dir = updates.backend().plugins_dir().map(Path::to_path_buf);
    let state = AppState {
        commit,
        updates,
        auth_token,
    };

    let protected = Router::new()
        .route(
            "/api/v1/candidate",
            post(post_candidate).delete(delete_candidate),
        )
        .route("/api/v1/diagnostics", post(diagnostics))
        .route("/api/v1/commit", post(post_commit))
        .route("/api/v1/confirm", post(post_confirm))
        .route("/api/v1/rollback", post(post_rollback))
        .route(
            "/api/v1/system/updates/check",
            post(post_system_updates_check),
        )
        .route(
            "/api/v1/system/updates/{id}/cancel",
            post(post_cancel_update),
        )
        .route(
            "/api/v1/system/updates/apply",
            post(post_system_updates_apply),
        )
        .route(
            "/api/v1/system/extensions/{name}/enable",
            post(post_extension_enable),
        )
        .route(
            "/api/v1/system/extensions/{name}/disable",
            post(post_extension_disable),
        )
        .route(
            "/api/v1/system/extensions/{name}/rollback",
            post(post_extension_rollback),
        )
        .route("/api/v1/system/reboot", post(post_system_reboot))
        .route_layer(middleware::from_fn_with_state(state.clone(), require_auth));

    let public = Router::new()
        .route("/api/v1/health", get(get_health))
        .route("/api/v1/status", get(get_status))
        .route("/api/v1/running", get(get_running))
        .route("/api/v1/candidate", get(get_candidate))
        .route("/api/v1/diff", get(get_diff))
        .route("/api/v1/history", get(get_history))
        .route("/api/v1/telemetry", get(get_telemetry))
        .route("/api/v1/simulate/packet", post(post_simulate_packet))
        .route("/api/v1/system/status", get(get_system_status))
        .route("/api/v1/system/updates", get(get_system_updates))
        .route("/api/v1/plugins", get(get_plugins))
        .route("/api/v1/ws", get(ws_handler));

    let mut app = Router::new()
        .merge(public)
        .merge(protected)
        .with_state(state)
        .layer(CorsLayer::permissive())
        .layer(TraceLayer::new_for_http());

    if let Some(p_dir) = plugins_dir {
        if p_dir.is_dir() {
            let plugins_svc = Router::new()
                .fallback_service(ServeDir::new(&p_dir))
                .layer(middleware::from_fn(add_no_cache_header));
            app = app.nest_service("/plugins", plugins_svc);
        }
    }

    if let Some(dir) = ui_dir {
        if dir.is_dir() {
            let index = dir.join("index.html");
            let serve_dir = ServeDir::new(&dir).fallback(ServeFile::new(index));
            let ui_svc = Router::new()
                .fallback_service(serve_dir)
                .layer(middleware::from_fn(add_no_cache_header));
            app = app.fallback_service(ui_svc);
        } else {
            tracing::warn!(
                ui_dir = %dir.display(),
                "UI directory does not exist; static UI serving disabled"
            );
        }
    }

    app
}

pub async fn serve_tcp(addr: SocketAddr, router: Router) -> anyhow::Result<()> {
    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .with_context(|| format!("failed binding TCP listener on {addr}"))?;
    tracing::info!(%addr, "HTTP/WS API listening on TCP");
    axum::serve(
        listener,
        router.into_make_service_with_connect_info::<TcpConnection>(),
    )
    .await
    .context("axum TCP server exited with error")
}

pub async fn serve_unix(path: &Path, router: Router) -> anyhow::Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent).with_context(|| {
                format!("failed creating parent directory {}", parent.display())
            })?;
        }
    }
    if path.exists() {
        std::fs::remove_file(path)
            .with_context(|| format!("failed removing stale unix socket {}", path.display()))?;
    }
    let listener = tokio::net::UnixListener::bind(path)
        .with_context(|| format!("failed binding unix socket {}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
            .with_context(|| format!("failed setting 0600 permissions on {}", path.display()))?;
    }
    tracing::info!(path = %path.display(), "HTTP/WS API listening on Unix socket");
    axum::serve(listener, router)
        .await
        .context("axum Unix socket server exited with error")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        commit::tests::TestBackend,
        types::{DataplaneBackend, RouterConfig},
    };
    use axum::body::Body;
    use http::Method;
    use http_body_util::BodyExt;
    use serde_json::{json, Value};
    use tower::ServiceExt;

    fn make_commit_manager() -> (Arc<CommitManager>, Arc<TestBackend>) {
        let cfg = RouterConfig::sample();
        let backend = Arc::new(TestBackend::new());
        let mgr = Arc::new(CommitManager::new(
            cfg,
            Arc::clone(&backend) as Arc<dyn DataplaneBackend>,
        ));
        (mgr, backend)
    }

    async fn read_json(resp: axum::response::Response) -> (StatusCode, Value) {
        let status = resp.status();
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        let val = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        (status, val)
    }

    #[tokio::test]
    async fn automatic_commit_requires_fresh_tcp_and_matching_revision() {
        let (mgr, _) = make_commit_manager();
        let app = build_router(mgr.clone(), None, None);
        let mut cfg = mgr.running().await.1;
        cfg.firewall_rules[0].action = crate::types::Action::Drop;
        let connection = || {
            axum::extract::ConnectInfo(TcpConnection {
                accepted: tokio::time::Instant::now(),
                port: Some(2222),
            })
        };
        let stale = connection();
        mgr.stage_config(cfg.clone()).await.unwrap();
        let resp = app
            .clone()
            .oneshot(
                Request::post("/api/v1/commit")
                    .extension(stale.clone())
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.headers()[header::CONNECTION], "close");
        let (_, body) = read_json(resp).await;
        assert_eq!(body["policy"], "reconnect_and_verify");
        assert_eq!(body["pending_confirm"]["revision"], 2);
        let verify = |conn: axum::extract::ConnectInfo<TcpConnection>, revision| {
            app.clone().oneshot(
                Request::post("/api/v1/confirm")
                    .extension(conn)
                    .body(Body::from(
                        json!({"revision":revision,"reconnect":true}).to_string(),
                    ))
                    .unwrap(),
            )
        };
        assert_eq!(
            verify(stale, 2).await.unwrap().status(),
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            verify(connection(), 3).await.unwrap().status(),
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            verify(connection(), 2).await.unwrap().status(),
            StatusCode::OK
        );
        assert!(mgr.status().await.pending_confirm.is_none());

        cfg.firewall_rules[0].action = crate::types::Action::Accept;
        cfg.snat_rules.clear();
        mgr.stage_config(cfg).await.unwrap();
        let outcome = mgr
            .commit_with_policy(None, None, Some(2222), None)
            .await
            .unwrap();
        assert_eq!(outcome.policy, CommitPolicy::ManualConfirm);
        assert!(outcome.pending_confirm.unwrap().remaining_secs >= 119);
        assert_eq!(
            verify(connection(), 3).await.unwrap().status(),
            StatusCode::BAD_REQUEST
        );
    }

    #[tokio::test]
    async fn health_status_running_and_auth_enforcement() {
        let (mgr, _backend) = make_commit_manager();
        let app = build_router(mgr, Some("secret-token".into()), None);

        // Public health
        let resp = app
            .clone()
            .oneshot(Request::get("/api/v1/health").body(Body::empty()).unwrap())
            .await
            .unwrap();
        let (status, body) = read_json(resp).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["status"], "ok");
        assert_eq!(body["mode"], "mock");
        assert_eq!(body["auth_required"], true);

        // Unauthenticated POST /candidate -> 401
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/candidate")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(r#"{}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        let (status, body) = read_json(resp).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert_eq!(body["error"], "unauthorized");

        // Wrong Bearer token -> 401
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/commit")
                    .header(header::AUTHORIZATION, "Bearer wrong")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

        // Correct Bearer token staging without a config -> 400
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/candidate")
                    .header(header::AUTHORIZATION, "Bearer secret-token")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(r#"{}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        let (status, body) = read_json(resp).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(body["error"].as_str().is_some());
    }

    #[tokio::test]
    async fn full_stage_diff_commit_confirm_rollback_and_simulate_flow() {
        let (mgr, _backend) = make_commit_manager();
        let app = build_router(mgr, Some("tok".into()), None);

        let mut proposed = crate::types::RouterConfig::sample();
        proposed.routing.asn = 65077;
        proposed.routing.bgp_enabled = true;
        // 1. Stage candidate
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/candidate")
                    .header(header::AUTHORIZATION, "Bearer tok")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::to_vec(&json!({ "config": proposed })).unwrap(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        let (status, body) = read_json(resp).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["config"]["routing"]["asn"], 65077);
        assert_eq!(body["diff"]["has_changes"], true);

        // 2. GET /candidate & GET /diff
        let resp = app
            .clone()
            .oneshot(
                Request::get("/api/v1/candidate")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);

        let resp = app
            .clone()
            .oneshot(Request::get("/api/v1/diff").body(Body::empty()).unwrap())
            .await
            .unwrap();
        let (status, body) = read_json(resp).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["has_candidate"], true);
        assert!(body["candidate_artifacts"]["frr_conf"]
            .as_str()
            .unwrap()
            .contains("65077"));

        // 3. Commit with confirm timeout
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/commit")
                    .header(header::AUTHORIZATION, "Bearer tok")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        r#"{"confirm_timeout_secs":30,"message":"test rev 2"}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        let (status, body) = read_json(resp).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["revision"], 2);
        assert_eq!(body["pending_confirm"]["revision"], 2);

        // 4. Confirm
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/confirm")
                    .header(header::AUTHORIZATION, "Bearer tok")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let (status, body) = read_json(resp).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["confirmed"], true);
        assert_eq!(body["revision"], 2);

        // 5. History
        let resp = app
            .clone()
            .oneshot(Request::get("/api/v1/history").body(Body::empty()).unwrap())
            .await
            .unwrap();
        let (status, body) = read_json(resp).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["current_revision"], 2);
        assert_eq!(body["revisions"].as_array().unwrap().len(), 2);

        // 6. Rollback to rev 1
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/rollback")
                    .header(header::AUTHORIZATION, "Bearer tok")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(r#"{"revision":1}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        let (status, body) = read_json(resp).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["rolled_back_to"], 1);
        assert_eq!(body["running"]["routing"]["asn"], 65001);

        // 7. Telemetry + simulate packet
        let resp = app
            .clone()
            .oneshot(
                Request::get("/api/v1/telemetry")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);

        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/simulate/packet")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        r#"{"src_ip":"10.0.0.2","dst_ip":"8.8.8.8","ingress_interface":"wan0","ttl":64}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        let (status, body) = read_json(resp).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["action"], "XDP_PASS");
    }

    #[tokio::test]
    async fn static_ui_serving_and_spa_fallback() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(tmp.path().join("index.html"), "<html>gardenwall-ui</html>").unwrap();
        let (mgr, _backend) = make_commit_manager();
        let app = build_router(mgr, None, Some(tmp.path().to_path_buf()));

        let resp = app
            .oneshot(Request::get("/config-studio").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers()
                .get(header::CACHE_CONTROL)
                .and_then(|v| v.to_str().ok()),
            Some("no-cache")
        );
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(
            std::str::from_utf8(&bytes).unwrap(),
            "<html>gardenwall-ui</html>"
        );
    }

    #[tokio::test]
    async fn system_updates_plugins_auth_and_reboot_pending_confirm() {
        let (mgr, _backend) = make_commit_manager();
        let mock_updates = Arc::new(MockUpdateBackend::new());
        let updates = Arc::new(UpdateManager::new(
            Arc::clone(&mock_updates) as Arc<dyn UpdateBackend>,
            Arc::clone(&mgr),
        ));
        let app = build_router_with_updates(mgr, updates, Some("sys-tok".into()), None);

        // Public GET endpoints
        let resp = app
            .clone()
            .oneshot(
                Request::get("/api/v1/system/status")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let (status, body) = read_json(resp).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["mode"], "mock");
        assert_eq!(body["slot"]["active_slot"], "A");
        assert_eq!(body["extensions"].as_array().unwrap().len(), 3);

        let resp = app
            .clone()
            .oneshot(Request::get("/api/v1/plugins").body(Body::empty()).unwrap())
            .await
            .unwrap();
        let (status, body) = read_json(resp).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["plugins"][0]["id"], "wireguard");

        // Protected endpoints require Bearer auth
        for (method, uri, json_body) in [
            (Method::POST, "/api/v1/system/updates/check", None),
            (Method::POST, "/api/v1/system/updates/test-job/cancel", None),
            (
                Method::POST,
                "/api/v1/system/updates/apply",
                Some(r#"{"component":"gardenwall-ui"}"#),
            ),
            (
                Method::POST,
                "/api/v1/system/extensions/gardenwall-ui/disable",
                None,
            ),
            (
                Method::POST,
                "/api/v1/system/extensions/gardenwall-plugin-wireguard/rollback",
                None,
            ),
            (Method::POST, "/api/v1/system/reboot", None),
        ] {
            let mut req = Request::builder().method(method).uri(uri);
            let body = match json_body {
                Some(b) => {
                    req = req.header(header::CONTENT_TYPE, "application/json");
                    Body::from(b)
                }
                None => Body::empty(),
            };
            let resp = app.clone().oneshot(req.body(body).unwrap()).await.unwrap();
            assert_eq!(resp.status(), StatusCode::UNAUTHORIZED, "uri={uri}");
        }

        // Check updates with auth
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/system/updates/check")
                    .header(header::AUTHORIZATION, "Bearer sys-tok")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let (status, body) = read_json(resp).await;
        assert_eq!(status, StatusCode::OK);
        assert!(body["checked_at_unix_ms"].is_u64());
        assert_eq!(body["components"][0]["component"], "host");

        // GET /system/updates reflects cached check
        let resp = app
            .clone()
            .oneshot(
                Request::get("/api/v1/system/updates")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let (status, body) = read_json(resp).await;
        assert_eq!(status, StatusCode::OK);
        assert!(body["checked_at_unix_ms"].is_u64());

        // Invalid component -> 404
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/system/updates/apply")
                    .header(header::AUTHORIZATION, "Bearer sys-tok")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(r#"{"component":"nonexistent"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);

        // Valid apply -> 202 and single-flight 409 on concurrent apply
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/system/updates/apply")
                    .header(header::AUTHORIZATION, "Bearer sys-tok")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(r#"{"component":"gardenwall-ui"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        let (status, body) = read_json(resp).await;
        assert_eq!(status, StatusCode::ACCEPTED);
        assert_eq!(body["job"]["component"], "gardenwall-ui");

        let resp2 = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/system/updates/apply")
                    .header(header::AUTHORIZATION, "Bearer sys-tok")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(r#"{"component":"host"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp2.status(), StatusCode::CONFLICT);

        // Wait for job completion
        for _ in 0..50 {
            let r = app
                .clone()
                .oneshot(
                    Request::get("/api/v1/system/updates")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            let (_, b) = read_json(r).await;
            if b["active_job"]["state"] == "completed" {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }

        // Extension enable/disable/rollback
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/system/extensions/confext-sysctl/enable")
                    .header(header::AUTHORIZATION, "Bearer sys-tok")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let (status, body) = read_json(resp).await;
        assert_eq!(status, StatusCode::OK);
        let sysctl = body["extensions"]
            .as_array()
            .unwrap()
            .iter()
            .find(|e| e["name"] == "confext-sysctl")
            .unwrap();
        assert_eq!(sysctl["enabled"], true);

        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/system/extensions/gardenwall-plugin-wireguard/rollback")
                    .header(header::AUTHORIZATION, "Bearer sys-tok")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let (status, body) = read_json(resp).await;
        assert_eq!(status, StatusCode::OK);
        let wg = body["extensions"]
            .as_array()
            .unwrap()
            .iter()
            .find(|e| e["name"] == "gardenwall-plugin-wireguard")
            .unwrap();
        assert_eq!(wg["version"], "0.1.0");

        // Stage and commit with confirm_timeout to create pending_confirm
        let mut proposed = crate::types::RouterConfig::sample();
        proposed.routing.asn = 65088;
        proposed.routing.bgp_enabled = true;
        let _ = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/candidate")
                    .header(header::AUTHORIZATION, "Bearer sys-tok")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::to_vec(&json!({ "config": proposed })).unwrap(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        let _ = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/commit")
                    .header(header::AUTHORIZATION, "Bearer sys-tok")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(r#"{"confirm_timeout_secs":30}"#))
                    .unwrap(),
            )
            .await
            .unwrap();

        // Reboot without force during pending_confirm -> 409 Conflict
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/system/reboot")
                    .header(header::AUTHORIZATION, "Bearer sys-tok")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::CONFLICT);
        assert!(!mock_updates.is_reboot_scheduled().await);

        // Reboot with force=true -> 200 OK
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/system/reboot")
                    .header(header::AUTHORIZATION, "Bearer sys-tok")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(r#"{"force":true}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        let (status, body) = read_json(resp).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["scheduled"], true);
        assert!(mock_updates.is_reboot_scheduled().await);
    }

    #[tokio::test]
    async fn stage_structured_config_exposes_diff() {
        let (mgr, _backend) = make_commit_manager();
        let (_, mut cfg) = mgr.running().await;
        cfg.xdp_blocklist.push("198.18.0.0/15".to_string());

        let app = build_router(mgr, None, None);
        let payload = serde_json::json!({ "config": cfg }).to_string();

        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/candidate")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(payload))
                    .unwrap(),
            )
            .await
            .unwrap();
        let (status, body) = read_json(resp).await;
        assert_eq!(status, StatusCode::OK, "body={body}");
        assert_eq!(body["diff"]["xdp_blocklist"]["added"][0], "198.18.0.0/15");

        let diff_resp = app
            .oneshot(Request::get("/api/v1/diff").body(Body::empty()).unwrap())
            .await
            .unwrap();
        let (d_status, d_body) = read_json(diff_resp).await;
        assert_eq!(d_status, StatusCode::OK);
        assert_eq!(d_body["has_candidate"], true);
    }
}
