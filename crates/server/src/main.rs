use anyhow::Context;
use axum::{
    Json, Router,
    body::{Body, Bytes},
    extract::{
        ConnectInfo, Path, Query, State, WebSocketUpgrade,
        ws::{Message, WebSocket},
    },
    http::{HeaderMap, HeaderValue, Request, StatusCode, header},
    middleware::{self, Next},
    response::{Html, IntoResponse, Response},
    routing::{delete, get, patch, post, put},
};
use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use chacha20poly1305::{
    XChaCha20Poly1305, XNonce,
    aead::{Aead, KeyInit},
};
use clap::Parser;
use dodomls_domain::*;
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use futures_util::StreamExt;
use hmac::{Hmac, Mac};
use openmls::prelude::*;
use openmls_rust_crypto::OpenMlsRustCrypto;
use qrcode::{QrCode, render::svg};
use rand::{RngCore, rngs::OsRng};
use serde::Serialize;
use sha1::Sha1;
use sha2::{Digest, Sha256};
use sqlx::{Row, SqlitePool};
use std::{
    collections::{HashMap, HashSet},
    net::{IpAddr, SocketAddr},
    path::{Path as FilePath, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicI64, AtomicU64, Ordering},
    },
};
use tls_codec::{Deserialize as _, TlsDeserialize, TlsSize, VLBytes};
use tokio::sync::broadcast;
use tower_http::{
    limit::RequestBodyLimitLayer,
    request_id::{MakeRequestUuid, PropagateRequestIdLayer, SetRequestIdLayer},
    trace::TraceLayer,
};
use tracing_subscriber::EnvFilter;
use uuid::Uuid;
use zeroize::{Zeroize, Zeroizing};

type HmacSha256 = Hmac<Sha256>;
type HmacSha1 = Hmac<Sha1>;

#[derive(Parser, Debug)]
struct Config {
    #[arg(long, env = "BIND_ADDR", default_value = "127.0.0.1:8080")]
    bind: SocketAddr,
    #[arg(long, env = "DATABASE_URL", default_value = "sqlite://dodomls.db")]
    database_url: String,
    #[arg(long, env = "ACCOUNT_PEPPER")]
    account_pepper: String,
    #[arg(long, env = "TOTP_ENCRYPTION_KEY")]
    totp_encryption_key: String,
    #[arg(long, env = "MAINTENANCE_INTERVAL_SECONDS", default_value_t = 300)]
    maintenance_interval_seconds: u64,
    #[arg(long, env = "MESSAGE_RETENTION_DAYS", default_value_t = 30)]
    message_retention_days: i64,
    #[arg(long, env = "WELCOME_RETENTION_DAYS", default_value_t = 1)]
    welcome_retention_days: i64,
    #[arg(long, env = "IP_RATE_LIMIT_PER_MINUTE", default_value_t = 300)]
    ip_rate_limit_per_minute: u64,
    #[arg(long, env = "ACCOUNT_RATE_LIMIT_PER_MINUTE", default_value_t = 600)]
    account_rate_limit_per_minute: u64,
    #[arg(long, env = "TRUSTED_PROXY_IPS", value_delimiter = ',')]
    trusted_proxy_ips: Vec<IpAddr>,
    #[arg(long, env = "ATTACHMENT_DIR", default_value = "dodomls-media")]
    attachment_dir: PathBuf,
    #[arg(long, env = "LIVEKIT_URL")]
    livekit_url: Option<String>,
    #[arg(long, env = "LIVEKIT_API_KEY")]
    livekit_api_key: Option<String>,
    #[arg(long, env = "LIVEKIT_API_SECRET")]
    livekit_api_secret: Option<String>,
}

#[derive(Clone)]
struct AppState {
    pool: SqlitePool,
    account_pepper: Arc<[u8]>,
    notifications: broadcast::Sender<ServerNotification>,
    mls_provider: Arc<OpenMlsRustCrypto>,
    rate_limiter: Arc<RateLimiter>,
    metrics: Arc<Metrics>,
    account_rate_limit_per_minute: u64,
    trusted_proxy_ips: Arc<HashSet<IpAddr>>,
    totp_encryption_key: Arc<[u8; 32]>,
    attachment_dir: Arc<PathBuf>,
    sfu: Option<Arc<SfuConfig>>,
    fault_injection: Option<FaultInjection>,
}

#[derive(Clone, Copy)]
enum ServerNotification {
    Events(i64),
    CallsChanged,
}

struct SfuConfig {
    url: String,
    api_key: String,
    api_secret: Zeroizing<String>,
}

const SFRAME_EXPORTER_LABEL: &str = "SFrame 1.0 Base Key";
const SFRAME_EXPORTER_LENGTH: usize = 16;
const SFRAME_EPOCH_BITS: u8 = 16;
const SFRAME_SENDER_BITS: u8 = 12;
const SFU_TOKEN_SECONDS: i64 = 300;

#[derive(Serialize)]
struct LiveKitClaims<'a> {
    iss: &'a str,
    sub: &'a str,
    name: &'a str,
    metadata: String,
    nbf: i64,
    exp: i64,
    video: LiveKitVideoGrant<'a>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct LiveKitVideoGrant<'a> {
    room_join: bool,
    room: &'a str,
    can_publish: bool,
    can_subscribe: bool,
    can_publish_data: bool,
}

#[derive(Clone)]
struct FaultInjection {
    point: Arc<str>,
}

#[cfg(feature = "fault-injection")]
const FAULT_POINTS: &[&str] = &[
    "commit.after_event",
    "commit.after_acl",
    "commit.after_welcomes",
    "commit.after_commit",
    "attachment.complete.after_update",
    "attachment.complete.after_commit",
];

impl FaultInjection {
    #[cfg(feature = "fault-injection")]
    fn from_environment() -> anyhow::Result<Option<Self>> {
        let Some(point) = std::env::var_os("DODOMLS_FAULT_CRASH_AT") else {
            return Ok(None);
        };
        let point = point
            .into_string()
            .map_err(|_| anyhow::anyhow!("DODOMLS_FAULT_CRASH_AT must be UTF-8"))?;
        if point.is_empty() {
            return Ok(None);
        }
        anyhow::ensure!(
            FAULT_POINTS.contains(&point.as_str()),
            "unknown DODOMLS_FAULT_CRASH_AT value"
        );
        Ok(Some(Self {
            point: point.into(),
        }))
    }
}

fn inject_fault(state: &AppState, point: &'static str) -> AppResult<()> {
    let Some(_injection) = state
        .fault_injection
        .as_ref()
        .filter(|injection| injection.point.as_ref() == point)
    else {
        return Ok(());
    };
    #[cfg(all(test, not(feature = "fault-injection")))]
    {
        Err(AppError::Internal(anyhow::anyhow!(
            "injected crash at {point}"
        )))
    }
    #[cfg(feature = "fault-injection")]
    {
        tracing::error!(fault_point = point, "terminating at injected crash point");
        std::process::abort();
    }
    #[cfg(not(any(test, feature = "fault-injection")))]
    {
        let _ = _injection;
        Ok(())
    }
}

#[derive(Default)]
struct RateLimiter {
    entries: Mutex<HashMap<String, RateWindow>>,
}

#[derive(Clone, Copy)]
struct RateWindow {
    started_at: i64,
    count: u64,
    window_seconds: i64,
}

impl RateLimiter {
    fn check(&self, key: String, limit: u64, window_seconds: i64) -> bool {
        if limit == 0 {
            return true;
        }
        let timestamp = now();
        let mut entries = self.entries.lock().expect("rate limiter lock poisoned");
        if entries.len() > 10_000 {
            entries.retain(|_, value| {
                timestamp - value.started_at < value.window_seconds.saturating_mul(2)
            });
        }
        let entry = entries.entry(key).or_insert(RateWindow {
            started_at: timestamp,
            count: 0,
            window_seconds,
        });
        if timestamp - entry.started_at >= window_seconds {
            *entry = RateWindow {
                started_at: timestamp,
                count: 0,
                window_seconds,
            };
        }
        if entry.count >= limit {
            return false;
        }
        entry.count += 1;
        true
    }
}

#[derive(Default)]
struct Metrics {
    requests_total: AtomicU64,
    responses_2xx: AtomicU64,
    responses_4xx: AtomicU64,
    responses_5xx: AtomicU64,
    requests_in_flight: AtomicI64,
    rate_limited_total: AtomicU64,
    maintenance_runs_total: AtomicU64,
    maintenance_failures_total: AtomicU64,
    maintenance_rows_total: AtomicU64,
    last_maintenance_timestamp: AtomicI64,
    wal_busy: AtomicI64,
    wal_log_pages: AtomicI64,
    wal_checkpointed_pages: AtomicI64,
}

#[derive(Default, Debug)]
struct CleanupReport {
    expired_key_packages: u64,
    expired_challenges: u64,
    expired_sessions: u64,
    consumed_welcomes: u64,
    application_events: u64,
    acknowledged_commits: u64,
    stale_intents: u64,
    expired_username_reservations: u64,
    stale_devices: u64,
    failed_lifecycle_jobs: u64,
    wal_busy: i64,
    wal_log_pages: i64,
    wal_checkpointed_pages: i64,
}

impl CleanupReport {
    fn total(&self) -> u64 {
        self.expired_key_packages
            + self.expired_challenges
            + self.expired_sessions
            + self.consumed_welcomes
            + self.application_events
            + self.acknowledged_commits
            + self.stale_intents
            + self.expired_username_reservations
            + self.stale_devices
            + self.failed_lifecycle_jobs
    }
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "dodomls_server=info,tower_http=info".into()),
        )
        .init();
    let config = Config::parse();
    if config.account_pepper.len() < 32 {
        anyhow::bail!("ACCOUNT_PEPPER must contain at least 32 bytes");
    }
    let totp_encryption_key: [u8; 32] = STANDARD
        .decode(&config.totp_encryption_key)
        .context("TOTP_ENCRYPTION_KEY must be base64")?
        .try_into()
        .map_err(|_| anyhow::anyhow!("TOTP_ENCRYPTION_KEY must decode to exactly 32 bytes"))?;
    let sfu = match (
        config.livekit_url,
        config.livekit_api_key,
        config.livekit_api_secret,
    ) {
        (None, None, None) => None,
        (Some(url), Some(api_key), Some(api_secret)) => {
            anyhow::ensure!(
                url.starts_with("wss://") || url.starts_with("ws://"),
                "LIVEKIT_URL must use wss:// or ws://"
            );
            anyhow::ensure!(!api_key.is_empty(), "LIVEKIT_API_KEY must not be empty");
            anyhow::ensure!(
                api_secret.len() >= 32,
                "LIVEKIT_API_SECRET must contain at least 32 bytes"
            );
            Some(Arc::new(SfuConfig {
                url,
                api_key,
                api_secret: Zeroizing::new(api_secret),
            }))
        }
        _ => anyhow::bail!(
            "LIVEKIT_URL, LIVEKIT_API_KEY and LIVEKIT_API_SECRET must be configured together"
        ),
    };
    let pool = dodomls_storage::connect(&config.database_url).await?;
    let (notifications, _) = broadcast::channel(1024);
    let state = AppState {
        pool,
        account_pepper: config.account_pepper.into_bytes().into(),
        notifications,
        mls_provider: Arc::new(OpenMlsRustCrypto::default()),
        rate_limiter: Arc::default(),
        metrics: Arc::default(),
        account_rate_limit_per_minute: config.account_rate_limit_per_minute,
        trusted_proxy_ips: Arc::new(config.trusted_proxy_ips.into_iter().collect()),
        totp_encryption_key: Arc::new(totp_encryption_key),
        attachment_dir: Arc::new(config.attachment_dir),
        sfu,
        #[cfg(feature = "fault-injection")]
        fault_injection: FaultInjection::from_environment()?,
        #[cfg(not(feature = "fault-injection"))]
        fault_injection: None,
    };
    let cleanup_pool = state.pool.clone();
    let cleanup_metrics = state.metrics.clone();
    let cleanup_attachment_dir = state.attachment_dir.clone();
    let cleanup_interval =
        std::time::Duration::from_secs(config.maintenance_interval_seconds.max(1));
    let retention = RetentionPolicy {
        message_seconds: config.message_retention_days.max(1) * 86_400,
        welcome_seconds: config.welcome_retention_days.max(0) * 86_400,
    };
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(cleanup_interval);
        loop {
            interval.tick().await;
            cleanup_metrics
                .maintenance_runs_total
                .fetch_add(1, Ordering::Relaxed);
            match run_maintenance(&cleanup_pool, retention).await {
                Ok(report) => {
                    if let Err(error) =
                        cleanup_expired_attachments(&cleanup_pool, cleanup_attachment_dir.as_ref())
                            .await
                    {
                        tracing::error!(%error, "attachment maintenance failed");
                    }
                    cleanup_metrics
                        .maintenance_rows_total
                        .fetch_add(report.total(), Ordering::Relaxed);
                    cleanup_metrics
                        .last_maintenance_timestamp
                        .store(now(), Ordering::Relaxed);
                    cleanup_metrics
                        .wal_busy
                        .store(report.wal_busy, Ordering::Relaxed);
                    cleanup_metrics
                        .wal_log_pages
                        .store(report.wal_log_pages, Ordering::Relaxed);
                    cleanup_metrics
                        .wal_checkpointed_pages
                        .store(report.wal_checkpointed_pages, Ordering::Relaxed);
                    tracing::info!(?report, "database maintenance completed");
                }
                Err(error) => {
                    cleanup_metrics
                        .maintenance_failures_total
                        .fetch_add(1, Ordering::Relaxed);
                    tracing::error!(%error, "database maintenance failed");
                }
            }
        }
    });
    let listener = tokio::net::TcpListener::bind(config.bind).await?;
    tracing::info!(address = %config.bind, "server listening");
    axum::serve(
        listener,
        router(state, config.ip_rate_limit_per_minute)
            .into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown_signal())
    .await
    .context("serve")
}

fn router(state: AppState, ip_rate_limit_per_minute: u64) -> Router {
    let normal_routes = Router::new()
        .route("/", get(|| async { Html(include_str!("account.html")) }))
        .route("/healthz", get(|| async { StatusCode::NO_CONTENT }))
        .route("/metrics", get(metrics))
        .route("/v1/accounts", post(create_account))
        .route("/v1/auth/uuid/challenge", post(create_challenge))
        .route("/v1/auth/uuid/complete", post(complete_login))
        .route("/v1/session/refresh", post(refresh_session))
        .route(
            "/v1/account/profile",
            get(account_profile).patch(set_username),
        )
        .route("/v1/account/totp/setup", post(setup_totp))
        .route("/v1/account/totp/confirm", post(confirm_totp))
        .route("/v1/account/totp/disable", post(disable_totp))
        .route("/v1/account/uuid/rotate", post(rotate_account_uuid))
        .route("/v1/account/security-events", get(list_security_events))
        .route("/v1/contacts", get(list_contacts).post(add_contact))
        .route(
            "/v1/contacts/{username}",
            patch(update_contact).delete(delete_contact),
        )
        .route("/v1/contacts/{username}/block", post(block_contact))
        .route("/v1/devices", get(list_devices))
        .route("/v1/devices/{device_id}", delete(revoke_device))
        .route("/v1/device-lifecycle/jobs", get(list_own_lifecycle_jobs))
        .route(
            "/v1/device-lifecycle/requests",
            get(list_actionable_lifecycle_jobs),
        )
        .route(
            "/v1/device-lifecycle/jobs/{id}",
            patch(update_lifecycle_job),
        )
        .route("/v1/key-packages/batch", post(upload_key_packages))
        .route("/v1/key-packages/inventory", get(key_package_inventory))
        .route("/v1/key-packages/claim", post(claim_key_packages))
        .route(
            "/v1/conversations",
            get(list_conversations).post(create_conversation),
        )
        .route(
            "/v1/conversations/{id}/state",
            get(conversation_state).patch(update_conversation),
        )
        .route("/v1/conversations/{id}/members", get(list_members))
        .route(
            "/v1/conversations/{id}/membership-intents",
            post(create_intent),
        )
        .route("/v1/conversations/{id}/commits", post(submit_commit))
        .route("/v1/conversations/{id}/messages", post(submit_message))
        .route(
            "/v1/conversations/{id}/calls",
            get(active_group_call).post(start_group_call),
        )
        .route("/v1/calls/{id}/join", post(join_group_call))
        .route("/v1/calls/{id}/leave", post(leave_group_call))
        .route("/v1/calls/{id}/end", post(end_group_call))
        .route("/v1/welcomes", get(list_welcomes))
        .route("/v1/welcomes/{id}/ack", post(ack_welcome))
        .route("/v1/events", get(list_events))
        .route("/v1/events/ack", post(ack_events))
        .route("/v1/conversations/{id}/ack", post(ack_conversation))
        .route(
            "/v1/membership-removal-requests",
            get(list_membership_removal_requests),
        )
        .route("/v1/realtime", get(realtime))
        .layer(RequestBodyLimitLayer::new(384 * 1024));
    let attachment_metadata_routes = Router::new()
        .route(
            "/v1/conversations/{id}/attachments",
            post(create_attachment),
        )
        .route("/v1/attachments/{id}", get(get_attachment_manifest))
        .route("/v1/attachments/{id}/complete", post(complete_attachment))
        .route("/v1/attachments/{id}/reference", post(reference_attachment))
        .layer(RequestBodyLimitLayer::new(64 * 1024));
    let attachment_chunk_routes = Router::new()
        .route(
            "/v1/attachments/{id}/chunks/{index}",
            put(upload_attachment_chunk).get(download_attachment_chunk),
        )
        .layer(RequestBodyLimitLayer::new(MAX_ATTACHMENT_CHUNK_BYTES));
    Router::new()
        .merge(normal_routes)
        .merge(attachment_metadata_routes)
        .merge(attachment_chunk_routes)
        .layer(PropagateRequestIdLayer::x_request_id())
        .layer(TraceLayer::new_for_http())
        .layer(SetRequestIdLayer::new(
            header::HeaderName::from_static("x-request-id"),
            MakeRequestUuid,
        ))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            move |state, request, next| {
                request_middleware(state, request, next, ip_rate_limit_per_minute)
            },
        ))
        .with_state(state)
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        let mut terminate =
            match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
                Ok(signal) => signal,
                Err(error) => {
                    tracing::error!(%error, "failed to install SIGTERM handler");
                    return;
                }
            };
        tokio::select! {
            result = tokio::signal::ctrl_c() => {
                if let Err(error) = result {
                    tracing::error!(%error, "failed to install Ctrl-C handler");
                }
            }
            _ = terminate.recv() => {}
        }
    }
    #[cfg(not(unix))]
    if let Err(error) = tokio::signal::ctrl_c().await {
        tracing::error!(%error, "failed to install Ctrl-C handler");
    }
}

async fn request_middleware(
    State(state): State<AppState>,
    request: Request<Body>,
    next: Next,
    ip_limit: u64,
) -> Response {
    state.metrics.requests_total.fetch_add(1, Ordering::Relaxed);
    state
        .metrics
        .requests_in_flight
        .fetch_add(1, Ordering::Relaxed);
    let peer_ip = request
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|value| value.0.ip())
        .unwrap_or(IpAddr::from([0, 0, 0, 0]));
    let ip = if state.trusted_proxy_ips.contains(&peer_ip) {
        request
            .headers()
            .get("x-forwarded-for")
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.split(',').next())
            .and_then(|value| value.trim().parse().ok())
            .unwrap_or(peer_ip)
    } else {
        peer_ip
    };
    let path = request.uri().path();
    let (bucket, limit, seconds) = if matches!(path, "/healthz" | "/metrics") {
        ("operations", 0, 60)
    } else if path == "/v1/accounts" {
        ("account-create", 5_u64.min(ip_limit), 3600)
    } else if path.starts_with("/v1/auth/") || path == "/v1/session/refresh" {
        ("auth", 30_u64.min(ip_limit), 60)
    } else {
        ("api", ip_limit, 60)
    };
    if !state
        .rate_limiter
        .check(format!("ip:{ip}:{bucket}"), limit, seconds)
    {
        state
            .metrics
            .rate_limited_total
            .fetch_add(1, Ordering::Relaxed);
        state.metrics.responses_4xx.fetch_add(1, Ordering::Relaxed);
        state
            .metrics
            .requests_in_flight
            .fetch_sub(1, Ordering::Relaxed);
        let mut response = (
            StatusCode::TOO_MANY_REQUESTS,
            [(header::RETRY_AFTER, seconds.to_string())],
            Json(serde_json::json!({"code":"RATE_LIMITED","message":"rate limited"})),
        )
            .into_response();
        set_security_headers(&mut response);
        return response;
    }
    let mut response = next.run(request).await;
    set_security_headers(&mut response);
    let status = response.status();
    if status.is_success() {
        state.metrics.responses_2xx.fetch_add(1, Ordering::Relaxed);
    } else if status.is_client_error() {
        state.metrics.responses_4xx.fetch_add(1, Ordering::Relaxed);
    } else if status.is_server_error() {
        state.metrics.responses_5xx.fetch_add(1, Ordering::Relaxed);
    }
    state
        .metrics
        .requests_in_flight
        .fetch_sub(1, Ordering::Relaxed);
    response
}

fn set_security_headers(response: &mut Response) {
    let headers = response.headers_mut();
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert("x-frame-options", HeaderValue::from_static("DENY"));
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
}

fn now() -> i64 {
    chrono::Utc::now().timestamp()
}
fn random_token() -> String {
    let mut bytes = [0u8; 32];
    OsRng.fill_bytes(&mut bytes);
    URL_SAFE_NO_PAD.encode(bytes)
}
fn sha256(value: &[u8]) -> [u8; 32] {
    Sha256::digest(value).into()
}
fn hex_digest(value: &[u8]) -> String {
    Sha256::digest(value)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn attachment_manifest_hash(chunk_hashes: &[String]) -> AppResult<String> {
    let mut manifest = Sha256::new();
    for value in chunk_hashes {
        if value.len() != 64 || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err(AppError::Invalid(
                "chunk hash must be lowercase SHA-256 hex".into(),
            ));
        }
        let normalized = value.to_ascii_lowercase();
        if &normalized != value {
            return Err(AppError::Invalid(
                "chunk hash must be lowercase SHA-256 hex".into(),
            ));
        }
        for pair in normalized.as_bytes().chunks_exact(2) {
            let text = std::str::from_utf8(pair)
                .map_err(|_| AppError::Invalid("invalid chunk hash".into()))?;
            let byte = u8::from_str_radix(text, 16)
                .map_err(|_| AppError::Invalid("invalid chunk hash".into()))?;
            manifest.update([byte]);
        }
    }
    Ok(manifest
        .finalize()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect())
}

fn attachment_directory(root: &FilePath, attachment_id: &str) -> PathBuf {
    root.join(&attachment_id[..2])
        .join(&attachment_id[2..4])
        .join(attachment_id)
}

fn attachment_chunk_path(root: &FilePath, attachment_id: &str, index: u32) -> PathBuf {
    attachment_directory(root, attachment_id).join(format!("chunk-{index:06}"))
}

fn audit_subject(value: &str) -> String {
    hex_digest(value.as_bytes())[..16].to_owned()
}

fn audit(action: &'static str, actor: Option<&str>, resource: Option<&str>, outcome: &'static str) {
    tracing::info!(
        target: "dodomls_audit",
        action,
        actor = actor.map(audit_subject),
        resource = resource.map(audit_subject),
        outcome,
        "security audit event"
    );
}

fn normalize_username(value: &str) -> AppResult<String> {
    let normalized = value.to_ascii_lowercase();
    if value != normalized
        || !(3..=32).contains(&normalized.len())
        || !normalized
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_')
    {
        return Err(AppError::Invalid(
            "username must match [a-z0-9_]{3,32}".into(),
        ));
    }
    Ok(normalized)
}

fn validate_remark(value: &str) -> AppResult<()> {
    if value.len() > 128 {
        return Err(AppError::Invalid("contact remark is too long".into()));
    }
    Ok(())
}

fn validate_conversation_name(value: &str) -> AppResult<()> {
    if value.trim().is_empty() || value.len() > 128 {
        return Err(AppError::Invalid(
            "conversation name length is invalid".into(),
        ));
    }
    Ok(())
}

fn base32_encode(input: &[u8]) -> String {
    const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let mut output = String::with_capacity(input.len().div_ceil(5) * 8);
    let mut buffer = 0_u32;
    let mut bits = 0_u8;
    for byte in input {
        buffer = (buffer << 8) | u32::from(*byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            output.push(ALPHABET[((buffer >> bits) & 31) as usize] as char);
        }
    }
    if bits > 0 {
        output.push(ALPHABET[((buffer << (5 - bits)) & 31) as usize] as char);
    }
    output
}

fn encrypt_totp_secret(state: &AppState, secret: &[u8]) -> AppResult<Vec<u8>> {
    let mut nonce = [0_u8; 24];
    OsRng.fill_bytes(&mut nonce);
    let ciphertext = XChaCha20Poly1305::new(state.totp_encryption_key.as_ref().into())
        .encrypt(XNonce::from_slice(&nonce), secret)
        .map_err(|_| AppError::Internal(anyhow::anyhow!("encrypt TOTP secret")))?;
    let mut encrypted = Vec::with_capacity(nonce.len() + ciphertext.len());
    encrypted.extend_from_slice(&nonce);
    encrypted.extend_from_slice(&ciphertext);
    Ok(encrypted)
}

fn decrypt_totp_secret(state: &AppState, encrypted: &[u8]) -> AppResult<Vec<u8>> {
    if encrypted.len() < 40 {
        return Err(AppError::Internal(anyhow::anyhow!(
            "invalid encrypted TOTP secret"
        )));
    }
    XChaCha20Poly1305::new(state.totp_encryption_key.as_ref().into())
        .decrypt(XNonce::from_slice(&encrypted[..24]), &encrypted[24..])
        .map_err(|_| AppError::Internal(anyhow::anyhow!("decrypt TOTP secret")))
}

fn totp_code(secret: &[u8], step: i64) -> String {
    let mut mac = <HmacSha1 as Mac>::new_from_slice(secret).expect("HMAC accepts TOTP secret");
    mac.update(&(step as u64).to_be_bytes());
    let digest = mac.finalize().into_bytes();
    let offset = usize::from(digest[19] & 0x0f);
    let binary = (u32::from(digest[offset] & 0x7f) << 24)
        | (u32::from(digest[offset + 1]) << 16)
        | (u32::from(digest[offset + 2]) << 8)
        | u32::from(digest[offset + 3]);
    format!("{:06}", binary % 1_000_000)
}

fn matching_totp_step(secret: &[u8], code: &str, timestamp: i64) -> Option<i64> {
    if code.len() != 6 || !code.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    let current = timestamp / 30;
    (-1..=1)
        .map(|offset| current + offset)
        .find(|step| totp_code(secret, *step) == code)
}
fn internal(error: impl Into<anyhow::Error>) -> AppError {
    AppError::Internal(error.into())
}

#[derive(TlsDeserialize, TlsSize)]
struct PublicCommitPrefix {
    _group_id: GroupId,
    _epoch: GroupEpoch,
    _sender: Sender,
    _authenticated_data: VLBytes,
    _content_type: ContentType,
    proposals: Vec<ProposalOrRefIn>,
}

struct ValidatedCommit {
    add_refs: Vec<String>,
    remove_leaf_indices: Vec<i64>,
}

fn validate_public_commit(
    provider: &OpenMlsRustCrypto,
    blob: &[u8],
    conversation_id: &str,
    expected_epoch: i64,
) -> AppResult<ValidatedCommit> {
    let message = MlsMessageIn::tls_deserialize_exact(blob).map_err(|_| {
        AppError::Invalid("mls_public_message is not valid MLS TLS encoding".into())
    })?;
    let public = match message.extract() {
        MlsMessageBodyIn::PublicMessage(public) => public,
        _ => {
            return Err(AppError::Invalid(
                "commit must use MLS PublicMessage".into(),
            ));
        }
    };
    if public.content_type() != ContentType::Commit {
        return Err(AppError::Invalid(
            "MLS PublicMessage does not contain a Commit".into(),
        ));
    }
    if public.group_id().as_slice() != conversation_id.as_bytes() {
        return Err(AppError::Invalid(
            "MLS group_id does not match conversation_id".into(),
        ));
    }
    if expected_epoch < 0 || public.epoch().as_u64() != expected_epoch as u64 {
        return Err(AppError::Invalid(
            "MLS Commit epoch does not match expected_epoch".into(),
        ));
    }
    let mut payload = blob
        .get(4..)
        .ok_or_else(|| AppError::Invalid("truncated MLS Commit".into()))?;
    let view = PublicCommitPrefix::tls_deserialize(&mut payload)
        .map_err(|_| AppError::Invalid("cannot parse MLS Commit proposals".into()))?;
    let mut add_refs = Vec::new();
    let mut remove_leaf_indices = Vec::new();
    for proposal in view.proposals {
        let proposal = proposal
            .validate(
                provider.crypto(),
                Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519,
                ProtocolVersion::Mls10,
            )
            .map_err(|_| AppError::Invalid("Commit contains an invalid proposal".into()))?;
        match proposal {
            ProposalOrRef::Proposal(proposal) => match *proposal {
                Proposal::Add(add) => {
                    let reference = add
                        .key_package()
                        .hash_ref(provider.crypto())
                        .map_err(internal)?;
                    add_refs.push(STANDARD.encode(reference.as_slice()));
                }
                Proposal::Remove(remove) => {
                    remove_leaf_indices.push(i64::from(remove.removed().u32()));
                }
                _ => {
                    return Err(AppError::Invalid(
                        "only by-value Add and Remove proposals are allowed".into(),
                    ));
                }
            },
            ProposalOrRef::Reference(_) => {
                return Err(AppError::Invalid(
                    "by-reference proposals are not allowed".into(),
                ));
            }
        }
    }
    Ok(ValidatedCommit {
        add_refs,
        remove_leaf_indices,
    })
}

fn validate_private_application(blob: &[u8], conversation_id: &str, epoch: i64) -> AppResult<()> {
    let message = MlsMessageIn::tls_deserialize_exact(blob).map_err(|_| {
        AppError::Invalid("mls_private_message is not valid MLS TLS encoding".into())
    })?;
    let message = message
        .try_into_protocol_message()
        .map_err(|_| AppError::Invalid("message is not an MLS protocol message".into()))?;
    if message.wire_format() != WireFormat::PrivateMessage
        || message.content_type() != ContentType::Application
    {
        return Err(AppError::Invalid(
            "application messages must use MLS PrivateMessage".into(),
        ));
    }
    if message.group_id().as_slice() != conversation_id.as_bytes() {
        return Err(AppError::Invalid(
            "MLS group_id does not match conversation_id".into(),
        ));
    }
    if epoch < 0 || message.epoch().as_u64() != epoch as u64 {
        return Err(AppError::Invalid(
            "MLS message epoch does not match envelope epoch".into(),
        ));
    }
    Ok(())
}

fn secret_hash(state: &AppState, secret: &str) -> [u8; 32] {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(&state.account_pepper).expect("HMAC key");
    mac.update(secret.as_bytes());
    mac.finalize().into_bytes().into()
}

async fn account_from_uuid(state: &AppState, value: &str) -> AppResult<String> {
    let parsed = Uuid::parse_str(value).map_err(|_| AppError::Unauthorized)?;
    let hash = secret_hash(state, &parsed.to_string());
    sqlx::query_scalar("SELECT id FROM accounts WHERE secret_hash=? AND status='active'")
        .bind(hash.as_slice())
        .fetch_optional(&state.pool)
        .await
        .map_err(internal)?
        .ok_or(AppError::Unauthorized)
}

async fn authenticate(state: &AppState, headers: &HeaderMap) -> AppResult<AuthenticatedDevice> {
    let value = headers
        .get(http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .ok_or(AppError::Unauthorized)?;
    let token = value
        .strip_prefix("Bearer ")
        .ok_or(AppError::Unauthorized)?;
    let hash = sha256(token.as_bytes());
    let row = sqlx::query("SELECT d.account_id, d.id AS device_id FROM sessions s JOIN devices d ON d.id=s.device_id WHERE s.access_token_hash=? AND s.revoked_at IS NULL AND s.access_expires_at>=? AND d.status='active'")
        .bind(hash.as_slice()).bind(now()).fetch_optional(&state.pool).await.map_err(internal)?.ok_or(AppError::Unauthorized)?;
    let auth = AuthenticatedDevice {
        account_id: row.get("account_id"),
        device_id: row.get("device_id"),
    };
    if !state.rate_limiter.check(
        format!("account:{}", auth.account_id),
        state.account_rate_limit_per_minute,
        60,
    ) {
        state
            .metrics
            .rate_limited_total
            .fetch_add(1, Ordering::Relaxed);
        return Err(AppError::RateLimited);
    }
    let timestamp = now();
    sqlx::query("UPDATE devices SET last_seen_at=? WHERE id=? AND last_seen_at<?")
        .bind(timestamp)
        .bind(&auth.device_id)
        .bind(timestamp - 300)
        .execute(&state.pool)
        .await
        .map_err(internal)?;
    Ok(auth)
}

async fn ensure_delivery_allowed(state: &AppState, device_id: &str) -> AppResult<()> {
    let blocked: bool =
        sqlx::query_scalar("SELECT delivery_blocked_at IS NOT NULL FROM devices WHERE id=?")
            .bind(device_id)
            .fetch_one(&state.pool)
            .await
            .map_err(internal)?;
    if blocked {
        return Err(AppError::Forbidden);
    }
    Ok(())
}

async fn create_account(State(state): State<AppState>) -> AppResult<Json<CreateAccountResponse>> {
    let account_uuid = Uuid::new_v4().to_string();
    let account_id = Uuid::new_v4().to_string();
    let hash = secret_hash(&state, &account_uuid);
    let mut tx = state
        .pool
        .begin_with("BEGIN IMMEDIATE")
        .await
        .map_err(internal)?;
    let account_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM accounts")
        .fetch_one(&mut *tx)
        .await
        .map_err(internal)?;
    if account_count >= 500 {
        audit("account.created", None, None, "capacity_rejected");
        return Err(AppError::Conflict(
            "server cannot exceed 500 accounts".into(),
        ));
    }
    sqlx::query("INSERT INTO accounts(id, secret_hash, created_at) VALUES (?, ?, ?)")
        .bind(&account_id)
        .bind(hash.as_slice())
        .bind(now())
        .execute(&mut *tx)
        .await
        .map_err(internal)?;
    tx.commit().await.map_err(internal)?;
    let qr_payload = format!("dodomls://account/import#uuid={account_uuid}");
    let qr_svg = QrCode::new(qr_payload.as_bytes())
        .map_err(internal)?
        .render::<svg::Color>()
        .min_dimensions(240, 240)
        .build();
    audit("account.created", None, Some(&account_id), "success");
    Ok(Json(CreateAccountResponse {
        account_id,
        qr_payload,
        qr_svg,
        account_uuid,
    }))
}

async fn create_challenge(
    State(state): State<AppState>,
    Json(req): Json<CreateChallengeRequest>,
) -> AppResult<Json<CreateChallengeResponse>> {
    let account_id = account_from_uuid(&state, &req.account_uuid).await?;
    let totp_required: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM account_totp WHERE account_id=? AND state='enabled')",
    )
    .bind(&account_id)
    .fetch_one(&state.pool)
    .await
    .map_err(internal)?;
    let id = Uuid::new_v4().to_string();
    let mut challenge = [0u8; 32];
    OsRng.fill_bytes(&mut challenge);
    let expires_at = now() + 300;
    sqlx::query(
        "INSERT INTO auth_challenges(id, account_id, challenge, expires_at) VALUES (?, ?, ?, ?)",
    )
    .bind(&id)
    .bind(account_id)
    .bind(challenge.as_slice())
    .bind(expires_at)
    .execute(&state.pool)
    .await
    .map_err(internal)?;
    Ok(Json(CreateChallengeResponse {
        challenge_id: id,
        challenge: STANDARD.encode(challenge),
        expires_at,
        totp_required,
    }))
}

async fn issue_session(pool: &SqlitePool, device_id: &str) -> AppResult<(String, String)> {
    let access = random_token();
    let refresh = random_token();
    let ts = now();
    sqlx::query("INSERT INTO sessions(id, device_id, access_token_hash, refresh_token_hash, access_expires_at, refresh_expires_at, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)")
        .bind(Uuid::new_v4().to_string()).bind(device_id).bind(sha256(access.as_bytes()).as_slice())
        .bind(sha256(refresh.as_bytes()).as_slice()).bind(ts + 900).bind(ts + 30 * 86400).bind(ts)
        .execute(pool).await.map_err(internal)?;
    Ok((access, refresh))
}

async fn complete_login(
    State(state): State<AppState>,
    Json(req): Json<CompleteLoginRequest>,
) -> AppResult<Json<LoginResponse>> {
    let account_id = account_from_uuid(&state, &req.account_uuid).await?;
    let public_key = decode_b64(&req.device_auth_public_key, "device_auth_public_key", 32)?;
    let signature_bytes = decode_b64(&req.signature, "signature", 64)?;
    if public_key.len() != 32 || signature_bytes.len() != 64 {
        return Err(AppError::Invalid(
            "invalid Ed25519 key or signature length".into(),
        ));
    }
    let mut tx = state
        .pool
        .begin_with("BEGIN IMMEDIATE")
        .await
        .map_err(internal)?;
    let challenge: Vec<u8> = sqlx::query_scalar("SELECT challenge FROM auth_challenges WHERE id=? AND account_id=? AND consumed_at IS NULL AND expires_at>=?")
        .bind(&req.challenge_id).bind(&account_id).bind(now()).fetch_optional(&mut *tx).await.map_err(internal)?.ok_or(AppError::Unauthorized)?;
    let key_array: [u8; 32] = public_key
        .as_slice()
        .try_into()
        .map_err(|_| AppError::Invalid("invalid public key".into()))?;
    let key = VerifyingKey::from_bytes(&key_array)
        .map_err(|_| AppError::Invalid("invalid public key".into()))?;
    let signature = Signature::from_slice(&signature_bytes)
        .map_err(|_| AppError::Invalid("invalid signature".into()))?;
    key.verify(&challenge, &signature)
        .map_err(|_| AppError::Unauthorized)?;
    if let Some(totp) = sqlx::query("SELECT encrypted_secret,last_accepted_step,failed_attempts,locked_until FROM account_totp WHERE account_id=? AND state='enabled'")
        .bind(&account_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(internal)?
    {
        let locked_until: Option<i64> = totp.get("locked_until");
        if locked_until.is_some_and(|value| value > now()) {
            return Err(AppError::Unauthorized);
        }
        let mut accepted = false;
        if let Some(code) = req.totp_code.as_deref() {
            let mut secret = decrypt_totp_secret(&state, totp.get::<Vec<u8>, _>("encrypted_secret").as_slice())?;
            if let Some(step) = matching_totp_step(&secret, code, now()) {
                let last_step: Option<i64> = totp.get("last_accepted_step");
                if last_step.is_none_or(|last| step > last) {
                    let changed = sqlx::query("UPDATE account_totp SET last_accepted_step=?,failed_attempts=0,locked_until=NULL WHERE account_id=? AND (last_accepted_step IS NULL OR last_accepted_step<?)")
                        .bind(step).bind(&account_id).bind(step).execute(&mut *tx).await.map_err(internal)?;
                    accepted = changed.rows_affected() == 1;
                }
            }
            secret.zeroize();
        } else if let Some(code) = req.recovery_code.as_deref() {
            let changed = sqlx::query("UPDATE totp_recovery_codes SET consumed_at=? WHERE account_id=? AND code_hash=? AND consumed_at IS NULL")
                .bind(now()).bind(&account_id).bind(secret_hash(&state, code).as_slice()).execute(&mut *tx).await.map_err(internal)?;
            accepted = changed.rows_affected() == 1;
            if accepted {
                sqlx::query("UPDATE account_totp SET failed_attempts=0,locked_until=NULL WHERE account_id=?")
                    .bind(&account_id).execute(&mut *tx).await.map_err(internal)?;
            }
        }
        if !accepted {
            let failed_attempts: i64 = totp.get("failed_attempts");
            let next_attempts = failed_attempts + 1;
            sqlx::query("UPDATE account_totp SET failed_attempts=?,locked_until=CASE WHEN ?>=5 THEN ? ELSE locked_until END WHERE account_id=?")
                .bind(next_attempts).bind(next_attempts).bind(now()+300).bind(&account_id)
                .execute(&mut *tx).await.map_err(internal)?;
            sqlx::query("INSERT INTO security_events(id,account_id,kind,detail_json,created_at) VALUES (?,?,'login_totp_rejected','{}',?)")
                .bind(Uuid::new_v4().to_string()).bind(&account_id).bind(now()).execute(&mut *tx).await.map_err(internal)?;
            tx.commit().await.map_err(internal)?;
            audit("session.login", None, Some(&account_id), "totp_rejected");
            return Err(AppError::Unauthorized);
        }
    }
    let consumed =
        sqlx::query("UPDATE auth_challenges SET consumed_at=? WHERE id=? AND consumed_at IS NULL")
            .bind(now())
            .bind(&req.challenge_id)
            .execute(&mut *tx)
            .await
            .map_err(internal)?;
    if consumed.rows_affected() != 1 {
        return Err(AppError::Unauthorized);
    }
    let device_id = if let Some(device_id) = req.device_id {
        let stored: Vec<u8> = sqlx::query_scalar(
            "SELECT auth_public_key FROM devices WHERE id=? AND account_id=? AND status='active'",
        )
        .bind(&device_id)
        .bind(&account_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(internal)?
        .ok_or(AppError::Unauthorized)?;
        if stored != public_key {
            return Err(AppError::Unauthorized);
        }
        sqlx::query("UPDATE devices SET last_seen_at=? WHERE id=?")
            .bind(now())
            .bind(&device_id)
            .execute(&mut *tx)
            .await
            .map_err(internal)?;
        device_id
    } else {
        let active_devices: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM devices WHERE account_id=? AND status='active'",
        )
        .bind(&account_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(internal)?;
        if active_devices >= 6 {
            return Err(AppError::Conflict(
                "account already has 6 active devices".into(),
            ));
        }
        let device_id = Uuid::new_v4().to_string();
        let name = req.device_name.unwrap_or_else(|| "Unnamed device".into());
        if name.is_empty() || name.len() > 80 {
            return Err(AppError::Invalid("device name length is invalid".into()));
        }
        sqlx::query("INSERT INTO devices(id, account_id, name, auth_public_key, created_at, last_seen_at) VALUES (?, ?, ?, ?, ?, ?)")
            .bind(&device_id).bind(&account_id).bind(name).bind(public_key).bind(now()).bind(now()).execute(&mut *tx).await.map_err(internal)?;
        sqlx::query(
            "INSERT INTO device_global_cursors(device_id, server_seq, updated_at) VALUES (?, 0, ?)",
        )
        .bind(&device_id)
        .bind(now())
        .execute(&mut *tx)
        .await
        .map_err(internal)?;
        sqlx::query("INSERT INTO security_events(id, account_id, kind, actor_device_id, created_at) VALUES (?, ?, 'device_added', ?, ?)")
            .bind(Uuid::new_v4().to_string()).bind(&account_id).bind(&device_id).bind(now()).execute(&mut *tx).await.map_err(internal)?;
        let conversations: Vec<String> = sqlx::query_scalar(
            "SELECT conversation_id FROM conversation_roles WHERE account_id=? AND state='active'",
        )
        .bind(&account_id)
        .fetch_all(&mut *tx)
        .await
        .map_err(internal)?;
        for conversation_id in &conversations {
            sqlx::query("INSERT OR IGNORE INTO device_lifecycle_jobs(id,account_id,device_id,conversation_id,operation,reason,state,created_at,updated_at) VALUES (?,?,?,?,'add','new_device','pending',?,?)")
                .bind(Uuid::new_v4().to_string()).bind(&account_id).bind(&device_id).bind(conversation_id).bind(now()).bind(now()).execute(&mut *tx).await.map_err(internal)?;
        }
        if !conversations.is_empty() {
            sqlx::query("UPDATE devices SET delivery_blocked_at=? WHERE id=?")
                .bind(now())
                .bind(&device_id)
                .execute(&mut *tx)
                .await
                .map_err(internal)?;
        }
        device_id
    };
    sqlx::query("INSERT INTO security_events(id,account_id,kind,actor_device_id,detail_json,created_at) VALUES (?,?,'login_succeeded',?,'{}',?)")
        .bind(Uuid::new_v4().to_string()).bind(&account_id).bind(&device_id).bind(now()).execute(&mut *tx).await.map_err(internal)?;
    tx.commit().await.map_err(internal)?;
    let (access_token, refresh_token) = issue_session(&state.pool, &device_id).await?;
    audit(
        "session.login",
        Some(&device_id),
        Some(&account_id),
        "success",
    );
    Ok(Json(LoginResponse {
        account_id,
        device_id,
        access_token,
        refresh_token,
    }))
}

async fn refresh_session(
    State(state): State<AppState>,
    Json(req): Json<RefreshRequest>,
) -> AppResult<Json<LoginResponse>> {
    let row = sqlx::query("SELECT s.id, s.device_id, d.account_id FROM sessions s JOIN devices d ON d.id=s.device_id WHERE s.refresh_token_hash=? AND s.revoked_at IS NULL AND s.refresh_expires_at>=? AND d.status='active'")
        .bind(sha256(req.refresh_token.as_bytes()).as_slice()).bind(now()).fetch_optional(&state.pool).await.map_err(internal)?.ok_or(AppError::Unauthorized)?;
    let session_id: String = row.get("id");
    let device_id: String = row.get("device_id");
    let account_id: String = row.get("account_id");
    let changed = sqlx::query("UPDATE sessions SET revoked_at=? WHERE id=? AND revoked_at IS NULL")
        .bind(now())
        .bind(session_id)
        .execute(&state.pool)
        .await
        .map_err(internal)?;
    if changed.rows_affected() != 1 {
        return Err(AppError::Unauthorized);
    }
    sqlx::query("UPDATE devices SET last_seen_at=? WHERE id=?")
        .bind(now())
        .bind(&device_id)
        .execute(&state.pool)
        .await
        .map_err(internal)?;
    let (access_token, refresh_token) = issue_session(&state.pool, &device_id).await?;
    audit(
        "session.refresh",
        Some(&device_id),
        Some(&account_id),
        "success",
    );
    Ok(Json(LoginResponse {
        account_id,
        device_id,
        access_token,
        refresh_token,
    }))
}

async fn account_profile(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> AppResult<Json<AccountProfile>> {
    let auth = authenticate(&state, &headers).await?;
    let row = sqlx::query("SELECT a.username,EXISTS(SELECT 1 FROM account_totp t WHERE t.account_id=a.id AND t.state='enabled') AS totp_enabled FROM accounts a WHERE a.id=?")
        .bind(&auth.account_id).fetch_one(&state.pool).await.map_err(internal)?;
    Ok(Json(AccountProfile {
        account_id: auth.account_id,
        username: row.get("username"),
        totp_enabled: row.get("totp_enabled"),
    }))
}

async fn set_username(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<SetUsernameRequest>,
) -> AppResult<Json<AccountProfile>> {
    let auth = authenticate(&state, &headers).await?;
    let normalized = normalize_username(&req.username)?;
    let mut tx = state
        .pool
        .begin_with("BEGIN IMMEDIATE")
        .await
        .map_err(internal)?;
    let old: Option<String> =
        sqlx::query_scalar("SELECT username_normalized FROM accounts WHERE id=?")
            .bind(&auth.account_id)
            .fetch_one(&mut *tx)
            .await
            .map_err(internal)?;
    let reserved_by_other: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM username_reservations WHERE username_normalized=? AND account_id<>? AND reserved_until>?)")
        .bind(&normalized).bind(&auth.account_id).bind(now()).fetch_one(&mut *tx).await.map_err(internal)?;
    if reserved_by_other {
        return Err(AppError::Conflict("username is reserved".into()));
    }
    let changed = sqlx::query("UPDATE accounts SET username=?,username_normalized=? WHERE id=?")
        .bind(&normalized)
        .bind(&normalized)
        .bind(&auth.account_id)
        .execute(&mut *tx)
        .await;
    if changed.is_err() {
        return Err(AppError::Conflict("username is already in use".into()));
    }
    if let Some(old) = old.filter(|old| old != &normalized) {
        sqlx::query("INSERT INTO username_reservations(username_normalized,account_id,reserved_until) VALUES (?,?,?) ON CONFLICT(username_normalized) DO UPDATE SET account_id=excluded.account_id,reserved_until=excluded.reserved_until")
            .bind(old).bind(&auth.account_id).bind(now()+30*86_400).execute(&mut *tx).await.map_err(internal)?;
    }
    sqlx::query("DELETE FROM username_reservations WHERE username_normalized=? AND account_id=?")
        .bind(&normalized)
        .bind(&auth.account_id)
        .execute(&mut *tx)
        .await
        .map_err(internal)?;
    tx.commit().await.map_err(internal)?;
    audit(
        "account.username_updated",
        Some(&auth.device_id),
        Some(&auth.account_id),
        "success",
    );
    let totp_enabled: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM account_totp WHERE account_id=? AND state='enabled')",
    )
    .bind(&auth.account_id)
    .fetch_one(&state.pool)
    .await
    .map_err(internal)?;
    Ok(Json(AccountProfile {
        account_id: auth.account_id,
        username: Some(normalized),
        totp_enabled,
    }))
}

async fn rotate_account_uuid(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<RotateAccountUuidRequest>,
) -> AppResult<StatusCode> {
    let auth = authenticate(&state, &headers).await?;
    let current = Uuid::parse_str(&req.current_account_uuid)
        .map_err(|_| AppError::Invalid("current_account_uuid must be UUID".into()))?;
    let replacement = Uuid::parse_str(&req.new_account_uuid)
        .map_err(|_| AppError::Invalid("new_account_uuid must be UUID".into()))?;
    if current == replacement || replacement.get_version_num() != 4 {
        return Err(AppError::Invalid(
            "new_account_uuid must be a different UUIDv4".into(),
        ));
    }
    let current_hash = secret_hash(&state, &current.to_string());
    let replacement_hash = secret_hash(&state, &replacement.to_string());
    let access_hash = headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
        .map(|value| sha256(value.as_bytes()))
        .ok_or(AppError::Unauthorized)?;
    let mut tx = state
        .pool
        .begin_with("BEGIN IMMEDIATE")
        .await
        .map_err(internal)?;
    let stored: Vec<u8> = sqlx::query_scalar("SELECT secret_hash FROM accounts WHERE id=?")
        .bind(&auth.account_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(internal)?;
    if stored != current_hash && stored != replacement_hash {
        return Err(AppError::Unauthorized);
    }
    if stored == current_hash {
        sqlx::query("UPDATE accounts SET secret_hash=? WHERE id=? AND secret_hash=?")
            .bind(replacement_hash.as_slice())
            .bind(&auth.account_id)
            .bind(current_hash.as_slice())
            .execute(&mut *tx)
            .await
            .map_err(|_| AppError::Conflict("new UUID is already in use".into()))?;
    }
    sqlx::query("UPDATE sessions SET revoked_at=? WHERE device_id IN (SELECT id FROM devices WHERE account_id=?) AND access_token_hash<>? AND revoked_at IS NULL")
        .bind(now()).bind(&auth.account_id).bind(access_hash.as_slice()).execute(&mut *tx).await.map_err(internal)?;
    sqlx::query("INSERT INTO security_events(id,account_id,kind,actor_device_id,detail_json,created_at) VALUES (?,?,'account_uuid_rotated',?,'{}',?)")
        .bind(Uuid::new_v4().to_string()).bind(&auth.account_id).bind(&auth.device_id).bind(now()).execute(&mut *tx).await.map_err(internal)?;
    tx.commit().await.map_err(internal)?;
    audit(
        "account.uuid_rotated",
        Some(&auth.device_id),
        Some(&auth.account_id),
        "success",
    );
    Ok(StatusCode::NO_CONTENT)
}

async fn list_security_events(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> AppResult<Json<Vec<SecurityEventView>>> {
    let auth = authenticate(&state, &headers).await?;
    let events = sqlx::query_as::<_, SecurityEventView>("SELECT id,kind,actor_device_id,detail_json,created_at FROM security_events WHERE account_id=? ORDER BY created_at DESC,id DESC LIMIT 200")
        .bind(auth.account_id).fetch_all(&state.pool).await.map_err(internal)?;
    Ok(Json(events))
}

async fn setup_totp(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> AppResult<Json<TotpSetupResponse>> {
    let auth = authenticate(&state, &headers).await?;
    let enabled: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM account_totp WHERE account_id=? AND state='enabled')",
    )
    .bind(&auth.account_id)
    .fetch_one(&state.pool)
    .await
    .map_err(internal)?;
    if enabled {
        return Err(AppError::Conflict("TOTP is already enabled".into()));
    }
    let mut secret = [0_u8; 20];
    OsRng.fill_bytes(&mut secret);
    let encrypted = encrypt_totp_secret(&state, &secret)?;
    sqlx::query("INSERT INTO account_totp(account_id,encrypted_secret,state,created_at) VALUES (?,?,'pending',?) ON CONFLICT(account_id) DO UPDATE SET encrypted_secret=excluded.encrypted_secret,state='pending',last_accepted_step=NULL,failed_attempts=0,locked_until=NULL,created_at=excluded.created_at,confirmed_at=NULL")
        .bind(&auth.account_id).bind(encrypted).bind(now()).execute(&state.pool).await.map_err(internal)?;
    let encoded = base32_encode(&secret);
    secret.zeroize();
    let username: Option<String> = sqlx::query_scalar("SELECT username FROM accounts WHERE id=?")
        .bind(&auth.account_id)
        .fetch_one(&state.pool)
        .await
        .map_err(internal)?;
    let label = username.unwrap_or_else(|| audit_subject(&auth.account_id));
    let otpauth_uri = format!(
        "otpauth://totp/DodoMLS:{label}?secret={encoded}&issuer=DodoMLS&algorithm=SHA1&digits=6&period=30"
    );
    let qr_svg = QrCode::new(otpauth_uri.as_bytes())
        .map_err(internal)?
        .render::<svg::Color>()
        .min_dimensions(240, 240)
        .build();
    audit(
        "account.totp_setup",
        Some(&auth.device_id),
        Some(&auth.account_id),
        "pending",
    );
    Ok(Json(TotpSetupResponse {
        secret: encoded,
        otpauth_uri,
        qr_svg,
    }))
}

async fn confirm_totp(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<TotpCodeRequest>,
) -> AppResult<Json<TotpConfirmResponse>> {
    let auth = authenticate(&state, &headers).await?;
    let mut tx = state
        .pool
        .begin_with("BEGIN IMMEDIATE")
        .await
        .map_err(internal)?;
    let encrypted: Vec<u8> = sqlx::query_scalar(
        "SELECT encrypted_secret FROM account_totp WHERE account_id=? AND state='pending'",
    )
    .bind(&auth.account_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(internal)?
    .ok_or(AppError::NotFound)?;
    let mut secret = decrypt_totp_secret(&state, &encrypted)?;
    let step = matching_totp_step(&secret, &req.code, now()).ok_or(AppError::Unauthorized)?;
    secret.zeroize();
    sqlx::query("UPDATE account_totp SET state='enabled',last_accepted_step=?,failed_attempts=0,locked_until=NULL,confirmed_at=? WHERE account_id=? AND state='pending'")
        .bind(step).bind(now()).bind(&auth.account_id).execute(&mut *tx).await.map_err(internal)?;
    sqlx::query("DELETE FROM totp_recovery_codes WHERE account_id=?")
        .bind(&auth.account_id)
        .execute(&mut *tx)
        .await
        .map_err(internal)?;
    let mut recovery_codes = Vec::with_capacity(10);
    for _ in 0..10 {
        let mut bytes = [0_u8; 12];
        OsRng.fill_bytes(&mut bytes);
        let code = URL_SAFE_NO_PAD.encode(bytes);
        sqlx::query(
            "INSERT INTO totp_recovery_codes(id,account_id,code_hash,created_at) VALUES (?,?,?,?)",
        )
        .bind(Uuid::new_v4().to_string())
        .bind(&auth.account_id)
        .bind(secret_hash(&state, &code).as_slice())
        .bind(now())
        .execute(&mut *tx)
        .await
        .map_err(internal)?;
        recovery_codes.push(code);
    }
    sqlx::query("INSERT INTO security_events(id,account_id,kind,actor_device_id,detail_json,created_at) VALUES (?,?,'totp_enabled',?,'{}',?)")
        .bind(Uuid::new_v4().to_string()).bind(&auth.account_id).bind(&auth.device_id).bind(now()).execute(&mut *tx).await.map_err(internal)?;
    tx.commit().await.map_err(internal)?;
    audit(
        "account.totp_enabled",
        Some(&auth.device_id),
        Some(&auth.account_id),
        "success",
    );
    Ok(Json(TotpConfirmResponse { recovery_codes }))
}

async fn disable_totp(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<TotpCodeRequest>,
) -> AppResult<StatusCode> {
    let auth = authenticate(&state, &headers).await?;
    let mut tx = state
        .pool
        .begin_with("BEGIN IMMEDIATE")
        .await
        .map_err(internal)?;
    let row = sqlx::query("SELECT encrypted_secret,last_accepted_step FROM account_totp WHERE account_id=? AND state='enabled'")
        .bind(&auth.account_id).fetch_optional(&mut *tx).await.map_err(internal)?.ok_or(AppError::NotFound)?;
    let mut secret =
        decrypt_totp_secret(&state, row.get::<Vec<u8>, _>("encrypted_secret").as_slice())?;
    let last_step: Option<i64> = row.get("last_accepted_step");
    let accepted_totp = matching_totp_step(&secret, &req.code, now())
        .is_some_and(|step| last_step.is_none_or(|last| step > last));
    secret.zeroize();
    let accepted_recovery = if accepted_totp {
        false
    } else {
        sqlx::query("UPDATE totp_recovery_codes SET consumed_at=? WHERE account_id=? AND code_hash=? AND consumed_at IS NULL")
            .bind(now()).bind(&auth.account_id).bind(secret_hash(&state,&req.code).as_slice()).execute(&mut *tx).await.map_err(internal)?.rows_affected()==1
    };
    if !accepted_totp && !accepted_recovery {
        return Err(AppError::Unauthorized);
    }
    sqlx::query("DELETE FROM totp_recovery_codes WHERE account_id=?")
        .bind(&auth.account_id)
        .execute(&mut *tx)
        .await
        .map_err(internal)?;
    sqlx::query("DELETE FROM account_totp WHERE account_id=?")
        .bind(&auth.account_id)
        .execute(&mut *tx)
        .await
        .map_err(internal)?;
    sqlx::query("UPDATE sessions SET revoked_at=? WHERE device_id IN (SELECT id FROM devices WHERE account_id=?) AND revoked_at IS NULL")
        .bind(now()).bind(&auth.account_id).execute(&mut *tx).await.map_err(internal)?;
    sqlx::query("INSERT INTO security_events(id,account_id,kind,actor_device_id,detail_json,created_at) VALUES (?,?,'totp_disabled',?,'{}',?)")
        .bind(Uuid::new_v4().to_string()).bind(&auth.account_id).bind(&auth.device_id).bind(now()).execute(&mut *tx).await.map_err(internal)?;
    tx.commit().await.map_err(internal)?;
    audit(
        "account.totp_disabled",
        Some(&auth.device_id),
        Some(&auth.account_id),
        "success",
    );
    Ok(StatusCode::NO_CONTENT)
}

async fn list_devices(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> AppResult<Json<Vec<DeviceView>>> {
    let auth = authenticate(&state, &headers).await?;
    let value = sqlx::query_as::<_, DeviceView>("SELECT id,name,status,created_at,last_seen_at,delivery_blocked_at,mls_removed_at,status='revoked' AS token_revoked,delivery_blocked_at IS NOT NULL AS delivery_blocked,mls_removed_at IS NOT NULL AS mls_removed FROM devices WHERE account_id=? ORDER BY created_at")
        .bind(auth.account_id).fetch_all(&state.pool).await.map_err(internal)?;
    Ok(Json(value))
}

const LIFECYCLE_JOB_SELECT: &str = "SELECT j.id,j.account_id,j.device_id,d.name AS device_name,j.conversation_id,c.name AS conversation_name,j.operation,j.reason,j.state,j.attempts,j.last_error,j.created_at,j.updated_at,j.completed_at FROM device_lifecycle_jobs j JOIN devices d ON d.id=j.device_id JOIN conversations c ON c.id=j.conversation_id";

async fn list_own_lifecycle_jobs(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> AppResult<Json<Vec<DeviceLifecycleJobView>>> {
    let auth = authenticate(&state, &headers).await?;
    let query = format!(
        "{LIFECYCLE_JOB_SELECT} WHERE j.account_id=? ORDER BY j.created_at,j.id LIMIT 5000"
    );
    let jobs = sqlx::query_as::<_, DeviceLifecycleJobView>(&query)
        .bind(auth.account_id)
        .fetch_all(&state.pool)
        .await
        .map_err(internal)?;
    Ok(Json(jobs))
}

async fn list_actionable_lifecycle_jobs(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> AppResult<Json<Vec<DeviceLifecycleJobView>>> {
    let auth = authenticate(&state, &headers).await?;
    ensure_delivery_allowed(&state, &auth.device_id).await?;
    let query = format!(
        "{LIFECYCLE_JOB_SELECT} JOIN conversation_roles r ON r.conversation_id=j.conversation_id JOIN conversation_device_intervals i ON i.conversation_id=j.conversation_id AND i.device_id=? AND i.left_seq IS NULL WHERE r.account_id=? AND r.role='owner' AND r.state='active' AND j.state IN ('pending','failed') ORDER BY j.created_at,j.id LIMIT 5000"
    );
    let jobs = sqlx::query_as::<_, DeviceLifecycleJobView>(&query)
        .bind(&auth.device_id)
        .bind(auth.account_id)
        .fetch_all(&state.pool)
        .await
        .map_err(internal)?;
    Ok(Json(jobs))
}

async fn update_lifecycle_job(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(req): Json<UpdateLifecycleJobRequest>,
) -> AppResult<StatusCode> {
    let auth = authenticate(&state, &headers).await?;
    if !matches!(req.state.as_str(), "pending" | "failed") {
        return Err(AppError::Invalid(
            "lifecycle job can only be marked pending or failed".into(),
        ));
    }
    if req.error.as_ref().is_some_and(|value| value.len() > 512) {
        return Err(AppError::Invalid("lifecycle error is too long".into()));
    }
    let changed = sqlx::query("UPDATE device_lifecycle_jobs SET state=?,last_error=?,updated_at=? WHERE id=? AND state IN ('pending','failed') AND conversation_id IN (SELECT r.conversation_id FROM conversation_roles r JOIN conversation_device_intervals i ON i.conversation_id=r.conversation_id AND i.device_id=? AND i.left_seq IS NULL WHERE r.account_id=? AND r.role='owner' AND r.state='active')")
        .bind(&req.state).bind(if req.state == "failed" { req.error.as_deref() } else { None }).bind(now()).bind(id).bind(&auth.device_id).bind(&auth.account_id)
        .execute(&state.pool).await.map_err(internal)?;
    if changed.rows_affected() != 1 {
        return Err(AppError::NotFound);
    }
    Ok(StatusCode::NO_CONTENT)
}

async fn list_contacts(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> AppResult<Json<Vec<ContactView>>> {
    let auth = authenticate(&state, &headers).await?;
    let contacts = sqlx::query_as::<_, ContactView>("SELECT c.target_account_id AS account_id,a.username,c.remark,c.state,c.created_at,c.updated_at FROM contacts c JOIN accounts a ON a.id=c.target_account_id WHERE c.owner_account_id=? ORDER BY COALESCE(a.username,''),c.target_account_id")
        .bind(auth.account_id).fetch_all(&state.pool).await.map_err(internal)?;
    Ok(Json(contacts))
}

async fn add_contact(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<AddContactRequest>,
) -> AppResult<Json<ContactView>> {
    let auth = authenticate(&state, &headers).await?;
    let username = normalize_username(&req.username)?;
    validate_remark(&req.remark)?;
    let target: String = sqlx::query_scalar(
        "SELECT id FROM accounts WHERE username_normalized=? AND status='active'",
    )
    .bind(&username)
    .fetch_optional(&state.pool)
    .await
    .map_err(internal)?
    .ok_or(AppError::NotFound)?;
    if target == auth.account_id {
        return Err(AppError::Invalid("cannot add your own account".into()));
    }
    let blocked_by_target: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM contacts WHERE owner_account_id=? AND target_account_id=? AND state='blocked')")
        .bind(&target).bind(&auth.account_id).fetch_one(&state.pool).await.map_err(internal)?;
    if blocked_by_target {
        return Err(AppError::Forbidden);
    }
    let timestamp = now();
    let row = sqlx::query("INSERT INTO contacts(owner_account_id,target_account_id,state,remark,created_at,updated_at) VALUES (?,?,'active',?,?,?) ON CONFLICT(owner_account_id,target_account_id) DO UPDATE SET state='active',remark=excluded.remark,updated_at=excluded.updated_at RETURNING created_at,updated_at")
        .bind(&auth.account_id).bind(&target).bind(&req.remark).bind(timestamp).bind(timestamp)
        .fetch_one(&state.pool).await.map_err(internal)?;
    audit(
        "contact.added",
        Some(&auth.device_id),
        Some(&target),
        "success",
    );
    Ok(Json(ContactView {
        account_id: target,
        username: Some(username),
        remark: req.remark,
        state: "active".into(),
        created_at: row.get("created_at"),
        updated_at: row.get("updated_at"),
    }))
}

async fn update_contact(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(username): Path<String>,
    Json(req): Json<UpdateContactRequest>,
) -> AppResult<Json<ContactView>> {
    let auth = authenticate(&state, &headers).await?;
    let username = normalize_username(&username)?;
    validate_remark(&req.remark)?;
    let row = sqlx::query("UPDATE contacts SET remark=?,updated_at=? WHERE owner_account_id=? AND target_account_id=(SELECT id FROM accounts WHERE username_normalized=?) RETURNING target_account_id,state,created_at,updated_at")
        .bind(&req.remark).bind(now()).bind(&auth.account_id).bind(&username)
        .fetch_optional(&state.pool).await.map_err(internal)?.ok_or(AppError::NotFound)?;
    Ok(Json(ContactView {
        account_id: row.get("target_account_id"),
        username: Some(username),
        remark: req.remark,
        state: row.get("state"),
        created_at: row.get("created_at"),
        updated_at: row.get("updated_at"),
    }))
}

async fn delete_contact(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(username): Path<String>,
) -> AppResult<StatusCode> {
    let auth = authenticate(&state, &headers).await?;
    let username = normalize_username(&username)?;
    let result = sqlx::query("DELETE FROM contacts WHERE owner_account_id=? AND target_account_id=(SELECT id FROM accounts WHERE username_normalized=?)")
        .bind(&auth.account_id).bind(username).execute(&state.pool).await.map_err(internal)?;
    if result.rows_affected() != 1 {
        return Err(AppError::NotFound);
    }
    audit("contact.deleted", Some(&auth.device_id), None, "success");
    Ok(StatusCode::NO_CONTENT)
}

async fn block_contact(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(username): Path<String>,
) -> AppResult<StatusCode> {
    let auth = authenticate(&state, &headers).await?;
    let username = normalize_username(&username)?;
    let target: String = sqlx::query_scalar(
        "SELECT id FROM accounts WHERE username_normalized=? AND status='active'",
    )
    .bind(username)
    .fetch_optional(&state.pool)
    .await
    .map_err(internal)?
    .ok_or(AppError::NotFound)?;
    if target == auth.account_id {
        return Err(AppError::Invalid("cannot block your own account".into()));
    }
    let timestamp = now();
    sqlx::query("INSERT INTO contacts(owner_account_id,target_account_id,state,created_at,updated_at) VALUES (?,?,'blocked',?,?) ON CONFLICT(owner_account_id,target_account_id) DO UPDATE SET state='blocked',remark='',updated_at=excluded.updated_at")
        .bind(&auth.account_id).bind(&target).bind(timestamp).bind(timestamp).execute(&state.pool).await.map_err(internal)?;
    audit(
        "contact.blocked",
        Some(&auth.device_id),
        Some(&target),
        "success",
    );
    Ok(StatusCode::NO_CONTENT)
}

async fn revoke_device(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(device_id): Path<String>,
) -> AppResult<StatusCode> {
    let auth = authenticate(&state, &headers).await?;
    let mut tx = state
        .pool
        .begin_with("BEGIN IMMEDIATE")
        .await
        .map_err(internal)?;
    let result = sqlx::query("UPDATE devices SET status='revoked',revoked_at=?,delivery_blocked_at=COALESCE(delivery_blocked_at,?) WHERE id=? AND account_id=? AND status='active'")
        .bind(now()).bind(now()).bind(&device_id).bind(&auth.account_id).execute(&mut *tx).await.map_err(internal)?;
    if result.rows_affected() == 0 {
        return Err(AppError::NotFound);
    }
    sqlx::query("UPDATE sessions SET revoked_at=? WHERE device_id=? AND revoked_at IS NULL")
        .bind(now())
        .bind(&device_id)
        .execute(&mut *tx)
        .await
        .map_err(internal)?;
    let conversations: Vec<String> = sqlx::query_scalar("SELECT conversation_id FROM conversation_device_intervals WHERE device_id=? AND left_seq IS NULL")
        .bind(&device_id).fetch_all(&mut *tx).await.map_err(internal)?;
    for conversation_id in &conversations {
        sqlx::query("INSERT OR IGNORE INTO membership_removal_requests(id,conversation_id,target_device_id,reason,state,created_at) VALUES (?,?,?,'device_revoked','pending',?)")
            .bind(Uuid::new_v4().to_string()).bind(conversation_id).bind(&device_id).bind(now())
            .execute(&mut *tx).await.map_err(internal)?;
        sqlx::query("INSERT OR IGNORE INTO device_lifecycle_jobs(id,account_id,device_id,conversation_id,operation,reason,state,created_at,updated_at) VALUES (?,?,?,?,'remove','device_revoked','pending',?,?)")
            .bind(Uuid::new_v4().to_string()).bind(&auth.account_id).bind(&device_id).bind(conversation_id).bind(now()).bind(now()).execute(&mut *tx).await.map_err(internal)?;
    }
    if conversations.is_empty() {
        sqlx::query("UPDATE devices SET mls_removed_at=? WHERE id=?")
            .bind(now())
            .bind(&device_id)
            .execute(&mut *tx)
            .await
            .map_err(internal)?;
    }
    sqlx::query("INSERT INTO security_events(id,account_id,kind,actor_device_id,detail_json,created_at) VALUES (?,?,'device_revoked',?,?,?)")
        .bind(Uuid::new_v4().to_string()).bind(&auth.account_id).bind(&auth.device_id)
        .bind(serde_json::json!({"target_device_id": audit_subject(&device_id)}).to_string()).bind(now())
        .execute(&mut *tx).await.map_err(internal)?;
    tx.commit().await.map_err(internal)?;
    audit(
        "device.revoked",
        Some(&auth.device_id),
        Some(&device_id),
        "success",
    );
    let _ = state.notifications.send(ServerNotification::Events(0));
    Ok(StatusCode::NO_CONTENT)
}

async fn cleanup_expired_key_packages(pool: &SqlitePool) -> Result<u64, sqlx::Error> {
    let timestamp = now();
    let mut tx = pool.begin_with("BEGIN IMMEDIATE").await?;
    sqlx::query(
        "UPDATE membership_intents SET state='expired' WHERE state='pending' AND expires_at<?",
    )
    .bind(timestamp)
    .execute(&mut *tx)
    .await?;
    let deleted = sqlx::query(
        "DELETE FROM key_packages WHERE (expires_at<=? AND (state<>'claimed' OR intent_id IS NULL)) OR (state='claimed' AND intent_id IN (SELECT id FROM membership_intents WHERE state IN ('expired','cancelled')))",
    )
    .bind(timestamp)
    .execute(&mut *tx)
    .await?
    .rows_affected();
    tx.commit().await?;
    Ok(deleted)
}

#[derive(Clone, Copy)]
struct RetentionPolicy {
    message_seconds: i64,
    welcome_seconds: i64,
}

async fn run_maintenance(
    pool: &SqlitePool,
    policy: RetentionPolicy,
) -> Result<CleanupReport, sqlx::Error> {
    let timestamp = now();
    let mut tx = pool.begin_with("BEGIN IMMEDIATE").await?;
    sqlx::query(
        "UPDATE membership_intents SET state='expired' WHERE state='pending' AND expires_at<?",
    )
    .bind(timestamp)
    .execute(&mut *tx)
    .await?;
    let expired_key_packages = sqlx::query(
        "DELETE FROM key_packages WHERE (expires_at<=? AND (state<>'claimed' OR intent_id IS NULL)) OR (state='claimed' AND intent_id IN (SELECT id FROM membership_intents WHERE state IN ('expired','cancelled')))",
    )
    .bind(timestamp)
    .execute(&mut *tx)
    .await?
    .rows_affected();
    let expired_challenges = sqlx::query("DELETE FROM auth_challenges WHERE expires_at<?")
        .bind(timestamp)
        .execute(&mut *tx)
        .await?
        .rows_affected();
    let expired_sessions = sqlx::query(
        "DELETE FROM sessions WHERE refresh_expires_at<? OR (revoked_at IS NOT NULL AND revoked_at<?)",
    )
    .bind(timestamp - 7 * 86_400)
    .bind(timestamp - 7 * 86_400)
    .execute(&mut *tx)
    .await?
    .rows_affected();
    let consumed_welcomes =
        sqlx::query("DELETE FROM welcomes WHERE consumed_at IS NOT NULL AND consumed_at<?")
            .bind(timestamp - policy.welcome_seconds)
            .execute(&mut *tx)
            .await?
            .rows_affected();
    let application_events =
        sqlx::query("DELETE FROM events WHERE kind='application' AND created_at<?")
            .bind(timestamp - policy.message_seconds)
            .execute(&mut *tx)
            .await?
            .rows_affected();
    let acknowledged_commits = sqlx::query(
        "DELETE FROM events AS e WHERE e.kind='commit' AND e.created_at<? AND NOT EXISTS (SELECT 1 FROM welcomes w WHERE w.event_id=e.event_id) AND NOT EXISTS (SELECT 1 FROM conversation_device_intervals i JOIN devices d ON d.id=i.device_id LEFT JOIN device_global_cursors c ON c.device_id=i.device_id WHERE i.conversation_id=e.conversation_id AND d.status='active' AND i.joined_seq<=e.group_seq AND (i.left_seq IS NULL OR i.left_seq>=e.group_seq) AND COALESCE(c.server_seq,0)<e.server_seq)",
    )
    .bind(timestamp - policy.message_seconds)
    .execute(&mut *tx)
    .await?
    .rows_affected();
    let stale_intents = sqlx::query(
        "DELETE FROM membership_intents WHERE state IN ('expired','cancelled','committed') AND expires_at<? AND NOT EXISTS (SELECT 1 FROM key_packages k WHERE k.intent_id=membership_intents.id)",
    )
    .bind(timestamp - 86_400)
    .execute(&mut *tx)
    .await?
    .rows_affected();
    let expired_username_reservations =
        sqlx::query("DELETE FROM username_reservations WHERE reserved_until<=?")
            .bind(timestamp)
            .execute(&mut *tx)
            .await?
            .rows_affected();
    let failed_lifecycle_jobs = sqlx::query("UPDATE device_lifecycle_jobs SET state='failed',last_error='membership intent expired',updated_at=?,membership_intent_id=NULL WHERE state='in_progress' AND membership_intent_id IN (SELECT id FROM membership_intents WHERE state='expired')")
        .bind(timestamp).execute(&mut *tx).await?.rows_affected();
    let stale_device_ids: Vec<String> = sqlx::query_scalar("SELECT d.id FROM devices d WHERE d.status='active' AND d.delivery_blocked_at IS NULL AND d.last_seen_at<? AND EXISTS (SELECT 1 FROM conversation_device_intervals own WHERE own.device_id=d.id AND own.left_seq IS NULL) AND NOT EXISTS (SELECT 1 FROM conversation_device_intervals own WHERE own.device_id=d.id AND own.left_seq IS NULL AND NOT EXISTS (SELECT 1 FROM conversation_device_intervals peer JOIN devices p ON p.id=peer.device_id WHERE peer.conversation_id=own.conversation_id AND peer.left_seq IS NULL AND peer.device_id<>d.id AND p.account_id=d.account_id AND p.status='active' AND p.delivery_blocked_at IS NULL))")
        .bind(timestamp - 30 * 86_400).fetch_all(&mut *tx).await?;
    for device_id in &stale_device_ids {
        sqlx::query(
            "UPDATE devices SET delivery_blocked_at=? WHERE id=? AND delivery_blocked_at IS NULL",
        )
        .bind(timestamp)
        .bind(device_id)
        .execute(&mut *tx)
        .await?;
        let account_id: String = sqlx::query_scalar("SELECT account_id FROM devices WHERE id=?")
            .bind(device_id)
            .fetch_one(&mut *tx)
            .await?;
        let conversations: Vec<String> = sqlx::query_scalar("SELECT conversation_id FROM conversation_device_intervals WHERE device_id=? AND left_seq IS NULL")
            .bind(device_id).fetch_all(&mut *tx).await?;
        for conversation_id in conversations {
            sqlx::query("INSERT OR IGNORE INTO device_lifecycle_jobs(id,account_id,device_id,conversation_id,operation,reason,state,created_at,updated_at) VALUES (?,?,?,?,'remove','stale_device','pending',?,?)")
                .bind(Uuid::new_v4().to_string()).bind(&account_id).bind(device_id).bind(conversation_id).bind(timestamp).bind(timestamp).execute(&mut *tx).await?;
        }
        sqlx::query("INSERT INTO security_events(id,account_id,kind,actor_device_id,detail_json,created_at) VALUES (?,?,'device_delivery_blocked',NULL,'{\"reason\":\"stale_device\"}',?)")
            .bind(Uuid::new_v4().to_string()).bind(account_id).bind(timestamp).execute(&mut *tx).await?;
    }
    let stale_devices = stale_device_ids.len() as u64;
    tx.commit().await?;

    let checkpoint = sqlx::query("PRAGMA wal_checkpoint(PASSIVE)")
        .fetch_one(pool)
        .await?;
    Ok(CleanupReport {
        expired_key_packages,
        expired_challenges,
        expired_sessions,
        consumed_welcomes,
        application_events,
        acknowledged_commits,
        stale_intents,
        expired_username_reservations,
        stale_devices,
        failed_lifecycle_jobs,
        wal_busy: checkpoint.get(0),
        wal_log_pages: checkpoint.get(1),
        wal_checkpointed_pages: checkpoint.get(2),
    })
}

async fn cleanup_expired_attachments(pool: &SqlitePool, root: &FilePath) -> anyhow::Result<u64> {
    let mut tx = pool.begin_with("BEGIN IMMEDIATE").await?;
    sqlx::query("DELETE FROM backup_leases WHERE expires_at<=?")
        .bind(now())
        .execute(&mut *tx)
        .await?;
    let active_lease: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM backup_leases WHERE expires_at>?")
            .bind(now())
            .fetch_one(&mut *tx)
            .await?;
    if active_lease > 0 {
        tx.commit().await?;
        return Ok(0);
    }
    let expired: Vec<String> = sqlx::query_scalar("SELECT id FROM attachments WHERE expires_at<=?")
        .bind(now())
        .fetch_all(&mut *tx)
        .await?;
    let mut removed = 0_u64;
    for attachment_id in expired {
        let directory = attachment_directory(root, &attachment_id);
        match tokio::fs::remove_dir_all(&directory).await {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
        removed += sqlx::query("DELETE FROM attachments WHERE id=? AND expires_at<=?")
            .bind(&attachment_id)
            .bind(now())
            .execute(&mut *tx)
            .await?
            .rows_affected();
    }
    tx.commit().await?;
    Ok(removed)
}

async fn metrics(State(state): State<AppState>) -> AppResult<Response> {
    let events: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM events")
        .fetch_one(&state.pool)
        .await
        .map_err(internal)?;
    let pending_welcomes: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM welcomes WHERE consumed_at IS NULL")
            .fetch_one(&state.pool)
            .await
            .map_err(internal)?;
    let available_key_packages: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM key_packages WHERE state='available' AND expires_at>?",
    )
    .bind(now())
    .fetch_one(&state.pool)
    .await
    .map_err(internal)?;
    let offline_devices: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM devices WHERE status='active' AND last_seen_at<?")
            .bind(now() - 30 * 86_400)
            .fetch_one(&state.pool)
            .await
            .map_err(internal)?;
    let delivery_blocked_devices: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM devices WHERE delivery_blocked_at IS NOT NULL")
            .fetch_one(&state.pool)
            .await
            .map_err(internal)?;
    let pending_lifecycle_jobs: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM device_lifecycle_jobs WHERE state IN ('pending','in_progress','welcome_pending','failed')")
        .fetch_one(&state.pool).await.map_err(internal)?;
    let attachment_objects: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM attachments WHERE state='complete'")
            .fetch_one(&state.pool)
            .await
            .map_err(internal)?;
    let attachment_bytes: i64 = sqlx::query_scalar(
        "SELECT COALESCE(SUM(ciphertext_size),0) FROM attachments WHERE state='complete'",
    )
    .fetch_one(&state.pool)
    .await
    .map_err(internal)?;
    let active_group_calls: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM group_calls WHERE state='active'")
            .fetch_one(&state.pool)
            .await
            .map_err(internal)?;
    let active_call_credentials: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM group_call_credentials WHERE left_at IS NULL AND token_expires_at>?",
    )
    .bind(now())
    .fetch_one(&state.pool)
    .await
    .map_err(internal)?;
    let database_bytes: i64 = sqlx::query_scalar::<_, i64>("PRAGMA page_count")
        .fetch_one(&state.pool)
        .await
        .map_err(internal)?
        * sqlx::query_scalar::<_, i64>("PRAGMA page_size")
            .fetch_one(&state.pool)
            .await
            .map_err(internal)?;
    let metrics = &state.metrics;
    let body = format!(
        concat!(
            "# TYPE dodomls_http_requests_total counter\n",
            "dodomls_http_requests_total {}\n",
            "# TYPE dodomls_http_responses_total counter\n",
            "dodomls_http_responses_total{{class=\"2xx\"}} {}\n",
            "dodomls_http_responses_total{{class=\"4xx\"}} {}\n",
            "dodomls_http_responses_total{{class=\"5xx\"}} {}\n",
            "# TYPE dodomls_http_requests_in_flight gauge\n",
            "dodomls_http_requests_in_flight {}\n",
            "# TYPE dodomls_rate_limited_total counter\n",
            "dodomls_rate_limited_total {}\n",
            "# TYPE dodomls_maintenance_runs_total counter\n",
            "dodomls_maintenance_runs_total {}\n",
            "dodomls_maintenance_failures_total {}\n",
            "dodomls_maintenance_rows_deleted_total {}\n",
            "dodomls_maintenance_last_success_timestamp_seconds {}\n",
            "dodomls_sqlite_wal_busy {}\n",
            "dodomls_sqlite_wal_log_pages {}\n",
            "dodomls_sqlite_wal_checkpointed_pages {}\n",
            "# TYPE dodomls_events gauge\n",
            "dodomls_events {}\n",
            "dodomls_pending_welcomes {}\n",
            "dodomls_available_key_packages {}\n",
            "dodomls_offline_devices {}\n",
            "dodomls_delivery_blocked_devices {}\n",
            "dodomls_pending_device_lifecycle_jobs {}\n",
            "dodomls_attachment_objects {}\n",
            "dodomls_attachment_ciphertext_bytes {}\n",
            "dodomls_active_group_calls {}\n",
            "dodomls_active_group_call_credentials {}\n",
            "dodomls_database_bytes {}\n",
            "dodomls_database_pool_connections {}\n",
            "dodomls_database_pool_idle_connections {}\n"
        ),
        metrics.requests_total.load(Ordering::Relaxed),
        metrics.responses_2xx.load(Ordering::Relaxed),
        metrics.responses_4xx.load(Ordering::Relaxed),
        metrics.responses_5xx.load(Ordering::Relaxed),
        metrics.requests_in_flight.load(Ordering::Relaxed),
        metrics.rate_limited_total.load(Ordering::Relaxed),
        metrics.maintenance_runs_total.load(Ordering::Relaxed),
        metrics.maintenance_failures_total.load(Ordering::Relaxed),
        metrics.maintenance_rows_total.load(Ordering::Relaxed),
        metrics.last_maintenance_timestamp.load(Ordering::Relaxed),
        metrics.wal_busy.load(Ordering::Relaxed),
        metrics.wal_log_pages.load(Ordering::Relaxed),
        metrics.wal_checkpointed_pages.load(Ordering::Relaxed),
        events,
        pending_welcomes,
        available_key_packages,
        offline_devices,
        delivery_blocked_devices,
        pending_lifecycle_jobs,
        attachment_objects,
        attachment_bytes,
        active_group_calls,
        active_call_credentials,
        database_bytes,
        state.pool.size(),
        state.pool.num_idle(),
    );
    Ok((
        [(
            header::CONTENT_TYPE,
            "text/plain; version=0.0.4; charset=utf-8",
        )],
        body,
    )
        .into_response())
}

async fn key_package_inventory(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> AppResult<Json<KeyPackageInventory>> {
    let auth = authenticate(&state, &headers).await?;
    cleanup_expired_key_packages(&state.pool)
        .await
        .map_err(internal)?;
    let timestamp = now();
    let expiring_before = timestamp + 7 * 86400;
    let row = sqlx::query(
        "SELECT COUNT(*) AS available,COALESCE(SUM(CASE WHEN expires_at>? THEN 1 ELSE 0 END),0) AS usable,COALESCE(SUM(CASE WHEN expires_at<=? THEN 1 ELSE 0 END),0) AS expiring_soon,MIN(expires_at) AS earliest_expires_at FROM key_packages WHERE device_id=? AND state='available' AND expires_at>?",
    )
    .bind(expiring_before)
    .bind(expiring_before)
    .bind(&auth.device_id)
    .bind(timestamp)
    .fetch_one(&state.pool)
    .await
    .map_err(internal)?;
    Ok(Json(KeyPackageInventory {
        available: row.get("available"),
        usable: row.get("usable"),
        expiring_soon: row.get("expiring_soon"),
        earliest_expires_at: row.get("earliest_expires_at"),
    }))
}

async fn upload_key_packages(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<UploadKeyPackagesRequest>,
) -> AppResult<StatusCode> {
    let auth = authenticate(&state, &headers).await?;
    cleanup_expired_key_packages(&state.pool)
        .await
        .map_err(internal)?;
    if req.packages.is_empty() || req.packages.len() > 100 {
        return Err(AppError::Invalid("package count must be 1..100".into()));
    }
    let mut tx = state
        .pool
        .begin_with("BEGIN IMMEDIATE")
        .await
        .map_err(internal)?;
    for package in req.packages {
        if package.cipher_suite != 1 {
            return Err(AppError::Invalid("unsupported MLS cipher suite".into()));
        }
        if package.expires_at <= now() || package.expires_at > now() + 90 * 86400 {
            return Err(AppError::Invalid("invalid KeyPackage expiry".into()));
        }
        let blob = decode_b64(&package.blob, "KeyPackage", MAX_KEY_PACKAGE_BYTES)?;
        let key_package = KeyPackageIn::tls_deserialize_exact(&blob)
            .map_err(|_| AppError::Invalid("KeyPackage is not valid MLS TLS encoding".into()))?
            .validate(state.mls_provider.crypto(), ProtocolVersion::Mls10)
            .map_err(|_| {
                AppError::Invalid(
                    "KeyPackage signature, lifetime, or extensions are invalid".into(),
                )
            })?;
        if key_package.ciphersuite() != Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519 {
            return Err(AppError::Invalid(
                "unsupported KeyPackage ciphersuite".into(),
            ));
        }
        let credential = BasicCredential::try_from(key_package.leaf_node().credential().clone())
            .map_err(|_| AppError::Invalid("KeyPackage must use BasicCredential".into()))?;
        if credential.identity() != auth.device_id.as_bytes() {
            return Err(AppError::Invalid(
                "KeyPackage credential is not bound to the authenticated device".into(),
            ));
        }
        let signature_key = key_package.leaf_node().signature_key().as_slice();
        let existing: Option<Vec<u8>> = sqlx::query_scalar(
            "SELECT signature_public_key FROM device_mls_credentials WHERE device_id=?",
        )
        .bind(&auth.device_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(internal)?;
        if let Some(existing) = existing {
            if existing != signature_key {
                return Err(AppError::Conflict(
                    "device MLS signature key changed".into(),
                ));
            }
        } else {
            sqlx::query("INSERT INTO device_mls_credentials(device_id,cipher_suite,signature_public_key,created_at) VALUES (?,1,?,?)")
                .bind(&auth.device_id).bind(signature_key).bind(now()).execute(&mut *tx).await.map_err(internal)?;
        }
        let reference = key_package
            .hash_ref(state.mls_provider.crypto())
            .map_err(internal)?;
        let ref_hash = STANDARD.encode(reference.as_slice());
        sqlx::query("INSERT INTO key_packages(id,device_id,cipher_suite,ref_hash,blob,state,expires_at,created_at) VALUES (?,?,?,?,?,'available',?,?)")
            .bind(Uuid::new_v4().to_string()).bind(&auth.device_id).bind(package.cipher_suite).bind(ref_hash).bind(blob).bind(package.expires_at).bind(now())
            .execute(&mut *tx).await.map_err(|_| AppError::Conflict("duplicate KeyPackage".into()))?;
    }
    tx.commit().await.map_err(internal)?;
    Ok(StatusCode::NO_CONTENT)
}

async fn claim_key_packages(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<ClaimKeyPackagesRequest>,
) -> AppResult<Json<Vec<ClaimedKeyPackage>>> {
    let auth = authenticate(&state, &headers).await?;
    ensure_delivery_allowed(&state, &auth.device_id).await?;
    cleanup_expired_key_packages(&state.pool)
        .await
        .map_err(internal)?;
    if req.account_ids.is_empty() == req.device_ids.is_empty()
        || req.account_ids.len() > 500
        || req.device_ids.len() > 500
    {
        return Err(AppError::Invalid(
            "provide 1..500 account_ids or device_ids, but not both".into(),
        ));
    }
    let mut tx = state
        .pool
        .begin_with("BEGIN IMMEDIATE")
        .await
        .map_err(internal)?;
    let mut targets = Vec::new();
    for account_id in req.account_ids.into_iter().collect::<HashSet<_>>() {
        let devices: Vec<String> =
            sqlx::query_scalar("SELECT id FROM devices WHERE account_id=? AND status='active'")
                .bind(&account_id)
                .fetch_all(&mut *tx)
                .await
                .map_err(internal)?;
        targets.extend(
            devices
                .into_iter()
                .map(|device_id| (account_id.clone(), device_id)),
        );
    }
    for device_id in req.device_ids.into_iter().collect::<HashSet<_>>() {
        let account_id: String =
            sqlx::query_scalar("SELECT account_id FROM devices WHERE id=? AND status='active'")
                .bind(&device_id)
                .fetch_optional(&mut *tx)
                .await
                .map_err(internal)?
                .ok_or(AppError::NotFound)?;
        let authorized: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM device_lifecycle_jobs j JOIN conversation_roles r ON r.conversation_id=j.conversation_id JOIN conversation_device_intervals i ON i.conversation_id=j.conversation_id AND i.device_id=? AND i.left_seq IS NULL WHERE j.device_id=? AND j.operation='add' AND j.state IN ('pending','failed') AND r.account_id=? AND r.role='owner' AND r.state='active')")
            .bind(&auth.device_id).bind(&device_id).bind(&auth.account_id).fetch_one(&mut *tx).await.map_err(internal)?;
        if !authorized {
            return Err(AppError::Forbidden);
        }
        targets.push((account_id, device_id));
    }
    let mut result = Vec::new();
    for (account_id, device_id) in targets {
        let blocked: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM contacts WHERE state='blocked' AND ((owner_account_id=? AND target_account_id=?) OR (owner_account_id=? AND target_account_id=?)))")
            .bind(&auth.account_id).bind(&account_id).bind(&account_id).bind(&auth.account_id)
            .fetch_one(&mut *tx).await.map_err(internal)?;
        if blocked {
            return Err(AppError::Forbidden);
        }
        loop {
            let Some(row) = sqlx::query("SELECT id,device_id,cipher_suite,ref_hash,blob FROM key_packages WHERE device_id=? AND state='available' AND expires_at>? ORDER BY created_at LIMIT 1")
                .bind(&device_id).bind(now()).fetch_optional(&mut *tx).await.map_err(internal)? else { break; };
            let blob: Vec<u8> = row.get("blob");
            let still_valid = KeyPackageIn::tls_deserialize_exact(&blob)
                .and_then(|package| {
                    package
                        .validate(state.mls_provider.crypto(), ProtocolVersion::Mls10)
                        .map_err(|error| tls_codec::Error::DecodingError(error.to_string()))
                })
                .is_ok();
            if !still_valid {
                sqlx::query(
                    "UPDATE key_packages SET state='abandoned' WHERE id=? AND state='available'",
                )
                .bind(row.get::<String, _>("id"))
                .execute(&mut *tx)
                .await
                .map_err(internal)?;
                continue;
            }
            let changed = sqlx::query("UPDATE key_packages SET state='claimed',claimed_at=? WHERE id=? AND state='available'")
                .bind(now()).bind(row.get::<String, _>("id")).execute(&mut *tx).await.map_err(internal)?;
            if changed.rows_affected() == 1 {
                result.push(ClaimedKeyPackage {
                    id: row.get("id"),
                    device_id: row.get("device_id"),
                    cipher_suite: row.get("cipher_suite"),
                    ref_hash: row.get("ref_hash"),
                    blob: STANDARD.encode(blob),
                });
                break;
            }
        }
    }
    tx.commit().await.map_err(internal)?;
    Ok(Json(result))
}

async fn create_conversation(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<CreateConversationRequest>,
) -> AppResult<Json<ConversationState>> {
    let auth = authenticate(&state, &headers).await?;
    let kind = req.kind.as_str();
    let target_account = if matches!(req.kind, ConversationKind::Direct) {
        let username = normalize_username(req.target_username.as_deref().ok_or_else(|| {
            AppError::Invalid("direct conversation requires target_username".into())
        })?)?;
        let target: String = sqlx::query_scalar(
            "SELECT id FROM accounts WHERE username_normalized=? AND status='active'",
        )
        .bind(username)
        .fetch_optional(&state.pool)
        .await
        .map_err(internal)?
        .ok_or(AppError::NotFound)?;
        if target == auth.account_id {
            return Err(AppError::Invalid(
                "cannot create a direct conversation with yourself".into(),
            ));
        }
        Some(target)
    } else {
        if req.target_username.is_some() {
            return Err(AppError::Invalid(
                "group conversation cannot have target_username".into(),
            ));
        }
        if let Some(name) = req.name.as_deref() {
            validate_conversation_name(name)?;
        }
        None
    };
    let id = Uuid::new_v4().to_string();
    let ts = now();
    let mut tx = state
        .pool
        .begin_with("BEGIN IMMEDIATE")
        .await
        .map_err(internal)?;
    if let Some(target) = target_account.as_deref() {
        let contact_active: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM contacts WHERE owner_account_id=? AND target_account_id=? AND state='active')")
            .bind(&auth.account_id).bind(target).fetch_one(&mut *tx).await.map_err(internal)?;
        let blocked: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM contacts WHERE state='blocked' AND ((owner_account_id=? AND target_account_id=?) OR (owner_account_id=? AND target_account_id=?)))")
            .bind(&auth.account_id).bind(target).bind(target).bind(&auth.account_id).fetch_one(&mut *tx).await.map_err(internal)?;
        if !contact_active || blocked {
            return Err(AppError::Forbidden);
        }
        let (low, high) = if auth.account_id.as_str() < target {
            (auth.account_id.as_str(), target)
        } else {
            (target, auth.account_id.as_str())
        };
        if let Some(row) = sqlx::query("SELECT c.id,c.current_epoch,c.next_group_seq,COALESCE(r.role,'pending') AS role FROM direct_conversation_pairs p JOIN conversations c ON c.id=p.conversation_id LEFT JOIN conversation_roles r ON r.conversation_id=c.id AND r.account_id=? AND r.state='active' WHERE p.account_low=? AND p.account_high=?")
            .bind(&auth.account_id).bind(low).bind(high).fetch_optional(&mut *tx).await.map_err(internal)? {
            return Ok(Json(ConversationState {
                id: row.get("id"), kind: "direct".into(), current_epoch: row.get("current_epoch"),
                next_group_seq: row.get("next_group_seq"), role: row.get("role"), created: false,
            }));
        }
    }
    sqlx::query(
        "INSERT INTO conversations(id,kind,creator_device_id,name,created_at) VALUES (?,?,?,?,?)",
    )
    .bind(&id)
    .bind(kind)
    .bind(&auth.device_id)
    .bind(req.name.as_deref())
    .bind(ts)
    .execute(&mut *tx)
    .await
    .map_err(internal)?;
    sqlx::query("INSERT INTO conversation_roles(conversation_id,account_id,role,state) VALUES (?,?,'owner','active')")
        .bind(&id).bind(&auth.account_id).execute(&mut *tx).await.map_err(internal)?;
    sqlx::query("INSERT INTO conversation_device_intervals(conversation_id,device_id,joined_seq,leaf_index) VALUES (?,?,0,0)")
        .bind(&id).bind(&auth.device_id).execute(&mut *tx).await.map_err(internal)?;
    sqlx::query("INSERT INTO device_conversation_cursors(device_id,conversation_id,group_seq,updated_at) VALUES (?,?,0,?)")
        .bind(&auth.device_id).bind(&id).bind(ts).execute(&mut *tx).await.map_err(internal)?;
    if let Some(target) = target_account.as_deref() {
        let (low, high) = if auth.account_id.as_str() < target {
            (auth.account_id.as_str(), target)
        } else {
            (target, auth.account_id.as_str())
        };
        sqlx::query("INSERT INTO direct_conversation_pairs(account_low,account_high,conversation_id) VALUES (?,?,?)")
            .bind(low).bind(high).bind(&id).execute(&mut *tx).await.map_err(internal)?;
    }
    tx.commit().await.map_err(internal)?;
    audit(
        "conversation.created",
        Some(&auth.device_id),
        Some(&id),
        "success",
    );
    Ok(Json(ConversationState {
        id,
        kind: kind.into(),
        current_epoch: 0,
        next_group_seq: 1,
        role: "owner".into(),
        created: true,
    }))
}

async fn list_conversations(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> AppResult<Json<Vec<ConversationListItem>>> {
    let auth = authenticate(&state, &headers).await?;
    let rows = sqlx::query_as::<_, ConversationListItem>("SELECT c.id,c.kind,c.name,owner.account_id AS owner_account_id,owner_account.username AS owner_username,(SELECT COUNT(*) FROM conversation_roles members WHERE members.conversation_id=c.id AND members.state='active') AS member_count,last_event.group_seq AS last_group_seq,last_event.kind AS last_event_kind,last_event.created_at AS last_event_at,COALESCE(cursor.group_seq,0) AS read_group_seq,(SELECT COUNT(*) FROM events unread WHERE unread.conversation_id=c.id AND unread.group_seq>=device_membership.joined_seq AND unread.group_seq>COALESCE(cursor.group_seq,0)) AS unread_events FROM conversations c JOIN conversation_roles mine ON mine.conversation_id=c.id AND mine.account_id=? AND mine.state='active' JOIN conversation_device_intervals device_membership ON device_membership.conversation_id=c.id AND device_membership.device_id=? AND device_membership.left_seq IS NULL JOIN conversation_roles owner ON owner.conversation_id=c.id AND owner.role='owner' AND owner.state='active' JOIN accounts owner_account ON owner_account.id=owner.account_id LEFT JOIN events last_event ON last_event.server_seq=(SELECT MAX(e.server_seq) FROM events e WHERE e.conversation_id=c.id) LEFT JOIN device_conversation_cursors cursor ON cursor.device_id=? AND cursor.conversation_id=c.id ORDER BY COALESCE(last_event.server_seq,0) DESC,c.created_at DESC")
        .bind(&auth.account_id).bind(&auth.device_id).bind(&auth.device_id)
        .fetch_all(&state.pool).await.map_err(internal)?;
    Ok(Json(rows))
}

async fn conversation_state(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> AppResult<Json<ConversationState>> {
    let auth = authenticate(&state, &headers).await?;
    let row = sqlx::query("SELECT c.id,c.kind,c.current_epoch,c.next_group_seq,r.role FROM conversations c JOIN conversation_roles r ON r.conversation_id=c.id WHERE c.id=? AND r.account_id=? AND r.state='active'")
        .bind(id).bind(auth.account_id).fetch_optional(&state.pool).await.map_err(internal)?.ok_or(AppError::NotFound)?;
    Ok(Json(ConversationState {
        id: row.get("id"),
        kind: row.get("kind"),
        current_epoch: row.get("current_epoch"),
        next_group_seq: row.get("next_group_seq"),
        role: row.get("role"),
        created: false,
    }))
}

async fn update_conversation(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(req): Json<UpdateConversationRequest>,
) -> AppResult<StatusCode> {
    let auth = authenticate(&state, &headers).await?;
    validate_conversation_name(&req.name)?;
    let result = sqlx::query("UPDATE conversations SET name=? WHERE id=? AND kind='group' AND EXISTS(SELECT 1 FROM conversation_roles WHERE conversation_id=? AND account_id=? AND role='owner' AND state='active')")
        .bind(req.name.trim()).bind(&id).bind(&id).bind(&auth.account_id)
        .execute(&state.pool).await.map_err(internal)?;
    if result.rows_affected() != 1 {
        return Err(AppError::Forbidden);
    }
    audit(
        "conversation.renamed",
        Some(&auth.device_id),
        Some(&id),
        "success",
    );
    Ok(StatusCode::NO_CONTENT)
}

async fn ack_conversation(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(req): Json<ConversationAckRequest>,
) -> AppResult<StatusCode> {
    let auth = authenticate(&state, &headers).await?;
    if req.group_seq < 0 {
        return Err(AppError::Invalid("group_seq must be non-negative".into()));
    }
    let maximum: Option<i64> = sqlx::query_scalar("SELECT c.next_group_seq-1 FROM conversations c JOIN conversation_device_intervals i ON i.conversation_id=c.id AND i.device_id=? AND i.left_seq IS NULL WHERE c.id=?")
        .bind(&auth.device_id).bind(&id).fetch_optional(&state.pool).await.map_err(internal)?;
    let maximum = maximum.ok_or(AppError::NotFound)?;
    if req.group_seq > maximum {
        return Err(AppError::Invalid(
            "group_seq is ahead of the conversation".into(),
        ));
    }
    sqlx::query("INSERT INTO device_conversation_cursors(device_id,conversation_id,group_seq,updated_at) VALUES (?,?,?,?) ON CONFLICT(device_id,conversation_id) DO UPDATE SET group_seq=MAX(group_seq,excluded.group_seq),updated_at=excluded.updated_at")
        .bind(&auth.device_id).bind(id).bind(req.group_seq).bind(now()).execute(&state.pool).await.map_err(internal)?;
    Ok(StatusCode::NO_CONTENT)
}

async fn list_members(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> AppResult<Json<Vec<ConversationMemberView>>> {
    let auth = authenticate(&state, &headers).await?;
    let allowed: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM conversation_roles r JOIN conversation_device_intervals i ON i.conversation_id=r.conversation_id WHERE r.conversation_id=? AND r.account_id=? AND r.state='active' AND i.device_id=? AND i.left_seq IS NULL")
        .bind(&id).bind(&auth.account_id).bind(&auth.device_id)
        .fetch_one(&state.pool).await.map_err(internal)?;
    if allowed != 1 {
        return Err(AppError::NotFound);
    }
    let members = sqlx::query_as::<_, ConversationMemberView>("SELECT d.account_id,a.username,i.device_id,d.name AS device_name,d.status AS device_status,r.role,i.leaf_index,i.joined_seq FROM conversation_device_intervals i JOIN devices d ON d.id=i.device_id JOIN accounts a ON a.id=d.account_id JOIN conversation_roles r ON r.conversation_id=i.conversation_id AND r.account_id=d.account_id WHERE i.conversation_id=? AND i.left_seq IS NULL ORDER BY i.leaf_index")
        .bind(id).fetch_all(&state.pool).await.map_err(internal)?;
    Ok(Json(members))
}

async fn list_membership_removal_requests(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> AppResult<Json<Vec<MembershipRemovalRequestView>>> {
    let auth = authenticate(&state, &headers).await?;
    let requests = sqlx::query_as::<_, MembershipRemovalRequestView>("SELECT q.id,q.conversation_id,d.account_id AS target_account_id,q.target_device_id,d.name AS target_device_name,q.reason,q.created_at FROM membership_removal_requests q JOIN devices d ON d.id=q.target_device_id JOIN conversation_roles r ON r.conversation_id=q.conversation_id JOIN conversation_device_intervals actor ON actor.conversation_id=q.conversation_id AND actor.device_id=? AND actor.left_seq IS NULL WHERE q.state='pending' AND r.account_id=? AND r.role='owner' AND r.state='active' ORDER BY q.created_at,q.id")
        .bind(&auth.device_id).bind(&auth.account_id).fetch_all(&state.pool).await.map_err(internal)?;
    Ok(Json(requests))
}

fn validate_delta(delta: &MembershipDelta, actor: &str) -> AppResult<()> {
    if delta.add_device_ids.is_empty() && delta.remove_device_ids.is_empty() {
        return Err(AppError::Invalid("membership delta is empty".into()));
    }
    if delta.add_device_ids.len() + delta.remove_device_ids.len() > 3000 {
        return Err(AppError::Invalid("membership delta is too large".into()));
    }
    let adds: HashSet<_> = delta.add_device_ids.iter().collect();
    let removes: HashSet<_> = delta.remove_device_ids.iter().collect();
    if adds.len() != delta.add_device_ids.len()
        || removes.len() != delta.remove_device_ids.len()
        || !adds.is_disjoint(&removes)
    {
        return Err(AppError::Invalid(
            "membership delta contains duplicate devices".into(),
        ));
    }
    if delta.remove_device_ids.iter().any(|id| id == actor) {
        return Err(AppError::Invalid(
            "actor cannot remove its own device in the same commit".into(),
        ));
    }
    let reference_devices: HashSet<_> = delta.add_key_package_refs.keys().collect();
    if reference_devices != adds {
        return Err(AppError::Invalid(
            "each added device must have exactly one KeyPackage reference".into(),
        ));
    }
    Ok(())
}

async fn create_intent(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(req): Json<CreateIntentRequest>,
) -> AppResult<Json<IntentResponse>> {
    let auth = authenticate(&state, &headers).await?;
    ensure_delivery_allowed(&state, &auth.device_id).await?;
    validate_delta(&req.delta, &auth.device_id)?;
    let row = sqlx::query("SELECT c.current_epoch,r.role FROM conversations c JOIN conversation_roles r ON r.conversation_id=c.id WHERE c.id=? AND r.account_id=? AND r.state='active'")
        .bind(&id).bind(&auth.account_id).fetch_optional(&state.pool).await.map_err(internal)?.ok_or(AppError::NotFound)?;
    if row.get::<String, _>("role") != "owner" {
        return Err(AppError::Forbidden);
    }
    let current_epoch: i64 = row.get("current_epoch");
    if current_epoch != req.expected_epoch {
        return Err(AppError::Conflict(format!(
            "epoch conflict; current_epoch={current_epoch}"
        )));
    }
    let active_devices: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM conversation_device_intervals WHERE conversation_id=? AND left_seq IS NULL")
        .bind(&id).fetch_one(&state.pool).await.map_err(internal)?;
    let prospective_devices = active_devices + req.delta.add_device_ids.len() as i64
        - req.delta.remove_device_ids.len() as i64;
    if prospective_devices > 3000 {
        return Err(AppError::Conflict(
            "conversation cannot exceed 3000 active devices".into(),
        ));
    }
    let mut account_ids: HashSet<String> = sqlx::query_scalar("SELECT DISTINCT d.account_id FROM conversation_device_intervals i JOIN devices d ON d.id=i.device_id WHERE i.conversation_id=? AND i.left_seq IS NULL")
        .bind(&id).fetch_all(&state.pool).await.map_err(internal)?.into_iter().collect();
    for target in &req.delta.add_device_ids {
        let active: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM devices WHERE id=? AND status='active'")
                .bind(target)
                .fetch_one(&state.pool)
                .await
                .map_err(internal)?;
        if active != 1 {
            return Err(AppError::Invalid(format!(
                "add target device {target} is not active"
            )));
        }
        let target_account: String =
            sqlx::query_scalar("SELECT account_id FROM devices WHERE id=?")
                .bind(target)
                .fetch_one(&state.pool)
                .await
                .map_err(internal)?;
        let blocked: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM contacts WHERE state='blocked' AND ((owner_account_id=? AND target_account_id=?) OR (owner_account_id=? AND target_account_id=?)))")
            .bind(&auth.account_id).bind(&target_account).bind(&target_account).bind(&auth.account_id)
            .fetch_one(&state.pool).await.map_err(internal)?;
        if blocked {
            return Err(AppError::Forbidden);
        }
        account_ids.insert(target_account);
        if account_ids.len() > 500 {
            return Err(AppError::Conflict(
                "conversation cannot exceed 500 accounts".into(),
            ));
        }
        let exists: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM conversation_device_intervals WHERE conversation_id=? AND device_id=? AND left_seq IS NULL")
            .bind(&id).bind(target).fetch_one(&state.pool).await.map_err(internal)?;
        if exists != 0 {
            return Err(AppError::Conflict(format!(
                "device {target} is already a member"
            )));
        }
        let reference = &req.delta.add_key_package_refs[target];
        let package: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM key_packages WHERE device_id=? AND ref_hash=? AND state='claimed' AND intent_id IS NULL AND expires_at>?")
            .bind(target).bind(reference).bind(now()).fetch_one(&state.pool).await.map_err(internal)?;
        if package != 1 {
            return Err(AppError::Conflict(format!(
                "KeyPackage for device {target} is not claimable"
            )));
        }
    }
    for target in &req.delta.remove_device_ids {
        let exists: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM conversation_device_intervals WHERE conversation_id=? AND device_id=? AND left_seq IS NULL")
            .bind(&id).bind(target).fetch_one(&state.pool).await.map_err(internal)?;
        if exists != 1 {
            return Err(AppError::Conflict(format!(
                "device {target} is not an active member"
            )));
        }
    }
    let intent_id = Uuid::new_v4().to_string();
    let expires_at = now() + 600;
    let mut tx = state
        .pool
        .begin_with("BEGIN IMMEDIATE")
        .await
        .map_err(internal)?;
    sqlx::query("INSERT INTO membership_intents(id,conversation_id,expected_epoch,actor_device_id,delta_json,state,expires_at,created_at) VALUES (?,?,?,?,?,'pending',?,?)")
        .bind(&intent_id).bind(&id).bind(req.expected_epoch).bind(&auth.device_id).bind(serde_json::to_string(&req.delta).map_err(internal)?).bind(expires_at).bind(now())
        .execute(&mut *tx).await.map_err(internal)?;
    for (device_id, reference) in &req.delta.add_key_package_refs {
        let locked = sqlx::query("UPDATE key_packages SET intent_id=? WHERE device_id=? AND ref_hash=? AND state='claimed' AND intent_id IS NULL")
            .bind(&intent_id).bind(device_id).bind(reference).execute(&mut *tx).await.map_err(internal)?;
        if locked.rows_affected() != 1 {
            return Err(AppError::Conflict(
                "KeyPackage was locked by another intent".into(),
            ));
        }
    }
    for device_id in &req.delta.add_device_ids {
        sqlx::query("UPDATE device_lifecycle_jobs SET state='in_progress',attempts=attempts+1,last_error=NULL,updated_at=?,membership_intent_id=? WHERE conversation_id=? AND device_id=? AND operation='add' AND state IN ('pending','failed')")
            .bind(now()).bind(&intent_id).bind(&id).bind(device_id).execute(&mut *tx).await.map_err(internal)?;
    }
    for device_id in &req.delta.remove_device_ids {
        sqlx::query("UPDATE device_lifecycle_jobs SET state='in_progress',attempts=attempts+1,last_error=NULL,updated_at=?,membership_intent_id=? WHERE conversation_id=? AND device_id=? AND operation='remove' AND state IN ('pending','failed')")
            .bind(now()).bind(&intent_id).bind(&id).bind(device_id).execute(&mut *tx).await.map_err(internal)?;
    }
    tx.commit().await.map_err(internal)?;
    audit(
        "membership.intent_created",
        Some(&auth.device_id),
        Some(&id),
        "success",
    );
    Ok(Json(IntentResponse {
        intent_id,
        expires_at,
    }))
}

async fn submit_commit(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(req): Json<SubmitCommitRequest>,
) -> AppResult<Json<AcceptedEvent>> {
    let auth = authenticate(&state, &headers).await?;
    ensure_delivery_allowed(&state, &auth.device_id).await?;
    Uuid::parse_str(&req.request_id)
        .map_err(|_| AppError::Invalid("request_id must be UUID".into()))?;
    let blob = decode_b64(
        &req.mls_public_message,
        "mls_public_message",
        MAX_MLS_MESSAGE_BYTES,
    )?;
    let validated_commit =
        validate_public_commit(state.mls_provider.as_ref(), &blob, &id, req.expected_epoch)?;
    let welcome_targets: HashSet<_> = req
        .welcomes
        .iter()
        .map(|w| w.target_device_id.as_str())
        .collect();
    if welcome_targets.len() != req.welcomes.len() {
        return Err(AppError::Invalid("duplicate Welcome target".into()));
    }
    let mut decoded_welcomes = Vec::with_capacity(req.welcomes.len());
    for welcome in &req.welcomes {
        decoded_welcomes.push((
            &welcome.target_device_id,
            decode_b64(&welcome.blob, "Welcome", MAX_MLS_MESSAGE_BYTES)?,
        ));
    }
    let mut tx = state
        .pool
        .begin_with("BEGIN IMMEDIATE")
        .await
        .map_err(internal)?;
    if let Some(row) = sqlx::query("SELECT server_seq,event_id,group_seq,epoch FROM events WHERE sender_device_id=? AND client_message_id=?")
        .bind(&auth.device_id).bind(&req.request_id).fetch_optional(&mut *tx).await.map_err(internal)? {
        return Ok(Json(AcceptedEvent { server_seq: row.get("server_seq"), event_id: row.get("event_id"), group_seq: row.get("group_seq"), epoch: row.get("epoch"), duplicate: true }));
    }
    let intent_row = sqlx::query("SELECT delta_json FROM membership_intents WHERE id=? AND conversation_id=? AND actor_device_id=? AND expected_epoch=? AND state='pending' AND expires_at>=?")
        .bind(&req.intent_id).bind(&id).bind(&auth.device_id).bind(req.expected_epoch).bind(now())
        .fetch_optional(&mut *tx).await.map_err(internal)?.ok_or_else(|| AppError::Conflict("intent is not pending".into()))?;
    let delta: MembershipDelta =
        serde_json::from_str(intent_row.get("delta_json")).map_err(internal)?;
    let expected_add_refs: HashSet<_> = delta.add_key_package_refs.values().cloned().collect();
    let commit_add_refs: HashSet<_> = validated_commit.add_refs.iter().cloned().collect();
    if expected_add_refs != commit_add_refs
        || validated_commit.add_refs.len() != delta.add_device_ids.len()
    {
        return Err(AppError::Invalid(
            "Commit Add proposals do not match the intent KeyPackages".into(),
        ));
    }
    let mut expected_remove_leafs = HashSet::new();
    for device_id in &delta.remove_device_ids {
        let leaf: Option<i64> = sqlx::query_scalar("SELECT leaf_index FROM conversation_device_intervals WHERE conversation_id=? AND device_id=? AND left_seq IS NULL")
            .bind(&id).bind(device_id).fetch_optional(&mut *tx).await.map_err(internal)?.flatten();
        expected_remove_leafs.insert(
            leaf.ok_or_else(|| AppError::Conflict("removed device has no MLS leaf index".into()))?,
        );
    }
    let commit_remove_leafs: HashSet<_> = validated_commit
        .remove_leaf_indices
        .iter()
        .copied()
        .collect();
    if expected_remove_leafs != commit_remove_leafs
        || validated_commit.remove_leaf_indices.len() != delta.remove_device_ids.len()
    {
        return Err(AppError::Invalid(
            "Commit Remove proposals do not match the intent devices".into(),
        ));
    }
    let mut occupied: HashSet<i64> = sqlx::query_scalar("SELECT leaf_index FROM conversation_device_intervals WHERE conversation_id=? AND left_seq IS NULL AND leaf_index IS NOT NULL")
        .bind(&id).fetch_all(&mut *tx).await.map_err(internal)?.into_iter().collect();
    for leaf in &expected_remove_leafs {
        occupied.remove(leaf);
    }
    let mut additions = Vec::new();
    for reference in &validated_commit.add_refs {
        let device_id = delta
            .add_key_package_refs
            .iter()
            .find_map(|(device, value)| (value == reference).then(|| device.clone()))
            .ok_or_else(|| AppError::Invalid("Commit has an unexpected KeyPackage".into()))?;
        let leaf_index = (0_i64..)
            .find(|candidate| !occupied.contains(candidate))
            .expect("unbounded leaf indices");
        occupied.insert(leaf_index);
        additions.push((device_id, leaf_index));
    }
    let required_targets: HashSet<_> = delta.add_device_ids.iter().map(String::as_str).collect();
    if required_targets != welcome_targets {
        return Err(AppError::Invalid(
            "Welcome targets must exactly match added devices".into(),
        ));
    }
    let updated = sqlx::query("UPDATE conversations SET current_epoch=current_epoch+1,next_group_seq=next_group_seq+1,last_commit_hash=? WHERE id=? AND current_epoch=? RETURNING next_group_seq-1")
        .bind(hex_digest(&blob)).bind(&id).bind(req.expected_epoch).fetch_optional(&mut *tx).await.map_err(internal)?;
    let group_seq: i64 = updated
        .ok_or_else(|| AppError::Conflict("epoch conflict".into()))?
        .get(0);
    let event_id = Uuid::new_v4().to_string();
    let inserted = sqlx::query("INSERT INTO events(event_id,conversation_id,group_seq,epoch,kind,sender_device_id,client_message_id,mls_blob,created_at) VALUES (?,?,?,?,'commit',?,?,?,?) RETURNING server_seq")
        .bind(&event_id).bind(&id).bind(group_seq).bind(req.expected_epoch).bind(&auth.device_id).bind(&req.request_id).bind(blob).bind(now())
        .fetch_one(&mut *tx).await.map_err(internal)?;
    let server_seq: i64 = inserted.get("server_seq");
    inject_fault(&state, "commit.after_event")?;
    for device_id in &delta.remove_device_ids {
        let removed_account_id: String =
            sqlx::query_scalar("SELECT account_id FROM devices WHERE id=?")
                .bind(device_id)
                .fetch_one(&mut *tx)
                .await
                .map_err(internal)?;
        let changed = sqlx::query("UPDATE conversation_device_intervals SET left_seq=? WHERE conversation_id=? AND device_id=? AND left_seq IS NULL")
            .bind(group_seq).bind(&id).bind(device_id).execute(&mut *tx).await.map_err(internal)?;
        if changed.rows_affected() != 1 {
            return Err(AppError::Conflict(
                "membership changed while committing".into(),
            ));
        }
        sqlx::query("UPDATE membership_removal_requests SET state='completed',completed_at=? WHERE conversation_id=? AND target_device_id=? AND state='pending'")
            .bind(now()).bind(&id).bind(device_id).execute(&mut *tx).await.map_err(internal)?;
        sqlx::query("UPDATE device_lifecycle_jobs SET state='completed',completed_at=?,updated_at=?,last_error=NULL WHERE conversation_id=? AND device_id=? AND operation='remove' AND state='in_progress' AND membership_intent_id=?")
            .bind(now()).bind(now()).bind(&id).bind(device_id).bind(&req.intent_id).execute(&mut *tx).await.map_err(internal)?;
        sqlx::query("INSERT OR IGNORE INTO device_lifecycle_jobs(id,account_id,device_id,conversation_id,operation,reason,state,created_at,updated_at) SELECT ?,account_id,device_id,conversation_id,'add','stale_device','pending',?,? FROM device_lifecycle_jobs WHERE conversation_id=? AND device_id=? AND operation='remove' AND reason='stale_device' AND state='completed'")
            .bind(Uuid::new_v4().to_string()).bind(now()).bind(now()).bind(&id).bind(device_id).execute(&mut *tx).await.map_err(internal)?;
        let remaining: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM conversation_device_intervals i JOIN devices d ON d.id=i.device_id WHERE i.conversation_id=? AND d.account_id=? AND i.left_seq IS NULL")
            .bind(&id).bind(&removed_account_id).fetch_one(&mut *tx).await.map_err(internal)?;
        if remaining == 0 {
            sqlx::query("UPDATE conversation_roles SET state='removed' WHERE conversation_id=? AND account_id=? AND role<>'owner'")
                .bind(&id).bind(removed_account_id).execute(&mut *tx).await.map_err(internal)?;
        }
    }
    for (device_id, leaf_index) in &additions {
        sqlx::query("INSERT INTO conversation_device_intervals(conversation_id,device_id,joined_seq,leaf_index) VALUES (?,?,?,?)")
            .bind(&id).bind(device_id).bind(group_seq).bind(leaf_index).execute(&mut *tx).await.map_err(internal)?;
        sqlx::query("INSERT INTO device_conversation_cursors(device_id,conversation_id,group_seq,updated_at) VALUES (?,?,?,?) ON CONFLICT(device_id,conversation_id) DO UPDATE SET group_seq=excluded.group_seq,updated_at=excluded.updated_at")
            .bind(device_id).bind(&id).bind((group_seq-1).max(0)).bind(now()).execute(&mut *tx).await.map_err(internal)?;
        let account_id: String = sqlx::query_scalar("SELECT account_id FROM devices WHERE id=?")
            .bind(device_id)
            .fetch_one(&mut *tx)
            .await
            .map_err(internal)?;
        sqlx::query("INSERT INTO conversation_roles(conversation_id,account_id,role,state) VALUES (?,?,'member','active') ON CONFLICT(conversation_id,account_id) DO UPDATE SET state='active'")
            .bind(&id).bind(account_id).execute(&mut *tx).await.map_err(internal)?;
        sqlx::query("UPDATE device_lifecycle_jobs SET state='welcome_pending',updated_at=?,last_error=NULL WHERE conversation_id=? AND device_id=? AND operation='add' AND state='in_progress' AND membership_intent_id=?")
            .bind(now()).bind(&id).bind(device_id).bind(&req.intent_id).execute(&mut *tx).await.map_err(internal)?;
    }
    for device_id in &delta.remove_device_ids {
        let pending: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM device_lifecycle_jobs WHERE device_id=? AND operation='remove' AND state IN ('pending','in_progress','failed')")
            .bind(device_id).fetch_one(&mut *tx).await.map_err(internal)?;
        if pending == 0 {
            sqlx::query("UPDATE devices SET mls_removed_at=? WHERE id=?")
                .bind(now())
                .bind(device_id)
                .execute(&mut *tx)
                .await
                .map_err(internal)?;
        }
    }
    inject_fault(&state, "commit.after_acl")?;
    sqlx::query("UPDATE group_calls SET mls_epoch=?,key_generation=key_generation+1 WHERE conversation_id=? AND state='active'")
        .bind(req.expected_epoch + 1).bind(&id).execute(&mut *tx).await.map_err(internal)?;
    for device_id in &delta.remove_device_ids {
        sqlx::query("UPDATE group_call_credentials SET left_at=COALESCE(left_at,?) WHERE device_id=? AND call_id IN (SELECT id FROM group_calls WHERE conversation_id=? AND state='active')")
            .bind(now()).bind(device_id).bind(&id).execute(&mut *tx).await.map_err(internal)?;
    }
    let committed_packages = sqlx::query(
        "UPDATE key_packages SET state='committed' WHERE intent_id=? AND state='claimed'",
    )
    .bind(&req.intent_id)
    .execute(&mut *tx)
    .await
    .map_err(internal)?;
    if committed_packages.rows_affected() as usize != additions.len() {
        return Err(AppError::Conflict(
            "intent KeyPackages are no longer claimable".into(),
        ));
    }
    for (target, welcome) in decoded_welcomes {
        sqlx::query("INSERT INTO welcomes(id,target_device_id,conversation_id,event_id,welcome_blob,created_at) VALUES (?,?,?,?,?,?)")
            .bind(Uuid::new_v4().to_string()).bind(target).bind(&id).bind(&event_id).bind(welcome).bind(now()).execute(&mut *tx).await.map_err(internal)?;
    }
    inject_fault(&state, "commit.after_welcomes")?;
    sqlx::query("UPDATE membership_intents SET state='committed' WHERE id=? AND state='pending'")
        .bind(req.intent_id)
        .execute(&mut *tx)
        .await
        .map_err(internal)?;
    tx.commit().await.map_err(internal)?;
    inject_fault(&state, "commit.after_commit")?;
    audit(
        "membership.commit_accepted",
        Some(&auth.device_id),
        Some(&id),
        "success",
    );
    let _ = state
        .notifications
        .send(ServerNotification::Events(server_seq));
    let _ = state.notifications.send(ServerNotification::CallsChanged);
    Ok(Json(AcceptedEvent {
        event_id,
        server_seq,
        group_seq,
        epoch: req.expected_epoch,
        duplicate: false,
    }))
}

async fn submit_message(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(req): Json<SubmitMessageRequest>,
) -> AppResult<Json<AcceptedEvent>> {
    let auth = authenticate(&state, &headers).await?;
    ensure_delivery_allowed(&state, &auth.device_id).await?;
    Uuid::parse_str(&req.request_id)
        .map_err(|_| AppError::Invalid("request_id must be UUID".into()))?;
    Uuid::parse_str(&req.client_message_id)
        .map_err(|_| AppError::Invalid("client_message_id must be UUID".into()))?;
    let blob = decode_b64(
        &req.mls_private_message,
        "mls_private_message",
        MAX_MLS_MESSAGE_BYTES,
    )?;
    validate_private_application(&blob, &id, req.epoch)?;
    let mut tx = state
        .pool
        .begin_with("BEGIN IMMEDIATE")
        .await
        .map_err(internal)?;
    if let Some(row) = sqlx::query("SELECT server_seq,event_id,group_seq,epoch,mls_blob FROM events WHERE sender_device_id=? AND client_message_id=?")
        .bind(&auth.device_id).bind(&req.client_message_id).fetch_optional(&mut *tx).await.map_err(internal)? {
        let existing: Vec<u8> = row.get("mls_blob");
        if existing != blob { return Err(AppError::Conflict("client_message_id was already used with different content".into())); }
        return Ok(Json(AcceptedEvent { server_seq: row.get("server_seq"), event_id: row.get("event_id"), group_seq: row.get("group_seq"), epoch: row.get("epoch"), duplicate: true }));
    }
    let member: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM conversation_device_intervals WHERE conversation_id=? AND device_id=? AND left_seq IS NULL")
        .bind(&id).bind(&auth.device_id).fetch_one(&mut *tx).await.map_err(internal)?;
    if member != 1 {
        return Err(AppError::Forbidden);
    }
    let updated = sqlx::query("UPDATE conversations SET next_group_seq=next_group_seq+1 WHERE id=? AND current_epoch=? RETURNING next_group_seq-1")
        .bind(&id).bind(req.epoch).fetch_optional(&mut *tx).await.map_err(internal)?;
    let group_seq: i64 = updated
        .ok_or_else(|| AppError::Conflict("epoch conflict".into()))?
        .get(0);
    let event_id = Uuid::new_v4().to_string();
    let inserted = sqlx::query("INSERT INTO events(event_id,conversation_id,group_seq,epoch,kind,sender_device_id,client_message_id,mls_blob,created_at) VALUES (?,?,?,?,'application',?,?,?,?) RETURNING server_seq")
        .bind(&event_id).bind(&id).bind(group_seq).bind(req.epoch).bind(&auth.device_id).bind(&req.client_message_id).bind(blob).bind(now())
        .fetch_one(&mut *tx).await.map_err(internal)?;
    let server_seq: i64 = inserted.get("server_seq");
    tx.commit().await.map_err(internal)?;
    audit(
        "message.accepted",
        Some(&auth.device_id),
        Some(&id),
        "success",
    );
    let _ = state
        .notifications
        .send(ServerNotification::Events(server_seq));
    Ok(Json(AcceptedEvent {
        event_id,
        server_seq,
        group_seq,
        epoch: req.epoch,
        duplicate: false,
    }))
}

#[derive(sqlx::FromRow)]
struct GroupCallRow {
    id: String,
    conversation_id: String,
    room_name: String,
    state: String,
    started_by_device_id: String,
    mls_epoch: i64,
    key_generation: i64,
    created_at: i64,
    ended_at: Option<i64>,
}

impl GroupCallRow {
    fn view(&self) -> GroupCallView {
        GroupCallView {
            id: self.id.clone(),
            conversation_id: self.conversation_id.clone(),
            state: self.state.clone(),
            started_by_device_id: self.started_by_device_id.clone(),
            mls_epoch: self.mls_epoch,
            key_generation: self.key_generation,
            created_at: self.created_at,
            ended_at: self.ended_at,
        }
    }
}

const GROUP_CALL_SELECT: &str = "SELECT id,conversation_id,room_name,state,started_by_device_id,mls_epoch,key_generation,created_at,ended_at FROM group_calls";

fn require_sfu(state: &AppState) -> AppResult<&SfuConfig> {
    state
        .sfu
        .as_deref()
        .ok_or_else(|| AppError::Conflict("group calling is not configured on this server".into()))
}

fn livekit_join_token(
    sfu: &SfuConfig,
    call: &GroupCallRow,
    device_id: &str,
    device_name: &str,
    expires_at: i64,
) -> AppResult<String> {
    let header = URL_SAFE_NO_PAD.encode(br#"{"alg":"HS256","typ":"JWT"}"#);
    let claims = LiveKitClaims {
        iss: &sfu.api_key,
        sub: device_id,
        name: device_name,
        metadata: serde_json::to_string(&serde_json::json!({
            "dodomls_call_id": call.id,
            "dodomls_conversation_id": call.conversation_id,
            "dodomls_mls_epoch": call.mls_epoch,
            "dodomls_key_generation": call.key_generation,
            "sframe_e2ee": true
        }))
        .map_err(internal)?,
        nbf: now() - 5,
        exp: expires_at,
        video: LiveKitVideoGrant {
            room_join: true,
            room: &call.room_name,
            can_publish: true,
            can_subscribe: true,
            can_publish_data: false,
        },
    };
    let payload = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims).map_err(internal)?);
    let signing_input = format!("{header}.{payload}");
    let mut mac = <HmacSha256 as Mac>::new_from_slice(sfu.api_secret.as_bytes())
        .map_err(|_| AppError::Internal(anyhow::anyhow!("invalid LiveKit API secret")))?;
    mac.update(signing_input.as_bytes());
    Ok(format!(
        "{signing_input}.{}",
        URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes())
    ))
}

async fn start_group_call(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(conversation_id): Path<String>,
    Json(req): Json<StartGroupCallRequest>,
) -> AppResult<Json<GroupCallView>> {
    require_sfu(&state)?;
    let auth = authenticate(&state, &headers).await?;
    ensure_delivery_allowed(&state, &auth.device_id).await?;
    Uuid::parse_str(&req.request_id)
        .map_err(|_| AppError::Invalid("request_id must be UUID".into()))?;
    let mut tx = state
        .pool
        .begin_with("BEGIN IMMEDIATE")
        .await
        .map_err(internal)?;
    if let Some(existing) = sqlx::query_as::<_, GroupCallRow>(&format!(
        "{GROUP_CALL_SELECT} WHERE started_by_device_id=? AND request_id=?"
    ))
    .bind(&auth.device_id)
    .bind(&req.request_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(internal)?
    {
        if existing.conversation_id != conversation_id {
            return Err(AppError::Conflict(
                "request_id was already used for another conversation".into(),
            ));
        }
        return Ok(Json(existing.view()));
    }
    let row = sqlx::query("SELECT c.kind,c.current_epoch FROM conversations c JOIN conversation_device_intervals i ON i.conversation_id=c.id AND i.device_id=? AND i.left_seq IS NULL WHERE c.id=?")
        .bind(&auth.device_id).bind(&conversation_id).fetch_optional(&mut *tx).await.map_err(internal)?.ok_or(AppError::Forbidden)?;
    if row.get::<String, _>("kind") != "group" {
        return Err(AppError::Invalid(
            "group calls require a group conversation".into(),
        ));
    }
    if let Some(active) = sqlx::query_as::<_, GroupCallRow>(&format!(
        "{GROUP_CALL_SELECT} WHERE conversation_id=? AND state='active'"
    ))
    .bind(&conversation_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(internal)?
    {
        return Ok(Json(active.view()));
    }
    let call_id = Uuid::new_v4().to_string();
    let room_name = format!("dodomls-{call_id}");
    let created_at = now();
    let epoch: i64 = row.get("current_epoch");
    sqlx::query("INSERT INTO group_calls(id,conversation_id,request_id,room_name,state,started_by_device_id,mls_epoch,key_generation,created_at) VALUES (?,?,?,?,'active',?,?,0,?)")
        .bind(&call_id).bind(&conversation_id).bind(&req.request_id).bind(room_name)
        .bind(&auth.device_id).bind(epoch).bind(created_at).execute(&mut *tx).await.map_err(internal)?;
    tx.commit().await.map_err(internal)?;
    audit(
        "call.started",
        Some(&auth.device_id),
        Some(&call_id),
        "success",
    );
    let _ = state.notifications.send(ServerNotification::CallsChanged);
    Ok(Json(GroupCallView {
        id: call_id,
        conversation_id,
        state: "active".into(),
        started_by_device_id: auth.device_id,
        mls_epoch: epoch,
        key_generation: 0,
        created_at,
        ended_at: None,
    }))
}

async fn active_group_call(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(conversation_id): Path<String>,
) -> AppResult<Json<Option<GroupCallView>>> {
    let auth = authenticate(&state, &headers).await?;
    let member: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM conversation_device_intervals WHERE conversation_id=? AND device_id=? AND left_seq IS NULL)")
        .bind(&conversation_id).bind(&auth.device_id).fetch_one(&state.pool).await.map_err(internal)?;
    if !member {
        return Err(AppError::Forbidden);
    }
    let call = sqlx::query_as::<_, GroupCallRow>(&format!(
        "{GROUP_CALL_SELECT} WHERE conversation_id=? AND state='active'"
    ))
    .bind(conversation_id)
    .fetch_optional(&state.pool)
    .await
    .map_err(internal)?;
    Ok(Json(call.map(|call| call.view())))
}

async fn join_group_call(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(call_id): Path<String>,
) -> AppResult<Json<GroupCallJoin>> {
    let sfu = require_sfu(&state)?;
    let auth = authenticate(&state, &headers).await?;
    ensure_delivery_allowed(&state, &auth.device_id).await?;
    let mut tx = state
        .pool
        .begin_with("BEGIN IMMEDIATE")
        .await
        .map_err(internal)?;
    let call = sqlx::query_as::<_, GroupCallRow>(&format!(
        "{GROUP_CALL_SELECT} WHERE id=? AND state='active'"
    ))
    .bind(&call_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(internal)?
    .ok_or(AppError::NotFound)?;
    let member = sqlx::query("SELECT i.leaf_index,d.name,c.current_epoch FROM conversation_device_intervals i JOIN devices d ON d.id=i.device_id JOIN conversations c ON c.id=i.conversation_id WHERE i.conversation_id=? AND i.device_id=? AND i.left_seq IS NULL")
        .bind(&call.conversation_id).bind(&auth.device_id).fetch_optional(&mut *tx).await.map_err(internal)?.ok_or(AppError::Forbidden)?;
    let current_epoch: i64 = member.get("current_epoch");
    if current_epoch != call.mls_epoch {
        return Err(AppError::Conflict(
            "call key generation is waiting for the MLS Commit".into(),
        ));
    }
    let leaf_index: i64 = member.get("leaf_index");
    if !(0..3000).contains(&leaf_index) {
        return Err(AppError::Conflict(
            "device has no valid MLS leaf index".into(),
        ));
    }
    let expires_at = now() + SFU_TOKEN_SECONDS;
    let token = livekit_join_token(
        sfu,
        &call,
        &auth.device_id,
        member.get::<String, _>("name").as_str(),
        expires_at,
    )?;
    let join_generation: i64 = sqlx::query_scalar("INSERT INTO group_call_credentials(call_id,device_id,key_generation,join_generation,token_expires_at,issued_at,left_at) VALUES (?,?,?,0,?,?,NULL) ON CONFLICT(call_id,device_id) DO UPDATE SET key_generation=excluded.key_generation,join_generation=group_call_credentials.join_generation+1,token_expires_at=excluded.token_expires_at,issued_at=excluded.issued_at,left_at=NULL RETURNING join_generation")
        .bind(&call.id).bind(&auth.device_id).bind(call.key_generation).bind(expires_at).bind(now()).fetch_one(&mut *tx).await.map_err(internal)?;
    tx.commit().await.map_err(internal)?;
    let kid = ((join_generation as u64) << (SFRAME_SENDER_BITS + SFRAME_EPOCH_BITS))
        | ((leaf_index as u64) << SFRAME_EPOCH_BITS)
        | ((call.mls_epoch as u64) & ((1_u64 << SFRAME_EPOCH_BITS) - 1));
    Ok(Json(GroupCallJoin {
        call: call.view(),
        sfu_url: sfu.url.clone(),
        sfu_token: token,
        token_expires_at: expires_at,
        sframe_exporter_label: SFRAME_EXPORTER_LABEL.into(),
        sframe_exporter_context: STANDARD.encode(call.id.as_bytes()),
        sframe_exporter_length: SFRAME_EXPORTER_LENGTH,
        sframe_epoch_bits: SFRAME_EPOCH_BITS,
        sframe_sender_bits: SFRAME_SENDER_BITS,
        sframe_join_generation: join_generation,
        sframe_sender_index: leaf_index,
        sframe_kid: kid,
    }))
}

async fn leave_group_call(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(call_id): Path<String>,
) -> AppResult<StatusCode> {
    let auth = authenticate(&state, &headers).await?;
    let changed = sqlx::query(
        "UPDATE group_call_credentials SET left_at=COALESCE(left_at,?) WHERE call_id=? AND device_id=?",
    )
    .bind(now())
    .bind(call_id)
    .bind(auth.device_id)
    .execute(&state.pool)
    .await
    .map_err(internal)?;
    if changed.rows_affected() == 0 {
        return Err(AppError::NotFound);
    }
    Ok(StatusCode::NO_CONTENT)
}

async fn end_group_call(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(call_id): Path<String>,
) -> AppResult<StatusCode> {
    let auth = authenticate(&state, &headers).await?;
    let mut tx = state
        .pool
        .begin_with("BEGIN IMMEDIATE")
        .await
        .map_err(internal)?;
    let allowed: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM group_calls g JOIN conversation_roles r ON r.conversation_id=g.conversation_id WHERE g.id=? AND g.state='active' AND r.account_id=? AND r.state='active' AND (g.started_by_device_id=? OR r.role='owner'))")
        .bind(&call_id).bind(&auth.account_id).bind(&auth.device_id).fetch_one(&mut *tx).await.map_err(internal)?;
    if !allowed {
        return Err(AppError::Forbidden);
    }
    sqlx::query("UPDATE group_calls SET state='ended',ended_at=? WHERE id=? AND state='active'")
        .bind(now())
        .bind(&call_id)
        .execute(&mut *tx)
        .await
        .map_err(internal)?;
    sqlx::query("UPDATE group_call_credentials SET left_at=COALESCE(left_at,?) WHERE call_id=?")
        .bind(now())
        .bind(&call_id)
        .execute(&mut *tx)
        .await
        .map_err(internal)?;
    tx.commit().await.map_err(internal)?;
    audit(
        "call.ended",
        Some(&auth.device_id),
        Some(&call_id),
        "success",
    );
    let _ = state.notifications.send(ServerNotification::CallsChanged);
    Ok(StatusCode::NO_CONTENT)
}

async fn create_attachment(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(conversation_id): Path<String>,
    Json(req): Json<CreateAttachmentRequest>,
) -> AppResult<Json<CreateAttachmentResponse>> {
    let auth = authenticate(&state, &headers).await?;
    ensure_delivery_allowed(&state, &auth.device_id).await?;
    Uuid::parse_str(&conversation_id)
        .map_err(|_| AppError::Invalid("conversation id must be UUID".into()))?;
    Uuid::parse_str(&req.request_id)
        .map_err(|_| AppError::Invalid("request_id must be UUID".into()))?;
    if req.plaintext_size == 0 || req.plaintext_size > MAX_ATTACHMENT_BYTES {
        return Err(AppError::Invalid(
            "attachment size must be between 1 byte and 500 MiB".into(),
        ));
    }
    let expected_chunks = req
        .plaintext_size
        .div_ceil(ATTACHMENT_CHUNK_PLAINTEXT_BYTES as u64);
    let expected_ciphertext = req
        .plaintext_size
        .checked_add(expected_chunks * ATTACHMENT_TAG_BYTES as u64)
        .ok_or_else(|| AppError::Invalid("attachment size overflow".into()))?;
    if u64::from(req.chunk_count) != expected_chunks || req.ciphertext_size != expected_ciphertext {
        return Err(AppError::Invalid(
            "chunk_count or ciphertext_size does not match the attachment size".into(),
        ));
    }
    let mut tx = state
        .pool
        .begin_with("BEGIN IMMEDIATE")
        .await
        .map_err(internal)?;
    if let Some(existing) = sqlx::query("SELECT id,conversation_id,plaintext_size,ciphertext_size,chunk_count,expires_at FROM attachments WHERE creator_device_id=? AND request_id=?")
        .bind(&auth.device_id).bind(&req.request_id).fetch_optional(&mut *tx).await.map_err(internal)? {
        if existing.get::<String, _>("conversation_id") != conversation_id
            || existing.get::<i64, _>("plaintext_size") != req.plaintext_size as i64
            || existing.get::<i64, _>("ciphertext_size") != req.ciphertext_size as i64
            || existing.get::<i64, _>("chunk_count") != i64::from(req.chunk_count)
        {
            return Err(AppError::Conflict(
                "attachment request_id was already used with different metadata".into(),
            ));
        }
        return Ok(Json(CreateAttachmentResponse {
            attachment_id: existing.get("id"),
            chunk_size: ATTACHMENT_CHUNK_PLAINTEXT_BYTES,
            expires_at: existing.get("expires_at"),
        }));
    }
    let member: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM conversation_device_intervals WHERE conversation_id=? AND device_id=? AND left_seq IS NULL")
        .bind(&conversation_id).bind(&auth.device_id).fetch_one(&mut *tx).await.map_err(internal)?;
    if member != 1 {
        return Err(AppError::Forbidden);
    }
    let account_bytes: i64 = sqlx::query_scalar("SELECT COALESCE(SUM(a.plaintext_size),0) FROM attachments a JOIN devices d ON d.id=a.creator_device_id WHERE d.account_id=? AND a.expires_at>?")
        .bind(&auth.account_id).bind(now()).fetch_one(&mut *tx).await.map_err(internal)?;
    if account_bytes.saturating_add(req.plaintext_size as i64) > 2 * 1024 * 1024 * 1024_i64 {
        return Err(AppError::Conflict(
            "account attachment quota exceeded".into(),
        ));
    }
    let attachment_id = Uuid::new_v4().to_string();
    let expires_at = now() + 86_400;
    sqlx::query("INSERT INTO attachments(id,request_id,conversation_id,creator_device_id,plaintext_size,ciphertext_size,chunk_count,state,created_at,expires_at) VALUES (?,?,?,?,?,?,?,'uploading',?,?)")
        .bind(&attachment_id).bind(&req.request_id).bind(&conversation_id).bind(&auth.device_id)
        .bind(req.plaintext_size as i64).bind(req.ciphertext_size as i64)
        .bind(i64::from(req.chunk_count)).bind(now()).bind(expires_at)
        .execute(&mut *tx).await.map_err(internal)?;
    tx.commit().await.map_err(internal)?;
    audit(
        "attachment.created",
        Some(&auth.device_id),
        Some(&attachment_id),
        "success",
    );
    Ok(Json(CreateAttachmentResponse {
        attachment_id,
        chunk_size: ATTACHMENT_CHUNK_PLAINTEXT_BYTES,
        expires_at,
    }))
}

async fn upload_attachment_chunk(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((attachment_id, index)): Path<(String, u32)>,
    body: Bytes,
) -> AppResult<StatusCode> {
    let auth = authenticate(&state, &headers).await?;
    ensure_delivery_allowed(&state, &auth.device_id).await?;
    Uuid::parse_str(&attachment_id)
        .map_err(|_| AppError::Invalid("attachment id must be UUID".into()))?;
    if body.len() <= ATTACHMENT_TAG_BYTES || body.len() > MAX_ATTACHMENT_CHUNK_BYTES {
        return Err(AppError::Invalid("attachment chunk size is invalid".into()));
    }
    let supplied_hash = headers
        .get("x-chunk-sha256")
        .and_then(|value| value.to_str().ok())
        .ok_or_else(|| AppError::Invalid("x-chunk-sha256 is required".into()))?;
    let actual_hash = hex_digest(&body);
    if supplied_hash != actual_hash {
        return Err(AppError::Invalid(
            "attachment chunk SHA-256 mismatch".into(),
        ));
    }
    let mut tx = state
        .pool
        .begin_with("BEGIN IMMEDIATE")
        .await
        .map_err(internal)?;
    let row = sqlx::query("SELECT creator_device_id,state,chunk_count FROM attachments WHERE id=?")
        .bind(&attachment_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(internal)?
        .ok_or(AppError::NotFound)?;
    if row.get::<String, _>("creator_device_id") != auth.device_id {
        return Err(AppError::Forbidden);
    }
    if i64::from(index) >= row.get::<i64, _>("chunk_count") {
        return Err(AppError::Invalid(
            "attachment chunk index is out of range".into(),
        ));
    }
    if let Some(existing) = sqlx::query("SELECT sha256,ciphertext_size FROM attachment_chunks WHERE attachment_id=? AND chunk_index=?")
        .bind(&attachment_id).bind(i64::from(index)).fetch_optional(&mut *tx).await.map_err(internal)? {
        if existing.get::<String, _>("sha256") != actual_hash
            || existing.get::<i64, _>("ciphertext_size") != body.len() as i64
        {
            return Err(AppError::Conflict("chunk index was already uploaded with different content".into()));
        }
        return Ok(StatusCode::NO_CONTENT);
    }
    if row.get::<String, _>("state") != "uploading" {
        return Err(AppError::Conflict(
            "attachment upload is already complete".into(),
        ));
    }
    let directory = attachment_directory(&state.attachment_dir, &attachment_id);
    tokio::fs::create_dir_all(&directory)
        .await
        .map_err(internal)?;
    let target = attachment_chunk_path(&state.attachment_dir, &attachment_id, index);
    let temporary = directory.join(format!(".chunk-{index:06}-{}", Uuid::new_v4()));
    if let Err(error) = tokio::fs::write(&temporary, &body).await {
        return Err(internal(error));
    }
    if let Err(error) = tokio::fs::rename(&temporary, &target).await {
        let _ = tokio::fs::remove_file(&temporary).await;
        return Err(internal(error));
    }
    if let Err(error) = sqlx::query("INSERT INTO attachment_chunks(attachment_id,chunk_index,ciphertext_size,sha256,created_at) VALUES (?,?,?,?,?)")
        .bind(&attachment_id).bind(i64::from(index)).bind(body.len() as i64)
        .bind(&actual_hash).bind(now()).execute(&mut *tx).await {
        let _ = tokio::fs::remove_file(&target).await;
        return Err(internal(error));
    }
    tx.commit().await.map_err(internal)?;
    Ok(StatusCode::NO_CONTENT)
}

async fn complete_attachment(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(attachment_id): Path<String>,
    Json(req): Json<CompleteAttachmentRequest>,
) -> AppResult<Json<AttachmentManifest>> {
    let auth = authenticate(&state, &headers).await?;
    Uuid::parse_str(&attachment_id)
        .map_err(|_| AppError::Invalid("attachment id must be UUID".into()))?;
    let computed_manifest = attachment_manifest_hash(&req.chunk_hashes)?;
    if computed_manifest != req.manifest_hash {
        return Err(AppError::Invalid(
            "attachment manifest hash mismatch".into(),
        ));
    }
    let mut tx = state
        .pool
        .begin_with("BEGIN IMMEDIATE")
        .await
        .map_err(internal)?;
    let row = sqlx::query("SELECT conversation_id,creator_device_id,plaintext_size,ciphertext_size,chunk_count,state,manifest_hash,expires_at FROM attachments WHERE id=?")
        .bind(&attachment_id).fetch_optional(&mut *tx).await.map_err(internal)?
        .ok_or(AppError::NotFound)?;
    if row.get::<String, _>("creator_device_id") != auth.device_id {
        return Err(AppError::Forbidden);
    }
    let chunk_count = row.get::<i64, _>("chunk_count") as usize;
    if req.chunk_hashes.len() != chunk_count {
        return Err(AppError::Invalid(
            "attachment manifest chunk count mismatch".into(),
        ));
    }
    let chunks = sqlx::query("SELECT chunk_index,ciphertext_size,sha256 FROM attachment_chunks WHERE attachment_id=? ORDER BY chunk_index")
        .bind(&attachment_id).fetch_all(&mut *tx).await.map_err(internal)?;
    let stored_hashes: Vec<String> = chunks.iter().map(|chunk| chunk.get("sha256")).collect();
    let stored_bytes: i64 = chunks
        .iter()
        .map(|chunk| chunk.get::<i64, _>("ciphertext_size"))
        .sum();
    if stored_hashes != req.chunk_hashes
        || stored_bytes != row.get::<i64, _>("ciphertext_size")
        || chunks
            .iter()
            .enumerate()
            .any(|(position, chunk)| chunk.get::<i64, _>("chunk_index") != position as i64)
    {
        return Err(AppError::Conflict(
            "uploaded chunks do not match the manifest".into(),
        ));
    }
    let state_value: String = row.get("state");
    let existing_manifest: Option<String> = row.get("manifest_hash");
    if state_value == "complete" && existing_manifest.as_deref() != Some(&req.manifest_hash) {
        return Err(AppError::Conflict(
            "attachment was already completed with another manifest".into(),
        ));
    }
    sqlx::query("UPDATE attachments SET state='complete',manifest_hash=?,completed_at=COALESCE(completed_at,?) WHERE id=?")
        .bind(&req.manifest_hash).bind(now()).bind(&attachment_id)
        .execute(&mut *tx).await.map_err(internal)?;
    inject_fault(&state, "attachment.complete.after_update")?;
    tx.commit().await.map_err(internal)?;
    inject_fault(&state, "attachment.complete.after_commit")?;
    audit(
        "attachment.completed",
        Some(&auth.device_id),
        Some(&attachment_id),
        "success",
    );
    Ok(Json(AttachmentManifest {
        attachment_id,
        conversation_id: row.get("conversation_id"),
        plaintext_size: row.get::<i64, _>("plaintext_size") as u64,
        ciphertext_size: row.get::<i64, _>("ciphertext_size") as u64,
        chunk_size: ATTACHMENT_CHUNK_PLAINTEXT_BYTES,
        chunk_hashes: req.chunk_hashes,
        manifest_hash: req.manifest_hash,
        expires_at: row.get("expires_at"),
    }))
}

async fn reference_attachment(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(attachment_id): Path<String>,
) -> AppResult<StatusCode> {
    let auth = authenticate(&state, &headers).await?;
    Uuid::parse_str(&attachment_id)
        .map_err(|_| AppError::Invalid("attachment id must be UUID".into()))?;
    let updated = sqlx::query("UPDATE attachments SET referenced_at=COALESCE(referenced_at,?),expires_at=MAX(expires_at,?) WHERE id=? AND creator_device_id=? AND state='complete'")
        .bind(now()).bind(now() + 30 * 86_400).bind(&attachment_id).bind(&auth.device_id)
        .execute(&state.pool).await.map_err(internal)?;
    if updated.rows_affected() != 1 {
        return Err(AppError::NotFound);
    }
    Ok(StatusCode::NO_CONTENT)
}

async fn attachment_for_member(
    state: &AppState,
    auth: &AuthenticatedDevice,
    attachment_id: &str,
) -> AppResult<sqlx::sqlite::SqliteRow> {
    ensure_delivery_allowed(state, &auth.device_id).await?;
    sqlx::query("SELECT a.id,a.conversation_id,a.plaintext_size,a.ciphertext_size,a.chunk_count,a.manifest_hash,a.expires_at FROM attachments a JOIN conversation_device_intervals i ON i.conversation_id=a.conversation_id AND i.device_id=? AND i.left_seq IS NULL WHERE a.id=? AND a.state='complete' AND a.expires_at>?")
        .bind(&auth.device_id).bind(attachment_id).bind(now())
        .fetch_optional(&state.pool).await.map_err(internal)?.ok_or(AppError::NotFound)
}

async fn get_attachment_manifest(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(attachment_id): Path<String>,
) -> AppResult<Json<AttachmentManifest>> {
    let auth = authenticate(&state, &headers).await?;
    Uuid::parse_str(&attachment_id)
        .map_err(|_| AppError::Invalid("attachment id must be UUID".into()))?;
    let row = attachment_for_member(&state, &auth, &attachment_id).await?;
    let hashes: Vec<String> = sqlx::query_scalar(
        "SELECT sha256 FROM attachment_chunks WHERE attachment_id=? ORDER BY chunk_index",
    )
    .bind(&attachment_id)
    .fetch_all(&state.pool)
    .await
    .map_err(internal)?;
    Ok(Json(AttachmentManifest {
        attachment_id,
        conversation_id: row.get("conversation_id"),
        plaintext_size: row.get::<i64, _>("plaintext_size") as u64,
        ciphertext_size: row.get::<i64, _>("ciphertext_size") as u64,
        chunk_size: ATTACHMENT_CHUNK_PLAINTEXT_BYTES,
        chunk_hashes: hashes,
        manifest_hash: row.get("manifest_hash"),
        expires_at: row.get("expires_at"),
    }))
}

async fn download_attachment_chunk(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((attachment_id, index)): Path<(String, u32)>,
) -> AppResult<Response> {
    let auth = authenticate(&state, &headers).await?;
    Uuid::parse_str(&attachment_id)
        .map_err(|_| AppError::Invalid("attachment id must be UUID".into()))?;
    let row = attachment_for_member(&state, &auth, &attachment_id).await?;
    if i64::from(index) >= row.get::<i64, _>("chunk_count") {
        return Err(AppError::NotFound);
    }
    let expected_hash: String = sqlx::query_scalar(
        "SELECT sha256 FROM attachment_chunks WHERE attachment_id=? AND chunk_index=?",
    )
    .bind(&attachment_id)
    .bind(i64::from(index))
    .fetch_optional(&state.pool)
    .await
    .map_err(internal)?
    .ok_or(AppError::NotFound)?;
    let bytes = tokio::fs::read(attachment_chunk_path(
        &state.attachment_dir,
        &attachment_id,
        index,
    ))
    .await
    .map_err(internal)?;
    if hex_digest(&bytes) != expected_hash {
        tracing::error!(attachment = %audit_subject(&attachment_id), index, "stored attachment chunk failed integrity check");
        return Err(AppError::Internal(anyhow::anyhow!(
            "stored attachment chunk is corrupt"
        )));
    }
    Ok((
        [
            (header::CONTENT_TYPE, "application/octet-stream"),
            (header::CONTENT_LENGTH, &bytes.len().to_string()),
            (
                header::HeaderName::from_static("x-chunk-sha256"),
                expected_hash.as_str(),
            ),
        ],
        bytes,
    )
        .into_response())
}

async fn list_welcomes(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> AppResult<Json<Vec<WelcomeView>>> {
    let auth = authenticate(&state, &headers).await?;
    let rows = sqlx::query("SELECT id,conversation_id,event_id,welcome_blob,created_at FROM welcomes WHERE target_device_id=? AND consumed_at IS NULL ORDER BY created_at LIMIT 100")
        .bind(auth.device_id).fetch_all(&state.pool).await.map_err(internal)?;
    let values = rows
        .into_iter()
        .map(|row| WelcomeView {
            id: row.get("id"),
            conversation_id: row.get("conversation_id"),
            event_id: row.get("event_id"),
            welcome_blob: STANDARD.encode(row.get::<Vec<u8>, _>("welcome_blob")),
            created_at: row.get("created_at"),
        })
        .collect();
    Ok(Json(values))
}

async fn ack_welcome(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> AppResult<StatusCode> {
    let auth = authenticate(&state, &headers).await?;
    let mut tx = state
        .pool
        .begin_with("BEGIN IMMEDIATE")
        .await
        .map_err(internal)?;
    let conversation_id: String = sqlx::query_scalar(
        "SELECT conversation_id FROM welcomes WHERE id=? AND target_device_id=?",
    )
    .bind(&id)
    .bind(&auth.device_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(internal)?
    .ok_or(AppError::NotFound)?;
    let result = sqlx::query(
        "UPDATE welcomes SET consumed_at=COALESCE(consumed_at,?) WHERE id=? AND target_device_id=?",
    )
    .bind(now())
    .bind(&id)
    .bind(&auth.device_id)
    .execute(&mut *tx)
    .await
    .map_err(internal)?;
    if result.rows_affected() != 1 {
        return Err(AppError::NotFound);
    }
    sqlx::query("UPDATE device_lifecycle_jobs SET state='completed',completed_at=COALESCE(completed_at,?),updated_at=?,last_error=NULL WHERE conversation_id=? AND device_id=? AND operation='add' AND state='welcome_pending'")
        .bind(now()).bind(now()).bind(conversation_id).bind(&auth.device_id).execute(&mut *tx).await.map_err(internal)?;
    let pending: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM device_lifecycle_jobs WHERE device_id=? AND operation='add' AND state IN ('pending','in_progress','welcome_pending','failed')")
        .bind(&auth.device_id).fetch_one(&mut *tx).await.map_err(internal)?;
    if pending == 0 {
        sqlx::query("UPDATE devices SET delivery_blocked_at=NULL,mls_removed_at=NULL WHERE id=? AND status='active'")
            .bind(&auth.device_id).execute(&mut *tx).await.map_err(internal)?;
    }
    tx.commit().await.map_err(internal)?;
    Ok(StatusCode::NO_CONTENT)
}

async fn list_events(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<EventsQuery>,
) -> AppResult<Json<EventsResponse>> {
    let auth = authenticate(&state, &headers).await?;
    ensure_delivery_allowed(&state, &auth.device_id).await?;
    let after = query.after.unwrap_or(0).max(0);
    let limit = query.limit.unwrap_or(100).clamp(1, 500);
    let rows = sqlx::query("SELECT DISTINCT e.server_seq,e.event_id,e.conversation_id,e.group_seq,e.epoch,e.kind,e.sender_device_id,sender.account_id AS sender_account_id,sender.name AS sender_device_name,e.client_message_id,e.mls_blob,e.created_at FROM events e JOIN devices sender ON sender.id=e.sender_device_id JOIN conversation_device_intervals i ON i.conversation_id=e.conversation_id AND i.device_id=? WHERE e.server_seq>? AND e.group_seq>=i.joined_seq AND (i.left_seq IS NULL OR e.group_seq<=i.left_seq) ORDER BY e.server_seq LIMIT ?")
        .bind(auth.device_id).bind(after).bind(limit).fetch_all(&state.pool).await.map_err(internal)?;
    let events: Vec<EventView> = rows
        .into_iter()
        .map(|row| EventView {
            server_seq: row.get("server_seq"),
            event_id: row.get("event_id"),
            conversation_id: row.get("conversation_id"),
            group_seq: row.get("group_seq"),
            epoch: row.get("epoch"),
            kind: row.get("kind"),
            sender_device_id: row.get("sender_device_id"),
            sender_account_id: row.get("sender_account_id"),
            sender_device_name: row.get("sender_device_name"),
            client_message_id: row.get("client_message_id"),
            mls_blob: STANDARD.encode(row.get::<Vec<u8>, _>("mls_blob")),
            created_at: row.get("created_at"),
        })
        .collect();
    let next_cursor = events.last().map(|e| e.server_seq).unwrap_or(after);
    Ok(Json(EventsResponse {
        events,
        next_cursor,
    }))
}

async fn ack_events(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<AckRequest>,
) -> AppResult<StatusCode> {
    let auth = authenticate(&state, &headers).await?;
    if req.server_seq < 0 {
        return Err(AppError::Invalid("server_seq must be non-negative".into()));
    }
    let max_seq: i64 = sqlx::query_scalar("SELECT COALESCE(MAX(server_seq),0) FROM events")
        .fetch_one(&state.pool)
        .await
        .map_err(internal)?;
    if req.server_seq > max_seq {
        return Err(AppError::Invalid(
            "server_seq is ahead of the server".into(),
        ));
    }
    let mut tx = state
        .pool
        .begin_with("BEGIN IMMEDIATE")
        .await
        .map_err(internal)?;
    sqlx::query("UPDATE device_global_cursors SET server_seq=MAX(server_seq,?),updated_at=? WHERE device_id=?")
        .bind(req.server_seq).bind(now()).bind(&auth.device_id).execute(&mut *tx).await.map_err(internal)?;
    sqlx::query("INSERT INTO device_conversation_cursors(device_id,conversation_id,group_seq,updated_at) SELECT ?,e.conversation_id,MAX(e.group_seq),? FROM events e JOIN conversation_device_intervals i ON i.conversation_id=e.conversation_id AND i.device_id=? WHERE e.server_seq<=? AND e.group_seq>=i.joined_seq AND (i.left_seq IS NULL OR e.group_seq<=i.left_seq) GROUP BY e.conversation_id ON CONFLICT(device_id,conversation_id) DO UPDATE SET group_seq=MAX(group_seq,excluded.group_seq),updated_at=excluded.updated_at")
        .bind(&auth.device_id).bind(now()).bind(&auth.device_id).bind(req.server_seq).execute(&mut *tx).await.map_err(internal)?;
    tx.commit().await.map_err(internal)?;
    Ok(StatusCode::NO_CONTENT)
}

async fn realtime(
    State(state): State<AppState>,
    headers: HeaderMap,
    ws: WebSocketUpgrade,
) -> AppResult<impl axum::response::IntoResponse> {
    let auth = authenticate(&state, &headers).await?;
    Ok(ws.on_upgrade(move |socket| {
        realtime_socket(socket, state.notifications.subscribe(), auth.device_id)
    }))
}

async fn realtime_socket(
    mut socket: WebSocket,
    mut notifications: broadcast::Receiver<ServerNotification>,
    device_id: String,
) {
    if socket
        .send(Message::Text("{\"type\":\"ready\"}".into()))
        .await
        .is_err()
    {
        return;
    }
    loop {
        tokio::select! {
            value = notifications.recv() => match value {
                Ok(ServerNotification::Events(server_seq)) => {
                    let text = format!("{{\"type\":\"events_available\",\"server_seq\":{server_seq}}}");
                    if socket.send(Message::Text(text.into())).await.is_err() { break; }
                }
                Ok(ServerNotification::CallsChanged) => {
                    if socket.send(Message::Text("{\"type\":\"calls_changed\"}".into())).await.is_err() { break; }
                }
                Err(broadcast::error::RecvError::Lagged(_)) => {
                    if socket.send(Message::Text("{\"type\":\"resync_required\"}".into())).await.is_err() { break; }
                }
                Err(broadcast::error::RecvError::Closed) => break,
            },
            message = socket.next() => match message {
                Some(Ok(Message::Ping(payload))) => { if socket.send(Message::Pong(payload)).await.is_err() { break; } }
                Some(Ok(Message::Close(_))) | None | Some(Err(_)) => break,
                _ => {}
            }
        }
    }
    tracing::debug!(%device_id, "websocket disconnected");
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::to_bytes;
    use ed25519_dalek::{Signer, SigningKey};
    use openmls_basic_credential::SignatureKeyPair;
    use openmls_rust_crypto::OpenMlsRustCrypto;
    use sqlx::Connection as _;
    use tls_codec::Serialize as _;
    use tower::ServiceExt;

    struct TestDevice {
        account_id: String,
        account_uuid: String,
        device_id: String,
        headers: HeaderMap,
        signer: SigningKey,
    }

    async fn test_state() -> AppState {
        let database_url = format!("sqlite:///tmp/dodomls-test-{}.db", Uuid::new_v4());
        let attachment_dir = PathBuf::from(format!("/tmp/dodomls-test-media-{}", Uuid::new_v4()));
        test_state_with_paths(&database_url, attachment_dir).await
    }

    async fn test_state_with_paths(database_url: &str, attachment_dir: PathBuf) -> AppState {
        let pool = dodomls_storage::connect(database_url).await.unwrap();
        let (notifications, _) = broadcast::channel(32);
        AppState {
            pool,
            account_pepper: Arc::from(b"test-only-pepper-that-is-at-least-32-bytes".as_slice()),
            notifications,
            mls_provider: Arc::new(OpenMlsRustCrypto::default()),
            rate_limiter: Arc::default(),
            metrics: Arc::default(),
            account_rate_limit_per_minute: 10_000,
            trusted_proxy_ips: Arc::default(),
            totp_encryption_key: Arc::new([42_u8; 32]),
            attachment_dir: Arc::new(attachment_dir),
            sfu: Some(Arc::new(SfuConfig {
                url: "wss://sfu.test.invalid".into(),
                api_key: "test-api-key".into(),
                api_secret: Zeroizing::new("test-api-secret-that-is-at-least-32-bytes".into()),
            })),
            fault_injection: None,
        }
    }

    async fn register(state: &AppState, name: &str) -> TestDevice {
        let Json(account) = create_account(State(state.clone())).await.unwrap();
        enroll_existing_account(state, &account.account_uuid, name).await
    }

    async fn enroll_existing_account(
        state: &AppState,
        account_uuid: &str,
        name: &str,
    ) -> TestDevice {
        let Json(challenge) = create_challenge(
            State(state.clone()),
            Json(CreateChallengeRequest {
                account_uuid: account_uuid.to_owned(),
            }),
        )
        .await
        .unwrap();
        let signer = SigningKey::generate(&mut OsRng);
        let challenge_bytes = STANDARD.decode(challenge.challenge).unwrap();
        let signature = signer.sign(&challenge_bytes);
        let Json(login) = complete_login(
            State(state.clone()),
            Json(CompleteLoginRequest {
                account_uuid: account_uuid.to_owned(),
                challenge_id: challenge.challenge_id,
                device_id: None,
                device_name: Some(name.into()),
                device_auth_public_key: STANDARD.encode(signer.verifying_key().as_bytes()),
                signature: STANDARD.encode(signature.to_bytes()),
                totp_code: None,
                recovery_code: None,
            }),
        )
        .await
        .unwrap();
        let mut headers = HeaderMap::new();
        headers.insert(
            http::header::AUTHORIZATION,
            format!("Bearer {}", login.access_token).parse().unwrap(),
        );
        let stored: Vec<u8> = sqlx::query_scalar("SELECT secret_hash FROM accounts WHERE id=?")
            .bind(&login.account_id)
            .fetch_one(&state.pool)
            .await
            .unwrap();
        assert_ne!(stored, account_uuid.as_bytes());
        TestDevice {
            account_id: login.account_id,
            account_uuid: account_uuid.to_owned(),
            device_id: login.device_id,
            headers,
            signer,
        }
    }

    async fn username(state: &AppState, device: &TestDevice, value: &str) {
        let _ = set_username(
            State(state.clone()),
            device.headers.clone(),
            Json(SetUsernameRequest {
                username: value.into(),
            }),
        )
        .await
        .unwrap();
    }

    fn mls_wire_messages(
        group_id: &str,
        target_device_id: &str,
    ) -> (String, String, String, String, String) {
        fn credential(
            provider: &OpenMlsRustCrypto,
            identity: &[u8],
        ) -> (CredentialWithKey, SignatureKeyPair) {
            let suite = Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519;
            let signer = SignatureKeyPair::new(suite.signature_algorithm()).unwrap();
            signer.store(provider.storage()).unwrap();
            let credential = CredentialWithKey {
                credential: BasicCredential::new(identity.to_vec()).into(),
                signature_key: signer.public().into(),
            };
            (credential, signer)
        }
        let alice_provider = OpenMlsRustCrypto::default();
        let bob_provider = OpenMlsRustCrypto::default();
        let (alice_credential, alice_signer) = credential(&alice_provider, b"alice");
        let (bob_credential, bob_signer) = credential(&bob_provider, target_device_id.as_bytes());
        let bob_kp = KeyPackage::builder()
            .build(
                Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519,
                &bob_provider,
                &bob_signer,
                bob_credential,
            )
            .unwrap();
        let reference = STANDARD.encode(
            bob_kp
                .key_package()
                .hash_ref(alice_provider.crypto())
                .unwrap()
                .as_slice(),
        );
        let config = MlsGroupCreateConfig::builder()
            .use_ratchet_tree_extension(true)
            .wire_format_policy(MIXED_PLAINTEXT_WIRE_FORMAT_POLICY)
            .build();
        let mut group = MlsGroup::new_with_group_id(
            &alice_provider,
            &alice_signer,
            &config,
            GroupId::from_slice(group_id.as_bytes()),
            alice_credential,
        )
        .unwrap();
        let (commit, welcome, _) = group
            .add_members(
                &alice_provider,
                &alice_signer,
                std::slice::from_ref(bob_kp.key_package()),
            )
            .unwrap();
        let commit = STANDARD.encode(commit.tls_serialize_detached().unwrap());
        let welcome = STANDARD.encode(welcome.tls_serialize_detached().unwrap());
        group.merge_pending_commit(&alice_provider).unwrap();
        let application_config = MlsGroupJoinConfig::builder()
            .use_ratchet_tree_extension(true)
            .wire_format_policy(MIXED_CIPHERTEXT_WIRE_FORMAT_POLICY)
            .build();
        group
            .set_configuration(alice_provider.storage(), &application_config)
            .unwrap();
        let message = group
            .create_message(&alice_provider, &alice_signer, b"encrypted text")
            .unwrap();
        let message = STANDARD.encode(message.tls_serialize_detached().unwrap());
        let membership_config = MlsGroupJoinConfig::builder()
            .use_ratchet_tree_extension(true)
            .wire_format_policy(MIXED_PLAINTEXT_WIRE_FORMAT_POLICY)
            .build();
        group
            .set_configuration(alice_provider.storage(), &membership_config)
            .unwrap();
        let (remove, _, _) = group
            .remove_members(&alice_provider, &alice_signer, &[LeafNodeIndex::new(1)])
            .unwrap();
        let remove = STANDARD.encode(remove.tls_serialize_detached().unwrap());
        (commit, welcome, message, reference, remove)
    }

    async fn insert_claimed_package(state: &AppState, device_id: &str, reference: &str) {
        sqlx::query("INSERT INTO key_packages(id,device_id,cipher_suite,ref_hash,blob,state,expires_at,claimed_at,created_at) VALUES (?,?,1,?,X'01','claimed',?,?,?)")
            .bind(Uuid::new_v4().to_string()).bind(device_id).bind(reference).bind(now()+3600).bind(now()).bind(now())
            .execute(&state.pool).await.unwrap();
    }

    fn key_package_blob(identity: &[u8]) -> String {
        let provider = OpenMlsRustCrypto::default();
        let suite = Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519;
        let signer = SignatureKeyPair::new(suite.signature_algorithm()).unwrap();
        signer.store(provider.storage()).unwrap();
        let credential = CredentialWithKey {
            credential: BasicCredential::new(identity.to_vec()).into(),
            signature_key: signer.public().into(),
        };
        let package = KeyPackage::builder()
            .build(suite, &provider, &signer, credential)
            .unwrap();
        STANDARD.encode(package.key_package().tls_serialize_detached().unwrap())
    }

    #[tokio::test]
    async fn key_package_must_be_signed_and_bound_to_device() {
        let state = test_state().await;
        let bob = register(&state, "Bob").await;
        let request = |blob| UploadKeyPackagesRequest {
            packages: vec![KeyPackageInput {
                cipher_suite: 1,
                expires_at: now() + 3600,
                blob,
            }],
        };
        let wrong = upload_key_packages(
            State(state.clone()),
            bob.headers.clone(),
            Json(request(key_package_blob(b"another-device"))),
        )
        .await;
        assert!(matches!(wrong, Err(AppError::Invalid(_))));
        upload_key_packages(
            State(state.clone()),
            bob.headers.clone(),
            Json(request(key_package_blob(bob.device_id.as_bytes()))),
        )
        .await
        .unwrap();
        let stored: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM device_mls_credentials WHERE device_id=?")
                .bind(bob.device_id)
                .fetch_one(&state.pool)
                .await
                .unwrap();
        assert_eq!(stored, 1);
        let Json(inventory) = key_package_inventory(State(state.clone()), bob.headers.clone())
            .await
            .unwrap();
        assert_eq!(inventory.available, 1);
        assert_eq!(inventory.usable, 0);
        assert_eq!(inventory.expiring_soon, 1);
        assert!(inventory.earliest_expires_at.is_some());
    }

    #[tokio::test]
    async fn concurrent_key_package_claim_has_exactly_one_winner() {
        let state = test_state().await;
        let alice = register(&state, "Alice").await;
        let bob = register(&state, "Bob").await;
        upload_key_packages(
            State(state.clone()),
            bob.headers.clone(),
            Json(UploadKeyPackagesRequest {
                packages: vec![KeyPackageInput {
                    cipher_suite: 1,
                    expires_at: now() + 3600,
                    blob: key_package_blob(bob.device_id.as_bytes()),
                }],
            }),
        )
        .await
        .unwrap();

        let mut tasks = Vec::new();
        for _ in 0..20 {
            let state = state.clone();
            let headers = alice.headers.clone();
            let account_id = bob.account_id.clone();
            tasks.push(tokio::spawn(async move {
                claim_key_packages(
                    State(state),
                    headers,
                    Json(ClaimKeyPackagesRequest {
                        account_ids: vec![account_id],
                        device_ids: vec![],
                    }),
                )
                .await
                .map(|Json(packages)| packages.len())
            }));
        }
        let mut claimed = 0;
        for task in tasks {
            claimed += task.await.unwrap().unwrap();
        }
        assert_eq!(claimed, 1);
    }

    #[tokio::test]
    async fn expired_key_packages_are_deleted_and_pending_intents_expire() {
        let state = test_state().await;
        let bob = register(&state, "Bob").await;
        let expired_intent = Uuid::new_v4().to_string();
        let active_intent = Uuid::new_v4().to_string();
        let conversation_id = Uuid::new_v4().to_string();
        sqlx::query("INSERT INTO conversations(id,kind,creator_device_id,created_at) VALUES (?,'direct',?,?)")
            .bind(&conversation_id)
            .bind(&bob.device_id)
            .bind(now())
            .execute(&state.pool)
            .await
            .unwrap();
        sqlx::query("INSERT INTO membership_intents(id,conversation_id,expected_epoch,actor_device_id,delta_json,state,expires_at,created_at) VALUES (?,?,0,?,'{}','pending',?,?)")
            .bind(&expired_intent)
            .bind(&conversation_id)
            .bind(&bob.device_id)
            .bind(now() - 1)
            .bind(now() - 600)
            .execute(&state.pool)
            .await
            .unwrap();
        sqlx::query("INSERT INTO membership_intents(id,conversation_id,expected_epoch,actor_device_id,delta_json,state,expires_at,created_at) VALUES (?,?,0,?,'{}','pending',?,?)")
            .bind(&active_intent)
            .bind(&conversation_id)
            .bind(&bob.device_id)
            .bind(now() + 600)
            .bind(now())
            .execute(&state.pool)
            .await
            .unwrap();
        for (state_name, expiry, intent_id) in [
            ("available", now() - 1, None),
            ("available", now() + 86400, None),
            ("claimed", now() + 86400, Some(expired_intent.as_str())),
            ("claimed", now() - 1, Some(active_intent.as_str())),
        ] {
            sqlx::query("INSERT INTO key_packages(id,device_id,cipher_suite,ref_hash,blob,state,expires_at,intent_id,created_at) VALUES (?,?,1,?,X'01',?,?,?,?)")
                .bind(Uuid::new_v4().to_string())
                .bind(&bob.device_id)
                .bind(Uuid::new_v4().to_string())
                .bind(state_name)
                .bind(expiry)
                .bind(intent_id)
                .bind(now())
                .execute(&state.pool)
                .await
                .unwrap();
        }
        let deleted = cleanup_expired_key_packages(&state.pool).await.unwrap();
        assert_eq!(deleted, 2);
        let remaining: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM key_packages")
            .fetch_one(&state.pool)
            .await
            .unwrap();
        assert_eq!(remaining, 2);
        let intent_state: String =
            sqlx::query_scalar("SELECT state FROM membership_intents WHERE id=?")
                .bind(expired_intent)
                .fetch_one(&state.pool)
                .await
                .unwrap();
        assert_eq!(intent_state, "expired");
    }

    #[test]
    fn fixed_window_rate_limiter_enforces_independent_buckets() {
        let limiter = RateLimiter::default();
        assert!(limiter.check("ip:one".into(), 2, 60));
        assert!(limiter.check("ip:one".into(), 2, 60));
        assert!(!limiter.check("ip:one".into(), 2, 60));
        assert!(limiter.check("ip:two".into(), 2, 60));
        assert!(limiter.check("disabled".into(), 0, 60));
    }

    #[tokio::test]
    async fn router_enforces_headers_auth_body_limit_and_ip_rate_limit() {
        let state = test_state().await;
        let app = router(state, 100);
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/v1/devices")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(response.headers()["x-content-type-options"], "nosniff");
        assert_eq!(response.headers()["x-frame-options"], "DENY");
        assert!(response.headers().contains_key("x-request-id"));

        let oversized = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/auth/uuid/challenge")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(vec![b'x'; 385 * 1024]))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(oversized.status(), StatusCode::PAYLOAD_TOO_LARGE);
        assert_eq!(oversized.headers()[header::CACHE_CONTROL], "no-store");

        for _ in 0..5 {
            let response = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/v1/accounts")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::OK);
        }
        let limited = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/accounts")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(limited.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(limited.headers()[header::RETRY_AFTER], "3600");
        assert_eq!(limited.headers()["x-frame-options"], "DENY");
        let body = to_bytes(limited.into_body(), 4096).await.unwrap();
        assert!(String::from_utf8_lossy(&body).contains("RATE_LIMITED"));
    }

    #[tokio::test]
    async fn totp_is_encrypted_required_rate_locked_and_recoverable() {
        let state = test_state().await;
        let device = register(&state, "TOTP device").await;
        username(&state, &device, "totp_user").await;
        let Json(setup) = setup_totp(State(state.clone()), device.headers.clone())
            .await
            .unwrap();
        assert!(setup.otpauth_uri.contains("digits=6"));
        let encrypted: Vec<u8> =
            sqlx::query_scalar("SELECT encrypted_secret FROM account_totp WHERE account_id=?")
                .bind(&device.account_id)
                .fetch_one(&state.pool)
                .await
                .unwrap();
        assert!(
            !encrypted
                .windows(setup.secret.len())
                .any(|window| window == setup.secret.as_bytes())
        );
        let mut secret = decrypt_totp_secret(&state, &encrypted).unwrap();
        let code = totp_code(&secret, now() / 30);
        secret.zeroize();
        let Json(confirmed) = confirm_totp(
            State(state.clone()),
            device.headers.clone(),
            Json(TotpCodeRequest { code: code.clone() }),
        )
        .await
        .unwrap();
        assert_eq!(confirmed.recovery_codes.len(), 10);
        sqlx::query("UPDATE account_totp SET last_accepted_step=NULL WHERE account_id=?")
            .bind(&device.account_id)
            .execute(&state.pool)
            .await
            .unwrap();

        let Json(challenge) = create_challenge(
            State(state.clone()),
            Json(CreateChallengeRequest {
                account_uuid: device.account_uuid.clone(),
            }),
        )
        .await
        .unwrap();
        assert!(challenge.totp_required);
        let challenge_bytes = STANDARD.decode(&challenge.challenge).unwrap();
        let signature = device.signer.sign(&challenge_bytes);
        let _ = complete_login(
            State(state.clone()),
            Json(CompleteLoginRequest {
                account_uuid: device.account_uuid.clone(),
                challenge_id: challenge.challenge_id,
                device_id: Some(device.device_id.clone()),
                device_name: None,
                device_auth_public_key: STANDARD.encode(device.signer.verifying_key().as_bytes()),
                signature: STANDARD.encode(signature.to_bytes()),
                totp_code: Some(code),
                recovery_code: None,
            }),
        )
        .await
        .unwrap();

        let Json(challenge) = create_challenge(
            State(state.clone()),
            Json(CreateChallengeRequest {
                account_uuid: device.account_uuid.clone(),
            }),
        )
        .await
        .unwrap();
        let challenge_bytes = STANDARD.decode(&challenge.challenge).unwrap();
        let signature = device.signer.sign(&challenge_bytes);
        for _ in 0..5 {
            let result = complete_login(
                State(state.clone()),
                Json(CompleteLoginRequest {
                    account_uuid: device.account_uuid.clone(),
                    challenge_id: challenge.challenge_id.clone(),
                    device_id: Some(device.device_id.clone()),
                    device_name: None,
                    device_auth_public_key: STANDARD
                        .encode(device.signer.verifying_key().as_bytes()),
                    signature: STANDARD.encode(signature.to_bytes()),
                    totp_code: Some("invalid".into()),
                    recovery_code: None,
                }),
            )
            .await;
            assert!(matches!(result, Err(AppError::Unauthorized)));
        }
        let locked_until: Option<i64> =
            sqlx::query_scalar("SELECT locked_until FROM account_totp WHERE account_id=?")
                .bind(&device.account_id)
                .fetch_one(&state.pool)
                .await
                .unwrap();
        assert!(locked_until.is_some_and(|value| value > now()));
        sqlx::query(
            "UPDATE account_totp SET locked_until=NULL,failed_attempts=0 WHERE account_id=?",
        )
        .bind(&device.account_id)
        .execute(&state.pool)
        .await
        .unwrap();
        disable_totp(
            State(state.clone()),
            device.headers.clone(),
            Json(TotpCodeRequest {
                code: confirmed.recovery_codes[0].clone(),
            }),
        )
        .await
        .unwrap();
        assert!(authenticate(&state, &device.headers).await.is_err());
    }

    #[tokio::test]
    async fn account_rejects_a_seventh_active_device() {
        let state = test_state().await;
        let first = register(&state, "First device").await;
        for number in 2..=7 {
            let Json(challenge) = create_challenge(
                State(state.clone()),
                Json(CreateChallengeRequest {
                    account_uuid: first.account_uuid.clone(),
                }),
            )
            .await
            .unwrap();
            let signer = SigningKey::generate(&mut OsRng);
            let signature = signer.sign(&STANDARD.decode(challenge.challenge).unwrap());
            let result = complete_login(
                State(state.clone()),
                Json(CompleteLoginRequest {
                    account_uuid: first.account_uuid.clone(),
                    challenge_id: challenge.challenge_id,
                    device_id: None,
                    device_name: Some(format!("Device {number}")),
                    device_auth_public_key: STANDARD.encode(signer.verifying_key().as_bytes()),
                    signature: STANDARD.encode(signature.to_bytes()),
                    totp_code: None,
                    recovery_code: None,
                }),
            )
            .await;
            if number <= 6 {
                let _ = result.unwrap();
            } else {
                assert!(matches!(result, Err(AppError::Conflict(_))));
            }
        }
        let active: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM devices WHERE account_id=? AND status='active'",
        )
        .bind(first.account_id)
        .fetch_one(&state.pool)
        .await
        .unwrap();
        assert_eq!(active, 6);
    }

    #[tokio::test]
    async fn server_rejects_a_501st_account() {
        let state = test_state().await;
        let mut tx = state.pool.begin_with("BEGIN IMMEDIATE").await.unwrap();
        for number in 0..500 {
            let account_id = Uuid::new_v4().to_string();
            sqlx::query("INSERT INTO accounts(id,secret_hash,created_at) VALUES (?,?,?)")
                .bind(&account_id)
                .bind(sha256(format!("account-{number}").as_bytes()).as_slice())
                .bind(now())
                .execute(&mut *tx)
                .await
                .unwrap();
        }
        tx.commit().await.unwrap();

        let result = create_account(State(state.clone())).await;
        assert!(
            matches!(result, Err(AppError::Conflict(message)) if message.contains("500 accounts"))
        );
        let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM accounts")
            .fetch_one(&state.pool)
            .await
            .unwrap();
        assert_eq!(count, 500);
    }

    #[tokio::test]
    async fn new_device_creates_500_idempotent_lifecycle_jobs_visible_over_http() {
        let state = test_state().await;
        let owner = register(&state, "Owner device").await;
        let mut tx = state.pool.begin_with("BEGIN IMMEDIATE").await.unwrap();
        for number in 0..500 {
            let conversation_id = Uuid::new_v4().to_string();
            sqlx::query("INSERT INTO conversations(id,kind,creator_device_id,name,created_at) VALUES (?,'group',?,?,?)")
                .bind(&conversation_id).bind(&owner.device_id).bind(format!("Group {number}")).bind(now()).execute(&mut *tx).await.unwrap();
            sqlx::query("INSERT INTO conversation_roles(conversation_id,account_id,role,state) VALUES (?,?,'owner','active')")
                .bind(&conversation_id).bind(&owner.account_id).execute(&mut *tx).await.unwrap();
            sqlx::query("INSERT INTO conversation_device_intervals(conversation_id,device_id,joined_seq,leaf_index) VALUES (?,?,0,0)")
                .bind(&conversation_id).bind(&owner.device_id).execute(&mut *tx).await.unwrap();
        }
        tx.commit().await.unwrap();

        let newcomer = enroll_existing_account(&state, &owner.account_uuid, "New device").await;
        let jobs: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM device_lifecycle_jobs WHERE device_id=? AND operation='add' AND state='pending'")
            .bind(&newcomer.device_id).fetch_one(&state.pool).await.unwrap();
        assert_eq!(jobs, 500);
        let blocked: Option<i64> =
            sqlx::query_scalar("SELECT delivery_blocked_at FROM devices WHERE id=?")
                .bind(&newcomer.device_id)
                .fetch_one(&state.pool)
                .await
                .unwrap();
        assert!(blocked.is_some());

        let app = router(state.clone(), 0);
        let response = app
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/v1/device-lifecycle/requests")
                    .header(
                        header::AUTHORIZATION,
                        owner.headers[header::AUTHORIZATION].clone(),
                    )
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = to_bytes(response.into_body(), 2 * 1024 * 1024)
            .await
            .unwrap();
        let jobs: Vec<serde_json::Value> = serde_json::from_slice(&body).unwrap();
        assert_eq!(jobs.len(), 500);
        let failed_job_id = jobs[0]["id"].as_str().unwrap().to_owned();
        update_lifecycle_job(
            State(state.clone()),
            owner.headers.clone(),
            Path(failed_job_id.clone()),
            Json(UpdateLifecycleJobRequest {
                state: "failed".into(),
                error: Some("injected per-conversation failure".into()),
            }),
        )
        .await
        .unwrap();
        let states: (i64, i64) = sqlx::query_as("SELECT SUM(state='failed'),SUM(state='pending') FROM device_lifecycle_jobs WHERE device_id=?")
            .bind(&newcomer.device_id).fetch_one(&state.pool).await.unwrap();
        assert_eq!(states, (1, 499));
        update_lifecycle_job(
            State(state.clone()),
            owner.headers.clone(),
            Path(failed_job_id),
            Json(UpdateLifecycleJobRequest {
                state: "pending".into(),
                error: None,
            }),
        )
        .await
        .unwrap();

        let Json(challenge) = create_challenge(
            State(state.clone()),
            Json(CreateChallengeRequest {
                account_uuid: newcomer.account_uuid.clone(),
            }),
        )
        .await
        .unwrap();
        let signature = newcomer
            .signer
            .sign(&STANDARD.decode(challenge.challenge).unwrap());
        let _ = complete_login(
            State(state.clone()),
            Json(CompleteLoginRequest {
                account_uuid: newcomer.account_uuid,
                challenge_id: challenge.challenge_id,
                device_id: Some(newcomer.device_id.clone()),
                device_name: None,
                device_auth_public_key: STANDARD.encode(newcomer.signer.verifying_key().as_bytes()),
                signature: STANDARD.encode(signature.to_bytes()),
                totp_code: None,
                recovery_code: None,
            }),
        )
        .await
        .unwrap();
        let jobs_after_relogin: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM device_lifecycle_jobs WHERE device_id=?")
                .bind(newcomer.device_id)
                .fetch_one(&state.pool)
                .await
                .unwrap();
        assert_eq!(jobs_after_relogin, 500);
    }

    #[tokio::test]
    async fn stale_device_is_delivery_blocked_and_gets_retryable_rejoin_work() {
        let state = test_state().await;
        let owner = register(&state, "Owner").await;
        let Json(conversation) = create_conversation(
            State(state.clone()),
            owner.headers.clone(),
            Json(CreateConversationRequest {
                kind: ConversationKind::Group,
                target_username: None,
                name: Some("Lifecycle group".into()),
            }),
        )
        .await
        .unwrap();
        let stale = enroll_existing_account(&state, &owner.account_uuid, "Stale").await;
        let mut tx = state.pool.begin_with("BEGIN IMMEDIATE").await.unwrap();
        sqlx::query("DELETE FROM device_lifecycle_jobs WHERE device_id=?")
            .bind(&stale.device_id)
            .execute(&mut *tx)
            .await
            .unwrap();
        sqlx::query("INSERT INTO conversation_device_intervals(conversation_id,device_id,joined_seq,leaf_index) VALUES (?,?,0,1)")
            .bind(&conversation.id).bind(&stale.device_id).execute(&mut *tx).await.unwrap();
        sqlx::query("UPDATE devices SET delivery_blocked_at=NULL,last_seen_at=? WHERE id=?")
            .bind(now() - 31 * 86_400)
            .bind(&stale.device_id)
            .execute(&mut *tx)
            .await
            .unwrap();
        tx.commit().await.unwrap();

        let report = run_maintenance(
            &state.pool,
            RetentionPolicy {
                message_seconds: 30 * 86_400,
                welcome_seconds: 86_400,
            },
        )
        .await
        .unwrap();
        assert_eq!(report.stale_devices, 1);
        let job: (String, String) = sqlx::query_as("SELECT operation,reason FROM device_lifecycle_jobs WHERE device_id=? AND conversation_id=?")
            .bind(&stale.device_id).bind(&conversation.id).fetch_one(&state.pool).await.unwrap();
        assert_eq!(job, ("remove".into(), "stale_device".into()));
        let result = list_events(
            State(state),
            stale.headers,
            Query(EventsQuery {
                after: Some(0),
                limit: Some(10),
            }),
        )
        .await;
        assert!(matches!(result, Err(AppError::Forbidden)));
    }

    #[tokio::test]
    async fn contacts_and_concurrent_direct_creation_are_idempotent() {
        let state = test_state().await;
        let alice = register(&state, "Alice").await;
        let bob = register(&state, "Bob").await;
        username(&state, &alice, "alice_user").await;
        username(&state, &bob, "bob_user").await;
        for (owner, target) in [(&alice, "bob_user"), (&bob, "alice_user")] {
            let mut tasks = Vec::new();
            for _ in 0..10 {
                let state = state.clone();
                let headers = owner.headers.clone();
                let target = target.to_owned();
                tasks.push(tokio::spawn(async move {
                    add_contact(
                        State(state),
                        headers,
                        Json(AddContactRequest {
                            username: target,
                            remark: "friend".into(),
                        }),
                    )
                    .await
                }));
            }
            for task in tasks {
                let _ = task.await.unwrap().unwrap();
            }
        }
        let contacts: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM contacts")
            .fetch_one(&state.pool)
            .await
            .unwrap();
        assert_eq!(contacts, 2);

        let mut tasks = Vec::new();
        for number in 0..20 {
            let state = state.clone();
            let (headers, target) = if number % 2 == 0 {
                (alice.headers.clone(), "bob_user")
            } else {
                (bob.headers.clone(), "alice_user")
            };
            tasks.push(tokio::spawn(async move {
                create_conversation(
                    State(state),
                    headers,
                    Json(CreateConversationRequest {
                        kind: ConversationKind::Direct,
                        target_username: Some(target.into()),
                        name: None,
                    }),
                )
                .await
            }));
        }
        let mut ids = HashSet::new();
        let mut created = 0;
        for task in tasks {
            let Json(conversation) = task.await.unwrap().unwrap();
            ids.insert(conversation.id);
            created += usize::from(conversation.created);
        }
        assert_eq!(ids.len(), 1);
        assert_eq!(created, 1);
        let pairs: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM direct_conversation_pairs")
            .fetch_one(&state.pool)
            .await
            .unwrap();
        assert_eq!(pairs, 1);
    }

    #[tokio::test]
    async fn concurrent_group_creation_produces_independent_owned_groups() {
        let state = test_state().await;
        let owner = register(&state, "Owner").await;
        let mut tasks = Vec::new();
        for number in 0..20 {
            let state = state.clone();
            let headers = owner.headers.clone();
            tasks.push(tokio::spawn(async move {
                create_conversation(
                    State(state),
                    headers,
                    Json(CreateConversationRequest {
                        kind: ConversationKind::Group,
                        target_username: None,
                        name: Some(format!("Concurrent group {number}")),
                    }),
                )
                .await
            }));
        }
        let mut ids = HashSet::new();
        for task in tasks {
            let Json(conversation) = task.await.unwrap().unwrap();
            assert!(conversation.created);
            ids.insert(conversation.id);
        }
        assert_eq!(ids.len(), 20);
        let owned: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM conversation_roles WHERE account_id=? AND role='owner' AND state='active'",
        )
        .bind(owner.account_id)
        .fetch_one(&state.pool)
        .await
        .unwrap();
        assert_eq!(owned, 20);
    }

    #[tokio::test]
    async fn router_blackbox_handles_concurrent_groups_and_repeated_contacts() {
        let state = test_state().await;
        let alice = register(&state, "Alice").await;
        let bob = register(&state, "Bob").await;
        username(&state, &alice, "blackbox_alice").await;
        username(&state, &bob, "blackbox_bob").await;
        let app = router(state.clone(), 0);
        let authorization = alice.headers[header::AUTHORIZATION].clone();

        let mut contact_tasks = Vec::new();
        for _ in 0..20 {
            let app = app.clone();
            let authorization = authorization.clone();
            contact_tasks.push(tokio::spawn(async move {
                app.oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/v1/contacts")
                        .header(header::AUTHORIZATION, authorization)
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from(
                            serde_json::to_vec(&serde_json::json!({
                                "username": "blackbox_bob",
                                "remark": "friend"
                            }))
                            .unwrap(),
                        ))
                        .unwrap(),
                )
                .await
                .unwrap()
            }));
        }
        for task in contact_tasks {
            assert_eq!(task.await.unwrap().status(), StatusCode::OK);
        }
        let contacts: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM contacts WHERE owner_account_id=? AND target_account_id=?",
        )
        .bind(&alice.account_id)
        .bind(&bob.account_id)
        .fetch_one(&state.pool)
        .await
        .unwrap();
        assert_eq!(contacts, 1);

        let mut group_tasks = Vec::new();
        for number in 0..20 {
            let app = app.clone();
            let authorization = authorization.clone();
            group_tasks.push(tokio::spawn(async move {
                app.oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/v1/conversations")
                        .header(header::AUTHORIZATION, authorization)
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from(
                            serde_json::to_vec(&serde_json::json!({
                                "kind": "group",
                                "name": format!("Blackbox group {number}")
                            }))
                            .unwrap(),
                        ))
                        .unwrap(),
                )
                .await
                .unwrap()
            }));
        }
        let mut ids = HashSet::new();
        for task in group_tasks {
            let response = task.await.unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            let body = to_bytes(response.into_body(), 16 * 1024).await.unwrap();
            let conversation: serde_json::Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(conversation["created"], true);
            ids.insert(conversation["id"].as_str().unwrap().to_owned());
        }
        assert_eq!(ids.len(), 20);
    }

    #[tokio::test]
    async fn concurrent_username_claim_has_one_winner_and_block_prevents_contact() {
        let state = test_state().await;
        let alice = register(&state, "Alice").await;
        let bob = register(&state, "Bob").await;
        let alice_task = tokio::spawn({
            let state = state.clone();
            let headers = alice.headers.clone();
            async move {
                set_username(
                    State(state),
                    headers,
                    Json(SetUsernameRequest {
                        username: "same_name".into(),
                    }),
                )
                .await
            }
        });
        let bob_task = tokio::spawn({
            let state = state.clone();
            let headers = bob.headers.clone();
            async move {
                set_username(
                    State(state),
                    headers,
                    Json(SetUsernameRequest {
                        username: "same_name".into(),
                    }),
                )
                .await
            }
        });
        let outcomes = [alice_task.await.unwrap(), bob_task.await.unwrap()];
        assert_eq!(outcomes.iter().filter(|result| result.is_ok()).count(), 1);
        let winner: String =
            sqlx::query_scalar("SELECT id FROM accounts WHERE username_normalized='same_name'")
                .fetch_one(&state.pool)
                .await
                .unwrap();
        let (blocker, blocked, blocked_name) = if winner == alice.account_id {
            username(&state, &bob, "bob_unique").await;
            (&alice, &bob, "bob_unique")
        } else {
            username(&state, &alice, "alice_unique").await;
            (&bob, &alice, "alice_unique")
        };
        block_contact(
            State(state.clone()),
            blocker.headers.clone(),
            Path(blocked_name.into()),
        )
        .await
        .unwrap();
        let result = add_contact(
            State(state),
            blocked.headers.clone(),
            Json(AddContactRequest {
                username: "same_name".into(),
                remark: String::new(),
            }),
        )
        .await;
        assert!(matches!(result, Err(AppError::Forbidden)));
    }

    #[tokio::test]
    async fn uuid_rotation_is_idempotent_and_records_a_security_event() {
        let state = test_state().await;
        let device = register(&state, "Rotation device").await;
        let replacement = Uuid::new_v4().to_string();
        for _ in 0..2 {
            rotate_account_uuid(
                State(state.clone()),
                device.headers.clone(),
                Json(RotateAccountUuidRequest {
                    current_account_uuid: device.account_uuid.clone(),
                    new_account_uuid: replacement.clone(),
                }),
            )
            .await
            .unwrap();
        }
        let old = create_challenge(
            State(state.clone()),
            Json(CreateChallengeRequest {
                account_uuid: device.account_uuid,
            }),
        )
        .await;
        assert!(matches!(old, Err(AppError::Unauthorized)));
        let _ = create_challenge(
            State(state.clone()),
            Json(CreateChallengeRequest {
                account_uuid: replacement,
            }),
        )
        .await
        .unwrap();
        let Json(events) = list_security_events(State(state), device.headers)
            .await
            .unwrap();
        assert!(
            events
                .iter()
                .any(|event| event.kind == "account_uuid_rotated")
        );
    }

    #[tokio::test]
    async fn maintenance_applies_retention_and_ack_rules() {
        let state = test_state().await;
        let device = register(&state, "Maintenance device").await;
        let Json(conversation) = create_conversation(
            State(state.clone()),
            device.headers.clone(),
            Json(CreateConversationRequest {
                kind: ConversationKind::Group,
                target_username: None,
                name: Some("Test group".into()),
            }),
        )
        .await
        .unwrap();
        let old = now() - 40 * 86_400;
        sqlx::query(
            "INSERT INTO auth_challenges(id,account_id,challenge,expires_at) VALUES (?,?,?,?)",
        )
        .bind(Uuid::new_v4().to_string())
        .bind(&device.account_id)
        .bind([7_u8; 32].as_slice())
        .bind(old)
        .execute(&state.pool)
        .await
        .unwrap();
        sqlx::query("INSERT INTO sessions(id,device_id,access_token_hash,refresh_token_hash,access_expires_at,refresh_expires_at,created_at) VALUES (?,?,?,?,?,?,?)")
            .bind(Uuid::new_v4().to_string())
            .bind(&device.device_id)
            .bind([8_u8; 32].as_slice())
            .bind([9_u8; 32].as_slice())
            .bind(old)
            .bind(old)
            .bind(old)
            .execute(&state.pool)
            .await
            .unwrap();
        sqlx::query("INSERT INTO membership_intents(id,conversation_id,expected_epoch,actor_device_id,delta_json,state,expires_at,created_at) VALUES (?,?,0,?,'{}','expired',?,?)")
            .bind(Uuid::new_v4().to_string())
            .bind(&conversation.id)
            .bind(&device.device_id)
            .bind(old)
            .bind(old)
            .execute(&state.pool)
            .await
            .unwrap();
        sqlx::query("INSERT INTO username_reservations(username_normalized,account_id,reserved_until) VALUES ('expired_name',?,?)")
            .bind(&device.account_id)
            .bind(old)
            .execute(&state.pool)
            .await
            .unwrap();
        sqlx::query("INSERT INTO events(event_id,conversation_id,group_seq,epoch,kind,sender_device_id,client_message_id,mls_blob,created_at) VALUES (?,?,1,0,'application',?,? ,X'01',?)")
            .bind(Uuid::new_v4().to_string())
            .bind(&conversation.id)
            .bind(&device.device_id)
            .bind(Uuid::new_v4().to_string())
            .bind(old)
            .execute(&state.pool)
            .await
            .unwrap();
        let commit_id = Uuid::new_v4().to_string();
        let commit_seq: i64 = sqlx::query("INSERT INTO events(event_id,conversation_id,group_seq,epoch,kind,sender_device_id,mls_blob,created_at) VALUES (?,?,2,0,'commit',?,X'02',?) RETURNING server_seq")
            .bind(&commit_id)
            .bind(&conversation.id)
            .bind(&device.device_id)
            .bind(old)
            .fetch_one(&state.pool)
            .await
            .unwrap()
            .get("server_seq");
        sqlx::query("INSERT INTO welcomes(id,target_device_id,conversation_id,event_id,welcome_blob,created_at,consumed_at) VALUES (?,?,?,?,X'03',?,?)")
            .bind(Uuid::new_v4().to_string())
            .bind(&device.device_id)
            .bind(&conversation.id)
            .bind(&commit_id)
            .bind(old)
            .bind(old)
            .execute(&state.pool)
            .await
            .unwrap();
        sqlx::query("UPDATE device_global_cursors SET server_seq=?,updated_at=? WHERE device_id=?")
            .bind(commit_seq)
            .bind(now())
            .bind(&device.device_id)
            .execute(&state.pool)
            .await
            .unwrap();

        let report = run_maintenance(
            &state.pool,
            RetentionPolicy {
                message_seconds: 30 * 86_400,
                welcome_seconds: 86_400,
            },
        )
        .await
        .unwrap();
        assert_eq!(report.expired_challenges, 1);
        assert_eq!(report.expired_sessions, 1);
        assert_eq!(report.consumed_welcomes, 1);
        assert_eq!(report.application_events, 1);
        assert_eq!(report.acknowledged_commits, 1);
        assert_eq!(report.stale_intents, 1);
        assert_eq!(report.expired_username_reservations, 1);
    }

    #[tokio::test]
    async fn maximum_group_model_lists_500_accounts_and_3000_devices() {
        let state = test_state().await;
        let owner = register(&state, "Owner").await;
        let Json(conversation) = create_conversation(
            State(state.clone()),
            owner.headers.clone(),
            Json(CreateConversationRequest {
                kind: ConversationKind::Group,
                target_username: None,
                name: Some("Test group".into()),
            }),
        )
        .await
        .unwrap();
        let mut tx = state.pool.begin_with("BEGIN IMMEDIATE").await.unwrap();
        let mut leaf_index = 1_i64;
        for account_number in 0..500 {
            let account_id = if account_number == 0 {
                owner.account_id.clone()
            } else {
                let account_id = Uuid::new_v4().to_string();
                sqlx::query("INSERT INTO accounts(id,secret_hash,created_at) VALUES (?,?,?)")
                    .bind(&account_id)
                    .bind(sha256(account_id.as_bytes()).as_slice())
                    .bind(now())
                    .execute(&mut *tx)
                    .await
                    .unwrap();
                sqlx::query("INSERT INTO conversation_roles(conversation_id,account_id,role,state) VALUES (?,?,'member','active')")
                    .bind(&conversation.id)
                    .bind(&account_id)
                    .execute(&mut *tx)
                    .await
                    .unwrap();
                account_id
            };
            let first_device = usize::from(account_number == 0);
            for device_number in first_device..6 {
                let device_id = Uuid::new_v4().to_string();
                sqlx::query("INSERT INTO devices(id,account_id,name,auth_public_key,status,created_at,last_seen_at) VALUES (?,?,?,?, 'active',?,?)")
                    .bind(&device_id)
                    .bind(&account_id)
                    .bind(format!("Device {account_number}-{device_number}"))
                    .bind(sha256(device_id.as_bytes()).as_slice())
                    .bind(now())
                    .bind(now())
                    .execute(&mut *tx)
                    .await
                    .unwrap();
                sqlx::query("INSERT INTO conversation_device_intervals(conversation_id,device_id,joined_seq,leaf_index) VALUES (?,?,0,?)")
                    .bind(&conversation.id)
                    .bind(device_id)
                    .bind(leaf_index)
                    .execute(&mut *tx)
                    .await
                    .unwrap();
                leaf_index += 1;
            }
        }
        tx.commit().await.unwrap();

        let Json(members) = list_members(State(state), owner.headers, Path(conversation.id))
            .await
            .unwrap();
        assert_eq!(members.len(), 3000);
        assert_eq!(members.first().unwrap().leaf_index, 0);
        assert_eq!(members.last().unwrap().leaf_index, 2999);
    }

    #[tokio::test]
    async fn group_rejects_a_501st_account() {
        let state = test_state().await;
        let owner = register(&state, "Owner").await;
        let Json(conversation) = create_conversation(
            State(state.clone()),
            owner.headers.clone(),
            Json(CreateConversationRequest {
                kind: ConversationKind::Group,
                target_username: None,
                name: Some("Full group".into()),
            }),
        )
        .await
        .unwrap();
        let mut tx = state.pool.begin_with("BEGIN IMMEDIATE").await.unwrap();
        for account_number in 1..500 {
            let account_id = Uuid::new_v4().to_string();
            let device_id = Uuid::new_v4().to_string();
            sqlx::query("INSERT INTO accounts(id,secret_hash,created_at) VALUES (?,?,?)")
                .bind(&account_id)
                .bind(sha256(account_id.as_bytes()).as_slice())
                .bind(now())
                .execute(&mut *tx)
                .await
                .unwrap();
            sqlx::query("INSERT INTO devices(id,account_id,name,auth_public_key,status,created_at,last_seen_at) VALUES (?,?,?,?, 'active',?,?)")
                .bind(&device_id)
                .bind(&account_id)
                .bind(format!("Member {account_number}"))
                .bind(sha256(device_id.as_bytes()).as_slice())
                .bind(now())
                .bind(now())
                .execute(&mut *tx)
                .await
                .unwrap();
            sqlx::query("INSERT INTO conversation_roles(conversation_id,account_id,role,state) VALUES (?,?,'member','active')")
                .bind(&conversation.id)
                .bind(&account_id)
                .execute(&mut *tx)
                .await
                .unwrap();
            sqlx::query("INSERT INTO conversation_device_intervals(conversation_id,device_id,joined_seq,leaf_index) VALUES (?,?,0,?)")
                .bind(&conversation.id)
                .bind(&device_id)
                .bind(account_number)
                .execute(&mut *tx)
                .await
                .unwrap();
        }
        let outsider_account = Uuid::new_v4().to_string();
        let outsider_device = Uuid::new_v4().to_string();
        sqlx::query("INSERT INTO accounts(id,secret_hash,created_at) VALUES (?,?,?)")
            .bind(&outsider_account)
            .bind(sha256(outsider_account.as_bytes()).as_slice())
            .bind(now())
            .execute(&mut *tx)
            .await
            .unwrap();
        sqlx::query("INSERT INTO devices(id,account_id,name,auth_public_key,status,created_at,last_seen_at) VALUES (?,?,?,?,'active',?,?)")
            .bind(&outsider_device)
            .bind(&outsider_account)
            .bind("Outsider")
            .bind(sha256(outsider_device.as_bytes()).as_slice())
            .bind(now())
            .bind(now())
            .execute(&mut *tx)
            .await
            .unwrap();
        tx.commit().await.unwrap();

        let result = create_intent(
            State(state),
            owner.headers,
            Path(conversation.id),
            Json(CreateIntentRequest {
                expected_epoch: 0,
                delta: MembershipDelta {
                    add_device_ids: vec![outsider_device.clone()],
                    add_key_package_refs: [(outsider_device, "unused-at-limit".into())]
                        .into_iter()
                        .collect(),
                    remove_device_ids: vec![],
                },
            }),
        )
        .await;
        assert!(
            matches!(result, Err(AppError::Conflict(message)) if message.contains("500 accounts"))
        );
    }

    #[tokio::test]
    async fn conversation_list_exposes_group_owner_members_and_read_cursor() {
        let state = test_state().await;
        let owner = register(&state, "Owner").await;
        username(&state, &owner, "group_owner").await;
        let Json(conversation) = create_conversation(
            State(state.clone()),
            owner.headers.clone(),
            Json(CreateConversationRequest {
                kind: ConversationKind::Group,
                target_username: None,
                name: Some("Initial group".into()),
            }),
        )
        .await
        .unwrap();
        update_conversation(
            State(state.clone()),
            owner.headers.clone(),
            Path(conversation.id.clone()),
            Json(UpdateConversationRequest {
                name: "Renamed group".into(),
            }),
        )
        .await
        .unwrap();
        let Json(items) = list_conversations(State(state.clone()), owner.headers.clone())
            .await
            .unwrap();
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].name.as_deref(), Some("Renamed group"));
        assert_eq!(items[0].owner_username.as_deref(), Some("group_owner"));
        assert_eq!(items[0].member_count, 1);
        assert_eq!(items[0].read_group_seq, 0);
        let Json(members) = list_members(State(state), owner.headers, Path(conversation.id))
            .await
            .unwrap();
        assert_eq!(members[0].username.as_deref(), Some("group_owner"));
        assert_eq!(members[0].role, "owner");
    }

    #[tokio::test]
    async fn sqlite_full_rolls_back_the_whole_event_transaction() {
        let state = test_state().await;
        let owner = register(&state, "Disk full owner").await;
        let Json(conversation) = create_conversation(
            State(state.clone()),
            owner.headers,
            Json(CreateConversationRequest {
                kind: ConversationKind::Group,
                target_username: None,
                name: Some("Test group".into()),
            }),
        )
        .await
        .unwrap();
        let mut connection = state.pool.acquire().await.unwrap();
        let page_count: i64 = sqlx::query_scalar("PRAGMA page_count")
            .fetch_one(&mut *connection)
            .await
            .unwrap();
        sqlx::query(&format!("PRAGMA max_page_count={}", page_count + 1))
            .execute(&mut *connection)
            .await
            .unwrap();
        let mut tx = connection.begin_with("BEGIN IMMEDIATE").await.unwrap();
        sqlx::query("UPDATE conversations SET next_group_seq=next_group_seq+1 WHERE id=?")
            .bind(&conversation.id)
            .execute(&mut *tx)
            .await
            .unwrap();
        let result = sqlx::query("INSERT INTO events(event_id,conversation_id,group_seq,epoch,kind,sender_device_id,client_message_id,mls_blob,created_at) VALUES (?,?,1,0,'application',?,?,?,?)")
            .bind(Uuid::new_v4().to_string())
            .bind(&conversation.id)
            .bind(&owner.device_id)
            .bind(Uuid::new_v4().to_string())
            .bind(vec![0_u8; 1024 * 1024])
            .bind(now())
            .execute(&mut *tx)
            .await;
        assert!(result.is_err());
        drop(tx);
        let events: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM events")
            .fetch_one(&state.pool)
            .await
            .unwrap();
        assert_eq!(events, 0);
        let next_group_seq: i64 =
            sqlx::query_scalar("SELECT next_group_seq FROM conversations WHERE id=?")
                .bind(conversation.id)
                .fetch_one(&state.pool)
                .await
                .unwrap();
        assert_eq!(next_group_seq, 1);
    }

    #[tokio::test]
    async fn revoked_device_creates_an_owner_removal_request() {
        let state = test_state().await;
        let owner = register(&state, "Owner").await;
        let Json(conversation) = create_conversation(
            State(state.clone()),
            owner.headers.clone(),
            Json(CreateConversationRequest {
                kind: ConversationKind::Group,
                target_username: None,
                name: Some("Test group".into()),
            }),
        )
        .await
        .unwrap();
        let sibling = Uuid::new_v4().to_string();
        sqlx::query("INSERT INTO devices(id,account_id,name,auth_public_key,status,created_at,last_seen_at) VALUES (?,?,?,?,'active',?,?)")
            .bind(&sibling).bind(&owner.account_id).bind("Old phone").bind([9_u8; 32].as_slice()).bind(now()).bind(now())
            .execute(&state.pool).await.unwrap();
        sqlx::query("INSERT INTO conversation_device_intervals(conversation_id,device_id,joined_seq,leaf_index) VALUES (?,?,0,1)")
            .bind(&conversation.id).bind(&sibling).execute(&state.pool).await.unwrap();

        revoke_device(
            State(state.clone()),
            owner.headers.clone(),
            Path(sibling.clone()),
        )
        .await
        .unwrap();

        let Json(requests) =
            list_membership_removal_requests(State(state.clone()), owner.headers.clone())
                .await
                .unwrap();
        assert_eq!(requests.len(), 1);
        assert_eq!(requests[0].conversation_id, conversation.id);
        assert_eq!(requests[0].target_device_id, sibling);
        assert_eq!(requests[0].reason, "device_revoked");
        let Json(members) = list_members(State(state), owner.headers, Path(conversation.id))
            .await
            .unwrap();
        assert_eq!(members.len(), 2);
        assert_eq!(members[1].device_status, "revoked");
        assert_eq!(members[1].leaf_index, 1);
    }

    #[tokio::test]
    async fn commit_add_must_match_intent_key_package() {
        let state = test_state().await;
        let alice = register(&state, "Alice").await;
        let bob = register(&state, "Bob").await;
        let Json(conversation) = create_conversation(
            State(state.clone()),
            alice.headers.clone(),
            Json(CreateConversationRequest {
                kind: ConversationKind::Group,
                target_username: None,
                name: Some("Test group".into()),
            }),
        )
        .await
        .unwrap();
        let (commit, welcome, _, _, _) = mls_wire_messages(&conversation.id, &bob.device_id);
        let locked_reference = STANDARD.encode(b"different-key-package-reference");
        insert_claimed_package(&state, &bob.device_id, &locked_reference).await;
        let Json(intent) = create_intent(
            State(state.clone()),
            alice.headers.clone(),
            Path(conversation.id.clone()),
            Json(CreateIntentRequest {
                expected_epoch: 0,
                delta: MembershipDelta {
                    add_device_ids: vec![bob.device_id.clone()],
                    add_key_package_refs: [(bob.device_id.clone(), locked_reference)]
                        .into_iter()
                        .collect(),
                    remove_device_ids: vec![],
                },
            }),
        )
        .await
        .unwrap();
        let result = submit_commit(
            State(state),
            alice.headers,
            Path(conversation.id),
            Json(SubmitCommitRequest {
                request_id: Uuid::new_v4().to_string(),
                intent_id: intent.intent_id,
                expected_epoch: 0,
                mls_public_message: commit,
                welcomes: vec![WelcomeInput {
                    target_device_id: bob.device_id,
                    blob: welcome,
                }],
            }),
        )
        .await;
        assert!(matches!(result, Err(AppError::Invalid(_))));
    }

    #[tokio::test]
    async fn lifecycle_add_completes_only_after_welcome_ack() {
        let state = test_state().await;
        let alice = register(&state, "Alice").await;
        let bob = register(&state, "Bob").await;
        let Json(conversation) = create_conversation(
            State(state.clone()),
            alice.headers.clone(),
            Json(CreateConversationRequest {
                kind: ConversationKind::Group,
                target_username: None,
                name: Some("Lifecycle commit".into()),
            }),
        )
        .await
        .unwrap();
        sqlx::query("UPDATE devices SET delivery_blocked_at=? WHERE id=?")
            .bind(now())
            .bind(&bob.device_id)
            .execute(&state.pool)
            .await
            .unwrap();
        let job_id = Uuid::new_v4().to_string();
        sqlx::query("INSERT INTO device_lifecycle_jobs(id,account_id,device_id,conversation_id,operation,reason,state,created_at,updated_at) VALUES (?,?,?,?,'add','new_device','pending',?,?)")
            .bind(&job_id).bind(&bob.account_id).bind(&bob.device_id).bind(&conversation.id).bind(now()).bind(now()).execute(&state.pool).await.unwrap();
        let (commit, welcome, _, reference, _) =
            mls_wire_messages(&conversation.id, &bob.device_id);
        insert_claimed_package(&state, &bob.device_id, &reference).await;
        let Json(intent) = create_intent(
            State(state.clone()),
            alice.headers.clone(),
            Path(conversation.id.clone()),
            Json(CreateIntentRequest {
                expected_epoch: 0,
                delta: MembershipDelta {
                    add_device_ids: vec![bob.device_id.clone()],
                    add_key_package_refs: [(bob.device_id.clone(), reference)]
                        .into_iter()
                        .collect(),
                    remove_device_ids: vec![],
                },
            }),
        )
        .await
        .unwrap();
        let _ = submit_commit(
            State(state.clone()),
            alice.headers,
            Path(conversation.id.clone()),
            Json(SubmitCommitRequest {
                request_id: Uuid::new_v4().to_string(),
                intent_id: intent.intent_id,
                expected_epoch: 0,
                mls_public_message: commit,
                welcomes: vec![WelcomeInput {
                    target_device_id: bob.device_id.clone(),
                    blob: welcome,
                }],
            }),
        )
        .await
        .unwrap();
        let state_before_ack: String =
            sqlx::query_scalar("SELECT state FROM device_lifecycle_jobs WHERE id=?")
                .bind(&job_id)
                .fetch_one(&state.pool)
                .await
                .unwrap();
        assert_eq!(state_before_ack, "welcome_pending");
        assert!(matches!(
            list_events(
                State(state.clone()),
                bob.headers.clone(),
                Query(EventsQuery {
                    after: Some(0),
                    limit: Some(10)
                })
            )
            .await,
            Err(AppError::Forbidden)
        ));
        let Json(welcomes) = list_welcomes(State(state.clone()), bob.headers.clone())
            .await
            .unwrap();
        ack_welcome(
            State(state.clone()),
            bob.headers,
            Path(welcomes[0].id.clone()),
        )
        .await
        .unwrap();
        let completed: String =
            sqlx::query_scalar("SELECT state FROM device_lifecycle_jobs WHERE id=?")
                .bind(job_id)
                .fetch_one(&state.pool)
                .await
                .unwrap();
        assert_eq!(completed, "completed");
        let blocked: Option<i64> =
            sqlx::query_scalar("SELECT delivery_blocked_at FROM devices WHERE id=?")
                .bind(bob.device_id)
                .fetch_one(&state.pool)
                .await
                .unwrap();
        assert!(blocked.is_none());
    }

    #[tokio::test]
    async fn group_call_uses_livekit_token_and_rotates_with_mls_membership() {
        let state = test_state().await;
        let alice = register(&state, "Alice camera").await;
        let bob = register(&state, "Bob camera").await;
        let Json(conversation) = create_conversation(
            State(state.clone()),
            alice.headers.clone(),
            Json(CreateConversationRequest {
                kind: ConversationKind::Group,
                target_username: None,
                name: Some("Video group".into()),
            }),
        )
        .await
        .unwrap();
        let request_id = Uuid::new_v4().to_string();
        let Json(call) = start_group_call(
            State(state.clone()),
            alice.headers.clone(),
            Path(conversation.id.clone()),
            Json(StartGroupCallRequest {
                request_id: request_id.clone(),
            }),
        )
        .await
        .unwrap();
        let Json(duplicate) = start_group_call(
            State(state.clone()),
            alice.headers.clone(),
            Path(conversation.id.clone()),
            Json(StartGroupCallRequest { request_id }),
        )
        .await
        .unwrap();
        assert_eq!(duplicate.id, call.id);
        assert_eq!(call.mls_epoch, 0);
        let Json(alice_join) = join_group_call(
            State(state.clone()),
            alice.headers.clone(),
            Path(call.id.clone()),
        )
        .await
        .unwrap();
        assert_eq!(alice_join.sframe_sender_index, 0);
        assert_eq!(alice_join.sframe_kid, 0);
        assert_eq!(
            STANDARD
                .decode(&alice_join.sframe_exporter_context)
                .unwrap(),
            call.id.as_bytes()
        );
        let token_parts: Vec<_> = alice_join.sfu_token.split('.').collect();
        assert_eq!(token_parts.len(), 3);
        let mut mac =
            <HmacSha256 as Mac>::new_from_slice(b"test-api-secret-that-is-at-least-32-bytes")
                .unwrap();
        mac.update(format!("{}.{}", token_parts[0], token_parts[1]).as_bytes());
        mac.verify_slice(&URL_SAFE_NO_PAD.decode(token_parts[2]).unwrap())
            .unwrap();
        let claims: serde_json::Value =
            serde_json::from_slice(&URL_SAFE_NO_PAD.decode(token_parts[1]).unwrap()).unwrap();
        assert_eq!(claims["iss"], "test-api-key");
        assert_eq!(claims["sub"], alice.device_id);
        assert_eq!(claims["video"]["roomJoin"], true);
        assert_eq!(claims["video"]["canPublishData"], false);

        let (commit, welcome, _, reference, remove_commit) =
            mls_wire_messages(&conversation.id, &bob.device_id);
        insert_claimed_package(&state, &bob.device_id, &reference).await;
        let Json(intent) = create_intent(
            State(state.clone()),
            alice.headers.clone(),
            Path(conversation.id.clone()),
            Json(CreateIntentRequest {
                expected_epoch: 0,
                delta: MembershipDelta {
                    add_device_ids: vec![bob.device_id.clone()],
                    add_key_package_refs: [(bob.device_id.clone(), reference)]
                        .into_iter()
                        .collect(),
                    remove_device_ids: vec![],
                },
            }),
        )
        .await
        .unwrap();
        let _ = submit_commit(
            State(state.clone()),
            alice.headers.clone(),
            Path(conversation.id.clone()),
            Json(SubmitCommitRequest {
                request_id: Uuid::new_v4().to_string(),
                intent_id: intent.intent_id,
                expected_epoch: 0,
                mls_public_message: commit,
                welcomes: vec![WelcomeInput {
                    target_device_id: bob.device_id.clone(),
                    blob: welcome,
                }],
            }),
        )
        .await
        .unwrap();
        let Json(active) = active_group_call(
            State(state.clone()),
            alice.headers.clone(),
            Path(conversation.id),
        )
        .await
        .unwrap();
        let active = active.unwrap();
        assert_eq!(active.mls_epoch, 1);
        assert_eq!(active.key_generation, 1);
        let Json(bob_join) = join_group_call(
            State(state.clone()),
            bob.headers.clone(),
            Path(call.id.clone()),
        )
        .await
        .unwrap();
        assert_eq!(bob_join.call.key_generation, 1);
        assert_eq!(bob_join.sframe_sender_index, 1);
        assert_eq!(bob_join.sframe_kid, (1_u64 << SFRAME_EPOCH_BITS) | 1);
        let Json(remove_intent) = create_intent(
            State(state.clone()),
            alice.headers.clone(),
            Path(active.conversation_id.clone()),
            Json(CreateIntentRequest {
                expected_epoch: 1,
                delta: MembershipDelta {
                    add_device_ids: vec![],
                    add_key_package_refs: Default::default(),
                    remove_device_ids: vec![bob.device_id.clone()],
                },
            }),
        )
        .await
        .unwrap();
        let _ = submit_commit(
            State(state.clone()),
            alice.headers.clone(),
            Path(active.conversation_id.clone()),
            Json(SubmitCommitRequest {
                request_id: Uuid::new_v4().to_string(),
                intent_id: remove_intent.intent_id,
                expected_epoch: 1,
                mls_public_message: remove_commit,
                welcomes: vec![],
            }),
        )
        .await
        .unwrap();
        assert!(matches!(
            join_group_call(State(state.clone()), bob.headers, Path(call.id.clone())).await,
            Err(AppError::Forbidden)
        ));
        let Json(rotated) = active_group_call(
            State(state.clone()),
            alice.headers.clone(),
            Path(active.conversation_id),
        )
        .await
        .unwrap();
        let rotated = rotated.unwrap();
        assert_eq!(rotated.mls_epoch, 2);
        assert_eq!(rotated.key_generation, 2);
        let Json(alice_rejoin) = join_group_call(
            State(state.clone()),
            alice.headers.clone(),
            Path(call.id.clone()),
        )
        .await
        .unwrap();
        assert_eq!(alice_rejoin.sframe_join_generation, 1);
        assert_eq!(
            alice_rejoin.sframe_kid,
            (1_u64 << (SFRAME_SENDER_BITS + SFRAME_EPOCH_BITS)) | 2
        );
        end_group_call(State(state), alice.headers, Path(call.id))
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn text_delivery_is_idempotent_and_respects_membership() {
        let state = test_state().await;
        let alice = register(&state, "Alice laptop").await;
        let bob = register(&state, "Bob laptop").await;
        let Json(conversation) = create_conversation(
            State(state.clone()),
            alice.headers.clone(),
            Json(CreateConversationRequest {
                kind: ConversationKind::Group,
                target_username: None,
                name: Some("Test group".into()),
            }),
        )
        .await
        .unwrap();
        let (commit_wire, welcome_wire, message_wire, key_package_ref, _) =
            mls_wire_messages(&conversation.id, &bob.device_id);
        insert_claimed_package(&state, &bob.device_id, &key_package_ref).await;
        let Json(intent) = create_intent(
            State(state.clone()),
            alice.headers.clone(),
            Path(conversation.id.clone()),
            Json(CreateIntentRequest {
                expected_epoch: 0,
                delta: MembershipDelta {
                    add_device_ids: vec![bob.device_id.clone()],
                    add_key_package_refs: [(bob.device_id.clone(), key_package_ref)]
                        .into_iter()
                        .collect(),
                    remove_device_ids: vec![],
                },
            }),
        )
        .await
        .unwrap();
        let commit_request = SubmitCommitRequest {
            request_id: Uuid::new_v4().to_string(),
            intent_id: intent.intent_id,
            expected_epoch: 0,
            mls_public_message: commit_wire,
            welcomes: vec![WelcomeInput {
                target_device_id: bob.device_id.clone(),
                blob: welcome_wire,
            }],
        };
        let Json(commit) = submit_commit(
            State(state.clone()),
            alice.headers.clone(),
            Path(conversation.id.clone()),
            Json(commit_request),
        )
        .await
        .unwrap();
        assert_eq!(commit.group_seq, 1);
        let client_message_id = Uuid::new_v4().to_string();
        let make_message = || SubmitMessageRequest {
            request_id: Uuid::new_v4().to_string(),
            client_message_id: client_message_id.clone(),
            epoch: 1,
            mls_private_message: message_wire.clone(),
        };
        let Json(first) = submit_message(
            State(state.clone()),
            alice.headers.clone(),
            Path(conversation.id.clone()),
            Json(make_message()),
        )
        .await
        .unwrap();
        let Json(duplicate) = submit_message(
            State(state.clone()),
            alice.headers.clone(),
            Path(conversation.id.clone()),
            Json(make_message()),
        )
        .await
        .unwrap();
        assert!(!first.duplicate);
        assert!(duplicate.duplicate);
        assert_eq!(first.event_id, duplicate.event_id);
        let Json(bob_events) = list_events(
            State(state.clone()),
            bob.headers.clone(),
            Query(EventsQuery {
                after: Some(0),
                limit: Some(100),
            }),
        )
        .await
        .unwrap();
        assert_eq!(bob_events.events.len(), 2);
        assert_eq!(bob_events.events[0].kind, "commit");
        assert_eq!(bob_events.events[1].kind, "application");
        assert_eq!(bob_events.events[1].sender_account_id, alice.account_id);
        assert_eq!(bob_events.events[1].sender_device_name, "Alice laptop");
        let Json(welcomes) = list_welcomes(State(state.clone()), bob.headers.clone())
            .await
            .unwrap();
        assert_eq!(welcomes.len(), 1);
    }

    async fn assert_restarted_database_is_valid(pool: &SqlitePool) {
        let integrity: String = sqlx::query_scalar("PRAGMA integrity_check")
            .fetch_one(pool)
            .await
            .unwrap();
        assert_eq!(integrity, "ok");
        assert!(
            sqlx::query("PRAGMA foreign_key_check")
                .fetch_all(pool)
                .await
                .unwrap()
                .is_empty()
        );
    }

    #[tokio::test]
    async fn commit_crash_points_restart_to_pre_or_post_transaction_state() {
        for fault_point in [
            "commit.after_event",
            "commit.after_acl",
            "commit.after_welcomes",
            "commit.after_commit",
        ] {
            let database_url = format!("sqlite:///tmp/dodomls-fault-{}.db", Uuid::new_v4());
            let attachment_dir =
                PathBuf::from(format!("/tmp/dodomls-fault-media-{}", Uuid::new_v4()));
            let mut state = test_state_with_paths(&database_url, attachment_dir).await;
            let alice = register(&state, "Alice").await;
            let bob = register(&state, "Bob").await;
            let Json(conversation) = create_conversation(
                State(state.clone()),
                alice.headers.clone(),
                Json(CreateConversationRequest {
                    kind: ConversationKind::Group,
                    target_username: None,
                    name: Some("Crash consistency".into()),
                }),
            )
            .await
            .unwrap();
            let (commit, welcome, _, reference, _) =
                mls_wire_messages(&conversation.id, &bob.device_id);
            insert_claimed_package(&state, &bob.device_id, &reference).await;
            let Json(intent) = create_intent(
                State(state.clone()),
                alice.headers.clone(),
                Path(conversation.id.clone()),
                Json(CreateIntentRequest {
                    expected_epoch: 0,
                    delta: MembershipDelta {
                        add_device_ids: vec![bob.device_id.clone()],
                        add_key_package_refs: [(bob.device_id.clone(), reference.clone())]
                            .into_iter()
                            .collect(),
                        remove_device_ids: vec![],
                    },
                }),
            )
            .await
            .unwrap();
            state.fault_injection = Some(FaultInjection {
                point: fault_point.into(),
            });
            let result = submit_commit(
                State(state.clone()),
                alice.headers,
                Path(conversation.id.clone()),
                Json(SubmitCommitRequest {
                    request_id: Uuid::new_v4().to_string(),
                    intent_id: intent.intent_id.clone(),
                    expected_epoch: 0,
                    mls_public_message: commit,
                    welcomes: vec![WelcomeInput {
                        target_device_id: bob.device_id.clone(),
                        blob: welcome,
                    }],
                }),
            )
            .await;
            assert!(matches!(result, Err(AppError::Internal(_))));
            state.pool.close().await;

            let pool = dodomls_storage::connect(&database_url).await.unwrap();
            assert_restarted_database_is_valid(&pool).await;
            let committed = fault_point == "commit.after_commit";
            let conversation_row =
                sqlx::query("SELECT current_epoch,next_group_seq FROM conversations WHERE id=?")
                    .bind(&conversation.id)
                    .fetch_one(&pool)
                    .await
                    .unwrap();
            assert_eq!(
                conversation_row.get::<i64, _>("current_epoch"),
                i64::from(committed)
            );
            assert_eq!(
                conversation_row.get::<i64, _>("next_group_seq"),
                if committed { 2 } else { 1 }
            );
            let commit_events: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM events WHERE conversation_id=? AND kind='commit'",
            )
            .bind(&conversation.id)
            .fetch_one(&pool)
            .await
            .unwrap();
            assert_eq!(commit_events, i64::from(committed));
            let active_target: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM conversation_device_intervals WHERE conversation_id=? AND device_id=? AND left_seq IS NULL")
                .bind(&conversation.id).bind(&bob.device_id).fetch_one(&pool).await.unwrap();
            assert_eq!(active_target, i64::from(committed));
            let active_role: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM conversation_roles WHERE conversation_id=? AND account_id=? AND state='active'")
                .bind(&conversation.id).bind(&bob.account_id).fetch_one(&pool).await.unwrap();
            assert_eq!(active_role, i64::from(committed));
            let welcomes: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM welcomes WHERE conversation_id=? AND target_device_id=?",
            )
            .bind(&conversation.id)
            .bind(&bob.device_id)
            .fetch_one(&pool)
            .await
            .unwrap();
            assert_eq!(welcomes, i64::from(committed));
            let intent_state: String =
                sqlx::query_scalar("SELECT state FROM membership_intents WHERE id=?")
                    .bind(&intent.intent_id)
                    .fetch_one(&pool)
                    .await
                    .unwrap();
            assert_eq!(
                intent_state,
                if committed { "committed" } else { "pending" }
            );
            let package_state: String =
                sqlx::query_scalar("SELECT state FROM key_packages WHERE ref_hash=?")
                    .bind(reference)
                    .fetch_one(&pool)
                    .await
                    .unwrap();
            assert_eq!(
                package_state,
                if committed { "committed" } else { "claimed" }
            );
            pool.close().await;
        }
    }

    #[tokio::test]
    async fn attachment_completion_crash_points_restart_consistently() {
        for fault_point in [
            "attachment.complete.after_update",
            "attachment.complete.after_commit",
        ] {
            let database_url = format!("sqlite:///tmp/dodomls-fault-{}.db", Uuid::new_v4());
            let attachment_dir =
                PathBuf::from(format!("/tmp/dodomls-fault-media-{}", Uuid::new_v4()));
            let mut state = test_state_with_paths(&database_url, attachment_dir.clone()).await;
            let alice = register(&state, "Alice").await;
            let Json(conversation) = create_conversation(
                State(state.clone()),
                alice.headers.clone(),
                Json(CreateConversationRequest {
                    kind: ConversationKind::Group,
                    target_username: None,
                    name: Some("Attachment crash consistency".into()),
                }),
            )
            .await
            .unwrap();
            let ciphertext = Bytes::from(vec![7_u8; 1024 + ATTACHMENT_TAG_BYTES]);
            let chunk_hash = hex_digest(&ciphertext);
            let Json(created) = create_attachment(
                State(state.clone()),
                alice.headers.clone(),
                Path(conversation.id),
                Json(CreateAttachmentRequest {
                    request_id: Uuid::new_v4().to_string(),
                    plaintext_size: 1024,
                    ciphertext_size: ciphertext.len() as u64,
                    chunk_count: 1,
                }),
            )
            .await
            .unwrap();
            let mut upload_headers = alice.headers.clone();
            upload_headers.insert("x-chunk-sha256", chunk_hash.parse().unwrap());
            upload_attachment_chunk(
                State(state.clone()),
                upload_headers,
                Path((created.attachment_id.clone(), 0)),
                ciphertext.clone(),
            )
            .await
            .unwrap();
            let manifest_hash =
                attachment_manifest_hash(std::slice::from_ref(&chunk_hash)).unwrap();
            state.fault_injection = Some(FaultInjection {
                point: fault_point.into(),
            });
            let result = complete_attachment(
                State(state.clone()),
                alice.headers,
                Path(created.attachment_id.clone()),
                Json(CompleteAttachmentRequest {
                    chunk_hashes: vec![chunk_hash.clone()],
                    manifest_hash: manifest_hash.clone(),
                }),
            )
            .await;
            assert!(matches!(result, Err(AppError::Internal(_))));
            state.pool.close().await;

            let pool = dodomls_storage::connect(&database_url).await.unwrap();
            assert_restarted_database_is_valid(&pool).await;
            let committed = fault_point == "attachment.complete.after_commit";
            let row =
                sqlx::query("SELECT state,manifest_hash,completed_at FROM attachments WHERE id=?")
                    .bind(&created.attachment_id)
                    .fetch_one(&pool)
                    .await
                    .unwrap();
            assert_eq!(
                row.get::<String, _>("state"),
                if committed { "complete" } else { "uploading" }
            );
            assert_eq!(
                row.get::<Option<String>, _>("manifest_hash"),
                committed.then(|| manifest_hash.clone())
            );
            assert_eq!(
                row.get::<Option<i64>, _>("completed_at").is_some(),
                committed
            );
            let stored_chunks: i64 =
                sqlx::query_scalar("SELECT COUNT(*) FROM attachment_chunks WHERE attachment_id=?")
                    .bind(&created.attachment_id)
                    .fetch_one(&pool)
                    .await
                    .unwrap();
            assert_eq!(stored_chunks, 1);
            let path = attachment_chunk_path(&attachment_dir, &created.attachment_id, 0);
            assert_eq!(tokio::fs::read(path).await.unwrap(), ciphertext);
            pool.close().await;
        }
    }

    #[tokio::test]
    async fn only_one_commit_wins_an_epoch() {
        let state = test_state().await;
        let alice = register(&state, "Alice").await;
        let bob = register(&state, "Bob").await;
        let carol = register(&state, "Carol").await;
        let Json(conversation) = create_conversation(
            State(state.clone()),
            alice.headers.clone(),
            Json(CreateConversationRequest {
                kind: ConversationKind::Group,
                target_username: None,
                name: Some("Test group".into()),
            }),
        )
        .await
        .unwrap();
        let (commit1, welcome1, _, reference1, _) =
            mls_wire_messages(&conversation.id, &bob.device_id);
        let (commit2, welcome2, _, reference2, _) =
            mls_wire_messages(&conversation.id, &carol.device_id);
        insert_claimed_package(&state, &bob.device_id, &reference1).await;
        insert_claimed_package(&state, &carol.device_id, &reference2).await;
        let create = |target: String, reference: String| CreateIntentRequest {
            expected_epoch: 0,
            delta: MembershipDelta {
                add_device_ids: vec![target.clone()],
                add_key_package_refs: [(target, reference)].into_iter().collect(),
                remove_device_ids: vec![],
            },
        };
        let Json(i1) = create_intent(
            State(state.clone()),
            alice.headers.clone(),
            Path(conversation.id.clone()),
            Json(create(bob.device_id.clone(), reference1)),
        )
        .await
        .unwrap();
        let Json(i2) = create_intent(
            State(state.clone()),
            alice.headers.clone(),
            Path(conversation.id.clone()),
            Json(create(carol.device_id.clone(), reference2)),
        )
        .await
        .unwrap();
        let request = |intent_id: String, target: String, commit: String, welcome: String| {
            SubmitCommitRequest {
                request_id: Uuid::new_v4().to_string(),
                intent_id,
                expected_epoch: 0,
                mls_public_message: commit,
                welcomes: vec![WelcomeInput {
                    target_device_id: target,
                    blob: welcome,
                }],
            }
        };
        let f1 = submit_commit(
            State(state.clone()),
            alice.headers.clone(),
            Path(conversation.id.clone()),
            Json(request(i1.intent_id, bob.device_id, commit1, welcome1)),
        );
        let f2 = submit_commit(
            State(state.clone()),
            alice.headers.clone(),
            Path(conversation.id.clone()),
            Json(request(i2.intent_id, carol.device_id, commit2, welcome2)),
        );
        let (r1, r2) = tokio::join!(f1, f2);
        assert_ne!(r1.is_ok(), r2.is_ok());
        let epoch: i64 = sqlx::query_scalar("SELECT current_epoch FROM conversations WHERE id=?")
            .bind(conversation.id)
            .fetch_one(&state.pool)
            .await
            .unwrap();
        assert_eq!(epoch, 1);
        let commits: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM events WHERE kind='commit'")
            .fetch_one(&state.pool)
            .await
            .unwrap();
        assert_eq!(commits, 1);
        assert_ne!(alice.account_id, bob.account_id);
    }

    #[tokio::test]
    async fn encrypted_attachment_chunks_are_idempotent_authorized_and_cleaned_up() {
        let state = test_state().await;
        let alice = register(&state, "Alice").await;
        let outsider = register(&state, "Outsider").await;
        let Json(conversation) = create_conversation(
            State(state.clone()),
            alice.headers.clone(),
            Json(CreateConversationRequest {
                kind: ConversationKind::Group,
                target_username: None,
                name: Some("Files".into()),
            }),
        )
        .await
        .unwrap();
        let ciphertext = Bytes::from(vec![7_u8; 1024 + ATTACHMENT_TAG_BYTES]);
        let ciphertext_hash = hex_digest(&ciphertext);
        let create_request_id = Uuid::new_v4().to_string();
        let make_create_request = || CreateAttachmentRequest {
            request_id: create_request_id.clone(),
            plaintext_size: 1024,
            ciphertext_size: ciphertext.len() as u64,
            chunk_count: 1,
        };
        let Json(created) = create_attachment(
            State(state.clone()),
            alice.headers.clone(),
            Path(conversation.id.clone()),
            Json(make_create_request()),
        )
        .await
        .unwrap();
        let Json(retried_create) = create_attachment(
            State(state.clone()),
            alice.headers.clone(),
            Path(conversation.id.clone()),
            Json(make_create_request()),
        )
        .await
        .unwrap();
        assert_eq!(created.attachment_id, retried_create.attachment_id);
        let mut upload_headers = alice.headers.clone();
        upload_headers.insert("x-chunk-sha256", ciphertext_hash.parse().unwrap());
        upload_attachment_chunk(
            State(state.clone()),
            upload_headers.clone(),
            Path((created.attachment_id.clone(), 0)),
            ciphertext.clone(),
        )
        .await
        .unwrap();
        upload_attachment_chunk(
            State(state.clone()),
            upload_headers.clone(),
            Path((created.attachment_id.clone(), 0)),
            ciphertext.clone(),
        )
        .await
        .unwrap();
        let manifest_hash =
            attachment_manifest_hash(std::slice::from_ref(&ciphertext_hash)).unwrap();
        let Json(manifest) = complete_attachment(
            State(state.clone()),
            alice.headers.clone(),
            Path(created.attachment_id.clone()),
            Json(CompleteAttachmentRequest {
                chunk_hashes: vec![ciphertext_hash.clone()],
                manifest_hash: manifest_hash.clone(),
            }),
        )
        .await
        .unwrap();
        assert_eq!(manifest.manifest_hash, manifest_hash);
        upload_attachment_chunk(
            State(state.clone()),
            upload_headers,
            Path((created.attachment_id.clone(), 0)),
            ciphertext.clone(),
        )
        .await
        .unwrap();
        assert!(matches!(
            get_attachment_manifest(
                State(state.clone()),
                outsider.headers,
                Path(created.attachment_id.clone())
            )
            .await,
            Err(AppError::NotFound)
        ));
        let response = download_attachment_chunk(
            State(state.clone()),
            alice.headers.clone(),
            Path((created.attachment_id.clone(), 0)),
        )
        .await
        .unwrap();
        assert_eq!(
            to_bytes(response.into_body(), MAX_ATTACHMENT_CHUNK_BYTES)
                .await
                .unwrap(),
            ciphertext
        );
        reference_attachment(
            State(state.clone()),
            alice.headers,
            Path(created.attachment_id.clone()),
        )
        .await
        .unwrap();
        sqlx::query("UPDATE attachments SET expires_at=0 WHERE id=?")
            .bind(&created.attachment_id)
            .execute(&state.pool)
            .await
            .unwrap();
        sqlx::query("INSERT INTO backup_leases(id,created_at,expires_at) VALUES (?, ?, ?)")
            .bind(Uuid::new_v4().to_string())
            .bind(now())
            .bind(now() + 60)
            .execute(&state.pool)
            .await
            .unwrap();
        assert_eq!(
            cleanup_expired_attachments(&state.pool, &state.attachment_dir)
                .await
                .unwrap(),
            0
        );
        assert!(attachment_directory(&state.attachment_dir, &created.attachment_id).exists());
        sqlx::query("DELETE FROM backup_leases")
            .execute(&state.pool)
            .await
            .unwrap();
        assert_eq!(
            cleanup_expired_attachments(&state.pool, &state.attachment_dir)
                .await
                .unwrap(),
            1
        );
        assert!(!attachment_directory(&state.attachment_dir, &created.attachment_id).exists());
    }
}
