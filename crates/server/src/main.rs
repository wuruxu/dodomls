use anyhow::Context;
use axum::{
    Json, Router,
    body::Body,
    extract::{
        ConnectInfo, Path, Query, State, WebSocketUpgrade,
        ws::{Message, WebSocket},
    },
    http::{HeaderMap, Request, StatusCode, header},
    middleware::{self, Next},
    response::{Html, IntoResponse, Response},
    routing::{delete, get, post},
};
use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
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
use sha2::{Digest, Sha256};
use sqlx::{Row, SqlitePool};
use std::{
    collections::{HashMap, HashSet},
    net::{IpAddr, SocketAddr},
    sync::{
        Arc, Mutex,
        atomic::{AtomicI64, AtomicU64, Ordering},
    },
};
use tls_codec::{Deserialize as _, TlsDeserialize, TlsSize, VLBytes};
use tokio::sync::broadcast;
use tower_http::{limit::RequestBodyLimitLayer, trace::TraceLayer};
use tracing_subscriber::EnvFilter;
use uuid::Uuid;

type HmacSha256 = Hmac<Sha256>;

#[derive(Parser, Debug)]
struct Config {
    #[arg(long, env = "BIND_ADDR", default_value = "127.0.0.1:8080")]
    bind: SocketAddr,
    #[arg(long, env = "DATABASE_URL", default_value = "sqlite://dodomls.db")]
    database_url: String,
    #[arg(long, env = "ACCOUNT_PEPPER")]
    account_pepper: String,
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
}

#[derive(Clone)]
struct AppState {
    pool: SqlitePool,
    account_pepper: Arc<[u8]>,
    notifications: broadcast::Sender<i64>,
    mls_provider: Arc<OpenMlsRustCrypto>,
    rate_limiter: Arc<RateLimiter>,
    metrics: Arc<Metrics>,
    account_rate_limit_per_minute: u64,
    trusted_proxy_ips: Arc<HashSet<IpAddr>>,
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
    };
    let cleanup_pool = state.pool.clone();
    let cleanup_metrics = state.metrics.clone();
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
    Router::new()
        .route("/", get(|| async { Html(include_str!("account.html")) }))
        .route("/healthz", get(|| async { StatusCode::NO_CONTENT }))
        .route("/metrics", get(metrics))
        .route("/v1/accounts", post(create_account))
        .route("/v1/auth/uuid/challenge", post(create_challenge))
        .route("/v1/auth/uuid/complete", post(complete_login))
        .route("/v1/session/refresh", post(refresh_session))
        .route("/v1/devices", get(list_devices))
        .route("/v1/devices/{device_id}", delete(revoke_device))
        .route("/v1/key-packages/batch", post(upload_key_packages))
        .route("/v1/key-packages/inventory", get(key_package_inventory))
        .route("/v1/key-packages/claim", post(claim_key_packages))
        .route("/v1/conversations", post(create_conversation))
        .route("/v1/conversations/{id}/state", get(conversation_state))
        .route("/v1/conversations/{id}/members", get(list_members))
        .route(
            "/v1/conversations/{id}/membership-intents",
            post(create_intent),
        )
        .route("/v1/conversations/{id}/commits", post(submit_commit))
        .route("/v1/conversations/{id}/messages", post(submit_message))
        .route("/v1/welcomes", get(list_welcomes))
        .route("/v1/welcomes/{id}/ack", post(ack_welcome))
        .route("/v1/events", get(list_events))
        .route("/v1/events/ack", post(ack_events))
        .route(
            "/v1/membership-removal-requests",
            get(list_membership_removal_requests),
        )
        .route("/v1/realtime", get(realtime))
        .layer(RequestBodyLimitLayer::new(384 * 1024))
        .layer(TraceLayer::new_for_http())
        .layer(middleware::from_fn_with_state(
            state.clone(),
            move |state, request, next| {
                request_middleware(state, request, next, ip_rate_limit_per_minute)
            },
        ))
        .with_state(state)
}

async fn shutdown_signal() {
    if let Err(error) = tokio::signal::ctrl_c().await {
        tracing::error!(%error, "failed to install shutdown signal");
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
        return (
            StatusCode::TOO_MANY_REQUESTS,
            [(header::RETRY_AFTER, seconds.to_string())],
            Json(serde_json::json!({"code":"RATE_LIMITED","message":"rate limited"})),
        )
            .into_response();
    }
    let response = next.run(request).await;
    if response.status().is_success() {
        state.metrics.responses_2xx.fetch_add(1, Ordering::Relaxed);
    } else if response.status().is_client_error() {
        state.metrics.responses_4xx.fetch_add(1, Ordering::Relaxed);
    } else if response.status().is_server_error() {
        state.metrics.responses_5xx.fetch_add(1, Ordering::Relaxed);
    }
    state
        .metrics
        .requests_in_flight
        .fetch_sub(1, Ordering::Relaxed);
    response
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
    let mut mac = HmacSha256::new_from_slice(&state.account_pepper).expect("HMAC key");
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
    Ok(auth)
}

async fn create_account(State(state): State<AppState>) -> AppResult<Json<CreateAccountResponse>> {
    let account_uuid = Uuid::new_v4().to_string();
    let account_id = Uuid::new_v4().to_string();
    let hash = secret_hash(&state, &account_uuid);
    sqlx::query("INSERT INTO accounts(id, secret_hash, created_at) VALUES (?, ?, ?)")
        .bind(&account_id)
        .bind(hash.as_slice())
        .bind(now())
        .execute(&state.pool)
        .await
        .map_err(internal)?;
    let qr_payload = format!("dodomls://account/import#uuid={account_uuid}");
    let qr_svg = QrCode::new(qr_payload.as_bytes())
        .map_err(internal)?
        .render::<svg::Color>()
        .min_dimensions(240, 240)
        .build();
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
    let mut tx = state.pool.begin().await.map_err(internal)?;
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
        device_id
    };
    tx.commit().await.map_err(internal)?;
    let (access_token, refresh_token) = issue_session(&state.pool, &device_id).await?;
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
    let (access_token, refresh_token) = issue_session(&state.pool, &device_id).await?;
    Ok(Json(LoginResponse {
        account_id,
        device_id,
        access_token,
        refresh_token,
    }))
}

async fn list_devices(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> AppResult<Json<Vec<DeviceView>>> {
    let auth = authenticate(&state, &headers).await?;
    let value = sqlx::query_as::<_, DeviceView>("SELECT id,name,status,created_at,last_seen_at FROM devices WHERE account_id=? ORDER BY created_at")
        .bind(auth.account_id).fetch_all(&state.pool).await.map_err(internal)?;
    Ok(Json(value))
}

async fn revoke_device(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(device_id): Path<String>,
) -> AppResult<StatusCode> {
    let auth = authenticate(&state, &headers).await?;
    let mut tx = state.pool.begin().await.map_err(internal)?;
    let result = sqlx::query("UPDATE devices SET status='revoked', revoked_at=? WHERE id=? AND account_id=? AND status='active'")
        .bind(now()).bind(&device_id).bind(&auth.account_id).execute(&mut *tx).await.map_err(internal)?;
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
    for conversation_id in conversations {
        sqlx::query("INSERT OR IGNORE INTO membership_removal_requests(id,conversation_id,target_device_id,reason,state,created_at) VALUES (?,?,?,'device_revoked','pending',?)")
            .bind(Uuid::new_v4().to_string()).bind(conversation_id).bind(&device_id).bind(now())
            .execute(&mut *tx).await.map_err(internal)?;
    }
    tx.commit().await.map_err(internal)?;
    let _ = state.notifications.send(0);
    Ok(StatusCode::NO_CONTENT)
}

async fn cleanup_expired_key_packages(pool: &SqlitePool) -> Result<u64, sqlx::Error> {
    let timestamp = now();
    let mut tx = pool.begin().await?;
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
    let mut tx = pool.begin().await?;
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
        wal_busy: checkpoint.get(0),
        wal_log_pages: checkpoint.get(1),
        wal_checkpointed_pages: checkpoint.get(2),
    })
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
    let mut tx = state.pool.begin().await.map_err(internal)?;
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
    authenticate(&state, &headers).await?;
    cleanup_expired_key_packages(&state.pool)
        .await
        .map_err(internal)?;
    if req.account_ids.is_empty() || req.account_ids.len() > 500 {
        return Err(AppError::Invalid("account_ids count is invalid".into()));
    }
    let mut tx = state.pool.begin().await.map_err(internal)?;
    let mut result = Vec::new();
    for account_id in req.account_ids.into_iter().collect::<HashSet<_>>() {
        let devices: Vec<String> =
            sqlx::query_scalar("SELECT id FROM devices WHERE account_id=? AND status='active'")
                .bind(account_id)
                .fetch_all(&mut *tx)
                .await
                .map_err(internal)?;
        for device_id in devices {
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
                    sqlx::query("UPDATE key_packages SET state='abandoned' WHERE id=? AND state='available'")
                        .bind(row.get::<String, _>("id")).execute(&mut *tx).await.map_err(internal)?;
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
    let id = Uuid::new_v4().to_string();
    let ts = now();
    let mut tx = state.pool.begin().await.map_err(internal)?;
    sqlx::query("INSERT INTO conversations(id,kind,creator_device_id,created_at) VALUES (?,?,?,?)")
        .bind(&id)
        .bind(req.kind.as_str())
        .bind(&auth.device_id)
        .bind(ts)
        .execute(&mut *tx)
        .await
        .map_err(internal)?;
    sqlx::query("INSERT INTO conversation_roles(conversation_id,account_id,role,state) VALUES (?,?,'owner','active')")
        .bind(&id).bind(&auth.account_id).execute(&mut *tx).await.map_err(internal)?;
    sqlx::query("INSERT INTO conversation_device_intervals(conversation_id,device_id,joined_seq,leaf_index) VALUES (?,?,0,0)")
        .bind(&id).bind(&auth.device_id).execute(&mut *tx).await.map_err(internal)?;
    tx.commit().await.map_err(internal)?;
    Ok(Json(ConversationState {
        id,
        kind: req.kind.as_str().into(),
        current_epoch: 0,
        next_group_seq: 1,
        role: "owner".into(),
    }))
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
    }))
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
    let members = sqlx::query_as::<_, ConversationMemberView>("SELECT d.account_id,i.device_id,d.name AS device_name,d.status AS device_status,r.role,i.leaf_index,i.joined_seq FROM conversation_device_intervals i JOIN devices d ON d.id=i.device_id JOIN conversation_roles r ON r.conversation_id=i.conversation_id AND r.account_id=d.account_id WHERE i.conversation_id=? AND i.left_seq IS NULL ORDER BY i.leaf_index")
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
    let mut tx = state.pool.begin().await.map_err(internal)?;
    sqlx::query("INSERT INTO membership_intents(id,conversation_id,expected_epoch,actor_device_id,delta_json,state,expires_at,created_at) VALUES (?,?,?,?,?,'pending',?,?)")
        .bind(&intent_id).bind(id).bind(req.expected_epoch).bind(auth.device_id).bind(serde_json::to_string(&req.delta).map_err(internal)?).bind(expires_at).bind(now())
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
    tx.commit().await.map_err(internal)?;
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
    let mut tx = state.pool.begin().await.map_err(internal)?;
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
        let account_id: String = sqlx::query_scalar("SELECT account_id FROM devices WHERE id=?")
            .bind(device_id)
            .fetch_one(&mut *tx)
            .await
            .map_err(internal)?;
        sqlx::query("INSERT INTO conversation_roles(conversation_id,account_id,role,state) VALUES (?,?,'member','active') ON CONFLICT(conversation_id,account_id) DO UPDATE SET state='active'")
            .bind(&id).bind(account_id).execute(&mut *tx).await.map_err(internal)?;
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
    sqlx::query("UPDATE membership_intents SET state='committed' WHERE id=? AND state='pending'")
        .bind(req.intent_id)
        .execute(&mut *tx)
        .await
        .map_err(internal)?;
    tx.commit().await.map_err(internal)?;
    let _ = state.notifications.send(server_seq);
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
    let mut tx = state.pool.begin().await.map_err(internal)?;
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
    let _ = state.notifications.send(server_seq);
    Ok(Json(AcceptedEvent {
        event_id,
        server_seq,
        group_seq,
        epoch: req.epoch,
        duplicate: false,
    }))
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
    let result = sqlx::query(
        "UPDATE welcomes SET consumed_at=COALESCE(consumed_at,?) WHERE id=? AND target_device_id=?",
    )
    .bind(now())
    .bind(id)
    .bind(auth.device_id)
    .execute(&state.pool)
    .await
    .map_err(internal)?;
    if result.rows_affected() != 1 {
        return Err(AppError::NotFound);
    }
    Ok(StatusCode::NO_CONTENT)
}

async fn list_events(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<EventsQuery>,
) -> AppResult<Json<EventsResponse>> {
    let auth = authenticate(&state, &headers).await?;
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
    sqlx::query("UPDATE device_global_cursors SET server_seq=MAX(server_seq,?),updated_at=? WHERE device_id=?")
        .bind(req.server_seq).bind(now()).bind(auth.device_id).execute(&state.pool).await.map_err(internal)?;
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
    mut notifications: broadcast::Receiver<i64>,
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
                Ok(server_seq) => {
                    let text = format!("{{\"type\":\"events_available\",\"server_seq\":{server_seq}}}");
                    if socket.send(Message::Text(text.into())).await.is_err() { break; }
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
    use ed25519_dalek::{Signer, SigningKey};
    use openmls_basic_credential::SignatureKeyPair;
    use openmls_rust_crypto::OpenMlsRustCrypto;
    use tls_codec::Serialize as _;

    struct TestDevice {
        account_id: String,
        device_id: String,
        headers: HeaderMap,
    }

    async fn test_state() -> AppState {
        let database_url = format!("sqlite:///tmp/dodomls-test-{}.db", Uuid::new_v4());
        let pool = dodomls_storage::connect(&database_url).await.unwrap();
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
        }
    }

    async fn register(state: &AppState, name: &str) -> TestDevice {
        let Json(account) = create_account(State(state.clone())).await.unwrap();
        let Json(challenge) = create_challenge(
            State(state.clone()),
            Json(CreateChallengeRequest {
                account_uuid: account.account_uuid.clone(),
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
                account_uuid: account.account_uuid.clone(),
                challenge_id: challenge.challenge_id,
                device_id: None,
                device_name: Some(name.into()),
                device_auth_public_key: STANDARD.encode(signer.verifying_key().as_bytes()),
                signature: STANDARD.encode(signature.to_bytes()),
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
            .bind(&account.account_id)
            .fetch_one(&state.pool)
            .await
            .unwrap();
        assert_ne!(stored, account.account_uuid.as_bytes());
        TestDevice {
            account_id: login.account_id,
            device_id: login.device_id,
            headers,
        }
    }

    fn mls_wire_messages(
        group_id: &str,
        target_device_id: &str,
    ) -> (String, String, String, String) {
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
        (commit, welcome, message, reference)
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
    async fn maintenance_applies_retention_and_ack_rules() {
        let state = test_state().await;
        let device = register(&state, "Maintenance device").await;
        let Json(conversation) = create_conversation(
            State(state.clone()),
            device.headers.clone(),
            Json(CreateConversationRequest {
                kind: ConversationKind::Group,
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
                kind: ConversationKind::Direct,
            }),
        )
        .await
        .unwrap();
        let (commit, welcome, _, _) = mls_wire_messages(&conversation.id, &bob.device_id);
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
    async fn text_delivery_is_idempotent_and_respects_membership() {
        let state = test_state().await;
        let alice = register(&state, "Alice laptop").await;
        let bob = register(&state, "Bob laptop").await;
        let Json(conversation) = create_conversation(
            State(state.clone()),
            alice.headers.clone(),
            Json(CreateConversationRequest {
                kind: ConversationKind::Direct,
            }),
        )
        .await
        .unwrap();
        let (commit_wire, welcome_wire, message_wire, key_package_ref) =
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
            }),
        )
        .await
        .unwrap();
        let (commit1, welcome1, _, reference1) =
            mls_wire_messages(&conversation.id, &bob.device_id);
        let (commit2, welcome2, _, reference2) =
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
}
