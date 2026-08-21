use anyhow::Context;
use axum::{
    Json, Router,
    extract::{
        Path, Query, State, WebSocketUpgrade,
        ws::{Message, WebSocket},
    },
    http::{HeaderMap, StatusCode},
    response::Html,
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
use std::{collections::HashSet, net::SocketAddr, sync::Arc};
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
}

#[derive(Clone)]
struct AppState {
    pool: SqlitePool,
    account_pepper: Arc<[u8]>,
    notifications: broadcast::Sender<i64>,
    mls_provider: Arc<OpenMlsRustCrypto>,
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
    };
    let listener = tokio::net::TcpListener::bind(config.bind).await?;
    tracing::info!(address = %config.bind, "server listening");
    axum::serve(listener, router(state)).await.context("serve")
}

fn router(state: AppState) -> Router {
    Router::new()
        .route("/", get(|| async { Html(include_str!("account.html")) }))
        .route("/healthz", get(|| async { StatusCode::NO_CONTENT }))
        .route("/v1/accounts", post(create_account))
        .route("/v1/auth/uuid/challenge", post(create_challenge))
        .route("/v1/auth/uuid/complete", post(complete_login))
        .route("/v1/session/refresh", post(refresh_session))
        .route("/v1/devices", get(list_devices))
        .route("/v1/devices/{device_id}", delete(revoke_device))
        .route("/v1/key-packages/batch", post(upload_key_packages))
        .route("/v1/key-packages/claim", post(claim_key_packages))
        .route("/v1/conversations", post(create_conversation))
        .route("/v1/conversations/{id}/state", get(conversation_state))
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
        .route("/v1/realtime", get(realtime))
        .layer(RequestBodyLimitLayer::new(384 * 1024))
        .layer(TraceLayer::new_for_http())
        .with_state(state)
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
    Ok(AuthenticatedDevice {
        account_id: row.get("account_id"),
        device_id: row.get("device_id"),
    })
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
    let result = sqlx::query("UPDATE devices SET status='revoked', revoked_at=? WHERE id=? AND account_id=? AND status='active'")
        .bind(now()).bind(&device_id).bind(&auth.account_id).execute(&state.pool).await.map_err(internal)?;
    if result.rows_affected() == 0 {
        return Err(AppError::NotFound);
    }
    sqlx::query("UPDATE sessions SET revoked_at=? WHERE device_id=? AND revoked_at IS NULL")
        .bind(now())
        .bind(device_id)
        .execute(&state.pool)
        .await
        .map_err(internal)?;
    Ok(StatusCode::NO_CONTENT)
}

async fn upload_key_packages(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<UploadKeyPackagesRequest>,
) -> AppResult<StatusCode> {
    let auth = authenticate(&state, &headers).await?;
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
        let changed = sqlx::query("UPDATE conversation_device_intervals SET left_seq=? WHERE conversation_id=? AND device_id=? AND left_seq IS NULL")
            .bind(group_seq).bind(&id).bind(device_id).execute(&mut *tx).await.map_err(internal)?;
        if changed.rows_affected() != 1 {
            return Err(AppError::Conflict(
                "membership changed while committing".into(),
            ));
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
    let rows = sqlx::query("SELECT DISTINCT e.server_seq,e.event_id,e.conversation_id,e.group_seq,e.epoch,e.kind,e.sender_device_id,e.client_message_id,e.mls_blob,e.created_at FROM events e JOIN conversation_device_intervals i ON i.conversation_id=e.conversation_id AND i.device_id=? WHERE e.server_seq>? AND e.group_seq>=i.joined_seq AND (i.left_seq IS NULL OR e.group_seq<=i.left_seq) ORDER BY e.server_seq LIMIT ?")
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
