use anyhow::{Context, bail, ensure};
use argon2::Argon2;
use base64::{Engine as _, engine::general_purpose::STANDARD};
use chacha20poly1305::{
    XChaCha20Poly1305, XNonce,
    aead::{Aead, KeyInit},
};
use clap::{Parser, Subcommand, ValueEnum};
use ed25519_dalek::{Signer as _, SigningKey};
use futures_util::{SinkExt as _, StreamExt as _};
use openmls::prelude::*;
use openmls_basic_credential::SignatureKeyPair;
use openmls_rust_crypto::OpenMlsRustCrypto;
use rand::{RngCore as _, rngs::OsRng};
use reqwest::{Client, Method};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::Write as _,
    path::{Path, PathBuf},
};
use tls_codec::{Deserialize as _, Serialize as _};
use tokio::io::{AsyncBufReadExt as _, BufReader};
use tokio::time::{Duration, Instant};
use tokio_tungstenite::{
    connect_async,
    tungstenite::{Message as WsMessage, client::IntoClientRequest as _},
};
use uuid::Uuid;
use zeroize::Zeroize;

const STATE_MAGIC: &[u8; 10] = b"DMLSCLI001";
const STATE_VERSION: u32 = 1;
const SUITE: Ciphersuite = Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519;

#[derive(Parser)]
#[command(version, about = "Persistent command-line client for DodoMLS")]
struct Args {
    #[arg(long, env = "DODOMLS_SERVER")]
    server: Option<String>,
    #[arg(long, env = "DODOMLS_STATE", default_value = "dodomls-client.state")]
    state: PathBuf,
    #[arg(long, env = "DODOMLS_STATE_PASSWORD")]
    password: Option<String>,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Create an account UUID on the server. This does not initialize local state.
    AccountCreate,
    /// Register this installation as a new device and create encrypted local state.
    Init {
        #[arg(long)]
        account_uuid: String,
        #[arg(long, default_value = "DodoMLS CLI")]
        device_name: String,
        #[arg(long, default_value_t = 10)]
        key_packages: usize,
    },
    /// Show local identity, cursor, queues and conversations without contacting the server.
    Status,
    /// Perform a fresh UUID challenge login for this device.
    Login,
    /// Publish fresh one-time KeyPackages.
    Publish {
        #[arg(long, default_value_t = 10)]
        count: usize,
    },
    /// List devices attached to this account.
    Devices,
    /// Create a local and server-side MLS conversation.
    Create {
        #[arg(long, value_enum, default_value_t = Kind::Direct)]
        kind: Kind,
    },
    /// Add every active device of an account that currently has a KeyPackage.
    Invite {
        #[arg(long)]
        conversation: String,
        #[arg(long)]
        account_id: String,
    },
    /// Queue and send one encrypted text message.
    Send {
        #[arg(long)]
        conversation: String,
        #[arg(long)]
        text: String,
    },
    /// Receive Welcomes, commits and application messages, then advance the durable cursor.
    Sync,
    /// Retry durable KeyPackage, Commit and message outboxes.
    Retry,
    /// Stay connected and print incoming messages until Ctrl-C.
    Watch,
    /// Realtime text chat; use :sync, :status or :quit for local commands.
    Chat {
        #[arg(long)]
        conversation: String,
    },
}

#[derive(Clone, Copy, ValueEnum)]
enum Kind {
    Direct,
    Group,
}

impl Kind {
    fn as_str(self) -> &'static str {
        match self {
            Self::Direct => "direct",
            Self::Group => "group",
        }
    }
}

#[derive(Debug, Serialize, Deserialize)]
struct LocalConversation {
    kind: String,
}

#[derive(Debug, Serialize, Deserialize)]
struct PendingKeyPackage {
    expires_at: i64,
    blob: String,
}

#[derive(Debug, Serialize, Deserialize)]
struct PendingMessage {
    conversation_id: String,
    request_id: String,
    client_message_id: String,
    epoch: u64,
    blob: String,
}

#[derive(Debug, Serialize, Deserialize)]
struct PendingWelcome {
    target_device_id: String,
    blob: String,
}

#[derive(Debug, Serialize, Deserialize)]
struct PendingCommit {
    conversation_id: String,
    request_id: String,
    intent_id: String,
    expected_epoch: u64,
    blob: String,
    welcomes: Vec<PendingWelcome>,
}

#[derive(Serialize, Deserialize)]
struct ClientState {
    version: u32,
    server: String,
    account_uuid: String,
    account_id: String,
    device_id: String,
    device_name: String,
    auth_signing_key: String,
    access_token: String,
    refresh_token: String,
    mls_signer: SignatureKeyPair,
    storage: BTreeMap<String, String>,
    cursor: i64,
    conversations: BTreeMap<String, LocalConversation>,
    seen_event_ids: BTreeSet<String>,
    pending_key_packages: Vec<PendingKeyPackage>,
    pending_messages: Vec<PendingMessage>,
    pending_commits: Vec<PendingCommit>,
}

struct LocalClient {
    state: ClientState,
    provider: OpenMlsRustCrypto,
}

#[derive(Debug)]
struct HttpStatusError {
    status: reqwest::StatusCode,
    body: String,
}

impl std::fmt::Display for HttpStatusError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "HTTP {}: {}", self.status, self.body)
    }
}

impl std::error::Error for HttpStatusError {}

#[cfg(unix)]
struct StateLock(fs::File);

#[cfg(unix)]
impl StateLock {
    fn acquire(path: &Path) -> anyhow::Result<Self> {
        use std::os::fd::AsRawFd as _;
        let lock_path = path.with_extension("lock");
        if let Some(parent) = lock_path.parent() {
            fs::create_dir_all(parent)?;
        }
        let file = fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(&lock_path)?;
        // SAFETY: flock only observes the valid file descriptor owned by `file`.
        let result = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        ensure!(
            result == 0,
            "client state is already in use by another process"
        );
        Ok(Self(file))
    }
}

#[cfg(unix)]
impl Drop for StateLock {
    fn drop(&mut self) {
        use std::os::fd::AsRawFd as _;
        // SAFETY: the descriptor remains valid until this Drop implementation returns.
        unsafe {
            libc::flock(self.0.as_raw_fd(), libc::LOCK_UN);
        }
    }
}

#[cfg(not(unix))]
struct StateLock;

#[cfg(not(unix))]
impl StateLock {
    fn acquire(_path: &Path) -> anyhow::Result<Self> {
        Ok(Self)
    }
}

fn derive_key(password: &str, salt: &[u8]) -> anyhow::Result<[u8; 32]> {
    let mut key = [0; 32];
    Argon2::default()
        .hash_password_into(password.as_bytes(), salt, &mut key)
        .map_err(|error| anyhow::anyhow!("derive state key: {error}"))?;
    Ok(key)
}

fn save(path: &Path, password: &str, local: &mut LocalClient) -> anyhow::Result<()> {
    local.state.storage = local
        .provider
        .storage()
        .values
        .read()
        .map_err(|_| anyhow::anyhow!("OpenMLS storage lock is poisoned"))?
        .iter()
        .map(|(key, value)| (STANDARD.encode(key), STANDARD.encode(value)))
        .collect();
    let mut plaintext = serde_json::to_vec(&local.state)?;
    let mut salt = [0; 16];
    let mut nonce = [0; 24];
    OsRng.fill_bytes(&mut salt);
    OsRng.fill_bytes(&mut nonce);
    let mut key = derive_key(password, &salt)?;
    let encrypted = XChaCha20Poly1305::new((&key).into())
        .encrypt(XNonce::from_slice(&nonce), plaintext.as_slice())
        .map_err(|_| anyhow::anyhow!("encrypt client state"))?;
    key.zeroize();
    plaintext.zeroize();
    let mut output = Vec::with_capacity(50 + encrypted.len());
    output.extend_from_slice(STATE_MAGIC);
    output.extend_from_slice(&salt);
    output.extend_from_slice(&nonce);
    output.extend_from_slice(&encrypted);
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;
    let temporary = path.with_extension(format!("tmp-{}", Uuid::new_v4()));
    let write_result = (|| -> anyhow::Result<()> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            let mut file = fs::OpenOptions::new()
                .create_new(true)
                .write(true)
                .mode(0o600)
                .open(&temporary)?;
            file.write_all(&output)?;
            file.sync_all()?;
        }
        #[cfg(not(unix))]
        fs::write(&temporary, &output)?;
        fs::rename(&temporary, path)?;
        Ok(())
    })();
    if write_result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    write_result
}

fn load(path: &Path, password: &str) -> anyhow::Result<LocalClient> {
    let input = fs::read(path).with_context(|| format!("read state file {}", path.display()))?;
    if input.len() < 50 || &input[..10] != STATE_MAGIC {
        bail!("invalid DodoMLS CLI state file");
    }
    let mut key = derive_key(password, &input[10..26])?;
    let mut plaintext = XChaCha20Poly1305::new((&key).into())
        .decrypt(XNonce::from_slice(&input[26..50]), &input[50..])
        .map_err(|_| anyhow::anyhow!("wrong state password or corrupted state"))?;
    key.zeroize();
    let mut state: ClientState = serde_json::from_slice(&plaintext)?;
    plaintext.zeroize();
    ensure!(state.version == STATE_VERSION, "unsupported state version");
    let provider = OpenMlsRustCrypto::default();
    {
        let mut values = provider
            .storage()
            .values
            .write()
            .map_err(|_| anyhow::anyhow!("OpenMLS storage lock is poisoned"))?;
        for (key, value) in std::mem::take(&mut state.storage) {
            values.insert(STANDARD.decode(key)?, STANDARD.decode(value)?);
        }
    }
    Ok(LocalClient { state, provider })
}

async fn request(
    http: &Client,
    method: Method,
    url: String,
    token: Option<&str>,
    body: Option<Value>,
) -> anyhow::Result<Value> {
    let mut request = http.request(method, url);
    if let Some(token) = token {
        request = request.bearer_auth(token);
    }
    if let Some(body) = body {
        request = request.json(&body);
    }
    let response = request.send().await?;
    let status = response.status();
    let bytes = response.bytes().await?;
    if !status.is_success() {
        return Err(HttpStatusError {
            status,
            body: String::from_utf8_lossy(&bytes).into_owned(),
        }
        .into());
    }
    if bytes.is_empty() {
        Ok(Value::Null)
    } else {
        serde_json::from_slice(&bytes).context("decode server JSON")
    }
}

fn field(value: &Value, name: &str) -> anyhow::Result<String> {
    value
        .get(name)
        .and_then(Value::as_str)
        .map(str::to_owned)
        .with_context(|| format!("server response is missing {name}"))
}

fn auth_key(state: &ClientState) -> anyhow::Result<SigningKey> {
    let bytes: [u8; 32] = STANDARD
        .decode(&state.auth_signing_key)?
        .try_into()
        .map_err(|_| anyhow::anyhow!("invalid persisted device auth key"))?;
    Ok(SigningKey::from_bytes(&bytes))
}

async fn challenge_login(
    http: &Client,
    server: &str,
    account_uuid: &str,
    signer: &SigningKey,
    device_id: Option<&str>,
    device_name: Option<&str>,
) -> anyhow::Result<Value> {
    let challenge = request(
        http,
        Method::POST,
        format!("{server}/v1/auth/uuid/challenge"),
        None,
        Some(json!({"account_uuid": account_uuid})),
    )
    .await?;
    let challenge_bytes = STANDARD.decode(field(&challenge, "challenge")?)?;
    let signature = signer.sign(&challenge_bytes);
    request(
        http,
        Method::POST,
        format!("{server}/v1/auth/uuid/complete"),
        None,
        Some(json!({
            "account_uuid": account_uuid,
            "challenge_id": field(&challenge, "challenge_id")?,
            "device_id": device_id,
            "device_name": device_name,
            "device_auth_public_key": STANDARD.encode(signer.verifying_key().as_bytes()),
            "signature": STANDARD.encode(signature.to_bytes())
        })),
    )
    .await
}

fn apply_login(state: &mut ClientState, login: &Value) -> anyhow::Result<()> {
    state.account_id = field(login, "account_id")?;
    state.device_id = field(login, "device_id")?;
    state.access_token = field(login, "access_token")?;
    state.refresh_token = field(login, "refresh_token")?;
    Ok(())
}

async fn fresh_login(http: &Client, local: &mut LocalClient) -> anyhow::Result<()> {
    let signer = auth_key(&local.state)?;
    let login = challenge_login(
        http,
        &local.state.server,
        &local.state.account_uuid,
        &signer,
        Some(&local.state.device_id),
        None,
    )
    .await?;
    apply_login(&mut local.state, &login)
}

async fn refresh_or_login(http: &Client, local: &mut LocalClient) -> anyhow::Result<()> {
    let refreshed = request(
        http,
        Method::POST,
        format!("{}/v1/session/refresh", local.state.server),
        None,
        Some(json!({"refresh_token": local.state.refresh_token})),
    )
    .await;
    match refreshed {
        Ok(login) => apply_login(&mut local.state, &login),
        Err(_) => fresh_login(http, local).await,
    }
}

fn mls_credential(local: &LocalClient) -> CredentialWithKey {
    CredentialWithKey {
        credential: BasicCredential::new(local.state.device_id.as_bytes().to_vec()).into(),
        signature_key: local.state.mls_signer.public().into(),
    }
}

fn plaintext_config() -> MlsGroupCreateConfig {
    MlsGroupCreateConfig::builder()
        .use_ratchet_tree_extension(true)
        .wire_format_policy(MIXED_PLAINTEXT_WIRE_FORMAT_POLICY)
        .build()
}

fn ciphertext_config() -> MlsGroupJoinConfig {
    MlsGroupJoinConfig::builder()
        .use_ratchet_tree_extension(true)
        .wire_format_policy(MIXED_CIPHERTEXT_WIRE_FORMAT_POLICY)
        .build()
}

fn plaintext_join_config() -> MlsGroupJoinConfig {
    MlsGroupJoinConfig::builder()
        .use_ratchet_tree_extension(true)
        .wire_format_policy(MIXED_PLAINTEXT_WIRE_FORMAT_POLICY)
        .build()
}

fn load_group(local: &LocalClient, id: &str) -> anyhow::Result<MlsGroup> {
    MlsGroup::load(
        local.provider.storage(),
        &GroupId::from_slice(id.as_bytes()),
    )?
    .with_context(|| format!("conversation {id} is not present in local MLS state"))
}

async fn queue_key_packages(
    local: &mut LocalClient,
    path: &Path,
    password: &str,
    count: usize,
) -> anyhow::Result<()> {
    ensure!(
        (1..=100).contains(&count),
        "count must be between 1 and 100"
    );
    let expires_at = chrono::Utc::now().timestamp() + 30 * 86400;
    for _ in 0..count {
        let package = KeyPackage::builder().build(
            SUITE,
            &local.provider,
            &local.state.mls_signer,
            mls_credential(local),
        )?;
        local.state.pending_key_packages.push(PendingKeyPackage {
            expires_at,
            blob: STANDARD.encode(package.key_package().tls_serialize_detached()?),
        });
    }
    save(path, password, local)
}

async fn flush_key_packages(http: &Client, local: &mut LocalClient) -> anyhow::Result<usize> {
    if local.state.pending_key_packages.is_empty() {
        return Ok(0);
    }
    let packages: Vec<_> = local
        .state
        .pending_key_packages
        .iter()
        .map(|package| {
            json!({"cipher_suite": 1, "expires_at": package.expires_at, "blob": package.blob})
        })
        .collect();
    let result = request(
        http,
        Method::POST,
        format!("{}/v1/key-packages/batch", local.state.server),
        Some(&local.state.access_token),
        Some(json!({"packages": packages})),
    )
    .await;
    if let Err(error) = result {
        let duplicate_retry = error
            .downcast_ref::<HttpStatusError>()
            .is_some_and(|error| error.status == reqwest::StatusCode::CONFLICT);
        if !duplicate_retry {
            return Err(error);
        }
    }
    let count = local.state.pending_key_packages.len();
    local.state.pending_key_packages.clear();
    Ok(count)
}

async fn flush_commits(http: &Client, local: &mut LocalClient) -> anyhow::Result<usize> {
    let mut sent = 0;
    while let Some(pending) = local.state.pending_commits.first() {
        request(
            http,
            Method::POST,
            format!(
                "{}/v1/conversations/{}/commits",
                local.state.server, pending.conversation_id
            ),
            Some(&local.state.access_token),
            Some(json!({
                "request_id": pending.request_id,
                "intent_id": pending.intent_id,
                "expected_epoch": pending.expected_epoch,
                "mls_public_message": pending.blob,
                "welcomes": pending.welcomes
            })),
        )
        .await?;
        let conversation_id = pending.conversation_id.clone();
        let mut group = load_group(local, &conversation_id)?;
        group.merge_pending_commit(&local.provider)?;
        group.set_configuration(local.provider.storage(), &ciphertext_config())?;
        local.state.pending_commits.remove(0);
        sent += 1;
    }
    Ok(sent)
}

async fn flush_messages(http: &Client, local: &mut LocalClient) -> anyhow::Result<usize> {
    let mut sent = 0;
    while let Some(pending) = local.state.pending_messages.first() {
        request(
            http,
            Method::POST,
            format!(
                "{}/v1/conversations/{}/messages",
                local.state.server, pending.conversation_id
            ),
            Some(&local.state.access_token),
            Some(json!({
                "request_id": pending.request_id,
                "client_message_id": pending.client_message_id,
                "epoch": pending.epoch,
                "mls_private_message": pending.blob
            })),
        )
        .await?;
        local.state.pending_messages.remove(0);
        sent += 1;
    }
    Ok(sent)
}

async fn flush_all(
    http: &Client,
    local: &mut LocalClient,
) -> anyhow::Result<(usize, usize, usize)> {
    let keys = flush_key_packages(http, local).await?;
    let commits = flush_commits(http, local).await?;
    let messages = flush_messages(http, local).await?;
    Ok((keys, commits, messages))
}

async fn receive_welcomes(http: &Client, local: &mut LocalClient) -> anyhow::Result<Vec<String>> {
    let values = request(
        http,
        Method::GET,
        format!("{}/v1/welcomes", local.state.server),
        Some(&local.state.access_token),
        None,
    )
    .await?;
    let mut accepted = Vec::new();
    for welcome in values.as_array().context("welcomes is not an array")? {
        let id = field(welcome, "id")?;
        let conversation_id = field(welcome, "conversation_id")?;
        let event_id = field(welcome, "event_id")?;
        if !local.state.conversations.contains_key(&conversation_id) {
            let message = MlsMessageIn::tls_deserialize_exact(
                STANDARD.decode(field(welcome, "welcome_blob")?)?,
            )?;
            let body = match message.extract() {
                MlsMessageBodyIn::Welcome(value) => value,
                _ => bail!("server returned a non-Welcome message"),
            };
            StagedWelcome::new_from_welcome(&local.provider, &ciphertext_config(), body, None)?
                .into_group(&local.provider)?;
            local.state.conversations.insert(
                conversation_id.clone(),
                LocalConversation {
                    kind: "unknown".into(),
                },
            );
        }
        local.state.seen_event_ids.insert(event_id);
        accepted.push(id);
    }
    Ok(accepted)
}

async fn ack_welcomes(
    http: &Client,
    local: &LocalClient,
    welcome_ids: &[String],
) -> anyhow::Result<()> {
    for id in welcome_ids {
        request(
            http,
            Method::POST,
            format!("{}/v1/welcomes/{id}/ack", local.state.server),
            Some(&local.state.access_token),
            None,
        )
        .await?;
    }
    Ok(())
}

async fn sync_events(http: &Client, local: &mut LocalClient) -> anyhow::Result<Vec<String>> {
    let response = request(
        http,
        Method::GET,
        format!(
            "{}/v1/events?after={}&limit=500",
            local.state.server, local.state.cursor
        ),
        Some(&local.state.access_token),
        None,
    )
    .await?;
    let mut messages = Vec::new();
    for event in response["events"]
        .as_array()
        .context("events is not an array")?
    {
        let server_seq = event["server_seq"].as_i64().context("missing server_seq")?;
        let event_id = field(event, "event_id")?;
        let conversation_id = field(event, "conversation_id")?;
        let sender = field(event, "sender_device_id")?;
        if local.state.seen_event_ids.contains(&event_id) || sender == local.state.device_id {
            local.state.cursor = server_seq;
            local.state.seen_event_ids.insert(event_id);
            continue;
        }
        let mut group = load_group(local, &conversation_id)?;
        let incoming =
            MlsMessageIn::tls_deserialize_exact(STANDARD.decode(field(event, "mls_blob")?)?)?;
        let processed =
            group.process_message(&local.provider, incoming.try_into_protocol_message()?)?;
        match processed.into_content() {
            ProcessedMessageContent::ApplicationMessage(message) => {
                let text = String::from_utf8(message.into_bytes())?;
                messages.push(format!("[{conversation_id}] {sender}: {text}"));
            }
            ProcessedMessageContent::StagedCommitMessage(commit) => {
                group.merge_staged_commit(&local.provider, *commit)?;
                group.set_configuration(local.provider.storage(), &ciphertext_config())?;
            }
            _ => bail!("unsupported MLS event content for {event_id}"),
        }
        local.state.cursor = server_seq;
        local.state.seen_event_ids.insert(event_id);
    }
    Ok(messages)
}

async fn ack_cursor(http: &Client, local: &LocalClient) -> anyhow::Result<()> {
    request(
        http,
        Method::POST,
        format!("{}/v1/events/ack", local.state.server),
        Some(&local.state.access_token),
        Some(json!({"server_seq": local.state.cursor})),
    )
    .await?;
    Ok(())
}

async fn do_sync(
    http: &Client,
    local: &mut LocalClient,
    path: &Path,
    password: &str,
) -> anyhow::Result<Vec<String>> {
    let welcome_ids = receive_welcomes(http, local).await?;
    let messages = sync_events(http, local).await?;
    save(path, password, local)?;
    ack_welcomes(http, local, &welcome_ids).await?;
    ack_cursor(http, local).await?;
    Ok(messages)
}

async fn queue_message(
    local: &mut LocalClient,
    path: &Path,
    password: &str,
    conversation_id: &str,
    text: &str,
) -> anyhow::Result<()> {
    ensure!(!text.is_empty(), "message cannot be empty");
    let mut group = load_group(local, conversation_id)?;
    ensure!(
        !local
            .state
            .pending_commits
            .iter()
            .any(|pending| pending.conversation_id == conversation_id),
        "conversation has an unconfirmed pending Commit; run retry first"
    );
    let epoch = group.epoch().as_u64();
    let message =
        group.create_message(&local.provider, &local.state.mls_signer, text.as_bytes())?;
    local.state.pending_messages.push(PendingMessage {
        conversation_id: conversation_id.into(),
        request_id: Uuid::new_v4().to_string(),
        client_message_id: Uuid::new_v4().to_string(),
        epoch,
        blob: STANDARD.encode(message.tls_serialize_detached()?),
    });
    save(path, password, local)
}

fn print_status(local: &ClientState, path: &Path) {
    println!("state={}", path.display());
    println!("server={}", local.server);
    println!("account_id={}", local.account_id);
    println!("device_id={}", local.device_id);
    println!("device_name={}", local.device_name);
    println!("cursor={}", local.cursor);
    println!("conversations={}", local.conversations.len());
    for (id, conversation) in &local.conversations {
        println!("  {id} ({})", conversation.kind);
    }
    println!(
        "outbox=key_packages:{}, commits:{}, messages:{}",
        local.pending_key_packages.len(),
        local.pending_commits.len(),
        local.pending_messages.len()
    );
}

fn websocket_url(server: &str) -> anyhow::Result<String> {
    if let Some(rest) = server.strip_prefix("https://") {
        Ok(format!("wss://{rest}/v1/realtime"))
    } else if let Some(rest) = server.strip_prefix("http://") {
        Ok(format!("ws://{rest}/v1/realtime"))
    } else {
        bail!("server URL must start with http:// or https://")
    }
}

fn notification_requires_sync(text: &str) -> bool {
    serde_json::from_str::<Value>(text)
        .ok()
        .and_then(|value| value["type"].as_str().map(str::to_owned))
        .is_some_and(|kind| {
            matches!(
                kind.as_str(),
                "ready" | "events_available" | "resync_required"
            )
        })
}

fn increase_backoff(seconds: u64) -> u64 {
    (seconds.saturating_mul(2)).clamp(1, 30)
}

async fn synchronize_and_print(
    http: &Client,
    local: &mut LocalClient,
    path: &Path,
    password: &str,
) -> anyhow::Result<usize> {
    let messages = do_sync(http, local, path, password).await?;
    for message in &messages {
        println!("{message}");
    }
    Ok(messages.len())
}

async fn realtime_loop(
    http: &Client,
    local: &mut LocalClient,
    path: &Path,
    password: &str,
    conversation: Option<&str>,
) -> anyhow::Result<()> {
    let (keys, commits, messages) = flush_all(http, local).await?;
    save(path, password, local)?;
    let received = synchronize_and_print(http, local, path, password).await?;
    println!(
        "realtime starting: received={received} retried_key_packages={keys} retried_commits={commits} retried_messages={messages}"
    );
    if let Some(id) = conversation {
        load_group(local, id)?;
        println!("chat {id}; commands: :sync, :status, :quit");
        print!("> ");
        std::io::stdout().flush()?;
    } else {
        println!("watching for messages; press Ctrl-C to stop");
    }

    let mut input = BufReader::new(tokio::io::stdin()).lines();
    let mut backoff_seconds = 1_u64;
    loop {
        let mut request = websocket_url(&local.state.server)?.into_client_request()?;
        request.headers_mut().insert(
            "Authorization",
            format!("Bearer {}", local.state.access_token).parse()?,
        );
        let connected = tokio::time::timeout(Duration::from_secs(15), connect_async(request)).await;
        let (mut socket, _) = match connected {
            Ok(Ok(connection)) => connection,
            Ok(Err(error)) => {
                eprintln!("realtime connection failed: {error}; retrying in {backoff_seconds}s");
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => return Ok(()),
                    _ = tokio::time::sleep(Duration::from_secs(backoff_seconds)) => {}
                }
                backoff_seconds = increase_backoff(backoff_seconds);
                if let Err(error) = refresh_or_login(http, local).await {
                    eprintln!("session renewal failed: {error}");
                } else {
                    save(path, password, local)?;
                }
                continue;
            }
            Err(_) => {
                eprintln!("realtime connection timed out; retrying in {backoff_seconds}s");
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => return Ok(()),
                    _ = tokio::time::sleep(Duration::from_secs(backoff_seconds)) => {}
                }
                backoff_seconds = increase_backoff(backoff_seconds);
                continue;
            }
        };
        backoff_seconds = 1;
        let mut last_activity = Instant::now();
        let mut heartbeat = tokio::time::interval_at(
            Instant::now() + Duration::from_secs(25),
            Duration::from_secs(25),
        );
        let mut session_renewal = tokio::time::interval_at(
            Instant::now() + Duration::from_secs(10 * 60),
            Duration::from_secs(10 * 60),
        );

        loop {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => return Ok(()),
                line = input.next_line(), if conversation.is_some() => {
                    let Some(line) = line? else { return Ok(()); };
                    match line.trim() {
                        "" => {}
                        ":quit" => return Ok(()),
                        ":status" => print_status(&local.state, path),
                        ":sync" => { synchronize_and_print(http, local, path, password).await?; }
                        text => {
                            synchronize_and_print(http, local, path, password).await?;
                            let id = conversation.expect("chat branch requires conversation");
                            queue_message(local, path, password, id, text).await?;
                            flush_messages(http, local).await?;
                            save(path, password, local)?;
                            println!("sent");
                        }
                    }
                    print!("> ");
                    std::io::stdout().flush()?;
                }
                message = socket.next() => match message {
                    Some(Ok(WsMessage::Text(text))) => {
                        last_activity = Instant::now();
                        if notification_requires_sync(&text) {
                            if let Err(error) = synchronize_and_print(http, local, path, password).await {
                                eprintln!("automatic sync failed: {error}");
                                break;
                            }
                            if conversation.is_some() {
                                print!("> ");
                                std::io::stdout().flush()?;
                            }
                        }
                    }
                    Some(Ok(WsMessage::Ping(payload))) => {
                        last_activity = Instant::now();
                        if socket.send(WsMessage::Pong(payload)).await.is_err() { break; }
                    }
                    Some(Ok(WsMessage::Pong(_))) => last_activity = Instant::now(),
                    Some(Ok(WsMessage::Close(_))) | None => break,
                    Some(Err(error)) => {
                        eprintln!("realtime socket error: {error}");
                        break;
                    }
                    Some(Ok(_)) => {}
                },
                _ = heartbeat.tick() => {
                    if last_activity.elapsed() > Duration::from_secs(75) {
                        eprintln!("realtime heartbeat timed out");
                        break;
                    }
                    if socket.send(WsMessage::Ping(Vec::new().into())).await.is_err() { break; }
                }
                _ = session_renewal.tick() => {
                    if let Err(error) = refresh_or_login(http, local).await {
                        eprintln!("session renewal failed: {error}");
                        break;
                    }
                    save(path, password, local)?;
                }
            }
        }
        eprintln!("realtime disconnected; retrying in {backoff_seconds}s");
        tokio::select! {
            _ = tokio::signal::ctrl_c() => return Ok(()),
            _ = tokio::time::sleep(Duration::from_secs(backoff_seconds)) => {}
        }
        backoff_seconds = increase_backoff(backoff_seconds);
        if let Err(error) = refresh_or_login(http, local).await {
            eprintln!("session renewal failed: {error}");
        } else {
            save(path, password, local)?;
        }
    }
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let args = Args::parse();
    let server = args
        .server
        .as_deref()
        .unwrap_or("http://127.0.0.1:8080")
        .trim_end_matches('/')
        .to_owned();
    let http = Client::new();

    if matches!(args.command, Command::AccountCreate) {
        let account = request(
            &http,
            Method::POST,
            format!("{server}/v1/accounts"),
            None,
            None,
        )
        .await?;
        println!("account_uuid={}", field(&account, "account_uuid")?);
        println!("account_id={}", field(&account, "account_id")?);
        println!("qr_payload={}", field(&account, "qr_payload")?);
        return Ok(());
    }

    let password = args
        .password
        .as_deref()
        .context("use --password or DODOMLS_STATE_PASSWORD")?;
    ensure!(!password.is_empty(), "state password cannot be empty");
    let _state_lock = StateLock::acquire(&args.state)?;

    if let Command::Init {
        account_uuid,
        device_name,
        key_packages,
    } = &args.command
    {
        ensure!(!args.state.exists(), "state file already exists");
        let auth_signer = SigningKey::generate(&mut OsRng);
        let login = challenge_login(
            &http,
            &server,
            account_uuid,
            &auth_signer,
            None,
            Some(device_name),
        )
        .await?;
        let provider = OpenMlsRustCrypto::default();
        let mls_signer = SignatureKeyPair::new(SUITE.signature_algorithm())?;
        mls_signer.store(provider.storage())?;
        let mut local = LocalClient {
            provider,
            state: ClientState {
                version: STATE_VERSION,
                server,
                account_uuid: account_uuid.clone(),
                account_id: field(&login, "account_id")?,
                device_id: field(&login, "device_id")?,
                device_name: device_name.clone(),
                auth_signing_key: STANDARD.encode(auth_signer.to_bytes()),
                access_token: field(&login, "access_token")?,
                refresh_token: field(&login, "refresh_token")?,
                mls_signer,
                storage: BTreeMap::new(),
                cursor: 0,
                conversations: BTreeMap::new(),
                seen_event_ids: BTreeSet::new(),
                pending_key_packages: Vec::new(),
                pending_messages: Vec::new(),
                pending_commits: Vec::new(),
            },
        };
        save(&args.state, password, &mut local)?;
        queue_key_packages(&mut local, &args.state, password, *key_packages).await?;
        let published = flush_key_packages(&http, &mut local).await?;
        save(&args.state, password, &mut local)?;
        println!("device_id={}", local.state.device_id);
        println!("account_id={}", local.state.account_id);
        println!("published_key_packages={published}");
        return Ok(());
    }

    let mut local = load(&args.state, password)?;
    if args.server.is_some() {
        ensure!(
            local.state.server == server,
            "--server does not match the server stored in this client state"
        );
    }
    if matches!(args.command, Command::Status) {
        print_status(&local.state, &args.state);
        return Ok(());
    }

    if matches!(args.command, Command::Login) {
        fresh_login(&http, &mut local).await?;
        save(&args.state, password, &mut local)?;
        println!("login refreshed for device {}", local.state.device_id);
        return Ok(());
    }

    refresh_or_login(&http, &mut local).await?;
    save(&args.state, password, &mut local)?;

    match args.command {
        Command::Publish { count } => {
            flush_key_packages(&http, &mut local).await?;
            queue_key_packages(&mut local, &args.state, password, count).await?;
            let published = flush_key_packages(&http, &mut local).await?;
            save(&args.state, password, &mut local)?;
            println!("published_key_packages={published}");
        }
        Command::Devices => {
            let devices = request(
                &http,
                Method::GET,
                format!("{}/v1/devices", local.state.server),
                Some(&local.state.access_token),
                None,
            )
            .await?;
            println!("{}", serde_json::to_string_pretty(&devices)?);
        }
        Command::Create { kind } => {
            let response = request(
                &http,
                Method::POST,
                format!("{}/v1/conversations", local.state.server),
                Some(&local.state.access_token),
                Some(json!({"kind": kind.as_str()})),
            )
            .await?;
            let id = field(&response, "id")?;
            MlsGroup::new_with_group_id(
                &local.provider,
                &local.state.mls_signer,
                &plaintext_config(),
                GroupId::from_slice(id.as_bytes()),
                mls_credential(&local),
            )?;
            local.state.conversations.insert(
                id.clone(),
                LocalConversation {
                    kind: kind.as_str().into(),
                },
            );
            save(&args.state, password, &mut local)?;
            println!("conversation_id={id}");
        }
        Command::Invite {
            conversation,
            account_id,
        } => {
            ensure!(
                !local
                    .state
                    .pending_commits
                    .iter()
                    .any(|pending| pending.conversation_id == conversation),
                "conversation already has a pending Commit; run retry first"
            );
            let claimed = request(
                &http,
                Method::POST,
                format!("{}/v1/key-packages/claim", local.state.server),
                Some(&local.state.access_token),
                Some(json!({"account_ids": [account_id]})),
            )
            .await?;
            let packages = claimed
                .as_array()
                .context("claim response is not an array")?;
            ensure!(
                !packages.is_empty(),
                "target account has no available KeyPackage"
            );
            let mut device_ids = Vec::new();
            let mut references = BTreeMap::new();
            let mut validated = Vec::new();
            for package in packages {
                let device_id = field(package, "device_id")?;
                references.insert(device_id.clone(), field(package, "ref_hash")?);
                device_ids.push(device_id);
                validated.push(
                    KeyPackageIn::tls_deserialize_exact(STANDARD.decode(field(package, "blob")?)?)?
                        .validate(local.provider.crypto(), ProtocolVersion::Mls10)?,
                );
            }
            let mut group = load_group(&local, &conversation)?;
            group.set_configuration(local.provider.storage(), &plaintext_join_config())?;
            let expected_epoch = group.epoch().as_u64();
            let (commit, welcome, _) =
                group.add_members(&local.provider, &local.state.mls_signer, &validated)?;
            let intent = request(
                &http,
                Method::POST,
                format!(
                    "{}/v1/conversations/{conversation}/membership-intents",
                    local.state.server
                ),
                Some(&local.state.access_token),
                Some(json!({
                    "expected_epoch": expected_epoch,
                    "delta": {
                        "add_device_ids": device_ids,
                        "add_key_package_refs": references,
                        "remove_device_ids": []
                    }
                })),
            )
            .await?;
            let welcome_blob = STANDARD.encode(welcome.tls_serialize_detached()?);
            let welcomes = device_ids
                .into_iter()
                .map(|target_device_id| PendingWelcome {
                    target_device_id,
                    blob: welcome_blob.clone(),
                })
                .collect();
            local.state.pending_commits.push(PendingCommit {
                conversation_id: conversation,
                request_id: Uuid::new_v4().to_string(),
                intent_id: field(&intent, "intent_id")?,
                expected_epoch,
                blob: STANDARD.encode(commit.tls_serialize_detached()?),
                welcomes,
            });
            save(&args.state, password, &mut local)?;
            let sent = flush_commits(&http, &mut local).await?;
            save(&args.state, password, &mut local)?;
            println!("commits_sent={sent}");
        }
        Command::Send { conversation, text } => {
            let received = do_sync(&http, &mut local, &args.state, password).await?;
            for message in received {
                println!("{message}");
            }
            flush_messages(&http, &mut local).await?;
            queue_message(&mut local, &args.state, password, &conversation, &text).await?;
            let sent = flush_messages(&http, &mut local).await?;
            save(&args.state, password, &mut local)?;
            println!("messages_sent={sent}");
        }
        Command::Sync => {
            let (_, commits, sent) = flush_all(&http, &mut local).await?;
            save(&args.state, password, &mut local)?;
            let messages = do_sync(&http, &mut local, &args.state, password).await?;
            for message in &messages {
                println!("{message}");
            }
            println!(
                "received_messages={} retried_commits={commits} retried_messages={sent} cursor={}",
                messages.len(),
                local.state.cursor
            );
        }
        Command::Retry => {
            let (keys, commits, messages) = flush_all(&http, &mut local).await?;
            save(&args.state, password, &mut local)?;
            println!("published={keys} commits={commits} messages={messages}");
        }
        Command::Watch => {
            realtime_loop(&http, &mut local, &args.state, password, None).await?;
        }
        Command::Chat { conversation } => {
            realtime_loop(
                &http,
                &mut local,
                &args.state,
                password,
                Some(&conversation),
            )
            .await?;
        }
        Command::AccountCreate | Command::Init { .. } | Command::Status | Command::Login => {
            unreachable!()
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temporary_state() -> PathBuf {
        PathBuf::from(format!("/tmp/dodomls-cli-test-{}.state", Uuid::new_v4()))
    }

    fn test_client() -> LocalClient {
        let provider = OpenMlsRustCrypto::default();
        let signer = SignatureKeyPair::new(SUITE.signature_algorithm()).unwrap();
        signer.store(provider.storage()).unwrap();
        LocalClient {
            provider,
            state: ClientState {
                version: STATE_VERSION,
                server: "http://localhost".into(),
                account_uuid: "account-secret".into(),
                account_id: "account-id".into(),
                device_id: "device-id".into(),
                device_name: "device".into(),
                auth_signing_key: STANDARD.encode([7_u8; 32]),
                access_token: "access-secret".into(),
                refresh_token: "refresh-secret".into(),
                mls_signer: signer,
                storage: BTreeMap::new(),
                cursor: 9,
                conversations: BTreeMap::new(),
                seen_event_ids: BTreeSet::new(),
                pending_key_packages: vec![],
                pending_messages: vec![],
                pending_commits: vec![],
            },
        }
    }

    #[test]
    fn encrypted_state_round_trip() {
        let path = temporary_state();
        let mut local = test_client();
        local.state.pending_messages.push(PendingMessage {
            conversation_id: "group".into(),
            request_id: "request".into(),
            client_message_id: "message".into(),
            epoch: 3,
            blob: "ciphertext".into(),
        });
        save(&path, "long test password", &mut local).unwrap();
        let bytes = fs::read(&path).unwrap();
        assert!(!bytes.windows(14).any(|value| value == b"account-secret"));
        assert!(load(&path, "wrong").is_err());
        let loaded = load(&path, "long test password").unwrap();
        assert_eq!(loaded.state.device_id, "device-id");
        assert_eq!(loaded.state.cursor, 9);
        assert_eq!(loaded.state.pending_messages.len(), 1);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            assert_eq!(
                fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
        fs::remove_file(path).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn state_lock_rejects_a_second_writer() {
        let path = temporary_state();
        let first = StateLock::acquire(&path).unwrap();
        assert!(StateLock::acquire(&path).is_err());
        drop(first);
        assert!(StateLock::acquire(&path).is_ok());
        fs::remove_file(path.with_extension("lock")).unwrap();
    }

    #[test]
    fn realtime_protocol_helpers_are_strict_and_bounded() {
        assert_eq!(
            websocket_url("http://localhost:8080").unwrap(),
            "ws://localhost:8080/v1/realtime"
        );
        assert_eq!(
            websocket_url("https://chat.example").unwrap(),
            "wss://chat.example/v1/realtime"
        );
        assert!(websocket_url("ftp://example").is_err());
        assert!(notification_requires_sync(r#"{"type":"ready"}"#));
        assert!(notification_requires_sync(
            r#"{"type":"events_available","server_seq":42}"#
        ));
        assert!(notification_requires_sync(r#"{"type":"resync_required"}"#));
        assert!(!notification_requires_sync(r#"{"type":"unknown"}"#));
        assert!(!notification_requires_sync("not-json"));
        assert_eq!(increase_backoff(1), 2);
        assert_eq!(increase_backoff(16), 30);
        assert_eq!(increase_backoff(30), 30);
    }
}
