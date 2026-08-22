use anyhow::{Context, bail, ensure};
use argon2::Argon2;
use base64::{Engine as _, engine::general_purpose::STANDARD};
use chacha20poly1305::{
    XChaCha20Poly1305, XNonce,
    aead::{Aead, KeyInit, Payload},
};
use clap::{Parser, Subcommand, ValueEnum};
use dodomls_domain::{GroupCallJoin, GroupCallView};
use ed25519_dalek::{Signer as _, SigningKey};
use futures_util::{SinkExt as _, StreamExt as _};
use hkdf::Hkdf;
use hmac::{Hmac, Mac as _};
use openmls::prelude::*;
use openmls_basic_credential::SignatureKeyPair;
use openmls_rust_crypto::OpenMlsRustCrypto;
use openmls_traits::storage::StorageProvider as _;
use rand::{RngCore as _, rngs::OsRng};
use reqwest::{Client, Method};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::{Read as _, Write as _},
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
use zeroize::{Zeroize, Zeroizing};

const STATE_MAGIC: &[u8; 10] = b"DMLSCLI001";
const STATE_VERSION: u32 = 2;
const MAX_HISTORY_PER_CONVERSATION: usize = 10_000;
const ATTACHMENT_CHUNK_BYTES: usize = 4 * 1024 * 1024;
const ATTACHMENT_TAG_BYTES: usize = 16;
const MAX_ATTACHMENT_BYTES: u64 = 500 * 1024 * 1024;
const APP_ENVELOPE_PREFIX: &[u8] = b"DODOMLS-APP-1\0";
const KEY_PACKAGE_LOW_WATERMARK: i64 = 5;
const KEY_PACKAGE_TARGET: i64 = 10;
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
    /// Show this device's server inventory and automatically replenish it if low.
    KeyPackages,
    /// List devices attached to this account.
    Devices,
    /// Show this account's per-conversation device lifecycle progress.
    DeviceLifecycle,
    /// Show add/remove lifecycle work assigned to conversations owned by this device.
    LifecycleRequests,
    /// Execute pending lifecycle Add/Remove Commits; failures remain retryable.
    ProcessLifecycle,
    /// Show the newest account security events.
    SecurityEvents,
    /// Replace the UUID login secret with a user-supplied UUIDv4.
    RotateUuid {
        #[arg(long, env = "DODOMLS_NEW_ACCOUNT_UUID")]
        new_account_uuid: String,
    },
    /// Show the server-side username and TOTP status.
    Profile,
    /// Set or change the globally unique system username.
    SetUsername {
        #[arg(long)]
        username: String,
    },
    /// Generate a pending TOTP secret and authenticator QR payload.
    TotpSetup,
    /// Confirm TOTP and print one-time recovery codes.
    TotpConfirm {
        #[arg(long, env = "DODOMLS_TOTP_CODE")]
        code: String,
    },
    /// Disable TOTP using a current code or recovery code; all sessions are revoked.
    TotpDisable {
        #[arg(long, env = "DODOMLS_TOTP_CODE")]
        code: String,
    },
    /// Revoke one device on this account and request MLS removal from its conversations.
    RevokeDevice {
        #[arg(long)]
        device_id: String,
    },
    /// Create a local and server-side MLS conversation.
    Create {
        #[arg(long, value_enum, default_value_t = Kind::Direct)]
        kind: Kind,
        #[arg(long)]
        username: Option<String>,
        #[arg(long)]
        name: Option<String>,
    },
    /// Add every active device of an account that currently has a KeyPackage.
    Invite {
        #[arg(long)]
        conversation: String,
        #[arg(long)]
        account_id: String,
    },
    /// List active MLS members and their server leaf indices.
    Members {
        #[arg(long)]
        conversation: String,
    },
    /// Remove one device with a real MLS Remove Commit.
    RemoveDevice {
        #[arg(long)]
        conversation: String,
        #[arg(long)]
        device_id: String,
    },
    /// Remove every active device belonging to an account.
    RemoveAccount {
        #[arg(long)]
        conversation: String,
        #[arg(long)]
        account_id: String,
    },
    /// List revoked-device removal work visible to this group owner.
    RemovalRequests,
    /// Execute all pending revoked-device removals with MLS Remove Commits.
    RemoveRevoked,
    /// Queue and send one encrypted text message.
    Send {
        #[arg(long)]
        conversation: String,
        #[arg(long)]
        text: String,
    },
    /// Encrypt, upload and send one file reference through MLS.
    SendFile {
        #[arg(long)]
        conversation: String,
        #[arg(long)]
        path: PathBuf,
        #[arg(long, default_value = "application/octet-stream")]
        mime: String,
        /// Discard matching local upload progress and create a fresh encrypted upload.
        #[arg(long)]
        restart: bool,
    },
    /// Download and decrypt an attachment referenced in local message history.
    ReceiveFile {
        #[arg(long)]
        attachment: String,
        #[arg(long)]
        output: PathBuf,
        #[arg(long)]
        replace: bool,
    },
    /// Receive Welcomes, commits and application messages, then advance the durable cursor.
    Sync,
    /// Retry durable KeyPackage, Commit, message and attachment-upload outboxes.
    Retry,
    /// Stay connected and print incoming messages until Ctrl-C.
    Watch,
    /// Realtime text chat; use :sync, :status or :quit for local commands.
    Chat {
        #[arg(long)]
        conversation: String,
    },
    /// List server conversations, membership summary, last event and read cursor.
    Conversations,
    /// List local conversations, names and unread counts without contacting the server.
    LocalConversations,
    /// Show local decrypted message history and mark the conversation as read.
    History {
        #[arg(long)]
        conversation: String,
        #[arg(long, default_value_t = 50)]
        limit: usize,
    },
    /// List server-side contacts, remarks and block state.
    Contacts,
    /// List locally configured account aliases.
    LocalAliases,
    /// Add a contact by unique username; repeated calls update the same contact.
    AddContact {
        #[arg(long)]
        username: String,
        #[arg(long, default_value = "")]
        remark: String,
    },
    /// Update one contact remark.
    UpdateContact {
        #[arg(long)]
        username: String,
        #[arg(long)]
        remark: String,
    },
    /// Delete one contact relation.
    DeleteContact {
        #[arg(long)]
        username: String,
    },
    /// Block an account by username.
    BlockContact {
        #[arg(long)]
        username: String,
    },
    /// Rename a server-side group; owner only.
    RenameGroup {
        #[arg(long)]
        conversation: String,
        #[arg(long)]
        name: String,
    },
    /// Start or return the active LiveKit-backed group call.
    CallStart {
        #[arg(long)]
        conversation: String,
    },
    /// Show the active group call, if any.
    CallStatus {
        #[arg(long)]
        conversation: String,
    },
    /// Mint a short-lived SFU token and export this epoch's SFrame base key.
    CallJoin {
        #[arg(long)]
        call: String,
        /// Private JSON handoff for a LiveKit/SFrame media client.
        #[arg(long)]
        output: PathBuf,
    },
    /// Mark this device as having left a call.
    CallLeave {
        #[arg(long)]
        call: String,
    },
    /// End a call; allowed for its starter or the group owner.
    CallEnd {
        #[arg(long)]
        call: String,
    },
    /// Set a local alias for an account.
    SetAlias {
        #[arg(long)]
        account_id: String,
        #[arg(long)]
        alias: String,
    },
    /// Remove a local account alias.
    RemoveAlias {
        #[arg(long)]
        account_id: String,
    },
    /// Set a local display name for a conversation.
    SetConversationName {
        #[arg(long)]
        conversation: String,
        #[arg(long)]
        name: String,
    },
    /// Remove a local conversation display name.
    ClearConversationName {
        #[arg(long)]
        conversation: String,
    },
    /// Mark one local conversation as read without displaying its history.
    MarkRead {
        #[arg(long)]
        conversation: String,
    },
    /// Encrypted state backup, restore, verification and passphrase management.
    State {
        #[command(subcommand)]
        command: StateCommand,
    },
}

#[derive(Subcommand)]
enum StateCommand {
    /// Create a separately encrypted, non-overwriting backup.
    Backup {
        #[arg(long)]
        output: PathBuf,
        #[arg(long, env = "DODOMLS_BACKUP_PASSWORD")]
        backup_password: String,
    },
    /// Verify backup authentication and internal MLS state without restoring it.
    Verify {
        #[arg(long)]
        input: PathBuf,
        #[arg(long, env = "DODOMLS_BACKUP_PASSWORD")]
        backup_password: String,
    },
    /// Atomically restore a backup; replacement requires an explicit flag.
    Restore {
        #[arg(long)]
        input: PathBuf,
        #[arg(long, env = "DODOMLS_BACKUP_PASSWORD")]
        backup_password: String,
        #[arg(long)]
        replace: bool,
        #[arg(long)]
        allow_rollback: bool,
    },
    /// Re-encrypt the local state with a new non-empty passphrase.
    Reencrypt {
        #[arg(long, env = "DODOMLS_NEW_STATE_PASSWORD")]
        new_password: String,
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

#[derive(Debug)]
struct KeyPackageMaintenance {
    available: i64,
    usable: i64,
    expiring_soon: i64,
    earliest_expires_at: Option<i64>,
    pruned_local: usize,
    published: usize,
}

#[derive(Debug, Serialize, Deserialize)]
struct PendingMessage {
    conversation_id: String,
    request_id: String,
    client_message_id: String,
    epoch: u64,
    blob: String,
    #[serde(default)]
    text: String,
    #[serde(default)]
    attachment: Option<LocalAttachment>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
struct LocalAttachment {
    attachment_id: String,
    filename: String,
    mime: String,
    plaintext_size: u64,
    file_key: String,
    nonce_base: String,
    chunk_hashes: Vec<String>,
    manifest_hash: String,
}

#[derive(Debug, Serialize, Deserialize)]
struct ApplicationEnvelope {
    version: u8,
    kind: String,
    attachment: LocalAttachment,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct PendingAttachmentUpload {
    upload_request_id: String,
    message_request_id: String,
    client_message_id: String,
    conversation_id: String,
    source_path: String,
    source_sha256: String,
    filename: String,
    mime: String,
    plaintext_size: u64,
    file_key: String,
    nonce_base: String,
    #[serde(default)]
    attachment_id: Option<String>,
    chunk_hashes: Vec<Option<String>>,
    created_at: i64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct LocalMessage {
    id: String,
    #[serde(default)]
    event_id: Option<String>,
    #[serde(default)]
    server_seq: Option<i64>,
    #[serde(default)]
    sender_account_id: Option<String>,
    sender_device_id: String,
    #[serde(default)]
    sender_device_name: Option<String>,
    sent_by_me: bool,
    text: String,
    created_at: i64,
    delivery_state: String,
    #[serde(default)]
    attachment: Option<LocalAttachment>,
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

#[derive(Serialize)]
struct CallJoinBundle {
    version: u8,
    call: GroupCallView,
    sfu_url: String,
    sfu_token: String,
    token_expires_at: i64,
    sframe_exporter_label: String,
    sframe_exporter_context: String,
    sframe_exporter_length: usize,
    sframe_epoch_bits: u8,
    sframe_sender_bits: u8,
    sframe_join_generation: i64,
    sframe_sender_index: i64,
    sframe_kid: u64,
    sframe_cipher_suite: u16,
    sframe_base_key: String,
    sframe_key: String,
    sframe_salt: String,
}

fn derive_sframe_key_salt(base_key: &[u8], kid: u64) -> anyhow::Result<([u8; 16], [u8; 12])> {
    const CIPHER_SUITE: u16 = 0x0004;
    let hkdf = Hkdf::<Sha256>::new(None, base_key);
    let mut key_label = b"SFrame 1.0 Secret key ".to_vec();
    key_label.extend_from_slice(&kid.to_be_bytes());
    key_label.extend_from_slice(&CIPHER_SUITE.to_be_bytes());
    let mut salt_label = b"SFrame 1.0 Secret salt ".to_vec();
    salt_label.extend_from_slice(&kid.to_be_bytes());
    salt_label.extend_from_slice(&CIPHER_SUITE.to_be_bytes());
    let mut key = [0_u8; 16];
    let mut salt = [0_u8; 12];
    hkdf.expand(&key_label, &mut key)
        .map_err(|_| anyhow::anyhow!("derive SFrame key"))?;
    hkdf.expand(&salt_label, &mut salt)
        .map_err(|_| anyhow::anyhow!("derive SFrame salt"))?;
    Ok((key, salt))
}

#[derive(Serialize, Deserialize)]
struct ClientState {
    version: u32,
    #[serde(default)]
    installation_id: String,
    #[serde(default)]
    generation: u64,
    #[serde(default)]
    rollback_key: String,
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
    #[serde(default)]
    conversation_names: BTreeMap<String, String>,
    #[serde(default)]
    contact_aliases: BTreeMap<String, String>,
    #[serde(default)]
    unread_counts: BTreeMap<String, u64>,
    #[serde(default)]
    message_history: BTreeMap<String, Vec<LocalMessage>>,
    seen_event_ids: BTreeSet<String>,
    #[serde(default)]
    notified_removal_requests: BTreeSet<String>,
    pending_key_packages: Vec<PendingKeyPackage>,
    pending_messages: Vec<PendingMessage>,
    pending_commits: Vec<PendingCommit>,
    #[serde(default)]
    pending_attachment_uploads: Vec<PendingAttachmentUpload>,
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
        if let Some(parent) = lock_path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
        {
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
    ensure!(
        !password.is_empty(),
        "encryption passphrase cannot be empty"
    );
    let mut key = [0; 32];
    Argon2::default()
        .hash_password_into(password.as_bytes(), salt, &mut key)
        .map_err(|error| anyhow::anyhow!("derive state key: {error}"))?;
    Ok(key)
}

#[derive(Serialize, Deserialize)]
struct RollbackGuard {
    version: u32,
    installation_id: String,
    generation: u64,
    #[serde(default)]
    state_digest: String,
    tag: String,
}

fn rollback_guard_path(path: &Path) -> PathBuf {
    let mut value = path.as_os_str().to_owned();
    value.push(".rollback");
    PathBuf::from(value)
}

fn initialize_state_metadata(state: &mut ClientState) -> anyhow::Result<bool> {
    ensure!(
        state.version == 1 || state.version == STATE_VERSION,
        "unsupported state version {}",
        state.version
    );
    let mut changed = state.version != STATE_VERSION;
    state.version = STATE_VERSION;
    if state.installation_id.is_empty() {
        state.installation_id = Uuid::new_v4().to_string();
        changed = true;
    }
    if state.rollback_key.is_empty() {
        let mut key = [0_u8; 32];
        OsRng.fill_bytes(&mut key);
        state.rollback_key = STANDARD.encode(key);
        key.zeroize();
        changed = true;
    }
    Ok(changed)
}

fn state_file_digest(path: &Path) -> anyhow::Result<String> {
    use sha2::Digest as _;
    Ok(STANDARD.encode(Sha256::digest(fs::read(path)?)))
}

fn legacy_state_digest(state: &ClientState) -> anyhow::Result<String> {
    use sha2::Digest as _;
    Ok(STANDARD.encode(Sha256::digest(serde_json::to_vec(state)?)))
}

fn rollback_tag(
    state: &ClientState,
    version: u32,
    generation: u64,
    digest: &str,
) -> anyhow::Result<String> {
    let key = STANDARD.decode(&state.rollback_key)?;
    ensure!(key.len() == 32, "invalid rollback protection key");
    let mut mac = <Hmac<Sha256> as hmac::Mac>::new_from_slice(&key)
        .map_err(|_| anyhow::anyhow!("invalid rollback protection key"))?;
    match version {
        1 => mac.update(b"DodoMLS rollback guard v1\0"),
        2 => mac.update(b"DodoMLS rollback guard v2\0"),
        _ => bail!("unsupported rollback guard version"),
    }
    mac.update(state.installation_id.as_bytes());
    mac.update(&generation.to_be_bytes());
    mac.update(digest.as_bytes());
    Ok(STANDARD.encode(mac.finalize().into_bytes()))
}

fn write_atomic(path: &Path, bytes: &[u8]) -> anyhow::Result<()> {
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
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
            file.write_all(bytes)?;
            file.sync_all()?;
        }
        #[cfg(not(unix))]
        fs::write(&temporary, bytes)?;
        fs::rename(&temporary, path)?;
        #[cfg(unix)]
        fs::File::open(parent)?.sync_all()?;
        Ok(())
    })();
    if write_result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    write_result
}

fn write_guard(path: &Path, state: &ClientState) -> anyhow::Result<()> {
    let digest = state_file_digest(path)?;
    let guard = RollbackGuard {
        version: 2,
        installation_id: state.installation_id.clone(),
        generation: state.generation,
        state_digest: digest.clone(),
        tag: rollback_tag(state, 2, state.generation, &digest)?,
    };
    write_atomic(&rollback_guard_path(path), &serde_json::to_vec(&guard)?)
}

fn enforce_rollback_guard(path: &Path, state: &ClientState) -> anyhow::Result<()> {
    let guard_path = rollback_guard_path(path);
    if !guard_path.exists() {
        bail!(
            "rollback guard is missing; use `state restore` with a verified backup instead of copying state files directly"
        );
    }
    let guard: RollbackGuard = serde_json::from_slice(&fs::read(&guard_path)?)?;
    ensure!(
        guard.version == 1 || guard.version == 2,
        "unsupported rollback guard version"
    );
    ensure!(
        guard.installation_id == state.installation_id,
        "state installation does not match its rollback guard"
    );
    let provided = STANDARD.decode(&guard.tag)?;
    let mut mac =
        <Hmac<Sha256> as hmac::Mac>::new_from_slice(&STANDARD.decode(&state.rollback_key)?)
            .map_err(|_| anyhow::anyhow!("invalid rollback protection key"))?;
    match guard.version {
        1 => mac.update(b"DodoMLS rollback guard v1\0"),
        2 => mac.update(b"DodoMLS rollback guard v2\0"),
        _ => unreachable!(),
    }
    mac.update(state.installation_id.as_bytes());
    mac.update(&guard.generation.to_be_bytes());
    if !guard.state_digest.is_empty() {
        mac.update(guard.state_digest.as_bytes());
    }
    mac.verify_slice(&provided)
        .map_err(|_| anyhow::anyhow!("rollback guard authentication failed"))?;
    ensure!(
        state.generation >= guard.generation,
        "state rollback detected: file generation {} is older than protected generation {}",
        state.generation,
        guard.generation
    );
    if state.generation == guard.generation && !guard.state_digest.is_empty() {
        let actual_digest = if guard.version == 1 {
            legacy_state_digest(state)?
        } else {
            state_file_digest(path)?
        };
        ensure!(
            guard.state_digest == actual_digest,
            "state file was replaced"
        );
    }
    if state.generation > guard.generation || guard.state_digest.is_empty() || guard.version < 2 {
        write_guard(path, state)?;
    }
    Ok(())
}

fn capture_storage(local: &mut LocalClient) -> anyhow::Result<()> {
    local.state.storage = local
        .provider
        .storage()
        .values
        .read()
        .map_err(|_| anyhow::anyhow!("OpenMLS storage lock is poisoned"))?
        .iter()
        .map(|(key, value)| (STANDARD.encode(key), STANDARD.encode(value)))
        .collect();
    Ok(())
}

fn write_encrypted(path: &Path, password: &str, state: &ClientState) -> anyhow::Result<()> {
    let mut plaintext = serde_json::to_vec(state)?;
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
    write_atomic(path, &output)
}

fn save_snapshot(path: &Path, password: &str, local: &mut LocalClient) -> anyhow::Result<()> {
    initialize_state_metadata(&mut local.state)?;
    capture_storage(local)?;
    write_encrypted(path, password, &local.state)
}

fn save(path: &Path, password: &str, local: &mut LocalClient) -> anyhow::Result<()> {
    initialize_state_metadata(&mut local.state)?;
    capture_storage(local)?;
    local.state.generation = local
        .state
        .generation
        .checked_add(1)
        .context("state generation exhausted")?;
    write_encrypted(path, password, &local.state)?;
    write_guard(path, &local.state)
}

fn decrypt_state(path: &Path, password: &str) -> anyhow::Result<(LocalClient, bool)> {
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
    let migrated = initialize_state_metadata(&mut state)?;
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
    Ok((LocalClient { state, provider }, migrated))
}

fn load_snapshot(path: &Path, password: &str) -> anyhow::Result<LocalClient> {
    decrypt_state(path, password).map(|(local, _)| local)
}

fn load(path: &Path, password: &str) -> anyhow::Result<LocalClient> {
    let (mut local, migrated) = decrypt_state(path, password)?;
    if migrated {
        save(path, password, &mut local)?;
    } else {
        enforce_rollback_guard(path, &local.state)?;
    }
    Ok(local)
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

fn sha256_hex(value: &[u8]) -> String {
    hex_bytes(&Sha256::digest(value))
}

fn hex_bytes(value: &[u8]) -> String {
    value.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn attachment_manifest_hash(chunk_hashes: &[String]) -> anyhow::Result<String> {
    let mut digest = Sha256::new();
    for value in chunk_hashes {
        ensure!(
            value.len() == 64
                && value.bytes().all(|byte| byte.is_ascii_hexdigit())
                && value.to_ascii_lowercase() == *value,
            "invalid attachment chunk hash"
        );
        for pair in value.as_bytes().chunks_exact(2) {
            digest.update([u8::from_str_radix(std::str::from_utf8(pair)?, 16)?]);
        }
    }
    Ok(digest
        .finalize()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect())
}

fn attachment_nonce(nonce_base: &[u8; 16], index: u64) -> [u8; 24] {
    let mut nonce = [0_u8; 24];
    nonce[..16].copy_from_slice(nonce_base);
    nonce[16..].copy_from_slice(&index.to_be_bytes());
    nonce
}

fn attachment_aad(attachment_id: &str, index: u64) -> Vec<u8> {
    let mut aad = b"DodoMLS attachment v1\0".to_vec();
    aad.extend_from_slice(attachment_id.as_bytes());
    aad.extend_from_slice(&index.to_be_bytes());
    aad
}

fn encode_attachment_message(attachment: &LocalAttachment) -> anyhow::Result<Vec<u8>> {
    let mut message = APP_ENVELOPE_PREFIX.to_vec();
    message.extend_from_slice(&serde_json::to_vec(&ApplicationEnvelope {
        version: 1,
        kind: "attachment".into(),
        attachment: attachment.clone(),
    })?);
    Ok(message)
}

fn decode_attachment_message(message: &[u8]) -> anyhow::Result<Option<LocalAttachment>> {
    let Some(encoded) = message.strip_prefix(APP_ENVELOPE_PREFIX) else {
        return Ok(None);
    };
    let envelope: ApplicationEnvelope = serde_json::from_slice(encoded)?;
    ensure!(
        envelope.version == 1 && envelope.kind == "attachment",
        "unsupported application message envelope"
    );
    validate_attachment_metadata(&envelope.attachment)?;
    Ok(Some(envelope.attachment))
}

fn validate_attachment_metadata(attachment: &LocalAttachment) -> anyhow::Result<()> {
    Uuid::parse_str(&attachment.attachment_id).context("invalid attachment id")?;
    ensure!(
        !attachment.filename.is_empty()
            && attachment.filename.len() <= 255
            && !attachment.filename.chars().any(char::is_control),
        "invalid attachment filename"
    );
    ensure!(
        !attachment.mime.is_empty()
            && attachment.mime.len() <= 127
            && attachment.mime.bytes().all(|byte| byte.is_ascii_graphic()),
        "invalid attachment MIME type"
    );
    ensure!(
        attachment.plaintext_size > 0 && attachment.plaintext_size <= MAX_ATTACHMENT_BYTES,
        "invalid attachment size"
    );
    ensure!(
        STANDARD.decode(&attachment.file_key)?.len() == 32,
        "invalid attachment key"
    );
    ensure!(
        STANDARD.decode(&attachment.nonce_base)?.len() == 16,
        "invalid attachment nonce base"
    );
    let expected_chunks = attachment
        .plaintext_size
        .div_ceil(ATTACHMENT_CHUNK_BYTES as u64) as usize;
    ensure!(
        attachment.chunk_hashes.len() == expected_chunks,
        "invalid attachment chunk count"
    );
    ensure!(
        attachment_manifest_hash(&attachment.chunk_hashes)? == attachment.manifest_hash,
        "invalid attachment manifest hash"
    );
    Ok(())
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
    let totp_required = challenge
        .get("totp_required")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let totp_code = std::env::var("DODOMLS_TOTP_CODE").ok();
    let recovery_code = std::env::var("DODOMLS_TOTP_RECOVERY_CODE").ok();
    ensure!(
        !totp_required || totp_code.is_some() || recovery_code.is_some(),
        "this account requires TOTP; set DODOMLS_TOTP_CODE or DODOMLS_TOTP_RECOVERY_CODE"
    );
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
            "signature": STANDARD.encode(signature.to_bytes()),
            "totp_code": totp_code,
            "recovery_code": recovery_code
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

fn prune_expired_pending_key_packages(local: &mut LocalClient) -> anyhow::Result<usize> {
    let timestamp = chrono::Utc::now().timestamp();
    let mut retained = Vec::with_capacity(local.state.pending_key_packages.len());
    let mut pruned = 0;
    for pending in std::mem::take(&mut local.state.pending_key_packages) {
        if pending.expires_at > timestamp {
            retained.push(pending);
            continue;
        }
        let key_package = KeyPackageIn::tls_deserialize_exact(STANDARD.decode(&pending.blob)?)?
            .validate(local.provider.crypto(), ProtocolVersion::Mls10)
            .context("validate expired local KeyPackage for cleanup")?;
        local
            .provider
            .storage()
            .delete_key_package(&key_package.hash_ref(local.provider.crypto())?)?;
        local
            .provider
            .storage()
            .delete_encryption_key_pair(key_package.leaf_node().encryption_key())?;
        pruned += 1;
    }
    local.state.pending_key_packages = retained;
    Ok(pruned)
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

async fn fetch_key_package_inventory(
    http: &Client,
    local: &LocalClient,
) -> anyhow::Result<(i64, i64, i64, Option<i64>)> {
    let inventory = request(
        http,
        Method::GET,
        format!("{}/v1/key-packages/inventory", local.state.server),
        Some(&local.state.access_token),
        None,
    )
    .await?;
    Ok((
        inventory["available"]
            .as_i64()
            .context("inventory is missing available")?,
        inventory["usable"]
            .as_i64()
            .context("inventory is missing usable")?,
        inventory["expiring_soon"]
            .as_i64()
            .context("inventory is missing expiring_soon")?,
        inventory["earliest_expires_at"].as_i64(),
    ))
}

async fn maintain_key_package_inventory(
    http: &Client,
    local: &mut LocalClient,
    path: &Path,
    password: &str,
) -> anyhow::Result<KeyPackageMaintenance> {
    let pruned_local = prune_expired_pending_key_packages(local)?;
    if pruned_local > 0 {
        save(path, password, local)?;
    }
    let retried = flush_key_packages(http, local).await?;
    if retried > 0 {
        save(path, password, local)?;
    }
    let (_, usable, _, _) = fetch_key_package_inventory(http, local).await?;
    let replenish = if usable < KEY_PACKAGE_LOW_WATERMARK {
        usize::try_from(KEY_PACKAGE_TARGET - usable.max(0))?
    } else {
        0
    };
    let published = if replenish > 0 {
        queue_key_packages(local, path, password, replenish).await?;
        let published = flush_key_packages(http, local).await?;
        save(path, password, local)?;
        published
    } else {
        0
    };
    let (available, usable, expiring_soon, earliest_expires_at) =
        fetch_key_package_inventory(http, local).await?;
    Ok(KeyPackageMaintenance {
        available,
        usable,
        expiring_soon,
        earliest_expires_at,
        pruned_local,
        published: retried + published,
    })
}

fn print_key_package_maintenance(maintenance: &KeyPackageMaintenance) {
    println!("key_packages_available={}", maintenance.available);
    println!("key_packages_usable={}", maintenance.usable);
    println!(
        "key_packages_expiring_within_7_days={}",
        maintenance.expiring_soon
    );
    println!(
        "key_packages_earliest_expiry={}",
        maintenance
            .earliest_expires_at
            .map(|value| value.to_string())
            .unwrap_or_else(|| "none".into())
    );
    println!("key_packages_published={}", maintenance.published);
    println!("key_packages_pruned_local={}", maintenance.pruned_local);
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
        let conversation_id = pending.conversation_id.clone();
        let client_message_id = pending.client_message_id.clone();
        let pending_text = pending.text.clone();
        let pending_attachment = pending.attachment.clone();
        let accepted = request(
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
        let event_id = accepted["event_id"].as_str().map(str::to_owned);
        let server_seq = accepted["server_seq"].as_i64();
        if let Some(message) = local
            .state
            .message_history
            .get_mut(&conversation_id)
            .and_then(|history| {
                history
                    .iter_mut()
                    .find(|message| message.id == client_message_id)
            })
        {
            message.delivery_state = "sent".into();
            message.event_id = event_id;
            message.server_seq = server_seq;
        } else if !pending_text.is_empty() {
            let account_id = local.state.account_id.clone();
            let device_id = local.state.device_id.clone();
            let device_name = local.state.device_name.clone();
            append_history(
                &mut local.state,
                &conversation_id,
                LocalMessage {
                    id: client_message_id,
                    event_id,
                    server_seq,
                    sender_account_id: Some(account_id),
                    sender_device_id: device_id,
                    sender_device_name: Some(device_name),
                    sent_by_me: true,
                    text: pending_text,
                    created_at: chrono::Utc::now().timestamp(),
                    delivery_state: "sent".into(),
                    attachment: pending_attachment,
                },
            );
        }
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
        // A Welcome for an existing id is an authoritative rejoin. Replace stale local MLS
        // state before ACKing it so delivery cannot resume against an obsolete epoch tree.
        if local.state.conversations.contains_key(&conversation_id)
            && let Ok(mut group) = load_group(local, &conversation_id)
        {
            group.delete(local.provider.storage())?;
        }
        let message =
            MlsMessageIn::tls_deserialize_exact(STANDARD.decode(field(welcome, "welcome_blob")?)?)?;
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

fn append_history(state: &mut ClientState, conversation_id: &str, message: LocalMessage) {
    let history = state
        .message_history
        .entry(conversation_id.to_owned())
        .or_default();
    if history.iter().any(|existing| existing.id == message.id) {
        return;
    }
    history.push(message);
    let excess = history.len().saturating_sub(MAX_HISTORY_PER_CONVERSATION);
    if excess > 0 {
        history.drain(..excess);
    }
}

fn sender_label(state: &ClientState, message: &LocalMessage) -> String {
    if message.sent_by_me {
        return "me".into();
    }
    if let Some(account_id) = message.sender_account_id.as_deref()
        && let Some(alias) = state.contact_aliases.get(account_id)
    {
        return alias.clone();
    }
    message
        .sender_device_name
        .clone()
        .or_else(|| message.sender_account_id.clone())
        .unwrap_or_else(|| message.sender_device_id.clone())
}

fn format_history_message(
    state: &ClientState,
    conversation_id: &str,
    message: &LocalMessage,
) -> String {
    let timestamp = chrono::DateTime::from_timestamp(message.created_at, 0)
        .map(|value| value.format("%Y-%m-%d %H:%M:%S UTC").to_string())
        .unwrap_or_else(|| message.created_at.to_string());
    let delivery = if message.sent_by_me && message.delivery_state != "sent" {
        format!(" ({})", message.delivery_state)
    } else {
        String::new()
    };
    let content = if let Some(attachment) = &message.attachment {
        format!(
            "[file] {} ({} bytes, {}, id={})",
            attachment.filename,
            attachment.plaintext_size,
            attachment.mime,
            attachment.attachment_id
        )
    } else {
        message.text.clone()
    };
    format!(
        "[{}] [{timestamp}] {}: {}{delivery}",
        conversation_label(state, conversation_id),
        sender_label(state, message),
        content
    )
}

async fn sync_events(
    http: &Client,
    local: &mut LocalClient,
    active_conversation: Option<&str>,
) -> anyhow::Result<Vec<String>> {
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
        if local.state.seen_event_ids.contains(&event_id) {
            local.state.cursor = server_seq;
            local.state.seen_event_ids.insert(event_id);
            continue;
        }
        if sender == local.state.device_id {
            if let Some(client_message_id) = event["client_message_id"].as_str()
                && let Some(message) = local
                    .state
                    .message_history
                    .get_mut(&conversation_id)
                    .and_then(|history| {
                        history
                            .iter_mut()
                            .find(|message| message.id == client_message_id)
                    })
            {
                message.event_id = Some(event_id.clone());
                message.server_seq = Some(server_seq);
                message.delivery_state = "sent".into();
            }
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
                let bytes = message.into_bytes();
                let attachment = decode_attachment_message(&bytes)?;
                let text = if attachment.is_some() {
                    String::new()
                } else {
                    String::from_utf8(bytes)?
                };
                let history_message = LocalMessage {
                    id: event_id.clone(),
                    event_id: Some(event_id.clone()),
                    server_seq: Some(server_seq),
                    sender_account_id: event["sender_account_id"].as_str().map(str::to_owned),
                    sender_device_id: sender,
                    sender_device_name: event["sender_device_name"].as_str().map(str::to_owned),
                    sent_by_me: false,
                    text,
                    created_at: event["created_at"]
                        .as_i64()
                        .unwrap_or_else(|| chrono::Utc::now().timestamp()),
                    delivery_state: "received".into(),
                    attachment,
                };
                messages.push(format_history_message(
                    &local.state,
                    &conversation_id,
                    &history_message,
                ));
                append_history(&mut local.state, &conversation_id, history_message);
                if active_conversation != Some(conversation_id.as_str()) {
                    let unread = local
                        .state
                        .unread_counts
                        .entry(conversation_id.clone())
                        .or_default();
                    *unread = unread.saturating_add(1);
                }
            }
            ProcessedMessageContent::StagedCommitMessage(commit) => {
                group.merge_staged_commit(&local.provider, *commit)?;
                if group.is_active() {
                    group.set_configuration(local.provider.storage(), &ciphertext_config())?;
                    messages.push(format!(
                        "[{conversation_id}] system: membership changed at epoch {}",
                        group.epoch().as_u64()
                    ));
                } else {
                    group.delete(local.provider.storage())?;
                    local.state.conversations.remove(&conversation_id);
                    local
                        .state
                        .pending_messages
                        .retain(|pending| pending.conversation_id != conversation_id);
                    local
                        .state
                        .pending_commits
                        .retain(|pending| pending.conversation_id != conversation_id);
                    local
                        .state
                        .pending_attachment_uploads
                        .retain(|pending| pending.conversation_id != conversation_id);
                    messages.push(format!(
                        "[{conversation_id}] system: this device was removed; local MLS group secrets were deleted"
                    ));
                }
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
    active_conversation: Option<&str>,
) -> anyhow::Result<Vec<String>> {
    let welcome_ids = receive_welcomes(http, local).await?;
    let messages = sync_events(http, local, active_conversation).await?;
    save(path, password, local)?;
    ack_welcomes(http, local, &welcome_ids).await?;
    ack_cursor(http, local).await?;
    if let Err(error) = process_lifecycle_jobs(http, local, path, password).await {
        eprintln!("automatic lifecycle processing deferred: {error:#}");
    }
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
    queue_application_message(
        local,
        path,
        password,
        conversation_id,
        QueuedApplication {
            plaintext: text.as_bytes(),
            display_text: text,
            attachment: None,
            message_ids: None,
        },
    )
    .await
}

struct QueuedApplication<'a> {
    plaintext: &'a [u8],
    display_text: &'a str,
    attachment: Option<LocalAttachment>,
    message_ids: Option<(String, String)>,
}

async fn queue_application_message(
    local: &mut LocalClient,
    path: &Path,
    password: &str,
    conversation_id: &str,
    application: QueuedApplication<'_>,
) -> anyhow::Result<()> {
    ensure!(!application.plaintext.is_empty(), "message cannot be empty");
    let mut group = load_group(local, conversation_id)?;
    ensure!(
        !local
            .state
            .pending_commits
            .iter()
            .any(|pending| pending.conversation_id == conversation_id),
        "conversation has an unconfirmed pending Commit; run retry first"
    );
    let (request_id, client_message_id) = application
        .message_ids
        .unwrap_or_else(|| (Uuid::new_v4().to_string(), Uuid::new_v4().to_string()));
    if local
        .state
        .pending_messages
        .iter()
        .any(|pending| pending.client_message_id == client_message_id)
        || local
            .state
            .message_history
            .values()
            .flatten()
            .any(|message| message.id == client_message_id)
    {
        return Ok(());
    }
    let epoch = group.epoch().as_u64();
    let message = group.create_message(
        &local.provider,
        &local.state.mls_signer,
        application.plaintext,
    )?;
    local.state.pending_messages.push(PendingMessage {
        conversation_id: conversation_id.into(),
        request_id,
        client_message_id: client_message_id.clone(),
        epoch,
        blob: STANDARD.encode(message.tls_serialize_detached()?),
        text: application.display_text.into(),
        attachment: application.attachment.clone(),
    });
    let account_id = local.state.account_id.clone();
    let device_id = local.state.device_id.clone();
    let device_name = local.state.device_name.clone();
    append_history(
        &mut local.state,
        conversation_id,
        LocalMessage {
            id: client_message_id,
            event_id: None,
            server_seq: None,
            sender_account_id: Some(account_id),
            sender_device_id: device_id,
            sender_device_name: Some(device_name),
            sent_by_me: true,
            text: application.display_text.into(),
            created_at: chrono::Utc::now().timestamp(),
            delivery_state: "pending".into(),
            attachment: application.attachment,
        },
    );
    save(path, password, local)
}

async fn response_bytes(response: reqwest::Response) -> anyhow::Result<Vec<u8>> {
    let status = response.status();
    let bytes = response.bytes().await?;
    if !status.is_success() {
        return Err(HttpStatusError {
            status,
            body: String::from_utf8_lossy(&bytes).into_owned(),
        }
        .into());
    }
    Ok(bytes.to_vec())
}

fn fingerprint_file(path: &Path) -> anyhow::Result<(u64, String)> {
    let metadata =
        fs::metadata(path).with_context(|| format!("inspect attachment {}", path.display()))?;
    ensure!(metadata.is_file(), "attachment path is not a regular file");
    ensure!(
        metadata.len() > 0 && metadata.len() <= MAX_ATTACHMENT_BYTES,
        "attachment size must be between 1 byte and 500 MiB"
    );
    let mut file = fs::File::open(path)?;
    let mut digest = Sha256::new();
    let mut buffer = Zeroizing::new(vec![0_u8; 1024 * 1024]);
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        digest.update(&buffer[..read]);
    }
    Ok((metadata.len(), hex_bytes(&digest.finalize())))
}

fn pending_upload_position(state: &ClientState, request_id: &str) -> anyhow::Result<usize> {
    state
        .pending_attachment_uploads
        .iter()
        .position(|upload| upload.upload_request_id == request_id)
        .context("attachment upload task disappeared")
}

fn upload_message_exists(state: &ClientState, upload: &PendingAttachmentUpload) -> bool {
    state
        .pending_messages
        .iter()
        .any(|message| message.client_message_id == upload.client_message_id)
        || state
            .message_history
            .values()
            .flatten()
            .any(|message| message.id == upload.client_message_id)
}

fn verified_upload_source(upload: &PendingAttachmentUpload) -> anyhow::Result<PathBuf> {
    let source_path = PathBuf::from(&upload.source_path);
    let (current_size, current_hash) = fingerprint_file(&source_path)?;
    ensure!(
        current_size == upload.plaintext_size && current_hash == upload.source_sha256,
        "attachment source changed after the upload task was created; restore the original file or start a new upload"
    );
    Ok(source_path)
}

async fn resume_attachment_upload(
    http: &Client,
    local: &mut LocalClient,
    state_path: &Path,
    password: &str,
    upload_request_id: &str,
) -> anyhow::Result<String> {
    let position = pending_upload_position(&local.state, upload_request_id)?;
    let mut upload = local.state.pending_attachment_uploads[position].clone();
    if upload_message_exists(&local.state, &upload) {
        let attachment_id = upload
            .attachment_id
            .clone()
            .context("queued attachment message has no attachment id")?;
        request(
            http,
            Method::POST,
            format!(
                "{}/v1/attachments/{attachment_id}/reference",
                local.state.server
            ),
            Some(&local.state.access_token),
            None,
        )
        .await?;
        flush_messages(http, local).await?;
        save(state_path, password, local)?;
        local
            .state
            .pending_attachment_uploads
            .retain(|pending| pending.upload_request_id != upload_request_id);
        save(state_path, password, local)?;
        return Ok(attachment_id);
    }
    let source_path = verified_upload_source(&upload)?;

    // Repeating session creation is intentional. The server keys it by the durable request id,
    // so a lost create response is recoverable and an expired/cleaned session can be recreated.
    let chunk_count = upload.chunk_hashes.len() as u64;
    let created = request(
        http,
        Method::POST,
        format!(
            "{}/v1/conversations/{}/attachments",
            local.state.server, upload.conversation_id
        ),
        Some(&local.state.access_token),
        Some(json!({
            "request_id": upload.upload_request_id,
            "plaintext_size": upload.plaintext_size,
            "ciphertext_size": upload.plaintext_size + chunk_count * ATTACHMENT_TAG_BYTES as u64,
            "chunk_count": chunk_count
        })),
    )
    .await?;
    let attachment_id = field(&created, "attachment_id")?;
    if upload.attachment_id.as_deref() != Some(&attachment_id) {
        upload.attachment_id = Some(attachment_id.clone());
        upload.chunk_hashes.fill(None);
        let position = pending_upload_position(&local.state, upload_request_id)?;
        local.state.pending_attachment_uploads[position] = upload.clone();
        save(state_path, password, local)?;
    }

    let raw_key: [u8; 32] = STANDARD
        .decode(&upload.file_key)?
        .try_into()
        .map_err(|_| anyhow::anyhow!("invalid pending attachment key"))?;
    let nonce_base: [u8; 16] = STANDARD
        .decode(&upload.nonce_base)?
        .try_into()
        .map_err(|_| anyhow::anyhow!("invalid pending attachment nonce"))?;
    let key = Zeroizing::new(raw_key);
    let cipher = XChaCha20Poly1305::new((&*key).into());
    let mut input = fs::File::open(&source_path)?;
    for index in 0..chunk_count {
        let mut plaintext = Zeroizing::new(Vec::with_capacity(ATTACHMENT_CHUNK_BYTES));
        std::io::Read::by_ref(&mut input)
            .take(ATTACHMENT_CHUNK_BYTES as u64)
            .read_to_end(&mut plaintext)?;
        ensure!(!plaintext.is_empty(), "attachment changed while reading");
        let nonce = attachment_nonce(&nonce_base, index);
        let aad = attachment_aad(&attachment_id, index);
        let ciphertext = cipher
            .encrypt(
                XNonce::from_slice(&nonce),
                Payload {
                    msg: &plaintext,
                    aad: &aad,
                },
            )
            .map_err(|_| anyhow::anyhow!("encrypt attachment chunk"))?;
        let hash = sha256_hex(&ciphertext);
        if let Some(stored_hash) = &upload.chunk_hashes[index as usize] {
            ensure!(
                stored_hash == &hash,
                "attachment chunk no longer matches its persisted upload progress"
            );
            continue;
        }
        let response = http
            .put(format!(
                "{}/v1/attachments/{attachment_id}/chunks/{index}",
                local.state.server
            ))
            .bearer_auth(&local.state.access_token)
            .header("x-chunk-sha256", &hash)
            .body(ciphertext)
            .send()
            .await?;
        response_bytes(response).await?;
        upload.chunk_hashes[index as usize] = Some(hash);
        let position = pending_upload_position(&local.state, upload_request_id)?;
        local.state.pending_attachment_uploads[position] = upload.clone();
        save(state_path, password, local)?;
    }
    let mut trailing = [0_u8; 1];
    ensure!(
        input.read(&mut trailing)? == 0,
        "attachment changed while reading"
    );
    verified_upload_source(&upload)?;
    let chunk_hashes: Vec<String> = upload
        .chunk_hashes
        .iter()
        .map(|hash| hash.clone().context("attachment chunk was not uploaded"))
        .collect::<anyhow::Result<_>>()?;
    let manifest_hash = attachment_manifest_hash(&chunk_hashes)?;
    request(
        http,
        Method::POST,
        format!(
            "{}/v1/attachments/{attachment_id}/complete",
            local.state.server
        ),
        Some(&local.state.access_token),
        Some(json!({
            "chunk_hashes": chunk_hashes,
            "manifest_hash": manifest_hash
        })),
    )
    .await?;
    let attachment = LocalAttachment {
        attachment_id: attachment_id.clone(),
        filename: upload.filename.clone(),
        mime: upload.mime.clone(),
        plaintext_size: upload.plaintext_size,
        file_key: upload.file_key.clone(),
        nonce_base: upload.nonce_base.clone(),
        chunk_hashes,
        manifest_hash,
    };
    validate_attachment_metadata(&attachment)?;
    // Establish the long-lived lease before persisting an MLS message that points at the object.
    // A crash after this point can safely retry the fixed client_message_id for 30 days.
    request(
        http,
        Method::POST,
        format!(
            "{}/v1/attachments/{attachment_id}/reference",
            local.state.server
        ),
        Some(&local.state.access_token),
        None,
    )
    .await?;
    let encrypted_message = encode_attachment_message(&attachment)?;
    let display = format!("[file] {}", attachment.filename);
    queue_application_message(
        local,
        state_path,
        password,
        &upload.conversation_id,
        QueuedApplication {
            plaintext: &encrypted_message,
            display_text: &display,
            attachment: Some(attachment),
            message_ids: Some((
                upload.message_request_id.clone(),
                upload.client_message_id.clone(),
            )),
        },
    )
    .await?;
    flush_messages(http, local).await?;
    save(state_path, password, local)?;
    local
        .state
        .pending_attachment_uploads
        .retain(|pending| pending.upload_request_id != upload_request_id);
    save(state_path, password, local)?;
    Ok(attachment_id)
}

struct AttachmentSendOptions<'a> {
    conversation_id: &'a str,
    input_path: &'a Path,
    mime: &'a str,
    restart: bool,
}

async fn send_attachment(
    http: &Client,
    local: &mut LocalClient,
    state_path: &Path,
    password: &str,
    options: AttachmentSendOptions<'_>,
) -> anyhow::Result<String> {
    let AttachmentSendOptions {
        conversation_id,
        input_path,
        mime,
        restart,
    } = options;
    ensure!(
        !mime.is_empty() && mime.len() <= 127 && mime.bytes().all(|byte| byte.is_ascii_graphic()),
        "invalid MIME type"
    );
    let canonical = fs::canonicalize(input_path)
        .with_context(|| format!("resolve attachment {}", input_path.display()))?;
    let source_path = canonical.to_string_lossy().into_owned();
    if restart {
        ensure!(
            !local.state.pending_attachment_uploads.iter().any(|upload| {
                upload.conversation_id == conversation_id
                    && upload.source_path == source_path
                    && upload_message_exists(&local.state, upload)
            }),
            "attachment message is already queued; run retry instead of --restart"
        );
        local.state.pending_attachment_uploads.retain(|upload| {
            upload.conversation_id != conversation_id || upload.source_path != source_path
        });
        save(state_path, password, local)?;
    }
    if let Some(existing) = local
        .state
        .pending_attachment_uploads
        .iter()
        .find(|upload| {
            upload.conversation_id == conversation_id && upload.source_path == source_path
        })
        .cloned()
    {
        ensure!(
            existing.mime == mime,
            "pending upload uses a different MIME type"
        );
        return resume_attachment_upload(
            http,
            local,
            state_path,
            password,
            &existing.upload_request_id,
        )
        .await;
    }
    let filename = canonical
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .context("attachment path has no filename")?;
    ensure!(
        !filename.is_empty() && filename.len() <= 255 && !filename.chars().any(char::is_control),
        "attachment filename is too long"
    );
    let (plaintext_size, source_sha256) = fingerprint_file(&canonical)?;
    let chunk_count = plaintext_size.div_ceil(ATTACHMENT_CHUNK_BYTES as u64) as usize;
    let mut raw_key = [0_u8; 32];
    let mut nonce_base = [0_u8; 16];
    OsRng.fill_bytes(&mut raw_key);
    OsRng.fill_bytes(&mut nonce_base);
    let upload_request_id = Uuid::new_v4().to_string();
    local
        .state
        .pending_attachment_uploads
        .push(PendingAttachmentUpload {
            upload_request_id: upload_request_id.clone(),
            message_request_id: Uuid::new_v4().to_string(),
            client_message_id: Uuid::new_v4().to_string(),
            conversation_id: conversation_id.into(),
            source_path,
            source_sha256,
            filename,
            mime: mime.into(),
            plaintext_size,
            file_key: STANDARD.encode(raw_key),
            nonce_base: STANDARD.encode(nonce_base),
            attachment_id: None,
            chunk_hashes: vec![None; chunk_count],
            created_at: chrono::Utc::now().timestamp(),
        });
    raw_key.zeroize();
    nonce_base.zeroize();
    save(state_path, password, local)?;
    resume_attachment_upload(http, local, state_path, password, &upload_request_id).await
}

async fn retry_attachment_uploads(
    http: &Client,
    local: &mut LocalClient,
    state_path: &Path,
    password: &str,
) -> anyhow::Result<usize> {
    let pending: Vec<String> = local
        .state
        .pending_attachment_uploads
        .iter()
        .map(|upload| upload.upload_request_id.clone())
        .collect();
    for request_id in &pending {
        resume_attachment_upload(http, local, state_path, password, request_id).await?;
    }
    Ok(pending.len())
}

struct TemporaryDownload {
    path: PathBuf,
    committed: bool,
}

impl Drop for TemporaryDownload {
    fn drop(&mut self) {
        if !self.committed {
            let _ = fs::remove_file(&self.path);
        }
    }
}

fn find_attachment(state: &ClientState, attachment_id: &str) -> Option<LocalAttachment> {
    state
        .message_history
        .values()
        .flatten()
        .filter_map(|message| message.attachment.as_ref())
        .find(|attachment| attachment.attachment_id == attachment_id)
        .cloned()
}

async fn receive_attachment(
    http: &Client,
    local: &LocalClient,
    attachment_id: &str,
    output: &Path,
    replace: bool,
) -> anyhow::Result<LocalAttachment> {
    Uuid::parse_str(attachment_id).context("attachment must be UUID")?;
    let attachment = find_attachment(&local.state, attachment_id).context(
        "attachment key is not present in encrypted local message history; run sync first",
    )?;
    validate_attachment_metadata(&attachment)?;
    let manifest = request(
        http,
        Method::GET,
        format!("{}/v1/attachments/{attachment_id}", local.state.server),
        Some(&local.state.access_token),
        None,
    )
    .await?;
    ensure!(
        manifest["conversation_id"].as_str().is_some()
            && manifest["plaintext_size"].as_u64() == Some(attachment.plaintext_size)
            && manifest["manifest_hash"].as_str() == Some(&attachment.manifest_hash),
        "server attachment manifest does not match the MLS metadata"
    );
    let server_hashes: Vec<String> = manifest["chunk_hashes"]
        .as_array()
        .context("server manifest is missing chunk hashes")?
        .iter()
        .map(|value| {
            value
                .as_str()
                .map(str::to_owned)
                .context("invalid server chunk hash")
        })
        .collect::<anyhow::Result<_>>()?;
    ensure!(
        server_hashes == attachment.chunk_hashes,
        "server chunk manifest does not match the MLS metadata"
    );
    ensure!(
        replace || !output.exists(),
        "output already exists; use --replace"
    );
    if let Some(parent) = output
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
    {
        fs::create_dir_all(parent)?;
    }
    let temporary_path = output.with_extension(format!("part-{}", Uuid::new_v4()));
    #[cfg(unix)]
    let mut destination = {
        use std::os::unix::fs::OpenOptionsExt as _;
        fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(&temporary_path)?
    };
    #[cfg(not(unix))]
    let mut destination = fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(&temporary_path)?;
    let mut guard = TemporaryDownload {
        path: temporary_path.clone(),
        committed: false,
    };
    let raw_key: [u8; 32] = STANDARD
        .decode(&attachment.file_key)?
        .try_into()
        .map_err(|_| anyhow::anyhow!("invalid attachment key"))?;
    let nonce_base: [u8; 16] = STANDARD
        .decode(&attachment.nonce_base)?
        .try_into()
        .map_err(|_| anyhow::anyhow!("invalid attachment nonce base"))?;
    let key = Zeroizing::new(raw_key);
    let cipher = XChaCha20Poly1305::new((&*key).into());
    let mut written = 0_u64;
    for (index, expected_hash) in attachment.chunk_hashes.iter().enumerate() {
        let response = http
            .get(format!(
                "{}/v1/attachments/{attachment_id}/chunks/{index}",
                local.state.server
            ))
            .bearer_auth(&local.state.access_token)
            .send()
            .await?;
        let ciphertext = response_bytes(response).await?;
        ensure!(
            ciphertext.len() <= ATTACHMENT_CHUNK_BYTES + ATTACHMENT_TAG_BYTES
                && sha256_hex(&ciphertext) == *expected_hash,
            "downloaded attachment chunk failed integrity validation"
        );
        let nonce = attachment_nonce(&nonce_base, index as u64);
        let aad = attachment_aad(attachment_id, index as u64);
        let mut plaintext = cipher
            .decrypt(
                XNonce::from_slice(&nonce),
                Payload {
                    msg: &ciphertext,
                    aad: &aad,
                },
            )
            .map_err(|_| anyhow::anyhow!("attachment authentication failed"))?;
        destination.write_all(&plaintext)?;
        written += plaintext.len() as u64;
        plaintext.zeroize();
    }
    ensure!(
        written == attachment.plaintext_size,
        "decrypted attachment size mismatch"
    );
    destination.sync_all()?;
    drop(destination);
    fs::rename(&temporary_path, output)?;
    guard.committed = true;
    Ok(attachment)
}

async fn fetch_members(
    http: &Client,
    local: &LocalClient,
    conversation_id: &str,
) -> anyhow::Result<Vec<Value>> {
    let response = request(
        http,
        Method::GET,
        format!(
            "{}/v1/conversations/{conversation_id}/members",
            local.state.server
        ),
        Some(&local.state.access_token),
        None,
    )
    .await?;
    response
        .as_array()
        .cloned()
        .context("members response is not an array")
}

async fn fetch_removal_requests(http: &Client, local: &LocalClient) -> anyhow::Result<Vec<Value>> {
    let response = request(
        http,
        Method::GET,
        format!("{}/v1/membership-removal-requests", local.state.server),
        Some(&local.state.access_token),
        None,
    )
    .await?;
    response
        .as_array()
        .cloned()
        .context("membership removal response is not an array")
}

async fn fetch_lifecycle_requests(
    http: &Client,
    local: &LocalClient,
) -> anyhow::Result<Vec<Value>> {
    let response = request(
        http,
        Method::GET,
        format!("{}/v1/device-lifecycle/requests", local.state.server),
        Some(&local.state.access_token),
        None,
    )
    .await?;
    response
        .as_array()
        .cloned()
        .context("device lifecycle response is not an array")
}

async fn report_lifecycle_failure(
    http: &Client,
    local: &LocalClient,
    job_id: &str,
    error: &str,
) -> anyhow::Result<()> {
    request(
        http,
        Method::PATCH,
        format!("{}/v1/device-lifecycle/jobs/{job_id}", local.state.server),
        Some(&local.state.access_token),
        Some(json!({"state":"failed","error":error.chars().take(512).collect::<String>()})),
    )
    .await?;
    Ok(())
}

async fn queue_add_commit(
    http: &Client,
    local: &mut LocalClient,
    path: &Path,
    password: &str,
    conversation_id: &str,
    target_device_ids: &[String],
) -> anyhow::Result<()> {
    ensure!(
        !target_device_ids.is_empty(),
        "no devices selected for addition"
    );
    ensure!(
        !local
            .state
            .pending_commits
            .iter()
            .any(|pending| pending.conversation_id == conversation_id),
        "conversation already has a pending Commit; run retry first"
    );
    let claimed = request(
        http,
        Method::POST,
        format!("{}/v1/key-packages/claim", local.state.server),
        Some(&local.state.access_token),
        Some(json!({"device_ids":target_device_ids})),
    )
    .await?;
    let packages = claimed
        .as_array()
        .context("claim response is not an array")?;
    ensure!(
        packages.len() == target_device_ids.len(),
        "one or more lifecycle devices have no available KeyPackage"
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
    let mut group = load_group(local, conversation_id)?;
    group.set_configuration(local.provider.storage(), &plaintext_join_config())?;
    let expected_epoch = group.epoch().as_u64();
    let (commit, welcome, _) =
        group.add_members(&local.provider, &local.state.mls_signer, &validated)?;
    let intent = request(
        http,
        Method::POST,
        format!(
            "{}/v1/conversations/{conversation_id}/membership-intents",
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
        conversation_id: conversation_id.into(),
        request_id: Uuid::new_v4().to_string(),
        intent_id: field(&intent, "intent_id")?,
        expected_epoch,
        blob: STANDARD.encode(commit.tls_serialize_detached()?),
        welcomes,
    });
    save(path, password, local)
}

async fn process_lifecycle_jobs(
    http: &Client,
    local: &mut LocalClient,
    path: &Path,
    password: &str,
) -> anyhow::Result<(usize, usize)> {
    let jobs = fetch_lifecycle_requests(http, local).await?;
    let mut completed = 0_usize;
    let mut failed = 0_usize;
    for job in jobs {
        let job_id = field(&job, "id")?;
        let conversation_id = field(&job, "conversation_id")?;
        let device_id = field(&job, "device_id")?;
        let operation = field(&job, "operation")?;
        let queued = match operation.as_str() {
            "add" => {
                queue_add_commit(
                    http,
                    local,
                    path,
                    password,
                    &conversation_id,
                    std::slice::from_ref(&device_id),
                )
                .await
            }
            "remove" => {
                queue_remove_commit(
                    http,
                    local,
                    path,
                    password,
                    &conversation_id,
                    std::slice::from_ref(&device_id),
                )
                .await
            }
            value => bail!("unsupported lifecycle operation {value}"),
        };
        let outcome = match queued {
            Ok(()) => flush_commits(http, local).await.map(|_| ()),
            Err(error) => Err(error),
        };
        save(path, password, local)?;
        match outcome {
            Ok(()) => completed += 1,
            Err(error) => {
                failed += 1;
                let message = format!("{error:#}");
                let _ = report_lifecycle_failure(http, local, &job_id, &message).await;
                eprintln!(
                    "lifecycle_failed job={job_id} conversation={conversation_id}: {message}"
                );
            }
        }
    }
    Ok((completed, failed))
}

async fn queue_remove_commit(
    http: &Client,
    local: &mut LocalClient,
    path: &Path,
    password: &str,
    conversation_id: &str,
    target_device_ids: &[String],
) -> anyhow::Result<()> {
    let targets: BTreeSet<_> = target_device_ids.iter().cloned().collect();
    ensure!(!targets.is_empty(), "no devices selected for removal");
    ensure!(
        !targets.contains(&local.state.device_id),
        "the committing device cannot remove itself"
    );
    ensure!(
        !local
            .state
            .pending_commits
            .iter()
            .any(|pending| pending.conversation_id == conversation_id),
        "conversation already has a pending Commit; run retry first"
    );
    let members = fetch_members(http, local, conversation_id).await?;
    let mut leaf_indices = Vec::with_capacity(targets.len());
    for target in &targets {
        let member = members
            .iter()
            .find(|member| member["device_id"].as_str() == Some(target))
            .with_context(|| format!("device {target} is not an active conversation member"))?;
        let leaf = member["leaf_index"]
            .as_i64()
            .context("member has no leaf_index")?;
        leaf_indices.push(LeafNodeIndex::new(
            u32::try_from(leaf).context("member leaf_index is out of range")?,
        ));
    }

    let mut group = load_group(local, conversation_id)?;
    group.set_configuration(local.provider.storage(), &plaintext_join_config())?;
    let expected_epoch = group.epoch().as_u64();
    let (commit, _, _) =
        group.remove_members(&local.provider, &local.state.mls_signer, &leaf_indices)?;
    let target_device_ids: Vec<_> = targets.into_iter().collect();
    let intent = request(
        http,
        Method::POST,
        format!(
            "{}/v1/conversations/{conversation_id}/membership-intents",
            local.state.server
        ),
        Some(&local.state.access_token),
        Some(json!({
            "expected_epoch": expected_epoch,
            "delta": {
                "add_device_ids": [],
                "add_key_package_refs": {},
                "remove_device_ids": target_device_ids
            }
        })),
    )
    .await?;
    local.state.pending_commits.push(PendingCommit {
        conversation_id: conversation_id.into(),
        request_id: Uuid::new_v4().to_string(),
        intent_id: field(&intent, "intent_id")?,
        expected_epoch,
        blob: STANDARD.encode(commit.tls_serialize_detached()?),
        welcomes: Vec::new(),
    });
    save(path, password, local)
}

fn validate_local_state(local: &LocalClient) -> anyhow::Result<()> {
    Uuid::parse_str(&local.state.installation_id).context("invalid installation_id")?;
    Uuid::parse_str(&local.state.account_uuid).context("invalid account_uuid")?;
    Uuid::parse_str(&local.state.account_id).context("invalid account_id")?;
    Uuid::parse_str(&local.state.device_id).context("invalid device_id")?;
    ensure!(local.state.cursor >= 0, "state cursor is negative");
    ensure!(
        STANDARD.decode(&local.state.rollback_key)?.len() == 32,
        "invalid rollback protection key"
    );
    auth_key(&local.state)?;
    ensure!(
        SignatureKeyPair::read(
            local.provider.storage(),
            local.state.mls_signer.public(),
            SUITE.signature_algorithm(),
        )
        .is_some(),
        "MLS signature key is missing from provider storage"
    );
    let mut pending_conversations = BTreeSet::new();
    for pending in &local.state.pending_commits {
        ensure!(
            pending_conversations.insert(&pending.conversation_id),
            "multiple pending Commits exist for one conversation"
        );
    }
    for conversation_id in local.state.conversations.keys() {
        Uuid::parse_str(conversation_id).context("invalid local conversation id")?;
        let group = MlsGroup::load(
            local.provider.storage(),
            &GroupId::from_slice(conversation_id.as_bytes()),
        )?
        .with_context(|| format!("MLS group {conversation_id} is missing from storage"))?;
        ensure!(
            group.is_active(),
            "local MLS group {conversation_id} is inactive"
        );
    }
    for pending in &local.state.pending_messages {
        ensure!(
            local
                .state
                .conversations
                .contains_key(&pending.conversation_id),
            "message outbox references an unknown conversation"
        );
        if let Some(attachment) = &pending.attachment {
            validate_attachment_metadata(attachment)?;
        }
    }
    let mut upload_requests = BTreeSet::new();
    let mut upload_sources = BTreeSet::new();
    for upload in &local.state.pending_attachment_uploads {
        Uuid::parse_str(&upload.upload_request_id)
            .context("invalid attachment upload request id")?;
        Uuid::parse_str(&upload.message_request_id)
            .context("invalid attachment message request id")?;
        Uuid::parse_str(&upload.client_message_id)
            .context("invalid attachment client message id")?;
        Uuid::parse_str(&upload.conversation_id).context("invalid attachment conversation id")?;
        ensure!(
            upload_requests.insert(&upload.upload_request_id),
            "duplicate attachment upload request id"
        );
        ensure!(
            upload_sources.insert((&upload.conversation_id, &upload.source_path)),
            "duplicate pending attachment source"
        );
        ensure!(
            !upload.source_path.is_empty(),
            "attachment source path is empty"
        );
        ensure!(
            upload.source_sha256.len() == 64
                && upload
                    .source_sha256
                    .bytes()
                    .all(|byte| byte.is_ascii_hexdigit())
                && upload.source_sha256.to_ascii_lowercase() == upload.source_sha256,
            "invalid attachment source fingerprint"
        );
        ensure!(
            upload.plaintext_size > 0 && upload.plaintext_size <= MAX_ATTACHMENT_BYTES,
            "invalid pending attachment size"
        );
        ensure!(
            !upload.filename.is_empty()
                && upload.filename.len() <= 255
                && !upload.filename.chars().any(char::is_control),
            "invalid pending attachment filename"
        );
        ensure!(
            !upload.mime.is_empty()
                && upload.mime.len() <= 127
                && upload.mime.bytes().all(|byte| byte.is_ascii_graphic()),
            "invalid pending attachment MIME type"
        );
        ensure!(
            upload.chunk_hashes.len()
                == upload
                    .plaintext_size
                    .div_ceil(ATTACHMENT_CHUNK_BYTES as u64) as usize,
            "invalid pending attachment chunk count"
        );
        for hash in upload.chunk_hashes.iter().flatten() {
            ensure!(
                hash.len() == 64
                    && hash.bytes().all(|byte| byte.is_ascii_hexdigit())
                    && hash.to_ascii_lowercase() == *hash,
                "invalid pending attachment chunk hash"
            );
        }
        ensure!(
            STANDARD.decode(&upload.file_key)?.len() == 32
                && STANDARD.decode(&upload.nonce_base)?.len() == 16,
            "invalid pending attachment encryption material"
        );
        if let Some(attachment_id) = &upload.attachment_id {
            Uuid::parse_str(attachment_id).context("invalid pending attachment id")?;
        }
    }
    for (account_id, alias) in &local.state.contact_aliases {
        Uuid::parse_str(account_id).context("invalid contact account id")?;
        ensure!(
            validate_local_label(alias, "alias", 64)? == *alias,
            "contact alias is not normalized"
        );
    }
    for (conversation_id, name) in &local.state.conversation_names {
        Uuid::parse_str(conversation_id).context("invalid named conversation id")?;
        ensure!(
            validate_local_label(name, "conversation name", 128)? == *name,
            "conversation name is not normalized"
        );
    }
    for (conversation_id, messages) in &local.state.message_history {
        Uuid::parse_str(conversation_id).context("invalid history conversation id")?;
        ensure!(
            messages.len() <= MAX_HISTORY_PER_CONVERSATION,
            "conversation history exceeds the local retention limit"
        );
        let mut ids = BTreeSet::new();
        for message in messages {
            ensure!(!message.id.is_empty(), "history message id is empty");
            ensure!(
                ids.insert(&message.id),
                "duplicate local history message id"
            );
            Uuid::parse_str(&message.sender_device_id)
                .context("invalid history sender device id")?;
            if let Some(account_id) = &message.sender_account_id {
                Uuid::parse_str(account_id).context("invalid history sender account id")?;
            }
            ensure!(
                matches!(
                    message.delivery_state.as_str(),
                    "pending" | "sent" | "received"
                ),
                "invalid history delivery state"
            );
            if let Some(attachment) = &message.attachment {
                validate_attachment_metadata(attachment)?;
            }
        }
    }
    Ok(())
}

fn auxiliary_snapshot_path(path: &Path, purpose: &str) -> PathBuf {
    let mut value = path.as_os_str().to_owned();
    value.push(format!(
        ".{purpose}-{}-{}.backup",
        chrono::Utc::now().format("%Y%m%dT%H%M%SZ"),
        Uuid::new_v4()
    ));
    PathBuf::from(value)
}

fn create_backup(
    state_path: &Path,
    state_password: &str,
    output: &Path,
    backup_password: &str,
    local: &mut LocalClient,
) -> anyhow::Result<()> {
    ensure!(
        !backup_password.is_empty(),
        "backup passphrase cannot be empty"
    );
    ensure!(
        state_path != output,
        "backup output must differ from state path"
    );
    ensure!(!output.exists(), "backup output already exists");
    save(state_path, state_password, local)?;
    validate_local_state(local)?;
    save_snapshot(output, backup_password, local)
}

fn verify_backup(path: &Path, password: &str) -> anyhow::Result<LocalClient> {
    ensure!(!password.is_empty(), "backup passphrase cannot be empty");
    let local = load_snapshot(path, password)?;
    validate_local_state(&local)?;
    Ok(local)
}

fn restore_backup(
    target: &Path,
    target_password: &str,
    input: &Path,
    backup_password: &str,
    replace: bool,
    allow_rollback: bool,
) -> anyhow::Result<(LocalClient, Option<PathBuf>)> {
    ensure!(target != input, "backup input must differ from state path");
    let mut imported = verify_backup(input, backup_password)?;
    let safety_backup = if target.exists() {
        ensure!(
            replace,
            "state file exists; use --replace to restore over it"
        );
        let mut current = load(target, target_password)?;
        validate_local_state(&current)?;
        if imported.state.installation_id == current.state.installation_id {
            ensure!(
                allow_rollback || imported.state.generation >= current.state.generation,
                "backup rollback rejected: backup generation {} is older than current generation {}; use --allow-rollback only after confirming no newer client state will be used",
                imported.state.generation,
                current.state.generation
            );
        }
        let safety = auxiliary_snapshot_path(target, "pre-restore");
        save_snapshot(&safety, target_password, &mut current)?;
        Some(safety)
    } else {
        None
    };
    save(target, target_password, &mut imported)?;
    let restored = load(target, target_password)?;
    validate_local_state(&restored)?;
    Ok((restored, safety_backup))
}

fn reencrypt_state(
    path: &Path,
    old_password: &str,
    new_password: &str,
    local: &mut LocalClient,
) -> anyhow::Result<PathBuf> {
    ensure!(
        !new_password.is_empty(),
        "new state passphrase cannot be empty"
    );
    ensure!(
        new_password != old_password,
        "new state passphrase must differ from the current passphrase"
    );
    validate_local_state(local)?;
    let safety = auxiliary_snapshot_path(path, "pre-reencrypt");
    save_snapshot(&safety, old_password, local)?;
    save(path, new_password, local)?;
    load(path, new_password).context("verify re-encrypted state")?;
    Ok(safety)
}

fn print_status(local: &ClientState, path: &Path) {
    println!("state={}", path.display());
    println!("server={}", local.server);
    println!("account_id={}", local.account_id);
    println!("device_id={}", local.device_id);
    println!("device_name={}", local.device_name);
    println!("installation_id={}", local.installation_id);
    println!("state_generation={}", local.generation);
    println!("cursor={}", local.cursor);
    println!(
        "unread={}",
        local.unread_counts.values().copied().sum::<u64>()
    );
    println!("conversations={}", local.conversations.len());
    for (id, conversation) in &local.conversations {
        println!(
            "  {} id={id} kind={} unread={}",
            conversation_label(local, id),
            conversation.kind,
            local.unread_counts.get(id).copied().unwrap_or(0)
        );
    }
    println!(
        "outbox=key_packages:{}, commits:{}, messages:{}, attachment_uploads:{}",
        local.pending_key_packages.len(),
        local.pending_commits.len(),
        local.pending_messages.len(),
        local.pending_attachment_uploads.len()
    );
}

fn conversation_label(state: &ClientState, conversation_id: &str) -> String {
    state
        .conversation_names
        .get(conversation_id)
        .cloned()
        .unwrap_or_else(|| conversation_id.to_owned())
}

fn conversation_exists_locally(state: &ClientState, conversation_id: &str) -> bool {
    state.conversations.contains_key(conversation_id)
        || state.message_history.contains_key(conversation_id)
        || state.conversation_names.contains_key(conversation_id)
}

fn print_conversations(state: &ClientState) {
    let mut ids: BTreeSet<&str> = state.conversations.keys().map(String::as_str).collect();
    ids.extend(state.message_history.keys().map(String::as_str));
    ids.extend(state.conversation_names.keys().map(String::as_str));
    for id in ids {
        let kind = state
            .conversations
            .get(id)
            .map(|conversation| conversation.kind.as_str())
            .unwrap_or("archived");
        let message_count = state.message_history.get(id).map(Vec::len).unwrap_or(0);
        println!(
            "{} id={id} kind={kind} unread={} messages={message_count}",
            conversation_label(state, id),
            state.unread_counts.get(id).copied().unwrap_or(0)
        );
    }
}

fn print_history(state: &ClientState, conversation_id: &str, limit: usize) {
    let history = state.message_history.get(conversation_id);
    let start = history
        .map(|messages| messages.len().saturating_sub(limit))
        .unwrap_or(0);
    if let Some(messages) = history {
        for message in &messages[start..] {
            println!(
                "{}",
                format_history_message(state, conversation_id, message)
            );
        }
    }
}

fn validate_local_label(value: &str, kind: &str, maximum: usize) -> anyhow::Result<String> {
    let trimmed = value.trim();
    ensure!(!trimmed.is_empty(), "{kind} cannot be empty");
    ensure!(
        trimmed.chars().count() <= maximum,
        "{kind} must be at most {maximum} characters"
    );
    ensure!(
        !trimmed.chars().any(char::is_control),
        "{kind} cannot contain control characters"
    );
    Ok(trimmed.to_owned())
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
                "ready" | "events_available" | "resync_required" | "calls_changed"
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
    active_conversation: Option<&str>,
) -> anyhow::Result<usize> {
    let messages = do_sync(http, local, path, password, active_conversation).await?;
    for message in &messages {
        println!("{message}");
    }
    let removals = fetch_removal_requests(http, local).await?;
    let mut changed = false;
    for removal in removals {
        let id = field(&removal, "id")?;
        if local.state.notified_removal_requests.insert(id) {
            let conversation_id = field(&removal, "conversation_id")?;
            let device_id = field(&removal, "target_device_id")?;
            let device_name = field(&removal, "target_device_name")?;
            println!(
                "[{conversation_id}] security: revoked device {device_name} ({device_id}) awaits MLS removal; run remove-revoked"
            );
            changed = true;
        }
    }
    if changed {
        save(path, password, local)?;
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
    if let Some(id) = conversation {
        local.state.unread_counts.remove(id);
    }
    save(path, password, local)?;
    let received = synchronize_and_print(http, local, path, password, conversation).await?;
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
    let mut key_package_maintenance = tokio::time::interval_at(
        Instant::now() + Duration::from_secs(15 * 60),
        Duration::from_secs(15 * 60),
    );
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
                        ":sync" => { synchronize_and_print(http, local, path, password, conversation).await?; }
                        text => {
                            synchronize_and_print(http, local, path, password, conversation).await?;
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
                            if let Err(error) = synchronize_and_print(http, local, path, password, conversation).await {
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
                _ = key_package_maintenance.tick() => {
                    match maintain_key_package_inventory(http, local, path, password).await {
                        Ok(maintenance) if maintenance.published > 0 || maintenance.pruned_local > 0 => {
                            println!(
                                "automatic KeyPackage maintenance: published={} pruned_local={} available={} usable={}",
                                maintenance.published,
                                maintenance.pruned_local,
                                maintenance.available,
                                maintenance.usable
                            );
                        }
                        Ok(_) => {}
                        Err(error) => eprintln!("automatic KeyPackage maintenance failed: {error}"),
                    }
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

    if let Command::State {
        command: StateCommand::Verify {
            input,
            backup_password,
        },
    } = &args.command
    {
        let local = verify_backup(input, backup_password)?;
        println!("backup_valid=true");
        println!("installation_id={}", local.state.installation_id);
        println!("generation={}", local.state.generation);
        println!("account_id={}", local.state.account_id);
        println!("device_id={}", local.state.device_id);
        println!("conversations={}", local.state.conversations.len());
        return Ok(());
    }

    let password = args
        .password
        .as_deref()
        .context("use --password or DODOMLS_STATE_PASSWORD")?;
    ensure!(!password.is_empty(), "state password cannot be empty");
    let _state_lock = StateLock::acquire(&args.state)?;

    if let Command::State {
        command:
            StateCommand::Restore {
                input,
                backup_password,
                replace,
                allow_rollback,
            },
    } = &args.command
    {
        let (restored, safety) = restore_backup(
            &args.state,
            password,
            input,
            backup_password,
            *replace,
            *allow_rollback,
        )?;
        println!("restored=true");
        println!("installation_id={}", restored.state.installation_id);
        println!("generation={}", restored.state.generation);
        println!("device_id={}", restored.state.device_id);
        if let Some(safety) = safety {
            println!("pre_restore_backup={}", safety.display());
        }
        return Ok(());
    }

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
                installation_id: String::new(),
                generation: 0,
                rollback_key: String::new(),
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
                conversation_names: BTreeMap::new(),
                contact_aliases: BTreeMap::new(),
                unread_counts: BTreeMap::new(),
                message_history: BTreeMap::new(),
                seen_event_ids: BTreeSet::new(),
                notified_removal_requests: BTreeSet::new(),
                pending_key_packages: Vec::new(),
                pending_messages: Vec::new(),
                pending_commits: Vec::new(),
                pending_attachment_uploads: Vec::new(),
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

    if let Command::State {
        command: StateCommand::Backup {
            output,
            backup_password,
        },
    } = &args.command
    {
        create_backup(&args.state, password, output, backup_password, &mut local)?;
        println!("backup={}", output.display());
        println!("generation={}", local.state.generation);
        return Ok(());
    }

    if let Command::State {
        command: StateCommand::Reencrypt { new_password },
    } = &args.command
    {
        let safety = reencrypt_state(&args.state, password, new_password, &mut local)?;
        println!("reencrypted=true");
        println!("generation={}", local.state.generation);
        println!("pre_reencrypt_backup={}", safety.display());
        return Ok(());
    }

    match &args.command {
        Command::LocalConversations => {
            print_conversations(&local.state);
            return Ok(());
        }
        Command::History {
            conversation,
            limit,
        } => {
            ensure!(
                (1..=1000).contains(limit),
                "limit must be between 1 and 1000"
            );
            ensure!(
                conversation_exists_locally(&local.state, conversation),
                "unknown local conversation"
            );
            print_history(&local.state, conversation, *limit);
            if local.state.unread_counts.remove(conversation).is_some() {
                save(&args.state, password, &mut local)?;
            }
            return Ok(());
        }
        Command::LocalAliases => {
            for (account_id, alias) in &local.state.contact_aliases {
                println!("{alias} account_id={account_id}");
            }
            return Ok(());
        }
        Command::SetAlias { account_id, alias } => {
            Uuid::parse_str(account_id).context("invalid account_id")?;
            let alias = validate_local_label(alias, "alias", 64)?;
            local
                .state
                .contact_aliases
                .insert(account_id.clone(), alias);
            save(&args.state, password, &mut local)?;
            println!("alias_set={account_id}");
            return Ok(());
        }
        Command::RemoveAlias { account_id } => {
            Uuid::parse_str(account_id).context("invalid account_id")?;
            ensure!(
                local.state.contact_aliases.remove(account_id).is_some(),
                "contact alias does not exist"
            );
            save(&args.state, password, &mut local)?;
            println!("alias_removed={account_id}");
            return Ok(());
        }
        Command::SetConversationName { conversation, name } => {
            Uuid::parse_str(conversation).context("invalid conversation id")?;
            ensure!(
                conversation_exists_locally(&local.state, conversation),
                "unknown local conversation"
            );
            let name = validate_local_label(name, "conversation name", 128)?;
            local
                .state
                .conversation_names
                .insert(conversation.clone(), name);
            save(&args.state, password, &mut local)?;
            println!("conversation_named={conversation}");
            return Ok(());
        }
        Command::ClearConversationName { conversation } => {
            ensure!(
                local
                    .state
                    .conversation_names
                    .remove(conversation)
                    .is_some(),
                "conversation name does not exist"
            );
            save(&args.state, password, &mut local)?;
            println!("conversation_name_cleared={conversation}");
            return Ok(());
        }
        Command::MarkRead { conversation } => {
            ensure!(
                conversation_exists_locally(&local.state, conversation),
                "unknown local conversation"
            );
            if local.state.unread_counts.remove(conversation).is_some() {
                save(&args.state, password, &mut local)?;
            }
            println!("unread=0");
            return Ok(());
        }
        _ => {}
    }

    if matches!(args.command, Command::Login) {
        fresh_login(&http, &mut local).await?;
        save(&args.state, password, &mut local)?;
        let maintenance =
            maintain_key_package_inventory(&http, &mut local, &args.state, password).await?;
        println!("login refreshed for device {}", local.state.device_id);
        print_key_package_maintenance(&maintenance);
        return Ok(());
    }

    refresh_or_login(&http, &mut local).await?;
    save(&args.state, password, &mut local)?;
    let key_package_maintenance = if matches!(args.command, Command::Publish { .. }) {
        None
    } else {
        let maintenance =
            maintain_key_package_inventory(&http, &mut local, &args.state, password).await?;
        if maintenance.published > 0 || maintenance.pruned_local > 0 {
            println!(
                "automatic KeyPackage maintenance: published={} pruned_local={} available={} usable={}",
                maintenance.published,
                maintenance.pruned_local,
                maintenance.available,
                maintenance.usable
            );
        }
        Some(maintenance)
    };

    match args.command {
        Command::Publish { count } => {
            flush_key_packages(&http, &mut local).await?;
            queue_key_packages(&mut local, &args.state, password, count).await?;
            let published = flush_key_packages(&http, &mut local).await?;
            save(&args.state, password, &mut local)?;
            println!("published_key_packages={published}");
        }
        Command::KeyPackages => {
            print_key_package_maintenance(
                key_package_maintenance
                    .as_ref()
                    .expect("inventory command runs automatic maintenance"),
            );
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
        Command::DeviceLifecycle => {
            let jobs = request(
                &http,
                Method::GET,
                format!("{}/v1/device-lifecycle/jobs", local.state.server),
                Some(&local.state.access_token),
                None,
            )
            .await?;
            println!("{}", serde_json::to_string_pretty(&jobs)?);
        }
        Command::LifecycleRequests => {
            let jobs = fetch_lifecycle_requests(&http, &local).await?;
            println!("{}", serde_json::to_string_pretty(&jobs)?);
        }
        Command::ProcessLifecycle => {
            flush_all(&http, &mut local).await?;
            let welcome_ids = receive_welcomes(&http, &mut local).await?;
            let messages = sync_events(&http, &mut local, None).await?;
            save(&args.state, password, &mut local)?;
            ack_welcomes(&http, &local, &welcome_ids).await?;
            ack_cursor(&http, &local).await?;
            for message in messages {
                println!("{message}");
            }
            let (completed, failed) =
                process_lifecycle_jobs(&http, &mut local, &args.state, password).await?;
            println!("lifecycle_completed={completed} lifecycle_failed={failed}");
        }
        Command::SecurityEvents => {
            let events = request(
                &http,
                Method::GET,
                format!("{}/v1/account/security-events", local.state.server),
                Some(&local.state.access_token),
                None,
            )
            .await?;
            println!("{}", serde_json::to_string_pretty(&events)?);
        }
        Command::RotateUuid { new_account_uuid } => {
            let replacement =
                Uuid::parse_str(&new_account_uuid).context("new_account_uuid must be UUID")?;
            ensure!(
                replacement.get_version_num() == 4,
                "new_account_uuid must be UUIDv4"
            );
            request(
                &http,
                Method::POST,
                format!("{}/v1/account/uuid/rotate", local.state.server),
                Some(&local.state.access_token),
                Some(json!({
                    "current_account_uuid":local.state.account_uuid,
                    "new_account_uuid":replacement.to_string()
                })),
            )
            .await?;
            local.state.account_uuid = replacement.to_string();
            save(&args.state, password, &mut local)?;
            println!("account_uuid_rotated=true");
            println!("warning=replace every stored copy of the old UUID now");
        }
        Command::Profile => {
            let profile = request(
                &http,
                Method::GET,
                format!("{}/v1/account/profile", local.state.server),
                Some(&local.state.access_token),
                None,
            )
            .await?;
            println!("{}", serde_json::to_string_pretty(&profile)?);
        }
        Command::SetUsername { username } => {
            let profile = request(
                &http,
                Method::PATCH,
                format!("{}/v1/account/profile", local.state.server),
                Some(&local.state.access_token),
                Some(json!({"username":username})),
            )
            .await?;
            println!("{}", serde_json::to_string_pretty(&profile)?);
        }
        Command::TotpSetup => {
            let setup = request(
                &http,
                Method::POST,
                format!("{}/v1/account/totp/setup", local.state.server),
                Some(&local.state.access_token),
                None,
            )
            .await?;
            println!("{}", serde_json::to_string_pretty(&setup)?);
            println!(
                "warning=save the secret securely; it will not be shown again after confirmation"
            );
        }
        Command::TotpConfirm { code } => {
            let confirmed = request(
                &http,
                Method::POST,
                format!("{}/v1/account/totp/confirm", local.state.server),
                Some(&local.state.access_token),
                Some(json!({"code":code})),
            )
            .await?;
            println!("{}", serde_json::to_string_pretty(&confirmed)?);
            println!(
                "warning=store every recovery code offline; each is shown once and works once"
            );
        }
        Command::TotpDisable { code } => {
            request(
                &http,
                Method::POST,
                format!("{}/v1/account/totp/disable", local.state.server),
                Some(&local.state.access_token),
                Some(json!({"code":code})),
            )
            .await?;
            println!("totp_disabled=true");
            println!("sessions_revoked=true; run login again");
        }
        Command::Contacts => {
            let contacts = request(
                &http,
                Method::GET,
                format!("{}/v1/contacts", local.state.server),
                Some(&local.state.access_token),
                None,
            )
            .await?;
            println!("{}", serde_json::to_string_pretty(&contacts)?);
        }
        Command::AddContact { username, remark } => {
            let contact = request(
                &http,
                Method::POST,
                format!("{}/v1/contacts", local.state.server),
                Some(&local.state.access_token),
                Some(json!({"username":username,"remark":remark})),
            )
            .await?;
            println!("{}", serde_json::to_string_pretty(&contact)?);
        }
        Command::UpdateContact { username, remark } => {
            let contact = request(
                &http,
                Method::PATCH,
                format!("{}/v1/contacts/{username}", local.state.server),
                Some(&local.state.access_token),
                Some(json!({"remark":remark})),
            )
            .await?;
            println!("{}", serde_json::to_string_pretty(&contact)?);
        }
        Command::DeleteContact { username } => {
            request(
                &http,
                Method::DELETE,
                format!("{}/v1/contacts/{username}", local.state.server),
                Some(&local.state.access_token),
                None,
            )
            .await?;
            println!("contact_deleted={username}");
        }
        Command::BlockContact { username } => {
            request(
                &http,
                Method::POST,
                format!("{}/v1/contacts/{username}/block", local.state.server),
                Some(&local.state.access_token),
                None,
            )
            .await?;
            println!("contact_blocked={username}");
        }
        Command::Conversations => {
            let conversations = request(
                &http,
                Method::GET,
                format!("{}/v1/conversations", local.state.server),
                Some(&local.state.access_token),
                None,
            )
            .await?;
            println!("{}", serde_json::to_string_pretty(&conversations)?);
        }
        Command::RenameGroup { conversation, name } => {
            request(
                &http,
                Method::PATCH,
                format!(
                    "{}/v1/conversations/{conversation}/state",
                    local.state.server
                ),
                Some(&local.state.access_token),
                Some(json!({"name":name})),
            )
            .await?;
            println!("group_renamed={conversation}");
        }
        Command::CallStart { conversation } => {
            let response = request(
                &http,
                Method::POST,
                format!(
                    "{}/v1/conversations/{conversation}/calls",
                    local.state.server
                ),
                Some(&local.state.access_token),
                Some(json!({"request_id": Uuid::new_v4()})),
            )
            .await?;
            println!("{}", serde_json::to_string_pretty(&response)?);
        }
        Command::CallStatus { conversation } => {
            let response = request(
                &http,
                Method::GET,
                format!(
                    "{}/v1/conversations/{conversation}/calls",
                    local.state.server
                ),
                Some(&local.state.access_token),
                None,
            )
            .await?;
            println!("{}", serde_json::to_string_pretty(&response)?);
        }
        Command::CallJoin { call, output } => {
            let response = request(
                &http,
                Method::POST,
                format!("{}/v1/calls/{call}/join", local.state.server),
                Some(&local.state.access_token),
                None,
            )
            .await?;
            let join: GroupCallJoin = serde_json::from_value(response)?;
            ensure!(join.call.id == call, "server returned another call");
            ensure!(
                join.sframe_exporter_label == "SFrame 1.0 Base Key"
                    && join.sframe_exporter_length == 16,
                "server returned unsupported SFrame exporter parameters"
            );
            let context = STANDARD.decode(&join.sframe_exporter_context)?;
            ensure!(context == call.as_bytes(), "invalid SFrame call context");
            let group = load_group(&local, &join.call.conversation_id)?;
            ensure!(
                group.epoch().as_u64() == join.call.mls_epoch as u64,
                "local MLS epoch is stale; run sync before joining the call"
            );
            let mut base_key = group.export_secret(
                local.provider.crypto(),
                &join.sframe_exporter_label,
                &context,
                join.sframe_exporter_length,
            )?;
            let (mut sframe_key, mut sframe_salt) =
                derive_sframe_key_salt(&base_key, join.sframe_kid)?;
            let mut bundle = CallJoinBundle {
                version: 1,
                call: join.call,
                sfu_url: join.sfu_url,
                sfu_token: join.sfu_token,
                token_expires_at: join.token_expires_at,
                sframe_exporter_label: join.sframe_exporter_label,
                sframe_exporter_context: join.sframe_exporter_context,
                sframe_exporter_length: join.sframe_exporter_length,
                sframe_epoch_bits: join.sframe_epoch_bits,
                sframe_sender_bits: join.sframe_sender_bits,
                sframe_join_generation: join.sframe_join_generation,
                sframe_sender_index: join.sframe_sender_index,
                sframe_kid: join.sframe_kid,
                sframe_cipher_suite: 0x0004,
                sframe_base_key: STANDARD.encode(&base_key),
                sframe_key: STANDARD.encode(sframe_key),
                sframe_salt: STANDARD.encode(sframe_salt),
            };
            write_atomic(&output, &serde_json::to_vec_pretty(&bundle)?)?;
            let token_expires_at = bundle.token_expires_at;
            base_key.zeroize();
            sframe_key.zeroize();
            sframe_salt.zeroize();
            bundle.sfu_token.zeroize();
            bundle.sframe_base_key.zeroize();
            bundle.sframe_key.zeroize();
            bundle.sframe_salt.zeroize();
            println!("call_join_bundle={}", output.display());
            println!("expires_at={token_expires_at}");
        }
        Command::CallLeave { call } => {
            request(
                &http,
                Method::POST,
                format!("{}/v1/calls/{call}/leave", local.state.server),
                Some(&local.state.access_token),
                None,
            )
            .await?;
            println!("call_left={call}");
        }
        Command::CallEnd { call } => {
            request(
                &http,
                Method::POST,
                format!("{}/v1/calls/{call}/end", local.state.server),
                Some(&local.state.access_token),
                None,
            )
            .await?;
            println!("call_ended={call}");
        }
        Command::RevokeDevice { device_id } => {
            request(
                &http,
                Method::DELETE,
                format!("{}/v1/devices/{device_id}", local.state.server),
                Some(&local.state.access_token),
                None,
            )
            .await?;
            println!("revoked_device={device_id}");
            if device_id == local.state.device_id {
                println!(
                    "this local state now belongs to a revoked device and cannot log in again"
                );
            }
        }
        Command::Create {
            kind,
            username,
            name,
        } => {
            ensure!(
                !matches!(kind, Kind::Direct) || username.is_some(),
                "direct conversation requires --username"
            );
            let response = request(
                &http,
                Method::POST,
                format!("{}/v1/conversations", local.state.server),
                Some(&local.state.access_token),
                Some(json!({"kind": kind.as_str(),"target_username":username,"name":name})),
            )
            .await?;
            let id = field(&response, "id")?;
            let created = response
                .get("created")
                .and_then(Value::as_bool)
                .unwrap_or(true);
            if !created {
                println!("conversation_id={id}");
                println!("created=false; wait for the winning creator's MLS Welcome");
                return Ok(());
            }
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
        Command::Members { conversation } => {
            let members = fetch_members(&http, &local, &conversation).await?;
            println!("{}", serde_json::to_string_pretty(&members)?);
        }
        Command::RemoveDevice {
            conversation,
            device_id,
        } => {
            synchronize_and_print(&http, &mut local, &args.state, password, None).await?;
            queue_remove_commit(
                &http,
                &mut local,
                &args.state,
                password,
                &conversation,
                &[device_id],
            )
            .await?;
            let sent = flush_commits(&http, &mut local).await?;
            save(&args.state, password, &mut local)?;
            println!("remove_commits_sent={sent}");
        }
        Command::RemoveAccount {
            conversation,
            account_id,
        } => {
            synchronize_and_print(&http, &mut local, &args.state, password, None).await?;
            let members = fetch_members(&http, &local, &conversation).await?;
            let targets: Vec<String> = members
                .iter()
                .filter(|member| member["account_id"].as_str() == Some(&account_id))
                .map(|member| field(member, "device_id"))
                .collect::<anyhow::Result<_>>()?;
            queue_remove_commit(
                &http,
                &mut local,
                &args.state,
                password,
                &conversation,
                &targets,
            )
            .await?;
            let sent = flush_commits(&http, &mut local).await?;
            save(&args.state, password, &mut local)?;
            println!(
                "removed_devices={} remove_commits_sent={sent}",
                targets.len()
            );
        }
        Command::RemovalRequests => {
            let removals = fetch_removal_requests(&http, &local).await?;
            println!("{}", serde_json::to_string_pretty(&removals)?);
        }
        Command::RemoveRevoked => {
            synchronize_and_print(&http, &mut local, &args.state, password, None).await?;
            let removals = fetch_removal_requests(&http, &local).await?;
            let mut grouped: BTreeMap<String, Vec<String>> = BTreeMap::new();
            for removal in removals {
                grouped
                    .entry(field(&removal, "conversation_id")?)
                    .or_default()
                    .push(field(&removal, "target_device_id")?);
            }
            let mut removed = 0;
            for (conversation_id, targets) in grouped {
                queue_remove_commit(
                    &http,
                    &mut local,
                    &args.state,
                    password,
                    &conversation_id,
                    &targets,
                )
                .await?;
                removed += targets.len();
                flush_commits(&http, &mut local).await?;
                save(&args.state, password, &mut local)?;
            }
            println!("removed_revoked_devices={removed}");
        }
        Command::Send { conversation, text } => {
            let received = do_sync(
                &http,
                &mut local,
                &args.state,
                password,
                Some(&conversation),
            )
            .await?;
            for message in received {
                println!("{message}");
            }
            flush_messages(&http, &mut local).await?;
            queue_message(&mut local, &args.state, password, &conversation, &text).await?;
            let sent = flush_messages(&http, &mut local).await?;
            save(&args.state, password, &mut local)?;
            println!("messages_sent={sent}");
        }
        Command::SendFile {
            conversation,
            path,
            mime,
            restart,
        } => {
            let received = do_sync(
                &http,
                &mut local,
                &args.state,
                password,
                Some(&conversation),
            )
            .await?;
            for message in received {
                println!("{message}");
            }
            flush_messages(&http, &mut local).await?;
            let attachment_id = send_attachment(
                &http,
                &mut local,
                &args.state,
                password,
                AttachmentSendOptions {
                    conversation_id: &conversation,
                    input_path: &path,
                    mime: &mime,
                    restart,
                },
            )
            .await?;
            println!("attachment_sent={attachment_id}");
        }
        Command::ReceiveFile {
            attachment,
            output,
            replace,
        } => {
            let messages = do_sync(&http, &mut local, &args.state, password, None).await?;
            for message in messages {
                println!("{message}");
            }
            let metadata = receive_attachment(&http, &local, &attachment, &output, replace).await?;
            println!("attachment_received={}", metadata.attachment_id);
            println!("output={}", output.display());
        }
        Command::Sync => {
            let (_, commits, sent) = flush_all(&http, &mut local).await?;
            save(&args.state, password, &mut local)?;
            let messages = do_sync(&http, &mut local, &args.state, password, None).await?;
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
            let attachments =
                retry_attachment_uploads(&http, &mut local, &args.state, password).await?;
            println!(
                "published={keys} commits={commits} messages={messages} attachments={attachments}"
            );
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
        Command::AccountCreate
        | Command::Init { .. }
        | Command::Status
        | Command::Login
        | Command::LocalConversations
        | Command::History { .. }
        | Command::LocalAliases
        | Command::SetAlias { .. }
        | Command::RemoveAlias { .. }
        | Command::SetConversationName { .. }
        | Command::ClearConversationName { .. }
        | Command::MarkRead { .. }
        | Command::State { .. } => {
            unreachable!()
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sframe_rfc9605_aes128_gcm_key_derivation_vector() {
        let base_key: Vec<u8> = (0_u8..16).collect();
        let (key, salt) = derive_sframe_key_salt(&base_key, 0x123).unwrap();
        assert_eq!(
            key,
            [
                0xd3, 0x4f, 0x54, 0x7f, 0x4c, 0xa4, 0xf9, 0xa7, 0x44, 0x70, 0x06, 0xfe, 0x7f, 0xcb,
                0xf7, 0x68,
            ]
        );
        assert_eq!(
            salt,
            [
                0x75, 0x23, 0x4e, 0xde, 0xfe, 0x07, 0x81, 0x90, 0x26, 0x75, 0x18, 0x16,
            ]
        );
    }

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
                installation_id: String::new(),
                generation: 0,
                rollback_key: String::new(),
                server: "http://localhost".into(),
                account_uuid: "11111111-1111-4111-8111-111111111111".into(),
                account_id: "22222222-2222-4222-8222-222222222222".into(),
                device_id: "33333333-3333-4333-8333-333333333333".into(),
                device_name: "device".into(),
                auth_signing_key: STANDARD.encode([7_u8; 32]),
                access_token: "access-secret".into(),
                refresh_token: "refresh-secret".into(),
                mls_signer: signer,
                storage: BTreeMap::new(),
                cursor: 9,
                conversations: BTreeMap::new(),
                conversation_names: BTreeMap::new(),
                contact_aliases: BTreeMap::new(),
                unread_counts: BTreeMap::new(),
                message_history: BTreeMap::new(),
                seen_event_ids: BTreeSet::new(),
                notified_removal_requests: BTreeSet::new(),
                pending_key_packages: vec![],
                pending_messages: vec![],
                pending_commits: vec![],
                pending_attachment_uploads: vec![],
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
            text: "queued text".into(),
            attachment: None,
        });
        save(&path, "long test password", &mut local).unwrap();
        let bytes = fs::read(&path).unwrap();
        assert!(!bytes.windows(13).any(|value| value == b"access-secret"));
        assert!(load(&path, "wrong").is_err());
        let loaded = load(&path, "long test password").unwrap();
        assert_eq!(
            loaded.state.device_id,
            "33333333-3333-4333-8333-333333333333"
        );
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
        fs::remove_file(&path).unwrap();
        fs::remove_file(rollback_guard_path(&path)).unwrap();
    }

    #[test]
    fn attachment_upload_progress_is_encrypted_persisted_and_source_bound() {
        let path = temporary_state();
        let source = temporary_state().with_extension("upload-source");
        fs::write(&source, b"original attachment").unwrap();
        let canonical = fs::canonicalize(&source).unwrap();
        let (plaintext_size, source_sha256) = fingerprint_file(&canonical).unwrap();
        let mut local = test_client();
        let upload = PendingAttachmentUpload {
            upload_request_id: Uuid::new_v4().to_string(),
            message_request_id: Uuid::new_v4().to_string(),
            client_message_id: Uuid::new_v4().to_string(),
            conversation_id: Uuid::new_v4().to_string(),
            source_path: canonical.to_string_lossy().into_owned(),
            source_sha256,
            filename: "source.bin".into(),
            mime: "application/octet-stream".into(),
            plaintext_size,
            file_key: STANDARD.encode([19_u8; 32]),
            nonce_base: STANDARD.encode([23_u8; 16]),
            attachment_id: Some(Uuid::new_v4().to_string()),
            chunk_hashes: vec![Some(sha256_hex(b"uploaded ciphertext"))],
            created_at: chrono::Utc::now().timestamp(),
        };
        let upload_request_id = upload.upload_request_id.clone();
        local.state.pending_attachment_uploads.push(upload);
        save(&path, "state password", &mut local).unwrap();
        let encrypted = fs::read(&path).unwrap();
        assert!(!encrypted.windows(10).any(|value| value == b"source.bin"));
        assert!(!encrypted.windows(32).any(|value| value == [19_u8; 32]));

        let loaded = load(&path, "state password").unwrap();
        let restored = loaded
            .state
            .pending_attachment_uploads
            .iter()
            .find(|pending| pending.upload_request_id == upload_request_id)
            .unwrap();
        assert!(restored.chunk_hashes[0].is_some());
        assert!(verified_upload_source(restored).is_ok());
        fs::write(&source, b"changed attachment").unwrap();
        assert!(
            verified_upload_source(restored)
                .unwrap_err()
                .to_string()
                .contains("source changed")
        );

        fs::remove_file(&path).unwrap();
        fs::remove_file(rollback_guard_path(&path)).unwrap();
        fs::remove_file(source).unwrap();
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
        assert!(notification_requires_sync(r#"{"type":"calls_changed"}"#));
        assert!(!notification_requires_sync(r#"{"type":"unknown"}"#));
        assert!(!notification_requires_sync("not-json"));
        assert_eq!(increase_backoff(1), 2);
        assert_eq!(increase_backoff(16), 30);
        assert_eq!(increase_backoff(30), 30);
    }

    #[test]
    fn local_history_aliases_names_unread_and_retention_are_persisted() {
        let path = temporary_state();
        let conversation_id = "44444444-4444-4444-8444-444444444444";
        let sender_account_id = "55555555-5555-4555-8555-555555555555";
        let sender_device_id = "66666666-6666-4666-8666-666666666666";
        let mut local = test_client();
        local.state.conversations.insert(
            conversation_id.into(),
            LocalConversation {
                kind: "direct".into(),
            },
        );
        local
            .state
            .conversation_names
            .insert(conversation_id.into(), "Project room".into());
        local
            .state
            .contact_aliases
            .insert(sender_account_id.into(), "Bob".into());
        local.state.unread_counts.insert(conversation_id.into(), 2);
        let message = LocalMessage {
            id: "event-1".into(),
            event_id: Some("event-1".into()),
            server_seq: Some(10),
            sender_account_id: Some(sender_account_id.into()),
            sender_device_id: sender_device_id.into(),
            sender_device_name: Some("Bob laptop".into()),
            sent_by_me: false,
            text: "hello".into(),
            created_at: 1_700_000_000,
            delivery_state: "received".into(),
            attachment: None,
        };
        append_history(&mut local.state, conversation_id, message.clone());
        append_history(&mut local.state, conversation_id, message);
        assert_eq!(local.state.message_history[conversation_id].len(), 1);
        assert!(
            format_history_message(
                &local.state,
                conversation_id,
                &local.state.message_history[conversation_id][0]
            )
            .contains("Bob: hello")
        );

        save(&path, "state password", &mut local).unwrap();
        let loaded = load(&path, "state password").unwrap();
        assert_eq!(
            loaded.state.conversation_names[conversation_id],
            "Project room"
        );
        assert_eq!(loaded.state.contact_aliases[sender_account_id], "Bob");
        assert_eq!(loaded.state.unread_counts[conversation_id], 2);
        assert_eq!(loaded.state.message_history[conversation_id].len(), 1);

        fs::remove_file(&path).unwrap();
        fs::remove_file(rollback_guard_path(&path)).unwrap();
    }

    #[test]
    fn local_history_is_bounded_per_conversation() {
        let conversation_id = "44444444-4444-4444-8444-444444444444";
        let mut local = test_client();
        for index in 0..=MAX_HISTORY_PER_CONVERSATION {
            append_history(
                &mut local.state,
                conversation_id,
                LocalMessage {
                    id: format!("event-{index}"),
                    event_id: None,
                    server_seq: None,
                    sender_account_id: None,
                    sender_device_id: "66666666-6666-4666-8666-666666666666".into(),
                    sender_device_name: None,
                    sent_by_me: false,
                    text: index.to_string(),
                    created_at: index as i64,
                    delivery_state: "received".into(),
                    attachment: None,
                },
            );
        }
        let history = &local.state.message_history[conversation_id];
        assert_eq!(history.len(), MAX_HISTORY_PER_CONVERSATION);
        assert_eq!(history.first().unwrap().id, "event-1");
        assert_eq!(history.last().unwrap().id, "event-10000");
    }

    #[tokio::test]
    async fn expired_pending_key_packages_and_private_keys_are_pruned() {
        let path = temporary_state();
        let mut local = test_client();
        queue_key_packages(&mut local, &path, "state password", 1)
            .await
            .unwrap();
        let stored_before = local.provider.storage().values.read().unwrap().len();
        local.state.pending_key_packages[0].expires_at = 0;
        assert_eq!(prune_expired_pending_key_packages(&mut local).unwrap(), 1);
        assert!(local.state.pending_key_packages.is_empty());
        let stored_after = local.provider.storage().values.read().unwrap().len();
        // OpenMLS stores the KeyPackage and both private keys in one bundle.
        assert_eq!(stored_before - stored_after, 1);
        fs::remove_file(&path).unwrap();
        fs::remove_file(rollback_guard_path(&path)).unwrap();
    }

    #[test]
    fn backup_restore_verify_and_reencrypt_round_trip() {
        let path = temporary_state();
        let backup = temporary_state().with_extension("backup");
        let restored_path = temporary_state();
        let mut local = test_client();
        save(&path, "state password", &mut local).unwrap();
        create_backup(
            &path,
            "state password",
            &backup,
            "independent backup password",
            &mut local,
        )
        .unwrap();
        assert!(verify_backup(&backup, "wrong password").is_err());
        let verified = verify_backup(&backup, "independent backup password").unwrap();
        assert_eq!(verified.state.generation, local.state.generation);
        save(&path, "state password", &mut local).unwrap();
        assert!(
            restore_backup(
                &path,
                "state password",
                &backup,
                "independent backup password",
                true,
                false,
            )
            .is_err()
        );
        let (_, rollback_safety) = restore_backup(
            &path,
            "state password",
            &backup,
            "independent backup password",
            true,
            true,
        )
        .unwrap();
        let rollback_safety = rollback_safety.unwrap();

        let (restored, safety) = restore_backup(
            &restored_path,
            "restored state password",
            &backup,
            "independent backup password",
            false,
            false,
        )
        .unwrap();
        assert!(safety.is_none());
        assert_eq!(restored.state.device_id, local.state.device_id);
        let mut restored = restored;
        let reencrypt_safety = reencrypt_state(
            &restored_path,
            "restored state password",
            "new state password",
            &mut restored,
        )
        .unwrap();
        assert!(load(&restored_path, "restored state password").is_err());
        assert!(load(&restored_path, "new state password").is_ok());

        for file in [
            path.clone(),
            rollback_guard_path(&path),
            backup,
            restored_path.clone(),
            rollback_guard_path(&restored_path),
            reencrypt_safety,
            rollback_safety,
        ] {
            fs::remove_file(file).unwrap();
        }
    }

    #[test]
    fn stale_state_copy_is_rejected_by_rollback_guard() {
        let path = temporary_state();
        let mut local = test_client();
        save(&path, "state password", &mut local).unwrap();
        let stale = fs::read(&path).unwrap();
        save(&path, "state password", &mut local).unwrap();
        fs::write(&path, stale).unwrap();
        let error = match load(&path, "state password") {
            Ok(_) => panic!("stale state unexpectedly loaded"),
            Err(error) => error.to_string(),
        };
        assert!(error.contains("rollback detected"));
        fs::remove_file(&path).unwrap();
        fs::remove_file(rollback_guard_path(&path)).unwrap();
    }

    #[test]
    fn same_generation_replacement_and_missing_guard_are_rejected() {
        let path = temporary_state();
        let mut local = test_client();
        save(&path, "state password", &mut local).unwrap();

        local.state.cursor += 1;
        write_encrypted(&path, "state password", &local.state).unwrap();
        let error = match load(&path, "state password") {
            Ok(_) => panic!("replaced state unexpectedly loaded"),
            Err(error) => error.to_string(),
        };
        assert!(error.contains("state file was replaced"));

        save(&path, "state password", &mut local).unwrap();
        fs::remove_file(rollback_guard_path(&path)).unwrap();
        let error = match load(&path, "state password") {
            Ok(_) => panic!("unguarded state unexpectedly loaded"),
            Err(error) => error.to_string(),
        };
        assert!(error.contains("rollback guard is missing"));
        fs::remove_file(&path).unwrap();
    }

    #[test]
    fn v1_state_is_migrated_and_corruption_is_rejected() {
        let path = temporary_state();
        let corrupt = temporary_state().with_extension("backup");
        let mut local = test_client();
        capture_storage(&mut local).unwrap();
        local.state.version = 1;
        local.state.installation_id.clear();
        local.state.rollback_key.clear();
        write_encrypted(&path, "state password", &local.state).unwrap();
        let migrated = load(&path, "state password").unwrap();
        assert_eq!(migrated.state.version, STATE_VERSION);
        assert_eq!(migrated.state.generation, 1);
        assert!(!migrated.state.installation_id.is_empty());

        let mut bytes = fs::read(&path).unwrap();
        let last = bytes.last_mut().unwrap();
        *last ^= 0x80;
        write_atomic(&corrupt, &bytes).unwrap();
        assert!(verify_backup(&corrupt, "state password").is_err());
        fs::remove_file(&path).unwrap();
        fs::remove_file(rollback_guard_path(&path)).unwrap();
        fs::remove_file(corrupt).unwrap();
    }

    #[test]
    fn attachment_envelope_and_chunk_crypto_round_trip() {
        let attachment_id = Uuid::new_v4().to_string();
        let key = [9_u8; 32];
        let nonce_base = [4_u8; 16];
        let plaintext = b"private file contents";
        let nonce = attachment_nonce(&nonce_base, 0);
        let aad = attachment_aad(&attachment_id, 0);
        let ciphertext = XChaCha20Poly1305::new((&key).into())
            .encrypt(
                XNonce::from_slice(&nonce),
                Payload {
                    msg: plaintext,
                    aad: &aad,
                },
            )
            .unwrap();
        let chunk_hash = sha256_hex(&ciphertext);
        let attachment = LocalAttachment {
            attachment_id,
            filename: "notes.txt".into(),
            mime: "text/plain".into(),
            plaintext_size: plaintext.len() as u64,
            file_key: STANDARD.encode(key),
            nonce_base: STANDARD.encode(nonce_base),
            chunk_hashes: vec![chunk_hash.clone()],
            manifest_hash: attachment_manifest_hash(&[chunk_hash]).unwrap(),
        };
        let encoded = encode_attachment_message(&attachment).unwrap();
        assert_eq!(
            decode_attachment_message(&encoded).unwrap(),
            Some(attachment)
        );
        let decrypted = XChaCha20Poly1305::new((&key).into())
            .decrypt(
                XNonce::from_slice(&nonce),
                Payload {
                    msg: &ciphertext,
                    aad: &aad,
                },
            )
            .unwrap();
        assert_eq!(decrypted, plaintext);
        assert!(
            decode_attachment_message(b"ordinary text")
                .unwrap()
                .is_none()
        );
    }
}
