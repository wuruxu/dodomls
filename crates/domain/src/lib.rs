use axum::{
    Json,
    response::{IntoResponse, Response},
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use http::StatusCode;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use thiserror::Error;

pub const MAX_MLS_MESSAGE_BYTES: usize = 256 * 1024;
pub const MAX_KEY_PACKAGE_BYTES: usize = 64 * 1024;
pub const ATTACHMENT_CHUNK_PLAINTEXT_BYTES: usize = 4 * 1024 * 1024;
pub const ATTACHMENT_TAG_BYTES: usize = 16;
pub const MAX_ATTACHMENT_CHUNK_BYTES: usize =
    ATTACHMENT_CHUNK_PLAINTEXT_BYTES + ATTACHMENT_TAG_BYTES;
pub const MAX_ATTACHMENT_BYTES: u64 = 500 * 1024 * 1024;

#[derive(Debug, Error)]
pub enum AppError {
    #[error("authentication required")]
    Unauthorized,
    #[error("permission denied")]
    Forbidden,
    #[error("resource not found")]
    NotFound,
    #[error("conflict: {0}")]
    Conflict(String),
    #[error("invalid request: {0}")]
    Invalid(String),
    #[error("rate limited")]
    RateLimited,
    #[error("internal server error")]
    Internal(#[from] anyhow::Error),
}

#[derive(Serialize)]
struct ErrorBody {
    code: &'static str,
    message: String,
}

impl IntoResponse for AppError {
    fn into_response(self) -> Response {
        let (status, code, message) = match self {
            Self::Unauthorized => (StatusCode::UNAUTHORIZED, "UNAUTHORIZED", self.to_string()),
            Self::Forbidden => (StatusCode::FORBIDDEN, "FORBIDDEN", self.to_string()),
            Self::NotFound => (StatusCode::NOT_FOUND, "NOT_FOUND", self.to_string()),
            Self::Conflict(message) => (StatusCode::CONFLICT, "CONFLICT", message),
            Self::Invalid(message) => (StatusCode::BAD_REQUEST, "INVALID_REQUEST", message),
            Self::RateLimited => (
                StatusCode::TOO_MANY_REQUESTS,
                "RATE_LIMITED",
                self.to_string(),
            ),
            Self::Internal(error) => {
                tracing::error!(error = ?error, "request failed");
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "INTERNAL",
                    "internal server error".into(),
                )
            }
        };
        (status, Json(ErrorBody { code, message })).into_response()
    }
}

pub type AppResult<T> = Result<T, AppError>;

pub fn decode_b64(value: &str, field: &str, max_len: usize) -> AppResult<Vec<u8>> {
    let bytes = STANDARD
        .decode(value)
        .map_err(|_| AppError::Invalid(format!("{field} is not valid base64")))?;
    if bytes.is_empty() || bytes.len() > max_len {
        return Err(AppError::Invalid(format!("{field} length is invalid")));
    }
    Ok(bytes)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthenticatedDevice {
    pub account_id: String,
    pub device_id: String,
}

#[derive(Debug, Serialize)]
pub struct CreateAccountResponse {
    pub account_id: String,
    pub account_uuid: String,
    pub qr_payload: String,
    pub qr_svg: String,
}

#[derive(Debug, Deserialize)]
pub struct CreateChallengeRequest {
    pub account_uuid: String,
}

#[derive(Debug, Serialize)]
pub struct CreateChallengeResponse {
    pub challenge_id: String,
    pub challenge: String,
    pub expires_at: i64,
    pub totp_required: bool,
}

#[derive(Debug, Deserialize)]
pub struct CompleteLoginRequest {
    pub account_uuid: String,
    pub challenge_id: String,
    pub device_id: Option<String>,
    pub device_name: Option<String>,
    pub device_auth_public_key: String,
    pub signature: String,
    #[serde(default)]
    pub totp_code: Option<String>,
    #[serde(default)]
    pub recovery_code: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct LoginResponse {
    pub account_id: String,
    pub device_id: String,
    pub access_token: String,
    pub refresh_token: String,
}

#[derive(Debug, Deserialize)]
pub struct RefreshRequest {
    pub refresh_token: String,
}

#[derive(Debug, Serialize)]
pub struct AccountProfile {
    pub account_id: String,
    pub username: Option<String>,
    pub totp_enabled: bool,
}

#[derive(Debug, Deserialize)]
pub struct SetUsernameRequest {
    pub username: String,
}

#[derive(Debug, Serialize)]
pub struct TotpSetupResponse {
    pub secret: String,
    pub otpauth_uri: String,
    pub qr_svg: String,
}

#[derive(Debug, Deserialize)]
pub struct TotpCodeRequest {
    pub code: String,
}

#[derive(Debug, Serialize)]
pub struct TotpConfirmResponse {
    pub recovery_codes: Vec<String>,
}

#[derive(Debug, Serialize, sqlx::FromRow)]
pub struct DeviceView {
    pub id: String,
    pub name: String,
    pub status: String,
    pub created_at: i64,
    pub last_seen_at: i64,
    pub delivery_blocked_at: Option<i64>,
    pub mls_removed_at: Option<i64>,
    pub token_revoked: bool,
    pub delivery_blocked: bool,
    pub mls_removed: bool,
}

#[derive(Debug, Serialize, sqlx::FromRow)]
pub struct DeviceLifecycleJobView {
    pub id: String,
    pub account_id: String,
    pub device_id: String,
    pub device_name: String,
    pub conversation_id: String,
    pub conversation_name: Option<String>,
    pub operation: String,
    pub reason: String,
    pub state: String,
    pub attempts: i64,
    pub last_error: Option<String>,
    pub created_at: i64,
    pub updated_at: i64,
    pub completed_at: Option<i64>,
}

#[derive(Debug, Serialize)]
pub struct DeviceLifecycleSummary {
    pub device_id: String,
    pub device_status: String,
    pub total: i64,
    pub pending: i64,
    pub in_progress: i64,
    pub welcome_pending: i64,
    pub completed: i64,
    pub failed: i64,
    pub token_revoked: bool,
    pub delivery_blocked: bool,
    pub mls_removed: bool,
}

#[derive(Debug, Serialize, sqlx::FromRow)]
pub struct SecurityEventView {
    pub id: String,
    pub kind: String,
    pub actor_device_id: Option<String>,
    pub detail_json: String,
    pub created_at: i64,
}

#[derive(Debug, Deserialize)]
pub struct UpdateLifecycleJobRequest {
    pub state: String,
    #[serde(default)]
    pub error: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct RotateAccountUuidRequest {
    pub current_account_uuid: String,
    pub new_account_uuid: String,
}

#[derive(Debug, Deserialize)]
pub struct UploadKeyPackagesRequest {
    pub packages: Vec<KeyPackageInput>,
}

#[derive(Debug, Deserialize)]
pub struct KeyPackageInput {
    pub cipher_suite: i64,
    pub expires_at: i64,
    pub blob: String,
}

#[derive(Debug, Deserialize)]
pub struct ClaimKeyPackagesRequest {
    #[serde(default)]
    pub account_ids: Vec<String>,
    #[serde(default)]
    pub device_ids: Vec<String>,
}

#[derive(Debug, Serialize, sqlx::FromRow)]
pub struct ClaimedKeyPackage {
    pub id: String,
    pub device_id: String,
    pub cipher_suite: i64,
    pub ref_hash: String,
    pub blob: String,
}

#[derive(Debug, Serialize)]
pub struct KeyPackageInventory {
    pub available: i64,
    pub usable: i64,
    pub expiring_soon: i64,
    pub earliest_expires_at: Option<i64>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConversationKind {
    Direct,
    Group,
}

impl ConversationKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Direct => "direct",
            Self::Group => "group",
        }
    }
}

#[derive(Debug, Deserialize)]
pub struct CreateConversationRequest {
    pub kind: ConversationKind,
    #[serde(default)]
    pub target_username: Option<String>,
    #[serde(default)]
    pub name: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct ConversationState {
    pub id: String,
    pub kind: String,
    pub current_epoch: i64,
    pub next_group_seq: i64,
    pub role: String,
    pub created: bool,
}

#[derive(Debug, Serialize, sqlx::FromRow)]
pub struct ConversationMemberView {
    pub account_id: String,
    pub username: Option<String>,
    pub device_id: String,
    pub device_name: String,
    pub device_status: String,
    pub role: String,
    pub leaf_index: i64,
    pub joined_seq: i64,
}

#[derive(Debug, Serialize, sqlx::FromRow)]
pub struct ConversationListItem {
    pub id: String,
    pub kind: String,
    pub name: Option<String>,
    pub owner_account_id: String,
    pub owner_username: Option<String>,
    pub member_count: i64,
    pub last_group_seq: Option<i64>,
    pub last_event_kind: Option<String>,
    pub last_event_at: Option<i64>,
    pub read_group_seq: i64,
    pub unread_events: i64,
}

#[derive(Debug, Deserialize)]
pub struct UpdateConversationRequest {
    pub name: String,
}

#[derive(Debug, Deserialize)]
pub struct ConversationAckRequest {
    pub group_seq: i64,
}

#[derive(Debug, Serialize, sqlx::FromRow)]
pub struct ContactView {
    pub account_id: String,
    pub username: Option<String>,
    pub remark: String,
    pub state: String,
    pub created_at: i64,
    pub updated_at: i64,
}

#[derive(Debug, Deserialize)]
pub struct AddContactRequest {
    pub username: String,
    #[serde(default)]
    pub remark: String,
}

#[derive(Debug, Deserialize)]
pub struct UpdateContactRequest {
    pub remark: String,
}

#[derive(Debug, Serialize, sqlx::FromRow)]
pub struct MembershipRemovalRequestView {
    pub id: String,
    pub conversation_id: String,
    pub target_account_id: String,
    pub target_device_id: String,
    pub target_device_name: String,
    pub reason: String,
    pub created_at: i64,
}

#[derive(Debug, Deserialize, Serialize)]
pub struct MembershipDelta {
    #[serde(default)]
    pub add_device_ids: Vec<String>,
    /// MLS KeyPackage reference (base64) locked for each added device.
    #[serde(default)]
    pub add_key_package_refs: BTreeMap<String, String>,
    #[serde(default)]
    pub remove_device_ids: Vec<String>,
}

#[derive(Debug, Deserialize)]
pub struct CreateIntentRequest {
    pub expected_epoch: i64,
    pub delta: MembershipDelta,
}

#[derive(Debug, Serialize)]
pub struct IntentResponse {
    pub intent_id: String,
    pub expires_at: i64,
}

#[derive(Debug, Deserialize)]
pub struct WelcomeInput {
    pub target_device_id: String,
    pub blob: String,
}

#[derive(Debug, Deserialize)]
pub struct SubmitCommitRequest {
    pub request_id: String,
    pub intent_id: String,
    pub expected_epoch: i64,
    pub mls_public_message: String,
    #[serde(default)]
    pub welcomes: Vec<WelcomeInput>,
}

#[derive(Debug, Deserialize)]
pub struct SubmitMessageRequest {
    pub request_id: String,
    pub client_message_id: String,
    pub epoch: i64,
    pub mls_private_message: String,
}

#[derive(Debug, Serialize)]
pub struct AcceptedEvent {
    pub event_id: String,
    pub server_seq: i64,
    pub group_seq: i64,
    pub epoch: i64,
    pub duplicate: bool,
}

#[derive(Debug, Deserialize)]
pub struct StartGroupCallRequest {
    pub request_id: String,
}

#[derive(Debug, Serialize, Deserialize, sqlx::FromRow)]
pub struct GroupCallView {
    pub id: String,
    pub conversation_id: String,
    pub state: String,
    pub started_by_device_id: String,
    pub mls_epoch: i64,
    pub key_generation: i64,
    pub created_at: i64,
    pub ended_at: Option<i64>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct GroupCallJoin {
    pub call: GroupCallView,
    pub sfu_url: String,
    pub sfu_token: String,
    pub token_expires_at: i64,
    pub sframe_exporter_label: String,
    pub sframe_exporter_context: String,
    pub sframe_exporter_length: usize,
    pub sframe_epoch_bits: u8,
    pub sframe_sender_bits: u8,
    pub sframe_join_generation: i64,
    pub sframe_sender_index: i64,
    pub sframe_kid: u64,
}

#[derive(Debug, Serialize, sqlx::FromRow)]
pub struct EventView {
    pub server_seq: i64,
    pub event_id: String,
    pub conversation_id: String,
    pub group_seq: i64,
    pub epoch: i64,
    pub kind: String,
    pub sender_device_id: String,
    pub sender_account_id: String,
    pub sender_device_name: String,
    pub client_message_id: Option<String>,
    pub mls_blob: String,
    pub created_at: i64,
}

#[derive(Debug, Deserialize)]
pub struct EventsQuery {
    pub after: Option<i64>,
    pub limit: Option<i64>,
}

#[derive(Debug, Serialize)]
pub struct EventsResponse {
    pub events: Vec<EventView>,
    pub next_cursor: i64,
}

#[derive(Debug, Deserialize)]
pub struct AckRequest {
    pub server_seq: i64,
}

#[derive(Debug, Deserialize)]
pub struct CreateAttachmentRequest {
    pub request_id: String,
    pub plaintext_size: u64,
    pub ciphertext_size: u64,
    pub chunk_count: u32,
}

#[derive(Debug, Serialize)]
pub struct CreateAttachmentResponse {
    pub attachment_id: String,
    pub chunk_size: usize,
    pub expires_at: i64,
}

#[derive(Debug, Deserialize)]
pub struct CompleteAttachmentRequest {
    pub chunk_hashes: Vec<String>,
    pub manifest_hash: String,
}

#[derive(Debug, Serialize)]
pub struct AttachmentManifest {
    pub attachment_id: String,
    pub conversation_id: String,
    pub plaintext_size: u64,
    pub ciphertext_size: u64,
    pub chunk_size: usize,
    pub chunk_hashes: Vec<String>,
    pub manifest_hash: String,
    pub expires_at: i64,
}

#[derive(Debug, Serialize, sqlx::FromRow)]
pub struct WelcomeView {
    pub id: String,
    pub conversation_id: String,
    pub event_id: String,
    pub welcome_blob: String,
    pub created_at: i64,
}
