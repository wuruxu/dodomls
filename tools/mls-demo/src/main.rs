use anyhow::{Context, bail};
use argon2::Argon2;
use base64::{Engine as _, engine::general_purpose::STANDARD};
use chacha20poly1305::{
    XChaCha20Poly1305, XNonce,
    aead::{Aead, KeyInit},
};
use clap::Parser;
use ed25519_dalek::{Signer, SigningKey};
use openmls::prelude::*;
use openmls_basic_credential::SignatureKeyPair;
use openmls_rust_crypto::OpenMlsRustCrypto;
use rand::rngs::OsRng;
use reqwest::{Client, Method};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
};
use tls_codec::{Deserialize as _, Serialize as _};
use uuid::Uuid;
use zeroize::Zeroize;

#[derive(Parser)]
struct Args {
    #[arg(long, default_value = "http://127.0.0.1:8080")]
    server: String,
    #[arg(long, default_value = "hello from a real MLS PrivateMessage")]
    text: String,
    #[arg(long, default_value = "/tmp/dodomls-client-state")]
    state_dir: PathBuf,
    #[arg(long, env = "DODOMLS_STATE_PASSWORD")]
    state_password: String,
}

struct Device {
    account_id: String,
    device_id: String,
    token: String,
}

#[derive(Serialize, Deserialize)]
struct PersistedMlsState {
    version: u32,
    device_id: String,
    group_id: String,
    signer: SignatureKeyPair,
    storage: BTreeMap<String, String>,
}

fn derive_state_key(password: &str, salt: &[u8]) -> anyhow::Result<[u8; 32]> {
    let mut key = [0_u8; 32];
    Argon2::default()
        .hash_password_into(password.as_bytes(), salt, &mut key)
        .map_err(|error| anyhow::anyhow!("derive client-state key: {error}"))?;
    Ok(key)
}

fn save_mls_state(
    path: &Path,
    password: &str,
    device_id: &str,
    group_id: &str,
    provider: &OpenMlsRustCrypto,
    signer: SignatureKeyPair,
) -> anyhow::Result<()> {
    let storage = provider
        .storage()
        .values
        .read()
        .map_err(|_| anyhow::anyhow!("OpenMLS storage lock is poisoned"))?
        .iter()
        .map(|(key, value)| (STANDARD.encode(key), STANDARD.encode(value)))
        .collect();
    let state = PersistedMlsState {
        version: 1,
        device_id: device_id.into(),
        group_id: group_id.into(),
        signer,
        storage,
    };
    let plaintext = serde_json::to_vec(&state)?;
    let mut salt = [0_u8; 16];
    let mut nonce = [0_u8; 24];
    use rand::RngCore as _;
    OsRng.fill_bytes(&mut salt);
    OsRng.fill_bytes(&mut nonce);
    let mut key = derive_state_key(password, &salt)?;
    let cipher = XChaCha20Poly1305::new((&key).into());
    let ciphertext = cipher
        .encrypt(XNonce::from_slice(&nonce), plaintext.as_slice())
        .map_err(|_| anyhow::anyhow!("encrypt client state"))?;
    key.zeroize();
    let mut output = Vec::with_capacity(10 + salt.len() + nonce.len() + ciphertext.len());
    output.extend_from_slice(b"DMLSSTATE1");
    output.extend_from_slice(&salt);
    output.extend_from_slice(&nonce);
    output.extend_from_slice(&ciphertext);
    fs::create_dir_all(path.parent().context("state path has no parent")?)?;
    let temporary = path.with_extension("tmp");
    #[cfg(unix)]
    {
        use std::{io::Write as _, os::unix::fs::OpenOptionsExt as _};
        let mut file = fs::OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .mode(0o600)
            .open(&temporary)?;
        file.write_all(&output)?;
        file.sync_all()?;
    }
    #[cfg(not(unix))]
    fs::write(&temporary, &output)?;
    fs::rename(temporary, path)?;
    Ok(())
}

fn load_mls_state(
    path: &Path,
    password: &str,
) -> anyhow::Result<(OpenMlsRustCrypto, SignatureKeyPair, String, String)> {
    let input = fs::read(path)?;
    if input.len() < 50 || &input[..10] != b"DMLSSTATE1" {
        bail!("invalid encrypted MLS state file");
    }
    let salt = &input[10..26];
    let nonce = &input[26..50];
    let mut key = derive_state_key(password, salt)?;
    let cipher = XChaCha20Poly1305::new((&key).into());
    let plaintext = cipher
        .decrypt(XNonce::from_slice(nonce), &input[50..])
        .map_err(|_| anyhow::anyhow!("wrong state password or corrupted state"))?;
    key.zeroize();
    let state: PersistedMlsState = serde_json::from_slice(&plaintext)?;
    if state.version != 1 {
        bail!("unsupported MLS state version {}", state.version);
    }
    let provider = OpenMlsRustCrypto::default();
    {
        let mut values = provider
            .storage()
            .values
            .write()
            .map_err(|_| anyhow::anyhow!("OpenMLS storage lock is poisoned"))?;
        for (key, value) in state.storage {
            values.insert(STANDARD.decode(key)?, STANDARD.decode(value)?);
        }
    }
    Ok((provider, state.signer, state.device_id, state.group_id))
}

async fn request(
    client: &Client,
    method: Method,
    url: String,
    token: Option<&str>,
    body: Option<Value>,
) -> anyhow::Result<Value> {
    let mut request = client.request(method, url);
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
        bail!("HTTP {status}: {}", String::from_utf8_lossy(&bytes));
    }
    if bytes.is_empty() {
        return Ok(Value::Null);
    }
    Ok(serde_json::from_slice(&bytes)?)
}

fn string(value: &Value, field: &str) -> anyhow::Result<String> {
    value
        .get(field)
        .and_then(Value::as_str)
        .map(str::to_owned)
        .with_context(|| format!("missing {field}"))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

async fn register(client: &Client, server: &str, name: &str) -> anyhow::Result<Device> {
    let account = request(
        client,
        Method::POST,
        format!("{server}/v1/accounts"),
        None,
        None,
    )
    .await?;
    let account_uuid = string(&account, "account_uuid")?;
    let challenge = request(
        client,
        Method::POST,
        format!("{server}/v1/auth/uuid/challenge"),
        None,
        Some(json!({"account_uuid": account_uuid})),
    )
    .await?;
    let signer = SigningKey::generate(&mut OsRng);
    let challenge_bytes = STANDARD.decode(string(&challenge, "challenge")?)?;
    let signature = signer.sign(&challenge_bytes);
    let login = request(
        client,
        Method::POST,
        format!("{server}/v1/auth/uuid/complete"),
        None,
        Some(json!({
            "account_uuid": account_uuid,
            "challenge_id": string(&challenge, "challenge_id")?,
            "device_name": name,
            "device_auth_public_key": STANDARD.encode(signer.verifying_key().as_bytes()),
            "signature": STANDARD.encode(signature.to_bytes())
        })),
    )
    .await?;
    Ok(Device {
        account_id: string(&login, "account_id")?,
        device_id: string(&login, "device_id")?,
        token: string(&login, "access_token")?,
    })
}

fn mls_identity(
    provider: &OpenMlsRustCrypto,
    device_id: &str,
) -> anyhow::Result<(CredentialWithKey, SignatureKeyPair)> {
    let suite = Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519;
    let signer = SignatureKeyPair::new(suite.signature_algorithm())?;
    signer.store(provider.storage())?;
    Ok((
        CredentialWithKey {
            credential: BasicCredential::new(device_id.as_bytes().to_vec()).into(),
            signature_key: signer.public().into(),
        },
        signer,
    ))
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let args = Args::parse();
    let server = args.server.trim_end_matches('/');
    let client = Client::new();
    let alice = register(&client, server, "Alice demo device").await?;
    let bob = register(&client, server, "Bob demo device").await?;
    let alice_provider = OpenMlsRustCrypto::default();
    let bob_provider = OpenMlsRustCrypto::default();
    let (alice_credential, alice_signer) = mls_identity(&alice_provider, &alice.device_id)?;
    let (bob_credential, bob_signer) = mls_identity(&bob_provider, &bob.device_id)?;
    let bob_kp = KeyPackage::builder().build(
        Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519,
        &bob_provider,
        &bob_signer,
        bob_credential,
    )?;
    let kp_wire = bob_kp.key_package().tls_serialize_detached()?;
    request(&client, Method::POST, format!("{server}/v1/key-packages/batch"), Some(&bob.token), Some(json!({"packages":[{
        "cipher_suite":1,"expires_at":chrono::Utc::now().timestamp()+86400,"blob":STANDARD.encode(kp_wire)
    }]}))).await?;
    let conversation = request(
        &client,
        Method::POST,
        format!("{server}/v1/conversations"),
        Some(&alice.token),
        Some(json!({"kind":"group","name":"MLS HTTP demo"})),
    )
    .await?;
    let conversation_id = string(&conversation, "id")?;
    let claimed = request(
        &client,
        Method::POST,
        format!("{server}/v1/key-packages/claim"),
        Some(&alice.token),
        Some(json!({"account_ids":[bob.account_id]})),
    )
    .await?;
    let claimed = claimed
        .as_array()
        .and_then(|v| v.first())
        .context("Bob has no KeyPackage")?;
    let claimed_ref = string(claimed, "ref_hash")?;
    let kp_in = KeyPackageIn::tls_deserialize_exact(STANDARD.decode(string(claimed, "blob")?)?)?;
    let kp = kp_in.validate(alice_provider.crypto(), ProtocolVersion::Mls10)?;
    let config = MlsGroupCreateConfig::builder()
        .use_ratchet_tree_extension(true)
        .wire_format_policy(MIXED_PLAINTEXT_WIRE_FORMAT_POLICY)
        .build();
    let mut alice_group = MlsGroup::new_with_group_id(
        &alice_provider,
        &alice_signer,
        &config,
        GroupId::from_slice(conversation_id.as_bytes()),
        alice_credential,
    )?;
    let (commit, welcome, _) = alice_group.add_members(&alice_provider, &alice_signer, &[kp])?;
    let intent = request(
        &client,
        Method::POST,
        format!("{server}/v1/conversations/{conversation_id}/membership-intents"),
        Some(&alice.token),
        Some(json!({
            "expected_epoch":0,"delta":{"add_device_ids":[bob.device_id],"add_key_package_refs":{bob.device_id.clone():claimed_ref},"remove_device_ids":[]}
        })),
    )
    .await?;
    request(&client, Method::POST, format!("{server}/v1/conversations/{conversation_id}/commits"), Some(&alice.token), Some(json!({
        "request_id":Uuid::new_v4(),"intent_id":string(&intent,"intent_id")?,"expected_epoch":0,
        "mls_public_message":STANDARD.encode(commit.tls_serialize_detached()?),
        "welcomes":[{"target_device_id":bob.device_id,"blob":STANDARD.encode(welcome.tls_serialize_detached()?)}]
    }))).await?;
    alice_group.merge_pending_commit(&alice_provider)?;
    let app_config = MlsGroupJoinConfig::builder()
        .use_ratchet_tree_extension(true)
        .wire_format_policy(MIXED_CIPHERTEXT_WIRE_FORMAT_POLICY)
        .build();
    alice_group.set_configuration(alice_provider.storage(), &app_config)?;
    let welcomes = request(
        &client,
        Method::GET,
        format!("{server}/v1/welcomes"),
        Some(&bob.token),
        None,
    )
    .await?;
    let welcome = welcomes
        .as_array()
        .and_then(|v| v.first())
        .context("Bob received no Welcome")?;
    let welcome_in =
        MlsMessageIn::tls_deserialize_exact(STANDARD.decode(string(welcome, "welcome_blob")?)?)?;
    let welcome = match welcome_in.extract() {
        MlsMessageBodyIn::Welcome(welcome) => welcome,
        _ => bail!("not a Welcome"),
    };
    let bob_group = StagedWelcome::new_from_welcome(&bob_provider, &app_config, welcome, None)?
        .into_group(&bob_provider)?;
    let state_path = args.state_dir.join(format!("{}.mls-state", bob.device_id));
    save_mls_state(
        &state_path,
        &args.state_password,
        &bob.device_id,
        &conversation_id,
        &bob_provider,
        bob_signer,
    )?;
    drop(bob_group);
    drop(bob_provider);
    let (bob_provider, _bob_signer, restored_device_id, restored_group_id) =
        load_mls_state(&state_path, &args.state_password)?;
    anyhow::ensure!(restored_device_id == bob.device_id, "restored wrong device");
    anyhow::ensure!(restored_group_id == conversation_id, "restored wrong group");
    let mut bob_group = MlsGroup::load(
        bob_provider.storage(),
        &GroupId::from_slice(conversation_id.as_bytes()),
    )?
    .context("persisted MLS group is missing")?;
    let ciphertext =
        alice_group.create_message(&alice_provider, &alice_signer, args.text.as_bytes())?;
    request(
        &client,
        Method::POST,
        format!("{server}/v1/conversations/{conversation_id}/messages"),
        Some(&alice.token),
        Some(json!({
            "request_id":Uuid::new_v4(),"client_message_id":Uuid::new_v4(),"epoch":1,
            "mls_private_message":STANDARD.encode(ciphertext.tls_serialize_detached()?)
        })),
    )
    .await?;
    let events = request(
        &client,
        Method::GET,
        format!("{server}/v1/events?after=0&limit=100"),
        Some(&bob.token),
        None,
    )
    .await?;
    let application = events["events"]
        .as_array()
        .context("events is not an array")?
        .iter()
        .find(|e| e["kind"] == "application")
        .context("application event missing")?;
    let incoming =
        MlsMessageIn::tls_deserialize_exact(STANDARD.decode(string(application, "mls_blob")?)?)?;
    let processed =
        bob_group.process_message(&bob_provider, incoming.try_into_protocol_message()?)?;
    let plaintext = match processed.into_content() {
        ProcessedMessageContent::ApplicationMessage(m) => m.into_bytes(),
        _ => bail!("not application data"),
    };
    println!(
        "conversation={conversation_id}\nBob decrypted: {}",
        String::from_utf8(plaintext)?
    );
    let attachment_ciphertext = vec![0x5a_u8; 32 + 16];
    let chunk_digest = Sha256::digest(&attachment_ciphertext);
    let chunk_hash = hex(&chunk_digest);
    let manifest_hash = hex(&Sha256::digest(chunk_digest));
    let attachment = request(
        &client,
        Method::POST,
        format!("{server}/v1/conversations/{conversation_id}/attachments"),
        Some(&alice.token),
        Some(json!({
            "request_id": Uuid::new_v4(),
            "plaintext_size": 32,
            "ciphertext_size": attachment_ciphertext.len(),
            "chunk_count": 1
        })),
    )
    .await?;
    let attachment_id = string(&attachment, "attachment_id")?;
    let upload = client
        .put(format!("{server}/v1/attachments/{attachment_id}/chunks/0"))
        .bearer_auth(&alice.token)
        .header("x-chunk-sha256", &chunk_hash)
        .body(attachment_ciphertext)
        .send()
        .await?;
    anyhow::ensure!(upload.status().is_success(), "attachment upload failed");
    request(
        &client,
        Method::POST,
        format!("{server}/v1/attachments/{attachment_id}/complete"),
        Some(&alice.token),
        Some(json!({
            "chunk_hashes": [chunk_hash],
            "manifest_hash": manifest_hash
        })),
    )
    .await?;
    println!("attachment={attachment_id}");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encrypted_state_round_trip_and_wrong_password_rejection() {
        let provider = OpenMlsRustCrypto::default();
        provider
            .storage()
            .values
            .write()
            .unwrap()
            .insert(b"secret-key".to_vec(), b"secret-value".to_vec());
        let signer = SignatureKeyPair::new(
            Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519.signature_algorithm(),
        )
        .unwrap();
        let path = PathBuf::from(format!(
            "/tmp/dodomls-persistence-test-{}.state",
            Uuid::new_v4()
        ));
        save_mls_state(&path, "test password", "device", "group", &provider, signer).unwrap();
        let bytes = fs::read(&path).unwrap();
        assert!(
            !bytes
                .windows(b"secret-value".len())
                .any(|window| window == b"secret-value")
        );
        assert!(load_mls_state(&path, "wrong password").is_err());
        let (loaded, _, device, group) = load_mls_state(&path, "test password").unwrap();
        assert_eq!(device, "device");
        assert_eq!(group, "group");
        assert_eq!(
            loaded
                .storage()
                .values
                .read()
                .unwrap()
                .get(b"secret-key".as_slice())
                .unwrap(),
            b"secret-value"
        );
    }
}
