use anyhow::Context;
use openmls::prelude::*;
use openmls_basic_credential::SignatureKeyPair;
use openmls_rust_crypto::OpenMlsRustCrypto;
use tls_codec::{Deserialize as _, Serialize as _};

fn identity(
    provider: &OpenMlsRustCrypto,
    name: &[u8],
) -> anyhow::Result<(CredentialWithKey, SignatureKeyPair)> {
    let suite = Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519;
    let signer = SignatureKeyPair::new(suite.signature_algorithm())?;
    signer.store(provider.storage())?;
    let credential = BasicCredential::new(name.to_vec());
    let credential = CredentialWithKey {
        credential: credential.into(),
        signature_key: signer.public().into(),
    };
    Ok((credential, signer))
}

fn main() -> anyhow::Result<()> {
    let alice_provider = OpenMlsRustCrypto::default();
    let bob_provider = OpenMlsRustCrypto::default();
    let (alice_credential, alice_signer) = identity(&alice_provider, b"alice-device")?;
    let (bob_credential, bob_signer) = identity(&bob_provider, b"bob-device")?;
    let bob_key_package = KeyPackage::builder().build(
        Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519,
        &bob_provider,
        &bob_signer,
        bob_credential,
    )?;
    let config = MlsGroupCreateConfig::builder()
        .use_ratchet_tree_extension(true)
        .wire_format_policy(MIXED_PLAINTEXT_WIRE_FORMAT_POLICY)
        .build();
    let mut alice_group = MlsGroup::new_with_group_id(
        &alice_provider,
        &alice_signer,
        &config,
        GroupId::from_slice(b"dodomls-smoke-group"),
        alice_credential,
    )?;
    let (commit, welcome, _) = alice_group.add_members(
        &alice_provider,
        &alice_signer,
        std::slice::from_ref(bob_key_package.key_package()),
    )?;
    // This merge happens only after the Delivery Service accepts the commit.
    alice_group.merge_pending_commit(&alice_provider)?;
    let application_config = MlsGroupJoinConfig::builder()
        .wire_format_policy(MIXED_CIPHERTEXT_WIRE_FORMAT_POLICY)
        .use_ratchet_tree_extension(true)
        .build();
    alice_group.set_configuration(alice_provider.storage(), &application_config)?;
    let welcome_bytes = welcome.tls_serialize_detached()?;
    let welcome_in = MlsMessageIn::tls_deserialize_exact(welcome_bytes)?;
    let welcome = match welcome_in.extract() {
        MlsMessageBodyIn::Welcome(welcome) => welcome,
        _ => anyhow::bail!("expected Welcome"),
    };
    let mut bob_group =
        StagedWelcome::new_from_welcome(&bob_provider, &application_config, welcome, None)?
            .into_group(&bob_provider)?;
    let ciphertext =
        alice_group.create_message(&alice_provider, &alice_signer, b"hello from MLS")?;
    let wire = ciphertext.tls_serialize_detached()?;
    let incoming = MlsMessageIn::tls_deserialize_exact(wire)?;
    let processed =
        bob_group.process_message(&bob_provider, incoming.try_into_protocol_message()?)?;
    let plaintext = match processed.into_content() {
        ProcessedMessageContent::ApplicationMessage(message) => message.into_bytes(),
        _ => anyhow::bail!("expected application message"),
    };
    anyhow::ensure!(
        plaintext == b"hello from MLS",
        "decrypted plaintext differs"
    );
    let commit_wire = commit
        .tls_serialize_detached()
        .context("serialize Commit")?;
    println!(
        "MLS smoke test passed; Commit={} bytes, ciphertext={} bytes",
        commit_wire.len(),
        plaintext.len()
    );
    Ok(())
}
