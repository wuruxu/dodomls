CREATE TABLE device_mls_credentials (
    device_id TEXT PRIMARY KEY REFERENCES devices(id),
    cipher_suite INTEGER NOT NULL,
    signature_public_key BLOB NOT NULL,
    created_at INTEGER NOT NULL
) STRICT;

ALTER TABLE key_packages ADD COLUMN intent_id TEXT REFERENCES membership_intents(id);
CREATE INDEX key_packages_intent ON key_packages(intent_id);

