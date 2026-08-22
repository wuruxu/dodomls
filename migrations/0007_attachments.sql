CREATE TABLE attachments (
    id TEXT PRIMARY KEY,
    conversation_id TEXT NOT NULL REFERENCES conversations(id),
    creator_device_id TEXT NOT NULL REFERENCES devices(id),
    plaintext_size INTEGER NOT NULL CHECK(plaintext_size > 0 AND plaintext_size <= 524288000),
    ciphertext_size INTEGER NOT NULL CHECK(ciphertext_size > plaintext_size),
    chunk_count INTEGER NOT NULL CHECK(chunk_count > 0 AND chunk_count <= 125),
    manifest_hash TEXT,
    state TEXT NOT NULL DEFAULT 'uploading'
        CHECK(state IN ('uploading', 'complete')),
    created_at INTEGER NOT NULL,
    completed_at INTEGER,
    referenced_at INTEGER,
    expires_at INTEGER NOT NULL
) STRICT;

CREATE INDEX attachments_creator_state
ON attachments(creator_device_id, state, created_at);

CREATE INDEX attachments_expiry
ON attachments(state, referenced_at, expires_at);

CREATE TABLE attachment_chunks (
    attachment_id TEXT NOT NULL REFERENCES attachments(id) ON DELETE CASCADE,
    chunk_index INTEGER NOT NULL CHECK(chunk_index >= 0),
    ciphertext_size INTEGER NOT NULL CHECK(ciphertext_size > 16 AND ciphertext_size <= 4194320),
    sha256 TEXT NOT NULL CHECK(length(sha256) = 64),
    created_at INTEGER NOT NULL,
    PRIMARY KEY(attachment_id, chunk_index)
) STRICT, WITHOUT ROWID;
