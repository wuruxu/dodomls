ALTER TABLE accounts ADD COLUMN username TEXT;
ALTER TABLE accounts ADD COLUMN username_normalized TEXT;
CREATE UNIQUE INDEX accounts_username_unique
ON accounts(username_normalized) WHERE username_normalized IS NOT NULL;

CREATE TABLE username_reservations (
    username_normalized TEXT PRIMARY KEY,
    account_id TEXT NOT NULL REFERENCES accounts(id),
    reserved_until INTEGER NOT NULL
) STRICT;
CREATE INDEX username_reservations_expiry ON username_reservations(reserved_until);

CREATE TABLE account_totp (
    account_id TEXT PRIMARY KEY REFERENCES accounts(id),
    encrypted_secret BLOB NOT NULL,
    state TEXT NOT NULL CHECK(state IN ('pending', 'enabled')),
    last_accepted_step INTEGER,
    failed_attempts INTEGER NOT NULL DEFAULT 0,
    locked_until INTEGER,
    created_at INTEGER NOT NULL,
    confirmed_at INTEGER
) STRICT;

CREATE TABLE totp_recovery_codes (
    id TEXT PRIMARY KEY,
    account_id TEXT NOT NULL REFERENCES accounts(id),
    code_hash BLOB NOT NULL UNIQUE CHECK(length(code_hash) = 32),
    created_at INTEGER NOT NULL,
    consumed_at INTEGER
) STRICT;
CREATE INDEX totp_recovery_account ON totp_recovery_codes(account_id, consumed_at);

CREATE TABLE contacts (
    owner_account_id TEXT NOT NULL REFERENCES accounts(id),
    target_account_id TEXT NOT NULL REFERENCES accounts(id),
    state TEXT NOT NULL CHECK(state IN ('active', 'blocked')),
    remark TEXT NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    PRIMARY KEY(owner_account_id, target_account_id),
    CHECK(owner_account_id <> target_account_id)
) STRICT, WITHOUT ROWID;
CREATE INDEX contacts_target_state ON contacts(target_account_id, state);

ALTER TABLE conversations ADD COLUMN name TEXT;

CREATE TABLE direct_conversation_pairs (
    account_low TEXT NOT NULL REFERENCES accounts(id),
    account_high TEXT NOT NULL REFERENCES accounts(id),
    conversation_id TEXT NOT NULL UNIQUE REFERENCES conversations(id),
    PRIMARY KEY(account_low, account_high),
    CHECK(account_low < account_high)
) STRICT, WITHOUT ROWID;

CREATE TABLE device_conversation_cursors (
    device_id TEXT NOT NULL REFERENCES devices(id),
    conversation_id TEXT NOT NULL REFERENCES conversations(id),
    group_seq INTEGER NOT NULL DEFAULT 0 CHECK(group_seq >= 0),
    updated_at INTEGER NOT NULL,
    PRIMARY KEY(device_id, conversation_id)
) STRICT, WITHOUT ROWID;
CREATE INDEX conversation_cursors_conversation
ON device_conversation_cursors(conversation_id, group_seq);
