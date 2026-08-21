CREATE TABLE accounts (
    id TEXT PRIMARY KEY,
    secret_hash BLOB NOT NULL UNIQUE CHECK(length(secret_hash) = 32),
    status TEXT NOT NULL DEFAULT 'active' CHECK(status IN ('active', 'disabled')),
    created_at INTEGER NOT NULL
) STRICT;

CREATE TABLE devices (
    id TEXT PRIMARY KEY,
    account_id TEXT NOT NULL REFERENCES accounts(id),
    name TEXT NOT NULL,
    auth_public_key BLOB NOT NULL CHECK(length(auth_public_key) = 32),
    status TEXT NOT NULL DEFAULT 'active' CHECK(status IN ('active', 'revoked')),
    created_at INTEGER NOT NULL,
    last_seen_at INTEGER NOT NULL,
    revoked_at INTEGER
) STRICT;
CREATE INDEX devices_account_status ON devices(account_id, status);

CREATE TABLE auth_challenges (
    id TEXT PRIMARY KEY,
    account_id TEXT NOT NULL REFERENCES accounts(id),
    challenge BLOB NOT NULL UNIQUE CHECK(length(challenge) = 32),
    expires_at INTEGER NOT NULL,
    consumed_at INTEGER
) STRICT;
CREATE INDEX auth_challenges_expiry ON auth_challenges(expires_at);

CREATE TABLE sessions (
    id TEXT PRIMARY KEY,
    device_id TEXT NOT NULL REFERENCES devices(id),
    access_token_hash BLOB NOT NULL UNIQUE CHECK(length(access_token_hash) = 32),
    refresh_token_hash BLOB NOT NULL UNIQUE CHECK(length(refresh_token_hash) = 32),
    access_expires_at INTEGER NOT NULL,
    refresh_expires_at INTEGER NOT NULL,
    revoked_at INTEGER,
    created_at INTEGER NOT NULL
) STRICT;
CREATE INDEX sessions_device ON sessions(device_id, revoked_at);

CREATE TABLE key_packages (
    id TEXT PRIMARY KEY,
    device_id TEXT NOT NULL REFERENCES devices(id),
    cipher_suite INTEGER NOT NULL,
    ref_hash TEXT NOT NULL UNIQUE,
    blob BLOB NOT NULL,
    state TEXT NOT NULL CHECK(state IN ('available', 'claimed', 'committed', 'abandoned')),
    expires_at INTEGER NOT NULL,
    claimed_at INTEGER,
    created_at INTEGER NOT NULL
) STRICT;
CREATE INDEX key_packages_available ON key_packages(device_id, state, expires_at);

CREATE TABLE conversations (
    id TEXT PRIMARY KEY,
    kind TEXT NOT NULL CHECK(kind IN ('direct', 'group')),
    creator_device_id TEXT NOT NULL REFERENCES devices(id),
    current_epoch INTEGER NOT NULL DEFAULT 0 CHECK(current_epoch >= 0),
    next_group_seq INTEGER NOT NULL DEFAULT 1 CHECK(next_group_seq >= 1),
    last_commit_hash TEXT,
    created_at INTEGER NOT NULL
) STRICT;

CREATE TABLE conversation_roles (
    conversation_id TEXT NOT NULL REFERENCES conversations(id),
    account_id TEXT NOT NULL REFERENCES accounts(id),
    role TEXT NOT NULL CHECK(role IN ('owner', 'member')),
    state TEXT NOT NULL DEFAULT 'active' CHECK(state IN ('active', 'removed')),
    PRIMARY KEY(conversation_id, account_id)
) STRICT, WITHOUT ROWID;

CREATE TABLE conversation_device_intervals (
    conversation_id TEXT NOT NULL REFERENCES conversations(id),
    device_id TEXT NOT NULL REFERENCES devices(id),
    joined_seq INTEGER NOT NULL,
    left_seq INTEGER,
    leaf_index INTEGER,
    PRIMARY KEY(conversation_id, device_id, joined_seq),
    CHECK(left_seq IS NULL OR left_seq >= joined_seq)
) STRICT, WITHOUT ROWID;
CREATE INDEX conversation_intervals_device ON conversation_device_intervals(device_id, conversation_id, left_seq);

CREATE TABLE membership_intents (
    id TEXT PRIMARY KEY,
    conversation_id TEXT NOT NULL REFERENCES conversations(id),
    expected_epoch INTEGER NOT NULL,
    actor_device_id TEXT NOT NULL REFERENCES devices(id),
    delta_json TEXT NOT NULL,
    state TEXT NOT NULL CHECK(state IN ('pending', 'committed', 'expired', 'cancelled')),
    expires_at INTEGER NOT NULL,
    created_at INTEGER NOT NULL
) STRICT;
CREATE INDEX membership_intents_conversation ON membership_intents(conversation_id, state);

CREATE TABLE events (
    server_seq INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id TEXT NOT NULL UNIQUE,
    conversation_id TEXT NOT NULL REFERENCES conversations(id),
    group_seq INTEGER NOT NULL,
    epoch INTEGER NOT NULL,
    kind TEXT NOT NULL CHECK(kind IN ('commit', 'application')),
    sender_device_id TEXT NOT NULL REFERENCES devices(id),
    client_message_id TEXT,
    mls_blob BLOB NOT NULL,
    created_at INTEGER NOT NULL,
    UNIQUE(conversation_id, group_seq),
    UNIQUE(sender_device_id, client_message_id)
) STRICT;
CREATE INDEX events_conversation_seq ON events(conversation_id, group_seq);

CREATE TABLE welcomes (
    id TEXT PRIMARY KEY,
    target_device_id TEXT NOT NULL REFERENCES devices(id),
    conversation_id TEXT NOT NULL REFERENCES conversations(id),
    event_id TEXT NOT NULL REFERENCES events(event_id),
    welcome_blob BLOB NOT NULL,
    created_at INTEGER NOT NULL,
    consumed_at INTEGER,
    UNIQUE(target_device_id, event_id)
) STRICT;
CREATE INDEX welcomes_target ON welcomes(target_device_id, consumed_at);

CREATE TABLE device_global_cursors (
    device_id TEXT PRIMARY KEY REFERENCES devices(id),
    server_seq INTEGER NOT NULL DEFAULT 0,
    updated_at INTEGER NOT NULL
) STRICT;

CREATE TABLE security_events (
    id TEXT PRIMARY KEY,
    account_id TEXT NOT NULL REFERENCES accounts(id),
    kind TEXT NOT NULL,
    actor_device_id TEXT,
    detail_json TEXT NOT NULL DEFAULT '{}',
    created_at INTEGER NOT NULL
) STRICT;
