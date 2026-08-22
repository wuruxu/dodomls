CREATE TABLE group_calls (
    id TEXT PRIMARY KEY,
    conversation_id TEXT NOT NULL REFERENCES conversations(id),
    request_id TEXT NOT NULL,
    room_name TEXT NOT NULL UNIQUE,
    state TEXT NOT NULL CHECK(state IN ('active', 'ended')),
    started_by_device_id TEXT NOT NULL REFERENCES devices(id),
    mls_epoch INTEGER NOT NULL CHECK(mls_epoch >= 0),
    key_generation INTEGER NOT NULL DEFAULT 0 CHECK(key_generation >= 0),
    created_at INTEGER NOT NULL,
    ended_at INTEGER,
    UNIQUE(started_by_device_id, request_id)
) STRICT;

CREATE UNIQUE INDEX group_calls_one_active_per_conversation
ON group_calls(conversation_id) WHERE state='active';

CREATE INDEX group_calls_conversation_state
ON group_calls(conversation_id, state, created_at);

CREATE TABLE group_call_credentials (
    call_id TEXT NOT NULL REFERENCES group_calls(id) ON DELETE CASCADE,
    device_id TEXT NOT NULL REFERENCES devices(id),
    key_generation INTEGER NOT NULL CHECK(key_generation >= 0),
    join_generation INTEGER NOT NULL CHECK(join_generation >= 0),
    token_expires_at INTEGER NOT NULL,
    issued_at INTEGER NOT NULL,
    left_at INTEGER,
    PRIMARY KEY(call_id, device_id)
) STRICT, WITHOUT ROWID;
