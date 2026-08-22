ALTER TABLE devices ADD COLUMN delivery_blocked_at INTEGER;
ALTER TABLE devices ADD COLUMN mls_removed_at INTEGER;

CREATE TABLE device_lifecycle_jobs (
    id TEXT PRIMARY KEY,
    account_id TEXT NOT NULL REFERENCES accounts(id),
    device_id TEXT NOT NULL REFERENCES devices(id),
    conversation_id TEXT NOT NULL REFERENCES conversations(id),
    operation TEXT NOT NULL CHECK(operation IN ('add', 'remove')),
    reason TEXT NOT NULL CHECK(reason IN ('new_device', 'stale_device', 'device_revoked')),
    state TEXT NOT NULL DEFAULT 'pending'
        CHECK(state IN ('pending', 'in_progress', 'welcome_pending', 'completed', 'failed', 'cancelled')),
    attempts INTEGER NOT NULL DEFAULT 0 CHECK(attempts >= 0),
    last_error TEXT,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    completed_at INTEGER,
    membership_intent_id TEXT REFERENCES membership_intents(id) ON DELETE SET NULL
) STRICT;

CREATE UNIQUE INDEX device_lifecycle_jobs_active
ON device_lifecycle_jobs(device_id, conversation_id, operation)
WHERE state IN ('pending', 'in_progress', 'welcome_pending', 'failed');

CREATE INDEX device_lifecycle_jobs_account
ON device_lifecycle_jobs(account_id, device_id, state, created_at);

CREATE INDEX device_lifecycle_jobs_conversation
ON device_lifecycle_jobs(conversation_id, operation, state, created_at);

CREATE INDEX security_events_account_created
ON security_events(account_id, created_at DESC);
