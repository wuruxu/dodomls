CREATE TABLE membership_removal_requests (
    id TEXT PRIMARY KEY,
    conversation_id TEXT NOT NULL REFERENCES conversations(id),
    target_device_id TEXT NOT NULL REFERENCES devices(id),
    reason TEXT NOT NULL CHECK(reason IN ('device_revoked', 'manual')),
    state TEXT NOT NULL DEFAULT 'pending' CHECK(state IN ('pending', 'completed', 'cancelled')),
    created_at INTEGER NOT NULL,
    completed_at INTEGER
) STRICT;

CREATE UNIQUE INDEX membership_removal_requests_pending
ON membership_removal_requests(conversation_id, target_device_id)
WHERE state = 'pending';

CREATE INDEX membership_removal_requests_conversation
ON membership_removal_requests(conversation_id, state, created_at);
