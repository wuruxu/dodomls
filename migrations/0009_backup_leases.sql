CREATE TABLE backup_leases (
    id TEXT PRIMARY KEY,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL CHECK(expires_at > created_at)
) STRICT;

CREATE INDEX backup_leases_expiry ON backup_leases(expires_at);
