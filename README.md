# DodoMLS Text Chat Alpha

Rust/SQLite delivery service for an RFC 9420 MLS text-chat vertical slice. The server stores only
MLS wire messages and routing metadata; MLS group secrets and plaintext stay in clients.

## Implemented

- One-time UUID account creation page with an inline QR code.
- HMAC-hashed account UUIDs (the UUID is never stored verbatim).
- Ed25519 challenge-response device enrollment/login and rotating bearer sessions.
- Device listing and revocation.
- One-time KeyPackage upload and atomic claim, including TLS decoding, signature/lifetime checks,
  BasicCredential/device binding, stable device MLS signing-key binding, and claim-time revalidation.
- Automatic per-device KeyPackage inventory replenishment, authenticated inventory reporting and
  periodic expiry cleanup with in-flight membership-intent protection.
- Direct/group conversations, single-owner membership intents, epoch conflict handling.
- Public Commit syntax/group/epoch checks; by-value Add/Remove proposal validation against locked
  KeyPackage references and leaf indices; Welcome routing; atomic ACL/epoch/event updates.
- Private application-message syntax/group/epoch checks, idempotent submission.
- Per-conversation `group_seq`, global `server_seq`, offline pull, ACK and WebSocket notification.
- SQLite WAL/FULL synchronous mode and strict schema.
- Per-source-IP and per-account request limits, with stricter account-creation/authentication
  buckets and trusted reverse-proxy handling.
- Prometheus metrics, 30-day ciphertext retention, ACK-aware Commit/Welcome cleanup, expired
  authentication record cleanup and periodic passive WAL checkpoints.
- Consistent SQLite snapshot creation, offline integrity verification and atomic restore tooling.
- Argon2id + XChaCha20-Poly1305 encrypted OpenMLS provider/group/signer persistence with `0600`
  state files and atomic replacement.
- A persistent `dodomls-cli` with automatic session renewal, cross-process file locking, durable
  KeyPackage/Commit/message outboxes, conversation creation/invites, offline sync and interactive
  text chat.
- Authenticated WebSocket wakeups with heartbeat detection, bounded exponential reconnect,
  periodic session renewal and cursor-based catch-up after disconnects or server restarts.
- Member/leaf inspection, multi-device account removal, real MLS Remove Commits, durable revoked-
  device removal requests and local group-secret deletion after eviction.
- Passphrase-protected state backup, offline verification, atomic restore, passphrase re-encryption,
  v1-to-v2 migration and authenticated generation rollback detection.
- Encrypted local message history, per-account contact aliases, conversation display names and
  per-conversation unread counters; none of this local metadata is uploaded.
- Real OpenMLS 0.8.1 smoke and HTTP end-to-end demos, including destruction and reload of Bob's
  in-memory state before decryption.

## Run

The application expects TLS to terminate at a reverse proxy in real deployments. For local use:

```bash
export ACCOUNT_PEPPER='replace-with-at-least-32-random-bytes'
export DATABASE_URL='sqlite://dodomls.db'
cargo run -p dodomls-server
```

Open <http://127.0.0.1:8080/> to create an account UUID.

Run the in-memory OpenMLS protocol check:

```bash
cargo run -p dodomls-mls-smoke
```

With the server running, execute a complete Alice-to-Bob HTTP/MLS flow. The state password is
required and can alternatively be supplied through `DODOMLS_STATE_PASSWORD`:

```bash
cargo run -p dodomls-mls-demo -- \
  --server http://127.0.0.1:8080 \
  --state-password 'use-a-long-local-password'
```

The demo creates two UUID accounts, enrolls signed devices, uploads/claims a real KeyPackage,
creates a group, submits a Public Commit and Welcome, sends a PrivateMessage, pulls it on Bob's
device, encrypts Bob's OpenMLS storage and signer to disk, destroys the in-memory client, reloads
the group from disk, and decrypts the message locally.

## Persistent CLI

Keep the state password out of shell history by supplying it through the environment. Each device
uses its own encrypted state file:

```bash
export DODOMLS_SERVER='http://127.0.0.1:8080'
export DODOMLS_STATE_PASSWORD='use-a-long-unique-password'

# Optional: create an account from the CLI. The HTTPS page can be used instead.
cargo run -p dodomls-cli -- account-create

# Initialize this installation with the UUID copied/scanned from the account page.
cargo run -p dodomls-cli -- --state alice.state init \
  --account-uuid '<account-uuid>' --device-name 'Alice laptop'

cargo run -p dodomls-cli -- --state alice.state status
cargo run -p dodomls-cli -- --state alice.state create --kind direct

# The target user obtains their public account_id from `status`.
cargo run -p dodomls-cli -- --state alice.state invite \
  --conversation '<conversation-id>' --account-id '<target-account-id>'

cargo run -p dodomls-cli -- --state alice.state send \
  --conversation '<conversation-id>' --text 'hello'
cargo run -p dodomls-cli -- --state alice.state sync
cargo run -p dodomls-cli -- --state alice.state watch
cargo run -p dodomls-cli -- --state alice.state chat \
  --conversation '<conversation-id>'
```

`watch` automatically prints messages from every local conversation. `chat` does the same while
accepting text for one conversation; `:sync`, `:status`, and `:quit` are available inside it. A
WebSocket notification is only a wakeup signal: both commands always resume from the encrypted
cursor through the HTTP event feed after disconnects, missed notifications, lag, or a server
restart. They send heartbeats, reconnect with a 1–30 second exponential delay, and renew the
session every ten minutes.

Other operational commands are `login`, `publish`, `key-packages`, `devices`, and `retry`. Every network command
rotates or re-establishes its session. MLS state changes and outbound wire messages are encrypted
to disk before submission, so an interrupted operation can be retried with the original
idempotency identifier. Do not lose either the account UUID, state file, or state password: all
three have different recovery roles, and this Alpha has no account-recovery service.

### Automatic KeyPackage inventory

Each device treats KeyPackages expiring within seven days as no longer usable inventory. Normal
network commands check the authenticated server inventory: when fewer than five usable packages
remain, the CLI generates and uploads enough fresh 30-day packages to reach ten. `watch` and
`chat` repeat this maintenance every 15 minutes. Generated packages and their private key material
are first committed to the encrypted state, so interrupted uploads remain retryable.

```bash
# Check inventory and trigger replenishment when below the low watermark.
cargo run -p dodomls-cli -- --state alice.state key-packages

# Explicitly add packages beyond the automatic target when needed.
cargo run -p dodomls-cli -- --state alice.state publish --count 20
```

The server removes expired packages every five minutes by default and also performs cleanup before
inventory, upload and claim operations. A KeyPackage already locked by an unexpired membership
intent is retained until that short-lived intent completes or expires; disclosed/claimed packages
are never returned to the available pool. Configure the background interval with
`MAINTENANCE_INTERVAL_SECONDS`. Expired local packages that never finished uploading are
removed together with their OpenMLS private-key bundle during the next maintenance pass.

### Server operations

The server applies a 300-request/minute source-IP limit and a 600-request/minute authenticated
account limit by default. Account creation is limited to five requests/hour/source and auth flows
to 30 requests/minute/source. A rejected HTTP request returns `429` and `Retry-After`. Set
`IP_RATE_LIMIT_PER_MINUTE` or `ACCOUNT_RATE_LIMIT_PER_MINUTE` to `0` to disable that layer. The
limits are local to one server process; use a shared edge limiter if multiple replicas are added.

The source address is taken from the TCP peer, so forwarded headers cannot spoof it. When running
behind a local Caddy or another known proxy, explicitly list only those proxy addresses to honor
the first `X-Forwarded-For` entry:

```bash
export TRUSTED_PROXY_IPS='127.0.0.1,::1'
```

Prometheus-format metrics are exported at `GET /metrics`, including HTTP errors/rejections,
maintenance results, WAL checkpoint state, database size/pool state, retained events, pending
Welcomes, KeyPackage inventory and devices offline for more than 30 days.

The maintenance worker runs every five minutes. It retains application ciphertext for 30 days,
removes consumed Welcomes after one day, and only removes an old Commit after every active device
that was a member at that Commit has ACKed past it. It also expires stale challenges, sessions,
membership intents and KeyPackages, then performs a passive WAL checkpoint. Configure
`MESSAGE_RETENTION_DAYS`, `WELCOME_RETENTION_DAYS`, and `MAINTENANCE_INTERVAL_SECONDS`.

Create and verify a consistent SQLite snapshot while the server is running:

```bash
cargo run -p dodomls-storage --bin dodomls-db -- backup \
  --database-url "$DATABASE_URL" --output /secure-backups/dodomls-2026-08-21.db
cargo run -p dodomls-storage --bin dodomls-db -- verify \
  --input /secure-backups/dodomls-2026-08-21.db
```

Restore only while the server is stopped. The command verifies the snapshot, writes a private
`0600` temporary file, fsyncs it, removes stale WAL/SHM sidecars during replacement and installs it
atomically. It refuses to overwrite unless `--replace` is explicit:

```bash
cargo run -p dodomls-storage --bin dodomls-db -- restore \
  --input /secure-backups/dodomls-2026-08-21.db --output dodomls.db --replace
```

### Local history, names and unread messages

Message plaintext history is stored only inside the passphrase-encrypted client state. Incoming
and outgoing messages are recorded, queued outgoing messages show as `pending`, and each
conversation retains its newest 10,000 messages. These commands are local and work without a
server connection:

```bash
# List active/archived conversations with local names, unread counts and history sizes.
cargo run -p dodomls-cli -- --state alice.state conversations

# Show the newest 50 messages (up to 1,000) and mark this conversation as read.
cargo run -p dodomls-cli -- --state alice.state history \
  --conversation '<conversation-id>' --limit 50
cargo run -p dodomls-cli -- --state alice.state mark-read \
  --conversation '<conversation-id>'

# Local conversation names.
cargo run -p dodomls-cli -- --state alice.state set-conversation-name \
  --conversation '<conversation-id>' --name 'Family'
cargo run -p dodomls-cli -- --state alice.state clear-conversation-name \
  --conversation '<conversation-id>'

# One alias applies to every device belonging to that account.
cargo run -p dodomls-cli -- --state alice.state set-alias \
  --account-id '<account-id>' --alias 'Bob'
cargo run -p dodomls-cli -- --state alice.state contacts
cargo run -p dodomls-cli -- --state alice.state remove-alias \
  --account-id '<account-id>'
```

`sync` and `watch` increase unread counts for received text. Messages received while that
conversation is open in `chat` are immediately considered read. Aliases and conversation names
are display metadata only and are included in encrypted backups.

### Member and device management

```bash
# Inspect active devices, account membership, role and authoritative MLS leaf index.
cargo run -p dodomls-cli -- --state alice.state members \
  --conversation '<conversation-id>'

# Remove one device, or every device belonging to one account.
cargo run -p dodomls-cli -- --state alice.state remove-device \
  --conversation '<conversation-id>' --device-id '<device-id>'
cargo run -p dodomls-cli -- --state alice.state remove-account \
  --conversation '<conversation-id>' --account-id '<account-id>'

# Revoke an old device from another active device on the same account.
cargo run -p dodomls-cli -- --state current-device.state revoke-device \
  --device-id '<old-device-id>'

# A conversation owner can inspect and execute the resulting MLS removal work.
cargo run -p dodomls-cli -- --state owner.state removal-requests
cargo run -p dodomls-cli -- --state owner.state remove-revoked
```

Revocation immediately invalidates that device's sessions and creates one durable removal request
for every group in which it is still active. It does not let the server manufacture an MLS Commit:
an authenticated owner device generates and submits the real Remove Commit. `watch` and `chat`
surface new removal work. When an active device receives a Commit that evicts itself, the CLI marks
the group inactive and deletes its persisted OpenMLS group secrets.

### Encrypted state backup and recovery

Only non-empty passphrase protection is supported. A backup has its own passphrase and contains the
complete device identity, OpenMLS groups, ratchets, cursor and durable outboxes. Prefer environment
variables so passphrases do not enter shell history:

```bash
export DODOMLS_STATE_PASSWORD='current local state passphrase'
export DODOMLS_BACKUP_PASSWORD='independent backup passphrase'

# Refuses to overwrite an existing output file.
cargo run -p dodomls-cli -- --state alice.state state backup \
  --output alice-2026-08-21.backup

# Does not need or modify the current state file.
cargo run -p dodomls-cli -- state verify \
  --input alice-2026-08-21.backup

# Restore to a new state path, encrypted with DODOMLS_STATE_PASSWORD.
cargo run -p dodomls-cli -- --state alice-restored.state state restore \
  --input alice-2026-08-21.backup
```

Replacing an existing state requires `--replace`. The CLI first creates a separately encrypted
`pre-restore` snapshot beside the state file. A backup with an older generation is rejected; the
explicit `--allow-rollback` escape hatch should only be used when every newer copy of that client
state has been retired. Using two divergent copies of one MLS installation is unsafe.

Re-encrypt the local state without changing the account UUID, device identity or MLS keys:

```bash
export DODOMLS_STATE_PASSWORD='old local passphrase'
export DODOMLS_NEW_STATE_PASSWORD='new local passphrase'
cargo run -p dodomls-cli -- --state alice.state state reencrypt
```

Re-encryption also creates a `pre-reencrypt` snapshot protected by the old passphrase. State v1 is
migrated to v2 on first successful load. The adjacent `.rollback` guard is authenticated and must
not be deleted or copied manually; use `state backup` and `state restore` to move state safely.

## Verify

```bash
cargo fmt --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

## Protocol rules

- `conversation_id` bytes are the MLS `group_id`.
- Membership Commit messages must be `PublicMessage`; application messages must be
  `PrivateMessage`.
- Clients generate a pending Commit using a plaintext outgoing wire policy, submit it, and merge
  only after server acceptance. They then restore a ciphertext outgoing policy for application
  messages.
- A server acceptance means ordering, syntax and application-policy acceptance. Full membership,
  confirmation-tag and path validation remains a client responsibility.
- A claimed KeyPackage is never returned to the available pool.

## Alpha limitations

This is an executable vertical-slice Alpha, not a production release. Before Internet exposure it
still needs TLS deployment configuration, contact discovery/naming,
automatic owner-policy execution for revoked-device removal, protobuf-generated control-plane
bindings, multi-replica distributed rate limiting, fuzzing, load testing and an external security
review. The CLI is usable for the implemented text-chat flow, but is not a polished desktop/mobile
client.

Attachments, history transfer, GUI clients, mobile clients, federation and calls are intentionally
out of scope.
