# DodoMLS Text Chat Alpha

Rust/SQLite delivery service for an RFC 9420 MLS text-chat vertical slice. The server stores only
MLS wire messages and routing metadata; MLS group secrets and plaintext stay in clients.

## Implemented

- One-time UUID account creation page with an inline QR code.
- HMAC-hashed account UUIDs (the UUID is never stored verbatim).
- Ed25519 challenge-response UUID login, optional six-digit TOTP with encrypted server-side
  secrets and one-use recovery codes, and rotating bearer sessions.
- Globally unique usernames, device listing/revocation and a hard limit of six active devices per
  account.
- A transactionally enforced service capacity of 500 registered accounts.
- Server-side contacts with remarks, deletion and bidirectional block enforcement.
- One-time KeyPackage upload and atomic claim, including TLS decoding, signature/lifetime checks,
  BasicCredential/device binding, stable device MLS signing-key binding, and claim-time revalidation.
- Automatic per-device KeyPackage inventory replenishment, authenticated inventory reporting and
  periodic expiry cleanup with in-flight membership-intent protection.
- Idempotent direct conversations (one per account pair), named groups, member/owner presentation,
  conversation summaries with last event and per-device unread cursors.
- Group membership intents, epoch conflict handling and hard limits of 500 accounts / 3,000 active
  devices per conversation.
- Public Commit syntax/group/epoch checks; by-value Add/Remove proposal validation against locked
  KeyPackage references and leaf indices; Welcome routing; atomic ACL/epoch/event updates.
- Private application-message syntax/group/epoch checks, idempotent submission.
- End-to-end encrypted attachments up to 500 MiB with 4 MiB independently authenticated chunks,
  durable resumable/idempotent upload, source-change detection, manifest verification,
  conversation-scoped download authorization and expiry.
- Per-conversation `group_seq`, global `server_seq`, offline pull, ACK and WebSocket notification.
- SQLite WAL/FULL synchronous mode and strict schema.
- Per-source-IP and per-account request limits, with stricter account-creation/authentication
  buckets and trusted reverse-proxy handling.
- Prometheus metrics, 30-day ciphertext retention, ACK-aware Commit/Welcome cleanup, expired
  authentication record cleanup and periodic passive WAL checkpoints.
- Consistent SQLite+attachment backup bundles with backup leases, offline hash/inventory
  verification and atomic state-directory restore; legacy database-only snapshots remain supported.
- Argon2id + XChaCha20-Poly1305 encrypted OpenMLS provider/group/signer persistence with `0600`
  state files and atomic replacement.
- A persistent `dodomls-cli` with automatic session renewal, cross-process file locking, durable
  KeyPackage/Commit/message outboxes, conversation creation/invites, offline sync and interactive
  text chat.
- Authenticated WebSocket wakeups with heartbeat detection, bounded exponential reconnect,
  periodic session renewal and cursor-based catch-up after disconnects or server restarts.
- Complete device lifecycle jobs for new-device fan-out, revoked/stale-device removal and rejoin;
  real MLS Add/Remove Commits, Welcome-confirmed completion, retry progress and local stale-secret
  replacement.
- LiveKit-backed group-call control with device-bound short-lived SFU tokens, MLS epoch-driven
  SFrame key rotation, RFC 9605 AES-128-GCM key/salt derivation and reconnect-safe KIDs.
- Persistent account security events and authenticated, idempotent UUID login-secret rotation.
- Passphrase-protected state backup, offline verification, atomic restore, passphrase re-encryption,
  v1-to-v2 migration and authenticated generation rollback detection.
- Encrypted local message history, per-account contact aliases, conversation display names and
  per-conversation unread counters; none of this local metadata is uploaded.
- Real OpenMLS 0.8.1 smoke and HTTP end-to-end demos, including destruction and reload of Bob's
  in-memory state before decryption.
- A process-level release gate covering the real MLS HTTP flow, forced server termination, WAL
  recovery, deterministic Commit/Welcome/ACL/attachment transaction crash points, consistent
  backup/restore, log-secret scanning, router policy and concurrency tests.
- Cargo-fuzz entry points, an HTTP/WebSocket load driver, a 500-account/3000-device storage-model
  test, hashed security audit events and a Caddy automatic-TLS deployment template.

## Run

The application expects TLS to terminate at a reverse proxy in real deployments. For local use:

```bash
export ACCOUNT_PEPPER='replace-with-at-least-32-random-bytes'
export TOTP_ENCRYPTION_KEY="$(openssl rand -base64 32)"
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
cargo run -p dodomls-cli -- --state alice.state set-username --username alice
cargo run -p dodomls-cli -- --state alice.state add-contact \
  --username bob --remark 'Bob'
cargo run -p dodomls-cli -- --state alice.state create \
  --kind direct --username bob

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

### Encrypted file attachments

The CLI encrypts every file locally with a fresh 256-bit XChaCha20-Poly1305 key and independent
nonces for 4 MiB chunks. The server receives only ciphertext, hashes, sizes and the conversation
used for authorization. Filename, MIME type, file key and nonce base are carried inside the MLS
application message and are also retained in the passphrase-encrypted local history.

```bash
cargo run -p dodomls-cli -- --state alice.state send-file \
  --conversation '<conversation-id>' --path ./photo.jpg --mime image/jpeg

# Run sync first if the attachment message has not yet been received. The attachment id is shown
# in sync/watch/history output. Existing output files are not replaced unless --replace is given.
cargo run -p dodomls-cli -- --state bob.state receive-file \
  --attachment '<attachment-id>' --output ./photo.jpg
```

Files are limited to 500 MiB. Uploading the same chunk index with the same bytes is idempotent;
different bytes are rejected. Completed referenced objects expire after 30 days. Incomplete or
unreferenced uploads expire after one day. Set `ATTACHMENT_DIR` to a private, persistent filesystem
location and include both that directory and the SQLite snapshot in the deployment backup plan.

Before contacting the server, `send-file` stores a durable upload task inside the encrypted client
state. The task contains fixed create/message idempotency IDs, encryption material, a SHA-256 source
fingerprint and per-chunk progress. Progress is saved after every accepted chunk. Repeat the same
`send-file` command or run `retry` after a disconnect, process termination or lost response; already
accepted chunks are verified and skipped. If the source file changed, continuation is refused to
prevent mixing two files under one key. Restore the original bytes or pass `--restart` to discard
the local checkpoint and start a new encrypted upload session.

### Username, TOTP and contacts

UUID remains the login identifier. A username is public discovery/display metadata and must be
3–32 lowercase ASCII letters, digits or underscores; it is globally unique. A previous username
is reserved to its former account for 30 days after a rename.

```bash
cargo run -p dodomls-cli -- --state alice.state profile
cargo run -p dodomls-cli -- --state alice.state set-username --username alice_1

# Scan the printed otpauth URI/QR payload, then confirm one current six-digit code.
cargo run -p dodomls-cli -- --state alice.state totp-setup
cargo run -p dodomls-cli -- --state alice.state totp-confirm --code 123456

# Store the printed recovery codes offline. Future UUID logins read one of these variables.
export DODOMLS_TOTP_CODE=123456
# Or, only when the authenticator is unavailable:
export DODOMLS_TOTP_RECOVERY_CODE='<one-use-recovery-code>'

cargo run -p dodomls-cli -- --state alice.state contacts
cargo run -p dodomls-cli -- --state alice.state update-contact \
  --username bob --remark 'Work'
cargo run -p dodomls-cli -- --state alice.state delete-contact --username bob
cargo run -p dodomls-cli -- --state alice.state block-contact --username spammer
```

TOTP uses a 30-second period and accepts only a narrow clock-skew window. Five failed attempts lock
verification for five minutes. Disabling TOTP accepts either a current code or an unused recovery
code and revokes all sessions. Keep `TOTP_ENCRYPTION_KEY` stable and backed up: losing it makes
enabled TOTP secrets unusable.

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

Create a consistent database-and-attachment backup while the server is running. The command takes
a SQLite snapshot under a short-lived backup lease, copies exactly the chunks referenced by that
snapshot, verifies every size/hash and publishes the directory only after writing its versioned
manifest:

```bash
cargo run -p dodomls-storage --bin dodomls-db -- backup \
  --database-url "$DATABASE_URL" --attachment-dir "$ATTACHMENT_DIR" \
  --output /secure-backups/dodomls-2026-08-21.bundle
cargo run -p dodomls-storage --bin dodomls-db -- verify \
  --input /secure-backups/dodomls-2026-08-21.bundle
```

Verification rejects SQLite corruption, foreign-key violations, a changed database, missing or
modified chunks, manifest/database disagreement, symlinks and untracked files. Restore only while
the server is stopped. A bundle is restored as one state directory, so `database.db` and
`attachments/` are installed together by a directory rename (or an atomic directory exchange on
Linux when `--replace` is used):

```bash
cargo run -p dodomls-storage --bin dodomls-db -- restore \
  --input /secure-backups/dodomls-2026-08-21.bundle \
  --output /var/lib/dodomls/current --replace

export DATABASE_URL='sqlite:///var/lib/dodomls/current/database.db'
export ATTACHMENT_DIR='/var/lib/dodomls/current/attachments'
```

The tool refuses replacement without `--replace`. Omitting `--attachment-dir` from `backup` keeps
the legacy standalone SQLite snapshot mode; file input to `verify`/`restore` is handled in that
legacy mode and does not contain attachments.

Security-sensitive mutations emit structured events on the `dodomls_audit` tracing target.
Account, device and conversation identifiers are represented by short SHA-256-derived subjects;
UUID account secrets, bearer/refresh tokens, signatures and request bodies are never included.

### TLS deployment

[`deploy/Caddyfile`](deploy/Caddyfile) terminates TLS with automatic certificate renewal, limits
request bodies, strips the server banner and adds HSTS, CSP, permissions and browser security
headers. Copy [`deploy/dodomls.env.example`](deploy/dodomls.env.example) to a root-readable secret
environment file, replace its pepper and set the public domain for Caddy:

```bash
export DODOMLS_DOMAIN='chat.example.com'
export ACME_EMAIL='ops@example.com'
export DODOMLS_UPSTREAM='127.0.0.1:8080'
caddy validate --config deploy/Caddyfile
caddy run --config deploy/Caddyfile
```

Keep the Rust server bound to loopback and set `TRUSTED_PROXY_IPS=127.0.0.1,::1`. Restrict
`/metrics` at the firewall or monitoring network; its values contain aggregate operational state.

### MLS/SFrame group calls

Group calling uses an external LiveKit deployment as the SFU. Configure all three variables; the
API secret stays only on the DodoMLS server and is used to mint five-minute room-join tokens:

```bash
export LIVEKIT_URL='wss://sfu.example.com'
export LIVEKIT_API_KEY='<livekit-api-key>'
export LIVEKIT_API_SECRET='<at-least-32-byte-livekit-api-secret>'
```

The SFU receives media routing metadata but not the SFrame key. Start a call, then create a private
handoff file for a LiveKit media client:

```bash
cargo run -p dodomls-cli -- --state alice.state call-start \
  --conversation '<conversation-id>'
cargo run -p dodomls-cli -- --state alice.state call-status \
  --conversation '<conversation-id>'
cargo run -p dodomls-cli -- --state alice.state call-join \
  --call '<call-id>' --output ./call-join.private.json

# When finished:
cargo run -p dodomls-cli -- --state alice.state call-leave --call '<call-id>'
cargo run -p dodomls-cli -- --state alice.state call-end --call '<call-id>'
```

`call-join.private.json` is written atomically with mode `0600`. It contains the short-lived
LiveKit token plus the RFC 9605 SFrame base key, AES-128-GCM key/salt, KID and exporter parameters.
Treat it as ephemeral key material and delete it after handing it to the media process. The media
client must increment CTR monotonically for each KID and reject replayed frames.

The MLS exporter label is `SFrame 1.0 Base Key`; the call UUID is used as exporter context so two
calls in one MLS epoch cannot reuse a base key. The KID encodes a 12-bit sender leaf, 16 low epoch
bits and a server-persisted reconnect generation. Every accepted membership Commit advances the
active call's MLS epoch and key generation in the same SQLite transaction. Clients must process
that Commit, discard encryption keys for the old epoch, and request a new join bundle before
publishing more media. Removed members cannot derive the new epoch key even if their previous SFU
connection survives until its short token expires.

Call start/end and MLS-driven key changes emit a `calls_changed` WebSocket wakeup. As with message
notifications, clients treat it only as a hint and fetch the authoritative active-call state over
HTTPS.

The CLI currently provides the authenticated SFU/SFrame handoff, not camera capture or a graphical
call interface. A LiveKit-compatible WebRTC media client consumes the handoff and applies SFrame
before publishing encoded audio/video frames.

### Conversation metadata, local history and unread messages

`conversations` asks the server for the authoritative name, direct/group type, active members,
group owner, last event and this device's read/unread cursor. `rename-group` is owner-only. Use
`local-conversations` for the encrypted offline-only view.

```bash
cargo run -p dodomls-cli -- --state alice.state conversations
cargo run -p dodomls-cli -- --state alice.state rename-group \
  --conversation '<conversation-id>' --name 'Family'
cargo run -p dodomls-cli -- --state alice.state local-conversations
```

Message plaintext history is stored only inside the passphrase-encrypted client state. Incoming
and outgoing messages are recorded, queued outgoing messages show as `pending`, and each
conversation retains its newest 10,000 messages. These commands are local and work without a
server connection:

```bash
# List active/archived local conversations with local names, unread counts and history sizes.
cargo run -p dodomls-cli -- --state alice.state local-conversations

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
cargo run -p dodomls-cli -- --state alice.state local-aliases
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

# Inspect account-visible progress and owner work. Normal sync/watch/chat processes this work too.
cargo run -p dodomls-cli -- --state alice.state device-lifecycle
cargo run -p dodomls-cli -- --state owner.state lifecycle-requests
cargo run -p dodomls-cli -- --state owner.state process-lifecycle

# Inspect security events and rotate the UUID login secret.
cargo run -p dodomls-cli -- --state alice.state security-events
export DODOMLS_NEW_ACCOUNT_UUID="$(uuidgen)"
cargo run -p dodomls-cli -- --state alice.state rotate-uuid
```

Revocation immediately invalidates that device's sessions and creates one durable removal request
for every group in which it is still active. It does not let the server manufacture an MLS Commit:
an authenticated owner device generates and submits the real Remove Commit. `watch` and `chat`
surface new removal work. When an active device receives a Commit that evicts itself, the CLI marks
the group inactive and deletes its persisted OpenMLS group secrets.

Registering a new device creates one idempotent Add job for every active conversation, up to 500.
An online owner installation executes those jobs during normal `sync`, `watch` or `chat`; the new
device remains unable to send or pull conversation ciphertext until it imports and ACKs every
Welcome. Job failures are isolated per conversation and remain visible/retryable.

An active device that has not authenticated for 30 days is eligible for the stale-device flow only
when another healthy device of the same account is already present in every affected conversation.
The server then sets `delivery_blocked`, requests MLS removal, and creates rejoin jobs after removal.
The three device signals have deliberately different meanings: `token_revoked` invalidates login
sessions, `delivery_blocked` stops ciphertext traffic, and `mls_removed` confirms completion of all
required Remove Commits. UUID rotation retains the current session, revokes other sessions, never
stores either UUID verbatim, and records a security event.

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

The same release gate runs in GitHub Actions. It performs formatting and lint checks, all tests,
the real Alice/Bob MLS HTTP exchange, a bounded load smoke, secret-log scanning, a forced `SIGKILL`
and restart, SQLite WAL recovery, backup verification, restore and a second restart. It also builds
the server with the test-only `fault-injection` feature and terminates a fresh process at six named
transaction points: after Commit event, ACL and Welcome writes, after Commit transaction commit,
and before/after attachment-completion commit. Every case is checked offline and must complete a
new MLS+attachment flow after restart:

```bash
scripts/release-gate.sh
```

Fault injection is absent from normal server builds. A dedicated test build accepts one exact
crash point through `DODOMLS_FAULT_CRASH_AT`; it is intended only for the release gate and isolated
test databases.

Run a larger HTTP profile, or authenticated WebSocket connection profile. Increase/disable the
account limit only in an isolated test deployment when opening thousands of sockets with one
token:

```bash
cargo run -p dodomls-load-test -- \
  --server http://127.0.0.1:8080 --requests 10000 --concurrency 200

export DODOMLS_ACCESS_TOKEN='<isolated-test-device-token>'
cargo run -p dodomls-load-test -- \
  --server http://127.0.0.1:8080 --requests 1000 --concurrency 200 \
  --websocket-connections 2000
```

Protocol decoders have standalone libFuzzer entry points. Fuzz runs are intentionally separate
from the deterministic release gate; the manual GitHub Actions workflow runs each target for 30
seconds:

```bash
cargo install cargo-fuzz --locked
cargo fuzz run mls_message --fuzz-dir fuzz
cargo fuzz run key_package --fuzz-dir fuzz
cargo fuzz run api_base64 --fuzz-dir fuzz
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
still needs environment-specific TLS/firewall validation, protobuf-generated control-plane bindings,
multi-replica distributed rate limiting, sustained capacity testing, MLS cross-implementation
interoperability and an external security review. The CLI is usable for the implemented text-chat
flow, but is not a polished desktop/mobile client.

History transfer, GUI clients, mobile clients, federation and calls are intentionally out of scope.
Attachment thumbnails, media transcoding, antivirus scanning and cross-device attachment-history
transfer are not provided; the server cannot inspect end-to-end encrypted file contents.
