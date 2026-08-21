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
- Direct/group conversations, single-owner membership intents, epoch conflict handling.
- Public Commit syntax/group/epoch checks; by-value Add/Remove proposal validation against locked
  KeyPackage references and leaf indices; Welcome routing; atomic ACL/epoch/event updates.
- Private application-message syntax/group/epoch checks, idempotent submission.
- Per-conversation `group_seq`, global `server_seq`, offline pull, ACK and WebSocket notification.
- SQLite WAL/FULL synchronous mode and strict schema.
- Argon2id + XChaCha20-Poly1305 encrypted OpenMLS provider/group/signer persistence with `0600`
  state files and atomic replacement.
- A persistent `dodomls-cli` with automatic session renewal, cross-process file locking, durable
  KeyPackage/Commit/message outboxes, conversation creation/invites, offline sync and interactive
  text chat.
- Authenticated WebSocket wakeups with heartbeat detection, bounded exponential reconnect,
  periodic session renewal and cursor-based catch-up after disconnects or server restarts.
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

Other operational commands are `login`, `publish`, `devices`, and `retry`. Every network command
rotates or re-establishes its session. MLS state changes and outbound wire messages are encrypted
to disk before submission, so an interrupted operation can be retried with the original
idempotency identifier. Do not lose either the account UUID, state file, or state password: all
three have different recovery roles, and this Alpha has no account-recovery service.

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
still needs TLS deployment configuration, per-IP/account rate limiting, contact discovery/naming,
membership removal UX, encrypted state backup/import tooling, protobuf-generated control-plane
bindings, retention/cleanup jobs, metrics export, fuzzing, load testing and an external security
review. The CLI is usable for the implemented text-chat flow, but is not a polished desktop/mobile
client.

Attachments, history transfer, GUI clients, mobile clients, federation and calls are intentionally
out of scope.
