#!/usr/bin/env bash
set -euo pipefail

DODOMLS_GATE_DIR=$(mktemp -d /tmp/dodomls-release-gate.XXXXXX)
DODOMLS_GATE_PORT=${DODOMLS_GATE_PORT:-18080}
DODOMLS_GATE_URL="http://127.0.0.1:${DODOMLS_GATE_PORT}"
DODOMLS_GATE_DB="$DODOMLS_GATE_DIR/live.db"
DODOMLS_GATE_LOG="$DODOMLS_GATE_DIR/server.log"
DODOMLS_GATE_PID=''

cleanup_gate() {
  if [[ -n "$DODOMLS_GATE_PID" ]] && kill -0 "$DODOMLS_GATE_PID" 2>/dev/null; then
    kill -TERM "$DODOMLS_GATE_PID" 2>/dev/null || true
    wait "$DODOMLS_GATE_PID" 2>/dev/null || true
  fi
  case "$DODOMLS_GATE_DIR" in
    /tmp/dodomls-release-gate.*) rm -rf -- "$DODOMLS_GATE_DIR" ;;
    *) echo "refusing to remove unexpected gate directory: $DODOMLS_GATE_DIR" >&2 ;;
  esac
}
trap cleanup_gate EXIT

start_server() {
  local database_path=$1
  local attachment_path=${2:-$DODOMLS_GATE_DIR/media}
  local fault_point=${3:-}
  mkdir -p "$attachment_path"
  ACCOUNT_PEPPER='release-gate-pepper-with-at-least-32-bytes' \
  TOTP_ENCRYPTION_KEY='KioqKioqKioqKioqKioqKioqKioqKioqKioqKioqKio=' \
  DATABASE_URL="sqlite://${database_path}" \
  ATTACHMENT_DIR="$attachment_path" \
  BIND_ADDR="127.0.0.1:${DODOMLS_GATE_PORT}" \
  IP_RATE_LIMIT_PER_MINUTE=0 \
  ACCOUNT_RATE_LIMIT_PER_MINUTE=0 \
  MAINTENANCE_INTERVAL_SECONDS=1 \
  DODOMLS_FAULT_CRASH_AT="$fault_point" \
  RUST_LOG='dodomls_server=info,dodomls_audit=info,tower_http=info' \
    target/debug/dodomls-server >>"$DODOMLS_GATE_LOG" 2>&1 &
  DODOMLS_GATE_PID=$!
  for _ in $(seq 1 100); do
    if curl -fsS "$DODOMLS_GATE_URL/healthz" >/dev/null; then
      return 0
    fi
    if ! kill -0 "$DODOMLS_GATE_PID" 2>/dev/null; then
      echo "server exited during startup" >&2
      tail -100 "$DODOMLS_GATE_LOG" >&2
      return 1
    fi
    sleep 0.1
  done
  echo "server readiness timed out" >&2
  return 1
}

run_crash_consistency_case() {
  local fault_point=$1
  local case_name=${fault_point//./-}
  local database_path="$DODOMLS_GATE_DIR/fault-${case_name}.db"
  local attachment_path="$DODOMLS_GATE_DIR/fault-${case_name}-media"
  local state_path="$DODOMLS_GATE_DIR/fault-${case_name}-client"

  start_server "$database_path" "$attachment_path" "$fault_point"
  if DODOMLS_STATE_PASSWORD='release gate fault state password' \
    target/debug/dodomls-mls-demo \
      --server "$DODOMLS_GATE_URL" --state-dir "$state_path"; then
    echo "fault point did not terminate the server: $fault_point" >&2
    return 1
  fi
  wait "$DODOMLS_GATE_PID" 2>/dev/null || true
  DODOMLS_GATE_PID=''

  target/debug/dodomls-db verify --input "$database_path"
  start_server "$database_path" "$attachment_path"
  DODOMLS_STATE_PASSWORD='release gate restart state password' \
    target/debug/dodomls-mls-demo \
      --server "$DODOMLS_GATE_URL" --state-dir "${state_path}-restart"
  target/debug/dodomls-db verify --input "$database_path"
  kill -TERM "$DODOMLS_GATE_PID"
  wait "$DODOMLS_GATE_PID"
  DODOMLS_GATE_PID=''
}

echo "release_gate=static_checks"
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo build --workspace --all-targets
cargo build -p dodomls-server --features fault-injection

echo "release_gate=http_mls_blackbox"
start_server "$DODOMLS_GATE_DB"
DODOMLS_STATE_PASSWORD='release gate encrypted state password' \
  target/debug/dodomls-mls-demo \
  --server "$DODOMLS_GATE_URL" \
  --state-dir "$DODOMLS_GATE_DIR/client-state"
curl -fsS "$DODOMLS_GATE_URL/metrics" | rg -q '^dodomls_http_requests_total [1-9]'
target/debug/dodomls-load-test \
  --server "$DODOMLS_GATE_URL" --requests 200 --concurrency 20
scripts/check-sensitive-logs.sh "$DODOMLS_GATE_LOG"

echo "release_gate=transaction_crash_consistency"
kill -TERM "$DODOMLS_GATE_PID"
wait "$DODOMLS_GATE_PID"
DODOMLS_GATE_PID=''
for fault_point in \
  commit.after_event \
  commit.after_acl \
  commit.after_welcomes \
  commit.after_commit \
  attachment.complete.after_update \
  attachment.complete.after_commit; do
  run_crash_consistency_case "$fault_point"
done
start_server "$DODOMLS_GATE_DB"

echo "release_gate=backup_before_crash"
target/debug/dodomls-db backup \
  --database-url "sqlite://${DODOMLS_GATE_DB}" \
  --attachment-dir "$DODOMLS_GATE_DIR/media" \
  --output "$DODOMLS_GATE_DIR/backup.bundle"
target/debug/dodomls-db verify --input "$DODOMLS_GATE_DIR/backup.bundle"

echo "release_gate=forced_crash_and_wal_recovery"
kill -KILL "$DODOMLS_GATE_PID"
wait "$DODOMLS_GATE_PID" 2>/dev/null || true
DODOMLS_GATE_PID=''
start_server "$DODOMLS_GATE_DB"
curl -fsS "$DODOMLS_GATE_URL/healthz" >/dev/null
target/debug/dodomls-db backup \
  --database-url "sqlite://${DODOMLS_GATE_DB}" \
  --attachment-dir "$DODOMLS_GATE_DIR/media" \
  --output "$DODOMLS_GATE_DIR/post-crash.bundle"
target/debug/dodomls-db verify --input "$DODOMLS_GATE_DIR/post-crash.bundle"
kill -TERM "$DODOMLS_GATE_PID"
wait "$DODOMLS_GATE_PID"
DODOMLS_GATE_PID=''

echo "release_gate=restore_and_restart"
target/debug/dodomls-db restore \
  --input "$DODOMLS_GATE_DIR/backup.bundle" \
  --output "$DODOMLS_GATE_DIR/restored-state"
target/debug/dodomls-db verify --input "$DODOMLS_GATE_DIR/restored-state"
start_server "$DODOMLS_GATE_DIR/restored-state/database.db" \
  "$DODOMLS_GATE_DIR/restored-state/attachments"
curl -fsS "$DODOMLS_GATE_URL/healthz" >/dev/null
target/debug/dodomls-db verify --input "$DODOMLS_GATE_DIR/restored-state/database.db"
kill -TERM "$DODOMLS_GATE_PID"
wait "$DODOMLS_GATE_PID"
DODOMLS_GATE_PID=''

echo "release_gate=passed"
