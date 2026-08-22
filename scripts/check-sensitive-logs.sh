#!/usr/bin/env bash
set -euo pipefail

if [[ $# -eq 0 ]]; then
  echo "usage: $0 LOG_FILE..." >&2
  exit 2
fi

DODOMLS_SECRET_PATTERN='account_uuid|access_token|refresh_token|authorization:[[:space:]]*bearer|dodomls://account/import#uuid|device_auth_public_key|"signature"[[:space:]]*:'
if rg -n -i "$DODOMLS_SECRET_PATTERN" "$@"; then
  echo "potential secret-bearing field found in logs" >&2
  exit 1
fi

echo "sensitive_log_check=passed"
