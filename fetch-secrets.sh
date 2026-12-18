#!/usr/bin/env bash
# Shared fetch/export logic for the FunctionFly vault action.
#
# Sourced by the action's "Fetch secrets" step and by the background
# refresher, so both paths write the same values in the same format:
#
#   - a passphrase is configured  -> the secret is decrypted in-step and
#     the PLAINTEXT is exported;
#   - no passphrase               -> the encrypted payload is exported
#     verbatim for a downstream step to decrypt itself.
#
# Required environment:
#   FFLY_API_KEY, FFLY_API_URL, FFLY_TENANT_ID, FFLY_SECRETS,
#   FFLY_FAIL_ON_MISSING, FFLY_PASSPHRASE, ACTION_DIR
#
# Sets FFLY_FETCHED_COUNT and FFLY_DECRYPTED_COUNT.

# ffly_trim trims leading and trailing whitespace only. A variable name
# with an internal space keeps it.
ffly_trim() {
  local s="$1"
  s="${s#"${s%%[![:space:]]*}"}"
  s="${s%"${s##*[![:space:]]}"}"
  printf '%s' "$s"
}

# ffly_export_env NAME VALUE writes NAME to $GITHUB_ENV.
#
# The heredoc form is used so a value containing newlines survives; GitHub
# strips the final newline before the delimiter, so the exported value is
# exactly VALUE.
ffly_export_env() {
  local name="$1"
  local value="$2"
  local delim="EOF_FFLY_${GITHUB_RUN_ID:-$$}_${RANDOM}"
  {
    printf '%s<<%s\n' "$name" "$delim"
    printf '%s\n' "$value"
    printf '%s\n' "$delim"
  } >> "$GITHUB_ENV"
}

# ffly_fetch_secret SECRET_ID prints the raw vault API response body.
#
# The platform identifies the tenant with the X-Tenant-ID header; without
# it a tenant-scoped vault read is answered as if the caller had no
# tenant.
ffly_fetch_secret() {
  local secret_id="$1"
  local url="$FFLY_API_URL/v1/vault/secrets/$secret_id"
  curl -fsS \
    -H "Authorization: Bearer $FFLY_API_KEY" \
    -H "X-Tenant-ID: $FFLY_TENANT_ID" \
    -H "Accept: application/json" \
    "$url"
}

# ffly_fetch_and_export fetches every configured secret and exports it.
# Returns non-zero when a required secret could not be fetched or
# decrypted.
ffly_fetch_and_export() {
  local fetched=0
  local decrypted=0
  local line env_name secret_id payload plaintext

  while IFS= read -r line; do
    # skip blanks / comments
    case "$line" in ''|\#*) continue ;; esac
    env_name="$(ffly_trim "${line%%:*}")"
    secret_id="$(ffly_trim "${line#*:}")"
    if [ -z "$env_name" ] || [ -z "$secret_id" ]; then
      echo "::error::malformed line: $line"
      return 1
    fi

    if ! payload="$(ffly_fetch_secret "$secret_id")"; then
      if [ "$FFLY_FAIL_ON_MISSING" = "true" ]; then
        echo "::error::failed to fetch $secret_id for $env_name"
        return 1
      fi
      echo "::warning::failed to fetch $secret_id for $env_name; continuing"
      continue
    fi

    if [ -n "${FFLY_PASSPHRASE:-}" ]; then
      # Zero-knowledge path: decrypt in-step, export plaintext. The
      # payload travels on stdin so it never appears in the runner's
      # process table.
      if ! plaintext="$(printf '%s' "$payload" | FUNCFLY_VAULT_PASSPHRASE="$FFLY_PASSPHRASE" node "$ACTION_DIR/decrypt.mjs" --quiet)"; then
        echo "::error::decrypt failed for $env_name"
        return 1
      fi
      ffly_export_env "$env_name" "$plaintext"
      decrypted=$((decrypted + 1))
    else
      # Manual-decryption path: export the encrypted payload verbatim;
      # downstream steps call decrypt.mjs with their own passphrase.
      ffly_export_env "$env_name" "$payload"
    fi
    fetched=$((fetched + 1))
  done <<< "$FFLY_SECRETS"

  FFLY_FETCHED_COUNT=$fetched
  FFLY_DECRYPTED_COUNT=$decrypted
}
