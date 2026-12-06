#!/usr/bin/env bash
# deploy.sh — package and deploy the chatbot backend to Lambda
#
# Usage:
#   ./deploy.sh              # deploy code only (most common)
#   ./deploy.sh --sync-env   # deploy code AND reconcile Lambda env vars
#
# Deployment topology (see AGENTS.md):
#   CloudFront E21B653J5D6Q20
#     → API Gateway HTTP API 5edfq8kqh2 (dvly-chatbot-api)
#     → Lambda dvly-chatbot-api

set -eo pipefail

FUNCTION_NAME="dvly-chatbot-api"
REGION="us-east-1"
PACKAGE_FILE="/tmp/dvly-chatbot-deploy.zip"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

log() { echo "[deploy] $*"; }
err() { echo "[deploy] ERROR: $*" >&2; exit 1; }

check_deps() {
  for cmd in aws zip node python3; do
    command -v "$cmd" >/dev/null 2>&1 || err "'$cmd' is required but not found"
  done
}

# ── Package ───────────────────────────────────────────────────────────────────

package() {
  log "Syntax-checking api/*.js and lambda.js..."
  cd "$SCRIPT_DIR"
  for f in api/*.js lambda.js; do
    node --check "$f" || err "Syntax error in $f — aborting"
  done

  log "Building zip..."
  rm -f "$PACKAGE_FILE"
  zip -r "$PACKAGE_FILE" \
    lambda.js \
    api/ \
    node_modules/ \
    package.json \
    --exclude "*/.DS_Store" \
    --exclude "*/node_modules/.cache/*" \
    --exclude "*/*.test.js" \
    > /dev/null

  log "Package: $PACKAGE_FILE ($(du -sh "$PACKAGE_FILE" | cut -f1))"
}

# ── Deploy code ───────────────────────────────────────────────────────────────

deploy_code() {
  log "Uploading code to $FUNCTION_NAME..."
  aws lambda update-function-code \
    --function-name "$FUNCTION_NAME" \
    --zip-file "fileb://$PACKAGE_FILE" \
    --region "$REGION" \
    --query '{FunctionName:FunctionName,CodeSize:CodeSize,LastModified:LastModified}' \
    --output table

  log "Waiting for update..."
  aws lambda wait function-updated \
    --function-name "$FUNCTION_NAME" \
    --region "$REGION"
  log "Code deploy complete."
}

# ── Sync env vars ─────────────────────────────────────────────────────────────
# Fetches the current Lambda env, merges the non-secret values defined in
# merge_env.py, and removes AUTH0_M2M_CLIENT_SECRET. Secret values (tokens,
# passwords) are NOT stored here — they remain as-is on the Lambda.

sync_env() {
  log "Fetching current Lambda environment..."
  local current
  current=$(aws lambda get-function-configuration \
    --function-name "$FUNCTION_NAME" \
    --region "$REGION" \
    --query 'Environment.Variables' \
    --output json)

  log "Merging environment variables..."
  local new_env
  new_env=$(echo "$current" | python3 "$SCRIPT_DIR/merge_env.py")

  aws lambda update-function-configuration \
    --function-name "$FUNCTION_NAME" \
    --environment "$new_env" \
    --region "$REGION" \
    --query '{FunctionName:FunctionName,LastModified:LastModified}' \
    --output table

  aws lambda wait function-updated \
    --function-name "$FUNCTION_NAME" \
    --region "$REGION"

  local check
  check=$(aws lambda get-function-configuration \
    --function-name "$FUNCTION_NAME" \
    --region "$REGION" \
    --query 'Environment.Variables.AUTH0_M2M_CLIENT_SECRET' \
    --output text)
  if [ "$check" = "None" ] || [ -z "$check" ]; then
    log "Confirmed: AUTH0_M2M_CLIENT_SECRET is not present."
  else
    log "WARNING: AUTH0_M2M_CLIENT_SECRET is still set — remove it from the Lambda console."
  fi

  log "Env sync complete."
}

# ── Main ──────────────────────────────────────────────────────────────────────

SYNC_ENV=false
for arg in "$@"; do
  [ "$arg" = "--sync-env" ] && SYNC_ENV=true
done

check_deps
package
deploy_code
[ "$SYNC_ENV" = "true" ] && sync_env

log "Done."
