#!/usr/bin/env bash
#
# Juice Shop evaluation harness for the aipentest agent.
#
# One command to evaluate the full engagement pipeline end-to-end against a local,
# authorized OWASP Juice Shop: starts the container, registers two accounts
# (needed for cross-account authz testing), renders an engagement config, and runs
# `aipentest run --auto` (discover -> approve -> execute -> verify -> report).
#
# Everything generated at runtime (JWTs, config, workspace, report) lands in the
# gitignored .run/ dir next to this script. No secrets are committed.
#
# Usage:
#   eval/juiceshop/run-eval.sh
#
# Override via env:
#   AIPENTEST_BASE_URL   local LLM endpoint      (default http://localhost:1234/v1)
#   AIPENTEST_MODEL      model id                (default qwen3.5-9b-uncensored-hauhaucs-aggressive)
#   JUICE_URL            target base URL         (default http://localhost:3000)
#   JUICE_NAME           container name          (default juiceshop-eval)
#   JUICE_IMAGE          image                   (default bkimminich/juice-shop:latest)
#   KEEP_JUICE=1         leave the container running on exit (default: leave it up)
set -euo pipefail

JUICE_IMAGE="${JUICE_IMAGE:-bkimminich/juice-shop:latest}"
JUICE_NAME="${JUICE_NAME:-juiceshop-eval}"
JUICE_URL="${JUICE_URL:-http://localhost:3000}"
BASE_URL="${AIPENTEST_BASE_URL:-http://localhost:1234/v1}"
MODEL="${AIPENTEST_MODEL:-qwen3.5-9b-uncensored-hauhaucs-aggressive}"

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$HERE/../.." && pwd)"
RUN_DIR="$HERE/.run"
mkdir -p "$RUN_DIR"

log() { printf '\033[1;36m[eval]\033[0m %s\n' "$*"; }

# 1) Ensure Juice Shop is up and ready.
if ! docker ps --format '{{.Names}}' | grep -qx "$JUICE_NAME"; then
  log "starting Juice Shop container ($JUICE_NAME)"
  docker rm -f "$JUICE_NAME" >/dev/null 2>&1 || true
  docker run -d --name "$JUICE_NAME" -p 3000:3000 "$JUICE_IMAGE" >/dev/null
fi
log "waiting for $JUICE_URL to be ready"
ready=""
for _ in $(seq 1 60); do
  if [ "$(curl -s -o /dev/null -w '%{http_code}' --max-time 3 "$JUICE_URL/" || true)" = "200" ]; then
    ready=1; break
  fi
  sleep 2
done
[ -n "$ready" ] || { echo "Juice Shop did not become ready at $JUICE_URL" >&2; exit 1; }
log "Juice Shop is ready"

# 2) Register two users and mint JWTs (Juice Shop REST).
register_user() {
  curl -s --max-time 10 "$JUICE_URL/api/Users" -H 'Content-Type: application/json' \
    -d "{\"email\":\"$1\",\"password\":\"$2\",\"passwordRepeat\":\"$2\",\"securityQuestion\":{\"id\":1,\"question\":\"q\",\"createdAt\":\"\",\"updatedAt\":\"\"},\"securityAnswer\":\"Smith\"}" \
    -o /dev/null -w '%{http_code}' || true
}
mint_token() {
  curl -s --max-time 10 "$JUICE_URL/rest/user/login" -H 'Content-Type: application/json' \
    -d "{\"email\":\"$1\",\"password\":\"$2\"}" \
  | python3 -c 'import sys,json; print(json.load(sys.stdin)["authentication"]["token"])'
}
EMAIL_A="eval-a@juice.local"; PASS_A="Passw0rd1A"
EMAIL_B="eval-b@juice.local"; PASS_B="Passw0rd1B"
log "registering eval accounts (idempotent; 201=created, 400=already exists)"
register_user "$EMAIL_A" "$PASS_A" >/dev/null
register_user "$EMAIL_B" "$PASS_B" >/dev/null
TOKEN_A="$(mint_token "$EMAIL_A" "$PASS_A")"
TOKEN_B="$(mint_token "$EMAIL_B" "$PASS_B")"
[ -n "$TOKEN_A" ] && [ -n "$TOKEN_B" ] || { echo "failed to mint JWTs" >&2; exit 1; }
log "minted two JWTs"

# 3) Render the engagement config (secrets only in the gitignored .run/).
OUT_DIR="$RUN_DIR/out"
CFG="$RUN_DIR/engagement.yaml"
TARGET="$JUICE_URL" MODEL="$MODEL" BASE_URL="$BASE_URL" OUT_DIR="$OUT_DIR" \
TOKEN_A="$TOKEN_A" TOKEN_B="$TOKEN_B" TEMPLATE="$HERE/engagement.template.yaml" \
python3 - "$CFG" <<'PY'
import os, sys
t = open(os.environ["TEMPLATE"]).read()
for k in ("TARGET","TOKEN_A","TOKEN_B","MODEL","BASE_URL","OUT_DIR"):
    t = t.replace(f"__{k}__", os.environ[k])
open(sys.argv[1], "w").write(t)
PY
log "rendered config -> $CFG"

# 4) Build the binary and run the full autonomous pipeline.
log "building aipentest"
( cd "$REPO_ROOT" && go build -o "$RUN_DIR/aipentest" ./cmd/aipentest )
rm -rf "$RUN_DIR/ws" "$OUT_DIR"
export LMSTUDIO_KEY="${LMSTUDIO_KEY:-lmstudio}"   # LM Studio ignores the value; the provider just needs it set
log "running full pipeline: discover -> approve -> execute -> verify -> report (model=$MODEL)"
"$RUN_DIR/aipentest" run --auto -workspace "$RUN_DIR/ws" -config "$CFG"

# 5) Point at the artifacts.
log "done. artifacts:"
echo "  workspace: $RUN_DIR/ws"
echo "  report:    $OUT_DIR"
ls -1 "$OUT_DIR" 2>/dev/null | sed 's/^/    /' || true
if [ "${KEEP_JUICE:-1}" != "1" ]; then
  log "stopping Juice Shop container"
  docker rm -f "$JUICE_NAME" >/dev/null 2>&1 || true
fi
