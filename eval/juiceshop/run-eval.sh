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
#   eval/juiceshop/run-eval.sh                      # drive with a local LLM (default)
#   RUNPOD_API_KEY=rpa_... eval/juiceshop/run-eval.sh --runpod   # drive via Runpod serverless
#
# --runpod points the agent at the Runpod Serverless endpoint instead of a local
# LLM. Put your Runpod API key in the RUNPOD_API_KEY environment variable -- never
# in a file and never committed; the script reads it from the env at runtime and
# never prints it.
#
# Override via env:
#   AIPENTEST_BASE_URL   LLM endpoint     (default http://localhost:1234/v1; with --runpod, the Runpod URL)
#   AIPENTEST_MODEL      model id         (default qwen3.5-9b-...; with --runpod, the deployed GGUF id)
#   RUNPOD_API_KEY       Runpod API key   (REQUIRED with --runpod; from the env or auto-loaded from the gitignored .run/.env)
#   RUNPOD_ENDPOINT_ID   Runpod endpoint  (default c61ddfectykynd)
#   JUICE_URL            target base URL  (default http://localhost:3000)
#   JUICE_NAME           container name   (default juiceshop-eval)
#   JUICE_IMAGE          image            (default bkimminich/juice-shop:latest)
#   KEEP_JUICE=1         leave the container running on exit (default: leave it up)
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# Auto-load gitignored local secrets (e.g. RUNPOD_API_KEY) if present, so you -- or
# an agent running this for you -- need not export them by hand each run, and the
# key value never has to be pasted into a chat. .run/ is gitignored; never commit
# this file. Create it with:  echo 'export RUNPOD_API_KEY=rpa_...' > .run/.env
if [ -f "$HERE/.run/.env" ]; then set -a; . "$HERE/.run/.env"; set +a; fi

JUICE_IMAGE="${JUICE_IMAGE:-bkimminich/juice-shop:latest}"
JUICE_NAME="${JUICE_NAME:-juiceshop-eval}"
JUICE_URL="${JUICE_URL:-http://localhost:3000}"
BASE_URL="${AIPENTEST_BASE_URL:-http://localhost:1234/v1}"
MODEL="${AIPENTEST_MODEL:-qwen3.5-9b-uncensored-hauhaucs-aggressive}"

# Parse flags.
RUNPOD=0
for arg in "$@"; do
  case "$arg" in
    --runpod) RUNPOD=1 ;;
    -h|--help) sed -n '2,30p' "${BASH_SOURCE[0]}" | sed 's/^#\{0,1\} \{0,1\}//'; exit 0 ;;
    *) echo "unknown argument: $arg (try --help)" >&2; exit 2 ;;
  esac
done

# --runpod: drive the eval from the Runpod Serverless endpoint instead of a local
# LLM. The key is read ONLY from $RUNPOD_API_KEY and handed to the openai-compatible
# provider via LMSTUDIO_KEY (the var the engagement template's api_key_env names).
# An explicit AIPENTEST_BASE_URL / AIPENTEST_MODEL still wins, so --runpod can point
# at a different endpoint or quant.
RUNPOD_ENDPOINT_ID="${RUNPOD_ENDPOINT_ID:-c61ddfectykynd}"
MODE_DESC="local LLM"
if [ "$RUNPOD" = 1 ]; then
  if [ -z "${RUNPOD_API_KEY:-}" ]; then
    echo "error: --runpod needs your Runpod API key in \$RUNPOD_API_KEY." >&2
    echo "       create one at console.runpod.io -> Settings -> API Keys, then run:" >&2
    echo "       export RUNPOD_API_KEY=rpa_... && $0 --runpod" >&2
    exit 1
  fi
  BASE_URL="${AIPENTEST_BASE_URL:-https://api.runpod.ai/v2/${RUNPOD_ENDPOINT_ID}/openai/v1}"
  MODEL="${AIPENTEST_MODEL:-HauhauCS/Qwen3.6-35B-A3B-Uncensored-HauhauCS-Aggressive:Q4_K_M}"
  LMSTUDIO_KEY="$RUNPOD_API_KEY"
  MODE_DESC="Runpod serverless ($RUNPOD_ENDPOINT_ID)"
fi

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
export LMSTUDIO_KEY="${LMSTUDIO_KEY:-lmstudio}"   # local LM Studio ignores the value; --runpod set it to the Runpod key above

# With --runpod, warm the endpoint first: a cold worker pulls the ~21GB model
# (up to a few minutes), which would otherwise time out the agent's first call.
if [ "$RUNPOD" = 1 ]; then
  log "warming Runpod endpoint (first cold start pulls the model; up to ~3 min)..."
  warm_code="$(curl -s -o /dev/null -w '%{http_code}' --max-time 300 \
    "$BASE_URL/chat/completions" \
    -H "Authorization: Bearer $RUNPOD_API_KEY" -H 'Content-Type: application/json' \
    --data '{"model":"'"$MODEL"'","messages":[{"role":"user","content":"ok"}],"max_tokens":1}' || true)"
  if [ "$warm_code" = 200 ]; then
    log "endpoint warm (HTTP 200)"
  else
    log "warmup returned HTTP ${warm_code:-none} -- continuing; the first eval call will cold-start"
  fi
fi

log "running full pipeline: discover -> approve -> execute -> verify -> report (driver=$MODE_DESC, model=$MODEL)"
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
