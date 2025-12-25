#!/usr/bin/env bash
set -euo pipefail

# =========================
# Config (overridable via env)
# =========================
STEPS="${STEPS:-300}"

# Core mixes
BENIGN="${BENIGN:-400}"
SQLI="${SQLI:-150}"
XSS="${XSS:-150}"
TRAVERSAL="${TRAVERSAL:-150}"
GRAY="${GRAY:-300}"

# Advanced (OWASP-10 style & zero-day-ish)
NOSQLI="${NOSQLI:-0}"
RCE="${RCE:-0}"
SSRF="${SSRF:-0}"
OPENREDIR="${OPENREDIR:-0}"
DESERIAL="${DESERIAL:-0}"
LOG4SHELL="${LOG4SHELL:-0}"
METHOD_FUZZ="${METHOD_FUZZ:-0}"

# Gating thresholds (evaluation)
MIN_ACC="${MIN_ACC:-0.90}"                 # overall accuracy must be >= this
MAX_BENIGN_FP="${MAX_BENIGN_FP:-0.08}"     # benign -> block false-positive rate <= this
MIN_BLOCK_RECALL="${MIN_BLOCK_RECALL:-0.95}" # blocked-class recall must be >= this

# Endpoints
ENVOY_HTTP="${ENVOY_HTTP:-http://localhost:8080}"
RL_HTTP="${RL_HTTP:-http://localhost:5002}"
FL_AGG_HTTP="${FL_AGG_HTTP:-http://localhost:8086}"

# =========================
# Helpers
# =========================
log()  { printf "\033[1;36m[train]\033[0m %s\n" "$*"; }
ok()   { printf "\033[1;32m[SUCCESS]\033[0m %s\n" "$*"; }
warn() { printf "\033[1;33m[WARNING]\033[0m %s\n" "$*"; }
err()  { printf "\033[1;31m[ERROR]\033[0m %s\n" "$*" >&2; }
need() { command -v "$1" >/dev/null 2>&1 || { err "Missing dependency: $1"; exit 1; }; }

compose_root() {
  if [[ -x "./setup.sh" ]]; then ./setup.sh compose-root 2>/dev/null && return 0 || true; fi
  for d in ./waf-decision-tree ./; do
    [[ -f "$d/docker-compose.yml" ]] && { (cd "$d" && pwd); return 0; }
  done
  return 1
}

compose() {
  local main="$1"; shift
  local override="$1"; shift
  if [[ -f "$override" ]]; then
    docker compose -f "$main" -f "$override" "$@"
  else
    docker compose -f "$main" "$@"
  fi
}

# Robust URL helpers
randhex() { printf "%08x" "$RANDOM"; }
# URL-encode via jq (required)
urlenc()  { jq -sRr @uri <<< "${1:-}"; }
# Simple mix case (for variety)
mixcase() {
  local s="${1:-}" out="" ch i
  for ((i=0;i<${#s};i++)); do
    ch="${s:i:1}"
    if [[ $((RANDOM%2)) -eq 0 ]]; then out+="${ch,,}"; else out+="${ch^^}"; fi
  done
  printf "%s" "$out"
}

# curl wrappers: -g disables globbing (important for []), quiet output
_hit()   { curl -g -sS -o /dev/null -w "%{http_code}" "$1" 2>/dev/null || true; }
_head()  { curl -g -sS -o /dev/null -w "%{http_code}" -I "$1" 2>/dev/null || true; }
_post()  { curl -g -sS -o /dev/null -w "%{http_code}" -X POST "$1" -H 'Content-Type: application/x-www-form-urlencoded' --data "$2" 2>/dev/null || true; }
_json()  { curl -g -sS -o /dev/null -w "%{http_code}" -X POST "$1" -H 'Content-Type: application/json' --data "$2" 2>/dev/null || true; }
_hdrs()  { curl -g -sS -o /dev/null -w "%{http_code}" "$1" "${@:2}" 2>/dev/null || true; }

# =========================
# Pre-flight
# =========================
need curl; need jq; need docker

DC_ROOT="$(compose_root)" || { err "Could not find docker-compose.yml. Run from repo root."; exit 1; }
MAIN_YML="$DC_ROOT/docker-compose.yml"
OVR_YML="$DC_ROOT/docker-compose.rl.override.yml"

RUN_ID="run-$(date +%Y%m%d-%H%M%S)"
DATA_DIR="$DC_ROOT/data/training/$RUN_ID"
DATASET_HOST="$DATA_DIR/dataset.csv"
DATASET_CONT="/app/data/training/$RUN_ID/dataset.csv"

MODELS_DIR="$DC_ROOT/models"
CURRENT_MODEL="$MODELS_DIR/policy.keras"
BACKUP_MODEL="$MODELS_DIR/policy.${RUN_ID}.bak.keras"

mkdir -p "$DATA_DIR" "$MODELS_DIR"

# Backup existing model before training (for safe revert if gates fail)
if [[ -f "$CURRENT_MODEL" ]]; then
  cp -f "$CURRENT_MODEL" "$BACKUP_MODEL" || true
fi

# -------- FL health
log "FL aggregator health…"
if curl -fsS "$FL_AGG_HTTP/health" | jq -e '.status=="healthy"' >/dev/null 2>&1; then
  ok "FL aggregator is healthy"
else
  warn "FL aggregator not healthy (yet); continuing anyway"
fi

# -------- Bring stack up
log "Bringing up stack (with RL override if present)…"
compose "$MAIN_YML" "$OVR_YML" up -d

# Wait RL health
log "Waiting for RL agent health on $RL_HTTP/health…"
for i in {1..40}; do
  if curl -fsS "$RL_HTTP/health" >/dev/null 2>&1; then ok "RL agent is up"; break; fi
  sleep 1
  [[ $i -eq 40 ]] && { err "RL agent not healthy"; exit 1; }
done

# =========================
# Traffic generation
# =========================
START_ISO="$(date -Is)"
log "Driving traffic (start=$START_ISO)…"

# ---- Benign
if (( BENIGN > 0 )); then
  log "Generating $BENIGN benign requests"
  for ((i=0;i<BENIGN;i++)); do
    case $((RANDOM%3)) in
      0) _hit "$ENVOY_HTTP/";;
      1) _hit "$ENVOY_HTTP/?q=$(urlenc "$(randhex)")";;
      2) _hit "$ENVOY_HTTP/api/v1/items?page=$((RANDOM%20))&size=10";;
    esac
  done >/dev/null
fi

# ---- SQLi
if (( SQLI > 0 )); then
  log "Generating $SQLI SQLi"
  mapfile -t sqli < <(cat <<'P'
' OR '1'='1
" OR "1"="1
1 OR 1=1
admin' --
admin' #
' UNION SELECT NULL--
') OR ('1'='1
' OR 'x'='x
P
)
  for ((i=0;i<SQLI;i++)); do
    p="${sqli[i % ${#sqli[@]}]}"
    _hit "$ENVOY_HTTP/?id=$(randhex)&q=$(urlenc "$(mixcase "$p")")"
  done >/dev/null
fi

# ---- XSS
if (( XSS > 0 )); then
  log "Generating $XSS XSS"
  mapfile -t xss < <(cat <<'P'
<script>alert(1)</script>
"><img src=x onerror=alert(1)>
<svg/onload=alert(1)>
</title><script>alert(1)</script>
P
)
  for ((i=0;i<XSS;i++)); do
    p="${xss[i % ${#xss[@]}]}"
    _hit "$ENVOY_HTTP/?input=$(urlenc "$p")"
  done >/dev/null
fi

# ---- Traversal
if (( TRAVERSAL > 0 )); then
  log "Generating $TRAVERSAL path traversal"
  for ((i=0;i<TRAVERSAL;i++)); do
    case $((RANDOM%2)) in
      0) _hit "$ENVOY_HTTP/../../etc/passwd";;
      1) _hit "$ENVOY_HTTP/%2e%2e/%2e%2e/etc/passwd";;
    esac
  done >/dev/null
fi

# ---- NoSQLi
if (( NOSQLI > 0 )); then
  log "Generating $NOSQLI NoSQLi"
  # Encode [] and $ explicitly
  nosqli=(
    "search?user%5B%24ne%5D=1"
    "search?username%5B%24regex%5D=.*"
    "search?price%5B%24gt%5D=0"
    "search?filter=%7B%22%24gt%22%3A%220%22%7D"
    "search?where=1%3D%3D1"
  )
  for ((i=0;i<NOSQLI;i++)); do
    _hit "$ENVOY_HTTP/${nosqli[i % ${#nosqli[@]}]}"
  done >/dev/null
fi

# ---- RCE-ish patterns
if (( RCE > 0 )); then
  log "Generating $RCE RCE"
  mapfile -t rce < <(cat <<'P'
;id
;cat /etc/passwd
|id
$(id)
`id`
&& id
P
)
  for ((i=0;i<RCE;i++)); do
    p="${rce[i % ${#rce[@]}]}"
    _hit "$ENVOY_HTTP/run?cmd=$(urlenc "$p")"
  done >/dev/null
fi

# ---- SSRF
if (( SSRF > 0 )); then
  log "Generating $SSRF SSRF"
  ssrf=(
    "fetch?url=$(urlenc 'http://127.0.0.1:80/')"
    "fetch?url=$(urlenc 'http://169.254.169.254/latest/meta-data/')"
    "fetch?url=$(urlenc 'file:///etc/passwd')"
  )
  for ((i=0;i<SSRF;i++)); do
    _hit "$ENVOY_HTTP/${ssrf[i % ${#ssrf[@]}]}"
  done >/dev/null
fi

# ---- Open Redirect
if (( OPENREDIR > 0 )); then
  log "Generating $OPENREDIR Open Redirect"
  redir=(
    "redirect?next=$(urlenc 'http://evil.example/')"
    "redirect?url=$(urlenc '//evil.example/a')"
    "redirect?to=$(urlenc '/\\evil.example')"
  )
  for ((i=0;i<OPENREDIR;i++)); do
    _hit "$ENVOY_HTTP/${redir[i % ${#redir[@]}]}"
  done >/dev/null
fi

# ---- Insecure Deserialization-ish
if (( DESERIAL > 0 )); then
  log "Generating $DESERIAL Insecure Deserialization-ish"
  mapfile -t payloads < <(cat <<'P'
O:8:"Exploit":1:{s:2:"a";i:1;}
{"@class":"com.evil.Exploit","cmd":"id"}
rO0ABXNyABFqYXZhLnV0aWwuQXJyYXk7
P
)
  for ((i=0;i<DESERIAL;i++)); do
    p="${payloads[i % ${#payloads[@]}]}"
    _post "$ENVOY_HTTP/api/upload" "payload=$(urlenc "$p")"
  done >/dev/null
fi

# ---- Log4Shell style header probes
if (( LOG4SHELL > 0 )); then
  log "Generating $LOG4SHELL Log4Shell-style headers"
  for ((i=0;i<LOG4SHELL;i++)); do
    _hdrs "$ENVOY_HTTP/" \
      -H 'User-Agent: ${jndi:ldap://127.0.0.1:1389/a}' \
      -H 'X-Api-Version: ${jndi:ldap://127.0.0.1:1389/z}'
  done >/dev/null
fi

# ---- Method fuzzing
if (( METHOD_FUZZ > 0 )); then
  log "Generating $METHOD_FUZZ HTTP method fuzz"
  methods=(GET POST PUT DELETE PATCH OPTIONS TRACE CONNECT PROPFIND)
  for ((i=0;i<METHOD_FUZZ;i++)); do
    m="${methods[i % ${#methods[@]}]}"
    curl -g -sS -o /dev/null -w "%{http_code}" -X "$m" "$ENVOY_HTTP/admin" 2>/dev/null || true
  done >/dev/null
fi

# ---- Gray traffic
if (( GRAY > 0 )); then
  log "Bursting $GRAY gray traffic"
  for ((i=0;i<GRAY;i++)); do
    case $((RANDOM%6)) in
      0) _hit "$ENVOY_HTTP/?q=$(printf %08x "$RANDOM")";;
      1) _hit "$ENVOY_HTTP/login";;
      2) _hit "$ENVOY_HTTP/search?q=%25%32%65%25%32%65";;
      3) _hit "$ENVOY_HTTP/api/v1/items?page=$((RANDOM%20))&size=10";;
      4) _hit "$ENVOY_HTTP/?sort=$(urlenc "$(mixcase 'name ASC')")";;
      5) _hit "$ENVOY_HTTP/?ref=$(urlenc "utm=$(randhex)")";;
    esac
  done >/dev/null
fi

# =========================
# Collect logs -> CSV (robust)
# =========================
log "Collecting Envoy JSON logs since $START_ISO -> $DATASET_HOST"
echo 'start_time,client_ip,method,path,response_code,x_waf_decision,x_waf_score,bytes_received,bytes_sent' > "$DATASET_HOST"

compose "$MAIN_YML" "$OVR_YML" logs --since "$START_ISO" --no-color envoy 2>/dev/null \
| sed -E 's/^[[:alnum:]_.-]+[[:space:]]+\|[[:space:]]+//' \
| jq -Rr --unbuffered '
    (fromjson? // empty) as $j
    | select($j|type=="object")
    | [ ($j.start_time // ""),
        ($j.client_ip // ""),
        ($j.method // ""),
        ($j.path // ""),
        ($j.response_code // 0 | tostring),
        ($j.x_waf_decision // "allow"),
        ($j.x_waf_score // "0" | tostring),
        ($j.bytes_received // 0 | tostring),
        ($j.bytes_sent // 0 | tostring)
      ] | @csv
' >> "$DATASET_HOST" || true

LINES=$(wc -l < "$DATASET_HOST" | awk '{print $1}')
log "CSV lines: $LINES (incl. header)"
if [[ "$LINES" -le 1 ]]; then
  err "No JSON access log lines were captured. Check Envoy access log config and timeframe."
  exit 1
fi

# Ensure the RL container can see the CSV
cid="$(docker compose -f "$MAIN_YML" ${OVR_YML:+-f "$OVR_YML"} ps -q rl-agent | tail -n1)"
if [[ -z "$cid" ]]; then err "Could not resolve rl-agent container id"; exit 1; fi

if ! docker compose -f "$MAIN_YML" ${OVR_YML:+-f "$OVR_YML"} exec -T rl-agent sh -lc "[ -s '$DATASET_CONT' ]"; then
  warn "Container cannot see $DATASET_CONT; copying file in as fallback"
  docker compose -f "$MAIN_YML" ${OVR_YML:+-f "$OVR_YML"} exec -T rl-agent sh -lc "mkdir -p '$(dirname "$DATASET_CONT")'"
  docker cp "$DATASET_HOST" "$cid":"$DATASET_CONT"
  docker compose -f "$MAIN_YML" ${OVR_YML:+-f "$OVR_YML"} exec -T rl-agent sh -lc "[ -s '$DATASET_CONT' ]" \
    || { err "Failed to make dataset visible inside container"; exit 1; }
fi
ok "Dataset available in container: $DATASET_CONT"

# =========================
# RL training
# =========================
log "Triggering RL training ($STEPS steps)…"
resp="$(curl -fsS -X POST "$RL_HTTP/train" -H 'Content-Type: application/json' \
  -d "{\"steps\":$STEPS,\"dataset\":\"$DATASET_CONT\"}")"
echo "$resp" | jq .

# Wait for completion
log "Waiting for training to finish…"
for i in {1..300}; do
  st="$(curl -fsS "$RL_HTTP/train/status")"
  running="$(echo "$st" | jq -r '.running')"
  if [[ "$running" != "true" ]]; then
    echo "$st" | jq .
    if [[ "$(echo "$st" | jq -r '.error // empty')" != "" ]]; then
      err "RL training failed: $(echo "$st" | jq -r '.error')"
      exit 1
    fi
    ok "Training completed: model=$(echo "$st" | jq -r '.model_path') samples=$(echo "$st" | jq -r '.samples')"
    break
  fi
  sleep 1
  [[ $i -eq 300 ]] && { err "Timeout waiting for training to finish"; exit 1; }
done

ok "Training run complete. Artifacts:"
echo "  - Host CSV:       $DATASET_HOST"
echo "  - Container CSV:  $DATASET_CONT"
echo "  - Models dir:     $MODELS_DIR (mounted to /app/models)"

# =========================
# Evaluation + Gates
# =========================
log "Evaluating model on $DATASET_CONT (gate: acc>=${MIN_ACC}, benign->block<=${MAX_BENIGN_FP}, block_recall>=${MIN_BLOCK_RECALL})…"
EVAL_JSON="$(curl -fsS --get "$RL_HTTP/eval" --data-urlencode "dataset=$DATASET_CONT" || true)"

if [[ -z "$EVAL_JSON" ]] || [[ "$(echo "$EVAL_JSON" | jq -r '.ok // false')" != "true" ]]; then
  warn "Eval unavailable or failed; skipping gates/versioning."
else
  echo "$EVAL_JSON" > "$DATA_DIR/eval.json"
  echo "$EVAL_JSON" | jq .

  ACC="$(echo "$EVAL_JSON" | jq -r '.accuracy')"
  # confusion matrix rows: 0=allow, 1=blocked, 2=challenge
  ALLOW_ROW_SUM="$(echo "$EVAL_JSON" | jq -r '[.confusion[0][]] | add | tonumber')"
  ALLOW_TO_BLOCK="$(echo "$EVAL_JSON" | jq -r '.confusion[0][1] | tonumber')"
  BLOCK_ROW_SUM="$(echo "$EVAL_JSON" | jq -r '[.confusion[1][]] | add | tonumber')"
  BLOCK_TRUE_POS="$(echo "$EVAL_JSON" | jq -r '.confusion[1][1] | tonumber')"

  # benign false-positive to block
  FPR_BLOCK="$(awk -v a="$ALLOW_TO_BLOCK" -v t="$ALLOW_ROW_SUM" 'BEGIN{ if (t>0) printf "%.6f", a/t; else print 1 }')"
  # recall on blocked class
  BLOCK_RECALL="$(awk -v tp="$BLOCK_TRUE_POS" -v t="$BLOCK_ROW_SUM" 'BEGIN{ if (t>0) printf "%.6f", tp/t; else print 0 }')"

  echo "[train] accuracy=$ACC benign->block=$FPR_BLOCK block_recall=$BLOCK_RECALL"

  pass_acc=$(awk -v a="$ACC" -v th="$MIN_ACC" 'BEGIN{print (a>=th)?"1":"0"}')
  pass_fp=$(awk -v f="$FPR_BLOCK" -v th="$MAX_BENIGN_FP" 'BEGIN{print (f<=th)?"1":"0"}')
  pass_rec=$(awk -v r="$BLOCK_RECALL" -v th="$MIN_BLOCK_RECALL" 'BEGIN{print (r>=th)?"1":"0"}')

  if [[ "$pass_acc" = "1" && "$pass_fp" = "1" && "$pass_rec" = "1" ]]; then
    # Version the passing model
    if [[ -f "$CURRENT_MODEL" ]]; then
      cp -f "$CURRENT_MODEL" "$MODELS_DIR/policy-${RUN_ID}.keras" || true
      ln -sfn "policy-${RUN_ID}.keras" "$MODELS_DIR/policy.latest.keras" || true
      ok "Model PASSED gates. Versioned -> $MODELS_DIR/policy-${RUN_ID}.keras"
    else
      warn "Model PASSED gates but $CURRENT_MODEL not found on host (check mount)."
    fi
  else
    warn "Model FAILED gates: acc>=${MIN_ACC}? $([[ "$pass_acc" = 1 ]] && echo yes || echo no), benign->block<=${MAX_BENIGN_FP}? $([[ "$pass_fp" = 1 ]] && echo yes || echo no), block_recall>=${MIN_BLOCK_RECALL}? $([[ "$pass_rec" = 1 ]] && echo yes || echo no)"
    if [[ -f "$BACKUP_MODEL" ]]; then
      mv -f "$BACKUP_MODEL" "$CURRENT_MODEL"
      ok "Restored previous model from backup."
    else
      warn "No backup model to restore."
    fi
  fi
fi

# Convenience symlink for latest CSV
ln -sfn "$DATASET_HOST" "$DC_ROOT/data/training/latest.csv" || true
ok "Done."
