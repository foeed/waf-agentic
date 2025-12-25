#!/usr/bin/env bash
set -Eeuo pipefail

# --------------------
# Config (overridable)
# --------------------
CAPTCHA="${CAPTCHA:-http://localhost:5000}"
RL="${RL:-http://localhost:5002}"
TI="${TI:-http://localhost:5001}"
REDIS_CTR="${REDIS_CTR:-waf-redis}"   # docker container name

need() { command -v "$1" >/dev/null || { echo "Missing: $1" >&2; exit 1; }; }
need curl; need jq

banner(){ echo; echo "==== $* ===="; }

http_json() {  # $1=method $2=url [$3=json]
  local m="$1" u="$2" d="${3:-}"
  if [[ -n "$d" ]]; then
    curl -fsS -H 'Content-Type: application/json' -X "$m" "$u" -d "$d"
  else
    curl -fsS -X "$m" "$u"
  fi
}

assert_true() { # $1=jq expr $2=json
  local expr="$1" js="$2"
  jq -e "$expr" >/dev/null <<<"$js" || { echo "Assertion failed: $expr on: $js" >&2; exit 1; }
}

# --------------------
# Health checks
# --------------------
banner "Health checks"
h_fl=$(http_json GET "http://localhost:8086/health" | jq -c .)
echo "FL aggregator: $h_fl"
assert_true '.status=="healthy"' "$h_fl"

h_rl=$(http_json GET "$RL/health" | jq -c .)
echo "RL agent:      $h_rl"
assert_true '.status=="healthy"' "$h_rl"

# --------------------
# CAPTCHA flow
# --------------------
banner "CAPTCHA: /generate → wrong → correct → verify_token"

gen=$(http_json GET "$CAPTCHA/generate")
challenge_id=$(jq -r '.challenge_id' <<<"$gen")
[[ -n "$challenge_id" && "$challenge_id" != "null" ]] || { echo "no challenge_id" >&2; exit 1; }
echo "challenge_id: $challenge_id"

# Intentionally wrong answer (expect 400). Don't fail the script on this one:
set +e
curl -sS -o /dev/null -w "wrong-validate HTTP %{http_code}\n" -H 'Content-Type: application/json' \
  -X POST "$CAPTCHA/validate" \
  -d "{\"challenge_id\":\"$challenge_id\",\"response\":\"WRONG\"}"
set -e

# Read the true answer from Redis
answer=$(docker exec "$REDIS_CTR" redis-cli GET "captcha:$challenge_id" | tr -d '\r')
echo "captcha answer: $answer"

ok_json=$(http_json POST "$CAPTCHA/validate" "{\"challenge_id\":\"$challenge_id\",\"response\":\"$answer\"}")
token=$(jq -r '.token' <<<"$ok_json")
[[ -n "$token" && "$token" != "null" ]] || { echo "no token" >&2; exit 1; }
echo "token: $token"

ver=$(http_json POST "$CAPTCHA/verify_token" "{\"token\":\"$token\"}")
echo "verify_token: $ver"
assert_true '.success==true' "$ver"

# --------------------
# RL decide/feedback/save
# --------------------
banner "RL Agent: /decide → /feedback → /save_model"

req='{
  "request_id":"req-123",
  "threat_score":0.6,
  "path":"/login",
  "content":"<script>alert(1)</script>",
  "request_rate":12,
  "is_authenticated":false,
  "ip_reputation":0.7,
  "has_captcha_token":false,
  "previous_violations":2,
  "session_age":120
}'
dec=$(http_json POST "$RL/decide" "$req")
echo "$dec" | jq .
assert_true '.success==true' "$dec"
decision_id=$(jq -r '.decision_id' <<<"$dec")

# Send a trio of feedback signals (these are just exercising the endpoint)
http_json POST "$RL/feedback" "{\"decision_id\":\"$decision_id\",\"feedback\":{\"true_positive\":true}}" >/dev/null
http_json POST "$RL/feedback" "{\"decision_id\":\"$decision_id\",\"feedback\":{\"false_positive\":true}}" >/dev/null
http_json POST "$RL/feedback" "{\"decision_id\":\"$decision_id\",\"feedback\":{\"false_negative\":true}}" >/dev/null

# Persist model checkpoint (optional endpoint in your build)
if http_json POST "$RL/save_model" >/dev/null 2>&1; then
  echo "model saved"
else
  echo "save_model not available (skipped)"
fi

# --------------------
# Threat-Intel sample
# --------------------
banner "Threat-Intel: /analyze SQLi payload"

ti_req='{
  "ip":"8.8.8.8",
  "method":"GET",
  "path":"/?q=1%27%20OR%20%271%27=%271",
  "user_agent":"sqlmap/1.7",
  "content":"union select password from users"
}'
an=$(http_json POST "http://localhost:5001/analyze" "$ti_req")
echo "$an" | jq .
assert_true '.success==true' "$an"

echo; echo "All checks passed."
