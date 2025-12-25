#!/usr/bin/env bash
set -euo pipefail
HTTP_BASE="http://localhost:8080"

echo "[1] Trigger challenge"
HDRS=$(curl -sS -D - -o /dev/null "$HTTP_BASE/?input=%3Cscript%3Ealert(1)%3C/script%3E")
LOC=$(echo "$HDRS" | awk 'BEGIN{IGNORECASE=1} /^location:/ {sub(/^[^:]+:[[:space:]]*/,""); gsub(/\r/,""); gsub(/[[:space:]]+$/,""); print; exit}')
[ -n "$LOC" ] || { echo "No Location header found"; echo "$HDRS" | sed -n '1,60p'; exit 1; }
echo "  Location: $LOC"

# If Location points to the HTML page (/captcha/?...), call /captcha/generate instead
case "$LOC" in
  http://*|https://*) BASE="$(echo "$LOC" | awk -F/ '{print $1"//"$3}')" ;;
  /*) BASE="$HTTP_BASE" ;;
  *) BASE="$HTTP_BASE" ;;
esac
GEN_URL="$BASE/captcha/generate"

echo "[2] Generate CAPTCHA"
GEN=$(curl -sS "$GEN_URL" || true)
if [ -z "${GEN:-}" ] || ! echo "$GEN" | grep -q '"challenge_id"'; then
  echo "  proxy fetch failed, falling back to http://localhost:5000/generate"
  GEN=$(curl -sS "http://localhost:5000/generate")
fi
CID=$(echo "$GEN" | sed -n 's/.*"challenge_id"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p'); [ -n "$CID" ] || { echo "$GEN"; exit 1; }
echo "  challenge_id: $CID"
ANS=$(docker exec waf-redis redis-cli GET "captcha:$CID" | tr -d '\r'); echo "  answer: $ANS"
OK=$(curl -sS -X POST http://localhost:5000/validate -H 'Content-Type: application/json' -d "{\"challenge_id\":\"$CID\",\"response\":\"$ANS\"}")
TOK=$(echo "$OK" | sed -n 's/.*"token"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p'); [ -n "$TOK" ] || { echo "$OK"; exit 1; }
echo "  token: $TOK"

echo "[3] Replay with token (should ALLOW 200)"
curl -sS -D - -o /dev/null "$HTTP_BASE/?input=%3Cscript%3Ealert(1)%3C/script%3E&captcha_token=$TOK" | sed -n '1,20p'
