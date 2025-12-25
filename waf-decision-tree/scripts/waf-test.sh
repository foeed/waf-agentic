#!/usr/bin/env bash
set -Eeuo pipefail

RED='\033[0;31m'; GREEN='\033[0;32m'; BLUE='\033[0;34m'; NC='\033[0m'
HTTP_BASE=http://localhost:8080
HTTPS_BASE=https://localhost:8443

CURL_BASE=(curl -sS --ipv4 --connect-timeout 3 --max-time 8 --http1.1 -g)
CURL_TLS=(-k)
CURL_PATHASIS=(--path-as-is)

echo -e "${BLUE}WAF End-to-End Test Suite (minimal)${NC}"
echo "===================================================="

_health(){ local name="$1" url="$2"; echo "[probe] $name -> $url";
  if "${CURL_BASE[@]}" "$url" >/dev/null; then echo "PASS $name"; else echo "FAIL $name"; fi; }

_health "Envoy readiness" "http://localhost:9901/ready"
_health "Backend via Envoy (/)" "$HTTP_BASE/"
_health "CAPTCHA service" "http://localhost:5000/health"
_health "Threat Intelligence" "http://localhost:5001/health"
_health "RL Agent" "http://localhost:5002/health"
_health "Prometheus ready" "http://localhost:9090/-/ready"
_health "Grafana health" "http://localhost:3000/api/health"
_health "Kibana status" "http://localhost:5601/api/status"
_health "Qdrant health" "http://localhost:6333/healthz"

parse_code(){ grep -m1 -E '^HTTP/[0-9.]+\s+[0-9]{3}' "$1" | awk '{print $2}' | tr -d '\r'; }
parse_dec(){  grep -i -m1 '^x-waf-decision:' "$1" | awk -F': *' '{print tolower($2)}' | tr -d '\r'; }
parse_score(){ grep -i -m1 '^x-waf-score:' "$1"    | awk -F': *' '{print $2}'         | tr -d '\r'; }
parse_loc(){   grep -i -m1 '^location:' "$1"        | sed -E 's/^[^:]+:[[:space:]]*//; s/\r$//' ; }

echo; echo "[HTTP tests]"
_run(){
  local name="$1" url="$2" expect_code="$3" expect_dec="$4"; shift 4
  local extra=( "$@" )
  local H; H=$(mktemp)
  "${CURL_BASE[@]}" "${extra[@]}" -D "$H" -o /dev/null "$url" || true
  local code dec score loc
  code=$(parse_code "$H"); dec=$(parse_dec "$H"); score=$(parse_score "$H"); loc=$(parse_loc "$H" || true)
  echo "[test] $name -> $url"
  echo "  -> HTTP ${code:-0} | decision=${dec:-n/a} | score=${score:-0.00}${loc:+ | location=$loc}"
  if [ "${code:-0}" = "$expect_code" ] && [ "${dec:-n/a}" = "$expect_dec" ]; then
    echo "PASS $name"
  else
    echo -e "${RED}FAIL $name (expected $expect_code + $expect_dec)${NC}"
    echo "---- headers ----"; cat "$H"; echo "-----------------"
  fi
  rm -f "$H"
}

_run "ALLOW /"               "$HTTP_BASE/"                                   "200" "allow"
_run "BLOCK SQLi (query)"    "$HTTP_BASE/?id=1%27%20OR%20%271%27=%271"      "403" "blocked"
_run "CHALLENGE XSS (query)" "$HTTP_BASE/?input=%3Cscript%3Ealert(1)%3C/script%3E" "307" "challenge"
_run "BLOCK traversal"       "$HTTP_BASE/../../etc/passwd"                  "403" "blocked" "${CURL_PATHASIS[@]}"
_run "MONITOR suspicious UA" "$HTTP_BASE/"                                   "200" "monitor" -H 'User-Agent: sqlmap'

# HTTP body SQLi
H=$(mktemp)
"${CURL_BASE[@]}" -X POST -H 'Content-Type: application/x-www-form-urlencoded' \
  --data "username=admin&password=' OR 1=1--" -D "$H" -o /dev/null "$HTTP_BASE/login" || true
code=$(parse_code "$H"); dec=$(parse_dec "$H")
echo "[test] BLOCK SQLi (body) -> $HTTP_BASE/login"
echo "  -> HTTP ${code:-0} | decision=${dec:-n/a}"
[ "${code:-0}" = "403" ] && [ "${dec:-n/a}" = "blocked" ] && echo "PASS BLOCK SQLi (body)" || { echo -e "${RED}FAIL BLOCK SQLi (body)${NC}"; cat "$H"; }
rm -f "$H"

echo; echo "[HTTPS tests]"
_run "HTTPS ALLOW /"         "$HTTPS_BASE/"                                 "200" "allow"   "${CURL_TLS[@]}"
_run "HTTPS BLOCK traversal" "$HTTPS_BASE/../../etc/passwd"                 "403" "blocked" "${CURL_TLS[@]}" "${CURL_PATHASIS[@]}"

echo; echo "[Rate burst]"
for i in {1..150}; do "${CURL_BASE[@]}" "$HTTP_BASE/" >/dev/null || true & done; wait
echo "PASS Burst completed"

echo; echo "Summary"
echo "===================================================="
echo "Done."
