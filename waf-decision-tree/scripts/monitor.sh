#!/usr/bin/env bash
set -euo pipefail

BLUE='\033[0;34m'
GREEN='\033[0;32m'
RED='\033[0;31m'
NC='\033[0m'

header() {
  echo -e "${BLUE}WAF Monitoring Dashboard${NC}"
  echo "========================"
  echo
  echo "Quick links:"
  echo "  • Envoy Admin   : http://localhost:9901"
  echo "  • Grafana       : http://localhost:3000 (admin/coraza123)"
  echo "  • Prometheus    : http://localhost:9090"
  echo "  • Kibana        : http://localhost:5601"
  echo "  • Qdrant        : http://localhost:6333"
  echo
  echo "Health checks:"
}

ok()   { echo -e "  ${GREEN}✓${NC} $1"; }
fail() { echo -e "  ${RED}✗${NC} $1"; }

probe() {
  local name="$1" url="$2"
  if curl -fsS -m 5 "$url" >/dev/null 2>&1; then
    ok "$name ($url)"
  else
    fail "$name ($url)"
  fi
}

header

# Core data plane
probe "Envoy (readiness)"          "http://localhost:9901/ready"

# Protected app path works (through Envoy HTTP)
probe "Backend via Envoy (/)"      "http://localhost:8080/"

# Internal services
probe "CAPTCHA service"            "http://localhost:5000/health"
probe "Threat Intelligence"        "http://localhost:5001/health"
probe "RL Agent"                   "http://localhost:5002/health"

# Observability
probe "Prometheus (ready)"         "http://localhost:9090/-/ready"
probe "Grafana API health"         "http://localhost:3000/api/health"
probe "Kibana status"              "http://localhost:5601/api/status"
probe "Qdrant health"              "http://localhost:6333/healthz"

echo
echo "Done."
