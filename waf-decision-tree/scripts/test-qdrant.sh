#!/usr/bin/env bash
set -Eeuo pipefail
echo "== Qdrant smoke =="
curl -fsS http://localhost:6333/healthz && echo "Qdrant healthy"
echo
echo "-- analyze (will upsert to Qdrant) --"
curl -sS -H 'Content-Type: application/json' \
  -d '{"ip":"203.0.113.77","method":"GET","path":"/login","user_agent":"sqlmap/1.7","content":"id=1 OR 1=1"}' \
  http://localhost:5001/analyze | tee /tmp/ti-analyze.json
echo; echo "-- similar (k=3) --"
curl -sS -H 'Content-Type: application/json' \
  -d '{"request":{"ip":"203.0.113.1","method":"GET","path":"/login","user_agent":"sqlmap","content":"UNION SELECT"},"limit":3}' \
  http://localhost:5001/similar | jq .
