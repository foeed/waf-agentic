#!/bin/bash

###############################################################################
# COMPLETE WAF DECISION TREE SETUP SCRIPT
# Implements: Client → Envoy → WASM → Decision Tree → Allow/Challenge/Block
###############################################################################

set -e

# Color codes for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m' # No Color

# Configuration
PROJECT_NAME="waf-decision-tree"
PROJECT_DIR="$(pwd)/${PROJECT_NAME}"
DOCKER_NETWORK="${PROJECT_NAME}-network"

# Version configurations
ENVOY_VERSION="v1.28.0"
GOLANG_VERSION="1.21"
PYTHON_VERSION="3.11"
NODE_VERSION="20"
RUST_VERSION="1.75.0"

# Service ports
ENVOY_HTTP_PORT=8080
ENVOY_HTTPS_PORT=8443
ENVOY_ADMIN_PORT=9901
CAPTCHA_SERVICE_PORT=5000
THREAT_INTEL_PORT=5001
RL_AGENT_PORT=5002
GRAFANA_PORT=3000
PROMETHEUS_PORT=9090
ELASTICSEARCH_PORT=9200
KIBANA_PORT=5601
QDRANT_PORT=6333

# Compose shim: supports both "docker-compose" and "docker compose"
COMPOSE_CMD=""
check_compose() {
  if docker compose version &>/dev/null; then
    COMPOSE_CMD="docker compose"; return 0
  fi
  if command -v docker-compose &>/dev/null; then
    COMPOSE_CMD="docker-compose"; 
    log_warning "Using legacy docker-compose v1; consider installing 'docker compose' plugin to avoid known bugs."
    return 0
  fi
  return 1
}



ensure_compose() {
  # If COMPOSE_CMD is empty, (re)detect it now
  if [ -z "${COMPOSE_CMD:-}" ]; then
    if command -v docker-compose &>/dev/null; then
      COMPOSE_CMD="docker-compose"
    elif docker compose version &>/dev/null; then
      COMPOSE_CMD="docker compose"
    else
      log_error "Docker Compose is not installed (neither docker-compose nor docker compose found)."
    fi
  fi
}
###############################################################################
# HELPER FUNCTIONS
###############################################################################

log_info() {
    echo -e "${BLUE}[INFO]${NC} $1"
}

log_success() {
    echo -e "${GREEN}[SUCCESS]${NC} $1"
}

log_warning() {
    echo -e "${YELLOW}[WARNING]${NC} $1"
}

log_error() {
    echo -e "${RED}[ERROR]${NC} $1"
    exit 1
}

check_command() {
    if ! command -v $1 &> /dev/null; then
        log_error "$1 is not installed. Please install it first."
    fi
}

create_directory() {
    mkdir -p "$1"
    log_info "Created directory: $1"
}

compose() {
  local base="${PROJECT_DIR}/waf-decision-tree/docker-compose.yml"
  local ovrd="${PROJECT_DIR}/waf-decision-tree/docker-compose.rl-override.yml"
  if [[ -f "$ovrd" ]]; then
    docker compose -f "$base" -f "$ovrd" "$@"
  else
    docker compose -f "$base" "$@"
  fi
}




restart_envoy() {
  log_info "Restarting Envoy (force recreate)…"
  validate_envoy
  compose build envoy
  docker rm -f waf-envoy >/dev/null 2>&1 || true
  docker image rm -f waf-decision-tree_envoy:latest >/dev/null 2>&1 || true
  compose up -d --no-deps --force-recreate --renew-anon-volumes envoy
  sleep 2
  if ! docker ps --format '{{.Names}} {{.Status}}' | grep -q '^waf-envoy .*Up'; then
    log_warning "Envoy still not Up; recent logs:"
    compose logs --tail=200 envoy || true
  fi
}


refresh_wasm() {
  log_info "Refreshing WASM source and rebuilding..."
  setup_wasm_filter
  build_wasm
}

 
validate_envoy() {
  log_info "Validating Envoy config & assets…"

  [ -s "${PROJECT_DIR}/envoy/envoy.yaml" ] || log_error "Missing envoy.yaml"
  [ -f "${PROJECT_DIR}/wasm-filter/decision_tree.wasm" ] || log_error "WASM must be a file: ${PROJECT_DIR}/wasm-filter/decision_tree.wasm"
  [ -s "${PROJECT_DIR}/certs/server.crt" ] || log_error "Missing TLS cert: ${PROJECT_DIR}/certs/server.crt"
  [ -s "${PROJECT_DIR}/certs/server.key" ] || log_error "Missing TLS key: ${PROJECT_DIR}/certs/server.key"

  # Preflight visibility
  docker run --rm --user 0:0 \
    -v "${PROJECT_DIR}/certs:/etc/envoy/certs:ro" \
    -v "${PROJECT_DIR}/wasm-filter/decision_tree.wasm:/etc/envoy/wasm/decision_tree.wasm:ro" \
    envoyproxy/envoy:contrib-v1.28.0 \
    sh -lc 'ls -l /etc/envoy/certs && ls -l /etc/envoy/wasm || true'

  docker run --rm --user 0:0 \
    -v "${PROJECT_DIR}/envoy/envoy.yaml:/etc/envoy/envoy.yaml:ro" \
    -v "${PROJECT_DIR}/certs:/etc/envoy/certs:ro" \
    -v "${PROJECT_DIR}/wasm-filter/decision_tree.wasm:/etc/envoy/wasm/decision_tree.wasm:ro" \
    envoyproxy/envoy:contrib-v1.28.0 \
    /usr/local/bin/envoy --mode validate -c /etc/envoy/envoy.yaml

  log_success "Envoy config is valid"
}



ensure_wasm_path_ok() {
  cd "${PROJECT_DIR}/wasm-filter" || exit 1
  if [ -d "decision_tree.wasm" ]; then
    log_warning "Found directory at wasm-filter/decision_tree.wasm; removing so we can write the WASM file."
    rm -rf decision_tree.wasm
  fi
}


# Return the docker network name where elasticsearch lives (fallback to waf-network)
get_es_network() {
  local net
  net="$(docker inspect -f '{{range $k,$v := .NetworkSettings.Networks}}{{printf "%s" $k}}{{end}}' waf-elasticsearch 2>/dev/null || true)"
  [ -n "$net" ] || net="waf-network"
  echo "$net"
}


nuke_service() {
  local svc="${1:?usage: nuke-service <service-name>}"
  log_info "Force-removing stray containers for: $svc"
  # Remove any container that ends with _<svc> or equals <svc>
  docker rm -f $(docker ps -aq --filter "name=_${svc}$|^${svc}$") 2>/dev/null || true
  compose rm -sf "${svc}" || true
  compose up -d "${svc}"
  health_checks
}


qdrant_tune() {
  log_info "Tuning Qdrant collection (HNSW + payload indexes) inside TI container…"
  compose up -d threat-intelligence qdrant

  docker exec -i waf-threat-intel python - <<'PY'
import os
from qdrant_client import QdrantClient
from qdrant_client.http.models import VectorParams, Distance, HnswConfigDiff, PayloadSchemaType

# Try to import PayloadIndexParams (newer clients); if not found, fall back to old style
try:
    from qdrant_client.http.models import PayloadIndexParams
except Exception:
    PayloadIndexParams = None

COL = os.getenv("QDRANT_COLLECTION", "waf_requests_v1")
HOST = os.getenv("QDRANT_HOST", "qdrant")
PORT = int(os.getenv("QDRANT_PORT", "6333"))

qc = QdrantClient(host=HOST, port=PORT, timeout=5.0)

# ensure collection + HNSW tuning
cols = {c.name for c in qc.get_collections().collections}
if COL not in cols:
    qc.recreate_collection(
        collection_name=COL,
        vectors_config=VectorParams(size=10, distance=Distance.COSINE),
        hnsw_config=HnswConfigDiff(m=32, ef_construct=128)
    )
else:
    qc.update_collection(COL, hnsw_config=HnswConfigDiff(m=32, ef_construct=128))

def ensure_index(field, typ):
    try:
        if PayloadIndexParams is not None:
            schema = PayloadIndexParams(schema=typ)
            qc.create_payload_index(collection_name=COL, field_name=field, field_schema=schema)
        else:
            # older clients accept the enum directly
            qc.create_payload_index(collection_name=COL, field_name=field, field_schema=typ)
    except Exception:
        # index probably exists or type unsupported in this client—ignore
        pass

# Always useful
ensure_index("decision", PayloadSchemaType.KEYWORD)
ensure_index("threat_score", PayloadSchemaType.FLOAT)

# Datetime index is only supported in newer server/clients; try if available
if hasattr(PayloadSchemaType, "DATETIME"):
    ensure_index("ts", PayloadSchemaType.DATETIME)

print("ok")
PY

  if [ $? -eq 0 ]; then
    log_success "Qdrant tuned"
  else
    log_warning "Qdrant tuning script failed (but collection likely still usable)"
  fi
}



ti_enable_similarity_boost() {
  log_info "Enabling TI similarity-boost logic…"
  sed -i 's/^from flask import Flask, request, jsonify$/from flask import Flask, request, jsonify\nimport statistics/g' "${PROJECT_DIR}/services/threat-intelligence/app.py" || true

  # add helper if missing
  grep -q "def _similarity_boost(" "${PROJECT_DIR}/services/threat-intelligence/app.py" || cat >> "${PROJECT_DIR}/services/threat-intelligence/app.py" <<'PY'

def _similarity_boost(vec, limit=5, min_sim=0.70, max_boost=0.30):
    """Look up neighbors; if most are prior BLOCKs and similarity high, return boost amount."""
    try:
        res = qclient.search(
            collection_name=QDRANT_COLLECTION,
            query_vector=vec,
            limit=limit,
            with_payload=True
        )
        if not res: return 0.0
        sims = []
        blocks = 0
        for p in res:
            sims.append(float(p.score))
            if (p.payload or {}).get("decision") == "BLOCK":
                blocks += 1
        if not sims: return 0.0
        sim = statistics.median(sims)
        ratio_block = blocks / max(1, len(res))
        if sim >= min_sim and ratio_block >= 0.6:
            # scale boost by similarity and block ratio, cap at max_boost
            return min(max_boost, (sim - min_sim) * 0.75 + (ratio_block - 0.6) * 0.5)
        return 0.0
    except Exception:
        return 0.0
PY

  # inject call in analyze_request (before recommend)
  # place after: vec = ti.featurize({**data, "threat_score": score})
  sed -i 's/\(vec = ti\.featurize({\*\*data, "threat_score": score})\)/\1\n        if os.getenv("QDRANT_SIM_BOOST","0") == "1":\n            b = _similarity_boost(vec, limit=int(os.getenv("QDRANT_SIM_K","5")), min_sim=float(os.getenv("QDRANT_SIM_THRESH","0.70")), max_boost=float(os.getenv("QDRANT_SIM_MAXBOOST","0.30")))\n            if b > 0:\n                score = min(1.0, score + b)\n/' "${PROJECT_DIR}/services/threat-intelligence/app.py"

  log_success "Similarity boost hooked into TI"
  log_info "Rebuilding TI…"
  compose build threat-intelligence
  compose up -d threat-intelligence
  log_success "TI rebuilt"
}

qdrant_retention() {
  local days="${1:-30}"
  log_info "Pruning Qdrant points older than ${days}d inside TI container…"

  # Ensure TI & Qdrant are up
  compose up -d threat-intelligence qdrant

  # Run cleanup inside the TI container (has qdrant-client)
  docker exec -e RETENTION_DAYS="${days}" -i waf-threat-intel python - <<'PY'
import os, datetime as dt
from qdrant_client import QdrantClient
from qdrant_client.http import models as m

COL  = os.getenv("QDRANT_COLLECTION","waf_requests_v1")
HOST = os.getenv("QDRANT_HOST","qdrant")
PORT = int(os.getenv("QDRANT_PORT","6333"))
DAYS = int(os.getenv("RETENTION_DAYS","30"))

qc = QdrantClient(host=HOST, port=PORT, timeout=5.0)
cut_iso = (dt.datetime.utcnow() - dt.timedelta(days=DAYS)).isoformat()

# Try server-side filtered delete; fall back to manual scroll if client/server is older.
flt = {"must":[{"key":"ts","range":{"lt":cut_iso}}]}
try:
    qc.delete(collection_name=COL, points_selector={"filter": flt})
    print("ok: filtered delete")
except Exception as e:
    print(f"fallback: {e}")
    offset = None
    total = 0
    while True:
        points, offset = qc.scroll(collection_name=COL, limit=256, with_payload=True, offset=offset)
        to_del = [p.id for p in points if (p.payload or {}).get("ts","") < cut_iso]
        if to_del:
            qc.delete(collection_name=COL, points_selector=to_del)
            total += len(to_del)
        if not offset: break
    print(f"ok: scrolled delete {total} points")
PY

  if [ $? -eq 0 ]; then
    log_success "Retention sweep done"
  else
    log_warning "Retention sweep failed"
  fi
}

qdrant_snapshot() {
  local col="${1:-waf_requests_v1}"
  log_info "Creating snapshot for ${col}…"
  curl -fsS -X POST "http://localhost:6333/collections/${col}/snapshots" -H 'Content-Type: application/json' -d '{}' | jq .
}

elk_patch_envoy_accesslog() {
  log_info "Patching Envoy for JSON access logs to stdout…"

  local f="${PROJECT_DIR}/envoy/envoy.yaml"

  # Insert access_log under every HttpConnectionManager that lacks it
  # (idempotent: if found, we won't duplicate)
  if ! grep -q 'StdoutAccessLog' "$f"; then
    # Add access_log to both listeners' HttpConnectionManager blocks
    # We match by the line with "HttpConnectionManager" and append after route_config/http_filters
    perl -0777 -pe '
      s/(HttpConnectionManager\n\s+stat_prefix: ingress_http[\s\S]*?http_filters:\n(?:[\s\S]*?)- name: envoy.filters.http.router[\s\S]*?Router\n)/$1\ \ \ \ \ \ access_log:\n\ \ \ \ \ \ - name: envoy.access_loggers.stdout\n\ \ \ \ \ \ \ \ typed_config:\n\ \ \ \ \ \ \ \ \ \ "@type": type.googleapis.com\/envoy.extensions.access_loggers.stream.v3.StdoutAccessLog\n\ \ \ \ \ \ \ \ \ \ log_format:\n\ \ \ \ \ \ \ \ \ \ \ \ json_format:\n\ \ \ \ \ \ \ \ \ \ \ \ \ \ timestamp: "%START_TIME(%Y-%m-%dT%H:%M:%S.%3fZ)%"\n\ \ \ \ \ \ \ \ \ \ \ \ \ \ method: "%REQ(:METHOD)%"\n\ \ \ \ \ \ \ \ \ \ \ \ \ \ path: "%REQ(X-ENVOY-ORIGINAL-PATH?:PATH)%"\n\ \ \ \ \ \ \ \ \ \ \ \ \ \ protocol: "%PROTOCOL%"\n\ \ \ \ \ \ \ \ \ \ \ \ \ \ authority: "%REQ(:AUTHORITY)%"\n\ \ \ \ \ \ \ \ \ \ \ \ \ \ response_code: "%RESPONSE_CODE%"\n\ \ \ \ \ \ \ \ \ \ \ \ \ \ response_flags: "%RESPONSE_FLAGS%"\n\ \ \ \ \ \ \ \ \ \ \ \ \ \ duration_ms: "%DURATION%"\n\ \ \ \ \ \ \ \ \ \ \ \ \ \ upstream_service_time_ms: "%RESP(X-ENVOY-UPSTREAM-SERVICE-TIME)%"\n\ \ \ \ \ \ \ \ \ \ \ \ \ \ bytes_received: "%BYTES_RECEIVED%"\n\ \ \ \ \ \ \ \ \ \ \ \ \ \ bytes_sent: "%BYTES_SENT%"\n\ \ \ \ \ \ \ \ \ \ \ \ \ \ user_agent: "%REQ(USER-AGENT)%"\n\ \ \ \ \ \ \ \ \ \ \ \ \ \ x_waf_decision: "%RESP(x-waf-decision)%"\n\ \ \ \ \ \ \ \ \ \ \ \ \ \ x_waf_score: "%RESP(x-waf-score)%"\n\ \ \ \ \ \ \ \ \ \ \ \ \ \ x_request_id: "%REQ(X-REQUEST-ID)%"\n\ \ \ \ \ \ \ \ \ \ \ \ \ \ downstream_remote_address: "%DOWNSTREAM_REMOTE_ADDRESS_WITHOUT_PORT%"\n\ \ \ \ \ \ \ \ \ \ \ \ \ \ upstream_host: "%UPSTREAM_HOST%"\n/gm;

      s/(HttpConnectionManager\n\s+stat_prefix: ingress_https[\s\S]*?http_filters:\n(?:[\s\S]*?)- name: envoy.filters.http.router[\s\S]*?Router\n)/$1\ \ \ \ \ \ access_log:\n\ \ \ \ \ \ - name: envoy.access_loggers.stdout\n\ \ \ \ \ \ \ \ typed_config:\n\ \ \ \ \ \ \ \ \ \ "@type": type.googleapis.com\/envoy.extensions.access_loggers.stream.v3.StdoutAccessLog\n\ \ \ \ \ \ \ \ \ \ log_format:\n\ \ \ \ \ \ \ \ \ \ \ \ json_format:\n\ \ \ \ \ \ \ \ \ \ \ \ \ \ timestamp: "%START_TIME(%Y-%m-%dT%H:%M:%S.%3fZ)%"\n\ \ \ \ \ \ \ \ \ \ \ \ \ \ method: "%REQ(:METHOD)%"\n\ \ \ \ \ \ \ \ \ \ \ \ \ \ path: "%REQ(X-ENVOY-ORIGINAL-PATH?:PATH)%"\n\ \ \ \ \ \ \ \ \ \ \ \ \ \ protocol: "%PROTOCOL%"\n\ \ \ \ \ \ \ \ \ \ \ \ \ \ authority: "%REQ(:AUTHORITY)%"\n\ \ \ \ \ \ \ \ \ \ \ \ \ \ response_code: "%RESPONSE_CODE%"\n\ \ \ \ \ \ \ \ \ \ \ \ \ \ response_flags: "%RESPONSE_FLAGS%"\n\ \ \ \ \ \ \ \ \ \ \ \ \ \ duration_ms: "%DURATION%"\n\ \ \ \ \ \ \ \ \ \ \ \ \ \ upstream_service_time_ms: "%RESP(X-ENVOY-UPSTREAM-SERVICE-TIME)%"\n\ \ \ \ \ \ \ \ \ \ \ \ \ \ bytes_received: "%BYTES_RECEIVED%"\n\ \ \ \ \ \ \ \ \ \ \ \ \ \ bytes_sent: "%BYTES_SENT%"\n\ \ \ \ \ \ \ \ \ \ \ \ \ \ user_agent: "%REQ(USER-AGENT)%"\n\ \ \ \ \ \ \ \ \ \ \ \ \ \ x_waf_decision: "%RESP(x-waf-decision)%"\n\ \ \ \ \ \ \ \ \ \ \ \ \ \ x_waf_score: "%RESP(x-waf-score)%"\n\ \ \ \ \ \ \ \ \ \ \ \ \ \ x_request_id: "%REQ(X-REQUEST-ID)%"\n\ \ \ \ \ \ \ \ \ \ \ \ \ \ downstream_remote_address: "%DOWNSTREAM_REMOTE_ADDRESS_WITHOUT_PORT%"\n\ \ \ \ \ \ \ \ \ \ \ \ \ \ upstream_host: "%UPSTREAM_HOST%"\n/gm;
    ' -i "$f"
  else
    log_info "Envoy access_log already present; skipping patch."
  fi

  restart_envoy
  log_success "Envoy now emits JSON access logs to stdout"
}

elk_filebeat() {
  log_info "Installing/updating Filebeat config for Docker logs…"

  mkdir -p "${PROJECT_DIR}/monitoring/filebeat"

  cat > "${PROJECT_DIR}/monitoring/filebeat/filebeat.yml" <<'YML'
filebeat.inputs:
  - type: filestream
    id: docker-containers
    enabled: true
    # Docker stores one JSON file per container:
    paths:
      - /var/lib/docker/containers/*/*-json.log
      - /root/.local/share/docker/containers/*/*-json.log
      - /home/*/.local/share/docker/containers/*/*-json.log
    parsers:
      - container: ~          # parse Docker/CRI JSON log wrapper
    exclude_files: ['\.gz$']
    processors:
      - add_docker_metadata: ~
      - decode_json_fields:
          fields: ["message"]
          target: "json"
          overwrite_keys: true
      - rename:
          fields:
            - from: "json.x-waf-decision"
              to:   "x_waf_decision"
              ignore_missing: true
            - from: "json.x-waf-score"
              to:   "x_waf_score"
              ignore_missing: true
          ignore_missing: true
      - convert:
          fields:
            - {from: "x_waf_score", to: "x_waf_score", type: "float", ignore_missing: true, fail_on_error: false}
          ignore_missing: true
          fail_on_error: false

# Send to Elasticsearch inside the compose network
output.elasticsearch:
  hosts: ["http://elasticsearch:9200"]
  index: "waf-logs-%{+yyyy.MM.dd}"

# We disable ILM, so we must provide a template name/pattern for the custom index.
setup.ilm.enabled: false
setup.template.enabled: true
setup.template.name: "waf-logs"
setup.template.pattern: "waf-logs-*"
setup.template.overwrite: true

logging.to_files: false
logging.metrics.enabled: false
YML

  # Ensure Filebeat service exists in compose with correct mounts
  if ! grep -qE '^\s*filebeat:' "${PROJECT_DIR}/docker-compose.yml"; then
    awk -v add="
  filebeat:
    image: docker.elastic.co/beats/filebeat:8.11.0
    container_name: waf-filebeat
    user: root
    command: [\"--strict.perms=false\"]
    volumes:
      - ./monitoring/filebeat/filebeat.yml:/usr/share/filebeat/filebeat.yml:ro
      - /var/lib/docker/containers:/var/lib/docker/containers:ro
      - /root/.local/share/docker/containers:/root/.local/share/docker/containers:ro
      - /home:/home:ro
      - /var/run/docker.sock:/var/run/docker.sock:ro
    networks: [waf-network]
    depends_on: [elasticsearch]
    restart: unless-stopped
" '
      BEGIN{printed=0}
      {print}
      /volumes:/ && printed==0 { printed=1; print add }
    ' "${PROJECT_DIR}/docker-compose.yml" > "${PROJECT_DIR}/docker-compose.yml.tmp" \
    && mv "${PROJECT_DIR}/docker-compose.yml.tmp" "${PROJECT_DIR}/docker-compose.yml"
  fi

  # If an older path was left behind, fix it.
  sed -i 's#monitoring/elk/filebeat.yml#monitoring/filebeat/filebeat.yml#g' "${PROJECT_DIR}/docker-compose.yml"

  compose up -d filebeat elasticsearch
  log_success "Filebeat (re)started"

  # Quick sanity: wait for Filebeat to stay up
  sleep 2
  if ! docker ps --format '{{.Names}}' | grep -q '^waf-filebeat$'; then
    log_warning "Filebeat container not running; check 'docker logs waf-filebeat'."
  fi
  # Validate config; if bad, print why and bail early
  sleep 1
  if docker ps --format '{{.Names}}' | grep -q '^waf-filebeat$'; then
    if ! docker exec waf-filebeat filebeat test config -e >/dev/null 2>&1; then
      log_warning "Filebeat config invalid; recent logs:"
      docker logs --tail=120 waf-filebeat || true
    fi
  fi

  # Quick sanity: did it keep running?
  sleep 2
  if ! docker ps --format '{{.Names}} {{.Status}}' | grep -q '^waf-filebeat .*Up'; then
    log_warning "Filebeat container not running; recent logs:"
    docker logs --tail=120 waf-filebeat || true
  else
    log_success "Filebeat running"
  fi



}

elk_setup_templates() {
  log_info "Ensuring Elasticsearch & Kibana are running…"
  compose up -d elasticsearch kibana

  # Wait for ES (yellow or better)
  log_info "Waiting for Elasticsearch (cluster health yellow)…"
  for i in {1..60}; do
    if curl -fsS "http://localhost:9200/_cluster/health?wait_for_status=yellow&timeout=1s" >/dev/null; then
      log_success "Elasticsearch is ready"
      break
    fi
    [ "$i" -eq 60 ] && { log_error "Elasticsearch not reachable on http://localhost:9200 (timed out)."; }
    sleep 2
  done

  log_info "Installing index template waf-logs-*…"
  curl -fsS -X PUT "http://localhost:9200/_index_template/waf-logs" \
    -H 'Content-Type: application/json' -d @- <<'JSON' >/dev/null && \
  log_success "Index template installed (or already present)"
  {
    "index_patterns": ["waf-logs-*"],
    "template": {
      "settings": {
        "number_of_shards": 1,
        "number_of_replicas": 0
      },
      "mappings": {
        "dynamic": true,
        "properties": {
          "x_waf_decision": { "type": "keyword" },
          "x_waf_score":    { "type": "float"   },
          "user_agent":     { "type": "keyword" },
          "path":           { "type": "keyword" },
          "upstream_host":  { "type": "keyword" }
        }
      }
    },
    "priority": 500,
    "data_stream": { }
  }
JSON

  # Wait for Kibana
  log_info "Waiting for Kibana API…"
  for i in {1..60}; do
    if curl -fsS "http://localhost:5601/api/status" >/dev/null; then
      break
    fi
    [ "$i" -eq 60 ] && { log_warning "Kibana not reachable; skipping index pattern create."; return 0; }
    sleep 2
  done

  log_info "Creating Kibana index pattern waf-logs-*…"
  curl -fsS -X POST "http://localhost:5601/api/saved_objects/index-pattern/waf-logs-*" \
    -H 'kbn-xsrf: true' -H 'Content-Type: application/json' \
    -d '{"attributes":{"title":"waf-logs-*","timeFieldName":"@timestamp"}}' >/dev/null \
    && log_success "Kibana index pattern created" \
    || log_success "Kibana index pattern may already exist"

  log_success "ELK templates done"
}


elk_smoke() {
  log_info "Generating sample traffic…"
  curl -s "http://localhost:8080/" >/dev/null || true
  curl -s "http://localhost:8080/?id=1%27%20OR%20%271%27=%271" >/dev/null || true
  curl -s "http://localhost:8080/?input=%3Cscript%3Ealert(1)%3C/script%3E" -o /dev/null -D - || true

  # Make sure shippers & ES are up
  compose up -d filebeat elasticsearch

  # Use internal Docker network (no host port needed)
  local net; net="$(get_es_network)"
  log_info "Waiting for logs in waf-logs-* via ${net}…"

  # Give Filebeat a moment to harvest & index
  count=""
  for i in {1..30}; do
    count="$(docker run --rm --network "${net}" curlimages/curl:8.7.1 -fsS \
      "http://elasticsearch:9200/waf-logs-*/_count" \
      | sed -n 's/.*"count"[[:space:]]*:[[:space:]]*\([0-9]\+\).*/\1/p')"
    if [ -n "$count" ] && [ "$count" -gt 0 ] 2>/dev/null; then
      echo "Count: ${count}"
      log_success "Open Kibana → Discover → index pattern: waf-logs-*"
      return 0
    fi
    sleep 2
  done

  log_warning "No docs yet. Recent Filebeat logs:"
  docker logs --tail 60 waf-filebeat || true
}

elk_filebeat() {
  log_info "Installing/updating Filebeat config for Docker logs…"

  mkdir -p "${PROJECT_DIR}/monitoring/filebeat"

  cat > "${PROJECT_DIR}/monitoring/filebeat/filebeat.yml" <<'YML'
filebeat.inputs:
  - type: filestream
    id: docker-containers
    enabled: true
    # Docker stores one JSON file per container:
    paths:
      - /var/lib/docker/containers/*/*-json.log
      - /root/.local/share/docker/containers/*/*-json.log
      - /home/*/.local/share/docker/containers/*/*-json.log
    parsers:
      - container: ~          # parse Docker/CRI JSON log wrapper
    exclude_files: ['\.gz$']
    processors:
      - add_docker_metadata: ~
      - decode_json_fields:
          fields: ["message"]
          target: "json"
          overwrite_keys: true
      - rename:
          fields:
            - from: "json.x-waf-decision"
              to:   "x_waf_decision"
              ignore_missing: true
            - from: "json.x-waf-score"
              to:   "x_waf_score"
              ignore_missing: true
          ignore_missing: true
      - convert:
          fields:
            - {from: "x_waf_score", to: "x_waf_score", type: "float", ignore_missing: true, fail_on_error: false}
          ignore_missing: true
          fail_on_error: false

# Send to Elasticsearch inside the compose network
output.elasticsearch:
  hosts: ["http://elasticsearch:9200"]
  index: "waf-logs-%{+yyyy.MM.dd}"

# Tell Beats what template to use for that custom index
setup.template.enabled: true
setup.template.name: "waf-logs"
setup.template.pattern: "waf-logs-*"
# (optional) small cluster defaults:
setup.template.settings:
  index.number_of_shards: 1
  index.number_of_replicas: 0

setup.ilm.enabled: false
logging.to_files: false
logging.metrics.enabled: false
YML

  # Ensure Filebeat service exists in compose with correct mounts
  # (Idempotent: will overwrite the service block if it already exists)
  if ! grep -qE '^\s*filebeat:' "${PROJECT_DIR}/docker-compose.yml"; then
    awk -v add="
  filebeat:
    image: docker.elastic.co/beats/filebeat:8.11.0
    container_name: waf-filebeat
    user: root
    command: [\"--strict.perms=false\"]
    volumes:
      - ./monitoring/filebeat/filebeat.yml:/usr/share/filebeat/filebeat.yml:ro
      - /var/lib/docker/containers:/var/lib/docker/containers:ro
      - /root/.local/share/docker/containers:/root/.local/share/docker/containers:ro
      - /home:/home:ro
      - /var/run/docker.sock:/var/run/docker.sock:ro
    networks: [waf-network]
    depends_on: [elasticsearch]
    restart: unless-stopped
" '
      BEGIN{printed=0}
      {print}
      /volumes:/ && printed==0 { printed=1; print add }
    ' "${PROJECT_DIR}/docker-compose.yml" > "${PROJECT_DIR}/docker-compose.yml.tmp" \
    && mv "${PROJECT_DIR}/docker-compose.yml.tmp" "${PROJECT_DIR}/docker-compose.yml"
  fi

  compose up -d filebeat elasticsearch
  log_success "Filebeat (re)started"

  # Quick sanity: wait for Filebeat to stay up
  sleep 2
  if ! docker ps --format '{{.Names}}' | grep -q '^waf-filebeat$'; then
    log_warning "Filebeat container not running; check 'docker logs waf-filebeat'."
  fi
}


###############################################################################
# SYSTEM CHECKS
###############################################################################
system_checks() {
    log_info "Performing system checks..."

    check_command docker
    check_command git
    check_command curl
    check_command openssl

    if ! check_compose; then
        log_error "Docker Compose is not installed (neither docker-compose nor docker compose found)."
    else
        log_info "Using Compose command: ${COMPOSE_CMD}"
    fi

    # Check Docker daemon
    if ! docker info &> /dev/null; then
        log_error "Docker daemon is not running"
    fi

    log_success "System checks passed"
}


###############################################################################
# PROJECT STRUCTURE SETUP
###############################################################################

setup_project_structure() {
    log_info "Setting up project structure..."
    
    create_directory "${PROJECT_DIR}"
    cd "${PROJECT_DIR}"
    
    # Main directories
    create_directory "envoy"
    create_directory "wasm-filter"
    create_directory "services/captcha"
    create_directory "services/threat-intelligence"
    create_directory "services/rl-agent"
    create_directory "services/qdrant"
    create_directory "monitoring/prometheus"
    create_directory "monitoring/grafana"
    create_directory "monitoring/elk"
    create_directory "scripts"
    create_directory "configs"
    create_directory "certs"
    create_directory "logs"
    create_directory "data"
    create_directory "tests"
    
    log_success "Project structure created"
}

###############################################################################
# SSL CERTIFICATES
###############################################################################

generate_certificates() {
    log_info "Generating SSL certificates with SAN (localhost, 127.0.0.1)..."

    cd "${PROJECT_DIR}/certs"

    if [ ! -f "openssl.cnf" ]; then
cat > openssl.cnf << 'CNF'
[ req ]
default_bits       = 2048
distinguished_name = req_distinguished_name
x509_extensions    = v3_req
prompt             = no

[ req_distinguished_name ]
C  = US
ST = State
L  = City
O  = WAF
CN = localhost

[ v3_req ]
keyUsage         = keyEncipherment, dataEncipherment, digitalSignature
extendedKeyUsage = serverAuth
subjectAltName   = @alt_names

[ alt_names ]
DNS.1 = localhost
IP.1  = 127.0.0.1
CNF
    fi

    openssl genrsa -out ca.key 2048
    openssl req -x509 -new -nodes -sha256 -days 825 \
        -key ca.key -out ca.crt \
        -subj "/C=US/ST=State/L=City/O=WAF Root CA/CN=WAF-CA"

    openssl genrsa -out server.key 2048
    openssl req -new -key server.key -out server.csr -config openssl.cnf

    openssl x509 -req -in server.csr -CA ca.crt -CAkey ca.key -CAcreateserial \
        -out server.crt -days 825 -sha256 -extfile openssl.cnf -extensions v3_req

    cat server.crt ca.crt > server_fullchain.crt

    # validator-friendly (dev): relax perms; tighten in prod
    chmod 644 server.crt server.key ca.crt server_fullchain.crt

    log_success "SSL certificates generated (server.crt, server.key, ca.crt, server_fullchain.crt)"
}


###############################################################################
# ENVOY CONFIGURATION
###############################################################################


setup_envoy() {
    log_info "Setting up Envoy Proxy..."

    cat > "${PROJECT_DIR}/envoy/envoy.yaml" << 'EOF'
static_resources:
  listeners:

  # HTTP listener
  - name: listener_http
    address: { socket_address: { address: 0.0.0.0, port_value: 8080 } }
    filter_chains:
    - filters:
      - name: envoy.filters.network.http_connection_manager
        typed_config:
          "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
          stat_prefix: ingress_http
          codec_type: AUTO
          route_config:
            name: local_route_http
            virtual_hosts:
            - name: local_service_http
              domains: ["*"]
              response_headers_to_add:   # <-- move headers here (vhost level)
              - header: { key: "x-content-type-options", value: "nosniff" }
                append_action: OVERWRITE_IF_EXISTS_OR_ADD
              - header: { key: "x-frame-options", value: "DENY" }
                append_action: OVERWRITE_IF_EXISTS_OR_ADD
              - header: { key: "referrer-policy", value: "no-referrer" }
                append_action: OVERWRITE_IF_EXISTS_OR_ADD
              - header:
                  key: "content-security-policy"
                  value: "default-src 'self'; img-src 'self' data:; object-src 'none'; frame-ancestors 'none'"
                append_action: OVERWRITE_IF_EXISTS_OR_ADD
              routes:
              - match: { prefix: "/captcha" }
                route: { cluster: captcha_service, prefix_rewrite: "/" }
              - match: { prefix: "/blocked" }
                direct_response: { status: 403, body: { inline_string: "Access Denied by WAF" } }
              - match: { prefix: "/" }
                route: { cluster: backend_service, timeout: 30s }
          http_filters:
          - name: envoy.filters.http.wasm
            typed_config:
              "@type": type.googleapis.com/envoy.extensions.filters.http.wasm.v3.Wasm
              config:
                name: "decision_tree_waf"
                root_id: "decision_tree_waf"
                vm_config:
                  vm_id: "decision_tree_waf"
                  runtime: "envoy.wasm.runtime.v8"
                  code: { local: { filename: "/etc/envoy/wasm/decision_tree.wasm" } }
                configuration:
                  "@type": "type.googleapis.com/google.protobuf.StringValue"
                  value: |
                    {
                      "threat_intel_url": "http://threat-intelligence:5001",
                      "rl_agent_url": "http://rl-agent:5002",
                      "captcha_url": "http://captcha:5000",
                      "qdrant_url": "http://qdrant:6333",
                      "exempt_prefixes": ["/captcha", "/metrics", "/health"],
                      "rules": {
                        "sql_injection": true,
                        "xss": true,
                        "path_traversal": true,
                        "command_injection": true,
                        "xxe": true,
                        "ldap_injection": true,
                        "rate_limiting": { "enabled": true, "requests_per_second": 100, "burst": 200 }
                      }
                    }
          - name: envoy.filters.http.router
            typed_config: { "@type": type.googleapis.com/envoy.extensions.filters.http.router.v3.Router }
          access_log:
          - name: envoy.access_loggers.stdout
            typed_config:
              "@type": type.googleapis.com/envoy.extensions.access_loggers.stream.v3.StdoutAccessLog
              log_format:
                json_format:
                  start_time: "%START_TIME%"
                  method: "%REQ(:METHOD)%"
                  path: "%REQ(X-ENVOY-ORIGINAL-PATH?:PATH)%"
                  protocol: "%PROTOCOL%"
                  response_code: "%RESPONSE_CODE%"
                  response_flags: "%RESPONSE_FLAGS%"
                  bytes_received: "%BYTES_RECEIVED%"
                  bytes_sent: "%BYTES_SENT%"
                  duration_ms: "%DURATION%"
                  x_waf_decision: "%RESP(x-waf-decision)%"
                  x_waf_score: "%RESP(x-waf-score)%"
                  upstream_host: "%UPSTREAM_HOST%"
                  user_agent: "%REQ(USER-AGENT)%"
                  client_ip: "%DOWNSTREAM_REMOTE_ADDRESS%"

  # HTTPS listener
  - name: listener_https
    address: { socket_address: { address: 0.0.0.0, port_value: 8443 } }
    filter_chains:
    - transport_socket:
        name: envoy.transport_sockets.tls
        typed_config:
          "@type": type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.DownstreamTlsContext
          common_tls_context:
            tls_certificates:
            - certificate_chain: { filename: "/etc/envoy/certs/server.crt" }
              private_key:      { filename: "/etc/envoy/certs/server.key" }
      filters:
      - name: envoy.filters.network.http_connection_manager
        typed_config:
          "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
          stat_prefix: ingress_https
          codec_type: AUTO
          route_config:
            name: local_route_https
            virtual_hosts:
            - name: local_service_https
              domains: ["*"]
              response_headers_to_add:   # <-- and here for HTTPS vhost
              - header: { key: "strict-transport-security", value: "max-age=31536000; includeSubDomains" }
                append_action: OVERWRITE_IF_EXISTS_OR_ADD
              - header: { key: "x-content-type-options", value: "nosniff" }
                append_action: OVERWRITE_IF_EXISTS_OR_ADD
              - header: { key: "x-frame-options", value: "DENY" }
                append_action: OVERWRITE_IF_EXISTS_OR_ADD
              - header: { key: "referrer-policy", value: "no-referrer" }
                append_action: OVERWRITE_IF_EXISTS_OR_ADD
              - header:
                  key: "content-security-policy"
                  value: "default-src 'self'; img-src 'self' data:; object-src 'none'; frame-ancestors 'none'"
                append_action: OVERWRITE_IF_EXISTS_OR_ADD
              routes:
              - match: { prefix: "/captcha" }
                route: { cluster: captcha_service, prefix_rewrite: "/" }
              - match: { prefix: "/blocked" }
                direct_response: { status: 403, body: { inline_string: "Access Denied by WAF" } }
              - match: { prefix: "/" }
                route: { cluster: backend_service, timeout: 30s }
          http_filters:
          - name: envoy.filters.http.wasm
            typed_config:
              "@type": type.googleapis.com/envoy.extensions.filters.http.wasm.v3.Wasm
              config:
                name: "decision_tree_waf"
                root_id: "decision_tree_waf"
                vm_config:
                  vm_id: "decision_tree_waf"
                  runtime: "envoy.wasm.runtime.v8"
                  code: { local: { filename: "/etc/envoy/wasm/decision_tree.wasm" } }
                configuration:
                  "@type": "type.googleapis.com/google.protobuf.StringValue"
                  value: |
                    {
                      "threat_intel_url": "http://threat-intelligence:5001",
                      "rl_agent_url": "http://rl-agent:5002",
                      "captcha_url": "http://captcha:5000",
                      "qdrant_url": "http://qdrant:6333",
                      "exempt_prefixes": ["/captcha", "/metrics", "/health"],
                      "rules": {
                        "sql_injection": true,
                        "xss": true,
                        "path_traversal": true,
                        "command_injection": true,
                        "xxe": true,
                        "ldap_injection": true,
                        "rate_limiting": { "enabled": true, "requests_per_second": 100, "burst": 200 }
                      }
                    }
          - name: envoy.filters.http.router
            typed_config: { "@type": type.googleapis.com/envoy.extensions.filters.http.router.v3.Router }
          access_log:
          - name: envoy.access_loggers.stdout
            typed_config:
              "@type": type.googleapis.com/envoy.extensions.access_loggers.stream.v3.StdoutAccessLog
              log_format:
                json_format:
                  start_time: "%START_TIME%"
                  method: "%REQ(:METHOD)%"
                  path: "%REQ(X-ENVOY-ORIGINAL-PATH?:PATH)%"
                  protocol: "%PROTOCOL%"
                  response_code: "%RESPONSE_CODE%"
                  response_flags: "%RESPONSE_FLAGS%"
                  bytes_received: "%BYTES_RECEIVED%"
                  bytes_sent: "%BYTES_SENT%"
                  duration_ms: "%DURATION%"
                  x_waf_decision: "%RESP(x-waf-decision)%"
                  x_waf_score: "%RESP(x-waf-score)%"
                  upstream_host: "%UPSTREAM_HOST%"
                  user_agent: "%REQ(USER-AGENT)%"
                  client_ip: "%DOWNSTREAM_REMOTE_ADDRESS%"

  clusters:
  - name: backend_service
    connect_timeout: 30s
    type: LOGICAL_DNS
    lb_policy: ROUND_ROBIN
    load_assignment:
      cluster_name: backend_service
      endpoints: [ { lb_endpoints: [ { endpoint: { address: { socket_address: { address: backend, port_value: 80 } } } } ] } ]

  - name: captcha_service
    connect_timeout: 5s
    type: LOGICAL_DNS
    lb_policy: ROUND_ROBIN
    load_assignment:
      cluster_name: captcha_service
      endpoints: [ { lb_endpoints: [ { endpoint: { address: { socket_address: { address: captcha, port_value: 5000 } } } } ] } ]

  - name: threat_intelligence
    connect_timeout: 5s
    type: LOGICAL_DNS
    lb_policy: ROUND_ROBIN
    load_assignment:
      cluster_name: threat_intelligence
      endpoints: [ { lb_endpoints: [ { endpoint: { address: { socket_address: { address: threat-intelligence, port_value: 5001 } } } } ] } ]

  - name: rl_agent
    connect_timeout: 5s
    type: LOGICAL_DNS
    lb_policy: ROUND_ROBIN
    load_assignment:
      cluster_name: rl_agent
      endpoints: [ { lb_endpoints: [ { endpoint: { address: { socket_address: { address: rl-agent, port_value: 5002 } } } } ] } ]

admin:
  address: { socket_address: { address: 0.0.0.0, port_value: 9901 } }
EOF

# Envoy Dockerfile (contrib build includes Wasm)
cat > "${PROJECT_DIR}/envoy/Dockerfile" << 'EOF'
FROM envoyproxy/envoy:contrib-v1.28.0
RUN mkdir -p /etc/envoy/wasm /etc/envoy/certs
RUN apt-get update && apt-get install -y curl wget && rm -rf /var/lib/apt/lists/*
COPY envoy.yaml /etc/envoy/envoy.yaml
CMD ["/usr/local/bin/envoy", "-c", "/etc/envoy/envoy.yaml", "-l", "info"]
EOF

    log_success "Envoy configuration created"
}



###############################################################################
# WASM FILTER - DECISION TREE IMPLEMENTATION
###############################################################################

setup_wasm_filter() {
    log_info "Setting up WASM Filter (exempt paths + CAPTCHA token support)…"

    mkdir -p "${PROJECT_DIR}/wasm-filter"
    cd "${PROJECT_DIR}/wasm-filter"

    # go.mod
    cat > go.mod << 'EOF'
module decision-tree-waf

go 1.21

require github.com/tetratelabs/proxy-wasm-go-sdk v0.22.0
EOF

    # main.go
    cat > main.go << 'EOF'
package main

import (
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"strings"

	"github.com/tetratelabs/proxy-wasm-go-sdk/proxywasm"
	"github.com/tetratelabs/proxy-wasm-go-sdk/proxywasm/types"
)

const buildID = "waf-wasm-2025-08-11T00:00Z"

func main() { proxywasm.SetVMContext(&vmContext{}) }

type vmContext struct{ types.DefaultVMContext }
func (*vmContext) NewPluginContext(uint32) types.PluginContext { return &pluginContext{} }

type pluginContext struct {
	types.DefaultPluginContext
	config *Config
}

type Config struct {
	ThreatIntelURL string                 `json:"threat_intel_url"`
	RLAgentURL     string                 `json:"rl_agent_url"`
	CaptchaURL     string                 `json:"captcha_url"`
	QdrantURL      string                 `json:"qdrant_url"`
	Rules          map[string]interface{} `json:"rules"`
	ExemptPrefixes []string               `json:"exempt_prefixes"`
}

func (p *pluginContext) OnPluginStart(_ int) types.OnPluginStartStatus {
	data, err := proxywasm.GetPluginConfiguration()
	if err != nil {
		proxywasm.LogErrorf("get config: %v", err)
		return types.OnPluginStartStatusFailed
	}
	cfg := &Config{}
	if err := json.Unmarshal(data, cfg); err != nil {
		proxywasm.LogErrorf("unmarshal config: %v", err)
		return types.OnPluginStartStatusFailed
	}
	if len(cfg.ExemptPrefixes) == 0 {
		cfg.ExemptPrefixes = []string{"/captcha", "/metrics", "/health"}
	}
	p.config = cfg
	proxywasm.LogInfof("[DecisionTree] start build=%s", buildID)
	return types.OnPluginStartStatusOK
}

func (p *pluginContext) NewHttpContext(id uint32) types.HttpContext {
	return &httpContext{contextID: id, config: p.config}
}

type httpContext struct {
	types.DefaultHttpContext
	contextID      uint32
	config         *Config
	threatScore    float64
	decision       string
	decisionReason string
	localReply     bool
}

func norm(s string) string {
	u, _ := url.QueryUnescape(strings.ReplaceAll(s, "+", " "))
	return strings.ToLower(u)
}

func (ctx *httpContext) isExempt(path string) bool {
	for _, pre := range ctx.config.ExemptPrefixes {
		if strings.HasPrefix(path, pre) {
			return true
		}
	}
	return false
}

func extractQueryToken(path string) string {
	// crude but TinyGo-friendly parser
	lo := strings.ToLower(path)
	idx := strings.Index(lo, "captcha_token=")
	if idx < 0 {
		return ""
	}
	tok := path[idx+len("captcha_token="):]
	if j := strings.IndexAny(tok, "&#"); j >= 0 {
		tok = tok[:j]
	}
	return tok
}

func (ctx *httpContext) OnHttpRequestHeaders(_ int, _ bool) types.Action {
	rawPath, _ := proxywasm.GetHttpRequestHeader(":path")
	path := norm(rawPath)

	// bypass for exempt paths
	if ctx.isExempt(path) {
		ctx.decision = "ALLOW"
		proxywasm.AddHttpRequestHeader("x-waf-decision", "allow")
		proxywasm.AddHttpRequestHeader("x-waf-score", "0.00")
		return types.ActionContinue
	}

	// --- CAPTCHA token short-circuit: header, query, or cookie
	token, _ := proxywasm.GetHttpRequestHeader("x-captcha-token")
	if token == "" {
		if q := extractQueryToken(path); q != "" {
			token = q
		} else if ck, _ := proxywasm.GetHttpRequestHeader("cookie"); ck != "" {
			for _, part := range strings.Split(ck, ";") {
				kv := strings.SplitN(strings.TrimSpace(part), "=", 2)
				if len(kv) == 2 && strings.ToLower(kv[0]) == "captcha_token" {
					token = kv[1]
					break
				}
			}
		}
	}
	if token != "" {
		headers := [][2]string{
			{":method", "POST"},
			{":path", "/verify_token"},
			{":authority", "captcha"},
			{"content-type", "application/json"},
		}
		body := []byte(fmt.Sprintf(`{"token":"%s"}`, token))
		if _, err := proxywasm.DispatchHttpCall("captcha_service", headers, body, nil, 3000,
			func(_ int, bodySize int, _ int) {
				bs, _ := proxywasm.GetHttpCallResponseBody(0, bodySize)
				if strings.Contains(string(bs), `"success":true`) {
					proxywasm.AddHttpRequestHeader("x-waf-captcha", "valid")
					proxywasm.ResumeHttpRequest()
					return
				}
				rp, _ := proxywasm.GetHttpRequestHeader(":path")
				loc := fmt.Sprintf("/captcha/?return=%s", url.QueryEscape(rp))
				ctx.localReply = true
				proxywasm.SendHttpResponse(307,
					[][2]string{
						{"location", loc},
						{"x-waf-decision", "challenge"},
						{"x-waf-version", buildID},
					},
					[]byte("Redirecting to CAPTCHA challenge..."),
					-1,
				)
			}); err == nil {
			return types.ActionPause
		}
		// if dispatch failed, fall through to normal evaluation
	}

	ua, _ := proxywasm.GetHttpRequestHeader("user-agent")
	ctx.threatScore = 0.0

	if ctx.checkSQLInjection(path) {
		ctx.bump(0.80, "SQL Injection detected (path)")
	}
	if ctx.checkXSS(path) {
		ctx.bump(0.70, "XSS attempt detected (path)")
	}
	if ctx.checkPathTraversal(path) {
		ctx.bump(0.95, "Path traversal detected")
	}
	if ctx.isSuspiciousUserAgent(ua) {
		ctx.bump(0.30, "Suspicious user-agent")
	}

	switch {
	case ctx.threatScore >= 0.8:
		ctx.decision = "BLOCK"
		ctx.blockRequest()
		return types.ActionPause
	case ctx.threatScore >= 0.5:
		ctx.decision = "CHALLENGE"
		ctx.challengeRequest()
		return types.ActionPause
	case ctx.threatScore >= 0.3:
		ctx.decision = "MONITOR"
		ctx.monitorRequest()
		return types.ActionContinue
	default:
		ctx.decision = "ALLOW"
		ctx.allowRequest()
		return types.ActionContinue
	}
}

func (ctx *httpContext) OnHttpRequestBody(bodySize int, _ bool) types.Action {
	if bodySize <= 0 {
		return types.ActionContinue
	}
	path, _ := proxywasm.GetHttpRequestHeader(":path")
	if ctx.isExempt(norm(path)) {
		return types.ActionContinue
	}
	body, err := proxywasm.GetHttpRequestBody(0, bodySize)
	if err != nil {
		return types.ActionContinue
	}
	b := norm(string(body))

	if ctx.checkSQLInjection(b) {
		ctx.bump(0.80, "SQL Injection detected (body)")
		ctx.decision = "BLOCK"
		ctx.blockRequest()
		return types.ActionPause
	}
	if ctx.checkXSS(b) {
		ctx.bump(0.70, "XSS attempt detected (body)")
		if ctx.threatScore >= 0.8 {
			ctx.decision = "BLOCK"
			ctx.blockRequest()
		} else {
			ctx.decision = "CHALLENGE"
			ctx.challengeRequest()
		}
		return types.ActionPause
	}
	return types.ActionContinue
}

func (ctx *httpContext) OnHttpResponseHeaders(_ int, _ bool) types.Action {
	// Don't add headers on local replies
	if ctx.localReply {
		return types.ActionContinue
	}
	// If headers already exist (e.g., downstream/local reply), don't duplicate
	if v, _ := proxywasm.GetHttpResponseHeader("x-waf-decision"); v != "" {
		return types.ActionContinue
	}
	if ctx.decision == "" {
		ctx.decision = "ALLOW"
	}

	dec := "allow"
	switch strings.ToUpper(ctx.decision) {
	case "BLOCK":
		dec = "blocked"
	case "CHALLENGE":
		dec = "challenge"
	case "MONITOR":
		dec = "monitor"
	}

	proxywasm.AddHttpResponseHeader("x-waf-version", buildID)
	proxywasm.AddHttpResponseHeader("x-waf-decision", dec)
	proxywasm.AddHttpResponseHeader("x-waf-score", fmt.Sprintf("%.2f", ctx.threatScore))
	return types.ActionContinue
}

func (ctx *httpContext) bump(d float64, r string) {
	ctx.threatScore += d
	if ctx.threatScore > 1 {
		ctx.threatScore = 1
	}
	ctx.decisionReason = r
}

func (ctx *httpContext) blockRequest() {
	ctx.localReply = true
	proxywasm.SendHttpResponse(403,
		[][2]string{
			{"content-type", "application/json"},
			{"x-waf-decision", "blocked"},
			{"x-waf-score", fmt.Sprintf("%.2f", ctx.threatScore)},
			{"x-waf-version", buildID},
		},
		[]byte(fmt.Sprintf(`{"error":"Access Denied","reason":"%s","score":%.2f}`, ctx.decisionReason, ctx.threatScore)),
		-1,
	)
}

func (ctx *httpContext) challengeRequest() {
	ctx.localReply = true
	rp, _ := proxywasm.GetHttpRequestHeader(":path")
	loc := fmt.Sprintf("/captcha/?return=%s", url.QueryEscape(rp))
	proxywasm.SendHttpResponse(307,
		[][2]string{
			{"location", loc},
			{"x-waf-decision", "challenge"},
			{"x-waf-score", fmt.Sprintf("%.2f", ctx.threatScore)},
			{"x-waf-version", buildID},
		},
		[]byte("Redirecting to CAPTCHA challenge..."),
		-1,
	)
}

func (ctx *httpContext) monitorRequest() {
	proxywasm.AddHttpRequestHeader("x-waf-decision", "monitor")
	proxywasm.AddHttpRequestHeader("x-waf-score", fmt.Sprintf("%.2f", ctx.threatScore))
}

func (ctx *httpContext) allowRequest() {
	proxywasm.AddHttpRequestHeader("x-waf-decision", "allow")
	proxywasm.AddHttpRequestHeader("x-waf-score", fmt.Sprintf("%.2f", ctx.threatScore))
}

func (ctx *httpContext) checkSQLInjection(in string) bool {
	p := []string{
		`(?i)(union.*select)`, `(?i)(select.*from)`, `(?i)(insert.*into)`,
		`(?i)(delete.*from)`, `(?i)(drop.*table)`, `(?i)(update.*set)`,
		`(?i)(or\s*1\s*=\s*1)`, `(?i)(or\s*'?\s*1\s*'?\s*=\s*'?\s*1\s*'?)`,
		`(?i)(;\s*--)`, `(?i)(exec(\s|\()+)`,
	}
	for _, r := range p {
		if ok, _ := regexp.MatchString(r, in); ok {
			return true
		}
	}
	return false
}

func (ctx *httpContext) checkXSS(in string) bool {
	p := []string{
		`(?i)(<script[^>]*>.*?</script>)`, `(?i)(<iframe[^>]*>.*?</iframe>)`,
		`(?i)(javascript:)`, `(?i)(on\w+\s*=)`, `(?i)(<img[^>]*onerror[^>]*>)`,
		`(?i)(alert\s*\()`, `(?i)(prompt\s*\()`, `(?i)(confirm\s*\()`,
	}
	for _, r := range p {
		if ok, _ := regexp.MatchString(r, in); ok {
			return true
		}
	}
	return false
}

func (ctx *httpContext) checkPathTraversal(in string) bool {
	s := strings.ToLower(in)
	for _, x := range []string{
		"../", `..\`,
		"%2e%2e%2f", "%2f%2e%2e", "%252e%252e%252f", "%2e%2e/", "/%2e%2e",
		"/etc/passwd", "windows/system32",
	} {
		if strings.Contains(s, x) {
			return true
		}
	}
	if ok, _ := regexp.MatchString(`(?i)(\.\./|\.\.\\){1,}`, s); ok {
		return true
	}
	return false
}

func (ctx *httpContext) isSuspiciousUserAgent(ua string) bool {
	u := strings.ToLower(ua)
	for _, s := range []string{"sqlmap", "nikto", "nmap", "masscan", "metasploit", "burp", "owasp", "dirb", "gobuster"} {
		if strings.Contains(u, s) {
			return true
		}
	}
	return false
}
EOF

    # build helper (optional local build)
    cat > build.sh << 'EOF'
#!/usr/bin/env bash
set -euo pipefail
docker run --rm -v "$(pwd)":/work -w /work golang:1.21 /usr/local/go/bin/go mod download
docker run --rm -v "$(pwd)":/work -w /work golang:1.21 /usr/local/go/bin/go mod tidy
docker run --rm -v "$(pwd)":/work -w /work tinygo/tinygo:0.30.0 \
  tinygo build -o decision_tree.wasm -scheduler=none -target=wasi main.go
ls -l decision_tree.wasm
echo "Built wasm: $(pwd)/decision_tree.wasm"
EOF
    chmod +x build.sh

    log_success "WASM filter created"
}


###############################################################################
# CAPTCHA SERVICE
###############################################################################

setup_captcha_service() {
    log_info "Setting up CAPTCHA service..."

    cd "${PROJECT_DIR}/services/captcha"
    mkdir -p "${PROJECT_DIR}/services/captcha"

    # app.py
    cat > app.py << 'EOF'
from flask import Flask, request, jsonify
from flask_cors import CORS
from captcha.image import ImageCaptcha
import redis
import random
import string
import base64
import hashlib
import time
import logging

# Prometheus metrics
from prometheus_client import Counter, Histogram, generate_latest, CONTENT_TYPE_LATEST

SERVICE_NAME = "captcha"

app = Flask(__name__)
CORS(app)

# Logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

# Redis connection
redis_client = redis.Redis(host='redis', port=6379, decode_responses=True)

# CAPTCHA configuration
CAPTCHA_LENGTH = 6
CAPTCHA_TIMEOUT = 300  # 5 minutes

# Prometheus metrics
REQS = Counter("http_requests_total", "Total HTTP requests", ["service", "endpoint", "method", "code"])
LAT  = Histogram("http_request_duration_seconds", "Request latency in seconds", ["service", "endpoint", "method"])

def generate_captcha_text():
    return ''.join(random.choices(string.ascii_uppercase + string.digits, k=CAPTCHA_LENGTH))

def generate_challenge_id():
    return hashlib.sha256(f"{time.time()}{random.random()}".encode()).hexdigest()[:16]

@app.before_request
def _before():
    request._t0 = time.time()

@app.after_request
def _after(resp):
    try:
        ep = request.path or "/"
        REQS.labels(SERVICE_NAME, ep, request.method, str(resp.status_code)).inc()
        LAT.labels(SERVICE_NAME, ep, request.method).observe(max(0.0, time.time() - getattr(request, "_t0", time.time())))
    except Exception:
        pass
    return resp

@app.route('/metrics', methods=['GET'])
def metrics():
    return generate_latest(), 200, {"Content-Type": CONTENT_TYPE_LATEST}

@app.route('/generate', methods=['GET'])
def generate_captcha():
    try:
        text = generate_captcha_text()
        challenge_id = generate_challenge_id()

        image = ImageCaptcha(width=280, height=90)
        img_bytes = image.generate(text).read()

        redis_client.setex(f"captcha:{challenge_id}", CAPTCHA_TIMEOUT, text)

        img_base64 = base64.b64encode(img_bytes).decode('utf-8')
        logger.info(f"Generated CAPTCHA: {challenge_id}")

        return jsonify({
            'success': True,
            'challenge_id': challenge_id,
            'image': f"data:image/png;base64,{img_base64}",
            'expires_in': CAPTCHA_TIMEOUT
        })

    except Exception as e:
        logger.error(f"Error generating CAPTCHA: {e}")
        return jsonify({'success': False, 'error': str(e)}), 500

@app.route('/validate', methods=['POST'])
def validate_captcha():
    try:
        data = request.get_json(force=True, silent=True) or {}
        challenge_id = data.get('challenge_id')
        user_input = (data.get('response') or '').upper()

        if not challenge_id or not user_input:
            return jsonify({'success': False, 'error': 'Missing parameters'}), 400

        stored_text = redis_client.get(f"captcha:{challenge_id}")
        if not stored_text:
            return jsonify({'success': False, 'error': 'Invalid or expired challenge'}), 400

        is_valid = stored_text == user_input

        if is_valid:
            redis_client.delete(f"captcha:{challenge_id}")
            token = hashlib.sha256(f"{challenge_id}{time.time()}".encode()).hexdigest()
            redis_client.setex(f"validated:{token}", 3600, "true")
            logger.info(f"CAPTCHA validated: {challenge_id}")
            return jsonify({'success': True, 'token': token, 'message': 'CAPTCHA validated successfully'})
        else:
            logger.warning(f"CAPTCHA validation failed: {challenge_id}")
            return jsonify({'success': False, 'error': 'Invalid CAPTCHA response'}), 400

    except Exception as e:
        logger.error(f"Error validating CAPTCHA: {e}")
        return jsonify({'success': False, 'error': str(e)}), 500

@app.route('/verify_token', methods=['POST'])
def verify_token():
    try:
        data = request.get_json(force=True, silent=True) or {}
        token = data.get('token')
        if not token:
            return jsonify({'success': False, 'error': 'Missing token'}), 400

        is_valid = redis_client.get(f"validated:{token}") == "true"
        return jsonify({'success': is_valid})

    except Exception as e:
        logger.error(f"Error verifying token: {e}")
        return jsonify({'success': False, 'error': str(e)}), 500

@app.route('/health', methods=['GET'])
def health():
    return jsonify({'status': 'healthy', 'service': SERVICE_NAME})

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000, debug=False)
EOF

    # requirements.txt
    cat > requirements.txt << 'EOF'
Flask==3.0.0
flask-cors==4.0.0
captcha==0.5.0
redis==5.0.1
Pillow==10.1.0
prometheus-client==0.20.0
EOF

    # Dockerfile
    cat > Dockerfile << 'EOF'
FROM python:3.11-slim

WORKDIR /app

RUN apt-get update && apt-get install -y gcc && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY app.py .

EXPOSE 5000
CMD ["python", "app.py"]
EOF

    log_success "CAPTCHA service created"
}


###############################################################################
# THREAT INTELLIGENCE SERVICE
###############################################################################

setup_threat_intelligence() {
    log_info "Setting up Threat Intelligence service..."

    mkdir -p "${PROJECT_DIR}/services/threat-intelligence"
    cd "${PROJECT_DIR}/services/threat-intelligence"

    # app.py (with Qdrant integration)
    cat > app.py << 'EOF'
import os, re, json, time, hashlib, ipaddress, logging
from datetime import datetime
import requests
import redis
from flask import Flask, request, jsonify
from flask_cors import CORS

# Prometheus
from prometheus_client import Counter, Histogram, generate_latest, CONTENT_TYPE_LATEST

# Qdrant
from qdrant_client import QdrantClient
from qdrant_client.http.models import VectorParams, Distance, PointStruct, FieldCondition, MatchValue
from uuid import uuid4

SERVICE_NAME = "threat_intelligence"
VEC_DIM = 10
QDRANT_COLLECTION = os.getenv("QDRANT_COLLECTION", "waf_requests_v1")
QDRANT_HOST = os.getenv("QDRANT_HOST", "qdrant")
QDRANT_PORT = int(os.getenv("QDRANT_PORT", "6333"))

app = Flask(__name__)
CORS(app)
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

# Redis
redis_client = redis.Redis(host=os.getenv('REDIS_HOST','redis'), port=6379, decode_responses=True)

# Qdrant client
qclient = QdrantClient(host=QDRANT_HOST, port=QDRANT_PORT, timeout=3.0)

# Prom metrics
REQS = Counter("http_requests_total","Total HTTP requests",["service","endpoint","method","code"])
LAT  = Histogram("http_request_duration_seconds","Request latency",["service","endpoint","method"])
ANALYSES = Counter("ti_analyses_total","Analyses processed",["recommendation"])
SCORE_HIST = Histogram("ti_threat_score","Threat score",buckets=[0,0.1,0.3,0.5,0.8,1.0])

@app.before_request
def _b(): request._t0 = time.time()
@app.after_request
def _a(resp):
    try:
        ep = request.path or "/"
        REQS.labels(SERVICE_NAME, ep, request.method, str(resp.status_code)).inc()
        LAT.labels(SERVICE_NAME, ep, request.method).observe(max(0.0, time.time()-getattr(request,"_t0",time.time())))
    except Exception: pass
    return resp

@app.route('/metrics') 
def metrics(): return generate_latest(), 200, {"Content-Type": CONTENT_TYPE_LATEST}

# -------- Threat patterns (same as before, trimmed for brevity) ----------
THREAT_PATTERNS = {
    'sql_injection': [r"union.*select", r"select.*from", r"insert.*into", r"delete.*from", r"drop.*table", r"update.*set", r"or\s+1\s*=\s*1", r";\s*--", r"exec(\s|\()+", r"xp_cmdshell", r"sp_executesql"],
    'xss': [r"<script[^>]*>.*?</script>", r"<iframe[^>]*>.*?</iframe>", r"javascript:", r"on\w+\s*=", r"<img[^>]*onerror[^>]*>", r"alert\s*\(", r"prompt\s*\(", r"confirm\s*\(", r"eval\s*\(", r"document\.cookie", r"window\.location"],
    'path_traversal': [r"\.\./", r"\.\.", r"%2e%2e%2f", r"%252e%252e%252f", r"\.\.%2f", r"%2e%2e/", r"etc/passwd", r"windows/system32"],
    'command_injection': [r";\s*(ls|cat|whoami|wget|curl)", r"\|\s*nc", r"`.*`", r"\$\(.*\)", r"&&\s*", r"\|\|\s*"],
    'xxe': [r"<!DOCTYPE[^>]*\[.*\]>", r"<!ENTITY", r"SYSTEM\s+[\"']file:", r"SYSTEM\s+[\"']http:", r"<!ELEMENT"],
    'ldap_injection': [r"\*\|", r"\(\|\(", r"\)\|\)", r"[\(\)=\*]"]
}

BAD_IP_LISTS = [
    "https://raw.githubusercontent.com/stamparm/ipsum/master/ipsum.txt",
    "https://www.spamhaus.org/drop/drop.txt",
]

REQ_SUSPICIOUS_UA = ['sqlmap','nikto','nmap','burp','metasploit']

def ensure_qdrant():
    try:
        cols = qclient.get_collections().collections
        names = {c.name for c in cols}
        if QDRANT_COLLECTION not in names:
            qclient.recreate_collection(
                collection_name=QDRANT_COLLECTION,
                vectors_config=VectorParams(size=VEC_DIM, distance=Distance.COSINE)
            )
            logger.info(f"Created Qdrant collection: {QDRANT_COLLECTION} (dim={VEC_DIM})")
    except Exception as e:
        logger.warning(f"Qdrant ensure failed: {e}")

ensure_qdrant()

class ThreatIntelligence:
    def __init__(self):
        self.load_threat_data()

    def load_threat_data(self):
        try:
            if not redis_client.exists("bad_ips_loaded"):
                self.load_bad_ips()
                redis_client.setex("bad_ips_loaded", 86400, "true")
        except Exception as e:
            logger.error(f"Error loading threat data: {e}")

    def load_bad_ips(self):
        bad_ips = set()
        for url in BAD_IP_LISTS:
            try:
                r = requests.get(url, timeout=10)
                for line in r.text.splitlines():
                    line=line.strip()
                    if not line or line.startswith('#'): continue
                    ip = (line.split()[0]).strip()
                    try: ipaddress.ip_address(ip); bad_ips.add(ip)
                    except Exception: pass
            except Exception as e:
                logger.warning(f"Failed to load IPs from {url}: {e}")
        if bad_ips:
            redis_client.sadd("bad_ips", *list(bad_ips))
        logger.info(f"Loaded {len(bad_ips)} bad IPs")

    def featurize(self, data):
        """10-D vector aligned with RL-style features."""
        vec = [0.0]*10
        vec[0] = float(data.get('threat_score', 0.0) or 0.0)
        path = (data.get('path') or '')
        body = (data.get('content') or '').lower()
        vec[1] = min(len(path), 200)/200.0
        vec[2] = 1.0 if re.search(r"select|union|drop|--|\bor\b\s*1\s*=\s*1", (path+body), re.I) else 0.0
        vec[3] = 1.0 if re.search(r"<script|onerror|javascript:", (path+body), re.I) else 0.0
        vec[4] = float((data.get('request_rate') or 0.0))/100.0
        vec[5] = 1.0 if data.get('is_authenticated', False) else 0.0
        vec[6] = float(data.get('ip_reputation', 0.0) or 0.0)
        vec[7] = 1.0 if data.get('has_captcha_token', False) else 0.0
        vec[8] = float(data.get('previous_violations', 0) or 0)/10.0
        vec[9] = float(data.get('session_age', 0.0) or 0.0)/3600.0
        return vec

    def calculate_threat_score(self, data):
        score = 0.0; reasons=[]
        ip = data.get('ip')
        if ip and redis_client.sismember("bad_ips", ip): score += 0.5; reasons.append("Bad IP reputation")
        # simple rate heuristic
        if ip:
            k=f"rate:{ip}"; cur=redis_client.incr(k)
            if cur==1: redis_client.expire(k, 60)
            if cur>100: score+=0.3; reasons.append("Rate limit exceeded")
        content = (data.get('content','') or '')
        for att, pats in THREAT_PATTERNS.items():
            for p in pats:
                if re.search(p, content, re.I):
                    score += 0.7; reasons.append(f"{att} pattern detected"); break
        ua = (data.get('user_agent') or '').lower()
        for s in REQ_SUSPICIOUS_UA:
            if s in ua: score+=0.4; reasons.append(f"Suspicious user agent: {s}"); break
        if (data.get('method','GET') or '').upper() not in ['GET','POST','PUT','DELETE','PATCH','HEAD','OPTIONS']:
            score+=0.2; reasons.append("Unusual HTTP method")
        return min(score,1.0), reasons

ti = ThreatIntelligence()

def recommend(score: float) -> str:
    if score >= 0.8: return "BLOCK"
    if score >= 0.5: return "CHALLENGE"
    if score >= 0.3: return "MONITOR"
    return "ALLOW"

def upsert_qdrant(vector, payload):
    try:
        qclient.upsert(
            collection_name=QDRANT_COLLECTION,
            points=[PointStruct(id=str(uuid4()), vector=vector, payload=payload)]
        )
    except Exception as e:
        logger.warning(f"Qdrant upsert failed: {e}")

@app.route('/analyze', methods=['POST'])
def analyze_request():
    try:
        data = request.get_json(force=True, silent=True) or {}
        score, reasons = ti.calculate_threat_score(data)
        rec = recommend(score)
        vec = ti.featurize({**data, "threat_score": score})
        analysis_id = hashlib.sha256(json.dumps(data, sort_keys=True).encode()).hexdigest()[:16]
        payload = {
            "ip": data.get('ip'),
            "method": data.get('method'),
            "path": data.get('path') or data.get('url') or data.get('content','')[:120],
            "user_agent": data.get('user_agent'),
            "threat_score": score,
            "decision": rec,
            "reasons": reasons,
            "ts": datetime.utcnow().isoformat()
        }
        # Cache + Qdrant
        redis_client.setex(f"analysis:{analysis_id}", 3600, json.dumps(payload))
        upsert_qdrant(vec, payload)

        SCORE_HIST.observe(score); ANALYSES.labels(rec).inc()
        logger.info(f"TI: score={score:.2f} rec={rec} reasons={reasons}")
        return jsonify({'success': True, 'analysis_id': analysis_id, 'threat_score': score, 'reasons': reasons, 'recommendation': rec})
    except Exception as e:
        logger.exception("Error analyzing")
        return jsonify({'success': False, 'error': str(e)}), 500

@app.route('/similar', methods=['POST'])
def similar():
    """Body: { request: {...fields...} } OR { vector: [...] }, optional: limit, decision ('ALLOW'|'BLOCK'|...), score_min, score_max"""
    try:
        body = request.get_json(force=True, silent=True) or {}
        limit = int(body.get('limit', 5))
        decision_filter = body.get('decision')
        score_min = body.get('score_min'); score_max = body.get('score_max')

        if 'vector' in body and isinstance(body['vector'], list):
            query_vec = body['vector']
            if len(query_vec) != VEC_DIM:
                return jsonify({'success': False, 'error': f'vector must be length {VEC_DIM}'}), 400
        else:
            req = body.get('request', {})
            score = float(req.get('threat_score', 0.0) or 0.0)
            query_vec = ti.featurize({**req, "threat_score": score})

        q_filter = None
        must = []
        if decision_filter:
            must.append(FieldCondition(key="decision", match=MatchValue(value=decision_filter)))
        if score_min is not None:
            must.append({"key":"threat_score","range":{"gte":float(score_min)}})
        if score_max is not None:
            must.append({"key":"threat_score","range":{"lte":float(score_max)}})
        if must:
            q_filter = {"must": must}

        res = qclient.search(
            collection_name=QDRANT_COLLECTION,
            query_vector=query_vec,
            limit=limit,
            with_payload=True,
            score_threshold=None,
            query_filter=q_filter
        )
        out = []
        for p in res:
            out.append({
                "id": str(p.id),
                "score": float(p.score),
                "payload": p.payload
            })
        return jsonify({'success': True, 'neighbors': out})
    except Exception as e:
        logger.exception("Error in /similar")
        return jsonify({'success': False, 'error': str(e)}), 500

@app.route('/health', methods=['GET'])
def health():
    # Quick check Qdrant collection exists
    try:
        ensure_qdrant()
        return jsonify({'status': 'healthy', 'service': SERVICE_NAME, 'qdrant_collection': QDRANT_COLLECTION})
    except Exception as e:
        return jsonify({'status': 'degraded', 'error': str(e)}), 200

if __name__ == '__main__':
    ensure_qdrant()
    app.run(host='0.0.0.0', port=5001, debug=False)
EOF

    # requirements.txt (add qdrant-client)
    cat > requirements.txt << 'EOF'
Flask==3.0.0
flask-cors==4.0.0
redis==5.0.1
requests==2.31.0
prometheus-client==0.20.0
qdrant-client==1.7.3
EOF

    # Dockerfile (unchanged)
    cat > Dockerfile << 'EOF'
FROM python:3.11-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY app.py .
EXPOSE 5001
CMD ["python", "app.py"]
EOF

    log_success "Threat Intelligence service (with Qdrant) created"
}


# --- Patch rl-agent/app.py with training endpoints (idempotent) ---
setup_rl_training_api() {
    # Try common locations
    local candidates=(
        "${PROJECT_DIR}/waf-decision-tree/services/rl-agent/app.py"
        "${PROJECT_DIR}/waf-decision-tree/rl-agent/app.py"
        "${PROJECT_DIR}/services/rl-agent/app.py"
        "${PROJECT_DIR}/rl-agent/app.py"
    )
    local app=""
    for p in "${candidates[@]}"; do
        if [ -f "$p" ]; then app="$p"; break; fi
    done
    if [ -z "$app" ]; then
        log_error "rl-agent/app.py not found. Tried: ${candidates[*]}"
        return 1
    fi

    if grep -q "RL-Agent training API (append-only)" "$app"; then
        log_info "Training endpoints already present in: $app"
        return 0
    fi

    cat >> "$app" <<'PYCODE'
# === RL-Agent training API (append-only) =========================
from flask import request, jsonify
import os, glob, csv, time, threading, math
import numpy as np
import tensorflow as tf

MODEL_DIR = os.environ.get("MODEL_DIR", "/app/models")
TRAIN_DATA_GLOB = os.environ.get("TRAIN_DATA_GLOB", "/app/data/training/*/dataset.csv")

_train_lock = threading.Lock()
_train_status = {"running": False}

def _latest_dataset(pattern: str = TRAIN_DATA_GLOB):
    files = glob.glob(pattern)
    return max(files, key=os.path.getmtime) if files else None

def _extract_features(rows):
    # CSV columns: 0 start_time, 1 client_ip, 2 method, 3 path, 4 response_code,
    #              5 x_waf_decision, 6 x_waf_score, 7 bytes_received, 8 bytes_sent
    X_raw, y, methods = [], [], set()
    for r in rows:
        if len(r) < 7:
            continue
        method = (r[2] or "GET")[:10]
        path   = r[3] or "/"
        decision = (r[5] or "allow").lower()
        try: score = float(r[6])
        except Exception: score = 0.0
        methods.add(method)
        lo = path.lower()
        feat = [
            score,
            min(len(path), 4096),
            path.count("'") + path.count('"'),
            path.count("<") + path.count(">"),
            path.count("..") + (2 if "%2e%2e" in lo else 0),
            1 if "script" in lo else 0,
            1 if "union" in lo else 0,
            1 if " or " in f" {lo} " else 0,
            method
        ]
        X_raw.append(feat)
        y.append(0 if decision == "allow" else (1 if decision.startswith("block") else 2))
    mlist = sorted(list(methods)) or ["GET"]
    m_index = {m: i for i, m in enumerate(mlist)}
    X = []
    for row in X_raw:
        method = row.pop()
        onehot = [0.0] * len(mlist)
        onehot[m_index.get(method, 0)] = 1.0
        X.append(row + onehot)
    return np.array(X, dtype="float32"), np.array(y, dtype="int32")

def _build_model(input_dim: int, classes: int = 3):
    model = tf.keras.Sequential([
        tf.keras.layers.Input(shape=(input_dim,)),
        tf.keras.layers.Dense(32, activation="relu"),
        tf.keras.layers.Dense(32, activation="relu"),
        tf.keras.layers.Dense(classes, activation="softmax"),
    ])
    model.compile(optimizer="adam", loss="sparse_categorical_crossentropy", metrics=["accuracy"])
    return model

def _train_job(steps: int, dataset_glob: str | None):
    with _train_lock:
        _train_status.update({"running": True, "error": None, "started_at": time.time(), "steps": int(steps)})
        try:
            ds = _latest_dataset(dataset_glob or TRAIN_DATA_GLOB)
            if not ds:
                raise RuntimeError(f"No dataset found (glob={dataset_glob or TRAIN_DATA_GLOB})")
            with open(ds, newline="") as f:
                rows = list(csv.reader(f))
            X, y = _extract_features(rows)
            if len(y) < 50:
                raise RuntimeError(f"Too few samples to train: {len(y)}")
            epochs = max(1, int(math.ceil(steps / 50)))
            model = _build_model(X.shape[1], 3)
            model.fit(X, y, epochs=epochs, batch_size=64, verbose=0)
            os.makedirs(MODEL_DIR, exist_ok=True)
            model_path = os.path.join(MODEL_DIR, "policy.keras")
            model.save(model_path)
            _train_status.update({
                "running": False,
                "completed_at": time.time(),
                "samples": int(len(y)),
                "epochs": int(epochs),
                "model_path": model_path,
                "dataset": ds,
            })
        except Exception as e:
            _train_status.update({"running": False, "error": str(e)})

@app.post("/train")
def api_train():
    data = request.get_json(silent=True) or {}
    steps = int(data.get("steps", 300))
    dataset = data.get("dataset")
    if _train_status.get("running"):
        return jsonify({"ok": False, "error": "training_already_running"}), 409
    th = threading.Thread(target=_train_job, args=(steps, dataset), daemon=True)
    th.start()
    return jsonify({"ok": True, "started": True, "steps": steps, "dataset": dataset or "auto"}), 202

@app.get("/train/status")
def api_train_status():
    return jsonify(dict(_train_status))

@app.get("/health")
def api_health():
    return jsonify({"ok": True, "service": "rl-agent"}), 200
# === end RL-Agent training API (append-only) =====================
PYCODE
    log_success "Patched training endpoints into: $app"
}

# --- One-shot helper to patch & restart rl-agent ---
patch_rl_agent_for_training() {
  setup_rl_training_api || return 1
  patch_rl_training_api_lazy_tf || return 1
  ensure_rl_compose_dataset_mount || return 1
  rebuild_restart_rl_with_override || return 1

  # quick health check loop (wait up to ~20s)
  for i in $(seq 1 20); do
    if curl -fsS http://localhost:5002/health >/dev/null 2>&1; then
      log_success "RL Agent health endpoint OK"
      break
    fi
    sleep 1
    [ "$i" -eq 20 ] && log_warning "RL Agent health not reachable on :5002 yet"
  done
  log_success "RL Agent training API ready at http://localhost:5002/train"
}
# --- ensure RL agent sees host datasets via a compose override (idempotent) ---
ensure_rl_compose_dataset_mount() {
  local dc_dir; dc_dir="$(resolve_compose_root)" || return 1
  local override="${dc_dir}/docker-compose.rl.override.yml"

  mkdir -p "${PROJECT_DIR}/data" "${PROJECT_DIR}/models"

  cat > "${override}" <<'YAML'
services:
  rl-agent:
    environment:
      - MODEL_DIR=/app/models
      - TRAIN_DATA_GLOB=/app/data/training/*/dataset.csv
    volumes:
      - ./data:/app/data:rw
      - ./models:/app/models:rw
YAML
  log_success "Wrote override: ${override}"
  echo "${override}"
}
# --- rebuild & restart RL agent with the override applied ---
rebuild_restart_rl_with_override() {
  local dc_dir; dc_dir="$(resolve_compose_root)" || return 1
  local main="${dc_dir}/docker-compose.yml"
  local override="${dc_dir}/docker-compose.rl.override.yml"

  [ -f "${override}" ] || ensure_rl_compose_dataset_mount || return 1

  docker compose -f "${main}" -f "${override}" build rl-agent || return 1
  docker compose -f "${main}" -f "${override}" up -d rl-agent || return 1
  log_success "RL agent rebuilt and restarted with dataset mount"
}


resolve_compose_root() {
  local candidates=(
    "${PROJECT_DIR}"
    "${PROJECT_DIR}/waf-decision-tree"
    "$(cd "$(dirname "$0")" && pwd)"
    "$(cd "$(dirname "$0")"/waf-decision-tree 2>/dev/null && pwd)"
  )
  local d
  for d in "${candidates[@]}"; do
    if [ -f "${d}/docker-compose.yml" ]; then
      echo "${d}"
      return 0
    fi
  done
  log_error "Could not find docker-compose.yml (tried: ${candidates[*]})"
  return 1
}

# --- Make TF a lazy import + add /api/train alias (avoids startup crash/OOM) ---
patch_rl_training_api_lazy_tf() {
  # locate app.py
  local candidates=(
    "${PROJECT_DIR}/waf-decision-tree/services/rl-agent/app.py"
    "${PROJECT_DIR}/services/rl-agent/app.py"
    "${PROJECT_DIR}/waf-decision-tree/rl-agent/app.py"
    "${PROJECT_DIR}/rl-agent/app.py"
  )
  local app=""
  for p in "${candidates[@]}"; do [ -f "$p" ] && app="$p" && break; done
  if [ -z "$app" ]; then log_error "rl-agent/app.py not found"; return 1; fi

  # 1) Replace `import tensorflow as tf` with a try/except lazy import stub
  perl -0777 -pe 's/^\s*import\s+tensorflow\s+as\s+tf\s*$/try:\n    import tensorflow as tf\nexcept Exception:\n    tf = None\n/m' -i "$app"

  # 2) Ensure _build_model() imports TF inside (idempotent: only adds if missing)
  if ! grep -q 'global tf' "$app"; then
    perl -0777 -pe 's/def _build_model\((.*?)\):\n\s*model = tf\.keras\.Sequential/def _build_model(\1):\n    global tf\n    if tf is None:\n        import importlib\n        tf = importlib.import_module("tensorflow")\n    model = tf.keras.Sequential/s' -i "$app"
  fi

  # 3) Add /api/train alias if only /train exists
  if grep -qE '@app\.post\("/train"\)' "$app" && ! grep -qE '@app\.post\("/api/train"\)' "$app"; then
    cat >> "$app" <<'PY'
# alias for legacy callers
@app.post("/api/train")
def api_train_alias():
    return api_train()
PY
  fi

  log_success "Made TF lazy + added /api/train alias in: $app"
}


###############################################################################
# RL AGENT SERVICE
###############################################################################
setup_rl_agent() {
    log_info "Setting up RL Agent service..."

    mkdir -p "${PROJECT_DIR}/services/rl-agent"
    cd "${PROJECT_DIR}/services/rl-agent"

    cat > app.py << 'EOF'
import os, time, threading, random, pickle
import numpy as np
import tensorflow as tf
from flask import Flask, request, jsonify
from flask_cors import CORS
import redis
import logging
from datetime import datetime
from collections import deque

# Optional: federated learning
FL_ENABLE = os.environ.get("FL_ENABLE", "true").lower() == "true"
FL_SERVER = os.environ.get("FL_SERVER", "fl-aggregator:8085")
FL_DP_SIGMA = float(os.environ.get("FL_DP_SIGMA", "0.0"))  # Gaussian noise on weights (optional DP)

# Prometheus metrics
from prometheus_client import Counter, Histogram, Gauge, generate_latest, CONTENT_TYPE_LATEST

# If FL is enabled, import Flower lazily (keeps startup snappy if disabled)
_flwr = None
if FL_ENABLE:
    import flwr as _flwr

SERVICE_NAME = "rl_agent"
app = Flask(__name__)
CORS(app)

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

redis_client = redis.Redis(host='redis', port=6379, decode_responses=False)

REQS = Counter("http_requests_total", "Total HTTP requests", ["service","endpoint","method","code"])
LAT  = Histogram("http_request_duration_seconds", "Request latency in seconds", ["service","endpoint","method"])
DECISIONS = Counter("rl_decisions_total", "Decisions emitted", ["decision"])
FEEDBACKS = Counter("rl_feedback_total", "Feedback processed", ["type"])
REWARD_HIST = Histogram("rl_feedback_reward", "Reward distribution", buckets=[-20,-10,-5,-1,0,1,5,10,15])
MEMORY_SIZE = Gauge("rl_replay_memory_size", "Replay buffer size")

@app.before_request
def _t0(): request._t0 = time.time()
@app.after_request
def _t1(resp):
    try:
        ep = request.path or "/"
        REQS.labels(SERVICE_NAME, ep, request.method, str(resp.status_code)).inc()
        LAT.labels(SERVICE_NAME, ep, request.method).observe(max(0.0, time.time()-getattr(request,"_t0", time.time())))
    except Exception: pass
    return resp

@app.route('/metrics')
def metrics(): return generate_latest(), 200, {"Content-Type": CONTENT_TYPE_LATEST}

class RLAgent:
    def __init__(self, state_size=10, action_size=4):
        self.state_size = state_size
        self.action_size = action_size # 0:ALLOW,1:MONITOR,2:CHALLENGE,3:BLOCK
        self.memory = deque(maxlen=2000)
        self.epsilon = 0.1
        self.epsilon_min = 0.01
        self.epsilon_decay = 0.995
        self.learning_rate = 0.001
        self.gamma = 0.95
        self.model = self._build_model()
        self.target_model = self._build_model()
        self.update_target_model()

    def _build_model(self):
        m = tf.keras.Sequential([
            tf.keras.layers.Input(shape=(self.state_size,)),
            tf.keras.layers.Dense(128, activation='relu'),
            tf.keras.layers.Dropout(0.2),
            tf.keras.layers.Dense(64, activation='relu'),
            tf.keras.layers.Dropout(0.2),
            tf.keras.layers.Dense(32, activation='relu'),
            tf.keras.layers.Dense(self.action_size, activation='linear')
        ])
        m.compile(loss='mse', optimizer=tf.keras.optimizers.Adam(learning_rate=self.learning_rate))
        return m

    def update_target_model(self): self.target_model.set_weights(self.model.get_weights())
    @staticmethod
    def _to_2d(x): 
        a = np.asarray(x, dtype=float); 
        return a if a.ndim==2 else np.expand_dims(a,0)

    def remember(self, s, a, r, ns, done):
        self.memory.append((np.asarray(s, dtype=float).reshape(-1), int(a), float(r),
                            np.asarray(ns, dtype=float).reshape(-1), bool(done)))
        MEMORY_SIZE.set(len(self.memory))

    def act(self, state):
        s = np.asarray(state, dtype=float).reshape(1,-1)
        if np.random.random() <= self.epsilon: return random.randrange(self.action_size)
        q = self.model.predict(s, verbose=0)[0]
        return int(np.argmax(q))

    def replay(self, batch_size=32):
        if len(self.memory) < batch_size: return
        batch = random.sample(self.memory, batch_size)
        states = np.stack([b[0] for b in batch], axis=0)
        actions= np.array([b[1] for b in batch])
        rewards= np.array([b[2] for b in batch], dtype=float)
        next_states = np.stack([b[3] for b in batch], axis=0)
        dones  = np.array([b[4] for b in batch], dtype=bool)

        targets = self.model.predict(states, verbose=0)
        next_q  = self.target_model.predict(next_states, verbose=0)
        for i in range(batch_size):
            targets[i, actions[i]] = rewards[i] if dones[i] else rewards[i] + self.gamma * float(np.max(next_q[i]))
        self.model.fit(states, targets, epochs=1, verbose=0)
        if self.epsilon > self.epsilon_min: self.epsilon *= self.epsilon_decay

    def get_state_vector(self, request_data):
        s = np.zeros(self.state_size, dtype=float)
        s[0] = request_data.get('threat_score', 0.0)
        s[1] = len(request_data.get('path', '') or '')/100.0
        content = (request_data.get('content') or '').lower()
        s[2] = 1.0 if 'sql' in content else 0.0
        s[3] = 1.0 if 'script' in content else 0.0
        s[4] = (request_data.get('request_rate', 0.0) or 0.0)/100.0
        s[5] = 1.0 if request_data.get('is_authenticated', False) else 0.0
        s[6] = float(request_data.get('ip_reputation', 0.0) or 0.0)
        s[7] = 1.0 if request_data.get('has_captcha_token', False) else 0.0
        s[8] = (request_data.get('previous_violations', 0) or 0)/10.0
        s[9] = (request_data.get('session_age', 0.0) or 0.0)/3600.0
        return s

    def calculate_reward(self, action, feedback):
        if feedback.get('false_positive'): FEEDBACKS.labels("false_positive").inc(); return -10
        if feedback.get('true_positive'):  FEEDBACKS.labels("true_positive").inc();  return  10
        if feedback.get('false_negative'): FEEDBACKS.labels("false_negative").inc(); return -15
        # neutral shaping
        return {0:1, 1:0.5, 2:-0.5}.get(int(action), -1)

rl_agent = RLAgent()

# Load saved model if present
try:
    rl_agent.model = tf.keras.models.load_model('/app/models/rl_model.h5')
    rl_agent.target_model = tf.keras.models.load_model('/app/models/rl_target_model.h5')
    logger.info("Loaded saved RL models")
except Exception:
    logger.info("Starting with new RL models")

@app.route('/decide', methods=['POST'])
def decide():
    data = request.get_json(force=True, silent=True) or {}
    s = rl_agent.get_state_vector(data)
    action = rl_agent.act(s)
    decision = ['ALLOW','MONITOR','CHALLENGE','BLOCK'][action]
    DECISIONS.labels(decision).inc()
    decision_id = data.get('request_id', str(datetime.utcnow().timestamp()))
    payload = {'state': s, 'action': int(action), 'decision': decision, 'timestamp': datetime.utcnow().isoformat()}
    redis_client.setex(f"decision:{decision_id}", 3600, pickle.dumps(payload))
    conf = float(np.max(rl_agent.model.predict(rl_agent._to_2d(s), verbose=0)[0]))
    return jsonify({'success': True, 'decision': decision, 'action': int(action), 'confidence': conf, 'decision_id': decision_id})

@app.route('/feedback', methods=['POST'])
def feedback():
    data = request.get_json(force=True, silent=True) or {}
    decision_id = data.get('decision_id'); fb = data.get('feedback') or {}
    stored = redis_client.get(f"decision:{decision_id}")
    if not stored: return jsonify({'success': False, 'error': 'Decision not found'}), 404
    d = pickle.loads(stored)
    reward = rl_agent.calculate_reward(d['action'], fb); REWARD_HIST.observe(reward)
    prev = np.asarray(d['state'], dtype=float); nxt = prev.copy(); done = bool(fb.get('session_ended', False))
    rl_agent.remember(prev, d['action'], reward, nxt, done)
    if len(rl_agent.memory) > 32: rl_agent.replay()
    if redis_client.incr("update_counter") % 100 == 0:
        rl_agent.update_target_model(); logger.info("Updated target model")
    return jsonify({'success': True, 'reward': reward, 'epsilon': rl_agent.epsilon})

@app.route('/save_model', methods=['POST'])
def save_model():
    rl_agent.model.save('/app/models/rl_model.h5')
    rl_agent.target_model.save('/app/models/rl_target_model.h5')
    return jsonify({'success': True})

@app.route('/health')
def health(): return jsonify({'status':'healthy','service':SERVICE_NAME,'fl_enabled':FL_ENABLE,'fl_server':FL_SERVER})

@app.route('/metrics')
def m(): return generate_latest(), 200, {"Content-Type": CONTENT_TYPE_LATEST}

# ---------- Federated client ----------
def _dp(weights):
    if FL_DP_SIGMA <= 0: return weights
    noisy = []
    for w in weights:
        noisy.append(w + np.random.normal(0.0, FL_DP_SIGMA, size=w.shape))
    return noisy

def start_fl_client():
    if not FL_ENABLE:
        logger.info("FL disabled (FL_ENABLE=false)"); return
    class Client(_flwr.client.NumPyClient):
        def get_parameters(self, config): return rl_agent.model.get_weights()
        def fit(self, parameters, config):
            rl_agent.model.set_weights(parameters)
            steps = int(config.get("local_steps", 10))
            for _ in range(steps): rl_agent.replay(batch_size=32)
            rl_agent.update_target_model()
            w = _dp(rl_agent.model.get_weights())
            return w, len(rl_agent.memory), {"steps": steps}
        def evaluate(self, parameters, config):
            rl_agent.model.set_weights(parameters)
            # simple proxy loss; in RL this is non-trivial; return 0.0
            return 0.0, len(rl_agent.memory), {}
    def run():
        while True:
            try:
                _flwr.client.start_numpy_client(server_address=FL_SERVER, client=Client())
            except Exception as e:
                logger.warning(f"FL client disconnected/retry in 10s: {e}"); time.sleep(10)
    threading.Thread(target=run, daemon=True).start()

# kick off FL client thread at startup
start_fl_client()

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5002, debug=False)
EOF

    # requirements.txt (add flwr)
    cat > requirements.txt << 'EOF'
Flask==3.0.0
flask-cors==4.0.0
redis==5.0.1
tensorflow==2.15.0
numpy==1.24.3
prometheus-client==0.20.0
flwr==1.8.0
EOF

    # Dockerfile (unchanged except deps already include flwr)
  # Dockerfile (hardened: CA certs, timeouts, mirror fallback)
  cat > Dockerfile << 'EOF'
FROM python:3.11-slim

ARG PIP_INDEX_URL=https://pypi.org/simple
ARG PIP_EXTRA_INDEX_URL=

ENV PIP_DEFAULT_TIMEOUT=600 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PIP_PROGRESS_BAR=off

# gcc/g++ kept (TF wheels don’t need compile, but harmless)
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates gcc g++ \
 && update-ca-certificates \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY requirements.txt .

# Upgrade pip first; then install with long timeout; fallback to mirror
RUN python -m pip install --no-cache-dir -U pip setuptools wheel \
 && pip install --no-cache-dir --timeout 600 \
      --index-url "$PIP_INDEX_URL" --extra-index-url "$PIP_EXTRA_INDEX_URL" \
      -r requirements.txt \
 || (echo "Primary index timed out, retrying with Tsinghua mirror..." && \
     pip install --no-cache-dir --timeout 600 \
      --index-url https://pypi.tuna.tsinghua.edu.cn/simple \
      -r requirements.txt)

RUN mkdir -p /app/models
COPY app.py .
EXPOSE 5002
CMD ["python","app.py"]
EOF
}

###############################################################################
# DOCKER COMPOSE
###############################################################################

setup_docker_compose() {
    log_info "Setting up Docker Compose..."
    
    cat > "${PROJECT_DIR}/docker-compose.yml" << 'EOF'


services:
  envoy:
    build: ./envoy
    container_name: waf-envoy
    user: root  
    ports:
      - "8080:8080"
      - "8443:8443"
      - "9901:9901"
    volumes:
      - ./envoy/envoy.yaml:/etc/envoy/envoy.yaml:ro
      - ./wasm-filter/decision_tree.wasm:/etc/envoy/wasm/decision_tree.wasm:ro
      - ./certs:/etc/envoy/certs:ro
      - ./logs/envoy:/var/log/envoy
    networks: [waf-network]
    depends_on:
      - backend
      - captcha
      - threat-intelligence
      - rl-agent
      - redis
    restart: unless-stopped

  backend:
    image: nginx:alpine
    container_name: waf-backend
    volumes:
      - ./backend/html:/usr/share/nginx/html:ro
    networks: [waf-network]
    restart: unless-stopped

  captcha:
    build: ./services/captcha
    container_name: waf-captcha
    environment:
      - REDIS_HOST=redis
    ports:            # <-- publish to host for health checks
      - "5000:5000"
    networks: [waf-network]
    depends_on: [redis]
    restart: unless-stopped

  threat-intelligence:
    build: ./services/threat-intelligence
    container_name: waf-threat-intel
    environment:
      - REDIS_HOST=redis
      - QDRANT_HOST=qdrant
      - QDRANT_PORT=6333
      - QDRANT_COLLECTION=waf_requests_v1
    ports:            # <-- publish to host for health checks
      - "5001:5001"
    networks: [waf-network]
    depends_on: [redis]
    restart: unless-stopped

  rl-agent:
    build: ./services/rl-agent
    container_name: waf-rl-agent
    environment:
      - REDIS_HOST=redis
      - FL_ENABLE=true
      - FL_SERVER=fl-aggregator:8085
      - FL_DP_SIGMA=0.0
    volumes:
      - ./models:/app/models
    ports:            # <-- publish to host for health checks
      - "5002:5002"
    networks: [waf-network]
    depends_on: [redis]
    restart: unless-stopped
  fl-aggregator:
    build: ./services/fl-aggregator
    container_name: waf-fl-aggregator
    environment:
      - FL_ADDRESS=0.0.0.0:8085
      - FL_ROUNDS=50
      - FL_MIN_CLIENTS=1
      - FL_LOCAL_STEPS=10
    ports:
      - "8085:8085"   # Flower gRPC
      - "8086:8086"   # HTTP health
    networks: [waf-network]
    restart: unless-stopped

  redis:
    image: redis:7-alpine
    container_name: waf-redis
    command: redis-server --appendonly yes
    volumes:
      - redis-data:/data
    networks: [waf-network]
    restart: unless-stopped

  redis-exporter:
    image: oliver006/redis_exporter:v1.62.0
    container_name: waf-redis-exporter
    command: ["--redis.addr=redis://redis:6379"]
    ports:
      - "9121:9121"
    networks: [waf-network]
    depends_on: [redis]
    restart: unless-stopped

  qdrant:
    image: qdrant/qdrant
    container_name: waf-qdrant
    ports:
      - "6333:6333"
    volumes:
      - qdrant-data:/qdrant/storage
    networks: [waf-network]
    restart: unless-stopped

  prometheus:
    image: prom/prometheus
    container_name: waf-prometheus
    ports:
      - "9090:9090"
    volumes:
      - ./monitoring/prometheus/prometheus.yml:/etc/prometheus/prometheus.yml:ro
      - prometheus-data:/prometheus
    command:
      - '--config.file=/etc/prometheus/prometheus.yml'
      - '--storage.tsdb.path=/prometheus'
    networks: [waf-network]
    restart: unless-stopped

  grafana:
    image: grafana/grafana
    container_name: waf-grafana
    ports:
      - "3000:3000"
    environment:
      - GF_SECURITY_ADMIN_PASSWORD=coraza123
      - GF_INSTALL_PLUGINS=redis-datasource
    volumes:
      - ./monitoring/grafana/dashboards:/etc/grafana/provisioning/dashboards:ro
      - ./monitoring/grafana/datasources:/etc/grafana/provisioning/datasources:ro
      - grafana-data:/var/lib/grafana
    networks: [waf-network]
    depends_on: [prometheus]
    restart: unless-stopped

  elasticsearch:
    image: docker.elastic.co/elasticsearch/elasticsearch:8.11.0
    container_name: waf-elasticsearch
    environment:
      - discovery.type=single-node
      - "ES_JAVA_OPTS=-Xms512m -Xmx512m"
      - xpack.security.enabled=false
    volumes:
      - elasticsearch-data:/usr/share/elasticsearch/data
    ports:
      - "9200:9200"           # <-- add this
    networks: [waf-network]
    restart: unless-stopped


  kibana:
    image: docker.elastic.co/kibana/kibana:8.11.0
    container_name: waf-kibana
    ports:
      - "5601:5601"
    environment:
      - ELASTICSEARCH_HOSTS=http://elasticsearch:9200
    networks: [waf-network]
    depends_on: [elasticsearch]
    restart: unless-stopped

networks:
  waf-network:
    driver: bridge

volumes:
  redis-data:
  qdrant-data:
  prometheus-data:
  grafana-data:
  elasticsearch-data:
EOF

    log_success "Docker Compose configuration created"
}


###############################################################################
# MONITORING SETUP
###############################################################################

setup_monitoring() {
    log_info "Setting up monitoring configurations..."

    # Prometheus
    cat > "${PROJECT_DIR}/monitoring/prometheus/prometheus.yml" << 'EOF'
global:
  scrape_interval: 15s
  evaluation_interval: 15s

scrape_configs:
  - job_name: 'envoy'
    metrics_path: /stats/prometheus
    static_configs: [{ targets: ['envoy:9901'] }]

  - job_name: 'captcha'
    metrics_path: /metrics
    static_configs: [{ targets: ['captcha:5000'] }]

  - job_name: 'threat-intelligence'
    metrics_path: /metrics
    static_configs: [{ targets: ['threat-intelligence:5001'] }]

  - job_name: 'rl-agent'
    metrics_path: /metrics
    static_configs: [{ targets: ['rl-agent:5002'] }]

  - job_name: 'redis'
    static_configs: [{ targets: ['redis-exporter:9121'] }]

  - job_name: 'qdrant'
    metrics_path: /metrics
    static_configs: [{ targets: ['qdrant:6333'] }]
EOF

    # Grafana datasource
    mkdir -p "${PROJECT_DIR}/monitoring/grafana/datasources"
    cat > "${PROJECT_DIR}/monitoring/grafana/datasources/prometheus.yml" << 'EOF'
apiVersion: 1
datasources:
  - name: Prometheus
    type: prometheus
    access: proxy
    url: http://prometheus:9090
    isDefault: true
EOF

    # Grafana dashboards provider
    mkdir -p "${PROJECT_DIR}/monitoring/grafana/dashboards"
    cat > "${PROJECT_DIR}/monitoring/grafana/dashboards/dashboards.yml" << 'EOF'
apiVersion: 1
providers:
  - name: default
    orgId: 1
    folder: ""
    type: file
    disableDeletion: false
    updateIntervalSeconds: 10
    options:
      path: /etc/grafana/provisioning/dashboards
      foldersFromFilesStructure: false
EOF

    # Example dashboard stays as-is (your JSON)
    cat > "${PROJECT_DIR}/monitoring/grafana/dashboards/waf-dashboard.json" << 'EOF'
{
  "dashboard": {
    "title": "WAF Decision Tree Dashboard",
    "panels": [
      { "title": "Request Rate", "targets":[{ "expr":"rate(envoy_http_ingress_http_downstream_rq_total[5m])"}]},
      { "title": "Decision Distribution", "targets":[{ "expr":"sum by (decision) (waf_decisions_total)"}]},
      { "title": "Threat Score p95", "targets":[{ "expr":"histogram_quantile(0.95, waf_threat_score_bucket)"}]}
    ]
  }
}
EOF

    log_success "Monitoring configuration created"
}


###############################################################################
# TEST SCRIPTS
###############################################################################
setup_test_scripts() {
  log_info "Creating test scripts..."

  mkdir -p "${PROJECT_DIR}/scripts"

  # Hardened WAF test (robust header parsing)
  cat > "${PROJECT_DIR}/scripts/waf-test.sh" << 'EOF'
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
EOF
  chmod +x "${PROJECT_DIR}/scripts/waf-test.sh"

 

  # CAPTCHA E2E (keeps your fallback, still works if the Location points to HTML page)
  cat > "${PROJECT_DIR}/scripts/test-captcha-e2e.sh" << 'EOF'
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
EOF
  chmod +x "${PROJECT_DIR}/scripts/test-captcha-e2e.sh"

  log_success "Test scripts created/updated"
}

setup_qdrant_scripts() {
  mkdir -p "${PROJECT_DIR}/scripts"
  cat > "${PROJECT_DIR}/scripts/test-qdrant.sh" << 'EOF'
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
EOF
  chmod +x "${PROJECT_DIR}/scripts/test-qdrant.sh"
  log_success "Qdrant test script created"
}

setup_fl_aggregator() {
  log_info "Setting up Federated Learning Aggregator..."

  mkdir -p "${PROJECT_DIR}/services/fl-aggregator"
  cd "${PROJECT_DIR}/services/fl-aggregator"

  # app.py: runs Flower server (port 8085) + Flask health (port 8086)
  cat > app.py << 'EOF'
import os, threading, time
from flask import Flask, jsonify
import flwr as fl

FL_ADDRESS = os.environ.get("FL_ADDRESS", "0.0.0.0:8085")
FL_ROUNDS  = int(os.environ.get("FL_ROUNDS", "50"))
MIN_CLIENTS= int(os.environ.get("FL_MIN_CLIENTS", "1"))
LOCAL_STEPS= int(os.environ.get("FL_LOCAL_STEPS", "10"))

app = Flask(__name__)

@app.route("/health")
def health():
    return jsonify({"status":"healthy","service":"fl-aggregator",
                    "address":FL_ADDRESS,"rounds":FL_ROUNDS,
                    "min_clients":MIN_CLIENTS,"local_steps":LOCAL_STEPS})

def on_fit_config(rnd: int):
    # tell clients how much local training to do per round
    return {"local_steps": LOCAL_STEPS}

def run_flower():
    strategy = fl.server.strategy.FedAvg(
        fraction_fit=1.0,
        fraction_evaluate=0.0,
        min_fit_clients=MIN_CLIENTS,
        min_available_clients=MIN_CLIENTS,
        on_fit_config_fn=on_fit_config,
    )
    fl.server.start_server(
        server_address=FL_ADDRESS,
        strategy=strategy,
        config=fl.server.ServerConfig(num_rounds=FL_ROUNDS),
    )

if __name__ == "__main__":
    t = threading.Thread(target=run_flower, daemon=True)
    t.start()
    # give Flower a moment to bind
    time.sleep(1.0)
    app.run(host="0.0.0.0", port=8086, debug=False)
EOF

  # requirements
  cat > requirements.txt << 'EOF'
flwr==1.8.0
Flask==3.0.0
EOF

  # Dockerfile (hardened: CA certs, longer timeouts, mirror fallback)
  cat > Dockerfile << 'EOF'
FROM python:3.11-slim

# Optional: allow overriding indexes at build time
ARG PIP_INDEX_URL=https://pypi.org/simple
ARG PIP_EXTRA_INDEX_URL=

ENV PIP_DEFAULT_TIMEOUT=300 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PIP_PROGRESS_BAR=off

# TLS roots (avoids SSL hiccups) + small base hygiene
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates \
 && update-ca-certificates \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY requirements.txt .

# 1) try primary index with long timeout
# 2) if it times out, retry with a reliable mirror
RUN python -m pip install --no-cache-dir -U pip setuptools wheel \
 && pip install --no-cache-dir --timeout 300 \
      --index-url "$PIP_INDEX_URL" --extra-index-url "$PIP_EXTRA_INDEX_URL" \
      -r requirements.txt \
 || (echo "Primary index timed out, retrying with Tsinghua mirror..." && \
     pip install --no-cache-dir --timeout 300 \
      --index-url https://pypi.tuna.tsinghua.edu.cn/simple \
      -r requirements.txt)

COPY app.py .
EXPOSE 8085 8086
CMD ["python","app.py"]
EOF


  log_success "FL Aggregator created"
}


###############################################################################
# BACKEND APPLICATION
###############################################################################

setup_backend() {
    log_info "Setting up backend application..."
    
    mkdir -p "${PROJECT_DIR}/backend/html"
    
    cat > "${PROJECT_DIR}/backend/html/index.html" << 'EOF'
<!DOCTYPE html>
<html>
<head>
    <title>Protected Application</title>
    <style>
        body {
            font-family: Arial, sans-serif;
            max-width: 800px;
            margin: 50px auto;
            padding: 20px;
        }
        .status {
            background: #4CAF50;
            color: white;
            padding: 10px;
            border-radius: 5px;
            margin-bottom: 20px;
        }
        .info {
            background: #f4f4f4;
            padding: 15px;
            border-radius: 5px;
            margin: 10px 0;
        }
    </style>
</head>
<body>
    <h1>Protected Application</h1>
    <div class="status">✓ Successfully accessed through WAF</div>
    
    <div class="info">
        <h3>WAF Decision Tree Active</h3>
        <p>This application is protected by an AI-powered Web Application Firewall with:</p>
        <ul>
            <li>Real-time threat detection</li>
            <li>Machine learning-based decision making</li>
            <li>CAPTCHA challenges for suspicious requests</li>
            <li>Continuous learning through feedback</li>
        </ul>
    </div>
    
    <div class="info">
        <h3>Test the WAF</h3>
        <p>Try these test vectors to see the WAF in action:</p>
        <ul>
            <li><a href="/?id=1' OR '1'='1">SQL Injection Test</a> (will be blocked)</li>
            <li><a href="/?input=<script>alert('xss')</script>">XSS Test</a> (will trigger challenge)</li>
            <li><a href="/../../etc/passwd">Path Traversal Test</a> (will be blocked)</li>
        </ul>
    </div>
</body>
</html>
EOF

    log_success "Backend application created"
}

###############################################################################
# BUILD AND DEPLOY
###############################################################################

build_wasm() {
  log_info "Building WASM filter..."
  cd "${PROJECT_DIR}/wasm-filter"

  ensure_wasm_path_ok

  docker run --rm -v "$(pwd)":/work -w /work golang:1.21 /usr/local/go/bin/go mod download
  docker run --rm -v "$(pwd)":/work -w /work golang:1.21 /usr/local/go/bin/go mod tidy

  docker run --rm -v "$(pwd)":/work -w /work tinygo/tinygo:0.30.0 \
    tinygo build -o decision_tree.wasm -scheduler=none -target=wasi main.go

  [ -f decision_tree.wasm ] || log_error "Failed to build WASM (decision_tree.wasm not created)"
  log_success "WASM filter built successfully"
}




deploy_services() {
  log_info "Deploying services with Docker Compose..."

  # Prefer Compose v2 if present
  if docker compose version &>/dev/null; then COMPOSE_CMD="docker compose"; fi
  export COMPOSE_IGNORE_ORPHANS=1

  # Ensure network exists
  docker network create ${DOCKER_NETWORK} 2>/dev/null || true

  # Build WASM if missing
  if [ ! -s "${PROJECT_DIR}/wasm-filter/decision_tree.wasm" ]; then
    log_warning "WASM missing; building now…"
    build_wasm
  fi

  # Validate Envoy (YAML + volumes exist) BEFORE we bring it up
  validate_envoy

  # Workaround legacy docker-compose v1 'ContainerConfig' bug: pre-clean
  log_info "Pre-cleaning old containers/images…"
  for c in waf-envoy waf-backend waf-captcha waf-threat-intel waf-rl-agent waf-redis waf-redis-exporter waf-qdrant waf-prometheus waf-grafana waf-kibana; do
    docker rm -f "$c" >/dev/null 2>&1 || true
  done
  docker image rm -f waf-decision-tree_envoy:latest >/dev/null 2>&1 || true

  compose build
  compose up -d --force-recreate --renew-anon-volumes

  # Quick post-check for Envoy specifically; print logs if not healthy
  sleep 2
  if ! docker ps --format '{{.Names}} {{.Status}}' | grep -q '^waf-envoy .*Up'; then
    log_warning "Envoy not running yet; tailing logs:"
    compose logs --tail=200 envoy || true
  fi

  log_success "Services deployed"
}


rebuild_envoy() {
  log_info "Rebuilding Envoy…"
  compose build envoy
  compose up -d envoy
  log_success "Envoy rebuilt & restarted"
}

rebuild_rl() {
  log_info "Rebuilding RL Agent…"
  compose build rl-agent
  compose up -d rl-agent
  log_success "RL Agent rebuilt & restarted"
}

rotate_certs() {
  log_info "Rotating TLS certs…"
  generate_certificates
  rebuild_envoy
}



ci() {
  log_info "Running CI test pack…"
  set -e
  "${PROJECT_DIR}/scripts/waf-test.sh"
  "${PROJECT_DIR}/scripts/test-aux-services.sh"
  "${PROJECT_DIR}/scripts/test-captcha-e2e.sh"
  log_success "All CI tests passed"
}

rl_train() {
  local steps="${1:-300}"
  local url="${RL_AGENT_URL:-http://localhost:5002/train}"
  log_info "Triggering RL Agent training (steps=$steps) via ${url}"
  if ! curl -fsS -X POST "$url" -H 'Content-Type: application/json' \
        -d "{\"steps\": ${steps}}" >/dev/null 2>&1; then
    log_warning "Primary /train failed, trying /api/train"
    curl -fsS -X POST "http://localhost:5002/api/train" -H 'Content-Type: application/json' \
         -d "{\"steps\": ${steps}}" >/dev/null 2>&1 \
      || log_error "Could not trigger RL Agent training (no endpoint)."
  fi
}


restart_all() {
  log_info "Restarting all containers (no rebuild)…"
  compose up -d
  health_checks
}

logs() {
  local svc="${1:-envoy}"    # e.g. envoy, backend, captcha, threat-intelligence, rl-agent
  log_info "Tailing logs for: $svc (Ctrl+C to stop)…"
  compose logs -f "$svc"
}

envoy_stats() {
  log_info "Envoy top stats (filtered)…"
  echo "— admin: http://localhost:9901"
  echo
  curl -s http://localhost:9901/stats | egrep -i \
    'wasm|http.*downstream_rq_(total|x{2})|listener|cluster\.*upstream_cx_active|ssl\.handshake' | head -n 80
}

envoy_dump() {
  log_info "Saving Envoy config dump to ./logs/envoy/config_dump.json"
  mkdir -p "${PROJECT_DIR}/logs/envoy"
  curl -s http://localhost:9901/config_dump > "${PROJECT_DIR}/logs/envoy/config_dump.json"
  log_success "Wrote: ${PROJECT_DIR}/logs/envoy/config_dump.json"
}

support_bundle() {
  # quick “grab everything” for debugging
  ts="$(date +%Y%m%d-%H%M%S)"
  out="${PROJECT_DIR}/logs/support-${ts}"
  mkdir -p "$out"
  log_info "Collecting support bundle into $out"
  compose ps > "$out/compose-ps.txt"
  docker version > "$out/docker-version.txt"
  docker info > "$out/docker-info.txt"
  curl -s http://localhost:9901/stats > "$out/envoy-stats.txt" || true
  curl -s http://localhost:9901/clusters > "$out/envoy-clusters.txt" || true
  curl -s http://localhost:9901/listeners > "$out/envoy-listeners.txt" || true
  curl -s http://localhost:9901/config_dump > "$out/envoy-config-dump.json" || true
  compose logs --no-color > "$out/all-logs.txt"
  log_success "Bundle ready: $out"
}
logs_envoy() { compose logs --tail="${1:-200}" envoy; }
logs_rl()    { compose logs --tail="${1:-200}" rl-agent; }
logs_fl()    { compose logs --tail="${1:-200}" fl-aggregator; }
logs_qdrant() { compose logs --tail="${1:-200}" qdrant; }
logs_prometheus() { compose logs --tail="${1:-200}" prometheus; }
logs_grafana() { compose logs --tail="${1:-200}" grafana; }
logs_kibana() { compose logs --tail="${1:-200}" kibana; }

###############################################################################
# HEALTH CHECKS
###############################################################################

health_checks() {
  log_info "Performing health checks..."

  declare -A urls=(
    ["Envoy readiness"]="http://localhost:9901/ready"
    ["Backend via Envoy"]='http://localhost:8080/'
    ["CAPTCHA service"]='http://localhost:5000/health'
    ["Threat Intelligence"]='http://localhost:5001/health'
    ["RL Agent"]='http://localhost:5002/health'
    ["FL Aggregator"]="http://localhost:8086/health"
    ["Prometheus"]='http://localhost:9090/-/ready'
    ["Grafana"]='http://localhost:3000/api/health'
    ["Kibana"]='http://localhost:5601/api/status'
    ["Qdrant"]='http://localhost:6333/healthz'
  )

  # Retry loop for Envoy and backend via Envoy (others one-shot)
  retry_probe() {
    local name="$1" url="$2" tries=10
    for i in $(seq 1 $tries); do
      if curl -fsS -m 5 "$url" >/dev/null 2>&1; then
        log_success "$name OK"; return 0
      fi
      sleep 2
    done
    log_warning "$name not responding"
    return 1
  }

  all_healthy=true
  retry_probe "Envoy readiness" "${urls["Envoy readiness"]}" || all_healthy=false
  retry_probe "Backend via Envoy" "${urls["Backend via Envoy"]}" || all_healthy=false

  for name in "CAPTCHA service" "Threat Intelligence" "RL Agent" "Prometheus" "Grafana" "Kibana" "Qdrant"; do
    if curl -fsS -m 5 "${urls[$name]}" >/dev/null 2>&1; then
      log_success "$name OK"
    else
      log_warning "$name not responding"
      all_healthy=false
    fi
  done

  if [ "$all_healthy" = true ]; then
    log_success "All services are healthy"
  else
    # If Envoy is the problem, dump logs to help immediately
    if ! curl -fsS -m 2 "${urls["Envoy readiness"]}" >/dev/null 2>&1; then
      log_warning "Dumping Envoy logs for diagnosis:"
      compose logs --tail=200 envoy || true
    fi
    log_warning "Some services may still be starting up"
  fi
}


###############################################################################
# CLEANUP
###############################################################################

cleanup() {
  log_info "Cleaning up..."
  compose down -v --remove-orphans
  docker network rm ${DOCKER_NETWORK} 2>/dev/null || true
  log_success "Cleanup complete"
}

###############################################################################
# MAIN MENU
###############################################################################

show_menu() {
  echo -e "\n${BLUE}╔════════════════════════════════════════╗${NC}"
  echo -e "${BLUE}║   WAF DECISION TREE SETUP MENU        ║${NC}"
  echo -e "${BLUE}╠════════════════════════════════════════╣${NC}"
  echo -e "${BLUE}║${NC}  1. Full Installation                 ${BLUE}║${NC}"
  echo -e "${BLUE}║${NC}  2. Build WASM Filter Only            ${BLUE}║${NC}"
  echo -e "${BLUE}║${NC}  3. Deploy Services                   ${BLUE}║${NC}"
  echo -e "${BLUE}║${NC}  4. Run Tests                         ${BLUE}║${NC}"
  echo -e "${BLUE}║${NC}  5. View Monitoring                   ${BLUE}║${NC}"
  echo -e "${BLUE}║${NC}  6. Health Checks                     ${BLUE}║${NC}"
  echo -e "${BLUE}║${NC}  7. Cleanup                           ${BLUE}║${NC}"
  echo -e "${BLUE}║${NC}  8. Rebuild Envoy                     ${BLUE}║${NC}"
  echo -e "${BLUE}║${NC}  9. Rebuild RL Agent                  ${BLUE}║${NC}"
  echo -e "${BLUE}║${NC} 10. Rotate TLS Certificates           ${BLUE}║${NC}"
  echo -e "${BLUE}║${NC} 11. Validate Envoy Configuration      ${BLUE}║${NC}"
  echo -e "${BLUE}║${NC} 12. Run CI Tests                      ${BLUE}║${NC}"
  echo -e "${BLUE}║${NC} 13. Train RL Agent (200 episodes)     ${BLUE}║${NC}"
  echo -e "${BLUE}║${NC} 14. Restart All Services              ${BLUE}║${NC}"
  echo -e "${BLUE}║${NC} 15. View Logs (default: envoy)        ${BLUE}║${NC}"
  echo -e "${BLUE}║${NC} 16. Envoy Stats                       ${BLUE}║${NC}"
  echo -e "${BLUE}║${NC} 17. Envoy Config Dump                 ${BLUE}║${NC}"
  echo -e "${BLUE}║${NC} 18. Support Bundle                    ${BLUE}║${NC}"
  echo -e "${BLUE}║${NC} 19. Setup Qdrant (Threat Intelligence)${BLUE}║${NC}"
  echo -e "${BLUE}║${NC} 20. Test Qdrant                       ${BLUE}║${NC}"
  echo -e "${BLUE}║${NC} 21. Rebuild Threat Intelligence       ${BLUE}║${NC}"
  echo -e "${BLUE}║${NC} 22. Cleanup Environment               ${BLUE}║${NC}"
  echo -e "${BLUE}║${NC} 23. Aux services tests (CAPTCHA/RL/TI)${BLUE}║${NC}"
  echo -e "${BLUE}║${NC} 24. CAPTCHA e2e (solve & replay)      ${BLUE}║${NC}"
  echo -e "${BLUE}║${NC} 25. RL training loop (200 eps)        ${BLUE}║${NC}"
  echo -e "${BLUE}║${NC} 26. Exit                              ${BLUE}║${NC}"
  echo -e "${BLUE}╚════════════════════════════════════════╝${NC}"
  echo -n "Select option: "
}



###############################################################################
# MAIN EXECUTION
###############################################################################

main() {
  if [ $# -gt 0 ]; then
    case "$1" in
      install|full)                     full_installation ;;
      deploy|up|start)                  deploy_services; health_checks ;;
      health|healthcheck)               health_checks ;;
      build-wasm|build_wasm)            build_wasm ;;

      restart-envoy|restart_envoy)      restart_envoy; health_checks ;;
      rebuild-envoy|rebuild_envoy)      rebuild_envoy; health_checks ;;

      logs-envoy) shift || true; compose logs --tail="${1:-200}" envoy ;;
      logs-rl)   shift || true; compose logs --tail="${1:-200}" rl-agent ;;
      logs-fl|logs-aggregator)
                 shift || true; compose logs --tail="${1:-200}" fl-aggregator ;;

      refresh-wasm|refresh_wasm)        refresh_wasm ;;

      test)       "${PROJECT_DIR}/scripts/test-waf.sh" ;;
      monitor)    "${PROJECT_DIR}/scripts/monitor.sh" ;;

      enable-fl)
                setup_fl_aggregator
                setup_rl_agent
                setup_docker_compose
                # NEW: patch RL agent and make sure it sees datasets
                patch_rl_agent_for_training
                compose build rl-agent fl-aggregator
                compose up -d rl-agent fl-aggregator
                health_checks
                ;;

      restart-fl)
                # Re-ensure patch on restart as well (idempotent)
                patch_rl_agent_for_training
                compose up -d --force-recreate rl-agent fl-aggregator
                health_checks
                ;;
      patch-rl-train)       patch_rl_agent_for_training ;;
      compose-root)         resolve_compose_root ;;
      patch-rl-lazy-tf)     patch_rl_training_api_lazy_tf ;;
  
      rl-train)           shift || true; rl_train "${1:-300}" ;;
      validate-envoy|validate_envoy)  validate_envoy ;;
      rotate-certs|rotate_certs)      rotate_certs ;;
      ci)          ci ;;
      restart-all|restart_all)         restart_all ;;
      logs)        shift || true; logs "${1:-envoy}" ;;
      envoy-stats|envoy_stats)         envoy_stats ;;
      envoy-dump|envoy_dump)           envoy_dump ;;
      support-bundle|support_bundle)   support_bundle ;;
      setup-qdrant|setup_qdrant)       setup_qdrant_scripts ;;
      test-qdrant|test_qdrant)         "${PROJECT_DIR}/scripts/test-qdrant.sh" ;;
      rebuild-threat-intel|rebuild_threat_intel)  
        compose build threat-intelligence
        compose up -d threat-intelligence
        health_checks
        ;;    

      cleanup)    cleanup ;;
      *)          log_error "Unknown command: $1" ;;
    esac
    exit 0
  fi

  while true; do
    show_menu
    read -r choice
    case "$choice" in
      1)  full_installation ;;
      2)  build_wasm ;;
      3)  deploy_services ;;
      4)  "${PROJECT_DIR}/scripts/test-waf.sh" ;;
      5)  "${PROJECT_DIR}/scripts/monitor.sh" ;;
      6)  health_checks ;;
      7)  cleanup ;;
      8)  rebuild_envoy ;;
      9)  rebuild_rl ;;
      10) rotate_certs ;;
      11) validate_envoy ;;
      12) ci ;;
      13) "${PROJECT_DIR}/scripts/test-rl-train.sh" 200 ;;
      14) restart_all ;;
      15) logs envoy ;;
      16) envoy_stats ;;
      17) envoy_dump ;;
      18) support_bundle ;;
      19) setup_threat_intelligence; setup_docker_compose; setup_qdrant_scripts; compose build threat-intelligence; compose up -d threat-intelligence; health_checks ;;
      20) "${PROJECT_DIR}/scripts/test-qdrant.sh" ;;
      21) compose build threat-intelligence; compose up -d threat-intelligence; health_checks ;;
      22) cleanup ;;
      23) "${PROJECT_DIR}/scripts/test-aux-services.sh" ;;
      24) "${PROJECT_DIR}/scripts/test-captcha-e2e.sh" ;;
      25) "${PROJECT_DIR}/scripts/test-rl-train.sh" 200 ;;
      26) log_info "Exiting..."; exit 0 ;;
      *)  log_warning "Invalid option" ;;
    esac
  done
}

full_installation() {
  log_info "Starting full WAF Decision Tree installation..."

  system_checks
  setup_project_structure
  generate_certificates
  setup_envoy
  setup_wasm_filter
  setup_captcha_service
  setup_threat_intelligence
  setup_rl_agent
  setup_docker_compose
  setup_monitoring
  setup_test_scripts
  setup_backend
  build_wasm
  deploy_services
  health_checks

  echo -e "\n${GREEN}╔════════════════════════════════════════════════════════╗${NC}"
  echo -e "${GREEN}║         WAF DECISION TREE SETUP COMPLETE!             ║${NC}"
  echo -e "${GREEN}╠════════════════════════════════════════════════════════╣${NC}"
  echo -e "${GREEN}║${NC} Access Points:                                       ${GREEN}║${NC}"
  echo -e "${GREEN}║${NC}   • Application: https://localhost:8443              ${GREEN}║${NC}"
  echo -e "${GREEN}║${NC}   • Grafana: http://localhost:3000 (admin/coraza123) ${GREEN}║${NC}"
  echo -e "${GREEN}║${NC}   • Prometheus: http://localhost:9090                ${GREEN}║${NC}"
  echo -e "${GREEN}║${NC}   • Kibana: http://localhost:5601                    ${GREEN}║${NC}"
  echo -e "${GREEN}║${NC}   • Envoy Admin: http://localhost:9901               ${GREEN}║${NC}"
  echo -e "${GREEN}║${NC}                                                      ${GREEN}║${NC}"
  echo -e "${GREEN}║${NC} Test Commands:                                       ${GREEN}║${NC}"
  echo -e "${GREEN}║${NC}   • ./scripts/test-waf.sh                            ${GREEN}║${NC}"
  echo -e "${GREEN}║${NC}   • ./scripts/monitor.sh                             ${GREEN}║${NC}"
  echo -e "${GREEN}╚════════════════════════════════════════════════════════╝${NC}"
}

main "$@"



