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
  ensure_compose
  ${COMPOSE_CMD} -f "${PROJECT_DIR}/docker-compose.yml" "$@"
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
  [ -s "${PROJECT_DIR}/wasm-filter/decision_tree.wasm" ] || log_error "Missing wasm: ${PROJECT_DIR}/wasm-filter/decision_tree.wasm"
  [ -s "${PROJECT_DIR}/certs/server.crt" ] || log_error "Missing TLS cert: ${PROJECT_DIR}/certs/server.crt"
  [ -s "${PROJECT_DIR}/certs/server.key" ] || log_error "Missing TLS key: ${PROJECT_DIR}/certs/server.key"

  # Preflight: confirm files are visible in the same image we validate with
  docker run --rm --user 0:0 \
    -v "${PROJECT_DIR}/certs:/etc/envoy/certs:ro" \
    -v "${PROJECT_DIR}/wasm-filter/decision_tree.wasm:/etc/envoy/wasm/decision_tree.wasm:ro" \
    envoyproxy/envoy:contrib-v1.28.0 \
    sh -lc 'ls -l /etc/envoy/certs && ls -l /etc/envoy/wasm || true'

  # Actual validation (run as root to avoid key perms issues)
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

    # Root CA
    openssl genrsa -out ca.key 2048
    openssl req -x509 -new -nodes -sha256 -days 825 \
        -key ca.key -out ca.crt \
        -subj "/C=US/ST=State/L=City/O=WAF Root CA/CN=WAF-CA"

    # Server key + CSR
    openssl genrsa -out server.key 2048
    openssl req -new -key server.key -out server.csr -config openssl.cnf

    # Sign server cert with our CA (preserve SAN)
    openssl x509 -req -in server.csr -CA ca.crt -CAkey ca.key -CAcreateserial \
        -out server.crt -days 825 -sha256 -extfile openssl.cnf -extensions v3_req

    cat server.crt ca.crt > server_fullchain.crt

    # <<< important: make validator able to read >>>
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
    address:
      socket_address:
        address: 0.0.0.0
        port_value: 8080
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
              routes:
              - match: { prefix: "/captcha" }
                route:
                  cluster: captcha_service
                  prefix_rewrite: "/"
              - match: { prefix: "/blocked" }
                direct_response:
                  status: 403
                  body: { inline_string: "Access Denied by WAF" }
              - match: { prefix: "/" }
                route:
                  cluster: backend_service
                  timeout: 30s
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
                  code:
                    local:
                      filename: "/etc/envoy/wasm/decision_tree.wasm"
                configuration:
                  "@type": "type.googleapis.com/google.protobuf.StringValue"
                  value: |
                    {
                      "threat_intel_url": "http://threat-intelligence:5001",
                      "rl_agent_url": "http://rl-agent:5002",
                      "captcha_url": "http://captcha:5000",
                      "qdrant_url": "http://qdrant:6333",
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
            typed_config:
              "@type": type.googleapis.com/envoy.extensions.filters.http.router.v3.Router

  # HTTPS listener
  - name: listener_https
    address:
      socket_address:
        address: 0.0.0.0
        port_value: 8443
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
              routes:
              - match: { prefix: "/captcha" }
                route:
                  cluster: captcha_service
                  prefix_rewrite: "/"
              - match: { prefix: "/blocked" }
                direct_response:
                  status: 403
                  body: { inline_string: "Access Denied by WAF" }
              - match: { prefix: "/" }
                route:
                  cluster: backend_service
                  timeout: 30s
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
                  code:
                    local:
                      filename: "/etc/envoy/wasm/decision_tree.wasm"
                configuration:
                  "@type": "type.googleapis.com/google.protobuf.StringValue"
                  value: |
                    {
                      "threat_intel_url": "http://threat-intelligence:5001",
                      "rl_agent_url": "http://rl-agent:5002",
                      "captcha_url": "http://captcha:5000",
                      "qdrant_url": "http://qdrant:6333",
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
            typed_config:
              "@type": type.googleapis.com/envoy.extensions.filters.http.router.v3.Router

  clusters:
  - name: backend_service
    connect_timeout: 30s
    type: LOGICAL_DNS
    lb_policy: ROUND_ROBIN
    load_assignment:
      cluster_name: backend_service
      endpoints:
      - lb_endpoints:
        - endpoint:
            address:
              socket_address: { address: backend, port_value: 80 }

  - name: captcha_service
    connect_timeout: 5s
    type: LOGICAL_DNS
    lb_policy: ROUND_ROBIN
    load_assignment:
      cluster_name: captcha_service
      endpoints:
      - lb_endpoints:
        - endpoint:
            address:
              socket_address: { address: captcha, port_value: 5000 }

  - name: threat_intelligence
    connect_timeout: 5s
    type: LOGICAL_DNS
    lb_policy: ROUND_ROBIN
    load_assignment:
      cluster_name: threat_intelligence
      endpoints:
      - lb_endpoints:
        - endpoint:
            address:
              socket_address: { address: threat-intelligence, port_value: 5001 }

  - name: rl_agent
    connect_timeout: 5s
    type: LOGICAL_DNS
    lb_policy: ROUND_ROBIN
    load_assignment:
      cluster_name: rl_agent
      endpoints:
      - lb_endpoints:
        - endpoint:
            address:
              socket_address: { address: rl-agent, port_value: 5002 }

admin:
  address:
    socket_address: { address: 0.0.0.0, port_value: 9901 }
EOF

# Envoy Dockerfile (contrib build includes Wasm)
cat > "${PROJECT_DIR}/envoy/Dockerfile" << 'EOF'
FROM envoyproxy/envoy:contrib-v1.28.0

# Make sure bind-mount targets exist
RUN mkdir -p /etc/envoy/wasm /etc/envoy/certs

RUN apt-get update && apt-get install -y \
    curl wget \
 && rm -rf /var/lib/apt/lists/*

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

    # app.py
    cat > app.py << 'EOF'
from flask import Flask, request, jsonify
from flask_cors import CORS
import redis
import json
import hashlib
import ipaddress
import requests
import logging
from datetime import datetime
import re
import time

# Prometheus metrics
from prometheus_client import Counter, Histogram, generate_latest, CONTENT_TYPE_LATEST

SERVICE_NAME = "threat_intelligence"

app = Flask(__name__)
CORS(app)

# Logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

# Redis connection
redis_client = redis.Redis(host='redis', port=6379, decode_responses=True)

# Threat patterns database
THREAT_PATTERNS = {
    'sql_injection': [
        r"union.*select",
        r"select.*from",
        r"insert.*into",
        r"delete.*from",
        r"drop.*table",
        r"update.*set",
        r"or\s+1\s*=\s*1",
        r";\s*--",
        r"exec(\s|\()+",
        r"xp_cmdshell",
        r"sp_executesql",
    ],
    'xss': [
        r"<script[^>]*>.*?</script>",
        r"<iframe[^>]*>.*?</iframe>",
        r"javascript:",
        r"on\w+\s*=",
        r"<img[^>]*onerror[^>]*>",
        r"alert\s*\(",
        r"prompt\s*\(",
        r"confirm\s*\(",
        r"eval\s*\(",
        r"document\.cookie",
        r"window\.location",
    ],
    'path_traversal': [
        r"\.\./",
        r"\.\.",
        r"%2e%2e%2f",
        r"%252e%252e%252f",
        r"\.\.%2f",
        r"%2e%2e/",
        r"etc/passwd",
        r"windows/system32",
    ],
    'command_injection': [
        r";\s*ls",
        r";\s*cat",
        r";\s*whoami",
        r";\s*wget",
        r";\s*curl",
        r"\|\s*nc",
        r"`.*`",
        r"\$\(.*\)",
        r"&&\s*",
        r"\|\|\s*",
    ],
    'xxe': [
        r"<!DOCTYPE[^>]*\[.*\]>",
        r"<!ENTITY",
        r"SYSTEM\s+[\"']file:",
        r"SYSTEM\s+[\"']http:",
        r"<!ELEMENT",
    ],
    'ldap_injection': [
        r"\*\|",
        r"\(\|\(",
        r"\)\|\)",
        r"[\(\)=\*]",
    ]
}

# IP reputation feeds
BAD_IP_LISTS = [
    "https://raw.githubusercontent.com/stamparm/ipsum/master/ipsum.txt",
    "https://www.spamhaus.org/drop/drop.txt",
]

# Prometheus metrics
REQS = Counter("http_requests_total", "Total HTTP requests",
               ["service", "endpoint", "method", "code"])
LAT  = Histogram("http_request_duration_seconds", "Request latency in seconds",
                 ["service", "endpoint", "method"])
ANALYSES = Counter("ti_analyses_total", "Threat-intel analyses processed",
                   ["recommendation"])
SCORE_HIST = Histogram("ti_threat_score", "Threat score",
                       buckets=[0,0.1,0.3,0.5,0.8,1.0])

@app.before_request
def _before():
    request._t0 = time.time()

@app.after_request
def _after(resp):
    try:
        ep = request.path or "/"
        REQS.labels(SERVICE_NAME, ep, request.method, str(resp.status_code)).inc()
        LAT.labels(SERVICE_NAME, ep, request.method).observe(
            max(0.0, time.time() - getattr(request, "_t0", time.time()))
        )
    except Exception:
        pass
    return resp

@app.route('/metrics')
def metrics():
    return generate_latest(), 200, {"Content-Type": CONTENT_TYPE_LATEST}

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
                    line = line.strip()
                    if not line or line.startswith('#'):
                        continue
                    ip = line.split()[0]
                    try:
                        ipaddress.ip_address(ip)
                        bad_ips.add(ip)
                    except Exception:
                        pass
            except Exception as e:
                logger.warning(f"Failed to load IPs from {url}: {e}")

        if bad_ips:
            redis_client.sadd("bad_ips", *list(bad_ips))
        logger.info(f"Loaded {len(bad_ips)} bad IPs")

    def calculate_threat_score(self, data):
        score = 0.0
        reasons = []

        ip = data.get('ip')
        if ip and redis_client.sismember("bad_ips", ip):
            score += 0.5
            reasons.append("Bad IP reputation")

        # simple rate limiting heuristic (1-min window)
        if ip:
            rate_key = f"rate:{ip}"
            current = redis_client.incr(rate_key)
            if current == 1:
                redis_client.expire(rate_key, 60)
            if current > 100:
                score += 0.3
                reasons.append("Rate limit exceeded")

        content = data.get('content', '') or ''
        for attack_type, patterns in THREAT_PATTERNS.items():
            for pattern in patterns:
                if re.search(pattern, content, re.IGNORECASE):
                    score += 0.7
                    reasons.append(f"{attack_type} pattern detected")
                    break

        ua = (data.get('user_agent') or '').lower()
        for agent in ['sqlmap', 'nikto', 'nmap', 'burp', 'metasploit']:
            if agent in ua:
                score += 0.4
                reasons.append(f"Suspicious user agent: {agent}")
                break

        method = (data.get('method') or '').upper()
        if method not in ['GET', 'POST', 'PUT', 'DELETE', 'PATCH', 'HEAD', 'OPTIONS']:
            score += 0.2
            reasons.append("Unusual HTTP method")

        score = min(score, 1.0)
        return score, reasons

ti = ThreatIntelligence()

def recommend(score: float) -> str:
    if score >= 0.8: return "BLOCK"
    if score >= 0.5: return "CHALLENGE"
    if score >= 0.3: return "MONITOR"
    return "ALLOW"

@app.route('/analyze', methods=['POST'])
def analyze_request():
    try:
        data = request.get_json(force=True, silent=True) or {}

        score, reasons = ti.calculate_threat_score(data)
        rec = recommend(score)

        analysis_id = hashlib.sha256(json.dumps(data, sort_keys=True).encode()).hexdigest()[:16]
        redis_client.setex(
            f"analysis:{analysis_id}",
            3600,
            json.dumps({'score': score, 'reasons': reasons, 'timestamp': datetime.utcnow().isoformat()})
        )

        SCORE_HIST.observe(score)
        ANALYSES.labels(rec).inc()
        logger.info(f"Analysis complete: Score={score:.2f}, Rec={rec}, Reasons={reasons}")

        return jsonify({
            'success': True,
            'analysis_id': analysis_id,
            'threat_score': score,
            'reasons': reasons,
            'recommendation': rec
        })

    except Exception as e:
        logger.error(f"Error analyzing request: {e}")
        return jsonify({'success': False, 'error': str(e)}), 500

@app.route('/update_patterns', methods=['POST'])
def update_patterns():
    try:
        data = request.get_json(force=True, silent=True) or {}
        pattern_type = data.get('type')
        patterns = data.get('patterns', [])

        if pattern_type in THREAT_PATTERNS and isinstance(patterns, list):
            THREAT_PATTERNS[pattern_type].extend(patterns)
            logger.info(f"Updated {pattern_type} patterns (+{len(patterns)})")
            return jsonify({'success': True})
        return jsonify({'success': False, 'error': 'Invalid pattern type'}), 400

    except Exception as e:
        logger.error(f"Error updating patterns: {e}")
        return jsonify({'success': False, 'error': str(e)}), 500

@app.route('/health', methods=['GET'])
def health():
    return jsonify({'status': 'healthy', 'service': SERVICE_NAME})

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5001, debug=False)
EOF

    # requirements.txt
    cat > requirements.txt << 'EOF'
Flask==3.0.0
flask-cors==4.0.0
redis==5.0.1
requests==2.31.0
prometheus-client==0.20.0
EOF

    # Dockerfile
    cat > Dockerfile << 'EOF'
FROM python:3.11-slim

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY app.py .

EXPOSE 5001
CMD ["python", "app.py"]
EOF

    log_success "Threat Intelligence service created"
}


###############################################################################
# RL AGENT SERVICE
###############################################################################

setup_rl_agent() {
    log_info "Setting up RL Agent service..."

    mkdir -p "${PROJECT_DIR}/services/rl-agent"
    cd "${PROJECT_DIR}/services/rl-agent"

    # app.py
    cat > app.py << 'EOF'
import numpy as np
import tensorflow as tf
from flask import Flask, request, jsonify
from flask_cors import CORS
import redis
import json
import logging
from datetime import datetime
import pickle
from collections import deque
import random
import time

# Prometheus metrics
from prometheus_client import Counter, Histogram, Gauge, generate_latest, CONTENT_TYPE_LATEST

SERVICE_NAME = "rl_agent"

app = Flask(__name__)
CORS(app)

# Logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

# Redis connection
redis_client = redis.Redis(host='redis', port=6379, decode_responses=False)

# Prometheus metrics
REQS = Counter("http_requests_total", "Total HTTP requests",
               ["service", "endpoint", "method", "code"])
LAT  = Histogram("http_request_duration_seconds", "Request latency in seconds",
                 ["service", "endpoint", "method"])
DECISIONS = Counter("rl_decisions_total", "Decisions emitted", ["decision"])
FEEDBACKS = Counter("rl_feedback_total", "Feedback items processed", ["type"])
REWARD_HIST = Histogram("rl_feedback_reward", "Reward distribution", buckets=[-20,-10,-5,-1,0,1,5,10,15])
MEMORY_SIZE = Gauge("rl_replay_memory_size", "Replay buffer current size")

@app.before_request
def _before():
    request._t0 = time.time()

@app.after_request
def _after(resp):
    try:
        ep = request.path or "/"
        REQS.labels(SERVICE_NAME, ep, request.method, str(resp.status_code)).inc()
        LAT.labels(SERVICE_NAME, ep, request.method).observe(
            max(0.0, time.time() - getattr(request, "_t0", time.time()))
        )
    except Exception:
        pass
    return resp

@app.route("/metrics")
def metrics():
    return generate_latest(), 200, {"Content-Type": CONTENT_TYPE_LATEST}

class RLAgent:
    def __init__(self, state_size=10, action_size=4):
        self.state_size = state_size
        self.action_size = action_size  # 0:ALLOW, 1:MONITOR, 2:CHALLENGE, 3:BLOCK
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
        model = tf.keras.Sequential([
            tf.keras.layers.Input(shape=(self.state_size,)),
            tf.keras.layers.Dense(128, activation='relu'),
            tf.keras.layers.Dropout(0.2),
            tf.keras.layers.Dense(64, activation='relu'),
            tf.keras.layers.Dropout(0.2),
            tf.keras.layers.Dense(32, activation='relu'),
            tf.keras.layers.Dense(self.action_size, activation='linear')
        ])
        model.compile(loss='mse', optimizer=tf.keras.optimizers.Adam(learning_rate=self.learning_rate))
        return model

    def update_target_model(self):
        self.target_model.set_weights(self.model.get_weights())

    @staticmethod
    def _to_1d(x, state_size):
        arr = np.asarray(x, dtype=float)
        if arr.ndim == 2 and arr.shape[0] == 1:
            arr = arr[0]
        return arr.reshape((state_size,))

    @staticmethod
    def _to_2d(x):
        arr = np.asarray(x, dtype=float)
        if arr.ndim == 1:
            arr = np.expand_dims(arr, 0)
        return arr

    def remember(self, state, action, reward, next_state, done):
        s = self._to_1d(state, self.state_size)
        ns = self._to_1d(next_state, self.state_size)
        self.memory.append((s, int(action), float(reward), ns, bool(done)))
        MEMORY_SIZE.set(len(self.memory))

    def act(self, state):
        s = self._to_1d(state, self.state_size)
        if np.random.random() <= self.epsilon:
            return random.randrange(self.action_size)
        q_values = self.model.predict(self._to_2d(s), verbose=0)[0]
        return int(np.argmax(q_values))

    def replay(self, batch_size=32):
        if len(self.memory) < batch_size:
            return
        batch = random.sample(self.memory, batch_size)
        states = np.stack([b[0] for b in batch], axis=0)
        actions = np.array([b[1] for b in batch], dtype=int)
        rewards = np.array([b[2] for b in batch], dtype=float)
        next_states = np.stack([b[3] for b in batch], axis=0)
        dones = np.array([b[4] for b in batch], dtype=bool)

        targets = self.model.predict(states, verbose=0)
        next_q = self.target_model.predict(next_states, verbose=0)

        for i in range(batch_size):
            targets[i, actions[i]] = rewards[i] if dones[i] else rewards[i] + self.gamma * np.max(next_q[i])

        self.model.fit(states, targets, epochs=1, verbose=0)

        if self.epsilon > self.epsilon_min:
            self.epsilon *= self.epsilon_decay

    def get_state_vector(self, request_data):
        state = np.zeros(self.state_size, dtype=float)
        state[0] = request_data.get('threat_score', 0.0)
        state[1] = len(request_data.get('path', '') or '') / 100.0
        content = (request_data.get('content') or '').lower()
        state[2] = 1.0 if 'sql' in content else 0.0
        state[3] = 1.0 if 'script' in content else 0.0
        state[4] = (request_data.get('request_rate', 0.0) or 0.0) / 100.0
        state[5] = 1.0 if request_data.get('is_authenticated', False) else 0.0
        state[6] = float(request_data.get('ip_reputation', 0.0) or 0.0)
        state[7] = 1.0 if request_data.get('has_captcha_token', False) else 0.0
        state[8] = (request_data.get('previous_violations', 0) or 0) / 10.0
        state[9] = (request_data.get('session_age', 0.0) or 0.0) / 3600.0
        return state

    def calculate_reward(self, action, feedback):
        if feedback.get('false_positive'):
            FEEDBACKS.labels("false_positive").inc()
            return -10
        if feedback.get('true_positive'):
            FEEDBACKS.labels("true_positive").inc()
            return 10
        if feedback.get('false_negative'):
            FEEDBACKS.labels("false_negative").inc()
            return -15
        if action == 0:
            FEEDBACKS.labels("neutral_allow").inc()
            return 1
        if action == 1:
            FEEDBACKS.labels("neutral_monitor").inc()
            return 0.5
        if action == 2:
            FEEDBACKS.labels("neutral_challenge").inc()
            return -0.5
        FEEDBACKS.labels("neutral_block").inc()
        return -1

# Initialize RL Agent
rl_agent = RLAgent()

# Try to load saved model
try:
    rl_agent.model = tf.keras.models.load_model('/app/models/rl_model.h5')
    rl_agent.target_model = tf.keras.models.load_model('/app/models/rl_target_model.h5')
    logger.info("Loaded saved RL models")
except Exception:
    logger.info("Starting with new RL models")

@app.route('/decide', methods=['POST'])
def make_decision():
    try:
        data = request.get_json(force=True, silent=True) or {}
        state = rl_agent.get_state_vector(data)
        action = rl_agent.act(state)

        decisions = ['ALLOW', 'MONITOR', 'CHALLENGE', 'BLOCK']
        decision = decisions[action]
        DECISIONS.labels(decision).inc()

        decision_id = data.get('request_id', str(datetime.utcnow().timestamp()))
        payload = {
            'state': rl_agent._to_1d(state, rl_agent.state_size),
            'action': int(action),
            'decision': decision,
            'timestamp': datetime.utcnow().isoformat()
        }
        redis_client.setex(f"decision:{decision_id}", 3600, pickle.dumps(payload))

        confidence = float(np.max(rl_agent.model.predict(rl_agent._to_2d(state), verbose=0)[0]))

        return jsonify({
            'success': True,
            'decision': decision,
            'action': int(action),
            'confidence': confidence,
            'decision_id': decision_id
        })

    except Exception as e:
        logger.error(f"Error making decision: {e}")
        return jsonify({'success': False, 'error': str(e)}), 500

@app.route('/feedback', methods=['POST'])
def process_feedback():
    try:
        data = request.get_json(force=True, silent=True) or {}
        decision_id = data.get('decision_id')
        feedback = data.get('feedback') or {}

        stored = redis_client.get(f"decision:{decision_id}")
        if not stored:
            return jsonify({'success': False, 'error': 'Decision not found'}), 404

        decision_data = pickle.loads(stored)
        reward = rl_agent.calculate_reward(decision_data['action'], feedback)
        REWARD_HIST.observe(reward)

        prev_state = rl_agent._to_1d(decision_data['state'], rl_agent.state_size)
        next_state = prev_state.copy()
        done = bool(feedback.get('session_ended', False))

        rl_agent.remember(prev_state, decision_data['action'], reward, next_state, done)

        if len(rl_agent.memory) > 32:
            rl_agent.replay()

        update_counter = redis_client.incr("update_counter")
        if update_counter % 100 == 0:
            rl_agent.update_target_model()
            logger.info("Updated target model")

        return jsonify({'success': True, 'reward': reward, 'epsilon': rl_agent.epsilon})

    except Exception as e:
        logger.error(f"Error processing feedback: {e}")
        return jsonify({'success': False, 'error': str(e)}), 500

@app.route('/save_model', methods=['POST'])
def save_model():
    try:
        rl_agent.model.save('/app/models/rl_model.h5')
        rl_agent.target_model.save('/app/models/rl_target_model.h5')
        logger.info("Models saved successfully")
        return jsonify({'success': True})
    except Exception as e:
        logger.error(f"Error saving model: {e}")
        return jsonify({'success': False, 'error': str(e)}), 500

@app.route('/health', methods=['GET'])
def health():
    return jsonify({'status': 'healthy', 'service': SERVICE_NAME})

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5002, debug=False)
EOF

    # requirements.txt
    cat > requirements.txt << 'EOF'
Flask==3.0.0
flask-cors==4.0.0
redis==5.0.1
tensorflow==2.15.0
numpy==1.24.3
prometheus-client==0.20.0
EOF

    # Dockerfile
    cat > Dockerfile << 'EOF'
FROM python:3.11-slim

WORKDIR /app

RUN apt-get update && apt-get install -y \
    gcc \
    g++ \
 && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

RUN mkdir -p /app/models

COPY app.py .

EXPOSE 5002
CMD ["python", "app.py"]
EOF

    log_success "RL Agent service created"
}


###############################################################################
# DOCKER COMPOSE
###############################################################################

setup_docker_compose() {
    log_info "Setting up Docker Compose..."
    
    cat > "${PROJECT_DIR}/docker-compose.yml" << 'EOF'
version: '3.8'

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
    volumes:
      - ./models:/app/models
    ports:            # <-- publish to host for health checks
      - "5002:5002"
    networks: [waf-network]
    depends_on: [redis]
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

    # Main test script
    cat > "${PROJECT_DIR}/scripts/waf-test.sh" << 'EOF'
#!/usr/bin/env bash
set -euo pipefail
HTTP_BASE="http://localhost:8080"; HTTPS_BASE="https://localhost:8443"; ADMIN_READY="http://localhost:9901/ready"
CAPTCHA_HEALTH="http://localhost:5000/health"; TI_HEALTH="http://localhost:5001/health"; RL_HEALTH="http://localhost:5002/health"
PROM_READY="http://localhost:9090/-/ready"; GRAF_HEALTH="http://localhost:3000/api/health"; KIB_STATUS="http://localhost:5601/api/status"; QDR_HEALTH="http://localhost:6333/healthz"
TOTAL=0; OK=0; KO=0
pass(){ echo -e "\033[0;32mPASS\033[0m $*"; }; fail(){ echo -e "\033[0;31mFAIL\033[0m $*"; }
probe(){ name="$1"; url="$2"; TOTAL=$((TOTAL+1)); echo "[probe] $name -> $url"; k=""; [[ $url =~ ^https:// ]] && k="-k";
  if curl -fsS --connect-timeout 2 --max-time 4 --ipv4 $k "$url" >/dev/null 2>&1; then OK=$((OK+1)); pass "$name"; else KO=$((KO+1)); fail "$name"; fi; }
ah(){ name="$1"; exp="$2"; expd="$3"; url="$4"; method="${5:-GET}"; data="${6:-}"; shift 6 || true
  TOTAL=$((TOTAL+1)); echo "[test] $name -> $url"; k=""; [[ $url =~ ^https:// ]] && k="-k"; tmp="$(mktemp)"; code=0
  if [ -n "$data" ] && [ "$method" != "GET" ]; then curl -sS --connect-timeout 3 --max-time 8 --ipv4 $k -D "$tmp" -o /dev/null -X "$method" "$@" --data "$data" "$url" || code=$?;
  else curl -sS --connect-timeout 3 --max-time 8 --ipv4 $k -D "$tmp" -o /dev/null -X "$method" "$@" "$url" || code=$?; fi
  [ $code -ne 0 ] && { KO=$((KO+1)); fail "$name (curl $code)"; [ -s "$tmp" ] && { echo "---- headers ----"; cat "$tmp"; echo "-----------------"; }; rm -f "$tmp"; return; }
  status=$(awk '/^HTTP\/[0-9.]+/ {c=$2} END{print c+0}' "$tmp")
  decision=$(awk 'BEGIN{IGNORECASE=1} tolower($0) ~ /^x-waf-decision:/ {sub(/^[^:]+:[[:space:]]*/,""); gsub(/\r$/,""); print tolower($0); exit}' "$tmp" | awk '{print $1}')
  score=$(awk 'BEGIN{IGNORECASE=1} tolower($0) ~ /^x-waf-score:/ {sub(/^[^:]+:[[:space:]]*/,""); gsub(/\r$/,""); print; exit}' "$tmp")
  location=$(awk 'BEGIN{IGNORECASE=1} tolower($0) ~ /^location:/ {sub(/^[^:]+:[[:space:]]*/,""); gsub(/\r$/,""); print; exit}' "$tmp")
  printf "  -> HTTP %s | decision=%s | score=%s" "${status:-?}" "${decision:-<none>}" "${score:-<n/a>}"; [ -n "$location" ] && printf " | location=%s" "$location"; echo
  ok=1; [ "$status" = "$exp" ] || ok=0; [ "$expd" = "*" ] || [ "$decision" = "$expd" ] || ok=0
  if [ $ok -eq 1 ]; then OK=$((OK+1)); pass "$name"; else KO=$((KO+1)); fail "$name (expected $exp + $expd)"; echo "---- headers ----"; cat "$tmp"; echo "-----------------"; fi
  rm -f "$tmp"; }
echo -e "\033[0;34mWAF End-to-End Test Suite (minimal)\033[0m"; echo "===================================================="
probe "Envoy readiness" "$ADMIN_READY"; probe "Backend via Envoy (/)" "$HTTP_BASE/"; probe "CAPTCHA service" "$CAPTCHA_HEALTH"
probe "Threat Intelligence" "$TI_HEALTH"; probe "RL Agent" "$RL_HEALTH"; probe "Prometheus ready" "$PROM_READY"
probe "Grafana health" "$GRAF_HEALTH"; probe "Kibana status" "$KIB_STATUS"; probe "Qdrant health" "$QDR_HEALTH"
echo; echo "[HTTP tests]"; ah "ALLOW /" 200 "allow" "$HTTP_BASE/"
ah "BLOCK SQLi (query)" 403 "blocked" "$HTTP_BASE/?id=1%27%20OR%20%271%27=%271"
ah "CHALLENGE XSS (query)" 307 "challenge" "$HTTP_BASE/?input=%3Cscript%3Ealert(%27xss%27)%3C/script%3E"
ah "BLOCK traversal" 403 "blocked" "$HTTP_BASE/../../etc/passwd"
ah "MONITOR suspicious UA" 200 "monitor" "$HTTP_BASE/" "GET" "" -H "User-Agent: sqlmap/1.7"
ah "BLOCK SQLi (body)" 403 "blocked" "$HTTP_BASE/login" "POST" "username=a&password=foo%27%20OR%20%271%27=%271" -H "Content-Type: application/x-www-form-urlencoded"
ah "CHALLENGE XSS (body)" 307 "challenge" "$HTTP_BASE/comment" "POST" "text=%3Cscript%3Ealert(1)%3C/script%3E" -H "Content-Type: application/x-www-form-urlencoded"
echo; echo "[HTTPS tests]"; ah "HTTPS ALLOW /" 200 "allow" "$HTTPS_BASE/"; ah "HTTPS BLOCK traversal" 403 "blocked" "$HTTPS_BASE/../../etc/passwd"
echo; echo "[Rate burst]"; for i in $(seq 1 120); do curl -sS --connect-timeout 1 --max-time 2 --ipv4 "$HTTP_BASE/" >/dev/null 2>&1 || true & done; wait; pass "Burst completed"
echo; echo "Summary"; echo "===================================================="; echo -e "  Total: $TOTAL  |  \033[0;32mOK: $OK\033[0m  |  \033[0;31mFailed: $KO\033[0m"
[ "$KO" -eq 0 ] && echo -e "\033[0;32mAll tests passed.\033[0m" || echo -e "\033[1;33mSome checks failed — see headers above.\033[0m"
EOF

    # --- AUX: CAPTCHA / RL / TI ---
    cat > "${PROJECT_DIR}/scripts/test-aux-services.sh" << 'EOF'
#!/usr/bin/env bash
set -Eeuo pipefail
CAPTCHA="http://localhost:5000"; RL="http://localhost:5002"; TI="http://localhost:5001"
banner(){ echo; echo "==== $* ===="; }
# CAPTCHA
banner "CAPTCHA: /generate → wrong → correct → verify_token"
GEN=$(curl -fsS "$CAPTCHA/generate"); CID=$(echo "$GEN" | sed -n 's/.*"challenge_id"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p'); echo "challenge_id: $CID"
curl -fsS -X POST "$CAPTCHA/validate" -H 'Content-Type: application/json' -d "{\"challenge_id\":\"$CID\",\"response\":\"WRONG\"}" >/dev/null || true
ANS=$(docker exec waf-redis redis-cli GET "captcha:$CID" | tr -d '\r'); echo "captcha answer: $ANS"
OKJ=$(curl -fsS -X POST "$CAPTCHA/validate" -H 'Content-Type: application/json' -d "{\"challenge_id\":\"$CID\",\"response\":\"$ANS\"}")
TOK=$(echo "$OKJ" | sed -n 's/.*"token"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p'); echo "token: $TOK"
VER=$(curl -fsS -X POST "$CAPTCHA/verify_token" -H 'Content-Type: application/json' -d "{\"token\":\"$TOK\"}"); echo "verify_token: $VER"
# RL
banner "RL Agent: /decide → /feedback → /save_model"
REQ='{"request_id":"req-123","threat_score":0.6,"path":"/login","content":"<script>alert(1)</script>","request_rate":12,"is_authenticated":false,"ip_reputation":0.7,"has_captcha_token":false,"previous_violations":2,"session_age":120}'
DEC=$(curl -fsS -X POST "$RL/decide" -H 'Content-Type: application/json' -d "$REQ"); echo "$DEC"
DID=$(echo "$DEC" | sed -n 's/.*"decision_id"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p')
curl -fsS -X POST "$RL/feedback" -H 'Content-Type: application/json' -d "{\"decision_id\":\"$DID\",\"feedback\":{\"true_positive\":true}}" >/dev/null
curl -fsS -X POST "$RL/feedback" -H 'Content-Type: application/json' -d "{\"decision_id\":\"$DID\",\"feedback\":{\"false_positive\":true}}" >/dev/null
curl -fsS -X POST "$RL/feedback" -H 'Content-Type: application/json' -d "{\"decision_id\":\"$DID\",\"feedback\":{\"false_negative\":true}}" >/dev/null
curl -fsS -X POST "$RL/save_model" >/dev/null && echo "model saved"
# TI
banner "Threat-Intel: /analyze SQLi payload"
TI_REQ='{"ip":"8.8.8.8","method":"GET","path":"/?q=1%27%20OR%20%271%27=%271","user_agent":"sqlmap/1.7","content":"union select password from users"}'
AN=$(curl -fsS -X POST "$TI/analyze" -H 'Content-Type: application/json' -d "$TI_REQ"); echo "$AN"
echo; echo "Done."
EOF

    # --- CAPTCHA e2e through WAF ---
cat > "${PROJECT_DIR}/scripts/test-captcha-e2e.sh" << 'EOF'
#!/usr/bin/env bash
set -euo pipefail

HTTP_BASE="http://localhost:8080"

echo "[1] Trigger challenge"
HDRS=$(curl -sS -D - -o /dev/null "$HTTP_BASE/?input=%3Cscript%3Ealert(1)%3C/script%3E")

# Strip header name, remove trailing \r, trim spaces
LOC=$(echo "$HDRS" | awk 'BEGIN{IGNORECASE=1} /^location:/ {
  sub(/^[^:]+:[[:space:]]*/,""); gsub(/\r/,""); gsub(/[[:space:]]+$/,"");
  print; exit
}')

[ -n "$LOC" ] || { echo "No Location header found"; echo "$HDRS" | sed -n '1,20p'; exit 1; }
echo "  Location: $LOC"

# Make absolute URL (handle absolute, absolute-path, relative)
case "$LOC" in
  http://*|https://*) TARGET="$LOC" ;;
  /*) TARGET="$HTTP_BASE$LOC" ;;
  *)  TARGET="$HTTP_BASE/$LOC" ;;
esac

echo "[2] Generate CAPTCHA"
GEN=$(curl -sS "$TARGET" || true)

# Fallback: call captcha service directly if proxy fetch failed
if [ -z "${GEN:-}" ] || ! echo "$GEN" | grep -q '"challenge_id"'; then
  echo "  proxy fetch failed, falling back to http://localhost:5000/generate"
  GEN=$(curl -sS "http://localhost:5000/generate")
fi

CID=$(echo "$GEN" | sed -n 's/.*"challenge_id"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p')
[ -n "$CID" ] || { echo "No challenge_id in response"; echo "$GEN"; exit 1; }
echo "  challenge_id: $CID"

# Get the answer from redis, validate to get token
ANS=$(docker exec waf-redis redis-cli GET "captcha:$CID" | tr -d '\r')
echo "  answer: $ANS"

OK=$(curl -sS -X POST http://localhost:5000/validate -H 'Content-Type: application/json' \
  -d "{\"challenge_id\":\"$CID\",\"response\":\"$ANS\"}")
TOK=$(echo "$OK" | sed -n 's/.*"token"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p')
[ -n "$TOK" ] || { echo "No token returned"; echo "$OK"; exit 1; }
echo "  token: $TOK"

echo "[3] Replay with token (should ALLOW 200)"
curl -sS -D - -o /dev/null "$HTTP_BASE/?input=%3Cscript%3Ealert(1)%3C/script%3E" \
  -H "X-CAPTCHA-Token: $TOK" | sed -n '1,20p'
EOF


    # --- RL training loop ---
    cat > "${PROJECT_DIR}/scripts/test-rl-train.sh" << 'EOF'
#!/usr/bin/env bash
set -euo pipefail
RL="http://localhost:5002"; EP=${1:-200}
echo "Episodes: $EP"
for i in $(seq 1 "$EP"); do
  ts=$(awk 'BEGIN{srand(); print rand()}'); rep=$(awk 'BEGIN{srand(); print int(100*rand())}')
  body=$(cat <<JSON
{"request_id":"ep-$i","threat_score":$ts,"path":"/login","content":"foo","request_rate":$rep,
 "is_authenticated":false,"ip_reputation":0.2,"has_captcha_token":false,"previous_violations":1,"session_age":10}
JSON
)
  dec=$(curl -fsS -X POST "$RL/decide" -H 'Content-Type: application/json' -d "$body")
  id=$(echo "$dec" | sed -n 's/.*"decision_id"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p')
  case $((RANDOM%5)) in 0) fb='{"true_positive":true}';; 1) fb='{"false_positive":true}';; 2) fb='{"false_negative":true}';; *) fb='{}';; esac
  curl -fsS -X POST "$RL/feedback" -H 'Content-Type: application/json' -d "{\"decision_id\":\"$id\",\"feedback\":$fb}" >/dev/null
done
curl -fsS "$RL/metrics" | egrep 'rl_replay_memory_size|rl_feedback_reward|rl_decisions_total' | head
EOF



    log_success "Test scripts (WAF + Aux + e2e CAPTCHA + RL train) created"


    # Monitoring script
    cat > "${PROJECT_DIR}/scripts/monitor.sh" << 'EOF'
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
EOF

    chmod +x "${PROJECT_DIR}/scripts/"*.sh

    # Normalize line endings just in case

    log_success "Test scripts created"
}

smoke_tests() {
  log_info "Running smoke tests (health → WAF → aux → captcha-e2e)…"
  set -e
  ./setup.sh health
  "${PROJECT_DIR}/scripts/waf-test.sh"
  ./setup.sh aux-tests
  ./setup.sh captcha-e2e
  log_success "Smoke tests passed"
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

  docker run --rm -v "$(pwd)":/work -w /work golang:1.21 \
    /usr/local/go/bin/go mod download
  docker run --rm -v "$(pwd)":/work -w /work golang:1.21 \
    /usr/local/go/bin/go mod tidy

  docker run --rm -v "$(pwd)":/work -w /work tinygo/tinygo:0.30.0 \
    tinygo build -o decision_tree.wasm -scheduler=none -target=wasi main.go

  if [ ! -f decision_tree.wasm ]; then
    log_error "Failed to build WASM (decision_tree.wasm not created)"
  fi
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
    echo -e "${BLUE}║${NC} 1. Full Installation                  ${BLUE}║${NC}"
    echo -e "${BLUE}║${NC} 2. Build WASM Filter Only             ${BLUE}║${NC}"
    echo -e "${BLUE}║${NC} 3. Deploy Services                    ${BLUE}║${NC}"
    echo -e "${BLUE}║${NC} 4. Run Tests                          ${BLUE}║${NC}"
    echo -e "${BLUE}║${NC} 5. View Monitoring                    ${BLUE}║${NC}"
    echo -e "${BLUE}║${NC} 6. Health Checks                      ${BLUE}║${NC}"
    echo -e "${BLUE}║${NC} 7. Cleanup                            ${BLUE}║${NC}"
    echo -e "${BLUE}║${NC} 8. Exit                               ${BLUE}║${NC}"
    echo -e "${BLUE}║${NC} 9. Aux services tests (CAPTCHA/RL/TI) ${BLUE}║${NC}"
    echo -e "${BLUE}║${NC} 10. CAPTCHA e2e (solve & replay)      ${BLUE}║${NC}"
    echo -e "${BLUE}║${NC} 11. RL training loop (200 eps)        ${BLUE}║${NC}"
    echo -e "${BLUE}╚════════════════════════════════════════╝${NC}"
    echo -n "Select option: "
}

###############################################################################
# MAIN EXECUTION
###############################################################################

main() {
    # Check if running with arguments
    if [ $# -gt 0 ]; then
        case "$1" in
        install|full)        full_installation ;;
        deploy|up|start)     deploy_services; health_checks ;;
        health|healthcheck)  health_checks ;;
        build-wasm|build_wasm) build_wasm ;;
        restart-envoy|rebuild-envoy) restart_envoy; health_checks ;;
        logs-envoy)          compose logs --tail=10 envoy ;;
        refresh-wasm)        refresh_wasm ;;     # <— keep this above the default
        test)                "${PROJECT_DIR}/scripts/waf-test.sh" ;;
        monitor)             "${PROJECT_DIR}/scripts/monitor.sh" ;;
        aux-tests)           "${PROJECT_DIR}/scripts/test-aux-services.sh" ;;
        captcha-e2e)         "${PROJECT_DIR}/scripts/test-captcha-e2e.sh" ;;
        rl-train)            "${PROJECT_DIR}/scripts/test-rl-train.sh" "${2:-200}" ;;
        smoke)              smoke_tests ;;
        cleanup)             cleanup ;;
        *)                   log_error "Unknown command: $1" ;;


        esac
        exit 0
    fi

    
    # Interactive menu
    while true; do
        show_menu
        read -r choice
        
        case $choice in
            1)
                full_installation
                ;;
            2)
                build_wasm
                ;;
            3)
                deploy_services
                ;;
            4)
                "${PROJECT_DIR}/scripts/waf-test.sh"
                ;;
            5)
                "${PROJECT_DIR}/scripts/monitor.sh"
                ;;
            6)
                health_checks
                ;;
            7)
                cleanup
                ;;
            8)
                log_info "Exiting..."
                exit 0
                ;;
            9)
                "${PROJECT_DIR}/scripts/test-aux-services.sh"
                ;;
            10)
                "${PROJECT_DIR}/scripts/test-captcha-e2e.sh"
                ;;
            11)
                "${PROJECT_DIR}/scripts/test-rl-train.sh" 200
                ;;   
            12)
                smoke_tests
                ;;       
            *)
                log_warning "Invalid option"
                ;;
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
    echo -e "${GREEN}║         WAF DECISION TREE SETUP COMPLETE!                ║${NC}"
    echo -e "${GREEN}╠════════════════════════════════════════════════════════╣${NC}"
    echo -e "${GREEN}║${NC} Access Points:                                         ${GREEN}║${NC}"
    echo -e "${GREEN}║${NC}   • Application: https://localhost:8443                ${GREEN}║${NC}"
    echo -e "${GREEN}║${NC}   • Grafana: http://localhost:3000 (admin/coraza123)   ${GREEN}║${NC}"
    echo -e "${GREEN}║${NC}   • Prometheus: http://localhost:9090                  ${GREEN}║${NC}"
    echo -e "${GREEN}║${NC}   • Kibana: http://localhost:5601                      ${GREEN}║${NC}"
    echo -e "${GREEN}║${NC}   • Envoy Admin: http://localhost:9901                 ${GREEN}║${NC}"
    echo -e "${GREEN}║${NC}                                                        ${GREEN}║${NC}"
    echo -e "${GREEN}║${NC} Test Commands:                                         ${GREEN}║${NC}"
    echo -e "${GREEN}║${NC}   • ./scripts/waf-test.sh                              ${GREEN}║${NC}"
    echo -e "${GREEN}║${NC}   • ./scripts/monitor.sh                               ${GREEN}║${NC}"
    echo -e "${GREEN}╚════════════════════════════════════════════════════════╝${NC}"
}

# Run main function
main "$@"