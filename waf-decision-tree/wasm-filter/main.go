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
