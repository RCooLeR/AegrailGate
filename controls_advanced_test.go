package gate

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestPerRouteRateLimitsEnforceStricterPathThreshold(t *testing.T) {
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	g := &siteGuard{now: func() time.Time { return now }}
	p := effectiveProtection(nil)
	p.RequestsPerMinute = 100
	p.RouteRates = []RouteRateLimit{
		{Route: "/api/search", Match: "prefix", RequestsPerMinute: 2},
	}
	if err := p.validate(); err != nil {
		t.Fatalf("validate: %v", err)
	}
	for i := 1; i <= 3; i++ {
		req := httptest.NewRequest(http.MethodGet, "/api/search/items", nil)
		req.RemoteAddr = "198.51.100.50:1234"
		rule, status, _ := g.before(p, req)
		if i <= 2 && rule != 0 {
			t.Fatalf("request %d unexpectedly blocked: rule=%d status=%d", i, rule, status)
		}
		if i == 3 && (rule != requestRateRule || status != http.StatusTooManyRequests) {
			t.Fatalf("request 3 = rule:%d status:%d, want 429 rate-limit", rule, status)
		}
	}
}

func TestGzipDecompressionWebSocketsAndRouteBodyLimits(t *testing.T) {
	prot := effectiveProtection(nil)
	prot.AllowWebSockets = true
	prot.DecompressGzip = true
	prot.MaxBodyBytes = 4096
	prot.RouteBodyLimits = []RouteBodyLimit{
		{Route: "/upload", Match: "prefix", MaxBodyBytes: 8192},
	}
	p := Policy{SchemaVersion: 2, Mode: "enforce", ParanoiaLevel: 1, Protection: &prot}
	if err := p.Validate(); err != nil {
		t.Fatalf("Validate: %v", err)
	}
	e, err := compilePolicy(p)
	if err != nil {
		t.Fatalf("compilePolicy: %v", err)
	}
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) })

	// WebSocket upgrade allowed when AllowWebSockets=true.
	wsReq := httptest.NewRequest(http.MethodGet, "/ws", nil)
	wsReq.RemoteAddr = "198.51.100.11:1234"
	wsReq.Header.Set("Upgrade", "websocket")
	wsRec := httptest.NewRecorder()
	e.serve("site", next, wsRec, wsReq, func(Event) {})
	if wsRec.Code != http.StatusOK {
		t.Fatalf("websocket status = %d, want 200", wsRec.Code)
	}

	// Clean gzip body is decompressed, inspected, and forwarded.
	var gzBuf bytes.Buffer
	zw := gzip.NewWriter(&gzBuf)
	_, _ = zw.Write([]byte(`{"hello":"world"}`))
	_ = zw.Close()
	gzReq := httptest.NewRequest(http.MethodPost, "/api", bytes.NewReader(gzBuf.Bytes()))
	gzReq.RemoteAddr = "198.51.100.11:1234"
	gzReq.Header.Set("Content-Encoding", "gzip")
	gzReq.Header.Set("Content-Type", "application/json")
	gzRec := deadlineRecorder{httptest.NewRecorder()}
	e.serve("site", next, gzRec, gzReq, func(Event) {})
	if gzRec.Code != http.StatusOK {
		t.Fatalf("clean gzip status = %d, want 200", gzRec.Code)
	}

	// Zip-bomb exceeding MaxBodyBytes (4096) on /api is rejected with 413.
	var bombBuf bytes.Buffer
	zw2 := gzip.NewWriter(&bombBuf)
	_, _ = zw2.Write(bytes.Repeat([]byte("A"), 6000))
	_ = zw2.Close()
	bombReq := httptest.NewRequest(http.MethodPost, "/api", bytes.NewReader(bombBuf.Bytes()))
	bombReq.RemoteAddr = "198.51.100.11:1234"
	bombReq.Header.Set("Content-Encoding", "gzip")
	bombRec := deadlineRecorder{httptest.NewRecorder()}
	e.serve("site", next, bombRec, bombReq, func(Event) {})
	if bombRec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("gzip bomb status = %d, want 413", bombRec.Code)
	}

	// Same 6000-byte payload succeeds on /upload/file where RouteBodyLimits allows 8192.
	upBody := `{"data":"` + strings.Repeat("A", 5900) + `"}`
	upReq := httptest.NewRequest(http.MethodPost, "/upload/file", strings.NewReader(upBody))
	upReq.RemoteAddr = "198.51.100.11:1234"
	upReq.Header.Set("Content-Type", "application/json")
	upRec := deadlineRecorder{httptest.NewRecorder()}
	e.serve("site", next, upRec, upReq, func(Event) {})
	if upRec.Code != http.StatusOK {
		t.Fatalf("route body override status = %d, want 200", upRec.Code)
	}
}

func TestVerifiedCrawlerFCrDNS(t *testing.T) {
	v := &crawlerVerifier{
		lookupAddr: func(_ context.Context, addr string) ([]string, error) {
			if addr == "66.249.66.1" {
				return []string{"crawl-66-249-66-1.googlebot.com."}, nil
			}
			return []string{"fake.evil.example."}, nil
		},
		lookupHost: func(_ context.Context, host string) ([]string, error) {
			if host == "crawl-66-249-66-1.googlebot.com" {
				return []string{"66.249.66.1"}, nil
			}
			return nil, nil
		},
	}
	if !v.isVerified(netip.MustParseAddr("66.249.66.1"), "Mozilla/5.0 (compatible; Googlebot/2.1)") {
		t.Fatal("expected legitimate Googlebot IP to verify")
	}
	if v.isVerified(netip.MustParseAddr("198.51.100.99"), "Mozilla/5.0 (compatible; Googlebot/2.1)") {
		t.Fatal("expected spoofed Googlebot IP to fail verification")
	}
}

func TestTrustedMonitorUsesFullNotFoundLimit(t *testing.T) {
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	g := &siteGuard{now: func() time.Time { return now }}
	p := effectiveProtection(nil)
	p.RequestsPerMinute = 1200
	p.NotFoundPerMinute = 60
	p.CrawlerRequestsPerMinute = 120
	p.CrawlerNotFoundPerMinute = 2
	p.TrustedMonitorCIDRs = []string{"198.51.100.10/32"}
	if err := p.validate(); err != nil {
		t.Fatalf("validate: %v", err)
	}

	// Trusted monitor with a bot User-Agent must use NotFoundPerMinute (60), not CrawlerNotFoundPerMinute (2).
	for i := 0; i < 5; i++ {
		req := httptest.NewRequest(http.MethodGet, "/missing", nil)
		req.RemoteAddr = "198.51.100.10:1234"
		req.Header.Set("User-Agent", "TestMonitorBot/1.0")
		if rule, status, _ := g.before(p, req); rule != 0 {
			t.Fatalf("trusted monitor request %d blocked: rule=%d status=%d", i, rule, status)
		}
		g.after(p, req, http.StatusNotFound)
	}

	// Untrusted bot IP still locks out after CrawlerNotFoundPerMinute (2) 404 responses.
	for i := 0; i < 2; i++ {
		req := httptest.NewRequest(http.MethodGet, "/missing", nil)
		req.RemoteAddr = "198.51.100.20:1234"
		req.Header.Set("User-Agent", "UntrustedBot/1.0")
		if rule, _, _ := g.before(p, req); rule != 0 {
			t.Fatalf("untrusted bot request %d blocked early: rule=%d", i, rule)
		}
		g.after(p, req, http.StatusNotFound)
	}
	checkReq := httptest.NewRequest(http.MethodGet, "/home", nil)
	checkReq.RemoteAddr = "198.51.100.20:1234"
	checkReq.Header.Set("User-Agent", "UntrustedBot/1.0")
	if rule, status, _ := g.before(p, checkReq); rule != notFoundRule || status != http.StatusTooManyRequests {
		t.Fatalf("untrusted bot after 2 404s = rule:%d status:%d, want 429 notFoundRule", rule, status)
	}
}

func TestMetricsExportImportAndPolicyDiff(t *testing.T) {
	store, err := OpenDemo(t.TempDir()+"/state.json", []string{"one"})
	if err != nil {
		t.Fatalf("OpenDemo: %v", err)
	}
	handler := store.Admin("one")

	// Prometheus /metrics endpoint.
	mRec := httptest.NewRecorder()
	handler.ServeHTTP(mRec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if mRec.Code != http.StatusOK || !strings.Contains(mRec.Body.String(), "aegrail_gate_policy_revision{site=\"one\"} 1") {
		t.Fatalf("metrics status=%d body=%s", mRec.Code, mRec.Body.String())
	}

	// Export policy JSON.
	expRec := httptest.NewRecorder()
	handler.ServeHTTP(expRec, httptest.NewRequest(http.MethodGet, "/?site=one&export=1", nil))
	if expRec.Code != http.StatusOK {
		t.Fatalf("export status=%d", expRec.Code)
	}
	var exported Policy
	if err := json.Unmarshal(expRec.Body.Bytes(), &exported); err != nil {
		t.Fatalf("unmarshal exported policy: %v", err)
	}

	// Import modified policy JSON via history section.
	exported.Mode = "enforce"
	exported.ParanoiaLevel = 2
	encoded, _ := json.Marshal(exported)
	form := url.Values{
		"site_id":          {"one"},
		"expected_version": {"1"},
		"section":          {"history"},
		"action":           {"import-policy"},
		"policy_json":      {string(encoded)},
	}
	impReq := httptest.NewRequest(http.MethodPost, "/?site=one&tab=history", strings.NewReader(form.Encode()))
	impReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	impRec := httptest.NewRecorder()
	handler.ServeHTTP(impRec, impReq)
	if impRec.Code != http.StatusSeeOther {
		t.Fatalf("import status=%d body=%s", impRec.Code, impRec.Body.String())
	}

	hist := store.view("one").Sites[0].History
	if len(hist) != 2 {
		t.Fatalf("history len = %d, want 2", len(hist))
	}
	diffs := diffPolicies(hist[1].Policy, hist[0].Policy)
	if len(diffs) < 2 {
		t.Fatalf("diffs = %+v, want mode and paranoia_level diffs", diffs)
	}

	// Rate tab toggles verify_crawlers when verify_crawlers_present is submitted,
	// and preserves it when omitted by legacy form clients.
	rateForm := url.Values{
		"site_id":                 {"one"},
		"expected_version":        {"2"},
		"section":                 {"rate"},
		"action":                  {"apply"},
		"rate_enabled":            {"on"},
		"requests_per_minute":     {"1200"},
		"not_found_per_minute":    {"60"},
		"verify_crawlers_present": {"1"},
		"verify_crawlers":         {"on"},
		"ignore_404":              {"/favicon.ico\n/.well-known/security.txt"},
	}
	reqOn := httptest.NewRequest(http.MethodPost, "/?site=one&tab=rate", strings.NewReader(rateForm.Encode()))
	reqOn.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	recOn := httptest.NewRecorder()
	handler.ServeHTTP(recOn, reqOn)
	if recOn.Code != http.StatusSeeOther {
		t.Fatalf("rate form enable verify_crawlers status=%d body=%s", recOn.Code, recOn.Body.String())
	}
	if !store.view("one").Sites[0].Active.Policy.Protection.VerifyCrawlers {
		t.Fatal("verify_crawlers was not enabled via rate form")
	}

	delete(rateForm, "verify_crawlers_present")
	delete(rateForm, "verify_crawlers")
	rateForm.Set("expected_version", "3")
	reqLegacy := httptest.NewRequest(http.MethodPost, "/?site=one&tab=rate", strings.NewReader(rateForm.Encode()))
	reqLegacy.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	recLegacy := httptest.NewRecorder()
	handler.ServeHTTP(recLegacy, reqLegacy)
	if recLegacy.Code != http.StatusSeeOther {
		t.Fatalf("legacy rate form status=%d body=%s", recLegacy.Code, recLegacy.Body.String())
	}
	if !store.view("one").Sites[0].Active.Policy.Protection.VerifyCrawlers {
		t.Fatal("legacy rate form unexpectedly cleared verify_crawlers")
	}
}
