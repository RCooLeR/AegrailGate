package gate

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestEventSinkEmitsSanitizedJSONLAndRotates(t *testing.T) {
	dir := t.TempDir()
	sinkPath := filepath.Join(dir, "gate-events.jsonl")
	store, err := OpenDemo(filepath.Join(dir, "state.json"), []string{"one"})
	if err != nil {
		t.Fatalf("OpenDemo: %v", err)
	}
	if err := store.EnableEventSink(sinkPath, 300); err != nil {
		t.Fatalf("EnableEventSink: %v", err)
	}
	defer store.CloseEventSink()

	site := store.sites["one"]
	for i := 0; i < 4; i++ {
		store.recordHit(site, Hit{
			SiteID:    "one",
			Action:    "blocked",
			IP:        "198.51.100.7",
			Method:    "POST",
			Route:     "/wp-login.php",
			Status:    403,
			RuleID:    941100,
			RequestID: "req-1",
		})
	}
	data, err := os.ReadFile(sinkPath)
	if err != nil {
		t.Fatalf("ReadFile sink: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	if len(lines) == 0 {
		t.Fatal("expected at least one JSONL event in sink")
	}
	var ev SinkEvent
	if err := json.Unmarshal([]byte(lines[0]), &ev); err != nil {
		t.Fatalf("unmarshal sink event: %v", err)
	}
	if ev.Schema != EventSinkSchema || ev.EventType != "waf.blocked" || ev.RuleID != 941100 {
		t.Fatalf("ev = %+v", ev)
	}
	if _, err := os.Stat(sinkPath + ".1"); err != nil {
		t.Fatalf("expected rotated backup file %s.1: %v", sinkPath, err)
	}
}

func TestIPFeedRequiresDirectHTTPS(t *testing.T) {
	store, err := OpenDemo(filepath.Join(t.TempDir(), "state.json"), []string{"one"})
	if err != nil {
		t.Fatal(err)
	}
	httpFeed := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("insecure feed received a request")
		_ = json.NewEncoder(w).Encode(IPFeedPayload{Schema: IPFeedSchema})
	}))
	defer httpFeed.Close()
	httpsFeed := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/direct":
			_ = json.NewEncoder(w).Encode(IPFeedPayload{Schema: IPFeedSchema, BlockIPs: []string{"192.0.2.8"}})
		case "/local":
			http.Redirect(w, r, "/direct", http.StatusFound)
		default:
			http.Redirect(w, r, httpFeed.URL, http.StatusTemporaryRedirect)
		}
	}))
	defer httpsFeed.Close()
	client := httpsFeed.Client()
	cfg := IPFeedConfig{HTTPClient: client, URL: httpsFeed.URL + "/direct"}
	if err := store.SyncIPFeedOnce(t.Context(), cfg); err != nil {
		t.Fatal(err)
	}
	cfg.BearerToken = "fixture"
	for _, raw := range []string{httpFeed.URL, httpsFeed.URL + "/local", httpsFeed.URL + "/downgrade", strings.Replace(httpsFeed.URL, "://", "://user@", 1) + "/direct"} {
		cfg.URL = raw
		if err := store.SyncIPFeedOnce(t.Context(), cfg); err == nil {
			t.Errorf("accepted insecure feed or redirect %s", raw)
		}
	}
	if client.CheckRedirect != nil {
		t.Error("modified caller's HTTP client")
	}
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.RemoteAddr = "192.0.2.8:12345"
	if rule, _, _ := store.sites["one"].guard.before(effectiveProtection(nil), req); rule != manualBlockRule {
		t.Fatal("failed refresh replaced the last verified policy")
	}
}

func TestSignedIPFeedVerifiesHMACAndAppliesBlocksWithoutMutatingPolicy(t *testing.T) {
	dir := t.TempDir()
	store, err := OpenDemo(filepath.Join(dir, "state.json"), []string{"one"})
	if err != nil {
		t.Fatalf("OpenDemo: %v", err)
	}
	secret := "super-secret-feed-key"
	payload := IPFeedPayload{
		Schema:      IPFeedSchema,
		GeneratedAt: time.Now().UTC().Format(time.RFC3339),
		BlockIPs:    []string{"203.0.113.55"},
		AllowIPs:    []string{"198.51.100.20"},
	}
	raw, _ := json.Marshal(payload)

	tampered := false
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer feed-token" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		mac := hmac.New(sha256.New, []byte(secret))
		mac.Write(raw)
		sig := "sha256=" + hex.EncodeToString(mac.Sum(nil))
		if tampered {
			sig = "sha256=" + strings.Repeat("0", 64)
		}
		w.Header().Set("X-Aegrail-Signature", sig)
		_, _ = w.Write(raw)
	}))
	defer srv.Close()

	// Tampered signature must fail.
	tampered = true
	if err := store.SyncIPFeedOnce(context.Background(), IPFeedConfig{
		URL:         srv.URL,
		BearerToken: "feed-token",
		HMACSecret:  secret,
		HTTPClient:  srv.Client(),
	}); err == nil {
		t.Fatal("expected tampered HMAC signature to be rejected")
	}

	// Valid signature succeeds and does not bump policy revision.
	tampered = false
	if err := store.SyncIPFeedOnce(context.Background(), IPFeedConfig{
		URL:         srv.URL,
		BearerToken: "feed-token",
		HMACSecret:  secret,
		HTTPClient:  srv.Client(),
	}); err != nil {
		t.Fatalf("SyncIPFeedOnce: %v", err)
	}
	if rev := store.view("one").Sites[0].Active.Version; rev != 1 {
		t.Fatalf("policy revision bumped to %d, want 1", rev)
	}

	// Synced block IP is enforced by siteGuard.before.
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.RemoteAddr = "203.0.113.55:44321"
	rule, status, _ := store.sites["one"].guard.before(effectiveProtection(nil), req)
	if rule != manualBlockRule || status != http.StatusForbidden {
		t.Fatalf("synced block IP returned rule=%d status=%d, want 403 manualBlockRule", rule, status)
	}
}

func TestTrustedMonitorCIDRBypassesCrawlerThrottle(t *testing.T) {
	p := effectiveProtection(nil)
	p.RequestsPerMinute = 500
	p.CrawlerRequestsPerMinute = 5
	p.TrustedMonitorCIDRs = []string{"198.51.100.0/24"}
	if err := p.validate(); err != nil {
		t.Fatalf("validate: %v", err)
	}
	g := &siteGuard{}
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.RemoteAddr = "198.51.100.77:5555"
	req.Header.Set("User-Agent", "AegrailBot/1.0 (+https://example.test)")
	for i := 0; i < 10; i++ {
		if rule, _, _ := g.before(p, req); rule != 0 {
			t.Fatalf("trusted monitor throttled on request %d (rule=%d)", i+1, rule)
		}
	}
}

func TestNativeHitAndMatchExportInBothOrders(t *testing.T) {
	for _, tc := range []struct {
		name     string
		hitFirst bool
	}{
		{name: "rule_before_access", hitFirst: false},
		{name: "access_before_rule", hitFirst: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			sinkPath := filepath.Join(dir, "gate-events.jsonl")
			rt := &stubMultiRuntime{}
			store, err := OpenNativeMulti(filepath.Join(dir, "policy.json"), []string{"default", "app.example.test"}, false, rt)
			if err != nil {
				t.Fatalf("OpenNativeMulti: %v", err)
			}
			if err := store.EnableEventSink(sinkPath, 1<<20); err != nil {
				t.Fatalf("EnableEventSink: %v", err)
			}
			reqID := "0123456789abcdef0123456789abcdef"
			if tc.hitFirst {
				store.NativeHit("app.example.test", reqID, "203.0.113.42", "GET", 200, true)
				store.NativeMatch("app.example.test", reqID, 941100)
			} else {
				store.NativeMatch("app.example.test", reqID, 941100)
				store.NativeHit("app.example.test", reqID, "203.0.113.42", "GET", 200, true)
			}
			// CloseEventSink must flush and drain all queued native sink events.
			if err := store.CloseEventSink(); err != nil {
				t.Fatalf("CloseEventSink: %v", err)
			}
			data, err := os.ReadFile(sinkPath)
			if err != nil {
				t.Fatalf("ReadFile sink: %v", err)
			}
			lines := strings.Split(strings.TrimSpace(string(data)), "\n")
			if len(lines) != 1 || lines[0] == "" {
				t.Fatalf("expected 1 JSONL row for %s, got %d (%q)", tc.name, len(lines), string(data))
			}
			var ev SinkEvent
			if err := json.Unmarshal([]byte(lines[0]), &ev); err != nil {
				t.Fatalf("unmarshal: %v", err)
			}
			if ev.SiteID != "app.example.test" || ev.EventType != "waf.detected" || ev.RuleID != 941100 {
				t.Fatalf("unexpected sink event: %+v", ev)
			}
		})
	}
}

func TestEventSinkFailedRotationPreservesPriorRecords(t *testing.T) {
	dir := t.TempDir()
	sinkPath := filepath.Join(dir, "events.jsonl")
	// Pre-create a non-empty directory at events.jsonl.1 so os.Rename(sinkPath, sinkPath+".1") fails.
	blockerDir := sinkPath + ".1"
	if err := os.MkdirAll(blockerDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(blockerDir, "keep"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}

	sink, err := openJSONLEventSink(sinkPath, 150)
	if err != nil {
		t.Fatalf("openJSONLEventSink: %v", err)
	}
	defer sink.close()

	sink.writeHit(Hit{SiteID: "one", Action: "blocked", IP: "203.0.113.1", Method: "GET", Route: "/a", Status: 403, RuleID: 941100, RequestID: "r1"})
	sink.writeHit(Hit{SiteID: "one", Action: "blocked", IP: "203.0.113.2", Method: "GET", Route: "/b", Status: 403, RuleID: 941100, RequestID: "r2"})

	data, err := os.ReadFile(sinkPath)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	if len(lines) != 2 {
		t.Fatalf("failed rotation truncated file: got %d lines, want 2:\n%s", len(lines), string(data))
	}
	if stats := sink.stats(); stats.Written != 2 || stats.Errors < 1 {
		t.Fatalf("unexpected stats after failed rotation: %+v", stats)
	}
}

func TestMetricsExposesAllModesAndCumulativeSinkCounters(t *testing.T) {
	dir := t.TempDir()
	rt := &stubMultiRuntime{}
	store, err := OpenNativeMulti(filepath.Join(dir, "policy.json"), []string{"default", "bypass.example.test"}, false, rt)
	if err != nil {
		t.Fatalf("OpenNativeMulti: %v", err)
	}
	if err := store.change("bypass.example.test", 1, "apply", Policy{SchemaVersion: 2, Mode: "bypass", ParanoiaLevel: 1}); err != nil {
		t.Fatalf("switch to bypass: %v", err)
	}
	rec := httptest.NewRecorder()
	store.MetricsHandler("").ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	body := rec.Body.String()
	for _, want := range []string{
		`aegrail_gate_policy_mode{site="bypass.example.test",mode="bypass"} 1`,
		`aegrail_gate_policy_mode{site="bypass.example.test",mode="detect-only"} 0`,
		`aegrail_gate_policy_mode{site="default",mode="detect-only"} 1`,
		`aegrail_gate_sink_events_written_total 0`,
		`aegrail_gate_sink_events_dropped_total 0`,
		`aegrail_gate_sink_errors_total 0`,
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("metrics missing %q in:\n%s", want, body)
		}
	}
}
