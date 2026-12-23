package nginxpolicy

import (
	"strings"
	"testing"

	gate "github.com/RCooLeR/AegrailGate"
	"github.com/corazawaf/coraza/v3"
)

func TestRenderMultiSiteEnforceDetectAndBypassInOneWAF(t *testing.T) {
	bundle := t.TempDir()
	if err := Bundle(bundle); err != nil {
		t.Fatalf("Bundle: %v", err)
	}
	longHost := strings.Repeat("a", 63) + ".example.test"
	policies := map[string]gate.Policy{
		longHost:            {SchemaVersion: 2, Mode: "enforce", ParanoiaLevel: 1},
		"default":           {SchemaVersion: 2, Mode: "detect-only", ParanoiaLevel: 1},
		"shop.example.test": {SchemaVersion: 2, Mode: "enforce", ParanoiaLevel: 1, Exceptions: []gate.Exception{{RuleID: gate.DemoRuleID, Route: "/ok", Method: "GET"}}},
		"qb.example.test":   {SchemaVersion: 2, Mode: "bypass", ParanoiaLevel: 1},
		"blog.example.test": {SchemaVersion: 2, Mode: "detect-only", ParanoiaLevel: 1},
	}
	rendered, err := RenderMultiSite(policies, bundle, true)
	if err != nil {
		t.Fatalf("RenderMultiSite: %v", err)
	}
	waf, err := coraza.NewWAF(coraza.NewWAFConfig().WithDirectives(string(rendered)))
	if err != nil {
		t.Fatalf("coraza.NewWAF: %v", err)
	}

	run := func(host, uri string) int {
		tx := waf.NewTransactionWithID("private-probe")
		defer func() { _ = tx.Close() }()
		tx.ProcessConnection("198.51.100.1", 1234, "127.0.0.1", 80)
		tx.ProcessURI(uri, "GET", "HTTP/1.1")
		tx.AddRequestHeader("Host", host)
		tx.AddRequestHeader("X-AegrailGate-Demo", "marker")
		if it := tx.ProcessRequestHeaders(); it != nil {
			return it.Status
		}
		if it, _ := tx.ProcessRequestBody(); it != nil {
			return it.Status
		}
		return 200
	}

	if code := run(strings.ToUpper(longHost)+".:443", "/"); code != 403 {
		t.Fatalf("long enforce host = %d, want 403", code)
	}
	if code := run("shop.example.test", "/"); code != 403 {
		t.Fatalf("enforce host / = %d, want 403", code)
	}
	if code := run("shop.example.test", "/ok"); code != 200 {
		t.Fatalf("enforce host excluded /ok = %d, want 200", code)
	}
	if code := run("qb.example.test", "/"); code != 200 {
		t.Fatalf("bypass host / = %d, want 200", code)
	}
	if code := run("blog.example.test", "/"); code != 200 {
		t.Fatalf("detect-only host / = %d, want 200", code)
	}
}

func TestRenderMultiSiteAppliesDefaultExceptionsOnlyToFallbackHosts(t *testing.T) {
	bundle := t.TempDir()
	if err := Bundle(bundle); err != nil {
		t.Fatalf("Bundle: %v", err)
	}
	policies := map[string]gate.Policy{
		"default":           {SchemaVersion: 2, Mode: "enforce", ParanoiaLevel: 1, Exceptions: []gate.Exception{{RuleID: gate.DemoRuleID, Route: "/health", Method: "GET"}}},
		"shop.example.test": {SchemaVersion: 2, Mode: "enforce", ParanoiaLevel: 1},
	}
	rendered, err := RenderMultiSite(policies, bundle, true)
	if err != nil {
		t.Fatalf("RenderMultiSite: %v", err)
	}
	waf, err := coraza.NewWAF(coraza.NewWAFConfig().WithDirectives(string(rendered)))
	if err != nil {
		t.Fatalf("coraza.NewWAF: %v", err)
	}
	run := func(host, uri string) int {
		tx := waf.NewTransactionWithID("private-probe")
		defer func() { _ = tx.Close() }()
		tx.ProcessConnection("198.51.100.1", 1234, "127.0.0.1", 80)
		tx.ProcessURI(uri, "GET", "HTTP/1.1")
		tx.AddRequestHeader("Host", host)
		tx.AddRequestHeader("X-AegrailGate-Demo", "marker")
		if it := tx.ProcessRequestHeaders(); it != nil {
			return it.Status
		}
		if it, _ := tx.ProcessRequestBody(); it != nil {
			return it.Status
		}
		return 200
	}
	if code := run("unlisted.example.test", "/health"); code != 200 {
		t.Fatalf("unlisted host /health with default exception = %d, want 200", code)
	}
	if code := run("unlisted.example.test", "/other"); code != 403 {
		t.Fatalf("unlisted host /other = %d, want 403", code)
	}
	if code := run("shop.example.test", "/health"); code != 403 {
		t.Fatalf("named host shop.example.test /health should not inherit default exception = %d, want 403", code)
	}
}

func TestRenderMultiSiteAllowsRESTMethodsAndBlocksUnsupported(t *testing.T) {
	bundle := t.TempDir()
	if err := Bundle(bundle); err != nil {
		t.Fatalf("Bundle: %v", err)
	}
	policies := map[string]gate.Policy{
		"default":           {SchemaVersion: 2, Mode: "detect-only", ParanoiaLevel: 1},
		"site.example.test": {SchemaVersion: 2, Mode: "enforce", ParanoiaLevel: 1},
	}
	rendered, err := RenderMultiSite(policies, bundle, false)
	if err != nil {
		t.Fatalf("RenderMultiSite: %v", err)
	}
	waf, err := coraza.NewWAF(coraza.NewWAFConfig().WithDirectives(string(rendered)))
	if err != nil {
		t.Fatalf("coraza.NewWAF: %v", err)
	}

	run := func(method, uri, body string) int {
		tx := waf.NewTransactionWithID("private-probe")
		defer func() { _ = tx.Close() }()
		tx.ProcessConnection("198.51.100.1", 1234, "127.0.0.1", 80)
		tx.ProcessURI(uri, method, "HTTP/1.1")
		tx.AddRequestHeader("Host", "site.example.test")
		if body != "" {
			tx.AddRequestHeader("Content-Type", "application/json")
		}
		if it := tx.ProcessRequestHeaders(); it != nil {
			return it.Status
		}
		if body != "" {
			if it, _, err := tx.WriteRequestBody([]byte(body)); err != nil {
				t.Fatalf("WriteRequestBody: %v", err)
			} else if it != nil {
				return it.Status
			}
		}
		if it, err := tx.ProcessRequestBody(); err != nil {
			t.Fatalf("ProcessRequestBody: %v", err)
		} else if it != nil {
			return it.Status
		}
		return 200
	}

	msBody := `{"enabled":true,"config":{"bing_enabled":true,"bing_site_url":"https://example.com/"},"secrets":{"clarity_api_token":"eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.sig_abc","bing_api_key":"abcdef0123456789abcdef0123456789"}}`
	googleBody := `{"enabled":true,"config":{"auth_mode":"service_account","ga4_property_id":"123456789","search_console_site_url":"sc-domain:example.org"},"secrets":{"pagespeed_api_key":"AIzaSyExampleKey123456","service_account_json":"{\"type\":\"service_account\",\"project_id\":\"example-project\",\"private_key\":\"-----BEGIN PRIVATE KEY-----\\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQCtest\\n-----END PRIVATE KEY-----\\n\",\"client_email\":\"analytics@example-project.iam.gserviceaccount.com\",\"token_uri\":\"https://oauth2.googleapis.com/token\"}"}}`
	lfiJSONBody := `{"path":"../../.secrets"}`

	for _, tc := range []struct {
		method, uri, body string
		want              int
	}{
		{"PUT", "/api/v1/analytics/integrations/microsoft", msBody, 200},
		{"PUT", "/api/v1/analytics/integrations/google", googleBody, 200},
		{"PATCH", "/api/v1/site/general", `{"title":"Example Site"}`, 200},
		{"DELETE", "/api/v1/analytics/integrations/microsoft", "", 200},
		{"PUT", "/api/v1/consent/settings", `{"description":"необов'язкові та необов’язкові файли cookie"}`, 200},
		{"POST", "/api/v1/articles", `{"body":"ЯЮЮЯ — місто Київ","ja":"東京の動物病院へようこそ","ar":"مرحبا بكم"}`, 200},
		{"PUT", "/api/v1/content/1", `{"title":"AI & Remote MCP · IP Rules & Offline GeoIP","body":"An edition can be public; Desk keeps drafts. Returns ` + "`{\\\"id\\\":1}`" + ` on ` + "`[::1]`" + `."}`, 200},
		{"GET", "/api/v1/sites/example.com", "", 200},
		{"GET", "/backup.sql", "", 403},
		{"PROPFIND", "/api/v1/analytics/integrations/microsoft", "", 403},
		{"POST", "/api/v1/search", lfiJSONBody, 403},
		{"GET", "/?id=1%u0027%20OR%201%3D1--", "", 403},
		{"GET", "/?q=%3B%20cat%20%2Fetc%2Fpasswd", "", 403},
	} {
		if got := run(tc.method, tc.uri, tc.body); got != tc.want {
			t.Errorf("%s %s = %d, want %d", tc.method, tc.uri, got, tc.want)
		}
	}
}

func TestRenderMultiSiteDetectionParanoiaMatchesHostLevel(t *testing.T) {
	bundle := t.TempDir()
	if err := Bundle(bundle); err != nil {
		t.Fatalf("Bundle: %v", err)
	}
	policies := map[string]gate.Policy{
		"default":          {SchemaVersion: 2, Mode: "detect-only", ParanoiaLevel: 1},
		"pl1.example.test": {SchemaVersion: 2, Mode: "enforce", ParanoiaLevel: 1},
		"pl4.example.test": {SchemaVersion: 2, Mode: "enforce", ParanoiaLevel: 4},
	}
	rendered, err := RenderMultiSite(policies, bundle, false)
	if err != nil {
		t.Fatalf("RenderMultiSite: %v", err)
	}
	waf, err := coraza.NewWAF(coraza.NewWAFConfig().WithDirectives(string(rendered)))
	if err != nil {
		t.Fatalf("coraza.NewWAF: %v", err)
	}
	run := func(host string) (int, map[int]bool) {
		tx := waf.NewTransactionWithID("private-probe")
		defer func() { _ = tx.Close() }()
		tx.ProcessConnection("198.51.100.1", 1234, "127.0.0.1", 80)
		tx.ProcessURI("/", "GET", "HTTP/1.1")
		tx.AddRequestHeader("Host", host)
		tx.AddRequestHeader("User-Agent", "Mozilla/5.0")
		tx.AddRequestHeader("X-Format", "Hello!")
		status := 200
		if it := tx.ProcessRequestHeaders(); it != nil {
			status = it.Status
		} else if it, _ := tx.ProcessRequestBody(); it != nil {
			status = it.Status
		}
		matched := map[int]bool{}
		for _, r := range tx.MatchedRules() {
			matched[r.Rule().ID()] = true
		}
		return status, matched
	}
	// Rule 920274 is a PL4 detector: must NOT fire on a PL1 host, MUST fire and block on a PL4 host.
	if status, matched := run("pl1.example.test"); status != 200 || matched[920274] {
		t.Fatalf("pl1 host: status=%d matched[920274]=%v, want 200 and false", status, matched[920274])
	}
	if status, matched := run("pl4.example.test"); status != 403 || !matched[920274] {
		t.Fatalf("pl4 host: status=%d matched[920274]=%v, want 403 and true", status, matched[920274])
	}
}

func TestRenderMultiSiteTagAndJSONPrefixExceptions(t *testing.T) {
	bundle := t.TempDir()
	if err := Bundle(bundle); err != nil {
		t.Fatalf("Bundle: %v", err)
	}
	policies := map[string]gate.Policy{
		"default": {SchemaVersion: 2, Mode: "detect-only", ParanoiaLevel: 1},
		"cms.example.test": {
			SchemaVersion: 2,
			Mode:          "enforce",
			ParanoiaLevel: 1,
			Exceptions: []gate.Exception{
				{Tag: "attack-xss", Route: "/api/v1/content/", Match: "prefix", Method: "PUT", Target: "ARGS:json.body.*"},
				{Tag: "attack-rce", Route: "/api/v1/content/", Match: "prefix", Method: "PUT", Target: "ARGS:json.body.*"},
				{Tag: "attack-sqli", Route: "/api/v1/content/", Match: "prefix", Method: "PUT", Target: "ARGS:json.body.*"},
				{Tag: "attack-lfi", Route: "/api/v1/content/", Match: "prefix", Method: "PUT", Target: "ARGS:json.body.*"},
				{Tag: "attack-ssrf", Route: "/api/v1/content/", Match: "prefix", Method: "PUT", Target: "ARGS:json.body.*"},
				{Tag: "attack-ssti", Route: "/api/v1/content/", Match: "prefix", Method: "PUT", Target: "ARGS:json.body.*"},
				{Tag: "attack-injection-php", Route: "/api/v1/content/", Match: "prefix", Method: "PUT", Target: "ARGS:json.body.*"},
				{Tag: "attack-protocol", Route: "/api/v1/content/", Match: "prefix", Method: "PUT", Target: "ARGS:json.body.*"},
			},
		},
	}
	rendered, err := RenderMultiSite(policies, bundle, false)
	if err != nil {
		t.Fatalf("RenderMultiSite: %v", err)
	}
	waf, err := coraza.NewWAF(coraza.NewWAFConfig().WithDirectives(string(rendered)))
	if err != nil {
		t.Fatalf("coraza.NewWAF: %v", err)
	}
	run := func(method, uri, body string) int {
		tx := waf.NewTransactionWithID("private-probe")
		defer func() { _ = tx.Close() }()
		tx.ProcessConnection("198.51.100.1", 1234, "127.0.0.1", 80)
		tx.ProcessURI(uri, method, "HTTP/1.1")
		tx.AddRequestHeader("Host", "cms.example.test")
		tx.AddRequestHeader("Content-Type", "application/json")
		if it := tx.ProcessRequestHeaders(); it != nil {
			return it.Status
		}
		if it, _, err := tx.WriteRequestBody([]byte(body)); err != nil {
			t.Fatalf("WriteRequestBody: %v", err)
		} else if it != nil {
			return it.Status
		}
		if it, err := tx.ProcessRequestBody(); err != nil {
			t.Fatalf("ProcessRequestBody: %v", err)
		} else if it != nil {
			return it.Status
		}
		return 200
	}

	richDoc := `{"title":"Technical Docs","body":{"format":"pressprout.blocks","version":1,"blocks":[{"type":"core.code","attrs":{"code":"<meta charset=\"utf-8\">\n<img src=\"{{.URL}}\">\ncurl -sS http://127.0.0.1:8080/api | jq .\n../../skills/README.md\nfile (config) and database (postgres)"}}]}}`
	if got := run("PUT", "/api/v1/content/abc-123", richDoc); got != 200 {
		t.Fatalf("rich CMS doc PUT = %d, want 200", got)
	}
	if got := run("PUT", "/api/v1/content/abc-123", `{"title":"<script>alert(1)</script>","body":{"blocks":[]}}`); got != 403 {
		t.Fatalf("XSS in title outside json.body.* = %d, want 403", got)
	}
	if got := run("PUT", "/api/v1/content/abc-123?id=1%27%20OR%201%3D1--", `{"title":"ok"}`); got != 403 {
		t.Fatalf("SQLi in query = %d, want 403", got)
	}
}

func TestRenderMultiSiteScalesRequestBodyLimit(t *testing.T) {
	bundle := t.TempDir()
	if err := Bundle(bundle); err != nil {
		t.Fatalf("Bundle: %v", err)
	}
	// Unconfigured NPM sites default to 128 MiB for both SecRequestBodyLimit
	// and SecRequestBodyNoFilesLimit.
	defaultRendered, err := RenderMultiSite(map[string]gate.Policy{
		"default": {SchemaVersion: 2, Mode: "detect-only", ParanoiaLevel: 1},
	}, bundle, false)
	if err != nil {
		t.Fatalf("RenderMultiSite default: %v", err)
	}
	if !strings.Contains(string(defaultRendered), "SecRequestBodyLimit 134217729\n") ||
		!strings.Contains(string(defaultRendered), "SecRequestBodyNoFilesLimit 134217729\n") ||
		!strings.Contains(string(defaultRendered), "SecRequestBodyLimitAction Reject") {
		t.Fatal("expected 128 MiB default for SecRequestBodyLimit and SecRequestBodyNoFilesLimit")
	}

	// Configuring a larger site or route body limit (up to 512 MiB) scales both
	// SecRequestBodyLimit and SecRequestBodyNoFilesLimit.
	policies := map[string]gate.Policy{
		"default": {SchemaVersion: 2, Mode: "detect-only", ParanoiaLevel: 1},
		"upload.example.test": {
			SchemaVersion: 2,
			Mode:          "enforce",
			ParanoiaLevel: 1,
			Protection: &gate.Protection{
				RequestsPerMinute: 600,
				LoginFailures:     5,
				WindowMinutes:     10,
				LockoutMinutes:    30,
				RouteBodyLimits: []gate.RouteBodyLimit{
					{Route: "/api/v1/media/files", Match: "prefix", MaxBodyBytes: 256 << 20},
				},
			},
		},
	}
	rendered, err := RenderMultiSite(policies, bundle, false)
	if err != nil {
		t.Fatalf("RenderMultiSite: %v", err)
	}
	if !strings.Contains(string(rendered), "SecRequestBodyLimit 268435457\n") ||
		!strings.Contains(string(rendered), "SecRequestBodyNoFilesLimit 268435457\n") ||
		!strings.Contains(string(rendered), "SecRequestBodyLimitAction Reject") {
		t.Fatal("expected SecRequestBodyLimit and SecRequestBodyNoFilesLimit to scale to 256 MiB + 1")
	}
}

func TestRenderMultiSiteAllowsPressproutAtomFeeds(t *testing.T) {
	bundle := t.TempDir()
	if err := Bundle(bundle); err != nil {
		t.Fatalf("Bundle: %v", err)
	}
	rendered, err := RenderMultiSite(map[string]gate.Policy{
		"default": {SchemaVersion: 2, Mode: "detect-only", ParanoiaLevel: 1},
		// 921190 refuses line breaks in the path. Without it, the feed pattern itself must hold.
		"site.example.test": {SchemaVersion: 2, Mode: "enforce", ParanoiaLevel: 1, DisabledRules: []int{921190}},
	}, bundle, false)
	if err != nil {
		t.Fatalf("RenderMultiSite: %v", err)
	}
	waf, err := coraza.NewWAF(coraza.NewWAFConfig().WithDirectives(string(rendered)))
	if err != nil {
		t.Fatalf("coraza.NewWAF: %v", err)
	}
	for uri, want := range map[string]int{
		"/_pressprout/en/feed.atom/core/post":                     200,
		"/_pressprout/uk/feed.atom/my-site/release":               200,
		"/.atom/config.cson":                                      403,
		"/_pressprout/en/feed.atom/core/.env":                     403,
		"/_pressprout/en/feed.atom/core/post/.git/config":         403,
		"/_pressprout/en/feed.atom/core/post%0A/.git/config":      403,
		"/.git/config%0A/_pressprout/en/feed.atom/core/post":      403,
		"/_pressprout/en/feed.atom/core/post?f=/../../etc/passwd": 403,
	} {
		tx := waf.NewTransactionWithID("private-probe")
		tx.ProcessConnection("198.51.100.1", 1234, "127.0.0.1", 80)
		tx.ProcessURI(uri, "GET", "HTTP/1.1")
		tx.AddRequestHeader("Host", "site.example.test")
		got := 200
		if it := tx.ProcessRequestHeaders(); it != nil {
			got = it.Status
		} else if it, _ := tx.ProcessRequestBody(); it != nil {
			got = it.Status
		}
		_ = tx.Close()
		if got != want {
			t.Errorf("GET %s = %d, want %d", uri, got, want)
		}
	}
}
