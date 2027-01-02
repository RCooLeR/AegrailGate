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
		!strings.Contains(string(defaultRendered), "SecArgumentsLimit 65536\n") ||
		!strings.Contains(string(defaultRendered), "SecRequestBodyLimitAction Reject") {
		t.Fatal("expected 128 MiB default for SecRequestBodyLimit/SecRequestBodyNoFilesLimit and 65536 for SecArgumentsLimit")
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
				MaxArguments:      500000,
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
		!strings.Contains(string(rendered), "SecArgumentsLimit 500000\n") ||
		!strings.Contains(string(rendered), "SecRequestBodyLimitAction Reject") {
		t.Fatal("expected SecRequestBodyLimit/SecRequestBodyNoFilesLimit to scale to 256 MiB + 1 and SecArgumentsLimit to 500000")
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
		"/_pressprout/consent/config?lang=en&path=%2Fprojects%2Fdocker-htop":                                 200,
		"/_pressprout/consent/config?lang=uk&path=%2Fuk%2Fnotes%2Fdocker-cli-plugins":                        200,
		"/_pressprout/consent/config?lang=en&path=%2Fprojects%2Fdocker-htop%3Bcat%20%2Fetc%2Fpasswd":         403,
		"/_pressprout/consent/config?lang=en&path=%2Fprojects%2Fdocker-htop&path=%2Fbin%2Fsh%20-c%20id":      403,
		"/_pressprout/consent/config?lang=en&path=%2F..%2F..%2Fetc%2Fpasswd":                                 403,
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

func TestRenderMultiSiteArgumentLimitModesAndExclusions(t *testing.T) {
	bundle := t.TempDir()
	if err := Bundle(bundle); err != nil {
		t.Fatalf("Bundle: %v", err)
	}
	policies := map[string]gate.Policy{
		"default":          {SchemaVersion: 2, Mode: "detect-only", ParanoiaLevel: 1},
		"enforce.test":     {SchemaVersion: 2, Mode: "enforce", ParanoiaLevel: 1},
		"detect.test":      {SchemaVersion: 2, Mode: "detect-only", ParanoiaLevel: 1},
		"bypass.test":      {SchemaVersion: 2, Mode: "bypass", ParanoiaLevel: 1},
		"disabled.test":    {SchemaVersion: 2, Mode: "enforce", ParanoiaLevel: 1, DisabledRules: []int{200004, 200005}},
		"scoped-post.test": {SchemaVersion: 2, Mode: "enforce", ParanoiaLevel: 1, Exceptions: []gate.Exception{{RuleID: 200005, Method: "POST", Route: "/hub/v1/heartbeats"}}},
		"scoped-get.test":  {SchemaVersion: 2, Mode: "enforce", ParanoiaLevel: 1, Exceptions: []gate.Exception{{RuleID: 200004, Method: "GET", Route: "/search"}}},
	}
	rendered, err := RenderMultiSite(policies, bundle, false)
	if err != nil {
		t.Fatalf("RenderMultiSite: %v", err)
	}
	defaultWAF, err := coraza.NewWAF(coraza.NewWAFConfig().WithDirectives(string(rendered)))
	if err != nil {
		t.Fatalf("coraza.NewWAF default: %v", err)
	}
	// Exercise the exact rendered 200004/200005/1190024/1190025 ruleset with a
	// small SecArgumentsLimit so the 12-case matrix runs in milliseconds.
	tightRendered := strings.Replace(string(rendered), "SecArgumentsLimit 65536\n", "SecArgumentsLimit 16\n", 1)
	if tightRendered == string(rendered) {
		t.Fatal("expected SecArgumentsLimit 65536 in RenderMultiSite output")
	}
	waf, err := coraza.NewWAF(coraza.NewWAFConfig().WithDirectives(tightRendered))
	if err != nil {
		t.Fatalf("coraza.NewWAF tight: %v", err)
	}

	runWith := func(target coraza.WAF, host, method, uri string, body []byte) (int, map[int]bool) {
		tx := target.NewTransactionWithID("private-probe")
		defer func() { _ = tx.Close() }()
		tx.ProcessConnection("198.51.100.1", 1234, "127.0.0.1", 80)
		tx.ProcessURI(uri, method, "HTTP/1.1")
		tx.AddRequestHeader("Host", host)
		if len(body) > 0 {
			tx.AddRequestHeader("Content-Type", "application/json")
		}
		status := 200
		if it := tx.ProcessRequestHeaders(); it != nil {
			status = it.Status
		} else {
			if len(body) > 0 {
				if it, _, err := tx.WriteRequestBody(body); err != nil {
					t.Fatalf("WriteRequestBody: %v", err)
				} else if it != nil {
					status = it.Status
				}
			}
			if status == 200 {
				if it, err := tx.ProcessRequestBody(); err != nil {
					t.Fatalf("ProcessRequestBody: %v", err)
				} else if it != nil {
					status = it.Status
				}
			}
		}
		matched := map[int]bool{}
		for _, r := range tx.MatchedRules() {
			matched[r.Rule().ID()] = true
		}
		return status, matched
	}
	run := func(host, method, uri string, body []byte) (int, map[int]bool) {
		return runWith(waf, host, method, uri, body)
	}

	// Realistic telemetry heartbeat (20,500 JSON leaves) passes cleanly under unmodified default rules.
	heartbeat := makeNativeJSONArray(20500)
	if status, matched := runWith(defaultWAF, "enforce.test", "POST", "/hub/v1/heartbeats", heartbeat); status != 200 || matched[200005] || matched[1190025] {
		t.Fatalf("enforce.test 20.5k JSON heartbeat: status=%d matched200005=%v matched1190025=%v, want 200 false false", status, matched[200005], matched[1190025])
	}

	// Exceeding SecArgumentsLimit enforces per-host mode, bypass, disabled rules, and route exclusions.
	overBody := makeNativeJSONArray(20)
	if status, matched := run("enforce.test", "POST", "/hub/v1/heartbeats", overBody); status != 400 || !matched[1190025] {
		t.Fatalf("enforce.test over-limit JSON: status=%d matched1190025=%v, want 400 true", status, matched[1190025])
	}
	if status, matched := run("detect.test", "POST", "/hub/v1/heartbeats", overBody); status != 200 || !matched[200005] || matched[1190025] {
		t.Fatalf("detect.test over-limit JSON: status=%d matched200005=%v matched1190025=%v, want 200 true false", status, matched[200005], matched[1190025])
	}
	if status, matched := run("bypass.test", "POST", "/hub/v1/heartbeats", overBody); status != 200 || matched[200005] || matched[1190025] {
		t.Fatalf("bypass.test over-limit JSON: status=%d matched200005=%v matched1190025=%v, want 200 false false", status, matched[200005], matched[1190025])
	}
	if status, _ := run("disabled.test", "POST", "/hub/v1/heartbeats", overBody); status != 200 {
		t.Fatalf("disabled.test over-limit JSON: status=%d, want 200", status)
	}
	if status, _ := run("scoped-post.test", "POST", "/hub/v1/heartbeats", overBody); status != 200 {
		t.Fatalf("scoped-post.test excluded route: status=%d, want 200", status)
	}
	if status, _ := run("scoped-post.test", "POST", "/other", overBody); status != 400 {
		t.Fatalf("scoped-post.test non-excluded route: status=%d, want 400", status)
	}

	// Phase-1 query argument limit (200004 / 1190024) respects bypass, detect-only, disable, and route exceptions.
	overQuery := makeNativeQuery("/search", 20)
	otherQuery := makeNativeQuery("/other", 20)
	if status, matched := run("bypass.test", "GET", overQuery, nil); status != 200 || matched[200004] || matched[1190024] || matched[200005] || matched[1190025] {
		t.Fatalf("bypass.test over-limit GET: status=%d matched200004=%v matched1190024=%v matched200005=%v matched1190025=%v, want 200 all false", status, matched[200004], matched[1190024], matched[200005], matched[1190025])
	}
	if status, matched := run("detect.test", "GET", overQuery, nil); status != 200 || !matched[200004] || matched[1190024] {
		t.Fatalf("detect.test over-limit GET: status=%d matched200004=%v matched1190024=%v, want 200 true false", status, matched[200004], matched[1190024])
	}
	if status, matched := run("enforce.test", "GET", overQuery, nil); status != 400 || !matched[1190024] {
		t.Fatalf("enforce.test over-limit GET: status=%d matched1190024=%v, want 400 true", status, matched[1190024])
	}
	if status, _ := run("disabled.test", "GET", overQuery, nil); status != 200 {
		t.Fatalf("disabled.test over-limit GET: status=%d, want 200", status)
	}
	if status, _ := run("scoped-get.test", "GET", overQuery, nil); status != 200 {
		t.Fatalf("scoped-get.test excluded route: status=%d, want 200", status)
	}
	if status, _ := run("scoped-get.test", "GET", otherQuery, nil); status != 400 {
		t.Fatalf("scoped-get.test non-excluded route: status=%d, want 400", status)
	}
}
