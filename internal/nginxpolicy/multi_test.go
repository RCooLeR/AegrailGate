package nginxpolicy

import (
	"testing"

	gate "github.com/RCooLeR/AegrailGate"
	"github.com/corazawaf/coraza/v3"
)

func TestRenderMultiSiteEnforceDetectAndBypassInOneWAF(t *testing.T) {
	bundle := t.TempDir()
	if err := Bundle(bundle); err != nil {
		t.Fatalf("Bundle: %v", err)
	}
	policies := map[string]gate.Policy{
		"default":            {SchemaVersion: 2, Mode: "detect-only", ParanoiaLevel: 1},
		"shop.example.test":  {SchemaVersion: 2, Mode: "enforce", ParanoiaLevel: 1, Exceptions: []gate.Exception{{RuleID: gate.DemoRuleID, Route: "/ok", Method: "GET"}}},
		"qb.example.test":    {SchemaVersion: 2, Mode: "bypass", ParanoiaLevel: 1},
		"blog.example.test":  {SchemaVersion: 2, Mode: "detect-only", ParanoiaLevel: 1},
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
		tx := waf.NewTransaction()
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
		tx := waf.NewTransaction()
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

	msBody := `{"clarity_project_id":"zpeq5wrbd0","clarity_api_token":"tok_example_12345","bing_site_url":"https://brumbel.com/","bing_api_key":"abcdef0123456789"}`
	googleBody := `{"auth_mode":"service_account","property_id":"567789054","site_url":"sc-domain:pressprout.org","pagespeed_api_key":"AIzaSyExampleKey123456","service_account_json":"{\"type\":\"service_account\",\"project_id\":\"brumbel-com\",\"private_key\":\"-----BEGIN PRIVATE KEY-----\\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQCtest\\n-----END PRIVATE KEY-----\\n\",\"client_email\":\"brumbel-analytics@brumbel-com.iam.gserviceaccount.com\",\"token_uri\":\"https://oauth2.googleapis.com/token\"}"}`

	for _, tc := range []struct {
		method, uri, body string
		want              int
	}{
		{"PUT", "/api/v1/analytics/integrations/microsoft", msBody, 200},
		{"PUT", "/api/v1/analytics/integrations/google", googleBody, 200},
		{"PATCH", "/api/v1/site/general", `{"title":"Brumbel"}`, 200},
		{"DELETE", "/api/v1/analytics/integrations/microsoft", "", 200},
		{"PROPFIND", "/api/v1/analytics/integrations/microsoft", "", 403},
	} {
		if got := run(tc.method, tc.uri, tc.body); got != tc.want {
			t.Errorf("%s %s = %d, want %d", tc.method, tc.uri, got, tc.want)
		}
	}
}
