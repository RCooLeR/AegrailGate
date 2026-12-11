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
