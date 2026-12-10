package nginxpolicy

import (
	"net/http"
	"path/filepath"
	"testing"

	gate "github.com/RCooLeR/AegrailGate"
	"github.com/corazawaf/coraza/v3"
)

func TestNativePolicy(t *testing.T) {
	bundlePath := filepath.ToSlash(t.TempDir())
	if err := Bundle(bundlePath); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name       string
		mode       string
		level      int
		demo       bool
		disabled   []int
		exceptions []gate.Exception
		txID       string
		method     string
		uri        string
		header     string
		value      string
		matched    int
		suppressed int
		status     int
	}{
		{name: "demo opt in", mode: "enforce", header: "X-AegrailGate-Demo", value: "marker"},
		{name: "detect marker", mode: "detect-only", demo: true, header: "X-AegrailGate-Demo", value: "marker", matched: gate.DemoRuleID},
		{name: "block marker", mode: "enforce", demo: true, header: "X-AegrailGate-Demo", value: "marker", matched: gate.DemoRuleID, status: 403},
		{name: "disable marker", mode: "enforce", demo: true, disabled: []int{gate.DemoRuleID}, header: "X-AegrailGate-Demo", value: "marker"},
		{name: "exact route with query", mode: "enforce", demo: true, exceptions: demoException(), uri: "/marker.txt?name=value", header: "X-AegrailGate-Demo", value: "marker"},
		{name: "different route", mode: "enforce", demo: true, exceptions: demoException(), uri: "/marker-txt", header: "X-AegrailGate-Demo", value: "marker", matched: gate.DemoRuleID, status: 403},
		{name: "different method", mode: "enforce", demo: true, exceptions: demoException(), method: http.MethodHead, uri: "/marker.txt", header: "X-AegrailGate-Demo", value: "marker", matched: gate.DemoRuleID, status: 403},
		{name: "PL4 matches with PL1 blocking", mode: "enforce", level: 1, header: "X-Format", value: "Hello!", matched: 920274},
		{name: "PL4 blocks with PL4 blocking", mode: "enforce", level: 4, header: "X-Format", value: "Hello!", matched: 920274, status: 403},
		{name: "PL4 detector disabled", mode: "enforce", level: 4, header: "X-Format", value: "Hello!", disabled: []int{920274}, suppressed: 920274},
		{name: "PL4 detector excluded from exact route", mode: "enforce", level: 4, header: "X-Format", value: "Hello!", uri: "/marker.txt", exceptions: []gate.Exception{{RuleID: 920274, Method: http.MethodGet, Route: "/marker.txt"}}, suppressed: 920274},
		{name: "detect-only CRS verdict", mode: "detect-only", level: 4, header: "X-Format", value: "Hello!", matched: 920274},
		{name: "detect-only guard failure", mode: "detect-only", txID: "invalid-request-id", matched: 1200007, status: 503},
		{name: "detect-only parser guard", mode: "detect-only", header: "Content-Type", value: "application/json", matched: 200002, status: 400},
		{name: "detect-only unsupported content encoding", mode: "detect-only", header: "Content-Encoding", value: "identity", matched: 1190002, status: 415},
	} {
		t.Run(tc.name, func(t *testing.T) {
			policy := gate.Policy{
				SchemaVersion: 2, Mode: tc.mode, ParanoiaLevel: tc.level,
				DisabledRules: tc.disabled, Exceptions: tc.exceptions,
				Protection: nativeProtection(),
			}
			rendered, err := Render(policy, bundlePath, tc.demo)
			if err != nil {
				t.Fatal(err)
			}
			cfg := coraza.NewWAFConfig().WithDirectives(string(rendered))
			waf, err := coraza.NewWAF(cfg)
			if err != nil {
				t.Fatal(err)
			}
			txID := tc.txID
			if txID == "" {
				txID = "private-probe"
			}
			tx := waf.NewTransactionWithID(txID)
			defer func() { _ = tx.Close() }()
			method, uri := tc.method, tc.uri
			if method == "" {
				method = http.MethodGet
			}
			if uri == "" {
				uri = "/"
			}
			tx.ProcessConnection("198.51.100.1", 1234, "203.0.113.1", 80)
			tx.ProcessURI(uri, method, "HTTP/1.1")
			tx.AddRequestHeader("Host", "gate.example")
			tx.AddRequestHeader("User-Agent", "gate-test")
			tx.AddRequestHeader("Accept", "text/plain")
			if tc.header != "" {
				tx.AddRequestHeader(tc.header, tc.value)
			}
			interruption := tx.ProcessRequestHeaders()
			if interruption == nil && tc.header == "Content-Type" {
				interruption, _, err = tx.WriteRequestBody([]byte("{"))
				if err != nil {
					t.Fatal(err)
				}
			}
			if interruption == nil {
				interruption, err = tx.ProcessRequestBody()
				if err != nil {
					t.Fatal(err)
				}
			}
			status := 0
			if interruption != nil {
				status = interruption.Status
			}
			if status != tc.status {
				t.Fatalf("interruption status = %d, want %d", status, tc.status)
			}
			matches := make(map[int]bool)
			for _, rule := range tx.MatchedRules() {
				matches[rule.Rule().ID()] = true
			}
			if tc.matched != 0 && !matches[tc.matched] {
				t.Errorf("expected rule %d to match", tc.matched)
			}
			if tc.suppressed != 0 && matches[tc.suppressed] {
				t.Errorf("suppressed rule %d matched", tc.suppressed)
			}
			if tc.matched != gate.DemoRuleID && matches[gate.DemoRuleID] {
				t.Error("demo rule unexpectedly matched")
			}
		})
	}
}

func TestRenderRejectsInvalidExclusions(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*gate.Policy)
	}{
		{"core rule disabled", func(p *gate.Policy) { p.DisabledRules = []int{949110} }},
		{"production demo exclusion", func(p *gate.Policy) { p.Exceptions = demoException() }},
		{"invalid exception syntax", func(p *gate.Policy) {
			p.Exceptions = []gate.Exception{{RuleID: 920274, Method: http.MethodGet, Route: "/bad\""}}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			policy := gate.Policy{SchemaVersion: 2, Mode: "enforce", Protection: nativeProtection()}
			tc.change(&policy)
			if _, err := Render(policy, "/rules", false); err == nil {
				t.Error("expected rendering to reject the policy")
			}
		})
	}
}

func demoException() []gate.Exception {
	return []gate.Exception{{RuleID: gate.DemoRuleID, Method: http.MethodGet, Route: "/marker.txt"}}
}

func nativeProtection() *gate.Protection {
	return &gate.Protection{
		RequestsPerMinute: 1, LoginFailures: 1, WindowMinutes: 1, LockoutMinutes: 1,
		EnabledRate: true, BruteForce: true, WordPressProbes: true,
		BlockIPs: []string{"::ffff:192.0.2.3/120"}, AllowIPs: []string{"198.51.100.1"},
	}
}
