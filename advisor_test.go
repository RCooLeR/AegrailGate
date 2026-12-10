package gate

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestPolicyAdvisorGroupsDetectOnlyHitsAndReportsReadiness(t *testing.T) {
	now := time.Now().UTC()
	active := Policy{SchemaVersion: 2, Mode: "detect-only", ParanoiaLevel: 1}
	catalog := ruleCatalog(active, true, false)

	empty := buildAdvisorReport(active, nil, nil, catalog, now)
	if !empty.ReadyToEnforce || len(empty.Candidates) != 0 {
		t.Fatalf("empty advisor = %+v, want ready_to_enforce=true", empty)
	}

	hits := []Hit{
		{Time: now.Add(-10 * time.Minute), IP: "198.51.100.1", Method: "POST", Route: "/wp-admin/post.php", Action: "detected", RuleID: DemoRuleID, RequestID: "r1"},
		{Time: now.Add(-5 * time.Minute), IP: "198.51.100.2", Method: "POST", Route: "/wp-admin/post.php", Action: "detected", RuleID: DemoRuleID, RequestID: "r2"},
	}
	events := []Event{
		{Time: now.Add(-10 * time.Minute), SiteID: "s1", Route: "site", RuleID: DemoRuleID, Action: "detected", RequestID: "r1"},
	}
	report := buildAdvisorReport(active, hits, events, catalog, now)
	if report.ReadyToEnforce || report.DetectedTotal != 2 || len(report.Candidates) != 1 {
		t.Fatalf("advisor = %+v", report)
	}
	c := report.Candidates[0]
	if c.RuleID != DemoRuleID || c.Method != "POST" || c.Route != "/wp-admin/post.php" || c.Count != 2 || c.UniqueIPs != 2 {
		t.Fatalf("candidate = %+v", c)
	}
}

func TestPrefixAndTargetExceptionsWorkInCorazaEngine(t *testing.T) {
	p := Policy{
		SchemaVersion: 2,
		Mode:          "enforce",
		ParanoiaLevel: 1,
		Exceptions: []Exception{
			{RuleID: DemoRuleID, Route: "/api/v1", Method: "POST", Match: "prefix"},
			{RuleID: 941100, Route: "/editor", Method: "POST", Match: "exact", Target: "ARGS:html_body"},
		},
	}
	if err := p.Validate(); err != nil {
		t.Fatalf("Validate: %v", err)
	}
	e, err := compileDemoPolicy(p)
	if err != nil {
		t.Fatalf("compileDemoPolicy: %v", err)
	}
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) })

	// Prefix match skips DemoRuleID on /api/v1/items.
	req := httptest.NewRequest(http.MethodPost, "/api/v1/items", nil)
	req.RemoteAddr = "198.51.100.10:1234"
	req.Header.Set("X-AegrailGate-Demo", "marker")
	rec := httptest.NewRecorder()
	e.serve("site", next, rec, req, func(Event) {})
	if rec.Code != http.StatusOK {
		t.Fatalf("prefix-excluded request status = %d, want 200", rec.Code)
	}

	// Non-matching path /api/v2/items is still blocked by DemoRuleID.
	req2 := httptest.NewRequest(http.MethodPost, "/api/v2/items", nil)
	req2.RemoteAddr = "198.51.100.10:1234"
	req2.Header.Set("X-AegrailGate-Demo", "marker")
	rec2 := httptest.NewRecorder()
	e.serve("site", next, rec2, req2, func(Event) {})
	if rec2.Code != http.StatusForbidden {
		t.Fatalf("non-excluded request status = %d, want 403", rec2.Code)
	}

	// Validation rejects invalid target syntax.
	bad := Policy{
		SchemaVersion: 2,
		Mode:          "enforce",
		Exceptions:    []Exception{{RuleID: 941100, Route: "/editor", Method: "POST", Target: "ARGS:bad;ctl:ruleEngine=Off"}},
	}
	if err := bad.Validate(); err == nil {
		t.Fatal("expected invalid target with semicolon to be rejected")
	}
}

func TestAdminOneClickExcludeAdvisorAction(t *testing.T) {
	store, err := OpenDemo(t.TempDir()+"/state.json", []string{"one"})
	if err != nil {
		t.Fatalf("OpenDemo: %v", err)
	}
	active := store.view("one").Sites[0].Active.Policy
	form := url.Values{
		"section": {"overview"},
		"action":  {"exclude-advisor"},
		"rule_id": {"100001"},
		"route":   {"/wp-admin/post.php"},
		"method":  {"POST"},
	}
	next, action, err := store.mergeAdminForm(active, form)
	if err != nil {
		t.Fatalf("mergeAdminForm: %v", err)
	}
	if action != "apply" || len(next.Exceptions) != 1 || next.Exceptions[0].Route != "/wp-admin/post.php" {
		t.Fatalf("next = %+v action = %q", next.Exceptions, action)
	}
	if !strings.Contains(next.Exceptions[0].Method, "POST") {
		t.Fatalf("method = %q", next.Exceptions[0].Method)
	}
}
