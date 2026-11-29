package gate

import (
	"html"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

func TestAdminSectionsAndSafeLiveRefresh(t *testing.T) {
	s, err := OpenDemo(filepath.Join(t.TempDir(), "policy.json"), []string{"one", "two"})
	if err != nil {
		t.Fatal(err)
	}
	s.SetDeployment("one", Deployment{Adapter: "Local test", PublicHost: "public.localhost", Upstream: "in-process", TrustedProxies: []string{"127.0.0.1/32"}})
	handler := s.Admin("one")
	for _, tab := range adminTabs {
		t.Run(tab.ID, func(t *testing.T) {
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, httptest.NewRequest("GET", "/security?tab="+tab.ID, nil))
			body := w.Body.String()
			if w.Code != 200 || !strings.Contains(body, "</html>") {
				t.Fatalf("tab returned incomplete page: %d", w.Code)
			}
			if strings.Contains(body, "<script") || strings.Contains(body, ">two<") {
				t.Fatal("script or foreign site on scoped panel")
			}
			refresh := strings.Contains(body, `http-equiv="refresh"`)
			if refresh != (tab.ID == "traffic") {
				t.Fatalf("unexpected refresh on %s", tab.ID)
			}
			if tab.ID == "overview" && (!strings.Contains(body, "Local test") || !strings.Contains(body, "public.localhost")) {
				t.Fatal("deployment config missing")
			}
		})
	}
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, httptest.NewRequest("GET", "/security?tab=traffic&live=0", nil))
	if strings.Contains(w.Body.String(), `http-equiv="refresh"`) {
		t.Fatal("paused traffic refreshes")
	}
	foreign := httptest.NewRecorder()
	handler.ServeHTTP(foreign, httptest.NewRequest("GET", "/security?site=two&tab=rules", nil))
	if foreign.Code != 404 {
		t.Fatal("foreign scope accepted")
	}
}

func TestAdminPartialFormsPreservePolicy(t *testing.T) {
	s, err := OpenDemo(filepath.Join(t.TempDir(), "policy.json"), []string{"one", "two"})
	if err != nil {
		t.Fatal(err)
	}
	policy := s.view("one").Sites[0].Active.Policy
	settings := effectiveProtection(policy.Protection)
	settings.BlockIPs = []string{"192.0.2.7"}
	settings.AllowIPs = []string{"198.51.100.0/24"}
	settings.RequestsPerMinute = 321
	policy.Protection = &settings
	policy.Mode = "enforce"
	policy.SchemaVersion = 2
	policy.ParanoiaLevel = 2
	policy.Exceptions = []Exception{{DemoRuleID, "/retained", "GET"}}
	policy.DisabledRules = []int{941100}
	initial := s.view("one").Sites[0].Active.Version
	if err := s.change("one", initial, "apply", policy); err != nil {
		t.Fatal(err)
	}
	handler := s.Admin("one")
	post := func(values url.Values, want int) {
		t.Helper()
		r := httptest.NewRequest("POST", "/security?tab=overview", strings.NewReader(values.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("form HTTP %d, want %d: %s", w.Code, want, w.Body.String())
		}
	}
	active := func() Revision { return s.view("one").Sites[0].Active }
	form := func(section, action string) url.Values {
		return url.Values{"site_id": {"one"}, "expected_version": {strconv.FormatInt(active().Version, 10)}, "section": {section}, "action": {action}}
	}
	before := active().Policy
	mode := form("overview", "apply")
	mode.Set("mode", "detect-only")
	post(mode, 303)
	after := active().Policy
	if !reflect.DeepEqual(before.Protection, after.Protection) || !reflect.DeepEqual(before.Exceptions, after.Exceptions) || !reflect.DeepEqual(before.DisabledRules, after.DisabledRules) || before.ParanoiaLevel != after.ParanoiaLevel {
		t.Fatal("mode change erased unrelated protection")
	}
	stale := mode
	stale.Set("mode", "enforce")
	post(stale, 409)
	if active().Policy.Mode != "detect-only" {
		t.Fatal("stale write changed policy")
	}
	foreign := form("access", "add-block")
	foreign.Set("site_id", "two")
	foreign.Set("ip", "192.0.2.9")
	post(foreign, 404)
	toggle := form("rules", "enable-rule")
	toggle.Set("rule_id", "941100")
	post(toggle, 303)
	if len(active().Policy.DisabledRules) != 0 || !reflect.DeepEqual(before.Protection, active().Policy.Protection) {
		t.Fatal("rule toggle erased controls")
	}
	invalid := form("rules", "disable-rule")
	invalid.Set("rule_id", "1200007")
	post(invalid, 422)
	block := form("access", "add-block")
	block.Set("ip", "203.0.113.8")
	post(block, 303)
	if len(active().Policy.Protection.BlockIPs) != 2 || active().Policy.Protection.RequestsPerMinute != 321 {
		t.Fatal("traffic block did not preserve custom settings")
	}
	validate := form("overview", "validate")
	validate.Set("mode", "enforce")
	version := active().Version
	post(validate, 200)
	if active().Version != version || active().Policy.Mode != "detect-only" {
		t.Fatal("validation activated policy")
	}
}

func TestAdminRuleSearchAndTrafficFilters(t *testing.T) {
	s, err := OpenDemo(filepath.Join(t.TempDir(), "policy.json"), []string{"one"})
	if err != nil {
		t.Fatal(err)
	}
	handler := s.Admin("one")
	for _, query := range []string{"tab=rules&q=941100", "tab=rules&category=sqli&page=9999", "tab=traffic&live=0&ip=not-present&class_filter=crawler"} {
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/security?"+query, nil))
		if w.Code != 200 {
			t.Fatalf("filtered panel HTTP %d", w.Code)
		}
		if strings.Contains(query, "q=941100") && !strings.Contains(w.Body.String(), "941100") {
			t.Fatal("rule search lost matching ID")
		}
	}
}
func TestAdminTrafficCountsFiltersAndRuleLink(t *testing.T) {
	s, err := OpenDemo(filepath.Join(t.TempDir(), "policy.json"), []string{"one"})
	if err != nil {
		t.Fatal(err)
	}
	s.recordHit(s.sites["one"], Hit{SiteID: "one", IP: "192.0.2.7", Route: "Site page", Method: "GET", Status: 403, Action: "allowed", Class: "other", RequestID: "backend-denied"})
	s.recordHit(s.sites["one"], Hit{SiteID: "one", IP: "192.0.2.8", Route: "Site page", Method: "GET", Status: 403, Action: "blocked", RuleID: DemoRuleID, Class: "crawler", RequestID: "gate-denied"})
	snapshot := s.view("one")
	current := snapshot.Sites[0]
	view := s.makePanel(snapshot, current, current.Active.Policy, httptest.NewRequest("GET", "/security?tab=traffic&status_filter=403&class_filter=crawler", nil))
	if view.BlockedCount != 1 || len(view.Traffic) != 1 || view.Traffic[0].RequestID != "gate-denied" {
		t.Fatal("backend 403 counted as Gate decision or filters not applied")
	}
	response := httptest.NewRecorder()
	s.Admin("one").ServeHTTP(response, httptest.NewRequest("GET", "/security?tab=traffic&live=0", nil))
	if response.Code != 200 {
		t.Fatalf("traffic page HTTP %d: %s", response.Code, response.Body.String())
	}
	linked := false
	for _, match := range regexp.MustCompile(`href="([^"]+)"`).FindAllStringSubmatch(response.Body.String(), -1) {
		target, err := url.Parse(html.UnescapeString(match[1]))
		if err == nil && target.Query().Get("tab") == "rules" && target.Query().Get("q") == strconv.Itoa(DemoRuleID) {
			linked = true
		}
	}
	if !linked {
		t.Fatal("live rule does not link to filtered catalog")
	}
	rules := s.makePanel(snapshot, current, current.Active.Policy, httptest.NewRequest("GET", "/security?tab=rules", nil))
	if rules.RuleCount <= 40 || len(rules.Rules) != 40 || rules.NextURL == "" {
		t.Fatal("actual rule catalog is not paginated")
	}
}

// Adapters with their own screens read live traffic and temporary blocks from the scoped JSON
// state and release a block with a JSON change; the panel's form post keeps working.
func TestAdminJSONTrafficBlocksAndUnblock(t *testing.T) {
	s, err := OpenDemo(filepath.Join(t.TempDir(), "policy.json"), []string{"one", "two"})
	if err != nil {
		t.Fatal(err)
	}
	s.recordHit(s.sites["one"], Hit{SiteID: "one", IP: "192.0.2.7", Route: "Site page", Method: "GET", Status: 200, Action: "allowed", Class: "other", RequestID: "first"})
	s.recordHit(s.sites["two"], Hit{SiteID: "two", IP: "198.51.100.9", Route: "Site page", Method: "GET", Status: 200, Action: "allowed", Class: "other", RequestID: "foreign"})
	limits := effectiveProtection(nil)
	limits.RequestsPerMinute = 1
	for _, ip := range []string{"192.0.2.10", "192.0.2.11"} {
		for range 2 {
			s.sites["one"].guard.before(limits, controlRequest("GET", "/catalog", ip))
		}
	}
	state := func() siteView {
		t.Helper()
		request := httptest.NewRequest(http.MethodGet, "/security", nil)
		request.Header.Set("Accept", "application/json")
		response := httptest.NewRecorder()
		s.Admin("one").ServeHTTP(response, request)
		var v adminView
		if response.Code != 200 || decodeStrict(response.Body, &v) != nil || len(v.Sites) != 1 {
			t.Fatalf("JSON state HTTP %d: %s", response.Code, response.Body.String())
		}
		return v.Sites[0]
	}
	current := state()
	if len(current.Traffic) != 1 || current.Traffic[0].RequestID != "first" || current.Traffic[0].IP != "192.0.2.7" {
		t.Fatalf("scoped JSON traffic: %+v", current.Traffic)
	}
	if len(current.Blocks) != 2 || current.Blocks[0].IP != "192.0.2.10" || current.Blocks[0].Reason != "rate-limit" {
		t.Fatalf("JSON blocks: %+v", current.Blocks)
	}
	change := func(body string) *httptest.ResponseRecorder {
		request := httptest.NewRequest(http.MethodPost, "/security", strings.NewReader(body))
		request.Header.Set("Content-Type", "application/json")
		response := httptest.NewRecorder()
		s.Admin("one").ServeHTTP(response, request)
		return response
	}
	version := strconv.FormatInt(current.Active.Version, 10)
	if response := change(`{"site_id":"one","expected_version":` + version + `,"action":"unblock-temporary","ip":"192.0.2.10"}`); response.Code != 200 {
		t.Fatalf("JSON unblock HTTP %d: %s", response.Code, response.Body.String())
	}
	if response := change(`{"site_id":"one","expected_version":` + version + `,"action":"unblock-temporary","ip":"192.0.2.10"}`); response.Code != 422 {
		t.Fatalf("repeated JSON unblock HTTP %d", response.Code)
	}
	if response := change(`{"site_id":"one","expected_version":` + version + `0,"action":"unblock-temporary","ip":"192.0.2.11"}`); response.Code != 409 {
		t.Fatalf("stale JSON unblock HTTP %d", response.Code)
	}
	if response := change(`{"site_id":"two","expected_version":1,"action":"unblock-temporary","ip":"198.51.100.9"}`); response.Code != 404 {
		t.Fatalf("foreign JSON unblock HTTP %d", response.Code)
	}
	if blocks := state().Blocks; len(blocks) != 1 || blocks[0].IP != "192.0.2.11" {
		t.Fatalf("blocks after JSON unblock: %+v", blocks)
	}
	form := httptest.NewRequest(http.MethodPost, "/security?tab=brute", strings.NewReader(url.Values{"site_id": {"one"}, "expected_version": {version},
		"section": {"access"}, "action": {"unblock-temporary"}, "ip": {"192.0.2.11"}}.Encode()))
	form.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response := httptest.NewRecorder()
	s.Admin("one").ServeHTTP(response, form)
	if response.Code != 303 || len(state().Blocks) != 0 {
		t.Fatalf("form unblock HTTP %d", response.Code)
	}
	if v := s.view("one"); v.Sites[0].Traffic != nil || v.Sites[0].Blocks != nil {
		t.Fatal("the panel's own view gained traffic or blocks")
	}
}
