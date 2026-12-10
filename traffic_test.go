package gate

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestLegacyFileUpgradeAndRollback(t *testing.T) {
	state := filepath.Join(t.TempDir(), "sites.json")
	prior := Policy{SchemaVersion: 1, Mode: "enforce", Exceptions: []Exception{{RuleID: DemoRuleID, Route: "/post", Method: "POST"}}}
	data, err := json.Marshal(policyFile{1, map[string][]Revision{"press": {{7, time.Now().UTC(), "apply", prior}}}})
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(state, data, 0600); err != nil {
		t.Fatal(err)
	}
	s, err := OpenDemo(state, []string{"press"})
	if err != nil {
		t.Fatal(err)
	}
	r := s.view("press").Sites[0].Active
	if r.Version != 8 || r.Operation != "upgrade" || r.Policy.SchemaVersion != 2 || r.Policy.Mode != "enforce" || !r.Policy.Protection.WordPressProbes || len(r.Policy.Exceptions) != 1 {
		t.Fatalf("incomplete upgrade: %+v", r)
	}
	if err := s.change("press", 8, "rollback", Policy{}); err != nil {
		t.Fatal(err)
	}
	s, err = OpenDemo(state, []string{"press"})
	if err != nil {
		t.Fatal(err)
	}
	r = s.view("press").Sites[0].Active
	if r.Version != 9 || r.Policy.SchemaVersion != 1 || r.Policy.Protection != nil {
		t.Fatal("rollback silently re-upgraded on restart")
	}
}

func TestLiveTrafficAndControlIsolation(t *testing.T) {
	s, err := OpenDemo(filepath.Join(t.TempDir(), "state.json"), []string{"one", "two"})
	if err != nil {
		t.Fatal(err)
	}
	p := s.view("one").Sites[0].Active.Policy
	p.Mode = "enforce"
	settings := effectiveProtection(nil)
	settings.BlockIPs = []string{"192.0.2.22"}
	settings.AllowIPs = []string{"192.0.2.8"}
	settings.LoginFailures = 1
	p.Protection = &settings
	if err := s.change("one", 1, "apply", p); err != nil {
		t.Fatal(err)
	}
	calls := 0
	application := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if r.URL.Path == "/api/v1/session" {
			w.WriteHeader(401)
			return
		}
		w.WriteHeader(204)
	})
	request := func(site, method, path, peer string, marker bool, want int, forward bool) {
		t.Helper()
		r := httptest.NewRequest(method, path, nil)
		r.Host = "press.test"
		r.RemoteAddr = peer + ":1234"
		r.Header.Set("Accept", "text/html")
		r.Header.Set("User-Agent", "Gate fixture")
		r.Header.Set("Authorization", "Bearer private-authorization")
		r.Header.Set("X-Forwarded-For", "192.0.2.22")
		r.Header.Set("Cookie", "token=private-cookie")
		if marker {
			r.Header.Set("X-AegrailGate-Demo", "marker")
		}
		w := httptest.NewRecorder()
		before := calls
		s.Middleware(site, application).ServeHTTP(w, r)
		hit := s.traffic(site)[0]
		if w.Code != want || (calls > before) != forward || hit.Status != want || hit.IP != peer || hit.Method != method || hit.SiteID != site || len(hit.RequestID) != 32 || hit.RequestID != w.Header().Get("X-Request-ID") {
			t.Fatalf("status=%d backend=%v hit=%+v", w.Code, calls > before, hit)
		}
	}
	request("one", "GET", "/private-page?token=private-query", "192.0.2.8", false, 204, true)
	request("one", "GET", "/ordinary", "192.0.2.22", false, 403, false)
	request("one", "GET", "/private-page/wp-login.php", "192.0.2.8", false, 403, false)
	request("one", "GET", "/", "192.0.2.8", true, 403, false)
	request("one", "POST", "/api/v1/session", "192.0.2.9", false, 401, true)
	request("one", "GET", "/", "192.0.2.9", false, 429, false)
	request("two", "GET", "/", "192.0.2.9", false, 204, true)
	request("two", "GET", "/wp-login.php", "192.0.2.9", false, 204, true)
	if len(s.blocks("one")) != 1 || len(s.blocks("two")) != 0 || s.traffic("two")[0].Action != "detected" {
		t.Fatal("inaccurate per-site traffic or locks")
	}
	if err := s.unblock("one", 1, "192.0.2.9"); err != errConflict {
		t.Fatal("stale operator cleared a block")
	}
	if err := s.unblock("one", 2, "192.0.2.9"); err != nil {
		t.Fatal(err)
	}
	request("one", "GET", "/", "192.0.2.9", false, 204, true)
	raw, _ := json.Marshal(s.traffic("one"))
	if strings.Contains(string(raw), "private-") {
		t.Fatal("live traffic retained private request data")
	}
	events, _ := json.Marshal(s.view("one").Sites[0].Events)
	if strings.Contains(string(events), "192.0.2.") {
		t.Fatal("exportable event includes operator-only IP")
	}
	decision := s.traffic("two")[0]
	eventPage := httptest.NewRecorder()
	s.Admin("two").ServeHTTP(eventPage, httptest.NewRequest("GET", "/?tab=events&request_id="+decision.RequestID, nil))
	html := eventPage.Body.String()
	if eventPage.Code != 200 || !strings.Contains(html, "tab=rules&amp;q=1200006") ||
		!strings.Contains(html, "<code>"+decision.RequestID+"</code>") ||
		strings.Contains(html, s.traffic("one")[1].RequestID) {
		t.Fatal("event page did not link the decision to its rule within the selected site")
	}
}

func TestLiveTrafficRotation(t *testing.T) {
	var q hitBuffer
	now := time.Now()
	for i := range maxHits + 5 {
		q.push(Hit{Time: now.Add(time.Duration(i) * time.Second), RuleID: i})
	}
	if q.size != maxHits || q.rows[q.head].RuleID != 5 {
		t.Fatal("oldest hits not overwritten")
	}
	if next := q.expire(now.Add(15 * time.Second)); !next.Equal(now.Add(16 * time.Second)) {
		t.Fatal("wrong next expiry")
	}
	if !q.expire(now.Add(24*time.Hour)).IsZero() || q.size != 0 {
		t.Fatal("expired hits retained")
	}
}
