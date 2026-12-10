package gate

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestSitePolicyActivationAndRecovery(t *testing.T) {
	state := filepath.Join(t.TempDir(), "policies.json")
	s, err := OpenDemo(state, []string{"desk", "other"})
	if err != nil {
		t.Fatal(err)
	}
	var count atomic.Int32
	backend := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		count.Add(1)
		w.WriteHeader(http.StatusNoContent)
	})
	mark := func(site string, wantStatus int, forwarded bool) {
		t.Helper()
		before := count.Load()
		r := httptest.NewRequest("GET", "/private-customer?code=private-query", nil)
		r.Host = "demo.test"
		r.Header.Set("Accept", "text/html")
		r.Header.Set("User-Agent", "Aegrail demo")
		r.Header.Set("X-AegrailGate-Demo", "marker")
		r.Header.Set("Authorization", "Bearer private-authorization")
		r.Header.Set("Cookie", "test=private-cookie")
		r.Header.Set("X-Request-ID", "private-input")
		w := httptest.NewRecorder()
		s.Middleware(site, backend).ServeHTTP(w, r)
		if got := count.Load() - before; got > 1 || (got == 1) != forwarded || w.Code != wantStatus {
			t.Fatalf("site %s: status %d calls %d", site, w.Code, got)
		}
	}
	mark("desk", 204, true)
	p := Policy{SchemaVersion: 1, Mode: "enforce"}
	if err := s.change("desk", 1, "validate", p); err != nil {
		t.Fatal(err)
	}
	mark("desk", 204, true)
	if err := s.change("desk", 1, "apply", p); err != nil {
		t.Fatal(err)
	}
	mark("desk", 403, false)
	mark("other", 204, true)
	mark("missing", 503, false)
	view := s.view("desk").Sites[0]
	found := map[string]bool{}
	encoded, _ := json.Marshal(view.Events)
	if bytes.Contains(encoded, []byte("private-")) || bytes.Contains(encoded, []byte("authorization")) {
		t.Fatal("event retains private request data")
	}
	for _, event := range view.Events {
		if event.RuleID == DemoRuleID {
			if event.RequestID == "" || event.SiteID != "desk" || event.Time.IsZero() || event.Route == "" {
				t.Fatal("missing event metadata")
			}
			found[event.Action] = true
		}
	}
	if !found["blocked"] || !found["detected"] {
		t.Fatal("missing marker events for both policy modes")
	}
	before, err := os.ReadFile(state)
	if err != nil {
		t.Fatal(err)
	}
	bad := Policy{SchemaVersion: 1, Mode: "enforce", Exceptions: []Exception{{RuleID: 9999999, Route: "/submit", Method: "POST"}}}
	if err := s.change("desk", 2, "apply", bad); err == nil {
		t.Fatal("unknown rule accepted")
	}
	if err := s.change("desk", 1, "apply", p); err != errConflict {
		t.Fatal("stale writer accepted")
	}
	s.path = t.TempDir() // A directory cannot be atomically replaced with our regular file.
	if err := s.change("desk", 2, "rollback", Policy{}); err != errStorage {
		t.Fatal("failed save appeared successful")
	}
	s.path = state
	mark("desk", 403, false)
	after, err := os.ReadFile(state)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatal("failed activation modified the state file")
	}
	s, err = OpenDemo(state, []string{"other", "desk"})
	if err != nil {
		t.Fatal(err)
	}
	mark("desk", 403, false)
	if err := s.change("desk", 2, "rollback", Policy{}); err != nil {
		t.Fatal(err)
	}
	mark("desk", 204, true)
	if rev := s.view("desk").Sites[0].Active; rev.Version != 3 || rev.Operation != "rollback" {
		t.Fatalf("unexpected rollback revision %d", rev.Version)
	}
}

func TestOrdinaryBodiesAndWebhookSignature(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "policies.json"), []string{"one"})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.change("one", 1, "apply", Policy{SchemaVersion: 1, Mode: "enforce"}); err != nil {
		t.Fatal(err)
	}
	sign := func(data []byte) string {
		h := hmac.New(sha256.New, []byte("synthetic webhook fixture"))
		h.Write(data)
		return hex.EncodeToString(h.Sum(nil))
	}
	server := httptest.NewServer(s.Middleware("one", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/upload":
			if err := r.ParseMultipartForm(64 << 10); err != nil || r.FormValue("title") != "June" {
				http.Error(w, "bad multipart form", 400)
				return
			}
			file, _, err := r.FormFile("document")
			if err != nil {
				http.Error(w, "missing file", 400)
				return
			}
			defer file.Close()
			b, err := io.ReadAll(file)
			if err != nil || string(b) != "June report" {
				http.Error(w, "changed file", 400)
				return
			}
		case "/webhook":
			data, err := io.ReadAll(r.Body)
			if err != nil || !json.Valid(data) || !hmac.Equal([]byte(sign(data)), []byte(r.Header.Get("X-Signature"))) {
				http.Error(w, "signature mismatch", 400)
				return
			}
		}
		w.WriteHeader(http.StatusNoContent)
	})))
	defer server.Close()
	var form bytes.Buffer
	mp := multipart.NewWriter(&form)
	if err := mp.WriteField("title", "June"); err != nil {
		t.Fatal(err)
	}
	f, err := mp.CreateFormFile("document", "june.txt")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = io.WriteString(f, "June report"); err != nil {
		t.Fatal(err)
	}
	if err := mp.Close(); err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		path, media string
		data        []byte
	}{
		{"/webhook", "application/json", []byte("{\n \"name\": \"June report\", \"value\": 1.00\n}\n")},
		{"/upload", mp.FormDataContentType(), form.Bytes()},
	} {
		req, err := http.NewRequest("POST", server.URL+test.path, bytes.NewReader(test.data))
		if err != nil {
			t.Fatal(err)
		}
		req.Host = "demo.test"
		req.Header.Set("Accept", "application/json")
		req.Header.Set("Content-Type", test.media)
		req.Header.Set("X-Signature", sign(test.data))
		resp, err := server.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusNoContent {
			t.Fatalf("%s: HTTP %d, events: %v", test.path, resp.StatusCode, s.view("one").Sites[0].Events)
		}
	}
}

func TestOperatorFormAndScope(t *testing.T) {
	s, err := OpenDemo(filepath.Join(t.TempDir(), "state.json"), []string{"one", "two"})
	if err != nil {
		t.Fatal(err)
	}
	h := s.Admin("one")
	get := httptest.NewRecorder()
	h.ServeHTTP(get, httptest.NewRequest("GET", "/security", nil))
	if get.Code != 200 || !strings.Contains(get.Body.String(), "</html>") || strings.Contains(get.Body.String(), ">two<") {
		t.Fatal("incomplete or incorrectly scoped operator page")
	}
	form := url.Values{"site_id": {"one"}, "expected_version": {"1"}, "mode": {"enforce"}, "action": {"validate"}, "rule_id": {"100001"}, "route": {"/post"}, "method": {"POST"}}
	post := func(want int) string {
		t.Helper()
		w := httptest.NewRecorder()
		r := httptest.NewRequest("POST", "/security", strings.NewReader(form.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		h.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("form status %d, want %d", w.Code, want)
		}
		return w.Body.String()
	}
	if body := post(200); !strings.Contains(body, "Validation passed") || !strings.Contains(body, "</html>") {
		t.Fatal("invalid validation preview")
	}
	form.Set("action", "apply")
	form.Set("site_id", "two")
	post(404)
	form.Set("site_id", "one")
	post(303)
	post(409)
	if len(s.view("one").Sites[0].Active.Policy.Exceptions) != 1 {
		t.Fatal("form exception lost")
	}
	if err := os.WriteFile(s.path, []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenDemo(s.path, []string{"one", "two"}); err == nil {
		t.Fatal("corrupt state reopened")
	}
}

func TestEventRetention(t *testing.T) {
	s := &Store{sites: map[string]*siteState{"one": {history: []Revision{{Version: 1}}}}}
	for i := range maxEvents + 7 {
		s.record("one", Event{RuleID: i})
	}
	v := s.view("one").Sites[0].Events
	if len(v) != maxEvents || v[len(v)-1].RuleID != 7 {
		t.Fatal("unbounded event retention")
	}
	site := s.sites["one"]
	site.timer.Stop()
	for i := range site.events {
		site.events[i].Time = time.Now().Add(-eventTTL)
	}
	s.expire(site)
	if len(site.events) != 0 || site.timer != nil {
		t.Fatal("expired events retained")
	}
}

func TestConcurrentAppliesKeepServingPreviousRevision(t *testing.T) {
	s, err := OpenDemo(filepath.Join(t.TempDir(), "policies.json"), []string{"demo"})
	if err != nil {
		t.Fatal(err)
	}
	compile := s.compile
	compiling, resume := make(chan struct{}), make(chan struct{})
	s.compile = func(policy Policy) (engine, error) {
		close(compiling)
		<-resume
		return compile(policy)
	}
	handler := s.Middleware("demo", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	marker := func() int {
		r := httptest.NewRequest("GET", "/", nil)
		r.Header.Set("X-AegrailGate-Demo", "marker")
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		return w.Code
	}
	answers := make(chan error, 2)
	apply := func() { answers <- s.change("demo", 1, "apply", Policy{SchemaVersion: 1, Mode: "enforce"}) }
	go apply()
	<-compiling
	go apply()
	inFlight := marker()
	close(resume)
	a, b := <-answers, <-answers
	if inFlight != http.StatusNoContent || marker() != http.StatusForbidden ||
		!((a == nil && b == errConflict) || (b == nil && a == errConflict)) {
		t.Fatalf("policy handover: previous result %d, writers %v / %v", inFlight, a, b)
	}
}
