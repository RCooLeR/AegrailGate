package gate

import (
	"bufio"
	"bytes"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

type deadlineRecorder struct{ *httptest.ResponseRecorder }

func (deadlineRecorder) SetReadDeadline(time.Time) error { return nil }

func TestDemoModesAndExactException(t *testing.T) {
	for _, mode := range []string{"detect-only", "enforce"} {
		e, err := compileDemoPolicy(Policy{SchemaVersion: 1, Mode: mode, Exceptions: []Exception{{RuleID: DemoRuleID, Route: "/allowed", Method: "GET"}}})
		if err != nil {
			t.Fatal(err)
		}
		for _, path := range []string{"/private-id-42?token=secret", "/allowed", "/allowed/child", "/%61llowed"} {
			r := httptest.NewRequest("GET", path, nil)
			r.Header.Set("X-AegrailGate-Demo", "marker")
			r.Header.Set("X-Request-ID", "untrusted")
			r.Header.Set("X-AegrailGate-Internal-Scope", "1")
			w := httptest.NewRecorder()
			called := false
			events := []Event{}
			e.serve("one", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { called = true; w.WriteHeader(204) }), w, r, func(ev Event) { events = append(events, ev) })
			want := mode == "detect-only" || path == "/allowed"
			if called != want {
				t.Errorf("%s %s called=%v", mode, path, called)
			}
			for _, ev := range events {
				if len(ev.RequestID) != 32 || ev.RequestID != w.Header().Get("X-Request-ID") {
					t.Fatal("missing request correlation")
				}
				if strings.Contains(ev.Route, "private") || strings.Contains(ev.Route, "secret") {
					t.Fatal("request data leaked")
				}
			}
			if path != "/allowed" {
				found := false
				for _, ev := range events {
					if ev.RuleID == DemoRuleID {
						found = true
					}
				}
				if !found {
					t.Fatal("marker event missing")
				}
			}
		}
	}
}

func TestInspectionPreservesRawBodyAndURL(t *testing.T) {
	e, err := compilePolicy(Policy{SchemaVersion: 1, Mode: "detect-only"})
	if err != nil {
		t.Fatal(err)
	}
	raw := []byte("a=%2f&b=two+words&b=three")
	r := httptest.NewRequest("POST", "/some%2fpath?x=%2f&x=two+words", bytes.NewReader(raw))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	originalURI := r.RequestURI
	w := deadlineRecorder{httptest.NewRecorder()}
	called := false
	e.serve("one", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
		got, _ := io.ReadAll(r.Body)
		if !bytes.Equal(got, raw) || r.RequestURI != originalURI {
			t.Fatal("request modified")
		}
	}), w, r, func(Event) {})
	if !called {
		t.Fatalf("not forwarded: %d", w.Code)
	}
}

func TestBodyAndProtocolFailClosed(t *testing.T) {
	e, err := compilePolicy(Policy{SchemaVersion: 1, Mode: "detect-only"})
	if err != nil {
		t.Fatal(err)
	}
	for _, kind := range []string{"large", "deadline", "coding", "upgrade", "dup-upgrade"} {
		r := httptest.NewRequest("POST", "/", strings.NewReader("hello"))
		w := httptest.NewRecorder()
		want := 503
		switch kind {
		case "large":
			r.ContentLength = maxRequestBody + 1
			want = 413
		case "coding":
			r.Header.Set("Content-Encoding", "gzip")
			want = 415
		case "upgrade":
			r.Header.Set("Upgrade", "h2c")
			want = 415
		case "dup-upgrade":
			r.Header.Add("Upgrade", "websocket")
			r.Header.Add("Upgrade", "websocket")
			want = 415
		}
		e.serve("one", http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Fatal("unsafe request forwarded") }), w, r, func(Event) {})
		if w.Code != want {
			t.Errorf("%s status=%d", kind, w.Code)
		}
	}
	// A single standard RFC 6455 WebSocket upgrade is permitted by default.
	wsReq := httptest.NewRequest("GET", "/ws", nil)
	wsReq.Header.Set("Upgrade", "websocket")
	wsRec := httptest.NewRecorder()
	wsForwarded := false
	e.serve("one", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { wsForwarded = true; w.WriteHeader(200) }), wsRec, wsReq, func(Event) {})
	if wsRec.Code != 200 || !wsForwarded {
		t.Errorf("single websocket upgrade status=%d forwarded=%v, want 200 true", wsRec.Code, wsForwarded)
	}
}

func TestUnsafeExceptionsRejected(t *testing.T) {
	for _, id := range []int{900000, 911011, 949110, 980130, DemoRuleID, 999999} {
		if _, err := compilePolicy(Policy{SchemaVersion: 1, Mode: "enforce", Exceptions: []Exception{{RuleID: id, Route: "/", Method: "GET"}}}); err == nil {
			t.Errorf("accepted %d", id)
		}
	}
	if !eligibleRuleIDs()[911100] {
		t.Fatal("actual scoring detector missing")
	}
}

func TestPrefixExceptionMatchesTrailingSlashParity(t *testing.T) {
	e, err := compileDemoPolicy(Policy{
		SchemaVersion: 2,
		Mode:          "enforce",
		Exceptions:    []Exception{{RuleID: DemoRuleID, Route: "/api/v1/content/", Match: "prefix", Method: "PUT"}},
	})
	if err != nil {
		t.Fatalf("compileDemoPolicy: %v", err)
	}
	for _, tc := range []struct {
		path string
		want int
	}{
		{"/api/v1/content", 204},
		{"/api/v1/content/", 204},
		{"/api/v1/content/123", 204},
		{"/api/v1/contents", 403},
	} {
		r := httptest.NewRequest("PUT", tc.path, nil)
		r.Header.Set("X-AegrailGate-Demo", "marker")
		w := httptest.NewRecorder()
		e.serve("one", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(204) }), w, r, func(Event) {})
		if w.Code != tc.want {
			t.Errorf("PUT %s = %d, want %d", tc.path, w.Code, tc.want)
		}
	}
}

func TestTagAndJSONPrefixExceptions(t *testing.T) {
	cmsExceptions := []Exception{
		{Tag: "attack-xss", Route: "/api/v1/content/", Match: "prefix", Method: "PUT", Target: "ARGS:json.body.*"},
		{Tag: "attack-rce", Route: "/api/v1/content/", Match: "prefix", Method: "PUT", Target: "ARGS:json.body.*"},
		{Tag: "attack-sqli", Route: "/api/v1/content/", Match: "prefix", Method: "PUT", Target: "ARGS:json.body.*"},
		{Tag: "attack-lfi", Route: "/api/v1/content/", Match: "prefix", Method: "PUT", Target: "ARGS:json.body.*"},
		{Tag: "attack-ssrf", Route: "/api/v1/content/", Match: "prefix", Method: "PUT", Target: "ARGS:json.body.*"},
		{Tag: "attack-ssti", Route: "/api/v1/content/", Match: "prefix", Method: "PUT", Target: "ARGS:json.body.*"},
		{Tag: "attack-injection-php", Route: "/api/v1/content/", Match: "prefix", Method: "PUT", Target: "ARGS:json.body.*"},
		{Tag: "attack-protocol", Route: "/api/v1/content/", Match: "prefix", Method: "PUT", Target: "ARGS:json.body.*"},
	}
	p := Policy{SchemaVersion: 2, Mode: "enforce", ParanoiaLevel: 1, Exceptions: cmsExceptions}
	if err := p.Validate(); err != nil {
		t.Fatalf("Validate: %v", err)
	}
	e, err := compilePolicy(p)
	if err != nil {
		t.Fatalf("compilePolicy: %v", err)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		e.serve("site", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(204) }), w, r, func(Event) {})
	}))
	defer server.Close()

	send := func(method, path, body string) int {
		t.Helper()
		req, err := http.NewRequest(method, server.URL+path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, err := server.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		return resp.StatusCode
	}

	richDoc := `{"title":"Technical Docs","body":{"format":"pressprout.blocks","version":1,"blocks":[{"type":"core.code","attrs":{"code":"<meta charset=\"utf-8\">\n<img src=\"{{.URL}}\">\ncurl -sS http://127.0.0.1:8080/api | jq .\n../../skills/README.md\nfile (config) and database (postgres)"}}]}}`
	if got := send("PUT", "/api/v1/content/abc-123", richDoc); got != 204 {
		t.Fatalf("PUT /api/v1/content/abc-123 with rich body = %d, want 204", got)
	}
	// Fields outside json.body.* (such as title) MUST remain protected!
	xssInTitle := `{"title":"<script>alert(1)</script>","body":{"blocks":[]}}`
	if got := send("PUT", "/api/v1/content/abc-123", xssInTitle); got != 403 {
		t.Fatalf("PUT /api/v1/content/abc-123 with XSS in title = %d, want 403", got)
	}
	// Query string attacks on the same route MUST remain protected!
	if got := send("PUT", "/api/v1/content/abc-123?id=1%27%20OR%201%3D1--", `{"title":"ok"}`); got != 403 {
		t.Fatalf("PUT /api/v1/content/abc-123 with SQLi in query = %d, want 403", got)
	}
	// Different routes MUST remain protected!
	if got := send("PUT", "/api/v1/other/abc-123", richDoc); got != 403 {
		t.Fatalf("PUT /api/v1/other/abc-123 = %d, want 403", got)
	}

	// Validation rejects disallowed tags, ambiguous rule+tag, and arbitrary regex targets.
	for _, bad := range []Exception{
		{Tag: "OWASP_CRS", Route: "/", Method: "GET"},
		{Tag: "anomaly-evaluation", Route: "/", Method: "GET"},
		{RuleID: 941100, Tag: "attack-xss", Route: "/", Method: "GET"},
		{Route: "/", Method: "GET"},
		{Tag: "attack-xss", Route: "/", Method: "PUT", Target: "ARGS:/^.*/"},
	} {
		if err := (Policy{SchemaVersion: 2, Mode: "enforce", Exceptions: []Exception{bad}}).Validate(); err == nil {
			t.Errorf("expected Validate to reject %+v", bad)
		}
	}
	if err := (Policy{SchemaVersion: 1, Mode: "enforce", Exceptions: []Exception{{Tag: "attack-xss", Route: "/", Method: "PUT"}}}).Validate(); err == nil {
		t.Error("expected schema v1 to reject tag exception")
	}
}

func TestUnknownBodyLimitAndRealReadTimeout(t *testing.T) {
	e, err := compilePolicy(Policy{SchemaVersion: 1, Mode: "enforce"})
	if err != nil {
		t.Fatal(err)
	}
	next := http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("unsafe body reached backend") })
	r := httptest.NewRequest("POST", "/", strings.NewReader(strings.Repeat("x", maxRequestBody+1)))
	r.ContentLength = -1
	w := deadlineRecorder{httptest.NewRecorder()}
	e.serve("one", next, w, r, func(Event) {})
	if w.Code != 413 {
		t.Fatalf("unknown body limit: %d", w.Code)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { e.serve("one", next, w, r, func(Event) {}) }))
	defer server.Close()
	conn, err := net.DialTimeout("tcp", strings.TrimPrefix(server.URL, "http://"), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(8 * time.Second))
	_, err = io.WriteString(conn, "POST / HTTP/1.1\r\nHost: localhost\r\nContent-Type: text/plain\r\nContent-Length: 5\r\n\r\nh")
	if err != nil {
		t.Fatal(err)
	}
	response, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if response.StatusCode != 400 {
		t.Fatalf("body timeout: %d", response.StatusCode)
	}
}

func TestAllowedMethodsRESTAndMethodEnforcement(t *testing.T) {
	e, err := compilePolicy(Policy{SchemaVersion: 2, Mode: "enforce", ParanoiaLevel: 1})
	if err != nil {
		t.Fatalf("compilePolicy: %v", err)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		e.serve("site", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(204) }), w, r, func(Event) {})
	}))
	defer server.Close()

	send := func(method, path, body string) int {
		t.Helper()
		req, err := http.NewRequest(method, server.URL+path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, err := server.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		return resp.StatusCode
	}

	msBody := `{"enabled":true,"config":{"bing_enabled":true,"bing_site_url":"https://example.com/"},"secrets":{"clarity_api_token":"eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.sig_abc","bing_api_key":"abcdef0123456789abcdef0123456789"}}`
	googleBody := `{"enabled":true,"config":{"auth_mode":"service_account","ga4_property_id":"123456789","search_console_site_url":"sc-domain:example.org"},"secrets":{"pagespeed_api_key":"AIzaSyExampleKey123456","service_account_json":"{\"type\":\"service_account\",\"project_id\":\"example-project\",\"private_key\":\"-----BEGIN PRIVATE KEY-----\\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQCtest\\n-----END PRIVATE KEY-----\\n\",\"client_email\":\"analytics@example-project.iam.gserviceaccount.com\",\"token_uri\":\"https://oauth2.googleapis.com/token\"}"}}`
	lfiJSONBody := `{"path":"../../.secrets"}`

	for _, tc := range []struct {
		name   string
		method string
		path   string
		body   string
		want   int
	}{
		{"put-microsoft", http.MethodPut, "/api/v1/analytics/integrations/microsoft", msBody, 204},
		{"put-google-sa", http.MethodPut, "/api/v1/analytics/integrations/google", googleBody, 204},
		{"patch-json", http.MethodPatch, "/api/v1/site/general", `{"title":"Example Site"}`, 204},
		{"delete-resource", http.MethodDelete, "/api/v1/analytics/integrations/microsoft", "", 204},
		{"propfind-blocked", "PROPFIND", "/api/v1/analytics/integrations/microsoft", "", 403},
		{"json-lfi-value-blocked", http.MethodPost, "/api/v1/search", lfiJSONBody, 403},
	} {
		if got := send(tc.method, tc.path, tc.body); got != tc.want {
			t.Errorf("%s (%s %s) = %d, want %d", tc.name, tc.method, tc.path, got, tc.want)
		}
	}
}

func makeJSONArrayPayload(count int) string {
	var b strings.Builder
	b.Grow(count*4 + 16)
	b.WriteString(`{"r":[`)
	for i := range count {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(`"x"`)
	}
	b.WriteString(`]}`)
	return b.String()
}

func makeQueryArgs(count int) string {
	var b strings.Builder
	b.Grow(count * 4)
	for i := range count {
		if i > 0 {
			b.WriteByte('&')
		}
		b.WriteString("a=1")
	}
	return b.String()
}

func TestArgumentLimitModeAwareAndExcludable(t *testing.T) {
	const testLimit = 16
	overLimitJSON := makeJSONArrayPayload(testLimit + 4)
	overLimitQuery := "/query?" + makeQueryArgs(testLimit+4)
	otherQuery := "/other?" + makeQueryArgs(testLimit+4)

	withLimit := func(limit int) *Protection {
		p := effectiveProtection(nil)
		p.MaxArguments = limit
		return &p
	}

	runReq := func(t *testing.T, p Policy, method, target, contentType, body string) (int, []Event) {
		t.Helper()
		e, err := compilePolicy(p)
		if err != nil {
			t.Fatalf("compilePolicy: %v", err)
		}
		var bodyReader io.Reader
		if body != "" {
			bodyReader = strings.NewReader(body)
		}
		r := httptest.NewRequest(method, target, bodyReader)
		if contentType != "" {
			r.Header.Set("Content-Type", contentType)
		}
		w := deadlineRecorder{httptest.NewRecorder()}
		var events []Event
		e.serve("site", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(204) }), w, r, func(ev Event) {
			events = append(events, ev)
		})
		return w.Code, events
	}

	hasEvent := func(events []Event, ruleID int, action string) bool {
		for _, ev := range events {
			if ev.RuleID == ruleID && ev.Action == action {
				return true
			}
		}
		return false
	}

	// detect-only logs 200005 as detected and passes, while malformed JSON still returns 400.
	code, events := runReq(t, Policy{SchemaVersion: 2, Mode: "detect-only", ParanoiaLevel: 1, Protection: withLimit(testLimit)}, http.MethodPost, "/ingest", "application/json", overLimitJSON)
	if code != 204 || !hasEvent(events, 200005, "detected") {
		t.Fatalf("detect-only over-limit JSON: code=%d events=%+v, want 204 with 200005 detected", code, events)
	}
	code, _ = runReq(t, Policy{SchemaVersion: 2, Mode: "detect-only", ParanoiaLevel: 1, Protection: withLimit(testLimit)}, http.MethodPost, "/ingest", "application/json", `{"broken":`)
	if code != 400 {
		t.Fatalf("detect-only malformed JSON: code=%d, want 400", code)
	}

	// enforce blocks with 400 and records rule 200005.
	code, events = runReq(t, Policy{SchemaVersion: 2, Mode: "enforce", ParanoiaLevel: 1, Protection: withLimit(testLimit)}, http.MethodPost, "/ingest", "application/json", overLimitJSON)
	if code != 400 || !hasEvent(events, 200005, "blocked") {
		t.Fatalf("enforce over-limit JSON: code=%d events=%+v, want 400 with 200005 blocked", code, events)
	}

	// Raising protection.max_arguments admits the payload in enforce mode.
	code, _ = runReq(t, Policy{SchemaVersion: 2, Mode: "enforce", ParanoiaLevel: 1, Protection: withLimit(testLimit + 10)}, http.MethodPost, "/ingest", "application/json", overLimitJSON)
	if code != 204 {
		t.Fatalf("enforce with higher max_arguments: code=%d, want 204", code)
	}

	// Disabling 200005 or excluding it per-route allows matching requests while still blocking others.
	code, _ = runReq(t, Policy{SchemaVersion: 2, Mode: "enforce", ParanoiaLevel: 1, DisabledRules: []int{200005}, Protection: withLimit(testLimit)}, http.MethodPost, "/ingest", "application/json", overLimitJSON)
	if code != 204 {
		t.Fatalf("enforce with disabled 200005: code=%d, want 204", code)
	}
	scoped200005 := Policy{
		SchemaVersion: 2,
		Mode:          "enforce",
		ParanoiaLevel: 1,
		Protection:    withLimit(testLimit),
		Exceptions:    []Exception{{RuleID: 200005, Route: "/ingest", Method: http.MethodPost}},
	}
	if code, _ := runReq(t, scoped200005, http.MethodPost, "/ingest", "application/json", overLimitJSON); code != 204 {
		t.Fatalf("enforce with route exception on 200005 (/ingest): code=%d, want 204", code)
	}
	if code, _ := runReq(t, scoped200005, http.MethodPost, "/other", "application/json", overLimitJSON); code != 400 {
		t.Fatalf("enforce with route exception on 200005 (/other): code=%d, want 400", code)
	}

	// Phase-1 rule 200004 honors detect-only and per-route exceptions too.
	code, events = runReq(t, Policy{SchemaVersion: 2, Mode: "detect-only", ParanoiaLevel: 1, Protection: withLimit(testLimit)}, http.MethodGet, overLimitQuery, "", "")
	if code != 204 || !hasEvent(events, 200004, "detected") {
		t.Fatalf("detect-only over-limit GET query: code=%d events=%+v, want 204 with 200004 detected", code, events)
	}
	scoped200004 := Policy{
		SchemaVersion: 2,
		Mode:          "enforce",
		ParanoiaLevel: 1,
		Protection:    withLimit(testLimit),
		Exceptions:    []Exception{{RuleID: 200004, Route: "/query", Method: http.MethodGet}},
	}
	if code, _ := runReq(t, scoped200004, http.MethodGet, overLimitQuery, "", ""); code != 204 {
		t.Fatalf("enforce with route exception on 200004 (/query): code=%d, want 204", code)
	}
	if code, events := runReq(t, scoped200004, http.MethodGet, otherQuery, "", ""); code != 400 || !hasEvent(events, 200004, "blocked") {
		t.Fatalf("enforce with route exception on 200004 (/other): code=%d events=%+v, want 400 with 200004 blocked", code, events)
	}
	// Disabling 200004 alone must still keep 200005 enforced on over-limit POST bodies.
	if code, events := runReq(t, Policy{SchemaVersion: 2, Mode: "enforce", ParanoiaLevel: 1, DisabledRules: []int{200004}, Protection: withLimit(testLimit)}, http.MethodPost, "/ingest", "application/json", overLimitJSON); code != 400 || !hasEvent(events, 200005, "blocked") {
		t.Fatalf("enforce with disabled 200004 on over-limit POST JSON: code=%d events=%+v, want 400 with 200005 blocked", code, events)
	}
}
