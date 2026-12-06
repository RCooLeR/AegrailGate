package gate

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestLiveRequestTargetRedaction(t *testing.T) {
	for _, tc := range []struct {
		name, input, want string
	}{
		{
			name:  "ordinary target",
			input: "/__gate_fixture?topic=Northwind+sample+database&token=short&password=synthetic&session_id=fixture&other=secret",
			want:  "/__gate_fixture?topic=Northwind+sample+database&token=[redacted]&password=[redacted]&session_id=[redacted]&other=[redacted]",
		},
		{
			name:  "search markup and multilingual text",
			input: "/search?topic=%3Ch1%3EGarden+notes%3C%2Fh1%3E&s=" + url.QueryEscape("сад і город"),
			want:  "/search?topic=%3Ch1%3EGarden+notes%3C%2Fh1%3E&s=" + url.QueryEscape("сад і город"),
		},
		{
			name:  "recognized navigation values",
			input: "/catalog?page=2&sort=updated-desc&lang=uk-UA&rest_route=%2Fwp%2Fv2%2Fposts%2F321",
			want:  "/catalog?page=2&sort=updated-desc&lang=uk-UA&rest_route=%2Fwp%2Fv2%2Fposts%2F%5Bredacted%5D",
		},
		{
			name:  "origin form only",
			input: "https://private-user:private-pass@private-host.example/blog?q=flower#private-fragment",
			want:  "/blog?q=flower",
		},
		{
			name:  "credential route",
			input: "/en/account-recovery/reset/short-secret/details?topic=private&x=also-private",
			want:  "/en/account-recovery/[redacted]?topic=[redacted]&x=[redacted]",
		},
		{
			name:  "opaque and identifying components",
			input: "/posts/1095/4a91eb8c-b3f2-42c1-ab92-43d61c9d3192/QkBSa3p3P2udRvy37mCz/thumb.png",
			want:  "/posts/[redacted]/[redacted]/[redacted]/thumb.png",
		},
		{
			name:  "ambiguous path separators",
			input: "/archive/a%2Freset/synthetic?q=private",
			want:  "/archive/[redacted]?q=[redacted]",
		},
		{
			name:  "matrix parameters",
			input: "/archive/a;key=private/synthetic?q=private",
			want:  "/archive/[redacted]?q=[redacted]",
		},
		{
			name:  "control values",
			input: "/?q=flower%0Aprivate&s=%GG&topic=%2553ecret&lang=private%40mail",
			want:  "/?q=[redacted]&s=[redacted]&topic=[redacted]&lang=[redacted]",
		},
		{
			name:  "nested targets and credentials",
			input: "/?q=https%3A%2F%2Fprivate.example%2Fsecret&topic=access_token%3Dsynthetic&s=ghp_synthetic&q=private.example%2Fsecret",
			want:  "/?q=[redacted]&topic=[redacted]&s=[redacted]&q=[redacted]",
		},
		{
			name:  "basic authorization in otherwise ordinary text",
			input: "/?q=Basic+dXNlcjpwYXNz&topic=Basic+gardening",
			want:  "/?q=[redacted]&topic=Basic+gardening",
		},
		{
			name:  "unsafe parameter names",
			input: "/?synthetic%40private.com=value&opaque-fragment&q=normal",
			want:  "/?[redacted]&[redacted]&q=normal",
		},
		{
			name:  "ambiguous query separators",
			input: "/?q=looks-safe;private=secret",
			want:  "/?[redacted]",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			target, err := url.Parse(tc.input)
			if err != nil {
				t.Fatal(err)
			}
			if got := liveRequestTarget(target, nil); got != tc.want {
				t.Fatalf("target = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestLiveRequestTargetLimits(t *testing.T) {
	settings := &Protection{LoginPaths: []string{"/gate-entry/sign"}}
	target := &url.URL{Path: "/gate-entry/sign/private/tail", RawQuery: "q=private"}
	if got := liveRequestTarget(target, settings); got != "/gate-entry/sign/[redacted]?q=[redacted]" {
		t.Fatalf("configured login target = %q", got)
	}
	target = &url.URL{Path: "/" + strings.Repeat("a", maxTargetInput)}
	if got := liveRequestTarget(target, nil); got != redactedTargetPath {
		t.Fatalf("oversized target was displayed: %q", got)
	}
	target = &url.URL{Path: "/" + strings.Repeat("directory-with-a-long-readable-label/", 24), RawQuery: "topic=flower"}
	if got := liveRequestTarget(target, nil); len(got) > maxTargetOutput || !strings.HasSuffix(got, redactedTargetPart) {
		t.Fatalf("oversized output was displayed: %q", got)
	}
	target = &url.URL{Path: "/", RawQuery: strings.Repeat("q=flower&", maxTargetParameters) + "q=hidden"}
	if got := liveRequestTarget(target, nil); strings.Contains(got, "hidden") || strings.Count(got, "q=flower") != maxTargetParameters {
		t.Fatalf("unexpected parameter limit: %q", got)
	}
}

func TestLiveRequestTargetAdditionalKeys(t *testing.T) {
	u := &url.URL{Path: "/catalog", RawQuery: "colour=midnight+blue&size=large&accesskey=fixture&code=123&colour=%ZZ"}
	const masked = "/catalog?colour=[redacted]&size=[redacted]&accesskey=[redacted]&code=[redacted]&colour=[redacted]"
	if got := liveRequestTarget(u, nil); got != masked {
		t.Fatalf("default target = %q", got)
	}
	settings := &Protection{HistoryQueryKeys: []string{"colour", "accesskey", "code"}}
	if got, want := liveRequestTarget(u, settings), strings.Replace(masked, "colour=[redacted]", "colour=midnight+blue", 1); got != want {
		t.Fatalf("target with configured key = %q, want %q", got, want)
	}
	for _, key := range []string{"q", "token", "password", "authtoken", "state", "phone", "e_mail", "otp", "sid", "api_key", "colour-code", "Colour"} {
		if validExtraHistoryKey(key) {
			t.Errorf("reserved or malformed extra key %q is valid", key)
		}
	}
}

func FuzzLiveRequestTarget(f *testing.F) {
	for _, seed := range []struct{ path, query string }{
		{"/ordinary", "q=flower"},
		{"//user:pass@host/folder", "q=private"},
		{"/foo%2Fbar", "q=encoded%253Fseparator"},
		{"/foo", "q=literal%0Anewline"},
	} {
		f.Add(seed.path, seed.query)
	}
	f.Fuzz(func(t *testing.T, path, query string) {
		target := liveRequestTarget(&url.URL{Path: path, RawQuery: query}, nil)
		if len(target) > maxTargetOutput || !strings.HasPrefix(target, "/") || strings.HasPrefix(target, "//") ||
			strings.ContainsAny(target, "#;\\@\r\n") {
			t.Fatalf("invalid displayed target %q", target)
		}
	})
}

func TestEmbeddedTargetCaptureIsPerSite(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "state.json")
	s, err := OpenDemo(statePath, []string{"one", "two"})
	if err != nil {
		t.Fatal(err)
	}
	app := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	request := func(site string) Hit {
		t.Helper()
		r := httptest.NewRequest(http.MethodGet, "/private-catalog?topic=Garden+notes&token=synthetic-token", nil)
		r.Header.Set("Cookie", "cookie=synthetic-cookie")
		r.Header.Set("Authorization", "Bearer synthetic-authorization")
		r.Header.Set("X-AegrailGate-Demo", "marker")
		w := httptest.NewRecorder()
		s.Middleware(site, app).ServeHTTP(w, r)
		hit := s.traffic(site)[0]
		if w.Code != http.StatusNoContent || hit.RequestID != w.Header().Get("X-Request-ID") {
			t.Fatalf("unexpected response %d, request ID %q", w.Code, hit.RequestID)
		}
		return hit
	}

	if hit := request("one"); hit.Target != "" || len(hit.matchedRules) != 0 {
		t.Fatal("default site captured request details")
	}
	s.sites["one"].captureTargets.Store(true)
	if hit := request("one"); hit.Target != "/private-catalog?topic=Garden+notes&token=[redacted]" || !slices.Contains(hit.matchedRules, DemoRuleID) {
		t.Fatalf("unexpected captured target or rules: %q %v", hit.Target, hit.matchedRules)
	}
	if hit := request("two"); hit.Target != "" || len(hit.matchedRules) != 0 {
		t.Fatal("capture crossed site boundary")
	}
	s.sites["one"].captureTargets.Store(false)
	if hit := request("one"); hit.Target != "" || len(hit.matchedRules) != 0 {
		t.Fatal("capture continued after disabling it")
	}
	for _, site := range s.view("").Sites {
		raw, err := json.Marshal(site.Events)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(raw), "private-catalog") || strings.Contains(string(raw), "Garden") || strings.Contains(string(raw), "synthetic-") {
			t.Fatal("events contain private request details")
		}
	}
	onDisk, err := os.ReadFile(statePath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(onDisk), "private-catalog") || strings.Contains(string(onDisk), "Garden") || strings.Contains(string(onDisk), "synthetic-") {
		t.Fatal("policy state contains private request details")
	}
}

func TestNativeTargetCaptureFollowsRequestID(t *testing.T) {
	runtime := &nativeFixture{}
	s, err := OpenNative(filepath.Join(t.TempDir(), "state.json"), "demo", true, runtime)
	if err != nil {
		t.Fatal(err)
	}
	const peer = "192.0.2.22"
	settings := runtime.last.Policy.Protection
	r := httptest.NewRequest(http.MethodGet, "/catalog?topic=Garden+notes&password=synthetic", nil)
	r.RemoteAddr = peer
	disabledID := strings.Repeat("a", 32)
	s.NativeControl("demo", disabledID, settings, r, false, 0)
	s.NativeHit("demo", disabledID, peer, r.Method, http.StatusOK, true)
	if hit := s.traffic("demo")[0]; hit.Target != "" {
		t.Fatal("native capture started before it was enabled")
	}
	s.sites["demo"].captureTargets.Store(true)
	id := strings.Repeat("b", 32)
	s.NativeControl("demo", id, settings, r, false, 0)
	s.NativeMatch("demo", id, 123)
	s.NativeHit("demo", id, peer, r.Method, http.StatusOK, true)
	s.NativeMatch("demo", id, 234)
	if hit := s.traffic("demo")[0]; hit.RequestID != id || hit.Target != "/catalog?topic=Garden+notes&password=[redacted]" ||
		!slices.Equal(hit.matchedRules, []int{123, 234}) {
		t.Fatalf("native target or rules lack correlation: %q %q %v", hit.RequestID, hit.Target, hit.matchedRules)
	}
	afterOnlyID := strings.Repeat("c", 32)
	s.NativeControl("demo", afterOnlyID, settings, r, true, http.StatusOK)
	s.NativeHit("demo", afterOnlyID, peer, r.Method, http.StatusOK, true)
	if hit := s.traffic("demo")[0]; hit.Target != "" {
		t.Fatal("native request acquired a target without a before notification")
	}
}
