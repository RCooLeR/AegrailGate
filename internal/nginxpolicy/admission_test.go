package nginxpolicy

import (
	"bytes"
	"strconv"
	"strings"
	"testing"

	gate "github.com/RCooLeR/AegrailGate"
	"github.com/corazawaf/coraza/v3"
)

type nativeRequest struct {
	host, path, id, contentType string
	upgrade                     []string
	length, body                int
	rawBody                     []byte
	guardRule                   int
}

func (r nativeRequest) status(t *testing.T, waf coraza.WAF) int {
	t.Helper()
	if r.id == "" {
		r.id = "private-probe"
	}
	tx := waf.NewTransactionWithID(r.id)
	defer tx.Close()
	tx.ProcessConnection("192.0.2.1", 1234, "127.0.0.1", 80)
	method := "GET"
	if r.length > 0 || r.body > 0 || len(r.rawBody) > 0 {
		method = "POST"
	}
	tx.ProcessURI(r.path, method, "HTTP/1.1")
	tx.AddRequestHeader("Host", r.host)
	tx.AddRequestHeader("User-Agent", "gate-test")
	if r.guardRule != 0 {
		tx.AddRequestHeader("X-Fixture-Guard", strconv.Itoa(r.guardRule))
	}
	for _, value := range r.upgrade {
		tx.AddRequestHeader("Upgrade", value)
	}
	if r.length > 0 {
		tx.AddRequestHeader("Content-Length", strconv.Itoa(r.length))
	}
	if method == "POST" {
		ct := r.contentType
		if ct == "" {
			ct = "text/plain"
		}
		tx.AddRequestHeader("Content-Type", ct)
	}
	if it := tx.ProcessRequestHeaders(); it != nil {
		return it.Status
	}
	if len(r.rawBody) > 0 {
		it, _, err := tx.WriteRequestBody(r.rawBody)
		if err != nil {
			t.Fatal(err)
		}
		if it != nil {
			return it.Status
		}
	} else {
		// Write in separate buffers so the limit must cover the complete body.
		for _, n := range []int{r.body / 2, r.body - r.body/2} {
			if n == 0 {
				continue
			}
			it, written, err := tx.WriteRequestBody(bytes.Repeat([]byte{'a'}, n))
			if err != nil {
				t.Fatal(err)
			}
			if it != nil {
				return it.Status
			}
			if written != n {
				t.Errorf("accepted a partial body, wrote %d of %d bytes", written, n)
			}
		}
	}
	it, err := tx.ProcessRequestBody()
	if err != nil {
		t.Fatal(err)
	}
	if it != nil {
		return it.Status
	}
	return 200
}

func admissionWAF(t *testing.T, rules []byte) coraza.WAF {
	t.Helper()
	waf, err := coraza.NewWAF(coraza.NewWAFConfig().WithDirectives(string(rules)))
	if err != nil {
		t.Fatal(err)
	}
	return waf
}

func TestNativeBodyLimits(t *testing.T) {
	bundle := t.TempDir()
	if err := Bundle(bundle); err != nil {
		t.Fatal(err)
	}
	p := gate.Policy{SchemaVersion: 2, Mode: "detect-only", Protection: nativeProtection()}
	p.Protection.MaxBodyBytes = 4096
	p.Protection.RouteBodyLimits = []gate.RouteBodyLimit{
		{Route: "/upload/private/", MaxBodyBytes: 1024},
		{Route: "/upload", Match: "prefix", MaxBodyBytes: 2 << 20},
	}
	single, err := Render(p, bundle, false)
	if err != nil {
		t.Fatal(err)
	}
	other := gate.Policy{SchemaVersion: 2, Mode: "enforce", Protection: nativeProtection()}
	other.Protection.MaxBodyBytes = 1 << 20
	multi, err := RenderMultiSite(map[string]gate.Policy{
		"default":    {SchemaVersion: 2, Mode: "detect-only"},
		"small.test": p,
		"other.test": other,
	}, bundle, false)
	if err != nil {
		t.Fatal(err)
	}
	for kind, rules := range map[string][]byte{"single": single, "multi": multi} {
		t.Run(kind, func(t *testing.T) {
			waf := admissionWAF(t, rules)
			for _, tc := range []struct {
				path               string
				length, body, want int
			}{
				{"/", 4096, 4096, 200},
				{"/", 4097, 0, 413},
				{"/", 0, 4097, 413},
				{"/upload/private/?v=1", 0, 1024, 200},
				{"/upload/private", 0, 1025, 413},
				{"/upl%6fad/private?x=1", 0, 1025, 413},
				{"/upload/other/../private", 0, 1025, 413},
				{"/uploader", 0, 4097, 413},
				{"/upload/file", 0, 2 << 20, 200},
				{"/upload/file", 0, 2<<20 + 1, 413},
			} {
				r := nativeRequest{host: "small.test", path: tc.path, length: tc.length, body: tc.body}
				if got := r.status(t, waf); got != tc.want {
					t.Errorf("%s declared %d streamed %d: got %d, want %d", tc.path, tc.length, tc.body, got, tc.want)
				}
			}
			// Opaque binary upload (application/octet-stream) enforces declared
			// Content-Length via 1190007 and never trips URLENCODED 200005/UTF-8
			// errors on binary bytes within the limit.
			apkPayload := bytes.Repeat([]byte("PK\x03\x04\x00&a=b\r\n\xff\xfe"), 10000)
			if got := (nativeRequest{host: "small.test", path: "/upload/file", contentType: "application/octet-stream", length: len(apkPayload), rawBody: apkPayload}).status(t, waf); got != 200 {
				t.Errorf("binary octet-stream upload within limit: got %d, want 200", got)
			}
			if got := (nativeRequest{host: "small.test", path: "/", contentType: "application/octet-stream", length: 4097}).status(t, waf); got != 413 {
				t.Errorf("binary octet-stream upload over declared limit: got %d, want 413", got)
			}
			if kind == "multi" {
				if got := (nativeRequest{host: "other.test", path: "/upload/file", body: 1<<20 + 1}).status(t, waf); got != 413 {
					t.Errorf("other.test inherited small.test's upload limit, got %d", got)
				}
				// Unlisted host inherits the 128 MiB NPM multi-site default.
				if got := (nativeRequest{host: "unlisted.test", path: "/api/v1/media/files", contentType: "application/octet-stream", length: 28 << 20}).status(t, waf); got != 200 {
					t.Errorf("unlisted.test 28 MiB APK upload under default 128 MiB NPM limit = %d, want 200", got)
				}
				if got := (nativeRequest{host: "unlisted.test", path: "/api/v1/media/files", contentType: "application/octet-stream", length: 128<<20 + 1}).status(t, waf); got != 413 {
					t.Errorf("unlisted.test over 128 MiB NPM limit = %d, want 413", got)
				}
			}
		})
	}
}

func TestNPMAdmission(t *testing.T) {
	bundle := t.TempDir()
	if err := Bundle(bundle); err != nil {
		t.Fatal(err)
	}
	ws := gate.Policy{SchemaVersion: 2, Mode: "enforce", Protection: nativeProtection()}
	ws.Protection.AllowWebSockets = true
	longHost := strings.Repeat("a", 63) + ".ws.test"
	rules, err := RenderMultiSite(map[string]gate.Policy{
		"default":     {SchemaVersion: 2, Mode: "detect-only"},
		"closed.test": {SchemaVersion: 2, Mode: "enforce"},
		"off.test":    {SchemaVersion: 2, Mode: "bypass"},
		longHost:      ws,
	}, bundle, false)
	if err != nil {
		t.Fatal(err)
	}
	waf := admissionWAF(t, rules)
	for _, tc := range []struct {
		host, id string
		upgrades []string
		want     int
	}{
		{"closed.test", "", nil, 200},
		{"closed.test", "", []string{"websocket"}, 200},
		{"unlisted.test", "", []string{"websocket"}, 200},
		{longHost, "", []string{"WebSocket"}, 200},
		{strings.ToUpper(longHost) + ".:443", "", []string{"websocket"}, 200},
		{longHost, "", []string{"h2c"}, 415},
		{longHost, "", []string{"websocket, h2c"}, 415},
		{longHost, "", []string{"websocket", "websocket"}, 415},
		{"off.test", "invalid", []string{"websocket"}, 200},
		{"closed.test", "invalid", nil, 503},
		{"unlisted.test", "invalid", nil, 503},
	} {
		r := nativeRequest{host: tc.host, id: tc.id, path: "/", upgrade: tc.upgrades}
		if got := r.status(t, waf); got != tc.want {
			t.Errorf("%+v: got %d, want %d", r, got, tc.want)
		}
	}
}

func TestNPMGuardDecisionsAndDefaultAdmission(t *testing.T) {
	bundle := t.TempDir()
	if err := Bundle(bundle); err != nil {
		t.Fatal(err)
	}
	def := gate.Policy{SchemaVersion: 2, Mode: "detect-only", Protection: nativeProtection()}
	def.Protection.AllowWebSockets = true
	def.Protection.RouteBodyLimits = []gate.RouteBodyLimit{{Route: "/", Match: "prefix", MaxBodyBytes: 1024}}
	rules, err := RenderMultiSite(map[string]gate.Policy{
		"default":        def,
		"protected.test": {SchemaVersion: 2, Mode: "enforce"},
	}, bundle, false)
	if err != nil {
		t.Fatal(err)
	}
	// Inject only the decision field supplied by a healthy guard. In particular
	// a capacity decision does not carry the IPC failure flag.
	const fixture = `SecRule REQUEST_HEADERS:X-Fixture-Guard "@rx ^120000[1-7]$" "id:1190999,phase:1,pass,nolog,setvar:'tx.aegrail_guard_rule=%{MATCHED_VAR}'"
`
	waf := admissionWAF(t, append([]byte(fixture), rules...))
	for _, tc := range []struct {
		req  nativeRequest
		want int
	}{
		{nativeRequest{host: "other.test", path: "/", guardRule: 1200007}, 503},
		{nativeRequest{host: "protected.test", path: "/", guardRule: 1200007}, 503},
		{nativeRequest{host: "other.test", path: "/", guardRule: 1200002}, 200},
		{nativeRequest{host: "protected.test", path: "/", guardRule: 1200002}, 429},
		{nativeRequest{host: "other.test", path: "/", upgrade: []string{"websocket"}}, 200},
		{nativeRequest{host: "protected.test", path: "/", upgrade: []string{"websocket"}}, 200},
		{nativeRequest{host: "protected.test", path: "/", upgrade: []string{"h2c"}}, 415},
		{nativeRequest{host: "other.test", path: "/file", body: 1025}, 413},
		{nativeRequest{host: "protected.test", path: "/file", length: 1025, body: 1025}, 200},
	} {
		if got := tc.req.status(t, waf); got != tc.want {
			t.Errorf("%+v: got %d, want %d", tc.req, got, tc.want)
		}
	}
}
