package gate

import (
	"fmt"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	coreruleset "github.com/corazawaf/coraza-coreruleset/crs/v4"
)

func TestCRSBaselineOverridesMatchBundledCRS(t *testing.T) {
	overrides := crsUTF8ToUnicodeOverrides()
	if len(overrides) < 25 {
		t.Fatalf("expected >= 25 utf8toUnicode CRS overrides, got %d", len(overrides))
	}
	seen := make(map[int]string, len(overrides))
	for _, ov := range overrides {
		if strings.Contains(strings.ToLower(ov.transforms), "utf8tounicode") {
			t.Fatalf("rule %d override still contains utf8toUnicode: %s", ov.id, ov.transforms)
		}
		if !strings.HasPrefix(ov.transforms, "t:none,t:urlDecodeUni") {
			t.Fatalf("rule %d override missing expected t:none,t:urlDecodeUni prefix: %s", ov.id, ov.transforms)
		}
		seen[ov.id] = ov.transforms
	}
	for _, mustInclude := range []int{930110, 930120, 930130, 930140, 933200, 941100, 941110, 942100, 942120} {
		if _, ok := seen[mustInclude]; !ok {
			t.Errorf("expected CRS rule %d in utf8toUnicode overrides", mustInclude)
		}
	}

	// Guard against future CRS updates adding chained utf8toUnicode rules that
	// SecRuleUpdateActionById alone cannot update on inner chain links.
	files, err := fs.Glob(coreruleset.FS, "@owasp_crs/REQUEST-*.conf")
	if err != nil {
		t.Fatalf("glob CRS rules: %v", err)
	}
	for _, name := range files {
		data, err := fs.ReadFile(coreruleset.FS, name)
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		for _, directive := range bundledDirectives(data) {
			if strings.Contains(strings.ToLower(directive), "t:utf8tounicode") && strings.Contains(directive, "chain") {
				t.Fatalf("bundled CRS rule in %s uses both t:utf8toUnicode and chain: %s", name, directive)
			}
		}
	}

	initActions := CRSBaselineInitActions()
	if strings.Contains(initActions, " .com/") || strings.Contains(initActions, "=.com/") {
		t.Fatalf("CRSBaselineInitActions still restricts .com/: %s", initActions)
	}
	for _, mustKeep := range []string{".bak/", ".sql/", ".sh/", ".key/", ".pem/", ".tfstate/"} {
		if !strings.Contains(initActions, mustKeep) {
			t.Errorf("CRSBaselineInitActions missing restricted extension %s", mustKeep)
		}
	}
	if strings.Contains(initActions, "/expect/") {
		t.Fatalf("CRSBaselineInitActions still restricts /expect/: %s", initActions)
	}
	for _, mustKeep := range []string{"/proxy/", "/x-middleware-subrequest/", "/x-http-method-override/", "/content-encoding/"} {
		if !strings.Contains(initActions, mustKeep) {
			t.Errorf("CRSBaselineInitActions missing restricted header %s", mustKeep)
		}
	}
}

func TestCRSBaselineMultilingualAndModernWebSafety(t *testing.T) {
	e, err := compilePolicy(Policy{SchemaVersion: 2, Mode: "enforce", ParanoiaLevel: 1})
	if err != nil {
		t.Fatalf("compilePolicy: %v", err)
	}
	var lastRules []int
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		lastRules = nil
		e.serve("site", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(204) }), w, r, func(ev Event) {
			lastRules = append(lastRules, ev.RuleID)
		})
	}))
	defer server.Close()

	send := func(method, path, contentType, body string, headers ...[2]string) int {
		t.Helper()
		req, err := http.NewRequest(method, server.URL+path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		if contentType != "" {
			req.Header.Set("Content-Type", contentType)
		}
		for _, h := range headers {
			req.Header.Set(h[0], h[1])
		}
		resp, err := server.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		return resp.StatusCode
	}

	// Build a valid JSON document with >1000 flattened leaf arguments (exceeds
	// Coraza's 1000 default) and a large telemetry batch (>10,000 leaves, above
	// the legacy 8192 cap) that fits comfortably inside CRSArgumentsLimit.
	var bigJSON strings.Builder
	bigJSON.WriteString(`{"blocks":[`)
	for i := range 400 {
		if i > 0 {
			bigJSON.WriteByte(',')
		}
		fmt.Fprintf(&bigJSON, `{"id":%d,"type":"paragraph","text":"Block %d"}`, i, i)
	}
	bigJSON.WriteString(`]}`)

	var telemetryJSON strings.Builder
	telemetryJSON.WriteString(`{"beats":[`)
	for i := range 10000 {
		if i > 0 {
			telemetryJSON.WriteByte(',')
		}
		telemetryJSON.WriteString(`"ok"`)
	}
	telemetryJSON.WriteString(`]}`)

	cases := []struct {
		name        string
		method      string
		path        string
		contentType string
		body        string
		want        int
	}{
		// Legitimate multilingual UTF-8 payloads that previously tripped CRS 942100/930110/941xxx
		// via utf8toUnicode + urlDecodeUni high-byte truncation.
		{"ua-neobov-ascii", http.MethodPut, "/api/v1/consent/settings", "application/json", `{"description":"необов'язкові файли cookie для аналітики сайту"}`, 204},
		{"ua-neobov-typo", http.MethodPut, "/api/v1/consent/settings", "application/json", `{"description":"необов’язкові файли cookie для аналітики сайту"}`, 204},
		{"ua-cyrillic-lfi-bytes", http.MethodPost, "/api/v1/articles", "application/json", `{"body":"ЯЮЮЯ та ЮЮЯ у звичайному тексті"}`, 204},
		{"ua-cyrillic-941310-km-per-hour", http.MethodPut, "/api/v1/content/4", "application/json", `{"body":"Швидкість 90 км/год, формат дім/офіс та 10 м/с"}`, 204},
		{"cjk-arabic-hebrew", http.MethodPost, "/api/v1/i18n", "application/json", `{"ja":"東京の動物病院へようこそ","zh":"欢迎来到宠物护理中心","ar":"مرحبا بكم في عيادة الحيوانات","he":"ברוכים הבאים למרפאה"}`, 204},

		// Legitimate modern web REST paths, content types, and structured JSON sizes.
		{"rest-dot-com-domain", http.MethodGet, "/api/v1/sites/example.com", "", "", 204},
		{"pressprout-atom-feed", http.MethodGet, "/_pressprout/en/feed.atom/core/post", "", "", 204},
		{"pressprout-atom-feed-custom-type", http.MethodGet, "/_pressprout/zh-Hant/feed.atom/my-site/release_note", "", "", 204},
		{"pressprout-consent-config-docker-slug", http.MethodGet, "/_pressprout/consent/config?lang=en&path=%2Fprojects%2Fdocker-htop", "", "", 204},
		{"pressprout-consent-config-uk-docker-slug", http.MethodGet, "/_pressprout/consent/config?lang=uk&path=%2Fuk%2Fnotes%2Fdocker-cli-plugins", "", "", 204},
		{"csp-report", http.MethodPost, "/api/v1/csp-report", "application/csp-report", `{"csp-report":{"blocked-uri":"https://example.test/a.js"}}`, 204},
		{"text-plain-beacon", http.MethodPost, "/api/v1/beacon", "text/plain", "event=pageview\nurl=https://example.test/?a=1&b=2\n", 204},
		{"csv-multiline", http.MethodPost, "/api/v1/import", "text/csv", "name,note\nAlice,R&D\nBob,Sales & Ops\n", 204},
		{"octet-stream-binary-apk", http.MethodPost, "/api/v1/media/files?name=app-0.4.0.apk", "application/octet-stream", strings.Repeat("PK\x03\x04\x00&a=b\r\n\xff\xfe\x80", 2000), 204},
		{"apk-mime-upload", http.MethodPost, "/api/v1/media/files", "application/vnd.android.package-archive", strings.Repeat("PK\x03\x04\x00&x=1\xff\xfe", 2000), 204},
		{"video-mp4-upload", http.MethodPost, "/api/v1/media/files", "video/mp4", strings.Repeat("\x00\x00\x00\x18ftypmp42&\xff\r\n", 2000), 204},
		{"git-upload-pack", http.MethodPost, "/org/repo/git-upload-pack", "application/x-git-upload-pack-request", "0000\x00&\xff", 204},
		{"git-receive-pack", http.MethodPost, "/org/repo/git-receive-pack", "application/x-git-receive-pack-request", "0000\x00&\xff", 204},
		{"ndjson-multiline-ingest", http.MethodPost, "/api/v1/logs", "application/x-ndjson", "{\"ok\":true}\n{\"ok\":false}\n", 204},
		{"image-png-put", http.MethodPut, "/api/v1/media/avatar", "image/png", "\x89PNG\r\n\x1a\n\x00&invalid\xff\xfe", 204},
		{"large-json-blocks", http.MethodPut, "/api/v1/articles/42", "application/json", bigJSON.String(), 204},
		{"large-json-telemetry-10k", http.MethodPost, "/hub/v1/heartbeats", "application/json", telemetryJSON.String(), 204},

		// Legitimate English prose & Markdown in JSON bodies that previously tripped
		// Windows-only RCE rules (932120/932125/932140/932370/932380) and 942550.
		{"english-semicolon-desk", http.MethodPut, "/api/v1/content/1", "application/json", `{"body":"An edition can be public; Desk keeps drafts separate."}`, 204},
		{"english-amp-remote-offline", http.MethodPut, "/api/v1/content/2", "application/json", `{"title":"AI & Remote MCP · IP Rules & Offline GeoIP","note":"scheduling & diff/restore","lang":"powershell"}`, 204},
		{"markdown-json-braces-942550", http.MethodPut, "/api/v1/content/3", "application/json", `{"text":"Returns ` + "`{\\\"id\\\":1}`" + ` and listens on ` + "`[::1]`" + ` with \"{{.}}\"."}`, 204},

		// Real attacks and restricted files/types MUST remain blocked.
		{"octet-stream-query-sqli-blocked", http.MethodPost, "/api/v1/media/files?name=1%27%20OR%201%3D1--", "application/octet-stream", "PK\x03\x04binary", 403},
		{"svg-xss-blocked", http.MethodPost, "/api/v1/media/files", "image/svg+xml", `<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>`, 403},
		{"dot-git-config-blocked", http.MethodGet, "/.git/config", "", "", 403},
		{"dot-atom-folder-blocked", http.MethodGet, "/.atom/config.cson", "", "", 403},
		{"dot-atom-under-pressprout-blocked", http.MethodGet, "/_pressprout/en/.atom/core/post", "", "", 403},
		{"atom-feed-dotfile-blocked", http.MethodGet, "/_pressprout/en/feed.atom/core/.env", "", "", 403},
		{"atom-feed-deeper-path-blocked", http.MethodGet, "/_pressprout/en/feed.atom/core/post/.git/config", "", "", 403},
		{"atom-feed-traversal-blocked", http.MethodGet, "/_pressprout/en/feed.atom/core/..%2f..%2fetc%2fpasswd", "", "", 403},
		{"atom-feed-query-xss-blocked", http.MethodGet, "/_pressprout/en/feed.atom/core/post?q=%3Cscript%3Ealert(1)%3C/script%3E", "", "", 403},
		{"consent-config-shell-metachar-blocked", http.MethodGet, "/_pressprout/consent/config?lang=en&path=%2Fprojects%2Fdocker-htop%3Bcat%20%2Fetc%2Fpasswd", "", "", 403},
		{"consent-config-hpp-blocked", http.MethodGet, "/_pressprout/consent/config?lang=en&path=%2Fprojects%2Fdocker-htop&path=%2Fbin%2Fsh%20-c%20id", "", "", 403},
		{"consent-config-traversal-blocked", http.MethodGet, "/_pressprout/consent/config?lang=en&path=%2F..%2F..%2Fetc%2Fpasswd", "", "", 403},
		{"consent-config-xss-blocked", http.MethodGet, "/_pressprout/consent/config?lang=en&path=%3Cscript%3Ealert(1)%3C/script%3E", "", "", 403},
		{"consent-config-other-param-rce-blocked", http.MethodGet, "/_pressprout/consent/config?lang=%2Fprojects%2Fdocker-htop&path=%2Fok", "", "", 403},
		{"restricted-bak-blocked", http.MethodGet, "/backup/site.bak", "", "", 403},
		{"restricted-sql-blocked", http.MethodGet, "/dump.sql", "", "", 403},
		{"unlisted-content-type-blocked", http.MethodPost, "/api/v1/data", "application/x-unknown-probe", "abc", 403},
		{"sqli-raw-blocked", http.MethodGet, "/?id=1%27%20OR%201%3D1--", "", "", 403},
		{"sqli-iis-u-blocked", http.MethodGet, "/?id=1%u0027%20OR%201%3D1--", "", "", 403},
		{"sqli-iis-fullwidth-blocked", http.MethodGet, "/?id=1%uff07%20OR%201%3D1--", "", "", 403},
		{"sqli-json-query-942550-blocked", http.MethodGet, `/?filter=%27%7B%22a%22%3A1%7D%27`, "", "", 403},
		{"unix-rce-blocked", http.MethodGet, "/?q=%3B%20cat%20%2Fetc%2Fpasswd", "", "", 403},
		{"xss-query-blocked", http.MethodGet, "/?s=%27alert(%27google%27);", "", "", 403},
		{"xss-script-json-blocked", http.MethodPost, "/api/v1/articles", "application/json", `{"title":"<script>alert(1)</script>"}`, 403},
		{"lfi-json-value-blocked", http.MethodPost, "/api/v1/search", "application/json", `{"path":"../../.secrets"}`, 403},
		{"lfi-iis-u-blocked", http.MethodGet, "/?f=..%u2215..%u2215etc%u2215passwd", "", "", 403},
	}

	for _, tc := range cases {
		if got := send(tc.method, tc.path, tc.contentType, tc.body); got != tc.want {
			t.Errorf("%s (%s %s) = %d, want %d (rules=%v)", tc.name, tc.method, tc.path, got, tc.want, lastRules)
		}
	}

	// Expect: 100-continue (sent automatically by curl/git push on >1 KiB POST/PUT)
	// must be allowed, while dangerous restricted headers must remain blocked.
	if got := send(http.MethodPost, "/api/v1/content", "application/json", `{"title":"ok"}`, [2]string{"Expect", "100-continue"}); got != 204 {
		t.Errorf("Expect: 100-continue = %d, want 204", got)
	}
	for _, h := range [][2]string{
		{"Proxy", "http://attacker.invalid"},
		{"X-Middleware-Subrequest", "src/middleware"},
		{"X-HTTP-Method-Override", "DELETE"},
	} {
		if got := send(http.MethodGet, "/", "", "", h); got != 403 {
			t.Errorf("restricted header %s = %d, want 403", h[0], got)
		}
	}

	// Saved policies that previously disabled or excluded a now baseline-removed
	// Windows RCE rule must still compile cleanly for backward compatibility.
	if _, err := compilePolicy(Policy{
		SchemaVersion: 2,
		Mode:          "enforce",
		ParanoiaLevel: 1,
		DisabledRules: []int{932370},
		Exceptions:    []Exception{{RuleID: 932380, Route: "/api/v1/content/", Match: "prefix", Method: http.MethodPut}},
	}); err != nil {
		t.Fatalf("compilePolicy with legacy Windows RCE exclusion failed: %v", err)
	}
}

func TestEffectiveAndMultiSiteArgumentsLimit(t *testing.T) {
	for _, tc := range []struct {
		name       string
		configured int
		wantSingle int
		wantMulti  int
	}{
		{"default-zero", 0, CRSArgumentsLimit, CRSArgumentsLimit},
		{"negative-uses-default", -10, CRSArgumentsLimit, CRSArgumentsLimit},
		{"tighter-single-only", 4096, 4096, CRSArgumentsLimit},
		{"exact-default", CRSArgumentsLimit, CRSArgumentsLimit, CRSArgumentsLimit},
		{"higher-override", 500000, 500000, 500000},
		{"clamped-to-max", MaxConfigurableArguments + 500, MaxConfigurableArguments, MaxConfigurableArguments},
	} {
		if got := EffectiveArgumentsLimit(tc.configured); got != tc.wantSingle {
			t.Errorf("%s: EffectiveArgumentsLimit(%d) = %d, want %d", tc.name, tc.configured, got, tc.wantSingle)
		}
		if got := MultiSiteArgumentsLimit(tc.configured); got != tc.wantMulti {
			t.Errorf("%s: MultiSiteArgumentsLimit(%d) = %d, want %d", tc.name, tc.configured, got, tc.wantMulti)
		}
	}
}
