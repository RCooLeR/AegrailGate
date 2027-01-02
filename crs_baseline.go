package gate

import (
	"fmt"
	"io/fs"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"

	coreruleset "github.com/corazawaf/coraza-coreruleset/crs/v4"
)

// CRSArgumentsLimit is the default Coraza flattened argument cap (65x above
// Coraza's 1000 default) so structured JSON documents (CMS blocks, telemetry
// heartbeats, API batches) are not falsely rejected by rule 200005 while
// keeping per-request OWASP CRS argument-scan CPU bounded.
const CRSArgumentsLimit = 65536

// MaxConfigurableArguments caps explicit per-site protection.max_arguments.
const MaxConfigurableArguments = 1_000_000

// EffectiveArgumentsLimit returns the SecArgumentsLimit for a single-site WAF:
// CRSArgumentsLimit when configured <= 0, or configured clamped to
// [1, MaxConfigurableArguments].
func EffectiveArgumentsLimit(configured int) int {
	if configured <= 0 {
		return CRSArgumentsLimit
	}
	if configured > MaxConfigurableArguments {
		return MaxConfigurableArguments
	}
	return configured
}

// MultiSiteArgumentsLimit returns the shared SecArgumentsLimit for a multi-site
// WAF: never below CRSArgumentsLimit so one site's tighter limit cannot break
// unlisted or sibling sites, scaling up to MaxConfigurableArguments when any
// site configures a higher protection.max_arguments.
func MultiSiteArgumentsLimit(maxConfigured int) int {
	if maxConfigured <= CRSArgumentsLimit {
		return CRSArgumentsLimit
	}
	if maxConfigured > MaxConfigurableArguments {
		return MaxConfigurableArguments
	}
	return maxConfigured
}

const (
	crsAllowedMethods = "|GET| |HEAD| |POST| |PUT| |PATCH| |DELETE| |OPTIONS|"
	// Extra standard web, Git smart-HTTP, media, archive, installer, RPC, and
	// binary upload MIME types appended via CRS 901610 alongside CRS's built-in
	// JSON/XML/form allowlist (without disabling CRS 920420).
	crsExtraContentTypes = "|text/plain| |text/csv| |text/markdown| |text/calendar| |text/vcard| |application/csp-report| |application/graphql| |application/dns-message| |application/octet-stream| |application/x-ndjson| |application/pdf| |application/zip| |application/x-zip-compressed| |application/gzip| |application/x-gzip| |application/x-tar| |application/zstd| |application/x-7z-compressed| |application/vnd.rar| |application/vnd.android.package-archive| |application/wasm| |application/x-git-upload-pack-request| |application/x-git-receive-pack-request| |application/grpc| |application/protobuf| |application/x-protobuf| |application/cbor| |application/msgpack| |application/msword| |application/vnd.openxmlformats-officedocument.wordprocessingml.document| |application/vnd.openxmlformats-officedocument.spreadsheetml.sheet| |application/vnd.openxmlformats-officedocument.presentationml.presentation| |image/png| |image/jpeg| |image/webp| |image/gif| |image/avif| |image/bmp| |image/tiff| |image/heic| |image/heif| |image/x-icon| |image/vnd.microsoft.icon| |image/svg+xml| |video/mp4| |video/webm| |video/quicktime| |video/x-matroska| |video/ogg| |audio/mpeg| |audio/mp4| |audio/ogg| |audio/wav| |audio/webm| |audio/flac| |audio/aac| |font/woff| |font/woff2| |font/ttf| |font/otf|"
)

var (
	crsRestrictedExtRe     = regexp.MustCompile(`setvar:'tx\.restricted_extensions=([^']+)'`)
	crsRestrictedHeadersRe = regexp.MustCompile(`setvar:'tx\.restricted_headers_basic=([^']+)'`)
	crsTransformRe         = regexp.MustCompile(`\bt:([A-Za-z0-9_]+)`)
)

// CRSBaselineInitActions returns phase-1 setvar actions appended to rule
// 1100000 across the Go middleware and native Nginx SecLang compilers.
func CRSBaselineInitActions() string {
	return installedBaselineInitActions()
}

// CRSBaselinePreCRSDirectives returns phase-1 SecLang directives applied
// before loading @owasp_crs/*.conf across all engines. They prevent CRS 901340
// from forcing Coraza's URLENCODED body processor onto opaque binary uploads
// (which splits random 0x26 bytes into thousands of fake ARGS_POST entries,
// triggering HTTP 400 rule 200005 and UTF-8/null/CRLF false positives) and
// route plain-text/CSV/NDJSON bodies to Coraza's RAW processor instead.
// Headers, URI, query parameters, cookies, and Content-Length limits remain
// fully inspected on every request.
//
// They also drop CRS 930130 for Pressprout's Atom feeds per content type
// (/_pressprout/{locale}/feed.atom/{namespace}/{key}): its ".atom/" entry means
// the Atom editor's dot folder but matches inside "feed.atom/". The path may hold
// no other dot, and \A...\z spans the whole decoded path because Coraza matches
// ^ and $ at every line break.
//
// They also drop CRS 932260 on the single "path" query parameter of Pressprout's
// consent config endpoint (GET /_pressprout/consent/config?lang=...&path=...)
// when that parameter is a plain canonical URL path with no shell metacharacters,
// so article slugs starting with Unix command names (e.g. /projects/docker-htop)
// are not falsely blocked while traversal, XSS, HPP, and command injection stay
// enforced.
func CRSBaselinePreCRSDirectives() string {
	return crsBaselinePreCRSDirectives
}

const crsBaselinePreCRSDirectives = `SecRule REQUEST_HEADERS:Content-Type "@rx (?i)^(?:application/(?:octet-stream|pdf|zip|x-zip-compressed|gzip|x-gzip|x-tar|zstd|x-7z-compressed|vnd\.rar|vnd\.android\.package-archive|wasm|x-git-upload-pack-request|x-git-receive-pack-request|grpc|protobuf|x-protobuf|cbor|msgpack|msword|vnd\.openxmlformats-officedocument\.[a-z0-9.-]+|dns-message)|image/(?:png|jpeg|webp|gif|avif|bmp|tiff|heic|heif|x-icon|vnd\.microsoft\.icon)|video/[a-z0-9.+-]+|audio/[a-z0-9.+-]+|font/[a-z0-9.+-]+)(?:\s*;.*)?$" "id:1190015,phase:1,pass,t:none,nolog,noauditlog,ctl:requestBodyAccess=Off"
SecRule REQUEST_HEADERS:Content-Type "@rx (?i)^(?:text/(?:plain|csv|markdown|calendar|vcard)|application/(?:x-ndjson|graphql))(?:\s*;.*)?$" "id:1190016,phase:1,pass,t:none,nolog,noauditlog,ctl:requestBodyProcessor=RAW"
SecRule REQUEST_HEADERS:Content-Type "@rx (?i)^application/csp-report(?:\s*;.*)?$" "id:1190017,phase:1,pass,t:none,nolog,noauditlog,ctl:requestBodyProcessor=JSON"
SecRule REQUEST_FILENAME "@rx \A/_pressprout/[A-Za-z0-9-]+/feed\.atom/[A-Za-z0-9_-]+/[A-Za-z0-9_-]+\z" "id:1190018,phase:1,pass,t:none,nolog,noauditlog,ctl:ruleRemoveById=930130"
SecRule REQUEST_METHOD "@streq GET" "id:1190019,phase:2,pass,t:none,nolog,noauditlog,chain"
    SecRule REQUEST_FILENAME "@streq /_pressprout/consent/config" "t:none,chain"
    SecRule &ARGS:path "@eq 1" "t:none,chain"
    SecRule ARGS:path "@rx \A/[A-Za-z0-9/._~-]{0,256}\z" "t:none,ctl:ruleRemoveTargetById=932260;ARGS:path"
`

// CRSBaselinePostDirectives returns post-CRS SecLang directives applied
// immediately after loading @owasp_crs/*.conf across all engines.
func CRSBaselinePostDirectives() string {
	return installedBaselinePostDirectives()
}

var installedBaselineInitActions = sync.OnceValue(func() string {
	actions := []string{
		"setvar:'tx.allowed_methods=" + crsAllowedMethods + "'",
		"setvar:'tx.plugin_allowed_request_content_type_1=" + crsExtraContentTypes + "'",
	}
	if restricted := defaultRestrictedExtensionsWithoutDotCom(); restricted != "" {
		actions = append(actions, "setvar:'tx.restricted_extensions="+restricted+"'")
	}
	if headers := defaultRestrictedHeadersWithoutExpect(); headers != "" {
		actions = append(actions, "setvar:'tx.restricted_headers_basic="+headers+"'")
	}
	return strings.Join(actions, ",")
})

// defaultRestrictedHeadersWithoutExpect reads CRS's default
// tx.restricted_headers_basic from REQUEST-901-INITIALIZATION.conf and removes
// "/expect/" so standard HTTP/1.1 "Expect: 100-continue" headers sent by curl,
// git push over HTTPS, and HTTP clients on >1 KiB POST/PUT bodies are not
// falsely blocked by CRS 920450 while keeping Proxy, X-Middleware-Subrequest,
// method-override, WebDAV, and Content-Encoding restrictions intact.
func defaultRestrictedHeadersWithoutExpect() string {
	data, err := fs.ReadFile(coreruleset.FS, "@owasp_crs/REQUEST-901-INITIALIZATION.conf")
	if err != nil {
		return ""
	}
	for _, directive := range bundledDirectives(data) {
		match := crsRestrictedHeadersRe.FindStringSubmatch(directive)
		if len(match) != 2 {
			continue
		}
		var kept []string
		for _, hdr := range strings.Fields(match[1]) {
			if strings.EqualFold(hdr, "/expect/") {
				continue
			}
			kept = append(kept, hdr)
		}
		return strings.Join(kept, " ")
	}
	return ""
}

// defaultRestrictedExtensionsWithoutDotCom reads CRS's default
// tx.restricted_extensions from REQUEST-901-INITIALIZATION.conf and removes
// the legacy MS-DOS ".com/" extension so REST paths ending in a .com domain
// (e.g. /api/v1/sites/example.com) are not falsely blocked by CRS 920440.
func defaultRestrictedExtensionsWithoutDotCom() string {
	data, err := fs.ReadFile(coreruleset.FS, "@owasp_crs/REQUEST-901-INITIALIZATION.conf")
	if err != nil {
		return ""
	}
	for _, directive := range bundledDirectives(data) {
		match := crsRestrictedExtRe.FindStringSubmatch(directive)
		if len(match) != 2 {
			continue
		}
		var kept []string
		for _, ext := range strings.Fields(match[1]) {
			if strings.EqualFold(ext, ".com/") {
				continue
			}
			kept = append(kept, ext)
		}
		return strings.Join(kept, " ")
	}
	return ""
}

type utf8RuleOverride struct {
	id         int
	transforms string
}

// crsBaselineRemovedRuleIDs lists OWASP CRS rules removed by AegrailGate's
// Linux/UTF-8 baseline:
//   - 932120, 932125, 932140, 932370, 932371, 932380: Windows-only cmd.exe /
//     PowerShell / .cpl RCE rules (platform-windows) that cause heavy false
//     positives on English prose and Markdown with no Linux security value.
//   - 941310: Legacy Apache Tomcat/IE6 7-bit US-ASCII XSS rule (platform-tomcat)
//     whose raw \x{bc}..\x{be} byte regex collides with UTF-8 Cyrillic "м"
//     (D0 BC) and "о" (D0 BE), blocking ordinary Ukrainian text such as "км/год".
var crsBaselineRemovedRuleIDs = []int{932120, 932125, 932140, 932370, 932371, 932380, 941310}

// IsBaselineRemovedRule reports whether an OWASP CRS rule ID is removed by
// AegrailGate's Linux-first baseline directives.
func IsBaselineRemovedRule(id int) bool {
	for _, rid := range crsBaselineRemovedRuleIDs {
		if rid == id {
			return true
		}
	}
	return false
}

var installedBaselinePostDirectives = sync.OnceValue(func() string {
	var b strings.Builder
	// Remove Windows-only RCE rules (cmd.exe / PowerShell / .cpl) and the
	// legacy Tomcat/IE6 US-ASCII raw-byte rule (941310) that collides with UTF-8 Cyrillic.
	b.WriteString("SecRuleRemoveById 932120 932125 932140 932370 932371 932380 941310\n")

	// Coraza flattens JSON object keys with a leading "json." dot-prefix (e.g.
	// json.secrets.api_key), which falsely matches dotfiles such as ".secrets" or
	// ".env" in CRS 930120 (lfi-os-files.data). Keep 930120 active on all JSON
	// values, query params, cookies, and non-JSON argument names.
	b.WriteString("SecRuleUpdateTargetById 930120 \"!ARGS_NAMES:/^json\\./\"\n")

	// CRS 942550 (JSON-Based SQL Injection) runs t:removeWhitespace and matches
	// any quoted or backticked {...} / [...] token (such as Markdown `{data,etag}`,
	// `[::1]`, or template `"{{.}}"`). Keep 942550 active on query params, form
	// fields, cookies, and XML while excluding flattened JSON body values, where
	// libinjection (942100) and the remaining SQLi rules still inspect every value.
	b.WriteString("SecRuleUpdateTargetById 942550 \"!ARGS:/^json\\./\"\n")

	// Coraza's utf8toUnicode + urlDecodeUni pipeline encodes every non-ASCII
	// rune as %uXXXX and then truncates unmapped codepoints to their raw low
	// byte (matching legacy IIS codepage 20127 folding). That turns ordinary
	// UTF-8 text in Cyrillic, CJK, Arabic, Hebrew, and Greek into ASCII
	// operators/punctuation (e.g. Cyrillic "необов" -> "=5>1>2", "ЯЮЮЯ" ->
	// "/../") and folds typographic apostrophes U+2019 into ASCII "'", causing
	// severe false positives in libinjection SQLi (942100), XSS (941xxx), and
	// LFI (930xxx). Removing t:utf8toUnicode while preserving t:urlDecodeUni
	// keeps valid UTF-8 intact while still decoding %XX and IIS %uXXXX/%uffXX
	// evasion payloads.
	for _, ov := range crsUTF8ToUnicodeOverrides() {
		fmt.Fprintf(&b, "SecRuleUpdateActionById %d %q\n", ov.id, ov.transforms)
	}
	return b.String()
})

func crsUTF8ToUnicodeOverrides() []utf8RuleOverride {
	files, _ := fs.Glob(coreruleset.FS, "@owasp_crs/REQUEST-*.conf")
	var overrides []utf8RuleOverride
	for _, name := range files {
		data, err := fs.ReadFile(coreruleset.FS, name)
		if err != nil {
			continue
		}
		for _, directive := range bundledDirectives(data) {
			if !strings.HasPrefix(directive, "SecRule ") || !strings.Contains(strings.ToLower(directive), "t:utf8tounicode") {
				continue
			}
			idMatch := catalogID.FindStringSubmatchIndex(directive)
			if len(idMatch) < 4 {
				continue
			}
			id, err := strconv.Atoi(directive[idMatch[2]:idMatch[3]])
			if err != nil || id <= 0 || IsBaselineRemovedRule(id) {
				continue
			}
			actionSection := directive[idMatch[1]:]
			if msgIdx := strings.Index(actionSection, "msg:"); msgIdx >= 0 {
				actionSection = actionSection[:msgIdx]
			}
			matches := crsTransformRe.FindAllStringSubmatch(actionSection, -1)
			var kept []string
			hasNone := false
			for _, m := range matches {
				tName := m[1]
				if strings.EqualFold(tName, "utf8toUnicode") {
					continue
				}
				if strings.EqualFold(tName, "none") {
					hasNone = true
				}
				kept = append(kept, "t:"+tName)
			}
			if !hasNone {
				kept = append([]string{"t:none"}, kept...)
			}
			if len(kept) == 0 {
				continue
			}
			overrides = append(overrides, utf8RuleOverride{id: id, transforms: strings.Join(kept, ",")})
		}
	}
	sort.Slice(overrides, func(i, j int) bool { return overrides[i].id < overrides[j].id })
	return overrides
}
