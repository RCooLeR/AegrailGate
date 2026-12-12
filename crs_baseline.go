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

// CRSArgumentsLimit raises Coraza's flattened argument cap above the 1000
// default so structured JSON documents (such as CMS block payloads) are not
// falsely rejected by rule 200005 while keeping argument-flood DoS bounded.
const CRSArgumentsLimit = 4096

const (
	crsAllowedMethods = "|GET| |HEAD| |POST| |PUT| |PATCH| |DELETE| |OPTIONS|"
	// Extra standard web, Git smart-HTTP, and binary upload MIME types appended
	// via CRS 901610 alongside CRS's built-in JSON/XML/form allowlist (without
	// disabling CRS 920420).
	crsExtraContentTypes = "|text/plain| |text/csv| |application/csp-report| |application/octet-stream| |application/x-ndjson| |application/pdf| |application/x-git-upload-pack-request| |application/x-git-receive-pack-request| |image/png| |image/jpeg| |image/webp| |image/gif| |image/avif|"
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

// crsWindowsRCERuleIDs lists OWASP CRS Windows-only command/PowerShell RCE
// rules (platform-windows in REQUEST-932-APPLICATION-ATTACK-RCE.conf). All
// AegrailGate / NPM workloads run on Linux; keeping these active causes heavy
// false positives on ordinary English prose and Markdown (e.g. "; Desk",
// "& Remote", "& Offline", "& diff/", "powershell") with no Linux security value.
var crsWindowsRCERuleIDs = []int{932120, 932125, 932140, 932370, 932371, 932380}

// IsBaselineRemovedRule reports whether an OWASP CRS rule ID is removed by
// AegrailGate's Linux-first baseline directives.
func IsBaselineRemovedRule(id int) bool {
	for _, rid := range crsWindowsRCERuleIDs {
		if rid == id {
			return true
		}
	}
	return false
}

var installedBaselinePostDirectives = sync.OnceValue(func() string {
	var b strings.Builder
	// Remove Windows-only RCE rules (cmd.exe / PowerShell / .cpl) on Linux hosts.
	b.WriteString("SecRuleRemoveById 932120 932125 932140 932370 932371 932380\n")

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
