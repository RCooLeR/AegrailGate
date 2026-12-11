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
	// Extra standard web MIME types appended via CRS 901610 alongside CRS's
	// built-in JSON/XML/form allowlist (supports sendBeacon, CSP reports, and
	// raw binary uploads without disabling CRS 920420).
	crsExtraContentTypes = "|text/plain| |application/csp-report| |application/octet-stream|"
)

var (
	crsRestrictedExtRe = regexp.MustCompile(`setvar:'tx\.restricted_extensions=([^']+)'`)
	crsTransformRe     = regexp.MustCompile(`\bt:([A-Za-z0-9_]+)`)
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
	return strings.Join(actions, ",")
})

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

var installedBaselinePostDirectives = sync.OnceValue(func() string {
	var b strings.Builder
	// Coraza flattens JSON object keys with a leading "json." dot-prefix (e.g.
	// json.secrets.api_key), which falsely matches dotfiles such as ".secrets" or
	// ".env" in CRS 930120 (lfi-os-files.data). Keep 930120 active on all JSON
	// values, query params, cookies, and non-JSON argument names.
	b.WriteString("SecRuleUpdateTargetById 930120 \"!ARGS_NAMES:/^json\\./\"\n")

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
			if err != nil || id <= 0 {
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
