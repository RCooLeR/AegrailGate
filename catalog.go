package gate

import (
	"io/fs"
	"path"
	"regexp"
	"runtime/debug"
	"sort"
	"strconv"
	"strings"
	"sync"

	corazaconf "github.com/corazawaf/coraza-coreruleset/coraza/v3"
	coreruleset "github.com/corazawaf/coraza-coreruleset/crs/v4"
)

// RuleInfo describes installed metadata, never request values or rule operators.
type RuleInfo struct {
	ID          int    `json:"id"`
	Level       int    `json:"level"`
	Category    string `json:"category"`
	Description string `json:"description"`
	Status      string `json:"status"`
	Source      string `json:"source"`
	Toggleable  bool   `json:"toggleable"`
}

var catalogID = regexp.MustCompile(`\bid:\s*'?([0-9]+)'?`)
var catalogMessage = regexp.MustCompile(`\bmsg:'((?:\\.|[^'])*)'`)
var catalogLevel = regexp.MustCompile(`tag:'paranoia-level/([1-4])'`)
var catalogPhase = regexp.MustCompile(`\bphase:\s*([0-9]+)`)
var catalogSetting = regexp.MustCompile(`setvar:'(?:tx\.)?([^='+]+)`)

func ruleCategory(name string) string {
	name = strings.TrimSuffix(path.Base(name), ".conf")
	parts := strings.Split(name, "-")
	if len(parts) > 2 && (parts[0] == "REQUEST" || parts[0] == "RESPONSE") {
		return strings.ToLower(strings.Join(parts[2:], " "))
	}
	return "Configuration and request parsing"
}

// bundledDirectives removes comments before joining continuation lines. This
// prevents commented examples and placeholders from appearing as installed rules.
func bundledDirectives(data []byte) []string {
	var clean []string
	for _, line := range strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n") {
		if !strings.HasPrefix(strings.TrimSpace(line), "#") {
			clean = append(clean, line)
		}
	}
	text := strings.ReplaceAll(strings.Join(clean, "\n"), "\\\n", " ")
	var result []string
	for _, line := range strings.Split(text, "\n") {
		if strings.HasPrefix(line, "SecRule ") || strings.HasPrefix(line, "SecAction ") {
			result = append(result, line)
		} else if len(result) > 0 {
			result[len(result)-1] += " " + line
		}
	}
	return result
}

var installedCatalog = sync.OnceValue(func() []RuleInfo {
	eligible := eligibleRuleIDs()
	var result []RuleInfo
	addFile := func(fsys fs.FS, name, source string) {
		data, err := fs.ReadFile(fsys, name)
		if err != nil {
			return
		}
		for _, directive := range bundledDirectives(data) {
			match := catalogID.FindStringSubmatch(directive)
			if len(match) != 2 {
				continue
			}
			id, _ := strconv.Atoi(match[1])
			r := RuleInfo{ID: id, Source: source + "/" + path.Base(name), Category: ruleCategory(name), Description: "Internal rule control", Status: "internal", Toggleable: eligible[id]}
			if setting := catalogSetting.FindStringSubmatch(directive); len(setting) == 2 {
				r.Description = "Internal control: " + strings.ReplaceAll(setting[1], "_", " ")
			}
			if strings.Contains(directive, "skipAfter:") {
				r.Description = "Paranoia level evaluation control"
			}
			if msg := catalogMessage.FindStringSubmatch(directive); len(msg) == 2 {
				r.Description = strings.ReplaceAll(msg[1], `\'`, `'`)
			}
			if pl := catalogLevel.FindStringSubmatch(directive); len(pl) == 2 {
				r.Level, _ = strconv.Atoi(pl[1])
			}
			if r.Toggleable || r.Level > 0 {
				r.Status = "enabled"
			}
			if phase := catalogPhase.FindStringSubmatch(directive); len(phase) == 2 && phase[1] != "1" && phase[1] != "2" {
				r.Status = "not-inspected"
			}
			if strings.HasPrefix(path.Base(name), "RESPONSE-") {
				r.Status = "not-inspected"
			}
			result = append(result, r)
		}
	}
	corazaLabel, crsLabel := installedBundleLabels()
	addFile(corazaconf.FS, "@coraza.conf-recommended", corazaLabel)
	addFile(coreruleset.FS, "@crs-setup.conf.example", crsLabel)
	files, _ := fs.Glob(coreruleset.FS, "@owasp_crs/*.conf")
	for _, name := range files {
		addFile(coreruleset.FS, name, crsLabel)
	}
	return result
})

func installedBundleLabels() (string, string) {
	corazaLabel, crsLabel := "Coraza", "OWASP CRS"
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return corazaLabel, crsLabel
	}
	for _, dep := range info.Deps {
		ver := strings.TrimPrefix(dep.Version, "v")
		switch dep.Path {
		case "github.com/corazawaf/coraza/v3":
			if ver != "" {
				corazaLabel = "Coraza " + ver
			}
		case "github.com/corazawaf/coraza-coreruleset/crs/v4":
			if ver != "" {
				crsLabel = "OWASP CRS " + ver
			}
		}
	}
	return corazaLabel, crsLabel
}

func ruleCatalog(p Policy, demo, native bool) []RuleInfo {
	result := append([]RuleInfo(nil), installedCatalog()...)
	disabled := map[int]bool{}
	for _, id := range p.DisabledRules {
		disabled[id] = true
	}
	level := p.ParanoiaLevel
	if level == 0 {
		level = 1
	}
	for i := range result {
		r := &result[i]
		if (r.ID >= 905100 && r.ID <= 905110) || IsBaselineRemovedRule(r.ID) {
			r.Status = "not-inspected"
			r.Toggleable = false
			continue
		}
		if r.Status == "enabled" {
			if p.Mode == "detect-only" || (native && r.Level > level) {
				r.Status = "detect-only"
			}
			if !native && r.Level > level {
				r.Status = "paranoia-inactive"
			}
			if r.Toggleable && disabled[r.ID] {
				r.Status = "disabled"
			}
		}
	}
	result = append(result, RuleInfo{ID: 1100000, Category: "Configuration", Description: "Site inbound blocking and detection paranoia levels", Status: "internal", Source: "AegrailGate"})
	exceptionCount := len(p.Exceptions)
	if !native {
		scopes := map[string]bool{}
		for _, ex := range p.Exceptions {
			matchKind := ex.Match
			if matchKind == "" {
				matchKind = "exact"
			}
			scopes[ex.Method+" "+matchKind+" "+ex.Route] = true
		}
		exceptionCount = len(scopes)
	}
	for i := 1; i <= exceptionCount; i++ {
		result = append(result, RuleInfo{ID: 1100000 + i, Category: "Exceptions", Description: "Scoped path and method detector exception", Status: "internal", Source: "AegrailGate"})
	}
	result = append(result,
		RuleInfo{ID: 1190015, Category: "Configuration", Description: "Skip body parsing for opaque binary upload MIME types while preserving header and URI inspection", Status: "internal", Source: "AegrailGate"},
		RuleInfo{ID: 1190016, Category: "Configuration", Description: "Use raw body processor for plain text, CSV, Markdown, NDJSON, and GraphQL payloads", Status: "internal", Source: "AegrailGate"},
		RuleInfo{ID: 1190017, Category: "Configuration", Description: "Use JSON body processor for CSP report payloads", Status: "internal", Source: "AegrailGate"},
		RuleInfo{ID: 1190018, Category: "Configuration", Description: "Allow Pressprout per-content-type Atom feed paths without tripping CRS 930130 on .atom/", Status: "internal", Source: "AegrailGate"},
		RuleInfo{ID: 1190019, Category: "Configuration", Description: "Allow plain canonical path values on GET /_pressprout/consent/config without tripping CRS 932260", Status: "internal", Source: "AegrailGate"},
		RuleInfo{ID: 1190026, Category: "Configuration", Description: "Prevent phase-2 rule 200005 from re-evaluating an already-permitted phase-1 ARGUMENTS_LIMIT_REACHED flag", Status: "internal", Source: "AegrailGate"},
	)
	if native {
		result = append(result,
			RuleInfo{ID: 1190001, Category: "Native request guards", Description: "Reject CONNECT requests", Status: "internal", Source: "AegrailGate"},
			RuleInfo{ID: 1190002, Category: "Native request guards", Description: "Reject encoded bodies, upgrades and trailer declarations", Status: "internal", Source: "AegrailGate"},
			RuleInfo{ID: 1190003, Category: "Native traffic controls", Description: "Check admission with the local traffic guard", Status: "internal", Source: "AegrailGate"},
			RuleInfo{ID: 1190004, Category: "Native traffic controls", Description: "Reject requests when the local traffic guard is unavailable", Status: "internal", Source: "AegrailGate"},
			RuleInfo{ID: 1190005, Category: "Native traffic controls", Description: "Report the trusted backend status to the local traffic guard", Status: "internal", Source: "AegrailGate"},
			RuleInfo{ID: 1190007, Category: "Native request guards", Description: "Reject declared bodies over the site or route limit", Status: "internal", Source: "AegrailGate"},
			RuleInfo{ID: 1190011, Category: "Native request guards", Description: "Reject repeated Upgrade headers", Status: "internal", Source: "AegrailGate"},
			RuleInfo{ID: 1190012, Category: "Native request guards", Description: "Reject unsupported NPM upgrade protocols", Status: "internal", Source: "AegrailGate"},
			RuleInfo{ID: 1190024, Category: "Native request guards", Description: "Enforce argument limit reached on query/path arguments in enforce mode", Status: "internal", Source: "AegrailGate"},
			RuleInfo{ID: 1190025, Category: "Native request guards", Description: "Enforce argument limit reached on body arguments in enforce mode", Status: "internal", Source: "AegrailGate"},
		)
	}
	if demo {
		status := "enabled"
		if p.Mode == "detect-only" {
			status = "detect-only"
		}
		if disabled[DemoRuleID] {
			status = "disabled"
		}
		result = append(result, RuleInfo{ID: DemoRuleID, Category: "Demo", Description: "Harmless demo header marker", Status: status, Source: "AegrailGate demo", Toggleable: true})
	}
	result = append(result, localRuleCatalog(p)...)
	sort.Slice(result, func(i, j int) bool { return result[i].ID < result[j].ID })
	return result
}
