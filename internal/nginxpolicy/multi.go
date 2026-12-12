package nginxpolicy

import (
	"fmt"
	"io/fs"
	"path"
	"regexp"
	"slices"
	"strings"

	gate "github.com/RCooLeR/AegrailGate"
	coreruleset "github.com/corazawaf/coraza-coreruleset/crs/v4"
)

// RenderMultiSite compiles all site policies into a SINGLE shared Coraza/CRS
// ruleset dispatched dynamically in phase:1 by REQUEST_HEADERS:Host. This keeps
// Nginx memory flat (~50-100 MB) and reloads fast (<1s) across dozens or
// hundreds of Nginx Proxy Manager virtual hosts.
func RenderMultiSite(policies map[string]gate.Policy, bundlePath string, demo bool) ([]byte, error) {
	if !bundlePathPattern.MatchString(bundlePath) {
		return nil, fmt.Errorf("rule bundle requires an absolute path with literal segments")
	}
	siteIDs := make([]string, 0, len(policies))
	for id, p := range policies {
		if err := p.Validate(); err != nil {
			return nil, fmt.Errorf("site %s: %w", id, err)
		}
		for _, rid := range p.DisabledRules {
			if !gate.RuleIsExcludable(rid) && !(demo && rid == gate.DemoRuleID) {
				return nil, fmt.Errorf("site %s: rule %d cannot be disabled", id, rid)
			}
		}
		for _, ex := range p.Exceptions {
			if ex.Tag != "" {
				if !gate.AllowedExceptionTag(ex.Tag) {
					return nil, fmt.Errorf("site %s: tag %q cannot be excluded", id, ex.Tag)
				}
				continue
			}
			if !gate.RuleIsExcludable(ex.RuleID) && !(demo && ex.RuleID == gate.DemoRuleID) {
				return nil, fmt.Errorf("site %s: rule %d cannot be excluded", id, ex.RuleID)
			}
		}
		siteIDs = append(siteIDs, id)
	}
	slices.Sort(siteIDs)

	maxBody := int64(1 << 20)
	for _, p := range policies {
		if p.Protection == nil {
			continue
		}
		if p.Protection.MaxBodyBytes > maxBody {
			maxBody = p.Protection.MaxBodyBytes
		}
		for _, rb := range p.Protection.RouteBodyLimits {
			if rb.MaxBodyBytes > maxBody {
				maxBody = rb.MaxBodyBytes
			}
		}
	}

	var config strings.Builder
	fmt.Fprintf(&config, "Include %q\n", path.Join(bundlePath, "@coraza.conf-recommended"))
	// Use ProcessPartial for request bodies in NPM multi-site mode so legitimate
	// large uploads (e.g. 128m media/e-commerce uploads) are never blocked while
	// still inspecting headers, queries, and up to maxBody (default 1 MiB, scaled
	// up when sites configure Protection.MaxBodyBytes) of request bodies.
	fmt.Fprintf(&config, `SecRuleEngine On
SecAuditEngine On
SecAuditLogType Aegrail
SecAuditLogParts ABKZ
SecAuditLog /tmp/aegrail-nginx-traffic.sock
SecDebugLogLevel 0
SecArgumentsLimit %d
SecRequestBodyAccess On
SecRequestBodyLimit %d
SecRequestBodyInMemoryLimit 1048576
SecRequestBodyLimitAction ProcessPartial
SecResponseBodyAccess Off
SecRule REQUEST_METHOD "@streq CONNECT" "id:1190001,phase:1,t:none,deny,status:415,nolog,auditlog"
`, gate.CRSArgumentsLimit, maxBody)

	fmt.Fprintf(&config, "Include %q\n", path.Join(bundlePath, "@crs-setup.conf.example"))

	// Default baseline for unknown/unlisted hosts (or the "default" site policy).
	defaultMode := "detect-only"
	defaultPL := 1
	if def, ok := policies["default"]; ok {
		defaultMode = def.Mode
		if def.ParanoiaLevel > 0 {
			defaultPL = def.ParanoiaLevel
		}
	}
	if defaultMode == "bypass" {
		fmt.Fprintf(&config, "SecAction \"id:1100000,phase:1,pass,nolog,setvar:'tx.aegrail_mode=bypass',setvar:'tx.aegrail_host_matched=0',setvar:'tx.blocking_paranoia_level=%d',setvar:'tx.detection_paranoia_level=%d',%s\"\n", defaultPL, defaultPL, gate.CRSBaselineInitActions())
	} else {
		fmt.Fprintf(&config, "SecAction \"id:1100000,phase:1,pass,nolog,setvar:'tx.aegrail_mode=%s',setvar:'tx.aegrail_host_matched=0',setvar:'tx.blocking_paranoia_level=%d',setvar:'tx.detection_paranoia_level=%d',%s\"\n", defaultMode, defaultPL, defaultPL, gate.CRSBaselineInitActions())
	}

	// Dynamic per-Host phase:1 dispatch rules (IDs 1300000+ never collide with CRS or Gate core IDs).
	nextID := 1300000
	for _, id := range siteIDs {
		if id == "default" {
			continue
		}
		p := policies[id]
		hostPattern := fmt.Sprintf("^(?i)%s(?::[0-9]+)?$", regexp.QuoteMeta(id))
		pl := max(1, p.ParanoiaLevel)

		if p.Mode == "bypass" {
			fmt.Fprintf(&config, "SecRule REQUEST_HEADERS:Host \"@rx %s\" \"id:%d,phase:1,pass,t:none,nolog,ctl:ruleEngine=Off,setvar:'tx.aegrail_mode=bypass',setvar:'tx.aegrail_host_matched=1'\"\n", hostPattern, nextID)
			nextID++
			continue
		}

		// Set mode, paranoia level, and per-host disabled rules in one Host match.
		var actions strings.Builder
		fmt.Fprintf(&actions, "id:%d,phase:1,pass,t:none,nolog,setvar:'tx.aegrail_mode=%s',setvar:'tx.aegrail_host_matched=1',setvar:'tx.blocking_paranoia_level=%d',setvar:'tx.detection_paranoia_level=%d'", nextID, p.Mode, pl, pl)
		nextID++
		for _, rid := range p.DisabledRules {
			fmt.Fprintf(&actions, ",ctl:ruleRemoveById=%d", rid)
		}
		fmt.Fprintf(&config, "SecRule REQUEST_HEADERS:Host \"@rx %s\" \"%s\"\n", hostPattern, actions.String())

		// Per-host exceptions (chained Host + Method + URI).
		for _, ex := range p.Exceptions {
			uriPattern := fmt.Sprintf("^%s(?:[?].*)?$", regexp.QuoteMeta(ex.Route))
			if ex.Match == "prefix" {
				if ex.Route == "/" {
					uriPattern = "^/"
				} else {
					uriPattern = fmt.Sprintf("^%s(?:/|[?]|$)", regexp.QuoteMeta(strings.TrimSuffix(ex.Route, "/")))
				}
			}
			ctl := gate.FormatCorazaExceptionCTL(ex)
			fmt.Fprintf(&config, "SecRule REQUEST_HEADERS:Host \"@rx %s\" \"id:%d,phase:1,pass,t:none,nolog,chain\"\n", hostPattern, nextID)
			nextID++
			fmt.Fprintf(&config, "    SecRule REQUEST_METHOD \"@streq %s\" \"t:none,chain\"\n", ex.Method)
			fmt.Fprintf(&config, "        SecRule REQUEST_URI_RAW \"@rx %s\" \"t:none,%s\"\n", uriPattern, ctl)
		}
	}

	// Apply fallback ("default") site disabled rules and exceptions only when no named host matched.
	if def, ok := policies["default"]; ok && def.Mode != "bypass" {
		if len(def.DisabledRules) > 0 {
			var actions strings.Builder
			fmt.Fprintf(&actions, "id:%d,phase:1,pass,t:none,nolog", nextID)
			nextID++
			for _, rid := range def.DisabledRules {
				fmt.Fprintf(&actions, ",ctl:ruleRemoveById=%d", rid)
			}
			fmt.Fprintf(&config, "SecRule TX:aegrail_host_matched \"@eq 0\" \"%s\"\n", actions.String())
		}
		for _, ex := range def.Exceptions {
			uriPattern := fmt.Sprintf("^%s(?:[?].*)?$", regexp.QuoteMeta(ex.Route))
			if ex.Match == "prefix" {
				if ex.Route == "/" {
					uriPattern = "^/"
				} else {
					uriPattern = fmt.Sprintf("^%s(?:/|[?]|$)", regexp.QuoteMeta(strings.TrimSuffix(ex.Route, "/")))
				}
			}
			ctl := gate.FormatCorazaExceptionCTL(ex)
			fmt.Fprintf(&config, "SecRule TX:aegrail_host_matched \"@eq 0\" \"id:%d,phase:1,pass,t:none,nolog,chain\"\n", nextID)
			nextID++
			fmt.Fprintf(&config, "    SecRule REQUEST_METHOD \"@streq %s\" \"t:none,chain\"\n", ex.Method)
			fmt.Fprintf(&config, "        SecRule REQUEST_URI_RAW \"@rx %s\" \"t:none,%s\"\n", uriPattern, ctl)
		}
	}

	// If the default site is bypass and no specific host matched, turn off rule engine.
	config.WriteString("SecRule TX:aegrail_mode \"@streq bypass\" \"id:1190010,phase:1,pass,t:none,nolog,ctl:ruleEngine=Off\"\n")

	// Multi-site traffic guard (@aegrailBefore multi / @aegrailAfter multi).
	// In NPM multi-site mode, guard failures log rule 1200007 without killing unrelated hosts
	// if the helper is restarting; enforce mode blocks rule verdicts 1200001-1200006.
	config.WriteString("SecRule UNIQUE_ID \"@aegrailBefore multi\" \"id:1190003,phase:1,t:none,pass,nolog,noauditlog\"\n")
	for index, status := range []int{403, 429, 429, 429, 429, 403} {
		id := 1200001 + index
		// Enforce path: deny with status when tx.aegrail_mode == enforce.
		fmt.Fprintf(&config, "SecRule TX:aegrail_guard_rule \"@streq %d\" \"id:%d,phase:1,t:none,deny,status:%d,nolog,auditlog,chain\"\n", id, id, status)
		config.WriteString("    SecRule TX:aegrail_mode \"@streq enforce\" \"t:none\"\n")
		// Detect-only path: audit-log the verdict without blocking.
		fmt.Fprintf(&config, "SecRule TX:aegrail_guard_rule \"@streq %d\" \"id:%d,phase:1,t:none,pass,nolog,auditlog,chain\"\n", id, 1210001+index)
		config.WriteString("    SecRule TX:aegrail_mode \"@streq detect-only\" \"t:none\"\n")
	}
	config.WriteString("SecRule UNIQUE_ID \"@aegrailAfter multi\" \"id:1190005,phase:5,t:none,pass,nolog,noauditlog\"\n")

	// Include pinned CRS request rules ONCE for all hosts.
	rules, err := fs.Glob(coreruleset.FS, "@owasp_crs/REQUEST-*.conf")
	if err != nil {
		return nil, fmt.Errorf("list pinned CRS request rules: %w", err)
	}
	if len(rules) == 0 {
		return nil, fmt.Errorf("pinned CRS has no request rules")
	}
	for _, name := range rules {
		fmt.Fprintf(&config, "Include %q\n", path.Join(bundlePath, name))
	}
	config.WriteString("SecRuleRemoveById 905100-905110\n")
	config.WriteString(gate.CRSBaselinePostDirectives())
	// Replace CRS inbound blocking rules 949110-949111 with mode-aware blocking:
	// detect-only records matches and passes; enforce returns 403 when score >= threshold.
	config.WriteString("SecRuleUpdateActionById 949110-949111 \"pass\"\n")
	config.WriteString(`SecRule TX:BLOCKING_INBOUND_ANOMALY_SCORE "@ge %{tx.inbound_anomaly_score_threshold}" "id:1190020,phase:2,deny,status:403,nolog,auditlog,chain"
    SecRule TX:aegrail_mode "@streq enforce" "t:none"
`)
	config.WriteString("SecRuleUpdateActionById 200002-200005 \"nolog,auditlog\"\n")
	config.WriteString("SecRuleUpdateActionById 200009 \"nolog,auditlog\"\n")

	if demo {
		config.WriteString(fmt.Sprintf("SecRule REQUEST_HEADERS:X-AegrailGate-Demo \"@streq marker\" \"id:%d,phase:1,t:none,deny,status:403,nolog,auditlog,chain\"\n    SecRule TX:aegrail_mode \"@streq enforce\" \"t:none\"\n", gate.DemoRuleID))
		config.WriteString(fmt.Sprintf("SecRule REQUEST_HEADERS:X-AegrailGate-Demo \"@streq marker\" \"id:%d,phase:1,t:none,pass,nolog,auditlog,chain\"\n    SecRule TX:aegrail_mode \"@streq detect-only\" \"t:none\"\n", gate.DemoRuleID+1))
	}

	return []byte(config.String()), nil
}
