// Package nginxpolicy prepares the pinned Coraza rules for the native Nginx connector.
package nginxpolicy

import (
	"fmt"
	"io/fs"
	"os"
	"path"
	"regexp"
	"strings"

	gate "github.com/RCooLeR/AegrailGate"
	"github.com/RCooLeR/AegrailGate/internal/nativeaudit"
	corazaconf "github.com/corazawaf/coraza-coreruleset/coraza/v3"
	coreruleset "github.com/corazawaf/coraza-coreruleset/crs/v4"
	"github.com/corazawaf/coraza/v3"
)

// Bundle copies the complete pinned rule files and their data to a new or empty directory.
func Bundle(out string) error {
	if err := os.CopyFS(out, corazaconf.FS); err != nil {
		return fmt.Errorf("copy pinned Coraza configuration: %w", err)
	}
	if err := os.CopyFS(out, coreruleset.FS); err != nil {
		return fmt.Errorf("copy pinned CRS bundle: %w", err)
	}
	return nil
}

var bundlePathPattern = regexp.MustCompile(`^(?:[A-Za-z]:)?/[A-Za-z0-9_./@#!{} -]+$`)

// Check compiles rendered configuration and resolves its includes with the pinned engine.
func Check(rendered []byte) error {
	_, err := coraza.NewWAF(coraza.NewWAFConfig().WithDirectives(string(rendered)))
	return err
}

// Render compiles a validated policy to request-only SecLang. The bundle path is absolute
// in the Nginx filesystem. Nginx must suppress request-associated error logs separately.
func Render(p gate.Policy, bundlePath string, demo bool) ([]byte, error) {
	if err := p.Validate(); err != nil {
		return nil, err
	}
	if !bundlePathPattern.MatchString(bundlePath) {
		return nil, fmt.Errorf("rule bundle requires an absolute path with literal segments")
	}
	for _, id := range p.DisabledRules {
		if !gate.RuleIsExcludable(id) && !(demo && id == gate.DemoRuleID) {
			return nil, fmt.Errorf("rule %d cannot be disabled", id)
		}
	}
	for _, exception := range p.Exceptions {
		if exception.Tag != "" {
			if !gate.AllowedExceptionTag(exception.Tag) {
				return nil, fmt.Errorf("tag %q cannot be excluded", exception.Tag)
			}
			continue
		}
		if !gate.RuleIsExcludable(exception.RuleID) && !(demo && exception.RuleID == gate.DemoRuleID) {
			return nil, fmt.Errorf("rule %d cannot be excluded", exception.RuleID)
		}
	}

	maxBody := BodyCeiling(p.Protection)
	maxArgs := 0
	if p.Protection != nil {
		maxArgs = p.Protection.MaxArguments
	}
	var config strings.Builder
	fmt.Fprintf(&config, "Include %q\n", path.Join(bundlePath, "@coraza.conf-recommended"))
	fmt.Fprintf(&config, `SecRuleEngine On
SecAuditEngine On
SecAuditLogType Aegrail
SecAuditLogParts AKZ
SecAuditLog /tmp/aegrail-nginx-traffic.sock
SecDebugLogLevel 0
SecArgumentsLimit %d
%s
SecResponseBodyAccess Off
SecRuleRemoveById 200004
SecRule REQUEST_METHOD "@streq CONNECT" "id:1190001,phase:1,t:none,deny,status:415,nolog,auditlog"
SecRule REQUEST_HEADERS:Content-Encoding|REQUEST_HEADERS:Upgrade|REQUEST_HEADERS:Trailer "@rx .+" "id:1190002,phase:1,t:none,deny,status:415,nolog,auditlog"
`, gate.EffectiveArgumentsLimit(maxArgs), bodyDirectives(maxBody))
	fmt.Fprintf(&config, "SecAction \"id:1190006,phase:1,pass,nolog,setvar:'tx.aegrail_site=0',%s\"\n", bodyActions(p.Protection.SiteBodyLimit()))
	renderBodyRoutes(&config, p.Protection, 0, 1190100)
	config.WriteString(declaredBodyGuard)
	config.WriteString(gate.CRSBaselinePreCRSDirectives())
	modeAction := "pass"
	if p.Mode == "enforce" {
		modeAction = "deny,status:403"
	}
	renderGuard(&config, nativeaudit.GuardKey(p.Protection), p.Mode == "enforce")
	fmt.Fprintf(&config, "Include %q\n", path.Join(bundlePath, "@crs-setup.conf.example"))
	blockingLevel := max(1, p.ParanoiaLevel)
	fmt.Fprintf(&config, "SecAction \"id:1100000,phase:1,pass,nolog,setvar:'tx.blocking_paranoia_level=%d',setvar:'tx.detection_paranoia_level=4',%s\"\n", blockingLevel, gate.CRSBaselineInitActions())
	for index, exception := range p.Exceptions {
		fmt.Fprintf(&config, "SecRule REQUEST_METHOD \"@streq %s\" \"id:%d,phase:1,pass,t:none,nolog,chain\"\n", exception.Method, 1100001+index)
		uriPattern := fmt.Sprintf("^%s(?:[?].*)?$", regexp.QuoteMeta(exception.Route))
		if exception.Match == "prefix" {
			if exception.Route == "/" {
				uriPattern = "^/"
			} else {
				uriPattern = fmt.Sprintf("^%s(?:/|[?]|$)", regexp.QuoteMeta(strings.TrimSuffix(exception.Route, "/")))
			}
		}
		ctl := gate.FormatCorazaExceptionCTL(exception)
		fmt.Fprintf(&config, "    SecRule REQUEST_URI_RAW \"@rx %s\" \"t:none,%s\"\n", uriPattern, ctl)
	}
	// Re-declare rule 200004 after per-route exceptions so route exclusions and
	// site-wide DisabledRules apply consistently across phase 1 and phase 2.
	if p.Mode == "detect-only" {
		config.WriteString("SecRule ARGUMENTS_LIMIT_REACHED \"@eq 1\" \"id:200004,phase:1,t:none,pass,nolog,auditlog,msg:'Argument limit reached; request rejected (GET/PATH args)'\"\n")
	} else {
		config.WriteString("SecRule ARGUMENTS_LIMIT_REACHED \"@eq 1\" \"id:200004,phase:1,t:none,deny,status:400,nolog,auditlog,msg:'Argument limit reached; request rejected (GET/PATH args)'\"\n")
	}
	config.WriteString("SecRule ARGUMENTS_LIMIT_REACHED \"@eq 1\" \"id:1190026,phase:1,t:none,pass,nolog,noauditlog,ctl:ruleRemoveById=200005\"\n")
	// Include only the request rules, in the pinned order. A file added to the
	// bundle directory later must not become active configuration.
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
	// The Apache dummy-connection rules can turn off all CRS inspection and
	// auditing based on loopback source and Apache-specific request patterns.
	config.WriteString("SecRuleRemoveById 905100-905110\n")
	config.WriteString(gate.CRSBaselinePostDirectives())
	// Keep the engine on to enforce the parser guards and request body limits.
	// In detect-only, the pinned CRS anomaly verdicts record matches and pass.
	if p.Mode == "detect-only" {
		config.WriteString("SecRuleUpdateActionById 949110-949111 \"pass\"\n")
		config.WriteString("SecRuleUpdateActionById 200005 \"pass,nolog,auditlog\"\n")
	} else {
		config.WriteString("SecRuleUpdateActionById 200005 \"nolog,auditlog\"\n")
	}
	config.WriteString("SecRuleUpdateActionById 200002-200003 \"nolog,auditlog\"\n")
	config.WriteString("SecRuleUpdateActionById 200009 \"nolog,auditlog\"\n")
	if demo {
		fmt.Fprintf(&config, "SecRule REQUEST_HEADERS:X-AegrailGate-Demo \"@streq marker\" \"id:%d,phase:1,t:none,%s,nolog,auditlog\"\n", gate.DemoRuleID, modeAction)
	}
	for _, id := range p.DisabledRules {
		fmt.Fprintf(&config, "SecRuleRemoveById %d\n", id)
	}
	return []byte(config.String()), nil
}

func renderGuard(config *strings.Builder, key string, enforce bool) {
	fmt.Fprintf(config, "SecRule UNIQUE_ID \"@aegrailBefore %s\" \"id:1190003,phase:1,t:none,pass,nolog,noauditlog\"\n", key)
	for index, status := range []int{403, 429, 429, 429, 429, 403, 503} {
		id := 1200001 + index
		action := "pass"
		if enforce {
			action = fmt.Sprintf("deny,status:%d", status)
		}
		fmt.Fprintf(config, "SecRule TX:aegrail_guard_rule \"@streq %d\" \"id:%d,phase:1,t:none,%s,nolog,auditlog\"\n", id, id, action)
	}
	// In detect-only, a normal guard decision is logged without blocking. An
	// unavailable guard instead records rule 1200007 and rejects the request.
	config.WriteString("SecRule TX:aegrail_guard_failure \"@streq 1\" \"id:1190004,phase:1,t:none,deny,status:503,nolog,noauditlog\"\n")
	fmt.Fprintf(config, "SecRule UNIQUE_ID \"@aegrailAfter %s\" \"id:1190005,phase:5,t:none,pass,nolog,noauditlog\"\n", key)
}
