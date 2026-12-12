// Package gate provides a versioned, site-scoped inbound HTTP firewall.
package gate

import (
	"errors"
	"net/http"
	"path"
	"regexp"
	"strings"
	"time"
)

// Policy is the portable policy document accepted by both adapters.
type Policy struct {
	SchemaVersion int         `json:"schema_version"`
	Mode          string      `json:"mode"`
	Exceptions    []Exception `json:"exceptions"`
	ParanoiaLevel int         `json:"paranoia_level,omitempty"`
	DisabledRules []int       `json:"disabled_rules,omitempty"`
	Protection    *Protection `json:"protection,omitempty"`
}

// Exception skips one detector (by RuleID) or one allowlisted CRS attack
// category (by Tag), optionally scoped to a single parameter/header/cookie
// target (or anchored prefix wildcard such as ARGS:json.body.*), for a literal
// path (exact or prefix) and HTTP method.
type Exception struct {
	RuleID int    `json:"rule_id,omitempty"`
	Tag    string `json:"tag,omitempty"`
	Route  string `json:"route"`
	Method string `json:"method"`
	Match  string `json:"match,omitempty"`
	Target string `json:"target,omitempty"`
}

// Revision records a successful activation. A rollback creates a new version.
type Revision struct {
	Version   int64     `json:"version"`
	CreatedAt time.Time `json:"created_at"`
	Operation string    `json:"operation"`
	Policy    Policy    `json:"policy"`
}

// Event is the entire exportable event payload. Route is a low-cardinality label.
type Event struct {
	Time      time.Time `json:"time"`
	SiteID    string    `json:"site_id"`
	Route     string    `json:"route"`
	RuleID    int       `json:"rule_id"`
	Action    string    `json:"action"`
	RequestID string    `json:"request_id"`
}

type engine interface {
	serve(siteID string, next http.Handler, w http.ResponseWriter, r *http.Request, emit func(Event))
}

const (
	maxSites      = 256
	maxHistory    = 16
	maxExceptions = 256
	maxEvents     = 256
	eventTTL      = 24 * time.Hour
)

var (
	sitePattern            = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$`)
	routePattern           = regexp.MustCompile(`^/[A-Za-z0-9/._~-]{0,127}$`)
	exceptionTargetPattern = regexp.MustCompile(`^(?:ARGS|ARGS_NAMES|ARGS_GET|ARGS_POST|REQUEST_COOKIES|REQUEST_HEADERS):[A-Za-z0-9._-]{1,64}(?:\.\*)?$`)
	allowedExceptionTags   = []string{
		"attack-xss",
		"attack-sqli",
		"attack-rce",
		"attack-lfi",
		"attack-rfi",
		"attack-injection-php",
		"attack-injection-java",
		"attack-injection-generic",
		"attack-ssrf",
		"attack-ssti",
		"attack-protocol",
		"attack-generic",
		"attack-fixation",
	}
	errConflict = errors.New("active version changed; reload the page")
	errSite     = errors.New("unknown site")
	errStorage  = errors.New("could not save policy")
)

// AllowedExceptionTags returns the allowlisted CRS attack tags accepted in
// tag-based route exceptions. Setup, paranoia, and anomaly-evaluation tags are
// never permitted.
func AllowedExceptionTags() []string {
	return append([]string(nil), allowedExceptionTags...)
}

// AllowedExceptionTag reports whether tag is an allowlisted CRS attack tag.
func AllowedExceptionTag(tag string) bool {
	for _, allowed := range allowedExceptionTags {
		if allowed == tag {
			return true
		}
	}
	return false
}

// FormatCorazaExceptionTarget translates a validated policy exception target
// into a Coraza ctl target expression. Exact targets pass through verbatim;
// anchored prefix wildcards (e.g. ARGS:json.body.*) compile to a safe anchored
// regex (ARGS:/^json\.body(\.|$)/).
func FormatCorazaExceptionTarget(target string) string {
	if !strings.HasSuffix(target, ".*") {
		return target
	}
	col, key, ok := strings.Cut(target, ":")
	if !ok {
		return target
	}
	prefix := strings.TrimSuffix(key, ".*")
	return col + ":/^" + regexp.QuoteMeta(prefix) + `(\.|$)/`
}

// FormatCorazaExceptionCTL builds the Coraza phase-1 ctl action for a validated
// exception (by RuleID or Tag, with optional literal or prefix target).
func FormatCorazaExceptionCTL(ex Exception) string {
	if ex.Tag != "" {
		if ex.Target != "" {
			return "ctl:ruleRemoveTargetByTag=" + ex.Tag + ";" + FormatCorazaExceptionTarget(ex.Target)
		}
		return "ctl:ruleRemoveByTag=" + ex.Tag
	}
	if ex.Target != "" {
		return "ctl:ruleRemoveTargetById=" + strconvItoa(ex.RuleID) + ";" + FormatCorazaExceptionTarget(ex.Target)
	}
	return "ctl:ruleRemoveById=" + strconvItoa(ex.RuleID)
}

func strconvItoa(n int) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var buf [20]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		buf[i] = '-'
	}
	return string(buf[i:])
}

// Validate checks the portable policy fields and the syntax of exact exceptions.
func (p Policy) Validate() error {
	if p.SchemaVersion != 1 && p.SchemaVersion != 2 {
		return errors.New("unsupported policy schema version")
	}
	if p.SchemaVersion == 1 && (p.Protection != nil || len(p.DisabledRules) != 0 || p.ParanoiaLevel != 0) {
		return errors.New("these settings require policy schema version 2")
	}
	if p.ParanoiaLevel < 0 || p.ParanoiaLevel > 4 {
		return errors.New("CRS sensitivity must be between 1 and 4")
	}
	if len(p.DisabledRules) > 1024 {
		return errors.New("too many disabled detectors")
	}
	disabled := make(map[int]bool, len(p.DisabledRules))
	for _, id := range p.DisabledRules {
		if id <= 0 || disabled[id] {
			return errors.New("invalid or duplicate disabled detector")
		}
		disabled[id] = true
	}
	if p.Protection != nil {
		if err := p.Protection.validate(); err != nil {
			return err
		}
	}
	if p.Mode != "detect-only" && p.Mode != "enforce" && p.Mode != "bypass" {
		return errors.New("select bypass, detect-only, or enforce")
	}
	if p.SchemaVersion == 1 && p.Mode == "bypass" {
		return errors.New("bypass mode requires policy schema version 2")
	}
	if len(p.Exceptions) > maxExceptions {
		return errors.New("at most 256 exceptions are allowed")
	}
	seen := make(map[Exception]bool, len(p.Exceptions))
	for _, ex := range p.Exceptions {
		hasRule := ex.RuleID != 0
		hasTag := ex.Tag != ""
		if hasRule == hasTag {
			return errors.New("each exception must specify either a rule ID or an attack tag")
		}
		if hasRule && (ex.RuleID <= 0 || ex.RuleID > 999999999) {
			return errors.New("invalid rule ID")
		}
		if hasTag && !AllowedExceptionTag(ex.Tag) {
			return errors.New("unsupported exception attack tag")
		}
		if !routePattern.MatchString(ex.Route) || strings.Contains(ex.Route, "//") ||
			(ex.Route != "/" && path.Clean(ex.Route) != strings.TrimSuffix(ex.Route, "/")) {
			return errors.New("use an exact canonical path with literal ASCII segments")
		}
		switch ex.Method {
		case "GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS":
		default:
			return errors.New("unsupported exception method")
		}
		switch ex.Match {
		case "", "exact", "prefix":
		default:
			return errors.New("exception match must be exact or prefix")
		}
		if ex.Target != "" && !exceptionTargetPattern.MatchString(ex.Target) {
			return errors.New("invalid exception target; use ARGS:<name>, ARGS:<prefix>.*, REQUEST_COOKIES:<name>, or REQUEST_HEADERS:<name>")
		}
		if p.SchemaVersion == 1 && (ex.Match != "" || ex.Target != "" || ex.Tag != "") {
			return errors.New("prefix, target, and tag exceptions require policy schema version 2")
		}
		normalizedEx := ex
		if normalizedEx.Match == "exact" {
			normalizedEx.Match = ""
		}
		if seen[normalizedEx] {
			return errors.New("duplicate exception")
		}
		seen[normalizedEx] = true
	}
	return nil
}

// Store concrete preset values in each revision so a later default change cannot alter it.
func (p Policy) normalized() Policy {
	if p.Exceptions == nil {
		p.Exceptions = []Exception{}
	}
	if p.SchemaVersion == 2 {
		if p.ParanoiaLevel == 0 {
			p.ParanoiaLevel = 1
		}
		settings := effectiveProtection(p.Protection)
		p.Protection = &settings
	}
	return p
}
