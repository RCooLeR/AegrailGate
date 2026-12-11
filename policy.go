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

// Exception skips one detector (or one parameter/header/cookie target) for a
// literal path (exact or prefix) and HTTP method.
type Exception struct {
	RuleID int    `json:"rule_id"`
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
	maxExceptions = 64
	maxEvents     = 256
	eventTTL      = 24 * time.Hour
)

var (
	sitePattern            = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$`)
	routePattern           = regexp.MustCompile(`^/[A-Za-z0-9/._~-]{0,127}$`)
	exceptionTargetPattern = regexp.MustCompile(`^(?:ARGS|ARGS_NAMES|ARGS_GET|ARGS_POST|REQUEST_COOKIES|REQUEST_HEADERS):[A-Za-z0-9._-]{1,64}$`)
	errConflict            = errors.New("active version changed; reload the page")
	errSite                = errors.New("unknown site")
	errStorage             = errors.New("could not save policy")
)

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
		return errors.New("at most 64 exceptions are allowed")
	}
	seen := make(map[Exception]bool, len(p.Exceptions))
	for _, ex := range p.Exceptions {
		if ex.RuleID <= 0 || ex.RuleID > 999999999 {
			return errors.New("invalid rule ID")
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
			return errors.New("invalid exception target; use ARGS:<name>, REQUEST_COOKIES:<name>, or REQUEST_HEADERS:<name>")
		}
		if p.SchemaVersion == 1 && (ex.Match != "" || ex.Target != "") {
			return errors.New("prefix and target exceptions require policy schema version 2")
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
