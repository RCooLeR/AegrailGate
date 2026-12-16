package nginxpolicy

import (
	"fmt"
	"regexp"
	"strings"

	gate "github.com/RCooLeR/AegrailGate"
)

// BodyCeiling sizes the outer Nginx and Coraza buffers for every permitted route.
func BodyCeiling(p *gate.Protection) int64 {
	limit := p.SiteBodyLimit()
	if p != nil {
		for _, route := range p.RouteBodyLimits {
			limit = max(limit, route.MaxBodyBytes)
		}
	}
	return limit
}

// DefaultMultiSiteBodyLimit is the default per-site upload ceiling on shared
// Nginx Proxy Manager edges (matching client_max_body_size 128m) when a site
// policy does not specify an explicit max_body_bytes override.
const DefaultMultiSiteBodyLimit int64 = 128 << 20

func multiSiteBodyLimit(p *gate.Protection) int64 {
	if p != nil && p.MaxBodyBytes > 0 {
		return p.MaxBodyBytes
	}
	return DefaultMultiSiteBodyLimit
}

// MultiSiteBodyCeiling returns the highest body limit required across a site's
// default and route overrides in multi-site NPM mode.
func MultiSiteBodyCeiling(p *gate.Protection) int64 {
	limit := multiSiteBodyLimit(p)
	if p != nil {
		for _, route := range p.RouteBodyLimits {
			limit = max(limit, route.MaxBodyBytes)
		}
	}
	return limit
}

// The pinned Coraza rejects at >=, so the rejection threshold is the first
// disallowed byte. The per-transaction ctl applies even without Content-Length.
// SecRequestBodyNoFilesLimit is emitted alongside SecRequestBodyLimit so raw
// non-multipart uploads (e.g. application/octet-stream) share the same ceiling.
func bodyDirectives(ceiling int64) string {
	return fmt.Sprintf("SecRequestBodyAccess On\nSecRequestBodyLimit %d\nSecRequestBodyNoFilesLimit %d\nSecRequestBodyInMemoryLimit %d\nSecRequestBodyLimitAction Reject", ceiling+1, ceiling+1, min(ceiling, 1<<20))
}

func bodyActions(limit int64) string {
	return fmt.Sprintf("ctl:requestBodyLimit=%d,setvar:'tx.aegrail_body_limit=%d'", limit+1, limit)
}

// REQUEST_FILENAME is the decoded path without the query. Resolve dot segments
// like Nginx. Apply overrides backwards so the first matching entry wins.
func renderBodyRoutes(config *strings.Builder, p *gate.Protection, site, nextID int) int {
	if p == nil {
		return nextID
	}
	for i := len(p.RouteBodyLimits) - 1; i >= 0; i-- {
		route := p.RouteBodyLimits[i]
		base := regexp.QuoteMeta(strings.TrimSuffix(route.Route, "/"))
		pattern := "^" + base + "/?$"
		if route.Match == "prefix" {
			pattern = "^" + base + "(?:/|$)"
		} else if base == "" {
			pattern = "^/+$"
		}
		fmt.Fprintf(config, "SecRule TX:aegrail_site \"@eq %d\" \"id:%d,phase:1,pass,t:none,nolog,chain\"\n", site, nextID)
		fmt.Fprintf(config, "    SecRule REQUEST_FILENAME \"@rx %s\" \"t:none,t:normalizePath,%s\"\n", pattern, bodyActions(route.MaxBodyBytes))
		nextID++
	}
	return nextID
}

const declaredBodyGuard = "SecRule REQUEST_HEADERS:Content-Length \"@gt %{tx.aegrail_body_limit}\" \"id:1190007,phase:1,t:none,deny,status:413,nolog,auditlog\"\n"
