package gate

import (
	"errors"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"path"
	"slices"
	"strings"
	"sync"
	"time"
)

// Protection configures bounded per-client traffic controls. IP allowlisting never
// bypasses the WAF, explicit blocks, or the WordPress probe detector.
type Protection struct {
	EnabledRate              bool     `json:"rate_enabled"`
	RequestsPerMinute        int      `json:"requests_per_minute"`
	NotFoundPerMinute        int      `json:"not_found_per_minute"`
	CrawlerRequestsPerMinute int      `json:"crawler_requests_per_minute"`
	CrawlerNotFoundPerMinute int      `json:"crawler_not_found_per_minute"`
	LoginFailures            int      `json:"login_failures"`
	ResetAttempts            int      `json:"reset_attempts"`
	WindowMinutes            int      `json:"window_minutes"`
	LockoutMinutes           int      `json:"lockout_minutes"`
	RateCooldownMinutes      int      `json:"rate_cooldown_minutes,omitempty"`
	BruteForce               bool     `json:"brute_force"`
	WordPressProbes          bool     `json:"wordpress_probes"`
	AllowIPs                 []string `json:"allow_ips"`
	BlockIPs                 []string `json:"block_ips"`
	LoginPaths               []string `json:"login_paths"`
	ResetPaths               []string `json:"reset_paths"`
	Ignore404                []string `json:"ignore_404"`
	HistoryQueryKeys         []string `json:"history_query_keys,omitempty"`
}

func effectiveProtection(p *Protection) Protection {
	if p != nil {
		return *p
	}
	return Protection{
		EnabledRate: true, RequestsPerMinute: 600, NotFoundPerMinute: 30,
		CrawlerRequestsPerMinute: 120, CrawlerNotFoundPerMinute: 10,
		LoginFailures: 5, ResetAttempts: 5, WindowMinutes: 10, LockoutMinutes: 30,
		BruteForce: true, WordPressProbes: true,
		AllowIPs: []string{}, BlockIPs: []string{},
		LoginPaths: []string{"/api/v1/session", "/login", "/signin"},
		ResetPaths: []string{"/api/v1/account-recovery/request", "/api/v1/account-recovery/reset", "/forgot-password", "/reset-password"},
		Ignore404:  []string{"/favicon.ico", "/robots.txt", "/apple-touch-icon.png"},
	}
}

func (p Protection) validate() error {
	if len(p.HistoryQueryKeys) > 16 {
		return errors.New("request history accepts at most 16 additional public query fields")
	}
	for i, key := range p.HistoryQueryKeys {
		if !validExtraHistoryKey(key) || slices.Contains(p.HistoryQueryKeys[:i], key) {
			return errors.New("use unique lowercase public query field names; credential and built-in fields are reserved")
		}
	}
	if p.RequestsPerMinute < 1 || p.RequestsPerMinute > 100000 ||
		p.NotFoundPerMinute < 0 || p.NotFoundPerMinute > 10000 ||
		p.CrawlerRequestsPerMinute < 0 || p.CrawlerRequestsPerMinute > 100000 || p.CrawlerNotFoundPerMinute < 0 || p.CrawlerNotFoundPerMinute > 10000 ||
		p.LoginFailures < 1 || p.LoginFailures > 100 || p.ResetAttempts < 0 || p.ResetAttempts > 100 ||
		p.WindowMinutes < 1 || p.WindowMinutes > 1440 || p.LockoutMinutes < 1 || p.LockoutMinutes > 10080 ||
		p.RateCooldownMinutes < 0 || p.RateCooldownMinutes > 10080 {
		return errors.New("traffic-control thresholds or time windows are outside supported bounds")
	}
	for _, list := range [][]string{p.AllowIPs, p.BlockIPs} {
		if len(list) > 128 {
			return errors.New("at most 128 IP addresses or networks are allowed per list")
		}
		seen := map[string]bool{}
		for _, raw := range list {
			prefix, ok := controlPrefix(raw)
			if !ok || seen[prefix.String()] {
				return errors.New("IP lists require unique valid IP addresses or CIDR networks")
			}
			seen[prefix.String()] = true
		}
	}
	for _, list := range [][]string{p.LoginPaths, p.ResetPaths, p.Ignore404} {
		if len(list) > 32 {
			return errors.New("at most 32 exact paths are allowed per list")
		}
		seen := map[string]bool{}
		for _, value := range list {
			key := strings.TrimSuffix(value, "/")
			if !routePattern.MatchString(value) || strings.Contains(value, "//") ||
				(value != "/" && path.Clean(value) != key) || seen[key] {
				return errors.New("traffic-control paths require unique exact canonical ASCII paths")
			}
			seen[key] = true
		}
	}
	return nil
}

const (
	manualBlockRule    = 1200001
	requestRateRule    = 1200002
	notFoundRule       = 1200003
	loginFailureRule   = 1200004
	resetAttemptRule   = 1200005
	wordpressProbeRule = 1200006
	guardCapacityRule  = 1200007
	maxGuardPeers      = 4096
	maxGuardCount      = 100001
)

// TemporaryBlock exposes only data needed to review or clear an active client lock.
// These entries are process-local and expire without policy edits.
type TemporaryBlock struct {
	IP     string    `json:"ip"`
	Until  time.Time `json:"until"`
	Reason string    `json:"reason"`
}

type controlWindow struct {
	until time.Time
	count int
}

func (w *controlWindow) add(now time.Time, duration time.Duration) int {
	if !now.Before(w.until) {
		w.until, w.count = now.Add(duration), 0
	}
	if w.count < maxGuardCount {
		w.count++
	}
	return w.count
}

type peerControls struct {
	rate, missing, login, reset controlWindow
	keepUntil                   time.Time
	blockedUntil                time.Time
	blockedRule                 int
	blockedReason               string
}

func (p *peerControls) expire(now time.Time) bool {
	if !p.blockedUntil.IsZero() && !now.Before(p.blockedUntil) {
		*p = peerControls{}
	}
	return !now.Before(p.keepUntil) && !now.Before(p.blockedUntil) &&
		!now.Before(p.rate.until) && !now.Before(p.missing.until) && !now.Before(p.login.until) && !now.Before(p.reset.until)
}

type siteGuard struct {
	mu        sync.Mutex // Protects bounded peer counters and temporary locks; never held during HTTP I/O.
	peers     map[string]*peerControls
	nextSweep time.Time
	now       func() time.Time
}

func (g *siteGuard) clock() time.Time {
	if g.now != nil {
		return g.now()
	}
	return time.Now()
}

func (g *siteGuard) peer(ip string, now time.Time, create bool) *peerControls {
	if g.peers == nil {
		g.peers = make(map[string]*peerControls)
	}
	if entry := g.peers[ip]; entry != nil {
		if !entry.expire(now) {
			return entry
		}
		delete(g.peers, ip)
	}
	if !create {
		return nil
	}
	if len(g.peers) >= maxGuardPeers && !now.Before(g.nextSweep) {
		for key, entry := range g.peers {
			if entry.expire(now) {
				delete(g.peers, key)
			}
		}
		g.nextSweep = now.Add(time.Second)
	}
	if len(g.peers) >= maxGuardPeers {
		return nil
	}
	entry := &peerControls{keepUntil: now.Add(time.Minute)}
	g.peers[ip] = entry
	return entry
}

func (p *peerControls) lock(now time.Time, settings Protection, rule int, reason string) {
	if now.Before(p.blockedUntil) {
		return
	}
	minutes := settings.LockoutMinutes
	if rule == requestRateRule && settings.RateCooldownMinutes > 0 {
		minutes = settings.RateCooldownMinutes
	}
	p.blockedUntil = now.Add(time.Duration(minutes) * time.Minute)
	p.blockedRule, p.blockedReason = rule, reason
}

// before evaluates only a normalized socket peer, never a forwarded header. The
// caller chooses detect-only versus enforce and still runs WAF checks as appropriate.
func (g *siteGuard) before(p Protection, r *http.Request) (ruleID int, status int, routeLabel string) {
	address, ok := controlPeer(r.RemoteAddr)
	if !ok {
		return guardCapacityRule, http.StatusServiceUnavailable, "peer-address"
	}
	if controlIPMatches(p.BlockIPs, address) {
		return manualBlockRule, http.StatusForbidden, "manual-block"
	}
	if p.WordPressProbes && wordpressProbe(r) {
		return wordpressProbeRule, http.StatusForbidden, "wordpress-probe"
	}
	allowed := controlIPMatches(p.AllowIPs, address)
	ip := address.String()
	now := g.clock()
	g.mu.Lock()
	defer g.mu.Unlock()
	track := p.EnabledRate || (p.BruteForce && r.Method == http.MethodPost && (controlPathMatches(p.LoginPaths, r.URL.Path) || controlPathMatches(p.ResetPaths, r.URL.Path)))
	entry := g.peer(ip, now, track)
	if entry == nil {
		if track {
			return guardCapacityRule, http.StatusServiceUnavailable, "capacity"
		}
		return 0, 0, "site"
	}
	if !allowed && now.Before(entry.blockedUntil) && controlRuleEnabled(p, entry.blockedRule) {
		return entry.blockedRule, http.StatusTooManyRequests, entry.blockedReason
	}
	requestLimit, _ := controlLimits(p, r)
	if p.EnabledRate && entry.rate.add(now, time.Minute) > requestLimit {
		entry.lock(now, p, requestRateRule, "rate-limit")
		if !allowed {
			return requestRateRule, http.StatusTooManyRequests, "rate-limit"
		}
	}
	return 0, 0, "site"
}

func controlRuleEnabled(p Protection, rule int) bool {
	switch rule {
	case manualBlockRule:
		return len(p.BlockIPs) > 0
	case requestRateRule:
		return p.EnabledRate
	case notFoundRule:
		return p.EnabledRate && (p.NotFoundPerMinute > 0 || p.CrawlerNotFoundPerMinute > 0)
	case loginFailureRule:
		return p.BruteForce
	case resetAttemptRule:
		return p.BruteForce && p.ResetAttempts > 0
	case wordpressProbeRule:
		return p.WordPressProbes
	case guardCapacityRule:
		return true
	default:
		return false
	}
}

func localRuleCatalog(p Policy) []RuleInfo {
	settings := effectiveProtection(p.Protection)
	entries := []struct {
		id                    int
		category, description string
	}{
		{manualBlockRule, "IP access", "Explicit IP or network block; takes precedence over allowlisting"},
		{requestRateRule, "Rate limiting", "Per-IP request rate and temporary lockout"},
		{notFoundRule, "Rate limiting", "Per-IP repeated 404 responses with exact path exemptions"},
		{loginFailureRule, "Brute force", "Configured POST login failures (HTTP 401 or 403)"},
		{resetAttemptRule, "Brute force", "Configured POST account recovery and password reset attempts"},
		{wordpressProbeRule, "Platform probes", "WordPress endpoint probes on Go applications"},
		{guardCapacityRule, "Resource limits", "Bounded client-counter capacity; active locks are never evicted"},
	}
	result := make([]RuleInfo, 0, len(entries))
	for _, entry := range entries {
		status := "disabled"
		if p.SchemaVersion != 1 && controlRuleEnabled(settings, entry.id) {
			status = "enabled"
			if p.Mode == "detect-only" {
				status = "detect-only"
			}
		}
		result = append(result, RuleInfo{ID: entry.id, Category: entry.category, Description: entry.description, Status: status, Source: "AegrailGate", Toggleable: false})
	}
	return result
}

// after observes status codes and configured POST paths only. Successful logins
// do not reset an IP-wide failure allowance that other users may be consuming.
func (g *siteGuard) after(p Protection, r *http.Request, status int) {
	address, ok := controlPeer(r.RemoteAddr)
	if !ok {
		return
	}
	_, missingLimit := controlLimits(p, r)
	missing := p.EnabledRate && missingLimit > 0 && status == http.StatusNotFound && !controlPathMatches(p.Ignore404, r.URL.Path)
	login := p.BruteForce && r.Method == http.MethodPost && (status == http.StatusUnauthorized || status == http.StatusForbidden) && controlPathMatches(p.LoginPaths, r.URL.Path)
	reset := p.BruteForce && p.ResetAttempts > 0 && r.Method == http.MethodPost && controlPathMatches(p.ResetPaths, r.URL.Path)
	if !missing && !login && !reset {
		return
	}
	now := g.clock()
	g.mu.Lock()
	defer g.mu.Unlock()
	entry := g.peer(address.String(), now, true)
	if entry == nil {
		return
	}
	window := time.Duration(p.WindowMinutes) * time.Minute
	if missing && entry.missing.add(now, time.Minute) >= missingLimit {
		entry.lock(now, p, notFoundRule, "not-found")
	}
	if login && entry.login.add(now, window) >= p.LoginFailures {
		entry.lock(now, p, loginFailureRule, "login-failures")
	}
	if reset && entry.reset.add(now, window) >= p.ResetAttempts {
		entry.lock(now, p, resetAttemptRule, "password-reset")
	}
}

// prune releases expired client state even when no more traffic arrives. The
// returned deadline is the next retention expiry, for the store's shared timer.
func (g *siteGuard) prune() time.Time {
	now := g.clock()
	g.mu.Lock()
	defer g.mu.Unlock()
	var next time.Time
	for ip, entry := range g.peers {
		if entry.expire(now) {
			delete(g.peers, ip)
			continue
		}
		until := entry.keepUntil
		if !entry.blockedUntil.IsZero() {
			until = entry.blockedUntil
		} else {
			for _, value := range []time.Time{entry.rate.until, entry.missing.until, entry.login.until, entry.reset.until} {
				if value.After(until) {
					until = value
				}
			}
		}
		if next.IsZero() || until.Before(next) {
			next = until
		}
	}
	g.nextSweep = now.Add(time.Second)
	return next
}

func (g *siteGuard) blocks() []TemporaryBlock {
	now := g.clock()
	g.mu.Lock()
	defer g.mu.Unlock()
	result := []TemporaryBlock{}
	for ip, entry := range g.peers {
		if entry.expire(now) {
			delete(g.peers, ip)
			continue
		}
		if now.Before(entry.blockedUntil) {
			result = append(result, TemporaryBlock{ip, entry.blockedUntil, entry.blockedReason})
		}
	}
	slices.SortFunc(result, func(a, b TemporaryBlock) int { return strings.Compare(a.IP, b.IP) })
	return result
}

func (g *siteGuard) unblock(ip string) bool {
	address, err := netip.ParseAddr(ip)
	if err != nil || address.Zone() != "" {
		return false
	}
	key := address.Unmap().String()
	now := g.clock()
	g.mu.Lock()
	defer g.mu.Unlock()
	entry := g.peers[key]
	if entry == nil || !now.Before(entry.blockedUntil) {
		return false
	}
	delete(g.peers, key)
	return true
}

func controlPeer(remote string) (netip.Addr, bool) {
	host, _, err := net.SplitHostPort(remote)
	if err != nil {
		host = remote
	}
	address, err := netip.ParseAddr(host)
	if err != nil {
		return netip.Addr{}, false
	}
	return address.WithZone("").Unmap(), true
}

func controlPrefix(raw string) (netip.Prefix, bool) {
	if address, err := netip.ParseAddr(raw); err == nil && address.Zone() == "" {
		return netip.PrefixFrom(address.Unmap(), address.Unmap().BitLen()), true
	}
	prefix, err := netip.ParsePrefix(raw)
	if err != nil {
		return netip.Prefix{}, false
	}
	if prefix.Addr().Is4In6() {
		if prefix.Bits() < 96 {
			return netip.Prefix{}, false
		}
		prefix = netip.PrefixFrom(prefix.Addr().Unmap(), prefix.Bits()-96)
	}
	return prefix.Masked(), true
}

func controlIPMatches(values []string, address netip.Addr) bool {
	for _, raw := range values {
		if prefix, ok := controlPrefix(raw); ok && prefix.Contains(address) {
			return true
		}
	}
	return false
}

func controlPathMatches(values []string, requestPath string) bool {
	for _, value := range values {
		if strings.TrimSuffix(value, "/") == strings.TrimSuffix(requestPath, "/") {
			return true
		}
	}
	return false
}

func wordpressProbe(r *http.Request) bool {
	for segment := range strings.SplitSeq(strings.ToLower(r.URL.Path), "/") {
		switch segment {
		case "wp-login.php", "wp-admin", "wp-json", "wp-content", "wp-includes", "wp-cron.php", "wp-signup.php", "wp-register.php", "xmlrpc.php":
			return true
		}
	}
	for part := range strings.SplitSeq(r.URL.RawQuery, "&") {
		key, _, _ := strings.Cut(part, "=")
		decoded, err := url.QueryUnescape(key)
		if err == nil && strings.EqualFold(decoded, "rest_route") {
			return true
		}
	}
	return false
}

// trafficClass uses only self-identification; it never verifies or trusts a bot.
// The header is neither retained nor exported, and crawler limits can only tighten.
func trafficClass(r *http.Request) string {
	value := strings.ToLower(r.UserAgent())
	for _, marker := range []string{"bot", "crawler", "spider", "slurp"} {
		if strings.Contains(value, marker) {
			return "crawler"
		}
	}
	return "other"
}

func controlLimits(p Protection, r *http.Request) (requests, missing int) {
	requests, missing = p.RequestsPerMinute, p.NotFoundPerMinute
	if trafficClass(r) == "crawler" {
		if limit := p.CrawlerRequestsPerMinute; limit > 0 && (requests == 0 || limit < requests) {
			requests = limit
		}
		if limit := p.CrawlerNotFoundPerMinute; limit > 0 && (missing == 0 || limit < missing) {
			missing = limit
		}
	}
	return requests, missing
}
