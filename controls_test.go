package gate

import (
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func controlRequest(method, route, ip string) *http.Request {
	r := httptest.NewRequest(method, route, nil)
	r.RemoteAddr = net.JoinHostPort(ip, "12345")
	return r
}

func controlTestGuard() (*siteGuard, *time.Time) {
	now := time.Date(2026, time.November, 27, 12, 0, 0, 0, time.UTC)
	return &siteGuard{now: func() time.Time { return now }}, &now
}

func controlWant(t *testing.T, g *siteGuard, p Protection, r *http.Request, rule, status int, label string) {
	t.Helper()
	gotRule, gotStatus, gotLabel := g.before(p, r)
	if gotRule != rule || gotStatus != status || gotLabel != label {
		t.Fatalf("before got(%d,%d,%s) want(%d,%d,%s)", gotRule, gotStatus, gotLabel, rule, status, label)
	}
}

func TestProtectionDefaultsAndValidation(t *testing.T) {
	p := effectiveProtection(nil)
	if err := p.validate(); err != nil {
		t.Fatal(err)
	}
	if !p.EnabledRate || !p.BruteForce || !p.WordPressProbes ||
		p.RequestsPerMinute != 1200 || p.NotFoundPerMinute != 60 || p.RateCooldownMinutes != 1 ||
		!controlPathMatches(p.LoginPaths, "/api/v1/session") ||
		!controlPathMatches(p.ResetPaths, "/api/v1/account-recovery/request") ||
		!controlPathMatches(p.Ignore404, "/.well-known/security.txt") {
		t.Fatal("default Go application profile is incomplete")
	}
	p.LoginPaths[0] = "/changed"
	if effectiveProtection(nil).LoginPaths[0] == "/changed" {
		t.Fatal("default slices are shared")
	}
	for _, change := range []func(*Protection){
		func(p *Protection) { p.RequestsPerMinute = 0 }, func(p *Protection) { p.RequestsPerMinute = 100001 },
		func(p *Protection) { p.NotFoundPerMinute = -1 }, func(p *Protection) { p.LoginFailures = 101 },
		func(p *Protection) { p.CrawlerRequestsPerMinute = -1 }, func(p *Protection) { p.CrawlerNotFoundPerMinute = 10001 },
		func(p *Protection) { p.WindowMinutes = 0 }, func(p *Protection) { p.LockoutMinutes = 10081 },
		func(p *Protection) { p.AllowIPs = []string{"not-an-ip"} }, func(p *Protection) { p.BlockIPs = []string{"192.0.2.1", "192.0.2.1/32"} },
		func(p *Protection) { p.LoginPaths = []string{"/login?mode=one"} }, func(p *Protection) { p.ResetPaths = []string{"/reset", "/reset/"} },
		func(p *Protection) { p.Ignore404 = []string{"/assets/*"} },
		func(p *Protection) { p.MaxBodyBytes = -1 },
		func(p *Protection) { p.MaxBodyBytes = maxConfigurableBodyBytes + 1 },
		func(p *Protection) { p.MaxArguments = -1 },
		func(p *Protection) { p.MaxArguments = MaxConfigurableArguments + 1 },
		func(p *Protection) {
			p.RouteBodyLimits = []RouteBodyLimit{{Route: "/api/v1/media/files", Match: "prefix", MaxBodyBytes: maxConfigurableBodyBytes + 1}}
		},
	} {
		p := effectiveProtection(nil)
		change(&p)
		if p.validate() == nil {
			t.Fatal("invalid protection accepted")
		}
	}
	p = effectiveProtection(nil)
	p.AllowIPs = []string{"192.0.2.0/24", "2001:db8::/64"}
	p.NotFoundPerMinute = 0
	p.ResetAttempts = 0
	p.MaxBodyBytes = 128 << 20
	p.MaxArguments = 500000
	p.RouteBodyLimits = []RouteBodyLimit{{Route: "/api/v1/media/files", Match: "prefix", MaxBodyBytes: 512 << 20}}
	if err := p.validate(); err != nil {
		t.Fatal(err)
	}
}

func TestControlRateLockoutExpiryAndUnblock(t *testing.T) {
	g, now := controlTestGuard()
	p := effectiveProtection(nil)
	p.RequestsPerMinute = 2
	p.LockoutMinutes = 1
	r := controlRequest("GET", "/catalog", "192.0.2.10")
	controlWant(t, g, p, r, 0, 0, "site")
	controlWant(t, g, p, r, 0, 0, "site")
	controlWant(t, g, p, r, requestRateRule, 429, "rate-limit")
	blocks := g.blocks()
	if len(blocks) != 1 || blocks[0].IP != "192.0.2.10" || blocks[0].Reason != "rate-limit" {
		t.Fatalf("unexpected blocks: %v", blocks)
	}
	until := blocks[0].Until
	*now = now.Add(59 * time.Second)
	controlWant(t, g, p, r, requestRateRule, 429, "rate-limit")
	if !g.blocks()[0].Until.Equal(until) {
		t.Fatal("traffic extended a lockout")
	}
	*now = until
	controlWant(t, g, p, r, 0, 0, "site")
	if len(g.blocks()) != 0 {
		t.Fatal("expired lock remained")
	}
	controlWant(t, g, p, r, 0, 0, "site")
	controlWant(t, g, p, r, requestRateRule, 429, "rate-limit")
	if !g.unblock("192.0.2.10") || g.unblock("192.0.2.10") {
		t.Fatal("unblock did not clear all peer state")
	}
	controlWant(t, g, p, r, 0, 0, "site")
}

func TestControlManualPrecedenceAndAllowCounters(t *testing.T) {
	g, _ := controlTestGuard()
	p := effectiveProtection(nil)
	p.RequestsPerMinute = 1
	p.AllowIPs = []string{"192.0.2.0/24"}
	r := controlRequest("GET", "/catalog", "192.0.2.10")
	controlWant(t, g, p, r, 0, 0, "site")
	controlWant(t, g, p, r, 0, 0, "site")
	if len(g.blocks()) != 1 {
		t.Fatal("allowlisted requests were not counted")
	}
	p.AllowIPs = nil
	controlWant(t, g, p, r, requestRateRule, 429, "rate-limit")
	p.AllowIPs = []string{"192.0.2.10"}
	p.BlockIPs = []string{"192.0.2.0/24"}
	controlWant(t, g, p, r, manualBlockRule, 403, "manual-block")
	p.BlockIPs = nil
	r.URL.Path = "/nested/wp-admin/"
	controlWant(t, g, p, r, wordpressProbeRule, 403, "wordpress-probe")
}

func TestControlLoginResetAnd404Counters(t *testing.T) {
	for _, tc := range []struct {
		name, method, route string
		response, rule      int
		label               string
	}{
		{"login", "POST", "/api/v1/session", 401, loginFailureRule, "login-failures"},
		{"forbidden login", "POST", "/api/v1/session", 403, loginFailureRule, "login-failures"},
		{"recovery request", "POST", "/api/v1/account-recovery/request", 202, resetAttemptRule, "password-reset"},
		{"recovery reset", "POST", "/api/v1/account-recovery/reset", 400, resetAttemptRule, "password-reset"},
		{"not found", "GET", "/missing-page", 404, notFoundRule, "not-found"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g, _ := controlTestGuard()
			p := effectiveProtection(nil)
			p.LoginFailures = 2
			p.ResetAttempts = 2
			p.NotFoundPerMinute = 2
			r := controlRequest(tc.method, tc.route, "192.0.2.20")
			for range 2 {
				controlWant(t, g, p, r, 0, 0, "site")
				g.after(p, r, tc.response)
			}
			controlWant(t, g, p, controlRequest("GET", "/catalog", "192.0.2.20"), tc.rule, 429, tc.label)
			controlWant(t, g, p, controlRequest("GET", "/catalog", "192.0.2.21"), 0, 0, "site")
		})
	}
}

func TestControlExemptionsStatusAndSocketPeer(t *testing.T) {
	g, _ := controlTestGuard()
	p := effectiveProtection(nil)
	p.LoginFailures = 1
	p.ResetAttempts = 1
	p.NotFoundPerMinute = 1
	for _, tc := range []struct {
		method, route string
		status        int
	}{{"GET", "/api/v1/session", 401}, {"POST", "/api/v1/session", 200}, {"POST", "/other-route", 401}, {"GET", "/api/v1/account-recovery/reset", 200}, {"GET", "/favicon.ico", 404}} {
		r := controlRequest(tc.method, tc.route, "192.0.2.30")
		controlWant(t, g, p, r, 0, 0, "site")
		g.after(p, r, tc.status)
	}
	if len(g.blocks()) != 0 {
		t.Fatal("nonmatching responses were counted")
	}
	p.BlockIPs = []string{"198.51.100.1"}
	r := controlRequest("GET", "/catalog", "192.0.2.30")
	r.Header.Set("X-Forwarded-For", "198.51.100.1")
	r.Header.Set("X-Real-IP", "198.51.100.1")
	controlWant(t, g, p, r, 0, 0, "site")
}

func TestControlWordPressSegments(t *testing.T) {
	g, _ := controlTestGuard()
	p := effectiveProtection(nil)
	for _, route := range []string{"/wp-login.php", "/nested/wp-login.php", "/nested/wp-admin/", "/archive/wp-json/pages", "/content/wp-content/theme.css", "/xmlrpc.php", "/nested/wp-includes/theme.css", "/prefix/wp-cron.php", "/prefix/wp-signup.php", "/prefix/wp-register.php", "/?rest_route=/example", "/catalog?rest_route="} {
		controlWant(t, g, p, controlRequest("GET", route, "192.0.2.40"), wordpressProbeRule, 403, "wordpress-probe")
	}
	for _, route := range []string{"/catalog", "/wp-admin-guide", "/images/wp-content-logo.svg", "/catalog?next=wp-admin", "/comments/feed/", "/comments/feed/rss2", "/index.php/comments/rss2", "/?feed=comments-rss2", "/index.php?feed=comments-rss2"} {
		controlWant(t, g, p, controlRequest("GET", route, "192.0.2.40"), 0, 0, "site")
	}
	p.WordPressProbes = false
	controlWant(t, g, p, controlRequest("GET", "/nested/wp-admin/", "192.0.2.40"), 0, 0, "site")
}

func TestControlCrawlerLimitsNeverRelaxOrEscape(t *testing.T) {
	g, _ := controlTestGuard()
	p := effectiveProtection(nil)
	p.RequestsPerMinute = 3
	p.CrawlerRequestsPerMinute = 1
	r := controlRequest("GET", "/catalog", "192.0.2.80")
	r.Header.Set("User-Agent", "ExampleCrawler/1.0")
	if trafficClass(r) != "crawler" {
		t.Fatal("self-identified crawler was not classified")
	}
	controlWant(t, g, p, r, 0, 0, "site")
	controlWant(t, g, p, r, requestRateRule, 429, "rate-limit")
	r.Header.Set("User-Agent", "ExampleBrowser/1.0")
	if trafficClass(r) != "other" {
		t.Fatal("ordinary client classified as crawler")
	}
	controlWant(t, g, p, r, requestRateRule, 429, "rate-limit")
	p.CrawlerRequestsPerMinute = 100
	p.CrawlerNotFoundPerMinute = 100
	p.NotFoundPerMinute = 2
	r.Header.Set("User-Agent", "ExampleBot/1.0")
	requests, missing := controlLimits(p, r)
	if requests != 3 || missing != 2 {
		t.Fatal("crawler identification relaxed thresholds")
	}
	p.CrawlerRequestsPerMinute = 0
	p.CrawlerNotFoundPerMinute = 0
	requests, missing = controlLimits(p, r)
	if requests != 3 || missing != 2 {
		t.Fatal("zero crawler thresholds did not inherit")
	}
}

func TestControlCrawler404AndAllowlistedFailures(t *testing.T) {
	g, _ := controlTestGuard()
	p := effectiveProtection(nil)
	p.NotFoundPerMinute = 5
	p.CrawlerNotFoundPerMinute = 2
	r := controlRequest("GET", "/missing-page", "192.0.2.81")
	r.Header.Set("User-Agent", "ExampleSpider/1.0")
	for range 2 {
		controlWant(t, g, p, r, 0, 0, "site")
		g.after(p, r, 404)
	}
	controlWant(t, g, p, r, notFoundRule, 429, "not-found")
	g, _ = controlTestGuard()
	p.AllowIPs = []string{"192.0.2.82"}
	p.LoginFailures = 1
	r = controlRequest("POST", "/api/v1/session", "192.0.2.82")
	controlWant(t, g, p, r, 0, 0, "site")
	g.after(p, r, 401)
	controlWant(t, g, p, r, 0, 0, "site")
	p.AllowIPs = nil
	controlWant(t, g, p, r, loginFailureRule, 429, "login-failures")
}

func TestControlPruneReleasesIdleAndFutureLocks(t *testing.T) {
	g, now := controlTestGuard()
	p := effectiveProtection(nil)
	p.RequestsPerMinute = 1
	p.LockoutMinutes = 2
	p.RateCooldownMinutes = 2
	idle := controlRequest("GET", "/catalog", "192.0.2.90")
	locked := controlRequest("GET", "/catalog", "192.0.2.91")
	controlWant(t, g, p, idle, 0, 0, "site")
	controlWant(t, g, p, locked, 0, 0, "site")
	controlWant(t, g, p, locked, requestRateRule, 429, "rate-limit")
	if got := g.prune(); !got.Equal(now.Add(time.Minute)) {
		t.Fatalf("unexpected next idle expiry: %s", got)
	}
	*now = now.Add(time.Minute)
	if got := g.prune(); !got.Equal(now.Add(time.Minute)) || len(g.peers) != 1 {
		t.Fatal("idle state not released before later lock expiry")
	}
	*now = now.Add(time.Minute)
	if !g.prune().IsZero() || len(g.peers) != 0 {
		t.Fatal("lock state retained after expiration")
	}
}

func TestControlSiteIndependenceAndHistoricalCatalog(t *testing.T) {
	first, _ := controlTestGuard()
	second, _ := controlTestGuard()
	p := effectiveProtection(nil)
	p.RequestsPerMinute = 1
	r := controlRequest("GET", "/catalog", "192.0.2.92")
	controlWant(t, first, p, r, 0, 0, "site")
	controlWant(t, first, p, r, requestRateRule, 429, "rate-limit")
	controlWant(t, second, p, r, 0, 0, "site")
	for _, entry := range localRuleCatalog(Policy{SchemaVersion: 1, Mode: "enforce"}) {
		if entry.Status != "disabled" {
			t.Fatal("historical policy enabled a new control")
		}
	}
}

func TestControlConcurrentRequestsShareOneAllowance(t *testing.T) {
	g, _ := controlTestGuard()
	p := effectiveProtection(nil)
	p.RequestsPerMinute = 20
	var group sync.WaitGroup
	var allowed atomic.Int32
	for range 100 {
		group.Go(func() {
			rule, _, _ := g.before(p, controlRequest("GET", "/catalog", "192.0.2.93"))
			if rule == 0 {
				allowed.Add(1)
			}
		})
	}
	group.Wait()
	if allowed.Load() != 20 || len(g.blocks()) != 1 {
		t.Fatal("concurrent requests did not share the exact allowance")
	}
}

func TestControlWindowsAndDisabledFeatures(t *testing.T) {
	g, now := controlTestGuard()
	p := effectiveProtection(nil)
	p.EnabledRate = false
	p.LoginFailures = 2
	p.WindowMinutes = 1
	r := controlRequest("POST", "/api/v1/session", "192.0.2.50")
	controlWant(t, g, p, r, 0, 0, "site")
	g.after(p, r, 401)
	*now = now.Add(time.Minute)
	controlWant(t, g, p, r, 0, 0, "site")
	g.after(p, r, 401)
	controlWant(t, g, p, r, 0, 0, "site")
	g.after(p, r, 401)
	controlWant(t, g, p, r, loginFailureRule, 429, "login-failures")
	p.BruteForce = false
	controlWant(t, g, p, r, 0, 0, "site")
	p.BruteForce = true
	p.AllowIPs = []string{"192.0.2.50"}
	controlWant(t, g, p, r, 0, 0, "site")
}

func TestControlCapacityKeepsLockedClientsAndExpires(t *testing.T) {
	g, now := controlTestGuard()
	p := effectiveProtection(nil)
	p.RequestsPerMinute = 1
	p.LockoutMinutes = 2
	p.RateCooldownMinutes = 2
	r := controlRequest("GET", "/catalog", "192.0.2.60")
	controlWant(t, g, p, r, 0, 0, "site")
	controlWant(t, g, p, r, requestRateRule, 429, "rate-limit")
	for i := 1; i < maxGuardPeers; i++ {
		ip := fmt.Sprintf("198.18.%d.%d", i/256, i%256)
		controlWant(t, g, p, controlRequest("GET", "/catalog", ip), 0, 0, "site")
	}
	controlWant(t, g, p, controlRequest("GET", "/catalog", "203.0.113.60"), guardCapacityRule, 503, "capacity")
	if len(g.peers) != maxGuardPeers || len(g.blocks()) != 1 {
		t.Fatal("capacity evicted state")
	}
	controlWant(t, g, p, r, requestRateRule, 429, "rate-limit")
	*now = now.Add(time.Minute)
	controlWant(t, g, p, controlRequest("GET", "/catalog", "203.0.113.60"), 0, 0, "site")
	controlWant(t, g, p, r, requestRateRule, 429, "rate-limit")
	if len(g.peers) > maxGuardPeers {
		t.Fatal("capacity bound exceeded")
	}
}

func TestControlIPv6AndMappedAddresses(t *testing.T) {
	g, _ := controlTestGuard()
	p := effectiveProtection(nil)
	p.BlockIPs = []string{"192.0.2.70", "2001:db8::/64"}
	for _, ip := range []string{"::ffff:192.0.2.70", "2001:db8::70"} {
		controlWant(t, g, p, controlRequest("GET", "/catalog", ip), manualBlockRule, 403, "manual-block")
	}
	r := controlRequest("GET", "/catalog", "192.0.2.71")
	r.RemoteAddr = "invalid-peer"
	rule, status, label := g.before(p, r)
	if rule != guardCapacityRule || status != 503 || strings.Contains(label, "invalid-peer") {
		t.Fatal("invalid socket peer was accepted or exposed")
	}
}

func TestRateCooldownMinutesAndCaseInsensitiveRestRoute(t *testing.T) {
	g, now := controlTestGuard()
	p := effectiveProtection(nil)
	p.RequestsPerMinute = 1
	p.LockoutMinutes = 30
	p.RateCooldownMinutes = 2
	r := controlRequest("GET", "/catalog", "192.0.2.80")
	controlWant(t, g, p, r, 0, 0, "site")
	controlWant(t, g, p, r, requestRateRule, 429, "rate-limit")
	*now = now.Add(2 * time.Minute)
	controlWant(t, g, p, r, 0, 0, "site")

	probe := controlRequest("GET", "/?REST_ROUTE=/wp/v2/users", "192.0.2.81")
	controlWant(t, g, p, probe, wordpressProbeRule, 403, "wordpress-probe")
}

func TestMissingCooldownPreservesLoginWindow(t *testing.T) {
	g, now := controlTestGuard()
	p := effectiveProtection(nil)
	p.RateCooldownMinutes = 1
	p.NotFoundPerMinute = 2
	p.LoginFailures = 2
	login := controlRequest("POST", "/api/v1/session", "192.0.2.42")
	page := controlRequest("GET", "/missing", "192.0.2.42")
	g.after(p, login, 401)
	for range 2 {
		controlWant(t, g, p, page, 0, 0, "site")
		g.after(p, page, 404)
	}
	controlWant(t, g, p, page, notFoundRule, 429, "not-found")
	*now = now.Add(59*time.Second + 500*time.Millisecond)
	if got := g.retryAfter(page); got != 1 {
		t.Fatalf("remaining seconds = %d, want 1", got)
	}
	*now = now.Add(500 * time.Millisecond)
	g.prune()
	controlWant(t, g, p, login, 0, 0, "site")
	g.after(p, login, 401)
	controlWant(t, g, p, page, loginFailureRule, 429, "login-failures")
	if got := g.retryAfter(page); got != 30*60 {
		t.Fatalf("login lock = %d seconds, want 1800", got)
	}
}

func TestTrafficCooldownDoesNotMaskConcurrentRecoveryLock(t *testing.T) {
	g, now := controlTestGuard()
	p := effectiveProtection(nil)
	p.RateCooldownMinutes = 1
	p.ResetAttempts = 1
	p.RequestsPerMinute = 1
	reset := controlRequest("POST", "/forgot-password", "192.0.2.45")
	page := controlRequest("GET", "/catalog", "192.0.2.45")
	controlWant(t, g, p, reset, 0, 0, "site")
	controlWant(t, g, p, page, requestRateRule, 429, "rate-limit")
	g.after(p, reset, 202)
	*now = now.Add(time.Minute)
	controlWant(t, g, p, page, resetAttemptRule, 429, "password-reset")
	if got := g.retryAfter(page); got != 29*60 {
		t.Fatalf("remaining recovery lock = %d seconds, want 1740", got)
	}
}

func TestEmbeddedStoreTrustedProxiesRightmostUntrustedHop(t *testing.T) {
	s, err := OpenDemo(filepath.Join(t.TempDir(), "policy.json"), []string{"one"})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SetTrustedProxies([]string{"172.18.0.0/16", "10.0.0.0/8"}); err != nil {
		t.Fatal(err)
	}
	p := effectiveProtection(nil)
	p.BlockIPs = []string{"203.0.113.9"}
	if err := s.change("one", 1, "apply", Policy{SchemaVersion: 2, Mode: "enforce", Protection: &p}); err != nil {
		t.Fatal(err)
	}
	handler := s.Middleware("one", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	// Spoofed leftmost XFF must not bypass a block on the rightmost untrusted hop.
	req := httptest.NewRequest(http.MethodGet, "/catalog", nil)
	req.RemoteAddr = "172.18.0.2:44321"
	req.Header.Set("X-Forwarded-For", "198.51.100.1, 203.0.113.9, 10.0.0.5")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("blocked client behind trusted proxy got %d, want 403", rec.Code)
	}
}
