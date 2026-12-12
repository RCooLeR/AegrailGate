package gate

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

const maxHits = 512

// Hit is private operator data. It is never included in the exportable Event.
type Hit struct {
	Time      time.Time `json:"time"`
	SiteID    string    `json:"site_id"`
	Route     string    `json:"route"`
	Method    string    `json:"method"`
	IP        string    `json:"ip,omitempty"`
	Class     string    `json:"class"`
	Action    string    `json:"action"`
	Status    int       `json:"status"`
	RuleID    int       `json:"rule_id,omitempty"`
	RequestID string    `json:"request_id"`
	Target    string    `json:"target,omitempty"`
	UserAgent string    `json:"user_agent,omitempty"`

	matchedRules []int
}

type requestIDKey struct{}

func gateRequestID(r *http.Request) string {
	if id, ok := r.Context().Value(requestIDKey{}).(string); ok {
		return id
	}
	var b [16]byte
	_, _ = rand.Read(b[:]) // crypto/rand.Read fills the buffer or terminates the process.
	return hex.EncodeToString(b[:])
}

// Preserve deadline and flush support through http.ResponseController.
type trafficWriter struct {
	http.ResponseWriter
	status int
}

func (w *trafficWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }
func (w *trafficWriter) WriteHeader(code int) {
	if code >= 200 || code == http.StatusSwitchingProtocols {
		if w.status != 0 {
			return
		}
		w.status = code
	}
	w.ResponseWriter.WriteHeader(code)
}
func (w *trafficWriter) Write(data []byte) (int, error) {
	if w.status == 0 {
		w.WriteHeader(http.StatusOK)
	}
	return w.ResponseWriter.Write(data)
}
func (w *trafficWriter) FlushError() error {
	if w.status == 0 {
		w.WriteHeader(http.StatusOK)
	}
	return http.NewResponseController(w.ResponseWriter).Flush()
}
func (w *trafficWriter) Flush() { _ = w.FlushError() }
func (w *trafficWriter) statusCode() int {
	if w.status == 0 {
		return http.StatusOK
	}
	return w.status
}

// Route labels are drawn from a fixed vocabulary; arbitrary slugs, IDs and query
// strings may contain sensitive information even when the application considers them public.
func trafficRoute(r *http.Request, settings *Protection) string {
	path := strings.ToLower(r.URL.Path)
	for _, segment := range strings.Split(path, "/") {
		switch segment {
		case "wp-login.php", "xmlrpc.php", "wp-cron.php":
			return "/" + segment
		case "wp-json", "wp-admin", "wp-includes", "wp-content":
			return "/" + segment + "/…"
		}
	}
	if r.URL.Query().Has("rest_route") {
		return "WordPress REST route"
	}
	switch path {
	case "/", "/robots.txt", "/favicon.ico", "/wp-signup.php", "/wp-register.php",
		"/api/v1/session", "/api/v1/account-recovery/request", "/api/v1/account-recovery/reset":
		return path
	}
	if settings != nil {
		for _, login := range settings.LoginPaths {
			if r.URL.EscapedPath() == login {
				return "Login"
			}
		}
		for _, reset := range settings.ResetPaths {
			if r.URL.EscapedPath() == reset {
				return "Password recovery"
			}
		}
	}
	for _, prefix := range []string{"/api/", "/admin/", "/en/", "/uk/", "/assets/"} {
		if strings.HasPrefix(path, prefix) {
			return prefix + "…"
		}
	}
	return "Site page"
}

func trafficMethod(method string) string {
	switch method {
	case "GET", "HEAD", "POST", "PUT", "PATCH", "OPTIONS", "DELETE", "CONNECT", "TRACE":
		return method
	}
	return "OTHER"
}

func peerIP(remote string) string {
	if addr, ok := controlPeer(remote); ok {
		return addr.String()
	}
	return ""
}

func withTrustedProxyRemoteAddr(r *http.Request, trusted []netip.Prefix) *http.Request {
	peer, ok := controlPeer(r.RemoteAddr)
	if !ok || !matchesTrustedProxy(peer, trusted) {
		return r
	}
	var hops []netip.Addr
	for _, value := range r.Header.Values("X-Forwarded-For") {
		for part := range strings.SplitSeq(value, ",") {
			trimmed := strings.Trim(strings.TrimSpace(part), "[]")
			if trimmed == "" {
				continue
			}
			addr, err := netip.ParseAddr(trimmed)
			if err != nil || addr.Zone() != "" {
				return r
			}
			hops = append(hops, addr.Unmap())
		}
	}
	if len(hops) == 0 {
		return r
	}
	client := hops[0]
	for i := len(hops) - 1; i >= 0; i-- {
		if !matchesTrustedProxy(hops[i], trusted) {
			client = hops[i]
			break
		}
	}
	cloned := r.Clone(r.Context())
	cloned.RemoteAddr = net.JoinHostPort(client.String(), "0")
	return cloned
}

func matchesTrustedProxy(addr netip.Addr, trusted []netip.Prefix) bool {
	for _, prefix := range trusted {
		if prefix.Contains(addr) {
			return true
		}
	}
	return false
}

func sanitizeHitUserAgent(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	var b strings.Builder
	b.Grow(min(len(raw), 200))
	for _, r := range raw {
		if r < 0x20 || r == 0x7f {
			continue
		}
		if b.Len()+len(string(r)) > 200 {
			break
		}
		b.WriteRune(r)
	}
	return strings.TrimSpace(b.String())
}

func (s *Store) inspect(id string, site *siteState, active engine, policy Policy, next http.Handler, w http.ResponseWriter, r *http.Request) {
	requestID := gateRequestID(r)
	r = r.WithContext(context.WithValue(r.Context(), requestIDKey{}, requestID))
	out := &trafficWriter{ResponseWriter: w}
	out.Header().Set("X-Request-ID", requestID)
	hit := Hit{SiteID: id, IP: peerIP(r.RemoteAddr), Method: trafficMethod(r.Method),
		Route: trafficRoute(r, policy.Protection), Class: trafficClass(r), RequestID: requestID, Action: "allowed",
		UserAgent: sanitizeHitUserAgent(r.UserAgent())}
	capture := site.captureTargets.Load()
	if capture {
		hit.Target = liveRequestTarget(r.URL, policy.Protection)
	}
	// ReverseProxy aborts with http.ErrAbortHandler when a streamed response fails.
	// Preserve net/http's handling and record only the status actually written.
	defer func() {
		if failure := recover(); failure != nil {
			hit.Status, hit.Action = out.status, "aborted"
			s.recordHit(site, hit)
			panic(failure)
		}
		hit.Status = out.statusCode()
		s.recordHit(site, hit)
	}()
	emit := func(e Event) {
		if capture {
			hit.matchedRules = appendHistoryRule(hit.matchedRules, e.RuleID)
		}
		if hit.RuleID == 0 || (hit.Action == "detected" && e.Action != "detected") {
			hit.RuleID, hit.Action = e.RuleID, e.Action
		}
		s.record(id, e)
	}
	settings := policy.Protection
	if settings != nil {
		rule, code, label := site.guard.before(*settings, r)
		if code != 0 {
			action := "detected"
			if policy.Mode == "enforce" {
				action = "blocked"
			}
			emit(Event{SiteID: id, RuleID: rule, Route: label, RequestID: requestID, Action: action})
			if action == "blocked" {
				if code == http.StatusTooManyRequests {
					cooldown := settings.LockoutMinutes
					if rule == requestRateRule && settings.RateCooldownMinutes > 0 {
						cooldown = settings.RateCooldownMinutes
					}
					if cooldown > 0 {
						out.Header().Set("Retry-After", strconv.Itoa(cooldown*60))
					}
				}
				http.Error(out, http.StatusText(code), code)
				return
			}
		}
	}
	reached := false
	backend := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reached = true
		next.ServeHTTP(w, r)
	})
	active.serve(id, backend, out, r, emit)
	if reached && settings != nil {
		site.guard.after(*settings, r, out.statusCode())
	}
}

// Each site's queue overwrites the oldest slot in O(1). Access requires Store.mu.
type hitBuffer struct {
	rows []Hit
	head int
	size int
}

func (q *hitBuffer) push(h Hit) {
	if q.rows == nil {
		q.rows = make([]Hit, maxHits)
	}
	q.rows[(q.head+q.size)%maxHits] = h
	if q.size == maxHits {
		q.head = (q.head + 1) % maxHits
	} else {
		q.size++
	}
}

func (q *hitBuffer) expire(cutoff time.Time) time.Time {
	for q.size > 0 {
		if oldest := q.rows[q.head].Time; oldest.After(cutoff) {
			return oldest
		}
		q.rows[q.head] = Hit{}
		q.head = (q.head + 1) % maxHits
		q.size--
	}
	return time.Time{}
}

func (s *Store) recordHit(site *siteState, h Hit) {
	s.mu.Lock()
	h.Time = time.Now().UTC()
	s.recordHitLocked(site, h)
	sink := s.eventSink
	s.mu.Unlock()
	if sink != nil {
		sink.writeHit(h)
	}
}

func (s *Store) recordHitLocked(site *siteState, h Hit) {
	if h.Time.IsZero() {
		h.Time = time.Now().UTC()
	}
	site.hits.push(h)
	markRequestHistory(site)
	s.startExpiry(site)
}

func (s *Store) traffic(id string) []Hit {
	s.mu.RLock()
	defer s.mu.RUnlock()
	site := s.sites[id]
	if site == nil {
		return nil
	}
	q := &site.hits
	rows := make([]Hit, 0, q.size)
	cutoff := time.Now().Add(-eventTTL)
	for i := q.size - 1; i >= 0; i-- {
		item := q.rows[(q.head+i)%maxHits]
		if !item.Time.After(cutoff) {
			break
		}
		rows = append(rows, item)
	}
	return rows
}

func (s *Store) blocks(id string) []TemporaryBlock {
	if site := s.siteState(id); site != nil {
		return site.guard.blocks()
	}
	return nil
}

func (s *Store) unblock(id string, expected int64, ip string) error {
	s.edits.Lock()
	defer s.edits.Unlock()
	site := s.siteState(id)
	if site == nil {
		return errSite
	}
	if site.history[len(site.history)-1].Version != expected {
		return errConflict
	}
	if !site.guard.unblock(ip) {
		return errors.New("temporary block has already expired or does not exist")
	}
	return nil
}
