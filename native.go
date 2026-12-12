package gate

import (
	"encoding/hex"
	"net/http"
	"net/netip"
	"time"
)

type nativeLabel struct {
	route, class, target, userAgent string
	expires                         time.Time
}

// NativeControl runs Gate's ordinary per-site traffic controls for a trusted
// Nginx worker. The runtime resolves the worker's validated policy generation.
// The access notification receives coarse labels and any opted-in sanitized target.
func (s *Store) NativeControl(site, requestID string, p *Protection, r *http.Request, after bool, status int) (int, int) {
	state := s.siteState(site)
	if s.native == nil || state == nil {
		return guardCapacityRule, http.StatusServiceUnavailable
	}
	if !after && validNativeID(requestID) {
		label := nativeLabel{route: trafficRoute(r, p), class: trafficClass(r), userAgent: sanitizeHitUserAgent(r.UserAgent()), expires: time.Now().Add(time.Minute)}
		if state.captureTargets.Load() {
			label.target = liveRequestTarget(r.URL, p)
		}
		s.mu.Lock()
		if state.nativeLabels == nil {
			state.nativeLabels = make(map[string]nativeLabel)
		}
		if len(state.nativeLabels) < maxHits {
			state.nativeLabels[requestID] = label
		}
		s.startExpiry(state)
		s.mu.Unlock()
	}
	// A restored schema-v1 revision has CRS inspection and no traffic controls.
	if p == nil {
		return 0, 0
	}
	if after {
		state.guard.after(*p, r, status)
		return 0, 0
	}
	id, code, _ := state.guard.before(*p, r)
	return id, code
}

func validNativeID(id string) bool {
	if len(id) != 32 {
		return false
	}
	var b [16]byte
	_, err := hex.Decode(b[:], []byte(id))
	return err == nil
}

// NativeMatch accepts numeric IDs and Nginx-generated request IDs exclusively.
// Audit and access notifications can arrive in either order.
func (s *Store) NativeMatch(site, id string, rule int) {
	state := s.siteState(site)
	if s.native == nil || state == nil || !validNativeID(id) || rule <= 0 || rule > 999999999 {
		return
	}
	var (
		upgradedHit Hit
		shouldEmit  bool
		sink        *jsonlEventSink
	)
	s.mu.Lock()
	route, action := "site", "detected"
	if label, ok := state.nativeLabels[id]; ok {
		route = label.route
	}
	q := &state.hits
	for i := q.size - 1; i >= 0; i-- {
		h := &q.rows[(q.head+i)%maxHits]
		if h.RequestID != id {
			continue
		}
		prevAction := h.Action
		if h.RuleID == 0 {
			h.RuleID = rule
		}
		if state.captureTargets.Load() {
			h.matchedRules = appendHistoryRule(h.matchedRules, rule)
			markRequestHistory(state)
		}
		if h.Action == "rejected" && (h.Status == 403 || h.Status == 429) {
			h.Action = "blocked"
		} else if h.Action == "allowed" {
			h.Action = "detected"
		}
		action = h.Action
		route = h.Route
		if h.Action != prevAction && sinkEventType(*h) != "" {
			upgradedHit = *h
			shouldEmit = true
			sink = s.eventSink
		}
		break
	}
	s.recordLocked(site, Event{Route: route, RuleID: rule, RequestID: id, Action: action})
	s.mu.Unlock()
	if shouldEmit && sink != nil {
		sink.enqueueHit(upgradedHit)
	}
}

func isEdgeRejectionStatus(status int) bool {
	switch status {
	case http.StatusBadRequest,
		http.StatusForbidden,
		http.StatusRequestEntityTooLarge,
		http.StatusRequestURITooLong,
		http.StatusUnsupportedMediaType,
		http.StatusTooManyRequests,
		http.StatusRequestHeaderFieldsTooLarge,
		http.StatusServiceUnavailable:
		return true
	default:
		return false
	}
}

// NativeHit imports only the fixed-format access fields. An edge rejection is
// distinguished from a backend returning e.g. its own 403, as well as upstream
// gateway failures (502/504) and client disconnects (499).
func (s *Store) NativeHit(site, id, peer, method string, status int, upstream bool) {
	state := s.siteState(site)
	ip, err := netip.ParseAddr(peer)
	if s.native == nil || state == nil || !validNativeID(id) || err != nil || ip.Zone() != "" || status < 100 || status > 599 {
		return
	}
	h := Hit{SiteID: site, RequestID: id, IP: ip.Unmap().String(), Method: trafficMethod(method), Status: status, Route: "site", Class: "unknown", Action: "allowed"}
	if !upstream && isEdgeRejectionStatus(status) {
		h.Action = "rejected"
	}
	s.mu.Lock()
	if label, ok := state.nativeLabels[id]; ok {
		h.Route, h.Class, h.Target, h.UserAgent = label.route, label.class, label.target, label.userAgent
		delete(state.nativeLabels, id)
	}
	for i := range state.events {
		e := &state.events[i]
		if e.RequestID != id {
			continue
		}
		if h.RuleID == 0 {
			h.RuleID = e.RuleID
		}
		if state.captureTargets.Load() {
			h.matchedRules = appendHistoryRule(h.matchedRules, e.RuleID)
		}
		if h.Action == "rejected" && (status == 403 || status == 429) {
			h.Action = "blocked"
		} else if h.Action == "allowed" {
			h.Action = "detected"
		}
		e.Action = h.Action
	}
	if h.Time.IsZero() {
		h.Time = time.Now().UTC()
	}
	s.recordHitLocked(state, h)
	sink := s.eventSink
	s.mu.Unlock()
	if sink != nil && sinkEventType(h) != "" {
		sink.enqueueHit(h)
	}
}
