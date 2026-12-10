package gate

import (
	"fmt"
	"path"
	"slices"
	"strings"
	"time"
)

// AdvisorCandidate summarizes a recurring detect-only rule trigger on a specific
// method and route so operators can add a targeted exception or disable the rule
// before switching a site from detect-only to enforce.
type AdvisorCandidate struct {
	RuleID      int       `json:"rule_id"`
	Method      string    `json:"method"`
	Route       string    `json:"route"`
	Count       int       `json:"count"`
	UniqueIPs   int       `json:"unique_ips"`
	LastSeenAt  time.Time `json:"last_seen_at"`
	Toggleable  bool      `json:"toggleable"`
	Category    string    `json:"category,omitempty"`
	Description string    `json:"description,omitempty"`
}

// AdvisorReport summarizes the last 24 hours of detect-only findings and whether
// the site is ready to switch to enforce mode without known false positives.
type AdvisorReport struct {
	Mode           string             `json:"mode"`
	WindowHours    int                `json:"window_hours"`
	DetectedTotal  int                `json:"detected_total"`
	ReadyToEnforce bool               `json:"ready_to_enforce"`
	Summary        string             `json:"summary"`
	Candidates     []AdvisorCandidate `json:"candidates"`
}

func buildAdvisorReport(active Policy, hits []Hit, events []Event, catalog []RuleInfo, now time.Time) AdvisorReport {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	cutoff := now.Add(-eventTTL)
	ruleByID := make(map[int]RuleInfo, len(catalog))
	for _, info := range catalog {
		ruleByID[info.ID] = info
	}
	hitByReq := make(map[string]Hit, len(hits))
	for _, h := range hits {
		if h.RequestID != "" {
			hitByReq[h.RequestID] = h
		}
	}

	type key struct {
		ruleID int
		method string
		route  string
	}
	type agg struct {
		candidate AdvisorCandidate
		ips       map[string]struct{}
	}
	grouped := map[key]*agg{}
	seenReqRule := map[string]struct{}{}
	detectedTotal := 0

	record := func(ruleID int, method, route, ip, reqID string, ts time.Time) {
		if ruleID <= 0 || ts.Before(cutoff) {
			return
		}
		if reqID != "" {
			dedupe := fmt.Sprintf("%s:%d", reqID, ruleID)
			if _, ok := seenReqRule[dedupe]; ok {
				return
			}
			seenReqRule[dedupe] = struct{}{}
		}
		method = strings.ToUpper(strings.TrimSpace(method))
		if method == "" {
			method = "GET"
		}
		route = canonicalAdvisorRoute(route)
		k := key{ruleID: ruleID, method: method, route: route}
		entry, ok := grouped[k]
		if !ok {
			info := ruleByID[ruleID]
			entry = &agg{
				candidate: AdvisorCandidate{
					RuleID:      ruleID,
					Method:      method,
					Route:       route,
					LastSeenAt:  ts,
					Toggleable:  info.Toggleable,
					Category:    info.Category,
					Description: info.Description,
				},
				ips: map[string]struct{}{},
			}
			grouped[k] = entry
		}
		entry.candidate.Count++
		detectedTotal++
		if ip != "" {
			entry.ips[ip] = struct{}{}
		}
		if ts.After(entry.candidate.LastSeenAt) {
			entry.candidate.LastSeenAt = ts
		}
	}

	for _, ev := range events {
		if ev.Action != "detected" || ev.RuleID <= 0 {
			continue
		}
		method := "GET"
		route := ev.Route
		ip := ""
		if h, ok := hitByReq[ev.RequestID]; ok {
			if h.Method != "" {
				method = h.Method
			}
			if h.Route != "" {
				route = h.Route
			}
			ip = h.IP
		}
		record(ev.RuleID, method, route, ip, ev.RequestID, ev.Time)
	}
	for _, h := range hits {
		if h.Action != "detected" {
			continue
		}
		if h.RuleID > 0 {
			record(h.RuleID, h.Method, h.Route, h.IP, h.RequestID, h.Time)
		}
		for _, id := range h.matchedRules {
			record(id, h.Method, h.Route, h.IP, h.RequestID, h.Time)
		}
	}

	candidates := make([]AdvisorCandidate, 0, len(grouped))
	for _, entry := range grouped {
		entry.candidate.UniqueIPs = len(entry.ips)
		candidates = append(candidates, entry.candidate)
	}
	slices.SortFunc(candidates, func(a, b AdvisorCandidate) int {
		if a.Count != b.Count {
			if a.Count > b.Count {
				return -1
			}
			return 1
		}
		if a.RuleID != b.RuleID {
			if a.RuleID < b.RuleID {
				return -1
			}
			return 1
		}
		return strings.Compare(a.Route, b.Route)
	})
	if len(candidates) > 25 {
		candidates = candidates[:25]
	}

	ready := len(candidates) == 0
	summary := "No detect-only matches in the last 24 hours. Policy is ready to switch to enforce."
	if !ready {
		summary = fmt.Sprintf("%d detect-only match(es) across %d rule/route pair(s) in the last 24 hours. Review or exclude false positives before enforcing.", detectedTotal, len(candidates))
	}
	return AdvisorReport{
		Mode:           active.Mode,
		WindowHours:    24,
		DetectedTotal:  detectedTotal,
		ReadyToEnforce: ready,
		Summary:        summary,
		Candidates:     candidates,
	}
}

func canonicalAdvisorRoute(raw string) string {
	raw = strings.TrimSpace(raw)
	if idx := strings.IndexByte(raw, '?'); idx >= 0 {
		raw = raw[:idx]
	}
	if !strings.HasPrefix(raw, "/") {
		return "/"
	}
	cleaned := path.Clean(raw)
	if !routePattern.MatchString(cleaned) {
		return "/"
	}
	return cleaned
}
