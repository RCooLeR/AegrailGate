package gate

import (
	"fmt"
	"slices"
)

// PolicyDiffLine is a single human-readable difference between two policy revisions.
type PolicyDiffLine struct {
	Field  string `json:"field"`
	Before string `json:"before"`
	After  string `json:"after"`
}

func diffPolicies(prev, next Policy) []PolicyDiffLine {
	var diffs []PolicyDiffLine
	if prev.Mode != next.Mode {
		diffs = append(diffs, PolicyDiffLine{Field: "mode", Before: prev.Mode, After: next.Mode})
	}
	prevPL, nextPL := max(1, prev.ParanoiaLevel), max(1, next.ParanoiaLevel)
	if prevPL != nextPL {
		diffs = append(diffs, PolicyDiffLine{Field: "paranoia_level", Before: fmt.Sprintf("PL%d", prevPL), After: fmt.Sprintf("PL%d", nextPL)})
	}
	for _, id := range next.DisabledRules {
		if !slices.Contains(prev.DisabledRules, id) {
			diffs = append(diffs, PolicyDiffLine{Field: "disabled_rules", Before: "enabled", After: fmt.Sprintf("disabled %d", id)})
		}
	}
	for _, id := range prev.DisabledRules {
		if !slices.Contains(next.DisabledRules, id) {
			diffs = append(diffs, PolicyDiffLine{Field: "disabled_rules", Before: fmt.Sprintf("disabled %d", id), After: "enabled"})
		}
	}
	for _, ex := range next.Exceptions {
		if !slices.Contains(prev.Exceptions, ex) {
			diffs = append(diffs, PolicyDiffLine{Field: "exceptions", Before: "—", After: formatExceptionDiff(ex)})
		}
	}
	for _, ex := range prev.Exceptions {
		if !slices.Contains(next.Exceptions, ex) {
			diffs = append(diffs, PolicyDiffLine{Field: "exceptions", Before: formatExceptionDiff(ex), After: "removed"})
		}
	}
	pp, np := effectiveProtection(prev.Protection), effectiveProtection(next.Protection)
	if pp.EnabledRate != np.EnabledRate || pp.RequestsPerMinute != np.RequestsPerMinute {
		diffs = append(diffs, PolicyDiffLine{
			Field:  "rate_limit",
			Before: fmt.Sprintf("enabled=%v rpm=%d", pp.EnabledRate, pp.RequestsPerMinute),
			After:  fmt.Sprintf("enabled=%v rpm=%d", np.EnabledRate, np.RequestsPerMinute),
		})
	}
	if pp.BruteForce != np.BruteForce || pp.LoginFailures != np.LoginFailures || pp.LockoutMinutes != np.LockoutMinutes {
		diffs = append(diffs, PolicyDiffLine{
			Field:  "brute_force",
			Before: fmt.Sprintf("enabled=%v failures=%d lockout=%dm", pp.BruteForce, pp.LoginFailures, pp.LockoutMinutes),
			After:  fmt.Sprintf("enabled=%v failures=%d lockout=%dm", np.BruteForce, np.LoginFailures, np.LockoutMinutes),
		})
	}
	for _, ip := range np.BlockIPs {
		if !slices.Contains(pp.BlockIPs, ip) {
			diffs = append(diffs, PolicyDiffLine{Field: "block_ips", Before: "—", After: "+ " + ip})
		}
	}
	for _, ip := range pp.BlockIPs {
		if !slices.Contains(np.BlockIPs, ip) {
			diffs = append(diffs, PolicyDiffLine{Field: "block_ips", Before: ip, After: "removed"})
		}
	}
	for _, ip := range np.AllowIPs {
		if !slices.Contains(pp.AllowIPs, ip) {
			diffs = append(diffs, PolicyDiffLine{Field: "allow_ips", Before: "—", After: "+ " + ip})
		}
	}
	for _, ip := range pp.AllowIPs {
		if !slices.Contains(np.AllowIPs, ip) {
			diffs = append(diffs, PolicyDiffLine{Field: "allow_ips", Before: ip, After: "removed"})
		}
	}
	return diffs
}

func formatExceptionDiff(ex Exception) string {
	var s string
	if ex.Tag != "" {
		s = fmt.Sprintf("tag %s %s %s", ex.Tag, ex.Method, ex.Route)
	} else {
		s = fmt.Sprintf("rule %d %s %s", ex.RuleID, ex.Method, ex.Route)
	}
	if ex.Match == "prefix" {
		s += " (prefix)"
	}
	if ex.Target != "" {
		s += " [" + ex.Target + "]"
	}
	return s
}
