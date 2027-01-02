package gate

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"mime"
	"net/http"
	"net/url"
	"runtime"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"time"
)

//go:embed admin.html
var adminHTML string

var panel = template.Must(template.New("admin").Funcs(template.FuncMap{
	"utc":           func(t time.Time) string { return t.UTC().Format("2006-01-02 15:04:05") },
	"methods":       func() []string { return []string{"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"} },
	"exceptionTags": AllowedExceptionTags,
	"join":          func(values []string) string { return strings.Join(values, "\n") },
	"link":          func(site, tab string) string { return adminURL(site, tab, nil) },
	"queryFields":   trafficQueryFields,
}).Parse(adminHTML))

type siteView struct {
	ID      string     `json:"id"`
	Active  Revision   `json:"active"`
	History []Revision `json:"history"`
	Events  []Event    `json:"events"`
	// Filled for JSON reads only: the private operator data that the Live traffic
	// and Brute force tabs already show, for adapters that render their own screens.
	Traffic []Hit            `json:"traffic"`
	Blocks  []TemporaryBlock `json:"blocks"`
	Catalog []RuleInfo       `json:"catalog,omitempty"`
	Advisor *AdvisorReport   `json:"advisor,omitempty"`
}
type adminView struct {
	Sites []siteView `json:"sites"`
}

func (s *Store) view(scope string) adminView {
	s.mu.RLock()
	defer s.mu.RUnlock()
	ids := make([]string, 0, len(s.sites))
	for id := range s.sites {
		if scope == "" || scope == id {
			ids = append(ids, id)
		}
	}
	slices.Sort(ids)
	v := adminView{Sites: make([]siteView, 0, len(ids))}
	cutoff := time.Now().Add(-eventTTL)
	for _, id := range ids {
		site := s.sites[id]
		history := slices.Clone(site.history)
		slices.Reverse(history)
		events := make([]Event, 0, len(site.events))
		for i := len(site.events) - 1; i >= 0; i-- {
			if site.events[i].Time.After(cutoff) {
				events = append(events, site.events[i])
			}
		}
		v.Sites = append(v.Sites, siteView{ID: id, Active: history[0], History: history, Events: events})
	}
	return v
}

type changeRequest struct {
	SiteID          string `json:"site_id"`
	ExpectedVersion int64  `json:"expected_version"`
	Action          string `json:"action"`
	Policy          Policy `json:"policy"`
	// IP names the temporary block that action "unblock-temporary" clears.
	IP string `json:"ip,omitempty"`
}

type adminTab struct{ ID, Label string }

var adminTabs = []adminTab{{"overview", "Overview"}, {"rules", "Rules"}, {"access", "Access"}, {"rate", "Rate limiting"}, {"brute", "Brute force"}, {"traffic", "Live traffic"}, {"events", "Rule events"}, {"history", "History"}}

type adminSetting struct{ Name, Value string }

type trafficRow struct {
	Hit
	RuleIDs []int
}

type trafficQueryField struct {
	Name, Value string
	HasValue    bool
}

func trafficQueryFields(target string) []trafficQueryField {
	_, query, _ := strings.Cut(target, "?")
	var fields []trafficQueryField
	for raw := range strings.SplitSeq(query, "&") {
		if raw == "" {
			continue
		}
		name, value, hasValue := strings.Cut(raw, "=")
		name, nameErr := url.QueryUnescape(name)
		value, valueErr := url.QueryUnescape(value)
		if nameErr == nil && valueErr == nil {
			fields = append(fields, trafficQueryField{Name: name, Value: value, HasValue: hasValue})
		}
	}
	return fields
}

type panelView struct {
	adminView
	Current                                                                      siteView
	Draft                                                                        Policy
	Protection                                                                   Protection
	Tab, Message, Error                                                          string
	Tabs                                                                         []adminTab
	Rules                                                                        []RuleInfo
	Categories, Statuses                                                         []string
	Query, Category, Status                                                      string
	EventRequestID                                                               string
	EventTrafficURL                                                              string
	PreviousURL, NextURL                                                         string
	RuleCount, RuleStart, RuleEnd, EnabledCount, DisabledCount                   int
	Traffic                                                                      []trafficRow
	TrafficQuery, TrafficAction, TrafficMethod, TrafficClass, TrafficHTTPStatus  string
	TrafficTotal, BlockedCount                                                   int
	TrafficCapture, TrafficHistoryError                                          bool
	Blocks                                                                       []TemporaryBlock
	AutoRefresh                                                                  bool
	PauseURL, ResumeURL                                                          string
	BodyLimit, ExceptionLimit, EventLimit, HistoryLimit, TrafficLimit, PeerLimit int
	Deployment                                                                   Deployment
	Versions                                                                     []adminSetting
	Native                                                                       bool
	Advisor                                                                      AdvisorReport
	LatestDiff                                                                   []PolicyDiffLine
}

// Admin serves the shared control panel. Adapters must authenticate, authorize
// and check CSRF before calling it. A fixed scope confines every read and write.
func (s *Store) Admin(scope string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		// Native same-origin form navigations need Origin; no-referrer makes it null.
		w.Header().Set("Referrer-Policy", "same-origin")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		ancestors := "'none'"
		if scope != "" {
			ancestors = "'self'"
		}
		w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors "+ancestors)
		if r.Method != http.MethodGet && r.Method != http.MethodHead && r.Method != http.MethodPost {
			w.Header().Set("Allow", "GET, HEAD, POST")
			http.Error(w, "Method not allowed", 405)
			return
		}
		if (r.Method == http.MethodGet || r.Method == http.MethodHead) && (r.URL.Path == "/metrics" || strings.HasSuffix(r.URL.Path, "/metrics")) {
			s.serveMetrics(w, r, scope)
			return
		}
		selected := r.URL.Query().Get("site")
		jsonResponse := strings.Contains(r.Header.Get("Accept"), "application/json")
		message, errorMessage := "", ""
		status := http.StatusOK
		var draft *Policy
		if r.Method == http.MethodPost {
			r.Body = http.MaxBytesReader(w, r.Body, 32<<10)
			change, jsonBody, err := readChange(r)
			jsonResponse = jsonResponse || jsonBody
			if err != nil {
				code := http.StatusBadRequest
				var limit *http.MaxBytesError
				if errors.As(err, &limit) {
					code = 413
				}
				http.Error(w, "Invalid policy request", code)
				return
			}
			selected = change.SiteID
			// Check scope and version before resolving any form action or runtime control.
			current, ok := selectAdminSite(s.view(scope), selected)
			if !ok || selected == "" {
				http.Error(w, "Unknown site", 404)
				return
			}
			if change.ExpectedVersion != current.Active.Version {
				http.Error(w, errConflict.Error(), 409)
				return
			}
			if !jsonBody {
				change.Policy, change.Action, err = s.mergeAdminForm(current.Active.Policy, r.PostForm)
			}
			if err == nil {
				if change.Action == "unblock-temporary" {
					ip := change.IP
					if !jsonBody {
						ip = r.PostForm.Get("ip")
					}
					err = s.unblock(selected, change.ExpectedVersion, ip)
				} else {
					err = s.change(selected, change.ExpectedVersion, change.Action, change.Policy)
				}
			}
			if err != nil {
				status = 422
				switch {
				case errors.Is(err, errConflict):
					status = 409
				case errors.Is(err, errStorage), errors.Is(err, errNativeActivation):
					status = 503
				case errors.Is(err, errSite):
					status = 404
				}
				if jsonResponse {
					http.Error(w, err.Error(), status)
					return
				}
				errorMessage = err.Error()
				draft = &change.Policy
			} else if change.Action == "validate" {
				draft = &change.Policy
				message = "Validation passed. Apply to activate this policy."
			} else if !jsonResponse {
				http.Redirect(w, r, adminURL(selected, adminTabID(r.URL.Query().Get("tab")), r.URL.Query()), 303)
				return
			}
		}
		v := s.view(scope)
		current, ok := selectAdminSite(v, selected)
		if !ok {
			http.NotFound(w, r)
			return
		}
		if (r.Method == http.MethodGet || r.Method == http.MethodHead) && r.URL.Query().Get("export") == "1" {
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="aegrail-gate-%s-rev%d.json"`, current.ID, current.Active.Version))
			if r.Method != http.MethodHead {
				enc := json.NewEncoder(w)
				enc.SetIndent("", "  ")
				_ = enc.Encode(current.Active.Policy)
			}
			return
		}
		if jsonResponse {
			native := s.native != nil
			for i := range v.Sites {
				v.Sites[i].Traffic, v.Sites[i].Blocks = s.traffic(v.Sites[i].ID), s.blocks(v.Sites[i].ID)
				v.Sites[i].Catalog = ruleCatalog(v.Sites[i].Active.Policy, s.demo, native)
				adv := buildAdvisorReport(v.Sites[i].Active.Policy, v.Sites[i].Traffic, v.Sites[i].Events, v.Sites[i].Catalog, time.Now().UTC())
				v.Sites[i].Advisor = &adv
			}
			w.Header().Set("Content-Type", "application/json")
			if r.Method != http.MethodHead {
				_ = json.NewEncoder(w).Encode(v)
			}
			return
		}
		if draft == nil {
			draft = &current.Active.Policy
		}
		data := s.makePanel(v, current, *draft, r)
		data.Message, data.Error = message, errorMessage
		var output bytes.Buffer
		if err := panel.Execute(&output, data); err != nil {
			http.Error(w, "Control panel unavailable", 500)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(status)
		if r.Method != http.MethodHead {
			_, _ = w.Write(output.Bytes())
		}
	})
}

func selectAdminSite(v adminView, id string) (siteView, bool) {
	if id == "" && len(v.Sites) > 0 {
		return v.Sites[0], true
	}
	for _, site := range v.Sites {
		if site.ID == id {
			return site, true
		}
	}
	return siteView{}, false
}
func adminTabID(value string) string {
	for _, tab := range adminTabs {
		if tab.ID == value {
			return value
		}
	}
	return "overview"
}
func adminURL(site, tab string, query url.Values) string {
	values := url.Values{"site": {site}, "tab": {tab}}
	for _, key := range []string{"q", "category", "status", "page", "live", "ip", "action_filter", "method_filter", "class_filter", "status_filter"} {
		if value := query.Get(key); value != "" {
			values.Set(key, value)
		}
	}
	return "?" + values.Encode()
}

func (s *Store) makePanel(v adminView, current siteView, draft Policy, r *http.Request) panelView {
	q := r.URL.Query()
	native := s.native != nil
	data := panelView{adminView: v, Current: current, Draft: draft, Protection: effectiveProtection(draft.Protection), Tab: adminTabID(q.Get("tab")), Tabs: adminTabs, Query: q.Get("q"), Category: q.Get("category"), Status: q.Get("status"), BodyLimit: int(current.Active.Policy.Protection.SiteBodyLimit()), ExceptionLimit: maxExceptions, EventLimit: maxEvents, HistoryLimit: maxHistory, TrafficLimit: maxHits, PeerLimit: maxGuardPeers, Deployment: s.deployment(current.ID), Versions: adminVersions(native), Native: native}
	allRules := ruleCatalog(current.Active.Policy, s.demo, native)
	data.EventRequestID = q.Get("request_id")
	categories, statuses := map[string]bool{}, map[string]bool{}
	for _, rule := range allRules {
		categories[rule.Category], statuses[rule.Status] = true, true
		if rule.Status == "disabled" {
			data.DisabledCount++
		} else if rule.Status == "enabled" || rule.Status == "detect-only" {
			data.EnabledCount++
		}
		needle := strings.ToLower(data.Query)
		if data.Category != "" && rule.Category != data.Category || data.Status != "" && rule.Status != data.Status {
			continue
		}
		if needle != "" && !strings.Contains(strings.ToLower(fmt.Sprintf("%d %s %s %s", rule.ID, rule.Category, rule.Description, rule.Source)), needle) {
			continue
		}
		data.Rules = append(data.Rules, rule)
	}
	for category := range categories {
		data.Categories = append(data.Categories, category)
	}
	slices.Sort(data.Categories)
	for status := range statuses {
		data.Statuses = append(data.Statuses, status)
	}
	slices.Sort(data.Statuses)
	data.RuleCount = len(data.Rules)
	page, _ := strconv.Atoi(q.Get("page"))
	if page < 1 {
		page = 1
	}
	last := max(1, (data.RuleCount+39)/40)
	if page > last {
		page = last
	}
	start := min((page-1)*40, data.RuleCount)
	end := min(start+40, data.RuleCount)
	data.RuleStart, data.RuleEnd = start+1, end
	if data.RuleCount == 0 {
		data.RuleStart = 0
	}
	data.Rules = data.Rules[start:end]
	pageQuery := q.Clone()
	if page > 1 {
		pageQuery.Set("page", strconv.Itoa(page-1))
		data.PreviousURL = adminURL(current.ID, "rules", pageQuery)
	}
	if page < last {
		pageQuery.Set("page", strconv.Itoa(page+1))
		data.NextURL = adminURL(current.ID, "rules", pageQuery)
	}
	hits := s.traffic(current.ID)
	data.TrafficTotal = len(hits)
	data.TrafficQuery, data.TrafficAction, data.TrafficMethod, data.TrafficClass, data.TrafficHTTPStatus = q.Get("ip"), q.Get("action_filter"), q.Get("method_filter"), q.Get("class_filter"), q.Get("status_filter")
	needle := strings.ToLower(data.TrafficQuery)
	rulesByRequest := make(map[string][]int)
	for _, event := range current.Events {
		if event.RequestID != "" && event.RuleID > 0 {
			rulesByRequest[event.RequestID] = append(rulesByRequest[event.RequestID], event.RuleID)
		}
	}
	for _, hit := range hits {
		if data.Tab == "events" && data.EventRequestID != "" && hit.RequestID == data.EventRequestID {
			data.EventTrafficURL = adminURL(current.ID, "traffic", url.Values{"ip": {hit.RequestID}, "live": {"0"}})
		}
		if hit.Action == "blocked" || hit.Action == "rejected" {
			data.BlockedCount++
		}
		if needle != "" && !strings.Contains(strings.ToLower(hit.IP+" "+hit.Route+" "+hit.RequestID+" "+hit.Target), needle) {
			continue
		}
		if data.TrafficAction != "" && hit.Action != data.TrafficAction || data.TrafficMethod != "" && hit.Method != data.TrafficMethod {
			continue
		}
		if data.TrafficHTTPStatus != "" && strconv.Itoa(hit.Status) != data.TrafficHTTPStatus {
			continue
		}
		if data.TrafficClass != "" && hit.Class != data.TrafficClass {
			continue
		}
		ids := slices.Concat(hit.matchedRules, rulesByRequest[hit.RequestID])
		if hit.RuleID > 0 {
			ids = append(ids, hit.RuleID)
		}
		slices.Sort(ids)
		data.Traffic = append(data.Traffic, trafficRow{Hit: hit, RuleIDs: slices.Compact(ids)})
	}
	data.Blocks = s.blocks(current.ID)
	data.Advisor = buildAdvisorReport(current.Active.Policy, hits, current.Events, allRules, time.Now().UTC())
	if len(current.History) > 1 {
		data.LatestDiff = diffPolicies(current.History[1].Policy, current.History[0].Policy)
	}
	if data.Tab == "traffic" {
		if st := s.siteState(current.ID); st != nil {
			data.TrafficCapture = st.captureTargets.Load()
		}
		data.TrafficHistoryError = s.RequestHistoryError(current.ID) != nil
	}
	data.AutoRefresh = data.Tab == "traffic" && q.Get("live") != "0" && r.Method == http.MethodGet
	liveQuery := q.Clone()
	liveQuery.Set("live", "0")
	data.PauseURL = adminURL(current.ID, "traffic", liveQuery)
	liveQuery.Set("live", "1")
	data.ResumeURL = adminURL(current.ID, "traffic", liveQuery)
	return data
}

// Form submissions edit only their own section. Start with a private copy of
// the active policy so a mode or detector change cannot erase access settings.
func (s *Store) mergeAdminForm(active Policy, f url.Values) (Policy, string, error) {
	p := cloneAdminPolicy(active)
	p.SchemaVersion = 2
	action, section := f.Get("action"), f.Get("section")
	protection := effectiveProtection(p.Protection)
	fail := func(err error) (Policy, string, error) { return p, action, err }
	number := func(name string) (int, error) {
		n, err := strconv.Atoi(f.Get(name))
		if err != nil {
			return 0, fmt.Errorf("invalid %s", strings.ReplaceAll(name, "_", " "))
		}
		return n, nil
	}
	switch section {
	case "", "overview":
		switch action {
		case "recommended":
			p.Mode = "enforce"
			p.ParanoiaLevel = 1
			p.DisabledRules = nil
			protection.EnabledRate, protection.BruteForce, protection.WordPressProbes = true, true, true
			p.Protection = &protection
			action = "apply"
		case "enforce":
			p.Mode = "enforce"
			action = "apply"
		case "exclude-advisor":
			id, err := number("rule_id")
			if err != nil {
				return fail(err)
			}
			ex := Exception{
				RuleID: id,
				Route:  strings.TrimSpace(f.Get("route")),
				Method: strings.ToUpper(strings.TrimSpace(f.Get("method"))),
				Match:  strings.TrimSpace(f.Get("match")),
				Target: strings.TrimSpace(f.Get("target")),
			}
			if !slices.Contains(p.Exceptions, ex) {
				p.Exceptions = append(p.Exceptions, ex)
			}
			action = "apply"
		case "rollback":
			return p, action, nil
		case "validate", "apply":
			if f.Has("mode") {
				p.Mode = f.Get("mode")
			}
			if f.Has("paranoia_level") {
				n, err := number("paranoia_level")
				if err != nil {
					return fail(err)
				}
				p.ParanoiaLevel = n
			}
			if f.Has("rule_id") || f.Has("tag") {
				exceptions, err := formExceptions(f)
				if err != nil {
					return fail(err)
				}
				p.Exceptions = exceptions
			}
		default:
			return fail(errors.New("unknown settings action"))
		}
	case "rules":
		id, err := number("rule_id")
		if err != nil {
			return fail(err)
		}
		eligible := false
		for _, rule := range ruleCatalog(p, s.demo, s.native != nil) {
			if rule.ID == id && rule.Toggleable {
				eligible = true
				break
			}
		}
		if !eligible {
			return fail(errors.New("this rule cannot be disabled; use its dedicated controls"))
		}
		switch action {
		case "disable-rule":
			if !slices.Contains(p.DisabledRules, id) {
				p.DisabledRules = append(p.DisabledRules, id)
			}
		case "enable-rule":
			p.DisabledRules = slices.DeleteFunc(p.DisabledRules, func(value int) bool { return value == id })
		default:
			return fail(errors.New("unknown rule action"))
		}
		action = "apply"
	case "access":
		switch action {
		case "add-block":
			if !slices.Contains(protection.BlockIPs, f.Get("ip")) {
				protection.BlockIPs = append(protection.BlockIPs, f.Get("ip"))
			}
			action = "apply"
		case "remove-block":
			protection.BlockIPs = slices.DeleteFunc(protection.BlockIPs, func(value string) bool { return value == f.Get("ip") })
			action = "apply"
		case "unblock-temporary":
			return p, action, nil
		case "validate", "apply":
			protection.AllowIPs = formLines(f.Get("allow_ips"))
			protection.BlockIPs = formLines(f.Get("block_ips"))
		default:
			return fail(errors.New("unknown access action"))
		}
		p.Protection = &protection
	case "exceptions":
		if action != "apply" && action != "validate" {
			return fail(errors.New("unknown exceptions action"))
		}
		exceptions, err := formExceptions(f)
		if err != nil {
			return fail(err)
		}
		p.Exceptions = exceptions
	case "rate":
		if action != "apply" && action != "validate" {
			return fail(errors.New("unknown rate action"))
		}
		protection.EnabledRate = f.Get("rate_enabled") == "on"
		n, err := number("requests_per_minute")
		if err != nil {
			return fail(err)
		}
		protection.RequestsPerMinute = n
		n, err = number("not_found_per_minute")
		if err != nil {
			return fail(err)
		}
		protection.NotFoundPerMinute = n
		for name, target := range map[string]*int{
			"crawler_requests_per_minute":  &protection.CrawlerRequestsPerMinute,
			"crawler_not_found_per_minute": &protection.CrawlerNotFoundPerMinute,
			"rate_cooldown_minutes":        &protection.RateCooldownMinutes,
		} {
			if f.Has(name) {
				n, err := number(name)
				if err != nil {
					return fail(err)
				}
				*target = n
			}
		}
		if f.Has("verify_crawlers_present") {
			protection.VerifyCrawlers = f.Get("verify_crawlers") == "on"
		}
		protection.Ignore404 = formLines(f.Get("ignore_404"))
		p.Protection = &protection
	case "brute":
		if action != "apply" && action != "validate" {
			return fail(errors.New("unknown login action"))
		}
		protection.BruteForce = f.Get("brute_force") == "on"
		protection.WordPressProbes = f.Get("wordpress_probes") == "on"
		for name, target := range map[string]*int{"login_failures": &protection.LoginFailures, "reset_attempts": &protection.ResetAttempts, "window_minutes": &protection.WindowMinutes, "lockout_minutes": &protection.LockoutMinutes} {
			n, err := number(name)
			if err != nil {
				return fail(err)
			}
			*target = n
		}
		protection.LoginPaths = formLines(f.Get("login_paths"))
		protection.ResetPaths = formLines(f.Get("reset_paths"))
		p.Protection = &protection
	case "traffic-history":
		if action != "apply" && action != "validate" {
			return fail(errors.New("unknown request history action"))
		}
		protection.HistoryQueryKeys = formLines(f.Get("history_query_keys"))
		p.Protection = &protection
	case "history":
		switch action {
		case "rollback":
			return p, action, nil
		case "import-policy":
			raw := strings.TrimSpace(f.Get("policy_json"))
			if raw == "" {
				return fail(errors.New("paste a policy JSON document to import"))
			}
			var imported Policy
			if err := decodeStrict(strings.NewReader(raw), &imported); err != nil {
				return fail(errors.New("invalid policy JSON document"))
			}
			return imported, "apply", nil
		default:
			return fail(errors.New("unknown history action"))
		}
	default:
		return fail(errors.New("unknown settings section"))
	}
	return p, action, nil
}

func cloneAdminPolicy(p Policy) Policy {
	p.Exceptions = slices.Clone(p.Exceptions)
	p.DisabledRules = slices.Clone(p.DisabledRules)
	if p.Protection != nil {
		v := *p.Protection
		v.AllowIPs = slices.Clone(v.AllowIPs)
		v.BlockIPs = slices.Clone(v.BlockIPs)
		v.LoginPaths = slices.Clone(v.LoginPaths)
		v.ResetPaths = slices.Clone(v.ResetPaths)
		v.Ignore404 = slices.Clone(v.Ignore404)
		v.HistoryQueryKeys = slices.Clone(v.HistoryQueryKeys)
		v.RouteRates = slices.Clone(v.RouteRates)
		v.RouteBodyLimits = slices.Clone(v.RouteBodyLimits)
		v.TrustedMonitorCIDRs = slices.Clone(v.TrustedMonitorCIDRs)
		p.Protection = &v
	}
	return p
}
func formLines(text string) []string {
	var values []string
	for _, line := range strings.Split(text, "\n") {
		if value := strings.TrimSpace(line); value != "" {
			values = append(values, value)
		}
	}
	return values
}
func formExceptions(f url.Values) ([]Exception, error) {
	ids, tags, routes, methods := f["rule_id"], f["tag"], f["route"], f["method"]
	matches, targets := f["match"], f["target"]
	if len(ids) != len(routes) || len(routes) != len(methods) || (len(tags) != 0 && len(tags) != len(routes)) || len(ids) > maxExceptions+1 {
		return nil, errors.New("invalid exception rows")
	}
	result := []Exception{}
	for i, rawID := range ids {
		id := strings.TrimSpace(rawID)
		tag := ""
		if i < len(tags) {
			tag = strings.TrimSpace(tags[i])
		}
		if slices.Contains(f["remove"], strconv.Itoa(i)) || (id == "" && tag == "" && strings.TrimSpace(routes[i]) == "") {
			continue
		}
		var number int
		if id != "" {
			var err error
			number, err = strconv.Atoi(id)
			if err != nil {
				return nil, errors.New("invalid exception rule ID")
			}
		}
		ex := Exception{RuleID: number, Tag: tag, Route: strings.TrimSpace(routes[i]), Method: methods[i]}
		if i < len(matches) {
			ex.Match = strings.TrimSpace(matches[i])
		}
		if i < len(targets) {
			ex.Target = strings.TrimSpace(targets[i])
		}
		result = append(result, ex)
	}
	return result, nil
}
func readChange(r *http.Request) (changeRequest, bool, error) {
	var change changeRequest
	typ, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if typ == "application/json" {
		err := decodeStrict(r.Body, &change)
		return change, true, err
	}
	if typ != "application/x-www-form-urlencoded" {
		return change, false, errors.New("unsupported media type")
	}
	if err := r.ParseForm(); err != nil {
		return change, false, err
	}
	change.SiteID, change.Action = r.PostForm.Get("site_id"), r.PostForm.Get("action")
	var err error
	change.ExpectedVersion, err = strconv.ParseInt(r.PostForm.Get("expected_version"), 10, 64)
	return change, false, err
}

func adminVersions(native bool) []adminSetting {
	runtimeName := "Go runtime"
	if native {
		runtimeName = "Helper Go runtime"
	}
	values := []adminSetting{{runtimeName, runtime.Version()}}
	if info, ok := debug.ReadBuildInfo(); ok {
		for _, dependency := range info.Deps {
			switch dependency.Path {
			case "github.com/corazawaf/coraza/v3", "github.com/corazawaf/coraza-coreruleset/crs/v4", "github.com/corazawaf/coraza-coreruleset/coraza/v3":
				values = append(values, adminSetting{dependency.Path, dependency.Version})
			}
		}
	}
	return values
}
