package gate

import (
	"bytes"
	"compress/gzip"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	corazaconf "github.com/corazawaf/coraza-coreruleset/coraza/v3"
	coreruleset "github.com/corazawaf/coraza-coreruleset/crs/v4"
	"github.com/corazawaf/coraza/v3"
	"github.com/jcchavezs/mergefs"
)

const (
	maxRequestBody               = 1 << 20
	DemoRuleID                   = 100001
	defaultInspectionConcurrency = 64
	defaultInFlightBodyBudget    = 64 << 20 // 64 MiB across concurrent body reads
	inspectionWaitTimeout        = 50 * time.Millisecond
)

// Coraza joins include names with OS separators; embedded fs paths use slashes.
type ruleFS struct{ fs.FS }

func (f ruleFS) Open(name string) (fs.File, error) {
	return f.FS.Open(strings.ReplaceAll(name, `\`, "/"))
}
func (f ruleFS) ReadFile(name string) ([]byte, error) {
	return fs.ReadFile(f.FS, strings.ReplaceAll(name, `\`, "/"))
}

type exceptionScope struct {
	index  int
	method string
	route  string
	prefix bool
}

type corazaEngine struct {
	base              coraza.WAF
	exact             map[string]int
	prefixes          []exceptionScope
	mode              string
	protection        *Protection
	active            chan struct{}
	inFlightBodyBytes atomic.Int64
	detectors         map[int]bool
}

func (e *corazaEngine) tryReserveBodyBytes(n int64) bool {
	if n <= 0 {
		return true
	}
	budget := int64(defaultInFlightBodyBudget)
	if n > budget {
		budget = n
	}
	for {
		cur := e.inFlightBodyBytes.Load()
		if cur+n > budget {
			return false
		}
		if e.inFlightBodyBytes.CompareAndSwap(cur, cur+n) {
			return true
		}
	}
}

func (e *corazaEngine) releaseBodyBytes(n int64) {
	if n > 0 {
		e.inFlightBodyBytes.Add(-n)
	}
}

func compilePolicy(p Policy) (engine, error)     { return buildEngine(p, false) }
func compileDemoPolicy(p Policy) (engine, error) { return buildEngine(p, true) }

func buildEngine(p Policy, demo bool) (engine, error) {
	eligible := eligibleRuleIDs()
	level := p.ParanoiaLevel
	if level == 0 {
		level = 1
	}
	if level < 1 || level > 4 {
		return nil, fmt.Errorf("paranoia level must be between 1 and 4")
	}
	for _, id := range p.DisabledRules {
		if !eligible[id] && !(demo && id == DemoRuleID) {
			return nil, fmt.Errorf("rule cannot be disabled")
		}
	}
	type scopeKey struct {
		method string
		route  string
		prefix bool
	}
	groups := map[scopeKey][]Exception{}
	var order []scopeKey
	for _, ex := range p.Exceptions {
		// Never remove CRS setup, anomaly evaluation, or inbound blocking rules.
		if ex.Tag != "" {
			if !AllowedExceptionTag(ex.Tag) {
				return nil, fmt.Errorf("tag cannot be excluded")
			}
		} else if !eligible[ex.RuleID] && !(demo && ex.RuleID == DemoRuleID) {
			return nil, fmt.Errorf("rule cannot be excluded")
		}
		k := scopeKey{method: ex.Method, route: ex.Route, prefix: ex.Match == "prefix"}
		if _, exists := groups[k]; !exists {
			order = append(order, k)
		}
		groups[k] = append(groups[k], ex)
	}
	exactScopes := map[string]int{}
	var prefixScopes []exceptionScope
	maxBody := int64(maxRequestBody)
	maxArgs := 0
	if p.Protection != nil {
		if p.Protection.MaxBodyBytes > maxBody {
			maxBody = p.Protection.MaxBodyBytes
		}
		if p.Protection.MaxArguments > maxArgs {
			maxArgs = p.Protection.MaxArguments
		}
		for _, rb := range p.Protection.RouteBodyLimits {
			if rb.MaxBodyBytes > maxBody {
				maxBody = rb.MaxBodyBytes
			}
		}
	}
	argsLimit := EffectiveArgumentsLimit(maxArgs)
	makeWAF := func() (coraza.WAF, error) {
		directives := fmt.Sprintf("SecRuleEngine On\nSecAuditEngine Off\nSecDebugLogLevel 0\nSecArgumentsLimit %d\nSecRequestBodyAccess On\nSecRequestBodyLimit %d\nSecRequestBodyNoFilesLimit %d\nSecRequestBodyInMemoryLimit %d\nSecRequestBodyLimitAction Reject\nSecResponseBodyAccess Off\nSecRuleRemoveById 200004\n", argsLimit, maxBody, maxBody, min(maxBody, int64(maxRequestBody)))
		if p.Mode == "detect-only" {
			directives += "SecRuleUpdateActionById 200005 \"pass\"\n"
		}
		cfg := coraza.NewWAFConfig().WithRootFS(ruleFS{mergefs.Merge(coreruleset.FS, corazaconf.FS)}).WithDirectivesFromFile("@coraza.conf-recommended").WithDirectives(directives).WithDirectivesFromFile("@crs-setup.conf.example")
		cfg = cfg.WithDirectives(fmt.Sprintf(`SecAction "id:1100000,phase:1,pass,nolog,setvar:'tx.blocking_paranoia_level=%d',setvar:'tx.detection_paranoia_level=%d',%s"`, level, level, CRSBaselineInitActions()))
		cfg = cfg.WithDirectives(CRSBaselinePreCRSDirectives())
		for i, k := range order {
			index := i + 1
			if k.prefix {
				prefixScopes = append(prefixScopes, exceptionScope{index: index, method: k.method, route: k.route, prefix: true})
			} else {
				exactScopes[k.method+" "+k.route] = index
			}
			actions := fmt.Sprintf("id:%d,phase:1,pass,nolog", 1100000+index)
			for _, ex := range groups[k] {
				actions += "," + FormatCorazaExceptionCTL(ex)
			}
			cfg = cfg.WithDirectives(fmt.Sprintf(`SecRule REQUEST_HEADERS:X-AegrailGate-Internal-Scope "@contains ,%d," "%s"`, index, actions))
		}
		// Re-declare rule 200004 after per-route exception scopes so route-scoped
		// ctl:ruleRemoveById=200004 and site-wide DisabledRules both take effect.
		// Rule 1190026 clears phase-2 rule 200005 if phase-1 already set
		// ARGUMENTS_LIMIT_REACHED and survived (excluded, disabled, or detect-only),
		// since Coraza shares one ARGUMENTS_LIMIT_REACHED flag across both phases.
		argAction := "deny,status:400"
		if p.Mode == "detect-only" {
			argAction = "pass"
		}
		cfg = cfg.WithDirectives(fmt.Sprintf(`SecRule ARGUMENTS_LIMIT_REACHED "@eq 1" "id:200004,phase:1,t:none,%s,nolog,msg:'Argument limit reached; request rejected (GET/PATH args)'"
SecRule ARGUMENTS_LIMIT_REACHED "@eq 1" "id:1190026,phase:1,t:none,pass,nolog,ctl:ruleRemoveById=200005"`, argAction))
		rules, err := fs.Glob(coreruleset.FS, "@owasp_crs/REQUEST-*.conf")
		if err != nil {
			return nil, fmt.Errorf("list bundled CRS request rules: %w", err)
		}
		for _, name := range rules {
			cfg = cfg.WithDirectivesFromFile(name)
		}
		cfg = cfg.WithDirectives("SecRuleRemoveById 905100-905110\n" + CRSBaselinePostDirectives())
		if demo {
			cfg = cfg.WithDirectives(`SecRule REQUEST_HEADERS:X-AegrailGate-Demo "@streq marker" "id:100001,phase:1,deny,status:403,nolog"`)
		}
		for _, id := range p.DisabledRules {
			cfg = cfg.WithDirectives("SecRuleRemoveById " + strconv.Itoa(id))
		}
		return coraza.NewWAF(cfg)
	}
	base, err := makeWAF()
	if err != nil {
		return nil, fmt.Errorf("compile bundled rules: %w", err)
	}
	if demo {
		eligible[DemoRuleID] = true
	}
	var protCopy *Protection
	if p.Protection != nil {
		cp := *p.Protection
		cp.RouteBodyLimits = append([]RouteBodyLimit(nil), p.Protection.RouteBodyLimits...)
		protCopy = &cp
	}
	e := &corazaEngine{base: base, exact: exactScopes, prefixes: prefixScopes, mode: p.Mode, protection: protCopy, active: make(chan struct{}, defaultInspectionConcurrency), detectors: eligible}
	return e, nil
}

func (e *corazaEngine) matchedScopes(method, escapedPath string) string {
	var matched []string
	if idx := e.exact[method+" "+escapedPath]; idx != 0 {
		matched = append(matched, strconv.Itoa(idx))
	}
	for _, sc := range e.prefixes {
		if sc.method != method {
			continue
		}
		trimmed := strings.TrimSuffix(sc.route, "/")
		if sc.route == "/" || escapedPath == trimmed || strings.HasPrefix(escapedPath, trimmed+"/") {
			matched = append(matched, strconv.Itoa(sc.index))
		}
	}
	if len(matched) == 0 {
		return ""
	}
	return "," + strings.Join(matched, ",") + ","
}

func (e *corazaEngine) serve(siteID string, next http.Handler, w http.ResponseWriter, r *http.Request, emit func(Event)) {
	requestID := gateRequestID(r)
	r.Header.Set("X-Request-ID", requestID)
	r.Header.Del("X-AegrailGate-Internal-Scope")
	w.Header().Set("X-Request-ID", requestID)
	route := "site"
	waf := e.base
	scopeHeader := e.matchedScopes(r.Method, r.URL.EscapedPath())
	if scopeHeader != "" {
		route = "exception-route"
	}
	event := func(id int, action string) {
		emit(Event{Time: time.Now().UTC(), SiteID: siteID, Route: route, RuleID: id, Action: action, RequestID: requestID})
	}
	reject := func(code int) { event(0, "rejected"); http.Error(w, http.StatusText(code), code) }
	decompressGzip := e.protection != nil && e.protection.DecompressGzip
	upgradeHeaders := r.Header.Values("Upgrade")
	contentEncoding := strings.TrimSpace(r.Header.Get("Content-Encoding"))
	unsupportedUpgrade := len(upgradeHeaders) > 1 || (len(upgradeHeaders) == 1 && !strings.EqualFold(strings.TrimSpace(upgradeHeaders[0]), "websocket"))
	unsupportedEncoding := contentEncoding != "" && !(decompressGzip && strings.EqualFold(contentEncoding, "gzip"))
	if r.Method == http.MethodConnect || r.ProtoMajor < 1 || r.ProtoMajor > 3 || unsupportedUpgrade || unsupportedEncoding || len(r.Trailer) > 0 {
		reject(http.StatusUnsupportedMediaType)
		return
	}
	bodyLimit := effectiveMaxBodyBytes(e.protection, r.URL.Path)
	if r.ContentLength > bodyLimit {
		reject(http.StatusRequestEntityTooLarge)
		return
	}
	// Read the bounded body before acquiring a Coraza inspection slot so slow
	// clients cannot starve inspection concurrency for other visitors, while
	// bounding total concurrent buffered body memory across requests.
	var body []byte
	var inspectBody []byte
	decompressedGzip := false
	var reservedBytes int64
	defer func() {
		if reservedBytes > 0 {
			e.releaseBodyBytes(reservedBytes)
		}
	}()
	if r.Body != nil && r.Body != http.NoBody {
		initialReserve := bodyLimit
		if r.ContentLength > 0 && r.ContentLength < bodyLimit {
			initialReserve = r.ContentLength
		}
		if !e.tryReserveBodyBytes(initialReserve) {
			reject(http.StatusServiceUnavailable)
			return
		}
		reservedBytes += initialReserve
		rc := http.NewResponseController(w)
		// A real server must expose read deadlines, including through Unwrap wrappers.
		readTimeout := 5 * time.Second
		if bodyLimit > maxRequestBody {
			readTimeout = min(readTimeout+time.Duration(bodyLimit>>20)*time.Second, 5*time.Minute)
		}
		if err := rc.SetReadDeadline(time.Now().Add(readTimeout)); err != nil {
			reject(http.StatusServiceUnavailable)
			return
		}
		var err error
		body, err = io.ReadAll(io.LimitReader(r.Body, bodyLimit+1))
		_ = r.Body.Close()
		_ = rc.SetReadDeadline(time.Time{})
		if err != nil {
			reject(http.StatusBadRequest)
			return
		}
		if int64(len(body)) > bodyLimit {
			reject(http.StatusRequestEntityTooLarge)
			return
		}
		if delta := initialReserve - int64(len(body)); delta > 0 {
			e.releaseBodyBytes(delta)
			reservedBytes -= delta
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
		inspectBody = body
		if decompressGzip && strings.EqualFold(contentEncoding, "gzip") && len(body) > 0 {
			if !e.tryReserveBodyBytes(bodyLimit) {
				reject(http.StatusServiceUnavailable)
				return
			}
			reservedBytes += bodyLimit
			gz, gzErr := gzip.NewReader(bytes.NewReader(body))
			if gzErr != nil {
				reject(http.StatusBadRequest)
				return
			}
			decompressed, decErr := io.ReadAll(io.LimitReader(gz, bodyLimit+1))
			_ = gz.Close()
			if decErr != nil {
				reject(http.StatusBadRequest)
				return
			}
			if int64(len(decompressed)) > bodyLimit {
				reject(http.StatusRequestEntityTooLarge)
				return
			}
			if delta := bodyLimit - int64(len(decompressed)); delta > 0 {
				e.releaseBodyBytes(delta)
				reservedBytes -= delta
			}
			inspectBody = decompressed
			decompressedGzip = true
		}
	}
	acquired := false
	select {
	case e.active <- struct{}{}:
		acquired = true
	default:
		timer := time.NewTimer(inspectionWaitTimeout)
		select {
		case e.active <- struct{}{}:
			timer.Stop()
			acquired = true
		case <-timer.C:
			emit(Event{Time: time.Now().UTC(), SiteID: siteID, Route: "site", Action: "rejected", RequestID: requestID})
			http.Error(w, "Service Unavailable", http.StatusServiceUnavailable)
			return
		case <-r.Context().Done():
			timer.Stop()
			emit(Event{Time: time.Now().UTC(), SiteID: siteID, Route: "site", Action: "rejected", RequestID: requestID})
			http.Error(w, "Service Unavailable", http.StatusServiceUnavailable)
			return
		}
	}
	defer func() {
		if acquired {
			<-e.active
		}
	}()
	tx := waf.NewTransaction()
	defer func() {
		if tx != nil {
			_ = tx.Close()
		}
	}()
	client, port, _ := net.SplitHostPort(r.RemoteAddr)
	clientPort, _ := strconv.Atoi(port)
	server, serverPort := "", 0
	if addr, ok := r.Context().Value(http.LocalAddrContextKey).(net.Addr); ok {
		var p string
		server, p, _ = net.SplitHostPort(addr.String())
		serverPort, _ = strconv.Atoi(p)
	}
	tx.ProcessConnection(client, clientPort, server, serverPort)
	tx.ProcessURI(r.URL.RequestURI(), r.Method, r.Proto)
	tx.SetServerName(r.Host)
	tx.AddRequestHeader("Host", r.Host)
	if scopeHeader != "" {
		tx.AddRequestHeader("X-AegrailGate-Internal-Scope", scopeHeader)
	}
	if decompressedGzip {
		tx.AddRequestHeader("Content-Length", strconv.Itoa(len(inspectBody)))
	} else if r.ContentLength >= 0 {
		tx.AddRequestHeader("Content-Length", strconv.FormatInt(r.ContentLength, 10))
	}
	for _, encoding := range r.TransferEncoding {
		tx.AddRequestHeader("Transfer-Encoding", encoding)
	}
	for key, values := range r.Header {
		if strings.EqualFold(key, "Content-Length") || strings.EqualFold(key, "Transfer-Encoding") || strings.EqualFold(key, "X-AegrailGate-Internal-Scope") || (decompressedGzip && strings.EqualFold(key, "Content-Encoding")) {
			continue
		}
		for _, value := range values {
			tx.AddRequestHeader(key, value)
		}
	}
	interruption := tx.ProcessRequestHeaders()
	if interruption == nil {
		var err error
		interruption, _, err = tx.WriteRequestBody(inspectBody)
		if err != nil {
			reject(http.StatusBadRequest)
			return
		}
		if interruption == nil {
			interruption, err = tx.ProcessRequestBody()
			if err != nil {
				reject(http.StatusBadRequest)
				return
			}
		}
	}
	if interruption != nil && (interruption.RuleID == 200004 || interruption.RuleID == 200005) {
		event(interruption.RuleID, "blocked")
		http.Error(w, http.StatusText(http.StatusBadRequest), http.StatusBadRequest)
		return
	}
	if interruption != nil && interruption.RuleID >= 200001 && interruption.RuleID <= 200009 {
		reject(http.StatusBadRequest)
		return
	}
	action := "detected"
	if e.mode == "enforce" && interruption != nil {
		action = "blocked"
	}
	seen := map[int]bool{}
	for _, m := range tx.MatchedRules() {
		id := m.Rule().ID()
		if !e.detectors[id] {
			continue
		}
		if !seen[id] {
			seen[id] = true
			event(id, action)
		}
	}
	if interruption != nil && !seen[interruption.RuleID] {
		event(interruption.RuleID, action)
	}
	if interruption != nil && e.mode == "enforce" {
		http.Error(w, "Forbidden", http.StatusForbidden)
		return
	}
	// Do not normalize, decode, or reserialize the request forwarded to the application.
	_ = tx.Close()
	tx = nil
	<-e.active
	acquired = false
	next.ServeHTTP(w, r)
}

// RuleIsExcludable reports whether an ID is an inbound scoring detector in the pinned bundle.
func RuleIsExcludable(id int) bool {
	return installedEligibleIDs()[id]
}

func eligibleRuleIDs() map[int]bool {
	result := map[int]bool{}
	for id := range installedEligibleIDs() {
		result[id] = true
	}
	return result
}

var installedEligibleIDs = sync.OnceValue(func() map[int]bool {
	result := map[int]bool{}
	files, _ := fs.Glob(coreruleset.FS, "@owasp_crs/REQUEST-*.conf")
	for _, name := range files {
		data, err := fs.ReadFile(coreruleset.FS, name)
		if err != nil {
			continue
		}
		for _, rule := range bundledDirectives(data) {
			if !strings.Contains(rule, "setvar:'tx.inbound_anomaly_score_pl") || strings.Contains(rule, "skipAfter:") || strings.Contains(rule, "ctl:") {
				continue
			}
			match := catalogID.FindStringSubmatch(rule)
			if len(match) != 2 {
				continue
			}
			id, _ := strconv.Atoi(match[1])
			if id >= 911000 && id < 945000 {
				result[id] = true
			}
		}
	}
	result[200004] = true
	result[200005] = true
	return result
})
