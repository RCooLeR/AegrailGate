package nginxruntime

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	gate "github.com/RCooLeR/AegrailGate"
	"github.com/RCooLeR/AegrailGate/internal/nativeaudit"
	"github.com/RCooLeR/AegrailGate/internal/nginxpolicy"
)

// ExternalRuntime manages a single shared multi-site Coraza rules file for an
// externally supervised Nginx / OpenResty master (such as Nginx Proxy Manager).
type ExternalRuntime struct {
	Demo        bool
	BundlePath  string
	RulesDir    string
	NginxBinary string
	NginxConfig string
	NginxPID    string
	ReloadNginx bool

	store    atomic.Pointer[gate.Store]
	mu       sync.Mutex
	degraded chan struct{}

	reqMu        sync.Mutex
	requestSites map[string]requestSiteEntry
}

type requestSiteEntry struct {
	siteID  string
	expires time.Time
}

const (
	maxTrackedRequestSites = 4096
	requestSiteTTL         = 2 * time.Minute
)

func (e *ExternalRuntime) rememberRequestSite(requestID, siteID string) {
	if requestID == "" || siteID == "" {
		return
	}
	now := time.Now()
	e.reqMu.Lock()
	defer e.reqMu.Unlock()
	if e.requestSites == nil {
		e.requestSites = make(map[string]requestSiteEntry, 256)
	}
	if len(e.requestSites) >= maxTrackedRequestSites {
		for k, v := range e.requestSites {
			if now.After(v.expires) {
				delete(e.requestSites, k)
			}
		}
		if len(e.requestSites) >= maxTrackedRequestSites {
			return
		}
	}
	e.requestSites[requestID] = requestSiteEntry{siteID: siteID, expires: now.Add(requestSiteTTL)}
}

func (e *ExternalRuntime) lookupRequestSite(requestID string) (string, bool) {
	if requestID == "" {
		return "", false
	}
	e.reqMu.Lock()
	defer e.reqMu.Unlock()
	entry, ok := e.requestSites[requestID]
	if !ok || time.Now().After(entry.expires) {
		delete(e.requestSites, requestID)
		return "", false
	}
	return entry.siteID, true
}

func (e *ExternalRuntime) bundlePath() string {
	if e.BundlePath != "" {
		return e.BundlePath
	}
	return bundle
}

func (e *ExternalRuntime) nginxBin() string {
	if e.NginxBinary != "" {
		return e.NginxBinary
	}
	return binary
}

func (e *ExternalRuntime) nginxConf() string {
	if e.NginxConfig != "" {
		return e.NginxConfig
	}
	return config
}

func (e *ExternalRuntime) nginxPIDPath() string {
	if e.NginxPID != "" {
		return e.NginxPID
	}
	return "/run/nginx/nginx.pid"
}

func (e *ExternalRuntime) Attach(store *gate.Store) { e.store.Store(store) }

func (e *ExternalRuntime) Validate(p gate.Policy) error {
	rules, err := nginxpolicy.RenderMultiSite(map[string]gate.Policy{"default": p}, e.bundlePath(), e.Demo)
	if err != nil {
		return err
	}
	if err := nginxpolicy.Check(rules); err != nil {
		return errors.New("native Coraza rejected the staged rules")
	}
	return nil
}

func (e *ExternalRuntime) Activate(rev gate.Revision) error {
	return e.ActivateAll(map[string]gate.Revision{"default": rev})
}

func (e *ExternalRuntime) ActivateAll(revisions map[string]gate.Revision) error {
	e.mu.Lock()
	defer e.mu.Unlock()

	policies := make(map[string]gate.Policy, len(revisions))
	for id, rev := range revisions {
		policies[id] = rev.Policy
	}
	rules, err := nginxpolicy.RenderMultiSite(policies, e.bundlePath(), e.Demo)
	if err != nil {
		return err
	}
	if err := nginxpolicy.Check(rules); err != nil {
		return errors.New("native Coraza rejected the staged multi-site rules")
	}
	if err := os.MkdirAll(e.RulesDir, 0o755); err != nil {
		return err
	}
	rulesPath := filepath.Join(e.RulesDir, "rules.conf")
	prev, hadPrev := readFileOptional(rulesPath)
	if err := writeFileAtomic(rulesPath, rules, 0o644); err != nil {
		return err
	}
	if !e.ReloadNginx || !nginxRunning(e.nginxPIDPath()) {
		return nil
	}
	if err := e.reloadNginx(); err != nil {
		if hadPrev {
			return errors.Join(err, writeFileAtomic(rulesPath, prev, 0o644))
		}
		return err
	}
	return nil
}

// Caller holds mu so recovery never reloads a partially staged generation.
func (e *ExternalRuntime) reloadNginx() error {
	if err := exec.Command(e.nginxBin(), "-t", "-c", e.nginxConf()).Run(); err != nil {
		return errors.New("nginx -t rejected the staged rules")
	}
	if err := exec.Command(e.nginxBin(), "-c", e.nginxConf(), "-s", "reload").Run(); err != nil {
		return fmt.Errorf("nginx reload failed: %w", err)
	}
	return nil
}

func (e *ExternalRuntime) Stop() {}

func (e *ExternalRuntime) ListenIPC(ctx context.Context) error {
	if err := clearSocket(telemetrySocket); err != nil {
		return err
	}
	if err := clearSocket(nativeaudit.GuardSocketPath); err != nil {
		return err
	}
	t, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: telemetrySocket, Net: "unixgram"})
	if err != nil {
		return err
	}
	g, err := net.Listen("unix", nativeaudit.GuardSocketPath)
	if err != nil {
		t.Close()
		return err
	}
	// NPM runs Nginx workers as user `npm` while helper may run as root or npm;
	// 0660/0666 inside the container's private /tmp keeps IPC accessible to workers.
	for _, p := range []string{telemetrySocket, nativeaudit.GuardSocketPath} {
		if err := os.Chmod(p, 0o666); err != nil {
			g.Close()
			t.Close()
			return err
		}
	}
	go func() { <-ctx.Done(); g.Close(); t.Close() }()
	go e.serveGuard(g)
	if e.ReloadNginx {
		e.degraded = make(chan struct{}, 1)
		go e.recoverDegradedWorkers(ctx, e.reloadNginx)
	}
	go func() {
		buf := make([]byte, 2048)
		for {
			n, _, err := t.ReadFromUnix(buf)
			if err != nil {
				return
			}
			if n < len(buf) {
				e.observe(string(buf[:n]))
			}
		}
	}()
	return nil
}

// A worker that lost response feedback refuses admission until replaced. Keep
// recovery off the telemetry reader and coalesce bursts across NPM workers.
func (e *ExternalRuntime) recoverDegradedWorkers(ctx context.Context, reload func() error) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-e.degraded:
		}
		e.mu.Lock()
		if ctx.Err() != nil {
			e.mu.Unlock()
			return
		}
		err := reload()
		e.mu.Unlock()
		if err != nil {
			log.Printf("aegrail-gate: cannot replace degraded NPM workers: %v", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(5 * time.Second):
		}
	}
}

func (e *ExternalRuntime) observe(line string) {
	trimmed := strings.TrimSpace(line)
	if trimmed == "guard-degraded" {
		select {
		case e.degraded <- struct{}{}:
		default:
		}
		return
	}
	s := e.store.Load()
	if s == nil || trimmed == "" {
		return
	}
	if strings.HasPrefix(trimmed, "rule ") {
		fields := strings.Fields(trimmed)
		if len(fields) < 3 || len(fields) > 4 {
			return
		}
		id, err := strconv.Atoi(fields[2])
		if err != nil {
			return
		}
		host := "default"
		if len(fields) == 4 {
			host = normalizeHost(fields[3])
		} else if known, found := e.lookupRequestSite(fields[1]); found {
			host = known
		}
		siteID, _, ok := s.SitePolicy(host)
		if !ok {
			return
		}
		s.NativeMatch(siteID, fields[1], id)
		return
	}
	_, msg, ok := strings.Cut(trimmed, " gate: ")
	if !ok {
		return
	}
	fields := strings.Fields(msg)
	if len(fields) == 6 {
		// Multi-site format: $request_id $host $remote_addr $request_method $status $upstream_status
		siteID, _, exists := s.SitePolicy(normalizeHost(fields[1]))
		if !exists {
			return
		}
		e.rememberRequestSite(fields[0], siteID)
		status, err := strconv.Atoi(fields[4])
		if err == nil {
			s.NativeHit(siteID, fields[0], fields[2], fields[3], status, fields[5] != "-")
		}
		return
	}
	if len(fields) == 5 {
		siteID, _, exists := s.SitePolicy("default")
		if !exists {
			return
		}
		status, err := strconv.Atoi(fields[3])
		if err == nil {
			s.NativeHit(siteID, fields[0], fields[1], fields[2], status, fields[4] != "-")
		}
	}
}

func (e *ExternalRuntime) serveGuard(l net.Listener) {
	slots := make(chan struct{}, 256)
	for {
		c, err := l.Accept()
		if err != nil {
			return
		}
		select {
		case slots <- struct{}{}:
			go func() { defer func() { <-slots }(); defer c.Close(); e.handleGuard(c) }()
		default:
			timer := time.NewTimer(25 * time.Millisecond)
			select {
			case slots <- struct{}{}:
				timer.Stop()
				go func() { defer func() { <-slots }(); defer c.Close(); e.handleGuard(c) }()
			case <-timer.C:
				c.Close()
			}
		}
	}
}

func (e *ExternalRuntime) handleGuard(c net.Conn) {
	_ = c.SetDeadline(time.Now().Add(250 * time.Millisecond))
	var msg nativeaudit.GuardRequest
	d := json.NewDecoder(io.LimitReader(c, nativeaudit.GuardRequestLimit+1))
	d.DisallowUnknownFields()
	if d.Decode(&msg) != nil || !validID(msg.ID) || len(msg.Method) > 32 || len(msg.URI) > 8192 || len(msg.Agent) > 8192 {
		return
	}
	store := e.store.Load()
	if store == nil {
		return
	}
	addr, err := netip.ParseAddr(msg.IP)
	if err != nil || addr.Zone() != "" {
		return
	}
	u, err := url.ParseRequestURI(msg.URI)
	if err != nil {
		return
	}
	siteID, policy, ok := store.SitePolicy(normalizeHost(msg.Host))
	if !ok || policy.Mode == "bypass" {
		// Bypassed workers never call the guard. A mismatch during reload
		// must not grant a protected transaction an empty allow decision.
		return
	}
	e.rememberRequestSite(msg.ID, siteID)
	req := &http.Request{
		Method:     msg.Method,
		URL:        u,
		RequestURI: msg.URI,
		RemoteAddr: net.JoinHostPort(addr.Unmap().String(), "0"),
		Header:     http.Header{"User-Agent": {msg.Agent}},
	}
	after := msg.Phase == "after"
	if after && (msg.Status < 100 || msg.Status > 599) {
		return
	}
	if !after && msg.Phase != "before" {
		return
	}
	rule, status := store.NativeControl(siteID, msg.ID, policy.Protection, req, after, msg.Status)
	_ = json.NewEncoder(c).Encode(nativeaudit.GuardResponse{Rule: rule, Status: status})
}

var reServerNameDirective = regexp.MustCompile(`(?m)^\s*server_name\s+([^;]+);`)

// DiscoverNPMHosts parses configured virtual hostnames from NPM's
// /data/nginx/proxy_host/*.conf and /data/nginx/custom/http.conf files,
// always including "default" as the fallback site.
func DiscoverNPMHosts(npmNginxDir string) []string {
	seen := map[string]struct{}{"default": {}}
	var files []string
	if npmNginxDir != "" {
		matches, _ := filepath.Glob(filepath.Join(npmNginxDir, "proxy_host", "*.conf"))
		files = append(files, matches...)
		customHTTP := filepath.Join(npmNginxDir, "custom", "http.conf")
		if _, err := os.Stat(customHTTP); err == nil {
			files = append(files, customHTTP)
		}
	}
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		for _, m := range reServerNameDirective.FindAllSubmatch(data, -1) {
			for _, tok := range strings.Fields(string(m[1])) {
				h := normalizeHost(tok)
				if h == "localhost" || !gate.ValidNativeHost(h) {
					continue
				}
				seen[h] = struct{}{}
			}
		}
	}
	out := make([]string, 0, len(seen))
	for h := range seen {
		out = append(out, h)
	}
	slices.Sort(out)
	return out
}

func normalizeHost(raw string) string {
	h := strings.ToLower(strings.TrimSpace(raw))
	if parsed, _, err := net.SplitHostPort(h); err == nil {
		h = parsed
	}
	return strings.TrimSuffix(h, ".")
}

func nginxRunning(pidPath string) bool {
	data, err := os.ReadFile(pidPath)
	if err != nil {
		return false
	}
	pid := strings.TrimSpace(string(data))
	if !pidPattern.MatchString(pid) {
		return false
	}
	_, err = os.Stat("/proc/" + pid)
	return err == nil
}

func readFileOptional(path string) ([]byte, bool) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, false
	}
	return data, true
}

func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".rules-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return fmt.Errorf("rename staged rules: %w", err)
	}
	return nil
}
