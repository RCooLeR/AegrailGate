package gate

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"sync"
	"sync/atomic"
	"time"
)

const maxStateBytes = 32 << 20

var errNativeActivation = errors.New("Nginx did not confirm policy activation")

type policyFile struct {
	SchemaVersion int                   `json:"schema_version"`
	Sites         map[string][]Revision `json:"sites"`
}

type siteState struct {
	history        []Revision // Immutable after publication.
	engine         engine
	guard          siteGuard
	hits           hitBuffer
	nativeLabels   map[string]nativeLabel // Operator metadata for in-flight native requests.
	captureTargets atomic.Bool
	requestHistory *requestHistory
	historyInitErr error
	deployment     Deployment
	events         []Event
	timer          *time.Timer
}

// Store owns a state file for a single running process. Requests retain a snapshot
// of the active engine while a new policy is compiled and written to disk.
type Store struct {
	path                string
	demo                bool
	compile             func(Policy) (engine, error)
	edits               sync.Mutex // Serializes writers to the state file.
	requestHistoryEdits sync.Mutex
	mu                  sync.RWMutex // Protects publication and event buffers, never disk I/O.
	sites               map[string]*siteState
	trustedProxies      []netip.Prefix
	eventSink           *jsonlEventSink
	native              NativeRuntime
}

// SetTrustedProxies configures proxy CIDRs whose X-Forwarded-For chains are
// walked right-to-left in Store.Middleware to recover the real client IP for
// embedded deployments behind reverse proxies.
func (s *Store) SetTrustedProxies(prefixes []string) error {
	parsed := make([]netip.Prefix, 0, len(prefixes))
	for _, raw := range prefixes {
		prefix, ok := controlPrefix(raw)
		if !ok {
			return fmt.Errorf("invalid trusted proxy prefix %q", raw)
		}
		parsed = append(parsed, prefix)
	}
	s.mu.Lock()
	s.trustedProxies = parsed
	s.mu.Unlock()
	return nil
}

// NativeRuntime activates and verifies a policy inside the serving Nginx worker.
// Activate must restore the last confirmed generation or stop serving on error.
type NativeRuntime interface {
	Attach(*Store)
	Validate(Policy) error
	Activate(Revision) error
	Stop()
}

// NativeMultiRuntime is an optional extension of NativeRuntime for multi-site
// external Nginx deployments (such as Nginx Proxy Manager) where all configured
// sites share one compiled ruleset dispatched by Host header.
type NativeMultiRuntime interface {
	NativeRuntime
	ActivateAll(revisions map[string]Revision) error
}

// OpenNativeMulti opens a multi-site native store, initializing any newly
// discovered site IDs in detect-only mode while preserving existing history.
func OpenNativeMulti(statePath string, sites []string, demo bool, runtime NativeMultiRuntime) (*Store, error) {
	if runtime == nil {
		return nil, errors.New("native multi-site runtime is required")
	}
	return loadStoreFlexible(statePath, sites, nil, demo, runtime)
}

// OpenNative owns one site's state and confirms the persisted revision before
// exposing the operator panel. The caller keeps the native listener private.
func OpenNative(statePath, site string, demo bool, runtime NativeRuntime) (*Store, error) {
	if runtime == nil {
		return nil, errors.New("native runtime is required")
	}
	return loadStore(statePath, []string{site}, nil, demo, runtime)
}

// Open loads the configured sites or initializes them all in detect-only mode.
func Open(statePath string, sites []string) (*Store, error) {
	return openStore(statePath, sites, compilePolicy, false)
}

// OpenDemo also loads the fixed harmless marker rule for an isolated demonstration.
// Use a dedicated state file. Production adapters should call Open.
func OpenDemo(statePath string, sites []string) (*Store, error) {
	return openStore(statePath, sites, compileDemoPolicy, true)
}

func openStore(statePath string, ids []string, compile func(Policy) (engine, error), demo bool) (*Store, error) {
	return loadStore(statePath, ids, compile, demo, nil)
}

func loadStore(statePath string, ids []string, compile func(Policy) (engine, error), demo bool, native NativeRuntime) (*Store, error) {
	if statePath == "" || len(ids) == 0 || len(ids) > maxSites {
		return nil, errors.New("configure a policy file and 1 to 256 sites")
	}
	store := &Store{path: statePath, compile: compile, demo: demo, native: native, sites: make(map[string]*siteState, len(ids))}
	for _, id := range ids {
		if !sitePattern.MatchString(id) || store.sites[id] != nil {
			return nil, errors.New("invalid or duplicate configured site ID")
		}
		store.sites[id] = &siteState{}
	}
	if native != nil {
		native.Attach(store)
	}
	file, err := os.Open(statePath)
	initialize := errors.Is(err, os.ErrNotExist)
	var document policyFile
	if initialize {
		document = policyFile{2, make(map[string][]Revision, len(ids))}
		now := time.Now().UTC()
		for _, site := range ids {
			p := Policy{SchemaVersion: 2, Mode: "detect-only"}.normalized()
			document.Sites[site] = []Revision{{1, now, "initialize", p}}
		}
	} else {
		if err != nil {
			return nil, errors.New("cannot open policy file")
		}
		data, err := io.ReadAll(io.LimitReader(file, maxStateBytes+1))
		// Windows requires readers to release the destination before the upgrade rename.
		closeErr := file.Close()
		if err != nil || closeErr != nil || len(data) > maxStateBytes || decodeStrict(bytes.NewReader(data), &document) != nil {
			return nil, errors.New("cannot decode policy file")
		}
	}
	upgrade := document.SchemaVersion == 1
	if (!upgrade && document.SchemaVersion != 2) || len(document.Sites) != len(ids) {
		return nil, errors.New("policy file schema or site list differs from configuration")
	}
	for id, site := range store.sites {
		history := document.Sites[id]
		if len(history) == 0 || len(history) > maxHistory {
			return nil, fmt.Errorf("invalid policy history for %s", id)
		}
		for i, rev := range history {
			if rev.Version < 1 || (i > 0 && rev.Version != history[i-1].Version+1) || rev.CreatedAt.IsZero() ||
				(rev.Operation != "initialize" && rev.Operation != "apply" && rev.Operation != "rollback" && rev.Operation != "upgrade") {
				return nil, fmt.Errorf("invalid revision for %s", id)
			}
			if err := rev.Policy.Validate(); err != nil {
				return nil, fmt.Errorf("invalid stored policy for %s: %w", id, err)
			}
			history[i].Policy = rev.Policy.normalized()
		}
		if upgrade {
			last := history[len(history)-1]
			if last.Policy.SchemaVersion != 1 {
				return nil, errors.New("unexpected policy format in legacy state")
			}
			p := last.Policy
			p.SchemaVersion = 2
			history = appendRevision(history, Revision{last.Version + 1, time.Now().UTC(), "upgrade", p.normalized()})
			document.Sites[id] = history
		}
		latest := history[len(history)-1]
		var active engine
		if native != nil {
			err = native.Activate(latest)
		} else {
			active, err = compile(latest.Policy)
		}
		if err != nil {
			return nil, fmt.Errorf("cannot activate stored policy for %s: %w", id, err)
		}
		site.history, site.engine = history, active
	}
	if initialize || upgrade {
		document.SchemaVersion = 2
		if err := store.persist(document); err != nil {
			if native != nil {
				native.Stop()
			}
			return nil, err
		}
	}
	return store, nil
}

func decodeStrict(reader io.Reader, dst any) error {
	decoder := json.NewDecoder(reader)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(dst); err != nil {
		return err
	}
	if decoder.Decode(new(any)) != io.EOF {
		return errors.New("unexpected trailing data")
	}
	return nil
}

// A successful save precedes publication. The temporary file is on the same volume.
func (s *Store) persist(doc policyFile) error {
	dir := filepath.Dir(s.path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return errStorage
	}
	file, err := os.CreateTemp(dir, ".policy-*")
	if err != nil {
		return errStorage
	}
	defer os.Remove(file.Name())
	err = json.NewEncoder(file).Encode(doc)
	if err == nil {
		var info os.FileInfo
		info, err = file.Stat()
		if err == nil && info.Size() > maxStateBytes {
			err = errStorage
		}
	}
	if err == nil {
		err = file.Sync()
	}
	closeErr := file.Close()
	if err != nil || closeErr != nil || os.Rename(file.Name(), s.path) != nil {
		return errStorage
	}
	return nil
}

// Middleware binds a fixed site at construction. Unknown sites never reach next.
func (s *Store) Middleware(siteID string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.mu.RLock()
		site := s.sites[siteID]
		if site == nil || next == nil || site.engine == nil {
			s.mu.RUnlock()
			http.Error(w, "Site unavailable", http.StatusServiceUnavailable)
			return
		}
		active := site.engine
		policy := site.history[len(site.history)-1].Policy
		trusted := s.trustedProxies
		s.mu.RUnlock()
		if len(trusted) > 0 {
			r = withTrustedProxyRemoteAddr(r, trusted)
		}
		if policy.Mode == "bypass" {
		next.ServeHTTP(w, r)
		return
	}
	s.inspect(siteID, site, active, policy, next, w, r)
	})
}

func (s *Store) siteState(id string) *siteState {
	s.mu.RLock()
	site := s.sites[id]
	s.mu.RUnlock()
	return site
}

func (s *Store) change(siteID string, expected int64, action string, policy Policy) error {
	s.edits.Lock()
	defer s.edits.Unlock()
	site := s.siteState(siteID)
	if site == nil {
		return errSite
	}
	// All history writers hold edits. Published revisions are never mutated.
	history := site.history
	last := history[len(history)-1]
	if expected != last.Version {
		return errConflict
	}
	switch action {
	case "validate", "apply":
	case "rollback":
		if len(history) < 2 {
			return errors.New("no previous revision")
		}
		policy = history[len(history)-2].Policy
	default:
		return errors.New("unknown policy action")
	}
	if err := policy.Validate(); err != nil {
		return err
	}
	policy = policy.normalized()
	var active engine
	if s.native != nil {
		if err := s.native.Validate(policy); err != nil {
			return err
		}
	} else {
		var err error
		active, err = s.compile(policy)
		if err != nil {
			return errors.New("policy failed firewall validation; check rule IDs and exceptions")
		}
	}
	if action == "validate" {
		return nil
	}
	revision := Revision{last.Version + 1, time.Now().UTC(), action, policy}
	next := appendRevision(history, revision)
	s.mu.RLock()
	doc := policyFile{2, make(map[string][]Revision, len(s.sites))}
	prevRevs := make(map[string]Revision, len(s.sites))
	for id, item := range s.sites {
		doc.Sites[id] = item.history
		prevRevs[id] = item.history[len(item.history)-1]
	}
	s.mu.RUnlock()
	doc.Sites[siteID] = next
	if multi, ok := s.native.(NativeMultiRuntime); ok {
		revs := make(map[string]Revision, len(doc.Sites))
		for id, hist := range doc.Sites {
			revs[id] = hist[len(hist)-1]
		}
		if err := multi.ActivateAll(revs); err != nil {
			return fmt.Errorf("%w: %v", errNativeActivation, err)
		}
	} else if s.native != nil {
		if err := s.native.Activate(revision); err != nil {
			return fmt.Errorf("%w: %v", errNativeActivation, err)
		}
	}
	if err := s.persist(doc); err != nil {
		if multi, ok := s.native.(NativeMultiRuntime); ok {
			if restoreErr := multi.ActivateAll(prevRevs); restoreErr != nil {
				multi.Stop()
				return fmt.Errorf("%w (multi-site rollback failed: %v)", err, restoreErr)
			}
		} else if s.native != nil {
			if restoreErr := s.native.Activate(last); restoreErr != nil {
				s.native.Stop()
				return fmt.Errorf("%w (rollback failed: %v)", err, restoreErr)
			}
		}
		return err
	}
	s.mu.Lock()
	site.history, site.engine = next, active
	s.mu.Unlock()
	return nil
}

func appendRevision(history []Revision, rev Revision) []Revision {
	if len(history) >= maxHistory {
		history = history[len(history)-maxHistory+1:]
	}
	return append(slices.Clone(history), rev)
}

func (s *Store) record(id string, event Event) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.recordLocked(id, event)
}

func (s *Store) recordLocked(id string, event Event) {
	event.Time, event.SiteID = time.Now().UTC(), id
	site := s.sites[id]
	if len(site.events) == maxEvents {
		copy(site.events, site.events[1:])
		site.events = site.events[:maxEvents-1]
	}
	site.events = append(site.events, event)
	s.startExpiry(site)
}

// Called only while holding mu. Live traffic and detections share one expiry timer.
func (s *Store) startExpiry(site *siteState) {
	if site.timer == nil {
		site.timer = time.AfterFunc(time.Minute, func() { s.expire(site) })
	}
}

func (s *Store) expire(site *siteState) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	first := sort.Search(len(site.events), func(i int) bool { return site.events[i].Time.Add(eventTTL).After(now) })
	site.events = slices.Delete(site.events, 0, first)
	previousSize := site.hits.size
	next := site.hits.expire(now.Add(-eventTTL))
	if previousSize != site.hits.size {
		markRequestHistory(site)
	}
	if len(site.events) != 0 && (next.IsZero() || site.events[0].Time.Before(next)) {
		next = site.events[0].Time
	}
	deadline := site.guard.prune()
	for id, label := range site.nativeLabels {
		if !label.expires.After(now) {
			delete(site.nativeLabels, id)
		} else if deadline.IsZero() || label.expires.Before(deadline) {
			deadline = label.expires
		}
	}
	if !next.IsZero() && (deadline.IsZero() || next.Add(eventTTL).Before(deadline)) {
		deadline = next.Add(eventTTL)
	}
	if deadline.IsZero() {
		site.timer = nil
		return
	}
	// New peers can arrive while the timer is armed for an older hit.
	site.timer.Reset(min(deadline.Sub(now), time.Minute))
}
