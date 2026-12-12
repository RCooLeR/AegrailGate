package gate

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"
)

const (
	maxRequestHistoryBytes = 1 << 20
	maxHistoryRulesPerHit  = 64
	requestHistoryDelay    = 500 * time.Millisecond
	requestHistoryRetry    = 5 * time.Second
)

var (
	errHistoryDirectory = errors.New("request history requires an absolute private directory")
	errHistoryFile      = errors.New("cannot read private request history")
	errHistoryData      = errors.New("invalid private request history")
	errHistoryWrite     = errors.New("cannot save private request history")
	errHistoryEnabled   = errors.New("request history is already enabled for this site")
)

type requestHistory struct {
	id        string
	name      string
	directory *os.Root
	changed   chan struct{}
	stop      chan struct{}
	done      chan struct{}
	err       error // Protected by Store.mu.
}

type requestHistoryFile struct {
	SchemaVersion int                 `json:"schema_version"`
	SiteID        string              `json:"site_id"`
	Rows          []requestHistoryRow `json:"rows"`
}

type requestHistoryRow struct {
	Hit
	RuleIDs []int `json:"rule_ids,omitempty"`
}

// EnableRequestHistory restores a site's bounded private Live Traffic history
// and enables capture of sanitized request targets. Each site and directory
// pair belongs to one running Store. Windows uses the directory's inherited ACL.
func (s *Store) EnableRequestHistory(id, directory string) (result error) {
	s.requestHistoryEdits.Lock()
	defer s.requestHistoryEdits.Unlock()
	site := s.siteState(id)
	if site == nil {
		return errSite
	}
	if site.requestHistory != nil {
		return errHistoryEnabled
	}
	defer func() {
		if result != nil {
			s.mu.Lock()
			site.historyInitErr = result
			s.mu.Unlock()
		}
	}()
	root, err := openRequestHistoryDirectory(directory)
	if err != nil {
		return err
	}
	digest := sha256.Sum256([]byte(id))
	history := &requestHistory{
		id: id, name: "request-history-" + hex.EncodeToString(digest[:]) + ".json", directory: root,
		changed: make(chan struct{}, 1), stop: make(chan struct{}), done: make(chan struct{}),
	}
	err = history.clearTemp()
	var rows []requestHistoryRow
	if err == nil {
		rows, err = history.load(time.Now())
	}
	if err == nil {
		// Prove the directory is writable and remove expired rows before publishing.
		err = history.save(rows)
	}
	if err != nil {
		_ = root.Close()
		return err
	}
	s.mu.Lock()
	q := &site.hits
	current := q.size
	for i := range current {
		hit := q.rows[(q.head+i)%maxHits]
		rows = append(rows, requestHistoryRow{Hit: hit, RuleIDs: hit.matchedRules})
	}
	slices.SortStableFunc(rows, func(a, b requestHistoryRow) int { return a.Time.Compare(b.Time) })
	*q = hitBuffer{}
	cutoff := time.Now().Add(-eventTTL)
	for _, row := range rows[max(0, len(rows)-maxHits):] {
		if row.Time.After(cutoff) {
			row.Hit.matchedRules = row.RuleIDs
			q.push(row.Hit)
		}
	}
	site.requestHistory = history
	site.historyInitErr = nil
	site.captureTargets.Store(true)
	if q.size > 0 {
		s.startExpiry(site)
	}
	if current != 0 || q.size != len(rows) {
		markRequestHistory(site)
	}
	s.mu.Unlock()
	go history.run(s, site)
	return nil
}

// RequestHistoryError reports the last private Live Traffic setup or write failure.
func (s *Store) RequestHistoryError(id string) error {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if site := s.sites[id]; site != nil {
		if site.requestHistory != nil {
			return site.requestHistory.err
		}
		return site.historyInitErr
	}
	return nil
}

// CloseRequestHistory stops capture and flushes pending snapshots. Call it
// after traffic and native notification handlers have drained.
func (s *Store) CloseRequestHistory() error {
	s.requestHistoryEdits.Lock()
	defer s.requestHistoryEdits.Unlock()
	s.mu.Lock()
	for _, site := range s.sites {
		if history := site.requestHistory; history != nil {
			site.captureTargets.Store(false)
			close(history.stop)
		}
	}
	s.mu.Unlock()
	var result error
	for _, site := range s.sites {
		if history := site.requestHistory; history != nil {
			<-history.done
			if history.err != nil {
				result = history.err
			}
			s.mu.Lock()
			site.requestHistory = nil
			s.mu.Unlock()
		}
	}
	return result
}

// Call while holding Store.mu. A slow disk can queue at most one notification.
func markRequestHistory(site *siteState) {
	if history := site.requestHistory; history != nil {
		select {
		case history.changed <- struct{}{}:
		default:
		}
	}
}

// Copy on write so a writer can snapshot the IDs while new matches arrive.
func appendHistoryRule(ids []int, rule int) []int {
	if rule <= 0 || rule > 999999999 || len(ids) >= maxHistoryRulesPerHit || slices.Contains(ids, rule) {
		return ids
	}
	updated := make([]int, len(ids)+1)
	copy(updated, ids)
	updated[len(ids)] = rule
	return updated
}

func openRequestHistoryDirectory(directory string) (*os.Root, error) {
	if !filepath.IsAbs(directory) || os.MkdirAll(directory, 0700) != nil {
		return nil, errHistoryDirectory
	}
	directory = filepath.Clean(directory)
	info, err := os.Lstat(directory)
	if err != nil || !info.IsDir() || !privateHistoryMode(info.Mode()) {
		return nil, errHistoryDirectory
	}
	root, err := os.OpenRoot(directory)
	if err != nil {
		return nil, errHistoryDirectory
	}
	return root, nil
}

func privateHistoryMode(mode os.FileMode) bool {
	return runtime.GOOS == "windows" || mode.Perm()&0077 == 0
}

func (h *requestHistory) load(now time.Time) ([]requestHistoryRow, error) {
	info, err := h.directory.Lstat(h.name)
	if errors.Is(err, os.ErrNotExist) {
		return []requestHistoryRow{}, nil
	}
	if err != nil || !info.Mode().IsRegular() || !privateHistoryMode(info.Mode()) {
		return nil, errHistoryFile
	}
	if info.Size() > maxRequestHistoryBytes {
		return nil, errHistoryData
	}
	file, err := h.directory.Open(h.name)
	if err != nil {
		return nil, errHistoryFile
	}
	defer file.Close()
	reader := &io.LimitedReader{R: file, N: maxRequestHistoryBytes + 1}
	var snapshot requestHistoryFile
	if decodeStrict(reader, &snapshot) != nil || reader.N == 0 || snapshot.SchemaVersion != 1 || snapshot.SiteID != h.id || len(snapshot.Rows) > maxHits {
		return nil, errHistoryData
	}
	const maxHistoryClockSkew = 5 * time.Minute
	maxAllowedTime := now.Add(maxHistoryClockSkew)
	for _, row := range snapshot.Rows {
		if row.Time.After(maxAllowedTime) || !validHistoryRow(row, h.id) {
			return nil, errHistoryData
		}
	}
	// Tolerate small NTP backward steps that occurred while rows were recorded.
	slices.SortStableFunc(snapshot.Rows, func(a, b requestHistoryRow) int { return a.Time.Compare(b.Time) })
	cutoff := now.Add(-eventTTL)
	first := 0
	for first < len(snapshot.Rows) && !snapshot.Rows[first].Time.After(cutoff) {
		first++
	}
	return slices.Delete(snapshot.Rows, 0, first), nil
}

func validHistoryRow(row requestHistoryRow, id string) bool {
	if row.SiteID != id || row.Time.IsZero() || !validNativeID(row.RequestID) || trafficMethod(row.Method) != row.Method ||
		len(row.Route) == 0 || len(row.Route) > 64 || strings.ContainsAny(row.Route, "\x00\r\n?#@%\\") || !validHistoryTarget(row.Target) ||
		row.RuleID < 0 || row.RuleID > 999999999 || len(row.RuleIDs) > maxHistoryRulesPerHit {
		return false
	}
	if row.IP != "" {
		ip, err := netip.ParseAddr(row.IP)
		if err != nil || ip.Zone() != "" {
			return false
		}
	}
	switch row.Class {
	case "crawler", "other", "unknown":
	default:
		return false
	}
	switch row.Action {
	case "aborted", "allowed", "blocked", "detected", "rejected":
	default:
		return false
	}
	if (row.Status < 100 || row.Status > 999) && (row.Status != 0 || row.Action != "aborted") {
		return false
	}
	for i, rule := range row.RuleIDs {
		if rule <= 0 || rule > 999999999 || slices.Contains(row.RuleIDs[:i], rule) {
			return false
		}
	}
	return true
}

func validHistoryTarget(target string) bool {
	if target == "" {
		return true
	}
	path, query, hasQuery := strings.Cut(target, "?")
	if len(target) > maxTargetOutput {
		return false
	}
	canonicalPath, sensitive := liveTargetPath(path, -1)
	if path != canonicalPath || hasQuery && query == "" {
		return false
	}
	if !hasQuery {
		return true
	}
	for i, part := range strings.Split(query, "&") {
		if i >= maxTargetParameters || !validHistoryParameter(part, sensitive) {
			return false
		}
	}
	return true
}

func validHistoryParameter(part string, sensitive bool) bool {
	if liveTargetParameter(part, true, nil) == part || liveTargetParameter(part, sensitive, nil) == part {
		return true
	}
	if sensitive {
		return false
	}
	key, value, _ := strings.Cut(part, "=")
	if validExtraHistoryKey(key) {
		// A previously approved public key can outlive a policy edit.
		return liveTargetParameter(part, false, &Protection{HistoryQueryKeys: []string{key}}) == part
	}
	// A sanitized REST route can grow beyond the raw parameter input limit
	// when short opaque components turn into redaction markers.
	if key != "rest_route" {
		return false
	}
	decoded, err := url.QueryUnescape(value)
	canonical, _ := liveTargetPath(decoded, -1)
	return err == nil && canonical == decoded && url.QueryEscape(decoded) == value
}

func (h *requestHistory) run(s *Store, site *siteState) {
	defer close(h.done)
	defer h.directory.Close()
	var flush <-chan time.Time
	for {
		select {
		case <-h.stop:
			h.flush(s, site)
			return
		case <-h.changed:
			if flush == nil {
				flush = time.After(requestHistoryDelay)
			}
		case <-flush:
			flush = nil
			if h.flush(s, site) != nil {
				flush = time.After(requestHistoryRetry)
			}
		}
	}
}

func (h *requestHistory) flush(s *Store, site *siteState) error {
	s.mu.RLock()
	q := &site.hits
	rows := make([]requestHistoryRow, 0, q.size)
	cutoff := time.Now().Add(-eventTTL)
	for i := range q.size {
		hit := q.rows[(q.head+i)%maxHits]
		if hit.Time.After(cutoff) {
			rows = append(rows, requestHistoryRow{Hit: hit, RuleIDs: hit.matchedRules})
		}
	}
	s.mu.RUnlock()
	err := h.save(rows)
	s.mu.Lock()
	h.err = err
	s.mu.Unlock()
	return err
}

func (h *requestHistory) save(rows []requestHistoryRow) error {
	// A fixed temporary name also lets the next process remove a partial write.
	tmp := h.name + ".tmp"
	if err := h.clearTemp(); err != nil {
		return err
	}
	file, err := h.directory.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return errHistoryWrite
	}
	defer h.directory.Remove(tmp)
	encoder := json.NewEncoder(file)
	encoder.SetEscapeHTML(false)
	err = encoder.Encode(requestHistoryFile{SchemaVersion: 1, SiteID: h.id, Rows: rows})
	if err == nil {
		var info os.FileInfo
		info, err = file.Stat()
		if err == nil && info.Size() > maxRequestHistoryBytes {
			err = errHistoryWrite
		}
	}
	if err == nil {
		err = file.Sync()
	}
	if closeErr := file.Close(); err != nil || closeErr != nil || h.replace(tmp) != nil {
		return errHistoryWrite
	}
	if runtime.GOOS != "windows" {
		dir, err := h.directory.Open(".")
		if err != nil {
			return errHistoryWrite
		}
		err = dir.Sync()
		if closeErr := dir.Close(); err != nil || closeErr != nil {
			return errHistoryWrite
		}
	}
	return nil
}

func (h *requestHistory) replace(tmp string) error {
	if runtime.GOOS == "windows" {
		// Use the same full-path replacement as policy persistence on Windows.
		return os.Rename(filepath.Join(h.directory.Name(), tmp), filepath.Join(h.directory.Name(), h.name))
	}
	return h.directory.Rename(tmp, h.name)
}

func (h *requestHistory) clearTemp() error {
	tmp := h.name + ".tmp"
	info, err := h.directory.Lstat(tmp)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil || !info.Mode().IsRegular() || !privateHistoryMode(info.Mode()) || h.directory.Remove(tmp) != nil {
		return errHistoryWrite
	}
	return nil
}
