package gate

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"time"
)

// ValidNativeHost accepts literal NPM hostnames, with a separate size limit
// for each DNS label and for the full name without its final dot.
func ValidNativeHost(name string) bool {
	if len(name) > 253 {
		return false
	}
	for label := range strings.SplitSeq(name, ".") {
		if len(label) > 63 || !sitePattern.MatchString(label) {
			return false
		}
	}
	return true
}

// Keep existing short, non-DNS site identifiers restorable.
func validMultiSiteID(id string) bool {
	return sitePattern.MatchString(id) || ValidNativeHost(id)
}

// loadStoreFlexible opens a multi-site native store, initializing any newly
// discovered site IDs in detect-only mode while preserving all previously
// persisted site histories.
func loadStoreFlexible(statePath string, ids []string, compile func(Policy) (engine, error), demo bool, multi NativeMultiRuntime) (*Store, error) {
	if statePath == "" || len(ids) == 0 || len(ids) > maxSites {
		return nil, errors.New("configure a policy file and 1 to 256 sites")
	}
	store := &Store{path: statePath, compile: compile, demo: demo, native: multi, sites: make(map[string]*siteState, len(ids))}

	var document policyFile
	file, err := os.Open(statePath)
	initialize := errors.Is(err, os.ErrNotExist)
	if initialize {
		document = policyFile{SchemaVersion: 2, Sites: make(map[string][]Revision, len(ids))}
	} else {
		if err != nil {
			return nil, errors.New("cannot open policy file")
		}
		data, readErr := io.ReadAll(io.LimitReader(file, maxStateBytes+1))
		closeErr := file.Close()
		if readErr != nil || closeErr != nil || len(data) > maxStateBytes || decodeStrict(bytes.NewReader(data), &document) != nil {
			return nil, errors.New("cannot decode policy file")
		}
		if document.SchemaVersion != 2 || document.Sites == nil {
			return nil, errors.New("unsupported multi-site policy file schema")
		}
	}

	now := time.Now().UTC()
	changed := initialize
	for _, id := range ids {
		if !validMultiSiteID(id) {
			return nil, errors.New("invalid multi-site identifier")
		}
		if len(document.Sites) >= maxSites && document.Sites[id] == nil {
			return nil, errors.New("multi-site policy exceeds 256 sites")
		}
		if _, exists := document.Sites[id]; !exists {
			p := Policy{SchemaVersion: 2, Mode: "detect-only"}.normalized()
			document.Sites[id] = []Revision{{Version: 1, CreatedAt: now, Operation: "initialize", Policy: p}}
			changed = true
		}
	}
	if len(document.Sites) == 0 {
		return nil, errors.New("no valid sites configured")
	}

	revisions := make(map[string]Revision, len(document.Sites))
	for id, history := range document.Sites {
		if !validMultiSiteID(id) || len(history) == 0 || len(history) > maxHistory {
			return nil, fmt.Errorf("invalid policy history for %s", id)
		}
		for i := range history {
			if err := history[i].Policy.Validate(); err != nil {
				return nil, fmt.Errorf("invalid stored policy for %s: %w", id, err)
			}
			history[i].Policy = history[i].Policy.normalized()
		}
		store.sites[id] = &siteState{history: history}
		revisions[id] = history[len(history)-1]
	}

	if changed {
		if err := store.persist(document); err != nil {
			return nil, err
		}
	}
	// Publish the fully initialized site map only after all entries exist.
	multi.Attach(store)
	if err := multi.ActivateAll(revisions); err != nil {
		return nil, fmt.Errorf("cannot activate multi-site policies: %w", err)
	}
	return store, nil
}

// SyncSites registers any newly discovered site IDs in detect-only mode,
// activates the shared native ruleset, persists the updated state file, and
// publishes the new sites only after confirmation.
func (s *Store) SyncSites(ids []string) (int, error) {
	added, err := s.SyncSitesAdded(ids)
	return len(added), err
}

// SyncSitesAdded registers any newly discovered site IDs and returns the list
// of newly activated host IDs so adapters can apply per-host setup immediately.
func (s *Store) SyncSitesAdded(ids []string) ([]string, error) {
	multi, ok := s.native.(NativeMultiRuntime)
	if !ok {
		return nil, errors.New("store does not use a multi-site native runtime")
	}
	s.edits.Lock()
	defer s.edits.Unlock()

	now := time.Now().UTC()
	var newIDs []string
	s.mu.RLock()
	currentCount := len(s.sites)
	for _, id := range ids {
		if !validMultiSiteID(id) {
			s.mu.RUnlock()
			return nil, errors.New("invalid multi-site identifier")
		}
		if _, exists := s.sites[id]; !exists && !slices.Contains(newIDs, id) {
			if currentCount+len(newIDs) >= maxSites {
				s.mu.RUnlock()
				return nil, errors.New("multi-site policy exceeds 256 sites")
			}
			newIDs = append(newIDs, id)
		}
	}
	s.mu.RUnlock()
	if len(newIDs) == 0 {
		return nil, nil
	}

	doc := policyFile{SchemaVersion: 2, Sites: make(map[string][]Revision, currentCount+len(newIDs))}
	revisions := make(map[string]Revision, currentCount+len(newIDs))
	prevRevisions := make(map[string]Revision, currentCount)
	s.mu.RLock()
	for id, st := range s.sites {
		doc.Sites[id] = st.history
		rev := st.history[len(st.history)-1]
		revisions[id] = rev
		prevRevisions[id] = rev
	}
	s.mu.RUnlock()

	for _, id := range newIDs {
		p := Policy{SchemaVersion: 2, Mode: "detect-only"}.normalized()
		rev := Revision{Version: 1, CreatedAt: now, Operation: "initialize", Policy: p}
		doc.Sites[id] = []Revision{rev}
		revisions[id] = rev
	}
	if err := multi.ActivateAll(revisions); err != nil {
		return nil, err
	}
	if err := s.persist(doc); err != nil {
		if restoreErr := multi.ActivateAll(prevRevisions); restoreErr != nil {
			multi.Stop()
			return nil, fmt.Errorf("%w (multi-site rollback failed: %v)", err, restoreErr)
		}
		return nil, err
	}
	s.mu.Lock()
	for _, id := range newIDs {
		s.sites[id] = &siteState{history: doc.Sites[id]}
	}
	s.mu.Unlock()
	return newIDs, nil
}

// SiteProtection returns a copy of the active Protection settings and mode for
// siteID (falling back to "default" when siteID is unknown).
func (s *Store) SitePolicy(siteID string) (string, Policy, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if st := s.sites[siteID]; st != nil && len(st.history) > 0 {
		return siteID, st.history[len(st.history)-1].Policy, true
	}
	if st := s.sites["default"]; st != nil && len(st.history) > 0 {
		return "default", st.history[len(st.history)-1].Policy, true
	}
	return "", Policy{}, false
}
