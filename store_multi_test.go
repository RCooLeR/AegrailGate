package gate

import (
	"path/filepath"
	"testing"
)

type stubMultiRuntime struct {
	activated map[string]Revision
	store     *Store
}

func (r *stubMultiRuntime) Attach(s *Store)             { r.store = s }
func (r *stubMultiRuntime) Validate(p Policy) error     { return p.Validate() }
func (r *stubMultiRuntime) Activate(rev Revision) error { return nil }
func (r *stubMultiRuntime) Stop()                       {}
func (r *stubMultiRuntime) ActivateAll(revs map[string]Revision) error {
	r.activated = make(map[string]Revision, len(revs))
	for k, v := range revs {
		r.activated[k] = v
	}
	return nil
}

func TestOpenNativeMultiSyncSitesAndBypassMode(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "policy.json")
	rt := &stubMultiRuntime{}
	store, err := OpenNativeMulti(statePath, []string{"default", "a.example.test"}, false, rt)
	if err != nil {
		t.Fatalf("OpenNativeMulti: %v", err)
	}
	if len(rt.activated) != 2 {
		t.Fatalf("activated = %d, want 2", len(rt.activated))
	}

	// Switch a.example.test to bypass mode.
	bypassPolicy := Policy{SchemaVersion: 2, Mode: "bypass", ParanoiaLevel: 1}
	if err := store.change("a.example.test", 1, "apply", bypassPolicy); err != nil {
		t.Fatalf("change to bypass: %v", err)
	}
	if rt.activated["a.example.test"].Policy.Mode != "bypass" {
		t.Fatalf("activated mode = %q, want bypass", rt.activated["a.example.test"].Policy.Mode)
	}

	// Live SyncSites adds b.example.test without wiping a.example.test's bypass policy.
	added, err := store.SyncSites([]string{"default", "a.example.test", "b.example.test"})
	if err != nil || added != 1 {
		t.Fatalf("SyncSites: added=%d err=%v", added, err)
	}
	if rt.activated["a.example.test"].Policy.Mode != "bypass" || rt.activated["b.example.test"].Policy.Mode != "detect-only" {
		t.Fatalf("activated after sync = %+v", rt.activated)
	}

	// Reopening from disk preserves bypass policy and adds new host c.example.test.
	rt2 := &stubMultiRuntime{}
	store2, err := OpenNativeMulti(statePath, []string{"default", "c.example.test"}, false, rt2)
	if err != nil {
		t.Fatalf("reopen OpenNativeMulti: %v", err)
	}
	id, pol, ok := store2.SitePolicy("a.example.test")
	if !ok || id != "a.example.test" || pol.Mode != "bypass" {
		t.Fatalf("reopened a.example.test = id:%q mode:%q ok:%v", id, pol.Mode, ok)
	}
	if id, _, ok := store2.SitePolicy("unknown.example.test"); !ok || id != "default" {
		t.Fatalf("unknown host fallback = id:%q ok:%v, want default", id, ok)
	}
}
