package gate

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

type stubMultiRuntime struct {
	mu                sync.Mutex
	activated         map[string]Revision
	singleActivateCnt int
	failNextActivate  error
	store             *Store
}

func (r *stubMultiRuntime) Attach(s *Store)         { r.store = s }
func (r *stubMultiRuntime) Validate(p Policy) error { return p.Validate() }
func (r *stubMultiRuntime) Activate(rev Revision) error {
	r.mu.Lock()
	r.singleActivateCnt++
	r.mu.Unlock()
	return nil
}
func (r *stubMultiRuntime) Stop() {}
func (r *stubMultiRuntime) ActivateAll(revs map[string]Revision) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.failNextActivate != nil {
		err := r.failNextActivate
		r.failNextActivate = nil
		return err
	}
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

func TestNativeMultiLongHostPolicySurvivesSyncAndRestart(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "policy.json")
	name := strings.Repeat("a", 63) + ".example.test"
	other := strings.Repeat("a", 63) + ".other.test"
	rt := &stubMultiRuntime{}
	s, err := OpenNativeMulti(statePath, []string{"default", name}, false, rt)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.change(name, 1, "apply", Policy{SchemaVersion: 2, Mode: "enforce"}); err != nil {
		t.Errorf("apply long hostname: %v", err)
	}
	if added, err := s.SyncSites([]string{name, other}); err != nil || added != 1 {
		t.Errorf("sync added %d, err=%v", added, err)
	}
	s, err = OpenNativeMulti(statePath, []string{"default"}, false, rt)
	if err != nil {
		t.Fatal(err)
	}
	for host, mode := range map[string]string{name: "enforce", other: "detect-only"} {
		if id, p, ok := s.SitePolicy(host); !ok || id != host || p.Mode != mode || rt.activated[host].Policy.Mode != mode {
			t.Errorf("host %s resolved to %s (%s), want its own %s policy", host, id, p.Mode, mode)
		}
	}
}

func TestNativeMultiRejectsIncompleteHostSync(t *testing.T) {
	rt := &stubMultiRuntime{}
	s, err := OpenNativeMulti(filepath.Join(t.TempDir(), "policy.json"), []string{"default"}, false, rt)
	if err != nil {
		t.Fatal(err)
	}
	hosts := make([]string, maxSites)
	for i := range hosts {
		hosts[i] = fmt.Sprintf("site-%d.test", i)
	}
	for _, ids := range [][]string{hosts, {"good.test", "invalid/name"}} {
		if n, err := s.SyncSites(ids); err == nil || n != 0 || len(rt.activated) != 1 {
			t.Errorf("sync admitted a partial host list: added %d, err=%v", n, err)
		}
	}
}

func TestMultiSiteRollbackRestoresAllSitesOnPersistError(t *testing.T) {
	dir := t.TempDir()
	statePath := filepath.Join(dir, "policy.json")
	rt := &stubMultiRuntime{}
	store, err := OpenNativeMulti(statePath, []string{"default", "a.example.test", "b.example.test"}, false, rt)
	if err != nil {
		t.Fatalf("OpenNativeMulti: %v", err)
	}
	// Make persistence fail by placing a regular file where a parent directory is required.
	blocker := filepath.Join(dir, "ordinary-file")
	if err := os.WriteFile(blocker, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	store.path = filepath.Join(blocker, "policy.json")
	err = store.change("a.example.test", 1, "apply", Policy{SchemaVersion: 2, Mode: "enforce", ParanoiaLevel: 1})
	if err == nil {
		t.Fatal("expected persist error")
	}
	rt.mu.Lock()
	defer rt.mu.Unlock()
	if rt.singleActivateCnt != 0 {
		t.Fatalf("single-site Activate called %d times on multi-site rollback, want 0", rt.singleActivateCnt)
	}
	if len(rt.activated) != 3 {
		t.Fatalf("restored %d sites, want all 3: %+v", len(rt.activated), rt.activated)
	}
	if rt.activated["a.example.test"].Policy.Mode != "detect-only" {
		t.Fatalf("a.example.test not restored to detect-only: %+v", rt.activated["a.example.test"])
	}
}

func TestSyncSitesRetriesAfterActivationFailure(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "policy.json")
	rt := &stubMultiRuntime{}
	store, err := OpenNativeMulti(statePath, []string{"default", "a.example.test"}, false, rt)
	if err != nil {
		t.Fatalf("OpenNativeMulti: %v", err)
	}
	rt.failNextActivate = errors.New("simulated reload failure")
	added, err := store.SyncSites([]string{"default", "a.example.test", "b.example.test"})
	if err == nil || added != 0 {
		t.Fatalf("failed SyncSites = added:%d err:%v, want 0 and error", added, err)
	}
	// Next healthy tick must still see b.example.test as missing and add+activate it.
	added2, err := store.SyncSites([]string{"default", "a.example.test", "b.example.test"})
	if err != nil || added2 != 1 {
		t.Fatalf("retry SyncSites = added:%d err:%v, want 1 and nil", added2, err)
	}
	if _, ok := rt.activated["b.example.test"]; !ok {
		t.Fatalf("b.example.test missing from activated map after retry: %+v", rt.activated)
	}
}

func TestSyncSitesConcurrentWithLiveReadsRaceFree(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "policy.json")
	rt := &stubMultiRuntime{}
	store, err := OpenNativeMulti(statePath, []string{"default", "a.example.test"}, false, rt)
	if err != nil {
		t.Fatalf("OpenNativeMulti: %v", err)
	}
	// Avoid unused os import if needed.
	if _, statErr := os.Stat(statePath); statErr != nil {
		t.Fatalf("statePath missing: %v", statErr)
	}

	var wg sync.WaitGroup
	wg.Go(func() {
		for i := range 20 {
			_, _ = store.SyncSites([]string{"default", "a.example.test", fmt.Sprintf("host-%d.example.test", i)})
		}
	})
	wg.Go(func() {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.RemoteAddr = "198.51.100.10:12345"
		p := effectiveProtection(nil)
		for i := range 50 {
			reqID := fmt.Sprintf("%032x", i+1)
			store.NativeControl("a.example.test", reqID, &p, req, false, 0)
			store.NativeMatch("a.example.test", reqID, 941100)
			store.NativeHit("a.example.test", reqID, "198.51.100.10", "GET", 200, true)
			_ = store.blocks("a.example.test")
		}
	})
	wg.Wait()
}
