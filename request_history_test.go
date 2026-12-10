package gate

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestRequestHistoryRestoresPrivateHits(t *testing.T) {
	base := t.TempDir()
	state, directory := filepath.Join(base, "policy.json"), filepath.Join(base, "history")
	open := func() *Store {
		t.Helper()
		s, err := OpenDemo(state, []string{"one", "two"})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = s.CloseRequestHistory() })
		return s
	}
	visit := func(s *Store, site string) string {
		t.Helper()
		r := httptest.NewRequest(http.MethodGet, "/catalog?topic=%3Ch1%3EGarden+notes%3C%2Fh1%3E&token=synthetic-token&q=synthetic%40private", nil)
		r.Header.Set("Authorization", "Bearer synthetic-authorization")
		r.Header.Set("Cookie", "identity=synthetic-cookie")
		r.Header.Set("X-AegrailGate-Demo", "marker")
		w := httptest.NewRecorder()
		s.Middleware(site, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusNoContent)
		})).ServeHTTP(w, r)
		if w.Code != http.StatusNoContent {
			t.Fatalf("request returned %d", w.Code)
		}
		return w.Header().Get("X-Request-ID")
	}
	s := open()
	policy, err := os.ReadFile(state)
	if err != nil {
		t.Fatal(err)
	}
	earlier := visit(s, "one")
	if err := s.EnableRequestHistory("one", directory); err != nil {
		t.Fatal(err)
	}
	requestID := visit(s, "one")
	visit(s, "two")
	if err := s.CloseRequestHistory(); err != nil {
		t.Fatal(err)
	}
	files, err := os.ReadDir(directory)
	if err != nil || len(files) != 1 {
		t.Fatalf("expected one per-site history file, got %d entries, %v", len(files), err)
	}
	raw, err := os.ReadFile(filepath.Join(directory, files[0].Name()))
	if err != nil {
		t.Fatal(err)
	}
	const captured = "/catalog?topic=%3Ch1%3EGarden+notes%3C%2Fh1%3E&token=[redacted]&q=[redacted]"
	if bytes.Contains(raw, []byte("synthetic-")) || !bytes.Contains(raw, []byte(captured)) {
		t.Fatal("history did not retain exactly the sanitized target")
	}
	if current, err := os.ReadFile(state); err != nil || !bytes.Equal(current, policy) {
		t.Fatal("traffic modified the policy file")
	}
	s = open()
	if err := s.EnableRequestHistory("one", directory); err != nil {
		t.Fatal(err)
	}
	hits := s.traffic("one")
	if len(hits) != 2 || hits[0].RequestID != requestID || hits[0].Target != captured || !slices.Equal(hits[0].matchedRules, []int{DemoRuleID}) || hits[1].RequestID != earlier || hits[1].Target != "" {
		t.Fatal("retained rows or private matched rules failed to restore in order")
	}
	if len(s.traffic("two")) != 0 || len(s.view("one").Sites[0].Events) != 0 {
		t.Fatal("private history crossed the site or exportable event boundary")
	}
}

func TestRequestHistoryAcceptsCanonicalTargets(t *testing.T) {
	settings := &Protection{LoginPaths: []string{"/custom-login"}, HistoryQueryKeys: []string{"colour"}}
	for _, input := range []string{
		"/catalog?topic=%3Ch1%3EGarden+notes%3C%2Fh1%3E&s=" + url.QueryEscape("сад і город"),
		"/catalog?page=2&sort=updated-desc&lang=uk-UA&rest_route=%2Fwp%2Fv2%2Fposts%2F321",
		"/catalog?rest_route=" + url.QueryEscape(strings.Repeat("/é", 22)),
		"/catalog?colour=midnight+blue&size=large&accesskey=fixture&colour=%ZZ",
		"/catalog?topic=ambiguous;token=fixture",
		"/catalog?topic=contains+%26+and+%3D",
		"/custom-login/fixture?topic=fixture",
		"/posts/1095/4a91eb8c-b3f2-42c1-ab92-43d61c9d3192/thumb.png",
		"/archive/a%2Freset/synthetic?q=fixture",
		"/" + strings.Repeat("directory-with-a-long-readable-label/", 24) + "?topic=flower",
	} {
		u, err := url.Parse(input)
		if err != nil {
			t.Fatal(err)
		}
		if target := liveRequestTarget(u, settings); !validHistoryTarget(target) {
			t.Errorf("cannot restore captured target %q", target)
		}
	}
}

func TestRequestHistoryBoundsIdleExpiryAndRecovery(t *testing.T) {
	s := &Store{sites: map[string]*siteState{"one": {}}}
	directory := filepath.Join(t.TempDir(), "history")
	if err := s.EnableRequestHistory("one", directory); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.CloseRequestHistory() })
	site := s.sites["one"]
	history := site.requestHistory
	path := filepath.Join(directory, history.name)
	for i := range maxHits + 3 {
		s.recordHit(site, historyTestHit(i))
	}
	readHistoryUntil(t, path, func(rows []requestHistoryRow) bool {
		return len(rows) == maxHits && rows[0].RequestID == historyTestHit(3).RequestID && rows[maxHits-1].RequestID == historyTestHit(maxHits+2).RequestID
	})
	// Age the in-memory rows, then exercise the store's idle expiry callback.
	s.mu.Lock()
	for i := range site.hits.size {
		site.hits.rows[(site.hits.head+i)%maxHits].Time = time.Now().Add(-eventTTL - time.Minute)
	}
	site.timer.Stop()
	s.mu.Unlock()
	s.expire(site)
	readHistoryUntil(t, path, func(rows []requestHistoryRow) bool { return len(rows) == 0 })
	if err := s.CloseRequestHistory(); err != nil {
		t.Fatal(err)
	}
	expired := requestHistoryRow{Hit: historyTestHit(12)}
	expired.Time = time.Now().Add(-eventTTL - time.Minute)
	fresh := requestHistoryRow{Hit: historyTestHit(15)}
	fresh.Time = time.Now().Add(-time.Minute)
	data, err := json.Marshal(requestHistoryFile{1, "one", []requestHistoryRow{expired, fresh}})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path+".tmp", []byte(`{"schema_version":`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := s.EnableRequestHistory("one", directory); err != nil {
		t.Fatal(err)
	}
	if hits := s.traffic("one"); len(hits) != 1 || hits[0].RequestID != fresh.RequestID {
		t.Fatal("startup did not drop expired traffic")
	}
	readHistoryUntil(t, path, func(rows []requestHistoryRow) bool { return len(rows) == 1 && rows[0].RequestID == fresh.RequestID })
	if _, err := os.Stat(path + ".tmp"); !os.IsNotExist(err) {
		t.Fatal("a partial write survived startup")
	}
}

func TestRequestHistoryRejectsCorruptDataAndSurfacesWriteFailure(t *testing.T) {
	base := t.TempDir()
	s, err := OpenDemo(filepath.Join(base, "policy.json"), []string{"one"})
	if err != nil {
		t.Fatal(err)
	}
	directory := filepath.Join(base, "history")
	if err := s.EnableRequestHistory("one", "history"); err != errHistoryDirectory {
		t.Fatalf("relative history directory accepted: %v", err)
	}
	if err := s.EnableRequestHistory("one", directory); err != nil {
		t.Fatal(err)
	}
	if s.RequestHistoryError("one") != nil {
		t.Fatal("successful setup did not clear the earlier error")
	}
	t.Cleanup(func() { _ = s.CloseRequestHistory() })
	site := s.sites["one"]
	path := filepath.Join(directory, site.requestHistory.name)
	if err := os.Mkdir(path+".tmp", 0700); err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	s.Middleware("one", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})).ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/catalog?q=flowers", nil))
	deadline := time.Now().Add(4 * time.Second)
	for s.RequestHistoryError("one") == nil && time.Now().Before(deadline) {
		time.Sleep(15 * time.Millisecond)
	}
	if s.RequestHistoryError("one") != errHistoryWrite || len(s.traffic("one")) != 1 || w.Code != http.StatusNoContent {
		t.Fatal("write failure was hidden or stopped live traffic")
	}
	if err := os.Remove(path + ".tmp"); err != nil {
		t.Fatal(err)
	}
	if err := s.CloseRequestHistory(); err != nil {
		t.Fatal(err)
	}
	readHistoryUntil(t, path, func(rows []requestHistoryRow) bool { return len(rows) == 1 })
	corrupt := requestHistoryRow{Hit: historyTestHit(2)}
	corrupt.Time = time.Now().Add(-time.Minute)
	corrupt.Target = "/catalog?access_token=synthetic-private-value"
	written, err := json.Marshal(requestHistoryFile{1, "one", []requestHistoryRow{corrupt}})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, written, 0600); err != nil {
		t.Fatal(err)
	}
	if err := s.EnableRequestHistory("one", directory); err != errHistoryData || site.captureTargets.Load() {
		t.Fatalf("corrupt history enabled capture: %v", err)
	}
	if s.RequestHistoryError("one") != errHistoryData {
		t.Fatal("corrupt history was hidden from operator status")
	}
	if after, err := os.ReadFile(path); err != nil || !bytes.Equal(after, written) {
		t.Fatal("failed recovery replaced the existing file")
	}
}

func TestRequestHistoryToleratesMinorNTPClockSkew(t *testing.T) {
	base := t.TempDir()
	s, err := OpenDemo(filepath.Join(base, "policy.json"), []string{"one"})
	if err != nil {
		t.Fatal(err)
	}
	directory := filepath.Join(base, "history")
	if err := s.EnableRequestHistory("one", directory); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(directory, s.sites["one"].requestHistory.name)
	if err := s.CloseRequestHistory(); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	first := requestHistoryRow{Hit: historyTestHit(3)}
	first.Time = now.Add(-10 * time.Second)
	second := requestHistoryRow{Hit: historyTestHit(4)}
	second.Time = now.Add(-20 * time.Second)
	skewed, err := json.Marshal(requestHistoryFile{1, "one", []requestHistoryRow{first, second}})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, skewed, 0600); err != nil {
		t.Fatal(err)
	}
	if err := s.EnableRequestHistory("one", directory); err != nil {
		t.Fatalf("minor NTP clock skew failed EnableRequestHistory: %v", err)
	}
	t.Cleanup(func() { _ = s.CloseRequestHistory() })
	if hits := s.traffic("one"); len(hits) != 2 {
		t.Fatalf("restored skewed history count = %d, want 2", len(hits))
	}
}

func historyTestHit(i int) Hit {
	return Hit{SiteID: "one", Route: "Site page", Target: "/catalog?colour=green", Method: "GET", IP: "192.0.2.4", Class: "other", Action: "allowed", Status: 200, RequestID: fmt.Sprintf("%032x", i)}
}

func readHistoryUntil(t *testing.T, path string, check func([]requestHistoryRow) bool) {
	t.Helper()
	deadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		if data, err := os.ReadFile(path); err == nil {
			var snapshot requestHistoryFile
			if decodeStrict(bytes.NewReader(data), &snapshot) == nil && check(snapshot.Rows) {
				return
			}
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatal("expected private snapshot was not written")
}
