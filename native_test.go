package gate

import (
	"errors"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type nativeFixture struct {
	last           Revision
	fail           bool
	refuseRevision int64
	stopped        bool
}

func (*nativeFixture) Attach(*Store)         {}
func (*nativeFixture) Validate(Policy) error { return nil }
func (f *nativeFixture) Stop()               { f.stopped = true }
func (f *nativeFixture) Activate(r Revision) error {
	if f.fail || f.refuseRevision == r.Version {
		return errors.New("worker unavailable")
	}
	f.last = r
	return nil
}

func TestNativePersistenceFailureRestoresOrStops(t *testing.T) {
	for _, canRestore := range []bool{true, false} {
		f := &nativeFixture{}
		dir := t.TempDir()
		s, err := OpenNative(filepath.Join(dir, "policy.json"), "demo", false, f)
		if err != nil {
			t.Fatal(err)
		}
		// Put a regular file where the next write would require a directory.
		blocker := filepath.Join(dir, "ordinary-file")
		if err := os.WriteFile(blocker, []byte("fixture"), 0600); err != nil {
			t.Fatal(err)
		}
		s.path = filepath.Join(blocker, "policy.json")
		if !canRestore {
			f.refuseRevision = 1
		}
		p := f.last.Policy
		p.Mode = "enforce"
		err = s.change("demo", 1, "apply", p)
		if !errors.Is(err, errStorage) || s.view("demo").Sites[0].Active.Version != 1 || f.stopped == canRestore {
			t.Fatal("native persistence failure reported unconfirmed state")
		}
		if canRestore && f.last.Version != 1 {
			t.Fatal("previous worker policy was not restored")
		}
	}
}

func TestNativeActivationRequiresWorkerAcknowledgement(t *testing.T) {
	f := &nativeFixture{}
	path := filepath.Join(t.TempDir(), "policy.json")
	s, err := OpenNative(path, "demo", true, f)
	if err != nil {
		t.Fatal(err)
	}
	p := f.last.Policy
	if !p.Protection.BruteForce || p.Mode != "detect-only" {
		t.Fatal("native initial profile omitted defaults")
	}
	p.Mode = "enforce"
	f.fail = true
	if err := s.change("demo", 1, "apply", p); err == nil {
		t.Fatal("unconfirmed revision published")
	}
	f.fail = false
	s, err = OpenNative(path, "demo", true, f)
	if err != nil || f.last.Version != 1 || f.last.Policy.Mode != "detect-only" {
		t.Fatal("failed change persisted")
	}
	if err := s.change("demo", 1, "apply", p); err != nil {
		t.Fatal(err)
	}
	if err := s.change("demo", 2, "rollback", Policy{}); err != nil {
		t.Fatal(err)
	}
	if f.last.Version != 3 || f.last.Policy.Mode != "detect-only" {
		t.Fatal("rollback did not reach native runtime")
	}
}

func TestNativeTelemetryOrderAndPrivacy(t *testing.T) {
	f := &nativeFixture{}
	s, err := OpenNative(filepath.Join(t.TempDir(), "p.json"), "demo", true, f)
	if err != nil {
		t.Fatal(err)
	}
	for i, ruleFirst := range []bool{true, false} {
		id := []string{strings.Repeat("a", 32), strings.Repeat("b", 32)}[i]
		r := httptest.NewRequest("GET", "/private-name/wp-login.php?q=secret", nil)
		r.Header.Set("User-Agent", "private-crawler")
		s.NativeControl("demo", id, f.last.Policy.Protection, r, false, 0)
		if ruleFirst {
			s.NativeMatch("demo", id, 1200006)
		}
		s.NativeHit("demo", id, "::ffff:192.0.2.1", "GET", 403, false)
		if !ruleFirst {
			s.NativeMatch("demo", id, 1200006)
		}
		h := s.traffic("demo")[0]
		e := s.view("demo").Sites[0].Events[0]
		if h.Action != "blocked" || h.RuleID != 1200006 || h.Class != "crawler" || h.Route != "/wp-login.php" || h.IP != "192.0.2.1" || h.UserAgent != "private-crawler" || e.Route != h.Route || e.Action != h.Action {
			t.Fatal("native telemetry lost sanitized decision, user agent, or request correlation")
		}
	}
	s.NativeHit("demo", "private-invalid-id", "192.0.2.1", "GET", 404, true)
	if len(s.traffic("demo")) != 2 {
		t.Fatal("invalid traffic retained")
	}
}

func TestNativeLegacyPolicyHasNoTrafficControls(t *testing.T) {
	f := &nativeFixture{}
	s, err := OpenNative(filepath.Join(t.TempDir(), "policy.json"), "demo", false, f)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.change("demo", 1, "apply", Policy{SchemaVersion: 1, Mode: "enforce"}); err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest("GET", "/wp-login.php", nil)
	for _, after := range []bool{false, true} {
		rule, status := s.NativeControl("demo", strings.Repeat("a", 32), f.last.Policy.Protection, r, after, 200)
		if rule != 0 || status != 0 {
			t.Fatalf("legacy traffic guard returned rule %d status %d", rule, status)
		}
	}
}
