package nativeaudit

import (
	"errors"
	"io"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/corazawaf/coraza/v3"
	"github.com/corazawaf/coraza/v3/experimental/plugins"
	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
)

func TestReadGuardResponseUsesCompleteFrame(t *testing.T) {
	const frame = "{\"rule\":1200006,\"status\":403}\n"
	stream := io.MultiReader(strings.NewReader(frame), iotest.ErrReader(errors.New("fixture connection reset")))
	response, err := readGuardResponse(stream)
	if err != nil || response != (GuardResponse{Rule: 1200006, Status: 403}) {
		t.Fatalf("complete frame returned %+v, %v", response, err)
	}

	for name, payload := range map[string]string{
		"truncated JSON":         "{\"rule\":1200006,\"status\":\n",
		"missing newline":        strings.TrimSuffix(frame, "\n"),
		"oversize frame":         strings.Repeat(" ", 256) + frame,
		"second object on line":  strings.TrimSuffix(frame, "\n") + " {}\n",
		"missing decision field": "{\"rule\":1200006}\n",
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := readGuardResponse(strings.NewReader(payload)); err == nil {
				t.Error("invalid guard frame accepted")
			}
		})
	}
}

func TestGuardFeedback(t *testing.T) {
	var calls []GuardRequest
	failFeedback := false
	exchange := func(req GuardRequest) (GuardResponse, error) {
		calls = append(calls, req)
		if req.Phase == "after" && failFeedback {
			return GuardResponse{}, errors.New("fixture unavailable")
		}
		return GuardResponse{}, nil
	}
	plugins.RegisterOperator("fixtureGuardBefore", func(plugintypes.OperatorOptions) (plugintypes.Operator, error) {
		return guardOperator{key: "test-key", phase: "before", exchange: exchange}, nil
	})
	plugins.RegisterOperator("fixtureGuardAfter", func(plugintypes.OperatorOptions) (plugintypes.Operator, error) {
		return guardOperator{key: "test-key", phase: "after", exchange: exchange}, nil
	})
	waf, err := coraza.NewWAF(coraza.NewWAFConfig().WithDirectives(`
SecRuleEngine On
SecAuditEngine Off
SecResponseBodyAccess Off
SecRule UNIQUE_ID "@fixtureGuardBefore" "id:1,phase:1,pass,nolog"
SecRule TX:aegrail_guard_failure "@streq 1" "id:2,phase:1,deny,status:503,nolog"
SecRule UNIQUE_ID "@fixtureGuardAfter" "id:3,phase:5,pass,nolog"
`))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { missedGuardFeedback.Store(false) })
	const id = "0123456789abcdef0123456789abcdef"
	send := func(originStatus string) int {
		tx := waf.NewTransactionWithID(id)
		defer func() { _ = tx.Close() }()
		tx.ProcessConnection("192.0.2.1", 1234, "203.0.113.1", 80)
		tx.ProcessURI("/login?form=first", "POST", "HTTP/1.1")
		tx.AddRequestHeader("User-Agent", "fixture")
		if interruption := tx.ProcessRequestHeaders(); interruption != nil {
			return interruption.Status
		}
		if originStatus != "" {
			tx.AddResponseHeader("X-Aegrail-Origin-Status", originStatus)
		}
		tx.ProcessResponseHeaders(200, "HTTP/1.1")
		tx.ProcessLogging()
		return 0
	}

	if status := send(""); status != 0 || len(calls) != 1 {
		t.Fatalf("request without origin status returned %d with %d calls", status, len(calls))
	}
	if status := send("401"); status != 0 || len(calls) != 3 {
		t.Fatalf("proxied request returned %d with %d calls", status, len(calls))
	}
	want := GuardRequest{Key: "test-key", Phase: "after", ID: id, IP: "192.0.2.1", Method: "POST", URI: "/login?form=first", Agent: "fixture", Status: 401}
	if calls[2] != want {
		t.Errorf("phase 5 did not report the authenticated origin status and request context")
	}
	failFeedback = true
	if status := send("404"); status != 0 || len(calls) != 5 {
		t.Fatalf("request with failed feedback returned %d with %d calls", status, len(calls))
	}
	if status := send("401"); status != 503 || len(calls) != 5 {
		t.Fatalf("request after lost feedback returned %d with %d calls", status, len(calls))
	}
}

func TestGuardFeedbackIgnores1xxAndNotifiesDegradedOnce(t *testing.T) {
	degradedCalls := 0
	prevNotify := notifyGuardDegraded
	notifyGuardDegraded = func() { degradedCalls++ }
	t.Cleanup(func() {
		notifyGuardDegraded = prevNotify
		missedGuardFeedback.Store(false)
	})

	failFeedback := false
	exchange := func(req GuardRequest) (GuardResponse, error) {
		if req.Phase == "after" && failFeedback {
			return GuardResponse{}, errors.New("socket busy")
		}
		return GuardResponse{}, nil
	}
	plugins.RegisterOperator("fixtureGuard1xxBefore", func(plugintypes.OperatorOptions) (plugintypes.Operator, error) {
		return guardOperator{key: "test-key", phase: "before", exchange: exchange}, nil
	})
	plugins.RegisterOperator("fixtureGuard1xxAfter", func(plugintypes.OperatorOptions) (plugintypes.Operator, error) {
		return guardOperator{key: "test-key", phase: "after", exchange: exchange}, nil
	})
	waf, err := coraza.NewWAF(coraza.NewWAFConfig().WithDirectives(`
SecRuleEngine On
SecAuditEngine Off
SecResponseBodyAccess Off
SecRule UNIQUE_ID "@fixtureGuard1xxBefore" "id:1,phase:1,pass,nolog"
SecRule TX:aegrail_guard_failure "@streq 1" "id:2,phase:1,deny,status:503,nolog"
SecRule UNIQUE_ID "@fixtureGuard1xxAfter" "id:3,phase:5,pass,nolog"
`))
	if err != nil {
		t.Fatal(err)
	}
	send := func(originStatus string) int {
		tx := waf.NewTransactionWithID("0123456789abcdef0123456789abcdef")
		defer func() { _ = tx.Close() }()
		tx.ProcessConnection("192.0.2.1", 1234, "203.0.113.1", 80)
		tx.ProcessURI("/", "GET", "HTTP/1.1")
		if interruption := tx.ProcessRequestHeaders(); interruption != nil {
			return interruption.Status
		}
		tx.AddResponseHeader("X-Aegrail-Origin-Status", originStatus)
		tx.ProcessResponseHeaders(200, "HTTP/1.1")
		tx.ProcessLogging()
		return 0
	}

	if status := send("103"); status != 0 || missedGuardFeedback.Load() {
		t.Fatalf("103 Early Hints tripped guard feedback: status=%d latched=%v", status, missedGuardFeedback.Load())
	}
	failFeedback = true
	_ = send("500")
	if !missedGuardFeedback.Load() || degradedCalls != 1 {
		t.Fatalf("expected latch and 1 degraded notification, got latched=%v calls=%d", missedGuardFeedback.Load(), degradedCalls)
	}
	if status := send("200"); status != 503 || degradedCalls != 1 {
		t.Fatalf("subsequent request should fail closed without duplicate notify: status=%d calls=%d", status, degradedCalls)
	}
}
