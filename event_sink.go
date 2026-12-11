package gate

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"time"
)

const (
	EventSinkSchema        = "aegrail.gate.event.v1"
	defaultEventSinkRotate = 16 << 20 // 16 MiB
)

// SinkEvent is a sanitized security event emitted to the opt-in JSONL event
// sink for external collectors such as the Aegrail Agent. Raw bodies, headers,
// cookies, and credentials are never included.
type SinkEvent struct {
	Schema    string    `json:"schema"`
	Time      time.Time `json:"time"`
	SiteID    string    `json:"site_id"`
	EventType string    `json:"event_type"`
	Action    string    `json:"action"`
	IP        string    `json:"ip,omitempty"`
	Method    string    `json:"method,omitempty"`
	Route     string    `json:"route,omitempty"`
	Status    int       `json:"status,omitempty"`
	RuleID    int       `json:"rule_id,omitempty"`
	RequestID string    `json:"request_id,omitempty"`
	Class     string    `json:"class,omitempty"`
}

type jsonlEventSink struct {
	mu       sync.Mutex
	path     string
	maxBytes int64
	file     *os.File
	written  int64
}

func openJSONLEventSink(filePath string, maxBytes int64) (*jsonlEventSink, error) {
	if !filepath.IsAbs(filePath) {
		return nil, errors.New("event sink path must be absolute")
	}
	if maxBytes <= 0 {
		maxBytes = defaultEventSinkRotate
	}
	if err := os.MkdirAll(filepath.Dir(filePath), 0o755); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(filePath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return nil, err
	}
	var written int64
	if info, err := f.Stat(); err == nil {
		written = info.Size()
	}
	return &jsonlEventSink{path: filePath, maxBytes: maxBytes, file: f, written: written}, nil
}

func (e *jsonlEventSink) writeHit(h Hit) {
	if e == nil {
		return
	}
	eventType := sinkEventType(h)
	if eventType == "" {
		return
	}
	ts := h.Time.UTC()
	if h.Time.IsZero() {
		ts = time.Now().UTC()
	}
	rec := SinkEvent{
		Schema:    EventSinkSchema,
		Time:      ts,
		SiteID:    h.SiteID,
		EventType: eventType,
		Action:    h.Action,
		IP:        h.IP,
		Method:    h.Method,
		Route:     h.Route,
		Status:    h.Status,
		RuleID:    h.RuleID,
		RequestID: h.RequestID,
		Class:     h.Class,
	}
	line, err := json.Marshal(rec)
	if err != nil {
		return
	}
	line = append(line, '\n')

	e.mu.Lock()
	defer e.mu.Unlock()
	if e.file == nil {
		return
	}
	if e.written+int64(len(line)) > e.maxBytes {
		_ = e.file.Close()
		_ = os.Rename(e.path, e.path+".1")
		next, err := os.OpenFile(e.path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
		if err != nil {
			e.file = nil
			return
		}
		e.file = next
		e.written = 0
	}
	n, _ := e.file.Write(line)
	e.written += int64(n)
}

func (e *jsonlEventSink) close() error {
	if e == nil {
		return nil
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.file == nil {
		return nil
	}
	err := e.file.Close()
	e.file = nil
	return err
}

func sinkEventType(h Hit) string {
	switch h.Action {
	case "blocked":
		if h.RuleID == requestRateRule || h.RuleID == notFoundRule || h.RuleID == loginFailureRule || h.RuleID == resetAttemptRule {
			return "waf.lockout"
		}
		return "waf.blocked"
	case "detected":
		return "waf.detected"
	case "rejected":
		return "waf.rejected"
	default:
		return ""
	}
}

// EnableEventSink configures an opt-in rotating JSONL file sink for sanitized
// WAF events (blocked, detected, lockout, rejected). Pass maxBytes <= 0 for the
// default 16 MiB rotation threshold.
func (s *Store) EnableEventSink(filePath string, maxBytes int64) error {
	sink, err := openJSONLEventSink(filePath, maxBytes)
	if err != nil {
		return err
	}
	s.mu.Lock()
	prev := s.eventSink
	s.eventSink = sink
	s.mu.Unlock()
	if prev != nil {
		_ = prev.close()
	}
	return nil
}

// CloseEventSink closes any active opt-in JSONL event sink.
func (s *Store) CloseEventSink() error {
	s.mu.Lock()
	sink := s.eventSink
	s.eventSink = nil
	s.mu.Unlock()
	return sink.close()
}

func (s *Store) emitSinkHit(h Hit) {
	s.mu.RLock()
	sink := s.eventSink
	s.mu.RUnlock()
	if sink != nil {
		sink.writeHit(h)
	}
}
