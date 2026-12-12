package gate

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"
)

const (
	EventSinkSchema        = "aegrail.gate.event.v1"
	defaultEventSinkRotate = 16 << 20 // 16 MiB
	eventSinkQueueCap      = 4096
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

// EventSinkStats exposes cumulative event export counters for observability.
type EventSinkStats struct {
	Written int64
	Dropped int64
	Errors  int64
}

type jsonlEventSink struct {
	mu       sync.Mutex
	path     string
	maxBytes int64
	file     *os.File
	written  int64

	queueMu sync.RWMutex
	closed  bool
	queue   chan Hit
	wg      sync.WaitGroup

	writtenTotal atomic.Int64
	droppedTotal atomic.Int64
	errorsTotal  atomic.Int64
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
	sink := &jsonlEventSink{
		path:     filePath,
		maxBytes: maxBytes,
		file:     f,
		written:  written,
		queue:    make(chan Hit, eventSinkQueueCap),
	}
	sink.wg.Go(func() {
		for h := range sink.queue {
			sink.writeHit(h)
		}
	})
	return sink, nil
}

func (e *jsonlEventSink) enqueueHit(h Hit) {
	if e == nil || sinkEventType(h) == "" {
		return
	}
	e.queueMu.RLock()
	if e.closed {
		e.queueMu.RUnlock()
		e.droppedTotal.Add(1)
		return
	}
	select {
	case e.queue <- h:
	default:
		e.droppedTotal.Add(1)
	}
	e.queueMu.RUnlock()
}

func (e *jsonlEventSink) stats() EventSinkStats {
	if e == nil {
		return EventSinkStats{}
	}
	return EventSinkStats{
		Written: e.writtenTotal.Load(),
		Dropped: e.droppedTotal.Load(),
		Errors:  e.errorsTotal.Load(),
	}
}

func (e *jsonlEventSink) reopenLocked() error {
	f, err := os.OpenFile(e.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		e.file = nil
		return err
	}
	e.file = f
	if info, statErr := f.Stat(); statErr == nil {
		e.written = info.Size()
	} else {
		e.written = 0
	}
	return nil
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
		e.errorsTotal.Add(1)
		return
	}
	line = append(line, '\n')

	e.mu.Lock()
	defer e.mu.Unlock()
	if e.file == nil {
		if err := e.reopenLocked(); err != nil {
			e.errorsTotal.Add(1)
			return
		}
	}
	if e.written+int64(len(line)) > e.maxBytes {
		_ = e.file.Close()
		e.file = nil
		if renameErr := os.Rename(e.path, e.path+".1"); renameErr != nil {
			// Rotation failed: keep the original file intact by reopening with O_APPEND
			// rather than truncating away unread events.
			e.errorsTotal.Add(1)
			if openErr := e.reopenLocked(); openErr != nil {
				e.errorsTotal.Add(1)
				return
			}
		} else {
			next, openErr := os.OpenFile(e.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
			if openErr != nil {
				e.errorsTotal.Add(1)
				return
			}
			e.file = next
			e.written = 0
		}
	}
	n, writeErr := e.file.Write(line)
	e.written += int64(n)
	if writeErr != nil || n != len(line) {
		e.errorsTotal.Add(1)
		return
	}
	e.writtenTotal.Add(1)
}

func (e *jsonlEventSink) close() error {
	if e == nil {
		return nil
	}
	e.queueMu.Lock()
	if !e.closed {
		e.closed = true
		close(e.queue)
	}
	e.queueMu.Unlock()
	e.wg.Wait()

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

// EventSinkStats returns cumulative JSONL export counters for the active sink.
func (s *Store) EventSinkStats() EventSinkStats {
	s.mu.RLock()
	sink := s.eventSink
	s.mu.RUnlock()
	return sink.stats()
}

func (s *Store) emitSinkHit(h Hit) {
	s.mu.RLock()
	sink := s.eventSink
	s.mu.RUnlock()
	if sink != nil {
		sink.writeHit(h)
	}
}
