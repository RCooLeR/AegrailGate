package nginxruntime

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	gate "github.com/RCooLeR/AegrailGate"
	"github.com/RCooLeR/AegrailGate/internal/nativeaudit"
)

const telemetrySocket = "/tmp/aegrail-nginx-traffic.sock"

// Existing socket nodes can remain after a crash. The caller owns the runtime
// lock and the loopback admin address before removing these fixed paths.
func clearSocket(path string) error {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil || info.Mode()&os.ModeSocket == 0 {
		return errors.New("native IPC path is occupied")
	}
	return os.Remove(path)
}

func (m *Runtime) ListenIPC(ctx context.Context) error {
	if err := clearSocket(telemetrySocket); err != nil {
		return err
	}
	if err := clearSocket(nativeaudit.GuardSocketPath); err != nil {
		return err
	}
	t, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: telemetrySocket, Net: "unixgram"})
	if err != nil {
		return err
	}
	g, err := net.Listen("unix", nativeaudit.GuardSocketPath)
	if err != nil {
		t.Close()
		return err
	}
	for _, path := range []string{telemetrySocket, nativeaudit.GuardSocketPath} {
		if err := os.Chmod(path, 0600); err != nil {
			g.Close()
			t.Close()
			return err
		}
	}
	go func() { <-ctx.Done(); g.Close(); t.Close() }()
	go m.serveGuard(g)
	go func() {
		buf := make([]byte, 1024)
		for {
			n, _, err := t.ReadFromUnix(buf)
			if err != nil {
				return
			}
			if n < len(buf) {
				m.observe(string(buf[:n]))
			}
		}
	}()
	return nil
}

func (m *Runtime) observe(line string) {
	if strings.TrimSpace(line) == "guard-degraded" {
		go m.recoverDegradedWorker()
		return
	}
	s := m.store.Load()
	if s == nil {
		return
	}
	if strings.HasPrefix(line, "rule ") {
		fields := strings.Fields(line)
		if len(fields) != 3 {
			return
		}
		id, err := strconv.Atoi(fields[2])
		if err == nil {
			s.NativeMatch(m.Site, fields[1], id)
		}
		return
	}
	_, msg, ok := strings.Cut(line, " gate: ")
	if !ok {
		return
	}
	fields := strings.Fields(msg)
	if len(fields) != 5 {
		return
	}
	status, err := strconv.Atoi(fields[3])
	if err == nil {
		s.NativeHit(m.Site, fields[0], fields[1], fields[2], status, fields[4] != "-")
	}
}

func (m *Runtime) serveGuard(l net.Listener) {
	// Bound simultaneous connections while absorbing short bursts before rejecting.
	slots := make(chan struct{}, 256)
	for {
		c, err := l.Accept()
		if err != nil {
			return
		}
		select {
		case slots <- struct{}{}:
			go func() { defer func() { <-slots }(); defer c.Close(); m.handleGuard(c) }()
		default:
			timer := time.NewTimer(25 * time.Millisecond)
			select {
			case slots <- struct{}{}:
				timer.Stop()
				go func() { defer func() { <-slots }(); defer c.Close(); m.handleGuard(c) }()
			case <-timer.C:
				c.Close()
			}
		}
	}
}

func (m *Runtime) handleGuard(c net.Conn) {
	c.SetDeadline(time.Now().Add(250 * time.Millisecond))
	var msg nativeaudit.GuardRequest
	d := json.NewDecoder(io.LimitReader(c, nativeaudit.GuardRequestLimit+1))
	d.DisallowUnknownFields()
	if d.Decode(&msg) != nil || !validID(msg.ID) || len(msg.Method) > 32 || len(msg.URI) > 8192 || len(msg.Agent) > 8192 {
		return
	}
	p, ok := m.policies.Load(msg.Key)
	s := m.store.Load()
	if !ok || s == nil || (msg.Phase != "before" && msg.Phase != "after") {
		return
	}
	ip, err := netip.ParseAddr(msg.IP)
	if err != nil || ip.Zone() != "" {
		return
	}
	u, err := url.ParseRequestURI(msg.URI)
	if err != nil || u.IsAbs() {
		return
	}
	r := &http.Request{Method: msg.Method, URL: u, RemoteAddr: ip.String(), Header: make(http.Header)}
	r.Header.Set("User-Agent", msg.Agent)
	after := msg.Phase == "after"
	if after && (msg.Status < 100 || msg.Status > 599) {
		return
	}
	id, code := s.NativeControl(m.Site, msg.ID, p.(*gate.Protection), r, after, msg.Status)
	_ = json.NewEncoder(c).Encode(nativeaudit.GuardResponse{Rule: id, Status: code})
}

func validID(id string) bool {
	if len(id) != 32 {
		return false
	}
	for _, c := range id {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}
