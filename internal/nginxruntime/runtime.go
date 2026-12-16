// Package nginxruntime manages the single Nginx master owned by the native adapter.
package nginxruntime

import (
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	gate "github.com/RCooLeR/AegrailGate"
	"github.com/RCooLeR/AegrailGate/internal/nativeaudit"
	"github.com/RCooLeR/AegrailGate/internal/nginxpolicy"
)

const work = "/var/lib/aegrail-gate/native"
const bundle = "/etc/aegrail-gate/rules"
const binary = "/usr/sbin/nginx"
const config = "/etc/nginx/nginx.conf"

type generation struct {
	dir       string
	revision  int64
	challenge string
	key       string
}

type Runtime struct {
	Demo        bool
	LocalAdmin  bool
	Site        string
	Workers     int
	store       atomic.Pointer[gate.Store]
	mu          sync.Mutex
	current     *generation
	master      *exec.Cmd
	done        chan struct{}
	lastRecover time.Time
	policies    sync.Map // Workers in a graceful reload can still use their previous revision.
}

func (m *Runtime) Attach(store *gate.Store) { m.store.Store(store) }

func (m *Runtime) Validate(p gate.Policy) error {
	rules, err := nginxpolicy.Render(p, bundle, m.Demo)
	if err != nil {
		return err
	}
	if err := nginxpolicy.Check(rules); err != nil {
		return errors.New("native Coraza rejected the staged rules")
	}
	return nil
}

func (m *Runtime) stage(rev gate.Revision) (*generation, error) {
	rules, err := nginxpolicy.Render(rev.Policy, bundle, m.Demo)
	if err != nil {
		return nil, err
	}
	if err = nginxpolicy.Check(rules); err != nil {
		return nil, errors.New("native Coraza rejected the staged rules")
	}
	dir, err := os.MkdirTemp(work, "generation-")
	if err != nil {
		return nil, err
	}
	var nonce [16]byte
	rand.Read(nonce[:])
	g := &generation{dir: dir, revision: rev.Version, challenge: fmt.Sprintf("%x", nonce)}
	worker := fmt.Sprintf("client_max_body_size %d;\ncoraza on;\ncoraza_rules_file %s/rules.conf;\nadd_header X-Request-ID $request_id always;\nadd_header X-Aegrail-Origin-Status $upstream_status always;\n", nginxpolicy.BodyCeiling(rev.Policy.Protection), dir)
	if m.LocalAdmin || m.Demo {
		worker += fmt.Sprintf("add_header X-Aegrail-Revision %d always;\n", rev.Version)
	}
	// Probe headers and challenge exist only on the private 127.0.0.1:8081 server
	// so worker PID and production revision headers never leak to public clients.
	probe := fmt.Sprintf("add_header X-Aegrail-Revision %d always;\nadd_header X-Aegrail-Worker $pid always;\ncoraza_rules 'SecRule REQUEST_HEADERS:X-Aegrail-Probe \"@streq %s\" \"id:1199999,phase:1,t:none,deny,status:418,nolog,noauditlog\"';\n", rev.Version, g.challenge)
	for name, data := range map[string][]byte{"rules.conf": rules, "worker.conf": []byte(worker), "probe.conf": []byte(probe), "sha256": []byte(fmt.Sprintf("%x\n", sha256.Sum256(rules)))} {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0600); err != nil {
			g.remove()
			return nil, err
		}
	}
	return g, nil
}

func (g *generation) remove() {
	for _, name := range []string{"rules.conf", "worker.conf", "probe.conf", "sha256"} {
		_ = os.Remove(filepath.Join(g.dir, name))
	}
	_ = os.Remove(g.dir)
}

func (g *generation) selectFiles() error {
	link := filepath.Join(work, "next")
	_ = os.Remove(link)
	if err := os.Symlink(g.dir, link); err != nil {
		return err
	}
	return os.Rename(link, filepath.Join(work, "active"))
}

func (m *Runtime) Activate(rev gate.Revision) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	g, err := m.stage(rev)
	if err != nil {
		return err
	}
	previous := m.current
	key := nativeaudit.GuardKey(rev.Policy.Protection)
	g.key = key
	m.policies.Store(key, rev.Policy.Protection)
	if err = m.load(g); err != nil {
		// A failed candidate can still have reached a worker. Restore and
		// probe the previous generation before accepting further admin edits.
		if previous == nil || m.load(previous) != nil {
			m.stop()
		}
		if previous == nil || previous.key != key {
			m.policies.Delete(key)
		}
		g.remove()
		return fmt.Errorf("native policy activation failed: %w", err)
	}
	m.policies.Range(func(other, _ any) bool {
		if other != key {
			m.policies.Delete(other)
		}
		return true
	})
	m.current = g
	if previous != nil {
		previous.remove()
	}
	// On a restart the policy file is authoritative. Remove only generation
	// files created by this adapter once the new worker has been confirmed.
	dirs, _ := filepath.Glob(filepath.Join(work, "generation-*"))
	for _, dir := range dirs {
		info, err := os.Lstat(dir)
		if err == nil && info.IsDir() && dir != g.dir {
			(&generation{dir: dir}).remove()
		}
	}
	return nil
}

func (m *Runtime) load(g *generation) error {
	if err := g.selectFiles(); err != nil {
		return err
	}
	workers := m.Workers
	if workers <= 0 {
		workers = 1
	}
	globalDirectives := fmt.Sprintf("daemon off; worker_processes %d;", workers)
	if err := exec.Command(binary, "-t", "-c", config, "-g", globalDirectives).Run(); err != nil {
		return errors.New("nginx configuration check failed")
	}
	if m.master == nil {
		m.master = exec.Command(binary, "-c", config, "-g", globalDirectives)
		m.master.Stderr = os.Stderr
		if err := m.master.Start(); err != nil {
			m.master = nil
			return err
		}
		m.done = make(chan struct{})
		go func(cmd *exec.Cmd, done chan struct{}) { _ = cmd.Wait(); close(done) }(m.master, m.done)
	} else if err := m.master.Process.Signal(syscall.Signal(1)); err != nil {
		return err
	}
	transport := &http.Transport{DisableKeepAlives: true}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 600 * time.Millisecond, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	confirmed := map[string]bool{}
	for until := time.Now().Add(12 * time.Second); time.Now().Before(until); {
		select {
		case <-m.done:
			return errors.New("nginx master exited")
		default:
		}
		req, _ := http.NewRequest("GET", "http://127.0.0.1:8081/revision", nil)
		req.Header.Set("X-Aegrail-Probe", g.challenge)
		resp, err := client.Do(req)
		if err == nil {
			io.Copy(io.Discard, io.LimitReader(resp.Body, 2048))
			resp.Body.Close()
			if resp.StatusCode == 418 && resp.Header.Get("X-Aegrail-Revision") == strconv.FormatInt(g.revision, 10) {
				workerPID := resp.Header.Get("X-Aegrail-Worker")
				if pidPattern.MatchString(workerPID) {
					confirmed[workerPID] = true
				}
				if allWorkersConfirmed(m.master.Process.Pid, confirmed, workers) {
					return nil
				}
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	return errors.New("serving Nginx worker did not confirm the policy generation")
}

var pidPattern = regexp.MustCompile("^[1-9][0-9]{0,9}$")

// allWorkersConfirmed verifies that the Nginx master currently owns exactly
// expectedWorkers worker processes and every one of them has answered a probe
// for the newly activated generation (no stale workers left behind).
func allWorkersConfirmed(master int, confirmed map[string]bool, expectedWorkers int) bool {
	if expectedWorkers <= 0 {
		expectedWorkers = 1
	}
	children, err := os.ReadFile(fmt.Sprintf("/proc/%d/task/%d/children", master, master))
	if err != nil {
		return false
	}
	pids := strings.Fields(string(children))
	if len(pids) != expectedWorkers {
		return false
	}
	for _, pid := range pids {
		if !pidPattern.MatchString(pid) || !confirmed[pid] {
			return false
		}
	}
	return true
}

func (m *Runtime) Done() <-chan struct{} { return m.done }

// recoverDegradedWorker replaces a worker whose phase-5 guard feedback latch
// tripped, rate-limited so repeated datagrams trigger a single graceful reload.
func (m *Runtime) recoverDegradedWorker() {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.master == nil || m.current == nil {
		return
	}
	now := time.Now()
	if !m.lastRecover.IsZero() && now.Sub(m.lastRecover) < 5*time.Second {
		return
	}
	m.lastRecover = now
	_ = m.load(m.current)
}

func (m *Runtime) Stop() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.stop()
}

func (m *Runtime) stop() {
	if m.master == nil {
		return
	}
	_ = m.master.Process.Signal(syscall.Signal(15))
	select {
	case <-m.done:
	case <-time.After(5 * time.Second):
		_ = m.master.Process.Kill()
		<-m.done
	}
}
