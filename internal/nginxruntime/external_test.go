package nginxruntime

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

func TestDegradedWorkerRecovery(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		e := &ExternalRuntime{degraded: make(chan struct{}, 1)}
		var reloads atomic.Int32
		go e.recoverDegradedWorkers(ctx, func() error {
			reloads.Add(1)
			return nil
		})
		e.observe("guard-degraded")
		synctest.Wait()
		if got := reloads.Load(); got != 1 {
			t.Fatalf("first notification triggered %d reloads", got)
		}
		for range 10 {
			e.observe("guard-degraded")
		}
		synctest.Wait()
		if reloads.Load() != 1 {
			t.Fatal("worker notifications triggered a reload during cooldown")
		}
		<-time.After(6 * time.Second)
		synctest.Wait()
		if got := reloads.Load(); got != 2 {
			t.Fatalf("expected one coalesced follow-up reload, got %d total", got)
		}
	})
}

func TestDiscoverNPMHostsParsesProxyHostsAndCustomHTTP(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "proxy_host"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "custom"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "proxy_host", "1.conf"), []byte("server {\n  server_name App.Example.org _ localhost *.wild.test;\n}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "custom", "http.conf"), []byte("server {\n  server_name shop1.example.dev shop2.example.dev;\n}\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	hosts := DiscoverNPMHosts(dir)
	want := []string{"app.example.org", "default", "shop1.example.dev", "shop2.example.dev"}
	if !slices.Equal(hosts, want) {
		t.Fatalf("DiscoverNPMHosts = %v, want %v", hosts, want)
	}
}

func TestDiscoverNPMHostsAcceptsFullLengthNames(t *testing.T) {
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "proxy_host"), 0o755); err != nil {
		t.Fatal(err)
	}
	name := strings.Repeat(strings.Repeat("a", 63)+".", 3) + strings.Repeat("z", 61)
	conf := "server_name " + strings.ToUpper(name) + ". " + name + "x " + strings.Repeat("a", 64) + ".test;\n"
	if err := os.WriteFile(filepath.Join(dir, "proxy_host", "1.conf"), []byte(conf), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := DiscoverNPMHosts(dir); !slices.Equal(got, []string{name, "default"}) {
		t.Errorf("expected full length host and default, got %v", got)
	}
}
