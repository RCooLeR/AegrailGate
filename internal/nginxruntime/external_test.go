package nginxruntime

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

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
