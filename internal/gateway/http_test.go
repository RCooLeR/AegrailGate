package gateway

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	gate "github.com/RCooLeR/AegrailGate"
)

func testConfig() Config {
	return Config{Listen: "127.0.0.1:8080", AdminListen: "127.0.0.1:9090", AdminOrigin: "http://127.0.0.1:9090", StatePath: "state.json", Sites: []Site{{ID: "demo", Host: "demo.test", Upstream: "http://127.0.0.1:9999"}}}
}

func TestClientAddressTrust(t *testing.T) {
	for _, tc := range []struct{ name, peer, forwarded, want string }{
		{"trusted", "192.0.2.2:10", "198.51.100.1", "198.51.100.1:0"},
		{"untrusted", "192.0.2.3:10", "198.51.100.1", "192.0.2.3:10"},
		{"chain rejected", "192.0.2.2:10", "198.51.100.1, 192.0.2.3", "192.0.2.2:10"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest("GET", "/", nil)
			r.RemoteAddr = tc.peer
			r.Header.Set("X-Forwarded-For", tc.forwarded)
			if got := clientAddress(r, []string{"192.0.2.2/32"}); got != tc.want {
				t.Fatalf("got %q want %q", got, tc.want)
			}
		})
	}
	r := httptest.NewRequest("GET", "/", nil)
	r.RemoteAddr = "192.0.2.2:10"
	r.Header.Add("X-Forwarded-For", "198.51.100.1")
	r.Header.Add("X-Forwarded-For", "198.51.100.2")
	if got := clientAddress(r, []string{"192.0.2.2/32"}); got != r.RemoteAddr {
		t.Fatalf("accepted duplicate forwarded header: %s", got)
	}
}

func TestRequestDeadline(t *testing.T) {
	h := deadline(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-r.Context().Done()
		if !errors.Is(r.Context().Err(), context.DeadlineExceeded) {
			t.Error("missing total deadline")
		}
		w.WriteHeader(http.StatusBadGateway)
	}), 10*time.Millisecond)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", "/", nil))
	if w.Code != 502 {
		t.Fatalf("timeout status %d", w.Code)
	}
}

func TestAdminListenerRejectsOtherNetwork(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	restricted := &adminListener{Listener: l, prefixes: []string{"192.0.2.1/32"}}
	done := make(chan struct{})
	go func() {
		defer close(done)
		conn, _ := restricted.Accept()
		if conn != nil {
			conn.Close()
		}
	}()
	conn, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetReadDeadline(time.Now().Add(time.Second))
	var b [1]byte
	_, err = conn.Read(b[:])
	if !errors.Is(err, io.EOF) {
		t.Fatalf("disallowed network was not closed: %v", err)
	}
	l.Close()
	<-done
}

func TestPublicFixedRoutesAndHeaders(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Forwarded") != "" || r.Header.Get("X-Real-IP") != "" || r.Header.Get("X-Forwarded-Host") != "demo.test" || r.Header.Get("X-Forwarded-For") != "198.51.100.1" || r.Header.Get("X-Forwarded-Proto") != "https" {
			t.Errorf("unexpected forwarding headers: %v", r.Header)
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer backend.Close()
	c := testConfig()
	c.StatePath = filepath.Join(t.TempDir(), "state.json")
	c.Sites[0].Upstream = backend.URL
	c.TrustedProxies = []string{"192.0.2.2/32"}
	store, err := gate.Open(c.StatePath, []string{"demo"})
	if err != nil {
		t.Fatal(err)
	}
	h := Public(c, store)
	for _, tc := range []struct {
		host, path string
		status     int
	}{{"demo.test", "/", 204}, {"unknown.test", "/", 404}, {"demo.test", "/_aegrail-gate", 404}, {"demo.test", "/admin", 204}} {
		r := httptest.NewRequest("GET", tc.path, nil)
		r.Host = tc.host
		r.RemoteAddr = "192.0.2.2:100"
		r.Header.Set("X-Forwarded-For", "198.51.100.1")
		r.Header.Set("X-Forwarded-Proto", "https")
		r.Header.Set("X-Forwarded-Host", "untrusted.test")
		r.Header.Set("Forwarded", "for=192.0.2.99")
		r.Header.Set("X-Real-IP", "192.0.2.99")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != tc.status {
			t.Fatalf("%s%s: status %d", tc.host, tc.path, w.Code)
		}
	}
	backend.Close()
	r := httptest.NewRequest("GET", "/", nil)
	r.Host = "demo.test"
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 502 {
		t.Fatalf("unavailable upstream: %d", w.Code)
	}
}

func TestAdminAuthenticationAndOrigin(t *testing.T) {
	token := "test-only-token-at-least-32-characters"
	h, err := Admin(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) }), token, "http://127.0.0.1:9090")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		auth   bool
		origin string
		want   int
	}{{false, "", 401}, {true, "", 403}, {true, "http://other.test", 403}, {true, "http://127.0.0.1:9090", 204}} {
		r := httptest.NewRequest("POST", "/", nil)
		r.Host = "127.0.0.1:9090"
		if tc.auth {
			r.SetBasicAuth("admin", token)
		}
		r.Header.Set("Origin", tc.origin)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != tc.want {
			t.Fatalf("got %d want %d", w.Code, tc.want)
		}
	}
}

func TestConfigRejectsPublicAdminAndDynamicUpstream(t *testing.T) {
	for _, addr := range []string{"0.0.0.0:9090", ":9090", "8.8.8.8:9090", "localhost:9090", "10.0.0.1:9090", "[fd00::1]:9090"} {
		c := testConfig()
		c.AdminListen = addr
		c.AdminOrigin = "https://admin.example.test"
		if c.Validate() == nil {
			t.Errorf("accepted %s", addr)
		}
	}
	c := testConfig()
	c.Sites[0].Upstream = "http://user:password@localhost"
	if c.Validate() == nil {
		t.Fatal("accepted credentialed upstream")
	}
}

func TestManagementAndFeedTransports(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*Config)
		valid  bool
	}{
		{"loopback tunnel", func(c *Config) { c.AdminOrigin = "http://[::1]:9090" }, true},
		{"TLS proxy", func(c *Config) { c.AdminListen = "[::1]:9090"; c.AdminOrigin = "https://admin.example.test" }, true},
		{"remote HTTP origin", func(c *Config) { c.AdminOrigin = "http://admin.example.test" }, false},
		{"remote clients", func(c *Config) { c.AdminClients = []string{"192.168.1.0/24"} }, false},
		{"HTTP feed", func(c *Config) { c.IPFeedURL = "http://feed.example.test/policy" }, false},
		{"HTTPS feed", func(c *Config) { c.IPFeedURL = "https://feed.example.test/policy" }, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := testConfig()
			tc.change(&c)
			if err := c.Validate(); (err == nil) != tc.valid {
				t.Fatalf("Validate = %v, want valid=%t", err, tc.valid)
			}
		})
	}
}
