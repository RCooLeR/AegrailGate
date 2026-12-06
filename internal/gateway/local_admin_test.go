package gateway

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestLocalAdminOrigin(t *testing.T) {
	for _, origin := range []string{"http://127.0.0.1:9093", "http://[::1]:9093"} {
		if _, err := LocalAdmin(origin); err != nil {
			t.Errorf("rejected %q: %v", origin, err)
		}
	}
	for _, origin := range []string{
		"https://[::1]:9093", "http://localhost:9093", "http://192.168.1.2:9093",
		"http://[::1]", "http://[::1]:80", "http://[::1]:65536", "http://[::1]:09093",
		"http://[::1]:9093/", "http://[::1]:9093?", "http://user@[::1]:9093",
	} {
		if _, err := LocalAdmin(origin); err == nil {
			t.Errorf("accepted %q", origin)
		}
	}
}

func TestLocalAdminRequests(t *testing.T) {
	const origin = "http://[::1]:9093"
	wrap, err := LocalAdmin(origin)
	if err != nil {
		t.Fatal(err)
	}
	admin := wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNoContent) }))
	for _, tc := range []struct {
		name, method, host, peer, origin, fetchSite, mode, dest string
		want                                                    int
	}{
		{name: "tunneled read", method: "GET", want: 204},
		{name: "rebinding host", method: "GET", host: "other.example:9093", want: 403},
		{name: "wrong port", method: "GET", host: "[::1]:9092", want: 403},
		{name: "nonloopback peer", method: "GET", peer: "192.0.2.1:49152", want: 403},
		{name: "cross-origin read", method: "GET", origin: "http://other.example:9093", want: 403},
		{name: "same-site cross-origin fetch", method: "GET", fetchSite: "same-site", want: 403},
		{name: "cross-site fetch", method: "GET", fetchSite: "cross-site", want: 403},
		{name: "cross-site iframe", method: "GET", fetchSite: "cross-site", mode: "navigate", dest: "iframe", want: 403},
		{name: "link into the panel", method: "GET", fetchSite: "cross-site", mode: "navigate", dest: "document", want: 204},
		{name: "same-origin mutation", method: "POST", origin: origin, fetchSite: "same-origin", want: 204},
		{name: "mutation without origin", method: "POST", want: 403},
		{name: "null mutation origin", method: "POST", origin: "null", want: 403},
		{name: "wrong mutation origin", method: "POST", origin: "http://[::1]:9092", want: 403},
		{name: "duplicate mutation origin", method: "POST", origin: origin + " " + origin, want: 403},
		{name: "cross-site mutation", method: "POST", origin: origin, fetchSite: "cross-site", want: 403},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(tc.method, "/", nil)
			r.Host = "[::1]:9093"
			r.RemoteAddr = "127.0.0.1:49152"
			if tc.host != "" {
				r.Host = tc.host
			}
			if tc.peer != "" {
				r.RemoteAddr = tc.peer
			}
			for _, value := range strings.Fields(tc.origin) {
				r.Header.Add("Origin", value)
			}
			r.Header.Set("Sec-Fetch-Site", tc.fetchSite)
			r.Header.Set("Sec-Fetch-Mode", tc.mode)
			r.Header.Set("Sec-Fetch-Dest", tc.dest)
			if tc.name == "tunneled read" {
				r.SetBasicAuth("ignored", "ignored")
			}
			w := httptest.NewRecorder()
			admin.ServeHTTP(w, r)
			if w.Code != tc.want {
				t.Fatalf("status %d, want %d", w.Code, tc.want)
			}
		})
	}
}
