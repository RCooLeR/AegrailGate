package gateway

import (
	"errors"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
)

// LocalAdmin prepares passwordless access for a loopback-only native admin listener.
// The operator tunnel must preserve the browser's Host header.
func LocalAdmin(origin string) (func(http.Handler) http.Handler, error) {
	host, httpOrigin := strings.CutPrefix(origin, "http://")
	address, rawPort, hostErr := net.SplitHostPort(host)
	ip, ipErr := netip.ParseAddr(address)
	port, portErr := strconv.Atoi(rawPort)
	// Browsers omit HTTP's default port when serializing the origin.
	if !httpOrigin || hostErr != nil || ipErr != nil || !ip.IsLoopback() ||
		portErr != nil || port < 1 || port > 65535 || port == 80 ||
		host != net.JoinHostPort(ip.String(), strconv.Itoa(port)) {
		return nil, errors.New("local admin requires an exact HTTP loopback IP origin with an explicit non-default port")
	}
	protection := http.NewCrossOriginProtection()
	return func(next http.Handler) http.Handler {
		protected := protection.Handler(next)
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("Referrer-Policy", "same-origin")
			w.Header().Set("Cross-Origin-Resource-Policy", "same-origin")
			if r.Host != host || !trustedPeer(r.RemoteAddr, []string{"127.0.0.0/8", "::1/128"}) || r.URL.IsAbs() {
				http.Error(w, "invalid local admin connection", http.StatusForbidden)
				return
			}
			safe := r.Method == http.MethodGet || r.Method == http.MethodHead
			origins := r.Header.Values("Origin")
			if (!safe || len(origins) != 0) && (len(origins) != 1 || origins[0] != origin) {
				http.Error(w, "invalid origin", http.StatusForbidden)
				return
			}
			// Allow a browser to follow a link to the panel in a top-level tab.
			navigation := safe && r.Header.Get("Sec-Fetch-Mode") == "navigate" && r.Header.Get("Sec-Fetch-Dest") == "document"
			switch r.Header.Get("Sec-Fetch-Site") {
			case "", "none", "same-origin":
			default:
				if !navigation {
					http.Error(w, "cross-origin admin request", http.StatusForbidden)
					return
				}
			}
			r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
			protected.ServeHTTP(w, r)
		})
	}, nil
}
