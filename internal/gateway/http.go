package gateway

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	gate "github.com/RCooLeR/AegrailGate"
)

// Public exposes only configured site middleware and fixed backend routes.
func Public(c Config, store *gate.Store) http.Handler {
	routes := make(map[string]http.Handler)
	for _, site := range c.Sites {
		target, _ := url.Parse(site.Upstream)
		proxy := &httputil.ReverseProxy{
			ErrorLog: log.New(io.Discard, "", 0),
			Rewrite: func(p *httputil.ProxyRequest) {
				p.SetURL(target)
				for name := range p.Out.Header {
					lower := strings.ToLower(name)
					if lower == "forwarded" || strings.HasPrefix(lower, "x-forwarded-") || lower == "x-real-ip" {
						p.Out.Header.Del(name)
					}
				}
				p.Out.Header.Del("Proxy-Authorization")
				p.SetXForwarded()
				if scheme, ok := p.In.Context().Value(forwardedSchemeKey{}).(string); ok {
					p.Out.Header.Set("X-Forwarded-Proto", scheme)
				}
			},
			Transport: &http.Transport{Proxy: nil, DialContext: (&net.Dialer{Timeout: 5 * time.Second}).DialContext, TLSHandshakeTimeout: 5 * time.Second, ResponseHeaderTimeout: 15 * time.Second, IdleConnTimeout: 30 * time.Second, MaxIdleConnsPerHost: 8},
			ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
				http.Error(w, "upstream unavailable", http.StatusBadGateway)
			},
		}
		routes[site.Host] = store.Middleware(site.ID, deadline(proxy, 30*time.Second))
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodConnect || r.URL.IsAbs() || strings.HasPrefix(r.URL.Path, "/_aegrail-gate") {
			http.NotFound(w, r)
			return
		}
		host := strings.ToLower(r.Host)
		if h, _, err := net.SplitHostPort(host); err == nil {
			host = h
		}
		handler := routes[host]
		if handler == nil {
			http.NotFound(w, r)
			return
		}
		r = r.Clone(r.Context())
		if trustedPeer(r.RemoteAddr, c.TrustedProxies) {
			values := r.Header.Values("X-Forwarded-Proto")
			if len(values) == 1 && (values[0] == "http" || values[0] == "https") {
				r = r.WithContext(context.WithValue(r.Context(), forwardedSchemeKey{}, values[0]))
			}
		}
		r.RemoteAddr = clientAddress(r, c.TrustedProxies)
		// Do not let downstream middleware interpret a second forwarding chain.
		for name := range r.Header {
			lower := strings.ToLower(name)
			if lower == "forwarded" || strings.HasPrefix(lower, "x-forwarded-") || lower == "x-real-ip" {
				r.Header.Del(name)
			}
		}
		handler.ServeHTTP(w, r)
	})
}

type forwardedSchemeKey struct{}

func trustedPeer(remote string, prefixes []string) bool {
	host, _, err := net.SplitHostPort(remote)
	if err != nil {
		return false
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return false
	}
	for _, raw := range prefixes {
		prefix, _ := netip.ParsePrefix(raw)
		if prefix.Contains(ip.Unmap()) {
			return true
		}
	}
	return false
}

func clientAddress(r *http.Request, trusted []string) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return r.RemoteAddr
	}
	for _, raw := range trusted {
		prefix, _ := netip.ParsePrefix(raw)
		if prefix.Contains(ip.Unmap()) {
			// NPM must overwrite X-Forwarded-For, never append client input.
			values := r.Header.Values("X-Forwarded-For")
			if len(values) != 1 {
				break
			}
			forwarded := strings.TrimSpace(values[0])
			if client, err := netip.ParseAddr(forwarded); err == nil {
				return net.JoinHostPort(client.Unmap().String(), "0")
			}
			break
		}
	}
	return r.RemoteAddr
}

func deadline(next http.Handler, timeout time.Duration) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), timeout)
		defer cancel()
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// Admin authenticates every request and requires an exact Origin on mutations.
func Admin(next http.Handler, token, origin string) (http.Handler, error) {
	if len(token) < 32 {
		return nil, errors.New("admin token must contain at least 32 characters")
	}
	digest := sha256.Sum256([]byte(token))
	var mu sync.Mutex
	var attempts int
	var started time.Time
	protected := http.NewCrossOriginProtection().Handler(next)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Referrer-Policy", "no-referrer")
		mu.Lock()
		if time.Since(started) >= time.Minute {
			started = time.Now()
			attempts = 0
		}
		allowed := attempts < 20
		if allowed {
			attempts++
		}
		mu.Unlock()
		if !allowed {
			http.Error(w, "try later", http.StatusTooManyRequests)
			return
		}
		user, password, ok := r.BasicAuth()
		candidate := sha256.Sum256([]byte(password))
		if !ok || user != "admin" || subtle.ConstantTimeCompare(candidate[:], digest[:]) != 1 {
			w.Header().Set("WWW-Authenticate", `Basic realm="AegrailGate", charset="UTF-8"`)
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		mu.Lock()
		attempts = 0
		mu.Unlock()
		if r.Method != http.MethodGet && r.Method != http.MethodHead && r.Header.Get("Origin") != origin {
			http.Error(w, "invalid origin", http.StatusForbidden)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
		protected.ServeHTTP(w, r)
	}), nil
}

// Run binds both listeners before serving and shuts them down on cancellation.
func Run(ctx context.Context, c Config, token string) (result error) {
	if len(c.AdminClients) == 0 {
		c.AdminClients = []string{"127.0.0.0/8", "::1/128"}
	}
	if err := c.Validate(); err != nil {
		return err
	}
	ids := make([]string, 0, len(c.Sites))
	for _, s := range c.Sites {
		ids = append(ids, s.ID)
	}
	open := gate.Open
	if c.DemoMarker {
		open = gate.OpenDemo
	}
	store, err := open(c.StatePath, ids)
	if err != nil {
		return err
	}
	defer func() {
		result = errors.Join(result, store.CloseRequestHistory(), store.CloseEventSink())
	}()
	if c.EventSinkPath != "" {
		if err := store.EnableEventSink(c.EventSinkPath, 0); err != nil {
			log.Printf("event sink unavailable: %v", err)
		}
	}
	if c.IPFeedURL != "" {
		store.StartIPFeedPoller(ctx, gate.IPFeedConfig{
			URL:         c.IPFeedURL,
			BearerToken: os.Getenv("AEGRAIL_GATE_IP_FEED_TOKEN"),
			HMACSecret:  os.Getenv("AEGRAIL_GATE_IP_FEED_HMAC_SECRET"),
			OnError:     func(err error) { log.Printf("ip feed sync warning: %v", err) },
		})
	}
	for _, site := range c.Sites {
		if site.RequestHistoryDir != "" {
			if err := store.EnableRequestHistory(site.ID, site.RequestHistoryDir); err != nil {
				log.Printf("private request history unavailable for site %s: %v", site.ID, err)
			}
		}
		store.SetDeployment(site.ID, gate.Deployment{
			Adapter: "HTTP gateway", PublicHost: site.Host, Upstream: site.Upstream,
			PublicListener: c.Listen, AdminListener: c.AdminListen, TrustedProxies: c.TrustedProxies,
			AdminOrigin: c.AdminOrigin, AdminClients: c.AdminClients,
		})
	}
	admin, err := Admin(store.Admin(""), token, c.AdminOrigin)
	if err != nil {
		return err
	}
	servers := []*http.Server{{Addr: c.Listen, Handler: Public(c, store)}, {Addr: c.AdminListen, Handler: admin}}
	listeners := make([]net.Listener, 0, 2)
	for _, server := range servers {
		l, err := net.Listen("tcp", server.Addr)
		if err != nil {
			for _, opened := range listeners {
				opened.Close()
			}
			return err
		}
		listeners = append(listeners, l)
		server.ReadHeaderTimeout = 5 * time.Second
		server.ReadTimeout = 30 * time.Second
		server.WriteTimeout = 35 * time.Second
		server.IdleTimeout = 60 * time.Second
		server.MaxHeaderBytes = 32 << 10
		server.ErrorLog = log.New(io.Discard, "", 0)
	}
	listeners[1] = &adminListener{Listener: listeners[1], prefixes: c.AdminClients}
	errorsOut := make(chan error, 2)
	for i, server := range servers {
		go func(s *http.Server, l net.Listener) { errorsOut <- s.Serve(l) }(server, listeners[i])
	}
	select {
	case <-ctx.Done():
		err = nil
	case err = <-errorsOut:
	}
	shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for _, server := range servers {
		if shutdownErr := server.Shutdown(shutdown); shutdownErr != nil {
			server.Close()
		}
	}
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

type adminListener struct {
	net.Listener
	prefixes []string
}

func (l *adminListener) Accept() (net.Conn, error) {
	for {
		conn, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		if trustedPeer(conn.RemoteAddr().String(), l.prefixes) {
			return conn, nil
		}
		conn.Close()
	}
}
