// Command aegrail-nginx packages the pinned rules and manages the native Linux worker.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	gate "github.com/RCooLeR/AegrailGate"
	"github.com/RCooLeR/AegrailGate/internal/gateway"
	"github.com/RCooLeR/AegrailGate/internal/nginxpolicy"
	"github.com/RCooLeR/AegrailGate/internal/nginxruntime"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		log.Fatal(err)
	}
}

func run(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: aegrail-nginx bundle|serve|serve-npm|admin-stream|admin-tunnel")
	}
	switch args[0] {
	case "bundle":
		fs := flag.NewFlagSet("bundle", flag.ContinueOnError)
		out := fs.String("out", "/etc/aegrail-gate/rules", "empty rule bundle directory")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		return nginxpolicy.Bundle(*out)
	case "admin-stream":
		return gateway.AdminStream()
	case "admin-tunnel":
		fs := flag.NewFlagSet("admin-tunnel", flag.ContinueOnError)
		container := fs.String("container", "", "local native Nginx container")
		port := fs.Int("port", 9092, "port on IPv6 host loopback")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer cancel()
		return gateway.NativeTunnel(ctx, *container, *port)
	case "serve":
		fs := flag.NewFlagSet("serve", flag.ContinueOnError)
		demo := fs.Bool("demo-marker", false, "load the harmless fixture marker in a local demo")
		site := fs.String("site", "demo", "configured protected site ID")
		origin := fs.String("admin-origin", "http://[::1]:9092", "exact browser origin of the private operator tunnel")
		localAdmin := fs.Bool("local-admin", false, "allow passwordless access through a private local operator tunnel")
		historyDir := fs.String("request-history-dir", "", "private directory for bounded, redacted request targets and traffic history")
		eventSink := fs.String("event-sink", "", "optional absolute JSONL path for sanitized WAF events")
		ipFeedURL := fs.String("ip-feed-url", "", "optional HTTPS IP policy feed URL")
		workers := fs.Int("workers", 1, "number of native Nginx worker processes (1-16)")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if *workers < 1 || *workers > 16 {
			return errors.New("workers must be between 1 and 16")
		}
		return serve(*site, *origin, *demo, *localAdmin, *historyDir, *eventSink, *ipFeedURL, *workers)
	case "serve-npm":
		fs := flag.NewFlagSet("serve-npm", flag.ContinueOnError)
		statePath := fs.String("state", "/data/aegrail-gate/policy.json", "multi-site policy state JSON file")
		rulesDir := fs.String("rules-dir", "/var/lib/aegrail-gate/npm", "directory where shared rules.conf is staged")
		bundlePath := fs.String("bundle", "/etc/aegrail-gate/rules", "pinned Coraza + CRS bundle directory")
		npmData := fs.String("npm-data", "/data/nginx", "NPM nginx data directory for host auto-discovery")
		adminListen := fs.String("admin-listen", "127.0.0.1:9090", "loopback admin HTTP listen address")
		origin := fs.String("admin-origin", "http://127.0.0.1:9090", "exact browser origin for admin mutations")
		localAdmin := fs.Bool("local-admin", false, "allow passwordless admin access on loopback/private tunnel")
		historyDir := fs.String("request-history-dir", "", "optional directory for redacted request history")
		eventSink := fs.String("event-sink", "/data/aegrail-gate/gate-events.jsonl", "optional rotating JSONL sink for sanitized WAF events")
		ipFeedURL := fs.String("ip-feed-url", "", "optional HTTPS IP policy feed URL")
		demo := fs.Bool("demo-marker", false, "enable harmless demo marker")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		return serveNPM(*statePath, *rulesDir, *bundlePath, *npmData, *adminListen, *origin, *localAdmin, *historyDir, *eventSink, *ipFeedURL, *demo)
	default:
		return fmt.Errorf("unknown command %q", args[0])
	}
}

func validateEndpoints(adminListen, origin, ipFeedURL string) error {
	if err := gateway.ValidateAdminListen(adminListen); err != nil {
		return err
	}
	if err := gateway.ValidateAdminOrigin(origin); err != nil {
		return err
	}
	if ipFeedURL != "" {
		return gate.ValidateIPFeedURL(ipFeedURL)
	}
	return nil
}

func serve(site, origin string, demo, localAdmin bool, historyDir, eventSink, ipFeedURL string, workers int) (result error) {
	const adminListen = "127.0.0.1:9090"
	if err := validateEndpoints(adminListen, origin, ipFeedURL); err != nil {
		return err
	}
	var wrapAdmin func(http.Handler) (http.Handler, error)
	if localAdmin {
		wrap, err := gateway.LocalAdmin(origin)
		if err != nil {
			return err
		}
		wrapAdmin = func(next http.Handler) (http.Handler, error) { return wrap(next), nil }
	} else {
		rawToken, err := os.ReadFile(os.Getenv("AEGRAIL_GATE_ADMIN_TOKEN_FILE"))
		token := strings.TrimSpace(string(rawToken))
		if err != nil || len(token) < 32 {
			return errors.New("a private admin token file with at least 32 characters is required")
		}
		wrapAdmin = func(next http.Handler) (http.Handler, error) { return gateway.Admin(next, token, origin) }
	}
	const dir = "/var/lib/aegrail-gate/native"
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	owner, err := lockOwner(dir + "/owner.lock")
	if err != nil {
		return err
	}
	defer owner.Close()
	l, err := net.Listen("tcp4", adminListen)
	if err != nil {
		return err
	}
	defer l.Close()
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	runtime := &nginxruntime.Runtime{Demo: demo, LocalAdmin: localAdmin, Site: site, Workers: workers}
	if err := runtime.ListenIPC(ctx); err != nil {
		return err
	}
	var store *gate.Store
	defer func() {
		runtime.Stop()
		if store != nil {
			result = errors.Join(result, store.CloseRequestHistory(), store.CloseEventSink())
		}
	}()
	store, err = gate.OpenNative(dir+"/policy.json", site, demo, runtime)
	if err != nil {
		return err
	}
	if historyDir != "" {
		if err := store.EnableRequestHistory(site, historyDir); err != nil {
			log.Printf("private request history unavailable: %v", err)
		}
	}
	if eventSink != "" {
		if err := store.EnableEventSink(eventSink, 0); err != nil {
			log.Printf("event sink unavailable: %v", err)
		}
	}
	if ipFeedURL != "" {
		store.StartIPFeedPoller(ctx, gate.IPFeedConfig{
			URL:         ipFeedURL,
			BearerToken: os.Getenv("AEGRAIL_GATE_IP_FEED_TOKEN"),
			HMACSecret:  os.Getenv("AEGRAIL_GATE_IP_FEED_HMAC_SECRET"),
			OnError:     func(err error) { log.Printf("ip feed sync warning: %v", err) },
		})
	}
	store.SetDeployment(site, gate.Deployment{Adapter: "Native Nginx / Coraza", AdminListener: adminListen, AdminOrigin: origin})
	h, err := wrapAdmin(store.Admin(site))
	if err != nil {
		return err
	}
	server := &http.Server{Handler: h, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 60 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 32 << 10}
	defer server.Close()
	stopped := make(chan error, 1)
	go func() { stopped <- server.Serve(l) }()
	select {
	case <-ctx.Done():
		return nil
	case <-runtime.Done():
		return errors.New("native Nginx exited")
	case err := <-stopped:
		return err
	}
}

func serveNPM(statePath, rulesDir, bundlePath, npmData, adminListen, origin string, localAdmin bool, historyDir, eventSink, ipFeedURL string, demo bool) (result error) {
	if err := validateEndpoints(adminListen, origin, ipFeedURL); err != nil {
		return err
	}
	var wrapAdmin func(http.Handler) (http.Handler, error)
	if localAdmin {
		wrap, err := gateway.LocalAdmin(origin)
		if err != nil {
			return err
		}
		wrapAdmin = func(next http.Handler) (http.Handler, error) { return wrap(next), nil }
	} else {
		token := strings.TrimSpace(os.Getenv("AEGRAIL_GATE_ADMIN_TOKEN"))
		if token == "" {
			if tokenFile := strings.TrimSpace(os.Getenv("AEGRAIL_GATE_ADMIN_TOKEN_FILE")); tokenFile != "" {
				rawToken, err := os.ReadFile(tokenFile)
				if err != nil {
					return errors.New("cannot read AEGRAIL_GATE_ADMIN_TOKEN_FILE")
				}
				token = strings.TrimSpace(string(rawToken))
			}
		}
		if len(token) < 32 {
			return errors.New("AEGRAIL_GATE_ADMIN_TOKEN or AEGRAIL_GATE_ADMIN_TOKEN_FILE (>= 32 chars) is required")
		}
		wrapAdmin = func(next http.Handler) (http.Handler, error) { return gateway.Admin(next, token, origin) }
	}

	if err := os.MkdirAll(filepath.Dir(statePath), 0o755); err != nil {
		return err
	}
	if err := os.MkdirAll(rulesDir, 0o755); err != nil {
		return err
	}
	owner, err := lockOwner(filepath.Join(filepath.Dir(statePath), "owner.lock"))
	if err != nil {
		return err
	}
	defer owner.Close()

	l, err := net.Listen("tcp", adminListen)
	if err != nil {
		return err
	}
	defer l.Close()

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	rt := &nginxruntime.ExternalRuntime{
		Demo:        demo,
		BundlePath:  bundlePath,
		RulesDir:    rulesDir,
		ReloadNginx: true,
	}
	if err := rt.ListenIPC(ctx); err != nil {
		return err
	}

	hosts := nginxruntime.DiscoverNPMHosts(npmData)
	store, err := gate.OpenNativeMulti(statePath, hosts, demo, rt)
	if err != nil {
		return err
	}
	defer func() {
		result = errors.Join(result, store.CloseRequestHistory(), store.CloseEventSink())
	}()

	configureHost := func(host string) {
		if historyDir != "" {
			if err := store.EnableRequestHistory(host, filepath.Join(historyDir, host)); err != nil {
				log.Printf("request history unavailable for %s: %v", host, err)
			}
		}
		store.SetDeployment(host, gate.Deployment{
			Adapter:       "Nginx Proxy Manager / Coraza",
			PublicHost:    host,
			AdminListener: adminListen,
			AdminOrigin:   origin,
			StatePath:     statePath,
		})
	}
	for _, host := range hosts {
		configureHost(host)
	}
	if eventSink != "" {
		if err := store.EnableEventSink(eventSink, 0); err != nil {
			log.Printf("event sink unavailable: %v", err)
		}
	}
	if ipFeedURL != "" {
		store.StartIPFeedPoller(ctx, gate.IPFeedConfig{
			URL:         ipFeedURL,
			BearerToken: os.Getenv("AEGRAIL_GATE_IP_FEED_TOKEN"),
			HMACSecret:  os.Getenv("AEGRAIL_GATE_IP_FEED_HMAC_SECRET"),
			OnError:     func(err error) { log.Printf("ip feed sync warning: %v", err) },
		})
	}

	// Periodically pick up newly added NPM proxy hosts without restarting.
	if npmData != "" {
		go func() {
			ticker := time.NewTicker(30 * time.Second)
			defer ticker.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
					discovered := nginxruntime.DiscoverNPMHosts(npmData)
					addedHosts, err := store.SyncSitesAdded(discovered)
					if err != nil {
						log.Printf("aegrail-gate: host sync warning: %v", err)
					} else if len(addedHosts) > 0 {
						for _, host := range addedHosts {
							configureHost(host)
						}
						log.Printf("aegrail-gate: discovered %d new NPM host(s)", len(addedHosts))
					}
				}
			}
		}()
	}

	h, err := wrapAdmin(store.Admin(""))
	if err != nil {
		return err
	}
	server := &http.Server{Handler: h, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 60 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 32 << 10}
	defer server.Close()
	stopped := make(chan error, 1)
	go func() { stopped <- server.Serve(l) }()
	log.Printf("aegrail-gate NPM helper listening on %s (%d site(s) loaded)", adminListen, len(hosts))
	select {
	case <-ctx.Done():
		return nil
	case err := <-stopped:
		return err
	}
}
