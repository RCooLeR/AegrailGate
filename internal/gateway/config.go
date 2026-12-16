// Package gateway wires the reusable gate into a fixed-route reverse proxy.
package gateway

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	gate "github.com/RCooLeR/AegrailGate"
)

// Config is the strict startup-only routing and listener configuration.
type Config struct {
	DemoMarker     bool     `json:"-"`
	Listen         string   `json:"listen"`
	AdminListen    string   `json:"admin_listen"`
	AdminOrigin    string   `json:"admin_origin"`
	AdminClients   []string `json:"admin_clients"`
	StatePath      string   `json:"state_path"`
	EventSinkPath  string   `json:"event_sink_path,omitempty"`
	IPFeedURL      string   `json:"ip_feed_url,omitempty"`
	TrustedProxies []string `json:"trusted_proxies"`
	Sites          []Site   `json:"sites"`
}

// Site maps one public DNS hostname to a fixed upstream origin.
type Site struct {
	ID                string `json:"id"`
	Host              string `json:"host"`
	Upstream          string `json:"upstream"`
	RequestHistoryDir string `json:"request_history_dir,omitempty"`
}

// Load rejects unknown fields and trailing JSON values before validating addresses.
func Load(path string) (Config, error) {
	f, err := os.Open(path)
	if err != nil {
		return Config{}, err
	}
	defer f.Close()
	var c Config
	d := json.NewDecoder(io.LimitReader(f, 1<<20))
	d.DisallowUnknownFields()
	if err := d.Decode(&c); err != nil {
		return c, err
	}
	if err := d.Decode(new(any)); err != io.EOF {
		return c, errors.New("config must contain one JSON object")
	}
	return c, c.Validate()
}

// ValidateAdminListen confines the plaintext admin server to an explicit loopback IP.
func ValidateAdminListen(addr string) error {
	ap, err := netip.ParseAddrPort(addr)
	if err != nil || !ap.Addr().IsLoopback() || ap.Addr().Zone() != "" || ap.Port() == 0 {
		return errors.New("admin listener requires a loopback IP and port")
	}
	return nil
}

// ValidateAdminOrigin permits TLS termination or a local operator tunnel.
func ValidateAdminOrigin(origin string) error {
	u, err := url.Parse(origin)
	if err != nil || u.Hostname() == "" || u.User != nil || u.Path != "" || strings.ContainsAny(origin, "?#") {
		return errors.New("invalid admin_origin")
	}
	ip, err := netip.ParseAddr(u.Hostname())
	if u.Scheme != "https" && !(u.Scheme == "http" && err == nil && ip.IsLoopback() && ip.Zone() == "") {
		return errors.New("admin_origin requires HTTPS or an HTTP loopback IP")
	}
	return nil
}

// Validate rejects ambiguous routes, credentialed upstreams and unsafe admin binds.
func (c Config) Validate() error {
	if c.StatePath == "" || len(c.Sites) == 0 {
		return errors.New("state_path and sites are required")
	}
	if c.EventSinkPath != "" && !filepath.IsAbs(c.EventSinkPath) {
		return errors.New("event_sink_path must be an absolute path")
	}
	if c.IPFeedURL != "" {
		if err := gate.ValidateIPFeedURL(c.IPFeedURL); err != nil {
			return err
		}
	}
	if _, _, err := net.SplitHostPort(c.Listen); err != nil {
		return errors.New("invalid listen address")
	}
	if err := ValidateAdminListen(c.AdminListen); err != nil {
		return err
	}
	if c.Listen == c.AdminListen {
		return errors.New("admin_listen must be distinct from listen")
	}
	if err := ValidateAdminOrigin(c.AdminOrigin); err != nil {
		return err
	}
	for _, prefix := range c.TrustedProxies {
		if _, err := netip.ParsePrefix(prefix); err != nil {
			return fmt.Errorf("invalid trusted proxy prefix: %w", err)
		}
	}
	for _, raw := range c.AdminClients {
		prefix, err := netip.ParsePrefix(raw)
		if err != nil || !prefix.Masked().Addr().IsLoopback() {
			return errors.New("admin_clients require loopback prefixes")
		}
	}
	hosts, ids := map[string]bool{}, map[string]bool{}
	for _, s := range c.Sites {
		if s.RequestHistoryDir != "" && !filepath.IsAbs(s.RequestHistoryDir) {
			return errors.New("request_history_dir must be an absolute private directory")
		}
		if s.ID == "" || ids[s.ID] || s.Host == "" || s.Host != strings.ToLower(s.Host) || strings.ContainsAny(s.Host, "/:@ *\\\t\r\n") || hosts[s.Host] {
			return errors.New("sites require unique IDs and lowercase DNS hostnames without ports")
		}
		u, err := url.Parse(s.Upstream)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
			return errors.New("upstream must be a fixed HTTP(S) origin without credentials")
		}
		hosts[s.Host], ids[s.ID] = true, true
	}
	return nil
}
