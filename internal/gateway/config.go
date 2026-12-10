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

// Validate rejects ambiguous routes, credentialed upstreams and public admin binds.
func (c Config) Validate() error {
	if c.StatePath == "" || len(c.Sites) == 0 {
		return errors.New("state_path and sites are required")
	}
	if c.EventSinkPath != "" && !filepath.IsAbs(c.EventSinkPath) {
		return errors.New("event_sink_path must be an absolute path")
	}
	if c.IPFeedURL != "" {
		u, err := url.Parse(c.IPFeedURL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return errors.New("ip_feed_url must be an absolute http or https URL")
		}
	}
	if _, _, err := net.SplitHostPort(c.Listen); err != nil {
		return errors.New("invalid listen address")
	}
	host, _, err := net.SplitHostPort(c.AdminListen)
	ip, ipErr := netip.ParseAddr(host)
	if err != nil || ipErr != nil || (!ip.IsPrivate() && !ip.IsLoopback()) || ip.IsUnspecified() || c.Listen == c.AdminListen {
		return errors.New("admin_listen must be a distinct explicit private or loopback IP")
	}
	u, err := url.Parse(c.AdminOrigin)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" {
		return errors.New("invalid admin_origin")
	}
	for _, prefix := range c.TrustedProxies {
		if _, err := netip.ParsePrefix(prefix); err != nil {
			return fmt.Errorf("invalid trusted proxy prefix: %w", err)
		}
	}
	for _, raw := range c.AdminClients {
		prefix, err := netip.ParsePrefix(raw)
		if err != nil || (!prefix.Addr().IsPrivate() && !prefix.Addr().IsLoopback()) || prefix.Bits() < 8 {
			return errors.New("admin_clients require explicit private or loopback prefixes")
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
