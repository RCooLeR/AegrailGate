package gate

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"
)

const (
	IPFeedSchema     = "aegrail.gate.ip_feed.v1"
	maxIPFeedEntries = 1024
	maxIPFeedBytes   = 256 << 10
)

// IPFeedConfig configures an opt-in HTTPS policy feed pulled from an
// external source (such as Aegrail Hub). AegrailGate remains fully standalone
// when no feed is configured, and fails safe (retaining the last valid set) if
// the remote feed is unreachable or fails signature verification.
type IPFeedConfig struct {
	URL          string
	BearerToken  string
	HMACSecret   string
	PollInterval time.Duration
	HTTPClient   *http.Client
	OnError      func(error)
}

type IPFeedPayload struct {
	Schema      string   `json:"schema"`
	GeneratedAt string   `json:"generated_at,omitempty"`
	BlockIPs    []string `json:"block_ips"`
	AllowIPs    []string `json:"allow_ips"`
}

// ValidateIPFeedURL checks the transport before any feed credentials are used.
func ValidateIPFeedURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || strings.Contains(raw, "#") {
		return errors.New("IP feed requires an absolute HTTPS URL without userinfo or fragment")
	}
	return nil
}

// SyncIPFeedOnce fetches, verifies, and applies an IP policy feed snapshot
// into runtime memory without mutating persisted policy revisions.
func (s *Store) SyncIPFeedOnce(ctx context.Context, cfg IPFeedConfig) error {
	if err := ValidateIPFeedURL(cfg.URL); err != nil {
		return err
	}
	// Preserve the caller's TLS transport without changing their redirect policy.
	client := http.Client{Timeout: 10 * time.Second}
	if cfg.HTTPClient != nil {
		client = *cfg.HTTPClient
	}
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, cfg.URL, nil)
	if err != nil {
		return errors.New("cannot create IP feed request")
	}
	req.Header.Set("Accept", "application/json")
	if strings.TrimSpace(cfg.BearerToken) != "" {
		req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(cfg.BearerToken))
	}
	resp, err := client.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		// net/http errors can include the full feed URL.
		return errors.New("IP feed request failed")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("ip feed returned HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxIPFeedBytes+1))
	if err != nil {
		return err
	}
	if len(body) > maxIPFeedBytes {
		return errors.New("ip feed payload exceeds maximum allowed size")
	}
	if secret := strings.TrimSpace(cfg.HMACSecret); secret != "" {
		sigHeader := strings.TrimSpace(resp.Header.Get("X-Aegrail-Signature"))
		if !verifyHMACSHA256(body, secret, sigHeader) {
			return errors.New("ip feed HMAC signature verification failed")
		}
	}
	var payload IPFeedPayload
	if err := json.Unmarshal(body, &payload); err != nil {
		return fmt.Errorf("decode ip feed: %w", err)
	}
	if payload.Schema != IPFeedSchema {
		return fmt.Errorf("unsupported ip feed schema %q", payload.Schema)
	}
	blockPrefixes, err := parseIPFeedPrefixes(payload.BlockIPs)
	if err != nil {
		return fmt.Errorf("invalid block_ips in feed: %w", err)
	}
	allowPrefixes, err := parseIPFeedPrefixes(payload.AllowIPs)
	if err != nil {
		return fmt.Errorf("invalid allow_ips in feed: %w", err)
	}

	s.mu.Lock()
	for _, site := range s.sites {
		site.guard.setSyncedPolicies(blockPrefixes, allowPrefixes)
	}
	s.mu.Unlock()
	return nil
}

// StartIPFeedPoller starts a background poller that refreshes the signed IP
// policy feed periodically until ctx is cancelled.
func (s *Store) StartIPFeedPoller(ctx context.Context, cfg IPFeedConfig) {
	if strings.TrimSpace(cfg.URL) == "" {
		return
	}
	interval := cfg.PollInterval
	if interval <= 0 {
		interval = time.Minute
	}
	go func() {
		run := func() {
			if err := s.SyncIPFeedOnce(ctx, cfg); err != nil && cfg.OnError != nil {
				cfg.OnError(err)
			}
		}
		run()
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				run()
			}
		}
	}()
}

func verifyHMACSHA256(body []byte, secret, header string) bool {
	hexSig := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(header)), "sha256=")
	provided, err := hex.DecodeString(hexSig)
	if err != nil || len(provided) != sha256.Size {
		return false
	}
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(body)
	expected := mac.Sum(nil)
	return hmac.Equal(provided, expected)
}

func parseIPFeedPrefixes(values []string) ([]netip.Prefix, error) {
	if len(values) > maxIPFeedEntries {
		return nil, fmt.Errorf("too many entries (%d > %d)", len(values), maxIPFeedEntries)
	}
	out := make([]netip.Prefix, 0, len(values))
	for _, raw := range values {
		p, ok := controlPrefix(strings.TrimSpace(raw))
		if !ok {
			return nil, fmt.Errorf("invalid IP/CIDR %q", raw)
		}
		out = append(out, p)
	}
	return out, nil
}
