package gate

import (
	"context"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"
)

const (
	crawlerVerifyCacheMax = 1024
	crawlerVerifyTTL      = time.Hour
	crawlerVerifyTimeout  = 800 * time.Millisecond
)

type crawlerSpec struct {
	token    string
	suffixes []string
}

var knownVerifiedCrawlers = []crawlerSpec{
	{token: "googlebot", suffixes: []string{".googlebot.com", ".google.com"}},
	{token: "bingbot", suffixes: []string{".search.msn.com"}},
	{token: "applebot", suffixes: []string{".applebot.apple.com"}},
	{token: "duckduckbot", suffixes: []string{".duckduckgo.com"}},
}

type crawlerCacheEntry struct {
	verified bool
	expires  time.Time
}

type crawlerVerifier struct {
	mu          sync.Mutex
	cache       map[string]crawlerCacheEntry
	lookupAddr  func(ctx context.Context, addr string) ([]string, error)
	lookupHost  func(ctx context.Context, host string) ([]string, error)
	now         func() time.Time
}

var defaultCrawlerVerifier = &crawlerVerifier{}

func (v *crawlerVerifier) isVerified(ip netip.Addr, userAgent string) bool {
	ua := strings.ToLower(userAgent)
	var spec *crawlerSpec
	for i := range knownVerifiedCrawlers {
		if strings.Contains(ua, knownVerifiedCrawlers[i].token) {
			spec = &knownVerifiedCrawlers[i]
			break
		}
	}
	if spec == nil {
		return false
	}
	nowFn := v.now
	if nowFn == nil {
		nowFn = time.Now
	}
	now := nowFn()
	key := spec.token + "|" + ip.String()

	v.mu.Lock()
	if v.cache == nil {
		v.cache = map[string]crawlerCacheEntry{}
	}
	if entry, ok := v.cache[key]; ok && now.Before(entry.expires) {
		v.mu.Unlock()
		return entry.verified
	}
	v.mu.Unlock()

	verified := v.verifyDNS(ip, spec.suffixes)

	v.mu.Lock()
	if len(v.cache) >= crawlerVerifyCacheMax {
		for k, e := range v.cache {
			if !now.Before(e.expires) {
				delete(v.cache, k)
			}
		}
		if len(v.cache) >= crawlerVerifyCacheMax {
			v.cache = map[string]crawlerCacheEntry{}
		}
	}
	v.cache[key] = crawlerCacheEntry{verified: verified, expires: now.Add(crawlerVerifyTTL)}
	v.mu.Unlock()
	return verified
}

func (v *crawlerVerifier) verifyDNS(ip netip.Addr, suffixes []string) bool {
	ctx, cancel := context.WithTimeout(context.Background(), crawlerVerifyTimeout)
	defer cancel()

	lookupAddr := v.lookupAddr
	if lookupAddr == nil {
		lookupAddr = net.DefaultResolver.LookupAddr
	}
	lookupHost := v.lookupHost
	if lookupHost == nil {
		lookupHost = net.DefaultResolver.LookupHost
	}

	names, err := lookupAddr(ctx, ip.String())
	if err != nil || len(names) == 0 {
		return false
	}
	for _, rawName := range names {
		host := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(rawName), "."))
		matchedSuffix := false
		for _, suffix := range suffixes {
			if strings.HasSuffix(host, suffix) {
				matchedSuffix = true
				break
			}
		}
		if !matchedSuffix {
			continue
		}
		addrs, err := lookupHost(ctx, host)
		if err != nil {
			continue
		}
		for _, rawIP := range addrs {
			if parsed, err := netip.ParseAddr(strings.TrimSpace(rawIP)); err == nil && parsed.Unmap() == ip.Unmap() {
				return true
			}
		}
	}
	return false
}
