package gate

import "slices"

// Deployment contains the operator-visible, non-secret configuration selected by
// the adapter. It is read-only in the panel; policy edits cannot change routing.
type Deployment struct {
	Adapter        string   `json:"adapter"`
	PublicHost     string   `json:"public_host,omitempty"`
	Upstream       string   `json:"upstream,omitempty"`
	PublicListener string   `json:"public_listener,omitempty"`
	AdminListener  string   `json:"admin_listener,omitempty"`
	AdminOrigin    string   `json:"admin_origin,omitempty"`
	AdminClients   []string `json:"admin_clients,omitempty"`
	StatePath      string   `json:"state_path,omitempty"`
	TrustedProxies []string `json:"trusted_proxies,omitempty"`
}

// SetDeployment describes a configured site. Callers supply only local
// configuration labels and validated credential-free origins, never request data.
func (s *Store) SetDeployment(siteID string, info Deployment) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if site := s.sites[siteID]; site != nil {
		info.TrustedProxies = slices.Clone(info.TrustedProxies)
		info.AdminClients = slices.Clone(info.AdminClients)
		info.StatePath = s.path
		site.deployment = info
	}
}

func (s *Store) deployment(id string) Deployment {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if site := s.sites[id]; site != nil && site.deployment.Adapter != "" {
		return site.deployment
	}
	return Deployment{Adapter: "Go middleware", StatePath: s.path}
}
