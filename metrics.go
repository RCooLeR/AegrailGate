package gate

import (
	"fmt"
	"net/http"
	"slices"
	"strings"
)

// MetricsHandler exposes bounded Prometheus text exposition metrics for the
// configured site scope. Adapters must place it behind the private admin auth boundary.
func (s *Store) MetricsHandler(scope string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		s.serveMetrics(w, r, scope)
	})
}

func (s *Store) serveMetrics(w http.ResponseWriter, r *http.Request, scope string) {
	v := s.view(scope)
	var b strings.Builder
	b.WriteString("# HELP aegrail_gate_policy_revision Active policy revision number per site.\n")
	b.WriteString("# TYPE aegrail_gate_policy_revision gauge\n")
	for _, site := range v.Sites {
		fmt.Fprintf(&b, "aegrail_gate_policy_revision{site=%q} %d\n", site.ID, site.Active.Version)
	}
	b.WriteString("# HELP aegrail_gate_policy_enforce Whether the active policy is in enforce mode (1) or non-enforcing (0).\n")
	b.WriteString("# TYPE aegrail_gate_policy_enforce gauge\n")
	for _, site := range v.Sites {
		val := 0
		if site.Active.Policy.Mode == "enforce" {
			val = 1
		}
		fmt.Fprintf(&b, "aegrail_gate_policy_enforce{site=%q} %d\n", site.ID, val)
	}
	b.WriteString("# HELP aegrail_gate_policy_mode Active policy mode per site (1 for active mode, 0 otherwise).\n")
	b.WriteString("# TYPE aegrail_gate_policy_mode gauge\n")
	for _, site := range v.Sites {
		for _, mode := range []string{"detect-only", "enforce", "bypass"} {
			val := 0
			if site.Active.Policy.Mode == mode {
				val = 1
			}
			fmt.Fprintf(&b, "aegrail_gate_policy_mode{site=%q,mode=%q} %d\n", site.ID, mode, val)
		}
	}
	b.WriteString("# HELP aegrail_gate_active_lockouts Current active temporary IP lockouts per site.\n")
	b.WriteString("# TYPE aegrail_gate_active_lockouts gauge\n")
	for _, site := range v.Sites {
		fmt.Fprintf(&b, "aegrail_gate_active_lockouts{site=%q} %d\n", site.ID, len(s.blocks(site.ID)))
	}
	b.WriteString("# HELP aegrail_gate_recent_traffic_total Recent buffered requests by site and action.\n")
	b.WriteString("# TYPE aegrail_gate_recent_traffic_total gauge\n")
	for _, site := range v.Sites {
		counts := map[string]int{}
		for _, h := range s.traffic(site.ID) {
			counts[h.Action]++
		}
		actions := make([]string, 0, len(counts))
		for act := range counts {
			actions = append(actions, act)
		}
		slices.Sort(actions)
		for _, act := range actions {
			fmt.Fprintf(&b, "aegrail_gate_recent_traffic_total{site=%q,action=%q} %d\n", site.ID, act, counts[act])
		}
	}
	b.WriteString("# HELP aegrail_gate_recent_events_total Recent buffered rule events per site.\n")
	b.WriteString("# TYPE aegrail_gate_recent_events_total gauge\n")
	for _, site := range v.Sites {
		fmt.Fprintf(&b, "aegrail_gate_recent_events_total{site=%q} %d\n", site.ID, len(site.Events))
	}
	sinkStats := s.EventSinkStats()
	b.WriteString("# HELP aegrail_gate_sink_events_written_total Cumulative sanitized events written to the JSONL sink.\n")
	b.WriteString("# TYPE aegrail_gate_sink_events_written_total counter\n")
	fmt.Fprintf(&b, "aegrail_gate_sink_events_written_total %d\n", sinkStats.Written)
	b.WriteString("# HELP aegrail_gate_sink_events_dropped_total Cumulative sanitized events dropped due to a full or closed sink queue.\n")
	b.WriteString("# TYPE aegrail_gate_sink_events_dropped_total counter\n")
	fmt.Fprintf(&b, "aegrail_gate_sink_events_dropped_total %d\n", sinkStats.Dropped)
	b.WriteString("# HELP aegrail_gate_sink_errors_total Cumulative JSONL sink write, open, or rotation errors.\n")
	b.WriteString("# TYPE aegrail_gate_sink_errors_total counter\n")
	fmt.Fprintf(&b, "aegrail_gate_sink_errors_total %d\n", sinkStats.Errors)

	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodHead {
		_, _ = w.Write([]byte(b.String()))
	}
}
