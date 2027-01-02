package gate

import (
	"io/fs"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strconv"
	"strings"
	"testing"

	corazaconf "github.com/corazawaf/coraza-coreruleset/coraza/v3"
	coreruleset "github.com/corazawaf/coraza-coreruleset/crs/v4"
)

func TestCatalogCoversInstalledBundle(t *testing.T) {
	rows := ruleCatalog(Policy{Mode: "enforce"}, false, false)
	got := map[int]RuleInfo{}
	for _, row := range rows {
		if _, exists := got[row.ID]; exists {
			t.Fatalf("duplicate ID %d", row.ID)
		}
		got[row.ID] = row
		if row.Description == "" || row.Source == "" || row.Category == "" {
			t.Fatalf("incomplete metadata: %+v", row)
		}
	}
	// Independent ID enumeration from noncommented pinned source lines.
	idPattern := regexp.MustCompile(`\bid:\s*'?([0-9]+)'?`)
	want := map[int]bool{}
	check := func(fsys fs.FS, name string) {
		data, err := fs.ReadFile(fsys, name)
		if err != nil {
			t.Fatal(err)
		}
		for _, line := range strings.Split(string(data), "\n") {
			if strings.HasPrefix(strings.TrimSpace(line), "#") {
				continue
			}
			for _, m := range idPattern.FindAllStringSubmatch(line, -1) {
				id, _ := strconv.Atoi(m[1])
				want[id] = true
				if _, ok := got[id]; !ok {
					t.Errorf("installed %s ID %d absent", name, id)
				}
			}
		}
	}
	check(corazaconf.FS, "@coraza.conf-recommended")
	check(coreruleset.FS, "@crs-setup.conf.example")
	files, _ := fs.Glob(coreruleset.FS, "@owasp_crs/*.conf")
	for _, file := range files {
		check(coreruleset.FS, file)
	}
	for id, row := range got {
		if strings.HasPrefix(row.Source, "OWASP") || strings.HasPrefix(row.Source, "Coraza") {
			if !want[id] {
				t.Errorf("uninstalled ID %d", id)
			}
		}
	}
	if got[942100].Description != "SQL Injection Attack Detected via libinjection" || got[941100].Level != 1 {
		t.Fatal("missing SQLi/XSS metadata")
	}
	high := false
	for _, row := range rows {
		if row.Level > 1 && row.Toggleable {
			high = true
			if row.Status != "paranoia-inactive" {
				t.Fatal("higher PL shown active")
			}
		}
		if strings.Contains(row.Source, "RESPONSE-") && row.Status != "not-inspected" {
			t.Fatal("response falsely shown inspected")
		}
	}
	if !high {
		t.Fatal("missing higher paranoia detectors")
	}
	if _, ok := got[DemoRuleID]; ok {
		t.Fatal("demo listed outside demo")
	}
	t.Logf("verified %d pinned bundled rule IDs, %d total rows", len(want), len(rows))
}

func TestNativeCatalogMatchesWorkerRules(t *testing.T) {
	policy := Policy{
		Mode: "enforce", ParanoiaLevel: 1, DisabledRules: []int{920273},
		Exceptions: []Exception{
			{RuleID: 920274, Route: "/fixture", Method: http.MethodGet},
			{RuleID: 920273, Route: "/fixture", Method: http.MethodGet},
		},
	}
	catalog := map[int]RuleInfo{}
	for _, row := range ruleCatalog(policy, false, true) {
		catalog[row.ID] = row
		if strings.Contains(row.Source, "/RESPONSE-") && row.Status != "not-inspected" {
			t.Errorf("response rule %d has status %q", row.ID, row.Status)
		}
	}
	for id, want := range map[int]string{
		200004: "enabled", 200005: "enabled",
		941100: "enabled", 920274: "detect-only", 920273: "disabled",
		905100: "not-inspected", 905110: "not-inspected",
		1100001: "internal", 1100002: "internal",
		1190001: "internal", 1190002: "internal", 1190003: "internal",
		1190004: "internal", 1190005: "internal",
		1190007: "internal", 1190011: "internal", 1190012: "internal",
		1190024: "internal", 1190025: "internal", 1190026: "internal",
	} {
		if got := catalog[id].Status; got != want {
			t.Errorf("rule %d has status %q, want %q", id, got, want)
		}
		if (want == "internal" || want == "not-inspected") && catalog[id].Toggleable {
			t.Errorf("rule %d is toggleable", id)
		}
		if (id == 200004 || id == 200005) && !catalog[id].Toggleable {
			t.Errorf("rule %d should be toggleable", id)
		}
	}
	if _, extra := catalog[1100003]; extra {
		t.Error("catalog lists an extra exception rule")
	}
}

func TestDetectorDisableAndSensitivity(t *testing.T) {
	for _, pl := range []int{1, 4} {
		for _, disabled := range []bool{false, true} {
			p := Policy{SchemaVersion: 2, Mode: "enforce", ParanoiaLevel: pl}
			if disabled {
				p.DisabledRules = []int{DemoRuleID, 920320}
			}
			e, err := compileDemoPolicy(p)
			if err != nil {
				t.Fatal(err)
			}
			r := httptest.NewRequest("GET", "/", nil)
			r.Header.Set("X-AegrailGate-Demo", "marker")
			w := httptest.NewRecorder()
			forwarded := false
			e.serve("one", http.HandlerFunc(func(http.ResponseWriter, *http.Request) { forwarded = true }), w, r, func(Event) {})
			if forwarded != disabled {
				t.Fatalf("disabled=%v forwarded=%v", disabled, forwarded)
			}
			// A missing User-Agent is harmless and is scored only at PL2+.
			r = httptest.NewRequest("GET", "/", nil)
			w = httptest.NewRecorder()
			var ids []int
			e.serve("one", http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}), w, r, func(ev Event) { ids = append(ids, ev.RuleID) })
			found := false
			for _, id := range ids {
				if id == 920320 {
					found = true
				}
			}
			if found != (pl > 1 && !disabled) {
				t.Fatalf("PL%d missing User-Agent detection=%v", pl, found)
			}
		}
	}
	for _, p := range []Policy{{Mode: "enforce", ParanoiaLevel: 5}, {Mode: "enforce", DisabledRules: []int{949110}}, {Mode: "enforce", DisabledRules: []int{DemoRuleID}}} {
		if _, err := compilePolicy(p); err == nil {
			t.Fatal("accepted unsafe control")
		}
	}
}

func TestCatalogAndEligibilityCopiesAreSiteScoped(t *testing.T) {
	first := ruleCatalog(Policy{Mode: "detect-only", ParanoiaLevel: 4, DisabledRules: []int{942100}}, true, false)
	first[0].Description = "changed"
	eligible := eligibleRuleIDs()
	delete(eligible, 942100)
	eligible[DemoRuleID] = true
	second := ruleCatalog(Policy{Mode: "enforce"}, false, false)
	for _, row := range second {
		if row.ID == 942100 && row.Status != "enabled" {
			t.Fatal("disabled state leaked across sites")
		}
		if row.Description == "changed" || row.ID == DemoRuleID {
			t.Fatal("catalog cache mutated")
		}
	}
	if !eligibleRuleIDs()[942100] || eligibleRuleIDs()[DemoRuleID] {
		t.Fatal("eligibility cache mutated")
	}
}
