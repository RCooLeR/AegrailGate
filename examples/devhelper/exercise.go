// Exercise sends benign requests to the DevHelper static fixture and correlates
// real rule events with Live Traffic. Run: go run ./examples/devhelper
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"net"
	"net/http"
	"net/textproto"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strconv"
	"time"
)

type fixture struct {
	category string
	rule     int
}

var fixtures = []fixture{
	{"method-enforcement", 1300001}, {"scanner-detection", 1300002},
	{"protocol-enforcement", 1300003}, {"protocol-attack", 1300004},
	{"multipart-attack", 1300005}, {"application-attack-lfi", 1300006},
	{"application-attack-rfi", 1300007}, {"application-attack-rce", 1300008},
	{"application-attack-php", 1300009}, {"application-attack-generic", 1300010},
	{"application-attack-xss", 1300011}, {"application-attack-sqli", 1300012},
	{"application-attack-session-fixation", 1300013}, {"application-attack-java", 1300014},
}

type event struct {
	SiteID    string `json:"site_id"`
	Route     string `json:"route"`
	RuleID    int    `json:"rule_id"`
	Action    string `json:"action"`
	RequestID string `json:"request_id"`
}
type hit struct {
	RequestID string `json:"request_id"`
	Target    string `json:"target"`
	Status    int    `json:"status"`
	Action    string `json:"action"`
	RuleID    int    `json:"rule_id"`
}
type siteView struct {
	ID     string `json:"id"`
	Active struct {
		Version int `json:"version"`
		Policy  struct {
			Mode string `json:"mode"`
		} `json:"policy"`
	} `json:"active"`
	Events  []event `json:"events"`
	Traffic []hit   `json:"traffic"`
}
type view struct {
	Sites []siteView `json:"sites"`
}

var requestIDPattern = regexp.MustCompile(`^[0-9a-f]{32}$`)
var client = &http.Client{
	Timeout:       12 * time.Second,
	Transport:     &http.Transport{Proxy: nil, DialContext: (&net.Dialer{Timeout: 3 * time.Second}).DialContext},
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
}

type sample struct {
	label, query, header, value string
	rule                        int
	method                      string
	multipart                   bool
}

func realSamples() []sample {
	topic := func(value string) string { return url.Values{"topic": {value}}.Encode() }
	return []sample{
		{label: "Clean baseline"},
		{label: "Method enforcement", method: "PROPFIND", rule: 911100},
		{label: "Scanner identification", header: "User-Agent", value: "AegrailFixture Nikto label", rule: 913100},
		{label: "Protocol enforcement", header: "X-Format", value: "Hello!", rule: 920274},
		{label: "Protocol attack", query: topic("History of HTTP/2"), rule: 921130},
		{label: "Multipart", method: http.MethodPost, multipart: true, rule: 922120},
		{label: "Local file inclusion", query: topic("About config.sample.json"), rule: 930120},
		{label: "Remote file inclusion", query: topic("HTTPS usage FAQ?"), rule: 931120},
		{label: "Remote command execution", header: "X-Filename", value: "Dockerfile", rule: 932180},
		{label: "PHP", query: topic("PHP documentation for $_GET"), rule: 933130},
		{label: "Generic application attack", query: topic("JavaScript documentation for __proto__"), rule: 934130},
		{label: "Session fixation", query: "session_id=documentation-example", rule: 943120},
		{label: "Java", query: topic("java.lang.String documentation"), rule: 944130},
		{label: "WordPress route classification", query: "rest_route=/", rule: 1200006},
		{label: "XSS", query: topic("<h1>Garden notes</h1>"), rule: 941320},
		{label: "SQL injection", query: topic("Northwind sample database"), rule: 942140},
	}
}

type result struct {
	sample
	id, target string
	status     int
}

const fixtureURL = "http://127.0.0.1:8091/__gate_fixture"

func send(s sample, revision int) (result, error) {
	var out result
	var body bytes.Buffer
	var contentType string
	if s.multipart {
		writer := multipart.NewWriter(&body)
		part, err := writer.CreatePart(textproto.MIMEHeader{
			"Content-Disposition":       {`form-data; name="note"`},
			"Content-Transfer-Encoding": {"8bit"},
		})
		if err != nil {
			return out, err
		}
		if _, err := io.WriteString(part, "Garden notes"); err != nil {
			return out, err
		}
		if err := writer.Close(); err != nil {
			return out, err
		}
		contentType = writer.FormDataContentType()
	}
	req, err := http.NewRequest(s.method, fixtureURL, &body)
	if err != nil {
		return out, err
	}
	req.Host = "localhost"
	req.Header.Set("User-Agent", "AegrailGate-Fixture/1.0")
	req.Header.Set("Accept", "image/gif")
	req.URL.RawQuery = s.query
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	if s.header != "" {
		req.Header.Set(s.header, s.value)
	}
	res, err := client.Do(req)
	if err != nil {
		return out, err
	}
	defer res.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(res.Body, 4096))
	if res.Header.Get("X-Aegrail-Revision") != strconv.Itoa(revision) || res.Header.Get("X-Aegrail-Origin-Status") != "" {
		return out, errors.New("expected the active Gate revision and a locally handled fixture response")
	}
	if res.StatusCode == http.StatusOK {
		mediaType, _, err := mime.ParseMediaType(res.Header.Get("Content-Type"))
		if err != nil || mediaType != "image/gif" {
			return out, errors.New("fixture response is not image/gif")
		}
	} else if res.StatusCode != http.StatusMethodNotAllowed || req.Method == http.MethodGet {
		return out, fmt.Errorf("unexpected fixture HTTP %d", res.StatusCode)
	}
	id := res.Header.Get("X-Request-ID")
	if !requestIDPattern.MatchString(id) {
		return out, errors.New("missing or invalid generated request ID")
	}
	s.method = req.Method
	return result{sample: s, id: id, target: req.URL.String(), status: res.StatusCode}, nil
}

func panel() (view, error) {
	var result view
	req, err := http.NewRequest(http.MethodGet, "http://[::1]:9093/?site=development", nil)
	if err != nil {
		return result, err
	}
	req.Header.Set("Accept", "application/json")
	req.Close = true // Each Docker-exec tunnel stream has a finite lifetime.
	res, err := client.Do(req)
	if err != nil {
		return result, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return result, fmt.Errorf("panel returned status %d", res.StatusCode)
	}
	err = json.NewDecoder(io.LimitReader(res.Body, 8<<20)).Decode(&result)
	return result, err
}

func development() (siteView, error) {
	state, err := panel()
	if err != nil {
		return siteView{}, err
	}
	for _, site := range state.Sites {
		if site.ID == "development" && site.Active.Policy.Mode == "detect-only" && site.Active.Version > 0 {
			return site, nil
		}
	}
	return siteView{}, errors.New("the development site must be in detect-only")
}

func observation(site siteView, sample result) (hit, []int, error) {
	var row hit
	var rules []int
	for _, h := range site.Traffic {
		if h.RequestID == sample.id {
			row = h
			break
		}
	}
	for _, e := range site.Events {
		if e.RequestID != sample.id {
			continue
		}
		routeOK := e.Route == "site" || e.Route == "Site page" || (sample.rule == 1200006 && e.Route == "WordPress REST route")
		fixtureRule := e.RuleID >= 1300001 && e.RuleID <= 1300014
		if e.SiteID != site.ID || !routeOK || (fixtureRule && e.RuleID != sample.rule) {
			return row, nil, fmt.Errorf("unexpected event for request %s", sample.id)
		}
		if e.Action != "detected" && !(sample.status == 405 && e.Action == "rejected") {
			return row, nil, fmt.Errorf("unexpected event action %s for request %s", e.Action, sample.id)
		}
		rules = append(rules, e.RuleID)
	}
	slices.Sort(rules)
	return row, slices.Compact(rules), nil
}

func report(results []result, revision int) error {
	// Access and rule records reach the private panel over separate sockets.
	started := time.Now()
	var site siteView
	for {
		var err error
		site, err = development()
		if err != nil {
			return err
		}
		if site.Active.Version != revision {
			return errors.New("policy changed during exercise")
		}
		complete := true
		for _, r := range results {
			row, matches, err := observation(site, r)
			if err != nil {
				return err
			}
			if row.RequestID == "" || (r.rule != 0 && !slices.Contains(matches, r.rule)) {
				complete = false
			}
		}
		if (complete && time.Since(started) >= time.Second) || time.Since(started) >= 12*time.Second {
			break
		}
		time.Sleep(350 * time.Millisecond)
	}

	fmt.Printf("# DevHelper rule observations\n\nChecked %s. Site development, revision %d, detect-only. All requests used the static Nginx fixture with Host localhost. The URLs and inputs below come from the test client.\n\n", time.Now().UTC().Format(time.RFC3339), revision)
	fmt.Println("| Case | Test request | Fixture input | HTTP | Action / primary rule | All observed rule IDs | Retained target | Live Traffic request ID | Check |")
	fmt.Println("| --- | --- | --- | --- | --- | --- | --- | --- | --- |")
	var failures []error
	for _, r := range results {
		row, matches, err := observation(site, r)
		if err != nil {
			return err
		}
		input := "—"
		if r.header != "" {
			input = r.header + ": " + r.value
		} else if r.multipart {
			input = "multipart field note=Garden notes, part Content-Transfer-Encoding: 8bit"
		}
		check := "matched"
		retained, parseErr := url.ParseRequestURI(row.Target)
		switch {
		case row.RequestID == "" || row.Status != r.status:
			check = "missing or inconsistent traffic row"
		case parseErr != nil || retained.Path != "/__gate_fixture":
			check = "missing retained fixture path"
		case (r.rule == 941320 || r.rule == 942140) && retained.RawQuery != r.query:
			check = "expected public test query was not retained"
		case r.rule == 943120 && retained.Query().Get("session_id") != "[redacted]":
			check = "expected session identifier redaction"
		case r.rule == 0 && len(matches) == 0 && row.Action == "allowed":
			check = "clean"
		case r.rule == 0:
			check = "unexpected clean match or action"
		case !slices.Contains(matches, r.rule):
			check = fmt.Sprintf("expected %d not observed", r.rule)
		case !slices.Contains(matches, row.RuleID):
			check = "traffic rule missing from events"
		}
		if check != "clean" && check != "matched" {
			failures = append(failures, fmt.Errorf("%s: %s", r.label, check))
		}
		primary := row.Action
		if row.RuleID != 0 {
			primary += " / " + strconv.Itoa(row.RuleID)
		}
		fmt.Printf("| %s | `%s %s` | %s | %d | %s | %v | `%s` | [%s](http://[::1]:9093/?site=development&tab=traffic&ip=%s&live=0) | %s |\n", r.label, r.method, r.target, input, r.status, primary, matches, row.Target, r.id, r.id, check)
	}
	return errors.Join(failures...)
}

func run(markers bool) error {
	site, err := development()
	if err != nil {
		return fmt.Errorf("panel preflight: %w", err)
	}
	samples := realSamples()
	if markers {
		samples = []sample{{label: "Clean baseline"}}
		for _, f := range fixtures {
			samples = append(samples, sample{label: "Synthetic " + f.category, header: "X-Gate-Fixture-Category", value: f.category, rule: f.rule})
		}
	}
	var results []result
	for _, s := range samples {
		r, err := send(s, site.Active.Version)
		if err != nil {
			return fmt.Errorf("%s: %w", s.label, err)
		}
		results = append(results, r)
	}
	return report(results, site.Active.Version)
}

func main() {
	markers := flag.Bool("markers", false, "exercise the synthetic fixture markers instead of bundled rules")
	flag.Parse()
	if err := run(*markers); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
