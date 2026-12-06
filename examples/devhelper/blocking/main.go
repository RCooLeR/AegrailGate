// Blocking runs a network-isolated disposable native Gate container.
// From the repository root: go run ./examples/devhelper/blocking
// Requires Go, Docker, and the prebuilt aegrail-gate-nginx:devhelper-local image.
// Its synthetic deny rules do not exercise real CRS attack detection or anomaly scoring.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/RCooLeR/AegrailGate/internal/localdocker"
)

var labels = []string{
	"method-enforcement", "scanner-detection", "protocol-enforcement", "protocol-attack",
	"multipart-attack", "application-attack-lfi", "application-attack-rfi", "application-attack-rce",
	"application-attack-php", "application-attack-generic", "application-attack-xss",
	"application-attack-sqli", "application-attack-session-fixation", "application-attack-java",
}

const site = `server {
 listen 127.0.0.1:8080;
 server_name localhost;
 access_log syslog:server=unix:/tmp/aegrail-nginx-traffic.sock,nohostname,tag=gate gate;
 coraza_transaction_id $request_id;
 include /var/lib/aegrail-gate/native/active/worker.conf;
 include /etc/nginx/blocking-fixtures.conf;
 location = /__gate_fixture { empty_gif; }
 location / { return 404; }
}`

var client = &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{Proxy: nil}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

func command(c *exec.Cmd) error {
	c.Stdout = os.Stdout
	c.Stderr = os.Stderr
	return c.Run()
}
func host() (result error) {
	ctx := context.Background()
	docker, err := localdocker.Current(ctx)
	if err != nil {
		return err
	}
	dir, err := os.MkdirTemp("", "aegrail-blocking-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	source, err := filepath.Abs("examples/devhelper/blocking/main.go")
	if err != nil {
		return err
	}
	binary := filepath.Join(dir, "blocking")
	archOutput, err := docker.Command(ctx, "image", "inspect", "aegrail-gate-nginx:devhelper-local", "--format", "{{.Architecture}}").Output()
	if err != nil {
		return fmt.Errorf("inspect local image architecture: %w", err)
	}
	arch := strings.TrimSpace(string(archOutput))
	if arch != "amd64" && arch != "arm64" {
		return fmt.Errorf("unsupported image architecture %q", arch)
	}
	build := exec.Command("go", "build", "-o", binary, source)
	build.Env = append(os.Environ(), "GOOS=linux", "GOARCH="+arch, "CGO_ENABLED=0")
	build.Stdout = os.Stdout
	build.Stderr = os.Stderr
	if err = build.Run(); err != nil {
		return err
	}
	var rules strings.Builder
	rules.WriteString("coraza_rules '\n")
	for i, label := range labels {
		fmt.Fprintf(&rules, "SecRule REQUEST_HEADERS:X-Gate-Fixture-Category \"@streq %s\" \"id:%d,phase:1,t:none,deny,status:403,nolog,auditlog,msg:synthetic-block-fixture\"\n", label, 1300001+i)
	}
	rules.WriteString("';\n")
	for name, content := range map[string]string{"site.conf": site, "fixtures.conf": rules.String()} {
		if err = os.WriteFile(filepath.Join(dir, name), []byte(content), 0644); err != nil {
			return err
		}
	}
	name := fmt.Sprintf("aegrail-blocking-%d", time.Now().UnixNano())
	args := []string{
		"run", "-d", "--rm", "--pull", "never", "--name", name, "--network", "none", "--read-only",
		"--cap-drop", "ALL", "--security-opt", "no-new-privileges",
		"--tmpfs", "/tmp:rw,noexec,nosuid,nodev,size=16m,uid=10001,gid=10001,mode=0700",
		"--tmpfs", "/var/lib/aegrail-gate:rw,nosuid,nodev,size=32m,uid=10001,gid=10001,mode=0700",
		"-v", filepath.Join(dir, "site.conf") + ":/etc/nginx/protected-site.conf:ro",
		"-v", filepath.Join(dir, "fixtures.conf") + ":/etc/nginx/blocking-fixtures.conf:ro",
		"-v", binary + ":/tmp-exercise:ro", "aegrail-gate-nginx:devhelper-local",
		"/usr/local/bin/aegrail-nginx", "serve", "-site", "blocking-fixture", "-local-admin",
		"-admin-origin", "http://127.0.0.1:9090",
	}
	if err = command(docker.Command(ctx, args...)); err != nil {
		return err
	}
	defer func() {
		if err := command(docker.Command(ctx, "rm", "-f", name)); err != nil {
			result = errors.Join(result, fmt.Errorf("remove isolated container %s: %w", name, err))
		}
	}()
	return command(docker.Command(ctx, "exec", name, "/tmp-exercise", "inside"))
}

type event struct {
	Site    string `json:"site_id"`
	Rule    int    `json:"rule_id"`
	Request string `json:"request_id"`
	Action  string `json:"action"`
	Route   string `json:"route"`
}
type hit struct {
	Request string `json:"request_id"`
	Status  int    `json:"status"`
}
type panel struct {
	Sites []struct {
		ID     string `json:"id"`
		Active struct {
			Version int            `json:"version"`
			Policy  map[string]any `json:"policy"`
		} `json:"active"`
		Events  []event `json:"events"`
		Traffic []hit   `json:"traffic"`
	} `json:"sites"`
}

func admin(method string, body []byte) (panel, error) {
	var v panel
	req, err := http.NewRequest(method, "http://127.0.0.1:9090/?site=blocking-fixture", bytes.NewReader(body))
	if err != nil {
		return v, err
	}
	req.Header.Set("Accept", "application/json")
	if method == "POST" {
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Origin", "http://127.0.0.1:9090")
	}
	res, err := client.Do(req)
	if err != nil {
		return v, err
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		return v, fmt.Errorf("isolated admin status %d", res.StatusCode)
	}
	if method == "GET" {
		err = json.NewDecoder(io.LimitReader(res.Body, 8<<20)).Decode(&v)
	}
	return v, err
}
func send(label string, want int) (string, error) {
	req, _ := http.NewRequest("GET", "http://127.0.0.1:8080/__gate_fixture", nil)
	req.Host = "localhost"
	req.Header.Set("User-Agent", "AegrailGate-Fixture/1.0")
	req.Header.Set("Accept", "image/gif")
	if label != "" {
		req.Header.Set("X-Gate-Fixture-Category", label)
	}
	res, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer res.Body.Close()
	io.Copy(io.Discard, io.LimitReader(res.Body, 4096))
	if res.StatusCode != want {
		return "", fmt.Errorf("status %d, expected %d", res.StatusCode, want)
	}
	if want == 200 && res.Header.Get("Content-Type") != "image/gif" {
		return "", errors.New("clean response is not image/gif")
	}
	id := res.Header.Get("X-Request-ID")
	if !regexp.MustCompile(`^[a-f0-9]{32}$`).MatchString(id) {
		return "", errors.New("invalid request ID")
	}
	return id, nil
}
func check(id string, rule, status int) error {
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		v, err := admin("GET", nil)
		if err != nil {
			return err
		}
		for _, s := range v.Sites {
			if s.ID != "blocking-fixture" {
				continue
			}
			hitFound, match := false, false
			for _, h := range s.Traffic {
				if h.Request == id && h.Status == status {
					hitFound = true
				}
			}
			for _, e := range s.Events {
				if e.Request == id && e.Rule == rule && e.Site == s.ID && e.Action == "blocked" && (e.Route == "site" || e.Route == "Site page") {
					match = true
				}
			}
			if hitFound && (rule == 0 || match) {
				return nil
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	return fmt.Errorf("missing correlated hit or blocked event for %s", id)
}
func inside() error {
	var v panel
	var err error
	for n := 0; n < 100; n++ {
		v, err = admin("GET", nil)
		if err == nil && len(v.Sites) == 1 {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if err != nil || len(v.Sites) != 1 {
		return errors.New("isolated panel did not start")
	}
	s := v.Sites[0]
	if s.ID != "blocking-fixture" || s.Active.Version != 1 || s.Active.Policy["mode"] != "detect-only" {
		return errors.New("expected a newly initialized blocking-fixture site")
	}
	s.Active.Policy["mode"] = "enforce"
	body, _ := json.Marshal(map[string]any{"site_id": s.ID, "expected_version": s.Active.Version, "action": "apply", "policy": s.Active.Policy})
	if _, err = admin("POST", body); err != nil {
		return err
	}
	v, err = admin("GET", nil)
	if err != nil || len(v.Sites) != 1 || v.Sites[0].Active.Policy["mode"] != "enforce" {
		return errors.New("isolated enforce mode did not activate")
	}
	id, err := send("", 200)
	if err != nil {
		return err
	}
	if err = check(id, 0, 200); err != nil {
		return err
	}
	fmt.Printf("clean 200: %s\n", id)
	for i, label := range labels {
		id, err = send(label, 403)
		if err != nil {
			return fmt.Errorf("%s: %w", label, err)
		}
		if err = check(id, 1300001+i, 403); err != nil {
			return fmt.Errorf("%s: %w", label, err)
		}
		fmt.Printf("synthetic %s: 403, fixture %d, request %s\n", label, 1300001+i, id)
	}
	return nil
}
func main() {
	var err error
	if len(os.Args) == 2 && os.Args[1] == "inside" {
		err = inside()
	} else if len(os.Args) == 1 {
		err = host()
	} else {
		err = errors.New("usage: go run ./examples/devhelper/blocking")
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
