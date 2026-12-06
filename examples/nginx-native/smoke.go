// Smoke checks a running, disposable nginx-native Compose project.
package main

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"time"
)

var compose = []string{"compose", "-p", "aegrail-gate-native-smoke", "-f", "examples/nginx-native/compose.yaml"}
var client = &http.Client{Timeout: 15 * time.Second}
var restoreOnFailure func()

func fail(message string) { panic(message) }
func require(ok bool, message string) {
	if !ok {
		fail(message)
	}
}
func admin(method string, body []byte, token string) (map[string]any, int) {
	req, _ := http.NewRequest(method, "http://127.0.0.1:9090/?site=demo", bytes.NewReader(body))
	req.Host = "[::1]:9092"
	req.SetBasicAuth("admin", token)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Origin", "http://[::1]:9092")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	var input bytes.Buffer
	if err := req.Write(&input); err != nil {
		fail("cannot prepare admin request")
	}
	args := append(append([]string{}, compose...), "exec", "-T", "-i", "aegrail-gate", "/usr/local/bin/aegrail-nginx", "admin-stream")
	cmd := exec.Command("docker", args...)
	cmd.Stdin = &input
	output, err := cmd.Output()
	if err != nil {
		fail("admin stream failed")
	}
	res, err := http.ReadResponse(bufio.NewReader(bytes.NewReader(output)), req)
	if err != nil {
		fail("invalid admin response")
	}
	defer res.Body.Close()
	var result map[string]any
	if res.StatusCode == http.StatusOK {
		if err := json.NewDecoder(res.Body).Decode(&result); err != nil {
			fail("invalid admin JSON")
		}
	}
	return result, res.StatusCode
}
func active(view map[string]any) (map[string]any, float64) {
	sites, ok := view["sites"].([]any)
	require(ok && len(sites) == 1, "unexpected site view")
	site := sites[0].(map[string]any)
	revision := site["active"].(map[string]any)
	return revision["policy"].(map[string]any), revision["version"].(float64)
}
func change(token, action string, policy map[string]any, version float64) {
	body, _ := json.Marshal(map[string]any{"site_id": "demo", "expected_version": version, "action": action, "policy": policy})
	_, status := admin("POST", body, token)
	require(status == 200, fmt.Sprintf("admin change failed: %d", status))
}

type mockReply struct {
	Requests     uint64 `json:"requests"`
	SHA256       string `json:"sha256"`
	RequestID    string `json:"request_id"`
	ForwardedFor string `json:"forwarded_for"`
}

func requestPath(path, host, marker string, body []byte) (int, mockReply) {
	req, _ := http.NewRequest("POST", "http://127.0.0.1:8089/"+path+"?demo-query=private-fixture", bytes.NewReader(body))
	req.Host = host
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "AegrailGate-Demo/1.0")
	req.Header.Set("X-Request-ID", "spoofed-fixture")
	req.Header.Set("X-Forwarded-For", "198.51.100.123")
	if marker != "" {
		req.Header.Set("X-AegrailGate-Demo", marker)
	}
	res, err := client.Do(req)
	if err != nil {
		fail("public request failed")
	}
	defer res.Body.Close()
	var reply mockReply
	if res.StatusCode == 200 {
		if err := json.NewDecoder(res.Body).Decode(&reply); err != nil {
			fail("invalid mock response")
		}
	} else {
		_, _ = io.Copy(io.Discard, res.Body)
	}
	return res.StatusCode, reply
}
func request(host, marker string, body []byte) (int, mockReply) {
	return requestPath("", host, marker, body)
}
func checkControls(token string, payload []byte, requestID string) {
	view, status := admin("GET", nil, token)
	require(status == 200, "cannot read control policy")
	peer := ""
	for attempt := 0; attempt < 20 && peer == ""; attempt++ {
		site := view["sites"].([]any)[0].(map[string]any)
		traffic, _ := site["traffic"].([]any)
		for _, raw := range traffic {
			hit := raw.(map[string]any)
			if hit["request_id"] == requestID {
				peer, _ = hit["ip"].(string)
				break
			}
		}
		if peer == "" {
			time.Sleep(100 * time.Millisecond)
			view, status = admin("GET", nil, token)
			require(status == 200, "cannot read test peer")
		}
	}
	require(peer != "", "cannot identify test peer")
	site := view["sites"].([]any)[0].(map[string]any)
	blocks, _ := site["blocks"].([]any)
	for _, raw := range blocks {
		require(raw.(map[string]any)["ip"] != peer, "test peer already has a temporary block")
	}
	original, version := active(view)
	saved, _ := json.Marshal(original)
	var policy map[string]any
	_ = json.Unmarshal(saved, &policy)
	protection, ok := policy["protection"].(map[string]any)
	require(ok, "missing protection settings")
	policy["mode"] = "enforce"
	protection["rate_enabled"] = true
	protection["requests_per_minute"] = float64(2)
	protection["crawler_requests_per_minute"] = float64(2)
	protection["not_found_per_minute"] = float64(2)
	protection["crawler_not_found_per_minute"] = float64(2)
	protection["login_failures"] = float64(2)
	protection["brute_force"] = true
	change(token, "apply", policy, version)
	// Restore the original policy and release only blocks created in this disposable stack.
	defer func() {
		current, code := admin("GET", nil, token)
		if code != 200 {
			fail("cannot restore control policy")
		}
		_, currentVersion := active(current)
		var restored map[string]any
		_ = json.Unmarshal(saved, &restored)
		change(token, "apply", restored, currentVersion)
		clearBlock(token, peer)
	}()
	blocked := false
	for i := 0; i < 4; i++ {
		code, _ := request("demo.test", "", payload)
		if code == 429 {
			blocked = true
			break
		}
		require(code == 200, fmt.Sprintf("rate fixture status %d", code))
	}
	require(blocked, "request rate limit did not block")
	clearBlock(token, peer)
	current, code := admin("GET", nil, token)
	require(code == 200, "cannot read 404 policy")
	_, version = active(current)
	protection["requests_per_minute"] = float64(100000)
	protection["crawler_requests_per_minute"] = float64(100000)
	change(token, "apply", policy, version)
	for i := 0; i < 2; i++ {
		code, _ := requestPath("missing", "demo.test", "", payload)
		require(code == 404, fmt.Sprintf("mock 404 response %d", code))
	}
	code, _ = request("demo.test", "", payload)
	require(code == 429, fmt.Sprintf("404 lockout status %d", code))
	clearBlock(token, peer)
	code, _ = request("demo.test", "", payload)
	require(code == 200, fmt.Sprintf("404 unblock status %d", code))
	for i := 0; i < 2; i++ {
		code, _ := requestPath("login", "demo.test", "", payload)
		require(code == 401, fmt.Sprintf("mock login response %d", code))
	}
	code, _ = request("demo.test", "", payload)
	require(code == 429, fmt.Sprintf("login lockout status %d", code))
	clearBlock(token, peer)
	code, _ = request("demo.test", "", payload)
	require(code == 200, fmt.Sprintf("login unblock status %d", code))
	fmt.Println("native controls passed: request rate, 404 and failed-login lockouts, unblock")
}
func clearBlock(token, peer string) {
	view, status := admin("GET", nil, token)
	require(status == 200, "cannot read blocks")
	_, version := active(view)
	site := view["sites"].([]any)[0].(map[string]any)
	blocks, _ := site["blocks"].([]any)
	for _, raw := range blocks {
		block := raw.(map[string]any)
		if block["ip"] != peer {
			continue
		}
		body, _ := json.Marshal(map[string]any{"site_id": "demo", "expected_version": version, "action": "unblock-temporary", "ip": block["ip"]})
		_, status = admin("POST", body, token)
		require(status == 200, "unblock failed")
	}
}
func checkContainer() {
	args := append(append([]string{}, compose...), "ps", "-q", "aegrail-gate")
	id, err := exec.Command("docker", args...).Output()
	require(err == nil && strings.TrimSpace(string(id)) != "", "native container is not running")
	output, err := exec.Command("docker", "inspect", "--format", "{{.Config.User}}|{{.HostConfig.ReadonlyRootfs}}|{{json .HostConfig.CapDrop}}|{{json .HostConfig.SecurityOpt}}", strings.TrimSpace(string(id))).Output()
	require(err == nil, "cannot inspect native container")
	state := string(output)
	require(strings.HasPrefix(state, "10001:10001|true|") && strings.Contains(state, `"ALL"`) && strings.Contains(state, "no-new-privileges"), "native container hardening missing")
}
func main() {
	defer func() {
		if problem := recover(); problem != nil {
			if restoreOnFailure != nil {
				restoreOnFailure()
			}
			fmt.Fprintln(os.Stderr, problem)
			os.Exit(1)
		}
	}()
	checkContainer()
	tokenPath := os.Getenv("AEGRAIL_GATE_ADMIN_TOKEN_FILE")
	require(tokenPath != "", "set AEGRAIL_GATE_ADMIN_TOKEN_FILE to the demo token file")
	rawToken, err := os.ReadFile(tokenPath)
	if err != nil {
		fail("cannot read token file")
	}
	token := strings.TrimSpace(string(rawToken))
	_, status := admin("GET", nil, "incorrect-demo-token")
	require(status == 401, "admin accepted invalid credentials")
	view, status := admin("GET", nil, token)
	require(status == 200, "admin GET failed")
	policy, version := active(view)
	protection := policy["protection"].(map[string]any)
	require(policy["mode"] == "detect-only" && protection["requests_per_minute"] == float64(600) && protection["crawler_requests_per_minute"] == float64(120) && protection["not_found_per_minute"] == float64(30) && protection["crawler_not_found_per_minute"] == float64(10) && protection["login_failures"] == float64(5) && protection["reset_attempts"] == float64(5) && protection["window_minutes"] == float64(10) && protection["lockout_minutes"] == float64(30) && protection["rate_enabled"] == true && protection["brute_force"] == true && protection["wordpress_probes"] == true, fmt.Sprintf("smoke requires default detect-only policy: mode=%v rate=%v crawler=%v 404=%v crawler404=%v login=%v reset=%v window=%v lock=%v enabled=%v brute=%v wordpress=%v", policy["mode"], protection["requests_per_minute"], protection["crawler_requests_per_minute"], protection["not_found_per_minute"], protection["crawler_not_found_per_minute"], protection["login_failures"], protection["reset_attempts"], protection["window_minutes"], protection["lockout_minutes"], protection["rate_enabled"], protection["brute_force"], protection["wordpress_probes"]))
	baseline, _ := json.Marshal(policy)
	restoreOnFailure = func() {
		current, code := admin("GET", nil, token)
		if code != 200 {
			return
		}
		_, currentVersion := active(current)
		var restored map[string]any
		_ = json.Unmarshal(baseline, &restored)
		body, _ := json.Marshal(map[string]any{"site_id": "demo", "expected_version": currentVersion, "action": "apply", "policy": restored})
		_, _ = admin("POST", body, token)
	}
	stale, _ := json.Marshal(map[string]any{"site_id": "demo", "expected_version": 0, "action": "apply", "policy": policy})
	_, staleStatus := admin("POST", stale, token)
	require(staleStatus == 409, "admin accepted stale revision")
	invalid := make(map[string]any)
	for key, value := range policy {
		invalid[key] = value
	}
	invalid["schema_version"] = 999
	invalidBody, _ := json.Marshal(map[string]any{"site_id": "demo", "expected_version": version, "action": "validate", "policy": invalid})
	_, invalidStatus := admin("POST", invalidBody, token)
	require(invalidStatus == 422, "admin accepted invalid policy")
	if policy["mode"] != "detect-only" {
		policy["mode"] = "detect-only"
		change(token, "apply", policy, version)
		view, status = admin("GET", nil, token)
		require(status == 200, "admin GET after reset failed")
		policy, version = active(view)
	}
	payload := []byte("{\"event\": \"demo\",\n \"value\": 7}\n")
	digest := sha256.Sum256(payload)
	status, first := request("demo.test", "", payload)
	require(status == 200 && first.SHA256 == hex.EncodeToString(digest[:]) && len(first.RequestID) == 32 && first.RequestID != "spoofed-fixture" && first.ForwardedFor != "" && first.ForwardedFor != "198.51.100.123", "clean body changed before backend")
	status, detected := request("demo.test", "marker", payload)
	require(status == 200 && detected.Requests == first.Requests+1, "detect-only marker did not reach backend")
	policy["mode"] = "enforce"
	change(token, "apply", policy, version)
	status, enforced := request("demo.test", "", payload)
	require(status == 200 && enforced.Requests == detected.Requests+1, fmt.Sprintf("clean after enforcement status: %d, rate limit %v", status, policy["protection"].(map[string]any)["requests_per_minute"]))
	started := time.Now()
	status, _ = requestPath("wp-login.php", "demo.test", "", nil)
	require(status == 403, fmt.Sprintf("WordPress probe status: %d, elapsed: %s", status, time.Since(started)))
	status, _ = request("demo.test", "marker", payload)
	require(status == 403, "enforce marker was not blocked")

	status, after := request("demo.test", "", payload)
	require(status == 200 && after.Requests == enforced.Requests+1, fmt.Sprintf("blocked request count mismatch: status=%d before=%d after=%d", status, enforced.Requests, after.Requests))
	status, _ = request("unknown.test", "", nil)
	require(status == 404, "unknown host was accepted")
	status, _ = request("demo.test", "", bytes.Repeat([]byte("x"), (1<<20)+1))
	require(status == 413, "body limit was not enforced")
	status, next := request("demo.test", "", payload)
	require(status == 200 && next.Requests == after.Requests+1, "oversized or unknown-host request reached backend")
	view, status = admin("GET", nil, token)
	require(status == 200, "admin GET after apply failed")
	policy, version = active(view)
	change(token, "rollback", policy, version)
	status, _ = request("demo.test", "marker", payload)
	require(status == 200, "rollback did not restore detect-only")
	status, _ = requestPath("login", "demo.test", "", nil)
	require(status == 401, "mock login fixture failed")
	status, _ = requestPath("missing", "demo.test", "", nil)
	require(status == 404, "mock missing fixture failed")
	args := append(append([]string{}, compose...), "logs", "--no-color")
	logs, err := exec.Command("docker", args...).Output()
	require(err == nil, "cannot inspect demo logs")
	require(!bytes.Contains(logs, payload) && !bytes.Contains(logs, []byte("X-AegrailGate-Demo")) && !bytes.Contains(logs, []byte("private-fixture")), "request data appeared in logs")
	checkControls(token, payload, next.RequestID)
	restoreOnFailure = nil
	fmt.Println("native smoke passed: detect, enforce, rollback, body integrity, limits, host isolation and logs")
}
