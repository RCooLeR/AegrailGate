package nativeaudit

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/corazawaf/coraza/v3/experimental/plugins"
	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
)

const GuardSocketPath = "/tmp/aegrail-nginx-guard.sock"
const GuardRequestLimit = 128 << 10

const guardDeadline = 100 * time.Millisecond
const originStatusHeader = "x-aegrail-origin-status"

// GuardRequest is sent transiently to the local Gate traffic guard.
type GuardRequest struct {
	Key    string `json:"key"`
	Phase  string `json:"phase"`
	ID     string `json:"id"`
	Host   string `json:"host,omitempty"`
	IP     string `json:"ip"`
	Method string `json:"method"`
	URI    string `json:"uri"`
	Agent  string `json:"agent"`
	Status int    `json:"status"`
}

// GuardResponse contains only the guard decision.
type GuardResponse struct {
	Rule   int `json:"rule"`
	Status int `json:"status"`
}

// GuardKey identifies the immutable protection settings shared with a worker.
func GuardKey(settings any) string {
	data, err := json.Marshal(settings)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// A missed response update cannot be reconstructed exactly. Replace the worker
// before it resumes admitting requests, rather than continuing from stale state.
var missedGuardFeedback atomic.Bool

func init() {
	registerGuardOperator("aegrailBefore", "before")
	registerGuardOperator("aegrailAfter", "after")
}

func registerGuardOperator(name, phase string) {
	plugins.RegisterOperator(name, func(options plugintypes.OperatorOptions) (plugintypes.Operator, error) {
		if options.Arguments == "multi" {
			return guardOperator{key: "multi", phase: phase, exchange: exchangeGuard}, nil
		}
		key, err := hex.DecodeString(options.Arguments)
		if err != nil || len(key) != sha256.Size || hex.EncodeToString(key) != options.Arguments {
			return nil, errors.New("invalid Gate guard settings key")
		}
		return guardOperator{key: options.Arguments, phase: phase, exchange: exchangeGuard}, nil
	})
}

type guardOperator struct {
	key      string
	phase    string
	exchange func(GuardRequest) (GuardResponse, error)
}

func (g guardOperator) Evaluate(tx plugintypes.TransactionState, id string) bool {
	if id == "private-probe" {
		return false
	}
	vars := tx.Variables()
	if g.phase == "before" {
		if !validTransactionID(id) || missedGuardFeedback.Load() {
			markGuardUnavailable(vars)
			return false
		}
		response, err := g.exchange(guardRequest(vars, g.key, g.phase, id, 0))
		if err != nil || !validGuardDecision(response) {
			markGuardUnavailable(vars)
			return false
		}
		vars.TX().Set("aegrail_guard_ready", []string{"1"})
		if response.Rule != 0 {
			vars.TX().Set("aegrail_guard_rule", []string{strconv.Itoa(response.Rule)})
		}
		return false
	}
	if len(vars.TX().Get("aegrail_guard_ready")) == 0 {
		return false
	}
	if state, ok := tx.(interface{ IsInterrupted() bool }); ok && state.IsInterrupted() {
		return false
	}
	origins := vars.ResponseHeaders().Get(originStatusHeader)
	if len(origins) == 0 {
		return false
	}
	rawOrigin := strings.TrimSpace(origins[0])
	if idx := strings.LastIndexByte(rawOrigin, ','); idx >= 0 {
		rawOrigin = strings.TrimSpace(rawOrigin[idx+1:])
	}
	status, err := strconv.Atoi(rawOrigin)
	if len(origins) == 1 && len(rawOrigin) == 3 && err == nil && status >= 100 && status < 200 {
		// Interim 1xx responses (such as 103 Early Hints) are not terminal outcomes.
		return false
	}
	if len(origins) != 1 || len(rawOrigin) != 3 || err != nil || status < 200 || status > 599 {
		tripGuardFeedback()
		return false
	}
	response, err := g.exchange(guardRequest(vars, g.key, g.phase, id, status))
	if err != nil || response != (GuardResponse{}) {
		tripGuardFeedback()
	}
	return false
}

var notifyGuardDegraded = sendGuardDegradedDatagram

func tripGuardFeedback() {
	if missedGuardFeedback.CompareAndSwap(false, true) && notifyGuardDegraded != nil {
		notifyGuardDegraded()
	}
}

func sendGuardDegradedDatagram() {
	conn, err := net.DialUnix("unixgram", nil, &net.UnixAddr{Name: socketPath, Net: "unixgram"})
	if err != nil {
		return
	}
	defer conn.Close()
	_ = conn.SetWriteDeadline(time.Now().Add(10 * time.Millisecond))
	_, _ = conn.Write([]byte("guard-degraded"))
}

func markGuardUnavailable(vars plugintypes.TransactionVariables) {
	vars.TX().Set("aegrail_guard_rule", []string{"1200007"})
	vars.TX().Set("aegrail_guard_failure", []string{"1"})
}

func guardRequest(vars plugintypes.TransactionVariables, key, phase, id string, status int) GuardRequest {
	agents := vars.RequestHeaders().Get("user-agent")
	var agent string
	if len(agents) != 0 {
		agent = agents[0]
	}
	var host string
	if hosts := vars.RequestHeaders().Get("host"); len(hosts) != 0 {
		host = normalizeGuardHost(hosts[0])
	}
	return GuardRequest{
		Key: key, Phase: phase, ID: id, Host: host, Status: status,
		IP: vars.RemoteAddr().Get(), Method: vars.RequestMethod().Get(),
		URI: vars.RequestURIRaw().Get(), Agent: agent,
	}
}

func normalizeGuardHost(raw string) string {
	h := strings.ToLower(strings.TrimSpace(raw))
	if parsedHost, _, err := net.SplitHostPort(h); err == nil {
		h = parsedHost
	}
	return strings.TrimSuffix(h, ".")
}

func validGuardDecision(response GuardResponse) bool {
	switch response.Rule {
	case 0:
		return response.Status == 0
	case 1200001, 1200006:
		return response.Status == 403
	case 1200002, 1200003, 1200004, 1200005:
		return response.Status == 429
	case 1200007:
		return response.Status == 503
	default:
		return false
	}
}

func exchangeGuard(req GuardRequest) (GuardResponse, error) {
	if len(req.URI) > 8192 || len(req.Agent) > 8192 || len(req.Method) > 256 || len(req.IP) > 128 {
		return GuardResponse{}, errors.New("Gate guard request exceeds field limit")
	}
	attempts := 1
	if req.Phase == "after" {
		// Retry phase-5 feedback once on transient socket contention before
		// asking the supervisor to replace this worker.
		attempts = 2
	}
	var lastErr error
	for attempt := range attempts {
		resp, err := exchangeGuardOnce(req)
		if err == nil {
			return resp, nil
		}
		lastErr = err
		if attempt+1 < attempts {
			time.Sleep(5 * time.Millisecond)
		}
	}
	return GuardResponse{}, lastErr
}

func exchangeGuardOnce(req GuardRequest) (GuardResponse, error) {
	deadline := time.Now().Add(guardDeadline)
	dialer := net.Dialer{Deadline: deadline}
	conn, err := dialer.Dial("unix", GuardSocketPath)
	if err != nil {
		return GuardResponse{}, err
	}
	defer conn.Close()
	if err := conn.SetDeadline(deadline); err != nil {
		return GuardResponse{}, err
	}
	if err := json.NewEncoder(conn).Encode(req); err != nil {
		return GuardResponse{}, err
	}
	return readGuardResponse(conn)
}

func readGuardResponse(reader io.Reader) (GuardResponse, error) {
	const responseLimit = 256
	// The helper's JSON encoder terminates the reply with a newline. A peer
	// can close or reset the stream after that frame has reached the worker.
	payload, err := bufio.NewReaderSize(reader, responseLimit).ReadSlice('\n')
	if err != nil {
		return GuardResponse{}, errors.New("incomplete Gate guard response frame")
	}
	decoder := json.NewDecoder(bytes.NewReader(payload))
	decoder.DisallowUnknownFields()
	var fields struct {
		Rule   *int `json:"rule"`
		Status *int `json:"status"`
	}
	if err := decoder.Decode(&fields); err != nil {
		return GuardResponse{}, err
	}
	if fields.Rule == nil || fields.Status == nil || decoder.Decode(new(any)) != io.EOF {
		return GuardResponse{}, errors.New("invalid Gate guard response")
	}
	return GuardResponse{Rule: *fields.Rule, Status: *fields.Status}, nil
}
