// Package nativeaudit registers the native adapter's sanitized Coraza audit writer.
package nativeaudit

import (
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/corazawaf/coraza/v3/experimental/plugins"
	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
)

const socketPath = "/tmp/aegrail-nginx-traffic.sock"

func init() {
	plugins.RegisterAuditLogWriter("Aegrail", func() plugintypes.AuditLogWriter { return writer{} })
}

type writer struct{}

func (writer) Init(plugintypes.AuditLogConfig) error { return nil }
func (writer) Close() error                          { return nil }

func (writer) Write(log plugintypes.AuditLog) error {
	transactionID := log.Transaction().ID()
	messages := log.Messages()
	if len(messages) == 0 || !validTransactionID(transactionID) {
		return nil
	}

	connection, err := net.DialUnix("unixgram", nil, &net.UnixAddr{Name: socketPath, Net: "unixgram"})
	if err != nil {
		return nil
	}
	defer connection.Close()
	// A missing or slow collector must never delay the worker beyond this deadline.
	if err := connection.SetWriteDeadline(time.Now().Add(10 * time.Millisecond)); err != nil {
		return nil
	}
	host := ""
	if req := log.Transaction().Request(); req != nil {
		if hosts := req.Headers()["host"]; len(hosts) > 0 {
			host = normalizeGuardHost(hosts[0])
		} else if hosts := req.Headers()["Host"]; len(hosts) > 0 {
			host = normalizeGuardHost(hosts[0])
		}
	}
	writeRulesForHost(transactionID, host, messages, connection.Write)
	return nil
}

func validTransactionID(id string) bool {
	if len(id) != 32 {
		return false
	}
	for _, char := range id {
		if !(char >= '0' && char <= '9') && !(char >= 'a' && char <= 'f') {
			return false
		}
	}
	return true
}

func writeRules(transactionID string, messages []plugintypes.AuditLogMessage, send func([]byte) (int, error)) {
	writeRulesForHost(transactionID, "", messages, send)
}

func writeRulesForHost(transactionID, host string, messages []plugintypes.AuditLogMessage, send func([]byte) (int, error)) {
	seen := make(map[int]struct{}, len(messages))
	suffix := ""
	if host != "" && !strings.ContainsAny(host, " \t\r\n") {
		suffix = " " + host
	}
	for _, message := range messages {
		data := message.Data()
		if data == nil {
			continue
		}
		id := data.ID()
		if _, duplicate := seen[id]; id <= 0 || duplicate {
			continue
		}
		seen[id] = struct{}{}
		if _, err := send([]byte("rule " + transactionID + " " + strconv.Itoa(id) + suffix)); err != nil {
			return
		}
	}
}
