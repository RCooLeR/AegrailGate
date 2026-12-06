package nativeaudit

import (
	"reflect"
	"strings"
	"testing"

	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
)

type message struct {
	plugintypes.AuditLogMessage
	data plugintypes.AuditLogMessageData
}

func (m message) Data() plugintypes.AuditLogMessageData { return m.data }

type ruleData struct {
	plugintypes.AuditLogMessageData
	id int
}

func (d ruleData) ID() int { return d.id }

func TestSanitizedRuleEvents(t *testing.T) {
	const transactionID = "0123456789abcdef0123456789abcdef"
	if !validTransactionID(transactionID) {
		t.Fatal("valid Nginx transaction ID rejected")
	}
	for _, id := range []string{"", transactionID[1:], strings.ToUpper(transactionID), transactionID[:31] + "\n"} {
		if validTransactionID(id) {
			t.Errorf("invalid transaction ID accepted: %q", id)
		}
	}

	var events []string
	writeRules(transactionID, []plugintypes.AuditLogMessage{
		message{},
		message{data: ruleData{id: -1}},
		message{data: ruleData{id: 100001}},
		message{data: ruleData{id: 942100}},
		message{data: ruleData{id: 100001}},
	}, func(event []byte) (int, error) {
		events = append(events, string(event))
		return len(event), nil
	})
	want := []string{"rule " + transactionID + " 100001", "rule " + transactionID + " 942100"}
	if !reflect.DeepEqual(events, want) {
		t.Errorf("events = %q, want %q", events, want)
	}
}
