package log_test

import (
	"testing"

	"github.com/xtls/xray-core/common/log"
)

func TestSubscribe(t *testing.T) {
	var a, b []string
	stopA := log.Subscribe(func(m log.Message) { a = append(a, m.String()) })
	stopB := log.Subscribe(func(m log.Message) { b = append(b, m.String()) })

	log.Record(&log.GeneralMessage{Severity: log.Severity_Info, Content: "one"})
	stopA()
	stopA() // a second call is harmless
	log.Record(&log.GeneralMessage{Severity: log.Severity_Info, Content: "two"})
	stopB()
	log.Record(&log.GeneralMessage{Severity: log.Severity_Info, Content: "three"})

	if len(a) != 1 || a[0] != "[Info] one" {
		t.Errorf("first subscriber got %q", a)
	}
	if len(b) != 2 || b[1] != "[Info] two" {
		t.Errorf("second subscriber got %q", b)
	}
}
