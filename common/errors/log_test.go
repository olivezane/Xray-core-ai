package errors_test

import (
	"context"
	"io"
	"strings"
	"sync"
	"testing"

	c "github.com/xtls/xray-core/common/ctx"
	. "github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/log"
	"github.com/xtls/xray-core/common/serial"
)

type captureHandler struct {
	sync.Mutex
	lines []string
}

func (h *captureHandler) Handle(msg log.Message) {
	if m, ok := msg.(*log.GeneralMessage); ok {
		h.Lock()
		h.lines = append(h.lines, serial.ToString(m.Content))
		h.Unlock()
	}
}

func capture(t *testing.T) *captureHandler {
	h := &captureHandler{}
	t.Cleanup(log.PushHandler(h))
	return h
}

func TestLogLoneErrorHasOneCaller(t *testing.T) {
	h := capture(t)
	LogInfo(c.ContextWithID(context.Background(), 5), New("a").Base(New("b")))
	want := "[5] common/errors_test: a > common/errors_test: b"
	if len(h.lines) != 1 || h.lines[0] != want {
		t.Errorf("logged %q, want [%q]", h.lines, want)
	}
}

func TestLogLoneErrorDoesNotMutate(t *testing.T) {
	h := capture(t)
	err := New("a")
	LogInfo(c.ContextWithID(context.Background(), 5), err)
	LogInfo(c.ContextWithID(context.Background(), 6), err)
	if got := err.Error(); got != "common/errors_test: a" {
		t.Errorf("logged error now prints %q", got)
	}
	if len(h.lines) != 2 || h.lines[1] != "[6] common/errors_test: a" {
		t.Errorf("logged %q", h.lines)
	}
}

func TestDeprecatedFeatureWarningCaller(t *testing.T) {
	h := capture(t)
	PrintDeprecatedFeatureWarning("x", "")
	if len(h.lines) != 1 || !strings.HasPrefix(h.lines[0], "common/errors_test: This feature x is deprecated") {
		t.Errorf("logged %q", h.lines)
	}
}

func TestRemovedFeatureErrorCaller(t *testing.T) {
	err := PrintRemovedFeatureError("x", "")
	if !strings.HasPrefix(err.Error(), "common/errors_test: The feature x has been removed") {
		t.Errorf("error = %q", err.Error())
	}
}

type keepHandler struct{ msgs []log.Message }

func (h *keepHandler) Handle(msg log.Message) { h.msgs = append(h.msgs, msg) }

// The writer turns messages into text later, on its own goroutine; a logged
// error reads as it did when it was logged.
func TestLogLoneErrorTextAtLogTime(t *testing.T) {
	h := &keepHandler{}
	t.Cleanup(log.PushHandler(h))
	inner := New("b")
	LogInfo(c.ContextWithID(context.Background(), 5), New("a").Base(inner))
	inner.Base(io.EOF)
	want := "[5] common/errors_test: a > common/errors_test: b"
	if len(h.msgs) != 1 || h.msgs[0].String() != "[Info] "+want {
		t.Errorf("logged %v, want %q", h.msgs, want)
	}
}
