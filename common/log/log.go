package log // import "github.com/xtls/xray-core/common/log"

import (
	"fmt"
	"io"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xtls/xray-core/common/serial"
)

// Message is the interface for all log messages.
type Message interface {
	String() string
}

// Handler is the interface for log handler.
type Handler interface {
	Handle(msg Message)
}

// GeneralMessage is a general log message that can contain all kind of content.
type GeneralMessage struct {
	Severity Severity
	// ID is that of the connection the message is about; 0 means none.
	ID uint32
	// Elapsed is how long the connection had been there. It goes with ID.
	Elapsed time.Duration
	Content interface{}
}

// String implements Message.
func (m *GeneralMessage) String() string { return m.format(false) }

// ColorString implements ColorMessage.
func (m *GeneralMessage) ColorString() string { return m.format(true) }

func (m *GeneralMessage) format(color bool) string {
	builder := strings.Builder{}
	builder.WriteByte('[')
	writeColored(&builder, color, severityColor(m.Severity), m.Severity.String())
	builder.WriteString("] ")
	if m.ID != 0 {
		builder.WriteByte('[')
		writeID(&builder, color, m.ID)
		builder.WriteByte(' ')
		writeElapsed(&builder, m.Elapsed)
		builder.WriteString("] ")
	}
	builder.WriteString(serial.ToString(m.Content))
	return builder.String()
}

// writeElapsed writes d as briefly as it is still of use: "7ms", "1.05s", "3m20s", "2h05m".
func writeElapsed(builder *strings.Builder, d time.Duration) {
	switch {
	case d < time.Second:
		fmt.Fprintf(builder, "%dms", d.Milliseconds())
	case d < time.Minute:
		fmt.Fprintf(builder, "%d.%02ds", d/time.Second, d%time.Second/(10*time.Millisecond))
	case d < time.Hour:
		fmt.Fprintf(builder, "%dm%02ds", d/time.Minute, d%time.Minute/time.Second)
	default:
		fmt.Fprintf(builder, "%dh%02dm", d/time.Hour, d%time.Hour/time.Minute)
	}
}

// Record writes a message into log stream.
func Record(msg Message) {
	if h := logHandler.Load(); h != nil {
		(*h).Handle(msg)
	}
}

type SeverityLogger interface {
	Handler
	Severity() Severity
}

func GetSeverity() Severity {
	if h := logHandler.Load(); h != nil {
		if sh, ok := (*h).(SeverityLogger); ok {
			return sh.Severity()
		}
	}
	// log everything by default
	return Severity_Debug
}

// logHandler is the handler Record uses: the most recent of the handlers
// pushed by PushHandler that are still in place, or else the base handler
// set by RegisterHandler.
var logHandler atomic.Pointer[Handler]

var handlers struct {
	sync.Mutex
	base  *Handler
	stack []*Handler
}

func updateHandlerLocked() {
	if n := len(handlers.stack); n > 0 {
		logHandler.Store(handlers.stack[n-1])
	} else {
		logHandler.Store(handlers.base)
	}
}

// RegisterHandler registers a new handler as current log handler. Previous registered handler will be discarded,
// including handlers pushed by PushHandler: removing those afterwards changes nothing.
func RegisterHandler(handler Handler) {
	if handler == nil {
		panic("Log handler is nil")
	}
	handlers.Lock()
	defer handlers.Unlock()
	handlers.base = &handler
	handlers.stack = nil
	updateHandlerLocked()
}

// PushHandler makes handler the current log handler until the returned
// function removes it. Removing it puts back the most recent handler still
// in place, whatever order handlers are pushed and removed in, so an instance
// that closes leaves logging to the one that replaced it or else to the one
// it replaced. Calling remove more than once does nothing.
func PushHandler(handler Handler) (remove func()) {
	if handler == nil {
		panic("Log handler is nil")
	}
	h := &handler
	handlers.Lock()
	handlers.stack = append(handlers.stack, h)
	updateHandlerLocked()
	handlers.Unlock()
	return func() {
		handlers.Lock()
		defer handlers.Unlock()
		for i, pushed := range handlers.stack {
			if pushed == h {
				handlers.stack = append(handlers.stack[:i:i], handlers.stack[i+1:]...)
				updateHandlerLocked()
				return
			}
		}
	}
}

// CloseHandlers closes the current log handler and those it stands in for, and
// so writes what they still have to write. It is for a process that is about
// to exit; what is logged afterwards may be lost.
func CloseHandlers() {
	handlers.Lock()
	open := make([]*Handler, 0, len(handlers.stack)+1)
	for i := len(handlers.stack) - 1; i >= 0; i-- {
		open = append(open, handlers.stack[i])
	}
	if handlers.base != nil {
		open = append(open, handlers.base)
	}
	handlers.Unlock()

	// Not under the lock: a handler may remove itself as it closes.
	for _, h := range open {
		if closer, ok := (*h).(io.Closer); ok {
			closer.Close()
		}
	}
}
