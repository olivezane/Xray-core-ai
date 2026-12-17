package log // import "github.com/xtls/xray-core/common/log"

import (
	"sync"
	"sync/atomic"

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
	Content  interface{}
}

// String implements Message.
func (m *GeneralMessage) String() string {
	return serial.Concat("[", m.Severity, "] ", m.Content)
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
