package log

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
	Content  any
}

// String implements Message.
func (m *GeneralMessage) String() string {
	return serial.Concat("[", m.Severity, "] ", m.Content)
}

// Record writes a message into log stream.
func Record(msg Message) {
	if h := currentHandler(); h != nil {
		h.Handle(msg)
	}
	if subs := subscribers.Load(); subs != nil {
		for _, s := range *subs {
			s.fn(msg)
		}
	}
}

type subscriber struct {
	fn func(Message)
}

// subscribers is copied on write, so that Record reads it without a lock and
// costs one atomic load while nobody listens.
var (
	subscribers   atomic.Pointer[[]*subscriber]
	subscribersMu sync.Mutex
)

// Subscribe has fn called with every message recorded from now on, besides the
// registered handler, until the returned function is called. fn runs on the
// goroutine that records the message, so it must not block.
func Subscribe(fn func(Message)) (unsubscribe func()) {
	s := &subscriber{fn: fn}
	subscribersMu.Lock()
	var next []*subscriber
	if cur := subscribers.Load(); cur != nil {
		next = append(next, *cur...)
	}
	next = append(next, s)
	subscribers.Store(&next)
	subscribersMu.Unlock()

	var once sync.Once
	return func() {
		once.Do(func() {
			subscribersMu.Lock()
			defer subscribersMu.Unlock()
			cur := *subscribers.Load()
			next := make([]*subscriber, 0, len(cur))
			for _, x := range cur {
				if x != s {
					next = append(next, x)
				}
			}
			if len(next) == 0 {
				subscribers.Store(nil)
			} else {
				subscribers.Store(&next)
			}
		})
	}
}

type SeverityLogger interface {
	Handler
	Severity() Severity
}

func GetSeverity() Severity {
	if h := currentHandler(); h != nil {
		if sh, ok := h.(SeverityLogger); ok {
			return sh.Severity()
		}
	}
	// log everything by default
	return Severity_Debug
}

var (
	logHandler atomic.Pointer[Handler]
	// defaultHandler is created on first use, so that the package needs no init()
	// function to install it: until a handler is registered, messages go to
	// standard output, as they always did.
	defaultHandlerOnce sync.Once
	defaultHandler     Handler
)

// currentHandler returns the registered handler, or the default one.
func currentHandler() Handler {
	if h := logHandler.Load(); h != nil {
		return *h
	}
	defaultHandlerOnce.Do(func() {
		defaultHandler = NewLogger(CreateStdoutLogWriter())
	})
	return defaultHandler
}

// RegisterHandler registers a new handler as current log handler. Previous registered handler will be discarded.
func RegisterHandler(handler Handler) {
	if handler == nil {
		panic("Log handler is nil")
	}
	logHandler.Store(&handler)
}
