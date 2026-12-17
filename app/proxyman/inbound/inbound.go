package inbound

import (
	"context"
	"sync"

	"github.com/xtls/xray-core/app/policy"
	"github.com/xtls/xray-core/app/proxyman"
	"github.com/xtls/xray-core/app/routing"
	"github.com/xtls/xray-core/app/stats"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/core/configpb"
)

// Manager manages all inbound handlers.
//
// The access lock guards only the handler tables: handlers start and close
// outside it, so a slow listener never blocks lookups or other changes.
type Manager struct {
	access           sync.RWMutex
	untaggedHandlers []*AlwaysOnInboundHandler
	taggedHandlers   map[string]*AlwaysOnInboundHandler
	// reserved holds tags of handlers being added, so that two concurrent
	// AddHandler calls cannot both claim a tag while one starts unlocked.
	reserved map[string]struct{}
	running  bool
}

// New returns a new Manager for inbound handlers.
func New(ctx context.Context, config *proxyman.InboundConfig) (*Manager, error) {
	m := &Manager{
		taggedHandlers: make(map[string]*AlwaysOnInboundHandler),
		reserved:       make(map[string]struct{}),
	}
	return m, nil
}

// AddHandler registers an inbound handler, starting it first if the manager
// is already running. A handler that fails to start, or whose tag is taken,
// is closed and never visible.
func (m *Manager) AddHandler(ctx context.Context, handler *AlwaysOnInboundHandler) error {
	tag := handler.Tag
	closeHandler := func() {
		if err := handler.Close(); err != nil {
			errors.LogWarningInner(ctx, err, "failed to close handler ", tag)
		}
	}
	m.access.Lock()
	if len(tag) > 0 {
		existing := m.taggedHandlers[tag]
		if _, pending := m.reserved[tag]; pending || existing != nil {
			m.access.Unlock()
			if existing != handler {
				closeHandler()
			}
			return errors.New("existing tag found: " + tag)
		}
		m.reserved[tag] = struct{}{}
	}
	// Start or close the handler outside the lock until its state matches
	// the manager's, which Start or Close may change meanwhile.
	for started := false; started != m.running; {
		running := m.running
		m.access.Unlock()
		var err error
		if running {
			if err = handler.Start(); err != nil {
				closeHandler()
			}
		} else {
			err = handler.Close()
		}
		m.access.Lock()
		if err != nil {
			delete(m.reserved, tag)
			m.access.Unlock()
			return err
		}
		started = running
	}
	defer m.access.Unlock()
	delete(m.reserved, tag)

	if len(tag) > 0 {
		m.taggedHandlers[tag] = handler
	} else {
		m.untaggedHandlers = append(m.untaggedHandlers, handler)
	}

	return nil
}

// GetHandler returns the registered inbound handler with the given tag.
func (m *Manager) GetHandler(ctx context.Context, tag string) (*AlwaysOnInboundHandler, error) {
	m.access.RLock()
	defer m.access.RUnlock()

	handler, found := m.taggedHandlers[tag]
	if !found {
		return nil, errors.New("handler not found: ", tag)
	}
	return handler, nil
}

// RemoveHandler closes and unregisters the inbound handler with the given tag.
func (m *Manager) RemoveHandler(ctx context.Context, tag string) error {
	if tag == "" {
		return common.ErrNoClue
	}

	m.access.Lock()
	handler, found := m.taggedHandlers[tag]
	delete(m.taggedHandlers, tag)
	m.access.Unlock()

	if !found {
		return common.ErrNoClue
	}
	if err := handler.Close(); err != nil {
		errors.LogWarningInner(ctx, err, "failed to close handler ", tag)
	}
	return nil
}

// ListHandlers returns all registered inbound handlers.
func (m *Manager) ListHandlers(ctx context.Context) []*AlwaysOnInboundHandler {
	m.access.RLock()
	defer m.access.RUnlock()

	response := make([]*AlwaysOnInboundHandler, len(m.untaggedHandlers))
	copy(response, m.untaggedHandlers)

	for _, v := range m.taggedHandlers {
		response = append(response, v)
	}

	return response
}

// handlersLocked returns the registered handlers. Caller holds access.
func (m *Manager) handlersLocked() []*AlwaysOnInboundHandler {
	handlers := make([]*AlwaysOnInboundHandler, 0, len(m.taggedHandlers)+len(m.untaggedHandlers))
	for _, handler := range m.taggedHandlers {
		handlers = append(handlers, handler)
	}
	return append(handlers, m.untaggedHandlers...)
}

// Start implements common.Runnable. Handlers added from now on start as they
// are added; those already registered start here, outside the lock.
func (m *Manager) Start() error {
	m.access.Lock()
	m.running = true
	handlers := m.handlersLocked()
	m.access.Unlock()

	for _, handler := range handlers {
		if err := handler.Start(); err != nil {
			return err
		}
	}
	return nil
}

// Close implements common.Closable.
func (m *Manager) Close() error {
	m.access.Lock()
	m.running = false
	handlers := m.handlersLocked()
	m.access.Unlock()

	var errs []interface{}
	for _, handler := range handlers {
		if err := handler.Close(); err != nil {
			errs = append(errs, err)
		}
	}

	if len(errs) > 0 {
		return errors.New("failed to close all handlers").Base(errors.New(serial.Concat(errs...)))
	}

	return nil
}

// NewHandler creates a new *AlwaysOnInboundHandler based on the given config.
func NewHandler(ctx context.Context, config *configpb.InboundHandlerConfig, pm *policy.Instance, sm *stats.Instance, dispatcher routing.Dispatcher, create CreateProxy) (*AlwaysOnInboundHandler, error) {
	rawReceiverSettings, err := config.ReceiverSettings.GetInstance()
	if err != nil {
		return nil, err
	}
	tag := config.Tag

	receiverSettings, ok := rawReceiverSettings.(*proxyman.ReceiverConfig)
	if !ok {
		return nil, errors.New("not a ReceiverConfig")
	}

	return NewAlwaysOnInboundHandler(ctx, tag, receiverSettings, config.ProxySettings, pm, sm, dispatcher, create)
}
