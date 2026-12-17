package outbound

import (
	"context"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"

	"github.com/xtls/xray-core/app/outbound"
	"github.com/xtls/xray-core/app/proxyman"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/errors"
)

// Manager is to manage all outbound handlers.
//
// The access lock guards only the handler tables: handlers start and close
// outside it, so a slow handler never blocks routing lookups.
type Manager struct {
	access           sync.RWMutex
	defaultHandler   outbound.Handler
	taggedHandler    map[string]outbound.Handler
	untaggedHandlers []outbound.Handler
	// reserved holds tags of handlers being added, so that two concurrent
	// AddHandler calls cannot both claim a tag while one starts unlocked.
	reserved  map[string]struct{}
	running   bool
	tagsCache *sync.Map
}

// New creates a new Manager.
func New(ctx context.Context, config *proxyman.OutboundConfig) (*Manager, error) {
	m := &Manager{
		taggedHandler: make(map[string]outbound.Handler),
		reserved:      make(map[string]struct{}),
		tagsCache:     &sync.Map{},
	}
	return m, nil
}

// handlersLocked returns the registered handlers. Caller holds access.
func (m *Manager) handlersLocked() []outbound.Handler {
	handlers := make([]outbound.Handler, 0, len(m.taggedHandler)+len(m.untaggedHandlers))
	for _, h := range m.taggedHandler {
		handlers = append(handlers, h)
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

	for _, h := range handlers {
		if err := h.Start(); err != nil {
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

	var errs []error
	for _, h := range handlers {
		errs = append(errs, h.Close())
	}

	return errors.Combine(errs...)
}

func (m *Manager) GetDefaultHandler() outbound.Handler {
	m.access.RLock()
	defer m.access.RUnlock()

	if m.defaultHandler == nil {
		return nil
	}
	return m.defaultHandler
}

func (m *Manager) GetHandler(tag string) outbound.Handler {
	m.access.RLock()
	defer m.access.RUnlock()
	if handler, found := m.taggedHandler[tag]; found {
		return handler
	}
	return nil
}

// AddHandler registers handler, starting it first if the manager is running.
// A handler that fails to start is never visible; the caller still owns it
// and must close it. The first handler added while there is no default
// handler becomes the default, including after the default was removed.
func (m *Manager) AddHandler(ctx context.Context, handler outbound.Handler) error {
	tag := handler.Tag()
	m.access.Lock()
	if tag != "" {
		if _, pending := m.reserved[tag]; pending || m.taggedHandler[tag] != nil {
			m.access.Unlock()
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
			err = handler.Start()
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

	m.tagsCache = &sync.Map{}
	if m.defaultHandler == nil {
		m.defaultHandler = handler
	}
	if tag != "" {
		m.taggedHandler[tag] = handler
	} else {
		m.untaggedHandlers = append(m.untaggedHandlers, handler)
	}

	return nil
}

func (m *Manager) RemoveHandler(ctx context.Context, tag string) error {
	if tag == "" {
		return common.ErrNoClue
	}
	m.access.Lock()
	handler := m.taggedHandler[tag]
	m.removeHandler(tag)
	m.access.Unlock()
	if handler != nil {
		return handler.Close()
	}
	return nil
}

// RemoveHandlerIfCurrent removes a dynamic outbound only if its tag still belongs to it.
func (m *Manager) RemoveHandlerIfCurrent(handler outbound.Handler) {
	tag := handler.Tag()
	m.access.Lock()
	defer m.access.Unlock()
	if m.taggedHandler[tag] == handler {
		m.removeHandler(tag)
	}
}

func (m *Manager) removeHandler(tag string) {
	m.tagsCache = &sync.Map{}
	delete(m.taggedHandler, tag)
	if m.defaultHandler != nil && m.defaultHandler.Tag() == tag {
		m.defaultHandler = nil
	}
}

func (m *Manager) ListHandlers(ctx context.Context) []outbound.Handler {
	m.access.RLock()
	defer m.access.RUnlock()

	response := make([]outbound.Handler, len(m.untaggedHandlers))
	copy(response, m.untaggedHandlers)

	for _, v := range m.taggedHandler {
		response = append(response, v)
	}

	return response
}

// selectorsKey encodes selectors as the key of the tags cache. Each selector is
// prefixed with its length, so different lists never share a key, whatever
// characters the selectors contain.
func selectorsKey(selectors []string) string {
	var b strings.Builder
	for _, selector := range selectors {
		b.WriteString(strconv.Itoa(len(selector)))
		b.WriteByte(':')
		b.WriteString(selector)
	}
	return b.String()
}

// Select implements outbound.Manager. It returns the sorted tags of the
// handlers matching any selector by prefix; the caller owns the slice.
func (m *Manager) Select(selectors []string) []string {
	key := selectorsKey(selectors)
	m.access.RLock()
	defer m.access.RUnlock()

	if cache, ok := m.tagsCache.Load(key); ok {
		return slices.Clone(cache.([]string))
	}

	tags := make([]string, 0, len(selectors))

	for tag := range m.taggedHandler {
		for _, selector := range selectors {
			if strings.HasPrefix(tag, selector) {
				tags = append(tags, tag)
				break
			}
		}
	}

	sort.Strings(tags)
	m.tagsCache.Store(key, tags)

	return slices.Clone(tags)
}
