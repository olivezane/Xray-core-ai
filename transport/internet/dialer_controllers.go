package internet

import (
	"sync"
	"sync/atomic"
	"syscall"

	"github.com/xtls/xray-core/common/errors"
)

// DialerController operates on the file descriptor of an outbound socket
// before it is put into use. It receives the network and the resolved remote
// address, as in net.Dialer.Control.
type DialerController = func(network, address string, c syscall.RawConn) error

type dialerControllerEntry struct {
	ctl DialerController
}

// dialerControllerSet is an immutable snapshot of the registered controllers.
// Writers replace it as a whole, so readers on the dial path take no lock.
type dialerControllerSet struct {
	entries     []*dialerControllerEntry
	controllers []DialerController
}

var (
	dialerControllersMu sync.Mutex // serializes writers
	dialerControllers   atomic.Pointer[dialerControllerSet]
)

// DialerControllers returns the registered dialer controllers in registration
// order. The slice is a shared snapshot: callers must not modify it. A
// controller unregistered after the call may still appear in a snapshot taken
// before.
func DialerControllers() []DialerController {
	if set := dialerControllers.Load(); set != nil {
		return set.controllers
	}
	return nil
}

// DialerControllerRegistration is the handle of a registered dialer
// controller. Its owner closes it to unregister the controller.
type DialerControllerRegistration struct {
	entry *dialerControllerEntry
	once  sync.Once
}

// Close unregisters the controller: dials that start afterwards no longer run
// it. Close can be called more than once.
func (r *DialerControllerRegistration) Close() error {
	if r == nil {
		return nil
	}
	r.once.Do(func() {
		dialerControllersMu.Lock()
		defer dialerControllersMu.Unlock()
		old := dialerControllers.Load()
		if old == nil {
			return
		}
		next := &dialerControllerSet{}
		for _, entry := range old.entries {
			if entry != r.entry {
				next.entries = append(next.entries, entry)
				next.controllers = append(next.controllers, entry.ctl)
			}
		}
		dialerControllers.Store(next)
	})
	return nil
}

// AddDialerController registers a controller with the effective system dialer
// and returns the handle that unregisters it. Controllers run in registration
// order. It only works when the effective dialer is the default dialer: with a
// custom dialer nothing is registered and an error is returned.
//
// xray:api:beta
func AddDialerController(ctl DialerController) (*DialerControllerRegistration, error) {
	if ctl == nil {
		return nil, errors.New("nil dialer controller")
	}
	if _, ok := effectiveSystemDialer.(*DefaultSystemDialer); !ok {
		return nil, errors.New("dialer controllers are not supported by a custom system dialer")
	}

	entry := &dialerControllerEntry{ctl: ctl}
	dialerControllersMu.Lock()
	defer dialerControllersMu.Unlock()
	next := &dialerControllerSet{}
	if old := dialerControllers.Load(); old != nil {
		next.entries = append(next.entries, old.entries...)
		next.controllers = append(next.controllers, old.controllers...)
	}
	next.entries = append(next.entries, entry)
	next.controllers = append(next.controllers, ctl)
	dialerControllers.Store(next)
	return &DialerControllerRegistration{entry: entry}, nil
}

// RegisterDialerController adds a controller to the effective system dialer
// for the rest of the process. Prefer AddDialerController, whose handle can
// unregister it.
//
// xray:api:beta
func RegisterDialerController(ctl DialerController) error {
	_, err := AddDialerController(ctl)
	return err
}
