package runtime

import (
	"context"
	go_errors "errors"
	"sync"
	"sync/atomic"

	dnstypes "github.com/xtls/xray-core/app/dns/types"
	"github.com/xtls/xray-core/app/log"
	"github.com/xtls/xray-core/app/observatory"
	"github.com/xtls/xray-core/app/policy"
	"github.com/xtls/xray-core/app/proxyman/inbound"
	"github.com/xtls/xray-core/app/proxyman/outbound"
	"github.com/xtls/xray-core/app/router"
	"github.com/xtls/xray-core/app/routing"
	"github.com/xtls/xray-core/app/routing/decisions"
	"github.com/xtls/xray-core/app/stats"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/errors"
	xlog "github.com/xtls/xray-core/common/log"
	"github.com/xtls/xray-core/common/version"
	"github.com/xtls/xray-core/core/configpb"
)

// State is a step in the life of an Instance. An instance only moves forward
// through these states: it is never started again once it has been closed.
type State uint32

const (
	// StateCreated is an assembled instance whose components have not been started.
	StateCreated State = iota
	// StateStarting is an instance that is starting its components.
	StateStarting
	// StateRunning is an instance whose components have all started.
	StateRunning
	// StateClosing is an instance that is closing its components.
	StateClosing
	// StateClosed is an instance whose components have all been closed.
	StateClosed
)

func (s State) String() string {
	switch s {
	case StateCreated:
		return "created"
	case StateStarting:
		return "starting"
	case StateRunning:
		return "running"
	case StateClosing:
		return "closing"
	case StateClosed:
		return "closed"
	default:
		return "unknown"
	}
}

var (
	// ErrAlreadyStarted is returned by Start on an instance that was started before.
	ErrAlreadyStarted = go_errors.New("instance already started")
	// ErrClosed is returned by Start on an instance that was closed.
	ErrClosed = go_errors.New("instance closed")
)

// Instance owns the application components of an Xray server.
type Instance struct {
	Ctx    context.Context
	cancel context.CancelFunc
	// statusLock serializes Start and Close, so components are never started
	// and closed at the same time.
	statusLock sync.Mutex
	state      atomic.Uint32
	closeErr   error
	components []common.Runnable

	Inbound     *inbound.Manager
	Outbound    *outbound.Manager
	Dispatcher  routing.Dispatcher
	Router      *router.Router
	Policy      *policy.Instance
	Stats       *stats.Instance
	DNS         dnstypes.Client
	FakeDNS     dnstypes.FakeDNSEngine
	Observatory observatory.Observatory
	Logger      *log.Instance
	// Decisions carries the routing decisions of the instance's dispatcher
	// to whoever watches them.
	Decisions   *decisions.Feed
	AddInbound  func(*configpb.InboundHandlerConfig) error
	AddOutbound func(*configpb.OutboundHandlerConfig) error
}

// NewInstance creates the instance root used for listeners and independent sessions.
func NewInstance(ctx context.Context) *Instance {
	s := &Instance{}
	ctx = ContextWithInstance(ctx, s)
	s.Ctx, s.cancel = context.WithCancel(ctx)
	return s
}

type instanceKey struct{}

// ContextWithInstance associates an instance with the caller's context.
func ContextWithInstance(ctx context.Context, instance *Instance) context.Context {
	if FromContext(ctx) == instance {
		return ctx
	}
	return context.WithValue(ctx, instanceKey{}, instance)
}

func FromContext(ctx context.Context) *Instance {
	instance, _ := ctx.Value(instanceKey{}).(*Instance)
	return instance
}

func MustFromContext(ctx context.Context) *Instance {
	instance := FromContext(ctx)
	if instance == nil {
		panic("X is not in context.")
	}
	return instance
}

// AddComponents appends runnables in startup order. Components can only be
// added while the instance is being assembled, before Start.
func (s *Instance) AddComponents(components ...common.Runnable) {
	if state := s.State(); state != StateCreated {
		panic("runtime: components added to an instance that is " + state.String())
	}
	s.components = append(s.components, components...)
}

// State reports where the instance is in its life.
func (s *Instance) State() State { return State(s.state.Load()) }

// IsRunning reports whether every component has started and the instance is
// not being closed.
func (s *Instance) IsRunning() bool { return s.State() == StateRunning }

// Start starts the instance and its components. An instance can be started
// only once: a later call returns ErrAlreadyStarted, or ErrClosed once the
// instance is closed, and leaves the instance as it is. If a component fails
// to start, or the instance is canceled while starting, every component is
// closed again and the instance ends up closed. To run again, create a new
// instance.
//
// xray:api:stable
func (s *Instance) Start() error {
	s.statusLock.Lock()
	defer s.statusLock.Unlock()

	switch state := s.State(); state {
	case StateCreated:
	case StateClosing, StateClosed:
		return ErrClosed
	default:
		return ErrAlreadyStarted
	}
	if err := s.Ctx.Err(); err != nil {
		return errors.Combine(err, s.closeLocked())
	}
	s.state.Store(uint32(StateStarting))
	for _, component := range s.components {
		if err := s.Ctx.Err(); err != nil {
			return errors.Combine(err, s.closeLocked())
		}
		if err := component.Start(); err != nil {
			return errors.Combine(err, s.closeLocked())
		}
	}
	// Abort startup if the instance was canceled while the last component was starting.
	if err := s.Ctx.Err(); err != nil {
		return errors.Combine(err, s.closeLocked())
	}
	s.state.Store(uint32(StateRunning))
	// Keep the core startup message used by launchers to detect readiness.
	if xlog.GetSeverity() >= xlog.Severity_Warning {
		xlog.Record(&xlog.GeneralMessage{
			Severity: xlog.Severity_Warning,
			Content:  "core: Xray " + version.String() + " started",
		})
	}
	return nil
}

// Close shuts down the instance in reverse startup order. It can be called in
// any state and any number of times: only the first call closes the
// components, and every call returns the same result.
func (s *Instance) Close() error {
	// Cancel first so an in-flight Start observes s.Ctx.Err() and unwinds before we wait on statusLock.
	s.cancel()

	s.statusLock.Lock()
	defer s.statusLock.Unlock()

	return s.closeLocked()
}

func (s *Instance) closeLocked() error {
	if s.State() == StateClosed {
		return s.closeErr
	}
	s.state.Store(uint32(StateClosing))
	s.cancel()
	var errs []error
	for i := len(s.components) - 1; i >= 0; i-- {
		errs = append(errs, s.components[i].Close())
	}
	s.closeErr = errors.Combine(errs...)
	s.state.Store(uint32(StateClosed))
	return s.closeErr
}
