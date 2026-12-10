package core

import (
	"context"
	"reflect"
	"slices"
	"sync"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/platform"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/common/tracker"
	"github.com/xtls/xray-core/features"
	"github.com/xtls/xray-core/features/dns"
	"github.com/xtls/xray-core/features/dns/localdns"
	"github.com/xtls/xray-core/features/inbound"
	"github.com/xtls/xray-core/features/outbound"
	"github.com/xtls/xray-core/features/policy"
	"github.com/xtls/xray-core/features/routing"
	"github.com/xtls/xray-core/features/stats"
	"github.com/xtls/xray-core/transport/internet"
)

// Server is an instance of Xray. At any time, there must be at most one Server instance running.
type Server interface {
	common.Runnable
}

// ServerType returns the type of the server.
func ServerType() any {
	return (*Instance)(nil)
}

func getFeature(allFeatures []features.Feature, t reflect.Type) features.Feature {
	for _, f := range allFeatures {
		if reflect.TypeOf(f.Type()) == t {
			return f
		}
	}
	return nil
}

// Wirer is a feature that uses other features of its instance.
//
// Building an instance is three steps, one after the other, in New: every app of
// the configuration is created, then every feature that implements Wirer is
// wired, then the inbounds and outbounds are added. A feature's creator only
// reads its own configuration; Wire is where it looks up the features it works
// with, by calling Feature or RequireFeature. Because every feature exists by the
// time any of them is wired, it does not matter which of them the configuration
// lists first, and two features that use each other (the router and the
// dispatcher) need no help to find each other.
//
// A feature that needs nothing from the others does not implement Wirer.
type Wirer interface {
	Wire(v *Instance) error
}

// Feature returns the feature of v that is a T, and false when v has none. T is
// what the feature says it is in Type: an interface for a feature whose Type is
// a pointer to one, e.g. core.Feature[routing.Router](v), or the pointer type of
// a feature whose Type is itself, e.g. core.Feature[*commander.Commander](v).
func Feature[T any](v *Instance) (T, bool) {
	if f, ok := v.GetFeature((*T)(nil)).(T); ok {
		return f, true
	}
	if reflect.TypeFor[T]().Kind() == reflect.Pointer {
		f, ok := v.GetFeature(*new(T)).(T)
		return f, ok
	}
	var zero T
	return zero, false
}

// MustFeature is Feature for a feature every instance has: the dispatcher and
// the inbound and outbound managers of a configuration, or a default core.New
// adds when the configuration names none (DNS, policy, router, stats). An
// instance without one is broken, so this panics, naming the feature.
func MustFeature[T any](v *Instance) T {
	f, err := RequireFeature[T](v)
	if err != nil {
		panic(err)
	}
	return f
}

// Connections returns the table every connection of v is registered in, the
// one its inbound manager keeps, so that the instance can report and close all
// of them. It is nil when there is no instance, e.g. for a handler built bare in
// a unit test, or when the inbound manager keeps no table.
func Connections(v *Instance) *tracker.Registry {
	if v == nil {
		return nil
	}
	manager, ok := Feature[inbound.Manager](v)
	if !ok {
		return nil
	}
	table, ok := manager.(interface{ Connections() *tracker.Registry })
	if !ok {
		return nil
	}
	return table.Connections()
}

// RequireFeature is Feature for a feature the caller cannot work without: an
// instance that has none is an error naming the feature.
func RequireFeature[T any](v *Instance) (T, error) {
	f, ok := Feature[T](v)
	if !ok {
		return f, errors.New("this instance has no ", reflect.TypeFor[T]().String())
	}
	return f, nil
}

// Instance combines all Xray features.
type Instance struct {
	statusLock sync.Mutex
	running    bool

	// featuresLock guards features. It is not statusLock: Start and Close hold
	// that one while features start and stop, and a feature may look up others
	// then.
	featuresLock sync.RWMutex
	features     []features.Feature

	// dialerDeps is what a dial of this instance resolves and chains through;
	// every context of the instance carries a pointer to it.
	dialerDeps internet.DialerDeps

	ctx context.Context
}

// featureList returns the features of the instance, in the order they were added.
func (s *Instance) featureList() []features.Feature {
	s.featuresLock.RLock()
	defer s.featuresLock.RUnlock()
	return slices.Clone(s.features)
}

// Instance state
func (server *Instance) IsRunning() bool {
	server.statusLock.Lock()
	defer server.statusLock.Unlock()
	return server.running
}

func AddInboundHandler(server *Instance, config *InboundHandlerConfig) error {
	inboundManager := server.GetFeature(inbound.ManagerType()).(inbound.Manager)
	rawHandler, err := CreateObject(server, config)
	if err != nil {
		return err
	}
	handler, ok := rawHandler.(inbound.Handler)
	if !ok {
		return errors.New("not an InboundHandler")
	}
	if err := inboundManager.AddHandler(server.ctx, handler); err != nil {
		return err
	}
	return nil
}

func addInboundHandlers(server *Instance, configs []*InboundHandlerConfig) error {
	for _, inboundConfig := range configs {
		if err := AddInboundHandler(server, inboundConfig); err != nil {
			return err
		}
	}

	return nil
}

func AddOutboundHandler(server *Instance, config *OutboundHandlerConfig) error {
	outboundManager := server.GetFeature(outbound.ManagerType()).(outbound.Manager)
	rawHandler, err := CreateObject(server, config)
	if err != nil {
		return err
	}
	handler, ok := rawHandler.(outbound.Handler)
	if !ok {
		return errors.New("not an OutboundHandler")
	}
	if err := outboundManager.AddHandler(server.ctx, handler); err != nil {
		return err
	}
	return nil
}

func addOutboundHandlers(server *Instance, configs []*OutboundHandlerConfig) error {
	for _, outboundConfig := range configs {
		if err := AddOutboundHandler(server, outboundConfig); err != nil {
			return err
		}
	}

	return nil
}

// New returns a new Xray instance based on given configuration.
// The instance is not started at this point.
// To ensure Xray instance works properly, the config must contain one Dispatcher, one InboundHandlerManager and one OutboundHandlerManager. Other features are optional.
func New(config *Config) (*Instance, error) {
	server := &Instance{ctx: context.Background()}

	done, err := initInstanceWithConfig(config, server)
	if done {
		return nil, err
	}

	return server, nil
}

func NewWithContext(ctx context.Context, config *Config) (*Instance, error) {
	server := &Instance{ctx: ctx}

	done, err := initInstanceWithConfig(config, server)
	if done {
		return nil, err
	}

	return server, nil
}

func initInstanceWithConfig(config *Config, server *Instance) (bool, error) {
	if err := platform.ReloadEnvSettings(); err != nil {
		return true, errors.New("failed to reload environment settings").Base(err)
	}

	for _, settings := range config.App {
		obj, err := CreateObject(server, settings)
		if err != nil {
			return true, err
		}
		if feature, ok := obj.(features.Feature); ok {
			if err := server.AddFeature(feature); err != nil {
				return true, err
			}
		}
	}

	essentialFeatures := []struct {
		Type     any
		Instance features.Feature
	}{
		{dns.ClientType(), localdns.New()},
		{policy.ManagerType(), policy.DefaultManager{}},
		{routing.RouterType(), routing.DefaultRouter{}},
		{stats.ManagerType(), stats.NoopManager{}},
	}

	for _, f := range essentialFeatures {
		if server.GetFeature(f.Type) == nil {
			if err := server.AddFeature(f.Instance); err != nil {
				return true, err
			}
		}
	}

	if err := server.wire(); err != nil {
		return true, err
	}

	// Every context the instance gives out points at these, so filling them in
	// now, before any handler exists, is what every dial of the instance sees.
	server.dialerDeps.DNS, _ = Feature[dns.Client](server)
	server.dialerDeps.Outbounds, _ = Feature[outbound.Manager](server)

	if err := addInboundHandlers(server, config.Inbound); err != nil {
		return true, err
	}

	if err := addOutboundHandlers(server, config.Outbound); err != nil {
		return true, err
	}
	return false, nil
}

// Type implements common.HasType.
func (s *Instance) Type() any {
	return ServerType()
}

// Close shutdown the Xray instance.
//
// Features are closed in the reverse of the order they were started, so a feature
// is stopped before the ones it was built on: the handlers that accept
// connections stop before the dispatcher they hand them to, and that dispatcher
// stops before the dialers and services it uses. Closing in start order would
// pull a resource out from under everything that still depends on it.
func (s *Instance) Close() error {
	s.statusLock.Lock()
	defer s.statusLock.Unlock()

	s.running = false

	var errs []any
	for _, f := range slices.Backward(s.featureList()) {
		if err := f.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	if len(errs) > 0 {
		return errors.New("failed to close all features").Base(errors.New(serial.Concat(errs...)))
	}

	return nil
}

// wire wires every feature of the instance, in the order they were added. It
// runs once every feature exists, so each one can find the ones it works with.
func (s *Instance) wire() error {
	for _, f := range s.featureList() {
		if w, ok := f.(Wirer); ok {
			if err := w.Wire(s); err != nil {
				return err
			}
		}
	}
	return nil
}

// AddFeature adds a feature to the instance. While the instance is being built
// the feature is only added: New wires every feature once all of them exist. A
// feature added to a running instance is wired and started at once. Either way
// it is a feature of the instance from then on: GetFeature finds it and Close
// closes it.
func (s *Instance) AddFeature(feature features.Feature) error {
	if s.IsRunning() {
		if w, ok := feature.(Wirer); ok {
			if err := w.Wire(s); err != nil {
				return err
			}
		}
		if err := feature.Start(); err != nil {
			// Release whatever Start opened before it failed: the feature is
			// not added, so Close of the instance would never reach it.
			_ = feature.Close()
			return errors.New("failed to start feature").Base(err)
		}
	}

	s.featuresLock.Lock()
	s.features = append(s.features, feature)
	s.featuresLock.Unlock()
	return nil
}

// GetFeature returns a feature of the given type, or nil if such feature is not registered.
func (s *Instance) GetFeature(featureType any) features.Feature {
	s.featuresLock.RLock()
	defer s.featuresLock.RUnlock()
	return getFeature(s.features, reflect.TypeOf(featureType))
}

// Start starts the Xray instance, including all registered features. When Start returns error, the state of the instance is unknown.
// A Xray instance can be started only once. Upon closing, the instance is not guaranteed to start again.
//
// xray:api:stable
func (s *Instance) Start() error {
	s.statusLock.Lock()
	defer s.statusLock.Unlock()

	s.running = true
	for _, f := range s.featureList() {
		if err := f.Start(); err != nil {
			return err
		}
	}

	errors.LogWarning(s.ctx, "Xray ", Version(), " started")

	return nil
}
