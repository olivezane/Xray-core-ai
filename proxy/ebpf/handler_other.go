//go:build !linux

package ebpf

import (
	"context"
	"runtime"

	"github.com/xtls/xray-core/app/routing"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet/stat"
)

// Handler is never created: only Linux, and Android with it, has what the inbound needs.
type Handler struct{}

// New reports that there is no eBPF inbound on this system.
func New(context.Context, *Config, Deps) (*Handler, error) {
	return nil, errors.New("eBPF inbound is only available on Linux and Android, not on ", runtime.GOOS, ": use the TUN inbound")
}

// Network implements proxy.Inbound.
func (*Handler) Network() []net.Network { return nil }

// Process implements proxy.Inbound.
func (*Handler) Process(context.Context, net.Network, stat.Connection, routing.Dispatcher) error {
	return nil
}
