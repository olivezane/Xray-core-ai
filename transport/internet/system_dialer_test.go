package internet

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"

	"github.com/xtls/xray-core/common/net"
)

func TestUseSystemResolver(t *testing.T) {
	refused := errors.New("refused")
	var asked atomic.Int32 // the resolver asks for A and AAAA at once
	undo := UseSystemResolver(&net.Resolver{PreferGo: true, Dial: func(context.Context, string, string) (net.Conn, error) {
		asked.Add(1)
		return nil, refused
	}})
	dialer := &DefaultSystemDialer{}
	for _, network := range []net.Network{net.Network_TCP, net.Network_UDP} {
		asked.Store(0)
		destination := net.Destination{Network: network, Address: net.DomainAddress("test.invalid"), Port: 80}
		if _, err := dialer.Dial(t.Context(), nil, destination, nil); err == nil {
			t.Error(network, ": no error")
		}
		if asked.Load() == 0 {
			t.Error(network, ": the resolver was not asked")
		}
	}

	// an address takes no resolver
	asked.Store(0)
	conn, err := dialer.Dial(t.Context(), nil, net.UDPDestination(net.LocalHostIP, 9), nil)
	if err != nil {
		t.Fatal(err)
	}
	_ = conn.Close()
	if asked.Load() != 0 {
		t.Error("the resolver was asked for an address")
	}

	_ = undo()
	if systemResolver.Load() != nil {
		t.Error("the resolver is still used")
	}
}
