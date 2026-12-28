package wireguard

import (
	"context"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/xtls/xray-core/app/routing"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/common/utils"
)

// portDispatcher refuses connections to port 25 and echoes what the others send.
type portDispatcher struct {
	routing.Dispatcher
	t *testing.T
}

func (d portDispatcher) PreMatch(ctx context.Context, dest net.Destination, payload []byte) (time.Duration, bool) {
	inbound := session.InboundFromContext(ctx)
	if inbound.Name != "wireguard" || inbound.Tag != "wg" || inbound.User.Email != "love@xray.com" || inbound.Source.Address != net.ParseAddress("10.66.0.2") {
		d.t.Error("wrong inbound: ", inbound)
	}
	if (dest.Network == net.Network_UDP) != (string(payload) == "hello") {
		d.t.Errorf("asked about %v with %q", dest, payload)
	}
	return 0, dest.Port == 25
}

func (d portDispatcher) DispatchLink(_ context.Context, dest net.Destination, link *buf.Link) error {
	if dest.Port == 25 {
		d.t.Error("dispatched a refused connection to ", dest)
	}
	defer common.Close(link.Writer)
	return buf.Copy(link.Reader, link.Writer)
}

// A peer is told that its connection is refused, and the others go through.
func TestServerPreMatch(t *testing.T) {
	users := &utils.TypedSyncMap[[32]byte, *protocol.MemoryUser]{}
	users.Store([32]byte{1}, &protocol.MemoryUser{
		Email:   "love@xray.com",
		Account: &MemoryAccount{AllowedIPs: []netip.Prefix{netip.MustParsePrefix("10.66.0.2/32")}, Ctx: t.Context()},
	})
	s := &Server{ctx: t.Context(), tag: "wg", dispatcher: portDispatcher{t: t}, users: users}
	server, _, err := CreateNetTUN(t.Context(), []netip.Addr{netip.MustParseAddr("10.66.0.1")}, nil, 1420, s)
	if err != nil {
		t.Fatal(err)
	}
	client, tnet, err := CreateNetTUN(t.Context(), []netip.Addr{netip.MustParseAddr("10.66.0.2")}, nil, 1420, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	defer client.Close()
	join(client, server)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()

	if conn, err := tnet.DialContext(ctx, "tcp", "192.0.2.1:25"); err == nil || !strings.Contains(err.Error(), "refused") {
		t.Fatal("dialed ", conn, ", error: ", err)
	}
	for _, network := range []string{"tcp", "udp"} {
		conn, err := tnet.DialContext(ctx, network, "192.0.2.1:7")
		if err != nil {
			t.Fatal(network, ": ", err)
		}
		if _, err := conn.Write([]byte("hello")); err != nil {
			t.Fatal(network, ": ", err)
		}
		conn.SetReadDeadline(time.Now().Add(10 * time.Second))
		b := make([]byte, 16)
		if n, err := conn.Read(b); err != nil || string(b[:n]) != "hello" {
			t.Fatalf("%s: read %q, error: %v", network, b[:n], err)
		}
		conn.Close()
	}

	// nobody is refused by the rules who is not a user, HandleConnection says so
	if _, refused := s.PreMatch(net.TCPDestination(net.ParseAddress("10.66.0.3"), 1), net.TCPDestination(net.LocalHostIP, 25), nil); refused {
		t.Fatal("asked about someone who is no user")
	}
}
