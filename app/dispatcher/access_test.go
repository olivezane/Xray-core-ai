package dispatcher

import (
	"context"
	"strings"
	"sync"
	"testing"

	c "github.com/xtls/xray-core/common/ctx"
	"github.com/xtls/xray-core/common/log"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/common/session"
)

func TestDispatchAccessMessage(t *testing.T) {
	ip := net.TCPDestination(net.IPAddress([]byte{1, 2, 3, 4}), 80)
	routed := net.TCPDestination(net.DomainAddress(routedDomain), 80)
	for _, tc := range []struct {
		name       string
		dest       net.Destination
		noInbound  bool
		forced     string
		wantDetour string
		wantRoute  string
	}{
		{name: "rule", dest: routed, wantDetour: "socks -> b", wantRoute: "rule #0"},
		{name: "default", dest: ip, wantDetour: "socks -> a", wantRoute: "default"},
		{name: "forced", dest: ip, forced: "a", wantDetour: "socks -> a", wantRoute: "forced"},
		{name: "no inbound tag", dest: ip, noInbound: true, wantDetour: "a", wantRoute: "default"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newDispatcherFixture(t)
			ctx := context.Background()
			if !tc.noInbound {
				ctx = session.ContextWithInbound(ctx, &session.Inbound{Tag: "socks"})
			}
			if tc.forced != "" {
				ctx = session.SetForcedOutboundTagToContext(ctx, tc.forced)
			}
			ctx = c.ContextWithID(ctx, 42)
			msg := &log.AccessMessage{From: "test", To: tc.dest, Status: log.AccessAccepted}
			ctx = log.ContextWithAccessMessage(ctx, msg)
			if record, _ := dispatchEntries["Dispatch"](t, f, ctx, tc.dest, []byte("hello")); record == nil {
				t.Fatal("no handler took the connection")
			}
			if msg.ID != 42 || msg.Detour != tc.wantDetour || msg.Route != tc.wantRoute {
				t.Errorf("access message = ID %d, detour %q, route %q; want ID 42, detour %q, route %q",
					msg.ID, msg.Detour, msg.Route, tc.wantDetour, tc.wantRoute)
			}
		})
	}
}

type routingLineCapture struct {
	mu    sync.Mutex
	lines []string
}

func (h *routingLineCapture) Handle(msg log.Message) {
	if m, ok := msg.(*log.GeneralMessage); ok {
		if s := serial.ToString(m.Content); strings.Contains(s, "routing ") {
			h.mu.Lock()
			h.lines = append(h.lines, s)
			h.mu.Unlock()
		}
	}
}

func TestRoutingLineUntaggedOutbound(t *testing.T) {
	h := &routingLineCapture{}
	t.Cleanup(log.PushHandler(h))
	f := newDispatcherFixture(t)
	f.handlers["a"].tag = ""
	dest := net.TCPDestination(net.IPAddress([]byte{1, 2, 3, 4}), 80)
	ctx := session.ContextWithInbound(context.Background(), &session.Inbound{Tag: "socks"})
	if record, _ := dispatchEntries["Dispatch"](t, f, ctx, dest, []byte("hello")); record == nil {
		t.Fatal("no handler took the connection")
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	want := "app/dispatcher: routing tcp:1.2.3.4:80 to the untagged outbound: default"
	if len(h.lines) != 1 || h.lines[0] != want {
		t.Errorf("routing lines %q, want [%q]", h.lines, want)
	}
}
