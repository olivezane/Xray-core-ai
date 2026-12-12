package tailscale

import (
	"context"
	"io"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"testing"
	"time"

	"tailscale.com/ipn/store/mem"
	"tailscale.com/net/netns"
	"tailscale.com/tailcfg"
	"tailscale.com/tsnet"
	"tailscale.com/tstest/integration"
	"tailscale.com/tstest/integration/testcontrol"
	"tailscale.com/types/logger"

	appdns "github.com/xtls/xray-core/app/dns"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/pipe"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/features/dns"
	"github.com/xtls/xray-core/features/outbound"
	"github.com/xtls/xray-core/features/policy"
	"github.com/xtls/xray-core/proxy"
	"github.com/xtls/xray-core/transport"
)

const magicDNSDomain = "tail-scale.ts.net"

// startControl runs a coordination server and a DERP server on loopback, as the
// tests of tsnet do.
func startControl(t *testing.T) string {
	t.Helper()
	netns.SetEnabled(false)
	t.Cleanup(func() { netns.SetEnabled(true) })

	control := &testcontrol.Server{
		DERPMap:        integration.RunDERPAndSTUN(t, logger.Discard, "127.0.0.1"),
		DNSConfig:      &tailcfg.DNSConfig{Proxied: true},
		MagicDNSDomain: magicDNSDomain,
		Logf:           logger.Discard,
	}
	control.HTTPTestServer = httptest.NewUnstartedServer(control)
	control.HTTPTestServer.Start()
	t.Cleanup(control.HTTPTestServer.Close)
	return control.HTTPTestServer.URL
}

// startPeer brings up a node named "peer" that echoes on TCP port 80 and on UDP
// port 53 of its IPv4 address.
func startPeer(t *testing.T, ctx context.Context, controlURL string) netip.Addr {
	t.Helper()
	s := &tsnet.Server{
		Dir:        t.TempDir(),
		ControlURL: controlURL,
		Hostname:   "peer",
		Store:      new(mem.Store),
		Ephemeral:  true,
		UserLogf:   logger.Discard,
	}
	t.Cleanup(func() { s.Close() })
	if _, err := s.Up(ctx); err != nil {
		t.Fatal(err)
	}
	ip4, _ := s.TailscaleIPs()

	ln, err := s.Listen("tcp", ":80")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				io.Copy(c, c)
			}()
		}
	}()

	pc, err := s.ListenPacket("udp", netip.AddrPortFrom(ip4, 53).String())
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		b := make([]byte, 2048)
		for {
			n, addr, err := pc.ReadFrom(b)
			if err != nil {
				return
			}
			pc.WriteTo(b[:n], addr)
		}
	}()

	return ip4
}

// process runs the outbound on a link to dest and returns the two ends the
// dispatcher would hold.
func process(t *testing.T, h *Handler, dest net.Destination) (*pipe.Writer, *pipe.Reader, <-chan error) {
	t.Helper()
	upReader, upWriter := pipe.New(pipe.WithoutSizeLimit())
	downReader, downWriter := pipe.New(pipe.WithoutSizeLimit())
	ctx := session.ContextWithOutbounds(context.Background(), []*session.Outbound{{Target: dest}})
	done := make(chan error, 1)
	go func() {
		done <- h.Process(ctx, &transport.Link{Reader: upReader, Writer: downWriter}, nil)
	}()
	t.Cleanup(func() {
		upWriter.Close()
		downReader.Interrupt()
	})
	return upWriter, downReader, done
}

func TestOutboundOverTailnet(t *testing.T) {
	if testing.Short() {
		t.Skip("brings up a tailnet on loopback")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	controlURL := startControl(t)
	peerIP := startPeer(t, ctx, controlURL)

	h, err := newHandler(policy.DefaultManager{}, &Config{
		Hostname:   "xray",
		StateDir:   t.TempDir(),
		ControlURL: controlURL,
		Ephemeral:  true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := h.Start(); err != nil {
		t.Fatal(err)
	}
	defer h.Close()

	t.Run("TCP by MagicDNS name", func(t *testing.T) {
		dest := net.TCPDestination(net.DomainAddress("peer."+magicDNSDomain), 80)
		up, down, done := process(t, h, dest)
		want := "hello over the tailnet"
		if err := up.WriteMultiBuffer(buf.MultiBuffer{buf.FromBytes([]byte(want))}); err != nil {
			t.Fatal(err)
		}
		var got []byte
		for len(got) < len(want) {
			mb, err := down.ReadMultiBufferTimeout(20 * time.Second)
			if err != nil {
				select {
				case perr := <-done:
					t.Fatalf("read: %v; process: %v", err, perr)
				default:
				}
				t.Fatalf("read: %v", err)
			}
			for _, b := range mb {
				got = append(got, b.Bytes()...)
			}
			buf.ReleaseMulti(mb)
		}
		if string(got) != want {
			t.Fatalf("got %q, want %q", got, want)
		}
	})

	t.Run("UDP by IP", func(t *testing.T) {
		dest := net.UDPDestination(net.IPAddress(peerIP.AsSlice()), 53)
		up, down, done := process(t, h, dest)
		want := "ping"
		// The first packets may race the paths of the two nodes to each other.
		deadline := time.Now().Add(20 * time.Second)
		for {
			if time.Now().After(deadline) {
				t.Fatal("no UDP reply")
			}
			if err := up.WriteMultiBuffer(buf.MultiBuffer{buf.FromBytes([]byte(want))}); err != nil {
				t.Fatal(err)
			}
			mb, err := down.ReadMultiBufferTimeout(time.Second)
			if err != nil {
				select {
				case perr := <-done:
					t.Fatalf("process ended: %v", perr)
				default:
				}
				continue
			}
			b := mb[0]
			if string(b.Bytes()) != want {
				t.Fatalf("got %q, want %q", b.Bytes(), want)
			}
			if b.UDP == nil || b.UDP.NetAddr() != dest.NetAddr() {
				t.Fatalf("reply from %v, want %v", b.UDP, dest)
			}
			buf.ReleaseMulti(mb)
			return
		}
	})

	t.Run("DNS server of the DNS feature", func(t *testing.T) {
		// The whole way a "tailscale://tailnet" name server takes: the DNS
		// feature finds the outbound by its tag and asks the resolver of its node.
		om := outboundTable{handlers: map[string]outbound.Handler{"tailnet": outboundOf{p: h}}}
		ns, err := appdns.NewTailscaleNameServer(&url.URL{Scheme: "tailscale", Host: "tailnet"}, om)
		if err != nil {
			t.Fatal(err)
		}
		both := dns.IPOption{IPv4Enable: true, IPv6Enable: true}
		ips, ttl, err := ns.QueryIP(ctx, "peer."+magicDNSDomain, both)
		if err != nil {
			t.Fatal(err)
		}
		found := false
		for _, ip := range ips {
			if addr, ok := netip.AddrFromSlice(ip); ok && addr.Unmap() == peerIP {
				found = true
			}
		}
		if !found || ttl == 0 {
			t.Fatalf("peer resolved to %v (ttl %d), want %v among them", ips, ttl, peerIP)
		}

		// A name the tailnet does not have is an error, so that the DNS
		// feature falls back to its next server.
		if _, _, err := ns.QueryIP(ctx, "nope."+magicDNSDomain, both); err == nil {
			t.Fatal("a name outside the tailnet resolved")
		}
	})
}

type outboundOf struct {
	outbound.Handler
	p proxy.Outbound
}

func (o outboundOf) GetOutbound() proxy.Outbound { return o.p }

type outboundTable struct {
	outbound.Manager
	handlers map[string]outbound.Handler
}

func (m outboundTable) GetHandler(tag string) outbound.Handler { return m.handlers[tag] }

func TestCloseBeforeStart(t *testing.T) {
	h, err := newHandler(policy.DefaultManager{}, &Config{StateDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	if err := h.Close(); err != nil {
		t.Fatal(err)
	}
	if err := h.waitReady(context.Background()); err == nil {
		t.Fatal("a closed outbound is ready")
	}
}
