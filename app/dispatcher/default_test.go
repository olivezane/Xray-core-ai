package dispatcher

import (
	"bytes"
	"context"
	"testing"
	"time"

	"github.com/xtls/xray-core/app/dns/fakedns"
	dns "github.com/xtls/xray-core/app/dns/types"
	"github.com/xtls/xray-core/app/outbound"
	"github.com/xtls/xray-core/app/policy"
	"github.com/xtls/xray-core/app/router"
	"github.com/xtls/xray-core/app/routing/decisions"
	"github.com/xtls/xray-core/app/stats"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/geodata"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/pipe"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/common/session"
)

// dispatchRecord is what an outbound handler saw of a dispatched connection.
type dispatchRecord struct {
	handler     string
	original    net.Destination
	target      net.Destination
	routeTarget net.Destination
	protocol    string
	payload     []byte
}

// recordingHandler reads want bytes of the connection, answers with response
// and reports what it saw.
type recordingHandler struct {
	tag      string
	want     int
	response []byte
	calls    chan dispatchRecord
}

func (h *recordingHandler) Start() error                         { return nil }
func (h *recordingHandler) Close() error                         { return nil }
func (h *recordingHandler) Tag() string                          { return h.tag }
func (h *recordingHandler) SenderSettings() *serial.TypedMessage { return nil }
func (h *recordingHandler) ProxySettings() *serial.TypedMessage  { return nil }

func (h *recordingHandler) Dispatch(ctx context.Context, link *buf.Link) {
	outbounds := session.OutboundsFromContext(ctx)
	ob := outbounds[len(outbounds)-1]
	record := dispatchRecord{
		handler:     h.tag,
		original:    ob.OriginalTarget,
		target:      ob.Target,
		routeTarget: ob.RouteTarget,
	}
	if content := session.ContentFromContext(ctx); content != nil {
		record.protocol = content.Protocol
	}
	for len(record.payload) < h.want {
		mb, err := link.Reader.ReadMultiBuffer()
		for _, b := range mb {
			record.payload = append(record.payload, b.Bytes()...)
		}
		buf.ReleaseMulti(mb)
		if err != nil {
			break
		}
	}
	if len(h.response) > 0 {
		link.Writer.WriteMultiBuffer(buf.MergeBytes(nil, h.response))
	}
	link.Writer.(interface{ Close() error }).Close()
	h.calls <- record
}

type fakeOutboundManager struct {
	outbound.Manager
	handlers map[string]*recordingHandler
}

func (m *fakeOutboundManager) GetHandler(tag string) outbound.Handler {
	if h, ok := m.handlers[tag]; ok {
		return h
	}
	return nil
}

func (m *fakeOutboundManager) GetDefaultHandler() outbound.Handler {
	if h, ok := m.handlers["a"]; ok {
		return h
	}
	return nil
}

const (
	routedDomain  = "routed.example"
	missingDomain = "missing.example"
)

type dispatcherFixture struct {
	dispatcher *DefaultDispatcher
	handlers   map[string]*recordingHandler
	stats      *stats.Instance
	fakeDNS    *fakedns.Holder
	decisions  *decisions.Feed
}

func newDispatcherFixture(t *testing.T) *dispatcherFixture {
	t.Helper()
	ctx := context.Background()
	handlers := map[string]*recordingHandler{
		"a": {tag: "a", calls: make(chan dispatchRecord, 4)},
		"b": {tag: "b", calls: make(chan dispatchRecord, 4)},
	}
	ohm := &fakeOutboundManager{handlers: handlers}

	r := new(router.Router)
	domain := func(d string) []*geodata.DomainRule {
		rules, err := geodata.ParseDomainRules([]string{"full:" + d}, geodata.Domain_Substr)
		if err != nil {
			t.Fatal(err)
		}
		return rules
	}
	if err := r.Init(ctx, &router.Config{Rule: []*router.RoutingRule{
		{Domain: domain(routedDomain), TargetTag: &router.RoutingRule_Tag{Tag: "b"}},
		{Domain: domain(missingDomain), TargetTag: &router.RoutingRule_Tag{Tag: "missing"}},
	}}, nil, ohm, nil); err != nil {
		t.Fatal(err)
	}

	pm, err := policy.New(ctx, &policy.Config{Level: map[uint32]*policy.Policy{
		0: {Stats: &policy.Policy_Stats{UserUplink: true, UserDownlink: true}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	sm, err := stats.NewManager(ctx, &stats.Config{})
	if err != nil {
		t.Fatal(err)
	}
	holder, err := fakedns.NewFakeDNSHolderConfigOnly(&fakedns.FakeDnsPool{IpPool: "198.18.0.0/15", LruSize: 64})
	if err != nil {
		t.Fatal(err)
	}
	if err := holder.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { holder.Close() })

	feed := new(decisions.Feed)
	d := new(DefaultDispatcher)
	d.Init(ohm, r, pm, sm, holder, feed)
	return &dispatcherFixture{dispatcher: d, handlers: handlers, stats: sm, fakeDNS: holder, decisions: feed}
}

// dispatchEntry runs one connection through an entry point of the
// dispatcher: it sends payload, waits for the handler and returns what the
// handler saw (nil if no handler was called) and what came back.
type dispatchEntry func(t *testing.T, f *dispatcherFixture, ctx context.Context, dest net.Destination, payload []byte) (*dispatchRecord, []byte)

var dispatchEntries = map[string]dispatchEntry{
	"Dispatch": func(t *testing.T, f *dispatcherFixture, ctx context.Context, dest net.Destination, payload []byte) (*dispatchRecord, []byte) {
		link, err := f.dispatcher.Dispatch(ctx, dest)
		if err != nil {
			t.Fatal(err)
		}
		if len(payload) > 0 {
			link.Writer.WriteMultiBuffer(buf.MergeBytes(nil, payload))
		}
		return waitDispatch(t, f, link.Reader)
	},
	"DispatchLink": func(t *testing.T, f *dispatcherFixture, ctx context.Context, dest net.Destination, payload []byte) (*dispatchRecord, []byte) {
		upReader, upWriter := pipe.New()
		downReader, downWriter := pipe.New()
		if len(payload) > 0 {
			upWriter.WriteMultiBuffer(buf.MergeBytes(nil, payload))
		}
		result := make(chan error, 1)
		go func() {
			result <- f.dispatcher.DispatchLink(ctx, dest, &buf.Link{Reader: upReader, Writer: downWriter})
		}()
		record, response := waitDispatch(t, f, downReader)
		select {
		case err := <-result:
			if err != nil {
				t.Fatal(err)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("DispatchLink did not return")
		}
		return record, response
	},
}

// waitDispatch waits for a handler call, or for the connection to be closed
// without one, and reads what the handler answered.
func waitDispatch(t *testing.T, f *dispatcherFixture, reader buf.Reader) (*dispatchRecord, []byte) {
	t.Helper()
	readDone := make(chan []byte, 1)
	go func() {
		var response []byte
		for {
			mb, err := reader.ReadMultiBuffer()
			for _, b := range mb {
				response = append(response, b.Bytes()...)
			}
			buf.ReleaseMulti(mb)
			if err != nil {
				readDone <- response
				return
			}
		}
	}()
	var response []byte
	select {
	case response = <-readDone:
	case <-time.After(5 * time.Second):
		t.Fatal("the connection was neither answered nor closed")
	}
	for _, h := range f.handlers {
		select {
		case record := <-h.calls:
			return &record, response
		default:
		}
	}
	return nil, response
}

func httpRequest(host string) []byte {
	return []byte("GET / HTTP/1.1\r\nHost: " + host + "\r\nUser-Agent: test\r\n\r\n")
}

func sniffing(override []string, metadataOnly, routeOnly bool) func(context.Context) context.Context {
	return func(ctx context.Context) context.Context {
		return session.ContextWithContent(ctx, &session.Content{SniffingRequest: session.SniffingRequest{
			Enabled:                        true,
			OverrideDestinationForProtocol: override,
			MetadataOnly:                   metadataOnly,
			RouteOnly:                      routeOnly,
		}})
	}
}

func TestDispatchMatrix(t *testing.T) {
	ip := net.TCPDestination(net.IPAddress([]byte{1, 2, 3, 4}), 80)
	routed := net.TCPDestination(net.DomainAddress(routedDomain), 80)

	type expectation struct {
		handler     string // "" when no handler may be called
		target      net.Destination
		routeTarget net.Destination
		protocol    string
		payload     bool // the handler gets the payload whole
	}
	for _, tc := range []struct {
		name     string
		dest     func(f *dispatcherFixture) net.Destination
		payload  []byte
		ctx      func(context.Context) context.Context
		response []byte
		want     func(f *dispatcherFixture) expectation
	}{
		{
			name:     "tcp",
			dest:     func(*dispatcherFixture) net.Destination { return ip },
			payload:  []byte("hello"),
			response: []byte("world"),
			want: func(*dispatcherFixture) expectation {
				return expectation{handler: "a", target: ip, payload: true}
			},
		},
		{
			name: "udp",
			dest: func(*dispatcherFixture) net.Destination {
				return net.UDPDestination(net.IPAddress([]byte{1, 2, 3, 4}), 53)
			},
			payload:  []byte("datagram"),
			response: []byte("answer"),
			want: func(*dispatcherFixture) expectation {
				return expectation{handler: "a", target: net.UDPDestination(net.IPAddress([]byte{1, 2, 3, 4}), 53), payload: true}
			},
		},
		{
			name:    "sniffing disabled leaves an HTTP target alone",
			dest:    func(*dispatcherFixture) net.Destination { return ip },
			payload: httpRequest(routedDomain),
			want: func(*dispatcherFixture) expectation {
				return expectation{handler: "a", target: ip, payload: true}
			},
		},
		{
			name:    "sniffed domain overrides the target",
			dest:    func(*dispatcherFixture) net.Destination { return ip },
			payload: httpRequest(routedDomain),
			ctx:     sniffing([]string{"http"}, false, false),
			want: func(*dispatcherFixture) expectation {
				return expectation{handler: "b", target: routed, protocol: "http1", payload: true}
			},
		},
		{
			name:    "routeOnly routes by the sniffed domain and keeps the target",
			dest:    func(*dispatcherFixture) net.Destination { return ip },
			payload: httpRequest(routedDomain),
			ctx:     sniffing([]string{"http"}, false, true),
			want: func(*dispatcherFixture) expectation {
				return expectation{handler: "b", target: ip, routeTarget: routed, protocol: "http1", payload: true}
			},
		},
		{
			name:    "metadata only does not read the content",
			dest:    func(*dispatcherFixture) net.Destination { return ip },
			payload: httpRequest(routedDomain),
			ctx:     sniffing([]string{"http"}, true, false),
			want: func(*dispatcherFixture) expectation {
				return expectation{handler: "a", target: ip, payload: true}
			},
		},
		{
			name: "sniffing times out without data",
			dest: func(*dispatcherFixture) net.Destination { return ip },
			ctx:  sniffing([]string{"http"}, false, false),
			want: func(*dispatcherFixture) expectation {
				return expectation{handler: "a", target: ip}
			},
		},
		{
			name: "fake IP is replaced by its domain, also with routeOnly",
			dest: func(f *dispatcherFixture) net.Destination {
				return net.TCPDestination(f.fakeDNS.GetFakeIPForDomain(routedDomain)[0], 80)
			},
			payload: []byte("hello"),
			ctx:     sniffing([]string{"fakedns"}, true, true),
			want: func(*dispatcherFixture) expectation {
				return expectation{handler: "b", target: routed, protocol: "fakedns", payload: true}
			},
		},
		{
			name:    "a route to a missing outbound closes the connection",
			dest:    func(*dispatcherFixture) net.Destination { return ip },
			payload: httpRequest(missingDomain),
			ctx:     sniffing([]string{"http"}, false, false),
			want:    func(*dispatcherFixture) expectation { return expectation{} },
		},
		{
			name:    "forced outbound",
			dest:    func(*dispatcherFixture) net.Destination { return ip },
			payload: []byte("hello"),
			ctx: func(ctx context.Context) context.Context {
				return session.SetForcedOutboundTagToContext(ctx, "b")
			},
			want: func(*dispatcherFixture) expectation {
				return expectation{handler: "b", target: ip, payload: true}
			},
		},
		{
			name:    "a missing forced outbound closes the connection",
			dest:    func(*dispatcherFixture) net.Destination { return ip },
			payload: []byte("hello"),
			ctx: func(ctx context.Context) context.Context {
				return session.SetForcedOutboundTagToContext(ctx, "nope")
			},
			want: func(*dispatcherFixture) expectation { return expectation{} },
		},
		{
			name: "a canceled context stops sniffing and keeps the target",
			dest: func(*dispatcherFixture) net.Destination { return ip },
			ctx: func(ctx context.Context) context.Context {
				ctx, cancel := context.WithCancel(sniffing([]string{"http"}, false, false)(ctx))
				cancel()
				return ctx
			},
			want: func(*dispatcherFixture) expectation {
				return expectation{handler: "a", target: ip}
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var records [2]*dispatchRecord
			for i, entry := range []string{"Dispatch", "DispatchLink"} {
				t.Run(entry, func(t *testing.T) {
					f := newDispatcherFixture(t)
					want := tc.want(f)
					for _, h := range f.handlers {
						h.response = tc.response
						if want.payload {
							h.want = len(tc.payload)
						}
					}
					ctx := context.Background()
					if tc.ctx != nil {
						ctx = tc.ctx(ctx)
					}
					dest := tc.dest(f)
					record, response := dispatchEntries[entry](t, f, ctx, dest, tc.payload)
					records[i] = record

					if want.handler == "" {
						if record != nil {
							t.Fatalf("handler %s was called for a closed connection", record.handler)
						}
						return
					}
					if record == nil {
						t.Fatal("no handler was called")
					}
					if record.handler != want.handler {
						t.Errorf("handler %s, want %s", record.handler, want.handler)
					}
					if record.original != dest {
						t.Errorf("original target %v, want %v", record.original, dest)
					}
					if record.target != want.target {
						t.Errorf("target %v, want %v", record.target, want.target)
					}
					if record.routeTarget != want.routeTarget {
						t.Errorf("route target %v, want %v", record.routeTarget, want.routeTarget)
					}
					if record.protocol != want.protocol {
						t.Errorf("sniffed protocol %q, want %q", record.protocol, want.protocol)
					}
					if want.payload && !bytes.Equal(record.payload, tc.payload) {
						t.Errorf("handler got %q, want %q", record.payload, tc.payload)
					}
					if !bytes.Equal(response, tc.response) {
						t.Errorf("response %q, want %q", response, tc.response)
					}
				})
			}
			// Both entry points must decide alike.
			if a, b := records[0], records[1]; a != nil && b != nil {
				// The original targets were compared above: a fake IP differs per run.
				type decision struct {
					handler             string
					target, routeTarget net.Destination
					protocol            string
				}
				da := decision{a.handler, a.target, a.routeTarget, a.protocol}
				db := decision{b.handler, b.target, b.routeTarget, b.protocol}
				if da != db {
					t.Errorf("Dispatch decided %+v, DispatchLink decided %+v", da, db)
				}
			}
		})
	}
}

func TestDispatchUserTrafficStats(t *testing.T) {
	ip := net.TCPDestination(net.IPAddress([]byte{1, 2, 3, 4}), 80)
	payload := []byte("uplink payload")
	response := []byte("downlink")
	for _, entry := range []string{"Dispatch", "DispatchLink"} {
		t.Run(entry, func(t *testing.T) {
			f := newDispatcherFixture(t)
			f.handlers["a"].want = len(payload)
			f.handlers["a"].response = response
			ctx := session.ContextWithInbound(context.Background(), &session.Inbound{
				Source: net.TCPDestination(net.IPAddress([]byte{127, 0, 0, 1}), 1234),
				User:   &protocol.MemoryUser{Email: "user@test", Level: 0},
			})
			record, got := dispatchEntries[entry](t, f, ctx, ip, payload)
			if record == nil || !bytes.Equal(record.payload, payload) || !bytes.Equal(got, response) {
				t.Fatalf("connection did not go through: %+v, %q", record, got)
			}
			for name, want := range map[string]int{
				"user>>>user@test>>>traffic>>>uplink":   len(payload),
				"user>>>user@test>>>traffic>>>downlink": len(response),
			} {
				c := f.stats.GetCounter(name)
				if c == nil {
					t.Fatalf("counter %s not registered", name)
				}
				if v := c.Value(); v != int64(want) {
					t.Errorf("counter %s = %d, want %d", name, v, want)
				}
			}
		})
	}
}

func TestDispatchInvalidDestination(t *testing.T) {
	f := newDispatcherFixture(t)
	if _, err := f.dispatcher.Dispatch(context.Background(), net.Destination{}); err == nil {
		t.Error("Dispatch accepted an invalid destination")
	}
	if err := f.dispatcher.DispatchLink(context.Background(), net.Destination{}, &buf.Link{}); err == nil {
		t.Error("DispatchLink accepted an invalid destination")
	}
}

var _ dns.FakeDNSEngineRev0 = (*fakedns.Holder)(nil)

func BenchmarkDispatchLink(b *testing.B) {
	handler := &benchmarkHandler{}
	ohm := &benchmarkOutboundManager{handler: handler}
	r := new(router.Router)
	if err := r.Init(context.Background(), &router.Config{}, nil, ohm, nil); err != nil {
		b.Fatal(err)
	}
	d := new(DefaultDispatcher)
	d.Init(ohm, r, new(policy.Instance), new(stats.Instance), nil, nil)
	dest := net.TCPDestination(net.IPAddress([]byte{1, 2, 3, 4}), 80)
	b.ReportAllocs()
	for b.Loop() {
		// DispatchLink wraps the reader of the link it gets: give it a new one.
		link := &buf.Link{Reader: buf.NewReader(bytes.NewReader(nil)), Writer: buf.Discard}
		if err := d.DispatchLink(context.Background(), dest, link); err != nil {
			b.Fatal(err)
		}
	}
}

type benchmarkHandler struct{ recordingHandler }

func (h *benchmarkHandler) Dispatch(context.Context, *buf.Link) {}

type benchmarkOutboundManager struct {
	outbound.Manager
	handler outbound.Handler
}

func (m *benchmarkOutboundManager) GetHandler(string) outbound.Handler { return m.handler }
func (m *benchmarkOutboundManager) GetDefaultHandler() outbound.Handler {
	return m.handler
}
