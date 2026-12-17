package scenarios

import (
	"io"
	gonet "net"
	"testing"
	"time"

	"github.com/xtls/xray-core/app/log"
	"github.com/xtls/xray-core/app/proxyman"
	clog "github.com/xtls/xray-core/common/log"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/common/uuid"
	core "github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/proxy/dokodemo"
	"github.com/xtls/xray-core/proxy/freedom"
	"github.com/xtls/xray-core/proxy/shadowsocks"
	"github.com/xtls/xray-core/proxy/vless"
	vlessin "github.com/xtls/xray-core/proxy/vless/inbound"
	vlessout "github.com/xtls/xray-core/proxy/vless/outbound"
	"github.com/xtls/xray-core/proxy/vmess"
	vmessin "github.com/xtls/xray-core/proxy/vmess/inbound"
	vmessout "github.com/xtls/xray-core/proxy/vmess/outbound"
	"google.golang.org/protobuf/proto"
)

// The throughput benchmarks relay one long-lived TCP stream through Xray
// processes started by the scenario harness to a loopback echo server:
//
//	client -> dokodemo -> [protocol outbound -> protocol inbound] -> freedom -> echo
//
// The instances run in child processes, so only wall time and throughput are
// reported. Run them with
//
//	go test -run '^$' -bench Throughput -benchmem ./testing/scenarios

const throughputChunk = 256 << 10

func startEchoServer(b *testing.B) net.Destination {
	b.Helper()
	l, err := gonet.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}()
		}
	}()
	return net.TCPDestination(net.LocalHostIP, net.Port(l.Addr().(*gonet.TCPAddr).Port))
}

func quietApps() []*serial.TypedMessage {
	// The scenario harness waits for the warning that reports the start on
	// stdout, so warnings stay on; nothing louder is printed while relaying.
	return []*serial.TypedMessage{serial.ToTypedMessage(&log.Config{
		ErrorLogLevel: clog.Severity_Warning,
		ErrorLogType:  log.LogType_Console,
	})}
}

func receiver(port net.Port) *serial.TypedMessage {
	return serial.ToTypedMessage(&proxyman.ReceiverConfig{
		PortList: &net.PortList{Range: []*net.PortRange{net.SinglePortRange(port)}},
		Listen:   net.NewIPOrDomain(net.LocalHostIP),
	})
}

func freedomOutbound() *core.OutboundHandlerConfig {
	return &core.OutboundHandlerConfig{
		ProxySettings: serial.ToTypedMessage(&freedom.Config{
			Firewall: []*freedom.FirewallConfig{{Action: freedom.RuleAction_Allow}},
		}),
	}
}

// relayConfigs returns the server and client instances for a protocol pair.
// With inbound nil, the client sends straight to freedom.
func benchThroughput(b *testing.B, inbound, outbound proto.Message) {
	dest := startEchoServer(b)

	var configs []*core.Config
	clientOut := freedomOutbound()
	if inbound != nil {
		serverPort := pickPort(b)
		configs = append(configs, &core.Config{
			App:      quietApps(),
			Inbound:  []*core.InboundHandlerConfig{{ReceiverSettings: receiver(serverPort), ProxySettings: serial.ToTypedMessage(inbound)}},
			Outbound: []*core.OutboundHandlerConfig{freedomOutbound()},
		})
		// The server port is only known here, so the outbound is patched in.
		setServerPort(outbound, serverPort)
		clientOut = &core.OutboundHandlerConfig{ProxySettings: serial.ToTypedMessage(outbound)}
	}
	clientPort := pickPort(b)
	configs = append(configs, &core.Config{
		App: quietApps(),
		Inbound: []*core.InboundHandlerConfig{{
			ReceiverSettings: receiver(clientPort),
			ProxySettings: serial.ToTypedMessage(&dokodemo.Config{
				RewriteAddress:  net.NewIPOrDomain(dest.Address),
				RewritePort:     uint32(dest.Port),
				AllowedNetworks: []net.Network{net.Network_TCP},
			}),
		}},
		Outbound: []*core.OutboundHandlerConfig{clientOut},
	})

	servers, err := InitializeServerConfigs(configs...)
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { CloseAllServers(servers) })

	conn, err := gonet.DialTimeout("tcp4", gonet.JoinHostPort("127.0.0.1", clientPort.String()), 5*time.Second)
	if err != nil {
		b.Fatal(err)
	}
	defer conn.Close()

	payload := make([]byte, throughputChunk)
	// One round trip opens the whole chain before the clock starts.
	roundTrip := func(n int) {
		done := make(chan error, 1)
		go func() {
			_, err := io.CopyN(io.Discard, conn, int64(n)*throughputChunk)
			done <- err
		}()
		for range n {
			if _, err := conn.Write(payload); err != nil {
				b.Fatal(err)
			}
		}
		if err := <-done; err != nil {
			b.Fatal(err)
		}
	}
	roundTrip(1)

	b.SetBytes(throughputChunk)
	b.ReportAllocs()
	b.ResetTimer()
	roundTrip(b.N)
}

func setServerPort(m proto.Message, port net.Port) {
	switch c := m.(type) {
	case *vmessout.Config:
		c.Receiver.Port = uint32(port)
	case *vlessout.Config:
		c.Vnext.Port = uint32(port)
	case *shadowsocks.ClientConfig:
		c.Server.Port = uint32(port)
	}
}

func endpoint(account proto.Message) *protocol.ServerEndpoint {
	return &protocol.ServerEndpoint{
		Address: net.NewIPOrDomain(net.LocalHostIP),
		User:    &protocol.User{Account: serial.ToTypedMessage(account)},
	}
}

func BenchmarkThroughputFreedom(b *testing.B) {
	benchThroughput(b, nil, nil)
}

func BenchmarkThroughputVLESS(b *testing.B) {
	id := uuid.New()
	account := &vless.Account{Id: id.String()}
	benchThroughput(b,
		&vlessin.Config{Users: []*protocol.User{{Account: serial.ToTypedMessage(account)}}},
		&vlessout.Config{Vnext: endpoint(account)})
}

func BenchmarkThroughputVMessAES128GCM(b *testing.B) {
	id := protocol.NewID(uuid.New()).String()
	benchThroughput(b,
		&vmessin.Config{User: []*protocol.User{{Account: serial.ToTypedMessage(&vmess.Account{Id: id})}}},
		&vmessout.Config{Receiver: endpoint(&vmess.Account{
			Id:               id,
			SecuritySettings: &protocol.SecurityConfig{Type: protocol.SecurityType_AES128_GCM},
		})})
}

func BenchmarkThroughputShadowsocksAES128GCM(b *testing.B) {
	account := &shadowsocks.Account{Password: "benchmark-password", CipherType: shadowsocks.CipherType_AES_128_GCM}
	benchThroughput(b,
		&shadowsocks.ServerConfig{
			Users:   []*protocol.User{{Account: serial.ToTypedMessage(account)}},
			Network: []net.Network{net.Network_TCP},
		},
		&shadowsocks.ClientConfig{Server: endpoint(account)})
}
