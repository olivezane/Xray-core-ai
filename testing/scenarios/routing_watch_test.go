package scenarios

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/xtls/xray-core/app/commander"
	"github.com/xtls/xray-core/app/proxyman"
	"github.com/xtls/xray-core/app/router"
	routercmd "github.com/xtls/xray-core/app/router/command"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/serial"
	core "github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/proxy/dokodemo"
	"github.com/xtls/xray-core/proxy/freedom"
	"github.com/xtls/xray-core/testing/servers/tcp"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
)

// The routing service streams the decisions the instance makes for real
// connections, with the rule that matched.
func TestRoutingServiceStreamsRealDecisions(t *testing.T) {
	t.Parallel()
	tcpServer := tcp.Server{MsgProcessor: xor}
	dest, err := tcpServer.Start()
	common.Must(err)
	defer tcpServer.Close()

	clientPort := pickPort(t)
	cmdPort := pickPort(t)
	config := &core.Config{
		App: []*serial.TypedMessage{
			serial.ToTypedMessage(&commander.Config{
				Tag:     "api",
				Listen:  fmt.Sprintf("127.0.0.1:%d", cmdPort),
				Service: []*serial.TypedMessage{serial.ToTypedMessage(&routercmd.Config{})},
			}),
			serial.ToTypedMessage(&router.Config{Rule: []*router.RoutingRule{
				{InboundTag: []string{"d"}, TargetTag: &router.RoutingRule_Tag{Tag: "direct"}, RuleTag: "from-d"},
			}}),
		},
		Inbound: []*core.InboundHandlerConfig{{
			Tag: "d",
			ReceiverSettings: serial.ToTypedMessage(&proxyman.ReceiverConfig{
				PortList: &net.PortList{Range: []*net.PortRange{net.SinglePortRange(clientPort)}},
				Listen:   net.NewIPOrDomain(net.LocalHostIP),
			}),
			ProxySettings: serial.ToTypedMessage(&dokodemo.Config{
				RewriteAddress:  net.NewIPOrDomain(dest.Address),
				RewritePort:     uint32(dest.Port),
				AllowedNetworks: []net.Network{net.Network_TCP},
			}),
		}},
		Outbound: []*core.OutboundHandlerConfig{
			{Tag: "default", ProxySettings: serial.ToTypedMessage(&freedom.Config{Firewall: []*freedom.FirewallConfig{{Action: freedom.RuleAction_Allow}}})},
			{Tag: "direct", ProxySettings: serial.ToTypedMessage(&freedom.Config{Firewall: []*freedom.FirewallConfig{{Action: freedom.RuleAction_Allow}}})},
		},
	}
	servers, err := InitializeServerConfigs(config)
	common.Must(err)
	defer CloseAllServers(servers)

	conn, err := grpc.NewClient(fmt.Sprintf("127.0.0.1:%d", cmdPort), grpc.WithTransportCredentials(insecure.NewCredentials()))
	common.Must(err)
	defer conn.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	stream, err := routercmd.NewRoutingServiceClient(conn).SubscribeRoutingStats(ctx, &routercmd.SubscribeRoutingStatsRequest{})
	common.Must(err)

	received := make(chan *routercmd.RoutingContext, 1)
	go func() {
		msg, err := stream.Recv()
		if err != nil {
			t.Error(err)
			close(received)
			return
		}
		received <- msg
	}()

	// The subscription is set up asynchronously: connect until a decision
	// arrives.
	ticker := time.NewTicker(200 * time.Millisecond)
	defer ticker.Stop()
	for {
		if err := testTCPConn(clientPort, 64, 5*time.Second)(); err != nil {
			t.Fatal(err)
		}
		select {
		case msg, ok := <-received:
			if !ok {
				return
			}
			if msg.InboundTag != "d" || msg.OutboundTag != "direct" || msg.RuleTag != "from-d" ||
				msg.RuleIndex == nil || *msg.RuleIndex != 0 || msg.Via != "rule" {
				t.Fatalf("decision = %v", msg)
			}
			if msg.TargetPort != uint32(dest.Port) {
				t.Errorf("target port = %d, want %d", msg.TargetPort, dest.Port)
			}
			return
		case <-ctx.Done():
			t.Fatal("no routing decision was streamed")
		case <-ticker.C:
		}
	}
}
