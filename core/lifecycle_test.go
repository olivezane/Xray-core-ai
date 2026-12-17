package core_test

import (
	stdnet "net"
	"runtime"
	"strconv"
	"testing"
	"time"

	"github.com/xtls/xray-core/app/dispatcher"
	"github.com/xtls/xray-core/app/proxyman"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/serial"
	core "github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/proxy/dokodemo"
	"github.com/xtls/xray-core/proxy/freedom"
	"github.com/xtls/xray-core/testing/servers/tcp"
)

// listeningConfig returns a config whose inbounds listen on ports and forward
// every connection, through freedom, to target.
func listeningConfig(target net.Port, ports ...net.Port) *core.Config {
	config := &core.Config{
		App: []*serial.TypedMessage{
			serial.ToTypedMessage(&dispatcher.Config{}),
			serial.ToTypedMessage(&proxyman.InboundConfig{}),
			serial.ToTypedMessage(&proxyman.OutboundConfig{}),
		},
		Outbound: []*core.OutboundHandlerConfig{{
			ProxySettings: serial.ToTypedMessage(&freedom.Config{
				Firewall: []*freedom.FirewallConfig{{Action: freedom.RuleAction_Allow}},
			}),
		}},
	}
	for _, port := range ports {
		config.Inbound = append(config.Inbound, &core.InboundHandlerConfig{
			ReceiverSettings: serial.ToTypedMessage(&proxyman.ReceiverConfig{
				PortList: &net.PortList{Range: []*net.PortRange{net.SinglePortRange(port)}},
				Listen:   net.NewIPOrDomain(net.LocalHostIP),
			}),
			ProxySettings: serial.ToTypedMessage(&dokodemo.Config{
				RewriteAddress:  net.NewIPOrDomain(net.LocalHostIP),
				RewritePort:     uint32(target),
				AllowedNetworks: []net.Network{net.Network_TCP, net.Network_UDP},
			}),
		})
	}
	return config
}

func portAddress(port net.Port) string {
	return "127.0.0.1:" + strconv.Itoa(int(port))
}

// requirePortFree fails unless both the TCP and the UDP port can be bound.
func requirePortFree(t *testing.T, port net.Port) {
	t.Helper()
	l, err := stdnet.Listen("tcp", portAddress(port))
	if err != nil {
		t.Fatalf("TCP port %d is still in use: %v", port, err)
	}
	l.Close()
	pc, err := stdnet.ListenPacket("udp", portAddress(port))
	if err != nil {
		t.Fatalf("UDP port %d is still in use: %v", port, err)
	}
	pc.Close()
}

// acceptAndClose starts a TCP listener that closes every connection it
// accepts, so that forwarded connections end at once instead of leaving
// freedom retrying a refused dial in the background, and returns its port.
func acceptAndClose(t *testing.T) net.Port {
	t.Helper()
	l, err := stdnet.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			conn.Close()
		}
	}()
	return net.Port(l.Addr().(*stdnet.TCPAddr).Port)
}

// stableGoroutines returns the goroutine count once it has not changed for
// 200ms.
func stableGoroutines() int {
	n, stable := runtime.NumGoroutine(), 0
	for deadline := time.Now().Add(10 * time.Second); stable < 10 && time.Now().Before(deadline); {
		time.Sleep(20 * time.Millisecond)
		if next := runtime.NumGoroutine(); next == n {
			stable++
		} else {
			n, stable = next, 0
		}
	}
	return n
}

// goroutinesAtMost waits up to 10 seconds for goroutines on their way out to
// finish, and returns the count once it is at most limit, or at the deadline.
func goroutinesAtMost(limit int) int {
	n := runtime.NumGoroutine()
	for deadline := time.Now().Add(10 * time.Second); n > limit && time.Now().Before(deadline); {
		time.Sleep(20 * time.Millisecond)
		n = runtime.NumGoroutine()
	}
	return n
}

func TestInstanceRepeatedStartCloseLeavesNothing(t *testing.T) {
	port := tcp.PickPort()
	config := listeningConfig(acceptAndClose(t), port)

	// The first round warms up process-wide state that lives on, such as
	// pools and the resolver.
	runListeningRound(t, config, port)
	before := stableGoroutines()

	const rounds = 100
	for range rounds {
		runListeningRound(t, config, port)
	}

	requirePortFree(t, port)
	// A few goroutines may be on their way out; one per round would be a leak.
	if after := goroutinesAtMost(before + 5); after > before+5 {
		t.Fatalf("%d goroutines after %d rounds, %d before", after, rounds, before)
	}
}

func runListeningRound(t *testing.T, config *core.Config, port net.Port) {
	t.Helper()
	instance, err := core.New(config)
	if err != nil {
		t.Fatal(err)
	}
	if err := instance.Start(); err != nil {
		t.Fatal(err)
	}
	conn, err := stdnet.DialTimeout("tcp", portAddress(port), 5*time.Second)
	if err != nil {
		instance.Close()
		t.Fatalf("the inbound does not accept connections: %v", err)
	}
	conn.Close()
	if err := instance.Close(); err != nil {
		t.Fatal(err)
	}
	if instance.IsRunning() {
		t.Fatal("a closed instance reports running")
	}
}

func TestInstanceFailedStartReleasesListeners(t *testing.T) {
	free, taken := tcp.PickPort(), tcp.PickPort()
	occupied, err := stdnet.Listen("tcp", portAddress(taken))
	if err != nil {
		t.Fatal(err)
	}
	defer occupied.Close()

	instance, err := core.New(listeningConfig(acceptAndClose(t), free, taken))
	if err != nil {
		t.Fatal(err)
	}
	if err := instance.Start(); err == nil {
		instance.Close()
		t.Fatal("Start succeeded with an inbound port in use")
	}
	if instance.IsRunning() {
		t.Fatal("an instance that failed to start reports running")
	}
	requirePortFree(t, free)
}
