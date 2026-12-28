package scenarios

import (
	"math/rand/v2"
	"net"
	"strconv"
	"testing"

	xnet "github.com/xtls/xray-core/common/net"
)

const (
	// Stay below the usual ephemeral range used by the local echo servers.
	lowPort, highPort = 10000, 20000
	// A port is claimed by listening on the one this far above it.
	claimOffset = highPort - lowPort
)

func pickPort(t testing.TB) xnet.Port {
	t.Helper()
	return pickPortRange(t, 1)
}

// Child processes bind these ports after receiving their config. Keep concurrent
// scenarios out of each other's ranges, including ports used by both TCP and UDP.
//
// That it can be bound does not say a port is free: Xray listens with
// SO_REUSEPORT, so two of them share a port without an error, and each gets some
// of the connections meant for the other. A claim is therefore a listener of its
// own, which also holds against other test processes, and ends with this one.
func pickPortRange(t testing.TB, count int) xnet.Port {
	t.Helper()
	for range 100 {
		first := lowPort + rand.IntN(highPort-lowPort-count+1)
		if release, ok := claimPorts(first, count); ok {
			t.Cleanup(release)
			return xnet.Port(first)
		}
	}
	t.Fatalf("could not find %d available consecutive ports", count)
	return 0
}

func claimPorts(first, count int) (release func(), ok bool) {
	claims := make([]net.Listener, 0, count)
	release = func() {
		for _, claim := range claims {
			claim.Close()
		}
	}
	for port := first; port < first+count; port++ {
		claim, err := net.Listen("tcp4", localAddr(port+claimOffset))
		if err != nil {
			release()
			return nil, false
		}
		claims = append(claims, claim)
		if !portAvailable(port) {
			release()
			return nil, false
		}
	}
	return release, true
}

func localAddr(port int) string {
	return "127.0.0.1:" + strconv.Itoa(port)
}

func portAvailable(port int) bool {
	tcp, err := net.Listen("tcp4", localAddr(port))
	if err != nil {
		return false
	}
	defer tcp.Close()
	udp, err := net.ListenPacket("udp4", localAddr(port))
	if err != nil {
		return false
	}
	udp.Close()
	return true
}

func TestClaimPorts(t *testing.T) {
	first := int(pickPortRange(t, 3))
	// Nothing listens on the ports themselves yet, as while a child starts.
	if !portAvailable(first + 1) {
		t.Fatal("the claim takes the port itself")
	}
	if _, ok := claimPorts(first+1, 1); ok {
		t.Error("a port was claimed twice")
	}
	if first > lowPort {
		if _, ok := claimPorts(first-1, 2); ok {
			t.Error("a range was claimed that overlaps another")
		}
	}

	release, ok := claimPorts(int(pickPort(t)), 1)
	if ok {
		release()
		t.Error("a picked port was claimed again")
	}
}
