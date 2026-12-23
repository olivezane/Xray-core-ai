package ebpf

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"github.com/xtls/xray-core/app/policy"
	"github.com/xtls/xray-core/common/buf"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"golang.org/x/sys/unix"
)

// The tests here run the inbound for real, in network namespaces of their own:
//
//	client 192.168.7.2 --- lan0 (this process) wan0 203.0.113.2 --- 203.0.113.1 internet
//
// The internet answers "direct" and what it saw, the dispatcher of the inbound answers "proxied" and what it saw.
// The apps are processes of their own, as the inbound leaves alone what its own process sends.
//
// They need root and a kernel that has it all: go test -c ./proxy/ebpf && sudo ./ebpf.test

const (
	helperEnv    = "XRAY_EBPF_TEST_HELPER"
	namespaceEnv = "XRAY_EBPF_TEST_NAMESPACE"
)

func TestMain(m *testing.M) {
	if args := os.Getenv(helperEnv); args != "" {
		if err := helper(strings.Fields(args)); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	os.Exit(m.Run())
}

// isolate runs the test again in a network namespace of its own, and reports whether this is that run.
func isolate(t *testing.T) bool {
	t.Helper()
	if os.Getenv(namespaceEnv) != "" {
		return true
	}
	if os.Getuid() != 0 {
		t.Skip("needs root")
	}
	cmd := exec.Command(os.Args[0], "-test.run=^"+t.Name()+"$", "-test.v="+fmt.Sprint(testing.Verbose()))
	cmd.Env = append(os.Environ(), namespaceEnv+"=1")
	cmd.SysProcAttr = &syscall.SysProcAttr{Cloneflags: syscall.CLONE_NEWNET}
	out, err := cmd.CombinedOutput()
	t.Logf("%s", out)
	if err != nil {
		t.Fatal(err)
	}
	return false
}

// helper is what an app does: "tcp <address>" and "udp <address> <size>" print the answer they get, "udpany" is udp
// with a socket that is not connected, and prints two answers with where they came from. "tcpbound" is tcp with a socket
// that is bound to wan0. "serve <port>" is a server.
func helper(args []string) error {
	const timeout = time.Second
	switch args[0] {
	case "tcp", "tcpbound":
		dialer := net.Dialer{Timeout: timeout}
		if args[0] == "tcpbound" {
			dialer.Control = func(_, _ string, raw syscall.RawConn) error {
				return raw.Control(func(fd uintptr) { _ = unix.BindToDevice(int(fd), "wan0") })
			}
		}
		conn, err := dialer.Dial("tcp", args[1])
		if err != nil {
			return err
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(timeout))
		answer, err := bufio.NewReader(conn).ReadString('\n')
		fmt.Print(strings.TrimSpace(answer), " to ", conn.LocalAddr().(*net.TCPAddr).IP)
		return err
	case "udp":
		conn, err := net.Dial("udp", args[1])
		if err != nil {
			return err
		}
		defer conn.Close()
		var size int
		_, _ = fmt.Sscan(args[2], &size)
		b := make([]byte, 65536)
		_ = conn.SetDeadline(time.Now().Add(timeout))
		if _, err := conn.Write(b[:size]); err != nil {
			return err
		}
		n, err := conn.Read(b)
		fmt.Print(string(b[:n]))
		return err
	case "udpany":
		conn, err := net.ListenPacket("udp", ":0")
		if err != nil {
			return err
		}
		defer conn.Close()
		to, err := net.ResolveUDPAddr("udp", args[1])
		if err != nil {
			return err
		}
		_ = conn.SetDeadline(time.Now().Add(timeout))
		if _, err := conn.WriteTo([]byte("twice"), to); err != nil {
			return err
		}
		b := make([]byte, 1500)
		for range 2 {
			n, from, err := conn.ReadFrom(b)
			if err != nil {
				return err
			}
			fmt.Print(string(b[:n]), " from ", from, "; ")
		}
		return nil
	case "serve":
		if err := serve("", args[1]); err != nil {
			return err
		}
		fmt.Println("ready")
		select {}
	}
	return fmt.Errorf("unknown helper %q", args[0])
}

// serve answers "direct" and who asks, on TCP and UDP.
func serve(ip, port string) error {
	l, err := net.Listen("tcp", net.JoinHostPort(ip, port))
	if err != nil {
		return err
	}
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			fmt.Fprintf(conn, "direct %v\n", conn.RemoteAddr().(*net.TCPAddr).IP)
			_ = conn.Close()
		}
	}()
	pc, err := net.ListenPacket("udp", net.JoinHostPort(ip, port))
	if err != nil {
		return err
	}
	go func() {
		b := make([]byte, 65536)
		for {
			n, from, err := pc.ReadFrom(b)
			if err != nil {
				return
			}
			_, _ = pc.WriteTo(fmt.Appendf(nil, "direct %v %d", from.(*net.UDPAddr).IP, n), from)
		}
	}()
	return nil
}

type testDispatcher struct{}

func (testDispatcher) Dispatch(context.Context, xnet.Destination) (*buf.Link, error) {
	panic("not used")
}

func (testDispatcher) DispatchLink(ctx context.Context, destination xnet.Destination, link *buf.Link) error {
	source := session.InboundFromContext(ctx).Source.Address
	if destination.Network == xnet.Network_TCP {
		return link.Writer.WriteMultiBuffer(buf.MergeBytes(nil, fmt.Appendf(nil, "proxied %v %v\n", source, destination.NetAddr())))
	}
	for {
		mb, err := link.Reader.ReadMultiBuffer()
		if err != nil {
			return err
		}
		for _, b := range mb {
			answer := buf.FromBytes(fmt.Appendf(nil, "proxied %v %v %d", source, b.UDP.NetAddr(), b.Len()))
			answer.UDP = b.UDP
			answers := buf.MultiBuffer{answer}
			if string(b.Bytes()) == "twice" {
				other := buf.FromBytes([]byte("other"))
				other.UDP = &xnet.Destination{Network: xnet.Network_UDP, Address: xnet.ParseAddress("4.4.4.4"), Port: 44}
				answers = append(answers, other)
			}
			if err := link.Writer.WriteMultiBuffer(answers); err != nil {
				return err
			}
		}
		buf.ReleaseMulti(mb)
	}
}

type testPolicy struct{}

func (testPolicy) ForLevel(uint32) policy.Session { return policy.SessionDefault() }

// namespace is a network namespace. Functions run in it on a thread of their own.
type namespace struct{ file *os.File }

func newNamespace(t *testing.T) *namespace {
	t.Helper()
	ns := &namespace{}
	inThread(t, func() error {
		if err := unix.Unshare(unix.CLONE_NEWNET); err != nil {
			return err
		}
		f, err := os.Open(fmt.Sprintf("/proc/self/task/%d/ns/net", unix.Gettid()))
		ns.file = f
		return err
	})
	t.Cleanup(func() { _ = ns.file.Close() })
	return ns
}

func (ns *namespace) run(t *testing.T, f func() error) {
	t.Helper()
	if ns == nil {
		if err := f(); err != nil {
			t.Fatal(err)
		}
		return
	}
	inThread(t, func() error {
		if err := unix.Setns(int(ns.file.Fd()), unix.CLONE_NEWNET); err != nil {
			return err
		}
		return f()
	})
}

func inThread(t *testing.T, f func() error) {
	t.Helper()
	done := make(chan error)
	go func() {
		runtime.LockOSThread() // and never unlock it, so that the thread ends with the goroutine
		done <- f()
	}()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func setUp(name string, addresses ...string) error {
	l, err := netlink.LinkByName(name)
	if err != nil {
		return err
	}
	for _, address := range addresses {
		addr, err := netlink.ParseAddr(address)
		if err != nil {
			return err
		}
		if addr.IP.To4() == nil {
			addr.Flags = unix.IFA_F_NODAD
		}
		if err := netlink.AddrAdd(l, addr); err != nil {
			return fmt.Errorf("%s: %w", address, err)
		}
	}
	return netlink.LinkSetUp(l)
}

func addRoute(to, via string) error {
	_, dst, err := net.ParseCIDR(to)
	if err != nil {
		return err
	}
	return netlink.RouteAdd(&netlink.Route{Dst: dst, Gw: net.ParseIP(via)})
}

type network struct{ internet, client *namespace }

func newNetwork(t *testing.T) *network {
	t.Helper()
	n := &network{internet: newNamespace(t), client: newNamespace(t)}
	for name, ns := range map[string]*namespace{"wan": n.internet, "lan": n.client} {
		veth := &netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: name + "0"}, PeerName: name + "1", PeerNamespace: netlink.NsFd(ns.file.Fd())}
		if err := netlink.LinkAdd(veth); err != nil {
			t.Fatal(err)
		}
	}
	var self *namespace
	self.run(t, func() error {
		for _, name := range []string{"net/ipv4/ip_forward", "net/ipv6/conf/all/forwarding"} {
			if err := os.WriteFile(filepath.Join("/proc/sys", name), []byte("1"), 0o644); err != nil {
				return err
			}
		}
		// what is strictest has to do
		for _, name := range []string{"all", "lo"} {
			if err := os.WriteFile("/proc/sys/net/ipv4/conf/"+name+"/rp_filter", []byte("1"), 0o644); err != nil {
				return err
			}
		}
		return cmpErr(
			setUp("lo"),
			setUp("wan0", "203.0.113.2/24", "2001:db8:1::2/64"),
			setUp("lan0", "192.168.7.1/24", "fd00:7::1/64"),
			addRoute("0.0.0.0/0", "203.0.113.1"),
			addRoute("::/0", "2001:db8:1::1"),
		)
	})
	n.internet.run(t, func() error {
		return cmpErr(
			setUp("lo", "8.8.8.8/32", "10.8.8.8/32", "2001:db8:8::8/128"),
			setUp("wan1", "203.0.113.1/24", "2001:db8:1::1/64"),
			addRoute("192.168.7.0/24", "203.0.113.2"),
			addRoute("fd00:7::/64", "2001:db8:1::2"),
			serve("8.8.8.8", "80"),
			serve("10.8.8.8", "80"),
			serve("10.8.8.8", "53"),
			serve("2001:db8:8::8", "80"),
		)
	})
	n.client.run(t, func() error {
		return cmpErr(
			setUp("lo"),
			setUp("lan1", "192.168.7.2/24", "fd00:7::2/64"),
			addRoute("0.0.0.0/0", "192.168.7.1"),
			addRoute("::/0", "fd00:7::1"),
		)
	})
	return n
}

func cmpErr(errs ...error) error {
	for _, err := range errs {
		if err != nil {
			return err
		}
	}
	return nil
}

// app runs a helper process in ns and returns what it prints.
func app(t *testing.T, ns *namespace, args string) string {
	t.Helper()
	var out []byte
	var runErr error
	ns.run(t, func() error {
		cmd := exec.Command(os.Args[0])
		// the race detector makes every process wait for a second at its end otherwise
		cmd.Env = append(os.Environ(), helperEnv+"="+args, "GORACE=atexit_sleep_ms=0")
		out, runErr = cmd.CombinedOutput()
		return nil
	})
	if runErr != nil {
		return fmt.Sprintf("failed: %s", out)
	}
	return string(out)
}

func check(t *testing.T, ns *namespace, args, want string) {
	t.Helper()
	if got := app(t, ns, args); got != want {
		t.Errorf("%s: got %q, want %q", args, got, want)
	}
}

func startTestServer(t *testing.T, port string) {
	t.Helper()
	cmd := exec.Command(os.Args[0])
	cmd.Env = append(os.Environ(), helperEnv+"=serve "+port)
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	if _, err := bufio.NewReader(out).ReadString('\n'); err != nil {
		t.Fatal(err)
	}
}

func startTestInbound(t *testing.T, config *Config) *Handler {
	t.Helper()
	if config.Networks == nil {
		config.Networks = []xnet.Network{xnet.Network_TCP, xnet.Network_UDP}
	}
	h, err := New(t.Context(), config, Deps{Policy: testPolicy{}, Dispatcher: testDispatcher{}})
	if err != nil {
		t.Fatal(err)
	}
	if err := h.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = h.Close() })
	return h
}

// eventually is for what follows a change of the network.
func eventually(t *testing.T, ns *namespace, args, want string) {
	t.Helper()
	var got string
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(100 * time.Millisecond) {
		if got = app(t, ns, args); got == want {
			return
		}
	}
	t.Errorf("%s: got %q, want %q", args, got, want)
}

func TestLocal(t *testing.T) {
	if !isolate(t) {
		return
	}
	testBothHooks(t, func(t *testing.T) {
		n := newNetwork(t)
		startTestServer(t, "8080")
		check(t, nil, "tcp 8.8.8.8:80", "direct 203.0.113.2 to 203.0.113.2")
		h := startTestInbound(t, &Config{
			LocalInterfaces: []string{AutoInterface},
			ExcludedIp:      []string{"10.0.0.0/8", "fd00::/8"},
			CaptureDns:      true,
		})

		// both ends see the addresses they would see without the inbound
		check(t, nil, "tcp 8.8.8.8:80", "proxied 203.0.113.2 8.8.8.8:80 to 203.0.113.2")
		check(t, nil, "tcp [2001:db8:8::8]:80", "proxied [2001:db8:1::2] [2001:db8:8::8]:80 to 2001:db8:1::2")
		check(t, nil, "udp 8.8.8.8:80 5", "proxied 203.0.113.2 8.8.8.8:80 5")
		check(t, nil, "udp [2001:db8:8::8]:80 5", "proxied [2001:db8:1::2] [2001:db8:8::8]:80 5")
		check(t, nil, "tcpbound 8.8.8.8:80", "proxied 203.0.113.2 8.8.8.8:80 to 203.0.113.2")
		check(t, nil, "tcpbound [2001:db8:8::8]:80", "proxied [2001:db8:1::2] [2001:db8:8::8]:80 to 2001:db8:1::2")
		// in fragments
		check(t, nil, "udp 8.8.8.8:80 5000", "proxied 203.0.113.2 8.8.8.8:80 5000")
		check(t, nil, "udp [2001:db8:8::8]:80 5000", "proxied [2001:db8:1::2] [2001:db8:8::8]:80 5000")
		check(t, nil, "udpany 8.8.8.8:80", "proxied 203.0.113.2 8.8.8.8:80 5 from 8.8.8.8:80; other from 4.4.4.4:44; ")

		check(t, nil, "tcp 10.8.8.8:80", "direct 203.0.113.2 to 203.0.113.2")
		check(t, nil, "udp 10.8.8.8:80 5", "direct 203.0.113.2 5")
		check(t, nil, "udp 10.8.8.8:80 5000", "direct 203.0.113.2 5000")
		check(t, nil, "udp 10.8.8.8:53 5", "proxied 203.0.113.2 10.8.8.8:53 5")
		check(t, nil, "tcp 10.8.8.8:53", "proxied 203.0.113.2 10.8.8.8:53 to 203.0.113.2")

		// this host still serves others, itself, and what is behind it
		check(t, n.internet, "tcp 203.0.113.2:8080", "direct 203.0.113.1 to 203.0.113.1")
		check(t, n.internet, "udp 203.0.113.2:8080 5", "direct 203.0.113.1 5")
		check(t, n.internet, "tcp [2001:db8:1::2]:8080", "direct 2001:db8:1::1 to 2001:db8:1::1")
		check(t, n.internet, "udp [2001:db8:1::2]:8080 5", "direct 2001:db8:1::1 5")
		check(t, nil, "tcp 203.0.113.2:8080", "direct 203.0.113.2 to 203.0.113.2")
		check(t, nil, "udp 127.0.0.1:8080 5", "direct 127.0.0.1 5")
		check(t, n.client, "tcp 8.8.8.8:80", "direct 192.168.7.2 to 192.168.7.2")

		// what this process sends is what the inbound would send on
		checkOwn(t)

		if err := h.Close(); err != nil {
			t.Error(err)
		}
		check(t, nil, "tcp 8.8.8.8:80", "direct 203.0.113.2 to 203.0.113.2")
		check(t, nil, "udp 8.8.8.8:80 5", "direct 203.0.113.2 5")
		checkClean(t)
	})
}

func checkOwn(t *testing.T) {
	t.Helper()
	conn, err := net.DialTimeout("tcp", "8.8.8.8:80", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if answer, err := io.ReadAll(conn); string(answer) != "direct 203.0.113.2\n" {
		t.Errorf("own connection: %q, %v", answer, err)
	}
	udp, err := net.Dial("udp", "8.8.8.8:80")
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	_ = udp.SetDeadline(time.Now().Add(time.Second))
	_, _ = udp.Write([]byte("hello"))
	b := make([]byte, 100)
	if n, err := udp.Read(b); string(b[:n]) != "direct 203.0.113.2 5" {
		t.Errorf("own datagram: %q, %v", b[:n], err)
	}
}

func checkClean(t *testing.T) {
	t.Helper()
	rules, err := netlink.RuleList(netlink.FAMILY_ALL)
	if err != nil {
		t.Fatal(err)
	}
	for _, rule := range rules {
		if rule.Table == captureTable {
			t.Error("left behind: ", rule)
		}
	}
	routes, err := netlink.RouteListFiltered(netlink.FAMILY_ALL, &netlink.Route{Table: captureTable}, netlink.RT_FILTER_TABLE)
	if err != nil {
		t.Fatal(err)
	}
	for _, route := range routes {
		t.Error("left behind: ", route)
	}
	if v, err := readSysctl("net/ipv4/conf/lo/rp_filter"); v != 1 {
		t.Error("rp_filter: ", v, err)
	}
	if v, err := readSysctl("net/ipv4/conf/lo/accept_local"); v != 0 {
		t.Error("accept_local: ", v, err)
	}
}

func TestForward(t *testing.T) {
	if !isolate(t) {
		return
	}
	testBothHooks(t, func(t *testing.T) {
		n := newNetwork(t)
		startTestServer(t, "8080")
		check(t, n.client, "tcp 8.8.8.8:80", "direct 192.168.7.2 to 192.168.7.2")
		h := startTestInbound(t, &Config{ForwardInterfaces: []string{"lan0"}, ExcludedIp: []string{"10.0.0.0/8"}})

		check(t, n.client, "tcp 8.8.8.8:80", "proxied 192.168.7.2 8.8.8.8:80 to 192.168.7.2")
		check(t, n.client, "tcp [2001:db8:8::8]:80", "proxied [fd00:7::2] [2001:db8:8::8]:80 to fd00:7::2")
		check(t, n.client, "udp 8.8.8.8:80 5", "proxied 192.168.7.2 8.8.8.8:80 5")
		check(t, n.client, "udp [2001:db8:8::8]:80 5", "proxied [fd00:7::2] [2001:db8:8::8]:80 5")
		check(t, n.client, "udp 8.8.8.8:80 5000", "proxied 192.168.7.2 8.8.8.8:80 5000")
		check(t, n.client, "udp [2001:db8:8::8]:80 5000", "proxied [fd00:7::2] [2001:db8:8::8]:80 5000")
		check(t, n.client, "udpany 8.8.8.8:80", "proxied 192.168.7.2 8.8.8.8:80 5 from 8.8.8.8:80; other from 4.4.4.4:44; ")
		check(t, n.client, "tcp 10.8.8.8:80", "direct 192.168.7.2 to 192.168.7.2")
		check(t, n.client, "udp 10.8.8.8:80 5", "direct 192.168.7.2 5")

		// the host itself, by any of its addresses, and what it does
		check(t, n.client, "tcp 192.168.7.1:8080", "direct 192.168.7.2 to 192.168.7.2")
		check(t, n.client, "udp 192.168.7.1:8080 5", "direct 192.168.7.2 5")
		check(t, n.client, "tcp 203.0.113.2:8080", "direct 192.168.7.2 to 192.168.7.2")
		check(t, nil, "tcp 8.8.8.8:80", "direct 203.0.113.2 to 203.0.113.2")

		// a server behind the host answers whom it wants
		n.client.run(t, func() error { return serve("", "9090") })
		check(t, n.internet, "tcp 192.168.7.2:9090", "direct 203.0.113.1 to 203.0.113.1")
		check(t, n.internet, "udp 192.168.7.2:9090 5", "direct 203.0.113.1 5")

		if err := h.Close(); err != nil {
			t.Error(err)
		}
		check(t, n.client, "tcp 8.8.8.8:80", "direct 192.168.7.2 to 192.168.7.2")
		checkClean(t)
	})
}

// TestOneInterface has the host as a gateway beside the one of the network, with one interface for all.
func TestOneInterface(t *testing.T) {
	if !isolate(t) {
		return
	}
	testBothHooks(t, func(t *testing.T) {
		n := newNetwork(t)
		n.internet.run(t, func() error { return addRoute("9.9.9.9/32", "203.0.113.2") })
		startTestInbound(t, &Config{LocalInterfaces: []string{"wan0"}, ForwardInterfaces: []string{"wan0"}, ExcludedIp: []string{"203.0.113.0/24"}})
		check(t, n.internet, "tcp 9.9.9.9:80", "proxied 203.0.113.1 9.9.9.9:80 to 203.0.113.1")
		check(t, n.internet, "udp 9.9.9.9:80 5", "proxied 203.0.113.1 9.9.9.9:80 5")
		check(t, nil, "tcp 8.8.8.8:80", "proxied 203.0.113.2 8.8.8.8:80 to 203.0.113.2")
		check(t, nil, "udp 8.8.8.8:80 5", "proxied 203.0.113.2 8.8.8.8:80 5")
		checkOwn(t)
	})
}

func TestNetworkChanges(t *testing.T) {
	if !isolate(t) {
		return
	}
	testBothHooks(t, func(t *testing.T) {
		n := newNetwork(t)
		startTestInbound(t, &Config{LocalInterfaces: []string{AutoInterface, "tunnel0"}, ForwardInterfaces: []string{"lan0"}})

		// an address the host gets is its own
		startTestServer(t, "8080")
		check(t, n.client, "tcp 7.7.7.7:8080", "proxied 192.168.7.2 7.7.7.7:8080 to 192.168.7.2")
		if err := setUp("wan0", "7.7.7.7/32"); err != nil {
			t.Fatal(err)
		}
		eventually(t, n.client, "tcp 7.7.7.7:8080", "direct 192.168.7.2 to 192.168.7.2")

		// an interface that appears, without a link layer header
		tunnel := func(local, remote string) error {
			return netlink.LinkAdd(&netlink.Iptun{
				LinkAttrs: netlink.LinkAttrs{Name: "tunnel0"},
				Local:     net.ParseIP(local), Remote: net.ParseIP(remote), Ttl: 64,
			})
		}
		n.internet.run(t, func() error {
			return cmpErr(tunnel("203.0.113.1", "203.0.113.2"), setUp("tunnel0", "10.9.0.1/24"), setUp("lo", "1.1.1.1/32"), serve("1.1.1.1", "80"))
		})
		if err := cmpErr(tunnel("203.0.113.2", "203.0.113.1"), setUp("tunnel0", "10.9.0.2/24"), addRoute("1.1.1.1/32", "10.9.0.1")); err != nil {
			t.Fatal(err)
		}
		eventually(t, nil, "tcp 1.1.1.1:80", "proxied 10.9.0.2 1.1.1.1:80 to 10.9.0.2")
		check(t, nil, "udp 1.1.1.1:80 5", "proxied 10.9.0.2 1.1.1.1:80 5")
		check(t, nil, "udp 1.1.1.1:80 5000", "proxied 10.9.0.2 1.1.1.1:80 5000")

		// the default route goes, and with it the program
		if err := netlink.RouteDel(&netlink.Route{Dst: &net.IPNet{IP: net.IPv4zero.To4(), Mask: net.CIDRMask(0, 32)}, Gw: net.IPv4(203, 0, 113, 1)}); err != nil {
			t.Fatal(err)
		}
		if err := netlink.RouteDel(&netlink.Route{Dst: &net.IPNet{IP: net.IPv6zero, Mask: net.CIDRMask(0, 128)}, Gw: net.ParseIP("2001:db8:1::1")}); err != nil {
			t.Fatal(err)
		}
		if err := addRoute("8.8.8.8/32", "203.0.113.1"); err != nil {
			t.Fatal(err)
		}
		eventually(t, nil, "tcp 8.8.8.8:80", "direct 203.0.113.2 to 203.0.113.2")
	})
}

func TestOneInboundPerNamespace(t *testing.T) {
	if !isolate(t) {
		return
	}
	newNetwork(t)
	config := &Config{LocalInterfaces: []string{AutoInterface}, Networks: []xnet.Network{xnet.Network_TCP}}
	first := startTestInbound(t, config)
	second, err := New(t.Context(), config, Deps{Policy: testPolicy{}, Dispatcher: testDispatcher{}})
	if err != nil {
		t.Fatal(err)
	}
	if err := second.Start(); err == nil {
		t.Error("a second inbound started")
	}
	_ = second.Close()
	check(t, nil, "tcp 8.8.8.8:80", "proxied 203.0.113.2 8.8.8.8:80 to 203.0.113.2")
	check(t, nil, "udp 8.8.8.8:80 5", "direct 203.0.113.2 5") // TCP only
	_ = first.Close()
	startTestInbound(t, config)
	check(t, nil, "tcp 8.8.8.8:80", "proxied 203.0.113.2 8.8.8.8:80 to 203.0.113.2")
}

// testBothHooks runs f with TCX and with the filters that older kernels have.
func testBothHooks(t *testing.T, f func(*testing.T)) {
	for _, tcx := range []bool{true, false} {
		t.Run(fmt.Sprintf("tcx=%v", tcx), func(t *testing.T) {
			var once sync.Once
			old := useTCX
			useTCX = tcx
			restore := func() { once.Do(func() { useTCX = old }) }
			t.Cleanup(restore)
			t.Cleanup(func() {
				// the next network is a new one with the same names
				for _, name := range []string{"wan0", "lan0", "tunnel0"} {
					if l, err := netlink.LinkByName(name); err == nil {
						_ = netlink.LinkDel(l)
					}
				}
			})
			f(t)
		})
	}
}

func TestLocalPrefixes(t *testing.T) {
	cidr := func(s string) *net.IPNet {
		_, n, err := net.ParseCIDR(s)
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	got := localPrefixes([]netlink.Route{
		{Type: unix.RTN_LOCAL, Dst: cidr("127.0.0.0/8")},
		{Type: unix.RTN_LOCAL, Dst: cidr("192.168.1.5/32")},
		{Type: unix.RTN_BROADCAST, Dst: cidr("192.168.1.255/32")},
		{Type: unix.RTN_LOCAL, Dst: cidr("2001:db8::5/128")},
		{Type: unix.RTN_MULTICAST, Dst: cidr("ff00::/8")},
		{Type: unix.RTN_UNICAST, Dst: cidr("8.8.8.0/24")},
		{Type: unix.RTN_LOCAL},
	})
	for _, want := range []string{"127.0.0.0/8", "192.168.1.5/32", "192.168.1.255/32", "2001:db8::5/128"} {
		if _, found := got[netip.MustParsePrefix(want)]; !found {
			t.Error("missing ", want)
		}
		delete(got, netip.MustParsePrefix(want))
	}
	if len(got) > 0 {
		t.Error("unexpected ", got)
	}
}

func TestDefaultInterfaces(t *testing.T) {
	cidr := func(s string) *net.IPNet {
		_, n, _ := net.ParseCIDR(s)
		return n
	}
	got := defaultInterfaces([]netlink.Route{
		{Type: unix.RTN_UNICAST, LinkIndex: 2},
		{Type: unix.RTN_UNICAST, LinkIndex: 3, Dst: cidr("128.0.0.0/1"), Table: 51820},
		{Type: unix.RTN_UNICAST, LinkIndex: 4, Dst: cidr("2000::/3")},
		{Type: unix.RTN_UNICAST, Dst: cidr("0.0.0.0/0"), MultiPath: []*netlink.NexthopInfo{{LinkIndex: 5}, {LinkIndex: 6}}},
		{Type: unix.RTN_UNICAST, LinkIndex: 7, Dst: cidr("192.0.0.0/3")},
		{Type: unix.RTN_UNREACHABLE, LinkIndex: 1, Dst: cidr("::/0")},
	})
	var indexes []int
	for index := range got {
		indexes = append(indexes, index)
	}
	slices.Sort(indexes)
	if !slices.Equal(indexes, []int{2, 3, 4, 5, 6}) {
		t.Error(indexes)
	}
}

func TestFindCgroup2(t *testing.T) {
	for want, mounts := range map[string]string{
		"/sys/fs/cgroup": "24 1 0:22 / /proc rw - proc proc rw\n30 23 0:26 / /sys/fs/cgroup rw,nosuid shared:9 - cgroup2 cgroup2 rw,nsdelegate\n",
		"/dev/cg2_bpf":   "40 23 0:30 /sub /mnt rw - cgroup2 none rw\n41 23 0:30 / /dev/cg2_bpf rw - cgroup2 none rw\n",
		"":               "31 23 0:27 / /sys/fs/cgroup/cpu rw - cgroup cgroup rw,cpu\n",
	} {
		if got := findCgroup2([]byte(mounts)); got != want {
			t.Errorf("got %q, want %q", got, want)
		}
	}
}

func TestAddressKey(t *testing.T) {
	mapped := append(append(make([]byte, 10), 0xff, 0xff), 10, 0, 0, 0)
	if key := newAddressKey(netip.MustParsePrefix("10.1.2.3/8")); key.PrefixLen != 104 || !bytes.Equal(key.Addr[:], mapped) {
		t.Errorf("%+v", key)
	}
	if key := newAddressKey(netip.MustParsePrefix("fd00::/8")); key.PrefixLen != 8 || key.Addr != [16]byte{0xfd} {
		t.Errorf("%+v", key)
	}
}

func TestNewChecksConfig(t *testing.T) {
	deps := Deps{Policy: testPolicy{}, Dispatcher: testDispatcher{}}
	good := &Config{LocalInterfaces: []string{AutoInterface}, Networks: []xnet.Network{xnet.Network_TCP}}
	if _, err := New(t.Context(), good, deps); err != nil {
		t.Error(err)
	}
	for name, try := range map[string]func() (*Handler, error){
		"no policy":     func() (*Handler, error) { return New(t.Context(), good, Deps{Dispatcher: deps.Dispatcher}) },
		"no dispatcher": func() (*Handler, error) { return New(t.Context(), good, Deps{Policy: deps.Policy}) },
		"no interface":  func() (*Handler, error) { return New(t.Context(), &Config{Networks: good.Networks}, deps) },
		"no network": func() (*Handler, error) {
			return New(t.Context(), &Config{LocalInterfaces: good.LocalInterfaces}, deps)
		},
	} {
		if _, err := try(); err == nil {
			t.Error(name, ": no error")
		}
	}
}
