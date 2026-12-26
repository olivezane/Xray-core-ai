package ebpf

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/rlimit"
	"github.com/vishvananda/netlink"
	"github.com/xtls/xray-core/app/policy"
	"github.com/xtls/xray-core/common/androidapp"
	"github.com/xtls/xray-core/common/buf"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/transport/internet"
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

// The networks here are not like those of Android, but for TestAndroid.
func init() { onAndroid = false }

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
	cmd := exec.Command(os.Args[0], "-test.run=^"+strings.ReplaceAll(t.Name(), "/", "$/^")+"$", "-test.v="+fmt.Sprint(testing.Verbose()))
	cmd.Env = append(os.Environ(), namespaceEnv+"=1")
	cmd.SysProcAttr = &syscall.SysProcAttr{Cloneflags: syscall.CLONE_NEWNET}
	out, err := cmd.CombinedOutput()
	t.Logf("%s", out)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(out, []byte("--- SKIP: "+t.Name()+" ")) {
		t.Skip("see above")
	}
	return false
}

// helper is what an app does, as the user in "as <user> ..." if there is one: "tcp <address>" and "udp <address> <size>" print the answer they get, "udpany" is udp
// with a socket that is not connected, and prints two answers with where they came from. "tcpbound" is tcp with a socket
// that is bound to wan0. "udpfrom <port> <address>" is udp from that port. "udpsend <port> <address>" sends
// from that port to there until it is killed. "serve <address>..." is a server at each.
// Servers are not in this process as well: before Linux 5.6 or so, the cookies that tell its sockets apart are only
// unique in a network namespace.
func helper(args []string) error {
	const timeout = time.Second
	if args[0] == "as" {
		uid, err := strconv.Atoi(args[1])
		if err != nil {
			return err
		}
		if err := syscall.Setuid(uid); err != nil {
			return err
		}
		args = args[2:]
	}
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
	case "udpfrom":
		port, err := strconv.Atoi(args[1])
		if err != nil {
			return err
		}
		to, err := net.ResolveUDPAddr("udp", args[2])
		if err != nil {
			return err
		}
		conn, err := net.DialUDP("udp", &net.UDPAddr{Port: port}, to)
		if err != nil {
			return err
		}
		defer conn.Close()
		b := make([]byte, 1500)
		_ = conn.SetDeadline(time.Now().Add(timeout))
		if _, err := conn.Write([]byte("hello")); err != nil {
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
	case "udpsend":
		port, err := strconv.Atoi(args[1])
		if err != nil {
			return err
		}
		to, err := net.ResolveUDPAddr("udp", args[2])
		if err != nil {
			return err
		}
		conn, err := net.DialUDP("udp", &net.UDPAddr{Port: port}, to)
		if err != nil {
			return err
		}
		fmt.Println("ready")
		for {
			_, _ = conn.Write([]byte("hello"))
			time.Sleep(20 * time.Millisecond)
		}
	case "serve":
		for _, address := range args[1:] {
			if err := serve(address); err != nil {
				return err
			}
		}
		fmt.Println("ready")
		select {}
	}
	return fmt.Errorf("unknown helper %q", args[0])
}

// serve answers "direct" and who asks, on TCP and UDP.
func serve(address string) error {
	l, err := net.Listen("tcp", address)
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
	pc, err := net.ListenPacket("udp", address)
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

// blockedPort is where UDP gets no answer, as with an outbound that blocks.
const blockedPort = 4433

func (testDispatcher) Dispatch(context.Context, xnet.Destination) (*buf.Link, error) {
	panic("not used")
}

// onDispatch is called with every flow, while the app waits.
var onDispatch atomic.Pointer[func(source, destination xnet.Destination)]

func (testDispatcher) DispatchLink(ctx context.Context, destination xnet.Destination, link *buf.Link) error {
	if f := onDispatch.Load(); f != nil {
		(*f)(session.InboundFromContext(ctx).Source, destination)
	}
	source := session.InboundFromContext(ctx).Source.Address
	if destination.Network == xnet.Network_TCP {
		return link.Writer.WriteMultiBuffer(buf.MergeBytes(nil, fmt.Appendf(nil, "proxied %v %v\n", source, destination.NetAddr())))
	}
	if destination.Port == blockedPort {
		return nil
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
		)
	})
	startTestServer(t, n.internet, "8.8.8.8:80 10.8.8.8:80 10.8.8.8:53 [2001:db8:8::8]:80")
	n.client.run(t, func() error {
		return cmpErr(
			setUp("lo"),
			setUp("lan1", "192.168.7.2/24", "fd00:7::2/64"),
			addRoute("0.0.0.0/0", "192.168.7.1"),
			addRoute("::/0", "fd00:7::1"),
		)
	})
	// The first neighbor discovery may take longer than an app waits.
	eventually(t, nil, "tcp [2001:db8:8::8]:80", "direct 2001:db8:1::2 to 2001:db8:1::2")
	eventually(t, n.client, "tcp [2001:db8:8::8]:80", "direct fd00:7::2 to fd00:7::2")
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

func startTestServer(t *testing.T, ns *namespace, addresses string) {
	t.Helper()
	startApp(t, ns, "serve "+addresses)
}

// startApp starts a helper process that runs until the end of the test, and waits until it is ready.
func startApp(t *testing.T, ns *namespace, args string) {
	t.Helper()
	cmd := exec.Command(os.Args[0])
	cmd.Env = append(os.Environ(), helperEnv+"="+args)
	cmd.Stderr = os.Stderr
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	ns.run(t, cmd.Start)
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
	testEveryWay(t, func(t *testing.T) {
		n := newNetwork(t)
		startTestServer(t, nil, ":8080")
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
		checkOwn(t, h)

		if err := h.Close(); err != nil {
			t.Error(err)
		}
		check(t, nil, "tcp 8.8.8.8:80", "direct 203.0.113.2 to 203.0.113.2")
		check(t, nil, "udp 8.8.8.8:80 5", "direct 203.0.113.2 5")
		checkClean(t)
	})
}

func checkOwn(t *testing.T, h *Handler) {
	t.Helper()
	dial := func(network string) (net.Conn, error) {
		if h.capture.markSockets {
			// only the system dialer is known then
			destination, err := xnet.ParseDestination(network + ":8.8.8.8:80")
			if err != nil {
				return nil, err
			}
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			defer cancel()
			return internet.DialSystem(ctx, destination, nil)
		}
		return net.DialTimeout(network, "8.8.8.8:80", time.Second)
	}
	conn, err := dial("tcp")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if answer, err := io.ReadAll(conn); string(answer) != "direct 203.0.113.2\n" {
		t.Errorf("own connection: %q, %v", answer, err)
	}
	udp, err := dial("udp")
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
	testEveryWay(t, func(t *testing.T) {
		n := newNetwork(t)
		startTestServer(t, nil, ":8080")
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
		startTestServer(t, n.client, ":9090")
		check(t, n.internet, "tcp 192.168.7.2:9090", "direct 203.0.113.1 to 203.0.113.1")
		check(t, n.internet, "udp 192.168.7.2:9090 5", "direct 203.0.113.1 5")

		if err := h.Close(); err != nil {
			t.Error(err)
		}
		check(t, n.client, "tcp 8.8.8.8:80", "direct 192.168.7.2 to 192.168.7.2")
		checkClean(t)
	})
}

// TestBlockedUDP has the app learn at once that there will be no answer, instead of waiting for one.
func TestBlockedUDP(t *testing.T) {
	testEveryWay(t, func(t *testing.T) {
		n := newNetwork(t)
		startTestInbound(t, &Config{LocalInterfaces: []string{AutoInterface}, ForwardInterfaces: []string{"lan0"}})
		for _, ns := range []*namespace{nil, n.client} {
			for _, address := range []string{"8.8.8.8:4433", "[2001:db8:8::8]:4433"} {
				if got := app(t, ns, "udp "+address+" 5"); !strings.Contains(got, "connection refused") {
					t.Errorf("%s: got %q", address, got)
				}
			}
			check(t, ns, "udp 8.8.8.8:80 5", map[bool]string{true: "proxied 203.0.113.2 8.8.8.8:80 5", false: "proxied 192.168.7.2 8.8.8.8:80 5"}[ns == nil])
		}
	})
}

// TestUDPFromBefore has flows that both sides send in when the inbound starts, which go on as they were.
func TestUDPFromBefore(t *testing.T) {
	testEveryWay(t, func(t *testing.T) {
		n := newNetwork(t)
		type flow struct {
			ns        *namespace
			near, far string
		}
		flows := []flow{
			{nil, "203.0.113.2:5555", "8.8.8.8:5001"},
			{nil, "[2001:db8:1::2]:5556", "[2001:db8:8::8]:5002"},
			{n.client, "192.168.7.2:5557", "8.8.8.8:5003"},
			{n.client, "[fd00:7::2]:5558", "[2001:db8:8::8]:5004"},
		}
		received := make([]atomic.Int64, len(flows))
		var silent atomic.Bool
		for i, f := range flows {
			var conn net.PacketConn
			n.internet.run(t, func() (err error) {
				conn, err = net.ListenPacket("udp", f.far)
				return err
			})
			t.Cleanup(func() { _ = conn.Close() })
			near := net.UDPAddrFromAddrPort(netip.MustParseAddrPort(f.near))
			go func() {
				b := make([]byte, 100)
				for {
					if _, _, err := conn.ReadFrom(b); err != nil {
						return
					}
					received[i].Add(1)
				}
			}()
			go func() {
				for t.Context().Err() == nil {
					if !silent.Load() {
						_, _ = conn.WriteTo([]byte("hello"), near)
					}
					time.Sleep(20 * time.Millisecond)
				}
			}()
			startApp(t, f.ns, fmt.Sprint("udpsend ", near.Port, " ", f.far))
		}
		arrives := func(want bool) {
			t.Helper()
			time.Sleep(300 * time.Millisecond) // until it is settled
			for i := range received {
				received[i].Store(0)
			}
			time.Sleep(300 * time.Millisecond)
			for i, f := range flows {
				if got := received[i].Load(); (got > 0) != want {
					t.Errorf("%s received %d datagrams from %s, want any: %v", f.far, got, f.near, want)
				}
			}
		}
		arrives(true)
		config := &Config{LocalInterfaces: []string{AutoInterface}, ForwardInterfaces: []string{"lan0"}}
		h := startTestInbound(t, config)
		arrives(true)
		if err := h.Close(); err != nil {
			t.Fatal(err)
		}

		// what began under the inbound stays with it, even if the other side finds a way past it later
		silent.Store(true)
		h = startTestInbound(t, config)
		arrives(false)
		var s settings
		if err := h.capture.collection.Maps[mapSettings].Lookup(uint32(0), &s); err != nil {
			t.Fatal(err)
		}
		s.Started = 0
		if err := h.capture.collection.Maps[mapSettings].Put(uint32(0), s); err != nil {
			t.Fatal(err)
		}
		silent.Store(false)
		arrives(false)
	})
}

// TestManyAnswers has one app hear from more addresses than there may be sockets for.
func TestManyAnswers(t *testing.T) {
	if !isolate(t) {
		return
	}
	if err := setUp("lo"); err != nil {
		t.Fatal(err)
	}
	app, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer app.Close()
	client := app.LocalAddr().(*net.UDPAddr).AddrPort()
	s := &replySockets{own: func(xnet.PacketConn) {}, limit: 10, idle: 200 * time.Millisecond}
	count := func() int {
		s.mu.Lock()
		defer s.mu.Unlock()
		if len(s.sockets) != s.recent.Len() {
			t.Fatal(len(s.sockets), " sockets, but ", s.recent.Len(), " in order")
		}
		return len(s.sockets)
	}
	answer := func(from netip.AddrPort) {
		t.Helper()
		if err := s.send(from, client, []byte("hello")); err != nil {
			t.Fatal(err)
		}
		_ = app.SetReadDeadline(time.Now().Add(time.Second))
		if _, got, err := app.ReadFromUDPAddrPort(make([]byte, 10)); err != nil || got != from {
			t.Fatal("from ", got, ", want ", from, ": ", err)
		}
	}
	first := netip.MustParseAddrPort("8.8.8.8:53")
	answer(first)
	kept := s.sockets[first]
	for i := range 100 {
		answer(netip.AddrPortFrom(netip.AddrFrom4([4]byte{9, 9, 9, byte(i)}), 1000))
		answer(first)
	}
	if s.sockets[first] != kept {
		t.Error("the socket that is used most was replaced")
	}
	if n := count(); n != 10 {
		t.Error(n, " sockets")
	}
	for deadline := time.Now().Add(5 * time.Second); count() > 0; time.Sleep(20 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("idle sockets stay")
		}
	}
	answer(first)
	_ = s.Close()
	if n := count(); n != 0 {
		t.Error(n, " sockets are left")
	}
	if err := s.send(first, client, []byte("hello")); !errors.Is(err, net.ErrClosed) {
		t.Error("sent after the end: ", err)
	}
}

// TestOneInterface has the host as a gateway beside the one of the network, with one interface for all.
func TestOneInterface(t *testing.T) {
	testEveryWay(t, func(t *testing.T) {
		n := newNetwork(t)
		n.internet.run(t, func() error { return addRoute("9.9.9.9/32", "203.0.113.2") })
		h := startTestInbound(t, &Config{LocalInterfaces: []string{"wan0"}, ForwardInterfaces: []string{"wan0"}, ExcludedIp: []string{"203.0.113.0/24"}})
		check(t, n.internet, "tcp 9.9.9.9:80", "proxied 203.0.113.1 9.9.9.9:80 to 203.0.113.1")
		check(t, n.internet, "udp 9.9.9.9:80 5", "proxied 203.0.113.1 9.9.9.9:80 5")
		check(t, nil, "tcp 8.8.8.8:80", "proxied 203.0.113.2 8.8.8.8:80 to 203.0.113.2")
		check(t, nil, "udp 8.8.8.8:80 5", "proxied 203.0.113.2 8.8.8.8:80 5")
		checkOwn(t, h)
	})
}

func TestNetworkChanges(t *testing.T) {
	testEveryWay(t, func(t *testing.T) {
		n := newNetwork(t)
		startTestInbound(t, &Config{LocalInterfaces: []string{AutoInterface, "tunnel0", "tunnel6"}, ForwardInterfaces: []string{"lan0"}})

		// an address the host gets is its own
		startTestServer(t, nil, ":8080")
		check(t, n.client, "tcp 7.7.7.7:8080", "proxied 192.168.7.2 7.7.7.7:8080 to 192.168.7.2")
		if err := setUp("wan0", "7.7.7.7/32"); err != nil {
			t.Fatal(err)
		}
		eventually(t, n.client, "tcp 7.7.7.7:8080", "direct 192.168.7.2 to 192.168.7.2")
		// and one it loses is not, whereupon the changes that follow still count
		wan, err := netlink.LinkByName("wan0")
		if err != nil {
			t.Fatal(err)
		}
		if err := netlink.AddrDel(wan, &netlink.Addr{IPNet: &net.IPNet{IP: net.IPv4(7, 7, 7, 7).To4(), Mask: net.CIDRMask(32, 32)}}); err != nil {
			t.Fatal(err)
		}
		eventually(t, n.client, "tcp 7.7.7.7:8080", "proxied 192.168.7.2 7.7.7.7:8080 to 192.168.7.2")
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
			return cmpErr(tunnel("203.0.113.1", "203.0.113.2"), setUp("tunnel0", "10.9.0.1/24"), setUp("lo", "1.1.1.1/32"))
		})
		if err := cmpErr(tunnel("203.0.113.2", "203.0.113.1"), setUp("tunnel0", "10.9.0.2/24"), addRoute("1.1.1.1/32", "10.9.0.1")); err != nil {
			t.Fatal(err)
		}
		eventually(t, nil, "tcp 1.1.1.1:80", "proxied 10.9.0.2 1.1.1.1:80 to 10.9.0.2")
		check(t, nil, "udp 1.1.1.1:80 5", "proxied 10.9.0.2 1.1.1.1:80 5")
		check(t, nil, "udp 1.1.1.1:80 5000", "proxied 10.9.0.2 1.1.1.1:80 5000")
		// and one for IPv6
		if err := cmpErr(
			netlink.LinkAdd(&netlink.Sittun{LinkAttrs: netlink.LinkAttrs{Name: "tunnel6"}, Local: net.ParseIP("203.0.113.2"), Remote: net.ParseIP("203.0.113.1"), Ttl: 64}),
			setUp("tunnel6", "2001:db8:9::2/64"), addRoute("2001:db8:7::7/128", "2001:db8:9::1"),
		); err != nil {
			t.Fatal(err)
		}
		eventually(t, nil, "tcp [2001:db8:7::7]:80", "proxied [2001:db8:9::2] [2001:db8:7::7]:80 to 2001:db8:9::2")
		check(t, nil, "udp [2001:db8:7::7]:80 5000", "proxied [2001:db8:9::2] [2001:db8:7::7]:80 5000")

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

// TestFirewallReload has somebody remove all rules, those of the inbound among them.
// Android removes the clsact qdisc, and all filters with it, when an interface leaves a network, and it may be back in one
// before that is noticed.
func TestFiltersRemoved(t *testing.T) {
	testEveryWay(t, func(t *testing.T) {
		n := newNetwork(t)
		h := startTestInbound(t, &Config{LocalInterfaces: []string{"wan0"}, ForwardInterfaces: []string{"lan0"}})
		hooks := h.capture.hooks
		hooks.mu.Lock()
		for _, i := range hooks.attached {
			if !i.intact() || (len(i.filters) == 0) != useTCX {
				t.Error(i.name, " is not intact: ", len(i.filters))
			}
		}
		if !hooks.loopback.intact() {
			t.Error("lo is not intact")
		}
		hooks.mu.Unlock()
		for _, name := range []string{"lo", "wan0", "lan0"} {
			l, err := netlink.LinkByName(name)
			if err != nil {
				t.Fatal(err)
			}
			qdisc := &netlink.GenericQdisc{
				QdiscAttrs: netlink.QdiscAttrs{LinkIndex: l.Attrs().Index, Handle: netlink.MakeHandle(0xffff, 0), Parent: netlink.HANDLE_CLSACT}, QdiscType: "clsact",
			}
			if err := netlink.QdiscDel(qdisc); err != nil && !useTCX {
				t.Fatal(err)
			}
		}
		if err := addRoute("198.51.100.0/24", "203.0.113.1"); err != nil { // any change of the network
			t.Fatal(err)
		}
		eventually(t, nil, "tcp 8.8.8.8:80", "proxied 203.0.113.2 8.8.8.8:80 to 203.0.113.2")
		eventually(t, n.client, "tcp 8.8.8.8:80", "proxied 192.168.7.2 8.8.8.8:80 to 192.168.7.2")
		check(t, nil, "udp 8.8.8.8:80 5", "proxied 203.0.113.2 8.8.8.8:80 5")
		if err := h.Close(); err != nil {
			t.Error(err)
		}
		checkClean(t)
	})
}

func TestFirewallReload(t *testing.T) {
	testEveryWay(t, func(t *testing.T) {
		n := newNetwork(t)
		h := startTestInbound(t, &Config{ForwardInterfaces: []string{"lan0"}})
		for _, chain := range []string{"", tproxyChain} { // without the second, the chain stays but is empty
			for _, command := range []string{"iptables", "ip6tables"} {
				for _, args := range [][]string{{"-F"}, {"-X", chain}} {
					if h.capture.tproxies == nil || args[len(args)-1] == "" {
						continue
					}
					if out, err := exec.Command(command, append([]string{"-w", "-t", tproxyTable}, args...)...).CombinedOutput(); err != nil {
						t.Fatalf("%s %v: %s", command, args, out)
					}
				}
			}
			h.capture.restoreTPROXY()
			check(t, n.client, "tcp 8.8.8.8:80", "proxied 192.168.7.2 8.8.8.8:80 to 192.168.7.2")
			check(t, n.client, "udp [2001:db8:8::8]:80 5", "proxied [fd00:7::2] [2001:db8:8::8]:80 5")
		}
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

// testEveryWay runs f in each way to run the inbound that the kernel has, which are all on a new one.
func testEveryWay(t *testing.T, f func(*testing.T)) {
	for i, v := range variants {
		for _, tcx := range []bool{true, false} {
			if tcx && i > 0 {
				continue // no kernel has the one but not the other
			}
			t.Run(fmt.Sprintf("linux=%s,tcx=%v", v.linux, tcx), func(t *testing.T) {
				t.Parallel()
				if !isolate(t) {
					return
				}
				if err := try(v, tcx); err != nil {
					if i == len(variants)-1 {
						t.Fatal("the last way has to do on every kernel: ", err)
					}
					t.Skip("not on this kernel: ", err)
				}
				variants, useTCX = []variant{v}, tcx
				f(t)
			})
		}
	}
}

func try(v variant, tcx bool) error {
	_ = rlimit.RemoveMemlock()
	c := &capture{ctx: context.Background()}
	if err := c.loadVariant(v, nil); err != nil {
		return err
	}
	defer c.collection.Close()
	if !tcx {
		return nil
	}
	l, err := link.AttachTCX(link.TCXOptions{Interface: loopbackIndex, Program: c.program(programTrackLocal, true), Attach: ebpf.AttachTCXIngress})
	if err != nil {
		return err
	}
	return l.Close()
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

// TestAndroid has the routes, rules and filters of Android.
func TestAndroid(t *testing.T) {
	testEveryWay(t, func(t *testing.T) {
		onAndroid = true
		newNetwork(t)
		const wifi, ims = 1003, 1004
		mask := uint32(0xffff)
		rule := func(table int, mark uint32) *netlink.Rule {
			r := netlink.NewRule()
			r.Family, r.Priority, r.Table, r.Mark, r.Mask, r.IifName = netlink.FAMILY_V4, 31000, table, mark, &mask, "lo"
			return r
		}
		everything := &net.IPNet{IP: net.IPv4zero.To4(), Mask: net.CIDRMask(0, 32)}
		index := func(name string) int {
			l, err := netlink.LinkByName(name)
			if err != nil {
				t.Fatal(err)
			}
			return l.Attrs().Index
		}
		if err := cmpErr(
			netlink.LinkAdd(&netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: "ims0"}, PeerName: "ims1"}),
			setUp("ims0", "10.99.0.1/24"),
			setUp("ims1"),
			netlink.RouteDel(&netlink.Route{Dst: everything, Gw: net.IPv4(203, 0, 113, 1)}),
			netlink.RouteDel(&netlink.Route{Dst: &net.IPNet{IP: net.IPv6zero, Mask: net.CIDRMask(0, 128)}, Gw: net.ParseIP("2001:db8:1::1")}),
			netlink.RouteAdd(&netlink.Route{Dst: everything, Gw: net.IPv4(203, 0, 113, 1), LinkIndex: index("wan0"), Table: wifi}),
			netlink.RouteAdd(&netlink.Route{Dst: everything, LinkIndex: index("ims0"), Table: ims}),
			netlink.RuleAdd(rule(wifi, 0)),
			netlink.RuleAdd(rule(ims, 0x65)),
		); err != nil {
			t.Fatal(err)
		}

		// as that of 464xlat, this one takes IPv4 packets from those after it
		drop, err := ebpf.NewProgram(&ebpf.ProgramSpec{
			Type: ebpf.SchedCLS, License: "MPL-2.0", Instructions: asm.Instructions{asm.Mov.Imm(asm.R0, 2), asm.Return()},
		})
		if err != nil {
			t.Fatal(err)
		}
		defer drop.Close()
		if err := cmpErr(
			netlink.QdiscAdd(&netlink.GenericQdisc{
				QdiscAttrs: netlink.QdiscAttrs{LinkIndex: index("wan0"), Handle: netlink.MakeHandle(0xffff, 0), Parent: netlink.HANDLE_CLSACT}, QdiscType: "clsact",
			}),
			netlink.FilterAdd(&netlink.BpfFilter{
				FilterAttrs: netlink.FilterAttrs{LinkIndex: index("wan0"), Parent: netlink.HANDLE_MIN_EGRESS, Handle: 1, Protocol: unix.ETH_P_IP, Priority: 4},
				Fd:          drop.FD(), Name: "clat", DirectAction: true,
			}),
		); err != nil {
			t.Fatal(err)
		}

		h := startTestInbound(t, &Config{LocalInterfaces: []string{AutoInterface}})
		check(t, nil, "tcp 8.8.8.8:80", "proxied 203.0.113.2 8.8.8.8:80 to 203.0.113.2")
		check(t, nil, "udp 8.8.8.8:80 5", "proxied 203.0.113.2 8.8.8.8:80 5")
		if hooks := h.capture.hooks; !hooks.has("wan0") || hooks.has("ims0") {
			t.Error("attached to wan0: ", hooks.has("wan0"), ", to ims0: ", hooks.has("ims0"))
		}

		// the default network changes, by its rule alone
		if err := cmpErr(netlink.RuleDel(rule(wifi, 0)), netlink.RuleAdd(rule(ims, 0))); err != nil {
			t.Fatal(err)
		}
		for range 50 {
			if hooks := h.capture.hooks; !hooks.has("wan0") && hooks.has("ims0") {
				return
			}
			time.Sleep(100 * time.Millisecond)
		}
		t.Error("the change of the default network was not followed")
	})
}

func TestChosenUsers(t *testing.T) {
	testEveryWay(t, func(t *testing.T) {
		newNetwork(t)
		startTestInbound(t, &Config{
			LocalInterfaces: []string{AutoInterface},
			IncludedUser:    []*UserRange{{From: 1000, To: 1999}, {From: 5000, To: 5000}},
			ExcludedUser:    []*UserRange{{From: 1500, To: 1500}},
			CaptureDns:      true,
		})
		const (
			direct  = "direct 203.0.113.2"
			proxied = "proxied 203.0.113.2 8.8.8.8:80"
		)
		for uid, taken := range map[int]bool{0: false, 999: false, 1000: true, 1499: true, 1500: false, 1501: true, 1999: true, 2000: false, 5000: true} {
			want := direct
			if taken {
				want = proxied
			}
			check(t, nil, fmt.Sprintf("as %d tcp 8.8.8.8:80", uid), want+" to 203.0.113.2")
			check(t, nil, fmt.Sprintf("as %d udp 8.8.8.8:80 5", uid), want+" 5")
		}
		check(t, nil, "as 1000 tcp [2001:db8:8::8]:80", "proxied [2001:db8:1::2] [2001:db8:8::8]:80 to 2001:db8:1::2")
		check(t, nil, "as 1500 tcp [2001:db8:8::8]:80", "direct 2001:db8:1::2 to 2001:db8:1::2")
		// a resolver asks for the apps, but one that is excluded is left alone altogether
		check(t, nil, "as 0 udp 10.8.8.8:53 5", "proxied 203.0.113.2 10.8.8.8:53 5")
		check(t, nil, "as 1500 udp 10.8.8.8:53 5", direct+" 5")
		// the port goes from one app to another
		check(t, nil, "as 1000 udpfrom 5555 8.8.8.8:80", proxied+" 5")
		check(t, nil, "as 1500 udpfrom 5555 8.8.8.8:80", direct+" 5")
		check(t, nil, "as 1000 udpfrom 5555 8.8.8.8:80", proxied+" 5")
	})
}

func TestChosenPorts(t *testing.T) {
	testEveryWay(t, func(t *testing.T) {
		n := newNetwork(t)
		startTestInbound(t, &Config{
			LocalInterfaces:   []string{AutoInterface},
			ForwardInterfaces: []string{"lan0"},
			ExcludedPort:      []*xnet.PortRange{{From: 0, To: 79}, {From: 81, To: 65535}},
			CaptureDns:        true,
		})
		check(t, nil, "tcp 8.8.8.8:80", "proxied 203.0.113.2 8.8.8.8:80 to 203.0.113.2")
		check(t, nil, "udp 8.8.8.8:80 5", "proxied 203.0.113.2 8.8.8.8:80 5")
		check(t, nil, "udp 10.8.8.8:53 5", "proxied 203.0.113.2 10.8.8.8:53 5")
		check(t, n.client, "tcp 8.8.8.8:80", "proxied 192.168.7.2 8.8.8.8:80 to 192.168.7.2")
		startTestServer(t, n.internet, "8.8.8.8:81 8.8.8.8:8443")
		for _, port := range []string{"81", "8443"} {
			check(t, nil, "tcp 8.8.8.8:"+port, "direct 203.0.113.2 to 203.0.113.2")
			check(t, nil, "udp 8.8.8.8:"+port+" 5", "direct 203.0.113.2 5")
			check(t, n.client, "tcp 8.8.8.8:"+port, "direct 192.168.7.2 to 192.168.7.2")
		}
	})
}

func TestChosenSources(t *testing.T) {
	const (
		direct4, direct6   = "direct 192.168.7.2 to 192.168.7.2", "direct fd00:7::2 to fd00:7::2"
		proxied4, proxied6 = "proxied 192.168.7.2 8.8.8.8:80 to 192.168.7.2", "proxied [fd00:7::2] [2001:db8:8::8]:80 to fd00:7::2"
	)
	testEveryWay(t, func(t *testing.T) {
		n := newNetwork(t)
		var mac string
		n.client.run(t, func() error {
			l, err := netlink.LinkByName("lan1")
			if err == nil {
				mac = l.Attrs().HardwareAddr.String()
			}
			return err
		})
		for _, c := range []struct {
			included, excluded []string
			want4, want6       string
		}{
			{nil, []string{"192.168.7.0/24"}, direct4, proxied6},
			{[]string{"192.168.7.2/32"}, nil, proxied4, direct6},
			{[]string{"0.0.0.0/0", "::/0"}, []string{mac}, direct4, direct6},
			{[]string{mac}, nil, proxied4, proxied6},
			{[]string{mac}, []string{"fd00:7::2/128"}, proxied4, direct6},
			{[]string{"02:00:00:00:00:01"}, nil, direct4, direct6},
		} {
			h := startTestInbound(t, &Config{
				LocalInterfaces: []string{AutoInterface}, ForwardInterfaces: []string{"lan0"}, IncludedSource: c.included, ExcludedSource: c.excluded,
			})
			check(t, n.client, "tcp 8.8.8.8:80", c.want4)
			check(t, n.client, "tcp [2001:db8:8::8]:80", c.want6)
			// that is about others only
			check(t, nil, "tcp 8.8.8.8:80", "proxied 203.0.113.2 8.8.8.8:80 to 203.0.113.2")
			if t.Failed() {
				t.Fatalf("with %+v", c)
			}
			if err := h.Close(); err != nil {
				t.Fatal(err)
			}
		}
	})
}

func TestProcess(t *testing.T) {
	testEveryWay(t, func(t *testing.T) {
		n := newNetwork(t)
		h := startTestInbound(t, &Config{LocalInterfaces: []string{AutoInterface}, ForwardInterfaces: []string{"lan0"}})
		type answer struct {
			pid        int
			name, path string
			found      bool
		}
		answers := make(chan answer, 1)
		record := func(source, destination xnet.Destination) {
			var a answer
			a.pid, a.name, a.path, a.found = h.capture.findProcess(source.Network.SystemString(), source.Address.IP().String(),
				uint16(source.Port), destination.Address.IP().String(), uint16(destination.Port))
			answers <- a
		}
		onDispatch.Store(&record)
		self, err := os.Executable()
		if err != nil {
			t.Fatal(err)
		}
		for _, args := range []string{"tcp 8.8.8.8:80", "udp 8.8.8.8:80 5", "tcp [2001:db8:8::8]:80", "udp [2001:db8:8::8]:80 5"} {
			cmd := exec.Command(os.Args[0])
			cmd.Env = append(os.Environ(), helperEnv+"="+args)
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("%s: %v: %s", args, err, out)
			}
			want := answer{cmd.ProcessState.Pid(), filepath.Base(self), self, true}
			if h.capture.markSockets {
				want = answer{} // the system is asked then
			} else if !h.capture.knowsPIDs {
				t.Error("does not know processes")
			}
			if got := <-answers; got != want {
				t.Errorf("%s: got %+v, want %+v", args, got, want)
			}
		}
		check(t, n.client, "tcp 8.8.8.8:80", "proxied 192.168.7.2 8.8.8.8:80 to 192.168.7.2")
		if got := <-answers; got.found {
			t.Errorf("another host: got %+v", got)
		}
	})
}

func TestAndroidApps(t *testing.T) {
	testEveryWay(t, func(t *testing.T) {
		onAndroid = true
		var mu sync.Mutex
		apps, state := map[string]uint32{"com.example.a": 10001, "com.example.b": 10002, "com.example.z": 10001}, "1"
		installedApps = func() (map[string]uint32, []uint32, error) {
			mu.Lock()
			defer mu.Unlock()
			return maps.Clone(apps), []uint32{0, 10}, nil
		}
		installedState = func() string {
			mu.Lock()
			defer mu.Unlock()
			return state
		}
		newNetwork(t)
		names := make(chan string, 1)
		h := startTestInbound(t, &Config{LocalInterfaces: []string{"wan0"}, IncludedPackage: []string{"com.example.a", "com.example.c"}})
		record := func(source, destination xnet.Destination) {
			_, name, _, _ := h.capture.findProcess("tcp", source.Address.IP().String(), uint16(source.Port), destination.Address.IP().String(), uint16(destination.Port))
			select {
			case names <- name:
			default:
			}
		}
		onDispatch.Store(&record)
		const direct, proxied = "direct 203.0.113.2 to 203.0.113.2", "proxied 203.0.113.2 8.8.8.8:80 to 203.0.113.2"
		check(t, nil, "as 10001 tcp 8.8.8.8:80", proxied)
		if name := <-names; name != "com.example.a" {
			t.Error("name: ", name)
		}
		check(t, nil, "as 1010001 tcp 8.8.8.8:80", proxied)
		check(t, nil, "as 10002 tcp 8.8.8.8:80", direct)
		check(t, nil, "as 10003 tcp 8.8.8.8:80", direct)

		// one is installed, another removed
		mu.Lock()
		apps, state = map[string]uint32{"com.example.b": 10002, "com.example.c": 10003}, "2"
		mu.Unlock()
		eventually(t, nil, "as 10003 tcp 8.8.8.8:80", proxied)
		check(t, nil, "as 10001 tcp 8.8.8.8:80", direct)
	})
}

func TestAndroidHotspot(t *testing.T) {
	const (
		direct, proxied   = "direct 192.168.7.2 to 192.168.7.2", "proxied 192.168.7.2 8.8.8.8:80 to 192.168.7.2"
		direct6, proxied6 = "direct fd00:7::2 to fd00:7::2", "proxied [fd00:7::2] [2001:db8:8::8]:80 to fd00:7::2"
		asksDNS           = "as 1052 udp 8.8.8.8:80 5"
	)
	testEveryWay(t, func(t *testing.T) {
		onAndroid = true
		n := newNetwork(t)
		for _, name := range []string{"ipv4/tcp_fwmark_accept", "ipv4/fwmark_reflect", "ipv6/fwmark_reflect"} {
			if err := os.WriteFile("/proc/sys/net/"+name, []byte("1"), 0o644); err != nil {
				t.Fatal(err)
			}
		}

		installedApps = func() (map[string]uint32, []uint32, error) {
			return map[string]uint32{"com.example.a": 10001}, []uint32{0}, nil
		}
		installedState = func() string { return "" }

		// off: neither the devices nor what is asked for them, but the rest
		h := startTestInbound(t, &Config{LocalInterfaces: []string{"wan0"}})
		check(t, nil, "udp 8.8.8.8:80 5", "proxied 203.0.113.2 8.8.8.8:80 5")
		check(t, nil, asksDNS, "direct 203.0.113.2 5")
		check(t, n.client, "tcp 8.8.8.8:80", direct)
		if err := h.Close(); err != nil {
			t.Fatal(err)
		}

		h = startTestInbound(t, &Config{LocalInterfaces: []string{"wan0"}, Hotspot: true, IncludedPackage: []string{"com.example.a"}})
		check(t, nil, "udp 8.8.8.8:80 5", "direct 203.0.113.2 5")
		check(t, nil, asksDNS, "proxied 203.0.113.2 8.8.8.8:80 5")
		check(t, n.client, "tcp 8.8.8.8:80", direct)

		// the hotspot is turned on
		const upstream = 1003
		wan, err := netlink.LinkByName("wan0")
		if err != nil {
			t.Fatal(err)
		}
		lan, err := netlink.LinkByName("lan0")
		if err != nil {
			t.Fatal(err)
		}
		var rules []*netlink.Rule
		for family, via := range map[int]*netlink.Route{
			netlink.FAMILY_V4: {Dst: &net.IPNet{IP: net.IPv4zero.To4(), Mask: net.CIDRMask(0, 32)}, Gw: net.IPv4(203, 0, 113, 1)},
			netlink.FAMILY_V6: {Dst: &net.IPNet{IP: net.IPv6zero, Mask: net.CIDRMask(0, 128)}, Gw: net.ParseIP("2001:db8:1::1")},
		} {
			via.LinkIndex, via.Table = wan.Attrs().Index, upstream
			rule := netlink.NewRule()
			rule.Family, rule.Priority, rule.Table, rule.IifName = family, 21000, upstream, "lan0"
			if err := cmpErr(netlink.RouteAdd(via), netlink.RuleAdd(rule)); err != nil {
				t.Fatal(err)
			}
			rules = append(rules, rule)
		}
		eventually(t, n.client, "tcp 8.8.8.8:80", proxied)
		check(t, n.client, "tcp [2001:db8:8::8]:80", proxied6)
		check(t, n.client, "udp 8.8.8.8:80 5", "proxied 192.168.7.2 8.8.8.8:80 5")

		// as those that forward past the network stack, these take the packets from the filters after them
		drop, err := ebpf.NewProgram(&ebpf.ProgramSpec{
			Type: ebpf.SchedCLS, License: "MPL-2.0", Instructions: asm.Instructions{asm.Mov.Imm(asm.R0, 2), asm.Return()},
		})
		if err != nil {
			t.Fatal(err)
		}
		defer drop.Close()
		qdisc := &netlink.GenericQdisc{
			QdiscAttrs: netlink.QdiscAttrs{LinkIndex: lan.Attrs().Index, Handle: netlink.MakeHandle(0xffff, 0), Parent: netlink.HANDLE_CLSACT}, QdiscType: "clsact",
		}
		if err := netlink.QdiscAdd(qdisc); err != nil && !errors.Is(err, unix.EEXIST) {
			t.Fatal(err)
		}
		var filters []netlink.Filter
		for priority, protocol := range map[uint16]uint16{2: unix.ETH_P_IPV6, 3: unix.ETH_P_IP} {
			filter := &netlink.BpfFilter{
				FilterAttrs: netlink.FilterAttrs{LinkIndex: lan.Attrs().Index, Parent: netlink.HANDLE_MIN_INGRESS, Handle: 1, Protocol: protocol, Priority: priority},
				Fd:          drop.FD(), Name: "tether", DirectAction: true,
			}
			if err := netlink.FilterAdd(filter); err != nil {
				t.Fatal(err)
			}
			filters = append(filters, filter)
		}
		check(t, n.client, "tcp 8.8.8.8:80", proxied)
		check(t, n.client, "tcp [2001:db8:8::8]:80", proxied6)
		check(t, n.client, "udp [2001:db8:8::8]:80 5", "proxied [fd00:7::2] [2001:db8:8::8]:80 5")
		for _, filter := range filters {
			if err := netlink.FilterDel(filter); err != nil {
				t.Fatal(err)
			}
		}

		// another network is shared: there is no rule for a moment, but the interface is still one of the hotspot
		local := netlink.NewRule()
		local.Family, local.Priority, local.Table, local.IifName, local.OifName = netlink.FAMILY_V4, 14000, 97, "lo", "lan0"
		if err := netlink.RuleAdd(local); err != nil {
			t.Fatal(err)
		}
		for _, rule := range rules {
			if err := netlink.RuleDel(rule); err != nil {
				t.Fatal(err)
			}
		}
		time.Sleep(500 * time.Millisecond)
		check(t, n.client, "tcp 8.8.8.8:80", proxied)

		// and off again
		if err := netlink.RuleDel(local); err != nil {
			t.Fatal(err)
		}
		eventually(t, n.client, "tcp 8.8.8.8:80", direct)
		check(t, n.client, "tcp [2001:db8:8::8]:80", direct6)
		if h.capture.hooks.has("lan0") {
			t.Error("still attached")
		}
	})
}

func TestAndroidTetheredInterfaces(t *testing.T) {
	zero, mask := uint32(0), uint32(0x10000)
	tethered, local := androidTetheredInterfaces([]netlink.Rule{
		{Priority: 10500, IifName: "lo", OifName: "wlan0", Table: 1030},
		{Priority: 14000, IifName: "lo", OifName: "wlan2", Table: 97},
		{Priority: 12000, IifName: "tun0", Table: 97},                  // out of a VPN
		{Priority: 9000, IifName: "tun1", Goto: 9002},                  // and out of the TUN inbound
		{Priority: 18000, IifName: "wlan2", Table: 1030},               // Android 9
		{Priority: 21000, IifName: "rndis0", Table: 1012, Mask: &zero}, // and later
		{Priority: 20000, Mask: &mask, Table: 97},
		{Priority: 31000, IifName: "lo", Mask: &mask, Table: 1030},
	})
	if want := map[string]struct{}{"wlan2": {}, "rndis0": {}}; !maps.Equal(tethered, want) {
		t.Errorf("got %v, want %v", tethered, want)
	}
	if want := map[string]struct{}{"wlan2": {}}; !maps.Equal(local, want) {
		t.Errorf("got %v, want %v", local, want)
	}
}

func TestHotspot(t *testing.T) {
	testEveryWay(t, func(t *testing.T) {
		n := newNetwork(t)
		lan, err := netlink.LinkByName("lan0")
		if err != nil {
			t.Fatal(err)
		}
		listAccessPoints = func() (map[int]struct{}, error) { return map[int]struct{}{lan.Attrs().Index: {}}, nil }
		startTestInbound(t, &Config{Hotspot: true, ExcludedSource: []string{"fd00:7::2/128"}})
		check(t, n.client, "tcp 8.8.8.8:80", "proxied 192.168.7.2 8.8.8.8:80 to 192.168.7.2")
		check(t, n.client, "udp 8.8.8.8:80 5", "proxied 192.168.7.2 8.8.8.8:80 5")
		check(t, n.client, "tcp [2001:db8:8::8]:80", "direct fd00:7::2 to fd00:7::2")
		check(t, nil, "tcp 8.8.8.8:80", "direct 203.0.113.2 to 203.0.113.2")

		// it becomes part of a bridge
		bridge := &netlink.Bridge{LinkAttrs: netlink.LinkAttrs{Name: "br0"}}
		address, err := netlink.ParseAddr("192.168.7.1/24")
		if err != nil {
			t.Fatal(err)
		}
		if err := cmpErr(netlink.LinkAdd(bridge), netlink.AddrDel(lan, address), netlink.LinkSetMaster(lan, bridge), setUp("br0", "192.168.7.1/24")); err != nil {
			t.Fatal(err)
		}
		eventually(t, n.client, "tcp 8.8.8.8:80", "proxied 192.168.7.2 8.8.8.8:80 to 192.168.7.2")
	})
}

func TestUserChoices(t *testing.T) {
	const last = 1<<32 - 1
	included := []androidapp.UIDRange{{From: 0, To: 9}, {From: 100, To: 200}, {From: 1000, To: last}}
	excluded := []androidapp.UIDRange{{From: 5, To: 5}, {From: 90, To: 110}, {From: 150, To: 160}, {From: 200, To: 300}, {From: last, To: last}}
	in := func(ranges []androidapp.UIDRange, uid uint32) bool {
		return slices.ContainsFunc(ranges, func(r androidapp.UIDRange) bool { return r.From <= uid && uid <= r.To })
	}
	uids := []uint32{999, 1000, 1001, 1 << 31, 1<<31 - 1, last - 1, last}
	for uid := range uint32(400) {
		uids = append(uids, uid)
	}
	choices := userChoices(slices.Clone(included), slices.Clone(excluded))
	for _, uid := range uids {
		var got uint8
		longest := -1
		for key, choice := range choices {
			if shift := 32 - key.PrefixLen; uint64(binary.BigEndian.Uint32(key.UID[:]))>>shift == uint64(uid)>>shift && int(key.PrefixLen) > longest {
				got, longest = choice, int(key.PrefixLen)
			}
		}
		want := uint8(0)
		if in(excluded, uid) {
			want = choiceExcluded
		} else if in(included, uid) {
			want = choiceIncluded
		}
		if got != want {
			t.Errorf("%d: got %d, want %d", uid, got, want)
		}
	}
	all := userKeys(androidapp.UIDRange{From: 0, To: last})
	if len(all) != 1 || all[0] != (userKey{}) {
		t.Error("everyone: ", all)
	}
}

func TestValueWithout(t *testing.T) {
	key := func(prefix string) addressKey { return newAddressKey(netip.MustParsePrefix(prefix)) }
	others := map[addressKey]uint8{key("127.0.0.0/8"): 1, key("127.1.0.0/16"): 2, key("2001:db8::/32"): 3, key("127.1.2.3/32"): 4}
	for prefix, want := range map[string]uint8{
		"127.1.2.3/32": 2, "127.1.2.4/32": 2, "127.2.0.0/16": 1, "127.0.0.0/7": 0, "8.8.8.8/32": 0, "2001:db8::1/128": 3, "::/0": 0,
	} {
		if got := valueWithout(key(prefix), others); got != want {
			t.Errorf("%s: got %d, want %d", prefix, got, want)
		}
	}
}

func TestAndroidDefaultTables(t *testing.T) {
	mask := func(m uint32) *uint32 { return &m }
	got := androidDefaultTables([]netlink.Rule{
		{Priority: 0, Table: unix.RT_TABLE_LOCAL},
		{Priority: 10000, Mark: 0xc0000, Mask: mask(0xd0000), Table: 99},
		{Priority: 13000, Mask: mask(0x20000), IifName: "lo", UIDRange: netlink.NewRuleUIDRange(0, 99999), Table: 1050},
		{Priority: 14000, OifName: "rmnet_data1", Table: 1005},
		{Priority: 16000, Mark: 0x10065, Mask: mask(0x1ffff), IifName: "lo", Table: 1005},
		{Priority: 21000, IifName: "ap0", Table: 1003},
		{Priority: 31000, Mask: mask(0xffff), IifName: "lo", Table: 1003},
		{Priority: 32000},
	})
	if !maps.Equal(got, map[int]struct{}{1003: {}, 1050: {}}) {
		t.Error(got)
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
