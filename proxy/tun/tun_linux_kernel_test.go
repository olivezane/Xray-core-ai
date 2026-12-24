//go:build linux && !android

package tun

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	gonet "net"
	"net/netip"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"github.com/vishvananda/netlink"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
	"golang.org/x/sys/unix"
)

// The tests here open real tuns, in a network namespace of their own:
//
//	lan0 192.168.7.1/24 --- this host --- wan0 203.0.113.2/24, with the default routes
//
// Users other than root take a user namespace with the IDs that /etc/subuid gives them, where they are root.

const (
	kernelTestEnv = "XRAY_TUN_TEST_NAMESPACE"
	kernelAppEnv  = "XRAY_TUN_TEST_APP"
)

func TestMain(m *testing.M) {
	if args := strings.Fields(os.Getenv(kernelAppEnv)); len(args) == 2 {
		os.Exit(kernelApp(args[0], args[1]))
	}
	os.Exit(m.Run())
}

// kernelApp is an app of the user uid that connects to address and prints what it is sent
func kernelApp(uid, address string) int {
	id, err := strconv.Atoi(uid)
	if err == nil {
		err = syscall.Setuid(id)
	}
	if err != nil {
		fmt.Println(err)
		return 1
	}
	conn, err := gonet.DialTimeout("tcp", address, time.Second)
	if err != nil {
		fmt.Println(err)
		return 1
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(time.Second))
	b, _ := io.ReadAll(conn)
	fmt.Print(string(b))
	return 0
}

// inNamespace runs the test again in a namespace with the interfaces above, and reports whether this is that run
func inNamespace(t *testing.T) bool {
	t.Helper()
	if os.Getenv(kernelTestEnv) == "" {
		args := []string{"--net", "--mount"}
		if os.Getuid() != 0 {
			args = append(args, "--map-root-user", "--map-auto")
		}
		if out, err := exec.Command("unshare", append(args, "sh", "-c", "ip link set lo up && test -r /dev/net/tun")...).CombinedOutput(); err != nil {
			t.Skipf("no namespace to test in: %v: %s", err, out)
		}
		cmd := exec.Command("unshare", append(args, os.Args[0], "-test.run=^"+t.Name()+"$", "-test.v")...)
		cmd.Env = append(os.Environ(), kernelTestEnv+"=1")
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
	for _, args := range []string{
		"link set lo up",
		"link add wan0 type dummy", "addr add 203.0.113.2/24 dev wan0", "addr add 2001:db8::2/64 dev wan0 nodad", "link set wan0 up",
		"link add lan0 type dummy", "addr add 192.168.7.1/24 dev lan0", "addr add fd07::1/64 dev lan0 nodad", "link set lan0 up",
		"route add default via 203.0.113.1", "-6 route add default via 2001:db8::1",
	} {
		run(t, "ip", strings.Fields(args)...)
	}
	for _, path := range []string{"ipv4/ip_forward", "ipv6/conf/all/forwarding"} {
		if err := os.WriteFile("/proc/sys/net/"+path, []byte("1"), 0); err != nil {
			t.Fatal(err)
		}
	}
	return true
}

func run(t *testing.T, name string, args ...string) string {
	t.Helper()
	out, err := exec.Command(name, args...).CombinedOutput()
	if err != nil {
		t.Fatalf("%s %s: %v: %s", name, strings.Join(args, " "), err, out)
	}
	return string(out)
}

func ipRules(t *testing.T) string {
	return run(t, "ip", "rule") + run(t, "ip", "-6", "rule")
}

func startTun(t *testing.T, config *Config) *LinuxTun {
	t.Helper()
	tun, err := NewTun(config)
	if err != nil {
		t.Fatal(err)
	}
	if err := tun.Start(); err != nil {
		tun.Close()
		t.Fatal(err)
	}
	return tun.(*LinuxTun)
}

func ports(from, to uint32) []*net.PortRange {
	return []*net.PortRange{{From: from, To: to}}
}

func TestKernelSelection(t *testing.T) {
	if !inNamespace(t) {
		return
	}
	before := ipRules(t)
	const (
		alice, bob = "198.51.100.1 uid 1000", "198.51.100.1 uid 1001"
		alice6     = "2001:db8:1::1 uid 1000"
		lan        = "198.51.100.1 from 192.168.7.2 iif lan0"
		other      = "198.51.100.1 from 192.168.7.3 iif lan0"
		lan6       = "2001:db8:1::1 from fd07::2 iif lan0"
	)
	for _, test := range []struct {
		name   string
		config *Config
		// what goes into the TUN, and what goes where it went without it
		taken, left []string
	}{
		{
			name:   "nothing chosen",
			config: &Config{},
			taken:  []string{alice, bob, alice6, lan, other, lan6},
			left:   []string{"192.168.7.9 uid 1000", "fd07::9 uid 1000"},
		},
		{
			name:   "include user",
			config: &Config{AutoSystemIncludeUser: []*UserRange{{From: 1000, To: 1000}}},
			taken:  []string{alice, alice6},
			// the local network is no part of what the TUN takes, as without a choice
			left: []string{bob, "198.51.100.1 uid 0", lan, lan6, "192.168.7.9 uid 1000", "fd07::9 uid 1000"},
		},
		{
			name:   "include root, but not what is forwarded",
			config: &Config{AutoSystemIncludeUser: []*UserRange{{From: 0, To: 0}}},
			taken:  []string{"198.51.100.1 uid 0"},
			left:   []string{alice, lan, lan6},
		},
		{
			name:   "exclude user",
			config: &Config{AutoSystemExcludeUser: []*UserRange{{From: 0, To: 1000}}},
			taken:  []string{bob, lan, lan6},
			left:   []string{alice, alice6, "198.51.100.1 uid 0"},
		},
		{
			name: "include and exclude user",
			config: &Config{
				AutoSystemIncludeUser: []*UserRange{{From: 1000, To: 1999}},
				AutoSystemExcludeUser: []*UserRange{{From: 1001, To: 1001}},
			},
			taken: []string{alice, "198.51.100.1 uid 1999"},
			left:  []string{bob, "198.51.100.1 uid 2000"},
		},
		{
			name:   "include interface",
			config: &Config{AutoSystemIncludeInterface: []string{"lan0"}},
			taken:  []string{lan, other, lan6},
			left:   []string{alice, bob, alice6},
		},
		{
			name:   "exclude interface",
			config: &Config{AutoSystemExcludeInterface: []string{"lan0"}},
			taken:  []string{alice, bob, alice6},
			left:   []string{lan, other, lan6},
		},
		{
			name:   "this host as an interface",
			config: &Config{AutoSystemExcludeInterface: []string{"lo"}},
			taken:  []string{lan, lan6},
			left:   []string{alice, alice6},
		},
		{
			name:   "include source of one family",
			config: &Config{AutoSystemIncludeSource: []string{"192.168.7.2/32"}},
			taken:  []string{lan},
			left:   []string{other, lan6, alice, alice6},
		},
		{
			name: "either of what is included",
			config: &Config{
				AutoSystemIncludeUser:   []*UserRange{{From: 1000, To: 1000}},
				AutoSystemIncludeSource: []string{"192.168.7.2/32", "::/0"},
			},
			taken: []string{alice, lan, lan6},
			left:  []string{bob, other},
		},
		{
			name: "exclude source, listed twice",
			config: &Config{
				AutoSystemIncludeInterface: []string{"lan0", "lan0"},
				AutoSystemExcludeSource:    []string{"192.168.7.2/32", "192.168.7.2/32", "fd07::/64"},
			},
			taken: []string{other},
			left:  []string{lan, lan6},
		},
		{
			name:   "exclude port",
			config: &Config{AutoSystemExcludePort: ports(6000, 6010)},
			taken:  []string{alice, alice + " ipproto tcp dport 5999", alice + " ipproto udp sport 6000 dport 53"},
			left:   []string{alice + " ipproto tcp dport 6000", alice6 + " ipproto udp dport 6010", lan + " ipproto udp dport 6005 sport 1"},
		},
		{
			name:   "exclude source port",
			config: &Config{AutoSystemExcludeSourcePort: ports(22, 22)},
			taken:  []string{alice + " ipproto tcp dport 22"},
			left:   []string{alice + " ipproto tcp sport 22", alice6 + " ipproto tcp sport 22"},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			config := test.config
			config.Name, config.MTU = "xray0", 1500
			config.Gateway = []string{"10.7.0.1/30", "fd70::1/126"}
			config.AutoSystemRoutingTable = []string{"0.0.0.0/0", "::/0"}
			tun := startTun(t, config)
			defer tun.Close()
			for _, list := range []struct {
				queries []string
				want    bool
			}{{test.taken, true}, {test.left, false}} {
				for _, query := range list.queries {
					out := run(t, "ip", append([]string{"route", "get"}, strings.Fields(query)...)...)
					if got := strings.Contains(out, "dev xray0"); got != list.want {
						t.Errorf("%s: into the TUN = %v, want %v: %s", query, got, list.want, out)
					}
				}
			}
			// what Xray itself binds to the interface to the internet gets there
			if out := run(t, "ip", "route", "get", "198.51.100.1", "uid", "1000", "oif", "wan0"); !strings.Contains(out, "dev wan0") {
				t.Error("bound to wan0: ", out)
			}
			tun.Close()
			if after := ipRules(t); after != before {
				t.Errorf("rules after Close:\n%s", after)
			}
		})
	}
}

// Without a choice the routes go into the main table, unless the ones there would win over them.
func TestKernelMainTable(t *testing.T) {
	if !inNamespace(t) {
		return
	}
	config := &Config{Name: "xray0", MTU: 1500, Gateway: []string{"10.7.0.1/30", "fd70::1/126"}, AutoSystemRoutingTable: []string{"0.0.0.0/0", "::/0"}}
	run(t, "ip", "route", "del", "default")
	for _, metric := range []string{"100", "0"} {
		run(t, "ip", "route", "add", "default", "via", "203.0.113.1", "metric", metric)
		tun := startTun(t, config)
		if ownTable := tun.systemRoutes[0].Table == linuxRouteTable; ownTable != (metric == "0") || ownTable != (len(tun.systemRules) > 0) {
			t.Errorf("metric %s: a table of its own = %v, with %d rules", metric, ownTable, len(tun.systemRules))
		}
		for _, address := range []string{"198.51.100.1", "2001:db8:1::1"} {
			if out := run(t, "ip", "route", "get", address); !strings.Contains(out, "dev xray0") {
				t.Errorf("metric %s: %s is not routed into the TUN: %s", metric, address, out)
			}
		}
		tun.Close()
	}
}

// A TUN that nobody asked to choose starts without the table if it cannot have that, with its routes in the main one
func TestKernelMainTableFallback(t *testing.T) {
	if !inNamespace(t) {
		return
	}
	run(t, "ip", "route", "add", "10.9.0.0/16", "via", "192.168.7.254")
	first := startTun(t, &Config{Name: "xray0", MTU: 1500, AutoSystemRoutingTable: []string{"0.0.0.0/0"}})
	defer first.Close()
	before := ipRules(t)
	second := startTun(t, &Config{Name: "xray1", MTU: 1500, AutoSystemRoutingTable: []string{"10.9.0.0/16", "10.8.0.0/16"}})
	if after := ipRules(t); after != before {
		t.Errorf("the second TUN changed the rules:\n%s", after)
	}
	for address, device := range map[string]string{"198.51.100.1": "xray0", "10.8.0.1": "xray1", "10.9.0.1": "lan0"} {
		if out := run(t, "ip", "route", "get", address); !strings.Contains(out, "dev "+device) {
			t.Errorf("%s: want %s: %s", address, device, out)
		}
	}
	second.Close()
	if out := run(t, "ip", "route", "get", "198.51.100.1"); !strings.Contains(out, "dev xray0") {
		t.Error("the first TUN lost its routes: ", out)
	}
}

// The default queueing discipline does not split what the TUN takes as it is.
func TestKernelQdisc(t *testing.T) {
	if !inNamespace(t) {
		return
	}
	tun := startTun(t, &Config{Name: "xray0", MTU: 1500})
	defer tun.Close()
	if out := run(t, "tc", "qdisc", "show", "dev", "xray0"); tun.Segments() && strings.Contains(out, "cake") {
		t.Error(out)
	}
}

// A route of the main table that is longer than those of the TUN stays ahead of them, a shorter one does not.
func TestKernelSelectionRoutes(t *testing.T) {
	if !inNamespace(t) {
		return
	}
	run(t, "ip", "route", "add", "10.0.0.0/8", "via", "192.168.7.254")
	run(t, "ip", "route", "add", "10.1.2.0/24", "via", "192.168.7.254")
	tun := startTun(t, &Config{
		Name: "xray0", MTU: 1500, AutoSystemRoutingTable: []string{"10.1.0.0/16"},
		AutoSystemIncludeUser: []*UserRange{{From: 1000, To: 1000}},
	})
	defer tun.Close()
	for address, device := range map[string]string{"10.1.1.1": "xray0", "10.1.2.1": "lan0", "10.2.0.1": "lan0", "198.51.100.1": "wan0"} {
		if out := run(t, "ip", "route", "get", address, "uid", "1000"); !strings.Contains(out, "dev "+device) {
			t.Errorf("%s: want %s: %s", address, device, out)
		}
	}
	if out := run(t, "ip", "-6", "rule"); strings.Contains(out, strconv.Itoa(linuxRuleEnd)) {
		t.Error("rules for a family without routes: ", out)
	}
}

// What a killed TUN left behind is removed, what somebody else has at the same priorities stays, and a second TUN does
// not take the table of one that runs.
func TestKernelSelectionStale(t *testing.T) {
	if !inNamespace(t) {
		return
	}
	run(t, "ip", "rule", "add", "from", "192.0.2.1", "lookup", "100", "priority", strconv.Itoa(linuxRuleInclude))
	before := ipRules(t)
	config := &Config{
		Name: "xray0", MTU: 1500, AutoSystemRoutingTable: []string{"0.0.0.0/0", "::/0"},
		AutoSystemIncludeUser: []*UserRange{{From: 1000, To: 1000}}, AutoSystemExcludePort: ports(22, 22),
	}
	killed := startTun(t, config)
	during := ipRules(t)

	second := &Config{Name: "xray1", MTU: 1500, AutoSystemRoutingTable: []string{"0.0.0.0/0"}, AutoSystemExcludePort: ports(22, 22)}
	tun, err := NewTun(second)
	if err != nil {
		t.Fatal(err)
	}
	if err := tun.Start(); err == nil || !strings.Contains(err.Error(), "in use") {
		t.Fatal("started a second TUN with a choice, error: ", err)
	}
	tun.Close()
	if after := ipRules(t); after != during {
		t.Fatalf("the second TUN changed the rules:\n%s", after)
	}

	// all that a process leaves when it is killed: the interface goes with its files
	killed.closeFile()
	for _, q := range killed.queues {
		q.closeFile()
	}
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		if _, err := netlink.LinkByName("xray0"); err != nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the interface is still there")
		}
	}
	config.AutoSystemExcludePort = ports(23, 23)
	tun = startTun(t, config)
	if after := ipRules(t); strings.Contains(after, "dport 22") || !strings.Contains(after, "dport 23") || strings.Count(after, "\n") != strings.Count(during, "\n") {
		t.Errorf("rules of the next TUN:\n%s", after)
	}
	tun.Close()
	if after := ipRules(t); after != before {
		t.Errorf("rules after Close:\n%s", after)
	}
}

type answering struct{}

func (answering) HandleConnection(conn net.Conn, destination net.Destination) {
	defer conn.Close()
	conn.Write([]byte("proxied " + destination.NetAddr()))
}

// An app of the user that is chosen gets its answers through the TUN, with a strict rp_filter too. Others do not
func TestKernelSelectionApps(t *testing.T) {
	if !inNamespace(t) {
		return
	}
	// for all interfaces, and for those that are added
	for _, name := range []string{"all", "default"} {
		if err := os.WriteFile("/proc/sys/net/ipv4/conf/"+name+"/rp_filter", []byte("1"), 0); err != nil {
			t.Fatal(err)
		}
	}
	config := &Config{
		Name: "xray0", MTU: 1500, Gateway: []string{"10.7.0.1/30", "fd70::1/126"}, AutoSystemRoutingTable: []string{"0.0.0.0/0", "::/0"},
		AutoSystemIncludeUser: []*UserRange{{From: 1000, To: 1000}},
	}
	tun, err := NewTun(config)
	if err != nil {
		t.Fatal(err)
	}
	defer tun.Close()
	stack, err := NewStack(context.Background(), StackOptions{Tun: tun, MTU: config.MTU}, answering{})
	if err != nil {
		t.Fatal(err)
	}
	defer stack.Close()
	if err := stack.Start(); err != nil {
		t.Fatal(err)
	}
	if err := tun.Start(); err != nil {
		t.Fatal(err)
	}
	exe, err := os.ReadFile("/proc/self/exe")
	if err != nil {
		t.Fatal(err)
	}
	// where other users can run it
	dir, err := os.MkdirTemp("/tmp", "xray-tun-test")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	path := dir + "/app"
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, exe, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, address := range []string{"198.51.100.1:80", "[2001:db8:1::1]:80"} {
		for _, uid := range []string{"1000", "1001"} {
			cmd := exec.Command(path)
			cmd.Env = append(os.Environ(), kernelAppEnv+"="+uid+" "+address)
			out, _ := cmd.CombinedOutput()
			if got, want := string(out) == "proxied "+address, uid == "1000"; got != want {
				t.Errorf("user %s to %s: through the TUN = %v, want %v: %s", uid, address, got, want, out)
			}
		}
	}
}

type handlerFunc func(conn net.Conn, destination net.Destination)

func (f handlerFunc) HandleConnection(conn net.Conn, destination net.Destination) {
	f(conn, destination)
}

type segmentedQueue interface {
	queue
	segmenter
}

// countedReads counts the packets that have several datagrams
type countedReads struct {
	segmentedQueue
	packets *atomic.Int32
}

func (c countedReads) ReadParts(parts [][]byte) (int, int, error) {
	n, datagram, err := c.segmentedQueue.ReadParts(parts)
	if datagram != 0 {
		c.packets.Add(1)
	}
	return n, datagram, err
}

// The datagrams that an app sends at once come in one packet, and are told apart again
func TestKernelUDPSegments(t *testing.T) {
	if !inNamespace(t) {
		return
	}
	tun := startTun(t, &Config{Name: "xray0", MTU: 1500, Gateway: []string{"10.7.0.1/30", "fd70::1/126"}})
	defer tun.Close()
	if !tun.Segments() {
		t.Skip("no virtio_net_hdr")
	}
	if unix.IoctlSetInt(tun.fd, unix.TUNSETOFFLOAD, unix.TUN_F_CSUM|unix.TUN_F_TSO4|unix.TUN_F_TSO6|unix.TUN_F_USO4|unix.TUN_F_USO6) != nil {
		t.Skip("the kernel has no UDP segmentation offload for tuns, which needs Linux 6.2")
	}
	conns := make(chan net.Conn, 4)
	s, err := NewStack(context.Background(), StackOptions{Tun: tun, MTU: 1500}, handlerFunc(func(conn net.Conn, _ net.Destination) { conns <- conn }))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	// the first packet of a flow comes on any of the queues
	var packets atomic.Int32
	for i, q := range s.(*stack).queues {
		s.(*stack).queues[i] = countedReads{q.(segmentedQueue), &packets}
	}
	s.Start()

	const size, count = 1200, 40
	payload := make([]byte, size*count-100) // the last one is shorter
	for i := range payload {
		payload[i] = byte(i / size)
	}
	for _, address := range []string{"10.7.0.2:443", "[fd70::2]:443"} {
		app, err := gonet.Dial("udp", address)
		if err != nil {
			t.Fatal(err)
		}
		defer app.Close()
		control := make([]byte, unix.CmsgSpace(2))
		h := (*unix.Cmsghdr)(unsafe.Pointer(&control[0]))
		h.Level, h.Type = unix.IPPROTO_UDP, unix.UDP_SEGMENT
		h.SetLen(unix.CmsgLen(2))
		binary.NativeEndian.PutUint16(control[unix.CmsgLen(0):], size)
		if _, _, err := app.(*gonet.UDPConn).WriteMsgUDP(payload, control, nil); err != nil {
			t.Fatal(err)
		}
		var conn net.Conn
		select {
		case conn = <-conns:
		case <-time.After(5 * time.Second):
			t.Fatal("no packet from ", address)
		}
		for i := range count {
			mb, err := conn.(buf.Reader).ReadMultiBuffer()
			want := payload[i*size : min((i+1)*size, len(payload))]
			if err != nil || len(mb) != 1 || !bytes.Equal(mb[0].Bytes(), want) || mb[0].UDP.NetAddr() != address {
				t.Fatal("datagram ", i, " of ", mb.Len(), " bytes, want ", len(want), ", error: ", err)
			}
			buf.ReleaseMulti(mb)
		}
		conn.Close()
	}
	if n := packets.Load(); n != 2 {
		t.Error(n, " packets with several datagrams were read, want 2")
	}
}

// echoing ends every connection at once, and sends echo requests out by an interface
type echoing struct {
	handlerFunc
	echoForwarder
}

func (e *echoing) HandleEcho(source, destination netip.Addr, message []byte, reply func(message []byte)) bool {
	return e.handle(source, destination, message, reply)
}

// An app is told that its packets get nowhere, and its echo requests are answered by who they are for, if by anybody
func TestKernelICMP(t *testing.T) {
	if !inNamespace(t) {
		return
	}
	run(t, "mount", "-t", "tmpfs", "none", "/run")
	run(t, "ip", "netns", "add", "internet")
	for _, args := range []string{
		"link add wan1 type veth peer name eth0 netns internet", "link set wan1 up",
		"addr add 203.0.114.2/24 dev wan1", "addr add 2001:db8:2::2/64 dev wan1 nodad",
		"-n internet link set lo up", "-n internet link set eth0 up",
		"-n internet addr add 203.0.114.1/24 dev eth0", "-n internet addr add 2001:db8:2::1/64 dev eth0 nodad",
		"-n internet addr add 198.51.100.1/32 dev lo", "-n internet addr add 2001:db8:1::1/128 dev lo nodad",
		"route add 198.51.100.0/24 via 203.0.114.1", "-6 route add 2001:db8:1::/64 via 2001:db8:2::1",
	} {
		run(t, "ip", strings.Fields(args)...)
	}
	config := &Config{
		Name: "xray0", MTU: 1500, Gateway: []string{"10.7.0.1/30", "fd70::1/126"},
		// longer than the routes above, which are for what is bound to wan1
		AutoSystemRoutingTable: []string{"198.51.100.0/28", "2001:db8:1::/112"},
	}
	tun, err := NewTun(config)
	if err != nil {
		t.Fatal(err)
	}
	defer tun.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	handler := &echoing{
		handlerFunc: func(conn net.Conn, _ net.Destination) { conn.Close() },
		echoForwarder: echoForwarder{ctx: ctx, idle: echoIdle, decide: func(_, destination netip.Addr) echoWay {
			return echoWay{destination: destination, sockopt: &internet.SocketConfig{Interface: "wan1"}}
		}},
	}
	stack, err := NewStack(ctx, StackOptions{Tun: tun, MTU: config.MTU}, handler)
	if err != nil {
		t.Fatal(err)
	}
	defer stack.Close()
	if err := stack.Start(); err != nil {
		t.Fatal(err)
	}
	if err := tun.Start(); err != nil {
		t.Fatal(err)
	}

	for _, address := range []string{"198.51.100.1", "2001:db8:1::1"} {
		app, err := gonet.Dial("udp", gonet.JoinHostPort(address, "443"))
		if err != nil {
			t.Fatal(err)
		}
		defer app.Close()
		app.Write([]byte("hello"))
		app.SetReadDeadline(time.Now().Add(5 * time.Second))
		if _, err := app.Read(make([]byte, 10)); !errors.Is(err, syscall.ECONNREFUSED) {
			t.Errorf("%s: read from a flow that ended: %v", address, err)
		}
	}

	for address, answers := range map[string]bool{"198.51.100.1": true, "198.51.100.7": false, "2001:db8:1::1": true, "2001:db8:1::7": false} {
		app, err := internet.DialEcho(ctx, netip.Addr{}, netip.MustParseAddr(address), nil)
		if err != nil {
			t.Fatal(err)
		}
		defer app.Close()
		wait := 5 * time.Second
		if !answers {
			wait = 300 * time.Millisecond
		}
		// the last one takes several packets
		for sequence, size := range []int{8, 1000, 4000} {
			request := append(make([]byte, 8), bytes.Repeat([]byte{byte(sequence + 1)}, size)...)
			if err := app.Write(request); err != nil {
				t.Fatal(err)
			}
			app.SetReadDeadline(time.Now().Add(wait))
			reply, err := app.Read(make([]byte, 8192))
			if (err == nil) != answers || answers && !bytes.Equal(reply[8:], request[8:]) {
				t.Errorf("%s: reply to %d bytes: %d, %v", address, size, len(reply), err)
			}
		}
	}
	handler.mu.Lock()
	defer handler.mu.Unlock()
	if len(handler.flows) != 4 {
		t.Error(len(handler.flows), " flows, want one for every address")
	}
}
