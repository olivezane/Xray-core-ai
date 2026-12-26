package ebpf

import (
	"context"
	goerrors "errors"
	"math/bits"
	"os"
	"runtime"
	"strconv"
	"syscall"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
	"golang.org/x/sys/unix"
)

// The slots of the listeners map, see socket_index in capture.c.
const (
	slotTCP4 = iota
	slotTCP6
	slotUDP4
	slotUDP6
	slotsUDP = 2 // from one UDP socket to the next of the same IP version
)

// maxUDPSockets is MAX_UDP_SOCKETS of capture.c.
const maxUDPSockets = 16

// countUDPSockets returns how many UDP sockets there should be per IP version, a power of two. Several take the datagrams
// on several CPUs, but only steer can share those out.
func (c *capture) countUDPSockets() int {
	if c.collection.Programs[programSteer] == nil {
		return 1
	}
	return 1 << (bits.Len(uint(min(runtime.GOMAXPROCS(0), maxUDPSockets))) - 1)
}

// capture is the kernel side of a running inbound. Everything of it that takes traffic goes away with the process,
// even if that is killed. The ip rules and routes stay behind then, but concern no packet, and the next start
// removes them.
type capture struct {
	ctx    context.Context
	config *Config
	// collection has the programs and maps, which are not the same on every kernel, see variants
	collection *ebpf.Collection
	tcp        []*net.TCPListener
	udp        []*net.UDPConn
	replies    *replySockets
	hooks      *hooks

	unreachable *unreachable

	tproxies []*tproxy // if the kernel is without steer

	// owner is what the programs know the sockets of this process by. markSockets is whether they have to be told
	// which those are, see recognizeOwnSockets.
	owner       uint32
	markSockets bool

	udpSockets int // per IP version; the runtime may change GOMAXPROCS later, this has to stay

	users     map[userKey]uint8 // what the map of users has
	knowsPIDs bool              // whether the kernel side knows the processes of sockets as this process does
	packages  packageNames

	// closers undo what was set up, in reverse order
	closers []func() error
}

func startCapture(ctx context.Context, config *Config) (_ *capture, err error) {
	c := &capture{users: make(map[userKey]uint8), ctx: ctx, config: config}
	defer func() {
		if err != nil {
			_ = c.Close()
		}
	}()

	if err := c.lock(); err != nil {
		return nil, err
	}
	if err := c.load(); err != nil {
		return nil, err
	}
	c.udpSockets = c.countUDPSockets()
	if err := c.selectUsers(); err != nil {
		return nil, err
	}
	if err := c.recognizeOwnSockets(); err != nil {
		return nil, err
	}
	c.answerProcessLookups()
	ipv6, err := c.route()
	if err != nil {
		return nil, err
	}
	if err := c.listen(ipv6); err != nil {
		return nil, err
	}
	if steer := c.collection.Programs[programSteer]; steer != nil {
		err = c.attachSteer(steer)
	} else {
		ipv6, err = c.startTPROXY(ipv6)
	}
	if err != nil {
		return nil, err
	}
	if err := c.updateSettings(ipv6); err != nil {
		return nil, err
	}

	c.replies = newReplySockets(c.ownConn)
	c.onClose(c.replies.Close)
	c.unreachable = newUnreachable(ctx, ipv6)
	c.onClose(c.unreachable.Close)

	c.hooks = newHooks(c)
	c.onClose(c.hooks.Close)
	if err := c.hooks.Start(); err != nil {
		return nil, err
	}
	if onAndroid && len(config.LocalInterfaces) > 0 {
		errors.LogInfo(ctx, "[ebpf] Android resolves domains in a process of its own, whose queries are captured: if a proxy server is given by its domain, "+
			"have the DNS of Xray resolve that, see README.md of proxy/ebpf")
	}
	return c, nil
}

// attachSteer has the kernel ask steer for the sockets of captured packets.
func (c *capture) attachSteer(steer *ebpf.Program) error {
	// of this thread, where the sockets are: the main thread, which self stands for, may be in another
	ns, err := os.Open("/proc/thread-self/ns/net")
	if err != nil {
		return err
	}
	defer ns.Close()
	l, err := link.AttachNetNs(int(ns.Fd()), steer)
	if err != nil {
		return errors.New("failed to attach the socket lookup program").Base(err)
	}
	c.onClose(l.Close)
	return nil
}

func (c *capture) onClose(f func() error) { c.closers = append(c.closers, f) }

// Close gives the traffic back.
func (c *capture) Close() error {
	var errs []error
	for i := len(c.closers) - 1; i >= 0; i-- {
		errs = append(errs, c.closers[i]())
	}
	c.closers = nil
	return errors.Combine(errs...)
}

// lock makes sure that there is one eBPF inbound in this network namespace: two would take the traffic of each
// other. The name goes away with the process.
func (c *capture) lock() error {
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: "@xray-ebpf-inbound", Net: "unix"})
	if goerrors.Is(err, unix.EADDRINUSE) {
		return errors.New("another eBPF inbound is running in this network namespace")
	}
	if err != nil {
		return errors.New("failed to lock the network namespace").Base(err)
	}
	c.onClose(l.Close)
	return nil
}

// recognizeOwnSockets makes the programs tell the sockets of this process, whose traffic they must not take: it
// would go around in circles.
func (c *capture) recognizeOwnSockets() error {
	owner, err := c.watchSocketCreation()
	if err != nil {
		// Before Linux 5.9, without a cgroup v2 to watch, or on Android, where the system may allow no other program
		// there, the sockets are marked one by one. That misses those that are not made by the system dialer.
		errors.LogWarningInner(c.ctx, err, "[ebpf] cannot watch the sockets of Xray, only those of the system dialer are told apart: "+
			"do not use an outbound that makes its own, as tailscale does")
		owner = uint32(os.Getpid())
		c.markSockets = true
	}
	c.owner = owner
	if err := c.updateSettings(false); err != nil {
		return err
	}
	if c.markSockets {
		if err := c.watchDialer(); err != nil {
			return err
		}
	}

	// the sockets that are already there
	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		errors.LogWarningInner(c.ctx, err, "[ebpf] failed to list the open sockets")
	}
	for _, entry := range entries {
		if fd, err := strconv.Atoi(entry.Name()); err == nil {
			c.ownFD(fd) // does nothing for all but sockets
		}
	}
	return nil
}

// watchSocketCreation attaches own_socket and returns the ID it knows this process by.
func (c *capture) watchSocketCreation() (pid uint32, err error) {
	program := c.collection.Programs[programOwnSocket]
	if program == nil {
		return 0, errors.New("the kernel has no way to do that")
	}
	path, err := cgroup2Path()
	if err != nil {
		return 0, err
	}
	hook, err := link.AttachCgroup(link.CgroupOptions{
		Path:    path,
		Attach:  ebpf.AttachCGroupInetSockCreate,
		Program: program,
	})
	if err != nil {
		return 0, errors.New("failed to attach to the cgroup ", path).Base(err)
	}
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err == nil {
		err = c.collection.Maps[mapSocketOwners].Lookup(int32(fd), &pid)
		_ = unix.Close(fd)
	}
	if err != nil {
		_ = hook.Close()
		return 0, errors.New("this process is not in the cgroup ", path).Base(err)
	}
	c.onClose(hook.Close)
	return pid, nil
}

// watchDialer has the system dialer tell the programs of its sockets.
func (c *capture) watchDialer() error {
	registration, err := internet.AddDialerController(func(_, _ string, raw syscall.RawConn) error {
		c.ownRaw(raw)
		return nil
	})
	if err != nil {
		return errors.New("failed to watch the outbound sockets").Base(err)
	}
	c.onClose(registration.Close)

	// The dialer resolves the domain of a proxy server with sockets that are not its own. Were they captured, the
	// answer could take a connection to that very server. Android has no resolver but that of the system.
	if runtime.GOOS != "android" {
		dialer := &net.Dialer{Control: func(_, _ string, raw syscall.RawConn) error {
			c.ownRaw(raw)
			return nil
		}}
		c.onClose(internet.UseSystemResolver(&net.Resolver{PreferGo: true, Dial: dialer.DialContext}))
	}
	return nil
}

func (c *capture) ownFD(fd int) {
	if cookies := c.collection.Maps[mapOwnCookies]; cookies != nil {
		if cookie, err := unix.GetsockoptUint64(fd, unix.SOL_SOCKET, unix.SO_COOKIE); err == nil {
			_ = cookies.Put(cookie, uint8(1))
		}
		return
	}
	_ = c.collection.Maps[mapSocketOwners].Put(int32(fd), c.owner)
}

func (c *capture) ownRaw(raw syscall.RawConn) {
	_ = raw.Control(func(fd uintptr) { c.ownFD(int(fd)) })
}

// ownConn tells the programs that conn is a socket of this process, if they cannot know.
func (c *capture) ownConn(conn net.PacketConn) {
	if !c.markSockets {
		return
	}
	if sc, ok := conn.(syscall.Conn); ok {
		if raw, err := sc.SyscallConn(); err == nil {
			c.ownRaw(raw)
		}
	}
}

// listen opens the sockets that take the traffic. Their own address is of no importance, they are handed packets to
// any.
func (c *capture) listen(ipv6 bool) error {
	mark := 0
	if v, err := readSysctl("net/ipv4/tcp_fwmark_accept"); err == nil && v != 0 {
		// Android has this set: a connection would take over the mark of the captured packets, and its answers
		// would be delivered to this host as those are. A socket with a mark of its own keeps that.
		mark = 1
	}
	config := net.ListenConfig{
		KeepAlive: -1,
		Control: func(network, _ string, raw syscall.RawConn) error {
			var sockErr error
			err := raw.Control(func(fd uintptr) { sockErr = setListenerOptions(int(fd), network, mark) })
			return errors.Combine(err, sockErr)
		},
	}
	config.SetMultipathTCP(false)

	type family struct {
		suffix, address  string
		slotTCP, slotUDP uint32
	}
	families := []family{{"4", "127.0.0.1:0", slotTCP4, slotUDP4}}
	if ipv6 {
		families = append(families, family{"6", "[::1]:0", slotTCP6, slotUDP6})
	}
	for _, f := range families {
		if net.HasNetwork(c.config.Networks, net.Network_TCP) {
			l, err := config.Listen(c.ctx, "tcp"+f.suffix, f.address)
			if err != nil {
				return errors.New("failed to listen on TCP").Base(err)
			}
			c.onClose(l.Close)
			c.tcp = append(c.tcp, l.(*net.TCPListener))
			if err := c.useListener(f.slotTCP, l.(*net.TCPListener)); err != nil {
				return err
			}
		}
		if !net.HasNetwork(c.config.Networks, net.Network_UDP) {
			continue
		}
		for i := range c.udpSockets {
			conn, err := config.ListenPacket(c.ctx, "udp"+f.suffix, f.address)
			if err != nil {
				return errors.New("failed to listen on UDP").Base(err)
			}
			c.onClose(conn.Close)
			c.udp = append(c.udp, conn.(*net.UDPConn))
			if err := c.useListener(f.slotUDP+uint32(i)*slotsUDP, conn.(*net.UDPConn)); err != nil {
				return err
			}
		}
	}
	return nil
}

func setListenerOptions(fd int, network string, mark int) error {
	level, transparent, destination := unix.SOL_IP, unix.IP_TRANSPARENT, unix.IP_RECVORIGDSTADDR
	if network == "tcp6" || network == "udp6" {
		level, transparent, destination = unix.SOL_IPV6, unix.IPV6_TRANSPARENT, unix.IPV6_RECVORIGDSTADDR
	}
	if err := unix.SetsockoptInt(fd, level, transparent, 1); err != nil {
		return errors.New("failed to make the socket transparent").Base(err)
	}
	if mark != 0 {
		if err := unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_MARK, mark); err != nil {
			return errors.New("failed to mark the socket").Base(err)
		}
	}
	if network == "udp4" || network == "udp6" {
		if err := unix.SetsockoptInt(fd, level, destination, 1); err != nil {
			return errors.New("failed to ask for the original destination").Base(err)
		}
		// one socket has the traffic of all
		_ = unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_RCVBUFFORCE, 4<<20)
	}
	return nil
}

// useListener has steer hand packets to conn.
func (c *capture) useListener(slot uint32, conn syscall.Conn) error {
	listeners := c.collection.Maps[mapListeners]
	if listeners == nil {
		return nil
	}
	raw, err := conn.SyscallConn()
	if err != nil {
		return err
	}
	var putErr error
	err = raw.Control(func(fd uintptr) { putErr = listeners.Put(slot, uint64(fd)) })
	if err := errors.Combine(err, putErr); err != nil {
		return errors.New("failed to hand the socket to the eBPF programs").Base(err)
	}
	return nil
}
