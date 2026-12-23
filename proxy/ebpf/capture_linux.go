package ebpf

import (
	"context"
	goerrors "errors"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"syscall"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/rlimit"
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
)

// capture is the kernel side of a running inbound. Everything of it that takes traffic goes away with the process,
// even if that is killed. The ip rules and routes stay behind then, but concern no packet, and the next start
// removes them.
type capture struct {
	ctx     context.Context
	config  *Config
	objects captureObjects
	tcp     []*net.TCPListener
	udp     []*net.UDPConn
	hooks   *hooks

	// owner is what the programs know the sockets of this process by. markSockets is whether they have to be told
	// which those are, see recognizeOwnSockets.
	owner       uint32
	markSockets bool

	// closers undo what was set up, in reverse order
	closers []func() error
}

func startCapture(ctx context.Context, config *Config) (_ *capture, err error) {
	c := &capture{ctx: ctx, config: config}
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
	if err := c.recognizeOwnSockets(); err != nil {
		return nil, err
	}
	ipv6, err := c.route()
	if err != nil {
		return nil, err
	}
	if err := c.listen(ipv6); err != nil {
		return nil, err
	}

	// of this thread, where the sockets are: the main thread, which self stands for, may be in another
	ns, err := os.Open("/proc/thread-self/ns/net")
	if err != nil {
		return nil, err
	}
	defer ns.Close()
	steer, err := link.AttachNetNs(int(ns.Fd()), c.objects.Steer)
	if err != nil {
		return nil, errors.New("failed to attach the socket lookup program").Base(err)
	}
	c.onClose(steer.Close)

	c.hooks = newHooks(c)
	c.onClose(c.hooks.Close)
	if err := c.hooks.Start(); err != nil {
		return nil, err
	}
	return c, nil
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

func (c *capture) load() error {
	excluded := make([]netip.Prefix, 0, len(c.config.ExcludedIp))
	for _, cidr := range c.config.ExcludedIp {
		prefix, err := netip.ParsePrefix(cidr)
		if err != nil {
			return errors.New("invalid excluded IP ", cidr).Base(err)
		}
		excluded = append(excluded, prefix)
	}

	// kernels before 5.11 count the maps as locked memory
	if err := rlimit.RemoveMemlock(); err != nil {
		errors.LogInfoInner(c.ctx, err, "[ebpf] failed to remove the limit of locked memory")
	}
	spec, err := loadCapture()
	if err != nil {
		return err
	}
	spec.Maps[captureMapExcludedAddresses].MaxEntries = uint32(max(len(excluded), 1))
	for name, value := range map[string]any{
		captureVarCaptureMark: uint32(captureMark),
		captureVarCaptureTcp:  net.HasNetwork(c.config.Networks, net.Network_TCP),
		captureVarCaptureUdp:  net.HasNetwork(c.config.Networks, net.Network_UDP),
		captureVarCaptureDns:  c.config.CaptureDns,
	} {
		if err := spec.Variables[name].Set(value); err != nil {
			return errors.New("failed to set ", name).Base(err)
		}
	}
	if err := spec.LoadAndAssign(&c.objects, nil); err != nil {
		if goerrors.Is(err, unix.EPERM) {
			return errors.New("not permitted to load eBPF programs: run as root, or with CAP_NET_ADMIN and CAP_BPF").Base(err)
		}
		var verifierErr *ebpf.VerifierError
		if goerrors.As(err, &verifierErr) {
			errors.LogInfo(c.ctx, "[ebpf] the kernel rejects a program: ", strings.Join(verifierErr.Log, "\n"))
		}
		return errors.New("failed to load the eBPF programs, which need Linux 5.9 or later").Base(err)
	}
	c.onClose(c.objects.Close)

	for _, prefix := range excluded {
		if err := c.objects.ExcludedAddresses.Put(newAddressKey(prefix), uint8(1)); err != nil {
			return errors.New("failed to exclude ", prefix).Base(err)
		}
	}
	return nil
}

// addressKey is struct address_key of capture.c.
type addressKey struct {
	PrefixLen uint32
	Addr      [16]byte
}

func newAddressKey(prefix netip.Prefix) addressKey {
	bits := prefix.Bits()
	if prefix.Addr().Is4() {
		bits += 96
	}
	return addressKey{PrefixLen: uint32(bits), Addr: prefix.Masked().Addr().As16()}
}

// recognizeOwnSockets makes the programs tell the sockets of this process, whose traffic they must not take: it
// would go around in circles.
func (c *capture) recognizeOwnSockets() error {
	owner, err := c.watchSocketCreation()
	if err != nil {
		// Without a cgroup v2 to watch, or on Android, where the system may allow no other program there, the
		// sockets are marked one by one. That misses those that are not made by the system dialer.
		errors.LogWarningInner(c.ctx, err, "[ebpf] cannot watch the sockets of Xray, only those of outbounds are told apart: "+
			"do not use the system resolver (localhost) as a DNS server")
		owner = uint32(os.Getpid())
		registration, err := internet.AddDialerController(func(_, _ string, raw syscall.RawConn) error {
			c.ownRaw(raw)
			return nil
		})
		if err != nil {
			return errors.New("failed to watch the outbound sockets").Base(err)
		}
		c.onClose(registration.Close)
		c.markSockets = true
	}
	c.owner = owner
	if err := c.objects.SelfOwner.Set(owner); err != nil {
		return errors.New("failed to set the owner of the sockets").Base(err)
	}

	// the sockets that are already there
	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		errors.LogWarningInner(c.ctx, err, "[ebpf] failed to list the open sockets")
	}
	for _, entry := range entries {
		if fd, err := strconv.Atoi(entry.Name()); err == nil {
			_ = c.objects.SocketOwners.Put(int32(fd), owner) // fails for all but sockets
		}
	}
	return nil
}

// watchSocketCreation attaches own_socket and returns the ID it knows this process by.
func (c *capture) watchSocketCreation() (pid uint32, err error) {
	path, err := cgroup2Path()
	if err != nil {
		return 0, err
	}
	hook, err := link.AttachCgroup(link.CgroupOptions{
		Path:    path,
		Attach:  ebpf.AttachCGroupInetSockCreate,
		Program: c.objects.OwnSocket,
	})
	if err != nil {
		return 0, errors.New("failed to attach to the cgroup ", path).Base(err)
	}
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err == nil {
		err = c.objects.SocketOwners.Lookup(int32(fd), &pid)
		_ = unix.Close(fd)
	}
	if err != nil {
		_ = hook.Close()
		return 0, errors.New("this process is not in the cgroup ", path).Base(err)
	}
	c.onClose(hook.Close)
	return pid, nil
}

func (c *capture) ownRaw(raw syscall.RawConn) {
	_ = raw.Control(func(fd uintptr) { _ = c.objects.SocketOwners.Put(int32(fd), c.owner) })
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

// listen opens the sockets that take the traffic. Their own address is of no importance, the programs hand them
// packets to any.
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
		if net.HasNetwork(c.config.Networks, net.Network_UDP) {
			conn, err := config.ListenPacket(c.ctx, "udp"+f.suffix, f.address)
			if err != nil {
				return errors.New("failed to listen on UDP").Base(err)
			}
			c.onClose(conn.Close)
			c.udp = append(c.udp, conn.(*net.UDPConn))
			if err := c.useListener(f.slotUDP, conn.(*net.UDPConn)); err != nil {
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

func (c *capture) useListener(slot uint32, conn syscall.Conn) error {
	raw, err := conn.SyscallConn()
	if err != nil {
		return err
	}
	var putErr error
	err = raw.Control(func(fd uintptr) { putErr = c.objects.Listeners.Put(slot, uint64(fd)) })
	if err := errors.Combine(err, putErr); err != nil {
		return errors.New("failed to hand the socket to the eBPF programs").Base(err)
	}
	return nil
}
