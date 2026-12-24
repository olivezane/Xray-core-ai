package ebpf

import (
	"bufio"
	"bytes"
	goerrors "errors"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/vishvananda/netlink"
	"github.com/xtls/xray-core/common/errors"
	"golang.org/x/sys/unix"
)

const (
	// captureMark is only ever on packets between the program that captures them and the socket they are for. The
	// bits 0x4000 and 0x8000 of Kubernetes, 0xff0000 of Tailscale as it uses them and 0x10000 of Android are clear.
	captureMark = 0x2b0e0b1f
	// captureTable delivers everything to this host.
	captureTable = 0xebf
	// captureRulePriority is after the local table and before all that others are likely to add, the rules of Android
	// from 9000 on included.
	captureRulePriority = 200
)

// route makes the kernel deliver captured packets to this host, whatever their destination. ipv6 is whether that
// goes for IPv6 too.
func (c *capture) route() (ipv6 bool, err error) {
	loopback, err := netlink.LinkByName("lo")
	if err != nil {
		return false, errors.New("failed to find the loopback interface").Base(err)
	}
	if loopback.Attrs().Flags&net.FlagUp == 0 {
		return false, errors.New("the loopback interface is down")
	}
	if len(c.config.LocalInterfaces) > 0 {
		undo, err := acceptLocalSources("lo")
		c.onClose(undo)
		if err != nil {
			return false, err
		}
	}
	if err := c.routeFamily(unix.AF_INET, loopback.Attrs().Index); err != nil {
		return false, err
	}
	if err := c.routeFamily(unix.AF_INET6, loopback.Attrs().Index); err != nil {
		errors.LogWarningInner(c.ctx, err, "[ebpf] IPv6 is not captured")
		return false, nil
	}
	return true, nil
}

func (c *capture) routeFamily(family, loopback int) error {
	bits := 32
	if family == unix.AF_INET6 {
		bits = 128
	}
	route := &netlink.Route{
		Family:    family,
		Table:     captureTable,
		Type:      unix.RTN_LOCAL,
		Scope:     netlink.SCOPE_HOST,
		LinkIndex: loopback,
		Dst:       &net.IPNet{IP: make(net.IP, bits/8), Mask: net.CIDRMask(0, bits)},
	}
	if err := netlink.RouteReplace(route); err != nil {
		return errors.New("failed to add the route of captured packets").Base(err)
	}
	c.onClose(func() error { return ignoreGone(netlink.RouteDel(route)) })

	rule := netlink.NewRule()
	rule.Family = family
	rule.Priority = captureRulePriority
	rule.Table = captureTable
	rule.Mark = captureMark
	// a killed process may have left one, which not every kernel finds to be the same
	for netlink.RuleDel(rule) == nil {
	}
	if err := netlink.RuleAdd(rule); err != nil {
		return errors.New("failed to add the rule of captured packets").Base(err)
	}
	c.onClose(func() error { return ignoreGone(netlink.RuleDel(rule)) })
	return nil
}

func ignoreGone(err error) error {
	if goerrors.Is(err, unix.ENOENT) || goerrors.Is(err, unix.ESRCH) || goerrors.Is(err, unix.ENODEV) {
		return nil
	}
	return err
}

// acceptLocalSources lets an interface receive the packets of this host that are moved there, which IPv4 takes for
// spoofed otherwise. Other packets of this host on the loopback interface are routed when they are sent and never
// looked at that way. undo is never nil.
func acceptLocalSources(name string) (undo func() error, err error) {
	directory := filepath.Join("net/ipv4/conf", name)
	var undos []func() error
	undo = func() error {
		var errs []error
		for _, f := range undos {
			errs = append(errs, f())
		}
		return errors.Combine(errs...)
	}
	set := func(name string, value int) error {
		f, err := setSysctl(filepath.Join(directory, name), value)
		if err == nil {
			undos = append(undos, f)
		}
		return err
	}
	if err := set("accept_local", 1); err != nil {
		return undo, err
	}
	// The stricter of all and the interface applies, but 2 is the looser and wins over 1.
	if all, err := readSysctl("net/ipv4/conf/all/rp_filter"); err == nil && all != 1 {
		if own, err := readSysctl(filepath.Join(directory, "rp_filter")); err == nil && own != 1 {
			return undo, nil
		}
	}
	return undo, set("rp_filter", 2)
}

func readSysctl(name string) (int, error) {
	b, err := os.ReadFile(filepath.Join("/proc/sys", name))
	if err != nil {
		return 0, err
	}
	return strconv.Atoi(string(bytes.TrimSpace(b)))
}

func setSysctl(name string, value int) (undo func() error, err error) {
	old, err := readSysctl(name)
	if err != nil {
		return nil, errors.New("failed to read ", name).Base(err)
	}
	if old == value {
		return func() error { return nil }, nil
	}
	write := func(v int) error {
		if err := os.WriteFile(filepath.Join("/proc/sys", name), []byte(strconv.Itoa(v)), 0o644); err != nil {
			return errors.New("failed to set ", name, " to ", v).Base(err)
		}
		return nil
	}
	return func() error { return write(old) }, write(value)
}

// cgroup2Path returns where the root of the cgroup v2 hierarchy is mounted.
func cgroup2Path() (string, error) {
	mounts, err := os.ReadFile("/proc/self/mountinfo")
	if err != nil {
		return "", err
	}
	path := findCgroup2(mounts)
	if path == "" {
		return "", errors.New("no cgroup v2 is mounted")
	}
	return path, nil
}

// findCgroup2 finds the mount in the content of /proc/self/mountinfo, see proc_pid_mountinfo(5).
func findCgroup2(mounts []byte) string {
	scanner := bufio.NewScanner(bytes.NewReader(mounts))
	for scanner.Scan() {
		mount, filesystem, found := strings.Cut(scanner.Text(), " - ")
		if !found || !strings.HasPrefix(filesystem, "cgroup2 ") {
			continue
		}
		if fields := strings.Fields(mount); len(fields) >= 5 && fields[3] == "/" {
			return fields[4]
		}
	}
	return ""
}
