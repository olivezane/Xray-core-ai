//go:build android

package tun

import (
	"bufio"
	"context"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netlink/nl"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/platform"
	"golang.org/x/sys/unix"
)

// AndroidTun manages the TUN interface on Android.
// Two modes:
//   - FD mode: xray.tun.fd env set > 0, interface provided externally (V2RayNG etc.)
//   - Self-create mode: no FD, creates TUN via /dev/tun and configures addresses/routes/rules
type AndroidTun struct {
	*fdTun
	options *Config
	ownsTun bool // self-created vs FD-provided
	tunLink netlink.Link

	// queues are the other queues of a self-created tun that has several, see multiqueue
	queues []*fdTun

	ifAddrs []netlink.Addr
	routes  []netlink.Route
	updater *InterfaceUpdater // this inbound's own, set by the handler before Start

	// rules are the ip rules in place, in the order they were added; rulesMu keeps an update
	// for installed or removed apps from racing Close
	rulesMu  sync.Mutex
	rules    []*netlink.Rule
	families []int

	// routeMonitorStop ends the goroutines that watch the system, when the tun closes
	routeMonitorStop chan struct{}
	routeMonitorOnce sync.Once
}

var _ Tun = (*AndroidTun)(nil)

// checkBareTunFd refuses a TUN descriptor that puts a header in front of every
// packet, so that an application handing its device over learns at startup
// rather than from the packets that never arrive. Both stacks read the Android
// device as bare IP packets, and neither of them can skip a header the device
// does not announce to them.
func checkBareTunFd(fd int) error {
	ifr, err := unix.NewIfreq("")
	if err != nil {
		return errors.New("invalid ", platform.TunFdKey).Base(err)
	}
	if err = unix.IoctlIfreq(fd, unix.TUNGETIFF, ifr); err != nil {
		return errors.New("invalid ", platform.TunFdKey, ": not a TUN file descriptor").Base(err)
	}
	flags := ifr.Uint16()
	if flags&unix.IFF_NO_PI == 0 || flags&unix.IFF_VNET_HDR != 0 {
		return errors.New("invalid ", platform.TunFdKey, ": TUN device must use IFF_NO_PI and no IFF_VNET_HDR")
	}
	return nil
}

// NewTun builds a new AndroidTun.
// If xray.tun.fd > 0 is provided, it wraps that FD directly (legacy/App mode).
// Otherwise it creates a TUN device via the kernel interface.
func NewTun(options *Config) (Tun, error) {
	fdStr := options.tunFD()

	if fdStr != "" {
		fd, err := strconv.Atoi(fdStr)
		if err == nil && fd > 0 {
			if err = checkBareTunFd(fd); err != nil {
				return nil, err
			}
			if err = unix.SetNonblock(fd, true); err != nil {
				return nil, err
			}
			// the descriptor stays with the application, Close ends the reading of a duplicate
			fd, err = unix.FcntlInt(uintptr(fd), unix.F_DUPFD_CLOEXEC, 0)
			if err != nil {
				return nil, err
			}
			return &AndroidTun{fdTun: newFdTun(fd, 0), options: options}, nil
		}
	}

	// No external FD — create TUN ourselves, with the queues and offloads the kernel has, as on Linux
	tunFd, others, vnet, err := openQueues(options.Name)
	if err != nil {
		return nil, err
	}
	closeAll := func() {
		_ = unix.Close(tunFd)
		for _, fd := range others {
			_ = unix.Close(fd)
		}
	}
	ifr, err := unix.NewIfreq("")
	if err == nil {
		err = unix.IoctlIfreq(tunFd, unix.TUNGETIFF, ifr)
	}
	if err != nil {
		closeAll()
		return nil, err
	}
	tunLink, err := netlink.LinkByName(ifr.Name())
	if err != nil {
		closeAll()
		return nil, err
	}

	t := &AndroidTun{
		fdTun:   newFdTun(tunFd, vnet),
		options: options,
		ownsTun: true,
		tunLink: tunLink,
	}
	for _, fd := range others {
		t.queues = append(t.queues, newFdTun(fd, vnet))
	}
	return t, nil
}

// tunDevicePath is the file that tuns are opened through.
// Android may have /dev/tun or /dev/net/tun depending on kernel config.
func tunDevicePath() string {
	if _, err := os.Stat("/dev/tun"); err == nil {
		return "/dev/tun"
	}
	return "/dev/net/tun"
}

// Queues implements multiqueue
func (t *AndroidTun) Queues() []queue {
	queues := make([]queue, len(t.queues))
	for i, q := range t.queues {
		queues[i] = q
	}
	return queues
}

// Start sets up TUN: MTU, IP addresses, link up, routes, ip rules.
// In FD mode the external App is expected to handle setup.
func (t *AndroidTun) Start() error {
	t.routeMonitorStop = make(chan struct{})
	// registered before the ownsTun check so FD mode keeps refreshing too
	if t.updater != nil {
		go t.monitorRouteChanges(t.updater)
	}

	if !t.ownsTun {
		if selectsApps(t.options) {
			errors.LogWarning(context.Background(), "[tun] android: autoSystemIncludePackage, autoSystemExcludePackage and autoSystemAndroidUser are ignored with ", platform.TunFdKey, ", the app that hands the TUN over chooses the apps through VpnService")
		}
		return nil
	}

	if err := netlink.LinkSetMTU(t.tunLink, int(t.options.MTU)); err != nil {
		return errors.New("failed to set MTU").Base(err)
	}
	if err := t.setInterfaceAddresses(); err != nil {
		return err
	}
	if err := netlink.LinkSetUp(t.tunLink); err != nil {
		t.unsetInterfaceAddresses()
		return err
	}
	if err := t.setRoutes(); err != nil {
		t.unsetInterfaceAddresses()
		netlink.LinkSetDown(t.tunLink)
		return err
	}
	if err := t.setRules(); err != nil {
		t.unsetRules()
		t.unsetRoutes()
		t.unsetInterfaceAddresses()
		netlink.LinkSetDown(t.tunLink)
		return err
	}
	if len(t.families) > 0 && selectsApps(t.options) {
		go t.watchApps()
	}

	return nil
}

// Close tears down TUN: rules, routes, addresses, link down, fd.
func (t *AndroidTun) Close() error {
	t.routeMonitorOnce.Do(func() {
		if t.routeMonitorStop != nil {
			close(t.routeMonitorStop)
		}
	})
	if t.ownsTun {
		t.unsetRules()
		t.unsetRoutes()
		t.unsetInterfaceAddresses()
		netlink.LinkSetDown(t.tunLink)
	}
	for _, q := range t.queues {
		_ = q.closeFile()
	}
	return t.closeFile()
}

// Name returns the TUN interface name.
// setUpdater hands this TUN the updater of its own inbound, see Handler.Start.
func (t *AndroidTun) setUpdater(u *InterfaceUpdater) {
	t.updater = u
}

func (t *AndroidTun) Name() (string, error) {
	if t.tunLink != nil {
		return t.tunLink.Attrs().Name, nil
	}
	ifr, err := unix.NewIfreq("")
	if err != nil {
		return "", err
	}
	if err = unix.IoctlIfreq(t.fd, unix.TUNGETIFF, ifr); err != nil {
		return "", err
	}
	return ifr.Name(), nil
}

// Index returns the TUN interface system index.
func (t *AndroidTun) Index() (int, error) {
	if t.tunLink != nil {
		return t.tunLink.Attrs().Index, nil
	}
	name, err := t.Name()
	if err != nil {
		return 0, err
	}
	iface, err := net.InterfaceByName(name)
	if err != nil {
		return 0, err
	}
	return iface.Index, nil
}

// ---------------------------------------------------------------------------
// Address management
// ---------------------------------------------------------------------------

func (t *AndroidTun) setInterfaceAddresses() error {
	for _, addrStr := range t.options.Gateway {
		addr, err := netlink.ParseAddr(addrStr)
		if err != nil {
			t.unsetInterfaceAddresses()
			return errors.New("invalid interface address ", addrStr).Base(err)
		}
		if err := netlink.AddrReplace(t.tunLink, addr); err != nil {
			t.unsetInterfaceAddresses()
			return errors.New("failed to add address ", addrStr).Base(err)
		}
		t.ifAddrs = append(t.ifAddrs, *addr)
	}
	return nil
}

func (t *AndroidTun) unsetInterfaceAddresses() error {
	var errs []error
	for i := len(t.ifAddrs) - 1; i >= 0; i-- {
		if err := netlink.AddrDel(t.tunLink, &t.ifAddrs[i]); err != nil {
			errs = append(errs, err)
		}
	}
	t.ifAddrs = nil
	return errors.Combine(errs...)
}

// ---------------------------------------------------------------------------
// Route management — uses a custom routing table, not RT_TABLE_MAIN
// ---------------------------------------------------------------------------

func (t *AndroidTun) setRoutes() error {
	routes, err := androidRoutes(t.options.AutoSystemRoutingTable, androidRouteTable, t.tunLink.Attrs().Index)
	if err != nil {
		return err
	}
	for _, route := range routes {
		if err := netlink.RouteAdd(&route); err != nil {
			t.unsetRoutes()
			return errors.New("failed to add route").Base(err)
		}
		t.routes = append(t.routes, route)
	}
	return nil
}

func (t *AndroidTun) unsetRoutes() error {
	var errs []error
	for i := len(t.routes) - 1; i >= 0; i-- {
		if err := netlink.RouteDel(&t.routes[i]); err != nil {
			errs = append(errs, err)
		}
	}
	t.routes = nil
	return errors.Combine(errs...)
}

// ---------------------------------------------------------------------------
// IP rule management — send the traffic of the apps chosen to the custom table, see android_apps.go
// ---------------------------------------------------------------------------

func (t *AndroidTun) setRules() error {
	// Only install rules for families that actually have routes in the custom
	// table; with no autoSystemRoutingTable the rules would only pollute the
	// ip-rule space and can interfere with other VPNs.
	families := androidRuleFamilies(t.options.AutoSystemRoutingTable)
	if len(families) == 0 {
		return nil
	}
	// the rules of a process that ended without removing them would stay in
	// front of the new ones, or keep them from being added
	clearStaleAndroidRules()

	selection, err := t.selection()
	if err != nil {
		return err
	}
	t.rulesMu.Lock()
	defer t.rulesMu.Unlock()
	t.families = families
	return t.applyRules(androidRules(t.tunLink.Attrs().Name, families, selection))
}

// selection reads the apps and users there are, for the configuration to choose from.
func (t *AndroidTun) selection() (androidSelection, error) {
	if !selectsApps(t.options) {
		return androidSelection{all: true}, nil
	}
	f, err := os.Open(androidPackagesList)
	if err != nil {
		return androidSelection{}, errors.New("failed to read the installed apps").Base(err)
	}
	defer f.Close()
	apps, err := parsePackagesList(f)
	if err != nil {
		return androidSelection{}, errors.New("failed to read the installed apps").Base(err)
	}
	selection, missing := buildAndroidSelection(t.options, apps, androidUsers(androidUsersDir))
	if len(missing) > 0 {
		errors.LogInfo(context.Background(), "[tun] android: not installed, chosen once they are: ", strings.Join(missing, ", "))
	}
	return selection, nil
}

// applyRules makes rules the rules in place: it adds those that are not there yet, before it removes those
// that are no longer wanted, so that no traffic of an app that stays chosen leaves the TUN in between.
// rulesMu has to be held.
func (t *AndroidTun) applyRules(rules []*netlink.Rule) error {
	current := make(map[string]bool, len(t.rules))
	for _, r := range t.rules {
		current[ruleKey(r)] = true
	}
	wanted := make(map[string]bool, len(rules))
	for _, r := range rules {
		wanted[ruleKey(r)] = true
	}

	kept := make([]*netlink.Rule, 0, len(rules))
	for _, r := range t.rules {
		if wanted[ruleKey(r)] {
			kept = append(kept, r)
		}
	}
	for _, r := range rules {
		if current[ruleKey(r)] {
			continue
		}
		if err := netlink.RuleAdd(r); err != nil && errors.Cause(err) != unix.EEXIST {
			return errors.New("failed to add ip rule ", ruleKey(r)).Base(err)
		}
		kept = append(kept, r)
		t.rules = append(t.rules, r) // so that a failure further on still removes it
	}

	var errs []error
	for i := len(t.rules) - 1; i >= 0; i-- {
		if r := t.rules[i]; !wanted[ruleKey(r)] {
			if err := netlink.RuleDel(r); err != nil {
				errs = append(errs, errors.New("failed to delete ip rule ", ruleKey(r)).Base(err))
			}
		}
	}
	t.rules = kept
	return errors.Combine(errs...)
}

func (t *AndroidTun) unsetRules() error {
	t.rulesMu.Lock()
	defer t.rulesMu.Unlock()
	var errs []error
	for i := len(t.rules) - 1; i >= 0; i-- {
		if err := netlink.RuleDel(t.rules[i]); err != nil {
			errs = append(errs, errors.New("failed to delete ip rule ", ruleKey(t.rules[i])).Base(err))
		}
	}
	t.rules = nil
	t.families = nil
	return errors.Combine(errs...)
}

// clearStaleAndroidRules removes the rules of the block that are still there. Only those that look like the
// TUN's own are touched, not any other app's that happens to use a priority of the block.
func clearStaleAndroidRules() {
	rules, err := netlink.RuleList(netlink.FAMILY_ALL)
	if err != nil {
		return
	}
	for i := range rules {
		if ownAndroidRule(&rules[i]) {
			if err := netlink.RuleDel(&rules[i]); err == nil {
				errors.LogInfo(context.Background(), "[tun] android: removed stale ip rule ", ruleKey(&rules[i]))
			}
		}
	}
}

// watchApps follows the apps that are installed or removed, and the Android users that are added or removed,
// and updates the rules when they change what the configuration chooses. packages.list is rewritten as a whole
// when an app is installed, so its size and time tell a change.
func (t *AndroidTun) watchApps() {
	state := func() string {
		var b strings.Builder
		if fi, err := os.Stat(androidPackagesList); err == nil {
			b.WriteString(fi.ModTime().String())
			b.WriteString(strconv.FormatInt(fi.Size(), 10))
		}
		for _, u := range androidUsers(androidUsersDir) {
			b.WriteString(" ")
			b.WriteString(strconv.FormatUint(uint64(u), 10))
		}
		return b.String()
	}
	last := state()
	ticker := time.NewTicker(3 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
		case <-t.routeMonitorStop:
			return
		}
		now := state()
		if now == last {
			continue
		}
		last = now
		selection, err := t.selection()
		if err != nil {
			errors.LogWarningInner(context.Background(), err, "[tun] android: keeping the rules as they are")
			continue
		}
		t.rulesMu.Lock()
		select {
		case <-t.routeMonitorStop:
			// closed while reading: the rules are being removed, not updated
			t.rulesMu.Unlock()
			return
		default:
		}
		if err := t.applyRules(androidRules(t.tunLink.Attrs().Name, t.families, selection)); err != nil {
			errors.LogWarningInner(context.Background(), err, "[tun] android: failed to update the rules for the apps")
		} else {
			errors.LogInfo(context.Background(), "[tun] android: rules updated for the apps, ", len(t.rules), " in place")
		}
		t.rulesMu.Unlock()
	}
}

// ---------------------------------------------------------------------------
// Route monitoring — re-find outbound interface on network changes
// ---------------------------------------------------------------------------

func (t *AndroidTun) monitorRouteChanges(u *InterfaceUpdater) {
	routeCh := make(chan netlink.RouteUpdate, 16)
	if err := netlink.RouteSubscribe(routeCh, t.routeMonitorStop); err != nil {
		errors.LogInfo(context.Background(), "[tun] android: failed to subscribe route changes: ", err)
		t.pollRouteChanges(u)
		return
	}

	// IPv4 routes flushed with a downed link raise no route update, the link update covers them.
	// Without it route updates still work, so a failure here only loses that case.
	linkCh := make(chan netlink.LinkUpdate, 16)
	if err := netlink.LinkSubscribe(linkCh, t.routeMonitorStop); err != nil {
		errors.LogInfo(context.Background(), "[tun] android: failed to subscribe link changes: ", err)
		linkCh = nil
	}

	// netd moves the default network by rewriting ip rules, not routes: a
	// handoff to mobile data that was already up changes no route and no link,
	// so the rules are what raises the switch.
	ruleCh := make(chan struct{}, 1)
	if err := subscribeRuleChanges(ruleCh, t.routeMonitorStop); err != nil {
		errors.LogInfo(context.Background(), "[tun] android: failed to subscribe rule changes: ", err)
		ruleCh = nil
	}

	// A network switch arrives as a burst of updates (our own setRoutes too):
	// the first one arms the timer, the rest of the burst folds into one Update.
	var settle <-chan time.Time
	for {
		select {
		case _, ok := <-routeCh:
			if !ok {
				return
			}
		case _, ok := <-linkCh:
			if !ok {
				return
			}
		case <-ruleCh:
		case <-settle:
			settle = nil
			u.Update()
			continue
		case <-t.routeMonitorStop:
			return
		}
		if settle == nil {
			settle = time.After(200 * time.Millisecond)
		}
	}
}

// subscribeRuleChanges reports every ip rule change on ch, one notification at
// a time: the caller only needs to know that something moved.
func subscribeRuleChanges(ch chan<- struct{}, done <-chan struct{}) error {
	s, err := nl.Subscribe(unix.NETLINK_ROUTE, unix.RTNLGRP_IPV4_RULE, unix.RTNLGRP_IPV6_RULE)
	if err != nil {
		return err
	}
	go func() {
		<-done
		s.Close()
	}()
	go func() {
		for {
			if _, _, err := s.Receive(); err != nil {
				return // socket closed with done, or the receive failed
			}
			select {
			case ch <- struct{}{}:
			default: // one pending notification is enough
			}
		}
	}()
	return nil
}

// pollRouteChanges polls /proc/net/route every 5s as fallback when netlink is banned.
func (t *AndroidTun) pollRouteChanges(u *InterfaceUpdater) {
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			u.Update()
		case <-t.routeMonitorStop:
			return
		}
	}
}

// ---------------------------------------------------------------------------
// Outbound interface binding
// ---------------------------------------------------------------------------

func setinterface(network, address string, fd uintptr, iface *net.Interface) error {
	return unix.BindToDevice(int(fd), iface.Name)
}

// findOutboundInterface resolves the physical interface outbound traffic binds
// to. A configured name is used as is. With no name the physical default route
// is looked up, because Android keeps it in a per-network table of the current
// network rather than in RT_TABLE_MAIN.
func findOutboundInterface(tunIndex int, fixedName string) (*net.Interface, error) {
	if fixedName != "" {
		iface, err := net.InterfaceByName(fixedName)
		if err != nil {
			return nil, err
		}
		if iface.Index == tunIndex {
			return nil, errors.New("outbound interface cannot be the TUN interface")
		}
		return iface, nil
	}

	for _, family := range []int{unix.AF_INET, unix.AF_INET6} {
		table, err := androidDefaultRouteTable(family)
		if err != nil {
			continue
		}
		routes, err := netlink.RouteListFiltered(netlink.FAMILY_ALL, &netlink.Route{Table: table}, netlink.RT_FILTER_TABLE)
		if err != nil {
			continue
		}
		if iface := androidDefaultInterface(routes, tunIndex); iface != nil {
			return iface, nil
		}
	}

	if iface := procDefaultInterface(tunIndex); iface != nil {
		return iface, nil
	}

	return nil, errors.New("no usable outbound interface found")
}

// androidDefaultRouteTable scans the ip rules for the table Android keeps the
// default route of the current network in: a per-network table (e.g. wlan0),
// not RT_TABLE_MAIN. Its rule carries the full mask.
func androidDefaultRouteTable(family int) (int, error) {
	rules, err := netlink.RuleList(family)
	if err != nil {
		return 0, errors.New("netlink rule list failed").Base(err)
	}
	for _, r := range rules {
		if r.Table != unix.RT_TABLE_MAIN && r.Table != unix.RT_TABLE_LOCAL && r.Mask != nil && *r.Mask == 0xFFFF {
			return r.Table, nil
		}
	}
	return 0, errors.New("no Android default route table found")
}

// procDefaultInterface finds the interface with the IPv4 default route by
// scanning /proc/net/route, for when netlink is banned by the platform.
func procDefaultInterface(tunIndex int) *net.Interface {
	f, err := os.Open("/proc/net/route")
	if err != nil {
		return nil
	}
	defer f.Close()

	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) < 2 || fields[1] != "00000000" {
			continue
		}
		iface, err := net.InterfaceByName(fields[0])
		if err != nil {
			continue
		}
		if usableOutboundInterface(iface, tunIndex) {
			return iface
		}
	}
	if err := scanner.Err(); err != nil {
		errors.LogDebug(context.Background(), "[tun] android: failed to read /proc/net/route: ", err)
	}
	return nil
}
