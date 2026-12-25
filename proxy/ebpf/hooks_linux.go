package ebpf

import (
	goerrors "errors"
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netlink/nl"
	"github.com/xtls/xray-core/common/errors"
	"golang.org/x/sys/unix"
)

// hooks keeps the programs on the interfaces they belong on, and tells them the addresses of this host, as both
// change.
type hooks struct {
	c *capture

	mu        sync.Mutex
	closed    bool
	attached  map[int]*interfaceHooks
	loopback  interfaceHooks
	addresses map[addressKey]uint8
	socket    *nl.NetlinkSocket
	done      chan struct{}
}

type interfaceHooks struct {
	name           string
	local, forward bool
	hotspot        bool                 // whether forward is so as devices of a hotspot are there
	filters        []*netlink.BpfFilter // without TCX
	closers        []func() error
}

func newHooks(c *capture) *hooks {
	return &hooks{
		c:         c,
		attached:  make(map[int]*interfaceHooks),
		addresses: make(map[addressKey]uint8),
		done:      make(chan struct{}),
	}
}

func (h *hooks) Start() error {
	groups := []uint{unix.RTNLGRP_LINK, unix.RTNLGRP_IPV4_ROUTE, unix.RTNLGRP_IPV6_ROUTE}
	if onAndroid {
		// another network becomes the default one by its rule
		groups = append(groups, unix.RTNLGRP_IPV4_RULE, unix.RTNLGRP_IPV6_RULE)
	}
	socket, err := nl.Subscribe(unix.NETLINK_ROUTE, groups...)
	if err != nil {
		return errors.New("failed to watch the interfaces and routes").Base(err)
	}
	h.socket = socket
	if err := h.sync(); err != nil {
		return err
	}
	for _, name := range slices.Concat(h.c.config.LocalInterfaces, h.c.config.ForwardInterfaces) {
		if name != AutoInterface && !h.has(name) {
			errors.LogWarning(h.c.ctx, "[ebpf] there is no interface ", name, " yet")
		}
	}
	if slices.Contains(h.c.config.LocalInterfaces, AutoInterface) && !h.hasLocal() {
		errors.LogWarning(h.c.ctx, "[ebpf] this host has no default route yet, its traffic is taken once it does")
	}
	if h.c.config.Hotspot && !h.hasForward() {
		errors.LogInfo(h.c.ctx, "[ebpf] there is no hotspot yet, its traffic is taken once there is")
	}

	changed := make(chan struct{}, 1)
	go h.receive(changed)
	go h.follow(changed)
	return nil
}

func (h *hooks) Close() error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed {
		return nil
	}
	h.closed = true
	close(h.done)
	if h.socket != nil {
		h.socket.Close()
	}
	var errs []error
	for _, i := range h.attached {
		errs = append(errs, i.Close())
	}
	errs = append(errs, h.loopback.Close())
	return errors.Combine(errs...)
}

func (h *hooks) has(name string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, i := range h.attached {
		if i.name == name {
			return true
		}
	}
	return false
}

func (h *hooks) hasLocal() bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, i := range h.attached {
		if i.local {
			return true
		}
	}
	return false
}

func (h *hooks) hasForward() bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, i := range h.attached {
		if i.forward {
			return true
		}
	}
	return false
}

func (h *hooks) receive(changed chan<- struct{}) {
	for {
		// an error may be that there were more changes than fit in the buffer
		if _, _, err := h.socket.Receive(); err != nil {
			select {
			case <-h.done:
				return
			case <-time.After(100 * time.Millisecond):
			}
		}
		select {
		case changed <- struct{}{}:
		default:
		}
	}
}

func (h *hooks) follow(changed <-chan struct{}) {
	for {
		select {
		case <-h.done:
			return
		case <-changed:
		}
		start := time.Now()
		if err := h.sync(); err != nil {
			errors.LogWarningInner(h.c.ctx, err, "[ebpf] failed to follow a change of the network")
		}
		// Changes come in bursts. The first is followed at once, the others together. What is sent in the meantime may be
		// direct, so the wait is short, unless there are so many routes that it takes long to list them.
		select {
		case <-h.done:
			return
		case <-time.After(min(max(4*time.Since(start), 20*time.Millisecond), 200*time.Millisecond)):
		}
	}
}

func (h *hooks) sync() error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed {
		return nil
	}
	// The addresses are first: what is sent to this host must not be captured.
	if err := h.syncAddresses(); err != nil {
		return err
	}
	if err := h.syncLoopback(); err != nil {
		return err
	}
	return h.syncInterfaces()
}

func (h *hooks) syncLoopback() error {
	if len(h.c.config.LocalInterfaces) == 0 || (len(h.loopback.closers) > 0 && h.loopback.intact()) {
		return nil
	}
	_ = h.loopback.Close()
	if err := h.loopback.attach(loopbackIndex, true, 0, h.c.collection.Programs[programMarkMoved]); err != nil {
		_ = h.loopback.Close()
		return errors.New("failed to attach to the loopback interface").Base(err)
	}
	return nil
}

func (h *hooks) syncAddresses() error {
	routes, err := listRoutes(unix.RT_TABLE_LOCAL)
	if err != nil {
		return errors.New("failed to list the addresses of this host").Base(err)
	}
	addresses := make(map[addressKey]uint8)
	for prefix := range localPrefixes(routes) {
		addresses[newAddressKey(prefix)] = 1
	}
	if err := syncPrefixes(h.c.collection.Maps[mapLocalAddresses], h.addresses, addresses); err != nil {
		return errors.New("failed to update the addresses of this host").Base(err)
	}
	return nil
}

func (h *hooks) syncInterfaces() error {
	links, err := netlink.LinkList()
	if err != nil && !goerrors.Is(err, netlink.ErrDumpInterrupted) {
		return errors.New("failed to list the interfaces").Base(err)
	}
	var defaults map[int]struct{}
	if slices.Contains(h.c.config.LocalInterfaces, AutoInterface) {
		routes, err := listRoutes(unix.RT_TABLE_UNSPEC)
		if err != nil {
			return errors.New("failed to list the routes").Base(err)
		}
		if onAndroid {
			if routes, err = androidDefaultRoutes(routes); err != nil {
				return err
			}
		}
		defaults = defaultInterfaces(routes)
	}
	var hotspots map[int]struct{}
	if h.c.config.Hotspot {
		if hotspots, err = hotspotInterfaces(links, h.isHotspot); err != nil {
			return err
		}
	}

	var errs []error
	present := make(map[int]struct{}, len(links))
	for _, l := range links {
		attrs := l.Attrs()
		if attrs.Flags&net.FlagLoopback != 0 {
			continue
		}
		_, hasDefault := defaults[attrs.Index]
		local := hasDefault || slices.Contains(h.c.config.LocalInterfaces, attrs.Name)
		_, isHotspot := hotspots[attrs.Index]
		forward := isHotspot || slices.Contains(h.c.config.ForwardInterfaces, attrs.Name)
		if !local && !forward {
			continue
		}
		present[attrs.Index] = struct{}{}
		if old := h.attached[attrs.Index]; old != nil {
			if old.local == local && old.forward == forward && old.intact() {
				old.hotspot = isHotspot
				continue
			}
			_ = old.Close()
			delete(h.attached, attrs.Index)
		}
		i, err := h.attach(attrs, local, forward)
		if err != nil {
			errs = append(errs, errors.New("failed to attach to ", attrs.Name).Base(err))
			continue
		}
		i.hotspot = isHotspot
		h.attached[attrs.Index] = i
		errors.LogInfo(h.c.ctx, "[ebpf] attached to ", attrs.Name, ", local: ", local, ", forward: ", forward)
	}
	for index, i := range h.attached {
		if _, found := present[index]; !found {
			_ = i.Close() // fails if the interface is gone, and the programs with it
			delete(h.attached, index)
			errors.LogInfo(h.c.ctx, "[ebpf] detached from ", i.name)
		}
	}
	return errors.Combine(errs...)
}

// isHotspot reports whether devices of a hotspot were on the interface the last time.
func (h *hooks) isHotspot(index int) bool {
	i := h.attached[index]
	return i != nil && i.hotspot
}

// intact reports whether the filters are still there. Android removes them with their qdisc when the interface leaves a
// network, and it may be back in one before anything else about it is seen to change.
func (i *interfaceHooks) intact() bool {
	for _, filter := range i.filters {
		link := &netlink.GenericLink{LinkAttrs: netlink.LinkAttrs{Index: filter.LinkIndex}}
		found, err := netlink.FilterList(link, filter.Parent)
		if err != nil {
			continue // it is not known, and the next change is soon enough
		}
		if !slices.ContainsFunc(found, func(f netlink.Filter) bool {
			other, ok := f.(*netlink.BpfFilter)
			return ok && other.Priority == filter.Priority && other.Name == filter.Name
		}) {
			return false
		}
	}
	return true
}

func (i *interfaceHooks) Close() error {
	var errs []error
	for _, f := range slices.Backward(i.closers) {
		errs = append(errs, f())
	}
	i.closers, i.filters = nil, nil
	return errors.Combine(errs...)
}

func (h *hooks) attach(attrs *netlink.LinkAttrs, local, forward bool) (_ *interfaceHooks, err error) {
	i := &interfaceHooks{name: attrs.Name, local: local, forward: forward}
	defer func() {
		if err != nil {
			_ = i.Close()
		}
	}()
	linkHeader := attrs.EncapType == "ether"
	// The program that captures comes before the one that tracks what it left.
	if forward {
		if err := i.attach(attrs.Index, true, 0, h.c.program(programCaptureForward, linkHeader)); err != nil {
			return nil, err
		}
		if err := i.attach(attrs.Index, false, 1, h.c.program(programTrackForward, linkHeader)); err != nil {
			return nil, err
		}
	}
	if local {
		program := h.c.collection.Programs[programCaptureLocalL3]
		if linkHeader {
			program = h.c.collection.Programs[programCaptureLocalL2]
		} else if program == nil {
			// it moves the packets to the ingress of the interface they leave by, not of the loopback interface
			program = h.c.collection.Programs[programCaptureLocalL3Back]
			undo, err := acceptLocalSources(attrs.Name)
			i.closers = append(i.closers, undo)
			if err != nil {
				return nil, err
			}
		}
		if err := i.attach(attrs.Index, false, 0, program); err != nil {
			return nil, err
		}
		if err := i.attach(attrs.Index, true, 1, h.c.program(programTrackLocal, linkHeader)); err != nil {
			return nil, err
		}
	}
	return i, nil
}

const loopbackIndex = 1 // in every network namespace

// filterPriority is where the programs are among other filters of the interface, on kernels without TCX.
const filterPriority = 0xeb0

// androidPriority is where they are on Android, before filters of the system that do not pass on what they took. On egress
// that is the one that turns IPv4 into IPv6 for networks without IPv4 (464xlat), with priority 4. On ingress of a hotspot
// it is those that forward packets past the network stack (BPF offload of tethering), with 2 for IPv6 and 3 for IPv4.
const androidPriority = 1

// useTCX is off in tests of what is used without it.
var useTCX = true

func (i *interfaceHooks) attach(index int, ingress bool, order uint16, program *ebpf.Program) error {
	attachType, parent := ebpf.AttachTCXEgress, uint32(netlink.HANDLE_MIN_EGRESS)
	if ingress {
		attachType, parent = ebpf.AttachTCXIngress, uint32(netlink.HANDLE_MIN_INGRESS)
	}
	// TCX is there since Linux 6.6. It detaches the program when the process ends.
	if useTCX {
		l, err := link.AttachTCX(link.TCXOptions{Interface: index, Program: program, Attach: attachType})
		if err == nil {
			i.closers = append(i.closers, l.Close)
			return nil
		}
		if !goerrors.Is(err, ebpf.ErrNotSupported) {
			return err
		}
	}

	// A filter stays when the process is killed, but lets everything pass then, until the next start replaces it. The
	// qdisc is left, others may use it as well.
	entry, closeEntry, err := whileRunning(program)
	if err != nil {
		return errors.New("failed to load the filter").Base(err)
	}
	i.closers = append(i.closers, closeEntry)
	qdisc := &netlink.GenericQdisc{
		QdiscAttrs: netlink.QdiscAttrs{
			LinkIndex: index,
			Handle:    netlink.MakeHandle(0xffff, 0),
			Parent:    netlink.HANDLE_CLSACT,
		},
		QdiscType: "clsact",
	}
	if err := netlink.QdiscAdd(qdisc); err != nil && !goerrors.Is(err, unix.EEXIST) {
		return errors.New("failed to add the clsact qdisc").Base(err)
	}
	filter := &netlink.BpfFilter{
		FilterAttrs: netlink.FilterAttrs{
			LinkIndex: index,
			Parent:    parent,
			Handle:    1,
			Protocol:  unix.ETH_P_ALL,
			Priority:  filterPriority + order,
		},
		Fd:           entry.FD(),
		Name:         "xray_ebpf",
		DirectAction: true,
	}
	// Those that only track packets stay behind the others on ingress: 2 is taken there.
	if onAndroid && (!ingress || (order == 0 && index != loopbackIndex)) {
		filter.Priority = androidPriority + order
	}
	err = netlink.FilterReplace(filter)
	if err != nil && filter.Priority < filterPriority {
		// Android up to 11 may have its own there
		filter.Priority = filterPriority + order
		err = netlink.FilterReplace(filter)
	}
	if err != nil {
		return errors.New("failed to add the filter").Base(err)
	}
	i.filters = append(i.filters, filter)
	i.closers = append(i.closers, func() error {
		err := netlink.FilterDel(filter)
		if goerrors.Is(err, unix.EINVAL) {
			return nil // the qdisc is gone
		}
		return ignoreGone(err)
	})
	return nil
}

// listRoutes returns the routes of both IP versions in table, or in all but that of the inbound if it is
// RT_TABLE_UNSPEC.
func listRoutes(table int) ([]netlink.Route, error) {
	var routes []netlink.Route
	for attempt := 0; ; attempt++ {
		routes = routes[:0]
		err := netlink.RouteListFilteredIter(netlink.FAMILY_ALL, &netlink.Route{Table: table}, netlink.RT_FILTER_TABLE, func(route netlink.Route) bool {
			if route.Table != captureTable {
				routes = append(routes, route)
			}
			return true
		})
		// the routes changed while they were listed
		if goerrors.Is(err, netlink.ErrDumpInterrupted) && attempt < 3 {
			continue
		}
		if err != nil && !goerrors.Is(err, netlink.ErrDumpInterrupted) {
			return nil, err
		}
		return routes, nil
	}
}

// localPrefixes returns the addresses that routes deliver to this host.
func localPrefixes(routes []netlink.Route) map[netip.Prefix]struct{} {
	prefixes := make(map[netip.Prefix]struct{}, len(routes))
	for _, route := range routes {
		switch route.Type {
		case unix.RTN_LOCAL, unix.RTN_BROADCAST, unix.RTN_ANYCAST:
		default:
			continue
		}
		if route.Dst == nil {
			continue
		}
		addr, ok := netip.AddrFromSlice(route.Dst.IP)
		if !ok {
			continue
		}
		if ones, bits := route.Dst.Mask.Size(); bits == 32 {
			prefixes[netip.PrefixFrom(addr.Unmap(), ones)] = struct{}{}
		} else {
			prefixes[netip.PrefixFrom(addr, ones)] = struct{}{}
		}
	}
	return prefixes
}

// defaultInterfaces returns the interfaces that have a default route in any table, or one of the halves or parts
// of it that VPNs add, so as to leave the default route itself alone.
func defaultInterfaces(routes []netlink.Route) map[int]struct{} {
	interfaces := make(map[int]struct{})
	for _, route := range routes {
		if route.Type != unix.RTN_UNICAST {
			continue
		}
		if route.Dst != nil {
			ones, bits := route.Dst.Mask.Size()
			if ones > 1 && !(bits == 128 && ones <= 3) {
				continue
			}
		}
		if route.LinkIndex != 0 {
			interfaces[route.LinkIndex] = struct{}{}
		}
		for _, hop := range route.MultiPath {
			interfaces[hop.LinkIndex] = struct{}{}
		}
	}
	return interfaces
}
