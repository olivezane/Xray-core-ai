package ebpf

import (
	goerrors "errors"
	"net/netip"
	"strings"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/rlimit"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"golang.org/x/sys/unix"
)

// The programs and maps of capture.c.
const (
	programCaptureForward     = "capture_forward"
	programCaptureLocalL2     = "capture_local_l2"
	programCaptureLocalL3     = "capture_local_l3"
	programCaptureLocalL3Back = "capture_local_l3_back"
	programTrackForward       = "track_forward"
	programTrackLocal         = "track_local"
	programMarkMoved          = "mark_moved"
	programSteer              = "steer"
	programOwnSocket          = "own_socket"

	mapSettings          = "settings"
	mapLocalAddresses    = "local_addresses"
	mapExcludedAddresses = "excluded_addresses"
	mapExcludedPorts     = "excluded_ports"
	mapUsers             = "users"
	mapSources           = "sources"
	mapSourceMACs        = "source_macs"
	mapOrigins           = "origins"
	mapListeners         = "listeners"
	mapSocketOwners      = "socket_owners"
	mapOwnCookies        = "own_cookies" // LEGACY only
)

// variant is a set of programs and maps. What it is without, the inbound does in another way.
type variant struct {
	linux   string // the first version that has all it needs, some distributions add that to older ones
	spec    func() (*ebpf.CollectionSpec, error)
	without []string
}

// variants are in the order of preference.
var variants = []variant{
	{linux: "5.9", spec: loadCapture},
	{linux: "5.2", spec: loadCapture, without: []string{programSteer, mapListeners, programOwnSocket, programCaptureLocalL3}},
	{linux: "4.14", spec: loadLegacy},
}

// load loads the first variant that the kernel takes.
func (c *capture) load() error {
	excluded := make([]netip.Prefix, 0, len(c.config.ExcludedIp))
	for _, cidr := range c.config.ExcludedIp {
		prefix, err := netip.ParsePrefix(cidr)
		if err != nil {
			return errors.New("invalid excluded IP ", cidr).Base(err)
		}
		excluded = append(excluded, prefix)
	}
	sources, sourceMACs, err := sourceChoices(c.config)
	if err != nil {
		return err
	}

	// kernels before 5.11 count the maps as locked memory
	if err := rlimit.RemoveMemlock(); err != nil {
		errors.LogInfoInner(c.ctx, err, "[ebpf] failed to remove the limit of locked memory")
	}
	sizes := map[string]int{mapExcludedAddresses: len(excluded), mapSources: len(sources), mapSourceMACs: len(sourceMACs)}
	for _, v := range variants {
		if err = c.loadVariant(v, sizes); err == nil {
			errors.LogInfo(c.ctx, "[ebpf] using the programs for Linux ", v.linux)
			break
		}
		if goerrors.Is(err, unix.EPERM) {
			return errors.New("not permitted to load eBPF programs: run as root, or with CAP_NET_ADMIN and CAP_BPF, which is CAP_SYS_ADMIN before Linux 5.8").Base(err)
		}
		errors.LogInfoInner(c.ctx, err, "[ebpf] the kernel does not take the programs for Linux ", v.linux)
		var verifierErr *ebpf.VerifierError
		if goerrors.As(err, &verifierErr) {
			errors.LogDebug(c.ctx, "[ebpf] ", strings.Join(verifierErr.Log, "\n"))
		} else if goerrors.Is(err, unix.EACCES) {
			// not the verifier, which has the same error
			return errors.New("the security policy of the system (SELinux) does not permit eBPF programs: on Android, start Xray from a root shell or a service of Magisk, KernelSU or APatch").Base(err)
		}
	}
	if err != nil {
		return errors.New("failed to load the eBPF programs, which need Linux ", variants[len(variants)-1].linux, " or later").Base(err)
	}
	c.onClose(func() error {
		c.collection.Close()
		return nil
	})

	for _, prefix := range excluded {
		if err := c.collection.Maps[mapExcludedAddresses].Put(newAddressKey(prefix), uint8(1)); err != nil {
			return errors.New("failed to exclude ", prefix).Base(err)
		}
	}
	for index, bits := range excludedPorts(c.config) {
		if err := c.collection.Maps[mapExcludedPorts].Put(index, bits); err != nil {
			return errors.New("failed to exclude the ports").Base(err)
		}
	}
	for key, choice := range sources {
		if err := c.collection.Maps[mapSources].Put(key, choice); err != nil {
			return errors.New("failed to choose the sources").Base(err)
		}
	}
	for mac, choice := range sourceMACs {
		if err := c.collection.Maps[mapSourceMACs].Put(mac, choice); err != nil {
			return errors.New("failed to choose the sources").Base(err)
		}
	}
	return nil
}

// loadVariant loads v. sizes are of the maps that are as large as what the config has for them.
func (c *capture) loadVariant(v variant, sizes map[string]int) error {
	spec, err := v.spec()
	if err != nil {
		return err
	}
	for _, name := range v.without {
		delete(spec.Programs, name)
		delete(spec.Maps, name)
	}
	for name, size := range sizes {
		spec.Maps[name].MaxEntries = uint32(max(size, 1))
	}
	c.collection, err = ebpf.NewCollection(spec)
	return err
}

// program returns the program with this name, or that for interfaces with or without a link layer header if there is
// one for each.
func (c *capture) program(name string, linkHeader bool) *ebpf.Program {
	if program := c.collection.Programs[name]; program != nil {
		return program
	}
	if linkHeader {
		return c.collection.Programs[name+"_l2"]
	}
	return c.collection.Programs[name+"_l3"]
}

// settings is struct settings of capture.c.
type settings struct {
	Started              uint64
	Mark, Owner          uint32
	TCP, UDP, IPv6, DNS  bool
	Users, OnlyUsers     bool
	Sources, OnlySources bool
	Ports                bool
	UDPMask              uint8
	_                    [6]uint8
}

func (c *capture) updateSettings(ipv6 bool) error {
	config := c.config
	// packages are chosen by users too
	packages := onAndroid && config.choosesPackages()
	var now unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_MONOTONIC, &now); err != nil {
		return errors.New("failed to read the clock").Base(err)
	}
	err := c.collection.Maps[mapSettings].Put(uint32(0), settings{
		Started: uint64(now.Nano()),

		Mark:  captureMark,
		Owner: c.owner,
		TCP:   net.HasNetwork(c.config.Networks, net.Network_TCP),
		UDP:   net.HasNetwork(c.config.Networks, net.Network_UDP),
		IPv6:  ipv6,
		DNS:   c.config.CaptureDns,

		Users:       packages || (onAndroid && !config.forwards()) || len(config.IncludedUser) > 0 || len(config.ExcludedUser) > 0,
		OnlyUsers:   len(config.IncludedUser) > 0 || (packages && (len(config.IncludedPackage) > 0 || len(config.AndroidUser) > 0)),
		Sources:     len(config.IncludedSource) > 0 || len(config.ExcludedSource) > 0,
		OnlySources: len(config.IncludedSource) > 0,
		Ports:       len(config.ExcludedPort) > 0,
		UDPMask:     uint8(c.udpSockets - 1),
	})
	if err != nil {
		return errors.New("failed to set the eBPF programs up").Base(err)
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

// whileRunning returns a program that does what program does while this process runs, and lets everything pass once it
// does not, even if it was killed: the kernel empties a program array that no process has open.
func whileRunning(program *ebpf.Program) (_ *ebpf.Program, closeAll func() error, err error) {
	array, err := ebpf.NewMap(&ebpf.MapSpec{Name: "xray_ebpf", Type: ebpf.ProgramArray, KeySize: 4, ValueSize: 4, MaxEntries: 1})
	if err != nil {
		return nil, nil, err
	}
	if err := array.Put(uint32(0), program); err != nil {
		_ = array.Close()
		return nil, nil, err
	}
	entry, err := ebpf.NewProgram(&ebpf.ProgramSpec{
		Name: "xray_ebpf",
		Type: ebpf.SchedCLS,
		Instructions: asm.Instructions{
			// R1 is the packet already. The call only returns if there is no program.
			asm.LoadMapPtr(asm.R2, array.FD()),
			asm.Mov.Imm(asm.R3, 0),
			asm.FnTailCall.Call(),
			asm.Mov.Imm(asm.R0, -1), // TC_ACT_UNSPEC
			asm.Return(),
		},
		License: "MPL-2.0",
	})
	if err != nil {
		_ = array.Close()
		return nil, nil, err
	}
	return entry, func() error { return errors.Combine(entry.Close(), array.Close()) }, nil
}
