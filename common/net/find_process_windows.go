//go:build windows

package net

import (
	"net/netip"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/xtls/xray-core/common/errors"
)

const (
	tcpTableFunc    = "GetExtendedTcpTable"
	tcpTablePidConn = 4
	udpTableFunc    = "GetExtendedUdpTable"
	udpTablePid     = 1
)

var (
	getExTCPTable uintptr
	getExUDPTable uintptr

	once    sync.Once
	initErr error
)

func initWin32API() error {
	h, err := windows.LoadLibrary("iphlpapi.dll")
	if err != nil {
		return errors.New("LoadLibrary iphlpapi.dll failed").Base(err)
	}

	getExTCPTable, err = windows.GetProcAddress(h, tcpTableFunc)
	if err != nil {
		return errors.New("GetProcAddress of ", tcpTableFunc, " failed").Base(err)
	}

	getExUDPTable, err = windows.GetProcAddress(h, udpTableFunc)
	if err != nil {
		return errors.New("GetProcAddress of ", udpTableFunc, " failed").Base(err)
	}

	return nil
}

func findProcess(network, srcIP string, srcPort uint16, destIP string, destPort uint16) (int, string, string, error) {
	once.Do(func() {
		initErr = initWin32API()
	})
	if initErr != nil {
		return 0, "", "", initErr
	}
	if err := checkLocalSource(srcIP); err != nil {
		return 0, "", "", err
	}

	addr, err := netip.ParseAddr(srcIP)
	if err != nil {
		return 0, "", "", errors.New("invalid source IP address: ", srcIP)
	}
	addr = addr.Unmap()

	fn, class, networkType := getExTCPTable, tcpTablePidConn, Network_TCP
	if network == "udp" {
		fn, class, networkType = getExUDPTable, udpTablePid, Network_UDP
	}

	// A dual-stack IPv6 socket that talks to an IPv4 address, as the sockets of
	// Java and .NET do, is listed in the IPv6 table with an IPv4-mapped address.
	families := []AddressFamily{AddressFamilyIPv6}
	if addr.Is4() {
		families = []AddressFamily{AddressFamilyIPv4, AddressFamilyIPv6}
	}
	var pid uint32
	found := false
	for _, family := range families {
		winFamily := windows.AF_INET
		if family == AddressFamilyIPv6 {
			winFamily = windows.AF_INET6
		}
		buf, err := getTransportTable(fn, winFamily, class)
		if err != nil {
			return 0, "", "", err
		}
		p, match := newSearcher(networkType, family).Search(buf, addr, srcPort)
		if match == searchExact {
			pid, found = p, true
			break
		}
		if match == searchWildcard && !found {
			pid, found = p, true
		}
	}
	if !found {
		return 0, "", "", errors.New("no process owns the ", network, " socket ", srcIP, ":", srcPort).Base(ErrProcessNotFound)
	}

	path, err := getExecPathFromPID(pid)
	if err != nil {
		return 0, "", "", errors.New("could not get process path for PID ", pid).Base(err)
	}
	path = filepath.ToSlash(path)
	name := path[strings.LastIndexByte(path, '/')+1:]
	if ext := filepath.Ext(name); strings.EqualFold(ext, ".exe") {
		name = name[:len(name)-len(ext)]
	}
	return int(pid), name, path, nil
}

// TCP states of MIB_TCP_STATE whose rows own no live connection.
const (
	tcpStateClosed    = 1
	tcpStateListen    = 2
	tcpStateTimeWait  = 11
	tcpStateDeleteTCB = 12
)

type searchMatch int

const (
	searchNone searchMatch = iota
	// a UDP socket bound to 0.0.0.0 or [::], which is what Windows binds an
	// unbound UDP socket to at its first sendto
	searchWildcard
	searchExact
)

type searcher struct {
	itemSize int
	port     int
	ip       int
	ipSize   int
	pid      int
	tcpState int
}

// Search finds the owner of the socket bound to ip:port in a table that
// GetExtendedTcpTable or GetExtendedUdpTable filled.
func (s *searcher) Search(b []byte, ip netip.Addr, port uint16) (uint32, searchMatch) {
	if s.itemSize == 0 || len(b) < 4 {
		return 0, searchNone
	}
	n := int(readNativeUint32(b[:4]))
	if rows := (len(b) - 4) / s.itemSize; n > rows {
		n = rows
	}

	var wildcardPID uint32
	match := searchNone
	for i := range n {
		row := b[4+s.itemSize*i : 4+s.itemSize*(i+1)]

		if s.tcpState >= 0 {
			switch readNativeUint32(row[s.tcpState : s.tcpState+4]) {
			case tcpStateClosed, tcpStateListen, tcpStateTimeWait, tcpStateDeleteTCB:
				continue
			}
		}

		// according to MSDN, only the lower 16 bits of dwLocalPort are used and the port number is in network endian.
		// this field can be illustrated as follows depends on different machine endianess:
		//     little endian: [ MSB LSB  0   0  ]   interpret as native uint32 is ((LSB<<8)|MSB)
		//       big  endian: [  0   0  MSB LSB ]   interpret as native uint32 is ((MSB<<8)|LSB)
		// so we need an syscall.Ntohs on the lower 16 bits after read the port as native uint32
		if syscall.Ntohs(uint16(readNativeUint32(row[s.port:s.port+4]))) != port {
			continue
		}

		srcIP, _ := netip.AddrFromSlice(row[s.ip : s.ip+s.ipSize])
		srcIP = srcIP.Unmap()
		pid := readNativeUint32(row[s.pid : s.pid+4])
		if srcIP == ip {
			return pid, searchExact
		}
		if s.tcpState < 0 && srcIP.IsUnspecified() && match == searchNone {
			wildcardPID, match = pid, searchWildcard
		}
	}
	return wildcardPID, match
}

func newSearcher(network Network, family AddressFamily) *searcher {
	var itemSize, port, ip, ipSize, pid int
	tcpState := -1
	switch network {
	case Network_TCP:
		if family == AddressFamilyIPv4 {
			// struct MIB_TCPROW_OWNER_PID
			itemSize, port, ip, ipSize, pid, tcpState = 24, 8, 4, 4, 20, 0
		}
		if family == AddressFamilyIPv6 {
			// struct MIB_TCP6ROW_OWNER_PID
			itemSize, port, ip, ipSize, pid, tcpState = 56, 20, 0, 16, 52, 48
		}
	case Network_UDP:
		if family == AddressFamilyIPv4 {
			// struct MIB_UDPROW_OWNER_PID
			itemSize, port, ip, ipSize, pid = 12, 4, 0, 4, 8
		}
		if family == AddressFamilyIPv6 {
			// struct MIB_UDP6ROW_OWNER_PID
			itemSize, port, ip, ipSize, pid = 28, 20, 0, 16, 24
		}
	}

	return &searcher{
		itemSize: itemSize,
		port:     port,
		ip:       ip,
		ipSize:   ipSize,
		pid:      pid,
		tcpState: tcpState,
	}
}

func getTransportTable(fn uintptr, family int, class int) ([]byte, error) {
	for size, buf := uint32(8), make([]byte, 8); ; {
		ptr := unsafe.Pointer(&buf[0])
		err, _, _ := syscall.Syscall6(fn, 6, uintptr(ptr), uintptr(unsafe.Pointer(&size)), 0, uintptr(family), uintptr(class), 0)

		switch err {
		case 0:
			return buf, nil
		case uintptr(syscall.ERROR_INSUFFICIENT_BUFFER):
			buf = make([]byte, size)
		default:
			return nil, errors.New("syscall error: ", int(err))
		}
	}
}

func readNativeUint32(b []byte) uint32 {
	return *(*uint32)(unsafe.Pointer(&b[0]))
}

func getExecPathFromPID(pid uint32) (string, error) {
	// kernel process starts with a colon in order to distinguish with normal processes
	switch pid {
	case 0:
		// reserved pid for system idle process
		return ":System Idle Process", nil
	case 4:
		// reserved pid for windows kernel image
		return ":System", nil
	}
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return "", err
	}
	defer windows.CloseHandle(h)

	buf := make([]uint16, syscall.MAX_LONG_PATH)
	size := uint32(len(buf))
	err = windows.QueryFullProcessImageName(h, 0, &buf[0], &size)
	if err != nil {
		return "", err
	}
	return syscall.UTF16ToString(buf[:size]), nil
}
