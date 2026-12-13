//go:build windows

package net

import (
	"encoding/binary"
	stdnet "net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func assertWindowsCurrentProcess(t *testing.T, network string, pid int, name, path string, err error) {
	t.Helper()
	if err != nil {
		t.Fatalf("%s: %v", network, err)
	}
	if pid != os.Getpid() {
		t.Fatalf("%s: found PID %d, want %d", network, pid, os.Getpid())
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.EqualFold(path, filepath.ToSlash(exe)) {
		t.Fatalf("%s: found path %q, want %q", network, path, filepath.ToSlash(exe))
	}
	if strings.HasSuffix(strings.ToLower(name), ".exe") || strings.Contains(name, "/") {
		t.Fatalf("%s: found name %q, want it without folder or .exe", network, name)
	}
}

func TestFindProcessWindows(t *testing.T) {
	listener, err := stdnet.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	peer, err := stdnet.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()

	for _, c := range []struct {
		name          string
		local, remote stdnet.Addr
	}{
		{"tcp4", nil, listener.Addr()},
		{"udp4", nil, peer.LocalAddr()},
		// an IPv6 socket that connects to an IPv4 address, as the sockets of Java and .NET are
		{"tcp mapped", &stdnet.TCPAddr{IP: stdnet.IPv6zero}, listener.Addr()},
		{"udp mapped", &stdnet.UDPAddr{IP: stdnet.IPv6zero}, peer.LocalAddr()},
	} {
		t.Run(c.name, func(t *testing.T) {
			network := c.remote.Network()
			dialer := &stdnet.Dialer{}
			if c.local != nil {
				dialer.LocalAddr = c.local
			}
			conn, err := dialer.Dial(network, c.remote.String())
			if err != nil {
				t.Skip("cannot dial: ", err)
			}
			defer conn.Close()
			if network == "udp" {
				// a UDP socket is listed once it has sent
				if _, err := conn.Write([]byte{0}); err != nil {
					t.Fatal(err)
				}
			}

			local := netip.MustParseAddrPort(conn.LocalAddr().String())
			remote := netip.MustParseAddrPort(c.remote.String())
			pid, name, path, err := FindProcess(network, "127.0.0.1", local.Port(), "127.0.0.1", remote.Port())
			assertWindowsCurrentProcess(t, network, pid, name, path, err)
		})
	}
}

func TestFindProcessWindowsUnboundUDP(t *testing.T) {
	// listening on the wildcard address, the table holds 0.0.0.0
	conn, err := stdnet.ListenPacket("udp4", "0.0.0.0:0")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	port := uint16(conn.LocalAddr().(*stdnet.UDPAddr).Port)
	pid, name, path, err := FindProcess("udp", "127.0.0.1", port, "", 0)
	assertWindowsCurrentProcess(t, "udp", pid, name, path, err)
}

func TestFindProcessWindowsNonLocal(t *testing.T) {
	if _, _, _, err := FindProcess("tcp", "203.0.113.1", 80, "", 0); err != ErrNotLocal {
		t.Fatalf("expected ErrNotLocal, got %v", err)
	}
}

// windowsTCP4Table builds a MIB_TCPTABLE_OWNER_PID.
func windowsTCP4Table(rows ...[4]uint32) []byte {
	b := make([]byte, 4+24*len(rows))
	binary.NativeEndian.PutUint32(b, uint32(len(rows)))
	for i, r := range rows {
		row := b[4+24*i:]
		state, ip, port, pid := r[0], r[1], r[2], r[3]
		binary.NativeEndian.PutUint32(row[0:], state)
		binary.BigEndian.PutUint32(row[4:], ip)
		binary.BigEndian.PutUint16(row[8:], uint16(port))
		binary.NativeEndian.PutUint32(row[20:], pid)
	}
	return b
}

// windowsUDP4Table builds a MIB_UDPTABLE_OWNER_PID.
func windowsUDP4Table(rows ...[3]uint32) []byte {
	b := make([]byte, 4+12*len(rows))
	binary.NativeEndian.PutUint32(b, uint32(len(rows)))
	for i, r := range rows {
		row := b[4+12*i:]
		ip, port, pid := r[0], r[1], r[2]
		binary.BigEndian.PutUint32(row[0:], ip)
		binary.BigEndian.PutUint16(row[4:], uint16(port))
		binary.NativeEndian.PutUint32(row[8:], pid)
	}
	return b
}

func TestWindowsSearcher(t *testing.T) {
	const loopback = 0x7f000001
	ip := netip.MustParseAddr("127.0.0.1")
	tcp := newSearcher(Network_TCP, AddressFamilyIPv4)
	udp := newSearcher(Network_UDP, AddressFamilyIPv4)

	for _, c := range []struct {
		name      string
		searcher  *searcher
		table     []byte
		wantPID   uint32
		wantMatch searchMatch
	}{
		{"established", tcp, windowsTCP4Table([4]uint32{5, loopback, 1000, 7}), 7, searchExact},
		{"closing", tcp, windowsTCP4Table([4]uint32{8, loopback, 1000, 7}), 7, searchExact},
		{"time wait has no owner", tcp, windowsTCP4Table([4]uint32{11, loopback, 1000, 0}), 0, searchNone},
		{"listener", tcp, windowsTCP4Table([4]uint32{2, loopback, 1000, 7}), 0, searchNone},
		{"other port", tcp, windowsTCP4Table([4]uint32{5, loopback, 1001, 7}), 0, searchNone},
		{"tcp has no wildcard", tcp, windowsTCP4Table([4]uint32{5, 0, 1000, 7}), 0, searchNone},
		{"time wait before live", tcp, windowsTCP4Table([4]uint32{11, loopback, 1000, 0}, [4]uint32{5, loopback, 1000, 9}), 9, searchExact},
		{"udp exact", udp, windowsUDP4Table([3]uint32{loopback, 1000, 7}), 7, searchExact},
		{"udp wildcard", udp, windowsUDP4Table([3]uint32{0, 1000, 7}), 7, searchWildcard},
		{"udp exact over wildcard", udp, windowsUDP4Table([3]uint32{0, 1000, 7}, [3]uint32{loopback, 1000, 9}), 9, searchExact},
		{"truncated", udp, windowsUDP4Table([3]uint32{loopback, 1000, 7})[:10], 0, searchNone},
		{"empty", udp, nil, 0, searchNone},
	} {
		t.Run(c.name, func(t *testing.T) {
			pid, match := c.searcher.Search(c.table, ip, 1000)
			if pid != c.wantPID || match != c.wantMatch {
				t.Fatalf("Search = %d, %d; want %d, %d", pid, match, c.wantPID, c.wantMatch)
			}
		})
	}
}

func TestWindowsSearcherMappedIPv6(t *testing.T) {
	// MIB_UDP6TABLE_OWNER_PID with one row for ::ffff:127.0.0.1
	b := make([]byte, 4+28)
	binary.NativeEndian.PutUint32(b, 1)
	mapped := netip.MustParseAddr("::ffff:127.0.0.1").As16()
	copy(b[4:], mapped[:])
	binary.BigEndian.PutUint16(b[4+20:], 1000)
	binary.NativeEndian.PutUint32(b[4+24:], 7)

	pid, match := newSearcher(Network_UDP, AddressFamilyIPv6).Search(b, netip.MustParseAddr("127.0.0.1"), 1000)
	if pid != 7 || match != searchExact {
		t.Fatalf("Search = %d, %d", pid, match)
	}
}
