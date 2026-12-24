//go:build linux || darwin

package internet

import (
	gonet "net"
	"net/netip"
	"os"
	"runtime"
	"syscall"

	"github.com/xtls/xray-core/common/errors"
	"golang.org/x/sys/unix"
)

// socketControl is a socket that is not in use yet, for a dialer controller.
type socketControl int

func (s socketControl) Control(f func(fd uintptr)) error {
	f(uintptr(s))
	return nil
}

func (socketControl) Read(func(fd uintptr) bool) error  { return errors.New("not to be read") }
func (socketControl) Write(func(fd uintptr) bool) error { return errors.New("not to be written to") }

// listenEcho opens a socket that only takes echo requests, which needs no privileges on macOS, iOS and Android, and none
// on Linux where net.ipv4.ping_group_range has the group of the process. Linux chooses the identifier, like the port of
// a UDP socket, and only gives it the replies with that.
func listenEcho(source netip.Addr, control func(syscall.RawConn) error, id *uint16) (gonet.PacketConn, error) {
	family, proto, address := unix.AF_INET6, unix.IPPROTO_ICMPV6, unix.Sockaddr(&unix.SockaddrInet6{Addr: source.As16()})
	if source.Is4() {
		family, proto, address = unix.AF_INET, unix.IPPROTO_ICMP, &unix.SockaddrInet4{Addr: source.As4()}
	}
	syscall.ForkLock.RLock()
	fd, err := unix.Socket(family, unix.SOCK_DGRAM, proto)
	if err == nil {
		unix.CloseOnExec(fd)
	}
	syscall.ForkLock.RUnlock()
	if err != nil {
		return nil, os.NewSyscallError("socket", err)
	}
	// what net makes of it is a duplicate
	file := os.NewFile(uintptr(fd), "icmp")
	defer file.Close()
	if err := control(socketControl(fd)); err != nil {
		return nil, err
	}
	if err := unix.Bind(fd, address); err != nil {
		return nil, os.NewSyscallError("bind", err)
	}
	if runtime.GOOS != "darwin" && runtime.GOOS != "ios" {
		local, err := unix.Getsockname(fd)
		if err != nil {
			return nil, os.NewSyscallError("getsockname", err)
		}
		switch local := local.(type) {
		case *unix.SockaddrInet4:
			*id = uint16(local.Port)
		case *unix.SockaddrInet6:
			*id = uint16(local.Port)
		}
	}
	return gonet.FilePacketConn(file)
}
