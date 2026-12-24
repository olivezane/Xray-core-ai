//go:build !linux && !darwin

package internet

import (
	gonet "net"
	"net/netip"
	"syscall"

	"github.com/xtls/xray-core/common/errors"
)

// listenEcho is for systems that have sockets for echo requests which need no privileges, see echo_unix.go.
func listenEcho(netip.Addr, func(syscall.RawConn) error, *uint16) (gonet.PacketConn, error) {
	return nil, errors.New("not on this system")
}
