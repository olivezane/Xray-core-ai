//go:build !linux && !openbsd

package dokodemo

import (
	"net"

	"github.com/xtls/xray-core/common/errors"
)

func FakeUDP(addr *net.UDPAddr, mark int) (net.PacketConn, error) {
	return nil, &net.OpError{Op: "fake", Err: errors.New("!linux")}
}
