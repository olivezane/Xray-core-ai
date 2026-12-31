// Package net is a drop-in replacement to Golang's net package, with some more functionalities.
package net // import "github.com/xtls/xray-core/common/net"

import (
	"net"
	"sync/atomic"
	"time"

	"github.com/xtls/xray-core/common/errors"
)

// defines the maximum time an idle TCP session can survive in the tunnel, so
// it should be consistent across HTTP versions and with other transports.
const ConnIdleTimeout = 300 * time.Second

// consistent with quic-go
const QuicgoH3KeepAlivePeriod = 10 * time.Second

// SafariH2KeepAlivePeriod is from a capture.
const SafariH2KeepAlivePeriod = 45 * time.Second

// FirefoxH2KeepAlivePeriod is network.http.http2.ping-threshold of Firefox.
const FirefoxH2KeepAlivePeriod = 58 * time.Second

var ErrNotLocal = errors.New("the source address is not from local machine.")

var ErrProcessNotFound = errors.New("not found")

type localIPCacheEntry struct {
	addrs      []net.Addr
	lastUpdate time.Time
}

var localIPCache = atomic.Pointer[localIPCacheEntry]{}

// IsLocal reports whether ip is an address of this machine: a loopback
// address, or one assigned to an interface. Interface addresses are cached for
// a minute, but an address the cache misses is looked up again once the cache
// is a few seconds old, so that an interface that has just come up (a TUN
// device, a new DHCP lease) is seen at once.
func IsLocal(ip net.IP) (bool, error) {
	if ip.IsLoopback() {
		return true, nil
	}
	entry := localIPCache.Load()
	if entry != nil {
		age := time.Since(entry.lastUpdate)
		if age <= time.Minute && containsIP(entry.addrs, ip) {
			return true, nil
		}
		if age <= 5*time.Second {
			return false, nil
		}
	}
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return false, err
	}
	localIPCache.Store(&localIPCacheEntry{
		addrs:      addrs,
		lastUpdate: time.Now(),
	})
	return containsIP(addrs, ip), nil
}

func containsIP(addrs []net.Addr, ip net.IP) bool {
	for _, addr := range addrs {
		if ipnet, ok := addr.(*net.IPNet); ok && ipnet.IP.Equal(ip) {
			return true
		}
	}
	return false
}
