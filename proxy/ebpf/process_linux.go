package ebpf

import (
	"encoding/binary"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"

	"github.com/xtls/xray-core/common/androidapp"
	"github.com/xtls/xray-core/common/net"
	"golang.org/x/sys/unix"
)

// originKey is struct origin_key of capture.c.
type originKey struct {
	Addr     [16]byte
	Port     [2]byte
	Protocol uint8
	_        uint8
}

// origin is struct origin of capture.c.
type origin struct {
	Far     [16]byte
	FarPort [2]byte
	_       uint16
	UID     uint32
	PID     uint32
}

// answerProcessLookups has the rules that choose by process ask the kernel side, which saw who made a socket, instead of
// searching through the open files of all processes. On Android there is no other way, and a process is known by the name
// of its package.
func (c *capture) answerProcessLookups() {
	// the kernel has the ID in the PID namespace of the host
	c.knowsPIDs = !c.markSockets && c.owner == uint32(os.Getpid())
	if c.knowsPIDs || onAndroid {
		c.onClose(net.RegisterProcessFinder(c.findProcess))
	}
}

func (c *capture) findProcess(network, srcIP string, srcPort uint16, destIP string, destPort uint16) (pid int, name, path string, found bool) {
	source, err := netip.ParseAddr(srcIP)
	if err != nil {
		return 0, "", "", false
	}
	key := originKey{Addr: source.As16(), Protocol: unix.IPPROTO_UDP}
	if network == "tcp" {
		key.Protocol = unix.IPPROTO_TCP
	}
	binary.BigEndian.PutUint16(key.Port[:], srcPort)
	var o origin
	if err := c.collection.Maps[mapOrigins].Lookup(key, &o); err != nil {
		return 0, "", "", false
	}
	// another process may have had the port before, for a connection to elsewhere
	if destination, err := netip.ParseAddr(destIP); err == nil && network == "tcp" &&
		(destination.As16() != o.Far || destPort != binary.BigEndian.Uint16(o.FarPort[:])) {
		return 0, "", "", false
	}
	if c.knowsPIDs {
		pid = int(o.PID)
	}
	if onAndroid {
		return pid, c.packages.name(o.UID), "", true
	}
	if pid == 0 {
		return 0, "", "", false
	}
	// it fails if the process handed the socket to another and is gone
	path, err = os.Readlink("/proc/" + strconv.Itoa(pid) + "/exe")
	if err != nil {
		return 0, "", "", false
	}
	path = strings.TrimSuffix(path, " (deleted)")
	return pid, filepath.Base(path), path, true
}

// packageNames knows the Android packages by the users their processes run as.
type packageNames struct {
	mu    sync.Mutex
	state string
	names map[uint32]string // by app ID
}

// name returns the name of the package, the first of them if several share the user, or the user ID if there is none.
func (p *packageNames) name(uid uint32) string {
	p.mu.Lock()
	defer p.mu.Unlock()
	if state := installedState(); state != p.state {
		if apps, _, err := installedApps(); err == nil {
			p.state, p.names = state, packagesByID(apps)
		}
	}
	if name := p.names[uid%androidapp.UserRange]; name != "" {
		return name
	}
	return strconv.FormatUint(uint64(uid), 10)
}

func packagesByID(apps map[string]uint32) map[uint32]string {
	names := make(map[uint32]string, len(apps))
	for name, id := range apps {
		if other, found := names[id]; !found || name < other {
			names[id] = name
		}
	}
	return names
}
