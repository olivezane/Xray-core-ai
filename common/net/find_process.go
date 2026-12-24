package net

import (
	"net"
	"slices"
	"sync"
	"time"

	"github.com/xtls/xray-core/common/errors"
)

// processCacheTTL is how long the answer of a lookup, an owner or an error,
// is remembered. Every process rule and every routing script that asks about
// one connection asks within microseconds of each other, and a local port is
// not handed to another process this soon after its owner lets it go.
const processCacheTTL = 2 * time.Second

// processCacheSize bounds the cache; past it, expired entries are dropped.
const processCacheSize = 1024

type processKey struct {
	network, srcIP, destIP string
	srcPort, destPort      uint16
}

type processEntry struct {
	pid     int
	name    string
	path    string
	err     error
	expires time.Time
}

var processCache = struct {
	sync.Mutex
	entries map[processKey]processEntry
}{entries: make(map[processKey]processEntry)}

// findProcessFunc is the platform lookup; tests replace it.
var findProcessFunc = findProcess

// ProcessFinder is a source of what FindProcess returns. found is false if it does not know.
type ProcessFinder func(network, srcIP string, srcPort uint16, destIP string, destPort uint16) (pid int, name, path string, found bool)

var processFinders struct {
	sync.RWMutex
	list []*ProcessFinder
}

// RegisterProcessFinder has FindProcess ask f before the system, until the function it returns is called. f is not
// running anymore when that returns.
func RegisterProcessFinder(f ProcessFinder) (undo func() error) {
	processFinders.Lock()
	defer processFinders.Unlock()
	processFinders.list = append(processFinders.list, &f)
	return func() error {
		processFinders.Lock()
		defer processFinders.Unlock()
		processFinders.list = slices.DeleteFunc(processFinders.list, func(other *ProcessFinder) bool { return other == &f })
		return nil
	}
}

func askProcessFinders(network, srcIP string, srcPort uint16, destIP string, destPort uint16) (pid int, name, path string, found bool) {
	processFinders.RLock()
	defer processFinders.RUnlock()
	for _, f := range processFinders.list {
		if pid, name, path, found = (*f)(network, srcIP, srcPort, destIP, destPort); found {
			return pid, name, path, true
		}
	}
	return 0, "", "", false
}

// FindProcess returns the PID, the name and the absolute path of the local
// process that owns the network ("tcp" or "udp") socket bound to srcIP:srcPort.
// destIP and destPort, when known, tell apart sockets that share a local port.
// The name has no extension on Windows. A source address that is not of this
// machine yields ErrNotLocal, where the platform can only see its own sockets.
func FindProcess(network, srcIP string, srcPort uint16, destIP string, destPort uint16) (PID int, Name string, AbsolutePath string, err error) {
	if network != "tcp" && network != "udp" {
		return 0, "", "", errors.New("process lookup does not support network ", network)
	}
	key := processKey{network: network, srcIP: srcIP, srcPort: srcPort, destIP: destIP, destPort: destPort}
	now := time.Now()

	processCache.Lock()
	entry, found := processCache.entries[key]
	processCache.Unlock()
	if found && now.Before(entry.expires) {
		return entry.pid, entry.name, entry.path, entry.err
	}

	pid, name, path, found := askProcessFinders(network, srcIP, srcPort, destIP, destPort)
	if !found {
		pid, name, path, err = findProcessFunc(network, srcIP, srcPort, destIP, destPort)
	}
	if err != nil {
		pid, name, path = 0, "", ""
	}

	processCache.Lock()
	if len(processCache.entries) >= processCacheSize {
		for k, e := range processCache.entries {
			if !now.Before(e.expires) {
				delete(processCache.entries, k)
			}
		}
		if len(processCache.entries) >= processCacheSize {
			clear(processCache.entries)
		}
	}
	processCache.entries[key] = processEntry{pid: pid, name: name, path: path, err: err, expires: now.Add(processCacheTTL)}
	processCache.Unlock()
	return pid, name, path, err
}

// checkLocalSource returns ErrNotLocal when ip is not an address of this
// machine, for platforms that can only find the owners of their own sockets.
func checkLocalSource(srcIP string) error {
	ip := net.ParseIP(srcIP)
	if ip == nil {
		return errors.New("invalid source IP address: ", srcIP)
	}
	isLocal, err := IsLocal(ip)
	if err != nil {
		return errors.New("failed to determine if address is local: ", err)
	}
	if !isLocal {
		return ErrNotLocal
	}
	return nil
}
