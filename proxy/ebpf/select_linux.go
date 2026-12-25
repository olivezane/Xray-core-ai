package ebpf

import (
	"encoding/binary"
	"math/bits"
	"net"
	"net/netip"
	"strings"
	"time"

	"github.com/xtls/xray-core/common/androidapp"
	"github.com/xtls/xray-core/common/errors"
)

// What the maps say about a user or a host, enum choice of capture.c.
const (
	choiceIncluded uint8 = 1
	choiceExcluded uint8 = 2
)

// These are replaced by tests.
var installedApps, installedState = androidapp.Installed, androidapp.State

// androidInterval is how often to look whether apps were installed or removed.
const androidInterval = 3 * time.Second

// userKey is struct user_key of capture.c.
type userKey struct {
	PrefixLen uint32
	UID       [4]byte
}

// userKeys returns the prefixes that cover r.
func userKeys(r androidapp.UIDRange) []userKey {
	var keys []userKey
	for from, to := uint64(r.From), uint64(r.To); from <= to; {
		// the largest block that starts at from and does not go past to
		size := min(bits.TrailingZeros64(from|1<<32), bits.Len64(to-from+1)-1)
		key := userKey{PrefixLen: uint32(32 - size)}
		binary.BigEndian.PutUint32(key.UID[:], uint32(from))
		keys = append(keys, key)
		from += 1 << size
	}
	return keys
}

// userChoices returns what the map of users has to have. What is in both is excluded.
func userChoices(included, excluded []androidapp.UIDRange) map[userKey]uint8 {
	choices := make(map[userKey]uint8)
	excluded = androidapp.MergeUIDRanges(excluded)
	for _, r := range androidapp.MergeUIDRanges(included) {
		// the more specific prefix counts in the map, so nothing of excluded may be left in it
		from, done := r.From, false
		for _, e := range excluded {
			if e.To < from || e.From > r.To {
				continue
			}
			if e.From > from {
				for _, key := range userKeys(androidapp.UIDRange{From: from, To: e.From - 1}) {
					choices[key] = choiceIncluded
				}
			}
			if e.To >= r.To {
				done = true
				break
			}
			from = e.To + 1
		}
		if !done {
			for _, key := range userKeys(androidapp.UIDRange{From: from, To: r.To}) {
				choices[key] = choiceIncluded
			}
		}
	}
	for _, r := range excluded {
		for _, key := range userKeys(r) {
			choices[key] = choiceExcluded
		}
	}
	return choices
}

// choosesPackages reports whether the config chooses Android apps or users.
func (c *Config) choosesPackages() bool {
	return len(c.IncludedPackage) > 0 || len(c.ExcludedPackage) > 0 || len(c.AndroidUser) > 0
}

func uidRanges(ranges []*UserRange) []androidapp.UIDRange {
	result := make([]androidapp.UIDRange, len(ranges))
	for i, r := range ranges {
		result[i] = androidapp.UIDRange{From: r.From, To: r.To}
	}
	return result
}

// selectUsers fills the map of users, and keeps it up to date on Android.
func (c *capture) selectUsers() error {
	if c.config.choosesPackages() && !onAndroid {
		errors.LogWarning(c.ctx, "[ebpf] includePackage, excludePackage and androidUser are for Android and do nothing here")
	}
	last := installedState() // from before, so that no change is missed
	if err := c.syncUsers(); err != nil {
		return err
	}
	if !onAndroid || !c.config.choosesPackages() {
		return nil
	}
	done, stopped := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(stopped)
		ticker := time.NewTicker(androidInterval)
		defer ticker.Stop()
		for {
			select {
			case <-done:
				return
			case <-ticker.C:
			}
			now := installedState()
			if now == last {
				continue
			}
			if err := c.syncUsers(); err != nil {
				errors.LogWarningInner(c.ctx, err, "[ebpf] failed to follow a change of the installed apps")
				continue
			}
			last = now
		}
	}()
	c.onClose(func() error {
		close(done)
		<-stopped
		return nil
	})
	return nil
}

func (c *capture) syncUsers() error {
	included, excluded := uidRanges(c.config.IncludedUser), uidRanges(c.config.ExcludedUser)
	if onAndroid && c.config.choosesPackages() {
		apps, users, err := installedApps()
		if err != nil {
			return err
		}
		selection, missing := androidapp.Select(c.config.IncludedPackage, c.config.ExcludedPackage, c.config.AndroidUser, apps, users)
		if len(missing) > 0 {
			errors.LogWarning(c.ctx, "[ebpf] not installed, chosen once they are: ", strings.Join(missing, ", "))
		}
		included = append(included, selection.Include...)
		excluded = append(excluded, selection.Exclude...)
	}

	if onAndroid {
		// What it asks is for the devices of a hotspot, so it goes where their traffic does. They could not use the
		// addresses of FakeDNS otherwise.
		dns := androidapp.UIDRange{From: androidTetherDNS, To: androidTetherDNS}
		if c.config.forwards() {
			included = append(included, dns)
		} else {
			excluded = append(excluded, dns)
		}
	}

	choices := userChoices(included, excluded)
	if err := syncPrefixes(c.collection.Maps[mapUsers], c.users, choices); err != nil {
		return errors.New("failed to choose the apps").Base(err)
	}
	return nil
}

// sourceChoices returns what the maps of hosts have to have, by address and by hardware address.
func sourceChoices(config *Config) (map[addressKey]uint8, map[[6]byte]uint8, error) {
	addresses, macs := make(map[addressKey]uint8), make(map[[6]byte]uint8)
	add := func(sources []string, choice uint8) error {
		for _, source := range sources {
			if prefix, err := netip.ParsePrefix(source); err == nil {
				addresses[newAddressKey(prefix)] = choice
				continue
			}
			mac, err := net.ParseMAC(source)
			if err != nil || len(mac) != 6 {
				return errors.New("invalid source ", source)
			}
			macs[[6]byte(mac)] = choice
		}
		return nil
	}
	if err := add(config.GetIncludedSource(), choiceIncluded); err != nil {
		return nil, nil, err
	}
	return addresses, macs, add(config.GetExcludedSource(), choiceExcluded)
}

// excludedPorts returns the bits of the ports that the config leaves out, as the map of that name has them.
func excludedPorts(config *Config) map[uint32]uint64 {
	ports := make(map[uint32]uint64)
	for _, r := range config.ExcludedPort {
		for port := r.From; port <= min(r.To, 65535); port++ {
			ports[port/64] |= 1 << (port % 64)
		}
	}
	return ports
}
