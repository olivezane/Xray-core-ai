package tun

import (
	"context"
	"net"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/platform"
)

// tunFD returns the file descriptor of a TUN device handed over by the
// process that started Xray, or "" when Xray is to create the device itself.
func (c *Config) tunFD() string {
	return platform.NewEnvFlag(platform.TunFdKey).GetValue(func() string { return "" })
}

type InterfaceUpdater struct {
	sync.Mutex

	tunIndex  int
	fixedName string
	iface     *net.Interface
	retriedAt time.Time
	closed    bool
}

// Get returns the interface outbound sockets bind to, looking it up again when
// nothing is resolved: an update that lands between two networks leaves it nil,
// and the next event that would fix it may be seconds away, or never come.
func (updater *InterfaceUpdater) Get() *net.Interface {
	updater.Lock()
	iface := updater.iface
	retry := iface == nil && !updater.closed && time.Since(updater.retriedAt) >= time.Second
	if retry {
		updater.retriedAt = time.Now()
	}
	updater.Unlock()

	if !retry {
		return iface
	}

	updater.Update()

	updater.Lock()
	defer updater.Unlock()

	return updater.iface
}

// IsClosed reports whether the TUN inbound owning this updater is gone.
// transport/internet has no way to unregister a dialer controller, so the
// controller asks this instead of failing every dial of the process.
func (updater *InterfaceUpdater) IsClosed() bool {
	updater.Lock()
	defer updater.Unlock()

	return updater.closed
}

func (updater *InterfaceUpdater) Close() {
	updater.Lock()
	defer updater.Unlock()

	updater.closed = true
	updater.iface = nil
}

func (updater *InterfaceUpdater) Update() {
	updater.Lock()
	defer updater.Unlock()

	if updater.closed {
		return
	}

	got, err := findOutboundInterface(updater.tunIndex, updater.fixedName)
	if err != nil {
		errors.LogInfoInner(context.Background(), err, "[tun] failed to update interface")
		updater.iface = nil
		return
	}

	if got == nil {
		errors.LogInfo(context.Background(), "[tun] failed to update interface > got == nil")
		updater.iface = nil
		return
	}

	if updater.iface != nil && updater.iface.Index == got.Index && updater.iface.Name == got.Name {
		return
	}

	updater.iface = got
	errors.LogInfo(context.Background(), "[tun] update interface ", got.Name, " ", got.Index)
}

// ParseGUID parses a canonical textual GUID, as in
// "00000000-0000-0000-0000-000000000000", into the 16 bytes it denotes.
// The form is all that is accepted, not the other ones uuid.Parse takes,
// such as one without hyphens; the length check is what rules those out.
func ParseGUID(s string) ([16]byte, error) {
	if len(s) != 36 {
		return [16]byte{}, errors.New("invalid guid: ", s, ", want xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx")
	}
	id, err := uuid.Parse(s)
	if err != nil {
		return [16]byte{}, errors.New("invalid guid: ", s, ", want xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx").Base(err)
	}
	return id, nil
}
