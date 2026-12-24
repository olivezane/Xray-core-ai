package conf

import (
	"context"
	"crypto/rand"
	"fmt"
	"math/big"
	"net"
	"net/netip"
	"runtime"
	"slices"
	"strconv"
	"strings"

	"github.com/xtls/xray-core/common/androidapp"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/geodata"
	"github.com/xtls/xray-core/proxy/tun"
	"go4.org/netipx"
	"google.golang.org/protobuf/proto"
)

type TunConfig struct {
	Name                   string   `json:"name"`
	Desc                   string   `json:"desc"`
	GUID                   string   `json:"guid"`
	MTU                    uint32   `json:"mtu"`
	Gateway                []string `json:"gateway"`
	DNS                    []string `json:"dns"`
	UserLevel              uint32   `json:"userLevel"`
	AutoSystemRoutingTable []string `json:"autoSystemRoutingTable"`
	AutoOutboundsInterface *string  `json:"autoOutboundsInterface"`
	AutoSystemDnsToGateway bool     `json:"autoSystemDnsToGateway"`
	AutoSystemWfpBlockLeak []string `json:"autoSystemWfpBlockLeak"`
	// AutoSystemRoutingTableExclude is taken out of the routes of AutoSystemRoutingTable.
	AutoSystemRoutingTableExclude []string `json:"autoSystemRoutingTableExclude"`
	// AutoSystemIncludePackage, AutoSystemExcludePackage and AutoSystemAndroidUser choose the apps whose traffic
	// the routes of AutoSystemRoutingTable take, on Android when Xray creates the TUN itself.
	AutoSystemIncludePackage []string `json:"autoSystemIncludePackage"`
	AutoSystemExcludePackage []string `json:"autoSystemExcludePackage"`
	AutoSystemAndroidUser    []uint32 `json:"autoSystemAndroidUser"`
}

func (v *TunConfig) Build() (proto.Message, error) {
	config := &tun.Config{
		Name:                   v.Name,
		Desc:                   v.Desc,
		MTU:                    v.MTU,
		Gateway:                v.Gateway,
		DNS:                    v.DNS,
		UserLevel:              v.UserLevel,
		AutoSystemDnsToGateway: v.AutoSystemDnsToGateway,
	}
	if v.GUID != "" {
		// only Windows gives the TUN a GUID, but a config is checked wherever it is loaded
		if _, err := tun.ParseGUID(v.GUID); err != nil {
			return nil, err
		}
		config.GUID = strings.ToLower(v.GUID)
	}
	leaks, err := tun.ExpandWfpBlockLeak(v.AutoSystemWfpBlockLeak)
	if err != nil {
		return nil, err
	}
	config.AutoSystemWfpBlockLeak = leaks
	// Each option needs other settings on the system it takes effect on: the
	// filters go along with the routes of autoSystemRoutingTable, keeping the
	// system's DNS inside the TUN needs DNS servers on it, and
	// autoSystemDnsToGateway points the system DNS at the gateway.
	switch runtime.GOOS {
	case "windows":
		if len(leaks) > 0 && len(v.AutoSystemRoutingTable) == 0 {
			return nil, errors.New("autoSystemWfpBlockLeak needs autoSystemRoutingTable to be set")
		}
		if tun.BlocksSystemDNS(leaks) && len(v.DNS) == 0 {
			return nil, errors.New(`autoSystemWfpBlockLeak "all", "allexceptlan", "dns", "windnsclient", or TCP or UDP port 53, needs dns to be set`)
		}
	case "linux", "freebsd":
		if v.AutoSystemDnsToGateway && len(v.Gateway) == 0 {
			return nil, errors.New("autoSystemDnsToGateway needs gateway to be set")
		}
	}
	routes, err := buildTunSystemRoutes(v.AutoSystemRoutingTable, v.AutoSystemRoutingTableExclude)
	if err != nil {
		return nil, err
	}
	config.AutoSystemRoutingTable = routes
	if err := androidapp.Check(v.AutoSystemIncludePackage, v.AutoSystemExcludePackage, v.AutoSystemAndroidUser); err != nil {
		return nil, err
	}
	config.AutoSystemIncludePackage = v.AutoSystemIncludePackage
	config.AutoSystemExcludePackage = v.AutoSystemExcludePackage
	config.AutoSystemAndroidUser = v.AutoSystemAndroidUser
	// the apps are chosen for the routes, on Android, where they take effect
	selectsApps := len(v.AutoSystemIncludePackage) > 0 || len(v.AutoSystemExcludePackage) > 0 || len(v.AutoSystemAndroidUser) > 0
	if runtime.GOOS == "android" && selectsApps && len(routes) == 0 {
		return nil, errors.New("autoSystemIncludePackage, autoSystemExcludePackage and autoSystemAndroidUser need autoSystemRoutingTable to be set")
	}
	if v.AutoOutboundsInterface != nil {
		config.AutoOutboundsInterface = *v.AutoOutboundsInterface
	}
	if len(routes) > 0 && v.AutoOutboundsInterface == nil {
		config.AutoOutboundsInterface = "auto"
	}

	if config.Name == "" {
		name, err := GetAvailableTunName()
		if err != nil {
			return nil, err
		}
		config.Name = name
	}
	if config.Desc == "" {
		config.Desc = "Wintun"
	}
	if config.MTU == 0 {
		config.MTU = 1500
	}
	return config, nil
}

// buildTunSystemRoutes returns the system routes of autoSystemRoutingTable, less those
// of autoSystemRoutingTableExclude, as CIDRs. Both take what the ip field of a routing
// rule takes, "geoip:cn" or "ext:file:tag" as well as CIDRs, so that a route set can
// come from the same lists as the rules. A list of CIDRs alone, with nothing excluded,
// is kept as it is written.
func buildTunSystemRoutes(include, exclude []string) ([]string, error) {
	if len(include) == 0 {
		if len(exclude) > 0 {
			return nil, errors.New("autoSystemRoutingTableExclude needs autoSystemRoutingTable to be set")
		}
		return nil, nil
	}
	if len(exclude) == 0 && !slices.ContainsFunc(include, func(s string) bool {
		_, err := netip.ParsePrefix(s)
		return err != nil
	}) {
		return include, nil
	}

	includeSet, err := geodata.IPRulesToSet(include)
	if err != nil {
		return nil, errors.New("invalid autoSystemRoutingTable").Base(err)
	}
	var b netipx.IPSetBuilder
	b.AddSet(includeSet)
	if len(exclude) > 0 {
		excludeSet, err := geodata.IPRulesToSet(exclude)
		if err != nil {
			return nil, errors.New("invalid autoSystemRoutingTableExclude").Base(err)
		}
		b.RemoveSet(excludeSet)
	}
	set, err := b.IPSet()
	if err != nil {
		return nil, errors.New("invalid autoSystemRoutingTable").Base(err)
	}
	prefixes := set.Prefixes()
	if len(prefixes) == 0 {
		return nil, errors.New("autoSystemRoutingTableExclude leaves nothing of autoSystemRoutingTable")
	}
	routes := make([]string, len(prefixes))
	for i, p := range prefixes {
		routes[i] = p.String()
	}
	if len(routes) > 1000 {
		errors.LogInfo(context.Background(), "[tun] autoSystemRoutingTable stands for ", len(routes), " routes")
	}
	return routes, nil
}

const (
	tunNamePrefix = "utun"
	minTunIndex   = 10
	maxTunIndex   = 1024
)

func GetAvailableTunName() (string, error) {
	interfaces, err := net.Interfaces()
	if err != nil {
		return "", fmt.Errorf("fail to get system interface information: %w", err)
	}

	usedNames := make(map[string]struct{}, len(interfaces))
	for _, iface := range interfaces {
		usedNames[iface.Name] = struct{}{}
	}

	startIndex, err := randomInt(minTunIndex, maxTunIndex)
	if err != nil {
		return "", fmt.Errorf("fail to generate valid tun name: %w", err)
	}

	rangeSize := maxTunIndex - minTunIndex + 1

	for offset := 0; offset < rangeSize; offset++ {
		index := minTunIndex + (startIndex-minTunIndex+offset)%rangeSize
		name := tunNamePrefix + strconv.Itoa(index)

		if _, exists := usedNames[name]; !exists {
			return name, nil
		}
	}

	return "", fmt.Errorf(
		"no available TUN interface name in range %s%d-%s%d",
		tunNamePrefix,
		minTunIndex,
		tunNamePrefix,
		maxTunIndex,
	)
}

func randomInt(min, max int) (int, error) {
	value, err := rand.Int(
		rand.Reader,
		big.NewInt(int64(max-min+1)),
	)
	if err != nil {
		return 0, err
	}

	return min + int(value.Int64()), nil
}
