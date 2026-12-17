package geodata

import (
	"context"
	"net/netip"

	"github.com/xtls/xray-core/common/errors"
	"go4.org/netipx"
)

// IPRulesToSet returns the addresses that rules written as the ip field of a
// routing rule stand for: CIDRs, "geoip:cn" or "ext:file:tag", each optionally
// negated with "!" ("!10.0.0.0/8", "geoip:!cn"). The rules are read as that
// field reads them, as alternatives, so the set is their union, and a negated
// rule adds every address outside it, of both IP versions, as it would match
// them.
//
// It is for settings that need the addresses themselves instead of a matcher,
// such as the system routes of a TUN.
func IPRulesToSet(rules []string) (*netipx.IPSet, error) {
	parsed, err := ParseIPRules(rules)
	if err != nil {
		return nil, err
	}

	var all netipx.IPSetBuilder
	for i, rule := range parsed {
		var one netipx.IPSetBuilder
		var reverse bool
		switch v := rule.Value.(type) {
		case *IPRule_Custom:
			prefix, err := cidrToPrefix(v.Custom.GetCidr())
			if err != nil {
				return nil, errors.New("illegal ip rule: ", rules[i]).Base(err)
			}
			one.AddPrefix(prefix)
			reverse = v.Custom.GetReverseMatch()
		case *IPRule_Geoip:
			cidrs, err := loadIP(v.Geoip.GetFile(), v.Geoip.GetCode())
			if err != nil {
				return nil, errors.New("illegal ip rule: ", rules[i]).Base(err)
			}
			for _, c := range cidrs {
				prefix, err := cidrToPrefix(c)
				if err != nil {
					// a broken entry of a list file is skipped, as the matcher does
					errors.LogWarningInner(context.Background(), err, "ignore an entry of ", rules[i])
					continue
				}
				one.AddPrefix(prefix)
			}
			reverse = v.Geoip.GetReverseMatch()
		default:
			return nil, errors.New("illegal ip rule: ", rules[i])
		}
		if reverse {
			one.Complement()
		}
		set, err := one.IPSet()
		if err != nil {
			return nil, errors.New("illegal ip rule: ", rules[i]).Base(err)
		}
		all.AddSet(set)
	}
	return all.IPSet()
}

func cidrToPrefix(c *CIDR) (netip.Prefix, error) {
	addr, ok := netip.AddrFromSlice(c.GetIp())
	if !ok {
		return netip.Prefix{}, errors.New("invalid IP ", c.GetIp())
	}
	// as the matcher reads it: an address of 16 bytes is IPv6, even one that maps IPv4
	prefix := netip.PrefixFrom(addr, int(c.GetPrefix()))
	if !prefix.IsValid() {
		return netip.Prefix{}, errors.New("invalid prefix ", addr, "/", c.GetPrefix())
	}
	return prefix.Masked(), nil
}
