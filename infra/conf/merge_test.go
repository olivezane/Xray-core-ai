package conf_test

import (
	"testing"

	"github.com/google/go-cmp/cmp"
	. "github.com/xtls/xray-core/infra/conf"
)

// These cases pin down how Override merges inbounds and outbounds, including
// the corners a reimplementation could get wrong.
func TestOverrideMergeRules(t *testing.T) {
	in := func(tag, protocol string) InboundDetourConfig {
		return InboundDetourConfig{Tag: tag, Protocol: protocol}
	}
	out := func(tag, protocol string) OutboundDetourConfig {
		return OutboundDetourConfig{Tag: tag, Protocol: protocol}
	}
	for _, tc := range []struct {
		name             string
		fn               string
		baseIn, overIn   []InboundDetourConfig
		baseOut, overOut []OutboundDetourConfig
		wantIn           []InboundDetourConfig
		wantOut          []OutboundDetourConfig
	}{
		{
			name:   "an untagged inbound replaces the first untagged one",
			baseIn: []InboundDetourConfig{in("a", "1"), in("", "2"), in("", "3")},
			overIn: []InboundDetourConfig{in("", "new")},
			wantIn: []InboundDetourConfig{in("a", "1"), in("", "new"), in("", "3")},
		},
		{
			name:   "a tag twice in the base: only the first is replaced",
			baseIn: []InboundDetourConfig{in("x", "1"), in("x", "2")},
			overIn: []InboundDetourConfig{in("x", "new")},
			wantIn: []InboundDetourConfig{in("x", "new"), in("x", "2")},
		},
		{
			name:   "a new inbound tag twice in one file: the second replaces the first",
			baseIn: []InboundDetourConfig{in("a", "1")},
			overIn: []InboundDetourConfig{in("x", "first"), in("x", "second")},
			wantIn: []InboundDetourConfig{in("a", "1"), in("x", "second")},
		},
		{
			name:    "a new outbound tag twice in one file: both are prepended",
			baseOut: []OutboundDetourConfig{out("a", "1")},
			overOut: []OutboundDetourConfig{out("x", "first"), out("x", "second")},
			wantOut: []OutboundDetourConfig{out("x", "first"), out("x", "second"), out("a", "1")},
		},
		{
			name:    "a new outbound tag twice in a tail file: the second replaces the first",
			fn:      "99_tail.json",
			baseOut: []OutboundDetourConfig{out("a", "1")},
			overOut: []OutboundDetourConfig{out("x", "first"), out("x", "second")},
			wantOut: []OutboundDetourConfig{out("a", "1"), out("x", "second")},
		},
		{
			name:    "replaced outbounds keep their place, new ones go first in file order",
			fn:      "/etc/xray/20_out.json",
			baseOut: []OutboundDetourConfig{out("a", "1"), out("b", "2")},
			overOut: []OutboundDetourConfig{out("n1", "x"), out("b", "new"), out("n2", "y")},
			wantOut: []OutboundDetourConfig{out("n1", "x"), out("n2", "y"), out("a", "1"), out("b", "new")},
		},
		{
			name:    "tail matches anywhere in the name, in any case",
			fn:      "/etc/TaiL.d/out.json",
			baseOut: []OutboundDetourConfig{out("a", "1")},
			overOut: []OutboundDetourConfig{out("n", "x")},
			wantOut: []OutboundDetourConfig{out("a", "1"), out("n", "x")},
		},
		{
			name:    "an untagged outbound replaces the first untagged one",
			baseOut: []OutboundDetourConfig{out("", "1"), out("a", "2")},
			overOut: []OutboundDetourConfig{out("", "new")},
			wantOut: []OutboundDetourConfig{out("", "new"), out("a", "2")},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := &Config{InboundConfigs: tc.baseIn, OutboundConfigs: tc.baseOut}
			c.Override(&Config{InboundConfigs: tc.overIn, OutboundConfigs: tc.overOut}, tc.fn)
			if diff := cmp.Diff(tc.wantIn, c.InboundConfigs); diff != "" {
				t.Errorf("inbounds (-want +got):\n%s", diff)
			}
			if diff := cmp.Diff(tc.wantOut, c.OutboundConfigs); diff != "" {
				t.Errorf("outbounds (-want +got):\n%s", diff)
			}
		})
	}
}
