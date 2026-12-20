package log_test

import (
	gonet "net"
	"testing"

	. "github.com/xtls/xray-core/common/log"
	"github.com/xtls/xray-core/common/net"
)

func TestAccessMessageString(t *testing.T) {
	for _, tc := range []struct {
		name string
		msg  *AccessMessage
		want string
	}{
		{
			name: "destination source, default route",
			msg: &AccessMessage{
				ID:     594128059,
				From:   net.TCPDestination(net.ParseAddress("127.0.0.1"), 46462),
				To:     net.TCPDestination(net.DomainAddress("example.com"), 443),
				Status: AccessAccepted,
				Detour: "socks-in -> direct",
				Route:  "default",
			},
			want: "[594128059] from 127.0.0.1:46462 accepted tcp:example.com:443 [socks-in -> direct] default",
		},
		{
			name: "net.Addr source, tagged rule, email",
			msg: &AccessMessage{
				ID:     7,
				From:   &gonet.TCPAddr{IP: gonet.IPv4(1, 2, 3, 4), Port: 5},
				To:     "tcp:example.org:80",
				Status: AccessAccepted,
				Detour: "socks-in -> block",
				Route:  `rule "ads" (#0)`,
				Email:  "u@example.com",
			},
			want: `[7] from 1.2.3.4:5 accepted tcp:example.org:80 [socks-in -> block] rule "ads" (#0) email: u@example.com`,
		},
		{
			name: "no connection",
			msg: &AccessMessage{
				From:   "DNS",
				To:     "udp:1.1.1.1:53",
				Status: AccessAccepted,
				Detour: "local",
			},
			want: "from DNS accepted udp:1.1.1.1:53 [local]",
		},
		{
			name: "rejected",
			msg: &AccessMessage{
				ID:     9,
				From:   "1.2.3.4:5",
				To:     "tcp:a:1",
				Status: AccessRejected,
				Reason: "bad auth",
			},
			want: "[9] from 1.2.3.4:5 rejected tcp:a:1 bad auth",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.msg.String(); got != tc.want {
				t.Errorf("String() =\n  %s\nwant\n  %s", got, tc.want)
			}
		})
	}
}
