package protocol_test

import (
	"bytes"
	"testing"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
)

// fuzzAddressParsers are laid out like the parsers the proxies use: SOCKS
// style with the port last, and VMess style with the port first.
var fuzzAddressParsers = map[string]protocol.AddressSerializer{
	"port-last": protocol.NewAddressParser(
		protocol.AddressFamilyByte(0x01, net.AddressFamilyIPv4),
		protocol.AddressFamilyByte(0x04, net.AddressFamilyIPv6),
		protocol.AddressFamilyByte(0x03, net.AddressFamilyDomain),
	),
	"port-first": protocol.NewAddressParser(
		protocol.AddressFamilyByte(0x01, net.AddressFamilyIPv4),
		protocol.AddressFamilyByte(0x03, net.AddressFamilyIPv6),
		protocol.AddressFamilyByte(0x02, net.AddressFamilyDomain),
		protocol.PortThenAddress(),
	),
}

// FuzzReadAddressPort feeds untrusted bytes to the address parsers, as a
// client does to every proxy inbound. Reading must never panic, and an
// address that was read must write back to bytes that read the same.
func FuzzReadAddressPort(f *testing.F) {
	for _, seed := range [][]byte{
		{0x01, 127, 0, 0, 1, 0, 80},
		{0x04, 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 187},
		append([]byte{0x03, 11}, append([]byte("example.com"), 0, 53)...),
		append([]byte{0x03, 9}, append([]byte("127.0.0.1"), 0, 53)...),
		append([]byte{0x03, 5}, append([]byte("[::1]"), 0, 53)...),
		{0x03, 0, 0, 80}, // an empty domain
		{0, 80, 0x01, 10, 0, 0, 1},
		{0, 80, 0x02, 0},
		{0x0f},
		{0xff},
		{},
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		for name, parser := range fuzzAddressParsers {
			addr, port, err := parser.ReadAddressPort(nil, bytes.NewReader(data))
			if err != nil {
				continue
			}
			var out bytes.Buffer
			if err := parser.WriteAddressPort(&out, addr, port); err != nil {
				t.Fatalf("%s: read %v:%d from %x but cannot write it back: %v", name, addr, port, data, err)
			}
			addr2, port2, err := parser.ReadAddressPort(buf.New(), bytes.NewReader(out.Bytes()))
			if err != nil {
				t.Fatalf("%s: %v:%d written as %x does not read back: %v", name, addr, port, out.Bytes(), err)
			}
			if addr2.String() != addr.String() || port2 != port {
				t.Fatalf("%s: %v:%d read back as %v:%d", name, addr, port, addr2, port2)
			}
		}
	})
}
