package internet

import (
	"bytes"
	"context"
	"encoding/binary"
	"net/netip"
	"runtime"
	"syscall"
	"testing"
	"time"
)

// An echo request to this host comes back with what it carries, and the socket goes through the dialer controllers.
func TestDialEcho(t *testing.T) {
	var addresses []string
	registration, err := AddDialerController(func(network, address string, _ syscall.RawConn) error {
		addresses = append(addresses, network+" "+address)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	defer registration.Close()

	for _, address := range []string{"127.0.0.1", "::1"} {
		destination := netip.MustParseAddr(address)
		addresses = nil
		conn, err := DialEcho(context.Background(), netip.Addr{}, destination, nil)
		if err != nil {
			t.Skip(err)
		}
		defer conn.Close()
		want := "ip6 [::1]:0"
		if destination.Is4() {
			want = "ip4 127.0.0.1:0"
		}
		if len(addresses) == 0 || addresses[0] != want {
			t.Errorf("controllers were given %q, want %q", addresses, want)
		}
		for sequence := range uint16(3) {
			request := append(make([]byte, 8), bytes.Repeat([]byte{byte(sequence)}, 1001)...)
			binary.BigEndian.PutUint16(request[6:], sequence)
			if err := conn.Write(request); err != nil {
				t.Skip(err)
			}
			conn.SetReadDeadline(time.Now().Add(5 * time.Second))
			reply, err := conn.Read(make([]byte, 2048))
			if err != nil && sequence == 0 && runtime.GOOS != "linux" {
				t.Skip("this host may not answer pings: ", err)
			}
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(reply[6:], request[6:]) {
				t.Errorf("%s: the reply to %d does not have what was sent", address, sequence)
			}
		}
	}
	if _, err := DialEcho(context.Background(), netip.MustParseAddr("::1"), netip.MustParseAddr("127.0.0.1"), nil); err == nil {
		t.Error("an address of another family was taken for the source")
	}
}
