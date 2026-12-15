package shadowsocks_test

import (
	"bytes"
	"crypto/rand"
	"testing"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	. "github.com/xtls/xray-core/proxy/shadowsocks"
)

// The server hands ReadTCPSession a BufferedReader, which takes back the
// bytes read past the header. Cover a body of several chunks, so data from
// the handshake buffer, the reader's cache and the stream all come in order.
func TestTCPSessionFromBufferedReader(t *testing.T) {
	for _, cipher := range []CipherType{CipherType_AES_128_GCM, CipherType_CHACHA20_POLY1305} {
		user := &protocol.MemoryUser{
			Account: toAccount(&Account{Password: "password", CipherType: cipher}),
		}
		request := &protocol.RequestHeader{
			Version: Version,
			Command: protocol.RequestCommandTCP,
			Address: net.DomainAddress("example.com"),
			Port:    443,
			User:    user,
		}

		payload := make([]byte, 3*buf.Size+123)
		rand.Read(payload)

		var wire bytes.Buffer
		writer, err := WriteTCPRequest(request, &wire)
		if err != nil {
			t.Fatal(err)
		}
		if err := writer.WriteMultiBuffer(buf.MergeBytes(nil, payload)); err != nil {
			t.Fatal(err)
		}

		validator := new(Validator)
		if err := validator.Add(user); err != nil {
			t.Fatal(err)
		}
		// One whole-stream read leaves body bytes cached in the reader.
		cached := &buf.BufferedReader{Reader: buf.NewReader(&wire)}
		decoded, body, err := ReadTCPSession(validator, cached)
		if err != nil {
			t.Fatal(err)
		}
		if decoded.Address.String() != "example.com" || decoded.Port != 443 {
			t.Fatalf("%v: decoded %v:%v", cipher, decoded.Address, decoded.Port)
		}

		var got []byte
		for len(got) < len(payload) {
			mb, err := body.ReadMultiBuffer()
			if err != nil {
				t.Fatalf("%v: %v after %d bytes", cipher, err, len(got))
			}
			for _, b := range mb {
				got = append(got, b.Bytes()...)
			}
			buf.ReleaseMulti(mb)
		}
		if !bytes.Equal(got, payload) {
			t.Fatalf("%v: body mismatch", cipher)
		}
	}
}
