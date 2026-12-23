package proxy

import (
	"bytes"
	"context"
	"testing"

	"github.com/xtls/xray-core/common/buf"
)

func TestLastTLSRecordStart(t *testing.T) {
	cases := [][]byte{
		nil,
		bytes.Repeat([]byte{0x00}, 100),
		{0x17, 0x03, 0x03, 0x00, 0x00},
		{0x17, 0x03, 0x00, 0x17, 0x03, 0x03, 0x00, 0x00},
		{0x17, 0x03, 0x03, 0x17},
		append(bytes.Repeat([]byte{0x17}, 50), 0x03, 0x03),
	}
	for i, c := range cases {
		got, want := lastTLSRecordStart(c), bytes.LastIndex(c, TlsApplicationDataStart)
		if got != want {
			t.Errorf("case %d: expected %d, got %d", i, want, got)
		}
	}
}

func TestReshapeMultiBuffer(t *testing.T) {
	payload := make([]byte, buf.Size)
	for i := range payload {
		payload[i] = 0x11
	}
	const index = buf.Size - 100
	copy(payload[index:], TlsApplicationDataStart)

	b := buf.New()
	b.Write(payload)
	mb := ReshapeMultiBuffer(context.Background(), buf.MultiBuffer{b})

	if len(mb) != 2 {
		t.Fatalf("expected 2 buffers, got %d", len(mb))
	}
	if mb[0].Len() != index {
		t.Errorf("expected first part of %d bytes, got %d", index, mb[0].Len())
	}
	if !bytes.Equal(append(mb[0].Bytes(), mb[1].Bytes()...), payload) {
		t.Error("reshape corrupted the payload")
	}
	buf.ReleaseMulti(mb)
}
