package crypto_test

import (
	"bytes"
	"crypto/rand"
	"testing"

	"github.com/xtls/xray-core/common/buf"
	. "github.com/xtls/xray-core/common/crypto"
	"github.com/xtls/xray-core/common/protocol"
)

// stepPadding yields a repeating padding sequence, so a writer and a reader
// built from the same seed agree on every chunk's padding.
type stepPadding struct{ n uint16 }

func (*stepPadding) MaxPaddingLen() uint16 { return 64 }

func (p *stepPadding) NextPaddingLen() uint16 {
	p.n = (p.n + 37) % 65
	return p.n
}

// The writer seals each chunk in place. Cover the case where the size header
// is itself sealed with the same AEAD, padding is on, and the input buffers
// straddle chunk boundaries or are empty.
func TestAuthenticationWriterInPlaceRoundTrip(t *testing.T) {
	key := make([]byte, 16)
	rand.Read(key)
	newAuth := func() *AEADAuthenticator {
		return &AEADAuthenticator{
			AEAD:                    NewAesGcm(key),
			NonceGenerator:          GenerateAEADNonceWithSize(12),
			AdditionalDataGenerator: GenerateEmptyBytes(),
		}
	}

	var payload []byte
	var mb buf.MultiBuffer
	for _, size := range []int{1, 0, buf.Size, 3000, 0, buf.Size - 1, 7, buf.Size} {
		b := buf.New()
		p := b.Extend(int32(size))
		rand.Read(p)
		payload = append(payload, p...)
		mb = append(mb, b)
	}

	var wire bytes.Buffer
	wauth := newAuth()
	w := NewAuthenticationWriter(wauth, &AEADChunkSizeParser{Auth: wauth}, &wire, protocol.TransferTypeStream, &stepPadding{})
	if err := w.WriteMultiBuffer(mb); err != nil {
		t.Fatal(err)
	}
	if err := w.WriteMultiBuffer(nil); err != nil { // end of stream
		t.Fatal(err)
	}

	rauth := newAuth()
	r := NewAuthenticationReader(rauth, &AEADChunkSizeParser{Auth: rauth}, &wire, protocol.TransferTypeStream, &stepPadding{})
	got, err := buf.ReadAllToBytes(&buf.BufferedReader{Reader: r})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("round trip mismatch: got %d bytes, want %d", len(got), len(payload))
	}
}
