package crypto_test

import (
	"bytes"
	"io"
	"testing"

	"github.com/xtls/xray-core/common/buf"
	. "github.com/xtls/xray-core/common/crypto"
	"github.com/xtls/xray-core/common/protocol"
)

func newBenchAuthenticator() *AEADAuthenticator {
	return &AEADAuthenticator{
		AEAD:                    NewAesGcm(make([]byte, 16)),
		NonceGenerator:          GenerateAEADNonceWithSize(12),
		AdditionalDataGenerator: GenerateEmptyBytes(),
	}
}

func fullBuffers(n int) buf.MultiBuffer {
	mb := make(buf.MultiBuffer, n)
	for i := range mb {
		mb[i] = buf.New()
		mb[i].Extend(buf.Size)
	}
	return mb
}

func BenchmarkAuthenticationWriterStream(b *testing.B) {
	w := NewAuthenticationWriter(newBenchAuthenticator(), PlainChunkSizeParser{}, buf.DiscardBytes, protocol.TransferTypeStream, nil)
	const n = 8
	b.SetBytes(n * buf.Size)
	b.ReportAllocs()
	for b.Loop() {
		if err := w.WriteMultiBuffer(fullBuffers(n)); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkAuthenticationWriterPacket(b *testing.B) {
	w := NewAuthenticationWriter(newBenchAuthenticator(), PlainChunkSizeParser{}, buf.DiscardBytes, protocol.TransferTypePacket, nil)
	b.SetBytes(1200)
	b.ReportAllocs()
	for b.Loop() {
		p := buf.New()
		p.Extend(1200)
		if err := w.WriteMultiBuffer(buf.MultiBuffer{p}); err != nil {
			b.Fatal(err)
		}
	}
}

// repeatReader serves the same ciphertext forever, so each read decrypts
// fresh chunks without measuring the writer.
type repeatReader struct {
	data []byte
	off  int
}

func (r *repeatReader) Read(p []byte) (int, error) {
	if r.off == len(r.data) {
		r.off = 0
	}
	n := copy(p, r.data[r.off:])
	r.off += n
	return n, nil
}

func BenchmarkAuthenticationReaderStream(b *testing.B) {
	// A static nonce lets the reader decrypt the repeated stream.
	newAuth := func() *AEADAuthenticator {
		return &AEADAuthenticator{
			AEAD:                    NewAesGcm(make([]byte, 16)),
			NonceGenerator:          GenerateStaticBytes(make([]byte, 12)),
			AdditionalDataGenerator: GenerateEmptyBytes(),
		}
	}
	var cache bytes.Buffer
	w := NewAuthenticationWriter(newAuth(), PlainChunkSizeParser{}, &cache, protocol.TransferTypeStream, nil)
	const n = 8
	if err := w.WriteMultiBuffer(fullBuffers(n)); err != nil {
		b.Fatal(err)
	}
	r := NewAuthenticationReader(newAuth(), PlainChunkSizeParser{}, &repeatReader{data: cache.Bytes()}, protocol.TransferTypeStream, nil)
	b.SetBytes(n * buf.Size)
	b.ReportAllocs()
	for b.Loop() {
		var total int32
		for total < n*buf.Size {
			mb, err := r.ReadMultiBuffer()
			if err != nil && err != io.EOF {
				b.Fatal(err)
			}
			total += mb.Len()
			buf.ReleaseMulti(mb)
		}
	}
}
