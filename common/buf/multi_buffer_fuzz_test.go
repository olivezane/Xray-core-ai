package buf_test

import (
	"bytes"
	"testing"

	"github.com/xtls/xray-core/common/buf"
)

// chunked splits data into buffers whose sizes come from cuts, one byte per
// buffer size, so that the fuzzer controls the layout of the MultiBuffer.
func chunked(data, cuts []byte) buf.MultiBuffer {
	var mb buf.MultiBuffer
	for i := 0; len(data) > 0; i++ {
		n := buf.Size
		if i < len(cuts) {
			n = int(cuts[i])%buf.Size + 1
		}
		n = min(n, len(data))
		b := buf.New()
		b.Write(data[:n])
		mb = append(mb, b)
		data = data[n:]
	}
	return mb
}

func multiBytes(mb buf.MultiBuffer) []byte {
	var out []byte
	for _, b := range mb {
		out = append(out, b.Bytes()...)
	}
	return out
}

// FuzzMultiBufferSplits runs the MultiBuffer operations that move payload
// between proxies, and checks that no byte is lost, duplicated or reordered.
func FuzzMultiBufferSplits(f *testing.F) {
	f.Add([]byte("hello world"), []byte{2, 0, 7}, uint16(3), uint16(4))
	f.Add(bytes.Repeat([]byte{0xab}, 3*buf.Size+5), []byte{255, 1}, uint16(buf.Size), uint16(buf.Size+1))
	f.Add([]byte{}, []byte{}, uint16(0), uint16(0))
	f.Add([]byte{1}, []byte{}, uint16(9000), uint16(1))
	f.Fuzz(func(t *testing.T, data, cuts []byte, splitSize, readSize uint16) {
		if len(data) > 16*buf.Size {
			return
		}
		mb := buf.Compact(chunked(data, cuts))
		if got := mb.Len(); got != int32(len(data)) {
			t.Fatalf("Compact kept %d of %d bytes", got, len(data))
		}

		rest, first := buf.SplitSize(mb, int32(splitSize))
		if first.Len() > int32(splitSize) {
			t.Fatalf("SplitSize(%d) split %d bytes", splitSize, first.Len())
		}
		p := make([]byte, readSize)
		rest, n := buf.SplitBytes(rest, p)
		if n > len(p) {
			t.Fatalf("SplitBytes wrote %d bytes into %d", n, len(p))
		}

		got := append(append(multiBytes(first), p[:n]...), multiBytes(rest)...)
		if !bytes.Equal(got, data) {
			t.Fatalf("payload changed: got %x, want %x", got, data)
		}
		buf.ReleaseMulti(first)
		buf.ReleaseMulti(rest)
	})
}

// FuzzBufferReadWrite checks that bytes written to a Buffer read back in the
// same order, however the reads are sized.
func FuzzBufferReadWrite(f *testing.F) {
	f.Add([]byte("payload"), []byte{1, 2, 3})
	f.Add(bytes.Repeat([]byte{7}, buf.Size+10), []byte{0})
	f.Fuzz(func(t *testing.T, data, reads []byte) {
		b := buf.New()
		defer b.Release()
		n, _ := b.Write(data)
		if n != min(len(data), buf.Size) || int(b.Len()) != n {
			t.Fatalf("wrote %d of %d bytes, Len %d", n, len(data), b.Len())
		}
		var got []byte
		for i := 0; !b.IsEmpty(); i++ {
			size := 1
			if i < len(reads) {
				size = int(reads[i]) + 1
			}
			p := make([]byte, size)
			m, err := b.Read(p)
			if err != nil || m == 0 {
				t.Fatalf("Read returned %d, %v with %d bytes left", m, err, b.Len())
			}
			got = append(got, p[:m]...)
		}
		if !bytes.Equal(got, data[:n]) {
			t.Fatalf("read %x, want %x", got, data[:n])
		}
	})
}
