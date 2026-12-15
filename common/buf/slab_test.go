package buf_test

import (
	"testing"

	. "github.com/xtls/xray-core/common/buf"
)

func TestSlabBuffersAreIndependent(t *testing.T) {
	var s Slab
	bs := make([]*Buffer, 20)
	for i := range bs {
		bs[i] = s.New()
		if bs[i].Len() != 0 || bs[i].Cap() != Size {
			t.Fatalf("buffer %d: len %d cap %d", i, bs[i].Len(), bs[i].Cap())
		}
		bs[i].WriteByte(byte(i))
	}
	// Releasing one Buffer leaves its slab neighbours intact.
	bs[3].Release()
	bs[3].Release()
	for i, b := range bs {
		if i == 3 {
			if !b.IsEmpty() {
				t.Fatal("released buffer not empty")
			}
			continue
		}
		if b.Len() != 1 || b.Byte(0) != byte(i) {
			t.Fatalf("buffer %d corrupted", i)
		}
		b.Release()
	}
}

func BenchmarkSlabNew(b *testing.B) {
	var s Slab
	b.ReportAllocs()
	for b.Loop() {
		s.New().Release()
	}
}
