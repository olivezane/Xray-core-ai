package buf_test

import (
	"io"
	"testing"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/bytespool"
)

// These benchmarks read from TestReader, in copy_test.go, which fills whatever
// it is handed the way a saturated socket does.

// BenchmarkBufferNewRelease is one buffer's whole life: the allocation a read
// makes and the release the write that follows it makes.
func BenchmarkBufferNewRelease(b *testing.B) {
	b.ReportAllocs()
	for b.Loop() {
		buf.New().Release()
	}
}

// BenchmarkBytespoolAllocFree is the pool round trip underneath it.
func BenchmarkBytespoolAllocFree(b *testing.B) {
	b.ReportAllocs()
	for b.Loop() {
		bytespool.Free(bytespool.Alloc(buf.Size))
	}
}

// BenchmarkPipe is the loop a proxied connection spends its life in: read a
// buffer from one side, hand it to the other, which releases it. Allocations
// per operation are allocations per buffer of traffic.
func BenchmarkPipe(b *testing.B) {
	reader := buf.NewReader(TestReader{})
	writer := buf.Discard

	b.SetBytes(int64(buf.Size))
	b.ReportAllocs()
	for b.Loop() {
		mb, err := reader.ReadMultiBuffer()
		if err != nil {
			b.Fatal(err)
		}
		if err := writer.WriteMultiBuffer(mb); err != nil {
			b.Fatal(err)
		}
	}
}

// BenchmarkPipeParallel is the same loop on every core at once, which is where
// a shared pool either holds up or starts missing.
func BenchmarkPipeParallel(b *testing.B) {
	b.SetBytes(int64(buf.Size))
	b.ReportAllocs()
	b.RunParallel(func(pb *testing.PB) {
		reader := buf.NewReader(TestReader{})
		writer := buf.Discard
		for pb.Next() {
			mb, err := reader.ReadMultiBuffer()
			if err != nil {
				b.Fatal(err)
			}
			if err := writer.WriteMultiBuffer(mb); err != nil {
				b.Fatal(err)
			}
		}
	})
}

// BenchmarkWriteMultiBuffer is the writev path: what a readv batch costs on its
// way out, including the release of every buffer in it.
func BenchmarkWriteMultiBuffer(b *testing.B) {
	writer := &buf.BufferToBytesWriter{Writer: io.Discard}

	b.SetBytes(int64(buf.Size) * 8)
	b.ReportAllocs()
	for b.Loop() {
		mb := make(buf.MultiBuffer, 0, 8)
		for range 8 {
			bb := buf.New()
			bb.Extend(buf.Size)
			mb = append(mb, bb)
		}
		if err := writer.WriteMultiBuffer(mb); err != nil {
			b.Fatal(err)
		}
	}
}

// BenchmarkCopyStream copies a fixed stretch of a never-ending reader, so the
// whole Copy path is measured and not just its EOF.
func BenchmarkCopyStream(b *testing.B) {
	const streamSize = 1024 * 1024
	b.SetBytes(streamSize)
	b.ReportAllocs()
	for b.Loop() {
		reader := buf.NewReader(io.LimitReader(TestReader{}, streamSize))
		if err := buf.Copy(reader, buf.Discard); err != nil && err != io.EOF {
			b.Fatal(err)
		}
	}
}
