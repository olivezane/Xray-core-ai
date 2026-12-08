package errors_test

import (
	"io"
	"net"
	"testing"

	. "github.com/xtls/xray-core/common/errors"
)

func TestIsMatchesThroughWrapping(t *testing.T) {
	wrapped := New("outer").Base(New("inner").Base(io.EOF))

	if !Is(wrapped, io.EOF) {
		t.Error("Is did not find io.EOF behind two wrappers")
	}
	if Is(wrapped, io.ErrUnexpectedEOF) {
		t.Error("Is matched an error that is not in the chain")
	}
	if Cause(wrapped) != io.EOF {
		t.Error("Cause did not return the root of the chain: ", Cause(wrapped))
	}
	if Cause(nil) != nil {
		t.Error("Cause(nil) is not nil")
	}
	if e := New("no inner"); Cause(e) != e {
		t.Error("Cause of an unwrapped error is not the error itself")
	}
}

func TestAsMatchesThroughWrapping(t *testing.T) {
	opErr := &net.OpError{Op: "dial", Err: io.EOF}
	wrapped := New("dial failed").Base(opErr)

	var target *net.OpError
	if !As(wrapped, &target) || target != opErr {
		t.Error("As did not find the *net.OpError behind the wrapper")
	}
}

func TestAllEqualLooksThroughWrapping(t *testing.T) {
	combined := Combine(io.EOF, New("x").Base(io.EOF))
	if !AllEqual(io.EOF, combined) {
		t.Error("AllEqual(io.EOF, combined) = false")
	}
	if !AllEqual(io.EOF, New("wrapper").Base(combined)) {
		t.Error("AllEqual did not look through a wrapper around the combined error")
	}
	if AllEqual(io.EOF, Combine(io.EOF, io.ErrClosedPipe)) {
		t.Error("AllEqual matched a combination with a different error in it")
	}
	if !AllEqual(io.EOF, io.EOF) {
		t.Error("AllEqual(io.EOF, io.EOF) = false")
	}
}
