package xdrive

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"

	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
)

var errCounted = errors.New("counted")

type countingDialer struct{ dials atomic.Int32 }

func (d *countingDialer) Dial(context.Context, net.Address, net.Destination, *internet.SocketConfig) (net.Conn, error) {
	d.dials.Add(1)
	return nil, errCounted
}

func (*countingDialer) DestIpAddress() net.IP { return nil }

func scopeWithDialer() (*internet.DialScope, *countingDialer) {
	d := new(countingDialer)
	scope := internet.NewDialScope()
	scope.Set(internet.DialDeps{System: d})
	return scope, d
}

// The pool of database/sql dials with a context that has no scope when it is full.
func TestDBDialsForItsInstance(t *testing.T) {
	own, ownDialer := scopeWithDialer()
	other, otherDialer := scopeWithDialer()
	defer internet.SetDefaultDialScope(other)()

	store, err := newDBStorage(internet.ContextWithDialScope(t.Context(), own), nil,
		&Config{Service: "db", Endpoint: "mysql://192.0.2.1/test/objects", Secrets: []string{"user", "password"}})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if err := store.(*dbStorage).db.PingContext(context.Background()); err == nil {
		t.Fatal("connected")
	}
	if ownDialer.dials.Load() == 0 || otherDialer.dials.Load() != 0 {
		t.Fatalf("dials: own %d, other %d", ownDialer.dials.Load(), otherDialer.dials.Load())
	}
}

func TestStorageIsSharedWithinAnInstance(t *testing.T) {
	config := &Config{Service: "db", Endpoint: "mysql://192.0.2.1/test/shared", Secrets: []string{"user", "password"}}
	open := func(scope *internet.DialScope) *storageOwner {
		owner, err := newStorage(internet.ContextWithDialScope(t.Context(), scope), nil, config)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { owner.release("") })
		return owner
	}
	first, _ := scopeWithDialer()
	second, _ := scopeWithDialer()
	a := open(first)
	if open(first) != a {
		t.Error("one instance does not share its storage")
	}
	if open(second) == a {
		t.Error("two instances share a storage")
	}
}
