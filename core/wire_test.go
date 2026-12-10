package core

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/xtls/xray-core/transport/internet"
)

// recorder keeps what the features below saw, in order.
type recorder struct{ calls []string }

// consumer uses provider, and is added to the instance before it.
type consumer struct {
	recorder *recorder
	provider *provider
}

func (*consumer) Type() any    { return (*consumer)(nil) }
func (*consumer) Start() error { return nil }
func (*consumer) Close() error { return nil }

func (c *consumer) Wire(v *Instance) error {
	p, err := RequireFeature[*provider](v)
	if err != nil {
		return err
	}
	c.provider = p
	c.recorder.calls = append(c.recorder.calls, "wire:consumer")
	return nil
}

type provider struct{ recorder *recorder }

func (*provider) Type() any    { return (*provider)(nil) }
func (*provider) Start() error { return nil }
func (*provider) Close() error { return nil }

// TestWireSeesFeaturesAddedLater pins why wiring is its own step: a feature finds
// the features it uses whichever of them the configuration lists first, because
// none of them is wired before all of them exist.
func TestWireSeesFeaturesAddedLater(t *testing.T) {
	rec := &recorder{}
	v := new(Instance)
	c := &consumer{recorder: rec}
	p := &provider{recorder: rec}
	if err := v.AddFeature(c); err != nil {
		t.Fatal(err)
	}
	if c.provider != nil || len(rec.calls) != 0 {
		t.Fatal("AddFeature wired a feature before the instance had all of them")
	}
	if err := v.AddFeature(p); err != nil {
		t.Fatal(err)
	}
	if err := v.wire(); err != nil {
		t.Fatal(err)
	}
	if c.provider != p {
		t.Fatal("the consumer did not find the provider added after it")
	}
	if want := []string{"wire:consumer"}; !slices.Equal(rec.calls, want) {
		t.Fatalf("calls = %v, want %v", rec.calls, want)
	}
}

// TestWireReportsAMissingFeature pins that a feature which cannot work without
// another one fails the build of the instance, naming what is missing, instead of
// waiting for a feature that never comes.
func TestWireReportsAMissingFeature(t *testing.T) {
	v := new(Instance)
	if err := v.AddFeature(&consumer{recorder: &recorder{}}); err != nil {
		t.Fatal(err)
	}
	err := v.wire()
	if err == nil {
		t.Fatal("wire succeeded without the provider")
	}
}

// lateFeature records its own lifecycle.
type lateFeature struct{ calls []string }

func (*lateFeature) Type() any { return (*lateFeature)(nil) }
func (f *lateFeature) Start() error {
	f.calls = append(f.calls, "start")
	return nil
}

func (f *lateFeature) Close() error {
	f.calls = append(f.calls, "close")
	return nil
}

// TestFeatureAddedWhileRunningBelongsToTheInstance pins that a feature added to a
// running instance is started at once, can be found like any other and is closed
// with the instance, instead of being started and then forgotten.
func TestFeatureAddedWhileRunningBelongsToTheInstance(t *testing.T) {
	v := new(Instance)
	if err := v.Start(); err != nil {
		t.Fatal(err)
	}
	late := &lateFeature{}
	if err := v.AddFeature(late); err != nil {
		t.Fatal(err)
	}
	if got, ok := Feature[*lateFeature](v); !ok || got != late {
		t.Fatal("a feature added while running cannot be found")
	}
	if err := v.Close(); err != nil {
		t.Fatal(err)
	}
	if want := []string{"start", "close"}; !slices.Equal(late.calls, want) {
		t.Fatalf("calls = %v, want %v", late.calls, want)
	}
}

// TestMustFeatureNamesTheMissingFeature pins that a feature every instance is
// supposed to have, when missing, panics with its name instead of a bare
// failed type assertion.
func TestMustFeatureNamesTheMissingFeature(t *testing.T) {
	defer func() {
		r := recover()
		err, ok := r.(error)
		if !ok || !strings.Contains(err.Error(), "core.provider") {
			t.Fatalf("panic = %v, want an error naming the missing feature", r)
		}
	}()
	MustFeature[*provider](new(Instance))
}

// TestConnectionsWithoutAnInstance pins that a handler built without an
// instance, as in a unit test, gets no shared connection table.
func TestConnectionsWithoutAnInstance(t *testing.T) {
	if Connections(nil) != nil || Connections(new(Instance)) != nil {
		t.Fatal("an instance without an inbound manager reported a connection table")
	}
}

// TestEachInstanceDialsThroughItsOwnDeps pins that the contexts of an instance
// carry its own DNS client and outbound manager for dialing, even when they are
// derived from a context of another instance.
func TestEachInstanceDialsThroughItsOwnDeps(t *testing.T) {
	a, b := new(Instance), new(Instance)
	ctxA := toContext(context.Background(), a)
	ctxB := toContext(ctxA, b)
	if internet.DialerDepsFromContext(ctxA) != &a.dialerDeps {
		t.Fatal("a context of the first instance does not carry its dialer deps")
	}
	if internet.DialerDepsFromContext(ctxB) != &b.dialerDeps {
		t.Fatal("a context of the second instance carries the first instance's dialer deps")
	}
}
