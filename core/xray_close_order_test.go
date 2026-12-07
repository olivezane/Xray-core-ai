package core_test

import (
	"slices"
	"testing"

	. "github.com/xtls/xray-core/core"
)

// lifecycle records what Start and Close of the features below did, in order.
type lifecycle struct{ calls []string }

type outerFeature struct{ recorder *lifecycle }

func (f *outerFeature) Type() any { return (*outerFeature)(nil) }
func (f *outerFeature) Start() error {
	f.recorder.calls = append(f.recorder.calls, "start:outer")
	return nil
}

func (f *outerFeature) Close() error {
	f.recorder.calls = append(f.recorder.calls, "close:outer")
	return nil
}

type innerFeature struct{ recorder *lifecycle }

func (f *innerFeature) Type() any { return (*innerFeature)(nil) }
func (f *innerFeature) Start() error {
	f.recorder.calls = append(f.recorder.calls, "start:inner")
	return nil
}

func (f *innerFeature) Close() error {
	f.recorder.calls = append(f.recorder.calls, "close:inner")
	return nil
}

// TestCloseOrderIsReverseOfStart pins the teardown order: in a feature graph the
// last feature to start is the one built on the others, so it is the one that has
// to stop first.
func TestCloseOrderIsReverseOfStart(t *testing.T) {
	instance := new(Instance)
	recorder := &lifecycle{}
	if err := instance.AddFeature(&outerFeature{recorder: recorder}); err != nil {
		t.Fatal(err)
	}
	if err := instance.AddFeature(&innerFeature{recorder: recorder}); err != nil {
		t.Fatal(err)
	}
	if err := instance.Start(); err != nil {
		t.Fatal(err)
	}
	if err := instance.Close(); err != nil {
		t.Fatal(err)
	}

	want := []string{"start:outer", "start:inner", "close:inner", "close:outer"}
	if !slices.Equal(recorder.calls, want) {
		t.Fatalf("lifecycle = %v, want %v", recorder.calls, want)
	}
}
