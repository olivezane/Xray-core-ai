package observatory

import (
	"testing"

	"github.com/xtls/xray-core/app/dispatcher"
	"github.com/xtls/xray-core/app/proxyman"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/extension"
	"github.com/xtls/xray-core/testing/configs"
)

// TestObserverListedBeforeItsDependencies pins the bug wiring fixes: an observer
// created before the dispatcher and the outbound manager used to keep nil for
// both and fail on its first probe.
func TestObserverListedBeforeItsDependencies(t *testing.T) {
	if err := configs.Install(ConfigObjects); err != nil {
		t.Fatal(err)
	}
	v, err := core.New(&core.Config{
		App: []any{
			&Config{},
			&dispatcher.Config{},
			&proxyman.OutboundConfig{},
			&proxyman.InboundConfig{},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	o, ok := core.Feature[extension.Observatory](v)
	if !ok {
		t.Fatal("the instance has no observatory")
	}
	observer := o.(*Observer)
	if observer.ohm == nil || observer.dispatcher == nil {
		t.Fatalf("observer was not wired: ohm=%v dispatcher=%v", observer.ohm, observer.dispatcher)
	}
}
