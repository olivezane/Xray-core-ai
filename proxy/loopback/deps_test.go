package loopback_test

import (
	"context"
	"testing"

	"github.com/xtls/xray-core/app/routing"
	"github.com/xtls/xray-core/proxy/loopback"
)

type nopDispatcher struct{ routing.Dispatcher }

func TestNewTakesExplicitDeps(t *testing.T) {
	if _, err := loopback.New(context.Background(), &loopback.Config{}, loopback.Deps{}); err == nil {
		t.Fatal("a loopback outbound was built without a dispatcher")
	}
	if _, err := loopback.New(context.Background(), &loopback.Config{}, loopback.Deps{Dispatcher: nopDispatcher{}}); err != nil {
		t.Fatal(err)
	}
}
