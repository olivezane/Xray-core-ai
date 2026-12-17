package freedom_test

import (
	"context"
	"testing"

	"github.com/xtls/xray-core/app/policy"
	"github.com/xtls/xray-core/proxy/freedom"
)

type defaultPolicy struct{}

func (defaultPolicy) ForLevel(uint32) policy.Session { return policy.SessionDefault() }

func TestNewTakesExplicitDeps(t *testing.T) {
	if _, err := freedom.New(context.Background(), &freedom.Config{}, freedom.Deps{}); err == nil {
		t.Fatal("a freedom outbound was built without a policy manager")
	}
	// No instance and no outbound handler in the context.
	if _, err := freedom.New(context.Background(), &freedom.Config{}, freedom.Deps{Policy: defaultPolicy{}}); err != nil {
		t.Fatal(err)
	}
}
