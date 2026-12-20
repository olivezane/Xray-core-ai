package command_test

import (
	"context"
	"testing"

	"github.com/xtls/xray-core/app/router"
	"github.com/xtls/xray-core/app/router/command"
)

func TestNewServiceTakesExplicitDeps(t *testing.T) {
	ctx := context.Background()
	if _, err := command.NewService(ctx, &command.Config{}, command.Deps{}); err == nil {
		t.Fatal("a routing service was built without a router")
	}
	service, err := command.NewService(ctx, &command.Config{}, command.Deps{Router: new(router.Router)})
	if err != nil {
		t.Fatal(err)
	}
	if service == nil {
		t.Fatal("no service")
	}
}
