package command_test

import (
	"context"
	"testing"

	"github.com/xtls/xray-core/app/log"
	"github.com/xtls/xray-core/app/log/command"
)

func TestNewServiceTakesExplicitDeps(t *testing.T) {
	ctx := context.Background()
	if _, err := command.NewService(ctx, &command.Config{}, command.Deps{}); err == nil {
		t.Fatal("a logger service was built without a logger")
	}
	service, err := command.NewService(ctx, &command.Config{}, command.Deps{Logger: new(log.Instance)})
	if err != nil {
		t.Fatal(err)
	}
	if service == nil {
		t.Fatal("no service")
	}
}
