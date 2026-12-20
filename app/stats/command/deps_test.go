package command_test

import (
	"context"
	"testing"

	"github.com/xtls/xray-core/app/stats"
	"github.com/xtls/xray-core/app/stats/command"
)

func TestNewServiceTakesExplicitDeps(t *testing.T) {
	ctx := context.Background()
	if _, err := command.NewService(ctx, &command.Config{}, command.Deps{}); err == nil {
		t.Fatal("a stats service was built without a stats manager")
	}
	service, err := command.NewService(ctx, &command.Config{}, command.Deps{Stats: new(stats.Instance)})
	if err != nil {
		t.Fatal(err)
	}
	if service == nil {
		t.Fatal("no service")
	}
}
