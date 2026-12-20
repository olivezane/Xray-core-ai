package command_test

import (
	"context"
	"strings"
	"testing"

	"github.com/xtls/xray-core/app/observatory/command"
	"google.golang.org/protobuf/proto"
)

type fakeObservatory struct{}

func (fakeObservatory) GetObservation(context.Context) (proto.Message, error) { return nil, nil }

func TestNewServiceTakesExplicitDeps(t *testing.T) {
	ctx := context.Background()
	_, err := command.NewService(ctx, &command.Config{}, command.Deps{})
	if err == nil {
		t.Fatal("an observatory service was built without an observatory")
	}
	if !strings.Contains(err.Error(), "requires an observatory") {
		t.Fatalf("unexpected error: %v", err)
	}
	service, err := command.NewService(ctx, &command.Config{}, command.Deps{Observatory: fakeObservatory{}})
	if err != nil {
		t.Fatal(err)
	}
	if service == nil {
		t.Fatal("no service")
	}
}
