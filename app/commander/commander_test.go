package commander_test

import (
	"context"
	"testing"

	"github.com/golang/mock/gomock"
	"github.com/xtls/xray-core/app/commander"
	"github.com/xtls/xray-core/testing/mocks"
)

func TestNewTakesOutboundManager(t *testing.T) {
	ctx := context.Background()
	if _, err := commander.New(ctx, &commander.Config{Tag: "api"}, nil, nil); err == nil {
		t.Fatal("a commander without a listen address was built without an outbound manager")
	}
	if _, err := commander.New(ctx, &commander.Config{Listen: "127.0.0.1:0"}, nil, nil); err != nil {
		t.Fatalf("a commander with a listen address needs no outbound manager: %v", err)
	}
	ohm := mocks.NewOutboundManager(gomock.NewController(t))
	if _, err := commander.New(ctx, &commander.Config{Tag: "api"}, ohm, nil); err != nil {
		t.Fatal(err)
	}
}
