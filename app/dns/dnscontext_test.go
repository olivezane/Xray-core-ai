package dns

import (
	"context"
	"testing"
	"time"

	xlua "github.com/xtls/xray-core/common/lua"
	glua "github.com/yuin/gopher-lua"
)

// toDnsContext rebuilds the dispatch context from the DNS server's own, so it
// must carry the Lua call marker across, but not the query's cancellation.
func TestToDnsContextKeepsLuaCallMarker(t *testing.T) {
	pool, err := xlua.NewPool(context.Background(), time.Second, func(context.Context) (*glua.LState, error) {
		return glua.NewState(), nil
	})
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()

	var queryCtx context.Context
	if err := pool.WithState(nil, 0, func(L *glua.LState) error {
		queryCtx = L.Context()
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	dispatchCtx := toDnsContext(queryCtx, "udp:127.0.0.1:53")
	if !xlua.InCall(dispatchCtx) {
		t.Error("a query made from a Lua call lost its marker")
	}
	if queryCtx.Err() == nil || dispatchCtx.Err() != nil {
		t.Error("the dispatch context inherited the query's cancellation")
	}
	if xlua.InCall(toDnsContext(context.Background(), "udp:127.0.0.1:53")) {
		t.Error("a query from outside Lua was marked as inside a Lua call")
	}
}
