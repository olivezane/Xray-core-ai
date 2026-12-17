package router

import (
	"time"

	"github.com/xtls/xray-core/app/dns"
	routing_session "github.com/xtls/xray-core/app/router/session"
	"github.com/xtls/xray-core/app/routing"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/geodata"
	"github.com/xtls/xray-core/common/log"
	xlua "github.com/xtls/xray-core/common/lua"
	lua "github.com/yuin/gopher-lua"
)

const scriptExecutionTimeout = 6 * time.Second

type scriptEngine struct {
	program *xlua.Program
	pool    *xlua.Pool
	// poolOptions lets tests shrink the pool budgets.
	poolOptions []xlua.PoolOption
}

func newScriptEngine(script string) (*scriptEngine, error) {
	program, err := xlua.Compile(script)
	if err != nil {
		return nil, err
	}
	return &scriptEngine{program: program}, nil
}

func (e *scriptEngine) start(router *Router) error {
	pool, err := xlua.NewPool(router.ctx, scriptExecutionTimeout, e.program.NewStateFactory(
		scriptExecutionTimeout*20,
		256,
		func(L *lua.LState) {
			geodata.RegisterLua(L)
			log.RegisterLua(L)
			router.RegisterLua(L)
			dns.RegisterLua(L, router.dns)
		},
		func(L *lua.LState) error {
			if L.GetGlobal("HandleRoute").Type() != lua.LTFunction {
				return errors.New("routing script must define HandleRoute(...)")
			}
			return nil
		}), e.poolOptions...)
	if err != nil {
		return err
	}

	e.pool = pool
	errors.LogInfo(router.ctx, "routing script initialized")
	return nil
}

func (e *scriptEngine) close() {
	if e.pool != nil {
		e.pool.Close()
	}
}

// luaEvaluateKey marks, in a state's registry, a HandleRoute call made for
// diagnostics, whose balancer picks must not move on.
const luaEvaluateKey = "xray.router.evaluate"

func (e *scriptEngine) pickRoute(ctx routing.Context, commit bool) (routing.Route, error) {
	var outboundTag, ruleTag string
	var routeErr error

	if e.pool == nil {
		return nil, errors.New("routing script is not initialized")
	}
	// Run on the pool context, so that Close stops the script, but count the
	// call as nested when the connection being routed comes from another
	// Lua call, such as a DNS query a script made.
	callCtx := e.pool.Context()
	if rc, ok := ctx.(*routing_session.Context); ok && rc.Ctx != nil {
		callCtx = xlua.PropagateCall(callCtx, rc.Ctx)
	}
	if err := e.pool.WithState(callCtx, 0, func(L *lua.LState) error {
		L.G.Registry.RawSetString(luaEvaluateKey, lua.LBool(!commit))
		defer L.G.Registry.RawSetString(luaEvaluateKey, lua.LNil)
		if err := callLuaRoute(L, ctx); err != nil {
			return err
		}
		outboundTag, ruleTag, routeErr = readLuaRouteResult(L)
		return nil
	}); err != nil {
		return nil, err
	}

	if routeErr != nil {
		return nil, routeErr
	}
	if outboundTag == "" {
		return nil, common.ErrNoClue
	}

	return &Route{Context: ctx, outboundTag: outboundTag, ruleTag: ruleTag, ruleIndex: -1}, nil
}
