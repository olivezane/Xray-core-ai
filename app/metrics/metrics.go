// Package metrics serves the debug endpoints of a running instance: the expvar
// counters and the pprof profiles. The management API (the "api" block) owns the
// port and hands HTTP requests here, so this package never listens by itself.
package metrics

import (
	"context"
	"encoding/json"
	"expvar"
	"net/http"
	"net/http/pprof"
	"strings"

	"github.com/xtls/xray-core/app/observatory"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/extension"
	feature_stats "github.com/xtls/xray-core/features/stats"
)

// DebugHandler is the /debug/vars and /debug/pprof handler of the running instance.
type DebugHandler struct {
	statsManager feature_stats.Manager
	ctx          context.Context
}

// NewDebugHandler returns the /debug/vars and /debug/pprof handler of the running instance,
// for management endpoints that share their port with other protocols.
func NewDebugHandler(ctx context.Context) (http.Handler, error) {
	p := &DebugHandler{ctx: ctx}
	if err := core.RequireFeatures(ctx, func(sm feature_stats.Manager) {
		p.statsManager = sm
	}); err != nil {
		return nil, err
	}
	return p.httpHandler(), nil
}

func (p *DebugHandler) httpHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/debug/vars", p.handleDebugVars)
	mux.HandleFunc("/debug/pprof/", pprof.Index)
	mux.HandleFunc("/debug/pprof/cmdline", pprof.Cmdline)
	mux.HandleFunc("/debug/pprof/profile", pprof.Profile)
	mux.HandleFunc("/debug/pprof/symbol", pprof.Symbol)
	mux.HandleFunc("/debug/pprof/trace", pprof.Trace)
	return mux
}

func (p *DebugHandler) handleDebugVars(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	vars := map[string]json.RawMessage{}
	expvar.Do(func(kv expvar.KeyValue) {
		value := json.RawMessage(kv.Value.String())
		if !json.Valid(value) {
			value = json.RawMessage("null")
		}
		vars[kv.Key] = value
	})
	vars["stats"] = marshalJSON(CounterTree(p.statsManager))
	vars["observatory"] = marshalJSON(p.observatoryStatus())

	payload, err := json.Marshal(vars)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	_, _ = w.Write(payload)
}

func marshalJSON(value any) json.RawMessage {
	data, err := json.Marshal(value)
	if err != nil {
		return json.RawMessage("null")
	}
	return data
}

// CounterTree arranges the traffic counters by kind, then tag or user, then
// direction: {"inbound": {"socks": {"uplink": 1, "downlink": 2}}, "user": {...}}.
func CounterTree(sm feature_stats.Manager) map[string]map[string]map[string]int64 {
	resp := map[string]map[string]map[string]int64{
		"inbound":  {},
		"outbound": {},
		"user":     {},
	}
	sm.VisitCounters(func(name string, counter feature_stats.Counter) bool {
		nameSplit := strings.Split(name, ">>>")
		if len(nameSplit) < 4 {
			return true
		}
		typeName, tagOrUser, direction := nameSplit[0], nameSplit[1], nameSplit[3]
		items, found := resp[typeName]
		if !found {
			items = map[string]map[string]int64{}
			resp[typeName] = items
		}
		if item, found := items[tagOrUser]; found {
			item[direction] = counter.Value()
		} else {
			items[tagOrUser] = map[string]int64{
				direction: counter.Value(),
			}
		}
		return true
	})
	return resp
}

func (p *DebugHandler) observatoryStatus() any {
	feature := core.MustFromContext(p.ctx).GetFeature(extension.ObservatoryType())
	if feature == nil {
		return nil
	}
	observatoryFeature := feature.(extension.Observatory)
	resp := map[string]*observatory.OutboundStatus{}
	if o, err := observatoryFeature.GetObservation(context.Background()); err != nil {
		return err
	} else {
		for _, x := range o.(*observatory.ObservationResult).GetStatus() {
			resp[x.OutboundTag] = x
		}
	}
	return resp
}
