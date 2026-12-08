package rest

import (
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/features/routing"
)

// connectionView is one request being carried. Host is what the request is for
// in the most readable form: the sniffed domain when there is one, the target
// otherwise.
type connectionView struct {
	ID        uint64    `json:"id"`
	Start     time.Time `json:"start"`
	Network   string    `json:"network"`
	Inbound   string    `json:"inbound,omitempty"`
	Source    string    `json:"source,omitempty"`
	User      string    `json:"user,omitempty"`
	Target    string    `json:"target"`
	Host      string    `json:"host"`
	Protocol  string    `json:"protocol,omitempty"`
	Outbound  string    `json:"outbound,omitempty"`
	Balancer  string    `json:"balancer,omitempty"`
	Rule      string    `json:"rule,omitempty"`
	RuleIndex int       `json:"ruleIndex"`
	Upload    int64     `json:"upload"`
	Download  int64     `json:"download"`
}

type connectionsView struct {
	UploadTotal   int64            `json:"uploadTotal"`
	DownloadTotal int64            `json:"downloadTotal"`
	Connections   []connectionView `json:"connections"`
}

func destinationString(d net.Destination) string {
	if !d.IsValid() {
		return ""
	}
	return net.JoinHostPort(d.Address.String(), d.Port.String())
}

func toConnectionView(f *routing.Flow) connectionView {
	v := connectionView{
		ID:        f.ID,
		Start:     f.Start.UTC(),
		Network:   strings.ToLower(f.Target.Network.String()),
		Inbound:   f.Inbound,
		Source:    destinationString(f.Source),
		User:      f.User,
		Target:    destinationString(f.Target),
		Protocol:  f.Protocol,
		Outbound:  f.Outbound,
		Balancer:  f.Balancer,
		Rule:      f.Rule,
		RuleIndex: f.RuleIndex,
		Upload:    f.Upload,
		Download:  f.Download,
	}
	v.Host = v.Target
	if f.Domain != "" {
		v.Host = net.JoinHostPort(f.Domain, f.Target.Port.String())
	}
	return v
}

// flowFilter reads the filters the connection endpoints share: ?inbound,
// ?outbound, ?user and ?network match exactly, ?host matches a part.
func flowFilter(r *http.Request) func(*routing.Flow) bool {
	q := r.URL.Query()
	inbound, outbound, user := q.Get("inbound"), q.Get("outbound"), q.Get("user")
	network, host := strings.ToLower(q.Get("network")), strings.ToLower(q.Get("host"))
	if inbound == "" && outbound == "" && user == "" && network == "" && host == "" {
		return nil
	}
	return func(f *routing.Flow) bool {
		if inbound != "" && f.Inbound != inbound ||
			outbound != "" && f.Outbound != outbound ||
			user != "" && f.User != user ||
			network != "" && strings.ToLower(f.Target.Network.String()) != network {
			return false
		}
		if host != "" {
			v := toConnectionView(f)
			if !strings.Contains(strings.ToLower(v.Host), host) && !strings.Contains(strings.ToLower(v.Target), host) {
				return false
			}
		}
		return true
	}
}

func (a *API) requireFlows(w http.ResponseWriter) (routing.FlowTracker, bool) {
	ft := a.flowTracker()
	if ft == nil {
		writeError(w, http.StatusNotImplemented, "no_tracking", "this dispatcher does not track connections")
		return nil, false
	}
	return ft, true
}

func (a *API) getConnections(w http.ResponseWriter, r *http.Request) {
	ft, ok := a.requireFlows(w)
	if !ok {
		return
	}
	match := flowFilter(r)
	a.serveSnapshot(w, r, func() any {
		view := connectionsView{Connections: []connectionView{}}
		view.UploadTotal, view.DownloadTotal = ft.FlowTotals()
		for _, f := range ft.Flows() {
			if match == nil || match(&f) {
				view.Connections = append(view.Connections, toConnectionView(&f))
			}
		}
		return view
	})
}

// deleteConnections closes every connection, or those the filters match.
func (a *API) deleteConnections(w http.ResponseWriter, r *http.Request) {
	ft, ok := a.requireFlows(w)
	if !ok {
		return
	}
	closed := ft.CloseFlows(flowFilter(r))
	writeJSON(w, http.StatusOK, map[string]int{"closed": closed})
}

func (a *API) deleteConnection(w http.ResponseWriter, r *http.Request) {
	ft, ok := a.requireFlows(w)
	if !ok {
		return
	}
	id, err := strconv.ParseUint(r.PathValue("id"), 10, 64)
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_id", "a connection id is a number")
		return
	}
	if ft.CloseFlows(func(f *routing.Flow) bool { return f.ID == id }) == 0 {
		notFound(w, "connection", r.PathValue("id"))
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// connectionCounts counts the open connections per inbound and per outbound.
func (a *API) connectionCounts() (byInbound, byOutbound map[string]int) {
	byInbound, byOutbound = map[string]int{}, map[string]int{}
	if ft := a.flowTracker(); ft != nil {
		for _, f := range ft.Flows() {
			byInbound[f.Inbound]++
			byOutbound[f.Outbound]++
		}
	}
	return byInbound, byOutbound
}
