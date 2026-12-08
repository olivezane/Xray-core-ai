package rest

import (
	"context"
	"encoding/json"
	goerrors "errors"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/xtls/xray-core/app/metrics"
	"github.com/xtls/xray-core/app/observatory"
	"github.com/xtls/xray-core/app/proxyman"
	routercommand "github.com/xtls/xray-core/app/router/command"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/dns"
	"github.com/xtls/xray-core/features/inbound"
	"github.com/xtls/xray-core/features/routing"
	featurestats "github.com/xtls/xray-core/features/stats"
	"github.com/xtls/xray-core/proxy"
)

// settingsJSON renders settings as the JSON they cross the API as, or nil when
// they are not JSON (a protobuf message).
func settingsJSON(settings any) json.RawMessage {
	tm := serial.ToTypedMessage(settings)
	if tm == nil || len(tm.Value) == 0 || !json.Valid(tm.Value) {
		return nil
	}
	return tm.Value
}

// protocolName is the protocol of proxy settings, e.g. "vless" for
// xray.proxy.vless.inbound.Config.
func protocolName(settings any) string {
	name := serial.NameOf(settings)
	rest, ok := strings.CutPrefix(name, "xray.proxy.")
	if !ok {
		return name
	}
	p, _, _ := strings.Cut(rest, ".")
	return p
}

func portListString(l *net.PortList) string {
	ss := make([]string, 0, len(l.GetRange()))
	for _, r := range l.GetRange() {
		if r.GetFrom() == r.GetTo() {
			ss = append(ss, strconv.Itoa(int(r.GetFrom())))
		} else {
			ss = append(ss, strconv.Itoa(int(r.GetFrom()))+"-"+strconv.Itoa(int(r.GetTo())))
		}
	}
	return strings.Join(ss, ",")
}

// ---- inbounds ----

type inboundView struct {
	Tag         string          `json:"tag"`
	Protocol    string          `json:"protocol"`
	Listen      string          `json:"listen,omitempty"`
	Port        string          `json:"port,omitempty"`
	Users       *int64          `json:"users,omitempty"`
	Connections int             `json:"connections"`
	Receiver    json.RawMessage `json:"receiver,omitempty"`
	Settings    json.RawMessage `json:"settings,omitempty"`
}

func (a *API) inboundView(ctx context.Context, h inbound.Handler, connections int, detail bool) inboundView {
	v := inboundView{Tag: h.Tag(), Protocol: protocolName(h.ProxySettings()), Connections: connections}
	if rc, ok := common.UnwrapSettings(h.ReceiverSettings()).(*proxyman.ReceiverConfig); ok {
		if rc.Listen != nil {
			v.Listen = rc.Listen.AsAddress().String()
		}
		v.Port = portListString(rc.PortList)
	}
	if um := userManager(h); um != nil {
		n := um.GetUsersCount(ctx)
		v.Users = &n
	}
	if detail {
		v.Receiver = settingsJSON(h.ReceiverSettings())
		v.Settings = settingsJSON(h.ProxySettings())
	}
	return v
}

func userManager(h inbound.Handler) proxy.UserManager {
	gi, ok := h.(proxy.GetInbound)
	if !ok {
		return nil
	}
	um, _ := gi.GetInbound().(proxy.UserManager)
	return um
}

func (a *API) getInbounds(w http.ResponseWriter, r *http.Request) {
	byInbound, _ := a.connectionCounts()
	out := []inboundView{}
	for _, h := range a.ihm.ListHandlers(r.Context()) {
		out = append(out, a.inboundView(r.Context(), h, byInbound[h.Tag()], false))
	}
	slices.SortStableFunc(out, func(a, b inboundView) int { return strings.Compare(a.Tag, b.Tag) })
	writeJSON(w, http.StatusOK, out)
}

func (a *API) findInbound(w http.ResponseWriter, r *http.Request) (inbound.Handler, bool) {
	tag := r.PathValue("tag")
	h, err := a.ihm.GetHandler(r.Context(), tag)
	if err != nil || h == nil {
		notFound(w, "inbound", tag)
		return nil, false
	}
	return h, true
}

func (a *API) getInbound(w http.ResponseWriter, r *http.Request) {
	h, ok := a.findInbound(w, r)
	if !ok {
		return
	}
	byInbound, _ := a.connectionCounts()
	writeJSON(w, http.StatusOK, a.inboundView(r.Context(), h, byInbound[h.Tag()], true))
}

func (a *API) postInbounds(w http.ResponseWriter, r *http.Request) {
	reader, ok := a.reader(w)
	if !ok {
		return
	}
	body, ok := decodeBody(w, r)
	if !ok {
		return
	}
	configs, err := reader.Inbounds(body)
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_config", err.Error())
		return
	}
	for _, c := range configs {
		if c.Tag == "" {
			writeError(w, http.StatusBadRequest, "no_tag", "an inbound added over the API needs a tag, to be found again")
			return
		}
		if h, err := a.ihm.GetHandler(r.Context(), c.Tag); err == nil && h != nil {
			writeError(w, http.StatusConflict, "exists", "inbound "+strconv.Quote(c.Tag)+" already exists; PUT /inbounds/"+c.Tag+" replaces it")
			return
		}
	}
	added := []string{}
	for _, c := range configs {
		if err := core.AddInboundHandler(a.instance, c); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "inbound " + strconv.Quote(c.Tag) + ": " + err.Error(), "code": "add_failed", "added": added})
			return
		}
		added = append(added, c.Tag)
	}
	writeJSON(w, http.StatusCreated, map[string]any{"added": added})
}

// putInbound replaces an inbound, keeping the old one if the new one fails to
// start. Users added at runtime belong to the old inbound and go with it.
func (a *API) putInbound(w http.ResponseWriter, r *http.Request) {
	old, ok := a.findInbound(w, r)
	if !ok {
		return
	}
	reader, ok := a.reader(w)
	if !ok {
		return
	}
	body, ok := decodeBody(w, r)
	if !ok {
		return
	}
	configs, err := reader.Inbounds(body)
	if err == nil && len(configs) != 1 {
		err = goerrors.New("PUT takes exactly one inbound")
	}
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_config", err.Error())
		return
	}
	c := configs[0]
	c.Tag = old.Tag()
	previous := &core.InboundHandlerConfig{Tag: old.Tag(), ReceiverSettings: old.ReceiverSettings(), ProxySettings: old.ProxySettings()}
	if err := a.ihm.RemoveHandler(r.Context(), old.Tag()); err != nil {
		writeError(w, http.StatusInternalServerError, "remove_failed", err.Error())
		return
	}
	if err := core.AddInboundHandler(a.instance, c); err != nil {
		if rerr := core.AddInboundHandler(a.instance, previous); rerr != nil {
			err = goerrors.Join(err, goerrors.New("and the old inbound could not be restored: "+rerr.Error()))
		}
		writeError(w, http.StatusBadRequest, "add_failed", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"replaced": c.Tag})
}

func (a *API) deleteInbound(w http.ResponseWriter, r *http.Request) {
	h, ok := a.findInbound(w, r)
	if !ok {
		return
	}
	if err := a.ihm.RemoveHandler(r.Context(), h.Tag()); err != nil {
		writeError(w, http.StatusInternalServerError, "remove_failed", err.Error())
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// ---- users ----

type userView struct {
	Email   string          `json:"email"`
	Level   uint32          `json:"level"`
	Account json.RawMessage `json:"account,omitempty"`
}

func toUserView(u *protocol.MemoryUser) userView {
	pu := protocol.ToProtoUser(u)
	return userView{Email: pu.GetEmail(), Level: pu.GetLevel(), Account: settingsJSON(pu.GetAccount())}
}

func (a *API) findUserManager(w http.ResponseWriter, r *http.Request) (inbound.Handler, proxy.UserManager, bool) {
	h, ok := a.findInbound(w, r)
	if !ok {
		return nil, nil, false
	}
	um := userManager(h)
	if um == nil {
		writeError(w, http.StatusBadRequest, "no_users", "inbound "+strconv.Quote(h.Tag())+" ("+protocolName(h.ProxySettings())+") has no users to manage")
		return nil, nil, false
	}
	return h, um, true
}

func (a *API) getUsers(w http.ResponseWriter, r *http.Request) {
	_, um, ok := a.findUserManager(w, r)
	if !ok {
		return
	}
	out := []userView{}
	for _, u := range um.GetUsers(r.Context()) {
		out = append(out, toUserView(u))
	}
	slices.SortFunc(out, func(a, b userView) int { return strings.Compare(a.Email, b.Email) })
	writeJSON(w, http.StatusOK, out)
}

func (a *API) getUser(w http.ResponseWriter, r *http.Request) {
	_, um, ok := a.findUserManager(w, r)
	if !ok {
		return
	}
	u := um.GetUser(r.Context(), r.PathValue("email"))
	if u == nil {
		notFound(w, "user", r.PathValue("email"))
		return
	}
	writeJSON(w, http.StatusOK, toUserView(u))
}

// postUsers adds clients, written as in the inbound's "clients", to it.
func (a *API) postUsers(w http.ResponseWriter, r *http.Request) {
	h, um, ok := a.findUserManager(w, r)
	if !ok {
		return
	}
	reader, ok := a.reader(w)
	if !ok {
		return
	}
	body, ok := decodeBody(w, r)
	if !ok {
		return
	}
	users, err := reader.Users(common.UnwrapSettings(h.ProxySettings()), body)
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_config", err.Error())
		return
	}
	memoryUsers := make([]*protocol.MemoryUser, 0, len(users))
	for _, u := range users {
		if u.Email == "" {
			writeError(w, http.StatusBadRequest, "no_email", "a user added over the API needs an email, to be found again")
			return
		}
		if um.GetUser(r.Context(), u.Email) != nil {
			writeError(w, http.StatusConflict, "exists", "user "+strconv.Quote(u.Email)+" already exists in "+strconv.Quote(h.Tag()))
			return
		}
		mu, err := u.ToMemoryUser()
		if err != nil {
			writeError(w, http.StatusBadRequest, "bad_config", "user "+strconv.Quote(u.Email)+": "+err.Error())
			return
		}
		memoryUsers = append(memoryUsers, mu)
	}
	added := []string{}
	for _, mu := range memoryUsers {
		if err := um.AddUser(r.Context(), mu); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "user " + strconv.Quote(mu.Email) + ": " + err.Error(), "code": "add_failed", "added": added})
			return
		}
		added = append(added, mu.Email)
	}
	writeJSON(w, http.StatusCreated, map[string]any{"added": added})
}

// deleteUser removes a user and closes its connections, so that it stops
// proxying at once.
func (a *API) deleteUser(w http.ResponseWriter, r *http.Request) {
	h, um, ok := a.findUserManager(w, r)
	if !ok {
		return
	}
	email := r.PathValue("email")
	if um.GetUser(r.Context(), email) == nil {
		notFound(w, "user", email)
		return
	}
	if err := um.RemoveUser(r.Context(), email); err != nil {
		writeError(w, http.StatusInternalServerError, "remove_failed", err.Error())
		return
	}
	closed := 0
	if tracker, ok := h.(inbound.SessionTracker); ok {
		closed += tracker.CloseSessions(r.Context(), func(s inbound.Session) bool { return s.Email == email })
	}
	if ft := a.flowTracker(); ft != nil {
		tag := h.Tag()
		closed += ft.CloseFlows(func(f *routing.Flow) bool { return f.Inbound == tag && f.User == email })
	}
	writeJSON(w, http.StatusOK, map[string]any{"removed": email, "closed": closed})
}

// ---- outbounds ----

type healthView struct {
	Alive bool `json:"alive"`
	// Delay is in milliseconds; absent while the outbound is not alive.
	Delay     *int64     `json:"delay,omitempty"`
	LastTry   *time.Time `json:"lastTry,omitempty"`
	LastSeen  *time.Time `json:"lastSeen,omitempty"`
	LastError string     `json:"lastError,omitempty"`
}

type outboundView struct {
	Tag         string          `json:"tag"`
	Protocol    string          `json:"protocol"`
	Default     bool            `json:"default,omitempty"`
	Health      *healthView     `json:"health,omitempty"`
	Connections int             `json:"connections"`
	Sender      json.RawMessage `json:"sender,omitempty"`
	Settings    json.RawMessage `json:"settings,omitempty"`
}

func unixTime(s int64) *time.Time {
	if s <= 0 {
		return nil
	}
	t := time.Unix(s, 0).UTC()
	return &t
}

// health returns what the observatory last saw of each outbound; empty when no
// observatory is configured.
func (a *API) health(ctx context.Context) map[string]*healthView {
	out := map[string]*healthView{}
	o := a.observatory()
	if o == nil {
		return out
	}
	msg, err := o.GetObservation(ctx)
	if err != nil {
		return out
	}
	result, ok := msg.(*observatory.ObservationResult)
	if !ok {
		return out
	}
	for _, s := range result.GetStatus() {
		h := &healthView{Alive: s.Alive, LastTry: unixTime(s.LastTryTime), LastSeen: unixTime(s.LastSeenTime), LastError: s.LastErrorReason}
		if s.Alive {
			d := s.Delay
			if hp := s.GetHealthPing(); hp != nil && hp.Average > 0 {
				d = time.Duration(hp.Average).Milliseconds()
			}
			h.Delay = &d
		}
		out[s.OutboundTag] = h
	}
	return out
}

func (a *API) getOutbounds(w http.ResponseWriter, r *http.Request) {
	_, byOutbound := a.connectionCounts()
	health := a.health(r.Context())
	defaultTag := ""
	if d := a.ohm.GetDefaultHandler(); d != nil {
		defaultTag = d.Tag()
	}
	out := []outboundView{}
	for _, h := range a.ohm.ListHandlers(r.Context()) {
		out = append(out, outboundView{
			Tag:         h.Tag(),
			Protocol:    protocolName(h.ProxySettings()),
			Default:     h.Tag() == defaultTag,
			Health:      health[h.Tag()],
			Connections: byOutbound[h.Tag()],
		})
	}
	// The manager keeps no order: the default comes first, the rest by tag.
	slices.SortStableFunc(out, func(a, b outboundView) int {
		if a.Default != b.Default {
			if a.Default {
				return -1
			}
			return 1
		}
		return strings.Compare(a.Tag, b.Tag)
	})
	writeJSON(w, http.StatusOK, out)
}

func (a *API) getOutbound(w http.ResponseWriter, r *http.Request) {
	tag := r.PathValue("tag")
	h := a.ohm.GetHandler(tag)
	if h == nil {
		notFound(w, "outbound", tag)
		return
	}
	_, byOutbound := a.connectionCounts()
	d := a.ohm.GetDefaultHandler()
	writeJSON(w, http.StatusOK, outboundView{
		Tag:         tag,
		Protocol:    protocolName(h.ProxySettings()),
		Default:     d != nil && d.Tag() == tag,
		Health:      a.health(r.Context())[tag],
		Connections: byOutbound[tag],
		Sender:      settingsJSON(h.SenderSettings()),
		Settings:    settingsJSON(h.ProxySettings()),
	})
}

func (a *API) postOutbounds(w http.ResponseWriter, r *http.Request) {
	reader, ok := a.reader(w)
	if !ok {
		return
	}
	body, ok := decodeBody(w, r)
	if !ok {
		return
	}
	configs, err := reader.Outbounds(body)
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_config", err.Error())
		return
	}
	for _, c := range configs {
		if c.Tag == "" {
			writeError(w, http.StatusBadRequest, "no_tag", "an outbound added over the API needs a tag, to be routed to")
			return
		}
		if a.ohm.GetHandler(c.Tag) != nil {
			writeError(w, http.StatusConflict, "exists", "outbound "+strconv.Quote(c.Tag)+" already exists; PUT /outbounds/"+c.Tag+" replaces it")
			return
		}
	}
	added := []string{}
	for _, c := range configs {
		if err := core.AddOutboundHandler(a.instance, c); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "outbound " + strconv.Quote(c.Tag) + ": " + err.Error(), "code": "add_failed", "added": added})
			return
		}
		added = append(added, c.Tag)
	}
	writeJSON(w, http.StatusCreated, map[string]any{"added": added})
}

// putOutbound replaces an outbound, keeping the old one if the new one fails to
// start. Connections through the old one are closed.
func (a *API) putOutbound(w http.ResponseWriter, r *http.Request) {
	tag := r.PathValue("tag")
	old := a.ohm.GetHandler(tag)
	if old == nil {
		notFound(w, "outbound", tag)
		return
	}
	reader, ok := a.reader(w)
	if !ok {
		return
	}
	body, ok := decodeBody(w, r)
	if !ok {
		return
	}
	configs, err := reader.Outbounds(body)
	if err == nil && len(configs) != 1 {
		err = goerrors.New("PUT takes exactly one outbound")
	}
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_config", err.Error())
		return
	}
	c := configs[0]
	c.Tag = tag
	previous := &core.OutboundHandlerConfig{Tag: tag, SenderSettings: old.SenderSettings(), ProxySettings: old.ProxySettings()}
	if err := a.ohm.RemoveHandler(r.Context(), tag); err != nil {
		writeError(w, http.StatusInternalServerError, "remove_failed", err.Error())
		return
	}
	if err := core.AddOutboundHandler(a.instance, c); err != nil {
		if rerr := core.AddOutboundHandler(a.instance, previous); rerr != nil {
			err = goerrors.Join(err, goerrors.New("and the old outbound could not be restored: "+rerr.Error()))
		}
		writeError(w, http.StatusBadRequest, "add_failed", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"replaced": tag})
}

func (a *API) deleteOutbound(w http.ResponseWriter, r *http.Request) {
	tag := r.PathValue("tag")
	if a.ohm.GetHandler(tag) == nil {
		notFound(w, "outbound", tag)
		return
	}
	if err := a.ohm.RemoveHandler(r.Context(), tag); err != nil {
		writeError(w, http.StatusInternalServerError, "remove_failed", err.Error())
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// probeOptions reads ?url and ?timeout=<ms> (5000 by default, 30000 at most).
func probeOptions(r *http.Request) (string, time.Duration) {
	timeout := 5 * time.Second
	if ms, err := strconv.Atoi(r.URL.Query().Get("timeout")); err == nil && ms > 0 {
		timeout = min(time.Duration(ms)*time.Millisecond, 30*time.Second)
	}
	return r.URL.Query().Get("url"), timeout
}

type delayView struct {
	Tag   string `json:"tag"`
	Delay *int64 `json:"delay,omitempty"`
	Error string `json:"error,omitempty"`
}

// probe measures one outbound. The probe runs in the instance's context, whose
// values the outbounds need, and ends early if the client goes away.
func (a *API) probe(r *http.Request, tag, url string, timeout time.Duration) delayView {
	ctx, cancel := context.WithTimeout(a.ctx, timeout)
	defer cancel()
	stop := context.AfterFunc(r.Context(), cancel)
	defer stop()
	d, err := observatory.Probe(ctx, a.dispatcher, tag, url, timeout)
	if err != nil {
		return delayView{Tag: tag, Error: err.Error()}
	}
	ms := d.Milliseconds()
	return delayView{Tag: tag, Delay: &ms}
}

// getOutboundDelay requests ?url (a 204 page by default) through the outbound
// and reports how long it took, in milliseconds.
func (a *API) getOutboundDelay(w http.ResponseWriter, r *http.Request) {
	tag := r.PathValue("tag")
	if a.ohm.GetHandler(tag) == nil {
		notFound(w, "outbound", tag)
		return
	}
	url, timeout := probeOptions(r)
	v := a.probe(r, tag, url, timeout)
	if v.Error != "" {
		writeJSON(w, http.StatusBadGateway, map[string]any{"tag": tag, "error": v.Error, "code": "probe_failed"})
		return
	}
	writeJSON(w, http.StatusOK, v)
}

// ---- balancers ----

func (a *API) balancers(w http.ResponseWriter) ([]routing.BalancerInfo, bool) {
	bd, ok := a.router.(routing.BalancerDescriber)
	if !ok {
		writeError(w, http.StatusNotImplemented, "no_balancers", "this router has no balancers to show")
		return nil, false
	}
	return bd.Balancers(), true
}

func (a *API) getBalancers(w http.ResponseWriter, r *http.Request) {
	list, ok := a.balancers(w)
	if !ok {
		return
	}
	writeJSON(w, http.StatusOK, list)
}

func (a *API) findBalancer(w http.ResponseWriter, r *http.Request) (routing.BalancerInfo, bool) {
	list, ok := a.balancers(w)
	if !ok {
		return routing.BalancerInfo{}, false
	}
	tag := r.PathValue("tag")
	i := slices.IndexFunc(list, func(b routing.BalancerInfo) bool { return b.Tag == tag })
	if i < 0 {
		notFound(w, "balancer", tag)
		return routing.BalancerInfo{}, false
	}
	return list[i], true
}

func (a *API) getBalancer(w http.ResponseWriter, r *http.Request) {
	if b, ok := a.findBalancer(w, r); ok {
		writeJSON(w, http.StatusOK, b)
	}
}

// putBalancerOverride pins a balancer to one outbound: {"outbound": "tag"}.
func (a *API) putBalancerOverride(w http.ResponseWriter, r *http.Request) {
	b, ok := a.findBalancer(w, r)
	if !ok {
		return
	}
	bo, ok := a.router.(routing.BalancerOverrider)
	if !ok {
		writeError(w, http.StatusNotImplemented, "no_override", "this router cannot pin a balancer")
		return
	}
	body, ok := decodeBody(w, r)
	if !ok {
		return
	}
	var req struct {
		Outbound string `json:"outbound"`
	}
	if err := json.Unmarshal(body, &req); err != nil || req.Outbound == "" {
		writeError(w, http.StatusBadRequest, "bad_request", `the body is {"outbound": "<tag>"}`)
		return
	}
	if a.ohm.GetHandler(req.Outbound) == nil {
		notFound(w, "outbound", req.Outbound)
		return
	}
	if err := bo.SetOverrideTarget(b.Tag, req.Outbound); err != nil {
		writeError(w, http.StatusInternalServerError, "override_failed", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"tag": b.Tag, "override": req.Outbound})
}

// deleteBalancerOverride lets the strategy pick again.
func (a *API) deleteBalancerOverride(w http.ResponseWriter, r *http.Request) {
	b, ok := a.findBalancer(w, r)
	if !ok {
		return
	}
	bo, ok := a.router.(routing.BalancerOverrider)
	if !ok {
		writeError(w, http.StatusNotImplemented, "no_override", "this router cannot pin a balancer")
		return
	}
	if err := bo.SetOverrideTarget(b.Tag, ""); err != nil {
		writeError(w, http.StatusInternalServerError, "override_failed", err.Error())
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// getBalancerDelay probes every member of a balancer at once.
func (a *API) getBalancerDelay(w http.ResponseWriter, r *http.Request) {
	b, ok := a.findBalancer(w, r)
	if !ok {
		return
	}
	url, timeout := probeOptions(r)
	results := make([]delayView, len(b.Members))
	var wg sync.WaitGroup
	sem := make(chan struct{}, 16)
	for i, tag := range b.Members {
		wg.Go(func() {
			sem <- struct{}{}
			defer func() { <-sem }()
			results[i] = a.probe(r, tag, url, timeout)
		})
	}
	wg.Wait()
	writeJSON(w, http.StatusOK, map[string]any{"tag": b.Tag, "results": results})
}

// ---- rules ----

func (a *API) getRules(w http.ResponseWriter, r *http.Request) {
	rd, ok := a.router.(routing.RuleDescriber)
	if !ok {
		writeError(w, http.StatusNotImplemented, "no_rules", "this router has no rules to show")
		return
	}
	writeJSON(w, http.StatusOK, rd.Rules())
}

func (a *API) editRules(w http.ResponseWriter, r *http.Request, shouldAppend bool) {
	editor, ok := a.router.(routing.RuleEditor)
	if !ok {
		writeError(w, http.StatusNotImplemented, "no_rules", "this router cannot take rules")
		return
	}
	reader, ok := a.reader(w)
	if !ok {
		return
	}
	body, ok := decodeBody(w, r)
	if !ok {
		return
	}
	config, err := reader.Routing(body)
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_config", err.Error())
		return
	}
	if err := editor.ReplaceRules(config, shouldAppend); err != nil {
		writeError(w, http.StatusBadRequest, "rules_failed", err.Error())
		return
	}
	a.getRules(w, r)
}

// postRules appends rules (and balancers) after the current ones.
func (a *API) postRules(w http.ResponseWriter, r *http.Request) { a.editRules(w, r, true) }

// putRules replaces every rule and balancer.
func (a *API) putRules(w http.ResponseWriter, r *http.Request) { a.editRules(w, r, false) }

func (a *API) deleteRule(w http.ResponseWriter, r *http.Request) {
	tag := r.PathValue("ruleTag")
	rd, ok := a.router.(routing.RuleDescriber)
	if !ok || !slices.ContainsFunc(rd.Rules(), func(ri routing.RuleInfo) bool { return ri.RuleTag == tag }) {
		notFound(w, "rule", tag)
		return
	}
	if err := a.router.RemoveRule(tag); err != nil {
		writeError(w, http.StatusInternalServerError, "remove_failed", err.Error())
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// getRoute answers where a request would go, without making it:
// ?target=host[:port] (port 443 by default), and optionally ?network=tcp|udp,
// ?inbound, ?source=ip, ?user, ?protocol (as sniffing would report it).
func (a *API) getRoute(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	target := q.Get("target")
	if target == "" {
		writeError(w, http.StatusBadRequest, "no_target", "?target=<domain or ip>[:port] is required")
		return
	}
	host, port := target, uint32(443)
	if h, p, err := net.SplitHostPort(target); err == nil {
		n, err := strconv.ParseUint(p, 10, 16)
		if err != nil || n == 0 {
			writeError(w, http.StatusBadRequest, "bad_target", "the port of the target is 1-65535")
			return
		}
		host, port = h, uint32(n)
	}
	network := net.Network_TCP
	switch strings.ToLower(q.Get("network")) {
	case "", "tcp":
	case "udp":
		network = net.Network_UDP
	default:
		writeError(w, http.StatusBadRequest, "bad_network", "network is tcp or udp")
		return
	}
	rc := &routercommand.RoutingContext{
		InboundTag: q.Get("inbound"),
		Network:    network,
		TargetPort: port,
		Protocol:   q.Get("protocol"),
		User:       q.Get("user"),
	}
	if addr := net.ParseAddress(strings.Trim(host, "[]")); addr.Family().IsIP() {
		rc.TargetIPs = [][]byte{addr.IP()}
	} else {
		rc.TargetDomain = addr.Domain()
	}
	if src := q.Get("source"); src != "" {
		addr := net.ParseAddress(src)
		if !addr.Family().IsIP() {
			writeError(w, http.StatusBadRequest, "bad_source", "source is an IP address")
			return
		}
		rc.SourceIPs = [][]byte{addr.IP()}
	}

	result := map[string]any{"target": net.JoinHostPort(host, strconv.Itoa(int(port))), "network": strings.ToLower(network.String())}
	var route routing.Route
	var err error
	if a.router != nil {
		if tr, ok := a.router.(interface {
			TestRoute(routing.Context) (routing.Route, error)
		}); ok {
			route, err = tr.TestRoute(routercommand.AsRoutingContext(rc))
		} else {
			route, err = a.router.PickRoute(routercommand.AsRoutingContext(rc))
		}
	}
	if err != nil && !goerrors.Is(err, common.ErrNoClue) {
		writeError(w, http.StatusBadGateway, "route_failed", err.Error())
		return
	}
	if route == nil {
		result["default"] = true
		if d := a.ohm.GetDefaultHandler(); d != nil {
			result["outbound"] = d.Tag()
		}
		writeJSON(w, http.StatusOK, result)
		return
	}
	outboundTag := route.GetOutboundTag()
	result["outbound"] = outboundTag
	if a.ohm.GetHandler(outboundTag) == nil {
		result["note"] = "outbound " + strconv.Quote(outboundTag) + " does not exist, so such a request is closed"
	}
	if b, ok := route.(interface{ GetBalancerTag() string }); ok && b.GetBalancerTag() != "" {
		result["balancer"] = b.GetBalancerTag()
	}
	if ri, ok := route.(interface{ GetRuleIndex() int }); ok && ri.GetRuleIndex() >= 0 {
		if rd, ok := a.router.(routing.RuleDescriber); ok {
			if rules := rd.Rules(); ri.GetRuleIndex() < len(rules) {
				result["rule"] = rules[ri.GetRuleIndex()]
			}
		}
	}
	writeJSON(w, http.StatusOK, result)
}

// ---- dns ----

// explainer is the DNS client that can say how it would resolve a name.
type explainer interface {
	Explain(domain string) (hosts []net.Address, domainRules, nameServers []string)
}

// getDNS resolves ?name the way the instance does: ?type=A, AAAA, or both by
// default.
func (a *API) getDNS(w http.ResponseWriter, r *http.Request) {
	if a.dns == nil {
		writeError(w, http.StatusNotImplemented, "no_dns", "this instance has no DNS client")
		return
	}
	name := strings.TrimSuffix(r.URL.Query().Get("name"), ".")
	if name == "" {
		writeError(w, http.StatusBadRequest, "no_name", "?name=<domain> is required")
		return
	}
	opt := dns.IPOption{IPv4Enable: true, IPv6Enable: true}
	switch strings.ToUpper(r.URL.Query().Get("type")) {
	case "", "ANY":
	case "A":
		opt.IPv6Enable = false
	case "AAAA":
		opt.IPv4Enable = false
	default:
		writeError(w, http.StatusBadRequest, "bad_type", "type is A or AAAA")
		return
	}
	result := map[string]any{"name": name}
	if ex, ok := a.dns.(explainer); ok {
		hosts, rules, servers := ex.Explain(name)
		hs := make([]string, len(hosts))
		for i, h := range hosts {
			hs[i] = h.String()
		}
		result["hosts"], result["rules"], result["servers"] = hs, rules, servers
	}
	ips, ttl, err := a.dns.LookupIP(name, opt)
	if err != nil && !goerrors.Is(err, dns.ErrEmptyResponse) {
		result["error"] = err.Error()
		result["code"] = "lookup_failed"
		writeJSON(w, http.StatusBadGateway, result)
		return
	}
	addrs := make([]string, len(ips))
	for i, ip := range ips {
		addrs[i] = ip.String()
	}
	result["ips"], result["ttl"] = addrs, ttl
	writeJSON(w, http.StatusOK, result)
}

// ---- stats ----

func (a *API) getStats(w http.ResponseWriter, r *http.Request) {
	if a.stats == nil {
		writeError(w, http.StatusNotImplemented, "no_stats", "this instance keeps no statistics")
		return
	}
	writeJSON(w, http.StatusOK, metrics.CounterTree(a.stats))
}

// resetStats zeroes every counter and returns what they were.
func (a *API) resetStats(w http.ResponseWriter, r *http.Request) {
	if a.stats == nil {
		writeError(w, http.StatusNotImplemented, "no_stats", "this instance keeps no statistics")
		return
	}
	before := metrics.CounterTree(a.stats)
	a.stats.VisitCounters(func(_ string, c featurestats.Counter) bool {
		c.Set(0)
		return true
	})
	writeJSON(w, http.StatusOK, before)
}

type onlineIP struct {
	IP       string    `json:"ip"`
	LastSeen time.Time `json:"lastSeen"`
}

// getOnline lists the IPs each user is online from, for users whose policy
// tracks it (statsUserOnline).
func (a *API) getOnline(w http.ResponseWriter, r *http.Request) {
	if a.stats == nil {
		writeError(w, http.StatusNotImplemented, "no_stats", "this instance keeps no statistics")
		return
	}
	out := map[string][]onlineIP{}
	a.stats.VisitOnlineMaps(func(name string, om featurestats.OnlineMap) bool {
		email, ok := strings.CutPrefix(name, "user>>>")
		if !ok {
			return true
		}
		email, ok = strings.CutSuffix(email, ">>>online")
		if !ok {
			return true
		}
		ips := []onlineIP{}
		om.ForEach(func(ip string, seen int64) bool {
			ips = append(ips, onlineIP{IP: ip, LastSeen: time.Unix(seen, 0).UTC()})
			return true
		})
		if len(ips) > 0 {
			out[email] = ips
		}
		return true
	})
	writeJSON(w, http.StatusOK, out)
}
