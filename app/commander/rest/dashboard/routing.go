package dashboard

import (
	"encoding/json"
	"net/http"
	"net/url"
	"strconv"

	g "maragu.dev/gomponents"
	h "maragu.dev/gomponents/html"
)

const ruleExample = `{
  "ruleTag": "example",
  "domain": ["geosite:category-ads-all"],
  "outboundTag": "block"
}`

func (d *Dashboard) routingPage(w http.ResponseWriter, r *http.Request) {
	l := langOf(r)
	var inbounds []inboundInfo
	_ = d.api.get(r.Context(), "/inbounds", &inbounds)
	d.page(w, r, "routing",
		h.Div(h.Class("grid gap-4 lg:gap-6 xl:grid-cols-2"),
			card(l.T("Where does it go?"), nil, routeForm(l, inbounds)),
			card(l.T("DNS lookup"), nil, dnsForm(l)),
		),
		card(l.T("Balancers"), nil, d.balancers(r, l)),
		card(l.T("Rules"), h.Button(h.Type("button"), h.Class("btn btn-sm btn-primary"),
			g.Attr("commandfor", "add-rules"), g.Attr("command", "show-modal"), icon(iconPlus, "size-4"), g.Text(l.T("Add"))),
			d.rules(r, l)),
		jsonDialog(l, "add-rules", l.T("Add rules"), "rules",
			l.T(`As written in "routing": one rule, a list, or {"rules": [...], "balancers": [...]}. They are appended.`), ruleExample),
	)
}

func field(label, id string, input g.Node) g.Node {
	return h.FieldSet(h.Class("fieldset min-w-0"), h.Label(h.For(id), h.Class("fieldset-legend"), g.Text(label)), input)
}

func routeForm(l lang, inbounds []inboundInfo) g.Node {
	return g.Group{
		h.Form(hx("get", "part/route"), hx("target", "#route-result"), hx("swap", "innerHTML"),
			h.Class("grid items-end gap-x-3 sm:grid-cols-[minmax(0,1fr)_auto_auto_auto]"),
			field(l.T("Target"), "route-target", h.Input(h.ID("route-target"), h.Name("target"), h.Required(), h.AutoComplete("off"),
				h.SpellCheck("false"), h.Class("input w-full"), h.Placeholder("example.com:443"))),
			field(l.T("Network"), "route-network", h.Select(h.ID("route-network"), h.Name("network"), h.Class("select w-24"),
				h.Option(h.Value("tcp"), g.Text("TCP")), h.Option(h.Value("udp"), g.Text("UDP")))),
			field(l.T("Inbound"), "route-inbound", h.Select(h.ID("route-inbound"), h.Name("inbound"), h.Class("select w-40"),
				h.Option(h.Value(""), g.Text(l.T("Any inbound"))),
				g.Map(inbounds, func(i inboundInfo) g.Node { return h.Option(h.Value(i.Tag), g.Text(i.Tag)) }))),
			h.Div(h.Class("pb-1"), h.Button(h.Type("submit"), h.Class("btn btn-primary"), busyIcon(iconSearch), g.Text(l.T("Check")))),
		),
		h.Div(h.ID("route-result"), h.Aria("live", "polite")),
	}
}

func dnsForm(l lang) g.Node {
	return g.Group{
		h.Form(hx("get", "part/dns"), hx("target", "#dns-result"), hx("swap", "innerHTML"),
			h.Class("grid items-end gap-x-3 sm:grid-cols-[minmax(0,1fr)_auto_auto]"),
			field(l.T("Name"), "dns-name", h.Input(h.ID("dns-name"), h.Name("name"), h.Required(), h.AutoComplete("off"),
				h.SpellCheck("false"), h.Class("input w-full"), h.Placeholder("example.com"))),
			field(l.T("Type"), "dns-type", h.Select(h.ID("dns-type"), h.Name("type"), h.Class("select w-28"),
				h.Option(h.Value(""), g.Text("A + AAAA")), h.Option(h.Value("A"), g.Text("A")), h.Option(h.Value("AAAA"), g.Text("AAAA")))),
			h.Div(h.Class("pb-1"), h.Button(h.Type("submit"), h.Class("btn btn-primary"), busyIcon(iconSearch), g.Text(l.T("Look up")))),
		),
		h.Div(h.ID("dns-result"), h.Aria("live", "polite")),
	}
}

// facts is a list of names and values.
func facts(items ...g.Node) g.Node {
	return h.Dl(h.Class("mt-2 grid grid-cols-[auto_minmax(0,1fr)] gap-x-6 gap-y-2 text-sm"), g.Group(items))
}

func fact(name string, value ...g.Node) g.Node {
	return g.Group{h.Dt(h.Class("text-base-content/60"), g.Text(name)), h.Dd(h.Class("min-w-0 break-words"), g.Group(value))}
}

func codes(list []string, none string) g.Node {
	if len(list) == 0 {
		return h.Span(h.Class("text-base-content/50"), g.Text(none))
	}
	return h.Div(h.Class("flex flex-wrap gap-1"), g.Map(list, func(s string) g.Node {
		return h.Code(h.Class("rounded bg-base-200 px-1.5 py-0.5 text-xs break-all"), g.Text(s))
	}))
}

func (d *Dashboard) routePart(w http.ResponseWriter, r *http.Request) {
	l := langOf(r)
	q := url.Values{}
	for _, k := range []string{"target", "network", "inbound"} {
		if v := r.URL.Query().Get(k); v != "" {
			q.Set(k, v)
		}
	}
	var ri routeInfo
	if err := d.api.get(r.Context(), "/route?"+q.Encode(), &ri); err != nil {
		formError(w, err)
		return
	}
	out := h.Span(h.Class("font-semibold"), g.Text(ri.Outbound))
	render(w, facts(
		fact(l.T("Target"), h.Code(g.Text(ri.Target+" ("+ri.Network+")"))),
		fact(l.T("Outbound"), out, g.If(ri.Default, h.Span(h.Class("badge badge-soft badge-sm ml-2"), g.Text(l.T("default route"))))),
		g.If(ri.Balancer != "", fact(l.T("Balancer"), g.Text(ri.Balancer))),
		g.Iff(ri.Rule != nil, func() g.Node {
			name := "#" + strconv.Itoa(ri.Rule.Index)
			if ri.Rule.RuleTag != "" {
				name += " " + ri.Rule.RuleTag
			}
			return fact(l.T("Rule"), h.Div(h.Class("font-medium"), g.Text(name)), g.If(ri.Rule.Match != "", codes([]string{ri.Rule.Match}, "")))
		}),
		g.If(ri.Rule == nil && ri.Default, fact(l.T("Note"), g.Text(l.T("No rule matched: the default outbound.")))),
		g.If(ri.Note != "", fact(l.T("Note"), h.Span(h.Class("text-warning"), g.Text(ri.Note)))),
	))
}

func (d *Dashboard) dnsPart(w http.ResponseWriter, r *http.Request) {
	l := langOf(r)
	q := url.Values{}
	q.Set("name", r.URL.Query().Get("name"))
	if t := r.URL.Query().Get("type"); t != "" {
		q.Set("type", t)
	}
	b, err := d.api.do(r.Context(), http.MethodGet, "/dns?"+q.Encode(), nil)
	var di dnsInfo
	if json.Unmarshal(b, &di) != nil || di.Name == "" {
		if err == nil {
			err = &apiError{Message: "not a DNS answer"}
		}
		formError(w, err)
		return
	}
	ttl := "—"
	if di.TTL != nil {
		ttl = strconv.FormatUint(uint64(*di.TTL), 10) + " s"
	}
	none := l.T("none")
	render(w, facts(
		g.If(di.Error != "", fact(l.T("Error"), h.Span(h.Class("text-error"), g.Text(di.Error)))),
		g.If(di.Error == "", fact(l.T("Addresses"), codes(di.IPs, none))),
		g.If(di.Error == "", fact(l.T("TTL"), g.Text(ttl))),
		fact(l.T("Static hosts"), codes(di.Hosts, none)),
		fact(l.T("DNS rules"), codes(di.Rules, none)),
		fact(l.T("Servers, in order"), codes(di.Servers, none)),
	))
}

// ---- balancers

func (d *Dashboard) balancersPart(w http.ResponseWriter, r *http.Request) {
	render(w, d.balancers(r, langOf(r)))
}

func (d *Dashboard) balancers(r *http.Request, l lang) g.Node {
	var list []balancerInfo
	err := d.api.get(r.Context(), "/balancers", &list)
	var body g.Node
	switch {
	case err != nil:
		body = h.P(h.Class("text-sm text-base-content/60"), g.Text(err.Error()))
	case len(list) == 0:
		body = h.P(h.Class("text-sm text-base-content/60"), g.Text(l.T("No balancers.")))
	default:
		body = h.Div(h.Class("grid gap-4 2xl:grid-cols-2"), g.Map(list, func(b balancerInfo) g.Node { return d.balancer(l, b) }))
	}
	return h.Div(h.ID("balancers"), hx("get", "part/balancers"), hx("trigger", "tick5 from:body, refresh from:body"), hx("swap", "outerHTML"), body)
}

func (d *Dashboard) balancer(l lang, b balancerInfo) g.Node {
	path := "balancers/" + url.PathEscape(b.Tag)
	preferred := map[string]bool{}
	for _, p := range b.Principle {
		preferred[p] = true
	}
	return h.Div(h.Class("rounded-box border border-base-300 p-3"),
		h.Div(h.Class("flex flex-wrap items-center gap-2"),
			h.H3(h.Class("font-semibold break-all"), g.Text(b.Tag)),
			h.Span(h.Class("badge badge-ghost badge-sm"), g.Text(b.Strategy)),
			g.If(b.Override != "", h.Span(h.Class("badge badge-soft badge-warning badge-sm"), icon(iconPin, "size-3"), g.Text(l.T("Pinned to {0}", b.Override)))),
			h.Div(h.Class("ml-auto flex gap-1"),
				g.If(b.Override != "", h.Button(h.Type("button"), h.Class("btn btn-ghost btn-xs"), hx("delete", path+"/pin"),
					busyIcon(iconX), g.Text(l.T("Unpin")))),
				h.Button(h.Type("button"), h.Class("btn btn-ghost btn-xs"), hx("post", path+"/test"), busyIcon(iconZap), g.Text(l.T("Test members"))),
			),
		),
		h.Div(h.Class("mt-2 flex flex-wrap items-center gap-2 text-xs text-base-content/70"),
			g.Text(l.T("Selectors")), codes(b.Selectors, l.T("none")),
			g.If(b.Fallback != "", g.Group{g.Text("· " + l.T("Fallback")), h.Code(g.Text(b.Fallback))}),
		),
		h.Div(h.Class("-mx-3 mt-2 overflow-x-auto"),
			h.Table(h.Class("table table-sm"),
				h.THead(h.Tr(h.Th(g.Text(l.T("Outbound"))), h.Th(g.Text(l.T("State"))), h.Th(g.Text(l.T("Last test"))),
					h.Th(h.Span(h.Class("sr-only"), g.Text(l.T("Actions")))))),
				h.TBody(
					g.If(len(b.Members) == 0, empty(4, l.T("No members: no outbound matches the selectors."))),
					g.Map(b.Members, func(m string) g.Node {
						p, tested := d.members.get(b.Tag + "\x00" + m)
						vals, _ := json.Marshal(map[string]string{"outbound": m})
						return h.Tr(
							h.Td(h.Class("font-medium break-all"), g.Text(m)),
							h.Td(h.Div(h.Class("flex flex-wrap gap-1"),
								g.If(b.Override == m, h.Span(h.Class("badge badge-soft badge-warning badge-sm"), g.Text(l.T("pinned")))),
								g.If(preferred[m], h.Span(h.Class("badge badge-soft badge-success badge-sm"), g.Text(l.T("preferred")))),
							)),
							h.Td(lastTest(l, p, tested)),
							h.Td(h.Class("text-right"), g.If(b.Override != m,
								h.Button(h.Type("button"), h.Class("btn btn-ghost btn-xs"), hx("put", path+"/pin"), hx("vals", string(vals)),
									busyIcon(iconPin), g.Text(l.T("Pin"))))),
						)
					}),
				),
			),
		),
	)
}

func (d *Dashboard) pinBalancer(w http.ResponseWriter, r *http.Request) {
	l := langOf(r)
	tag, member := r.PathValue("tag"), r.FormValue("outbound")
	body, _ := json.Marshal(map[string]string{"outbound": member})
	if _, err := d.api.do(r.Context(), http.MethodPut, "/balancers/"+url.PathEscape(tag)+"/override", body); err != nil {
		fail(w, err)
		return
	}
	done(w, l.T("Pinned {0} to {1}.", tag, member))
}

func (d *Dashboard) unpinBalancer(w http.ResponseWriter, r *http.Request) {
	tag := r.PathValue("tag")
	if _, err := d.api.do(r.Context(), http.MethodDelete, "/balancers/"+url.PathEscape(tag)+"/override", nil); err != nil {
		fail(w, err)
		return
	}
	done(w, langOf(r).T("Unpinned {0}.", tag))
}

func (d *Dashboard) testBalancer(w http.ResponseWriter, r *http.Request) {
	tag := r.PathValue("tag")
	var res struct {
		Results []delayInfo
	}
	if err := d.api.get(r.Context(), "/balancers/"+url.PathEscape(tag)+"/delay", &res); err != nil {
		fail(w, err)
		return
	}
	for _, v := range res.Results {
		p := probe{Err: v.Error}
		if v.Delay != nil {
			p.Delay = *v.Delay
		} else if p.Err == "" {
			p.Err = "no delay in the answer"
		}
		d.members.set(tag+"\x00"+v.Tag, p)
	}
	done(w, "")
}

// ---- rules

func (d *Dashboard) rulesPart(w http.ResponseWriter, r *http.Request) {
	render(w, d.rules(r, langOf(r)))
}

func (d *Dashboard) rules(r *http.Request, l lang) g.Node {
	var list []ruleInfo
	err := d.api.get(r.Context(), "/rules", &list)
	rows := g.Map(list, func(ri ruleInfo) g.Node {
		to := g.Text(ri.OutboundTag)
		if ri.BalancerTag != "" {
			to = g.Group{h.Span(h.Class("badge badge-ghost badge-sm mr-1"), g.Text(l.T("Balancer"))), g.Text(ri.BalancerTag)}
		}
		return h.Tr(h.Class("hover:bg-base-200/60"),
			h.Td(h.Class("tabular-nums text-base-content/60"), g.Text(strconv.Itoa(ri.Index))),
			h.Td(h.Class("font-medium break-all"), g.Text(ri.RuleTag)),
			h.Td(h.Class("max-w-xl"), h.Code(h.Class("line-clamp-3 text-xs break-all"), h.Title(ri.Match), g.Text(ri.Match))),
			h.Td(h.Class("break-all"), to),
			h.Td(h.Class("text-right"), g.If(ri.RuleTag != "",
				h.Button(h.Type("button"), h.Class("btn btn-ghost btn-xs text-error"), hx("delete", "rules/"+url.PathEscape(ri.RuleTag)),
					hx("confirm", l.T("Delete rule {0}?", ri.RuleTag)), h.Title(l.T("Delete")), h.Aria("label", l.T("Delete")+" "+ri.RuleTag),
					busyIcon(iconTrash)))),
		)
	})
	switch {
	case err != nil:
		rows = g.Group{empty(5, err.Error())}
	case len(list) == 0:
		rows = g.Group{empty(5, l.T("No rules."))}
	}
	return h.Div(h.ID("rules"), h.Class("-mx-4 overflow-x-auto lg:-mx-5"),
		hx("get", "part/rules"), hx("trigger", "tick5 from:body, refresh from:body"), hx("swap", "outerHTML"),
		h.Table(h.Class("table table-sm"),
			h.THead(h.Tr(h.Th(g.Text("#")), h.Th(g.Text(l.T("Tag"))), h.Th(g.Text(l.T("Match"))), h.Th(g.Text(l.T("To"))),
				h.Th(h.Span(h.Class("sr-only"), g.Text(l.T("Actions")))))),
			h.TBody(rows),
		),
		h.P(h.Class("px-4 pt-2 text-xs text-base-content/60 lg:px-5"), g.Text(l.T("Only rules with a ruleTag can be deleted."))),
	)
}

func (d *Dashboard) addRules(w http.ResponseWriter, r *http.Request) { d.post(w, r, "/rules") }

func (d *Dashboard) deleteRule(w http.ResponseWriter, r *http.Request) {
	tag := r.PathValue("tag")
	if _, err := d.api.do(r.Context(), http.MethodDelete, "/rules/"+url.PathEscape(tag), nil); err != nil {
		fail(w, err)
		return
	}
	done(w, langOf(r).T("Deleted {0}.", tag))
}
