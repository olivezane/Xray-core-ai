package dashboard

import (
	"encoding/json"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	g "maragu.dev/gomponents"
	h "maragu.dev/gomponents/html"
)

const inboundExample = `{
  "tag": "example",
  "listen": "127.0.0.1",
  "port": 10800,
  "protocol": "socks",
  "settings": {"udp": true}
}`

const userExample = `{
  "id": "<uuid>",
  "email": "someone@example.com"
}`

func (d *Dashboard) inboundsPage(w http.ResponseWriter, r *http.Request) {
	l := langOf(r)
	var list []inboundInfo
	err := d.api.get(r.Context(), "/inbounds", &list)
	d.page(w, r, "inbounds",
		errorIf(err),
		card(l.T("Inbounds"), h.Button(h.Type("button"), h.Class("btn btn-sm btn-primary"),
			g.Attr("commandfor", "add-inbound"), g.Attr("command", "show-modal"), icon(iconPlus, "size-4"), g.Text(l.T("Add"))),
			inboundTable(l, list),
			h.P(h.Class("text-xs text-base-content/60"), g.Text(l.T("It is removed from the running instance; the configuration file is not changed."))),
		),
		jsonDialog(l, "add-inbound", l.T("Add inbound"), "inbounds",
			l.T(`As written in config.json: one object, a list, or {"inbounds": [...]}.`), inboundExample),
	)
}

func (d *Dashboard) inboundsPart(w http.ResponseWriter, r *http.Request) {
	var list []inboundInfo
	if err := d.api.get(r.Context(), "/inbounds", &list); err != nil {
		fail(w, err)
		return
	}
	render(w, inboundTable(langOf(r), list))
}

func inboundTable(l lang, list []inboundInfo) g.Node {
	rows := g.Map(list, func(i inboundInfo) g.Node {
		path := "inbounds/" + url.PathEscape(i.Tag)
		users := "—"
		if i.Users != nil {
			users = formatCount(int(*i.Users))
		}
		listen := i.Listen
		if listen == "" {
			listen = "—"
		}
		return h.Tr(h.Class("hover:bg-base-200/60"),
			h.Td(h.Class("font-medium break-all"), g.Text(i.Tag)),
			h.Td(h.Code(h.Class("text-xs"), g.Text(i.Protocol))),
			h.Td(h.Class("hidden md:table-cell"), g.Text(listen)),
			h.Td(g.Text(i.Port)),
			h.Td(h.Class("text-right"), g.Text(users)),
			h.Td(h.Class("hidden text-right sm:table-cell"), g.Text(formatCount(i.Connections))),
			h.Td(h.Div(h.Class("flex justify-end gap-1"),
				h.Button(h.Type("button"), h.Class("btn btn-ghost btn-xs"), hx("get", path), hx("target", "#modal-slot"),
					busyIcon(iconUsersOrEye(i.Users != nil)), g.Text(l.T(detailsLabel(i.Users != nil)))),
				h.Button(h.Type("button"), h.Class("btn btn-ghost btn-xs text-error"), hx("delete", path),
					hx("confirm", l.T("Delete inbound {0}?", i.Tag)), h.Title(l.T("Delete")), h.Aria("label", l.T("Delete")+" "+i.Tag),
					busyIcon(iconTrash)),
			)),
		)
	})
	if len(list) == 0 {
		rows = g.Group{empty(7, l.T("No inbounds."))}
	}
	return h.Div(h.ID("ib-table"), h.Class("-mx-4 overflow-x-auto lg:-mx-5"),
		hx("get", "part/inbounds"), hx("trigger", "tick5 from:body, refresh from:body"), hx("swap", "outerHTML"),
		h.Table(h.Class("table table-sm tabular-nums"),
			h.THead(h.Tr(
				h.Th(g.Text(l.T("Tag"))), h.Th(g.Text(l.T("Protocol"))),
				h.Th(h.Class("hidden md:table-cell"), g.Text(l.T("Listen"))), h.Th(g.Text(l.T("Port"))),
				h.Th(h.Class("text-right"), g.Text(l.T("Users"))),
				h.Th(h.Class("hidden text-right sm:table-cell"), g.Text(l.T("Connections"))),
				h.Th(h.Span(h.Class("sr-only"), g.Text(l.T("Actions")))),
			)),
			h.TBody(rows),
		),
	)
}

func iconUsersOrEye(users bool) string {
	if users {
		return iconUsers
	}
	return iconEye
}

func detailsLabel(users bool) string {
	if users {
		return "Users"
	}
	return "Details"
}

// inboundDetails is the dialog of an inbound: its users, if it has any, and
// its configuration.
func (d *Dashboard) inboundDetails(w http.ResponseWriter, r *http.Request) {
	l := langOf(r)
	tag := r.PathValue("tag")
	path := "/inbounds/" + url.PathEscape(tag)
	b, err := d.api.do(r.Context(), http.MethodGet, path, nil)
	if err != nil {
		fail(w, err)
		return
	}
	var info inboundInfo
	_ = json.Unmarshal(b, &info)
	title := tag
	if info.Users != nil {
		title = l.T("Users of {0}", tag)
	}
	render(w, modal(l, title, true,
		g.Iff(info.Users != nil, func() g.Node {
			return g.Group{
				d.users(r, l, tag),
				h.Div(h.Data("keep-open", ""), h.Class("mt-4 border-t border-base-300 pt-4"),
					h.H3(h.Class("font-semibold"), g.Text(l.T("Add user"))),
					jsonForm(l, "add-user", "inbounds/"+url.PathEscape(tag)+"/users",
						l.T(`One entry of "clients" as written in config.json, or a list of them. Each needs an email.`), userExample,
						l.T("Add"), nil),
				),
			}
		}),
		h.Details(h.Class("collapse-arrow collapse mt-4 border border-base-300"), g.If(info.Users == nil, h.Open()),
			h.Summary(h.Class("collapse-title font-semibold"), g.Text(l.T("Configuration"))),
			h.Div(h.Class("collapse-content"), jsonBlock(b)),
		),
	))
}

func (d *Dashboard) usersPart(w http.ResponseWriter, r *http.Request) {
	render(w, d.users(r, langOf(r), r.URL.Query().Get("tag")))
}

func (d *Dashboard) users(r *http.Request, l lang, tag string) g.Node {
	base := "inbounds/" + url.PathEscape(tag) + "/users/"
	var list []userInfo
	err := d.api.get(r.Context(), "/"+strings.TrimSuffix(base, "/"), &list)
	online := map[string][]onlineIP{}
	_ = d.api.get(r.Context(), "/stats/online", &online)
	rows := g.Map(list, func(u userInfo) g.Node {
		ips := make([]string, 0, len(online[u.Email]))
		for _, ip := range online[u.Email] {
			ips = append(ips, ip.IP)
		}
		path := base + url.PathEscape(u.Email)
		return h.Tr(
			h.Td(h.Class("font-medium break-all"), g.Text(u.Email)),
			h.Td(h.Class("tabular-nums"), g.Text(strconv.FormatUint(uint64(u.Level), 10))),
			h.Td(codes(ips, "—")),
			h.Td(h.Div(h.Class("flex justify-end gap-1"),
				h.Button(h.Type("button"), h.Class("btn btn-ghost btn-xs"), hx("post", path+"/disconnect"),
					h.Title(l.T("Disconnect")), busyIcon(iconPower), g.Text(l.T("Disconnect"))),
				h.Button(h.Type("button"), h.Class("btn btn-ghost btn-xs text-error"), hx("delete", path),
					hx("confirm", l.T("Remove user {0}?", u.Email)), h.Title(l.T("Remove")), busyIcon(iconTrash), g.Text(l.T("Remove"))),
			)),
		)
	})
	switch {
	case err != nil:
		rows = g.Group{empty(4, err.Error())}
	case len(list) == 0:
		rows = g.Group{empty(4, l.T("No users."))}
	}
	return h.Div(h.ID("users-list"), h.Class("overflow-x-auto"),
		hx("get", "part/users?tag="+url.QueryEscape(tag)), hx("trigger", "tick5 from:body, refresh from:body"), hx("swap", "outerHTML"),
		h.Table(h.Class("table table-sm"),
			h.THead(h.Tr(h.Th(g.Text(l.T("Email"))), h.Th(g.Text(l.T("Level"))), h.Th(g.Text(l.T("Online IPs"))),
				h.Th(h.Span(h.Class("sr-only"), g.Text(l.T("Actions")))))),
			h.TBody(rows),
		),
		h.P(h.Class("mt-2 text-xs text-base-content/60"), g.Text(l.T("The user is removed and its connections are closed."))),
	)
}

func (d *Dashboard) addInbounds(w http.ResponseWriter, r *http.Request) { d.post(w, r, "/inbounds") }

func (d *Dashboard) deleteInbound(w http.ResponseWriter, r *http.Request) {
	tag := r.PathValue("tag")
	if _, err := d.api.do(r.Context(), http.MethodDelete, "/inbounds/"+url.PathEscape(tag), nil); err != nil {
		fail(w, err)
		return
	}
	done(w, langOf(r).T("Deleted {0}.", tag))
}

func (d *Dashboard) addUsers(w http.ResponseWriter, r *http.Request) {
	d.post(w, r, "/inbounds/"+url.PathEscape(r.PathValue("tag"))+"/users")
}

func (d *Dashboard) removeUser(w http.ResponseWriter, r *http.Request) {
	email := r.PathValue("email")
	if _, err := d.api.do(r.Context(), http.MethodDelete, "/inbounds/"+url.PathEscape(r.PathValue("tag"))+"/users/"+url.PathEscape(email), nil); err != nil {
		fail(w, err)
		return
	}
	done(w, langOf(r).T("Removed {0}.", email))
}

// disconnectUser closes a user's connections through the inbound, leaving
// the user in place.
func (d *Dashboard) disconnectUser(w http.ResponseWriter, r *http.Request) {
	q := url.Values{"inbound": {r.PathValue("tag")}, "user": {r.PathValue("email")}}
	b, err := d.api.do(r.Context(), http.MethodDelete, "/connections?"+q.Encode(), nil)
	if err != nil {
		fail(w, err)
		return
	}
	var res struct{ Closed int }
	_ = json.Unmarshal(b, &res)
	d.conns.invalidate()
	done(w, langOf(r).T("Closed {0} connections.", formatCount(res.Closed)))
}
