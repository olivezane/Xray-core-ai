package dashboard

import (
	"cmp"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	g "maragu.dev/gomponents"
	h "maragu.dev/gomponents/html"
)

// connView is how the connection table is filtered and sorted.
type connView struct {
	q, by, dir string
}

var connSorts = map[string]struct {
	title string
	desc  bool // sorted high to low at first
	cmp   func(a, b *connection) int
}{
	"host":     {"Host", false, func(a, b *connection) int { return strings.Compare(a.Host, b.Host) }},
	"inbound":  {"Inbound", false, func(a, b *connection) int { return strings.Compare(a.Inbound, b.Inbound) }},
	"outbound": {"Route", false, func(a, b *connection) int { return strings.Compare(a.Outbound, b.Outbound) }},
	"up":       {"↑ Speed", true, func(a, b *connection) int { return cmp.Compare(a.UpSpeed, b.UpSpeed) }},
	"down":     {"↓ Speed", true, func(a, b *connection) int { return cmp.Compare(a.DownSpeed, b.DownSpeed) }},
	"upload":   {"↑ Total", true, func(a, b *connection) int { return cmp.Compare(a.Upload, b.Upload) }},
	"download": {"↓ Total", true, func(a, b *connection) int { return cmp.Compare(a.Download, b.Download) }},
	"start":    {"Age", false, func(a, b *connection) int { return b.Start.Compare(a.Start) }}, // youngest first
}

func connViewOf(r *http.Request) connView {
	q := r.URL.Query()
	v := connView{q: strings.TrimSpace(q.Get("q")), by: q.Get("by"), dir: q.Get("dir")}
	if _, ok := connSorts[v.by]; !ok {
		v.by, v.dir = "start", "asc"
	}
	if v.dir != "asc" && v.dir != "desc" {
		v.dir = "asc"
	}
	// A click on a column header sorts by it, or turns its order around.
	if click := q.Get("click"); click != "" {
		if s, ok := connSorts[click]; ok {
			switch {
			case click == v.by && v.dir == "asc":
				v.dir = "desc"
			case click == v.by:
				v.dir = "asc"
			default:
				v.by, v.dir = click, "asc"
				if s.desc {
					v.dir = "desc"
				}
			}
		}
	}
	return v
}

func (v connView) matches(c *connection) bool {
	if v.q == "" {
		return true
	}
	q := strings.ToLower(v.q)
	for _, s := range []string{c.Host, c.Target, c.User, c.Source, c.Inbound, c.Outbound, c.Rule, c.Balancer, c.Protocol, c.Network} {
		if strings.Contains(strings.ToLower(s), q) {
			return true
		}
	}
	return false
}

func (v connView) apply(list []connection) []connection {
	out := make([]connection, 0, len(list))
	for i := range list {
		if v.matches(&list[i]) {
			out = append(out, list[i])
		}
	}
	s := connSorts[v.by]
	slices.SortStableFunc(out, func(a, b connection) int {
		r := s.cmp(&a, &b)
		if v.dir == "desc" {
			r = -r
		}
		return cmp.Or(r, cmp.Compare(a.ID, b.ID))
	})
	return out
}

const connLimit = 500 // rows drawn; the rest are counted

func (d *Dashboard) connectionsPage(w http.ResponseWriter, r *http.Request) {
	l := langOf(r)
	v := connViewOf(r)
	list, err := d.connections(r.Context())
	shown := v.apply(list.Connections)
	d.page(w, r, "connections",
		h.Div(h.Class("flex flex-wrap items-center gap-2"),
			h.Form(h.ID("conn-form"), h.Class("flex flex-1 flex-wrap items-center gap-2"), h.Role("search"),
				hx("get", "part/connections"), hx("trigger", "tick from:body, input from:#conn-q delay:250ms, submit"),
				hx("target", "#conn-table"), hx("swap", "outerHTML"), h.Data("pause-with", "#conn-paused"),
				h.Label(h.Class("input input-sm w-full sm:w-80"),
					icon(iconSearch, "size-4 opacity-60"),
					h.Input(h.ID("conn-q"), h.Type("search"), h.Name("q"), h.Value(v.q), h.AutoComplete("off"),
						h.Placeholder(l.T("Filter: host, user, rule, outbound…")), h.Aria("label", l.T("Filter")))),
				h.Label(h.Class("label cursor-pointer gap-2 text-sm"),
					h.Input(h.ID("conn-paused"), h.Type("checkbox"), h.Class("toggle toggle-sm")), g.Text(l.T("Pause"))),
				sortInputs(v, nil),
			),
			connCount(l, len(shown), len(list.Connections), nil),
			closeShown(l, len(shown), nil),
		),
		errorIf(err),
		card("", nil, connTable(l, v, shown, time.Now())),
	)
}

func (d *Dashboard) connectionsPart(w http.ResponseWriter, r *http.Request) {
	l := langOf(r)
	v := connViewOf(r)
	list, err := d.connections(r.Context())
	if err != nil {
		fail(w, err)
		return
	}
	shown := v.apply(list.Connections)
	render(w,
		connTable(l, v, shown, time.Now()),
		sortInputs(v, swapOOB),
		connCount(l, len(shown), len(list.Connections), swapOOB),
		closeShown(l, len(shown), swapOOB),
	)
}

func sortInputs(v connView, extra g.Node) g.Node {
	return h.Div(h.ID("conn-sort"), extra, h.Class("contents"),
		h.Input(h.Type("hidden"), h.Name("by"), h.Value(v.by)),
		h.Input(h.Type("hidden"), h.Name("dir"), h.Value(v.dir)),
	)
}

func connCount(l lang, shown, total int, extra g.Node) g.Node {
	text := formatCount(total)
	if shown != total {
		text = formatCount(shown) + " / " + formatCount(total)
	}
	return h.Span(h.ID("conn-count"), extra, h.Class("badge badge-ghost tabular-nums"), h.Title(l.T("Connections")), g.Text(text))
}

func closeShown(l lang, n int, extra g.Node) g.Node {
	return h.Button(h.ID("conn-close"), extra, h.Type("button"), h.Class("btn btn-sm btn-error btn-soft"),
		g.If(n == 0, h.Disabled()),
		hx("delete", "connections"), hx("include", "#conn-q"), hx("confirm", l.T("Close the {0} connections shown?", formatCount(n))),
		busyIcon(iconX), g.Text(l.T("Close shown")))
}

func connTable(l lang, v connView, list []connection, now time.Time) g.Node {
	th := func(key, class string) g.Node {
		s := connSorts[key]
		var sort g.Node
		arrow := ""
		if v.by == key {
			if v.dir == "asc" {
				sort, arrow = h.Aria("sort", "ascending"), "▲"
			} else {
				sort, arrow = h.Aria("sort", "descending"), "▼"
			}
		}
		return h.Th(h.Class(class), sort,
			h.Button(h.ID("sort-"+key), h.Type("button"), h.Class("btn btn-ghost btn-xs -mx-2 h-auto min-h-0 py-1 text-[length:inherit] font-semibold text-current"),
				hx("get", "part/connections"), hx("include", "#conn-form"), hx("vals", `{"click":"`+key+`"}`),
				hx("target", "#conn-table"), hx("swap", "outerHTML"),
				g.Text(l.T(s.title)), g.If(arrow != "", h.Span(h.Class("text-[0.6rem]"), h.Aria("hidden", "true"), g.Text(arrow)))))
	}
	rows := make([]g.Node, 0, min(len(list), connLimit)+1)
	for i := range list {
		if i == connLimit {
			rows = append(rows, h.Tr(h.Td(h.ColSpan("9"), h.Class("text-center text-base-content/60"),
				g.Text(l.T("{0} more not drawn: filter to find them.", formatCount(len(list)-connLimit))))))
			break
		}
		rows = append(rows, connRow(l, &list[i], now))
	}
	if len(list) == 0 {
		rows = append(rows, empty(9, l.T("No connections.")))
	}
	return h.Div(h.ID("conn-table"), h.Class("-mx-4 overflow-x-auto lg:-mx-5"),
		h.Table(h.Class("table table-sm tabular-nums"),
			h.THead(h.Tr(
				th("host", ""),
				h.Th(h.Class("hidden md:table-cell"), g.Text(l.T("Source"))),
				th("inbound", "hidden lg:table-cell"),
				th("outbound", ""),
				th("up", "hidden text-right sm:table-cell"),
				th("down", "text-right"),
				th("upload", "hidden text-right xl:table-cell"),
				th("download", "hidden text-right xl:table-cell"),
				th("start", "hidden text-right sm:table-cell"),
				h.Th(h.Span(h.Class("sr-only"), g.Text(l.T("Actions")))),
			)),
			h.TBody(rows...),
		),
	)
}

func connRow(l lang, c *connection, now time.Time) g.Node {
	sub := func(children ...g.Node) g.Node {
		return h.Div(h.Class("flex flex-wrap items-center gap-1 text-xs text-base-content/60"), g.Group(children))
	}
	route := g.Text(l.T("default route"))
	switch {
	case c.Balancer != "":
		route = g.Text(l.T("Balancer") + " " + c.Balancer)
	case c.Rule != "":
		route = g.Text(l.T("Rule") + " " + c.Rule)
	case c.RuleIndex >= 0 && c.Outbound != "":
		route = g.Text(l.T("Rule") + " #" + strconv.Itoa(c.RuleIndex))
	}
	source := c.Source
	who := g.Node(nil)
	if c.User != "" {
		who = h.Div(h.Class("font-medium break-all"), g.Text(c.User))
	}
	outbound := c.Outbound
	if outbound == "" {
		outbound = "—"
	}
	return h.Tr(h.Class("hover:bg-base-200/60"),
		h.Td(h.Class("min-w-36 max-w-[22rem]"),
			h.Div(h.Class("font-medium break-all"), g.Text(c.Host)),
			sub(h.Span(h.Class("badge badge-ghost badge-xs uppercase"), g.Text(c.Network)),
				g.If(c.Protocol != "", h.Span(g.Text(c.Protocol))),
				g.If(c.Target != c.Host, h.Span(h.Class("break-all"), g.Text(c.Target)))),
		),
		h.Td(h.Class("hidden md:table-cell"), who, sub(h.Span(h.Class("break-all"), g.Text(source)))),
		h.Td(h.Class("hidden lg:table-cell"), g.Text(c.Inbound)),
		h.Td(h.Div(h.Class("font-medium"), g.Text(outbound)), sub(route)),
		h.Td(h.Class("hidden text-right whitespace-nowrap sm:table-cell"), g.Text(formatSpeed(c.UpSpeed))),
		h.Td(h.Class("text-right whitespace-nowrap"), g.Text(formatSpeed(c.DownSpeed))),
		h.Td(h.Class("hidden text-right whitespace-nowrap xl:table-cell"), g.Text(formatBytes(float64(c.Upload)))),
		h.Td(h.Class("hidden text-right whitespace-nowrap xl:table-cell"), g.Text(formatBytes(float64(c.Download)))),
		h.Td(h.Class("hidden text-right whitespace-nowrap sm:table-cell"), g.Text(formatDuration(now.Sub(c.Start)))),
		h.Td(h.Class("text-right"),
			h.Button(h.ID("close-"+strconv.FormatUint(c.ID, 10)), h.Type("button"), h.Class("btn btn-square btn-ghost btn-xs"),
				hx("delete", "connections/"+strconv.FormatUint(c.ID, 10)),
				h.Title(l.T("Close")), h.Aria("label", l.T("Close the connection to {0}", c.Host)), busyIcon(iconX))),
	)
}

func (d *Dashboard) closeConnection(w http.ResponseWriter, r *http.Request) {
	if _, err := d.api.do(r.Context(), http.MethodDelete, "/connections/"+url.PathEscape(r.PathValue("id")), nil); err != nil {
		fail(w, err)
		return
	}
	d.conns.invalidate()
	done(w, "")
}

// closeConnections closes the connections the filter shows.
func (d *Dashboard) closeConnections(w http.ResponseWriter, r *http.Request) {
	l := langOf(r)
	list, err := d.connections(r.Context())
	if err != nil {
		fail(w, err)
		return
	}
	v := connView{q: strings.TrimSpace(r.URL.Query().Get("q")), by: "start"}
	closed := 0
	for _, c := range v.apply(list.Connections) {
		if _, err := d.api.do(r.Context(), http.MethodDelete, "/connections/"+strconv.FormatUint(c.ID, 10), nil); err == nil {
			closed++
		}
	}
	d.conns.invalidate()
	done(w, l.T("Closed {0} connections.", formatCount(closed)))
}

// errorIf shows err, if there is one.
func errorIf(err error) g.Node {
	if err == nil {
		return nil
	}
	return errorText(err.Error())
}
