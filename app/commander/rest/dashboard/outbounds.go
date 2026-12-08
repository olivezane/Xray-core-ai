package dashboard

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"sync"

	g "maragu.dev/gomponents"
	h "maragu.dev/gomponents/html"
)

const outboundExample = `{
  "tag": "example",
  "protocol": "freedom"
}`

func (d *Dashboard) outboundsPage(w http.ResponseWriter, r *http.Request) {
	l := langOf(r)
	var list []outboundInfo
	err := d.api.get(r.Context(), "/outbounds", &list)
	d.page(w, r, "outbounds",
		errorIf(err),
		card(l.T("Outbounds"), h.Div(h.Class("flex flex-wrap gap-2"),
			h.Button(h.Type("button"), h.Class("btn btn-sm"), hx("post", "outbounds/test-all"), busyIcon(iconZap), g.Text(l.T("Test all"))),
			h.Button(h.Type("button"), h.Class("btn btn-sm btn-primary"), g.Attr("commandfor", "add-outbound"), g.Attr("command", "show-modal"),
				icon(iconPlus, "size-4"), g.Text(l.T("Add"))),
		),
			outboundTable(l, d, list),
			h.P(h.Class("text-xs text-base-content/60"), g.Text(l.T("It is removed from the running instance; the configuration file is not changed."))),
		),
		jsonDialog(l, "add-outbound", l.T("Add outbound"), "outbounds",
			l.T(`As written in config.json: one object, a list, or {"outbounds": [...]}.`), outboundExample),
	)
}

func (d *Dashboard) outboundsPart(w http.ResponseWriter, r *http.Request) {
	var list []outboundInfo
	if err := d.api.get(r.Context(), "/outbounds", &list); err != nil {
		fail(w, err)
		return
	}
	render(w, outboundTable(langOf(r), d, list))
}

// lastTest shows the result of the latest test of key, if there was one.
func lastTest(l lang, p probe, ok bool) g.Node {
	switch {
	case !ok:
		return h.Span(h.Class("text-base-content/40"), g.Text("—"))
	case p.Err != "":
		return h.Span(h.Class("badge badge-soft badge-error"), h.Title(p.Err), g.Text(l.T("Failed")))
	}
	return delayBadge(p.Delay)
}

func healthCell(l lang, hl *health) g.Node {
	switch {
	case hl == nil:
		return h.Span(h.Class("text-base-content/60"), g.Text(l.T("Not watched")))
	case hl.Alive:
		return h.Span(h.Class("inline-flex flex-wrap items-center gap-2"), statusDot("status-success", l.T("Alive")),
			g.Iff(hl.Delay != nil, func() g.Node { return delayBadge(*hl.Delay) }))
	}
	return h.Span(h.Title(hl.LastError), statusDot("status-error", l.T("Down")))
}

func outboundTable(l lang, d *Dashboard, list []outboundInfo) g.Node {
	rows := g.Map(list, func(o outboundInfo) g.Node {
		p, tested := d.tests.get(o.Tag)
		path := "outbounds/" + url.PathEscape(o.Tag)
		return h.Tr(h.Class("hover:bg-base-200/60"),
			h.Td(h.Span(h.Class("font-medium break-all"), g.Text(o.Tag)),
				g.If(o.Default, h.Span(h.Class("badge badge-soft badge-primary badge-sm ml-2"), g.Text(l.T("default"))))),
			h.Td(h.Class("hidden sm:table-cell"), h.Code(h.Class("text-xs"), g.Text(o.Protocol))),
			h.Td(healthCell(l, o.Health)),
			h.Td(lastTest(l, p, tested)),
			h.Td(h.Class("hidden text-right md:table-cell"), g.Text(formatCount(o.Connections))),
			h.Td(h.Div(h.Class("flex justify-end gap-1"),
				h.Button(h.Type("button"), h.Class("btn btn-ghost btn-xs"), hx("post", path+"/test"), busyIcon(iconZap), g.Text(l.T("Test"))),
				h.Button(h.Type("button"), h.Class("btn btn-ghost btn-xs"), hx("get", path), hx("target", "#modal-slot"),
					busyIcon(iconEye), g.Text(l.T("Details"))),
				h.Button(h.Type("button"), h.Class("btn btn-ghost btn-xs text-error"), hx("delete", path),
					hx("confirm", l.T("Delete outbound {0}?", o.Tag)), h.Aria("label", l.T("Delete")+" "+o.Tag), h.Title(l.T("Delete")), busyIcon(iconTrash)),
			)),
		)
	})
	if len(list) == 0 {
		rows = g.Group{empty(6, l.T("No outbounds."))}
	}
	return h.Div(h.ID("ob-table"), h.Class("-mx-4 overflow-x-auto lg:-mx-5"),
		hx("get", "part/outbounds"), hx("trigger", "tick5 from:body, refresh from:body"), hx("swap", "outerHTML"),
		h.Table(h.Class("table table-sm tabular-nums"),
			h.THead(h.Tr(
				h.Th(g.Text(l.T("Tag"))),
				h.Th(h.Class("hidden sm:table-cell"), g.Text(l.T("Protocol"))),
				h.Th(g.Text(l.T("Health"))),
				h.Th(g.Text(l.T("Last test"))),
				h.Th(h.Class("hidden text-right md:table-cell"), g.Text(l.T("Connections"))),
				h.Th(h.Span(h.Class("sr-only"), g.Text(l.T("Actions")))),
			)),
			h.TBody(rows),
		),
	)
}

// test measures one outbound through the API and remembers the result.
func (d *Dashboard) test(r *http.Request, tag string) probe {
	var p probe
	var v delayInfo
	b, err := d.api.do(r.Context(), http.MethodGet, "/outbounds/"+url.PathEscape(tag)+"/delay", nil)
	switch {
	case err != nil:
		p.Err = err.Error()
	case json.Unmarshal(b, &v) != nil || v.Delay == nil:
		p.Err = "no delay in the answer"
	default:
		p.Delay = *v.Delay
	}
	d.tests.set(tag, p)
	return p
}

func (d *Dashboard) testOutbound(w http.ResponseWriter, r *http.Request) {
	tag := r.PathValue("tag")
	var o outboundInfo
	if err := d.api.get(r.Context(), "/outbounds/"+url.PathEscape(tag), &o); err != nil {
		fail(w, err)
		return
	}
	d.test(r, tag)
	done(w, "")
}

func (d *Dashboard) testAllOutbounds(w http.ResponseWriter, r *http.Request) {
	l := langOf(r)
	var list []outboundInfo
	if err := d.api.get(r.Context(), "/outbounds", &list); err != nil {
		fail(w, err)
		return
	}
	var wg sync.WaitGroup
	var mu sync.Mutex
	answered := 0
	sem := make(chan struct{}, 8)
	for _, o := range list {
		wg.Go(func() {
			sem <- struct{}{}
			defer func() { <-sem }()
			if d.test(r, o.Tag).Err == "" {
				mu.Lock()
				answered++
				mu.Unlock()
			}
		})
	}
	wg.Wait()
	done(w, l.T("Tested {0} outbounds: {1} answered.", formatCount(len(list)), formatCount(answered)))
}

func (d *Dashboard) outboundDetails(w http.ResponseWriter, r *http.Request) {
	l := langOf(r)
	tag := r.PathValue("tag")
	b, err := d.api.do(r.Context(), http.MethodGet, "/outbounds/"+url.PathEscape(tag), nil)
	if err != nil {
		fail(w, err)
		return
	}
	render(w, modal(l, tag, true, jsonBlock(b)))
}

// jsonBlock shows JSON indented.
func jsonBlock(b []byte) g.Node {
	var out bytes.Buffer
	if json.Indent(&out, b, "", "  ") != nil {
		out.Reset()
		out.Write(b)
	}
	return h.Pre(h.Class("max-h-[65dvh] overflow-auto rounded-box bg-base-200 p-4 font-mono text-xs leading-relaxed"),
		h.Code(g.Text(strings.TrimSpace(out.String()))))
}

func (d *Dashboard) deleteOutbound(w http.ResponseWriter, r *http.Request) {
	tag := r.PathValue("tag")
	if _, err := d.api.do(r.Context(), http.MethodDelete, "/outbounds/"+url.PathEscape(tag), nil); err != nil {
		fail(w, err)
		return
	}
	done(w, langOf(r).T("Deleted {0}.", tag))
}

// added is the answer of a POST that adds things.
type added struct {
	Added []string
}

// post sends configuration from a dialog's form and answers it.
func (d *Dashboard) post(w http.ResponseWriter, r *http.Request, path string) {
	l := langOf(r)
	body, err := jsonBody(r, l)
	if err != nil {
		formError(w, err)
		return
	}
	b, err := d.api.do(r.Context(), http.MethodPost, path, body)
	if err != nil {
		formError(w, err)
		return
	}
	var a added
	_ = json.Unmarshal(b, &a)
	if len(a.Added) == 0 {
		done(w, l.T("Updated."))
		return
	}
	done(w, l.T("Added {0}.", strings.Join(a.Added, ", ")))
}

func (d *Dashboard) addOutbounds(w http.ResponseWriter, r *http.Request) { d.post(w, r, "/outbounds") }
