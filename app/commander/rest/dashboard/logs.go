package dashboard

import (
	"net/http"
	"strconv"
	"strings"

	g "maragu.dev/gomponents"
	h "maragu.dev/gomponents/html"
)

// The log page asks every second for the lines after the last one it has
// (#log-after, which every answer moves on), and app.js appends them, keeps
// the newest in view and drops the oldest.

const logShown = 500 // lines drawn when the page or the filter changes

func (d *Dashboard) logsPage(w http.ResponseWriter, r *http.Request) {
	l := langOf(r)
	lines, last := d.logLines("info", "", 0, true)
	levels := []struct{ v, label string }{{"error", "Error"}, {"warning", "Warning"}, {"info", "Info"}, {"debug", "Debug"}}
	d.page(w, r, "logs",
		h.Div(h.Class("flex flex-wrap items-center gap-2"),
			h.Form(h.ID("log-form"), h.Class("flex flex-1 flex-wrap items-center gap-2"), h.Role("search"),
				hx("get", "part/logs"), hx("trigger", "change from:#log-level, input from:#log-q delay:300ms, submit"),
				hx("vals", `{"reset":"1"}`), hx("target", "#log-lines"), hx("swap", "innerHTML"),
				h.Select(h.ID("log-level"), h.Name("level"), h.Class("select select-sm w-32"), h.Aria("label", l.T("Level")),
					g.Map(levels, func(lv struct{ v, label string }) g.Node {
						return h.Option(h.Value(lv.v), g.If(lv.v == "info", h.Selected()), g.Text(l.T(lv.label)))
					})),
				h.Label(h.Class("input input-sm w-full sm:w-72"),
					icon(iconSearch, "size-4 opacity-60"),
					h.Input(h.ID("log-q"), h.Type("search"), h.Name("q"), h.AutoComplete("off"), h.Placeholder(l.T("Filter lines")),
						h.Aria("label", l.T("Filter lines")))),
				afterInput(last, nil),
			),
			h.Label(h.Class("label cursor-pointer gap-2 text-sm"),
				h.Input(h.ID("log-paused"), h.Type("checkbox"), h.Class("toggle toggle-sm")), g.Text(l.T("Pause"))),
			h.Label(h.Class("label cursor-pointer gap-2 text-sm"),
				h.Input(h.ID("log-follow"), h.Type("checkbox"), h.Checked(), h.Class("toggle toggle-sm")), g.Text(l.T("Follow"))),
			h.Button(h.Type("button"), h.Class("btn btn-sm"), hx("get", "part/logs"), hx("include", "#log-form"),
				hx("vals", `{"clear":"1"}`), hx("target", "#log-lines"), hx("swap", "innerHTML"), busyIcon(iconTrash), g.Text(l.T("Clear"))),
		),
		h.Div(hx("get", "part/logs"), hx("include", "#log-form"), hx("trigger", "tick from:body"), hx("target", "#log-lines"),
			hx("swap", "beforeend"), h.Data("pause-with", "#log-paused")),
		h.Section(h.Class("card min-h-0 flex-1 border border-base-300 bg-base-100 shadow-sm"),
			h.Div(h.ID("log-lines"), h.Role("log"), h.Aria("label", l.T("Logs")), h.TabIndex("0"),
				h.Data("empty", l.T("Nothing here.")),
				h.Class("log-lines h-[calc(100dvh-15rem)] min-h-64 overflow-auto p-3 font-mono text-xs leading-relaxed"),
				g.Group(lines)),
		),
		h.P(h.Class("text-xs text-base-content/60"), g.Text(l.T("Lines below the configured loglevel are never produced."))),
	)
}

func afterInput(seq uint64, extra g.Node) g.Node {
	return h.Input(h.ID("log-after"), extra, h.Type("hidden"), h.Name("after"), h.Value(strconv.FormatUint(seq, 10)))
}

func (d *Dashboard) logsPart(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	after, _ := strconv.ParseUint(q.Get("after"), 10, 64)
	reset := q.Get("reset") != ""
	if q.Get("clear") != "" {
		_, last := d.logs.since(^uint64(0))
		render(w, afterInput(last, swapOOB))
		return
	}
	lines, last := d.logLines(q.Get("level"), q.Get("q"), after, reset)
	render(w, g.Group(lines), afterInput(last, swapOOB))
}

// logLines draws the lines after seq that the level and the filter let
// through, or the latest of them all when reset.
func (d *Dashboard) logLines(level, filter string, seq uint64, reset bool) ([]g.Node, uint64) {
	if reset {
		seq = 0
	}
	entries, last := d.logs.since(seq)
	filter = strings.ToLower(strings.TrimSpace(filter))
	var out []g.Node
	for _, e := range entries {
		if !shownAt(e, level) || filter != "" && !strings.Contains(strings.ToLower(e.Message), filter) {
			continue
		}
		out = append(out, logLine(e))
	}
	if reset && len(out) > logShown {
		out = out[len(out)-logShown:]
	}
	return out, last
}

var levelClass = map[string]string{
	"error": "text-error", "warning": "text-warning", "info": "text-info", "debug": "text-base-content/50",
	"access": "text-success", "dns": "text-secondary",
}

func logLine(e logEntry) g.Node {
	return h.Div(h.Class("log-line flex gap-2 py-px"),
		h.Time(h.Class("shrink-0 text-base-content/50"), g.Attr("datetime", e.Time.UTC().Format("2006-01-02T15:04:05Z")), g.Text(formatClock(e.Time))),
		h.Span(h.Class("w-14 shrink-0 font-semibold uppercase "+levelClass[e.Level]), g.Text(e.Level)),
		h.Span(h.Class("min-w-0 break-all whitespace-pre-wrap"), g.Text(e.Message)),
	)
}
