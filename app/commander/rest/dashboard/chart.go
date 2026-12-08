package dashboard

import (
	"math"
	"slices"
	"strconv"
	"strings"
	"time"

	g "maragu.dev/gomponents"
	h "maragu.dev/gomponents/html"
)

// The traffic chart is drawn on the server: a plot SVG that stretches to its
// box (its strokes do not, see vector-effect in the stylesheet), labels in
// SVGs of their own placed by percentages, and transparent bands that carry
// each sample for the tooltip app.js draws.

const (
	chartWindow = 120 * time.Second
	plotW       = 1000.0
	plotH       = 200.0
	// A gap longer than this is a pause in sampling, not a line to draw.
	chartGap = 3 * time.Second
)

// niceScale picks the top of the axis and its ticks for a maximum in bytes per
// second: round numbers of one binary unit, at most four intervals.
func niceScale(maxV float64) (top float64, ticks []float64) {
	if maxV <= 0 {
		maxV = 1024
	}
	unit := 1.0
	for maxV/unit >= 1024 && unit < math.Pow(1024, 4) {
		unit *= 1024
	}
	m := maxV / unit
	steps := []float64{0.1, 0.2, 0.25, 0.5, 1, 2, 2.5, 5, 10, 20, 25, 50, 100, 200, 250, 500}
	step := steps[len(steps)-1]
	for _, s := range steps {
		if math.Ceil(m/s-1e-9) <= 4 {
			step = s
			break
		}
	}
	if unit == 1 && step < 1 {
		step = 1 // no fractions of a byte
	}
	n := max(1, int(math.Ceil(m/step-1e-9)))
	for i := 0; i <= n; i++ {
		ticks = append(ticks, float64(i)*step*unit)
	}
	return float64(n) * step * unit, ticks
}

func num(f float64) string { return strconv.FormatFloat(f, 'f', 1, 64) }

func pct(f float64) string { return strconv.FormatFloat(f*100, 'f', 2, 64) + "%" }

// chartArea is the part of the chart that changes every second; extra marks
// it for an out-of-band swap.
func chartArea(l lang, samples []sample, now time.Time, extra g.Node) g.Node {
	start := now.Add(-chartWindow)
	var shown []sample
	peak := 0.0
	for _, s := range samples {
		if !s.T.Before(start) && !s.T.After(now) {
			shown = append(shown, s)
			peak = max(peak, float64(s.Up), float64(s.Down))
		}
	}
	top, ticks := niceScale(peak)
	x := func(t time.Time) float64 { return float64(t.Sub(start)) / float64(chartWindow) * plotW }
	y := func(v int64) float64 { return plotH - float64(v)/top*plotH }

	line := func(get func(sample) int64) string {
		var b strings.Builder
		for i, s := range shown {
			if i == 0 || s.T.Sub(shown[i-1].T) > chartGap {
				b.WriteString("M")
			} else {
				b.WriteString("L")
			}
			b.WriteString(num(x(s.T)) + " " + num(y(get(s))))
		}
		return b.String()
	}

	grid := make([]g.Node, 0, len(ticks))
	yLabels := make([]g.Node, 0, len(ticks))
	for _, t := range ticks {
		yy := y(int64(t))
		grid = append(grid, g.El("line", g.Attr("x1", "0"), g.Attr("x2", num(plotW)), g.Attr("y1", num(yy)), g.Attr("y2", num(yy))))
		yLabels = append(yLabels, g.El("text", g.Attr("x", "100%"), g.Attr("dx", "-8"), g.Attr("y", pct(yy/plotH)),
			g.Attr("text-anchor", "end"), g.Attr("dominant-baseline", "middle"), g.Text(formatSpeed(t))))
	}

	hits := make([]g.Node, 0, len(shown))
	for i, s := range shown {
		cx := x(s.T)
		x0, x1 := max(0, cx-4), min(plotW, cx+4)
		if i > 0 {
			x0 = (x(shown[i-1].T) + cx) / 2
		}
		if i < len(shown)-1 {
			x1 = (cx + x(shown[i+1].T)) / 2
		}
		hits = append(hits, g.El("rect", g.Attr("x", num(x0)), g.Attr("y", "0"), g.Attr("width", num(max(x1-x0, 1))), g.Attr("height", num(plotH)),
			h.Data("x", num(cx)), h.Data("t", formatClock(s.T)), h.Data("up", formatSpeed(float64(s.Up))), h.Data("down", formatSpeed(float64(s.Down)))))
	}

	// The latest values, labelled at the end of their lines; pushed apart
	// when they would overlap.
	var ends []g.Node
	if n := len(shown); n > 0 {
		last := shown[n-1]
		yu, yd := y(last.Up)/plotH, y(last.Down)/plotH
		if d := yu - yd; math.Abs(d) < 0.12 {
			mid := (yu + yd) / 2
			if d <= 0 { // upload above
				yu, yd = mid-0.06, mid+0.06
			} else {
				yu, yd = mid+0.06, mid-0.06
			}
		}
		end := func(cls string, yy float64, v int64) g.Node {
			yy = min(max(yy, 0.04), 0.96)
			return g.Group{
				g.El("circle", g.Attr("cx", "6"), g.Attr("cy", pct(yy)), g.Attr("r", "4"), g.Attr("class", cls)),
				g.El("text", g.Attr("x", "16"), g.Attr("y", pct(yy)), g.Attr("dominant-baseline", "middle"), g.Text(formatSpeed(float64(v)))),
			}
		}
		ends = append(ends, end("fill-up", yu, last.Up), end("fill-down", yd, last.Down))
	}

	xLabels := []g.Node{}
	for _, sec := range []int{120, 90, 60, 30, 0} {
		label, anchor := "−"+strconv.Itoa(sec)+"s", "middle"
		switch sec {
		case 120:
			anchor = "start"
		case 0:
			label, anchor = l.T("now"), "end"
		}
		xLabels = append(xLabels, g.El("text", g.Attr("x", pct(1-float64(sec)/120)), g.Attr("y", "70%"), g.Attr("text-anchor", anchor),
			g.If(sec == 90 || sec == 30, g.Attr("class", "max-sm:hidden")), g.Text(label)))
	}

	svg := func(class string, children ...g.Node) g.Node {
		return h.SVG(h.Class(class), h.Aria("hidden", "true"), g.Group(children))
	}
	return h.Div(h.ID("ov-chart"), extra, h.Class("chart-area grid grid-cols-[3.75rem_minmax(0,1fr)_5.5rem] grid-rows-[11rem_1.75rem] sm:grid-cols-[4.5rem_minmax(0,1fr)_6.5rem] sm:grid-rows-[13rem_1.75rem]"),
		svg("chart-labels h-full w-full overflow-visible", yLabels...),
		h.SVG(h.Class("chart-plot h-full w-full overflow-visible"), g.Attr("viewBox", "0 0 1000 200"), g.Attr("preserveAspectRatio", "none"),
			h.Role("img"), h.Aria("label", l.T("Upload and download speed over the last two minutes")),
			g.El("g", g.Attr("class", "chart-grid"), g.Group(grid)),
			g.El("path", g.Attr("class", "stroke-up"), g.Attr("d", line(func(s sample) int64 { return s.Up }))),
			g.El("path", g.Attr("class", "stroke-down"), g.Attr("d", line(func(s sample) int64 { return s.Down }))),
			g.El("g", g.Attr("class", "chart-hits"), g.Group(hits)),
		),
		svg("chart-labels h-full w-full overflow-visible", ends...),
		h.Div(),
		svg("chart-labels h-full w-full overflow-visible", xLabels...),
		h.Div(),
	)
}

// sampleTable is the chart as a table, newest first.
func sampleTable(l lang, samples []sample, now time.Time, extra g.Node) g.Node {
	start := now.Add(-chartWindow)
	rows := []g.Node{}
	for _, s := range slices.Backward(samples) {
		if s.T.Before(start) {
			break
		}
		rows = append(rows, h.Tr(h.Td(g.Text(formatClock(s.T))),
			h.Td(h.Class("text-right"), g.Text(formatSpeed(float64(s.Up)))),
			h.Td(h.Class("text-right"), g.Text(formatSpeed(float64(s.Down))))))
	}
	if len(rows) == 0 {
		rows = append(rows, empty(3, l.T("Nothing here.")))
	}
	return h.Div(h.ID("ov-samples"), extra, h.Class("chart-table max-h-60 overflow-auto"),
		h.Table(h.Class("table table-xs table-pin-rows tabular-nums"),
			h.THead(h.Tr(h.Th(g.Text(l.T("Time"))), h.Th(h.Class("text-right"), g.Text(l.T("Upload"))), h.Th(h.Class("text-right"), g.Text(l.T("Download"))))),
			h.TBody(rows...),
		),
	)
}

// chartCard holds the chart, its legend, the table switch and the overlay
// app.js uses for the tooltip.
func chartCard(l lang, samples []sample, now time.Time) g.Node {
	legend := h.Div(h.Class("flex flex-wrap items-center gap-4 text-sm"),
		h.Span(h.Class("inline-flex items-center gap-2"), h.Span(h.Class("swatch swatch-up"), h.Aria("hidden", "true")), g.Text(l.T("Upload"))),
		h.Span(h.Class("inline-flex items-center gap-2"), h.Span(h.Class("swatch swatch-down"), h.Aria("hidden", "true")), g.Text(l.T("Download"))),
		h.Label(h.Class("label cursor-pointer gap-2 text-sm"),
			h.Input(h.Type("checkbox"), h.Class("toggle toggle-sm chart-toggle")), g.Text(l.T("Table"))),
	)
	return card(l.T("Traffic")+" · "+l.T("Last two minutes"), legend,
		h.Div(h.Class("chart relative"), h.Data("up-label", l.T("Upload")), h.Data("down-label", l.T("Download")),
			chartArea(l, samples, now, nil),
			h.Div(h.Class("chart-cross"), h.Hidden("")),
			h.Div(h.Class("chart-tip"), h.Hidden(""), h.Role("tooltip")),
		),
		sampleTable(l, samples, now, nil),
	)
}
