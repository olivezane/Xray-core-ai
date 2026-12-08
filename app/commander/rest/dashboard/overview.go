package dashboard

import (
	"cmp"
	"net/http"
	"slices"
	"time"

	g "maragu.dev/gomponents"
	h "maragu.dev/gomponents/html"
)

// overview is what the overview page shows, read once per request.
type overview struct {
	samples []sample
	traffic trafficInfo
	memory  memoryInfo
	version versionInfo
	conns   connectionList
	now     time.Time
}

func (d *Dashboard) readOverview(r *http.Request) overview {
	var o overview
	o.samples, o.traffic = d.traffic.get()
	if len(o.samples) == 0 {
		_ = d.api.get(r.Context(), "/traffic", &o.traffic)
	}
	_ = d.api.get(r.Context(), "/memory", &o.memory)
	_ = d.api.get(r.Context(), "/version", &o.version)
	o.conns, _ = d.connections(r.Context())
	o.now = time.Now()
	return o
}

func (d *Dashboard) overviewPage(w http.ResponseWriter, r *http.Request) {
	l := langOf(r)
	o := d.readOverview(r)
	d.page(w, r, "./",
		h.Div(hx("get", "part/overview"), hx("trigger", "tick from:body"), hx("swap", "none")),
		statTiles(l, o, nil),
		chartCard(l, o.samples, o.now),
		h.Div(h.Class("grid gap-4 lg:gap-6 xl:grid-cols-3"),
			h.Div(h.Class("xl:col-span-2"), card(l.T("Traffic by outbound"), nil, outboundTraffic(l, o.conns, nil))),
			card(l.T("Instance"), nil, instanceInfo(l, o, nil)),
		),
	)
}

// overviewPart refreshes every part of the overview at once, out of band.
func (d *Dashboard) overviewPart(w http.ResponseWriter, r *http.Request) {
	l := langOf(r)
	o := d.readOverview(r)
	render(w,
		statTiles(l, o, swapOOB),
		chartArea(l, o.samples, o.now, swapOOB),
		sampleTable(l, o.samples, o.now, swapOOB),
		outboundTraffic(l, o.conns, swapOOB),
		instanceInfo(l, o, swapOOB),
	)
}

// headerPart is the live speed in the top bar.
func (d *Dashboard) headerPart(w http.ResponseWriter, r *http.Request) {
	_, t := d.traffic.get()
	render(w,
		h.Span(h.Class("inline-flex items-center gap-1.5"), h.Span(h.Class("swatch-dot fill-bg-up"), h.Aria("hidden", "true")),
			g.Text("↑ "+formatSpeed(float64(t.Up)))),
		h.Span(h.Class("inline-flex items-center gap-1.5"), h.Span(h.Class("swatch-dot fill-bg-down"), h.Aria("hidden", "true")),
			g.Text("↓ "+formatSpeed(float64(t.Down)))),
	)
}

func tile(title, value, desc string, marker g.Node) g.Node {
	return h.Div(h.Class("stat rounded-box border border-base-300 bg-base-100 px-4 py-3 shadow-sm sm:px-6 sm:py-4"),
		h.Div(h.Class("stat-title flex items-center gap-2"), marker, g.Text(title)),
		h.Div(h.Class("stat-value text-xl tabular-nums sm:text-2xl lg:text-3xl"), g.Text(value)),
		h.Div(h.Class("stat-desc truncate tabular-nums"), g.Text(desc)),
	)
}

func statTiles(l lang, o overview, extra g.Node) g.Node {
	var up, down int64
	for _, c := range o.conns.Connections {
		up += c.Upload
		down += c.Download
	}
	return h.Div(h.ID("ov-stats"), extra, h.Class("grid grid-cols-2 gap-3 sm:gap-4 lg:gap-6 xl:grid-cols-4"),
		tile(l.T("Upload"), formatSpeed(float64(o.traffic.Up)), l.T("{0} since start", formatBytes(float64(o.traffic.UpTotal))),
			h.Span(h.Class("swatch-dot fill-bg-up"), h.Aria("hidden", "true"))),
		tile(l.T("Download"), formatSpeed(float64(o.traffic.Down)), l.T("{0} since start", formatBytes(float64(o.traffic.DownTotal))),
			h.Span(h.Class("swatch-dot fill-bg-down"), h.Aria("hidden", "true"))),
		tile(l.T("Connections"), formatCount(len(o.conns.Connections)), l.T("Total ↑ {0} ↓ {1}", formatBytes(float64(up)), formatBytes(float64(down))), nil),
		tile(l.T("Memory in use"), formatBytes(float64(o.memory.HeapInuse)), l.T("{0} goroutines", formatCount(o.memory.Goroutines)), nil),
	)
}

type outboundSum struct {
	tag                string
	count              int
	upSpeed, downSpeed float64
	upload, download   int64
}

func outboundTraffic(l lang, list connectionList, extra g.Node) g.Node {
	by := map[string]*outboundSum{}
	for _, c := range list.Connections {
		s := by[c.Outbound]
		if s == nil {
			s = &outboundSum{tag: c.Outbound}
			by[c.Outbound] = s
		}
		s.count++
		s.upSpeed += c.UpSpeed
		s.downSpeed += c.DownSpeed
		s.upload += c.Upload
		s.download += c.Download
	}
	sums := make([]*outboundSum, 0, len(by))
	for _, s := range by {
		sums = append(sums, s)
	}
	slices.SortFunc(sums, func(a, b *outboundSum) int {
		return cmp.Or(cmp.Compare(b.upSpeed+b.downSpeed, a.upSpeed+a.downSpeed), cmp.Compare(b.count, a.count), cmp.Compare(a.tag, b.tag))
	})
	rows := g.Map(sums, func(s *outboundSum) g.Node {
		name := g.Text(s.tag)
		if s.tag == "" {
			name = h.Span(h.Class("text-base-content/60"), g.Text("—"))
		}
		return h.Tr(
			h.Td(h.Class("font-medium"), name),
			h.Td(h.Class("text-right"), g.Text(formatCount(s.count))),
			h.Td(h.Class("text-right"), g.Text(formatSpeed(s.upSpeed))),
			h.Td(h.Class("text-right"), g.Text(formatSpeed(s.downSpeed))),
			h.Td(h.Class("hidden text-right sm:table-cell"), g.Text(formatBytes(float64(s.upload)))),
			h.Td(h.Class("hidden text-right sm:table-cell"), g.Text(formatBytes(float64(s.download)))),
		)
	})
	if len(sums) == 0 {
		rows = g.Group{empty(6, l.T("No connections."))}
	}
	return h.Div(h.ID("ov-outbounds"), extra, h.Class("overflow-x-auto"),
		h.Table(h.Class("table table-sm tabular-nums"),
			h.THead(h.Tr(
				h.Th(g.Text(l.T("Outbound"))),
				h.Th(h.Class("text-right"), g.Text(l.T("Connections"))),
				h.Th(h.Class("text-right"), g.Text(l.T("↑ Speed"))),
				h.Th(h.Class("text-right"), g.Text(l.T("↓ Speed"))),
				h.Th(h.Class("hidden text-right sm:table-cell"), g.Text(l.T("↑ Total"))),
				h.Th(h.Class("hidden text-right sm:table-cell"), g.Text(l.T("↓ Total"))),
			)),
			h.TBody(rows),
		),
	)
}

func instanceInfo(l lang, o overview, extra g.Node) g.Node {
	item := func(k string, v g.Node) g.Node {
		return g.Group{h.Dt(h.Class("text-base-content/60"), g.Text(k)), h.Dd(h.Class("min-w-0 break-words font-medium tabular-nums"), v)}
	}
	started, uptime := "—", "—"
	if !o.version.StartedAt.IsZero() {
		started = o.version.StartedAt.Local().Format("2006-01-02 15:04:05")
		uptime = formatDuration(o.now.Sub(o.version.StartedAt))
	}
	return h.Dl(h.ID("ov-instance"), extra, h.Class("grid grid-cols-[auto_minmax(0,1fr)] gap-x-6 gap-y-2 text-sm"),
		item(l.T("Version"), g.Text(o.version.Version)),
		item(l.T("Platform"), g.Text(o.version.OS+"/"+o.version.Arch+" · "+o.version.Go)),
		item(l.T("Started"), g.Text(started)),
		item(l.T("Uptime"), g.Text(uptime)),
		item(l.T("Memory from the OS"), g.Text(formatBytes(float64(o.memory.Sys)))),
	)
}
