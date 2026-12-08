package dashboard

import (
	"net/http"
	"strconv"

	g "maragu.dev/gomponents"
	c "maragu.dev/gomponents/components"
	h "maragu.dev/gomponents/html"
)

// hx is an htmx attribute.
func hx(name, v string) g.Node { return g.Attr("hx-"+name, v) }

// htmxConfig keeps htmx to what the CSP allows (no eval, no inline scripts)
// and swaps error answers too: they carry the message to show.
const htmxConfig = `{"includeIndicatorStyles":false,"allowEval":false,"allowScriptTags":false,"historyCacheSize":0,` +
	`"responseHandling":[{"code":"204","swap":false},{"code":"[23]..","swap":true},{"code":"[45]..","swap":true,"error":true}]}`

// The pages, in the order of the menu.
var pages = []struct {
	path, title, icon string
}{
	{"./", "Overview", iconGauge},
	{"connections", "Connections", iconArrows},
	{"outbounds", "Outbounds", iconSend},
	{"routing", "Routing", iconRoute},
	{"inbounds", "Inbounds", iconInbox},
	{"logs", "Logs", iconLines},
}

// Icons: 24×24 strokes.
const (
	iconGauge  = "M12 14l4-4M3.34 19a10 10 0 1 1 17.32 0"
	iconArrows = "M7 20V4m0 0L3 8m4-4 4 4M17 4v16m0 0 4-4m-4 4-4-4"
	iconSend   = "M4 12h11m0 0-4-4m4 4-4 4M15 4h3a2 2 0 0 1 2 2v12a2 2 0 0 1-2 2h-3"
	iconRoute  = "M6 3v12m0 0a3 3 0 1 0 0 6 3 3 0 0 0 0-6zm12-6a3 3 0 1 0 0-6 3 3 0 0 0 0 6zm0 0a9 9 0 0 1-9 9"
	iconInbox  = "M22 12h-6l-2 3h-4l-2-3H2m3.45-6.89L2 12v6a2 2 0 0 0 2 2h16a2 2 0 0 0 2-2v-6l-3.45-6.89A2 2 0 0 0 16.76 4H7.24a2 2 0 0 0-1.79 1.11z"
	iconLines  = "M4 6h16M4 12h16M4 18h10"
	iconTheme  = "M12 21a9 9 0 1 0 0-18 9 9 0 0 0 0 18zm0-18v18"
	iconGlobe  = "M12 21a9 9 0 1 0 0-18 9 9 0 0 0 0 18zM3 12h18M12 3a14 14 0 0 1 0 18M12 3a14 14 0 0 0 0 18"
	iconLogout = "M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4m7 14 5-5-5-5m5 5H9"
	iconMenu   = "M4 6h16M4 12h16M4 18h16"
	iconX      = "M18 6 6 18M6 6l12 12"
	iconZap    = "M13 2 3 14h9l-1 8 10-12h-9l1-8z"
	iconPlus   = "M12 5v14M5 12h14"
	iconTrash  = "M3 6h18M8 6V4h8v2m3 0-1 14H6L5 6m5 5v5m4-5v5"
	iconPin    = "M12 17v5M9 3h6l-1 7 4 4H6l4-4-1-7z"
	iconUsers  = "M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2m7-10a4 4 0 1 0 0-8 4 4 0 0 0 0 8zm13 10v-2a4 4 0 0 0-3-3.87M16 3.13a4 4 0 0 1 0 7.75"
	iconEye    = "M2 12s3.5-7 10-7 10 7 10 7-3.5 7-10 7S2 12 2 12zm10 3a3 3 0 1 0 0-6 3 3 0 0 0 0 6z"
	iconCheck  = "M20 6 9 17l-5-5"
	iconPower  = "M18.36 6.64a9 9 0 1 1-12.73 0M12 2v10"
	iconSearch = "M11 19a8 8 0 1 0 0-16 8 8 0 0 0 0 16zm10 2-4.35-4.35"
)

func icon(d string, class string) g.Node {
	if class == "" {
		class = "size-5"
	}
	return h.SVG(g.Attr("viewBox", "0 0 24 24"), g.Attr("fill", "none"), g.Attr("stroke", "currentColor"),
		g.Attr("stroke-width", "2"), g.Attr("stroke-linecap", "round"), g.Attr("stroke-linejoin", "round"),
		h.Aria("hidden", "true"), h.Class("shrink-0 "+class), g.El("path", g.Attr("d", d)))
}

// busyIcon is an icon that turns into a spinner while its button's request
// runs.
func busyIcon(d string) g.Node {
	return g.Group{
		icon(d, "size-4 idle-icon"),
		h.Span(h.Class("loading loading-spinner loading-xs htmx-indicator"), h.Aria("hidden", "true")),
	}
}

// view is what every page shares: the request's language and theme.
type view struct {
	l     lang
	theme string
	auth  bool // a secret is set, so there is a session to end
}

func (d *Dashboard) viewOf(r *http.Request) view {
	return view{l: langOf(r), theme: themeOf(r), auth: d.session != ""}
}

func head(v view, title string) c.HTML5Props {
	return c.HTML5Props{
		Title:     title + " · Xray",
		Language:  v.l.code(),
		HTMLAttrs: g.Group{g.If(v.theme != "", h.Data("theme", v.theme))},
		Head: g.Group{
			h.Meta(h.Name("color-scheme"), h.Content("light dark")),
			h.Meta(h.Name("htmx-config"), h.Content(htmxConfig)),
			h.Link(h.Rel("icon"), h.Href("assets/icon.svg"), h.Type("image/svg+xml")),
			h.Link(h.Rel("stylesheet"), h.Href("assets/app.css")),
			h.Script(h.Src("assets/htmx.min.js"), h.Defer()),
			h.Script(h.Src("assets/app.js"), h.Defer()),
		},
	}
}

// page renders a whole page: the menu, the bar on top and content.
func (d *Dashboard) page(w http.ResponseWriter, r *http.Request, path string, content ...g.Node) {
	v := d.viewOf(r)
	title := ""
	for _, p := range pages {
		if p.path == path {
			title = v.l.T(p.title)
		}
	}
	props := head(v, title)
	props.Body = g.Group{
		h.Div(h.Class("drawer lg:drawer-open"),
			h.Input(h.ID("nav"), h.Type("checkbox"), h.Class("drawer-toggle")),
			h.Div(h.Class("drawer-content flex min-h-dvh min-w-0 flex-col"),
				topBar(v, title),
				h.Main(h.Class("flex min-w-0 flex-1 flex-col gap-4 p-4 lg:gap-6 lg:p-6"), g.Group(content)),
			),
			h.Div(h.Class("drawer-side z-30"),
				h.Label(h.For("nav"), h.Class("drawer-overlay"), h.Aria("label", v.l.T("Close"))),
				sideMenu(v, path),
			),
		),
		h.Div(h.ID("modal-slot")),
		confirmDialog(v.l),
		h.Div(h.ID("toasts"), h.Popover("manual"), h.Class("toast toast-end toast-bottom"), h.Role("status"), h.Aria("live", "polite")),
	}
	render(w, c.HTML5(props))
}

func sideMenu(v view, path string) g.Node {
	return h.Aside(h.Class("flex min-h-full w-60 flex-col border-r border-base-300 bg-base-200"),
		h.Div(h.Class("flex items-center gap-2 px-5 py-4"),
			h.Img(h.Src("assets/icon.svg"), h.Alt(""), h.Class("size-7")),
			h.Span(h.Class("text-lg font-bold tracking-tight"), g.Text("Xray")),
		),
		h.Nav(h.Aria("label", v.l.T("Menu")),
			h.Ul(h.Class("menu w-full gap-1 px-3"),
				g.Map(pages, func(p struct{ path, title, icon string }) g.Node {
					active := p.path == path
					return h.Li(h.A(h.Href(p.path),
						g.If(active, g.Group{h.Class("menu-active"), h.Aria("current", "page")}),
						icon(p.icon, ""), g.Text(v.l.T(p.title))))
				}),
			),
		),
	)
}

func topBar(v view, title string) g.Node {
	themeNames := map[string]string{"": v.l.T("System"), "light": "Light", "dark": "Dark", "corporate": "Corporate",
		"business": "Business", "nord": "Nord", "dim": "Dim"}
	return h.Header(h.Class("navbar sticky top-0 z-20 gap-2 border-b border-base-300 bg-base-100/90 px-3 backdrop-blur lg:px-6"),
		h.Label(h.For("nav"), h.Class("btn btn-square btn-ghost lg:hidden"), h.Aria("label", v.l.T("Open the menu")), icon(iconMenu, "")),
		h.H1(h.Class("min-w-0 flex-1 truncate text-lg font-semibold"), g.Text(title)),
		h.Div(h.ID("live-speed"), h.Class("hidden items-center gap-3 text-sm tabular-nums sm:flex"),
			hx("get", "part/header"), hx("trigger", "load, tick from:body")),
		menuButton(iconTheme, v.l.T("Theme"),
			g.Map(themes, func(t string) g.Node {
				return menuItem(t == v.theme, themeNames[t], hx("post", "settings"), hx("vals", `{"theme":"`+t+`"}`))
			})),
		menuButton(iconGlobe, v.l.T("Language"), g.Group{
			menuItem(v.l == english, "English", hx("post", "settings"), hx("vals", `{"lang":"en"}`), h.Lang("en")),
			menuItem(v.l == chinese, "中文", hx("post", "settings"), hx("vals", `{"lang":"zh"}`), h.Lang("zh-CN")),
		}),
		g.If(v.auth, h.Form(h.Method("post"), h.Action("logout"),
			h.Button(h.Type("submit"), h.Class("btn btn-square btn-ghost"), h.Title(v.l.T("Sign out")), h.Aria("label", v.l.T("Sign out")),
				icon(iconLogout, "")))),
	)
}

// menuButton is a dropdown of the top bar.
func menuButton(d, label string, items g.Node) g.Node {
	return h.Details(h.Class("dropdown dropdown-end"),
		h.Summary(h.Class("btn btn-square btn-ghost"), h.Title(label), h.Aria("label", label), icon(d, "")),
		h.Ul(h.Class("menu dropdown-content z-30 mt-2 w-44 rounded-box border border-base-300 bg-base-100 p-2 shadow-lg"), items),
	)
}

func menuItem(current bool, label string, attrs ...g.Node) g.Node {
	return h.Li(h.Button(h.Type("button"), g.Group(attrs), g.If(current, g.Group{h.Class("menu-active"), h.Aria("current", "true")}),
		h.Span(h.Class("flex-1 text-left"), g.Text(label)), g.If(current, icon(iconCheck, "size-4"))))
}

// confirmDialog asks before what cannot be undone; app.js fills it in from
// hx-confirm.
func confirmDialog(l lang) g.Node {
	return h.Dialog(h.ID("confirm"), h.Class("modal"), g.Attr("closedby", "any"), h.Aria("labelledby", "confirm-text"),
		h.Div(h.Class("modal-box max-w-sm"),
			h.P(h.ID("confirm-text"), h.Class("text-base font-medium")),
			h.Form(h.Method("dialog"), h.Class("modal-action"),
				h.Button(h.Value("cancel"), h.Class("btn btn-ghost"), g.Text(l.T("Cancel"))),
				h.Button(h.Value("ok"), h.Class("btn btn-error"), g.Text(l.T("Confirm"))),
			),
		),
	)
}

// modal is a dialog that htmx loads into #modal-slot; app.js opens it and
// removes it once closed.
func modal(l lang, title string, wide bool, body ...g.Node) g.Node {
	box := "modal-box w-11/12 max-w-2xl"
	if wide {
		box = "modal-box w-11/12 max-w-4xl"
	}
	return h.Dialog(h.Class("modal"), h.Data("autoshow", ""), g.Attr("closedby", "any"), h.Aria("labelledby", "modal-title"),
		h.Div(h.Class(box),
			h.Form(h.Method("dialog"),
				h.Button(h.Class("btn btn-circle btn-ghost btn-sm absolute top-3 right-3"), h.Aria("label", l.T("Close")), icon(iconX, "size-4"))),
			h.H2(h.ID("modal-title"), h.Class("mb-4 pr-10 text-lg font-bold break-all"), g.Text(title)),
			g.Group(body),
		),
	)
}

// jsonDialog is a dialog in the page that posts configuration written as in
// config.json; commandfor buttons open it.
func jsonDialog(l lang, id, title, action, help, placeholder string) g.Node {
	return h.Dialog(h.ID(id), h.Class("modal"), g.Attr("closedby", "closerequest"), h.Aria("labelledby", id+"-title"),
		h.Div(h.Class("modal-box w-11/12 max-w-2xl"),
			h.H2(h.ID(id+"-title"), h.Class("text-lg font-bold"), g.Text(title)),
			jsonForm(l, id, action, help, placeholder, l.T("Add"), g.Group{
				h.Button(h.Type("button"), h.Class("btn btn-ghost"), g.Attr("commandfor", id), g.Attr("command", "close"), g.Text(l.T("Cancel"))),
			}),
		),
	)
}

func jsonForm(l lang, id, action, help, placeholder, submit string, extra g.Node) g.Node {
	return h.Form(hx("post", action), hx("target", "#"+id+"-error"), hx("swap", "innerHTML"), h.Class("mt-3 flex flex-col gap-3"),
		h.FieldSet(h.Class("fieldset"),
			h.Legend(h.Class("fieldset-legend"), g.Text("JSON")),
			h.Textarea(h.ID(id+"-json"), h.Name("json"), h.Required(), h.Rows("10"), h.SpellCheck("false"), h.AutoComplete("off"),
				h.Class("textarea w-full font-mono text-xs"), h.Placeholder(placeholder), h.Aria("describedby", id+"-help")),
			h.P(h.ID(id+"-help"), h.Class("label whitespace-normal"), g.Text(help)),
		),
		h.Div(h.ID(id+"-error"), h.Class("form-error"), h.Aria("live", "polite")),
		h.Div(h.Class("modal-action mt-0"),
			extra,
			h.Button(h.Type("submit"), h.Class("btn btn-primary"), busyIcon(iconPlus), g.Text(submit)),
		),
	)
}

func errorText(msg string) g.Node {
	return h.Div(h.Role("alert"), h.Class("alert alert-error alert-soft text-sm break-words"), g.Text(msg))
}

// card is a titled box of the page.
func card(title string, actions g.Node, body ...g.Node) g.Node {
	return h.Section(h.Class("card border border-base-300 bg-base-100 shadow-sm"),
		h.Div(h.Class("card-body gap-3 p-4 lg:p-5"),
			g.If(title != "" || actions != nil, h.Div(h.Class("flex flex-wrap items-center gap-2"),
				g.If(title != "", h.H2(h.Class("card-title flex-1 text-base"), g.Text(title))),
				actions)),
			g.Group(body),
		),
	)
}

// empty is the row of a table with nothing in it.
func empty(cols int, msg string) g.Node {
	return h.Tr(h.Td(h.ColSpan(itoa(cols)), h.Class("py-8 text-center text-base-content/60"), g.Text(msg)))
}

// delayBadge shows a delay with its class in words, not by color alone.
func delayBadge(ms int64) g.Node {
	kind := "badge-success"
	switch {
	case ms >= 800:
		kind = "badge-error"
	case ms >= 300:
		kind = "badge-warning"
	}
	return h.Span(h.Class("badge badge-soft tabular-nums "+kind), g.Textf("%d ms", ms))
}

// statusDot is a status with its word.
func statusDot(kind, label string) g.Node {
	return h.Span(h.Class("inline-flex items-center gap-1.5"),
		h.Span(h.Class("status "+kind), h.Aria("hidden", "true")), g.Text(label))
}

// swapOOB marks an element to be swapped in by its id.
var swapOOB = hx("swap-oob", "true")

func loginView(l lang, theme, errMsg string) g.Node {
	v := view{l: l, theme: theme}
	props := head(v, l.T("Sign in"))
	props.Body = g.Group{
		h.Main(h.Class("grid min-h-dvh place-items-center bg-base-200 p-4"),
			h.Form(h.Method("post"), h.Action("login"), h.Class("card w-full max-w-sm border border-base-300 bg-base-100 shadow-sm"),
				h.Div(h.Class("card-body gap-4"),
					h.Div(h.Class("flex items-center gap-2"),
						h.Img(h.Src("assets/icon.svg"), h.Alt(""), h.Class("size-8")),
						h.H1(h.Class("text-xl font-bold"), g.Text("Xray")),
					),
					h.P(h.Class("text-sm text-base-content/70"), g.Text(l.T("This instance asks for the secret set in api.secret."))),
					h.FieldSet(h.Class("fieldset"),
						h.Label(h.For("secret"), h.Class("fieldset-legend"), g.Text(l.T("Secret"))),
						h.Input(h.ID("secret"), h.Name("secret"), h.Type("password"), h.Required(), h.AutoFocus(),
							h.AutoComplete("current-password"), h.Class("input w-full")),
					),
					g.If(errMsg != "", errorText(errMsg)),
					h.Button(h.Type("submit"), h.Class("btn btn-primary"), g.Text(l.T("Sign in"))),
				),
			),
		),
	}
	return c.HTML5(props)
}

func itoa(n int) string { return strconv.Itoa(n) }
