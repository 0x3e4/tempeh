package sitestyle

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestParseColor(t *testing.T) {
	for _, c := range []struct {
		in     string
		scheme int
		want   string
	}{
		{"#fff", ctxBase, "#ffffff"},
		{"#1A2B3C", ctxBase, "#1a2b3c"},
		{"#1a2b3cff", ctxBase, "#1a2b3c"},
		{"rgb(255, 0, 0)", ctxBase, "#ff0000"},
		{"rgb(0 128 0 / 100%)", ctxBase, "#008000"},
		{"rgba(0,0,255,1)", ctxBase, "#0000ff"},
		{"rgb(100% 0% 0%)", ctxBase, "#ff0000"},
		{"hsl(0, 100%, 50%)", ctxBase, "#ff0000"},
		{"hsl(120deg 100% 25%)", ctxBase, "#008000"},
		{"222.2 84% 4.9%", ctxBase, "#020817"}, // shadcn's bare HSL
		{"oklch(1 0 0)", ctxBase, "#ffffff"},
		{"oklch(0% 0 0)", ctxBase, "#000000"},
		{"oklch(0.628 0.2577 29.23)", ctxBase, "#ff0000"},
		{"white", ctxBase, "#ffffff"},
		{"url(x.png) no-repeat #eee", ctxBase, "#eeeeee"},
		{"light-dark(#fff, #000)", ctxLight, "#ffffff"},
		{"light-dark(#fff, #000)", ctxDark, "#000000"},
		{"#ffffff !important", ctxBase, "#ffffff"},
		{"rgba(0, 0, 0, 0.6)", ctxBase, "#666666"},
	} {
		got, ok := parseColor(c.in, c.scheme)
		if !ok || got != c.want {
			t.Errorf("parseColor(%q) = %q %v, want %s", c.in, got, ok, c.want)
		}
	}
	for _, in := range []string{"", "transparent", "inherit", "currentColor", "rgba(0,0,0,.1)", "#12", "#ggg", "var(--x)", "rgb(1,2)", "hsl(nope)"} {
		if got, ok := parseColor(in, ctxBase); ok {
			t.Errorf("parseColor(%q) = %q", in, got)
		}
	}
}

func TestSheet(t *testing.T) {
	sh := newSheet()
	sh.classes["bg-paper"] = "body"
	sh.parse(`
@charset "utf-8";
@import url("/base.css");
@import "print.css" print;
/* body { background: red } */
:root { --primary: #0b5394; --bg: #fdfdfd; content: "}"; }
html, body { color: #222; font-family: Inter, system-ui, sans-serif; }
body { background: var(--bg); }
.bg-paper { background-color: #f4f0e8 }
a:hover { color: red }
.card body { background: #000 }
@media print { body { background: #00f } }
@media (min-width: 800px) { body { background: #0f0 } }
@media (prefers-color-scheme: dark) { :root { --bg: #0d1117 } body { color: #e6edf3 } }
.dark { --primary: #58a6ff }
html[data-theme="dark"] body { background: #010409 }
@supports (display: grid) { a { color: #0b5394 } }
@media (prefers-color-scheme: dark) { .light { --primary: #fff } }
`)
	if !slices.Equal(sh.imports, []string{"/base.css"}) {
		t.Errorf("imports = %v", sh.imports)
	}
	want := map[string]string{"--primary": "#0b5394", "--bg": "#fdfdfd"}
	for k, v := range want {
		if sh.vars[ctxBase][k] != v {
			t.Errorf("base %s = %q", k, sh.vars[ctxBase][k])
		}
	}
	if sh.props[ctxBase]["body.background"] != "#f4f0e8" || sh.props[ctxBase]["root.color"] != "#222" || sh.props[ctxBase]["link.color"] != "#0b5394" {
		t.Errorf("base props = %v", sh.props[ctxBase])
	}
	if sh.vars[ctxDark]["--bg"] != "#0d1117" || sh.vars[ctxDark]["--primary"] != "#58a6ff" || sh.props[ctxDark]["body.background"] != "#010409" {
		t.Errorf("dark = %v %v", sh.vars[ctxDark], sh.props[ctxDark])
	}
	if _, ok := sh.vars[ctxLight]["--primary"]; ok {
		t.Error("a light class inside a dark query counted")
	}
}

func TestResolve(t *testing.T) {
	vars := map[string]string{"--a": "var(--b)", "--b": "#123", "--loop": "var(--loop)", "--hsl": "0 100% 50%"}
	look := func(k string) (string, bool) { v, ok := vars[k]; return v, ok }
	for in, want := range map[string]string{"var(--a)": "#123", "var(--none, #fff)": "#fff", "hsl(var(--hsl))": "hsl(0 100% 50%)",
		"1px solid var(--b)": "1px solid #123", "var(--none, var(--b))": "#123"} {
		if got, ok := resolveValue(in, look); !ok || got != want {
			t.Errorf("resolve(%q) = %q %v", in, got, ok)
		}
	}
	for _, in := range []string{"var(--loop)", "var(--none)", "var(--a"} {
		if got, ok := resolveValue(in, look); ok {
			t.Errorf("resolve(%q) = %q", in, got)
		}
	}
}

func TestFamily(t *testing.T) {
	for in, want := range map[string]string{
		`Inter, system-ui, sans-serif`:     "sans",
		`"Merriweather", Georgia, serif`:   "serif",
		`"JetBrains Mono", monospace`:      "mono",
		`"Noto Sans", serif`:               "sans",
		`MyBrandFont`:                      "",
		`"Source Serif Pro", "PT Serif"`:   "serif",
		`ui-sans-serif, system-ui`:         "sans",
		`"Brand Grotesk", Helvetica Neue`:  "sans",
		`"IBM Plex Mono", Menlo, Consolas`: "mono",
	} {
		if got := family(in); got != want {
			t.Errorf("family(%s) = %q, want %q", in, got, want)
		}
	}
}

// site is a fake upstream: answers by path, and the paths asked.
type site struct {
	pages map[string]*Response
	asked []string
	hosts []string
}

func (s *site) get(_ context.Context, host, target, _ string, max int64) (*Response, error) {
	s.asked = append(s.asked, target)
	s.hosts = append(s.hosts, host)
	r := s.pages[target]
	if r == nil {
		return &Response{Status: 404, Type: "text/html"}, nil
	}
	c := *r
	if int64(len(c.Body)) > max {
		c.Body = c.Body[:max]
	}
	return &c, nil
}

func page200(s string) *Response {
	return &Response{Status: 200, Type: "text/html; charset=utf-8", Body: []byte(s)}
}
func css(s string) *Response { return &Response{Status: 200, Type: "text/css", Body: []byte(s)} }

var svgLogo = []byte(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1 1"><rect width="1" height="1"/></svg>`)

func TestRead(t *testing.T) {
	up := &site{pages: map[string]*Response{
		"/": {Status: 302, Location: "https://Shop.Example.com:443/en/"},
		"/en/": page200(`<!doctype html><html class="no-js"><head>
<title>Welcome | Example &amp; Co</title>
<meta name="theme-color" content="#336699">
<meta name="theme-color" media="(prefers-color-scheme: dark)" content="#112233">
<link rel="stylesheet" href="/assets/app.css?v=3">
<link rel="stylesheet" href="https://cdn.other.example/x.css">
<link rel="stylesheet" href="print.css" media="print">
<link rel="manifest" href="../site.webmanifest">
<link rel="icon" href="/favicon-32.png" sizes="32x32">
<link rel="icon" type="image/svg+xml" href="/logo.svg">
<style>body { font-family: Georgia, serif }</style>
</head><body class="page" style="color: #1b1b1b">`),
		"/assets/app.css?v=3": css(`@import "theme.css"; :root{--primary:#0b5394} body{background:#fcfcfa}`),
		"/assets/theme.css":   css(`@media (prefers-color-scheme: dark){body{background:#0e0e10;color:#ececec}}`),
		"/site.webmanifest":   {Status: 200, Type: "application/manifest+json", Body: []byte(`{"name":"Example Shop","short_name":"Shop","theme_color":"#ff0000"}`)},
		"/logo.svg":           {Status: 200, Type: "image/svg+xml", Body: svgLogo},
	}}
	st, src, err := Read(context.Background(), up.get, "shop.example.com", []string{"colors", "font", "logo", "name"})
	if err != nil {
		t.Fatal(err)
	}
	if st.Name != "Example Shop" || src["name"] != "manifest name" {
		t.Errorf("name = %q from %s", st.Name, src["name"])
	}
	if st.Font != "serif" {
		t.Errorf("font = %q", st.Font)
	}
	if st.Light.Background != "#fcfcfa" || st.Light.Text != "#1b1b1b" || st.Light.Accent != "#0b5394" {
		t.Errorf("light = %+v (%v)", st.Light, src)
	}
	if st.Dark.Background != "#0e0e10" || st.Dark.Text != "#1b1b1b" {
		// The body's own style attribute is later than any sheet: it wins in
		// both schemes, as in the browser.
		t.Errorf("dark = %+v", st.Dark)
	}
	if st.LogoType != "image/svg+xml" || src["logo"] != "/logo.svg" {
		t.Errorf("logo %s from %s", st.LogoType, src["logo"])
	}
	for _, p := range up.asked {
		if strings.Contains(p, "cdn") || strings.Contains(p, "print") {
			t.Errorf("asked for %s", p)
		}
	}
	for _, h := range up.hosts {
		if h != "shop.example.com" {
			t.Errorf("asked host %s", h)
		}
	}
	// Only what is wanted is fetched.
	up.asked = nil
	st, _, err = Read(context.Background(), up.get, "shop.example.com", []string{"name"})
	if err != nil || st.Name != "Example Shop" || st.Light.Background != "" || len(st.Logo) > 0 {
		t.Errorf("name only: %+v %v", st, err)
	}
	if slices.Contains(up.asked, "/assets/app.css?v=3") || slices.Contains(up.asked, "/logo.svg") {
		t.Errorf("name only asked %v", up.asked)
	}
}

func TestReadRefuses(t *testing.T) {
	for name, pages := range map[string]map[string]*Response{
		"other host":  {"/": {Status: 301, Location: "https://login.example.net/authorize"}},
		"loop":        {"/": {Status: 302, Location: "/"}},
		"not html":    {"/": {Status: 200, Type: "application/json", Body: []byte("{}")}},
		"error":       {"/": {Status: 403, Type: "text/html"}},
		"odd scheme":  {"/": {Status: 302, Location: "javascript:alert(1)"}},
		"user in url": {"/": {Status: 302, Location: "https://a@shop.example.com/"}},
	} {
		up := &site{pages: pages}
		if _, _, err := Read(context.Background(), up.get, "shop.example.com", []string{"colors"}); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
	failing := func(context.Context, string, string, string, int64) (*Response, error) {
		return nil, errors.New("refused")
	}
	if _, _, err := Read(context.Background(), failing, "shop.example.com", []string{"colors"}); err == nil {
		t.Error("no error from a failing upstream")
	}
}

func TestReadBounded(t *testing.T) {
	// A page linking many sheets, each importing more, and icons that are
	// no images: the read stays within its limits.
	var b strings.Builder
	b.WriteString("<html><head>")
	for i := range 50 {
		b.WriteString(`<link rel="stylesheet" href="/s` + string(rune('a'+i%26)) + `.css">`)
		b.WriteString(`<link rel="apple-touch-icon" href="/i` + string(rune('a'+i%26)) + `.png">`)
	}
	up := &site{pages: map[string]*Response{"/": page200(b.String())}}
	for i := range 26 {
		p := "/s" + string(rune('a'+i)) + ".css"
		up.pages[p] = css(`@import "` + p + `"; body{color:#000}`)
		up.pages["/i"+string(rune('a'+i))+".png"] = page200("<html>not an image</html>")
	}
	st, _, err := Read(context.Background(), up.get, "shop.example.com", []string{"colors", "logo"})
	if err != nil {
		t.Fatal(err)
	}
	if len(up.asked) > maxRequests {
		t.Errorf("%d requests", len(up.asked))
	}
	if len(st.Logo) != 0 {
		t.Error("a page taken as the logo")
	}
}

func TestName(t *testing.T) {
	for title, want := range map[string]string{"Home | Example Shop": "Example Shop", "Example": "Example", "A – B – C": "C",
		"  Spaced\n\tOut  ": "Spaced Out", "Bidi ‮evil": "Bidi evil"} {
		d := &doc{title: title}
		if got := name(d, nil, map[string]string{}); got != want {
			t.Errorf("name(%q) = %q", title, got)
		}
	}
	if got := name(&doc{title: strings.Repeat("x", 101)}, nil, map[string]string{}); got != "" {
		t.Errorf("an overlong name: %q", got)
	}
}

func TestResolveBounded(t *testing.T) {
	// Each variable twice the one before: 2^9 copies unbounded.
	vars := map[string]string{}
	for i := range 9 {
		vars["--v"+string(rune('a'+i))] = "var(--v" + string(rune('a'+i+1)) + ") var(--v" + string(rune('a'+i+1)) + ")"
	}
	vars["--vj"] = strings.Repeat("#abcdef ", 20)
	look := func(k string) (string, bool) { v, ok := vars[k]; return v, ok }
	start := time.Now()
	if _, ok := resolveValue("var(--va)", look); ok {
		t.Error("an exploding value resolved")
	}
	if d := time.Since(start); d > time.Second {
		t.Errorf("took %v", d)
	}
}

// The sheets the review found: each would keep a read busy for minutes or
// for good. Both end in well under a second now.
func TestReadHostileCSS(t *testing.T) {
	fan := ":root{--a:" + strings.Repeat("var(--a,)", 220) + "} body{background:var(--a)}"
	var many strings.Builder
	many.WriteString(strings.Repeat("body,", 20000) + "body{")
	for many.Len() < maxCSS-100 {
		many.WriteString("color:red;")
	}
	many.WriteString("}")
	for name, sheet := range map[string]string{"empty fan-out": fan, "selectors times declarations": many.String()} {
		up := &site{pages: map[string]*Response{"/": page200(`<link rel="stylesheet" href="/a.css">`), "/a.css": css(sheet)}}
		start := time.Now()
		if _, _, err := Read(context.Background(), up.get, "shop.example.com", []string{"colors", "font"}); err != nil {
			t.Fatal(err)
		}
		if d := time.Since(start); d > 2*time.Second {
			t.Errorf("%s: %v", name, d)
		}
	}
}
