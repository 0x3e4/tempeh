// Package sitestyle reads a site's look off its own start page, for the
// pages tempeh shows that host's visitors (pages.from_site): its colors in
// light and dark, its font family, its logo and its name.
//
// tempeh asks the host's own upstream, the way a visitor's GET would go,
// without cookies or credentials: what an anonymous visitor gets. It
// follows stylesheets, the web app manifest and icons only on the same
// host. Nothing it reads goes on a page as it is: colors become hex
// values, the name plain text, the logo an image page.LogoType accepts,
// the font one of sans, serif and mono. No raw CSS, markup or URL of the
// site reaches a page.
package sitestyle

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"path"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/0x3e4/tempeh/internal/page"
)

// Response is an upstream's answer to one GET.
type Response struct {
	Status   int
	Type     string // Content-Type
	Location string // of a redirect
	Body     []byte // without its Content-Encoding, up to the max asked
}

// Getter GETs target (a path with its query) on host from the upstream a
// visitor's GET of it would reach, reading at most max bytes of the body.
type Getter func(ctx context.Context, host, target, accept string, max int64) (*Response, error)

// Limits on what one read fetches.
const (
	maxPage     = 1 << 20
	maxCSS      = 512 << 10
	maxSheets   = 6 // stylesheets, @imports among them
	maxManifest = 64 << 10
	maxLogo     = 64 << 10
	maxIcons    = 3 // icons tried for the logo
	maxRedirect = 4
)

// Read reads the look of host's start page: what wants names of
// page.SiteParts. sources says for each value found where it came from
// ("light.background": "body in /app.css").
func Read(ctx context.Context, get Getter, host string, wants []string) (site page.Site, sources map[string]string, err error) {
	r := &reader{ctx: ctx, get: get, host: host}
	at, resp, err := r.fetch("/", "text/html,application/xhtml+xml", maxPage)
	if err != nil {
		return site, nil, err
	}
	if resp.Status != 200 {
		return site, nil, fmt.Errorf("the start page %s answered %d", at, resp.Status)
	}
	if t := strings.ToLower(resp.Type); !strings.Contains(t, "html") {
		return site, nil, fmt.Errorf("the start page %s is not HTML (%s)", at, clip(resp.Type, 60))
	}
	d := parseDoc(resp.Body)
	base := at
	if d.base != "" {
		if p, ok := r.ref(at, d.base); ok {
			base = p
		}
	}
	sources = map[string]string{}
	var man *manifest
	if d.manifest != "" && (slices.Contains(wants, "name") || slices.Contains(wants, "logo") || slices.Contains(wants, "colors")) {
		if p, ok := r.ref(base, d.manifest); ok {
			man = r.manifest(p)
		}
	}
	if slices.Contains(wants, "colors") || slices.Contains(wants, "font") {
		sh := r.sheets(d, base)
		if slices.Contains(wants, "colors") {
			site.Light, site.Dark = colors(sh, d, man, sources)
		}
		if slices.Contains(wants, "font") {
			site.Font = font(sh, sources)
		}
	}
	if slices.Contains(wants, "name") {
		site.Name = name(d, man, sources)
	}
	if slices.Contains(wants, "logo") {
		site.Logo, site.LogoType = r.logo(d, man, base, sources)
	}
	return site, sources, nil
}

type reader struct {
	ctx      context.Context
	get      Getter
	host     string
	requests int
}

// maxRequests bounds the GETs of one read.
const maxRequests = 16

// fetch GETs p, following redirects on the same host. at is where the
// answer came from.
func (r *reader) fetch(p, accept string, max int64) (at string, resp *Response, err error) {
	at = p
	for range maxRedirect + 1 {
		if r.requests >= maxRequests {
			return at, nil, errors.New("too many requests for one read")
		}
		r.requests++
		resp, err = r.get(r.ctx, r.host, at, accept, max)
		if err != nil {
			return at, nil, err
		}
		if resp.Status < 300 || resp.Status > 399 || resp.Location == "" {
			return at, resp, nil
		}
		next, ok := r.ref(at, resp.Location)
		if !ok {
			return at, nil, fmt.Errorf("%s redirects to another site: tempeh reads only %s", at, r.host)
		}
		at = next
	}
	return at, nil, fmt.Errorf("%s redirects more than %d times", p, maxRedirect)
}

// ref resolves href against the page at base to a path with its query
// on r.host; false for another host, scheme or anything unusable.
func (r *reader) ref(base, href string) (string, bool) {
	href = strings.TrimSpace(href)
	if href == "" || len(href) > 2000 {
		return "", false
	}
	u, err := url.Parse(href)
	if err != nil {
		return "", false
	}
	b, err := url.Parse(base)
	if err != nil {
		return "", false
	}
	if u.Scheme != "" && u.Scheme != "http" && u.Scheme != "https" {
		return "", false
	}
	if u.Host != "" && !sameHost(u.Host, r.host) {
		return "", false
	}
	if u.User != nil || u.Opaque != "" {
		return "", false
	}
	v := b.ResolveReference(&url.URL{Path: u.Path, RawPath: u.RawPath, RawQuery: u.RawQuery})
	p := path.Clean("/" + v.Path)
	if strings.HasSuffix(v.Path, "/") && p != "/" {
		p += "/"
	}
	out := (&url.URL{Path: p, RawQuery: v.RawQuery}).RequestURI()
	return out, true
}

// sameHost compares host names without port and case.
func sameHost(a, b string) bool {
	return Normalize(a) == Normalize(b)
}

// Normalize is a request's host without port and trailing dot,
// lowercased.
func Normalize(host string) string {
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
}

// sheets reads the page's stylesheets in order: those it links on the
// same host, @imports, <style> blocks, and the style of <html> and <body>.
func (r *reader) sheets(d *doc, base string) *sheet {
	sh := newSheet()
	for _, c := range d.rootClasses {
		sh.classes[c] = "root"
	}
	for _, c := range d.bodyClasses {
		sh.classes[c] = "body"
	}
	fetched := 0
	var load func(src source, from string, depth int)
	load = func(src source, from string, depth int) {
		css := src.css
		at := from
		if src.href != "" {
			p, ok := r.ref(from, src.href)
			if !ok || fetched >= maxSheets {
				return
			}
			fetched++
			var resp *Response
			var err error
			at, resp, err = r.fetch(p, "text/css,*/*;q=0.1", maxCSS)
			if err != nil || resp.Status != 200 || strings.Contains(strings.ToLower(resp.Type), "html") {
				return
			}
			css = string(resp.Body)
		}
		before := len(sh.imports)
		sh.parse(css)
		imports := slices.Clone(sh.imports[before:])
		sh.imports = sh.imports[:before]
		if depth < 2 {
			for _, imp := range imports {
				load(source{href: imp}, at, depth+1)
			}
		}
	}
	for _, src := range d.styles {
		if r.ctx.Err() != nil { // the read's time is up: what was read so far counts
			break
		}
		load(src, base, 0)
	}
	// An element's own style wins over every sheet, in either scheme.
	for ctx := range nCtx {
		if d.rootStyle != "" {
			sh.rule("html", d.rootStyle, ctx)
		}
		if d.bodyStyle != "" {
			sh.rule("body", d.bodyStyle, ctx)
		}
	}
	return sh
}

// manifest is what tempeh reads of a web app manifest.
type manifest struct {
	Name            string `json:"name"`
	ShortName       string `json:"short_name"`
	ThemeColor      string `json:"theme_color"`
	BackgroundColor string `json:"background_color"`
	Icons           []struct {
		Src     string `json:"src"`
		Sizes   string `json:"sizes"`
		Type    string `json:"type"`
		Purpose string `json:"purpose"`
	} `json:"icons"`
	at string // where it was read, for its icons
}

func (r *reader) manifest(p string) *manifest {
	at, resp, err := r.fetch(p, "application/manifest+json,application/json;q=0.9", maxManifest)
	if err != nil || resp.Status != 200 {
		return nil
	}
	var m manifest
	if json.Unmarshal(resp.Body, &m) != nil {
		return nil
	}
	m.at = at
	return &m
}

// The custom properties sites name their colors and fonts by, most
// telling first.
var (
	bgVars = []string{"--background", "--bg", "--color-background", "--background-color", "--bs-body-bg", "--body-bg",
		"--color-bg", "--page-background", "--md-sys-color-background", "--wp--preset--color--base", "--site-background"}
	textVars = []string{"--foreground", "--text", "--color-text", "--text-color", "--fg", "--color-foreground",
		"--bs-body-color", "--body-color", "--md-sys-color-on-background", "--wp--preset--color--contrast", "--site-text"}
	accentVars = []string{"--primary", "--color-primary", "--primary-color", "--accent", "--color-accent", "--accent-color",
		"--brand", "--color-brand", "--brand-color", "--link", "--link-color", "--color-link", "--bs-primary",
		"--bs-link-color", "--md-sys-color-primary", "--mdc-theme-primary", "--wp--preset--color--primary", "--theme-color", "--main-color"}
	fontVars = []string{"--font-sans", "--font-family", "--font-body", "--body-font-family", "--bs-body-font-family",
		"--default-font-family", "--font-base", "--wp--preset--font-family--body"}
)

// colors are the site's colors in light and dark. A scheme takes the
// site's rules for it over those for both; a site without rules for dark
// shows the same in dark, so its pages do too.
func colors(sh *sheet, d *doc, man *manifest, sources map[string]string) (light, dark page.SiteColors) {
	out := [2]page.SiteColors{}
	for i, ctx := range []int{ctxLight, ctxDark} {
		name := []string{"light", "dark"}[i]
		lookup := func(k string) (string, bool) {
			if v, ok := sh.vars[ctx][k]; ok {
				return v, true
			}
			v, ok := sh.vars[ctxBase][k]
			return v, ok
		}
		prop := func(k string) (string, bool) {
			if v, ok := sh.props[ctx][k]; ok {
				return v, true
			}
			v, ok := sh.props[ctxBase][k]
			return v, ok
		}
		first := func(field string, cands []cand) string {
			for _, c := range cands {
				if c.value == "" {
					continue
				}
				v, ok := resolveValue(c.value, lookup)
				if !ok {
					continue
				}
				if hex, ok := parseColor(v, ctx); ok {
					sources[name+"."+field] = c.from
					return hex
				}
			}
			return ""
		}
		var bg, text, accent []cand
		for _, el := range []string{"body", "root"} {
			if v, ok := prop(el + ".background"); ok {
				bg = append(bg, cand{v, el + " background"})
			}
			if v, ok := prop(el + ".color"); ok {
				text = append(text, cand{v, el + " color"})
			}
		}
		bg = append(bg, varCands(bgVars, lookup)...)
		text = append(text, varCands(textVars, lookup)...)
		accent = append(accent, varCands(accentVars, lookup)...)
		if v, ok := prop("link.color"); ok {
			accent = append(accent, cand{v, "link color"})
		}
		accent = append(accent, cand{d.themeColor[ctx], "theme-color"}, cand{d.themeColor[ctxBase], "theme-color"})
		if man != nil {
			bg = append(bg, cand{man.BackgroundColor, "manifest background_color"})
			accent = append(accent, cand{man.ThemeColor, "manifest theme_color"})
		}
		c := page.SiteColors{Background: first("background", bg), Text: first("text", text)}
		c.Accent = first("accent", accent)
		if c.Accent != "" && c.Accent == c.Text { // a link color that is the text's is no accent
			c.Accent = ""
			delete(sources, name+".accent")
		}
		out[i] = c
	}
	return out[0], out[1]
}

type cand struct{ value, from string }

func varCands(names []string, lookup func(string) (string, bool)) []cand {
	var out []cand
	for _, n := range names {
		if v, ok := lookup(n); ok {
			out = append(out, cand{v, n})
		}
	}
	return out
}

// font is sans, serif or mono, as the body's font family falls back to,
// or "" when it doesn't tell.
func font(sh *sheet, sources map[string]string) string {
	lookup := func(k string) (string, bool) { v, ok := sh.vars[ctxBase][k]; return v, ok }
	var cands []cand
	for _, el := range []string{"body", "root"} {
		if v, ok := sh.props[ctxBase][el+".font"]; ok {
			cands = append(cands, cand{v, el + " font-family"})
		}
	}
	cands = append(cands, varCands(fontVars, lookup)...)
	for _, c := range cands {
		v, ok := resolveValue(c.value, lookup)
		if !ok {
			continue
		}
		if f := family(v); f != "" {
			sources["font"] = c.from
			return f
		}
	}
	return ""
}

var (
	monoFonts  = []string{"mono", "courier", "consolas", "menlo", "monaco", "inconsolata", "fira code", "source code"}
	serifFonts = []string{"georgia", "times", "garamond", "merriweather", "playfair", "lora", "baskerville", "cambria",
		"palatino", "libre baskerville", "crimson", "pt serif", "noto serif", "source serif", "ui-serif", "charter",
		"bookman", "didot", "bodoni", "spectral", "literata", "newsreader", "fraunces"}
	sansFonts = []string{"sans-serif", "system-ui", "-apple-system", "blinkmacsystemfont", "ui-sans-serif", "segoe ui",
		"roboto", "helvetica", "arial", "inter", "open sans", "lato", "montserrat", "poppins", "noto sans", "ubuntu",
		"verdana", "tahoma", "source sans", "nunito", "work sans", "ibm plex sans", "geist"}
)

// family is the first family of a font stack tempeh can place.
func family(stack string) string {
	for _, f := range splitTop(strings.ToLower(stack), ",") {
		f = strings.Trim(strings.TrimSpace(f), `"'`)
		switch {
		case f == "monospace" || containsAny(f, monoFonts):
			return "mono"
		case f == "serif" || containsAny(f, serifFonts) && !strings.Contains(f, "sans"):
			return "serif"
		case containsAny(f, sansFonts):
			return "sans"
		}
	}
	return ""
}

func containsAny(s string, subs []string) bool {
	for _, x := range subs {
		if strings.Contains(s, x) {
			return true
		}
	}
	return false
}

// name is the site's name: what it says it is called, else the part of
// its title that names the site.
func name(d *doc, man *manifest, sources map[string]string) string {
	cands := []cand{{d.ogSiteName, "og:site_name"}, {d.appName, "application-name"}, {d.appleTitle, "apple-mobile-web-app-title"}}
	if man != nil {
		cands = append(cands, cand{man.Name, "manifest name"}, cand{man.ShortName, "manifest short_name"})
	}
	cands = append(cands, cand{titleName(d.title), "title"})
	for _, c := range cands {
		if v := cleanText(c.value, 100); v != "" {
			sources["name"] = c.from
			return v
		}
	}
	return ""
}

// titleName is the last part of a title like "Welcome | Example Shop":
// pages name themselves first and the site last.
func titleName(t string) string {
	for _, sep := range []string{" | ", " – ", " — ", " - ", " · ", " :: ", " » "} {
		if i := strings.LastIndex(t, sep); i >= 0 {
			return t[i+len(sep):]
		}
	}
	return t
}

// cleanText is s as one line of plain text of at most max characters,
// without control and format characters; "" if nothing is left.
func cleanText(s string, max int) string {
	if !utf8.ValidString(s) {
		return ""
	}
	var b strings.Builder
	space := false
	for _, r := range s {
		switch {
		case unicode.IsSpace(r):
			space = b.Len() > 0
			continue
		case unicode.IsControl(r) || unicode.Is(unicode.Cf, r):
			continue
		}
		if space {
			b.WriteByte(' ')
			space = false
		}
		b.WriteRune(r)
	}
	out := b.String()
	if utf8.RuneCountInString(out) > max {
		return ""
	}
	return out
}

// logo is the first of the site's icons tempeh can use: from the
// manifest, then apple-touch-icon, then the page's icons, larger first.
func (r *reader) logo(d *doc, man *manifest, base string, sources map[string]string) ([]byte, string) {
	type cand struct {
		at   string
		rank int
		svg  bool
	}
	var cands []cand
	if man != nil {
		for _, ic := range man.Icons {
			if p := strings.ToLower(ic.Purpose); p != "" && !strings.Contains(p, "any") {
				continue // maskable and monochrome icons are cut or flat
			}
			if at, ok := r.ref(man.at, ic.Src); ok {
				svg := strings.Contains(strings.ToLower(ic.Type), "svg")
				rk := 3000 + size(ic.Sizes)
				if svg {
					rk = 4000
				}
				cands = append(cands, cand{at, rk, svg})
			}
		}
	}
	for _, ic := range d.icons {
		if at, ok := r.ref(base, ic.href); ok {
			cands = append(cands, cand{at, ic.rank, ic.svg})
		}
	}
	slices.SortStableFunc(cands, func(a, b cand) int { return b.rank - a.rank })
	tried := 0
	for _, c := range cands {
		if tried >= maxIcons {
			break
		}
		tried++
		at, resp, err := r.fetch(c.at, "image/*", maxLogo+1)
		if err != nil || resp.Status != 200 || len(resp.Body) > maxLogo {
			continue
		}
		svg := c.svg || strings.Contains(strings.ToLower(resp.Type), "svg") || strings.HasSuffix(strings.ToLower(strings.SplitN(at, "?", 2)[0]), ".svg")
		if typ, ok := page.LogoType(resp.Body, svg); ok {
			sources["logo"] = clip(at, 200)
			return resp.Body, typ
		}
	}
	return nil, ""
}

func clip(s string, n int) string {
	if len(s) > n {
		return s[:n] + "…"
	}
	return s
}
