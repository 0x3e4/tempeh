package page

import (
	"fmt"
	"math"
	"slices"
	"strconv"
	"strings"
)

// SiteParts are what pages.from_site can take from a host's own pages.
var SiteParts = []string{"colors", "font", "logo", "name"}

// Site is what tempeh read off a host's own start page (package
// sitestyle), every value already checked: hex colors, a name of plain
// text, a logo LogoType accepts. Empty fields were not found.
type Site struct {
	Name     string     `json:"name,omitempty"`
	Logo     []byte     `json:"logo,omitempty"`
	LogoType string     `json:"logo_type,omitempty"`
	Font     string     `json:"font,omitempty"` // sans, serif or mono
	Light    SiteColors `json:"light"`
	Dark     SiteColors `json:"dark"`
}

// SiteColors are the colors a site shows in one color scheme, as
// #rrggbb. A site without a dark scheme of its own has the same in both.
type SiteColors struct {
	Background string `json:"background,omitempty"`
	Text       string `json:"text,omitempty"`
	Accent     string `json:"accent,omitempty"`
}

// Empty reports whether nothing was found.
func (c SiteColors) Empty() bool { return c == SiteColors{} }

var colorKeys = []string{"background", "text", "muted", "line", "accent", "error"}

func (c *Colors) fields() []*string {
	return []*string{&c.Background, &c.Text, &c.Muted, &c.Line, &c.Accent, &c.Error}
}

// Wants reports whether the theme takes part from the site.
func (t *Theme) Wants(part string) bool { return slices.Contains(t.FromSite, part) }

// WithSite is the theme with what from_site names taken from s, below what
// a host's override sets itself. The colors are fitted to stay readable:
// text, secondary text, accent and error each with a contrast of 4.5:1 or
// more on the background. A site whose text is not readable on its own
// background keeps the theme's background and text. t itself stays as it
// is; the result serves the pages and has no host overrides.
func (t *Theme) WithSite(s *Site) *Theme {
	if s == nil || len(t.FromSite) == 0 {
		return t
	}
	o := t.clone()
	own := func(k string) bool { return t.explicit[k] }
	if t.Wants("name") && s.Name != "" && !own("site_name") {
		o.SiteName = s.Name
	}
	if t.Wants("font") && fonts[s.Font] != "" && !own("font") {
		o.Font = s.Font
	}
	if t.Wants("logo") && !own("logo") {
		if typ, ok := LogoType(s.Logo, s.LogoType == "image/svg+xml"); ok && typ == s.LogoType {
			o.setLogo(s.Logo, typ)
		}
	}
	if t.Wants("colors") {
		o.Light = fitColors(t.Light, s.Light, func(k string) bool { return own("light." + k) })
		o.Dark = fitColors(t.Dark, s.Dark, func(k string) bool { return own("dark." + k) })
	}
	o.localize()
	return o
}

// Minimum contrast of text on the background (WCAG AA for body text).
const minContrast = 4.5

// fitColors puts a site's colors in place of a theme's, except those own
// says are the host's own, and fits the rest to them.
func fitColors(c Colors, s SiteColors, own func(string) bool) Colors {
	out := c
	if s.Empty() {
		return out
	}
	bg, ink := c.Background, c.Text
	if s.Background != "" && !own("background") {
		bg = s.Background
	}
	if s.Text != "" && !own("text") {
		ink = s.Text
	}
	if contrast(bg, ink) < minContrast && !own("text") && s.Text == "" {
		ink = readableOn(bg) // a background of the site's, the theme's text unreadable on it
	}
	if contrast(bg, ink) < minContrast {
		// The site's pair can't be read: the theme's background and text,
		// still with the site's accent where it fits.
		bg, ink = c.Background, c.Text
	}
	out.Background, out.Text = bg, ink
	changed := !strings.EqualFold(bg, c.Background) || !strings.EqualFold(ink, c.Text)
	if !own("accent") {
		a := c.Accent
		if s.Accent != "" {
			a = s.Accent
		}
		out.Accent = fit(a, bg)
	}
	if changed {
		if !own("muted") {
			out.Muted = fit(mix(ink, bg, 0.35), bg)
		}
		if !own("line") {
			out.Line = mix(ink, bg, 0.82)
		}
		if !own("error") {
			out.Error = fit(c.Error, bg)
		}
	}
	return out
}

// rgb is a color with channels 0 to 1.
type rgb struct{ r, g, b float64 }

func parseHex(s string) (rgb, bool) {
	if !hexColor.MatchString(s) {
		return rgb{}, false
	}
	s = s[1:]
	if len(s) == 3 {
		s = string([]byte{s[0], s[0], s[1], s[1], s[2], s[2]})
	}
	n, err := strconv.ParseUint(s, 16, 32)
	if err != nil {
		return rgb{}, false
	}
	return rgb{float64(n>>16&0xff) / 255, float64(n>>8&0xff) / 255, float64(n&0xff) / 255}, true
}

func (c rgb) hex() string {
	ch := func(v float64) int { return int(math.Round(math.Max(0, math.Min(1, v)) * 255)) }
	return fmt.Sprintf("#%02x%02x%02x", ch(c.r), ch(c.g), ch(c.b))
}

// luminance is the relative luminance (WCAG 2).
func (c rgb) luminance() float64 {
	lin := func(v float64) float64 {
		if v <= 0.04045 {
			return v / 12.92
		}
		return math.Pow((v+0.055)/1.055, 2.4)
	}
	return 0.2126*lin(c.r) + 0.7152*lin(c.g) + 0.0722*lin(c.b)
}

// contrast is the contrast ratio of two hex colors, 1 to 21; 0 when one
// is not a color.
func contrast(a, b string) float64 {
	x, ok1 := parseHex(a)
	y, ok2 := parseHex(b)
	if !ok1 || !ok2 {
		return 0
	}
	l1, l2 := x.luminance(), y.luminance()
	if l1 < l2 {
		l1, l2 = l2, l1
	}
	return (l1 + 0.05) / (l2 + 0.05)
}

// readableOn is near-black or near-white, whichever reads better on bg.
func readableOn(bg string) string {
	if contrast(bg, "#111111") >= contrast(bg, "#f5f5f5") {
		return "#111111"
	}
	return "#f5f5f5"
}

// mix is a blended toward b by t (0: a, 1: b).
func mix(a, b string, t float64) string {
	x, ok1 := parseHex(a)
	y, ok2 := parseHex(b)
	if !ok1 || !ok2 {
		return a
	}
	return rgb{x.r + (y.r-x.r)*t, x.g + (y.g-x.g)*t, x.b + (y.b-x.b)*t}.hex()
}

// fit is c, made darker on a light background or lighter on a dark one,
// keeping its hue, until it reads on bg with minContrast.
func fit(c, bg string) string {
	if contrast(c, bg) >= minContrast {
		return strings.ToLower(c)
	}
	x, ok := parseHex(c)
	b, ok2 := parseHex(bg)
	if !ok || !ok2 {
		return c
	}
	h, s, l := x.hsl()
	step := 0.02
	if b.luminance() > 0.18 {
		step = -step // darker on a light background
	}
	for range 60 {
		l += step
		if l < 0 || l > 1 {
			break
		}
		if v := fromHSL(h, s, l).hex(); contrast(v, bg) >= minContrast {
			return v
		}
	}
	return readableOn(bg)
}

func (c rgb) hsl() (h, s, l float64) {
	hi, lo := math.Max(c.r, math.Max(c.g, c.b)), math.Min(c.r, math.Min(c.g, c.b))
	l = (hi + lo) / 2
	if hi == lo {
		return 0, 0, l
	}
	d := hi - lo
	if l > 0.5 {
		s = d / (2 - hi - lo)
	} else {
		s = d / (hi + lo)
	}
	switch hi {
	case c.r:
		h = (c.g - c.b) / d
		if c.g < c.b {
			h += 6
		}
	case c.g:
		h = (c.b-c.r)/d + 2
	default:
		h = (c.r-c.g)/d + 4
	}
	return h * 60, s, l
}

// fromHSL is the color of hue h (degrees), saturation and lightness 0 to 1.
func fromHSL(h, s, l float64) rgb {
	h = math.Mod(math.Mod(h, 360)+360, 360)
	c := (1 - math.Abs(2*l-1)) * s
	x := c * (1 - math.Abs(math.Mod(h/60, 2)-1))
	m := l - c/2
	var r, g, b float64
	switch {
	case h < 60:
		r, g = c, x
	case h < 120:
		r, g = x, c
	case h < 180:
		g, b = c, x
	case h < 240:
		g, b = x, c
	case h < 300:
		r, b = x, c
	default:
		r, b = c, x
	}
	return rgb{r + m, g + m, b + m}
}
