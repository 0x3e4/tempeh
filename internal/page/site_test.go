package page

import (
	"strings"
	"testing"
)

func TestFromSiteChecked(t *testing.T) {
	for _, src := range []string{"from_site: [colours]", "from_site: [logo, logo]", "hosts: {a.example.com: {from_site: [x]}}"} {
		if _, err := load(t, src); err == nil {
			t.Errorf("%s: no error", src)
		}
	}
	if _, err := load(t, "from_site: [colors, font, logo, name]"); err != nil {
		t.Fatal(err)
	}
}

func TestWithSiteColors(t *testing.T) {
	th, err := load(t, "from_site: [colors]")
	if err != nil {
		t.Fatal(err)
	}
	site := &Site{Name: "Shop", Light: SiteColors{Background: "#ffffff", Text: "#222222", Accent: "#ffb000"},
		Dark: SiteColors{Background: "#ffffff", Text: "#222222", Accent: "#ffb000"}}
	o := th.WithSite(site)
	if o == th || th.Light.Background != Defaults().Light.Background {
		t.Fatal("the theme itself changed")
	}
	if o.Light.Background != "#ffffff" || o.Light.Text != "#222222" {
		t.Errorf("light = %+v", o.Light)
	}
	if o.SiteName != "Tempeh" {
		t.Errorf("name taken without from_site name: %q", o.SiteName)
	}
	for _, c := range []Colors{o.Light, o.Dark} {
		for name, v := range map[string]string{"accent": c.Accent, "muted": c.Muted, "error": c.Error, "text": c.Text} {
			if r := contrast(v, c.Background); r < minContrast {
				t.Errorf("%s %s on %s: contrast %.2f", name, v, c.Background, r)
			}
		}
	}
	// The accent keeps its hue: still an orange, only darker.
	x, _ := parseHex(o.Light.Accent)
	if h, _, _ := x.hsl(); h < 30 || h > 50 {
		t.Errorf("accent %s lost its hue (%.0f)", o.Light.Accent, h)
	}
	// A site without a dark scheme shows the same in dark.
	if o.Dark.Background != "#ffffff" {
		t.Errorf("dark = %+v", o.Dark)
	}
	if !strings.Contains(renderOf(t, o), "--bg: #ffffff;") {
		t.Error("page not in the site's colors")
	}
	// Localized pages keep the site's look.
	if l := o.In("de"); l == o || l.Light.Background != "#ffffff" || l.Lang != "de" {
		t.Errorf("de: %+v %s", l.Light, l.Lang)
	}
}

func renderOf(t *testing.T, th *Theme) string {
	return render(t, th, Page{Nonce: "n", Reference: "r"})
}

func TestWithSiteUnreadable(t *testing.T) {
	th, _ := load(t, "from_site: [colors]")
	o := th.WithSite(&Site{Light: SiteColors{Background: "#ffffff", Text: "#eeeeee", Accent: "#0055aa"}})
	d := Defaults()
	if o.Light.Background != d.Light.Background || o.Light.Text != d.Light.Text {
		t.Errorf("unreadable pair taken: %+v", o.Light)
	}
	if o.Light.Accent != "#0055aa" {
		t.Errorf("readable accent dropped: %s", o.Light.Accent)
	}
	// Only a background: the theme's text where it reads, else one that does.
	o = th.WithSite(&Site{Light: SiteColors{Background: "#101010"}})
	if o.Light.Background != "#101010" || contrast(o.Light.Text, "#101010") < minContrast {
		t.Errorf("dark background in light: %+v", o.Light)
	}
}

func TestWithSitePrecedence(t *testing.T) {
	th, err := load(t, `
from_site: [colors, name, font, logo]
site_name: All Hosts
light: {accent: "#123456"}
hosts:
  shop.example.com:
    site_name: The Shop
    light: {accent: "#8a3b12"}
  blog.example.com:
    from_site: []
`)
	if err != nil {
		t.Fatal(err)
	}
	svg := []byte(`<svg xmlns="http://www.w3.org/2000/svg"></svg>`)
	site := &Site{Name: "From The Site", Font: "serif", Logo: svg, LogoType: "image/svg+xml",
		Light: SiteColors{Background: "#fafafa", Text: "#111111", Accent: "#0b5394"}}
	// For all hosts the site's win over the settings for all hosts.
	all := th.WithSite(site)
	if all.SiteName != "From The Site" || all.Font != "serif" || all.Light.Accent != "#0b5394" || !strings.Contains(string(all.logo), "image/svg+xml") {
		t.Errorf("all hosts: %q %s %s %s", all.SiteName, all.Font, all.Light.Accent, all.logo[:30])
	}
	if p, _ := all.PreviewImage(); p != nil {
		t.Error("an SVG logo became a link preview")
	}
	// A host's own settings win over the site's.
	shop := th.For("shop.example.com").WithSite(site)
	if shop.SiteName != "The Shop" || shop.Light.Accent != "#8a3b12" {
		t.Errorf("shop: %q %s", shop.SiteName, shop.Light.Accent)
	}
	if shop.Light.Background != "#fafafa" || shop.Font != "serif" {
		t.Errorf("shop takes nothing else: %+v %s", shop.Light, shop.Font)
	}
	if blog := th.For("blog.example.com"); blog.WithSite(site) != blog {
		t.Error("from_site: [] took the site's look")
	}
	// A logo that isn't what its type says is not taken.
	bad := *site
	bad.Logo, bad.LogoType = []byte("<html>"), "image/png"
	if o := th.WithSite(&bad); o.logo != th.logo {
		t.Error("unchecked logo taken")
	}
}

func TestDraftMarksOwn(t *testing.T) {
	th, err := load(t, "from_site: [colors, name]\nhosts: {shop.example.com: {}}")
	if err != nil {
		t.Fatal(err)
	}
	host := th.For("shop.example.com")
	d, err := host.Draft([]byte(`{"site_name": "Mine", "light": {"accent": "#204080", "background": "#f9f6f2", "text": "#181611", "muted": "#5c574f", "line": "#dbd7cf", "error": "#af2c1f"}}`), th)
	if err != nil {
		t.Fatal(err)
	}
	o := d.WithSite(&Site{Name: "Site", Light: SiteColors{Background: "#ffffff", Accent: "#990000"}})
	if o.SiteName != "Mine" || o.Light.Accent != "#204080" {
		t.Errorf("draft's own lost: %q %s", o.SiteName, o.Light.Accent)
	}
	if o.Light.Background != "#ffffff" {
		t.Errorf("unchanged background not the site's: %s", o.Light.Background)
	}
	// For all hosts nothing is a host's own: the site's still win.
	g, _ := th.Draft([]byte(`{"site_name": "Mine"}`), nil)
	if o := g.WithSite(&Site{Name: "Site"}); o.SiteName != "Site" {
		t.Errorf("all hosts' draft: %q", o.SiteName)
	}
}

func TestFit(t *testing.T) {
	for _, c := range []struct{ fg, bg string }{{"#ffff00", "#ffffff"}, {"#000080", "#000000"}, {"#777777", "#808080"}, {"#ff0000", "#ff0000"}} {
		if got := fit(c.fg, c.bg); contrast(got, c.bg) < minContrast {
			t.Errorf("fit(%s, %s) = %s: %.2f", c.fg, c.bg, got, contrast(got, c.bg))
		}
	}
	if fit("#0b5394", "#ffffff") != "#0b5394" {
		t.Error("a readable color changed")
	}
}

// Settings set through an anchor or a merge key are a host's own too. (An
// anchor of another host's entry is refused when the theme loads: each
// entry is read on its own.)
func TestExplicitThroughAnchors(t *testing.T) {
	th, err := load(t, `
from_site: [colors, name]
hosts:
  a.example.com:
    light: &colors {accent: "#204080"}
    dark: *colors
  b.example.com:
    light: &base {accent: "#204080"}
    dark: {<<: *base, text: "#eeeeee"}
`)
	if err != nil {
		t.Fatal(err)
	}
	site := &Site{Name: "Site", Light: SiteColors{Accent: "#990000"}, Dark: SiteColors{Accent: "#990000"}}
	for _, host := range []string{"a.example.com", "b.example.com"} {
		o := th.For(host).WithSite(site)
		if o.Light.Accent != "#204080" || o.Dark.Accent != "#204080" || o.SiteName != "Site" {
			t.Errorf("%s: %q %s %s", host, o.SiteName, o.Light.Accent, o.Dark.Accent)
		}
	}
}

// A host's draft has as its own what saving it writes: what differs from
// the settings for all hosts. A setting its YAML repeats from those does
// not stay its own, in the preview as after the save.
func TestDraftAsSaved(t *testing.T) {
	th, err := load(t, "from_site: [name]\nsite_name: Same\nhosts: {shop.example.com: {site_name: Same}}")
	if err != nil {
		t.Fatal(err)
	}
	host := th.For("shop.example.com")
	if o := host.WithSite(&Site{Name: "Site"}); o.SiteName != "Same" {
		t.Fatalf("as configured: %q", o.SiteName)
	}
	d, err := host.Draft([]byte(`{"site_name": "Same"}`), th)
	if err != nil {
		t.Fatal(err)
	}
	if o := d.WithSite(&Site{Name: "Site"}); o.SiteName != "Site" {
		t.Errorf("draft: %q, want the site's as after the save", o.SiteName)
	}
}
