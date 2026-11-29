package sitestyle

import (
	"bytes"
	"strconv"
	"strings"

	"golang.org/x/net/html"
	"golang.org/x/net/html/atom"
)

// doc is what tempeh reads of a start page's HTML.
type doc struct {
	themeColor  [nCtx]string // <meta name=theme-color>, by its media
	ogSiteName  string
	appName     string // application-name
	appleTitle  string // apple-mobile-web-app-title
	title       string
	manifest    string
	base        string   // <base href>
	styles      []source // stylesheets and <style> blocks, in order
	icons       []icon
	rootClasses []string
	bodyClasses []string
	rootStyle   string // <html style>
	bodyStyle   string
}

// source is a stylesheet to fetch (href) or one in the page (css).
type source struct{ href, css string }

type icon struct {
	href string
	rank int // larger first: apple-touch-icon and big sizes before a favicon
	svg  bool
}

const maxInlineCSS = 512 << 10

// parseDoc reads a page's head and the classes and style of <html> and
// <body>.
func parseDoc(page []byte) *doc {
	d := &doc{}
	z := html.NewTokenizer(bytes.NewReader(page))
	inline := 0
	var in atom.Atom // title or style, while inside one
	var text strings.Builder
	for {
		tt := z.Next()
		switch tt {
		case html.ErrorToken:
			return d
		case html.TextToken:
			if in != 0 && text.Len() < maxInlineCSS {
				text.Write(z.Text())
			}
		case html.EndTagToken:
			name, _ := z.TagName()
			switch a := atom.Lookup(name); {
			case a == in && a == atom.Title:
				if d.title == "" {
					d.title = text.String()
				}
				in = 0
			case a == in && a == atom.Style:
				if inline+text.Len() <= maxInlineCSS {
					d.styles = append(d.styles, source{css: text.String()})
					inline += text.Len()
				}
				in = 0
			}
		case html.StartTagToken, html.SelfClosingTagToken:
			name, hasAttr := z.TagName()
			a := atom.Lookup(name)
			attrs := map[string]string{}
			for hasAttr {
				var k, v []byte
				k, v, hasAttr = z.TagAttr()
				if _, dup := attrs[string(k)]; !dup {
					attrs[string(k)] = string(v)
				}
			}
			switch a {
			case atom.Html:
				d.rootClasses, d.rootStyle = strings.Fields(attrs["class"]), attrs["style"]
			case atom.Body:
				d.bodyClasses, d.bodyStyle = strings.Fields(attrs["class"]), attrs["style"]
			case atom.Title, atom.Style:
				if tt == html.StartTagToken {
					in = a
					text.Reset()
				}
			case atom.Base:
				if d.base == "" {
					d.base = attrs["href"]
				}
			case atom.Meta:
				d.meta(attrs)
			case atom.Link:
				d.link(attrs)
			}
		}
	}
}

func (d *doc) meta(attrs map[string]string) {
	content := strings.TrimSpace(attrs["content"])
	switch strings.ToLower(attrs["name"]) {
	case "theme-color":
		ctx := ctxBase
		if m := strings.ToLower(attrs["media"]); strings.Contains(m, "dark") {
			ctx = ctxDark
		} else if strings.Contains(m, "light") {
			ctx = ctxLight
		}
		if d.themeColor[ctx] == "" {
			d.themeColor[ctx] = content
		}
	case "application-name":
		setOnce(&d.appName, content)
	case "apple-mobile-web-app-title":
		setOnce(&d.appleTitle, content)
	}
	if strings.EqualFold(attrs["property"], "og:site_name") {
		setOnce(&d.ogSiteName, content)
	}
}

func setOnce(p *string, v string) {
	if *p == "" {
		*p = v
	}
}

func (d *doc) link(attrs map[string]string) {
	href := strings.TrimSpace(attrs["href"])
	if href == "" {
		return
	}
	rel := strings.Fields(strings.ToLower(attrs["rel"]))
	has := func(r string) bool {
		for _, x := range rel {
			if x == r {
				return true
			}
		}
		return false
	}
	switch {
	case has("stylesheet") && !has("alternate"):
		if m := strings.ToLower(attrs["media"]); m != "" && strings.Contains(m, "print") && !strings.Contains(m, "screen") {
			return
		}
		d.styles = append(d.styles, source{href: href})
	case has("manifest"):
		setOnce(&d.manifest, href)
	case has("apple-touch-icon") || has("apple-touch-icon-precomposed"):
		d.icons = append(d.icons, icon{href: href, rank: 1000 + size(attrs["sizes"])})
	case has("icon"):
		svg := strings.Contains(strings.ToLower(attrs["type"]), "svg") || strings.HasSuffix(strings.ToLower(strings.SplitN(href, "?", 2)[0]), ".svg")
		r := size(attrs["sizes"])
		if svg {
			r = 2000 // scales to any size
		}
		d.icons = append(d.icons, icon{href: href, rank: r, svg: svg})
	}
}

// size reads the largest of "32x32 192x192"; "any" is large.
func size(sizes string) int {
	best := 0
	for _, s := range strings.Fields(strings.ToLower(sizes)) {
		if s == "any" {
			return 999
		}
		w, _, _ := strings.Cut(s, "x")
		if n, err := strconv.Atoi(w); err == nil && n > best && n < 10000 {
			best = n
		}
	}
	return best
}
