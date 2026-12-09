package markdown

import (
	"bytes"
	"strings"

	"golang.org/x/net/html"
	"golang.org/x/net/html/atom"
)

// What the parser may copy of open formatting elements, in elements, each
// attribute one more: one for each byte of the page, and a floor. A page
// as people write it copies little: an element left open costs once for
// each later text and tag.
const (
	reconstructPerByte = 1
	reconstructFloor   = 64 << 10
)

// formatting are the elements the HTML parser opens again where a block
// that closed left them open: a copy of each for the next text or element,
// in each block after (HTML, "reconstruct the active formatting
// elements"). A few KB that leave hundreds open before thousands of
// paragraphs make a tree thousands of times the page's size.
var formatting = map[atom.Atom]bool{atom.A: true, atom.B: true, atom.Big: true, atom.Code: true, atom.Em: true,
	atom.Font: true, atom.I: true, atom.Nobr: true, atom.S: true, atom.Small: true, atom.Strike: true,
	atom.Strong: true, atom.Tt: true, atom.U: true}

// scoping are the elements an end tag does not reach past: a formatting
// element opened before one of them and ended inside it stays open.
var scoping = map[string]bool{"applet": true, "caption": true, "table": true, "td": true, "th": true,
	"marquee": true, "object": true, "template": true, "foreignobject": true, "desc": true, "title": true,
	"mi": true, "mo": true, "mn": true, "ms": true, "mtext": true, "annotation-xml": true}

// opened is a formatting element as the count holds it.
type opened struct {
	key    string // its name and attributes: alike ones are one kind
	weight int    // what a copy costs: one, and one for each attribute
	scopes int    // scoping elements begun before it
	top    int    // of an a: the highest weight of those open up to it
}

// reconstruction counts what the parser could copy at each text and tag:
// never less than it does. The parser copies at most three alike
// elements (and one a); of each kind the count takes three. An end tag
// takes an element off the count only where the parser surely takes it
// off its list: no scoping element began since it opened.
type reconstruction struct {
	open   map[atom.Atom][]opened
	kinds  map[string]int // open elements by key
	weight int            // what one copy of all open, but a, costs
	scopes int
}

func (r *reconstruction) cost() int {
	if as := r.open[atom.A]; len(as) > 0 {
		return r.weight + as[len(as)-1].top
	}
	return r.weight
}

func (r *reconstruction) start(name []byte, z *html.Tokenizer, attrs bool) {
	if scoping[string(name)] {
		r.scopes++
	}
	a := atom.Lookup(name)
	if !formatting[a] {
		return
	}
	var key strings.Builder
	key.Write(name)
	w := 1
	for attrs {
		var k, v []byte
		k, v, attrs = z.TagAttr()
		key.WriteByte(0)
		key.Write(k)
		key.WriteByte('=')
		key.Write(v)
		w++
	}
	o := opened{key: key.String(), weight: w, scopes: r.scopes}
	list := r.open[a]
	if a == atom.A {
		o.top = w
		if len(list) > 0 {
			o.top = max(w, list[len(list)-1].top)
		}
	} else {
		if r.kinds[o.key] < 3 {
			r.weight += w
		}
		r.kinds[o.key]++
	}
	r.open[a] = append(list, o)
}

func (r *reconstruction) end(a atom.Atom) {
	list := r.open[a]
	if !formatting[a] || len(list) == 0 || list[len(list)-1].scopes != r.scopes {
		return
	}
	o := list[len(list)-1]
	r.open[a] = list[:len(list)-1]
	if a == atom.A {
		return
	}
	r.kinds[o.key]--
	if r.kinds[o.key] < 3 {
		r.weight -= o.weight
	}
	if r.kinds[o.key] == 0 {
		delete(r.kinds, o.key)
	}
}

// rawTextTags are the elements whose content the tokenizer takes as text.
// The parser does too, but not in SVG or MathML: there their content is
// markup, and so is a CDATA section's.
var rawTextTags = map[string]bool{"style": true, "script": true, "textarea": true, "title": true, "xmp": true,
	"iframe": true, "noembed": true, "noframes": true, "noscript": true, "plaintext": true}

// reconstructWithin is src as the parser is to read it, and whether the
// copies the parser could make of open formatting elements stay within
// limit, before it makes them.
func reconstructWithin(src []byte, limit int) ([]byte, bool) {
	spent, safe := reconstructSpent(src, limit)
	return safe, spent <= limit
}

// reconstructSpent is what the parser could copy of src, counted until it
// is past limit, and src as the parser is to read it.
//
// Once a page opened SVG or MathML, a <style>'s content (or another raw
// text's) may be text to the parser, as to the count, or markup, which
// may end it elsewhere and hold what the count never saw. So there each
// '<' of such content is written &lt;: both read it as one text, ending
// where the tokenizer ends it. Nothing a page shows changes: scripts,
// styles, form controls and what SVG draws are left out, and a title
// reads &lt; as '<'. A CDATA section there that holds a '<' is past any
// limit.
func reconstructSpent(src []byte, limit int) (int, []byte) {
	z := html.NewTokenizer(bytes.NewReader(src))
	r := &reconstruction{open: map[atom.Atom][]opened{}, kinds: map[string]int{}}
	spent, pos := 0, 0
	foreign := false // an <svg> or <math> began: from then on, maybe foreign content
	raw := false     // the text tokens now are what may be text or markup
	var out []byte   // src rewritten, once anything is
	copied := 0      // src up to here is in out
	for {
		tt := z.Next()
		start := pos
		pos += len(z.Raw())
		inRaw := raw
		raw = false
		switch tt {
		case html.ErrorToken:
			if out == nil {
				return spent, src
			}
			return spent, append(out, src[copied:]...)
		case html.TextToken:
			spent += r.cost()
			if inRaw {
				raw = true
				if text := src[start:pos]; bytes.IndexByte(text, '<') >= 0 {
					if out == nil {
						out = make([]byte, 0, len(src)+len(src)/8)
					}
					out = append(out, src[copied:start]...)
					out = append(out, bytes.ReplaceAll(text, []byte("<"), []byte("&lt;"))...)
					copied = pos
				}
			}
		case html.CommentToken:
			if foreign && bytes.HasPrefix(src[start:], []byte("<![CDATA[")) {
				body := src[start+len("<![CDATA["):]
				if end := bytes.Index(body, []byte("]]>")); end >= 0 {
					body = body[:end]
				}
				if bytes.IndexByte(body, '<') >= 0 {
					return limit + 1, src
				}
			}
		case html.StartTagToken, html.SelfClosingTagToken:
			spent += r.cost()
			b, attrs := z.TagName()
			name := string(b)
			r.start(b, z, attrs)
			// Self-closing too: the tokenizer reads raw text after <style/>
			// as after <style>, the parser in SVG reads it as markup.
			foreign = foreign || name == "svg" || name == "math"
			raw = foreign && rawTextTags[name]
		case html.EndTagToken:
			b, _ := z.TagName()
			a := atom.Lookup(b)
			if a == atom.Br { // </br> is a <br>
				spent += r.cost()
			}
			r.end(a)
		}
		if spent > limit {
			return spent, src
		}
	}
}
