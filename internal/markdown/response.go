package markdown

import (
	"bytes"
	"compress/gzip"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"golang.org/x/net/html/charset"
)

// MaxBytes is the most HTML converted, decompressed; a larger page goes
// as it is.
const MaxBytes = 6 << 20

// What Respond did with an answer.
const (
	Converted = "converted" // HTML made Markdown
	Native    = "native"    // the upstream answered Markdown itself
	NotHTML   = "not_html"  // another type, or no success: as it is
	TooLarge  = "too_large" // over MaxBytes: as it is
	Unread    = "unread"    // an encoding tempeh does not read, or HTML that does not parse: as it is
)

// AskUpstream makes the request to the upstream one whose answer can be
// converted: Markdown first where the upstream serves it, else HTML; the
// whole page, uncompressed (a gzip one is read too), not a part of it nor
// a "not modified" for the HTML a cache holds.
func AskUpstream(h http.Header) {
	h.Set("Accept", "text/markdown, text/html;q=0.9, */*;q=0.1")
	// gzip only when the client takes it: an answer tempeh does not
	// convert (another type, an error) goes to it as it came.
	if acceptsGzip(h.Values("Accept-Encoding")) {
		h.Set("Accept-Encoding", "gzip")
	} else {
		h.Set("Accept-Encoding", "identity")
	}
	for _, k := range []string{"Range", "If-Range", "If-None-Match", "If-Modified-Since", "If-Match", "If-Unmodified-Since"} {
		h.Del(k)
	}
}

// Options say how an answer is made Markdown.
type Options struct {
	// ContentSignal is sent with a converted page when the upstream sent
	// none (contentsignals.org: what the site allows its content for);
	// "" sends none.
	ContentSignal string
	// More is front matter after the page's own (search for agents).
	More [][2]any
}

// Respond makes an upstream's answer to a request for Markdown one: an
// HTML page of a success converted, the upstream's own Markdown passed on,
// anything else left as it is. page is the URL the page was asked for, its
// links resolve against it. It says what it did.
func Respond(resp *http.Response, page *url.URL, o Options) string {
	AddVary(resp.Header)
	if resp.StatusCode < 200 || resp.StatusCode > 299 || resp.StatusCode == http.StatusNoContent || resp.Body == nil {
		return NotHTML
	}
	ct := resp.Header.Get("Content-Type")
	mt, _, _ := mime.ParseMediaType(ct)
	switch mt {
	case "text/markdown":
		return Native
	case "text/html", "application/xhtml+xml":
	default:
		return NotHTML
	}
	enc := strings.ToLower(strings.TrimSpace(resp.Header.Get("Content-Encoding")))
	var src io.Reader = resp.Body
	switch enc {
	case "", "identity":
	case "gzip", "x-gzip":
		zr, err := gzip.NewReader(resp.Body)
		if err != nil {
			return Unread // read nothing yet: as it is
		}
		src = zr
	default:
		return Unread // br, zstd: as it is
	}
	raw, err := io.ReadAll(io.LimitReader(src, MaxBytes+1))
	if err != nil || len(raw) > MaxBytes {
		// As it is: what was read, then the rest, decompressed when it was.
		resp.Body = struct {
			io.Reader
			io.Closer
		}{io.MultiReader(bytes.NewReader(raw), src), resp.Body}
		if enc != "" && enc != "identity" {
			resp.Header.Del("Content-Encoding")
			resp.Header.Del("Content-Length")
			resp.ContentLength = -1
		}
		if err != nil {
			return Unread
		}
		return TooLarge
	}
	resp.Body.Close()
	utf8Raw := raw
	if r, err := charset.NewReader(bytes.NewReader(raw), ct); err == nil {
		if b, err := io.ReadAll(r); err == nil {
			utf8Raw = b
		}
	}
	p, err := Convert(utf8Raw, page)
	if err != nil {
		// As it is, decompressed.
		setBody(resp, raw)
		resp.Header.Del("Content-Encoding")
		return Unread
	}
	md := p.Markdown
	if len(o.More) > 0 {
		md = assembleWith(p, o.More)
	}
	setBody(resp, md)
	h := resp.Header
	h.Set("Content-Type", "text/markdown; charset=utf-8")
	for _, k := range []string{"Content-Encoding", "Content-Range", "ETag", "Last-Modified", "Accept-Ranges", "Content-MD5", "Digest", "Repr-Digest", "Content-Digest"} {
		h.Del(k)
	}
	h.Set("X-Markdown-Tokens", strconv.Itoa(Tokens(md)))
	if o.ContentSignal != "" && h.Get("Content-Signal") == "" {
		h.Set("Content-Signal", o.ContentSignal)
	}
	return Converted
}

func setBody(resp *http.Response, b []byte) {
	resp.Body = io.NopCloser(bytes.NewReader(b))
	resp.ContentLength = int64(len(b))
	resp.Header.Set("Content-Length", strconv.Itoa(len(b)))
}

// AddVary says the answer depends on Accept, as caches must know.
func AddVary(h http.Header) {
	for _, v := range h.Values("Vary") {
		for _, f := range strings.Split(v, ",") {
			if f = strings.TrimSpace(f); f == "*" || strings.EqualFold(f, "Accept") {
				return
			}
		}
	}
	h.Add("Vary", "Accept")
}

// Tokens estimates what a text costs a model: about four bytes a token,
// as the providers' rules of thumb have it.
func Tokens(b []byte) int { return (len(b) + 3) / 4 }

// assembleWith puts the front matter (the page's, then more), the body
// and the JSON-LD together.
func assembleWith(p *Page, more [][2]any) []byte {
	var b bytes.Buffer
	if fm := FrontMatter(p.Meta, more); fm != "" {
		b.WriteString(fm)
		b.WriteString("\n")
	}
	b.WriteString(p.Body)
	for _, j := range p.JSONLD {
		b.WriteString("\n\n")
		b.WriteString(fence(j, "json"))
	}
	b.WriteString("\n")
	return b.Bytes()
}

// acceptsGzip reports whether an Accept-Encoding takes gzip: named, or
// by *, with a weight above zero.
func acceptsGzip(values []string) bool {
	gzip, star := -1.0, -1.0
	for _, v := range values {
		for _, part := range strings.Split(v, ",") {
			typ, q := mediaRange(part)
			switch typ {
			case "gzip", "x-gzip":
				gzip = max(gzip, q)
			case "*":
				star = max(star, q)
			}
		}
	}
	if gzip >= 0 {
		return gzip > 0
	}
	return star > 0
}
