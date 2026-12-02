package markdown

import (
	"bytes"
	"compress/gzip"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

func answer(status int, header map[string]string, body []byte) *http.Response {
	h := http.Header{}
	for k, v := range header {
		h.Set(k, v)
	}
	return &http.Response{StatusCode: status, Header: h, Body: io.NopCloser(bytes.NewReader(body)), ContentLength: int64(len(body))}
}

func read(t *testing.T, r *http.Response) string {
	t.Helper()
	b, err := io.ReadAll(r.Body)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

var pageURL, _ = url.Parse("https://shop.example.com/a/b")

func TestRespond(t *testing.T) {
	html := `<html><head><title>T</title></head><body><p>Hello <a href="c">c</a></p></body></html>`
	r := answer(200, map[string]string{"Content-Type": "text/html; charset=utf-8", "ETag": `"x"`, "Last-Modified": "Mon, 01 Dec 2026 10:00:00 GMT",
		"Vary": "Accept-Encoding", "Set-Cookie": "s=1", "Content-Security-Policy": "default-src 'self'", "Content-Length": "999"}, []byte(html))
	if got := Respond(r, pageURL, Options{ContentSignal: "search=yes, ai-input=yes, ai-train=no"}); got != Converted {
		t.Fatal(got)
	}
	body := read(t, r)
	if body != "---\ntitle: \"T\"\n---\n\nHello [c](https://shop.example.com/a/c)\n" {
		t.Fatalf("%q", body)
	}
	h := r.Header
	if h.Get("Content-Type") != "text/markdown; charset=utf-8" || h.Get("ETag") != "" || h.Get("Last-Modified") != "" ||
		h.Get("Set-Cookie") != "s=1" || h.Get("Content-Security-Policy") == "" || h.Get("Content-Length") != "60" || r.ContentLength != 60 ||
		h.Get("Content-Signal") != "search=yes, ai-input=yes, ai-train=no" || h.Get("X-Markdown-Tokens") != "15" {
		t.Fatalf("%v", h)
	}
	if v := h.Values("Vary"); strings.Join(v, ",") != "Accept-Encoding,Accept" {
		t.Fatalf("vary %v", v)
	}
	// The upstream's own Content-Signal is the site's word.
	r = answer(200, map[string]string{"Content-Type": "text/html", "Content-Signal": "ai-train=no"}, []byte(html))
	Respond(r, pageURL, Options{ContentSignal: "ai-train=yes"})
	if r.Header.Get("Content-Signal") != "ai-train=no" {
		t.Fatal(r.Header.Get("Content-Signal"))
	}
	// Without one configured, none is sent.
	r = answer(200, map[string]string{"Content-Type": "text/html"}, []byte(html))
	Respond(r, pageURL, Options{})
	if _, ok := r.Header["Content-Signal"]; ok {
		t.Fatal("a Content-Signal nobody set")
	}
}

func TestRespondPassesOn(t *testing.T) {
	for name, c := range map[string]struct {
		status int
		header map[string]string
		want   string
	}{
		"markdown itself": {200, map[string]string{"Content-Type": "text/markdown"}, Native},
		"json":            {200, map[string]string{"Content-Type": "application/json"}, NotHTML},
		"not found":       {404, map[string]string{"Content-Type": "text/html"}, NotHTML},
		"redirect":        {302, map[string]string{"Content-Type": "text/html"}, NotHTML},
		"brotli":          {200, map[string]string{"Content-Type": "text/html", "Content-Encoding": "br"}, Unread},
	} {
		r := answer(c.status, c.header, []byte("<p>x</p>"))
		if got := Respond(r, pageURL, Options{}); got != c.want {
			t.Errorf("%s: %s", name, got)
		}
		if read(t, r) != "<p>x</p>" {
			t.Errorf("%s: the body changed", name)
		}
		if !strings.Contains(strings.Join(r.Header.Values("Vary"), ","), "Accept") {
			t.Errorf("%s: no Vary: Accept", name)
		}
	}
}

func TestRespondGzipCharsetAndSize(t *testing.T) {
	var gz bytes.Buffer
	w := gzip.NewWriter(&gz)
	w.Write([]byte("<p>Gr\xfc\xdfe</p>")) // Latin-1
	w.Close()
	r := answer(200, map[string]string{"Content-Type": "text/html; charset=iso-8859-1", "Content-Encoding": "gzip"}, gz.Bytes())
	if got := Respond(r, pageURL, Options{}); got != Converted {
		t.Fatal(got)
	}
	if body := read(t, r); body != "Grüße\n" || r.Header.Get("Content-Encoding") != "" {
		t.Fatalf("%q %v", body, r.Header)
	}
	// Over the bound, gzipped: the page as it is, decompressed whole.
	big := "<p>" + strings.Repeat("a", MaxBytes) + "</p>"
	gz.Reset()
	w = gzip.NewWriter(&gz)
	w.Write([]byte(big))
	w.Close()
	r = answer(200, map[string]string{"Content-Type": "text/html", "Content-Encoding": "gzip", "Content-Length": "123"}, gz.Bytes())
	if got := Respond(r, pageURL, Options{}); got != TooLarge {
		t.Fatal(got)
	}
	if body := read(t, r); body != big || r.Header.Get("Content-Encoding") != "" || r.Header.Get("Content-Length") != "" {
		t.Fatalf("%d bytes, %v", len(body), r.Header)
	}
}

func TestAskUpstream(t *testing.T) {
	h := http.Header{"Accept": {"text/markdown"}, "Accept-Encoding": {"gzip, br, zstd"}, "Range": {"bytes=0-10"}, "If-None-Match": {`"x"`}, "Cookie": {"s=1"}}
	AskUpstream(h)
	if h.Get("Accept") != "text/markdown, text/html;q=0.9, */*;q=0.1" || h.Get("Accept-Encoding") != "gzip" || h.Get("Range") != "" ||
		h.Get("If-None-Match") != "" || h.Get("Cookie") != "s=1" {
		t.Fatalf("%v", h)
	}
}

// A client that takes no gzip is not sent it: an answer left as it was
// reaches it uncompressed.
func TestAskUpstreamEncoding(t *testing.T) {
	for in, want := range map[string]string{"": "identity", "br": "identity", "gzip;q=0": "identity", "gzip, br": "gzip", "*": "gzip", "*;q=0": "identity", "deflate, *;q=0.5": "gzip"} {
		h := http.Header{}
		if in != "" {
			h.Set("Accept-Encoding", in)
		}
		AskUpstream(h)
		if got := h.Get("Accept-Encoding"); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}

// As many pages being converted as tempeh converts at once: the next goes
// as it came, nothing read.
func TestRespondBusy(t *testing.T) {
	for i := 0; i < cap(converting); i++ {
		converting <- struct{}{}
	}
	defer func() {
		for len(converting) > 0 {
			<-converting
		}
	}()
	r := answer(200, map[string]string{"Content-Type": "text/html"}, []byte("<p>x</p>"))
	if got := Respond(r, pageURL, Options{}); got != Busy || read(t, r) != "<p>x</p>" {
		t.Fatal(got)
	}
}

// A gzip header that does not read leaves the body as it came, every byte.
func TestRespondBadGzip(t *testing.T) {
	body := []byte("not gzip at all, but more than a header's worth of bytes to lose")
	r := answer(200, map[string]string{"Content-Type": "text/html", "Content-Encoding": "gzip"}, body)
	if got := Respond(r, pageURL, Options{}); got != Unread || read(t, r) != string(body) {
		t.Fatal(got)
	}
}

func TestPrivateCache(t *testing.T) {
	for in, want := range map[string]string{
		"":                                       "private",
		"public, max-age=3600":                   "private, max-age=3600",
		"s-maxage=600, max-age=60, no-transform": "private, max-age=60, no-transform",
		"no-store":                               "private, no-store",
	} {
		if got := privateCache(in); got != want {
			t.Errorf("%q: %q", in, got)
		}
	}
}
