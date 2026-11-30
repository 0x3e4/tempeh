package edge

import (
	"net/http"
	"testing"

	"github.com/0x3e4/tempeh/internal/engine"
)

// A host with an onion service (onion_location) points Tor Browser to the
// same page there: on HTML over HTTPS, its own pages included, never over
// the upstream's own header, never on the onion service itself.
func TestOnionLocation(t *testing.T) {
	const v3 = "pg6mmjiyjmcrsslvykfwnntlaru7p5svn6y2ymmju6nubxndf4pscryd"
	onion := "http://" + v3 + ".onion"
	h := guardedHarness(t, "trusted_proxies: [127.0.0.1]\nonion_location: {shop.example.com: "+v3+".onion}\n")
	get := func(host, path string, https bool) *http.Response {
		t.Helper()
		req, _ := http.NewRequest("GET", h.front.URL+path, nil)
		req.Host = host
		for k, v := range browserHeaders {
			req.Header.Set(k, v)
		}
		if https { // tempeh behind a proxy that ended TLS
			req.Header.Set("X-Forwarded-Proto", "https")
		}
		resp, _ := h.do(h.front.Client(), req)
		return resp
	}
	for _, c := range []struct {
		name, host, path string
		https            bool
		status           int
		want             string
	}{
		{"a page", "shop.example.com", "/html?a=1&b=%2F", true, 200, onion + "/html?a=1&b=%2F"},
		{"the host as sent", "Shop.Example.COM:443", "/html", true, 200, onion + "/html"},
		{"another host", "blog.example.com", "/html", true, 200, ""},
		{"plain HTTP: Tor Browser does not heed it", "shop.example.com", "/html", false, 200, ""},
		{"not HTML", "shop.example.com", "/", true, 200, ""},
		{"the upstream's own", "shop.example.com", "/html?own=http://elsewhere.example/x", true, 200, "http://elsewhere.example/x"},
		{"the challenge", "shop.example.com", "/guarded", true, 403, onion + "/guarded"},
		{"the blocked page", "shop.example.com", "/.env", true, 403, onion + "/.env"},
	} {
		resp := get(c.host, c.path, c.https)
		if resp.StatusCode != c.status || resp.Header.Get("Onion-Location") != c.want {
			t.Errorf("%s: %d %q, want %d %q", c.name, resp.StatusCode, resp.Header.Get("Onion-Location"), c.status, c.want)
		}
	}
	// Over the onion service: it is there already.
	hdr := http.Header{"Content-Type": {"text/html"}}
	h.srv.onionLocation(hdr, &engine.Request{Scheme: "https", Host: "shop.example.com", Path: "/", Client: engine.ClientInfo{Onion: true}})
	if hdr.Get("Onion-Location") != "" {
		t.Errorf("over the onion service: %v", hdr)
	}
	// A target no request line has is not put in a header.
	h.srv.onionLocation(hdr, &engine.Request{Scheme: "https", Host: "shop.example.com", Path: "/a\nb"})
	if hdr.Get("Onion-Location") != "" {
		t.Errorf("a line break: %v", hdr)
	}
}
