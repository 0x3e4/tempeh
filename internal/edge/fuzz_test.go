package edge

import (
	"bufio"
	"bytes"
	"net"
	"net/url"
	"strings"
	"testing"
)

// FuzzLocalPath: the page a wait sends the visitor on to is on this site,
// however a browser reads it. Browsers drop tabs and newlines and take a
// backslash for a slash, so the check reads the target the same way.
func FuzzLocalPath(f *testing.F) {
	for _, s := range []string{"/", "/a?b=c#d", "//evil.example", `/\evil.example`, "/\t/evil.example",
		"https://evil.example/", "/%2F%2Fevil.example", "javascript:alert(1)", "/a\r\nSet-Cookie: x=1", "/ok/../../x"} {
		f.Add(s)
	}
	base, _ := url.Parse("https://site.example/a/b")
	f.Fuzz(func(t *testing.T, to string) {
		got := localPath(to)
		if got == "/" {
			return
		}
		if strings.ContainsAny(got, "\r\n") {
			t.Fatalf("localPath(%q) = %q splits a header", to, got)
		}
		browser := strings.ReplaceAll(strings.NewReplacer("\t", "", "\n", "", "\r", "").Replace(got), `\`, "/")
		u, err := url.Parse(browser)
		if err != nil || !strings.HasPrefix(browser, "/") || strings.HasPrefix(browser, "//") ||
			base.ResolveReference(u).Host != base.Host {
			t.Fatalf("localPath(%q) = %q leaves the site", to, got)
		}
	})
}

// FuzzReadProxyHeader: a PROXY protocol header, from a load balancer or
// from whatever sits at its address, is read without a panic, and an
// address read from it is a usable TCP address.
func FuzzReadProxyHeader(f *testing.F) {
	v4 := []byte{203, 0, 113, 7, 10, 0, 0, 2, 0x30, 0x39, 0x01, 0xbb}
	f.Add([]byte("PROXY TCP4 203.0.113.7 10.0.0.2 12345 443\r\n"))
	f.Add([]byte("PROXY TCP6 2001:db8::7 2001:db8::1 40000 443\r\n"))
	f.Add([]byte("PROXY UNKNOWN\r\n"))
	f.Add([]byte(v2Header(1, 0x11, v4)))
	f.Add([]byte(v2Header(1, 0x21, make([]byte, 36))))
	f.Add([]byte(v2Header(0, 0x00, nil)))
	f.Fuzz(func(t *testing.T, data []byte) {
		addr, err := readProxyHeader(bufio.NewReader(bytes.NewReader(data)))
		if err != nil || addr == nil {
			return
		}
		a, ok := addr.(*net.TCPAddr)
		if !ok || a.IP == nil || a.Port < 0 || a.Port > 0xffff {
			t.Fatalf("address %#v from %q", addr, data)
		}
	})
}
