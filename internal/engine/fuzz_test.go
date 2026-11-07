package engine

import (
	"strings"
	"testing"
)

// FuzzPaths: whatever a client puts in the request line, NormalizePath
// leaves no "." or ".." segment and no "//" for a rule to trip over, and
// EndpointPath is a fixed point: applied to its own output it changes
// nothing. Configured login and MCP paths go through it once and request
// paths after NormalizePath; were it not stable, the two could differ for
// the same endpoint and a request would skip that endpoint's checks.
func FuzzPaths(f *testing.F) {
	for _, s := range []string{
		"/login", "/%6cogin", "//login", "/./login", "/a/../login", "/x/..;/mcp", "/MCP;jsessionid=1",
		`\mcp\`, "/%252e%252e%252f", "/a+b%zz%", "/ſ/K", "", "/caf%C3%A9/",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, p string) {
		n := NormalizePath(p)
		if !strings.HasPrefix(n, "/") || strings.Contains(n, "//") {
			t.Fatalf("NormalizePath(%q) = %q", p, n)
		}
		for _, seg := range strings.Split(n, "/") {
			if seg == "." || seg == ".." {
				t.Fatalf("NormalizePath(%q) = %q keeps a %q segment", p, n, seg)
			}
		}
		e := EndpointPath(n)
		if !strings.HasPrefix(e, "/") || strings.ContainsAny(e, `;\`) {
			t.Fatalf("EndpointPath(%q) = %q", n, e)
		}
		if again := EndpointPath(e); again != e {
			t.Fatalf("EndpointPath not stable: %q -> %q -> %q", n, e, again)
		}
		if v := PathVariants(p); len(v) == 0 || v[0] != p {
			t.Fatalf("PathVariants(%q) = %q", p, v)
		}
		if v := Variants(p); len(v) > 3 {
			t.Fatalf("Variants(%q) = %q", p, v)
		}
	})
}

// FuzzNormalizeHost: a Host header becomes "" or a name or address made of
// the characters host names and addresses have.
func FuzzNormalizeHost(f *testing.F) {
	for _, s := range []string{"SHOP.example:443.", "[2001:db8::1]:8443", "fe80::1%eth0", "a..", "ex ample", "xn--bcher-kva.example"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, h string) {
		n := NormalizeHost(h)
		if len(n) > 253 || strings.ContainsAny(n, " \t\r\n/?#@\\\"'<>") || n != strings.ToLower(n) {
			t.Fatalf("NormalizeHost(%q) = %q", h, n)
		}
	})
}
