package edge

import (
	"net/http"
	"strings"
	"testing"
)

// postWith sends a POST with the headers in hdr, each given as one or more
// lines, and returns the method tempeh judged and the override headers the
// upstream got.
func postWith(t *testing.T, h *harness, hdr map[string][]string) (string, http.Header) {
	t.Helper()
	req, _ := http.NewRequest("POST", h.front.URL+"/api/items", strings.NewReader("a=1"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	for k, v := range browserHeaders {
		req.Header.Set(k, v)
	}
	for k, vs := range hdr {
		req.Header[k] = vs
	}
	resp, ev := h.do(h.front.Client(), req)
	if resp.StatusCode != 200 {
		t.Fatalf("%v: %d %+v", hdr, resp.StatusCode, ev.Decision)
	}
	got := http.Header{}
	for k, v := range h.lastHdr {
		if isOverrideHeader(k) {
			got[k] = v
		}
	}
	return ev.Request.Method, got
}

// By default the method override headers never reach the upstream, in any
// spelling, and tempeh judges the POST it passes on.
func TestMethodOverrideDropped(t *testing.T) {
	h := newHarness(t, "")
	method, got := postWith(t, h, map[string][]string{
		"X-Http-Method-Override": {"DELETE"}, "X-Http-Method": {"DELETE"}, "X-Method-Override": {"DELETE"},
		"X_http_method_override": {"DELETE"},
	})
	if method != "POST" || len(got) > 0 {
		t.Errorf("judged %s, the upstream got %v", method, got)
	}
}

// Where network.method_override keeps them, a POST with one
// X-HTTP-Method-Override line naming a method every framework runs, the
// other two naming the same if sent, is judged as that method and they go
// on. Anything a framework could read otherwise (a list, two lines, the
// other headers alone or disagreeing, an unknown word, GET, a header the
// Connection header takes away) goes, and the POST is judged.
func TestMethodOverrideKept(t *testing.T) {
	h := newHarness(t, "network: {method_override: keep}\n")
	for _, c := range []struct {
		hdr  map[string][]string
		want string // the method judged; "" for POST with the headers gone
	}{
		{map[string][]string{"X-Http-Method-Override": {"DELETE"}}, "DELETE"},
		{map[string][]string{"X-Http-Method-Override": {" put\t"}}, "PUT"},
		{map[string][]string{"X-Http-Method-Override": {"patch"}, "X-Http-Method": {"PATCH"}, "X-Method-Override": {"Patch"}}, "PATCH"},
		{map[string][]string{"X-Http-Method-Override": {"OPTIONS"}}, "OPTIONS"},
		{map[string][]string{"X-Http-Method-Override": {"LINK"}}, "LINK"},
		{map[string][]string{"X-Http-Method-Override": {"unlink"}}, "UNLINK"},
		{map[string][]string{"X-Http-Method": {"PATCH"}}, ""},
		{map[string][]string{"X-Method-Override": {"DELETE"}}, ""},
		{map[string][]string{"X-Http-Method-Override": {"DELETE"}, "X-Http-Method": {"PUT"}}, ""},
		{map[string][]string{"X-Http-Method-Override": {"DELETE"}, "X-Method-Override": {"DELETE", "DELETE"}}, ""},
		{map[string][]string{"X-Http-Method-Override": {"DELETE", "DELETE"}}, ""},
		{map[string][]string{"X-Http-Method-Override": {"DELETE, DELETE"}}, ""},
		{map[string][]string{"X-Http-Method-Override": {"DELETE,"}}, ""},
		{map[string][]string{"X-Http-Method-Override": {""}}, ""},
		{map[string][]string{"X-Http-Method-Override": {"POST"}}, ""},
		{map[string][]string{"X-Http-Method-Override": {"GET"}}, ""},
		{map[string][]string{"X-Http-Method-Override": {"head"}}, ""},
		{map[string][]string{"X-Http-Method-Override": {"TRACE"}}, ""},
		{map[string][]string{"X-Http-Method-Override": {"CONNECT"}}, ""},
		{map[string][]string{"X-Http-Method-Override": {"FOO"}}, ""},
		{map[string][]string{"X-Http-Method-Override": {"PROPFIND"}}, ""},
		{map[string][]string{"X-Http-Method-Override": {"M-SEARCH"}}, ""},
		{map[string][]string{"X-Http-Method-Override": {"DE LETE"}}, ""},
		{map[string][]string{"X-Http-Method-Override": {"\u017fUT"}}, ""}, // ſ, an S only to Unicode
		{map[string][]string{"X-Http-Method-Override": {"DELETE"}, "Connection": {"keep-alive, X-HTTP-Method-Override"}}, ""},
		{map[string][]string{"X-Http-Method-Override": {"DELETE"}, "Connection": {"x_http_method"}}, ""},
		{map[string][]string{"X-Http-Method-Override": {"DELETE"}, "Content-Type": {"application/grpc"}}, ""},
	} {
		method, got := postWith(t, h, c.hdr)
		switch {
		case c.want == "" && (method != "POST" || len(got) > 0):
			t.Errorf("%q: judged %s, the upstream got %v", c.hdr, method, got)
		case c.want != "" && method != c.want:
			t.Errorf("%q: judged %s, want %s", c.hdr, method, c.want)
		case c.want != "":
			for k, v := range c.hdr {
				if isOverrideHeader(k) && got.Get(k) != strings.Trim(v[0], " \t") {
					t.Errorf("%q: the upstream got %v", c.hdr, got)
				}
			}
		}
	}
	// A spelling with "_" goes even when kept: only the named headers count.
	method, got := postWith(t, h, map[string][]string{"X-Http-Method-Override": {"DELETE"}, "X_http_method": {"PUT"}})
	if method != "DELETE" || len(got) != 1 || got.Get("X-Http-Method-Override") != "DELETE" {
		t.Errorf("judged %s, the upstream got %v", method, got)
	}
	// Only a POST runs as another method: on any other the headers go.
	req, _ := http.NewRequest("PUT", h.front.URL+"/api/items", nil)
	for k, v := range browserHeaders {
		req.Header.Set(k, v)
	}
	req.Header.Set("X-Http-Method-Override", "DELETE")
	if resp, ev := h.do(h.front.Client(), req); resp.StatusCode != 200 || ev.Request.Method != "PUT" || h.lastHdr.Get("X-Http-Method-Override") != "" {
		t.Errorf("PUT: %d, judged %s, the upstream got %q", resp.StatusCode, ev.Request.Method, h.lastHdr.Get("X-Http-Method-Override"))
	}
}

// With auth requests the proxy passes the request on as it is: tempeh
// blocks one that carries an override header it would not keep, and lets
// a kept one through judged as the method it names.
func TestMethodOverrideAuthRequest(t *testing.T) {
	for _, c := range []struct {
		conf, override string
		blocked        bool
		judged         string
	}{
		{"", "", false, "POST"},
		{"", "DELETE", true, "POST"},
		{"network: {hosts: {shop.example.com: {method_override: keep}}}\n", "DELETE", false, "DELETE"},
		{"network: {hosts: {shop.example.com: {method_override: keep}}}\n", "DELETE, PUT", true, "POST"},
		{"network: {hosts: {other.example.com: {method_override: keep}}}\n", "DELETE", true, "POST"},
	} {
		h := newHarness(t, "auth: {enabled: true}\ntrusted_proxies: [127.0.0.1]\n"+c.conf)
		hdr := map[string]string{}
		for k, v := range browserHeaders {
			hdr[k] = v
		}
		if c.override != "" {
			hdr["X-HTTP-Method-Override"] = c.override
		}
		resp, _ := h.ask(AuthPath, "POST", "/api/items", hdr)
		ev := h.last()
		if blocked := resp.StatusCode == http.StatusForbidden; blocked != c.blocked || ev.Request.Method != c.judged {
			t.Errorf("%s%q: %d, judged %s (%s)", c.conf, c.override, resp.StatusCode, ev.Request.Method, ev.Decision.Reason)
		}
	}
	// In a spelling with "_" it reaches the app as the same header (PHP,
	// Rack): blocked even where kept.
	h := newHarness(t, "auth: {enabled: true}\ntrusted_proxies: [127.0.0.1]\nnetwork: {method_override: keep}\n")
	hdr := map[string]string{"X_HTTP_Method_Override": "DELETE", "X-HTTP-Method-Override": "DELETE"}
	for k, v := range browserHeaders {
		hdr[k] = v
	}
	if resp, _ := h.ask(AuthPath, "POST", "/api/items", hdr); resp.StatusCode != http.StatusForbidden {
		t.Errorf("X_HTTP_Method_Override: %d", resp.StatusCode)
	}
}

// The header in any spelling; the method in capitals.
func TestMethodOverrideHelpers(t *testing.T) {
	if m, ok := overrideMethod("delete"); !ok || m != "DELETE" {
		t.Errorf("%q %v", m, ok)
	}
	for _, k := range []string{"X-Http-Method-Override", "x-http-method", "X_METHOD_OVERRIDE", "X-Http_Method"} {
		if !isOverrideHeader(k) {
			t.Errorf("%s is an override header", k)
		}
	}
	for _, k := range []string{"X-Http-Methods", "X-Override", "Method"} {
		if isOverrideHeader(k) {
			t.Errorf("%s is no override header", k)
		}
	}
}

// An MCP endpoint never keeps them: MCP servers run the POST, and its
// message is judged (a DELETE would end the session, unread).
func TestMethodOverrideMCP(t *testing.T) {
	h := newHarness(t, "network: {method_override: keep}\nmcp:\n  endpoints:\n    - {host: 127.0.0.1, path: /mcp}\n")
	_, ev := h.mcp("/mcp", "", map[string]string{"User-Agent": sdk["User-Agent"], "Authorization": "Bearer t0ken",
		"Mcp-Session-Id": "s1", "X-HTTP-Method-Override": "DELETE"})
	if ev.Request.Method != "POST" || ev.Request.MCP.Kind != "message" {
		t.Errorf("judged %s, kind %q", ev.Request.Method, ev.Request.MCP.Kind)
	}
}

// The method-parameter rule, off as shipped: on, it blocks a POST whose
// query, form or JSON names _method as PHP and Rack read it.
func TestMethodParameterRule(t *testing.T) {
	if _, ev := newHarness(t, "").post("", "application/x-www-form-urlencoded", []byte("_method=DELETE"), false); findMatch(ev, "method-parameter") != nil {
		t.Error("matched while off")
	}
	h := newHarness(t, "rule_modes: {method-parameter: enforce}\n")
	for _, c := range []struct {
		query, ctype, body string
		blocked            bool
	}{
		{"_method=DELETE", "", "", true},
		{"a=1&%5Fmethod=PUT", "", "", true},
		{"%20_method=PUT", "", "", true},
		{"+.method=PUT", "", "", true},
		{"_method[]=PUT", "", "", true},
		{"", "application/x-www-form-urlencoded", "a=1&_method=DELETE", true},
		{"", "application/x-www-form-urlencoded", "+.method=DELETE", true},
		{"", "application/json", `{"_method":"PATCH"}`, true},
		{"_method%00x=DELETE", "", "", true},
		{"", "application/x-www-form-urlencoded", "_method%00x=DELETE", true},
		{"", "application/x-www-form-urlencoded", strings.Repeat("+", 200) + "_method=DELETE", true},
		{"", "application/x-www-form-urlencoded", "%5B_method%5D=DELETE", true}, // Rack 2
		{"", "application/x-www-form-urlencoded", "_method%5D=DELETE", true},
		{"", "multipart/form-data; boundary=XyZ", "--XyZ\r\nContent-Disposition: form-data; name=\"_method\"\r\n\r\nDELETE\r\n--XyZ--\r\n", true},
		{"", "text/plain; a=/json", `{"_method":"DELETE"}`, true}, // Laravel reads it as JSON
		{"", "application/x-www-form-urlencoded; a=/json", "_method=DELETE", true},
		{"x_method=1&_methods=2&method=3&+method=4", "application/x-www-form-urlencoded", "x_method=1&method=2&+method=3", false},
	} {
		req, _ := http.NewRequest("POST", h.front.URL+"/upload?"+c.query, strings.NewReader(c.body))
		for k, v := range browserHeaders {
			req.Header.Set(k, v)
		}
		if c.ctype != "" {
			req.Header.Set("Content-Type", c.ctype)
		}
		resp, ev := h.do(h.front.Client(), req)
		if m := findMatch(ev, "method-parameter"); (m != nil) != c.blocked || c.blocked && resp.StatusCode != http.StatusForbidden {
			t.Errorf("%q %q: %d, matched %v", c.query, c.body, resp.StatusCode, m != nil)
		}
	}
}
