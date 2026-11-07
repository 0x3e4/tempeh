package robots

import (
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

const site = `# example
User-agent: GPTBot
User-agent: ClaudeBot
Disallow: /

User-agent: *
Disallow: /private/
Allow: /private/press/
Disallow: /*.pdf$
Disallow: /search?q=
Crawl-delay: 5

User-agent: Googlebot
Disallow:
`

func TestAllowed(t *testing.T) {
	f := Parse([]byte(site))
	cases := []struct {
		token, uri string
		want       bool
	}{
		{"GPTBot", "/", false},
		{"gptbot", "/blog/post", false},
		{"ClaudeBot", "/x", false},
		{"GPTBot", "/robots.txt", true},
		{"CCBot", "/blog/post", true},
		{"CCBot", "/private/x", false},
		{"CCBot", "/private/press/release", true}, // longer allow wins
		{"CCBot", "/files/report.pdf", false},
		{"CCBot", "/files/report.pdf?v=2", true}, // $ anchors the end
		{"CCBot", "/search?q=tempeh", false},
		{"CCBot", "/search", true},
		{"Googlebot", "/private/x", true}, // its own group, which allows all
	}
	for _, c := range cases {
		if got := f.Allowed(c.token, c.uri); got != c.want {
			t.Errorf("%s %s: %v", c.token, c.uri, got)
		}
	}
	if !Parse(nil).Allowed("GPTBot", "/anything") {
		t.Error("an empty file allows everything")
	}
	// Regression: a User-agent line without a product token panicked, and
	// with it the goroutine that loads robots.txt, and with that tempeh.
	empty := Parse([]byte("User-agent:\nUser-agent: / \nUser-agent: GPTBot\nDisallow: /\n"))
	if empty.Allowed("GPTBot", "/") || !empty.Allowed("CCBot", "/") {
		t.Error("a User-agent line without a token must not end the group or name a bot")
	}
	tie := Parse([]byte("User-agent: *\nDisallow: /a\nAllow: /a\n"))
	if !tie.Allowed("x", "/a/b") {
		t.Error("allow wins a tie")
	}
	for _, c := range []struct {
		p, u string
		want bool
	}{{"/a*b", "/axxb", true}, {"/a*b$", "/axxbc", false}, {"/a*b$", "/axxb", true}, {"/*", "/", true}, {"/$", "/", true}, {"/$", "/x", false}} {
		if got := match(c.p, c.u); got != c.want {
			t.Errorf("match(%q, %q) = %v", c.p, c.u, got)
		}
	}
}

func TestCache(t *testing.T) {
	var fetches atomic.Int32
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fetches.Add(1)
		switch r.Host {
		case "site.example":
			w.Write([]byte(site))
		case "broken.example":
			http.Error(w, "down", http.StatusBadGateway)
		default:
			http.NotFound(w, r)
		}
	}))
	defer up.Close()
	c := NewCache(time.Hour, 2, Fetcher(up.Client(), up.URL))
	wait := func(host string) {
		t.Helper()
		for i := 0; i < 200; i++ {
			c.mu.Lock()
			e := c.hosts[host]
			done := e != nil && !e.loading && !e.until.IsZero()
			c.mu.Unlock()
			if done {
				return
			}
			time.Sleep(5 * time.Millisecond)
		}
		t.Fatalf("%s never loaded", host)
	}
	if got := c.Check("site.example", "GPTBot", "/"); got != "" {
		t.Fatalf("before loading: %q", got)
	}
	wait("site.example")
	if got := c.Check("site.example", "GPTBot", "/"); got != "disallow" {
		t.Fatalf("GPTBot: %q", got)
	}
	if got := c.Check("site.example", "CCBot", "/blog"); got != "allow" {
		t.Fatalf("CCBot: %q", got)
	}
	c.Check("none.example", "GPTBot", "/")
	wait("none.example")
	if got := c.Check("none.example", "GPTBot", "/"); got != "allow" {
		t.Fatalf("404 means no rules: %q", got)
	}
	c.Check("broken.example", "GPTBot", "/")
	wait("broken.example")
	if got := c.Check("broken.example", "GPTBot", "/"); got != "" {
		t.Fatalf("5xx leaves it unknown: %q", got)
	}
	if len(c.hosts) > 2 {
		t.Fatalf("%d hosts cached, max 2", len(c.hosts))
	}
	n := fetches.Load()
	c.Check("broken.example", "GPTBot", "/")
	if fetches.Load() != n {
		t.Fatal("refetched before the TTL")
	}
}
