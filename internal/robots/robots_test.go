package robots

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"sync"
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

// Compose puts lines after the upstream's file, an empty line between,
// and cuts the upstream's file at a line's end where both would not fit.
func TestCompose(t *testing.T) {
	for _, c := range []struct{ up, lines, want string }{
		{"User-agent: *\nDisallow: /a\n", "User-agent: GPTBot\nDisallow: /", "User-agent: *\nDisallow: /a\n\nUser-agent: GPTBot\nDisallow: /\n"},
		{"User-agent: *\nDisallow: /a", "User-agent: GPTBot\nDisallow: /\n\n", "User-agent: *\nDisallow: /a\n\nUser-agent: GPTBot\nDisallow: /\n"},
		{"", "User-agent: x\nDisallow: /\n", "User-agent: x\nDisallow: /\n"},
	} {
		got, cut := Compose([]byte(c.up), c.lines)
		if string(got) != c.want || cut {
			t.Errorf("Compose(%q, %q) = %q %v, want %q", c.up, c.lines, got, cut, c.want)
		}
	}
	// The lines added open a group of their own.
	f := Parse(func() []byte {
		b, _ := Compose([]byte("User-agent: *\nDisallow: /private/\n"), "User-agent: GPTBot\nDisallow: /\n")
		return b
	}())
	if f.Allowed("GPTBot", "/") || !f.Allowed("CCBot", "/") || f.Allowed("CCBot", "/private/x") {
		t.Error("the lines added and the upstream's are not each their own group")
	}
	// Also after an upstream group with no rule (User-agent lines join
	// across empty lines): an empty Disallow ends it first.
	got, _ := Compose([]byte("User-agent: *\nDisallow: /p\n\nUser-agent: Googlebot\n"), "User-agent: GPTBot\nDisallow: /\n")
	if want := "User-agent: *\nDisallow: /p\n\nUser-agent: Googlebot\nDisallow:\n\nUser-agent: GPTBot\nDisallow: /\n"; string(got) != want {
		t.Errorf("after a group with no rule: %q, want %q", got, want)
	}
	if f := Parse(got); !f.Allowed("Googlebot", "/") || f.Allowed("GPTBot", "/") || f.Allowed("CCBot", "/p") {
		t.Error("the upstream's open group took the lines added")
	}
	// A lone \r ends a line, as for the crawlers that read it so.
	got, _ = Compose([]byte("User-agent: *\rDisallow: /x\r\nUser-agent: Googlebot\r"), "User-agent: GPTBot\nDisallow: /\n")
	if want := "User-agent: *\nDisallow: /x\nUser-agent: Googlebot\nDisallow:\n\nUser-agent: GPTBot\nDisallow: /\n"; string(got) != want {
		t.Errorf("lone \\r: %q, want %q", got, want)
	}
	for up, open := range map[string]bool{
		"\xef\xbb\xbfUser-agent: a # x\r\nSitemap: https://example.com/s\r\n": true,
		"User-agent: a\n  # only a comment\n\n":                               true,
		"user-AGENT :a\nCrawl-delay: 5":                                       true,
		"User-agent: a\nAllow: /\n":                                           false,
		"User-agent: a\ndisallow:\nUser-agent# b\n":                           false,
		"Sitemap: https://example.com/s\n":                                    false,
		"":                                                                    false,
	} {
		if openGroup([]byte(up)) != open {
			t.Errorf("openGroup(%q) != %v", up, open)
		}
	}
	// Too large: the upstream's file is cut at the end of a line.
	line := "Disallow: /some/long/path/to/keep/out\n"
	up := []byte("User-agent: *\n")
	for len(up) < MaxSize {
		up = append(up, line...)
	}
	lines := "User-agent: GPTBot\nDisallow: /\n"
	got, cut := Compose(up, lines)
	if !cut || len(got) > MaxSize || !bytes.HasSuffix(got, []byte("\n\n"+lines)) {
		t.Fatalf("cut %v, %d bytes (max %d), ends %q", cut, len(got), MaxSize, got[len(got)-60:])
	}
	if head := got[:len(got)-len(lines)-1]; !bytes.HasSuffix(head, []byte(line)) {
		t.Errorf("not cut at the end of a line: %q", head[len(head)-40:])
	}
	if !Parse(got).Allowed("CCBot", "/") || Parse(got).Allowed("GPTBot", "/") {
		t.Error("what crawlers read of the cut file holds the lines added")
	}
	// A cut right after a User-agent line: that group is ended too, and
	// all still fits.
	room := MaxSize - len(lines) - 2 - len(closeGroup)
	head, agent := "User-agent: a\nDisallow: /a\n", "User-agent: *\n"
	comment := room - len(head) - len(agent) // a comment line of that many bytes fills the rest
	up = []byte(head + "#" + string(bytes.Repeat([]byte("p"), comment-2)) + "\n" + agent + "Disallow: /y\n")
	got, cut = Compose(up, lines)
	if !cut || len(got) > MaxSize || !bytes.HasSuffix(got, []byte(agent+closeGroup+"\n"+lines)) {
		t.Fatalf("a cut after User-agent: %v %d bytes, ends %q", cut, len(got), got[len(got)-60:])
	}
	if f := Parse(got); !f.Allowed("Googlebot", "/") || f.Allowed("GPTBot", "/") {
		t.Error("the cut left * the lines added")
	}
	// A User-agent line that would just fit without the room kept for
	// ending its group: cut before it, after the comment line; nothing
	// passes MaxSize.
	comment = MaxSize - len(lines) - 2 - len(head) - len(agent)
	up = []byte(head + "#" + string(bytes.Repeat([]byte("p"), comment-2)) + "\n" + agent + "Disallow: /y\n")
	got, cut = Compose(up, lines)
	if !cut || len(got) > MaxSize || !bytes.HasSuffix(got, []byte("p\n\n"+lines)) {
		t.Fatalf("a cut at the last byte: %v %d bytes (max %d), ends %q", cut, len(got), MaxSize, got[max(0, len(got)-60):])
	}
	// One line longer than all the room: nothing of it is kept.
	got, cut = Compose(bytes.Repeat([]byte("x"), MaxSize), lines)
	if !cut || string(got) != lines {
		t.Errorf("a single line past the room: %q %v", got, cut)
	}
}

// Reset drops every host's file, and a fetch begun before it is not kept,
// even where it ends after the fetch that followed.
func TestCacheReset(t *testing.T) {
	var answer atomic.Value
	answer.Store("User-agent: *\nDisallow: /\n")
	var mu sync.Mutex
	var gates []chan struct{} // one per fetch, in the order they start
	c := NewCache(time.Hour, 10, func(ctx context.Context, host string) (*File, error) {
		s := answer.Load().(string) // read when it starts
		g := make(chan struct{})
		mu.Lock()
		gates = append(gates, g)
		mu.Unlock()
		<-g
		return Parse([]byte(s)), nil
	})
	waitFor := func(what string, ok func() bool) {
		t.Helper()
		for i := 0; i < 400; i++ {
			if ok() {
				return
			}
			time.Sleep(5 * time.Millisecond)
		}
		t.Fatalf("never: %s", what)
	}
	started := func(n int) func() bool {
		return func() bool { mu.Lock(); defer mu.Unlock(); return len(gates) >= n }
	}
	open := func(i int) { mu.Lock(); g := gates[i]; mu.Unlock(); close(g) }
	idle := func() bool { return len(c.inflight) == 0 }

	c.Check("site.example", "GPTBot", "/")
	waitFor("fetch 0", started(1))
	open(0)
	waitFor("fetch 0 kept", idle)
	if got := c.Check("site.example", "GPTBot", "/"); got != "disallow" {
		t.Fatalf("before the reset: %q", got)
	}
	c.Reset()
	if got := c.Check("site.example", "GPTBot", "/"); got != "" { // starts fetch 1: the old file
		t.Fatalf("after a reset: %q, want unknown until fetched again", got)
	}
	waitFor("fetch 1", started(2))
	c.Reset() // the file changed meanwhile
	answer.Store("User-agent: *\nAllow: /\n")
	c.Check("site.example", "GPTBot", "/") // fetch 2: the new file
	waitFor("fetch 2", started(3))
	open(2)
	waitFor("fetch 2 kept", func() bool { return c.Check("site.example", "GPTBot", "/") != "" })
	open(1) // the fetch begun before the second reset ends last
	waitFor("fetch 1 over", idle)
	if got := c.Check("site.example", "GPTBot", "/"); got != "allow" {
		t.Fatalf("a fetch begun before Reset was kept: %q", got)
	}
}
