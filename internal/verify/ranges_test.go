package verify

import (
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"testing"
)

func TestRanges(t *testing.T) {
	broken := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if broken {
			http.Error(w, "down", http.StatusBadGateway)
			return
		}
		switch r.URL.Path {
		case "/gptbot.json":
			w.Write([]byte(`{"creationTime":"2026-09-22T02:00:07","prefixes":[{"ipv4Prefix":"132.196.86.0/24"},{"ipv6Prefix":"2a0b:4142::/32"},{"ipv4Prefix":"0.0.0.0/0"}]}`))
		case "/ccbot.json":
			w.Write([]byte(`{"synctoken":"1","notes":"FCrDNS: crawl.commoncrawl.org","prefixes":[{"ipv4Prefix":"18.97.9.168/29"}]}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	cache := filepath.Join(t.TempDir(), "ranges.json")
	sources := []Source{{URL: srv.URL + "/gptbot.json", Bots: []string{"GPTBot"}}, {URL: srv.URL + "/ccbot.json", Bots: []string{"CCBot"}},
		{URL: srv.URL + "/missing.json", Bots: []string{"Nobody"}}}
	r := NewRanges(sources, cache)
	if _, known := r.Contains("GPTBot", netip.MustParseAddr("132.196.86.5")); known {
		t.Fatal("known before anything was loaded")
	}
	if err := r.Refresh(t.Context()); err == nil {
		t.Fatal("the missing list should be reported")
	}
	if st := r.Status(); len(st.Failed) != 1 {
		t.Fatalf("the missing list: %+v", st)
	}
	cases := []struct {
		bot, ip   string
		ok, known bool
	}{
		{"GPTBot", "132.196.86.5", true, true},
		{"GPTBot", "2a0b:4142:1::1", true, true},
		{"GPTBot", "203.0.113.1", false, true}, // 0.0.0.0/0 was dropped
		{"CCBot", "18.97.9.170", true, true},
		{"CCBot", "132.196.86.5", false, true},
		{"Nobody", "1.2.3.4", false, false},
		{"GPTBot", "::ffff:132.196.86.5", true, true},
	}
	check := func(r *Ranges) {
		t.Helper()
		for _, c := range cases {
			if ok, known := r.Contains(c.bot, netip.MustParseAddr(c.ip)); ok != c.ok || known != c.known {
				t.Errorf("%s %s: %v %v", c.bot, c.ip, ok, known)
			}
		}
	}
	check(r)

	// A failed download keeps the last copy; a restart reads the cache.
	broken = true
	r.Refresh(t.Context())
	check(r)
	if st := r.Status(); len(st.Failed) != 3 || st.Loaded != 2 {
		t.Fatalf("the failed downloads: %+v", st)
	}
	r2 := NewRanges(sources, cache)
	if err := r2.Load(); err != nil {
		t.Fatal(err)
	}
	check(r2)
	if st := r2.Status(); st.Loaded != 2 || st.Sources != 3 {
		t.Fatalf("status %+v", st)
	}
}

// A list a web page shows (Amazon's) is read from the page; addresses
// written without a length are single ones.
func TestRangesEmbeddedList(t *testing.T) {
	page := []byte(`<html><body><h1>IP addresses</h1><pre><code>{"creationTime": "2026-09-08", "prefixes": [
{"ipv4Prefix": "3.81.245.78"}, {"ipv4Prefix": "3.82.0.0/24"}]}</code></pre><script>{"other": "1.0.0.0/24"}</script></body></html>`)
	ps, err := parsePrefixes(page)
	if err != nil || len(ps) != 2 || ps[0].String() != "3.81.245.78/32" || ps[1].String() != "3.82.0.0/24" {
		t.Fatalf("%v %v", ps, err)
	}
	if _, err := parsePrefixes([]byte("<html>no list</html>")); err == nil {
		t.Fatal("a page without a list")
	}
}

// Claude-User's fetches come from Anthropic's outbound addresses, which no
// list file holds: they count before any list is read.
func TestRangesBuiltIn(t *testing.T) {
	r := NewRanges(nil, "")
	if ok, known := r.Contains("Claude-User", netip.MustParseAddr("160.79.106.230")); !ok || !known {
		t.Fatal("Anthropic's outbound address")
	}
	if ok, known := r.Contains("Claude-User", netip.MustParseAddr("203.0.113.7")); ok || known {
		t.Fatal("another address, before bots.json is read: no proof either way")
	}
	if ok, _ := r.Contains("ClaudeBot", netip.MustParseAddr("160.79.106.230")); ok {
		t.Fatal("the outbound addresses are Claude-User's only")
	}
}
