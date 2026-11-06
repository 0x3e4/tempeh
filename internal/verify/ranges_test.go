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
