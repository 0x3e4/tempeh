package stats

import (
	"strings"
	"testing"
	"time"
	"unsafe"
)

func TestAgentKeys(t *testing.T) {
	for _, c := range []struct{ ua, browser, os, device string }{
		{"", "none", "none", "none"},
		{"Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:133.0) Gecko/20100101 Firefox/133.0", "Firefox", "Windows", "desktop"},
		{"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36 Edg/131.0.0.0", "Edge", "Windows", "desktop"},
		{"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Safari/605.1.15", "Safari", "macOS", "desktop"},
		{"Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1", "Safari", "iOS", "mobile"},
		{"Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) CriOS/131.0 Mobile/15E148 Safari/604.1", "Chrome", "iOS", "mobile"},
		{"Mozilla/5.0 (iPad; CPU OS 17_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Mobile/15E148 Safari/604.1", "Safari", "iPadOS", "tablet"},
		{"Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36", "Chrome", "Android", "mobile"},
		{"Mozilla/5.0 (Linux; Android 13; SM-X700) AppleWebKit/537.36 (KHTML, like Gecko) SamsungBrowser/23.0 Chrome/115.0.0.0 Safari/537.36", "Samsung Internet", "Android", "tablet"},
		{"Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36 OPR/115.0.0.0", "Opera", "Linux", "desktop"},
		{"Mozilla/5.0 (X11; CrOS x86_64 14541.0.0) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36", "Chrome", "ChromeOS", "desktop"},
		{"Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) HeadlessChrome/131.0.0.0 Safari/537.36", "HeadlessChrome", "Linux", "desktop"},
		// A crawler in a browser's clothes is named after "compatible;",
		// and is no device.
		{"Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)", "Googlebot", "other", "other"},
		{"Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; ClaudeBot/1.0; +claudebot@anthropic.com)", "ClaudeBot", "other", "other"},
		{"Mozilla/5.0", "other", "other", "other"},
		// No browser: the product it names first.
		{"curl/8.11.0", "curl", "other", "other"},
		{"python-requests/2.32.3", "python-requests", "other", "other"},
		{"Uptime-Kuma/2.0.0", "Uptime-Kuma", "other", "other"},
		{"Go-http-client/2.0", "Go-http-client", "other", "other"},
		{"Claude-User", "Claude-User", "other", "other"},
		{"(nothing)", "other", "other", "other"},
		{"<script>alert(1)</script>/1", "scriptalert", "other", "other"},
		{strings.Repeat("a", 500), strings.Repeat("a", maxToken), "other", "other"},
		// Letters whose lower case is longer, and invalid bytes: an index
		// of a lowered copy sliced the User-Agent past its end (a panic on
		// every worker that read the decision).
		{"Mozilla/\u023acompatible;", "other", "other", "other"},
		{"Mozilla/\u023a\u023a\u023acompatible; Evilbot/1", "Evilbot", "other", "other"},
		{"Mozilla/\x80\x80compatible;", "other", "other", "other"},
		{"MOZILLA/5.0 (WINDOWS NT 10.0) FIREFOX/133.0", "Firefox", "Windows", "desktop"},
	} {
		if got := Browser(c.ua); got != c.browser {
			t.Errorf("Browser(%.60q) = %q, want %q", c.ua, got, c.browser)
		}
		if got := OS(c.ua); got != c.os {
			t.Errorf("OS(%.60q) = %q, want %q", c.ua, got, c.os)
		}
		if got := Device(c.ua); got != c.device {
			t.Errorf("Device(%.60q) = %q, want %q", c.ua, got, c.device)
		}
	}
}

func TestContentKind(t *testing.T) {
	for ct, want := range map[string]string{
		"":                                       "empty",
		"  ":                                     "empty",
		"text/html; charset=utf-8":               "html",
		"TEXT/HTML":                              "html",
		"application/json":                       "json",
		"application/problem+json":               "json",
		"application/ld+json":                    "json",
		"application/rss+xml":                    "xml",
		"text/javascript; charset=utf-8":         "js",
		"image/svg+xml":                          "svg",
		"font/woff2":                             "woff2",
		"image/vnd.microsoft.icon":               "ico",
		"application/vnd.ms-excel":               "vnd.ms-excel",
		"video/x-matroska":                       "x-matroska",
		"application/" + strings.Repeat("x", 60): "other", // longer than a token: no key of its own
		"not a media type":                       "other",
		"text/html; charset=\"unterminated":      "other",
	} {
		if got := ContentKind(ct); got != want {
			t.Errorf("ContentKind(%q) = %q, want %q", ct, got, want)
		}
	}
}

func TestProtoName(t *testing.T) {
	for p, want := range map[string]string{"": "", "HTTP/1.0": "HTTP/1.0", "HTTP/1.1": "HTTP/1.1", "HTTP/2.0": "HTTP/2",
		"HTTP/2": "HTTP/2", "HTTP/3.0": "HTTP/3", "SPDY/3": "other", "HTTP/1.1\x00": "other"} {
		if got := ProtoName(p); got != want {
			t.Errorf("ProtoName(%q) = %q, want %q", p, got, want)
		}
	}
}

// The new tables count what answered and who asked, in the minutes and in
// the days alike; bytes by path are counted in bytes.
func TestAnswerTops(t *testing.T) {
	dir := t.TempDir()
	a := New(time.Hour, 8)
	base := time.Unix(1_700_000_000-1_700_000_000%60, 0)
	a.now = func() time.Time { return base.Add(30 * time.Second) }
	if err := a.OpenHistory(dir, nil); err != nil {
		t.Fatal(err)
	}
	firefox := "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:133.0) Gecko/20100101 Firefox/133.0"
	for range 3 {
		a.Add(Observation{Time: base, Action: "allow", Path: "/", Status: 200, ResponseBytes: 1000, UserAgent: firefox,
			Proto: "HTTP/2.0", ContentType: "text/html", CacheAsked: true, CacheStatus: "dynamic"})
	}
	a.Add(Observation{Time: base, Action: "allow", Path: "/app.js", Status: 200, ResponseBytes: 50, UserAgent: firefox,
		Proto: "HTTP/1.1", ContentType: "text/javascript", CacheAsked: true, Cached: true, CacheStatus: "hit"})
	a.Add(Observation{Time: base, Action: "block", Path: "/.env", Status: 403, Country: "NL", UserAgent: "curl/8.11.0\n",
		Proto: "HTTP/1.1", ContentType: "text/html"})
	a.Add(Observation{Time: base, Action: "allow", Path: "/gone", UserAgent: ""}) // no answer: no status, no type

	check := func(name string, top map[string][]KV) {
		t.Helper()
		want := map[string]map[string]uint64{
			StatusCodes:      {"200": 4, "403": 1},
			Protocols:        {"HTTP/2": 3, "HTTP/1.1": 2},
			ContentTypes:     {"html": 4, "js": 1},
			CacheStatuses:    {"dynamic": 3, "hit": 1},
			CachedPaths:      {"/app.js": 1},
			CachedTypes:      {"js": 1},
			PathBytes:        {"/": 3000, "/app.js": 50},
			Browsers:         {"Firefox": 4, "curl": 1, "none": 1},
			OSes:             {"Windows": 4, "other": 1, "none": 1},
			Devices:          {"desktop": 4, "other": 1, "none": 1},
			UserAgents:       {firefox: 4, "curl/8.11.0": 1, "none": 1},
			BlockedCountries: {"NL": 1},
		}
		for dim, w := range want {
			got := map[string]uint64{}
			for _, kv := range top[dim] {
				got[kv.Key] = kv.Count
			}
			if len(got) != len(w) {
				t.Errorf("%s %s: %v, want %v", name, dim, got, w)
				continue
			}
			for k, n := range w {
				if got[k] != n {
					t.Errorf("%s %s[%q] = %d, want %d", name, dim, k, got[k], n)
				}
			}
		}
	}
	check("minutes", a.Query(time.Hour, time.Minute, 10).Top)
	all, ok := a.QueryAll("", 10)
	if !ok {
		t.Fatal("no days")
	}
	check("days", all.Top)
}

// The weighted Space-Saving keeps its bound: a key that takes most of the
// bytes is never lost to many small ones.
func TestTopKWeighted(t *testing.T) {
	tk := topK{k: 4}
	tk.addN("/big", 1_000_000)
	for i := range 100 {
		tk.addN("/small-"+strings.Repeat("x", i%10)+string(rune('a'+i%26)), 10)
	}
	tk.addN("/none", 0) // nothing to count
	if len(tk.m) != 4 {
		t.Fatalf("%d keys, want 4", len(tk.m))
	}
	if tk.m["/big"] != 1_000_000 {
		t.Errorf("/big = %d", tk.m["/big"])
	}
	if _, ok := tk.m["/none"]; ok {
		t.Error("a key of 0 got a counter")
	}
}

// A key cut from a long string is a copy: the cut alone keeps the whole
// string alive as long as its key is counted.
func TestCutPathCopies(t *testing.T) {
	long := "/" + strings.Repeat("a", 64<<10)
	cut := cutPath(long)
	if len(cut) != maxPathLen {
		t.Fatalf("len %d", len(cut))
	}
	if unsafe.StringData(cut) == unsafe.StringData(long) {
		t.Error("the cut shares the long string's bytes")
	}
}
