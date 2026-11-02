package classify

import (
	"testing"

	"github.com/0x3e4/tempeh/internal/engine"
)

func TestScore(t *testing.T) {
	chrome := "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/141.0.0.0 Safari/537.36"
	req := func(ua string, extra map[string]string, set func(*engine.ClientInfo)) *engine.Request {
		r := &engine.Request{Headers: map[string]string{"user-agent": ua}}
		for k, v := range extra {
			r.Headers[k] = v
		}
		Apply(r, nil)
		if set != nil {
			set(&r.Client)
		}
		return r
	}
	lang := map[string]string{"accept-language": "de-AT,de;q=0.9"}
	cases := []struct {
		name    string
		r       *engine.Request
		cleared bool
		want    int
	}{
		{"a declared bot", req("Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)", nil, nil), false, 100},
		{"a tool", req("curl/8.10.1", nil, nil), false, 100},
		{"no user-agent", req("", nil, nil), false, 95},
		{"something else", req("SomethingElse/1.0", nil, nil), false, 70},
		{"a browser", req(chrome, lang, nil), false, 10},
		{"a browser that came back", req(chrome, lang, func(c *engine.ClientInfo) { c.Returning = true }), true, 0},
		{"a browser without a language", req(chrome, nil, nil), false, 25},
		{"a browser whose handshake is not", req(chrome, lang, func(c *engine.ClientInfo) { c.UATLSMismatch = true }), false, 55},
		{"a busy browser in a data centre", req(chrome, lang, func(c *engine.ClientInfo) {
			c.Hosting, c.Rate1m, c.DistinctPaths1m = true, 500, 200
		}), false, 60},
		{"everything wrong", req(chrome, nil, func(c *engine.ClientInfo) {
			c.UATLSMismatch, c.UAOSMismatch, c.BrowserGaps, c.Hosting = true, true, []string{GapSecFetch, GapBrotli, GapClientHints}, true
		}), false, 100},
	}
	for _, c := range cases {
		if got := Score(c.r, c.cleared); got != c.want {
			t.Errorf("%s: %d, want %d", c.name, got, c.want)
		}
	}
	for score, band := range map[int]string{0: "0-19", 19: "0-19", 20: "20-39", 59: "40-59", 79: "60-79", 80: "80-100", 100: "80-100"} {
		if got := ScoreBand(score); got != band {
			t.Errorf("band of %d: %s", score, got)
		}
	}
}

func TestCatalog(t *testing.T) {
	seen := map[string]bool{}
	for _, b := range Catalog() {
		if seen[b.Name] || b.Category == "" {
			t.Errorf("%+v", b)
		}
		seen[b.Name] = true
	}
	if !seen["GPTBot"] || !seen["Googlebot"] {
		t.Error("catalog lacks known bots")
	}
}
