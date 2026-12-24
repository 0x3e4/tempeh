package bench

import (
	"net/http"
	"os"
	"strings"
	"testing"

	"github.com/0x3e4/tempeh/internal/body"
	"github.com/0x3e4/tempeh/internal/classify"
	"github.com/0x3e4/tempeh/internal/config"
	"github.com/0x3e4/tempeh/internal/engine"
)

// BenchmarkEvaluate measures one request through the default policies and
// all Sigma rules under rules/sigma (run `tempeh sigma sync` first).
func BenchmarkEvaluate(b *testing.B) {
	cfg := config.Default()
	cfg.Policies = []string{"../../policies"}
	cfg.Sigma.Paths = []string{"../../rules/sigma"}
	if _, err := os.Stat("../../rules/sigma/sigmahq"); err != nil {
		b.Log("SigmaHQ rules not synced; local rules only")
	}
	rs, d := cfg.BuildRules(nil, nil)
	b.Logf("%d policies, %d sigma rules", d.Policies, len(d.Sigma.Loaded))
	b.ReportAllocs()
	for b.Loop() { // not timing the build above, and building once
		r := &engine.Request{Method: "GET", Path: "/products/42", Query: "ref=home&utm_source=news%20letter",
			Proto: "HTTP/2.0", Host: "shop.example", ClientIP: "203.0.113.9",
			Headers: map[string]string{"user-agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/141.0.0.0 Safari/537.36",
				"accept": "text/html", "accept-language": "en-US", "host": "shop.example", "referer": "https://shop.example/"}}
		classify.Apply(r, nil)
		rs.Evaluate(r)
	}
}

// BenchmarkBodyValues measures what looking at a body's values adds to
// inspecting it: an ordinary form, and 64 KiB made to cost the most.
func BenchmarkBodyValues(b *testing.B) {
	lim := body.DefaultLimits()
	lim.MaxFields = 0
	if err := lim.Prepare(); err != nil {
		b.Fatal(err)
	}
	h := http.Header{"Content-Type": {"application/x-www-form-urlencoded"}}
	for _, c := range []struct{ name, body string }{
		{"ordinary", "name=Ada+Lovelace&mail=ada%40example.com&city=London&message=I%27d+like+to+order+two+of+these%2C+please.&csrf=6f1e0c5a-6a0e-4c5e-9d58-0c3b5b0f7f11"},
		{"64KiB of prose", "text=" + strings.Repeat("the+quick+brown+fox+and+a+lazy+dog,+", 64<<10/36)},
		{"64KiB of quotes", strings.Repeat("a='&", 16<<10)},
		{"64KiB of tags", strings.Repeat("a="+strings.Repeat("<a+", 1300)+"&", 16)},
		{"64KiB of parentheses", strings.Repeat("a="+strings.Repeat("(", 4<<10-3)+"&", 16)},
	} {
		for _, values := range []bool{false, true} {
			name := c.name + "/shape"
			if values {
				name = c.name + "/values"
			}
			b.Run(name, func(b *testing.B) {
				b.ReportAllocs()
				for b.Loop() {
					in := body.NewInspector(h, int64(len(c.body)), &lim)
					if values {
						in.CheckValues()
					}
					in.Write([]byte(c.body))
					in.Close()
				}
			})
		}
	}
}
