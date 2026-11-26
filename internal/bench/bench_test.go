package bench

import (
	"os"
	"testing"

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
	for i := 0; i < b.N; i++ {
		r := &engine.Request{Method: "GET", Path: "/products/42", Query: "ref=home&utm_source=news%20letter",
			Proto: "HTTP/2.0", Host: "shop.example", ClientIP: "203.0.113.9",
			Headers: map[string]string{"user-agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/141.0.0.0 Safari/537.36",
				"accept": "text/html", "accept-language": "en-US", "host": "shop.example", "referer": "https://shop.example/"}}
		classify.Apply(r, nil)
		rs.Evaluate(r)
	}
}
