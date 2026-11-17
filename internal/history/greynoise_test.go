package history

import (
	"testing"

	"github.com/0x3e4/tempeh/internal/search"
)

// An older decision read back from what log shipping sent keeps GreyNoise's
// answer, so a search by it finds the decision there too: with the values
// as JSON (Loki, OpenSearch) and as strings (Graylog).
func TestGreyNoiseReadBack(t *testing.T) {
	for _, r := range []row{
		{"request_id": "r1", "action": "block", "greynoise": "malicious", "greynoise_noise": true, "greynoise_riot": false, "greynoise_name": "Example Scanner"},
		{"request_id": "r1", "action": "block", "greynoise": "malicious", "greynoise_noise": "true", "greynoise_riot": "false", "greynoise_name": "Example Scanner"},
	} {
		ev := r.event("loki", "time", nil)
		g := ev.Request.Client.GreyNoise
		if g == nil || !g.Seen || g.Classification != "malicious" || !g.Noise || g.RIOT || g.Name != "Example Scanner" {
			t.Fatalf("greynoise %+v from %v", g, r)
		}
		for _, q := range []string{"greynoise:malicious", "greynoise_noise:true", "greynoise_riot:false", "greynoise_name:*scanner*"} {
			p, err := search.Parse(q)
			if err != nil || !p.Match(&ev) {
				t.Errorf("%s does not find it: %v", q, err)
			}
		}
	}
	notSeen := row{"request_id": "r2", "action": "block", "greynoise": "not_seen"}.event("loki", "time", nil)
	if g := notSeen.Request.Client.GreyNoise; g == nil || g.Seen || g.Classification != "" {
		t.Fatalf("not seen %+v", g)
	}
	if none := (row{"request_id": "r3", "action": "block"}).event("loki", "time", nil); none.Request.Client.GreyNoise != nil {
		t.Fatal("GreyNoise on a decision without it")
	}
}
