package edge

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/0x3e4/tempeh/internal/engine"
	"github.com/0x3e4/tempeh/internal/greynoise"
)

// A suspicious client is looked up in the background, never on its request;
// its next request carries what GreyNoise said, and the shipped rule sees
// it. A client let through quietly is not looked up, nor one a rule blocks
// outright: the answer would change nothing.
func TestGreyNoiseAfterSuspicion(t *testing.T) {
	var asked atomic.Int64
	gn := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked.Add(1)
		w.Write([]byte(`{"noise":true,"riot":false,"classification":"malicious","name":"unknown"}`))
	}))
	defer gn.Close()
	h := newHarness(t, "trusted_proxies: [127.0.0.1]\n")
	h.srv.GreyNoise = greynoise.New(greynoise.Options{Enabled: true, DailyLimit: 10, MinScore: 15, Cache: time.Hour, Endpoint: gn.URL + "/"}, nil, nil)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go h.srv.GreyNoise.Run(ctx)

	_, first := h.get("/", map[string]string{"X-Forwarded-For": "203.0.113.7"}) // no User-Agent: scored, not blocked outright
	if first.Decision.Score < 15 || first.Request.Client.GreyNoise != nil {
		t.Fatalf("first request: %s score %d, greynoise %+v", first.Decision.Action, first.Decision.Score, first.Request.Client.GreyNoise)
	}
	for range 300 {
		if h.srv.GreyNoise.Known(netip.MustParseAddr("203.0.113.7")) != nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	_, next := h.get("/", map[string]string{"User-Agent": browserUA, "Accept-Language": "en", "X-Forwarded-For": "203.0.113.7"})
	g := next.Request.Client.GreyNoise
	if g == nil || g.Classification != "malicious" || !g.Seen {
		t.Fatalf("the next request: %+v", g)
	}
	if !slices.ContainsFunc(next.Decision.Matches, func(m engine.Match) bool { return m.Rule == "greynoise-malicious" }) {
		t.Errorf("greynoise-malicious did not see it: %+v", next.Decision.Matches)
	}

	h.get("/", map[string]string{"User-Agent": browserUA, "Accept-Language": "en", "X-Forwarded-For": "198.51.100.4"})
	if ev := h.probe("192.0.2.80"); ev.Decision.Action != engine.ActionBlock { // sensitive-files blocks it outright
		t.Fatalf("probe: %s", ev.Decision.Action)
	}
	time.Sleep(1500 * time.Millisecond) // a lookup would be due by now
	if asked.Load() != 1 {
		t.Errorf("%d lookups: a quiet or an outright blocked client was looked up", asked.Load())
	}
	if st := h.srv.GreyNoise.Status(); st.Skipped == 0 {
		t.Errorf("the outright block was not counted as spared: %+v", st)
	}
}
