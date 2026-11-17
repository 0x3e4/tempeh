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

// A client tempeh blocked is looked up in the background, never on its
// request; its next request carries what GreyNoise said, and the shipped
// rule sees it. A client let through quietly is not looked up.
func TestGreyNoiseAfterSuspicion(t *testing.T) {
	var asked atomic.Int64
	gn := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked.Add(1)
		w.Write([]byte(`{"noise":true,"riot":false,"classification":"malicious","name":"unknown"}`))
	}))
	defer gn.Close()
	h := newHarness(t, "trusted_proxies: [127.0.0.1]\n")
	h.srv.GreyNoise = greynoise.New(greynoise.Options{Enabled: true, DailyLimit: 10, MinScore: 30, Cache: time.Hour, Endpoint: gn.URL + "/"}, nil, nil)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go h.srv.GreyNoise.Run(ctx)

	first := h.probe("203.0.113.7") // what the default rules block
	if first.Decision.Action != engine.ActionBlock || first.Request.Client.GreyNoise != nil {
		t.Fatalf("first request: %s, greynoise %+v", first.Decision.Action, first.Request.Client.GreyNoise)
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
	time.Sleep(1500 * time.Millisecond) // a lookup would be due by now
	if asked.Load() != 1 {
		t.Errorf("%d lookups: a quiet client was looked up", asked.Load())
	}
}
