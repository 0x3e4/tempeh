package edge

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"reflect"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/0x3e4/tempeh/internal/engine"
	"github.com/0x3e4/tempeh/internal/intel"
	"github.com/0x3e4/tempeh/internal/lookup"
)

// A suspicious client is looked up at the services that are on, in the
// background; its next request carries what they said. A trusted proxy's
// own address is never sent anywhere.
func TestLookupsAfterSuspicion(t *testing.T) {
	var asked atomic.Int64
	svc := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked.Add(1)
		io.WriteString(w, `{"tags":["compromised"],"ports":[1080],"vulns":[]}`)
	}))
	defer svc.Close()
	h := newHarness(t, "trusted_proxies: [127.0.0.1, 198.51.100.50]\n")
	set := lookup.NewSet(nil, nil)
	set.Update(intel.MustBuiltIn(), func(id string) lookup.Options {
		return lookup.Options{Enabled: id == "internetdb", DailyLimit: 10, MinScore: 15, Cache: time.Hour, Endpoint: svc.URL}
	})
	h.srv.Lookups = set
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	set.Start(ctx)

	_, first := h.get("/", map[string]string{"X-Forwarded-For": "203.0.113.7"}) // no User-Agent: scored
	if first.Decision.Score < 15 || first.Request.Client.Lookups != nil {
		t.Fatalf("first: score %d, lookups %+v", first.Decision.Score, first.Request.Client.Lookups)
	}
	for range 300 {
		if set.Client("internetdb").Known(netip.MustParseAddr("203.0.113.7")) != nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	_, next := h.get("/", map[string]string{"User-Agent": browserUA, "Accept-Language": "en", "X-Forwarded-For": "203.0.113.7"})
	got := next.Request.Client.Lookups["internetdb"]
	if !got.Found || !reflect.DeepEqual(got.Values["tags"], []string{"compromised"}) {
		t.Fatalf("the next request: %+v", next.Request.Client.Lookups)
	}
	if !slices.ContainsFunc(next.Decision.Matches, func(m engine.Match) bool { return m.Rule == "internetdb-compromised" }) {
		t.Errorf("internetdb-compromised did not see it: %+v", next.Decision.Matches)
	}
	if len(next.Decision.Errors) > 0 {
		t.Errorf("rule errors: %v", next.Decision.Errors)
	}

	// A trusted proxy that forwards no X-Forwarded-For: its own address.
	before := asked.Load()
	h.get("/", map[string]string{"X-Forwarded-For": "198.51.100.50"})
	time.Sleep(1500 * time.Millisecond)
	if asked.Load() != before {
		t.Errorf("a trusted proxy's address was looked up")
	}
}
