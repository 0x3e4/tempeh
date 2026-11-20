package edge

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"github.com/0x3e4/tempeh/internal/report"
)

// An enforced block by a rule that says what the attack was goes to the
// reporter; a cross-site request, a trusted proxy's address and a private
// one do not.
func TestReportsFromTheEdge(t *testing.T) {
	h := newHarness(t, "trusted_proxies: [127.0.0.1, 198.51.100.50]\n")
	asked := make(chan netip.Addr, 8)
	check := func(_ context.Context, a netip.Addr) (string, error) { asked <- a; return "", nil }
	h.srv.Reporter = report.New(report.Options{Enabled: true, DryRun: true, DailyLimit: 10}, nil, check, nil, nil)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go h.srv.Reporter.Run(ctx)

	for _, hd := range []map[string]string{
		{"X-Forwarded-For": "203.0.113.40", "Sec-Fetch-Site": "cross-site"},  // a victim's browser, sent from elsewhere
		{"X-Forwarded-For": "203.0.113.42", "Sec-Fetch-Site": "none"},        // a link opened from a mail or chat app
		{"X-Forwarded-For": "203.0.113.43", "Sec-Fetch-Site": "same-origin"}, // an image on a forum of the site
		{"X-Forwarded-For": "198.51.100.50"},                                 // the proxy itself
		{"X-Forwarded-For": "10.0.0.5"},                                      // never escalated
	} {
		if _, ev := h.get("/.env", hd); ev.Decision.Action != "block" {
			t.Fatalf("%v: %s", hd, ev.Decision.Action)
		}
	}
	if _, ev := h.get("/.env", map[string]string{"X-Forwarded-For": "203.0.113.41"}); ev.Decision.Action != "block" {
		t.Fatalf("probe: %s", ev.Decision.Action)
	}
	select {
	case a := <-asked:
		if a.String() != "203.0.113.41" {
			t.Fatalf("checked %s first", a)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("the block was not handed to the reporter")
	}
	time.Sleep(200 * time.Millisecond)
	if len(asked) != 0 {
		t.Errorf("another address was handed on: %v", <-asked)
	}
	for range 100 {
		if st := h.srv.Reporter.Status(); len(st.Recent) == 1 {
			if o := st.Recent[0]; o.Result != "dry_run" || o.Rule != "sensitive-files" {
				t.Fatalf("outcome %+v", o)
			}
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("no outcome: %+v", h.srv.Reporter.Status())
}
