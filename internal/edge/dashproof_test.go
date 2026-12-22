package edge

import (
	"strings"
	"testing"

	"github.com/0x3e4/tempeh/internal/config"
)

// The dashboard's host may go through the edge, and the login proxy's
// secret with it: it reaches the dashboard, and no decision keeps it, also
// under a header of one's own and with the proof turned on by a reload.
func TestDashboardProofNotKept(t *testing.T) {
	h := newHarness(t, "")
	get := func(header string) (kept, sent string) {
		t.Helper()
		_, ev := h.get("/", map[string]string{header: "0123456789abcdef"})
		return ev.Request.Headers[strings.ToLower(header)], h.lastHdr.Get(header)
	}
	if kept, sent := get("X-Dashboard-Proof"); kept != "[redacted]" || sent != "0123456789abcdef" {
		t.Fatalf("before tempeh knows of it: kept %q, sent %q", kept, sent)
	}
	if kept, _ := get("X-Mine"); kept != "0123456789abcdef" {
		t.Fatalf("any header: %q", kept)
	}
	fresh := *h.cfg
	fresh.Dashboard.ProxyProof = config.DashboardProof{Header: "x-mine", SecretFile: "s"}
	h.srv.SetLimits(&fresh)
	if kept, sent := get("X-Mine"); kept != "[redacted]" || sent != "0123456789abcdef" {
		t.Fatalf("after the reload: kept %q, sent %q", kept, sent)
	}
}
