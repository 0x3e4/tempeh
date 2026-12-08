package api

import (
	"net/http/httptest"
	"testing"
)

// A restore of what decides how a host's upstream is reached needs the
// dashboard's host confirmed: upstream_post_quantum: require cuts it off
// from a classical upstream as surely as another address does.
func TestGuardedHostRoutingSections(t *testing.T) {
	r := httptest.NewRequest("POST", "/api/backups/restore", nil)
	r.Host = "dash.example.com:8443"
	for _, key := range []string{"routes", "upstream_tls_verify", "upstream_post_quantum"} {
		if h := guardedHost(r, []ConfigOp{{Set: []string{key}}}); h != "dash.example.com" {
			t.Errorf("%s: %q", key, h)
		}
	}
	if h := guardedHost(r, []ConfigOp{{Set: []string{"limits"}}}); h != "" {
		t.Errorf("limits: %q", h)
	}
}
