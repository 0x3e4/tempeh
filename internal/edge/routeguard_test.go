package edge

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/0x3e4/tempeh/internal/state"
)

// A route added at runtime reaches neither tempeh itself nor the cloud's
// instance metadata, whatever its name resolves to; one in tempeh.yaml may.
func TestRuntimeRoutesRefuse(t *testing.T) {
	local := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "local service") }))
	defer local.Close()
	h := newHarness(t, "")
	ask := func(host string) (int, string) {
		req, _ := http.NewRequest("GET", h.front.URL+"/", nil)
		req.Host = host
		for k, v := range browserHeaders {
			req.Header.Set(k, v)
		}
		resp, err := h.front.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}
	// "localhost" is a name: the address is only known when it is dialed.
	for _, up := range []string{local.URL, strings.Replace(local.URL, "127.0.0.1", "localhost", 1)} {
		h.srv.Routes.Set(state.RouteEntry{Host: "pub.example.net", Upstream: up, Added: time.Now()})
		if code, body := ask("pub.example.net"); code != http.StatusBadGateway || strings.Contains(body, "local service") {
			t.Errorf("%s: %d %q", up, code, body)
		}
	}

	for addr, refused := range map[string]bool{
		"127.0.0.1": true, "::1": true, "169.254.169.254": true, "fe80::1": true, "fd00:ec2::254": true,
		"100.100.100.200": true, "0.0.0.0": true, "224.0.0.1": true, "::ffff:169.254.169.254": true,
		"10.0.0.5": false, "192.168.1.20": false, "203.0.113.7": false, "2001:db8::1": false,
	} {
		if got := RefusedRouteAddr(netip.MustParseAddr(addr)) != ""; got != refused {
			t.Errorf("RefusedRouteAddr(%s) = %v", addr, got)
		}
	}
	if err := routeDialControl([]string{"9100"}, nil)("tcp", "10.0.0.5:9100", nil); err != nil {
		t.Errorf("a port of tempeh's on another host: %v", err)
	}
}
