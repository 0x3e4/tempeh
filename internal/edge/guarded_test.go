package edge

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/0x3e4/tempeh/internal/config"
)

// A route or backend in tempeh.yaml with guarded: true (what the dashboard
// writes) reaches neither this host's loopback nor tempeh's own ports,
// as a route kept in the data directory; upstream_allow lets one address
// through, applied on reload; a route without guarded may still go there.
func TestGuardedRoutesInFile(t *testing.T) {
	local := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "local service") }))
	defer local.Close()
	u, _ := url.Parse(local.URL)
	extra := "backends:\n" +
		"  app: {upstream: " + local.URL + ", guarded: true}\n" +
		"routes:\n" +
		"  guarded.example.net: {upstream: " + local.URL + ", guarded: true}\n" +
		"  backend.example.net: {backend: app}\n" +
		"  open.example.net: {upstream: " + local.URL + "}\n"
	h := newHarness(t, extra)
	ask := func(host string) (int, string) {
		t.Helper()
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
	for _, host := range []string{"guarded.example.net", "backend.example.net"} {
		if code, body := ask(host); code != http.StatusBadGateway || strings.Contains(body, "local service") {
			t.Errorf("%s: %d %q", host, code, body)
		}
	}
	if code, body := ask("open.example.net"); code != 200 || !strings.Contains(body, "local service") {
		t.Errorf("a route written by hand: %d %q", code, body)
	}

	// A reload with upstream_allow naming the address.
	f := filepath.Join(t.TempDir(), "tempeh.yaml")
	body := "upstream: " + h.upstream.URL + "\n" +
		"events: {path: \"\"}\n" +
		"policies: [../../policies]\n" +
		extra +
		"upstream_allow: [\"" + u.Host + "\"]\n"
	if err := os.WriteFile(f, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	loaded, err := config.Load(f)
	if err != nil {
		t.Fatal(err)
	}
	h.srv.SetLimits(loaded)
	for _, host := range []string{"guarded.example.net", "backend.example.net"} {
		if code, body := ask(host); code != 200 || !strings.Contains(body, "local service") {
			t.Errorf("%s with upstream_allow: %d %q", host, code, body)
		}
	}
}

// A route with a name of its own keeps its sticky cookie when routes come
// before it; one without keeps the name it always had, by its place.
func TestRouteCookieByName(t *testing.T) {
	sum := sha256.Sum256(fmt.Appendf(nil, "%s\x00%d", "shop.example.com", 0)) // as routeCookie named it before
	if routeCookie("shop.example.com", "0") != "tempeh_srv_"+hex.EncodeToString(sum[:4]) {
		t.Error("an unnamed route's cookie changed")
	}
	if routeCookie("shop.example.com", "name api") == routeCookie("shop.example.com", "0") {
		t.Error("a name and a place give the same cookie")
	}
}

// A sni_from_host transport lets go of its idle connections too.
func TestCloseIdleThroughSiteNames(t *testing.T) {
	inner := &countIdle{}
	siteNames{next: inner}.CloseIdleConnections()
	if inner.n != 1 {
		t.Error("siteNames hid CloseIdleConnections")
	}
}

type countIdle struct{ n int }

func (c *countIdle) RoundTrip(*http.Request) (*http.Response, error) { return nil, nil }
func (c *countIdle) CloseIdleConnections()                           { c.n++ }

// tempeh's own ports stay closed to an upstream_allow address or network;
// only an entry with that very address and port opens one.
func TestAllowKeepsOwnPorts(t *testing.T) {
	local := netip.MustParseAddr("127.0.0.1") // an address of this host
	for _, c := range []struct {
		allow []string
		ok    bool
	}{
		{nil, false},
		{[]string{"127.0.0.1"}, false},
		{[]string{"127.0.0.0/8"}, false},
		{[]string{"127.0.0.1:9100"}, true},
	} {
		allow, err := parseAllowForTest(c.allow)
		if err != nil {
			t.Fatal(err)
		}
		err = routeDialControl([]string{"9100"}, func() config.Allow { return allow })("tcp", netip.AddrPortFrom(local, 9100).String(), nil)
		if (err == nil) != c.ok {
			t.Errorf("%v: %v", c.allow, err)
		}
	}
	// An address that is no own port opens to an address or a network.
	allow, _ := parseAllowForTest([]string{"127.0.0.0/8"})
	if err := routeDialControl([]string{"9100"}, func() config.Allow { return allow })("tcp", "127.0.0.1:3000", nil); err != nil {
		t.Errorf("an allowed network: %v", err)
	}
}

func parseAllowForTest(list []string) (config.Allow, error) {
	f := filepath.Join(os.TempDir(), fmt.Sprintf("tempeh-allow-%d.yaml", os.Getpid()))
	defer os.Remove(f)
	body := "upstream: http://127.0.0.1:1\nevents: {path: \"\"}\npolicies: []\nupstream_allow: ["
	for i, s := range list {
		if i > 0 {
			body += ", "
		}
		body += "\"" + s + "\""
	}
	if err := os.WriteFile(f, []byte(body+"]\n"), 0o644); err != nil {
		return config.Allow{}, err
	}
	c, err := config.Load(f)
	if err != nil {
		return config.Allow{}, err
	}
	return c.UpstreamAllowed(), nil
}

// Two routes of a host with the same settings share one upstream from the
// first build on.
func TestSameSettingsShareUpstream(t *testing.T) {
	h := newHarness(t, "routes:\n  two.example.net:\n    - {path: /a, upstream: http://192.0.2.1:8080}\n    - {path: /b, upstream: http://192.0.2.1:8080}\n")
	rt := h.srv.routes()
	if l := rt.m["two.example.net"]; len(l) != 2 || l[0].up != l[1].up {
		t.Fatal("two routes of the same settings got two upstreams")
	}
}
