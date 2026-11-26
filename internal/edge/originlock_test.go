package edge

import (
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"testing"

	"github.com/0x3e4/tempeh/internal/config"
)

// A host of origin_lock is reached only through a trusted proxy: what comes
// straight to tempeh is refused and held against no one; another host is
// not touched.
func TestOriginLock(t *testing.T) {
	h := newHarness(t, "trusted_proxies: [10.0.0.0/8]\nhosts: [shop.example.com, \"*.locked.example.com\", other.example.com]\norigin_lock: [shop.example.com, \"*.locked.example.com\"]\n")
	get := func(host string) (int, string) {
		t.Helper()
		req, _ := http.NewRequest("GET", h.front.URL+"/", nil)
		req.Host = host
		resp, ev := h.do(h.front.Client(), req)
		return resp.StatusCode, ev.Decision.Reason
	}
	before := h.hits.Load()
	for _, host := range []string{"shop.example.com", "a.locked.example.com", "SHOP.example.com:443", "shop.example.com."} {
		if code, reason := get(host); code != http.StatusForbidden || reason != ReasonOriginLock {
			t.Errorf("%s straight to tempeh: %d %q", host, code, reason)
		}
	}
	if h.hits.Load() != before {
		t.Error("a locked host reached the upstream")
	}
	if st, ok := h.srv.Tracker.Lookup(netip.MustParseAddr("127.0.0.1")); ok && st.Penalty > 0 {
		t.Errorf("held against the client: %v", st.Penalty)
	}
	if code, _ := get("other.example.com"); code != 200 {
		t.Errorf("a host not locked: %d", code)
	}
	// The site by its address, or a name not listed: not served at all.
	if code, _ := get("127.0.0.1"); code != http.StatusMisdirectedRequest {
		t.Errorf("by address: %d", code)
	}
}

// "*" locks every host: with any name served, a request round the proxy
// gets nowhere by asking for the site by another.
func TestOriginLockAll(t *testing.T) {
	h := newHarness(t, "trusted_proxies: [10.0.0.0/8]\norigin_lock: [\"*\"]\n")
	for _, host := range []string{"shop.example.com", "127.0.0.1", "made-up.example"} {
		req, _ := http.NewRequest("GET", h.front.URL+"/", nil)
		req.Host = host
		if resp, ev := h.do(h.front.Client(), req); resp.StatusCode != http.StatusForbidden || ev.Decision.Reason != ReasonOriginLock {
			t.Errorf("%s: %d %q", host, resp.StatusCode, ev.Decision.Reason)
		}
	}
}

// Through the proxy, a locked host is served, and the rules see which
// proxy it came through (req.proxy).
func TestOriginLockThroughProxy(t *testing.T) {
	h := newHarness(t, "trusted_proxies: [127.0.0.1]\nhosts: [shop.example.com]\norigin_lock: [shop.example.com]\n")
	req, _ := http.NewRequest("GET", h.front.URL+"/", nil)
	req.Host = "shop.example.com"
	req.Header.Set("X-Forwarded-For", "198.51.100.7")
	resp, ev := h.do(h.front.Client(), req)
	if resp.StatusCode != 200 || ev.Request.Proxy != "trusted" || ev.Request.ClientIP != "198.51.100.7" {
		t.Fatalf("%d proxy %q client %s", resp.StatusCode, ev.Request.Proxy, ev.Request.ClientIP)
	}
	if v := ev.Request.Activation()["req"].(map[string]any)["proxy"]; v != "trusted" {
		t.Errorf("req.proxy = %v", v)
	}
}

// Asked by a reverse proxy (auth), the proxy asking is trusted itself:
// what counts is the hop before it, the address it puts last in
// X-Forwarded-For.
func TestOriginLockAuth(t *testing.T) {
	h := newHarness(t, "auth: {enabled: true}\ntrusted_proxies: [127.0.0.1, cloudflare]\nhosts: [shop.example.com]\norigin_lock: [shop.example.com]\n")
	if resp, _ := h.ask(AuthPath, "GET", "/", browserHeaders); resp.StatusCode != http.StatusForbidden || h.last().Decision.Reason != ReasonOriginLock {
		t.Errorf("a visitor straight to the proxy: %d %q", resp.StatusCode, h.last().Decision.Reason)
	}
	through := map[string]string{"X-Forwarded-For": "203.0.113.7, 104.16.0.1"}
	for k, v := range browserHeaders {
		through[k] = v
	}
	if resp, _ := h.ask(AuthPath, "GET", "/", through); resp.StatusCode != http.StatusOK {
		t.Fatalf("through Cloudflare: %d %q", resp.StatusCode, h.last().Decision.Reason)
	}
	if ev := h.last(); ev.Request.Proxy != "cloudflare" || ev.Request.ClientIP != "203.0.113.7" {
		t.Errorf("proxy %q client %s", ev.Request.Proxy, ev.Request.ClientIP)
	}
}

// A reload takes up origin_lock, unless trusted_proxies changed with it:
// the ranges running are the old ones until the restart.
func TestOriginLockReload(t *testing.T) {
	h := newHarness(t, "trusted_proxies: [10.0.0.0/8]\n")
	get := func() int {
		req, _ := http.NewRequest("GET", h.front.URL+"/", nil)
		req.Host = "shop.example.com"
		resp, _ := h.do(h.front.Client(), req)
		return resp.StatusCode
	}
	reload := func(yaml string) {
		t.Helper()
		dir := t.TempDir()
		_ = os.WriteFile(filepath.Join(dir, "c.yaml"), []byte("upstream: "+h.upstream.URL+"\n"+yaml), 0o644)
		fresh, err := config.Load(filepath.Join(dir, "c.yaml"))
		if err != nil {
			t.Fatal(err)
		}
		h.srv.SetLimits(fresh)
	}
	if get() != 200 {
		t.Fatal("refused without a lock")
	}
	reload("trusted_proxies: [10.0.0.0/8]\norigin_lock: [\"*\"]\n")
	if get() != http.StatusForbidden {
		t.Error("the lock reloaded is not applied")
	}
	reload("trusted_proxies: [172.16.0.0/12]\nhosts: [shop.example.com]\norigin_lock: [shop.example.com]\n")
	if get() != http.StatusForbidden {
		t.Error("the lock in effect went with trusted_proxies changed")
	}
	reload("trusted_proxies: [10.0.0.0/8]\n")
	if get() != 200 {
		t.Error("the lock removed is still applied")
	}
}
