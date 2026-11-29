package edge

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/0x3e4/tempeh/internal/state"
)

const proofSecret = "0123456789abcdef0123456789abcdef"

// proofHarness is tempeh behind your own proxy (127.0.0.1) behind
// Cloudflare: a visitor's X-Forwarded-For ends in a Cloudflare address.
func proofHarness(t *testing.T, require bool) *harness {
	t.Helper()
	secret := filepath.Join(t.TempDir(), "proof")
	os.WriteFile(secret, []byte(proofSecret+"\n"), 0o600)
	req := "false"
	if require {
		req = "true"
	}
	return newHarness(t, "trusted_proxies: [127.0.0.1, cloudflare]\norigin_lock: [\"*\"]\ngeoip: {header: CF-IPCountry}\n"+
		"proxy_proof: {cloudflare: {header: X-Origin-Proof, secret_file: "+secret+", require: "+req+"}}\n")
}

// viaCloudflare is a visitor's request as Cloudflare passes it on, with
// proof as given ("" for none).
func viaCloudflare(proof string) map[string]string {
	h := map[string]string{"X-Forwarded-For": "203.0.113.7, 104.16.0.1", "CF-IPCountry": "CH"}
	for k, v := range browserHeaders {
		h[k] = v
	}
	if proof != "" {
		h["X-Origin-Proof"] = proof
	}
	return h
}

// Without require, a named proxy's word is taken as before; what the
// proof said is counted, and the secret goes nowhere.
func TestProxyProofCounted(t *testing.T) {
	h := proofHarness(t, false)
	for _, c := range []struct{ proof, want string }{{"", ProofMissing}, {"guess", ProofWrong}, {proofSecret, ProofOK}} {
		resp, ev := h.get("/", viaCloudflare(c.proof))
		if resp.StatusCode != http.StatusOK || ev.Request.ClientIP != "203.0.113.7" || ev.Request.Proxy != "cloudflare" ||
			ev.Request.ProxyProof != c.want || ev.Request.Client.Country != "CH" {
			t.Fatalf("proof %q: %d %s %q %q %q", c.proof, resp.StatusCode, ev.Request.ClientIP, ev.Request.Proxy, ev.Request.ProxyProof, ev.Request.Client.Country)
		}
		if _, kept := ev.Request.Headers["x-origin-proof"]; kept || h.lastHdr.Get("X-Origin-Proof") != "" {
			t.Fatalf("proof %q: the header went on: %v %v", c.proof, ev.Request.Headers, h.lastHdr)
		}
	}
	st := h.srv.ProofStatus()
	if len(st) != 1 || st[0].OK != 1 || st[0].Missing != 1 || st[0].Wrong != 1 || !st[0].Armed || st[0].Header != "x-origin-proof" {
		t.Fatalf("%+v", st)
	}
}

// With require, once the proof was seen, a request without it is not
// taken as Cloudflare's: its client is the address it came from, its
// country Cloudflare's word no more, and origin_lock refuses it.
func TestProxyProofRequired(t *testing.T) {
	h := proofHarness(t, true)
	// Not seen yet: a proxy not set up must not turn every visitor into
	// Cloudflare's address, so the word is taken still.
	if resp, ev := h.get("/", viaCloudflare("")); resp.StatusCode != http.StatusOK || ev.Request.ClientIP != "203.0.113.7" {
		t.Fatalf("before the proof was seen: %d %s", resp.StatusCode, ev.Request.ClientIP)
	}
	if resp, ev := h.get("/", viaCloudflare(proofSecret)); resp.StatusCode != http.StatusOK || ev.Request.ClientIP != "203.0.113.7" ||
		ev.Request.Proxy != "cloudflare" {
		t.Fatalf("with the proof: %d %s %q", resp.StatusCode, ev.Request.ClientIP, ev.Request.Proxy)
	}
	for _, proof := range []string{"", "guess", proofSecret[:len(proofSecret)-1]} {
		resp, ev := h.get("/", viaCloudflare(proof))
		if resp.StatusCode != http.StatusForbidden || ev.Request.ClientIP != "104.16.0.1" || ev.Request.Proxy != "" ||
			ev.Request.Client.Country == "CH" {
			t.Fatalf("proof %q: %d %s %q %q", proof, resp.StatusCode, ev.Request.ClientIP, ev.Request.Proxy, ev.Request.Client.Country)
		}
	}
	// tempeh's own listeners (the dashboard, the MCP listener) take the
	// same client.
	r := httptest.NewRequest("GET", "/", nil)
	r.RemoteAddr = "127.0.0.1:1234"
	r.Header.Set("X-Forwarded-For", "203.0.113.7, 104.16.0.1")
	if client, _ := h.srv.Forwarded(r); client.String() != "104.16.0.1" {
		t.Fatalf("Forwarded without the proof: %s", client)
	}
	r.Header.Set("X-Origin-Proof", proofSecret)
	if client, _ := h.srv.Forwarded(r); client.String() != "203.0.113.7" {
		t.Fatalf("Forwarded with the proof: %s", client)
	}
	// One secret in the file here; config tests read two.
	if p, _ := h.srv.cfg.Proof("cloudflare"); len(p.Secrets) != 1 {
		t.Fatalf("%+v", p)
	}
}

// Only your own proxy asks about a visitor (forward auth), never an
// address of a named proxy's ranges: anyone can connect from those.
func TestAskedByNamedProxyRefused(t *testing.T) {
	h := newHarness(t, "trusted_proxies: [127.0.0.1, cloudflare]\n")
	for addr, want := range map[string]bool{"104.16.0.1:443": false, "127.0.0.1:443": true} {
		r := httptest.NewRequest("GET", AuthPath, nil)
		r.RemoteAddr = addr
		r.Header.Set("X-Forwarded-Method", "GET")
		r.Header.Set("X-Forwarded-Uri", "/")
		r.Header.Set("X-Forwarded-Host", "shop.example.com")
		w := httptest.NewRecorder()
		got := h.srv.askedByProxy(w, r) != nil
		if got != want || !want && !strings.Contains(w.Body.String(), "not a range named there") {
			t.Fatalf("%s: asked %v, want %v: %d %s", addr, got, want, w.Code, w.Body.String())
		}
	}
}

// armed is a harness whose worker has seen the proof.
func armed(t *testing.T) *harness {
	t.Helper()
	h := proofHarness(t, true)
	if resp, _ := h.get("/", viaCloudflare(proofSecret)); resp.StatusCode != http.StatusOK || !h.srv.proofs["cloudflare"].armed.Load() {
		t.Fatalf("not armed: %d", resp.StatusCode)
	}
	return h
}

// Regression: with the proof, every address of Cloudflare's ranges in
// X-Forwarded-For was skipped, so one a Worker wrote before its own
// (2a06:98c0::/29) chose the client. Cloudflare vouches for one hop.
func TestProxyProofOneNamedHop(t *testing.T) {
	h := armed(t)
	for _, c := range []struct{ remote, xff, want string }{
		{"104.16.0.1:443", "9.9.9.9, 2a06:98c0:3600::103", "2a06:98c0:3600::103"},
		{"127.0.0.1:1", "9.9.9.9, 2a06:98c0:3600::103, 104.16.0.1", "2a06:98c0:3600::103"},
		{"127.0.0.1:1", "9.9.9.9, ::ffff:104.16.0.9, 104.16.0.1", "104.16.0.9"},
		{"127.0.0.1:1", "9.9.9.9, 104.16.0.1", "9.9.9.9"},
	} {
		r := httptest.NewRequest("GET", "/", nil)
		r.RemoteAddr = c.remote
		r.Header.Set("X-Forwarded-For", c.xff)
		r.Header.Set("X-Origin-Proof", proofSecret)
		if v := h.srv.via(r, peerAddr(r.RemoteAddr)); v.client.String() != c.want || v.proxy != "cloudflare" || v.proof != ProofOK {
			t.Errorf("%s %q: %s %q %q", c.remote, c.xff, v.client, v.proxy, v.proof)
		}
	}
}

// Regression: without the required proof, the upstream still got the
// sender's own CF-Connecting-IP, True-Client-IP, country and chain.
func TestProxyProofUnprovenUpstream(t *testing.T) {
	h := armed(t)
	hdr := viaCloudflare("")
	hdr["CF-Connecting-IP"], hdr["True-Client-IP"] = "198.51.100.77", "198.51.100.78"
	if resp, ev := h.get("/", hdr); resp.StatusCode != http.StatusForbidden || ev.Request.ClientIP != "104.16.0.1" {
		t.Fatalf("%d %s", resp.StatusCode, ev.Request.ClientIP)
	}
	h.srv.limits.Load().originLock = nil // let it through, to see what the upstream gets
	h.get("/", hdr)
	got := h.lastHdr
	if got.Get("Cf-Connecting-Ip") != "" || got.Get("True-Client-Ip") != "" || got.Get("Cf-Ipcountry") != "" ||
		got.Get("X-Forwarded-For") != "104.16.0.1, 127.0.0.1" || got.Get("X-Real-Ip") != "104.16.0.1" {
		t.Fatalf("the upstream got %v", got)
	}
	// With the proof, the visitor's.
	h.get("/", viaCloudflare(proofSecret))
	if got := h.lastHdr; got.Get("X-Real-Ip") != "203.0.113.7" || got.Get("Cf-Ipcountry") != "CH" {
		t.Fatalf("with the proof the upstream got %v", got)
	}
}

// Regression: an unproven sender straight from a Cloudflare address put
// that address on the kernel blocklist, and with it your visitors who
// come through it.
func TestProxyProofNoKernelEscalation(t *testing.T) {
	secret := filepath.Join(t.TempDir(), "proof")
	os.WriteFile(secret, []byte(proofSecret+"\n"), 0o600)
	h := newHarness(t, "trusted_proxies: [127.0.0.1, cloudflare]\nkernel: {escalate_penalty: 1, escalate_ttl: 5m}\n"+
		"proxy_proof: {cloudflare: {header: X-Origin-Proof, secret_file: "+secret+", require: true}}\n")
	h.srv.Blocklist = state.NewBlocklist(10)
	r := httptest.NewRequest("GET", "/", nil)
	r.RemoteAddr = "127.0.0.1:1"
	r.Header.Set("X-Forwarded-For", "203.0.113.7, 104.16.0.1")
	r.Header.Set("X-Origin-Proof", proofSecret)
	h.srv.Forwarded(r) // the dashboard's listener arms it as well
	if !h.srv.proofs["cloudflare"].armed.Load() {
		t.Fatal("Forwarded did not arm")
	}
	for range 20 {
		r := httptest.NewRequest("GET", "/.env", nil)
		r.RemoteAddr = "104.16.0.1:443"
		r.Header.Set("X-Forwarded-For", "203.0.113.7")
		h.srv.ServeHTTP(httptest.NewRecorder(), r)
	}
	if _, entries, _ := h.srv.Blocklist.Snapshot(); len(entries) != 0 {
		t.Fatalf("blocklist %+v", entries)
	}
}
