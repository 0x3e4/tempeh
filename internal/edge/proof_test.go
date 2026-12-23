package edge

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/0x3e4/tempeh/internal/events"
	"github.com/0x3e4/tempeh/internal/privacy"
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
	// A wrong proof is not a proxy not set up yet: never taken, seen or
	// not (a cluster host with a secret of its own would never arm).
	for _, proof := range []string{"guess", proofSecret[:len(proofSecret)-1]} {
		resp, ev := h.get("/", viaCloudflare(proof))
		if resp.StatusCode != http.StatusForbidden || ev.Request.ClientIP != "104.16.0.1" || ev.Request.Proxy != "" ||
			ev.Request.ProxyProof != ProofWrong || ev.Request.Client.Country == "CH" {
			t.Fatalf("wrong proof %q before it was seen: %d %s %q %q", proof, resp.StatusCode, ev.Request.ClientIP, ev.Request.Proxy, ev.Request.ProxyProof)
		}
	}
	r0 := httptest.NewRequest("GET", "/", nil)
	r0.RemoteAddr = "127.0.0.1:1234"
	r0.Header.Set("X-Forwarded-For", "203.0.113.7, 104.16.0.1")
	r0.Header.Set("X-Origin-Proof", "guess")
	if client, _ := h.srv.Forwarded(r0); client.String() != "104.16.0.1" {
		t.Fatalf("Forwarded with a wrong proof, before it was seen: %s", client)
	}
	if h.srv.proofs["cloudflare"].armed.Load() {
		t.Fatal("armed by a wrong proof")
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

// keptHarness is proofHarness with require, keeping the proofs seen in
// file, as every worker on a data directory does.
func keptHarness(t *testing.T, file string) (*harness, *state.ProofsSeen) {
	t.Helper()
	return keptHarnessWith(t, file, true)
}

func keptHarnessWith(t *testing.T, file string, require bool) (*harness, *state.ProofsSeen) {
	t.Helper()
	h := proofHarness(t, require)
	ps, err := state.NewProofsSeen(file)
	if err != nil {
		t.Fatal(err)
	}
	h.srv.KeepProofs(ps)
	return h, ps
}

// waitKept waits for the proof of cloudflare to be kept in ps.
func waitKept(t *testing.T, ps *state.ProofsSeen) {
	t.Helper()
	for range 200 {
		if _, ok := ps.Seen("cloudflare", "x-origin-proof"); ok {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("the proof seen was not kept")
}

// A proof one worker saw is required from the start on another, or the
// same restarted: the grace for a proxy not set up yet came back with
// every restart, and the proxy's other customers could name any client
// until the first proven request. Forgotten, it holds on no worker again
// until one sees it.
func TestProxyProofKept(t *testing.T) {
	file := filepath.Join(t.TempDir(), "proofs-seen.json")
	h1, ps1 := keptHarness(t, file)
	if resp, _ := h1.get("/", viaCloudflare(proofSecret)); resp.StatusCode != http.StatusOK {
		t.Fatalf("with the proof: %d", resp.StatusCode)
	}
	waitKept(t, ps1)
	h2, ps2 := keptHarness(t, file) // started after: has not seen the proof itself
	if resp, ev := h2.get("/", viaCloudflare("")); resp.StatusCode != http.StatusForbidden || ev.Request.ClientIP != "104.16.0.1" {
		t.Fatalf("restarted, without the proof: %d %s", resp.StatusCode, ev.Request.ClientIP)
	}
	if st := h2.srv.ProofStatus(); len(st) != 1 || !st[0].Armed || st[0].SeenSince.IsZero() {
		t.Fatalf("status: %+v", st)
	}
	// tempeh's own listeners take it too.
	r := httptest.NewRequest("GET", "/", nil)
	r.RemoteAddr = "127.0.0.1:1234"
	r.Header.Set("X-Forwarded-For", "203.0.113.7, 104.16.0.1")
	if client, _ := h2.srv.Forwarded(r); client.String() != "104.16.0.1" {
		t.Fatalf("Forwarded without the proof, restarted: %s", client)
	}

	// It sees the proof itself too, kept by the other already: forgotten,
	// it holds it no more either.
	if resp, _ := h2.get("/", viaCloudflare(proofSecret)); resp.StatusCode != http.StatusOK {
		t.Fatalf("restarted, with the proof: %d", resp.StatusCode)
	}

	time.Sleep(10 * time.Millisecond) // the file's change must show in its time
	if found, err := ps2.Forget("cloudflare"); !found || err != nil {
		t.Fatalf("forget: %v %v", found, err)
	}
	if resp, ev := h2.get("/", viaCloudflare("")); resp.StatusCode != http.StatusOK || ev.Request.ClientIP != "203.0.113.7" {
		t.Fatalf("forgotten here, without the proof: %d %s", resp.StatusCode, ev.Request.ClientIP)
	}
	// The worker that saw it holds it until it reads the table again.
	if err := ps1.Refresh(); err != nil {
		t.Fatal(err)
	}
	if resp, ev := h1.get("/", viaCloudflare("")); resp.StatusCode != http.StatusOK || ev.Request.ClientIP != "203.0.113.7" {
		t.Fatalf("forgotten on another worker, without the proof: %d %s", resp.StatusCode, ev.Request.ClientIP)
	}
	// Seen again, it is kept again at once.
	if resp, _ := h1.get("/", viaCloudflare(proofSecret)); resp.StatusCode != http.StatusOK {
		t.Fatalf("with the proof again: %d", resp.StatusCode)
	}
	waitKept(t, ps1)
}

// A worker that saw the proof but could not keep it (Redis had not
// answered yet) follows the table all the same: forgotten there after
// another kept it, it holds it no more.
func TestProxyProofForgottenNotKeptHere(t *testing.T) {
	file := filepath.Join(t.TempDir(), "proofs-seen.json")
	h1, ps1 := keptHarness(t, file)
	h2, ps2 := keptHarness(t, file)
	ps2.Pend() // its notes are refused
	if resp, _ := h2.get("/", viaCloudflare(proofSecret)); resp.StatusCode != http.StatusOK {
		t.Fatalf("with the proof: %d", resp.StatusCode)
	}
	time.Sleep(50 * time.Millisecond) // its note, refused
	if _, ok := ps2.Seen("cloudflare", "x-origin-proof"); ok {
		t.Fatal("kept while its table waits for Redis")
	}
	if resp, _ := h1.get("/", viaCloudflare(proofSecret)); resp.StatusCode != http.StatusOK {
		t.Fatalf("with the proof, the other: %d", resp.StatusCode)
	}
	waitKept(t, ps1)
	if err := ps2.Refresh(); err != nil {
		t.Fatal(err)
	}
	time.Sleep(10 * time.Millisecond)
	if found, err := ps1.Forget("cloudflare"); !found || err != nil {
		t.Fatalf("forget: %v %v", found, err)
	}
	if err := ps2.Refresh(); err != nil {
		t.Fatal(err)
	}
	if resp, ev := h2.get("/", viaCloudflare("")); resp.StatusCode != http.StatusOK || ev.Request.ClientIP != "203.0.113.7" {
		t.Fatalf("forgotten, armed here without keeping it: %d %s", resp.StatusCode, ev.Request.ClientIP)
	}
}

// A host of the cluster keeping the proof under a header of its own does
// not disarm this one, which keeps it under its own header again when it
// sees it next.
func TestProxyProofKeptByAnotherHeader(t *testing.T) {
	file := filepath.Join(t.TempDir(), "proofs-seen.json")
	h, ps := keptHarness(t, file)
	if resp, _ := h.get("/", viaCloudflare(proofSecret)); resp.StatusCode != http.StatusOK {
		t.Fatalf("with the proof: %d", resp.StatusCode)
	}
	waitKept(t, ps)
	other, _ := state.NewProofsSeen(file)
	time.Sleep(10 * time.Millisecond)
	if err := other.Note("cloudflare", "X-Their-Proof", time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := ps.Refresh(); err != nil {
		t.Fatal(err)
	}
	if _, ok := ps.Seen("cloudflare", "x-origin-proof"); ok {
		t.Fatal("the other header did not take its place")
	}
	if resp, ev := h.get("/", viaCloudflare("")); resp.StatusCode != http.StatusForbidden || ev.Request.ClientIP != "104.16.0.1" {
		t.Fatalf("disarmed by another header: %d %s", resp.StatusCode, ev.Request.ClientIP)
	}
	h.srv.proofs["cloudflare"].noted.Store(0) // a minute on
	if resp, _ := h.get("/", viaCloudflare(proofSecret)); resp.StatusCode != http.StatusOK {
		t.Fatalf("with the proof again: %d", resp.StatusCode)
	}
	waitKept(t, ps)
}

// Kept under another header (proxy_proof's header changed), the proof is
// not required from the start: the proxy sets the new one only once
// someone set it up there.
func TestProxyProofKeptOtherHeader(t *testing.T) {
	file := filepath.Join(t.TempDir(), "proofs-seen.json")
	ps, _ := state.NewProofsSeen(file)
	if err := ps.Note("cloudflare", "X-Old-Proof", time.Now()); err != nil {
		t.Fatal(err)
	}
	h, _ := keptHarness(t, file)
	if resp, ev := h.get("/", viaCloudflare("")); resp.StatusCode != http.StatusOK || ev.Request.ClientIP != "203.0.113.7" {
		t.Fatalf("kept under another header: %d %s", resp.StatusCode, ev.Request.ClientIP)
	}
	if st := h.srv.ProofStatus(); st[0].Armed || !st[0].SeenSince.IsZero() {
		t.Fatalf("status: %+v", st)
	}
}

// Since when nobody else names a client: since a worker first saw a required
// proof, after a restart too. Not required or not seen yet it is never, and
// forgotten, it starts anew.
func TestClientsProven(t *testing.T) {
	want := func(h *harness, unproven string, from, to time.Time) time.Time {
		t.Helper()
		since, names := h.srv.ClientsProven()
		if strings.Join(names, " ") != unproven || since.Before(from) || since.After(to) {
			t.Fatalf("proven since %s, unproven %q; want %s to %s, %q", since, names, from, to, unproven)
		}
		return since
	}
	var never time.Time
	want(newHarness(t, "trusted_proxies: [127.0.0.1]\n"), "", never, never) // no CDN: your own proxy alone
	want(newHarness(t, "trusted_proxies: [127.0.0.1, cloudflare]\n"), "cloudflare", never, never)
	h := proofHarness(t, false)
	h.get("/", viaCloudflare(proofSecret))
	want(h, "cloudflare", never, never)

	file := filepath.Join(t.TempDir(), "proofs-seen.json")
	h1, ps1 := keptHarness(t, file)
	want(h1, "cloudflare", never, never)
	h1.get("/", viaCloudflare("")) // taken, as it was not seen yet
	h1.get("/", viaCloudflare("wrong"))
	want(h1, "cloudflare", never, never)
	began := time.Now()
	h1.get("/", viaCloudflare(proofSecret))
	seen := want(h1, "", began, time.Now())
	waitKept(t, ps1)
	if again := want(h1, "", began, time.Now()); again.After(seen) {
		t.Fatalf("since %s, then %s", seen, again)
	}
	h2, ps2 := keptHarness(t, file) // restarted, and before any request
	kept := want(h2, "", began, time.Now())
	h2.get("/", viaCloudflare(proofSecret))
	want(h2, "", kept, kept)

	// Kept anew by a host with a header of its own: here it held all along.
	time.Sleep(10 * time.Millisecond) // the file's change must show in its time
	if err := ps2.Note("cloudflare", "X-Their-Proof", time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if err := ps1.Refresh(); err != nil {
		t.Fatal(err)
	}
	want(h1, "", seen, seen)
	h1.get("/", viaCloudflare(proofSecret)) // kept again a minute after it was last
	want(h1, "", seen, seen)

	time.Sleep(10 * time.Millisecond)
	if found, err := ps2.Forget("cloudflare"); !found || err != nil {
		t.Fatalf("forget: %v %v", found, err)
	}
	if err := ps1.Refresh(); err != nil {
		t.Fatal(err)
	}
	want(h1, "cloudflare", never, never)
	want(h2, "cloudflare", never, never)
	forgotten := time.Now()
	h1.get("/", viaCloudflare(proofSecret))
	want(h1, "", forgotten, time.Now())
}

// Kept by a clock that was years ahead, it counts from the next request with
// the proof on.
func TestClientsProvenClock(t *testing.T) {
	file := filepath.Join(t.TempDir(), "proofs-seen.json")
	ps, _ := state.NewProofsSeen(file)
	ahead := time.Now().AddDate(3, 0, 0)
	if err := ps.Keep(state.ProofSeen{Proxy: "cloudflare", Header: "X-Origin-Proof", At: ahead, Required: ahead}); err != nil {
		t.Fatal(err)
	}
	h, ps := keptHarness(t, file)
	h.srv.proofs["cloudflare"].since.Store(ahead.UnixNano())
	began := time.Now()
	h.get("/", viaCloudflare(proofSecret))
	waitRequired(t, ps, began)
	since, unproven := h.srv.ClientsProven()
	if e, _ := ps.Seen("cloudflare", "x-origin-proof"); len(unproven) > 0 || since.Before(began) || since.After(time.Now()) || e.At.After(time.Now()) {
		t.Fatalf("%s %q %+v", since, unproven, e)
	}
}

// waitRequired waits for the proof of cloudflare to be kept as required since
// from at the earliest, and not later than now; the zero time: as not
// required.
func waitRequired(t *testing.T, ps *state.ProofsSeen, from time.Time) {
	t.Helper()
	for range 200 {
		if e, ok := ps.Seen("cloudflare", "x-origin-proof"); ok && e.Required.IsZero() == from.IsZero() && !e.Required.Before(from) && !e.Required.After(time.Now()) {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("not kept as required since %s: %+v", from, ps.List())
}

// A proof is counted first and required later, as the docs say: seen before,
// it says nothing of the requests taken without it until then. No worker
// that does not require it lets it count, and one restarted without counts as
// well while it sees no proof at all.
func TestClientsProvenRequiredLater(t *testing.T) {
	file := filepath.Join(t.TempDir(), "proofs-seen.json")
	want := func(h *harness, from time.Time) {
		t.Helper()
		since, unproven := h.srv.ClientsProven()
		if proven := len(unproven) == 0; proven == from.IsZero() || since.Before(from) || since.After(time.Now()) {
			t.Fatalf("since %s, unproven %q; want from %s on", since, unproven, from)
		}
	}
	tick := func() { time.Sleep(10 * time.Millisecond) } // the file's change must show in its time
	var never time.Time
	counted, ps := keptHarnessWith(t, file, false)
	counted.get("/", viaCloudflare(proofSecret))
	waitKept(t, ps)
	first, _ := ps.Seen("cloudflare", "x-origin-proof")
	want(counted, never)

	h1, ps1 := keptHarness(t, file) // restarted, with require: true
	want(h1, never)
	began := time.Now()
	h1.get("/", viaCloudflare(proofSecret))
	waitRequired(t, ps1, began)
	want(h1, began)
	if e, _ := ps1.Seen("cloudflare", "x-origin-proof"); !e.At.Equal(first.At) {
		t.Fatalf("first seen %s, now %s", first.At, e.At)
	}

	// The worker not restarted yet takes requests without it still.
	tick()
	if err := ps.Refresh(); err != nil {
		t.Fatal(err)
	}
	waitRequired(t, ps, never)
	if err := ps1.Refresh(); err != nil {
		t.Fatal(err)
	}
	want(h1, never)
	h1.srv.proofs["cloudflare"].noted.Store(0) // a minute on, and the other is gone
	tick()
	again := time.Now()
	h1.get("/", viaCloudflare(proofSecret))
	waitRequired(t, ps1, again)
	want(h1, again)

	// Not required any more, and the CDN sends none: nothing tells but the
	// setting.
	tick()
	_, ps3 := keptHarnessWith(t, file, false)
	waitRequired(t, ps3, never)
	tick()
	h4, _ := keptHarness(t, file)
	want(h4, never)
	last := time.Now()
	h4.get("/", viaCloudflare(proofSecret))
	want(h4, last)

	// Nor with the CDN no longer named at all.
	tick()
	ps5, err := state.NewProofsSeen(file)
	if err != nil {
		t.Fatal(err)
	}
	waitRequired(t, ps5, last)
	newHarness(t, "trusted_proxies: [127.0.0.1]\n").srv.KeepProofs(ps5)
	waitRequired(t, ps5, never)
}

// With two CDNs, both have to prove it, and the later one counts.
func TestClientsProvenTwo(t *testing.T) {
	secret := filepath.Join(t.TempDir(), "proof")
	os.WriteFile(secret, []byte(proofSecret+"\n"), 0o600)
	p := ": {header: X-Origin-Proof, secret_file: " + secret + ", require: true}"
	for _, order := range []string{"cloudflare, cloudfront", "cloudfront, cloudflare"} {
		h := newHarness(t, "trusted_proxies: [127.0.0.1, "+order+"]\nproxy_proof: {cloudflare"+p+", cloudfront"+p+"}\n")
		h.get("/", viaCloudflare(proofSecret))
		if _, unproven := h.srv.ClientsProven(); len(unproven) != 1 || unproven[0] != "cloudfront" {
			t.Fatalf("%q", unproven)
		}
		time.Sleep(5 * time.Millisecond)
		later := time.Now()
		hdr := viaCloudflare(proofSecret)
		hdr["X-Forwarded-For"] = "203.0.113.7, 15.158.1.2"
		h.get("/", hdr)
		if since, unproven := h.srv.ClientsProven(); len(unproven) > 0 || since.Before(later) {
			t.Fatalf("%s: %s %q", order, since, unproven)
		}
	}
}

// While the secret is changed over, the file holds two: the CDN's proof
// with either is right, before a worker has seen one and after, so a
// worker started with the new one listed never refuses the old one.
func TestProxyProofTwoSecrets(t *testing.T) {
	next := "fedcba9876543210fedcba9876543210"
	secret := filepath.Join(t.TempDir(), "proof")
	os.WriteFile(secret, []byte(proofSecret+"\n"+next+"\n"), 0o600)
	h := newHarness(t, "trusted_proxies: [127.0.0.1, cloudflare]\norigin_lock: [\"*\"]\n"+
		"proxy_proof: {cloudflare: {header: X-Origin-Proof, secret_file: "+secret+", require: true}}\n")
	for _, proof := range []string{next, proofSecret, next} {
		if resp, ev := h.get("/", viaCloudflare(proof)); resp.StatusCode != http.StatusOK || ev.Request.ClientIP != "203.0.113.7" ||
			ev.Request.ProxyProof != ProofOK {
			t.Fatalf("proof %q: %d %s %q", proof, resp.StatusCode, ev.Request.ClientIP, ev.Request.ProxyProof)
		}
	}
	if resp, _ := h.get("/", viaCloudflare(next[:len(next)-1])); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("a wrong proof with two secrets: %d", resp.StatusCode)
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

// Each named proxy has its own proof: Fastly's secret in Fastly's header
// says nothing for a request from Cloudflare's ranges, and the other way
// round.
func TestProxyProofPerCDN(t *testing.T) {
	dir := t.TempDir()
	cf, fy := filepath.Join(dir, "cf"), filepath.Join(dir, "fy")
	os.WriteFile(cf, []byte(proofSecret+"\n"), 0o600)
	os.WriteFile(fy, []byte("fastly-"+proofSecret+"\n"), 0o600)
	h := newHarness(t, "trusted_proxies: [127.0.0.1, cloudflare, fastly]\n"+
		"proxy_proof: {cloudflare: {header: X-Origin-Proof, secret_file: "+cf+"}, fastly: {header: X-Fastly-Proof, secret_file: "+fy+", client_header: X-Client-Address}}\n")
	for _, c := range []struct {
		hop, header, secret, proxy, proof string
	}{
		{"151.101.0.1", "X-Fastly-Proof", "fastly-" + proofSecret, "fastly", ProofOK},
		{"151.101.0.1", "X-Origin-Proof", proofSecret, "fastly", ProofMissing},
		{"151.101.0.1", "X-Fastly-Proof", proofSecret, "fastly", ProofWrong},
		{"104.16.0.1", "X-Fastly-Proof", "fastly-" + proofSecret, "cloudflare", ProofMissing},
		{"104.16.0.1", "X-Origin-Proof", proofSecret, "cloudflare", ProofOK},
	} {
		hdr := map[string]string{"X-Forwarded-For": "203.0.113.7, " + c.hop, c.header: c.secret, "X-Client-Address": "203.0.113.7"}
		for k, v := range browserHeaders {
			hdr[k] = v
		}
		resp, ev := h.get("/", hdr)
		if resp.StatusCode != http.StatusOK || ev.Request.ClientIP != "203.0.113.7" || ev.Request.Proxy != c.proxy || ev.Request.ProxyProof != c.proof {
			t.Errorf("%s with %s: %d %s %q %q", c.hop, c.header, resp.StatusCode, ev.Request.ClientIP, ev.Request.Proxy, ev.Request.ProxyProof)
		}
		if h.lastHdr.Get("X-Origin-Proof") != "" || h.lastHdr.Get("X-Fastly-Proof") != "" {
			t.Errorf("%s with %s: a proof went on", c.hop, c.header)
		}
	}
}

// What a named proxy says itself counts only through that proxy: through
// Fastly, a CF-IPCountry or CF-Connecting-IP is the client's own, neither
// believed nor passed on; your own proxy alone changes nothing.
func TestOtherProxysHeaders(t *testing.T) {
	h := newHarness(t, "trusted_proxies: [127.0.0.1, cloudflare, fastly]\ngeoip: {header: CF-IPCountry}\nja4_header: Cf-Ja4\n")
	const ja4 = "t13d1516h2_8daaf6152771_02713d6af862"
	for _, c := range []struct {
		xff, country, ja4 string
		kept              bool
	}{
		{"203.0.113.7, 104.16.0.1", "CH", ja4, true}, // through Cloudflare
		{"203.0.113.7, 151.101.0.1", "", "", false},  // through Fastly
		{"203.0.113.7", "CH", ja4, true},             // your own proxy only (a tunnel)
	} {
		hdr := map[string]string{"X-Forwarded-For": c.xff, "CF-IPCountry": "CH", "Cf-Connecting-Ip": "198.51.100.9", "Cf_Ray": "1",
			"Cf-Ja4": ja4, "Fastly-Client-Ip": "198.51.100.8", "Cloudfront-Viewer-Country": "CH"}
		for k, v := range browserHeaders {
			hdr[k] = v
		}
		resp, ev := h.get("/", hdr)
		if resp.StatusCode != http.StatusOK || ev.Request.ClientIP != "203.0.113.7" || ev.Request.Client.Country != c.country || ev.Request.TLS.JA4 != c.ja4 {
			t.Errorf("%s: %d %s %q %q", c.xff, resp.StatusCode, ev.Request.ClientIP, ev.Request.Client.Country, ev.Request.TLS.JA4)
		}
		if got := h.lastHdr.Get("Cf-Ipcountry") != "" && h.lastHdr.Get("Cf-Connecting-Ip") != ""; got != c.kept {
			t.Errorf("%s: Cloudflare's headers went on %v", c.xff, got)
		}
		if (h.lastHdr.Get("Cf_Ray") != "") != c.kept {
			t.Errorf("%s: Cf_Ray went on %v", c.xff, !c.kept)
		}
		if strings.HasSuffix(c.xff, "104.16.0.1") && (h.lastHdr.Get("Fastly-Client-Ip") != "" || h.lastHdr.Get("Cloudfront-Viewer-Country") != "") {
			t.Errorf("%s: another CDN's header went on", c.xff)
		}
	}
	for k, want := range map[string]bool{"Cf-Ipcountry": true, "cf_ipcountry": true, "X-Amz-Cf-Id": true, "Fastly-Ff": false, "X-Origin-Proof": false} {
		if got := otherProxys(k, "fastly"); got != want {
			t.Errorf("%s through fastly: %v", k, got)
		}
	}
	if otherProxys("Cf-Ipcountry", "") || otherProxys("Cf-Ipcountry", "cloudflare") {
		t.Error("Cloudflare's own, or no named proxy")
	}
}

// Fastly appends the visitor to X-Forwarded-For only over TLS and, with
// shielding, writes its edge's address after the visitor's: the client is
// what client_header says. Without it, or with anything but one address,
// the client is Fastly's own address. The header reaches the upstream only
// through Fastly; generic client headers never through a CDN.
func TestFastlyClientHeader(t *testing.T) {
	fy := filepath.Join(t.TempDir(), "fy")
	os.WriteFile(fy, []byte(proofSecret+"\n"), 0o600)
	h := newHarness(t, "trusted_proxies: [127.0.0.1, cloudflare, fastly]\n"+
		"proxy_proof: {fastly: {header: X-Fastly-Proof, secret_file: "+fy+", client_header: X-Client-Address}}\n")
	for _, c := range []struct {
		name, xff string
		client    []string
		want      string
	}{
		{"plain HTTP, a written X-Forwarded-For", "198.51.100.66, 151.101.0.1", []string{"203.0.113.7"}, "203.0.113.7"},
		{"shielding", "203.0.113.7, 151.101.64.5, 151.101.0.1", []string{" 203.0.113.7 "}, "203.0.113.7"},
		{"IPv6", "151.101.0.1", []string{"2001:db8::7"}, "2001:db8::7"},
		{"no header", "203.0.113.7, 151.101.0.1", nil, "151.101.0.1"},
		{"two", "203.0.113.7, 151.101.0.1", []string{"203.0.113.7", "198.51.100.66"}, "151.101.0.1"},
		{"a list", "151.101.0.1", []string{"203.0.113.7, 198.51.100.66"}, "151.101.0.1"},
		{"a zone", "151.101.0.1", []string{"fe80::1%eth0"}, "151.101.0.1"},
	} {
		req, _ := http.NewRequest("GET", h.front.URL+"/", nil)
		for k, v := range browserHeaders {
			req.Header.Set(k, v)
		}
		req.Header.Set("X-Forwarded-For", c.xff)
		req.Header.Set("X-Fastly-Proof", proofSecret)
		req.Header.Set("X-Original-Url", "/admin")
		req.Header.Set("True-Client-Ip", "198.51.100.1")
		req.Header.Set("Fastly-Client-Ip", "198.51.100.2")
		for _, v := range c.client {
			req.Header.Add("X-Client-Address", v)
		}
		resp, ev := h.do(h.front.Client(), req)
		if resp.StatusCode != http.StatusOK || ev.Request.ClientIP != c.want || ev.Request.Proxy != "fastly" || ev.Request.ProxyProof != ProofOK {
			t.Errorf("%s: %d %s %q %q", c.name, resp.StatusCode, ev.Request.ClientIP, ev.Request.Proxy, ev.Request.ProxyProof)
		}
		for _, k := range []string{"X-Original-Url", "True-Client-Ip", "Fastly-Client-Ip"} {
			if h.lastHdr.Get(k) != "" {
				t.Errorf("%s: %s went on through Fastly", c.name, k)
			}
		}
		if len(c.client) == 1 && h.lastHdr.Get("X-Client-Address") == "" {
			t.Errorf("%s: Fastly's client_header did not go on", c.name)
		}
	}
	// Through Cloudflare, or your own proxy alone, X-Client-Address is what
	// the sender wrote: it does not count, and does not go on. Your own
	// proxy's X-Original-URL does.
	for _, xff := range []string{"203.0.113.7, 104.16.0.1", "203.0.113.7"} {
		hdr := map[string]string{"X-Forwarded-For": xff, "X-Client-Address": "198.51.100.66", "X-Original-Url": "/x", "Cf-Connecting-Ip": "203.0.113.7"}
		for k, v := range browserHeaders {
			hdr[k] = v
		}
		if _, ev := h.get("/", hdr); ev.Request.ClientIP != "203.0.113.7" || h.lastHdr.Get("X-Client-Address") != "" {
			t.Errorf("%s: %s, X-Client-Address %q", xff, ev.Request.ClientIP, h.lastHdr.Get("X-Client-Address"))
		}
		if own := xff == "203.0.113.7"; (h.lastHdr.Get("X-Original-Url") != "") != own || h.lastHdr.Get("Cf-Connecting-Ip") == "" {
			t.Errorf("%s: X-Original-Url %q, Cf-Connecting-Ip %q", xff, h.lastHdr.Get("X-Original-Url"), h.lastHdr.Get("Cf-Connecting-Ip"))
		}
	}
	if !h.srv.AddressHeader("x-client-address") || !h.srv.AddressHeader("cloudfront-viewer-address") || h.srv.AddressHeader("x-origin-proof") {
		t.Error("AddressHeader")
	}
}

// With pseudonyms, a client_header and CloudFront-Viewer-Address are kept
// as the other address headers are: by pseudonym.
func TestClientHeaderPseudonymized(t *testing.T) {
	fy := filepath.Join(t.TempDir(), "fy")
	os.WriteFile(fy, []byte(proofSecret+"\n"), 0o600)
	h := newHarness(t, "trusted_proxies: [127.0.0.1, fastly]\n"+
		"proxy_proof: {fastly: {header: X-Fastly-Proof, secret_file: "+fy+", client_header: X-Client-Address}}\n")
	h.srv.Privacy, _ = privacy.New(nil)
	hdr := map[string]string{"X-Forwarded-For": "151.101.0.1", "X-Fastly-Proof": proofSecret, "X-Client-Address": "203.0.113.7",
		"Cloudfront-Viewer-Address": "198.51.100.9:443"}
	for k, v := range browserHeaders {
		hdr[k] = v
	}
	_, ev := h.get("/", hdr)
	r := ev.Request
	if !privacy.IsPseudonym(r.ClientIP) || strings.Contains(r.Headers["x-client-address"], "203.0.113") ||
		strings.Contains(r.Headers["cloudfront-viewer-address"], "198.51.100") || r.Headers["x-client-address"] == "" {
		t.Fatalf("client %q, x-client-address %q, cloudfront-viewer-address %q", r.ClientIP, r.Headers["x-client-address"], r.Headers["cloudfront-viewer-address"])
	}
}

// Fastly's word, client_header included, is taken without the proof until
// require holds; once it does, a request without the proof names no client
// by the header, and the header does not go on. Two proof headers prove
// nothing, even with the secret first.
func TestFastlyClientHeaderUnproven(t *testing.T) {
	fy := filepath.Join(t.TempDir(), "fy")
	os.WriteFile(fy, []byte(proofSecret+"\n"), 0o600)
	h := newHarness(t, "trusted_proxies: [127.0.0.1, fastly]\n"+
		"proxy_proof: {fastly: {header: X-Fastly-Proof, secret_file: "+fy+", client_header: X-Client-Address, require: true}}\n")
	send := func(proofs ...string) (*http.Response, events.Event) {
		req, _ := http.NewRequest("GET", h.front.URL+"/", nil)
		for k, v := range browserHeaders {
			req.Header.Set(k, v)
		}
		req.Header.Set("X-Forwarded-For", "151.101.0.1")
		req.Header.Set("X-Client-Address", "203.0.113.7")
		for _, p := range proofs {
			req.Header.Add("X-Fastly-Proof", p)
		}
		return h.do(h.front.Client(), req)
	}
	// Not seen yet: taken, warned about.
	if _, ev := send(); ev.Request.ClientIP != "203.0.113.7" || ev.Request.ProxyProof != ProofMissing || h.lastHdr.Get("X-Client-Address") == "" {
		t.Fatalf("before the proof was seen: %s %q", ev.Request.ClientIP, ev.Request.ProxyProof)
	}
	// A wrong proof, or two (the secret twice too), is never taken, seen
	// yet or not: the client header names no one and does not go on.
	for _, proofs := range [][]string{{"guess"}, {proofSecret, "guess"}, {proofSecret, proofSecret}} {
		_, ev := send(proofs...)
		if ev.Request.ProxyProof != ProofWrong || ev.Request.ClientIP != "151.101.0.1" || ev.Request.Proxy != "" ||
			h.lastHdr.Get("X-Client-Address") != "" {
			t.Fatalf("proofs %q before one was seen: %q %s %q, header %q", proofs, ev.Request.ProxyProof, ev.Request.ClientIP,
				ev.Request.Proxy, h.lastHdr.Get("X-Client-Address"))
		}
	}
	if st := h.srv.ProofStatus(); len(st) != 1 || st[0].Armed || st[0].Wrong != 3 || st[0].Missing != 1 {
		t.Fatalf("armed or miscounted by wrong proofs: %+v", st)
	}
	if _, ev := send(proofSecret); ev.Request.ClientIP != "203.0.113.7" || ev.Request.ProxyProof != ProofOK {
		t.Fatalf("with the proof: %s %q", ev.Request.ClientIP, ev.Request.ProxyProof)
	}
	_, ev := send()
	if ev.Request.ClientIP != "151.101.0.1" || ev.Request.Proxy != "" || h.lastHdr.Get("X-Client-Address") != "" {
		t.Fatalf("required, without it: %s %q, header %q", ev.Request.ClientIP, ev.Request.Proxy, h.lastHdr.Get("X-Client-Address"))
	}
}

// A client_header spelled with "_" is the sender's even through its own
// CDN. A proxy of your own behind the CDN keeps its forwarding headers
// (X-Forwarded-Prefix, -Port); what names a client or a path goes.
func TestClientHeaderSpellingAndOwnProxy(t *testing.T) {
	fy := filepath.Join(t.TempDir(), "fy")
	os.WriteFile(fy, []byte(proofSecret+"\n"), 0o600)
	h := newHarness(t, "trusted_proxies: [127.0.0.1, cloudflare, fastly]\n"+
		"proxy_proof: {fastly: {header: X-Fastly-Proof, secret_file: "+fy+", client_header: X-Client-Address}}\n")
	req, _ := http.NewRequest("GET", h.front.URL+"/", nil)
	for k, v := range browserHeaders {
		req.Header.Set(k, v)
	}
	req.Header.Set("X-Forwarded-For", "151.101.0.1")
	req.Header.Set("X-Fastly-Proof", proofSecret)
	req.Header.Set("X-Client-Address", "203.0.113.9")
	req.Header["X_Client_Address"] = []string{"198.51.100.66"}
	if _, ev := h.do(h.front.Client(), req); ev.Request.ClientIP != "203.0.113.9" || h.lastHdr.Get("X-Client-Address") != "203.0.113.9" {
		t.Fatalf("%s %q", ev.Request.ClientIP, h.lastHdr.Get("X-Client-Address"))
	}
	for k := range h.lastHdr {
		if strings.Contains(k, "_") {
			t.Errorf("%s went on", k)
		}
	}
	hdr := map[string]string{"X-Forwarded-For": "203.0.113.7, 104.16.0.1", "X-Forwarded-Prefix": "/shop", "X-Forwarded-Port": "443",
		"X-Original-Url": "/admin", "X-Client-Ip": "198.51.100.1"}
	for k, v := range browserHeaders {
		hdr[k] = v
	}
	h.get("/", hdr)
	if h.lastHdr.Get("X-Forwarded-Prefix") != "/shop" || h.lastHdr.Get("X-Forwarded-Port") != "443" ||
		h.lastHdr.Get("X-Original-Url") != "" || h.lastHdr.Get("X-Client-Ip") != "" {
		t.Errorf("behind your own proxy behind Cloudflare: %v", h.lastHdr)
	}
	// Straight from the CDN, the peer is no proxy of yours.
	r := httptest.NewRequest("GET", "/", nil)
	if v := h.srv.via(r, netip.MustParseAddr("104.16.0.1")); v.ownPeer || !v.trustedPeer {
		t.Errorf("from Cloudflare: %+v", v)
	}
	if v := h.srv.via(r, netip.MustParseAddr("127.0.0.1")); !v.ownPeer {
		t.Errorf("from your own: %+v", v)
	}
}

// From a peer not in trusted_proxies, the forwarding headers are the
// client's own and go.
func TestForwardedByUntrusted(t *testing.T) {
	h := newHarness(t, "")
	hdr := map[string]string{"X-Forwarded-Prefix": "/shop", "X-Forwarded-Port": "8443", "X-Forwarded-Server": "x", "X-Forwarded-Ssl": "on"}
	for k, v := range browserHeaders {
		hdr[k] = v
	}
	h.get("/", hdr)
	for k := range hdr {
		if strings.HasPrefix(k, "X-Forwarded-") && h.lastHdr.Get(k) != "" {
			t.Errorf("%s went on: %q", k, h.lastHdr.Get(k))
		}
	}
}

// viaBunny is a visitor's request as a Bunny server (hop) passes it on.
func viaBunny(hop, proof string) map[string]string {
	h := map[string]string{"X-Forwarded-For": "203.0.113.7, " + hop}
	for k, v := range browserHeaders {
		h[k] = v
	}
	if proof != "" {
		h["X-Origin-Proof"] = proof
	}
	return h
}

// Bunny's servers are single addresses that change as it adds them: one
// its list does not know yet counts once the list holds it, never on the
// proof alone (whoever holds the secret could name any client from a
// server of their own). The proof from it asks for the list early.
func TestBunnyUnlisted(t *testing.T) {
	dir := t.TempDir()
	secret, cache := filepath.Join(dir, "proof"), filepath.Join(dir, "cdn.json")
	os.WriteFile(secret, []byte(proofSecret+"\n"), 0o600)
	var ps []string
	for i := range 50 {
		ps = append(ps, fmt.Sprintf(`"23.251.127.%d/32"`, 200+i))
	}
	os.WriteFile(cache, []byte(`{"bunny":{"prefixes":[`+strings.Join(ps, ",")+`]}}`), 0o600)
	h := newHarness(t, "trusted_proxies: [127.0.0.1, bunny]\nproxy_lists: {cache: "+cache+"}\n"+
		"proxy_proof: {bunny: {header: X-Origin-Proof, secret_file: "+secret+", require: true}}\n")
	const listed, unlisted, far = "23.251.127.2", "23.251.127.200", "45.13.0.1"
	if h.srv.cfg.Proxy(netip.MustParseAddr(listed)) != "bunny" || h.srv.cfg.Proxy(netip.MustParseAddr(unlisted)) != "" {
		t.Fatal("the test's addresses")
	}
	ask := func(addr, proof string) bool {
		r := httptest.NewRequest("GET", "/", nil)
		r.Header.Set("X-Origin-Proof", proof)
		return h.srv.unlistedBunny(r, netip.MustParseAddr(addr))
	}
	if ask(unlisted, "guess") || ask("10.1.2.3", proofSecret) || ask("127.0.0.2", proofSecret) {
		t.Error("asked for the list without the proof, or for a private address")
	}
	if !ask(far, proofSecret) || ask(unlisted, proofSecret) {
		t.Error("the proof from an unlisted address asks for the list, once in a while")
	}
	for _, c := range []struct {
		name, hop, proof, client, proxy string
	}{
		{"listed", listed, proofSecret, "203.0.113.7", "bunny"},
		{"unlisted", unlisted, proofSecret, unlisted, "trusted"}, // your own proxy only
		{"far", far, proofSecret, far, "trusted"},
		{"unlisted, no proof", unlisted, "", unlisted, "trusted"},
		{"a second hop", unlisted + ", " + listed, proofSecret, unlisted, "bunny"},
	} {
		resp, ev := h.get("/", viaBunny(c.hop, c.proof))
		if resp.StatusCode != http.StatusOK || ev.Request.ClientIP != c.client || ev.Request.Proxy != c.proxy {
			t.Errorf("%s: %d %s %q", c.name, resp.StatusCode, ev.Request.ClientIP, ev.Request.Proxy)
		}
		if h.lastHdr.Get("X-Origin-Proof") != "" {
			t.Errorf("%s: the proof went on", c.name)
		}
	}
	r := httptest.NewRequest("GET", "/", nil)
	r.RemoteAddr = unlisted + ":443"
	r.Header.Set("X-Forwarded-For", "203.0.113.7")
	r.Header.Set("X-Origin-Proof", proofSecret)
	if v := h.srv.via(r, peerAddr(r.RemoteAddr)); v.client.String() != unlisted || v.trustedPeer {
		t.Errorf("straight from an unlisted server: %+v", v)
	}
	// Once its list holds the address, it is Bunny's.
	if err := h.srv.CDN.Load(); err != nil {
		t.Fatal(err)
	}
	if v := h.srv.via(r, peerAddr(r.RemoteAddr)); v.client.String() != "203.0.113.7" || v.proxy != "bunny" || !v.trustedPeer || v.ownPeer {
		t.Errorf("straight from a server its list holds: %+v", v)
	}
	// A request through an unlisted server asks itself.
	h3 := newHarness(t, "trusted_proxies: [127.0.0.1, bunny]\nproxy_proof: {bunny: {header: X-Origin-Proof, secret_file: "+secret+", require: true}}\n")
	h3.get("/", viaBunny(far, proofSecret))
	if h3.srv.unlistedBunny(r, netip.MustParseAddr(far)) {
		t.Error("a request from an unlisted server with the proof did not ask for the list")
	}
	// Without the proof required, the list is not fetched: nothing to ask.
	h2 := newHarness(t, "trusted_proxies: [127.0.0.1, bunny]\nproxy_proof: {bunny: {header: X-Origin-Proof, secret_file: "+secret+"}}\n")
	if h2.srv.unlistedBunny(r, netip.MustParseAddr(far)) {
		t.Error("asked for a list not refreshed")
	}
}

// A named proxy whose proof is required takes the ranges this worker
// fetched for it (proxy_lists) next to those built in.
func TestFetchedRanges(t *testing.T) {
	dir := t.TempDir()
	secret, cache := filepath.Join(dir, "proof"), filepath.Join(dir, "cdn.json")
	os.WriteFile(secret, []byte(proofSecret+"\n"), 0o600)
	var ps []string
	for i := range 10 {
		ps = append(ps, fmt.Sprintf("%q", fmt.Sprintf("11.1.%d.0/24", i)))
	}
	os.WriteFile(cache, []byte(`{"cloudflare":{"fetched":"2026-12-01T00:00:00Z","prefixes":[`+strings.Join(ps, ",")+`]}}`), 0o600)
	h := newHarness(t, "trusted_proxies: [127.0.0.1, cloudflare, 11.1.9.7]\nproxy_lists: {cache: "+cache+"}\n"+
		"proxy_proof: {cloudflare: {header: X-Origin-Proof, secret_file: "+secret+", require: true}}\n")
	fetched := netip.MustParseAddr("11.1.3.4")
	if h.srv.proxyOf(fetched) != "" {
		t.Fatal("a fetched range before Load")
	}
	if err := h.srv.CDN.Load(); err != nil {
		t.Fatal(err)
	}
	for a, want := range map[string]string{"11.1.3.4": "cloudflare", "11.1.9.7": "trusted", "104.16.0.1": "cloudflare", "11.2.0.1": "", "127.0.0.1": "trusted"} {
		if got := h.srv.proxyOf(netip.MustParseAddr(a)); got != want {
			t.Errorf("proxyOf(%s) = %q, want %q", a, got, want)
		}
	}
	// Before the proof was seen, a built-in range is taken without it; a
	// fetched one is not.
	for xff, want := range map[string]string{"203.0.113.7, 104.16.0.1": "203.0.113.7", "203.0.113.7, 11.1.3.4": "11.1.3.4"} {
		if _, ev := h.get("/", map[string]string{"X-Forwarded-For": xff, "User-Agent": browserHeaders["User-Agent"]}); ev.Request.ClientIP != want {
			t.Errorf("%s without the proof, not armed: %s %q", xff, ev.Request.ClientIP, ev.Request.Proxy)
		}
	}
	if h.srv.proofs["cloudflare"].armed.Load() {
		t.Fatal("armed without the proof")
	}
	resp, ev := h.get("/", map[string]string{"X-Forwarded-For": "203.0.113.7, 11.1.3.4", "X-Origin-Proof": proofSecret, "User-Agent": browserHeaders["User-Agent"]})
	if resp.StatusCode != http.StatusOK || ev.Request.ClientIP != "203.0.113.7" || ev.Request.Proxy != "cloudflare" || ev.Request.ProxyProof != ProofOK {
		t.Errorf("through a fetched range: %d %s %q %q", resp.StatusCode, ev.Request.ClientIP, ev.Request.Proxy, ev.Request.ProxyProof)
	}
	if st := h.srv.CDN.Status(); len(st) != 1 || st[0].Proxy != "cloudflare" || st[0].Fetched != 10 {
		t.Errorf("Status %+v", st)
	}
	// Not required: the fetched ranges are not read.
	h2 := newHarness(t, "trusted_proxies: [127.0.0.1, cloudflare]\nproxy_lists: {cache: "+cache+"}\n"+
		"proxy_proof: {cloudflare: {header: X-Origin-Proof, secret_file: "+secret+"}}\n")
	if err := h2.srv.CDN.Load(); err != nil {
		t.Fatal(err)
	}
	if got := h2.srv.proxyOf(fetched); got != "" || h2.srv.trustedAddr(fetched) {
		t.Errorf("proxyOf a fetched range of a proof not required = %q", got)
	}
}

// Bunny's own headers (CDN-...) count only through Bunny; CDN-Loop is
// every CDN's.
func TestBunnyOwnHeaders(t *testing.T) {
	for _, c := range []struct {
		k, named string
		want     bool
	}{
		{"Cdn-Requestcountrycode", "cloudflare", true},
		{"cdn_requestcountrycode", "fastly", true},
		{"Cdn-Requestcountrycode", "bunny", false},
		{"Cdn-Loop", "cloudflare", false},
		{"Cf-Ipcountry", "bunny", true},
		{"Cdn-Requestcountrycode", "", false},
	} {
		if got := otherProxys(c.k, c.named); got != c.want {
			t.Errorf("%s through %q: %v", c.k, c.named, got)
		}
	}
	h := newHarness(t, "trusted_proxies: [127.0.0.1, cloudflare, bunny]\n")
	hdr := viaCloudflare("")
	hdr["CDN-RequestCountryCode"], hdr["CDN-Loop"] = "CH", "cloudflare"
	h.get("/", hdr)
	if h.lastHdr.Get("Cdn-Requestcountrycode") != "" || h.lastHdr.Get("Cdn-Loop") == "" {
		t.Errorf("through Cloudflare the upstream got %v", h.lastHdr)
	}
	hdr = viaBunny("23.251.127.2", "")
	hdr["CDN-RequestCountryCode"] = "CH"
	h.get("/", hdr)
	if h.lastHdr.Get("Cdn-Requestcountrycode") != "CH" {
		t.Errorf("through Bunny the upstream got %v", h.lastHdr)
	}
}
