package api

import (
	"os"
	"testing"
	"time"
)

// An admin forgets a proof seen, audited; a reader cannot, and a name
// that is none is refused before anything is looked up.
func TestForgetProof(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(dir+"/proof", []byte("0123456789abcdef0123456789abcdef\n"), 0o600)
	e := setupWith(t, "trusted_proxies: [cloudflare]\n"+
		"proxy_proof: {cloudflare: {header: X-Origin-Proof, secret_file: "+dir+"/proof, require: true}}\n")
	ps := e.a.Edge.ProofsSeen()
	if err := ps.Note("cloudflare", "X-Origin-Proof", time.Now()); err != nil {
		t.Fatal(err)
	}
	var st Status
	if code := e.call("GET", "/v1/status", "reader", nil, &st); code != 200 || len(st.ProxyProof) != 1 ||
		!st.ProxyProof[0].Armed || st.ProxyProof[0].SeenSince.IsZero() {
		t.Fatalf("status: %d %+v", code, st.ProxyProof)
	}
	if code := e.call("DELETE", "/v1/proxy_proof/cloudflare/seen", "reader", nil, nil); code != 403 {
		t.Fatalf("a reader forgot it: %d", code)
	}
	if code := e.call("DELETE", "/v1/proxy_proof/Cloud%20flare/seen", "admin", nil, nil); code != 400 {
		t.Fatalf("an odd name: %d", code)
	}
	var out ForgotProof
	if code := e.call("DELETE", "/v1/proxy_proof/cloudflare/seen", "admin", nil, &out); code != 200 || out.Forgotten != "cloudflare" {
		t.Fatalf("forget: %d %+v", code, out)
	}
	if _, ok := ps.Seen("cloudflare", "x-origin-proof"); ok {
		t.Fatal("still kept")
	}
	var after Status
	if code := e.call("GET", "/v1/status", "reader", nil, &after); code != 200 || after.ProxyProof[0].Armed || !after.ProxyProof[0].SeenSince.IsZero() {
		t.Fatalf("status after: %d %+v", code, after.ProxyProof)
	}
	if code := e.call("DELETE", "/v1/proxy_proof/cloudflare/seen", "admin", nil, nil); code != 404 {
		t.Fatalf("forgotten twice: %d", code)
	}
}
