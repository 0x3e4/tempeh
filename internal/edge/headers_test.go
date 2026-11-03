package edge

import "testing"

// What the upstream must not take from a client: tempeh's own headers, the
// same spelled with "_" (one HTTP_X_REAL_IP to a CGI-style server), and
// from a peer tempeh does not trust, the headers proxies tell apps the
// client or the URL with.
func TestHeadersTheUpstreamDoesNotGet(t *testing.T) {
	h := newHarness(t, "")
	hdr := map[string]string{
		"X_Real_IP": "203.0.113.66", "X_Forwarded_For": "203.0.113.66", "X_Tempeh_Score": "0",
		"True-Client-IP": "203.0.113.66", "CF-Connecting-IP": "203.0.113.66", "X-Original-URL": "/admin", "X-Rewrite-Url": "/admin",
		"X-Custom_Header": "kept", "X-App": "kept",
	}
	for k, v := range browserHeaders {
		hdr[k] = v
	}
	if resp, ev := h.get("/", hdr); resp.StatusCode != 200 {
		t.Fatalf("%d %+v", resp.StatusCode, ev.Decision)
	}
	for _, k := range []string{"X_real_ip", "X_forwarded_for", "X_tempeh_score", "True-Client-Ip", "Cf-Connecting-Ip", "X-Original-Url", "X-Rewrite-Url"} {
		if v := h.lastHdr.Get(k); v != "" {
			t.Errorf("the upstream got %s: %q", k, v)
		}
	}
	if h.lastHdr.Get("X-Real-Ip") != "127.0.0.1" || h.lastHdr.Get("X-Custom_header") != "kept" || h.lastHdr.Get("X-App") != "kept" {
		t.Errorf("headers: %v", h.lastHdr)
	}
	if !untrustedHeader("X-Original-Url", false) || untrustedHeader("X-Original-Url", true) || untrustedHeader("Cf-Connecting-Ip", true) {
		t.Error("a trusted proxy's headers are its own")
	}
}

// An h2c upgrade is not passed on: the HTTP/2 connection it asks for would
// carry requests tempeh never judges. The request goes on as itself.
func TestNoH2CUpgrade(t *testing.T) {
	h := newHarness(t, "")
	hdr := map[string]string{"Connection": "Upgrade, HTTP2-Settings", "Upgrade": "h2c", "HTTP2-Settings": "AAMAAABkAAQCAAAAAAIAAAAA"}
	for k, v := range browserHeaders {
		hdr[k] = v
	}
	if resp, _ := h.get("/", hdr); resp.StatusCode != 200 {
		t.Fatalf("%d", resp.StatusCode)
	}
	if h.lastHdr.Get("Upgrade") != "" || h.lastHdr.Get("Http2-Settings") != "" {
		t.Errorf("the upstream was asked for h2c: %v", h.lastHdr)
	}
}
