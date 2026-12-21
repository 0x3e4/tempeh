package edge

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A proxy that publishes one of tempeh's own listeners (the MCP listener,
// the dashboard) and is missing from trusted_proxies is warned about: once
// per listener and peer, not for a trusted peer, not without the header,
// and not counted as the edge's requests are.
func TestOwnListenerWarnsUntrustedForwarding(t *testing.T) {
	h := newHarness(t, "trusted_proxies: [10.0.0.0/8]\n")
	var logged bytes.Buffer
	srv := &Server{cfg: h.cfg, Privacy: h.srv.Privacy, log: slog.New(slog.NewTextHandler(&logged, nil))}
	at := func(listener, peer, xff string) {
		t.Helper()
		r := httptest.NewRequest("POST", "/oauth/token", nil)
		r.RemoteAddr = peer + ":4321"
		if xff != "" {
			r.Header.Set("X-Forwarded-For", xff)
		}
		local, _ := net.ResolveTCPAddr("tcp", listener)
		r = r.WithContext(context.WithValue(r.Context(), http.LocalAddrContextKey, net.Addr(local)))
		srv.Forwarded(r)
	}
	warnings := func() int { return strings.Count(logged.String(), "not in trusted_proxies") }

	at("127.0.0.1:9300", "127.0.0.1", "203.0.113.7")
	if warnings() != 1 || !strings.Contains(logged.String(), "listener=127.0.0.1:9300") || !strings.Contains(logged.String(), "peer=127.0.0.1") {
		t.Fatalf("an untrusted publishing proxy is not warned about: %s", logged.String())
	}
	at("127.0.0.1:9300", "127.0.0.1", "203.0.113.8")
	if warnings() != 1 {
		t.Fatalf("warned twice for the same listener and peer: %s", logged.String())
	}
	at("127.0.0.1:8080", "127.0.0.1", "203.0.113.7")
	if warnings() != 2 {
		t.Fatalf("another listener of the same peer is not warned about: %s", logged.String())
	}
	at("127.0.0.1:9300", "192.0.2.1", "")
	at("127.0.0.1:9300", "10.0.0.1", "203.0.113.7")
	if warnings() != 2 {
		t.Fatalf("warned without the header or for a trusted peer: %s", logged.String())
	}
	if n := srv.Counters.UntrustedForwarded.Load(); n != 0 {
		t.Fatalf("own listeners counted as edge requests: %d", n)
	}

	// The edge's warnings, used up by its visitors, leave these alone;
	// these are bounded on their own.
	srv.warned.Store(1000)
	for i := range 2 * maxOwnWarnings {
		at("127.0.0.1:9300", fmt.Sprintf("192.0.2.%d", i+10), "203.0.113.7")
	}
	if warnings() != maxOwnWarnings {
		t.Fatalf("%d warnings, want %d", warnings(), maxOwnWarnings)
	}
}

// A route of the edge to tempeh's own listener (the MCP listener published
// through tempeh): the listener takes the client the edge found, even
// behind a CDN whose proof the edge has taken off, and with no
// trusted_proxies entry for tempeh's own address.
func TestOwnListenerBehindEdgeRoute(t *testing.T) {
	h := proofHarness(t, true)
	if resp, _ := h.get("/own-listener", viaCloudflare(proofSecret)); resp.StatusCode != http.StatusOK {
		t.Fatalf("%d", resp.StatusCode)
	}
	if got := h.ownClient.Load(); got == nil || got.(netip.Addr).String() != "203.0.113.7" {
		t.Fatalf("the listener behind the route took %v for the client, want the edge's 203.0.113.7", got)
	}
	if got := h.ownCopy.Load(); got == nil || got.(netip.Addr).String() != "203.0.113.7" {
		t.Fatalf("a request made in process from it took %v for the client, want the edge's 203.0.113.7", got)
	}

	// Nothing trusted: the edge's client is the address it came from.
	plain := newHarness(t, "")
	if resp, _ := plain.get("/own-listener", map[string]string{"X-Forwarded-For": "198.51.100.9"}); resp.StatusCode != http.StatusOK {
		t.Fatalf("%d", resp.StatusCode)
	}
	if got := plain.ownClient.Load(); got == nil || got.(netip.Addr).String() != "127.0.0.1" {
		t.Fatalf("the listener behind the route took %v for the client, want 127.0.0.1", got)
	}

	// X-Real-IP and the edge's mark over a connection the edge did not open
	// are the sender's word.
	r := httptest.NewRequest("POST", "/oauth/token", nil)
	r.RemoteAddr = "127.0.0.1:4321"
	r.Header.Set("X-Real-IP", "198.51.100.9")
	r.Header.Set(edgeClientHeader, edgeToken+" 198.51.100.9") // the mark, as every upstream sees it
	local, _ := net.ResolveTCPAddr("tcp", "127.0.0.1:9300")
	r = r.WithContext(context.WithValue(r.Context(), http.LocalAddrContextKey, net.Addr(local)))
	if client, _ := plain.srv.Forwarded(r); client.String() != "127.0.0.1" {
		t.Fatalf("X-Real-IP believed from a connection the edge did not open: %s", client)
	}
}

// The edge's connections are noted while open, by both ends, and let go
// of when they close.
func TestEdgeConnsNoted(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	accepted := make(chan net.Conn, 1)
	go func() {
		c, _ := ln.Accept()
		accepted <- c
	}()
	c, err := trackedDial((&net.Dialer{}).DialContext)(context.Background(), "tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	server := <-accepted
	defer server.Close()
	ends := connEnds{netip.MustParseAddrPort(server.RemoteAddr().String()), netip.MustParseAddrPort(server.LocalAddr().String())}
	if _, ok := edgeConns.Load(ends); !ok {
		t.Fatalf("an open connection of the edge is not noted: %+v", ends)
	}
	c.Close()
	if _, ok := edgeConns.Load(ends); ok {
		t.Fatal("a closed connection is still noted")
	}
}

// With pseudo_ipv4: overwrite, X-Real-IP holds an IPv6 client's pseudo
// IPv4; the listener behind the route still takes the client itself.
func TestOwnListenerBehindEdgeRoutePseudoIPv4(t *testing.T) {
	h := newHarness(t, "trusted_proxies: [127.0.0.1]\nnetwork: {pseudo_ipv4: overwrite}\n")
	if resp, _ := h.get("/own-listener", map[string]string{"X-Forwarded-For": "2001:db8::7"}); resp.StatusCode != http.StatusOK {
		t.Fatalf("%d", resp.StatusCode)
	}
	if got := h.ownClient.Load(); got == nil || got.(netip.Addr).String() != "2001:db8::7" {
		t.Fatalf("the listener behind the route took %v for the client, want 2001:db8::7", got)
	}
	if real := h.lastHdr.Get("X-Real-IP"); !strings.HasPrefix(real, "24") && !strings.HasPrefix(real, "25") {
		t.Fatalf("X-Real-IP %q is not a pseudo IPv4: the test sees nothing", real)
	}
}

// Over a connection the edge did open, only this process's mark names the
// client: without it, or with another, the listener does not take it.
func TestFromOwnEdgeNeedsMark(t *testing.T) {
	got := make(chan string, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		client, ok := fromOwnEdge(r)
		got <- fmt.Sprint(client, ok)
	}))
	defer srv.Close()
	tr := &http.Transport{DialContext: trackedDial((&net.Dialer{}).DialContext)}
	defer tr.CloseIdleConnections()
	for mark, want := range map[string]string{
		"":                            "invalid IP false",
		"198.51.100.9":                "invalid IP false",
		"guess 198.51.100.9":          "invalid IP false",
		edgeToken + " 198.51.100.9":   "198.51.100.9 true",
		edgeToken + " not-an-address": "invalid IP false",
	} {
		req, _ := http.NewRequest("GET", srv.URL, nil)
		if mark != "" {
			req.Header.Set(edgeClientHeader, mark)
		}
		resp, err := tr.RoundTrip(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if g := <-got; g != want {
			t.Errorf("mark %q: %s, want %s", mark, g, want)
		}
	}
}

// inProcessCopy is a request made from r as the MCP tools make one
// (api.inProcess): r's context and RemoteAddr, and only the headers named.
func inProcessCopy(r *http.Request, headers []string) *http.Request {
	c, _ := http.NewRequestWithContext(r.Context(), "POST", "/api/bans", nil)
	c.RemoteAddr, c.Host = r.RemoteAddr, r.Host
	for _, k := range headers {
		if v := r.Header.Values(k); len(v) > 0 {
			c.Header[http.CanonicalHeaderKey(k)] = v
		}
	}
	return c
}

// A copy with ClientHeaders names the client a CDN's client_header named,
// as the request it was made from does.
func TestClientHeadersCarryTheClient(t *testing.T) {
	fy := filepath.Join(t.TempDir(), "fy")
	os.WriteFile(fy, []byte(proofSecret+"\n"), 0o600)
	h := newHarness(t, "trusted_proxies: [127.0.0.1, fastly]\n"+
		"proxy_proof: {fastly: {header: X-Fastly-Proof, secret_file: "+fy+", client_header: X-Client-Address}}\n")
	r := httptest.NewRequest("POST", "/mcp", nil)
	r.RemoteAddr = "127.0.0.1:4321"
	r.Header.Set("X-Forwarded-For", "151.101.0.1")
	r.Header.Set("X-Fastly-Proof", proofSecret)
	r.Header.Set("X-Client-Address", "203.0.113.7")
	r.Header.Set("X-Other", "x")
	if client, _ := h.srv.Forwarded(r); client.String() != "203.0.113.7" {
		t.Fatalf("the request itself: %s", client)
	}
	if client, _ := h.srv.Forwarded(inProcessCopy(r, h.srv.ClientHeaders())); client.String() != "203.0.113.7" {
		t.Fatalf("the copy: %s, want 203.0.113.7", client)
	}
	// Without the client_header the copy would name Fastly.
	if client, _ := h.srv.Forwarded(inProcessCopy(r, []string{"X-Forwarded-For", "X-Fastly-Proof"})); client.String() != "151.101.0.1" {
		t.Fatalf("the copy without client_header: %s", client)
	}
}

// A client's request trailers never reach the upstream: neither the rules
// nor the header filter see them.
func TestRequestTrailersDropped(t *testing.T) {
	h := newHarness(t, "limits: {buffer_body: 1024}\n")
	for _, size := range []int{10, 5000} { // buffered, streamed
		req, _ := http.NewRequest("POST", h.front.URL+"/form", io.MultiReader(strings.NewReader(strings.Repeat("a", size))))
		for k, v := range browserHeaders {
			req.Header.Set(k, v)
		}
		req.Header.Set("Content-Type", "text/plain")
		req.Trailer = http.Header{"X-Original-Url": {"/admin"}, "X-Forwarded-For": {"198.51.100.1"}}
		resp, _ := h.do(h.front.Client(), req)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("%d bytes: %d", size, resp.StatusCode)
		}
		if len(h.lastTrail) != 0 {
			t.Errorf("%d bytes: trailers upstream %v", size, h.lastTrail)
		}
	}
}

// An HTTP/2 upstream got a buffered body's trailers with their values:
// the request goes on without chunks, but HTTP/2 sends trailers anyway.
func TestRequestTrailersDroppedHTTP2(t *testing.T) {
	trail := make(chan http.Header, 1)
	up := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		if r.ProtoMajor != 2 {
			t.Errorf("upstream got HTTP/%d", r.ProtoMajor)
		}
		trail <- r.Trailer.Clone()
	}))
	up.EnableHTTP2 = true
	up.StartTLS()
	defer up.Close()
	h := newHarness(t, "limits: {buffer_body: 1024}\nupstream_tls_verify: off\nroutes:\n  \"127.0.0.1\": {upstream: \""+up.URL+"\"}\n")
	for _, size := range []int{10, 5000} {
		req, _ := http.NewRequest("POST", h.front.URL+"/form", io.MultiReader(strings.NewReader(strings.Repeat("a", size))))
		for k, v := range browserHeaders {
			req.Header.Set(k, v)
		}
		req.Header.Set("Content-Type", "text/plain")
		req.Trailer = http.Header{"X-Original-Url": {"/admin"}, "X-Forwarded-For": {"198.51.100.1"}}
		if resp, _ := h.do(h.front.Client(), req); resp.StatusCode != http.StatusOK {
			t.Fatalf("%d bytes: %d", size, resp.StatusCode)
		}
		if got := <-trail; len(got) != 0 {
			t.Errorf("%d bytes: trailers upstream %v", size, got)
		}
	}
}
