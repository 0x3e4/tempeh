package edge

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/0x3e4/tempeh/internal/engine"
	"github.com/0x3e4/tempeh/internal/events"
	"github.com/0x3e4/tempeh/internal/state"
)

// onionFront serves h's server on a listen.onion listener, as Run does.
func onionFront(t *testing.T, h *harness) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := h.srv.httpServer()
	go srv.Serve(captureListener{Listener: onionListener{Listener: ln, warn: h.srv.onionRefused}, plain: true})
	t.Cleanup(func() { srv.Close() })
	return ln.Addr().String()
}

// onionGet sends a request as tor passes it on: a PROXY header naming the
// circuit (its id in the last 32 bits), then the visitor's bytes.
func (h *harness) onionGet(addr, circuit, path string, hdr map[string]string) (*http.Response, events.Event) {
	h.t.Helper()
	c := &http.Client{Transport: &http.Transport{DisableKeepAlives: true,
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			conn, err := (&net.Dialer{}).DialContext(ctx, network, addr)
			if err == nil {
				_, err = io.WriteString(conn, "PROXY TCP6 "+circuit+" ::1 6 80\r\n")
			}
			return conn, err
		}}}
	req, _ := http.NewRequest("GET", "http://exampleonionaddress.onion"+path, nil)
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	return h.do(c, req)
}

const (
	circuitA = "fc00:dead:beef:4dad::1:6"
	circuitB = "fc00:dead:beef:4dad::1:7" // the same /64: another visitor
)

// A visitor of the onion service is its circuit: client.onion, country
// T1, no network; nothing about the connection (tor's) is held against it;
// and a circuit can't pose as anyone else with X-Forwarded-For, though
// trusted_proxies holds its range.
func TestOnionVisitor(t *testing.T) {
	h := newHarness(t, "trusted_proxies: [127.0.0.1, \"fc00::/7\"]\nswarms: {enabled: true}\n")
	addr := onionFront(t, h)
	hdr := map[string]string{"User-Agent": browserUA, "Accept-Language": "en-US,en;q=0.5", "X-Forwarded-For": "203.0.113.9"}
	resp, ev := h.onionGet(addr, circuitA, "/", hdr)
	r := ev.Request
	if resp.StatusCode != 200 || r.ClientIP != circuitA {
		t.Fatalf("status %d, client %s", resp.StatusCode, r.ClientIP)
	}
	if !r.Client.Onion || r.Client.Country != "T1" || r.Client.ASN != 0 || r.Client.Net != "" {
		t.Errorf("facts: onion %v, country %q, asn %d, net %q", r.Client.Onion, r.Client.Country, r.Client.ASN, r.Client.Net)
	}
	if r.TCP.Present || r.TCP.RTTms != 0 || r.TLS.Present {
		t.Errorf("tor's connection held against the visitor: tcp %+v, tls %+v", r.TCP, r.TLS)
	}
	if !r.HTTP1.Present {
		t.Error("the visitor's own header order was not read")
	}
	if got := h.lastHdr.Get("X-Real-Ip"); got != circuitA {
		t.Errorf("upstream X-Real-IP %q", got)
	}
	if h.srv.Counters.UntrustedForwarded.Load() != 0 {
		t.Error("a visitor's X-Forwarded-For counted as a proxy left out of trusted_proxies")
	}

	// The same circuit through a proxy in front of tempeh (tor → nginx →
	// tempeh): still the circuit, still not trusted.
	_, ev = h.get("/", map[string]string{"User-Agent": browserUA, "X-Forwarded-For": "203.0.113.9, " + circuitA})
	if ev.Request.ClientIP != circuitA || !ev.Request.Client.Onion {
		t.Errorf("through a trusted proxy: client %s, onion %v", ev.Request.ClientIP, ev.Request.Client.Onion)
	}
}

// Each circuit is a client of its own: one whose reputation blocks it
// takes no other visitor along, though all of them share a /64. It earns
// no repeat offender's ban: a new circuit costs nothing, and such bans
// would let anyone fill the ban list.
func TestOnionCircuitsApart(t *testing.T) {
	h := offenderHarness(t)
	addr := onionFront(t, h)
	hdr := map[string]string{"User-Agent": browserUA, "Accept-Language": "en"}
	for i := 0; ; i++ {
		if i == 20 {
			t.Fatal("the circuit's reputation never blocked it")
		}
		h.onionGet(addr, circuitA, "/.env", hdr)
		if _, ev := h.onionGet(addr, circuitA, "/", hdr); ev.Decision.Action == engine.ActionBlock {
			break
		}
	}
	if st, _ := h.srv.Tracker.Lookup(netip.MustParseAddr(circuitA)); st.Penalty < 100 {
		t.Fatalf("penalty %.0f: below the offender threshold, the test proves nothing", st.Penalty)
	}
	if bans := h.srv.Bans.List(); len(bans) != 0 || h.srv.Offenders.Len() != 0 {
		t.Errorf("a circuit was banned: %+v, %d offenders", bans, h.srv.Offenders.Len())
	}
	resp, ev := h.onionGet(addr, circuitB, "/", hdr)
	if resp.StatusCode != 200 || ev.Decision.Action != engine.ActionAllow {
		t.Fatalf("another circuit: %d %s %s", resp.StatusCode, ev.Decision.Action, ev.Decision.Reason)
	}
	if st, _ := h.srv.Tracker.Lookup(netip.MustParseAddr(circuitB)); st.Penalty != 0 {
		t.Errorf("another circuit carries a penalty of %.0f", st.Penalty)
	}
	// Never in the kernel: it sees tor's packets.
	if h.srv.cfg.MayEscalate(netip.MustParseAddr(circuitA)) {
		t.Error("a circuit may be escalated")
	}
}

// A challenge solved on one circuit clears that circuit, not every Tor
// Browser (they all send the same User-Agent) in its /64.
func TestOnionBinding(t *testing.T) {
	req := func(ip string) *engine.Request {
		return &engine.Request{ClientIP: ip, Host: "exampleonionaddress.onion", Headers: map[string]string{"user-agent": browserUA}}
	}
	if string(binding(req(circuitA))) == string(binding(req(circuitB))) {
		t.Error("two circuits share a clearance")
	}
	if string(binding(req("2001:db8:1:2::1"))) != string(binding(req("2001:db8:1:2::99"))) {
		t.Error("a /64 no longer shares one")
	}
}

// listen.onion takes nothing but a PROXY header naming a circuit: a header
// naming another address, a missing one, or tor's UNKNOWN close the
// connection, and the operator hears why.
func TestOnionListenerRefuses(t *testing.T) {
	h := newHarness(t, "")
	addr := onionFront(t, h)
	for name, send := range map[string]string{
		"another address": "PROXY TCP4 203.0.113.7 10.0.0.2 5555 80\r\n",
		"no header":       "",
		"unknown":         "PROXY UNKNOWN\r\n",
		"outside the /96": "PROXY TCP6 fc00:dead:beef:4dad:0:1:0:6 ::1 6 80\r\n",
	} {
		conn, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		conn.SetDeadline(time.Now().Add(5 * time.Second))
		io.WriteString(conn, send+"GET / HTTP/1.1\r\nHost: exampleonionaddress.onion\r\n\r\n")
		line, _ := bufio.NewReader(conn).ReadString('\n')
		conn.Close()
		if strings.HasPrefix(line, "HTTP/") {
			t.Errorf("%s: answered %q", name, line)
		}
	}
	if n := h.srv.Counters.OnionRefused.Load(); n != 4 {
		t.Errorf("refused %d", n)
	}
	if h.hits.Load() != 0 {
		t.Error("a refused connection reached the upstream")
	}
}

// The kernel never gets a ban on a circuit: it would match nothing.
func TestOnionNotForTheKernel(t *testing.T) {
	if state.KernelPrefix(netip.MustParseAddr(circuitA)).String() != circuitA+"/128" {
		t.Errorf("kernel prefix %s", state.KernelPrefix(netip.MustParseAddr(circuitA)))
	}
}
