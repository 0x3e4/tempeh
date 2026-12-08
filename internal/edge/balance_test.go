package edge

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/0x3e4/tempeh/internal/config"
	"github.com/0x3e4/tempeh/internal/engine"
)

func balancedUpstream(t *testing.T, b config.Balance, weights ...int) *upstream {
	t.Helper()
	var up config.Upstreams
	for i, w := range weights {
		up = append(up, config.Address{URL: "http://10.0.0." + string(rune('1'+i)) + ":80", Weight: w})
	}
	u, err := poolServer().newUpstream(up, config.Health{}, "", false, config.TLSVerifyFull, false, false, config.Timeouts{})
	if err != nil {
		t.Fatal(err)
	}
	u.setBalance(b, "tempeh_srv_test")
	return u
}

// least_conn: the fewest requests in flight for the weight.
func TestLeastConn(t *testing.T) {
	u := balancedUpstream(t, config.Balance{Method: config.BalanceLeastConn}, 1, 1, 3)
	none := func() []bool { return make([]bool, 3) }
	u.targets[0].inflight.Store(5)
	u.targets[1].inflight.Store(0)
	u.targets[2].inflight.Store(2)
	if i := u.pick(none(), nil); i != 1 {
		t.Errorf("picked %d, want the idle one", i)
	}
	u.targets[1].inflight.Store(2) // loads 6, 3, 1: weight 3 with 2 in flight is the least
	if i := u.pick(none(), nil); i != 2 {
		t.Errorf("picked %d, want the heavy one", i)
	}
	u.targets[2].down.Store(time.Now().Add(time.Minute).UnixNano())
	if i := u.pick(none(), nil); i != 1 {
		t.Errorf("one left out: picked %d", i)
	}
}

// A request counts in flight until its response's body is closed.
func TestInFlightCounted(t *testing.T) {
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		w.(http.Flusher).Flush()
		<-release
	}))
	t.Cleanup(srv.Close)
	u, _ := poolServer().newUpstream(config.Upstreams{{URL: srv.URL, Weight: 1}}, config.Health{}, "", false, config.TLSVerifyFull, false, false, config.Timeouts{})
	req, _ := http.NewRequest("GET", srv.URL+"/", nil)
	resp, err := u.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	if n := u.targets[0].inflight.Load(); n != 1 {
		t.Errorf("in flight while the body is open: %d", n)
	}
	close(release)
	io.ReadAll(resp.Body)
	resp.Body.Close()
	if n := u.targets[0].inflight.Load(); n != 0 {
		t.Errorf("in flight after: %d", n)
	}
}

// A 101 answer that switches to another protocol than asked (a server that
// takes "websocket, x" and answers "websocket") is refused with 502, and
// its request leaves the in-flight count like any other; one that switches
// as asked still goes through.
func TestInFlightRefusedUpgrade(t *testing.T) {
	h := newHarness(t, "")
	ws := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, brw, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		brw.WriteString("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
		brw.Flush()
		go func() { time.Sleep(50 * time.Millisecond); conn.Close() }()
	}))
	t.Cleanup(ws.Close)
	u, err := h.srv.newUpstream(addrs(ws.URL, ws.URL+"/"), config.Health{}, "", false, config.TLSVerifyFull, false, false, config.Timeouts{})
	if err != nil {
		t.Fatal(err)
	}
	h.srv.upstream = u
	upgrade := func(proto string) int {
		req, _ := http.NewRequest("GET", h.front.URL+"/chat", nil)
		for k, v := range aBrowser {
			req.Header.Set(k, v)
		}
		req.Header.Set("Connection", "Upgrade")
		req.Header.Set("Upgrade", proto)
		resp, err := h.front.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		return resp.StatusCode
	}
	for range 5 {
		if code := upgrade("websocket, x"); code != http.StatusBadGateway {
			t.Fatalf("a switch to another protocol: status %d", code)
		}
	}
	if code := upgrade("websocket"); code != http.StatusSwitchingProtocols {
		t.Fatalf("a switch as asked: status %d", code)
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		n := u.targets[0].inflight.Load() + u.targets[1].inflight.Load()
		if n == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("still in flight after the refused switches: %d", n)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// An address that comes back takes a share that grows over slow_start; in
// turn by how often it takes its turn, by least_conn by how many requests
// it may have in flight against the others. Without slow_start, all of it.
func TestSlowStart(t *testing.T) {
	u := balancedUpstream(t, config.Balance{SlowStart: time.Minute}, 1, 1)
	u.failed(u.targets[1], io.ErrUnexpectedEOF)
	u.answered(u.targets[1]) // it is back
	share := func() float64 {
		n := 0
		for range 4000 {
			if u.pick(make([]bool, 2), nil) == 1 {
				n++
			}
		}
		return float64(n) / 4000
	}
	if s := share(); s > 0.15 {
		t.Errorf("just back, it took %.2f", s)
	}
	u.targets[1].upSince.Store(time.Now().Add(-30 * time.Second).UnixNano()) // half way
	if s := share(); s < 0.2 || s > 0.45 {
		t.Errorf("half way, it took %.2f", s)
	}
	u.targets[1].upSince.Store(time.Now().Add(-2 * time.Minute).UnixNano()) // done
	if s := share(); s < 0.45 || s > 0.55 {
		t.Errorf("after it, it took %.2f", s)
	}
	if u.targets[1].upSince.Load() != 0 {
		t.Error("the slow start did not end")
	}

	lc := balancedUpstream(t, config.Balance{Method: config.BalanceLeastConn, SlowStart: time.Minute}, 1, 1)
	lc.failed(lc.targets[1], io.ErrUnexpectedEOF)
	lc.answered(lc.targets[1])
	lc.targets[0].inflight.Store(10)
	if i := lc.pick(make([]bool, 2), nil); i != 0 {
		t.Error("least_conn: just back, it took a request though the other has ten in flight")
	}
	lc.targets[1].upSince.Store(time.Now().Add(-30 * time.Second).UnixNano()) // half its weight
	lc.targets[0].inflight.Store(2)
	if i := lc.pick(make([]bool, 2), nil); i != 1 {
		t.Error("least_conn: half way and idle, it took none")
	}
	lc.targets[1].inflight.Store(1) // loads (2+1)/1 = 3 against (1+1)/0.5 = 4: the other
	if i := lc.pick(make([]bool, 2), nil); i != 0 {
		t.Error("least_conn: half way, it took a second request while the other had two")
	}

	u = balancedUpstream(t, config.Balance{}, 1, 1)
	u.failed(u.targets[1], io.ErrUnexpectedEOF)
	u.answered(u.targets[1])
	if u.targets[1].upSince.Load() != 0 {
		t.Error("a slow start without slow_start")
	}
}

// nameServer answers with its name.
func nameServer(t *testing.T, name string, hits *atomic.Int64, cookies *atomic.Value) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		cookies.Store(r.Header.Get("Cookie"))
		io.WriteString(w, name)
	}))
	t.Cleanup(srv.Close)
	return srv
}

// sticky: cookie keeps a visitor on the address the cookie names, which
// the upstream never sees; one left out gives the visitor another.
func TestStickyCookie(t *testing.T) {
	var ha, hb atomic.Int64
	var cookies atomic.Value
	a, b := nameServer(t, "a", &ha, &cookies), nameServer(t, "b", &hb, &cookies)
	h := newHarness(t, "backends:\n  app: {upstream: ["+a.URL+", "+b.URL+"], balance: {sticky: cookie}}\nroutes:\n  shop.example.com: {backend: app}\n")
	send := func(cookie string) (string, string) {
		t.Helper()
		hdr := map[string]string{"Cookie": "theme=dark"}
		if cookie != "" {
			hdr["Cookie"] += "; " + cookie
		}
		req, _ := http.NewRequest("GET", h.front.URL+"/", nil)
		req.Host = "shop.example.com"
		req.Header.Set("User-Agent", browserUA)
		req.Header.Set("Accept-Language", "en")
		for k, v := range hdr {
			req.Header.Set(k, v)
		}
		resp, err := h.front.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		set := ""
		for _, c := range resp.Cookies() {
			if c.Name == "tempeh_srv_app" {
				set = c.Name + "=" + c.Value
				if !c.HttpOnly || c.Path != "/" {
					t.Errorf("sticky cookie %+v", c)
				}
			}
		}
		return string(body), set
	}
	first, cookie := send("")
	if cookie == "" || strings.Contains(cookie, "127.0.0.1") {
		t.Fatalf("sticky cookie %q", cookie)
	}
	for range 10 {
		if got, set := send(cookie); got != first || set != "" {
			t.Fatalf("with its cookie: %s (want %s), set again %q", got, first, set)
		}
	}
	if c := cookies.Load().(string); c != "theme=dark" {
		t.Errorf("the upstream got cookies %q", c)
	}
	// The address it sticks to is left out: another takes it, and says so.
	rt := h.srv.routes()
	app := rt.backends["app"]
	for _, tg := range app.targets {
		// The cookie names the address under the shared key, not by a
		// plain hash of its URL, which anyone could try addresses against.
		plain := sha256.Sum256([]byte(app.cookie + "\x00" + tg.url.String()))
		if strings.Contains(cookie, hex.EncodeToString(plain[:6])) {
			t.Fatalf("the cookie %q is an unkeyed hash of %s", cookie, tg.url)
		}
		if "tempeh_srv_app="+app.cookieID(tg) == cookie {
			tg.down.Store(time.Now().Add(time.Minute).UnixNano())
		}
	}
	got, set := send(cookie)
	if got == first || set == "" || set == cookie {
		t.Errorf("with its address left out: %s, set %q", got, set)
	}
	// Another key (another cluster) names the addresses otherwise.
	h.srv.SetChallengeKey([]byte("another key, another cluster"))
	if _, again := send(set); again == "" || again == set {
		t.Errorf("a cookie under the old key still stuck: set %q", again)
	}
}

// sticky: client keeps a client on one address by its address, spreads
// the clients, and moves only the clients of an address that leaves.
func TestStickyClient(t *testing.T) {
	u := balancedUpstream(t, config.Balance{Sticky: config.StickyClient}, 1, 1, 1)
	client := func(ip string) *reqCtx { return &reqCtx{req: &engine.Request{ClientIP: ip}} }
	before := map[string]int{}
	used := map[int]int{}
	for i := range 60 {
		ip := "198.51.100." + string(rune('0'+i/10)) + string(rune('0'+i%10))
		first := u.pick(make([]bool, 3), client(ip))
		for range 5 {
			if got := u.pick(make([]bool, 3), client(ip)); got != first {
				t.Fatalf("%s moved from %d to %d", ip, first, got)
			}
		}
		before[ip] = first
		used[first]++
	}
	if len(used) != 3 || used[0] < 8 || used[1] < 8 || used[2] < 8 {
		t.Errorf("spread over the addresses: %v", used)
	}
	if a, b := u.pick(make([]bool, 3), client("2001:db8:1:2::1")), u.pick(make([]bool, 3), client("2001:db8:1:2::99")); a != b {
		t.Error("one /64, two addresses")
	}
	u.targets[0].down.Store(time.Now().Add(time.Minute).UnixNano())
	for ip, was := range before {
		got := u.pick(make([]bool, 3), client(ip))
		if was != 0 && got != was {
			t.Errorf("%s moved from %d to %d though its address stayed", ip, was, got)
		}
		if got == 0 {
			t.Errorf("%s went to the address left out", ip)
		}
	}
}
