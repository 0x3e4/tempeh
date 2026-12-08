package edge

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/0x3e4/tempeh/internal/config"
	"github.com/0x3e4/tempeh/internal/state"
)

// poolServer is a Server with what newUpstream needs.
func poolServer() *Server {
	cfg := config.Default()
	cfg.Robots.Enabled = false
	return &Server{cfg: cfg, log: slog.New(slog.NewTextHandler(io.Discard, nil))}
}

// addrs are addresses of weight 1.
func addrs(urls ...string) config.Upstreams {
	out := make(config.Upstreams, len(urls))
	for i, u := range urls {
		out[i] = config.Address{URL: u, Weight: 1}
	}
	return out
}

// deadURL is an address nothing listens at: connections are refused.
func deadURL(t *testing.T) string {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	l.Close()
	return "http://" + addr
}

type counted struct {
	*httptest.Server
	hits  atomic.Int64
	mu    sync.Mutex
	hosts []string
}

func countedServer(t *testing.T) *counted {
	c := &counted{}
	c.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c.hits.Add(1)
		c.mu.Lock()
		c.hosts = append(c.hosts, r.Host)
		c.mu.Unlock()
		io.Copy(io.Discard, r.Body)
		io.WriteString(w, "ok")
	}))
	t.Cleanup(c.Close)
	return c
}

// Requests take the addresses in turn; one that refuses connections is
// left out, and a request it never got goes on to the next.
func TestUpstreamSpreadsAndFailsOver(t *testing.T) {
	a, b := countedServer(t), countedServer(t)
	dead := deadURL(t)
	u, err := poolServer().newUpstream(addrs(dead, a.URL, b.URL), config.Health{}, "", false, config.TLSVerifyFull, false, false, config.Timeouts{})
	if err != nil {
		t.Fatal(err)
	}
	get := func() int {
		resp, err := u.client.Get(u.target.String() + "/page")
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	u.next.Store(uint64(len(u.targets) - 1)) // the dead one is next
	for range 10 {
		if code := get(); code != 200 {
			t.Fatalf("status %d", code)
		}
	}
	if a.hits.Load()+b.hits.Load() != 10 || a.hits.Load() < 3 || b.hits.Load() < 3 {
		t.Errorf("spread: a %d, b %d", a.hits.Load(), b.hits.Load())
	}
	if u.targets[0].down.Load() == 0 {
		t.Error("the dead address was not left out")
	}

	// Once its time is up it is tried again, and left out again.
	u.targets[0].down.Store(time.Now().Add(-time.Second).UnixNano())
	u.next.Store(uint64(len(u.targets) - 1))
	if code := get(); code != 200 || u.targets[0].down.Load() <= time.Now().UnixNano() {
		t.Errorf("after its time: %d, down until %d", code, u.targets[0].down.Load())
	}

	// Every address out: the one out longest is tried rather than none.
	for i, tg := range u.targets {
		tg.down.Store(time.Now().Add(time.Duration(i+1) * time.Minute).UnixNano())
	}
	if i := u.pick(make([]bool, len(u.targets)), nil); i != 0 {
		t.Errorf("all out: picked %d, want the one out longest", i)
	}
}

// A request with a body is not sent twice: the address may have read it.
// It fails there, and the next one goes to an address that answers.
func TestUpstreamNoSecondTryWithABody(t *testing.T) {
	a := countedServer(t)
	u, err := poolServer().newUpstream(addrs(deadURL(t), a.URL), config.Health{}, "", false, config.TLSVerifyFull, false, false, config.Timeouts{})
	if err != nil {
		t.Fatal(err)
	}
	post := func() error {
		req, _ := http.NewRequest("POST", u.target.String()+"/form", strings.NewReader("a=1"))
		req.GetBody = nil
		resp, err := u.RoundTrip(req)
		if err == nil {
			resp.Body.Close()
		}
		return err
	}
	u.next.Store(uint64(len(u.targets) - 1)) // the dead one is next
	if err := post(); err == nil || a.hits.Load() != 0 {
		t.Fatalf("a POST to the dead address: err %v, hits %d", err, a.hits.Load())
	}
	if err := post(); err != nil || a.hits.Load() != 1 {
		t.Fatalf("the next POST: err %v, hits %d", err, a.hits.Load())
	}
}

// host: upstream sends each address its own name, and a redirect to any of
// them comes back as the visitor's host.
func TestUpstreamOwnHostPerAddress(t *testing.T) {
	a, b := countedServer(t), countedServer(t)
	u, err := poolServer().newUpstream(addrs(a.URL, b.URL), config.Health{}, "upstream", false, config.TLSVerifyFull, false, false, config.Timeouts{})
	if err != nil {
		t.Fatal(err)
	}
	for range 4 {
		req, _ := http.NewRequest("GET", u.target.String()+"/", nil)
		req.Host = u.sendHost("shop.example.com")
		resp, err := u.RoundTrip(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
	}
	for _, c := range []*counted{a, b} {
		want := strings.TrimPrefix(c.URL, "http://")
		for _, h := range c.hosts {
			if h != want {
				t.Errorf("%s was sent Host %q", want, h)
			}
		}
	}
	if !u.sentName(strings.TrimPrefix(b.URL, "http://")) || u.sentName("other.example.com") {
		t.Error("sentName")
	}
}

// Through the whole edge: with one of two addresses down, pages still load,
// and /metrics says which address is out.
func TestUpstreamPoolThroughTheEdge(t *testing.T) {
	h := newHarness(t, "")
	dead := deadURL(t)
	u, err := h.srv.newUpstream(addrs(dead, h.upstream.URL), config.Health{}, "", false, config.TLSVerifyFull, false, false, config.Timeouts{})
	if err != nil {
		t.Fatal(err)
	}
	h.srv.upstream = u
	for range 4 {
		if resp, _ := h.get("/", aBrowser); resp.StatusCode != 200 {
			t.Fatalf("status %d", resp.StatusCode)
		}
	}
	var b strings.Builder
	h.srv.WriteMetrics(&b)
	m := b.String()
	if !strings.Contains(m, `tempeh_upstream_up{upstream="`+dead+`",route="",backend=""} 0`) ||
		!strings.Contains(m, `tempeh_upstream_up{upstream="`+h.upstream.URL+`",route="",backend=""} 1`) {
		t.Errorf("metrics:\n%s", m)
	}
	if got := h.srv.MainUpstream(); got != dead+", "+h.upstream.URL {
		t.Errorf("main upstream %q", got)
	}
	// The status says which address is out, why, and until when.
	st := h.srv.UpstreamTargets()
	if len(st) != 2 || st[0].Up || !strings.Contains(st[0].Why, "connection refused") || st[0].Until.IsZero() || !st[1].Up || st[1].Why != "" {
		t.Errorf("status %+v", st)
	}
}

// A body that ends on the client's side, refused by the body limits in its
// streamed part or cut off by the client, fails the upstream request for
// no fault of the address: it stays in use, and a sticky visitor stays
// with it.
func TestUpstreamClientBodyNotChargedToAddress(t *testing.T) {
	h := newHarness(t, "limits: {buffer_body: 1024}\n")
	a, b := countedServer(t), countedServer(t)
	u, err := h.srv.newUpstream(addrs(a.URL, b.URL), config.Health{}, "", false, config.TLSVerifyFull, false, false, config.Timeouts{})
	if err != nil {
		t.Fatal(err)
	}
	h.srv.upstream = u
	allUp := func(when string) {
		t.Helper()
		for _, st := range h.srv.UpstreamTargets() {
			if !st.Up || st.Why != "" {
				t.Fatalf("%s: %s left out: %q", when, st.URL, st.Why)
			}
		}
	}
	post := func(body io.Reader) int {
		req := httptest.NewRequest("POST", "http://shop.example.com/upload", body)
		for k, v := range aBrowser {
			req.Header.Set(k, v)
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rec := httptest.NewRecorder()
		h.srv.ServeHTTP(rec, req)
		return rec.Code
	}
	pad := "pad=" + strings.Repeat("p", 4000)
	for range 2 { // one per address
		if code := post(strings.NewReader(pad + "&__proto__=1")); code != http.StatusForbidden {
			t.Fatalf("a denied field after the buffered part: status %d", code)
		}
	}
	allUp("after the body limits refused the rest")
	for range 2 {
		post(io.MultiReader(strings.NewReader(pad), iotestErr{}))
	}
	allUp("after the client stopped sending")
	if resp, _ := h.get("/", aBrowser); resp.StatusCode != 200 {
		t.Fatalf("a request after them: status %d", resp.StatusCode)
	}
}

// iotestErr is a body the client stops sending: its read deadline passed.
type iotestErr struct{}

func (iotestErr) Read([]byte) (int, error) { return 0, errors.New("i/o timeout") }

// Weights share the requests out, spread rather than in runs, and a backup
// takes requests only while the others are out.
func TestUpstreamWeightsAndBackup(t *testing.T) {
	a, b, c := countedServer(t), countedServer(t), countedServer(t)
	up := config.Upstreams{{URL: a.URL, Weight: 3}, {URL: b.URL, Weight: 1}, {URL: c.URL, Weight: 1, Backup: true}}
	u, err := poolServer().newUpstream(up, config.Health{}, "", false, config.TLSVerifyFull, false, false, config.Timeouts{})
	if err != nil {
		t.Fatal(err)
	}
	if got := schedule(u.targets); !slices.Equal(got, []int{0, 0, 1, 0}) {
		t.Errorf("schedule %v, want the weights spread out", got)
	}
	get := func() {
		resp, err := u.client.Get(u.target.String() + "/")
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
	}
	for range 40 {
		get()
	}
	if a.hits.Load() != 30 || b.hits.Load() != 10 || c.hits.Load() != 0 {
		t.Fatalf("by weight: a %d, b %d, backup %d", a.hits.Load(), b.hits.Load(), c.hits.Load())
	}
	// Both others out: the backup takes over.
	later := time.Now().Add(time.Minute).UnixNano()
	u.targets[0].down.Store(later)
	u.targets[1].sick.Store(true)
	get()
	if c.hits.Load() != 1 {
		t.Fatalf("backup: %d", c.hits.Load())
	}
}

// The health check takes an address out after fall failures in a row and
// back after rise passes, asks the port and Host it names, and the loop
// runs it on its own.
func TestUpstreamHealthCheck(t *testing.T) {
	var status atomic.Int64
	status.Store(200)
	var mu sync.Mutex
	var seen []string
	check := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen = append(seen, r.Host+" "+r.URL.RequestURI()+" "+r.UserAgent())
		mu.Unlock()
		w.WriteHeader(int(status.Load()))
	}))
	defer check.Close()
	_, port, _ := net.SplitHostPort(strings.TrimPrefix(check.URL, "http://"))
	p, _ := strconv.Atoi(port)
	a, b := countedServer(t), countedServer(t)
	h := config.Health{Path: "/healthz?full=1", Interval: time.Second, Timeout: time.Second, Host: "health.example.com", Port: p, Fall: 2, Rise: 2}
	s := poolServer()
	u, err := s.newUpstream(addrs(a.URL, b.URL), h, "", false, config.TLSVerifyFull, false, false, config.Timeouts{})
	if err != nil {
		t.Fatal(err)
	}
	ta := u.targets[0]
	ctx := context.Background()
	status.Store(503)
	u.check(ctx, ta)
	if ta.sick.Load() {
		t.Fatal("out after one failure, fall is 2")
	}
	u.check(ctx, ta)
	if !ta.sick.Load() {
		t.Fatal("not out after two failures")
	}
	if w := ta.why.Load(); w == nil || *w != "health check: status 503" {
		t.Errorf("why: %v", w)
	}
	for range 6 {
		resp, err := u.client.Get(u.target.String() + "/")
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
	}
	if a.hits.Load() != 0 || b.hits.Load() != 6 {
		t.Fatalf("while out: a %d, b %d", a.hits.Load(), b.hits.Load())
	}
	status.Store(204)
	u.check(ctx, ta)
	if !ta.sick.Load() {
		t.Fatal("back after one pass, rise is 2")
	}
	u.check(ctx, ta)
	if ta.sick.Load() {
		t.Fatal("not back after two passes")
	}
	mu.Lock()
	if len(seen) == 0 || seen[0] != "health.example.com /healthz?full=1 tempeh health check" {
		t.Errorf("checks seen: %q", seen)
	}
	mu.Unlock()

	// The status list takes only what it names.
	u.health.Status = []int{200}
	status.Store(204)
	if err := u.probe(ctx, ta); err == nil {
		t.Error("204 passed a check that asks for 200")
	}

	// The loop checks every address on its own.
	s.upstream = u
	s.Routes, _ = state.NewRoutes("")
	s.SetLimits(s.cfg)
	runCtx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() { s.checkUpstreams(runCtx); close(done) }()
	deadline := time.Now().Add(3 * time.Second)
	for u.targets[1].nextCheck.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	cancel()
	<-done
	if u.targets[1].nextCheck.Load() == 0 {
		t.Error("the loop checked nothing")
	}
}
