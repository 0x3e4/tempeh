package edge

import (
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/0x3e4/tempeh/internal/config"
)

// poolServer is a Server with what newUpstream needs.
func poolServer() *Server {
	cfg := config.Default()
	cfg.Robots.Enabled = false
	return &Server{cfg: cfg, log: slog.New(slog.NewTextHandler(io.Discard, nil))}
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
	u, err := poolServer().newUpstream([]string{dead, a.URL, b.URL}, "", false, config.TLSVerifyFull, false)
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
	if i := u.pick(make([]bool, len(u.targets))); i != 0 {
		t.Errorf("all out: picked %d, want the one out longest", i)
	}
}

// A request with a body is not sent twice: the address may have read it.
// It fails there, and the next one goes to an address that answers.
func TestUpstreamNoSecondTryWithABody(t *testing.T) {
	a := countedServer(t)
	u, err := poolServer().newUpstream([]string{deadURL(t), a.URL}, "", false, config.TLSVerifyFull, false)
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
	u, err := poolServer().newUpstream([]string{a.URL, b.URL}, "upstream", false, config.TLSVerifyFull, false)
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
	u, err := h.srv.newUpstream([]string{dead, h.upstream.URL}, "", false, config.TLSVerifyFull, false)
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
	if !strings.Contains(m, `tempeh_upstream_up{upstream="`+dead+`",route=""} 0`) ||
		!strings.Contains(m, `tempeh_upstream_up{upstream="`+h.upstream.URL+`",route=""} 1`) {
		t.Errorf("metrics:\n%s", m)
	}
	if got := h.srv.MainUpstream(); got != dead+", "+h.upstream.URL {
		t.Errorf("main upstream %q", got)
	}
}
