package edge

import (
	"bytes"
	"compress/gzip"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/0x3e4/tempeh/internal/config"
	"github.com/0x3e4/tempeh/internal/engine"
	"github.com/0x3e4/tempeh/internal/events"
)

// robotsSite is an upstream whose robots.txt differs by host: a file,
// gzipped, none (404), down (503), a redirect; it counts tempeh's own
// fetches of it and what reached it as a visitor's request.
type robotsSite struct {
	srv     *httptest.Server
	mu      sync.Mutex
	own     map[string]int // tempeh's fetches of /robots.txt, by host
	visitor map[string]int // other requests, by host and path
	file    string         // add.example.com's file
}

func newRobotsSite(t *testing.T) *robotsSite {
	s := &robotsSite{own: map[string]int{}, visitor: map[string]int{}, file: "User-agent: *\nDisallow: /private/\n"}
	s.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host := strings.Split(r.Host, ".")[0]
		s.mu.Lock()
		own := r.URL.Path == RobotsPath && r.UserAgent() == "tempeh robots.txt check"
		if own {
			s.own[host]++
		} else {
			s.visitor[host+" "+r.Method+" "+r.URL.Path]++
		}
		file := s.file
		s.mu.Unlock()
		if r.URL.Path != RobotsPath {
			io.WriteString(w, "page")
			return
		}
		switch host {
		case "add", "repl", "plain":
			io.WriteString(w, file)
		case "gz":
			w.Header().Set("Content-Encoding", "gzip")
			zw := gzip.NewWriter(w)
			io.WriteString(zw, file)
			zw.Close()
		case "none":
			http.NotFound(w, r)
		case "down":
			http.Error(w, "down", http.StatusServiceUnavailable)
		case "moved":
			w.Header().Set("Location", "https://elsewhere.example.org/robots.txt")
			w.WriteHeader(http.StatusMovedPermanently)
		}
	}))
	t.Cleanup(s.srv.Close)
	return s
}

func (s *robotsSite) count(m map[string]int, key string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return m[key]
}

const robotsLines = "User-agent: GPTBot\nUser-agent: CCBot\nDisallow: /tempeh-only\n"

func robotsYAML(site *robotsSite, lines string) string {
	y := "routes:\n"
	for _, h := range []string{"add", "repl", "plain", "gz", "none", "down", "moved"} {
		y += "  " + h + ".example.com: {upstream: " + site.srv.URL + "}\n"
	}
	indent := func(s string) string {
		return "        " + strings.ReplaceAll(strings.TrimRight(s, "\n"), "\n", "\n        ") + "\n"
	}
	y += "robots:\n  hosts:\n"
	for _, h := range []string{"add", "gz", "none", "down", "moved"} {
		y += "    " + h + ".example.com:\n      mode: add\n      text: |\n" + indent(lines)
	}
	y += "    repl.example.com:\n      mode: replace\n      text: |\n" + indent("User-agent: *\nDisallow: /\n")
	return y
}

// robotsAsk sends a request for path on host and reads the answer whole.
func (h *harness) robotsAsk(method, host, path string, hdr map[string]string) (*http.Response, string, events.Event) {
	h.t.Helper()
	req, _ := http.NewRequest(method, h.front.URL+path, nil)
	req.Host = host
	req.Header.Set("User-Agent", browserUA)
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := h.front.Client().Do(req)
	if err != nil {
		h.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp, string(b), h.srv.Events.Recent(1, nil)[0]
}

// tempeh answers GET and HEAD of /robots.txt itself on a host of
// robots.hosts: the upstream's file with the lines after it, or the lines
// alone; where the upstream's file can't be read, 503.
func TestOwnRobotsServed(t *testing.T) {
	site := newRobotsSite(t)
	h := newHarness(t, robotsYAML(site, robotsLines))
	want := "User-agent: *\nDisallow: /private/\n\n" + robotsLines

	resp, body, ev := h.robotsAsk("GET", "add.example.com", "/robots.txt", nil)
	if resp.StatusCode != http.StatusOK || body != want {
		t.Fatalf("add: %d %q, want %q", resp.StatusCode, body, want)
	}
	if ev.Decision.Action != engine.ActionAllow || ev.Request.Status != http.StatusOK {
		t.Errorf("add: logged as %+v %d", ev.Decision, ev.Request.Status)
	}
	for k, v := range map[string]string{"Content-Type": "text/plain; charset=utf-8", "Cache-Control": "max-age=300", "X-Content-Type-Options": "nosniff"} {
		if got := resp.Header.Get(k); got != v {
			t.Errorf("%s: %q, want %q", k, got, v)
		}
	}
	if n := site.count(site.visitor, "add GET /robots.txt"); n != 0 {
		t.Errorf("the client's request reached the upstream %d times: tempeh answers it", n)
	}
	if site.count(site.own, "add") == 0 {
		t.Error("the upstream's file was not read")
	}
	etag := resp.Header.Get("ETag")
	if etag == "" {
		t.Fatal("no ETag")
	}
	if resp, body, _ := h.robotsAsk("GET", "add.example.com", "/robots.txt", map[string]string{"If-None-Match": etag}); resp.StatusCode != http.StatusNotModified || body != "" {
		t.Errorf("If-None-Match: %d %q", resp.StatusCode, body)
	}
	if resp, body, _ := h.robotsAsk("HEAD", "add.example.com", "/robots.txt", nil); resp.StatusCode != http.StatusOK || body != "" || resp.ContentLength != int64(len(want)) {
		t.Errorf("HEAD: %d %q length %d", resp.StatusCode, body, resp.ContentLength)
	}
	if _, body, _ := h.robotsAsk("GET", "add.example.com", "/robots.txt?from=bot", nil); body != want {
		t.Errorf("with a query: %q", body)
	}
	if _, body, _ := h.robotsAsk("GET", "gz.example.com", "/robots.txt", nil); body != want {
		t.Errorf("gzipped upstream: %q", body)
	}
	if resp, body, _ := h.robotsAsk("GET", "none.example.com", "/robots.txt", nil); resp.StatusCode != http.StatusOK || body != robotsLines {
		t.Errorf("no upstream file: %d %q, want the lines alone", resp.StatusCode, body)
	}
	for _, host := range []string{"down.example.com", "moved.example.com"} {
		if resp, body, _ := h.robotsAsk("GET", host, "/robots.txt", nil); resp.StatusCode != http.StatusServiceUnavailable || resp.Header.Get("Retry-After") == "" || strings.Contains(body, "Disallow") {
			t.Errorf("%s: %d %q: the lines alone would allow what the file may forbid", host, resp.StatusCode, body)
		}
	}
	before := site.count(site.own, "repl")
	if resp, body, _ := h.robotsAsk("GET", "repl.example.com", "/robots.txt", nil); resp.StatusCode != http.StatusOK || body != "User-agent: *\nDisallow: /\n" {
		t.Errorf("replace: %d %q", resp.StatusCode, body)
	}
	if site.count(site.own, "repl") != before || site.count(site.visitor, "repl GET /robots.txt") != 0 {
		t.Error("replace asked the upstream for its file")
	}

	// What tempeh does not answer goes on as before.
	if _, body, _ := h.robotsAsk("GET", "plain.example.com", "/robots.txt", nil); body != site.file || site.count(site.visitor, "plain GET /robots.txt") != 1 {
		t.Errorf("a host without an entry: %q, not the upstream's own answer", body)
	}
	if h.robotsAsk("POST", "add.example.com", "/robots.txt", nil); site.count(site.visitor, "add POST /robots.txt") != 1 {
		t.Error("a POST is the upstream's to answer")
	}
	if _, body, _ := h.robotsAsk("GET", "add.example.com", "/ROBOTS.TXT", nil); body != "page" {
		t.Errorf("another path: %q", body)
	}
	// Only once the rules let the request through.
	if resp, body, ev := h.robotsAsk("GET", "add.example.com", "/robots.txt", sqlmap); resp.StatusCode == http.StatusOK || strings.Contains(body, "Disallow") || ev.Decision.Action != engine.ActionBlock {
		t.Errorf("a blocked client: %d %q %+v", resp.StatusCode, body, ev.Decision)
	}
}

// The bots are held to the file tempeh answers, the lines added included;
// a reload that changes them holds the bots to the new ones, not to a
// file read before.
func TestOwnRobotsHeldTo(t *testing.T) {
	site := newRobotsSite(t)
	h := newHarness(t, robotsYAML(site, robotsLines))
	ccbot := map[string]string{"User-Agent": "CCBot/2.0 (https://commoncrawl.org/faq/)"}
	robotsOf := func(host, path string) (string, events.Event) {
		t.Helper()
		var ev events.Event
		for i := 0; i < 200; i++ {
			if _, _, ev = h.robotsAsk("GET", host, path, ccbot); ev.Request.Robots != "" {
				break
			}
			time.Sleep(5 * time.Millisecond)
		}
		return ev.Request.Robots, ev
	}
	if got, ev := robotsOf("add.example.com", "/tempeh-only/x"); got != "disallow" || ev.Decision.Reason != "robots-txt-ignored" {
		t.Fatalf("a line tempeh added: %q %+v", got, ev.Decision)
	}
	if got, _ := robotsOf("add.example.com", "/private/x"); got != "allow" {
		// CCBot's own group (tempeh's lines) is the one it follows, as
		// RFC 9309 has it: the * group does not apply to it.
		t.Fatalf("the upstream's * group for a bot with a group of its own: %q", got)
	}
	if got, _ := robotsOf("none.example.com", "/tempeh-only"); got != "disallow" {
		t.Fatalf("no upstream file, the lines alone: %q", got)
	}
	if got, _ := robotsOf("repl.example.com", "/anything"); got != "disallow" {
		t.Fatalf("replace: %q", got)
	}
	// down: unknown, and stays so: no bot held to a guess.
	for i := 0; i < 20; i++ {
		if _, _, ev := h.robotsAsk("GET", "down.example.com", "/tempeh-only", ccbot); ev.Request.Robots != "" {
			t.Fatalf("an unread upstream file: %q", ev.Request.Robots)
		}
		time.Sleep(5 * time.Millisecond)
	}

	// A reload with other lines: the bots are held to them at once.
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "c.yaml"), []byte("upstream: "+h.upstream.URL+"\npolicies: [../../policies]\n"+
		robotsYAML(site, "User-agent: CCBot\nDisallow: /changed\n")), 0o644)
	fresh, err := config.Load(filepath.Join(dir, "c.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	h.srv.SetLimits(fresh)
	if got, _ := robotsOf("add.example.com", "/tempeh-only/x"); got != "allow" {
		t.Fatalf("after the reload, an old line: %q", got)
	}
	if got, _ := robotsOf("add.example.com", "/changed"); got != "disallow" {
		t.Fatalf("after the reload, a new line: %q", got)
	}
	// A reload that leaves robots.hosts as it was keeps what was read.
	n := site.count(site.own, "add")
	h.srv.SetLimits(fresh)
	robotsOf("add.example.com", "/changed")
	if site.count(site.own, "add") != n {
		t.Error("a reload without a change to robots.hosts read the files again")
	}
}

// The search crawls by the file tempeh answers; the dashboard sees the
// upstream's own and what goes out in its place.
func TestOwnRobotsCrawlAndView(t *testing.T) {
	site := newRobotsSite(t)
	h := newHarness(t, robotsYAML(site, robotsLines))
	ctx := context.Background()
	f, err := h.srv.CrawlGet(ctx, "add.example.com", RobotsPath, 512<<10)
	if err != nil || f.Status != http.StatusOK || string(f.Body) != "User-agent: *\nDisallow: /private/\n\n"+robotsLines {
		t.Fatalf("crawl, add: %v %d %q", err, f.Status, f.Body)
	}
	if f, _ := h.srv.CrawlGet(ctx, "down.example.com", RobotsPath, 512<<10); f.Status != http.StatusServiceUnavailable || len(f.Body) != 0 {
		t.Fatalf("crawl, down: %d %q: the crawl must wait", f.Status, f.Body)
	}
	if f, _ := h.srv.CrawlGet(ctx, "repl.example.com", RobotsPath, 512<<10); string(f.Body) != "User-agent: *\nDisallow: /\n" {
		t.Fatalf("crawl, replace: %q", f.Body)
	}
	if f, _ := h.srv.CrawlGet(ctx, "plain.example.com", RobotsPath, 512<<10); string(f.Body) != site.file {
		t.Fatalf("crawl, no entry: %q", f.Body)
	}

	v := h.srv.ViewRobots(ctx, "add.example.com", nil)
	if v.Upstream.Status != http.StatusOK || string(v.Upstream.Body) != site.file || v.Entry == nil || v.Served == nil ||
		string(v.Served.Body) != "User-agent: *\nDisallow: /private/\n\n"+robotsLines {
		t.Fatalf("view, add: %+v", v)
	}
	// A draft, not saved: what would go out with it.
	v = h.srv.ViewRobots(ctx, "plain.example.com", &config.RobotsHost{Mode: config.RobotsAdd, Text: "User-agent: x\r\nDisallow: /\r\n"})
	if v.Served == nil || !bytes.HasSuffix(v.Served.Body, []byte("\n\nUser-agent: x\nDisallow: /\n")) {
		t.Fatalf("view, a draft: %+v", v.Served)
	}
	v = h.srv.ViewRobots(ctx, "plain.example.com", nil)
	if v.Entry != nil || v.Served != nil || string(v.Upstream.Body) != site.file {
		t.Fatalf("view, no entry: %+v", v)
	}
	v = h.srv.ViewRobots(ctx, "down.example.com", nil)
	if v.Upstream.Status != http.StatusServiceUnavailable || v.Served == nil || v.Served.Status != http.StatusServiceUnavailable {
		t.Fatalf("view, down: %+v", v)
	}
}

// The upstream's file is read as a crawler's GET of it through tempeh
// reaches it: under the upstream's own path, as https; a host without an
// entry is read the same way. What tempeh answers is kept a while: crawlers
// asking again cost the upstream nothing until a reload changes the lines.
func TestOwnRobotsLikeAVisitor(t *testing.T) {
	var mu sync.Mutex
	fetched := 0
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Forwarded-Proto") != "https" {
			// An app behind a proxy that ended TLS sends plain HTTP on.
			http.Redirect(w, r, "https://"+r.Host+r.URL.Path, http.StatusMovedPermanently)
			return
		}
		switch r.URL.Path {
		case "/site/robots.txt":
		case "/files/robots.txt/": // a route that takes /robots.txt off
			io.WriteString(w, "User-agent: *\nDisallow: /files-only/\n")
			return
		case "/down/robots.txt":
			http.Error(w, "down", http.StatusServiceUnavailable)
			return
		default:
			http.NotFound(w, r)
			return
		}
		mu.Lock()
		fetched++
		mu.Unlock()
		io.WriteString(w, "User-agent: *\nDisallow: /secret/\n\nUser-agent: Googlebot\n")
	}))
	t.Cleanup(up.Close)
	count := func() int { mu.Lock(); defer mu.Unlock(); return fetched }
	yaml := "routes:\n  base.example.com: {upstream: " + up.URL + "/site}\n  bare.example.com: {upstream: " + up.URL + "/site}\n" +
		"  gone.example.com: {upstream: " + up.URL + "/gone}\n  down.example.com: {upstream: " + up.URL + "/down}\n" +
		"  strip.example.com:\n    - {path: /robots.txt, strip_prefix: true, upstream: " + up.URL + "/files/robots.txt}\n    - {upstream: " + up.URL + "/site}\n" +
		"robots:\n  hosts:\n    base.example.com:\n      mode: add\n      text: |\n        User-agent: GPTBot\n        Disallow: /\n" +
		"    strip.example.com:\n      mode: add\n      text: \"User-agent: GPTBot\\nDisallow: /\\n\"\n"
	h := newHarness(t, yaml)

	want := "User-agent: *\nDisallow: /secret/\n\nUser-agent: Googlebot\nDisallow:\n\nUser-agent: GPTBot\nDisallow: /\n"
	resp, body, _ := h.robotsAsk("GET", "base.example.com", "/robots.txt", nil)
	if resp.StatusCode != http.StatusOK || body != want {
		t.Fatalf("add under the upstream's path: %d %q, want %q", resp.StatusCode, body, want)
	}
	f, err := h.srv.robotsFile(context.Background(), "bare.example.com")
	if err != nil || f.Allowed("Googlebot", "/x") != true || f.Allowed("CCBot", "/secret/x") {
		t.Fatalf("a host without an entry, read as a visitor's GET: %v", err)
	}
	if f, err := h.srv.robotsFile(context.Background(), "gone.example.com"); err != nil || !f.Allowed("CCBot", "/secret/x") {
		t.Errorf("no file (404): no rules, not unknown: %v", err)
	}
	if _, err := h.srv.robotsFile(context.Background(), "down.example.com"); err == nil {
		t.Error("a 503 for the file: unknown, not no rules")
	}
	if _, body, _ := h.robotsAsk("GET", "strip.example.com", "/robots.txt", nil); body != "User-agent: *\nDisallow: /files-only/\n\nUser-agent: GPTBot\nDisallow: /\n" {
		t.Errorf("through a route that takes a prefix off: %q", body)
	}

	n := count()
	for i := 0; i < 20; i++ {
		if _, got, _ := h.robotsAsk("GET", "base.example.com", "/robots.txt", nil); got != want {
			t.Fatalf("asked again: %q", got)
		}
	}
	if count() != n {
		t.Errorf("20 more GETs read the upstream's file %d more times", count()-n)
	}
	h.srv.SetLimits(h.srv.cfg)
	if h.robotsAsk("GET", "base.example.com", "/robots.txt", nil); count() != n {
		t.Error("a reload without a change to robots.hosts dropped what tempeh answers")
	}
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "c.yaml"), []byte("upstream: "+h.upstream.URL+"\npolicies: [../../policies]\n"+
		strings.Replace(yaml, "GPTBot", "CCBot", 1)), 0o644)
	fresh, err := config.Load(filepath.Join(dir, "c.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	h.srv.SetLimits(fresh)
	if _, got, _ := h.robotsAsk("GET", "base.example.com", "/robots.txt", nil); !strings.HasSuffix(got, "User-agent: CCBot\nDisallow: /\n") {
		t.Errorf("after a reload with other lines: %q", got)
	}
}

// The answers kept are made once for all who ask at the same time, and
// bounded in number and bytes; a build that panics or ends after a reset
// is not kept.
func TestRobotsAnswersKept(t *testing.T) {
	var a robotsAnswers
	var mu sync.Mutex
	builds := 0
	build := func(size int) func() robotsAnswer {
		return func() robotsAnswer {
			mu.Lock()
			builds++
			mu.Unlock()
			time.Sleep(10 * time.Millisecond)
			return robotsAnswer{ok: true, served: RobotsServed{Status: 200, Body: make([]byte, size)}}
		}
	}
	built := func() int { mu.Lock(); defer mu.Unlock(); return builds }

	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); a.get("one", build(10)) }()
	}
	wg.Wait()
	if built() != 1 {
		t.Fatalf("50 at once: %d builds", built())
	}

	// Bytes: files that pass robotsKeepBytes together are answered, not
	// kept.
	a.reset()
	big := 4 << 20
	for i := 0; i < 6; i++ {
		if got := a.get(strconv.Itoa(i), build(big)); len(got.served.Body) != big {
			t.Fatalf("answer %d: %d bytes", i, len(got.served.Body))
		}
	}
	if a.bytes > robotsKeepBytes || len(a.m) != robotsKeepBytes/big {
		t.Fatalf("kept %d answers, %d bytes (at most %d)", len(a.m), a.bytes, robotsKeepBytes)
	}
	n := built()
	a.get("5", build(big)) // not kept: made again
	a.get("0", build(big)) // kept
	if built() != n+1 {
		t.Errorf("past the bytes: %d builds, want %d", built()-n, 1)
	}
	// One past robotsKeep is made again in its place, its bytes freed.
	a.mu.Lock()
	a.m["0"].at = time.Now().Add(-2 * robotsKeep)
	a.mu.Unlock()
	a.get("0", build(big))
	if _, kept := a.m["0"]; !kept || a.bytes != robotsKeepBytes || built() != n+2 {
		t.Errorf("made again: kept %v, %d bytes, %d builds", kept, a.bytes, built()-n)
	}
	// A new one past the bytes: those past robotsKeep make room for it.
	a.mu.Lock()
	for _, k := range a.m {
		k.at = time.Now().Add(-2 * robotsKeep)
	}
	a.swept = time.Time{}
	a.mu.Unlock()
	a.get("new", build(big))
	if _, kept := a.m["new"]; !kept || a.bytes != big {
		t.Errorf("after a sweep: kept %v, %d bytes", kept, a.bytes)
	}

	// Number: past robotsKeepMax, answered and not kept.
	a.reset()
	for i := 0; i < robotsKeepMax+3; i++ {
		a.get("n"+strconv.Itoa(i), func() robotsAnswer { return robotsAnswer{ok: true} })
	}
	if len(a.m) != robotsKeepMax {
		t.Errorf("kept %d, at most %d", len(a.m), robotsKeepMax)
	}

	// A panic: those waiting are answered, and the next ask builds again.
	a.reset()
	func() {
		defer func() { recover() }()
		a.get("p", func() robotsAnswer { panic("boom") })
	}()
	if got := a.get("p", build(1)); !got.ok {
		t.Error("after a panic, no answer")
	}

	// A reset while one is made: it is answered, not kept.
	a.reset()
	release := make(chan struct{})
	go func() {
		<-release
		a.reset()
	}()
	a.get("r", func() robotsAnswer { close(release); time.Sleep(20 * time.Millisecond); return robotsAnswer{ok: true} })
	if _, kept := a.m["r"]; kept || a.bytes != 0 {
		t.Errorf("an answer made before a reset was kept: %d bytes", a.bytes)
	}
	// ... also where another was asked for after the reset.
	release2 := make(chan struct{})
	go func() { <-release2; a.reset() }()
	a.get("r", func() robotsAnswer {
		close(release2)
		time.Sleep(20 * time.Millisecond)
		a.get("after", build(7))
		return robotsAnswer{ok: true, served: RobotsServed{Body: make([]byte, 5)}}
	})
	if _, kept := a.m["r"]; kept || a.bytes != 7 {
		t.Errorf("after a reset and another ask: kept %v, %d bytes, want 7", kept, a.bytes)
	}
}
