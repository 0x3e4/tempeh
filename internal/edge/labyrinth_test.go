package edge

import (
	"io"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/0x3e4/tempeh/internal/engine"
	"github.com/0x3e4/tempeh/internal/events"
)

const crawlerUA = "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; ExampleTrainer/1.0)"

// mazeHarness sends a made-up training crawler into the labyrinth, with no
// delay, and blocks /refused.
func mazeHarness(t *testing.T, extra string) *harness {
	t.Helper()
	return withRules(t, `  - id: into-the-maze
    when: req.ua.contains("ExampleTrainer")
    action: labyrinth
  - id: refused
    when: req.path == "/refused"
    action: block
  - id: suspicious
    when: req.path.startsWith("/suspicious")
    score: 100
`, "labyrinth: {delay: 0s, links: 5}\n"+extra)
}

// fetchAs gets path as ua, and returns the response, its body and decision.
func (h *harness) fetchAs(path, ua string) (*http.Response, string, events.Event) {
	h.t.Helper()
	req, _ := http.NewRequest("GET", h.front.URL+path, nil)
	req.Header.Set("User-Agent", ua)
	req.Header.Set("Accept", "text/html")
	resp, err := h.front.Client().Do(req)
	if err != nil {
		h.t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	return resp, string(b), h.srv.Events.Recent(1, nil)[0]
}

var mazeHref = regexp.MustCompile(`<a href="([^"]+)">`)

// A crawler the rules send in gets a page of the labyrinth, the same one
// every time for an address, with signed links; the upstream sees nothing.
func TestLabyrinthPages(t *testing.T) {
	h := mazeHarness(t, "")
	resp, page, ev := h.fetchAs("/blog/some-article", crawlerUA)
	if resp.StatusCode != 200 || !strings.HasPrefix(resp.Header.Get("Content-Type"), "text/html") || resp.Header.Get("X-Robots-Tag") != "noindex" ||
		ev.Decision.Action != engine.ActionLabyrinth || ev.Decision.Reason != "into-the-maze" || h.hits.Load() != 0 {
		t.Fatalf("labyrinth: %d %v %+v, upstream hits %d", resp.StatusCode, resp.Header, ev.Decision, h.hits.Load())
	}
	links := mazeHref.FindAllStringSubmatch(page, -1)
	if len(links) != 5 || !strings.Contains(page, `<meta name="robots" content="noindex">`) {
		t.Fatalf("page: %d links\n%s", len(links), page)
	}
	for _, l := range links {
		if !mazeLink.MatchString(l[1]) || !h.srv.isMazeLink("127.0.0.1", l[1]) {
			t.Fatalf("not a signed link: %s", l[1])
		}
	}
	if _, again, _ := h.fetchAs("/blog/some-article", crawlerUA); again != page {
		t.Fatal("the same address gave another page")
	}
	if _, other, _ := h.fetchAs("/blog/another-article", crawlerUA); other == page {
		t.Fatal("another address gave the same page")
	}
	if h.srv.Counters.Labyrinth.Load() != 3 {
		t.Errorf("pages counted: %d", h.srv.Counters.Labyrinth.Load())
	}

	// Its links lead further in, whoever follows them; the upstream never
	// sees them.
	link := links[0][1]
	resp, next, ev := h.fetchAs(link, browserUA)
	if resp.StatusCode != 200 || ev.Decision.Action != engine.ActionLabyrinth || !ev.Request.Labyrinth || h.hits.Load() != 0 ||
		!slices.ContainsFunc(ev.Decision.Matches, func(m engine.Match) bool { return m.Rule == "labyrinth.link" }) || next == page {
		t.Fatalf("a link followed: %d %+v, upstream hits %d", resp.StatusCode, ev.Decision, h.hits.Load())
	}

	// A forged link, or one for another host, is an ordinary address.
	forged := link[:len(link)-1] + map[bool]string{true: "b", false: "a"}[strings.HasSuffix(link, "a")]
	if _, _, ev := h.fetchAs(forged, browserUA); ev.Request.Labyrinth || ev.Decision.Action == engine.ActionLabyrinth || h.hits.Load() != 1 {
		t.Fatalf("a forged link: %+v, upstream hits %d", ev.Decision, h.hits.Load())
	}
	if h.srv.isMazeLink("shop.example.com", link) {
		t.Fatal("a link of one host counted on another")
	}
}

// An explicit block wins over the labyrinth, the labyrinth over a block by
// score, and a block keeps a link of the labyrinth's blocked.
func TestLabyrinthOrder(t *testing.T) {
	h := mazeHarness(t, "")
	if _, _, ev := h.fetchAs("/refused", crawlerUA); ev.Decision.Action != engine.ActionBlock {
		t.Fatalf("an explicit block: %+v", ev.Decision)
	}
	if resp, _, ev := h.fetchAs("/suspicious", crawlerUA); ev.Decision.Action != engine.ActionLabyrinth || resp.StatusCode != 200 {
		t.Fatalf("a block by score: %d %+v", resp.StatusCode, ev.Decision)
	}
	if _, _, ev := h.fetchAs("/suspicious", browserUA); ev.Decision.Action != engine.ActionBlock {
		t.Fatalf("score alone: %+v", ev.Decision)
	}
}

// An auth request passes no page on: the labyrinth is a block there.
func TestLabyrinthAuthRequest(t *testing.T) {
	h := mazeHarness(t, "trusted_proxies: [127.0.0.1]\nauth: {enabled: true}\n")
	resp, _ := h.ask(AuthPath, "GET", "/blog/x", map[string]string{"User-Agent": crawlerUA})
	if ev := h.last(); resp.StatusCode != http.StatusForbidden || ev.Decision.Action != engine.ActionBlock ||
		!strings.Contains(ev.Decision.Reason, "labyrinth: an auth request gets the block") {
		t.Fatalf("auth request: %d %+v", resp.StatusCode, ev.Decision)
	}
}

// Each page is held for labyrinth.delay.
func TestLabyrinthDelay(t *testing.T) {
	h := withRules(t, `  - id: into-the-maze
    when: req.ua.contains("ExampleTrainer")
    action: labyrinth
`, "labyrinth: {delay: 300ms}\n")
	start := time.Now()
	resp, _, ev := h.fetchAs("/a", crawlerUA)
	if took := time.Since(start); resp.StatusCode != 200 || ev.Decision.Action != engine.ActionLabyrinth || took < 300*time.Millisecond {
		t.Fatalf("held %s: %d %+v", took, resp.StatusCode, ev.Decision)
	}
}
