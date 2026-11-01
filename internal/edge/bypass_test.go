package edge

import (
	"io"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/0x3e4/tempeh/internal/events"
	"github.com/0x3e4/tempeh/internal/state"
)

func (h *harness) askAs(host string, hdr map[string]string) (int, events.Event) {
	h.t.Helper()
	req, _ := http.NewRequest("GET", h.front.URL+"/.env", nil)
	req.Host = host
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := h.front.Client().Do(req)
	if err != nil {
		h.t.Fatal(err)
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, resp.Body)
	return resp.StatusCode, h.srv.Events.Recent(1, nil)[0]
}

var sqlmap = map[string]string{"User-Agent": "sqlmap/1.8.2#stable (https://sqlmap.org)"}

func TestBypass(t *testing.T) {
	h := newHarness(t, "")
	var err error
	if h.srv.Bypass, err = state.NewBypasses(""); err != nil {
		t.Fatal(err)
	}
	h.srv.Bypass.Set(state.Bypass{Host: "shop.example", Until: time.Now().Add(time.Hour)})

	// The host in the bypass: forwarded, on the record as what it would be.
	hits := h.hits.Load()
	code, ev := h.askAs("SHOP.example:443", sqlmap)
	d := ev.Decision
	if code != 200 || d.Action != "allow" || d.ShadowAction != "block" || h.hits.Load() != hits+1 {
		t.Errorf("bypassed: %d %+v", code, d)
	}
	if ev.Saved {
		t.Error("a forwarded request counted as saved")
	}
	if len(d.Matches) == 0 {
		t.Error("the rules did not run")
	}
	// Another host: protected as ever.
	if code, ev := h.askAs("other.example", sqlmap); code != 403 || ev.Decision.Action != "block" {
		t.Errorf("another host: %d %s", code, ev.Decision.Action)
	}
	// A ban doesn't apply either, and returns with the protection.
	h.srv.Bans.Add("ja4", "t13d1516h2_aaa_bbb", "", time.Hour)
	if _, err := h.srv.Bans.Add("cidr", "127.0.0.0/8", "", time.Hour); err != nil {
		t.Fatal(err)
	}
	if code, ev := h.askAs("shop.example", map[string]string{"User-Agent": browserUA, "Accept-Language": "de"}); code != 200 || ev.Ban != "" {
		t.Errorf("banned during a bypass: %d %q", code, ev.Ban)
	}
	h.srv.Bypass.Remove("shop.example")
	if code, ev := h.askAs("shop.example", sqlmap); code != 403 || ev.Ban == "" {
		t.Errorf("after the bypass: %d %q", code, ev.Ban)
	}
}

// Nothing a client does during a bypass counts against it afterwards.
func TestBypassLeavesNoReputation(t *testing.T) {
	h := newHarness(t, "")
	h.srv.Bypass, _ = state.NewBypasses("")
	h.srv.Bypass.Set(state.Bypass{Host: state.AllHosts, Until: time.Now().Add(time.Hour)})
	for range 5 {
		h.askAs("shop.example", sqlmap)
	}
	if _, ev := h.askAs("shop.example", map[string]string{"User-Agent": browserUA, "Accept-Language": "de"}); ev.Request.Client.Penalty != 0 {
		t.Errorf("penalty %v", ev.Request.Client.Penalty)
	}
}

// A rule on a host holds for every way of writing the host that a proxy
// behind tempeh would accept.
func TestHostNormalizedInRules(t *testing.T) {
	dir := t.TempDir()
	rule := `rules:
  - id: only-from-de
    when: req.host_normalized == "shop.example" && !(client.country in ["DE"])
    action: block
`
	if err := os.WriteFile(filepath.Join(dir, "r.yaml"), []byte(rule), 0o644); err != nil {
		t.Fatal(err)
	}
	h := newHarness(t, "policies: ["+dir+"]\n")
	browser := map[string]string{"User-Agent": browserUA, "Accept-Language": "de"}
	if code, _ := h.askAs("other.example", browser); code == 403 {
		t.Error("another host was blocked")
	}
	for _, host := range []string{"shop.example", "SHOP.example", "shop.example:443", "shop.example.", "Shop.Example.:8443"} {
		if code, ev := h.askAs(host, browser); code != 403 || ev.Decision.Action != "block" {
			t.Errorf("Host %q: %d %s", host, code, ev.Decision.Action)
		}
	}
}

// A rule can take points away: a known country, say, makes up for something
// odd about a client, without letting it past a rule that blocks outright.
func TestNegativeScore(t *testing.T) {
	dir := t.TempDir()
	rules := `rules:
  - id: odd
    when: req.path == "/odd"
    score: 60
  - id: worse
    when: req.path == "/worse"
    score: 60
  - id: refused
    when: req.path == "/refused"
    action: block
  - id: known
    when: req.path == "/odd" || req.path == "/refused"
    score: -20
`
	if err := os.WriteFile(filepath.Join(dir, "r.yaml"), []byte(rules), 0o644); err != nil {
		t.Fatal(err)
	}
	h := newHarness(t, "policies: ["+dir+"]\n")
	browser := map[string]string{"User-Agent": browserUA, "Accept-Language": "de"}
	if _, ev := h.get("/worse", browser); ev.Decision.Action != "tarpit" || ev.Decision.Score != 60 {
		t.Errorf("without the bonus: %s %d", ev.Decision.Action, ev.Decision.Score)
	}
	if _, ev := h.get("/odd", browser); ev.Decision.Action != "allow" || ev.Decision.Score != 40 {
		t.Errorf("with the bonus: %s %d", ev.Decision.Action, ev.Decision.Score)
	}
	if _, ev := h.get("/refused", browser); ev.Decision.Action != "block" {
		t.Errorf("a block rule: %s", ev.Decision.Action)
	}
}
