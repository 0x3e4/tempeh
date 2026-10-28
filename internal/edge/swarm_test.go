package edge

import (
	"fmt"
	"testing"
	"time"

	"github.com/0x3e4/tempeh/internal/engine"
	"github.com/0x3e4/tempeh/internal/events"
)

func matchedRule(ev events.Event, id string) bool {
	for _, m := range ev.Decision.Matches {
		if m.Rule == id {
			return true
		}
	}
	return false
}

// A crawl from 300 addresses that look alike is one swarm and would be
// challenged (the default rule is in shadow mode); 300 readers of the same
// article who arrive through a link are not.
func TestResidentialSwarm(t *testing.T) {
	h := newHarness(t, "trusted_proxies: [127.0.0.1]\n")
	from := func(i int) map[string]string {
		hdr := map[string]string{"X-Forwarded-For": fmt.Sprintf("203.0.%d.%d", i/250, i%250+1)}
		for k, v := range browserHeaders {
			hdr[k] = v
		}
		return hdr
	}

	var ev events.Event
	for i := range 300 {
		_, ev = h.get(fmt.Sprintf("/catalog/item-%d", i), from(i))
	}
	sw := ev.Request.Swarm
	if sw.ID == "" || sw.Rate1m != 300 || sw.IPs1m < 200 || sw.Spread < 0.6 || sw.Cookieless != 1 || sw.Refererless != 1 {
		t.Fatalf("swarm: %+v", sw)
	}
	if !matchedRule(ev, "residential-swarm") || ev.Decision.ShadowAction != engine.ActionChallenge || ev.Decision.Action != engine.ActionAllow {
		t.Fatalf("crawl: %+v", ev.Decision)
	}
	if got := h.srv.Swarms.Top("127.0.0.1", 5); len(got) != 1 || got[0].ID != sw.ID {
		t.Fatalf("top: %+v", got)
	}

	// Same browser, another language: another swarm, and a crowd.
	for i := range 300 {
		hdr := from(i)
		hdr["Accept-Language"] = "de-DE,de;q=0.9"
		hdr["Referer"] = "https://news.example.org/"
		_, ev = h.get("/blog/launch", hdr)
	}
	if ev.Request.Swarm.ID == sw.ID || ev.Request.Swarm.Spread > 0.05 || matchedRule(ev, "residential-swarm") {
		t.Fatalf("crowd: %+v %+v", ev.Request.Swarm, ev.Decision)
	}
}

// A swarm ban blocks every client of the swarm, on its host or on all of
// them, and leaves other swarms alone.
func TestSwarmBan(t *testing.T) {
	h := newHarness(t, "")
	_, ev := h.get("/", browserHeaders)
	id := ev.Request.Swarm.ID
	_, err := h.srv.Bans.Add("swarm", id+"@shop.example.com", "", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if resp, ev := h.get("/", browserHeaders); resp.StatusCode == 403 || ev.Ban != "" {
		t.Fatalf("a ban on another host blocked: %d %q", resp.StatusCode, ev.Ban)
	}
	ban, err := h.srv.Bans.Add("swarm", id+"@127.0.0.1", "", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if resp, ev := h.get("/", browserHeaders); resp.StatusCode != 403 || ev.Ban != ban.ID {
		t.Fatalf("status %d, ban %q", resp.StatusCode, ev.Ban)
	}
	hdr := map[string]string{"Accept-Language": "de-DE,de;q=0.9"}
	for k, v := range browserHeaders {
		if k != "Accept-Language" {
			hdr[k] = v
		}
	}
	if resp, ev := h.get("/", hdr); resp.StatusCode == 403 || ev.Request.Swarm.ID == id {
		t.Fatalf("another swarm: %d %+v", resp.StatusCode, ev.Request.Swarm)
	}
}
