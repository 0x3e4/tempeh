package edge

import (
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/0x3e4/tempeh/internal/rulesource"
	"github.com/0x3e4/tempeh/internal/state"
)

type testHub struct {
	host  string
	rel   *HubRelease
	nodes *state.HubNodes
	takes bool
	sent  []string
}

func (h *testHub) Serves(host string) bool { return h.host != "" && host == h.host }
func (h *testHub) Release() *HubRelease    { return h.rel }
func (h *testHub) Nodes() *state.HubNodes  { return h.nodes }
func (h *testHub) Takes() bool             { return h.takes }
func (h *testHub) Take(n state.HubNode, p rulesource.Proposal) (rulesource.Answer, int, error) {
	h.sent = append(h.sent, n.Name+": "+p.Rule+": "+p.Note)
	if p.Rule == "bad" {
		return rulesource.Answer{}, http.StatusUnprocessableEntity, errors.New("the rule does not read here")
	}
	return rulesource.Answer{Rule: "cart", State: rulesource.Waiting}, 0, nil
}
func (h *testHub) Sent(node string) []rulesource.Answer {
	return []rulesource.Answer{{Rule: "of-" + node, State: rulesource.Taken}}
}

func TestRuleHub(t *testing.T) {
	// The test's client is a proxy that ends TLS in front of tempeh.
	h := newHarness(t, "trusted_proxies: [127.0.0.0/8, '::1/128']\n")
	nodes, _ := state.NewHubNodes("", "")
	n, token, err := nodes.Add("office", "", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	hub := &testHub{host: "rules.example.com", nodes: nodes}
	h.srv.RuleHub = hub
	ask := func(edit func(*http.Request)) (*http.Response, string) {
		t.Helper()
		req, _ := http.NewRequest("GET", h.front.URL+rulesource.HubPath, nil)
		req.Host = "rules.example.com"
		req.Header.Set("X-Forwarded-Proto", "https")
		req.Header.Set("X-Forwarded-For", "203.0.113.7")
		req.Header.Set("User-Agent", "tempeh")
		req.Header.Set("Authorization", "Bearer "+token)
		if edit != nil {
			edit(req)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp, string(b)
	}

	if resp, _ := ask(nil); resp.StatusCode != http.StatusNotFound {
		t.Errorf("before anything is published: %d", resp.StatusCode)
	}
	hub.rel = &HubRelease{Data: []byte(`{"format":"x"}`), Tag: `"t1"`, Number: 5}
	resp, body := ask(nil)
	if resp.StatusCode != 200 || body != `{"format":"x"}` || resp.Header.Get("ETag") != `"t1"` ||
		resp.Header.Get("Cache-Control") != "private, no-store" || resp.Header.Get("X-Robots-Tag") == "" {
		t.Errorf("a node: %d %q %v", resp.StatusCode, body, resp.Header)
	}
	if _, looks := nodes.List(); looks[n.ID].Release != 5 {
		t.Errorf("its look: %+v", looks)
	}
	for _, tag := range []string{`"t1"`, `W/"t1"`, `"t0", "t1"`} {
		if resp, body := ask(func(r *http.Request) { r.Header.Set("If-None-Match", tag) }); resp.StatusCode != 304 || body != "" {
			t.Errorf("%s: %d %q", tag, resp.StatusCode, body)
		}
	}
	if resp, body := ask(func(r *http.Request) { r.Method = "HEAD" }); resp.StatusCode != 200 || body != "" || resp.ContentLength != 14 {
		t.Errorf("HEAD: %d %q %d", resp.StatusCode, body, resp.ContentLength)
	}

	for name, c := range map[string]struct {
		edit func(*http.Request)
		code int
	}{
		"plain http":     {func(r *http.Request) { r.Header.Set("X-Forwarded-Proto", "http") }, 403},
		"POST":           {func(r *http.Request) { r.Method = "POST" }, 405},
		"no token":       {func(r *http.Request) { r.Header.Del("Authorization") }, 401},
		"a wrong token":  {func(r *http.Request) { r.Header.Set("Authorization", "Bearer "+token+"x") }, 401},
		"another scheme": {func(r *http.Request) { r.Header.Set("Authorization", "Basic "+token) }, 401},
	} {
		resp, body := ask(c.edit)
		if resp.StatusCode != c.code || strings.Contains(body, "format") {
			t.Errorf("%s: %d %q", name, resp.StatusCode, body)
		}
	}
	if s := h.srv.Tracker; s != nil && len(h.srv.Bans.List()) != 0 {
		t.Error("a wrong token banned someone")
	}

	// Another host, or none with the hub off: the site behind answers.
	before := h.hits.Load()
	other := func(r *http.Request) {
		r.Header.Set("User-Agent", browserUA)
		r.Header.Set("Authorization", "Bearer the-sites-own")
	}
	ask(func(r *http.Request) { r.Host = "shop.example.com"; other(r) })
	hub.host = ""
	ask(other)
	if h.hits.Load() != before+2 {
		t.Errorf("other hosts: %d requests reached the site", h.hits.Load()-before)
	}
	// But a node's token never goes to it.
	if resp, body := ask(nil); resp.StatusCode != 404 || strings.Contains(body, "format") || h.hits.Load() != before+2 {
		t.Errorf("a node with the hub off: %d %q", resp.StatusCode, body)
	}
	hub.host = "rules.example.com"

	// Taken back, the token is worth nothing at once.
	if ok, _ := nodes.Remove(n.ID); !ok {
		t.Fatal("not removed")
	}
	if resp, _ := ask(nil); resp.StatusCode != 401 {
		t.Errorf("after its removal: %d", resp.StatusCode)
	}

	// Guessing stops at the limit; a node behind the same address does not.
	code := 0
	for range maxHubUnknown + 5 {
		resp, _ := ask(func(r *http.Request) { r.Header.Set("Authorization", "Bearer x") })
		code = resp.StatusCode
	}
	if code != http.StatusTooManyRequests {
		t.Errorf("guessing on: %d", code)
	}
	_, token, _ = nodes.Add("office", "", time.Now())
	if resp, _ := ask(nil); resp.StatusCode != 200 {
		t.Errorf("the node behind the guesser's address: %d", resp.StatusCode)
	}
	for range maxHubLooks {
		resp, _ = ask(nil)
	}
	if resp.StatusCode != http.StatusTooManyRequests || resp.Header.Get("Retry-After") == "" {
		t.Errorf("a node that asks without end: %d", resp.StatusCode)
	}
}

func TestRuleHubInbox(t *testing.T) {
	h := newHarness(t, "trusted_proxies: [127.0.0.0/8, '::1/128']\n")
	nodes, _ := state.NewHubNodes("", "")
	n, token, err := nodes.Add("office", "", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	hub := &testHub{host: "rules.example.com", nodes: nodes, takes: true}
	h.srv.RuleHub = hub
	ask := func(method, body string, edit func(*http.Request)) (*http.Response, string) {
		t.Helper()
		req, _ := http.NewRequest(method, h.front.URL+rulesource.InboxPath, strings.NewReader(body))
		req.Host = "rules.example.com"
		req.Header.Set("X-Forwarded-Proto", "https")
		req.Header.Set("X-Forwarded-For", "203.0.113.7")
		req.Header.Set("Authorization", "Bearer "+token)
		if edit != nil {
			edit(req)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp, string(b)
	}
	const good = `{"rule":"id: cart","note":"seen on Sunday"}`
	if resp, body := ask("POST", good, nil); resp.StatusCode != 200 || !strings.Contains(body, `"waiting"`) || !strings.Contains(body, `"cart"`) {
		t.Errorf("a rule: %d %q", resp.StatusCode, body)
	}
	if len(hub.sent) != 1 || hub.sent[0] != "office: id: cart: seen on Sunday" {
		t.Errorf("taken: %q", hub.sent)
	}
	if resp, body := ask("GET", "", nil); resp.StatusCode != 200 || !strings.Contains(body, "of-"+n.ID) || resp.Header.Get("Cache-Control") != "private, no-store" {
		t.Errorf("what became of them: %d %q", resp.StatusCode, body)
	}
	for name, c := range map[string]struct {
		method, body string
		edit         func(*http.Request)
		code         int
	}{
		"DELETE":        {"DELETE", "", nil, 405},
		"plain http":    {"POST", good, func(r *http.Request) { r.Header.Set("X-Forwarded-Proto", "http") }, 403},
		"no token":      {"POST", good, func(r *http.Request) { r.Header.Del("Authorization") }, 401},
		"a wrong token": {"POST", good, func(r *http.Request) { r.Header.Set("Authorization", "Bearer "+token+"x") }, 401},
		"not JSON":      {"POST", "id: cart", nil, 400},
		"more than one": {"POST", `{"rule":"id: cart","mode":"enforce"}`, nil, 400},
		"too large":     {"POST", `{"rule":"` + strings.Repeat("x", rulesource.MaxProposalBody) + `"}`, nil, 400},
		"refused":       {"POST", `{"rule":"bad"}`, nil, 422},
	} {
		sent := len(hub.sent)
		resp, body := ask(c.method, c.body, c.edit)
		if resp.StatusCode != c.code || c.code != 422 && len(hub.sent) != sent {
			t.Errorf("%s: %d %q", name, resp.StatusCode, body)
		}
	}
	if len(h.srv.Bans.List()) != 0 {
		t.Error("someone was banned")
	}

	// Off, a node hears so, and nothing goes on to a site.
	before := h.hits.Load()
	hub.takes = false
	if resp, _ := ask("POST", good, nil); resp.StatusCode != 404 {
		t.Errorf("turned off: %d", resp.StatusCode)
	}
	hub.takes, hub.host = true, ""
	if resp, _ := ask("POST", good, nil); resp.StatusCode != 404 || h.hits.Load() != before {
		t.Errorf("the hub off: %d, %d requests reached the site", resp.StatusCode, h.hits.Load()-before)
	}
	hub.host = "rules.example.com"
	for range maxHubSends {
		ask("POST", good, nil)
	}
	if resp, _ := ask("POST", good, nil); resp.StatusCode != http.StatusTooManyRequests {
		t.Errorf("without end: %d", resp.StatusCode)
	}
	if resp, _ := ask("GET", "", nil); resp.StatusCode != 200 {
		t.Errorf("asking still: %d", resp.StatusCode)
	}
}
