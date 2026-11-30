package api

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/0x3e4/tempeh/internal/pagescripts"
)

// GET /v1/pagescripts lists each host's inventory; POST
// /v1/pagescripts/known marks an origin as the site's, for an operator.
func TestPageScripts(t *testing.T) {
	e := setup(t)
	var rep PageScriptsReport
	if code := e.call("GET", "/v1/pagescripts", "reader", nil, &rep); code != 200 || rep.Sites == nil || rep.Hosts == nil || rep.Enabled {
		t.Fatalf("empty: %d %+v", code, rep)
	}
	e.a.Edge.PageScripts = pagescripts.NewStore(pagescripts.Options{Learn: time.Hour, Confirm: 1}, nil, "w1")
	body, _ := json.Marshal(map[string]any{"csp-report": map[string]string{
		"document-uri": "https://shop.example.com/cart", "blocked-uri": "https://cdn.example.net/a.js", "effective-directive": "script-src-elem",
	}})
	e.a.Edge.PageScripts.Take(body, "shop.example.com", "n1", "c1", time.Now().Add(-2*time.Hour))
	e.a.Edge.PageScripts.Take(body, "shop.example.com", "n1", "c1", time.Now().Add(-2*time.Hour)) // starts the learning
	late, _ := json.Marshal(map[string]any{"csp-report": map[string]string{
		"document-uri": "https://shop.example.com/cart", "blocked-uri": "https://skim.example.org/c", "effective-directive": "connect-src",
	}})
	e.a.Edge.PageScripts.Take(late, "shop.example.com", "n2", "c2", time.Now())
	if code := e.call("GET", "/v1/pagescripts", "reader", nil, &rep); code != 200 || len(rep.Sites) != 1 {
		t.Fatalf("%d %+v", code, rep)
	}
	s := rep.Sites[0]
	if s.Host != "shop.example.com" || s.New != 1 || len(s.Entries) != 2 || s.Entries[0].Origin != "https://skim.example.org" || s.Entries[0].State != pagescripts.New {
		t.Errorf("%+v", s)
	}

	known, _ := json.Marshal(KnownOrigin{Host: "shop.example.com", Kind: "connect", Origin: "https://skim.example.org"})
	if code := e.call("POST", "/v1/pagescripts/known", "reader", known, nil); code != 403 {
		t.Errorf("a reader: %d", code)
	}
	for name, b := range map[string]string{
		"no kind":   `{"host":"shop.example.com","origin":"https://skim.example.org"}`,
		"not JSON":  `{`,
		"no origin": `{"host":"shop.example.com","kind":"connect"}`,
	} {
		if code := e.call("POST", "/v1/pagescripts/known", "admin", []byte(b), nil); code != 400 {
			t.Errorf("%s: %d", name, code)
		}
	}
	other, _ := json.Marshal(KnownOrigin{Host: "shop.example.com", Kind: "script", Origin: "https://skim.example.org"})
	if code := e.call("POST", "/v1/pagescripts/known", "admin", other, nil); code != 404 {
		t.Errorf("not in the inventory: %d", code)
	}
	if code := e.call("POST", "/v1/pagescripts/known", "admin", known, nil); code != 204 {
		t.Fatalf("known: %d", code)
	}
	e.call("GET", "/v1/pagescripts", "reader", nil, &rep)
	if s := rep.Sites[0]; s.New != 0 || s.Entries[len(s.Entries)-1].State != pagescripts.Known || s.Entries[len(s.Entries)-1].By == "" {
		t.Errorf("after: %+v", s)
	}
}
