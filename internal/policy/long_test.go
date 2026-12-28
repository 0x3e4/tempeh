package policy

import (
	"encoding/base64"
	"fmt"
	"net/url"
	"strings"
	"testing"

	"github.com/0x3e4/tempeh/internal/engine"
)

// longRequests are ordinary requests as long as tempeh takes them, 64 KB of
// headers in all: people do send these where nothing in front of tempeh
// refuses them.
func longRequests() map[string]*engine.Request {
	const size = 60 << 10
	fill := func(s string) string { return strings.Repeat(s, size/len(s)) }
	b64 := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("Lorem ipsum dolor sit amet \x00\xfe\xff?>", size*3/4/31)))
	var cookies, ids, words strings.Builder
	for i := 0; cookies.Len() < size; i++ {
		fmt.Fprintf(&cookies, "_ga_%d=GS2.1.s17%d$o1$g1; ", i, i*7919)
	}
	for i := 0; ids.Len() < size; i++ {
		fmt.Fprintf(&ids, "%d,", i*7919)
	}
	for i := 0; words.Len() < size/3; i++ {
		fmt.Fprintf(&words, `{"refId":"%c","expr":"rate(http_requests_total{job=\"canary-probe\",path=~\"/api/.*\",i=\"i%d\"}[5m])","range":true},`, 'A'+i%26, i)
	}
	panes := url.QueryEscape(words.String())
	get := func(path, query string) *engine.Request {
		return &engine.Request{Method: "GET", Scheme: "https", Host: "www.example.com", Proto: "HTTP/2.0", Path: path, Query: query,
			Headers: map[string]string{"user-agent": "Mozilla/5.0 (X11; Linux x86_64) Chrome/146.0.0.0 Safari/537.36", "accept-language": "en"}}
	}
	with := func(r *engine.Request, k, v string) *engine.Request {
		r.Headers[k] = v
		return r
	}
	return map[string]*engine.Request{
		"a long query":            get("/", "q="+fill("a")),
		"a long path":             get("/"+fill("a"), ""),
		"a path of many folders":  get(fill("/folder"), ""),
		"Grafana's Explore":       get("/explore", "schemaVersion=1&panes="+panes[:min(len(panes), size)]),
		"a map with its style":    get("/geoserver/wms", "SERVICE=WMS&REQUEST=GetMap&SLD_BODY="+fill("%3CRule%3E%3CName%3Ea%2Fb%3C%2FName%3E%3C%2FRule%3E")),
		"a form of WebForms":      get("/orders.aspx", "__VIEWSTATE="+url.QueryEscape(b64[:size*3/4])),
		"a sign-in request":       get("/saml/sso", "SAMLRequest="+url.QueryEscape(b64[:size*3/4])+"&RelayState=%2F"),
		"a token in the query":    get("/callback", "id_token=eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9."+strings.NewReplacer("+", "-", "/", "_", "=", "").Replace(b64[:size-100])),
		"many numbers":            get("/api/items", "ids="+ids.String()[:size]),
		"a picture in the path":   get("/wp-content/themes/a/data:image/png;base64,"+b64[:size], ""),
		"a diagram in the path":   get("/plantuml/svg/"+strings.NewReplacer("+", "-", "/", "_", "=", "").Replace(b64[:size]), ""),
		"an address in the path":  get("/proxy/https://example.com/.well-known/a?"+fill("b=1&"), ""),
		"many cookies":            with(get("/", ""), "cookie", cookies.String()[:size]),
		"many cookies, and PHP's": with(get("/", ""), "cookie", "PHPSESSID=0123456789abcdef0123456789; "+cookies.String()[:35<<10]),
		"PHP's id in the query":   get("/shop.php", "PHPSESSID=0123456789abcdef0123456789&ids="+ids.String()[:35<<10]),
		"a hidden folder":         get("/a/../b//.hidden/"+b64[:20<<10], ""),
		"a large ticket":          with(get("/", ""), "authorization", "Negotiate "+b64[:size]),
		"a long referer":          with(get("/", ""), "referer", "https://www.example.com/explore?panes="+panes[:min(len(panes), size)]),
	}
}

// A request past a rule's cost limit counts as a match, so that nobody
// hides an attack behind padding. The rules shipped that decide must then
// not run a long expression over every address: these requests would be
// refused, and most of the addresses reported.
func TestLongOrdinaryRequests(t *testing.T) {
	rules, errs := LoadPaths([]string{"../../policies", "../../rules/community"})
	if len(errs) > 0 {
		t.Fatal(errs)
	}
	for name, r := range longRequests() {
		for _, ru := range rules {
			m := ru.Meta()
			if m.Phase != engine.PhaseRequest || m.Action == engine.ActionScore || m.Action == engine.ActionAllow {
				continue
			}
			if got, err := ru.Eval(r, engine.PhaseRequest); err != nil && strings.Contains(err.Error(), "cost limit") || err == nil && got == engine.True {
				t.Errorf("%s: %s (%s): %v %v", name, m.ID, m.Action, got, err)
			}
		}
	}
}
