package policy

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/0x3e4/tempeh/internal/engine"
)

func TestCompileAndEval(t *testing.T) {
	r, err := Compile(Spec{ID: "t", When: `req.path.startsWith("/admin") && cidr("10.0.0.0/8").containsIP(req.ip) && client.rate_1m > 5`, Action: "block"}, "")
	if err != nil {
		t.Fatal(err)
	}
	req := &engine.Request{Path: "/admin/users", ClientIP: "10.1.2.3", Headers: map[string]string{}}
	req.Client.Rate1m = 6
	if got, err := r.Eval(req, engine.PhaseRequest); err != nil || got != engine.True {
		t.Fatalf("got %v, %v", got, err)
	}
	if got, _ := r.Eval(&engine.Request{Path: "/admin", ClientIP: "192.0.2.1", Headers: map[string]string{}}, engine.PhaseRequest); got != engine.False {
		t.Fatalf("outside cidr: got %v", got)
	}
}

func TestResponsePhaseSeesStatus(t *testing.T) {
	r, err := Compile(Spec{ID: "t", When: `resp.status == 404`, Phase: "response", Score: 5}, "")
	if err != nil {
		t.Fatal(err)
	}
	req := &engine.Request{Headers: map[string]string{}}
	if got, _ := r.Eval(req, engine.PhaseRequest); got != engine.False {
		t.Fatal("status 0 should not match")
	}
	req.Status = 404 // the cached activation must pick up the new status
	if got, _ := r.Eval(req, engine.PhaseResponse); got != engine.True {
		t.Fatal("status 404 should match")
	}
}

func TestCompileErrors(t *testing.T) {
	for name, s := range map[string]Spec{
		"no id":        {When: "true"},
		"syntax":       {ID: "x", When: "req.path =="},
		"not bool":     {ID: "x", When: `req.path + "x" == 1`},
		"bad action":   {ID: "x", When: "true", Action: "nuke"},
		"bad mode":     {ID: "x", When: "true", Mode: "maybe"},
		"resp + allow": {ID: "x", When: "true", Phase: "response", Action: "allow"},
		"unknown var":  {ID: "x", When: "request.path == '/'"},
	} {
		if _, err := Compile(s, ""); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
}

func TestRepositoryPolicies(t *testing.T) {
	rules, errs := LoadPaths([]string{"../../policies"})
	if len(errs) > 0 {
		t.Fatal(errs)
	}
	if len(rules) == 0 {
		t.Fatal("no rules")
	}
}

func TestBodyVariables(t *testing.T) {
	r, err := Compile(Spec{ID: "t", When: `body.type == "multipart" && "PHP_SESSION_UPLOAD_PROGRESS" in body.fields && body.files > 0`, Action: "block"}, "")
	if err != nil {
		t.Fatal(err)
	}
	req := &engine.Request{Headers: map[string]string{}, Body: engine.BodyInfo{Type: "multipart",
		Fields: []string{"PHP_SESSION_UPLOAD_PROGRESS", "f"}, Files: 1}}
	if got, err := r.Eval(req, engine.PhaseRequest); err != nil || got != engine.True {
		t.Fatalf("got %v, %v", got, err)
	}
	if got, err := r.Eval(&engine.Request{Headers: map[string]string{}}, engine.PhaseRequest); err != nil || got != engine.False {
		t.Fatalf("without a body: %v, %v", got, err)
	}
}

// Shares and averages are doubles; comparing them with an int literal
// works as people write it.
func TestSwarmVariables(t *testing.T) {
	r, err := Compile(Spec{ID: "t", When: `swarm.ips_1m >= 200 && swarm.per_ip < 5 && swarm.cookieless > 0.9 && swarm.spread >= 1`, Action: "challenge"}, "")
	if err != nil {
		t.Fatal(err)
	}
	req := &engine.Request{Headers: map[string]string{}, Swarm: engine.SwarmInfo{IPs1m: 250, PerIP: 1.2, Cookieless: 1, Spread: 1}}
	if got, err := r.Eval(req, engine.PhaseRequest); err != nil || got != engine.True {
		t.Fatalf("got %v, %v", got, err)
	}
	if got, err := r.Eval(&engine.Request{Headers: map[string]string{}}, engine.PhaseRequest); err != nil || got != engine.False {
		t.Fatalf("without a swarm: %v, %v", got, err)
	}
}

// The rules shipped refuse no ordinary large request for their cost; a
// rule that runs a long regex over the whole path does.
func TestCostWarnings(t *testing.T) {
	rules, errs := LoadPaths([]string{"../../policies"})
	if len(errs) > 0 {
		t.Fatal(errs)
	}
	if w := CostWarnings(rules); len(w) != 0 {
		t.Errorf("shipped rules too costly for an ordinary large request: %v", w)
	}
	long := `req.path.matches("(` + strings.Repeat("abcdefghij|", 60) + `z)+$")`
	costly, err := Compile(Spec{ID: "long-regex", When: long, Action: "block"}, "mine.yaml")
	if err != nil {
		t.Fatal(err)
	}
	scoring, _ := Compile(Spec{ID: "long-regex-score", When: long, Score: 10}, "mine.yaml")
	w := CostWarnings([]engine.Rule{costly, scoring})
	if len(w) != 1 || !strings.Contains(w[0], "long-regex (mine.yaml)") {
		t.Errorf("warnings: %v", w)
	}
}

// sensitive-files catches a backup or dump with path parameters after its
// name, which Tomcat, Jetty and Spring drop before they serve the file.
func TestSensitiveFilesWithPathParams(t *testing.T) {
	rules, _ := LoadPaths([]string{"../../policies"})
	var sf engine.Rule
	for _, r := range rules {
		if r.Meta().ID == "sensitive-files" {
			sf = r
		}
	}
	if sf == nil {
		t.Fatal("no sensitive-files")
	}
	for p, want := range map[string]bool{
		"/db.sql": true, "/db.sql;x": true, "/backup/site.BAK;jsessionid=1": true, "/.env;x": true,
		"/sql/list": false, "/db.sql/page": false, "/docs;v=2": false,
	} {
		got, err := sf.Eval(&engine.Request{Method: "GET", Path: p, Headers: map[string]string{}}, engine.PhaseRequest)
		if err != nil || (got == engine.True) != want {
			t.Errorf("%s: %v %v", p, got, err)
		}
	}
}

// The frameworks' own User-Agents, probe markers and headers, and the
// callback hosts of out-of-band payloads, are caught; what looks like them
// is not.
func TestAgenticFrameworks(t *testing.T) {
	rules, errs := LoadPaths([]string{"../../policies"})
	if len(errs) > 0 {
		t.Fatal(errs)
	}
	byID := map[string]engine.Rule{}
	for _, r := range rules {
		byID[r.Meta().ID] = r
	}
	type req struct {
		path, query string
		headers     map[string]string
	}
	ua := func(s string) req { return req{path: "/", headers: map[string]string{"user-agent": s}} }
	url := func(path, query string) req { return req{path: path, query: query, headers: map[string]string{}} }
	hdr := func(k, v string) req { return req{path: "/", headers: map[string]string{k: v}} }
	// Ordinary large requests that hold the first words the rules look for:
	// the whole expression then runs over them, and must stay within the
	// cost limit (an overrun would count as a match).
	long := strings.Repeat("interaction-redamon-bugtrace-xalg-", 240) // 8 KB
	big := req{path: "/" + long, query: "q=" + long, headers: map[string]string{
		"cookie": "interaction=" + long, "referer": "https://www.example.com/" + long[:2000], "user-agent": "Mozilla/5.0"}}
	for i := range 30 {
		big.headers[fmt.Sprintf("x-extra-%d", i)] = strings.Repeat("oast-", 50)
	}
	for _, c := range []struct {
		rule string
		req  req
		want bool
	}{
		{"agentic-framework-probes", big, false},
		{"oob-callback-domain", big, false},
		{"agentic-artex-ua", ua("Artex"), true},
		{"agentic-artex-ua", ua("Mozilla/5.0 (Artex)"), true},
		{"agentic-artex-ua", ua("Mozilla/5.0 (artex-recon)"), true},
		{"agentic-artex-ua", ua("Mozilla/5.0 (compatible; ArtExVerify/2.1)"), true},
		{"agentic-artex-ua", ua("artexverify/1.0"), true},
		{"agentic-artex-ua", ua("artex-auth-pentest"), true},
		{"agentic-artex-ua", ua("Mozilla/5.0 (X11; Linux x86_64) Chrome/142.0.0.0 artex-canary-7f3a"), true},
		{"agentic-artex-ua", ua("ARTEX-Assessment/1.0 (engagement=42)"), true},
		{"agentic-artex-ua", ua("artex_scan/0.3"), true},
		{"agentic-artex-ua", ua("Cartex/1.0"), false}, // other products
		{"agentic-artex-ua", ua("smartex-agent/2.0"), false},
		{"agentic-artex-ua", ua("Artexpert/3.0"), false},
		{"agentic-artex-ua", ua("ShopBot/1.0 (+https://artex.example/bot; bot@artex.example)"), false}, // a contact address
		{"agentic-artex-ua", ua("ShopBot/1.0 (+https://www.artex-group.example/)"), false},
		{"agentic-artex-ua", ua("Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/142.0.0.0 Safari/537.36"), false},
		{"agentic-artex-ua", ua(strings.Repeat("smartex-agent ", 580)), false}, // 8 KB within the cost limit
		{"agentic-framework-ua-more", ua("BugTraceAI/2.5 Security Scanner"), true},
		{"agentic-framework-ua-more", ua("BugtraceAI/1.0"), true},
		{"agentic-framework-ua-more", ua("Mozilla/5.0 (compatible; T3MP3ST-JS/1.0)"), true},
		{"agentic-framework-ua-more", ua("antifox/1.0"), true},
		{"agentic-framework-ua-more", ua("LuaN1aoAgent/0.1 security-research"), true},
		{"agentic-framework-ua-more", ua("Mozilla/5.0 (compatible; Decepticon/1.0)"), true},
		{"agentic-framework-ua-more", ua("RedAmon-AISurfaceRecon/1.0"), true},
		{"agentic-framework-ua-more", ua("Mozilla/5.0 (compatible; RedAmon/4.7)"), true},
		{"agentic-framework-ua-more", ua("Mozilla/5.0 (X11; Linux x86_64) Chrome/142.0 antifox/1.0"), false}, // only at the start
		{"agentic-framework-ua-more", ua("Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/142.0.0.0 Safari/537.36"), false},
		{"agentic-framework-probes", url("/search", "q=bugtraceomni7x9z"), true},
		{"agentic-framework-probes", url("/item", "id=BT7331%22%3C%3E"), true},
		{"agentic-framework-probes", url("/item", "id=BT7331xss"), true},
		{"agentic-framework-probes", url("/products/bt73310-charger", ""), false}, // a product code
		{"agentic-framework-probes", url("/__btai_nonexistent_control__", ""), true},
		{"agentic-framework-probes", url("/p", "a=x%22%3E%3Csvg/onload=alert(1)%3ET3MP3STXSSMARKER123"), true},
		{"agentic-framework-probes", url("/admin-xalgorix-nonexistent-k3j2", ""), true},
		{"agentic-framework-probes", url("/s", "q=XALG0R1XTEST"), true},
		{"agentic-framework-probes", url("/", "rdmncb=cb0a1b2c3d4e5f"), true},
		{"agentic-framework-probes", url("/s", "q=rdmnXSS9173rdmn"), true},
		{"agentic-framework-probes", url("/download", "file=../../../../tmp/redamon_zipslip_proof.txt"), true},
		{"agentic-framework-probes", hdr("x-forwarded-host", "rdmn0a1b2c3d4e.redamon-poc.invalid"), true},
		{"agentic-framework-probes", hdr("x-redamon-ctx", "e30.c2ln"), true},
		{"agentic-framework-probes", hdr("origin", "https://csrf-attacker.example"), true},
		{"agentic-framework-probes", hdr("origin", "https://shop.example.com"), false},
		{"agentic-framework-probes", url("/blog/redamon-review", "rdmn=1"), false},
		{"agentic-framework-stale-ua", ua("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"), true},
		{"agentic-framework-stale-ua", ua("Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Safari/537.36"), true},
		{"agentic-framework-stale-ua", ua("Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36"), false},
		{"oob-callback-domain", url("/fetch", "url=http://c8x2k1.oast.fun/x"), true},
		{"oob-callback-domain", url("/api", "host=abc123.dnslog.cn"), true},
		{"oob-callback-domain", hdr("referer", "http://q1w2e3.burpcollaborator.net/"), true},
		{"oob-callback-domain", url("/search", "q=interact.sh"), false}, // the service named, no host of one
		{"oob-callback-domain", url("/blog/how-oast-fun-works", ""), false},
	} {
		r := byID[c.rule]
		if r == nil {
			t.Fatalf("no rule %s", c.rule)
		}
		got, err := r.Eval(&engine.Request{Method: "GET", Path: c.req.path, Query: c.req.query, Headers: c.req.headers}, engine.PhaseRequest)
		if err != nil || (got == engine.True) != c.want {
			t.Errorf("%s on %+v: %v %v, want %v", c.rule, c.req, got, err, c.want)
		}
	}
}

// An intent ID counts with a framework's word beside it, in the
// User-Agent or the decoded URL, and not as part of another word or alone.
func TestAgenticIntentID(t *testing.T) {
	rules, errs := LoadPaths([]string{"../../policies/default.yaml"})
	if len(errs) > 0 {
		t.Fatal(errs)
	}
	var rule engine.Rule
	for _, r := range rules {
		if r.Meta().ID == "agentic-intent-id" {
			rule = r
		}
	}
	if rule == nil {
		t.Fatal("no rule agentic-intent-id")
	}
	for _, c := range []struct {
		ua, path, query string
		want            bool
	}{
		{ua: "artex-verify-i8920", want: true},
		{ua: "Mozilla/5.0 ARTEX-Verify-i8923 (compatible)", want: true},
		{ua: "artex-i21861-canary", want: true},
		{path: "/register", query: "user=i3694canary", want: true},
		{path: "/api/projects/pentest-i804759", want: true},
		{path: "/files/artex-i37257.txt", want: true},
		{path: "/x", query: "name=artex%2Di37257", want: true}, // decoded
		{path: "/hooks", query: "id=probe_i42", want: true},
		{ua: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/142.0", path: "/i123", want: false},
		{path: "/docs/pentest-i18n-guide", want: false}, // i18n is a word
		{path: "/smartex-i2000", want: false},           // part of another word
		{path: "/pentesting-i5", want: false},
		{path: "/blog/canary-release-i20", want: false},
		{path: "/catalog/i3694", want: false},
	} {
		h := map[string]string{"user-agent": c.ua}
		path := c.path
		if path == "" {
			path = "/"
		}
		got, err := rule.Eval(&engine.Request{Method: "GET", Path: path, Query: c.query, Headers: h}, engine.PhaseRequest)
		if err != nil || (got == engine.True) != c.want {
			t.Errorf("%+v: %v %v, want %v", c, got, err, c.want)
		}
	}
}

// The agentic attack rules catch the frameworks' user agents, probe
// markers and unsigned JWTs, keep case where the signatures do, and leave
// the AI agents people work with and lookalike names alone.
func TestAgenticAttacks(t *testing.T) {
	rules, errs := LoadPaths([]string{"../../policies/agentic-attacks.yaml"})
	if len(errs) > 0 {
		t.Fatal(errs)
	}
	byID := map[string]engine.Rule{}
	for _, r := range rules {
		byID[r.Meta().ID] = r
	}
	type req struct {
		path, query string
		headers     map[string]string
	}
	ua := func(s string) req { return req{path: "/", headers: map[string]string{"user-agent": s}} }
	cases := []struct {
		rule string
		req  req
		want bool
	}{
		{"agentic-framework-ua", ua("ARTEX-worker/1.0"), true},
		{"agentic-framework-ua", ua("Mozilla/5.0 (compatible; CyberStrikeAI-WebShell/1.0)"), true},
		{"agentic-framework-ua", ua("Mozilla/5.0 (Windows NT 10.0; Win64; x64) ARTeX-authorized-pentest"), true},
		{"agentic-framework-ua", ua("Mozilla/5.0 (compatible; ArtEx/1.0)"), true},
		{"agentic-framework-ua", ua("CyberStrikeAI/1.7.11"), true},
		{"agentic-framework-ua", ua("artex-agent"), true},
		{"agentic-framework-ua", ua("Cartex/1.0"), false},        // ArtEx/1.0 counts case
		{"agentic-framework-ua", ua("smartex-agent/2.0"), false}, // artex-agent is anchored
		{"agentic-framework-ua", ua("Claude-User (claude-code/2.1.98; +https://support.anthropic.com/)"), false},
		{"agentic-framework-ua", ua("Mozilla/5.0 (X11; Linux x86_64) Chrome/142.0"), false},
		{"agentic-scanner-ua", ua("Fuzz Faster U Fool v2.1.0-dev"), true},
		{"agentic-scanner-ua", ua("ReconProbe/1.0"), true},
		{"agentic-scanner-ua", ua("QwenCode/0.2"), false},
		{"agentic-probe-markers", req{path: "/zzz-nonexistent-xyz123", headers: map[string]string{}}, true},
		{"agentic-probe-markers", req{path: "/x", query: "f=OSPROBE%5F1", headers: map[string]string{}}, true},
		{"agentic-probe-markers", req{path: "/x", query: "f=osprobe%255f1", headers: map[string]string{}}, true}, // twice encoded
		{"agentic-probe-markers", req{path: "/cb", query: "code=AAAA&state=notvalidb64!!", headers: map[string]string{}}, true},
		{"agentic-probe-markers", req{path: "/", headers: map[string]string{"x-artx-key": "1"}}, true},
		{"agentic-probe-markers", req{path: "/products/zzz-top", headers: map[string]string{}}, false},
		{"agentic-jwt-alg-none", req{path: "/api", headers: map[string]string{"authorization": "Bearer eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiIxIn0."}}, true},
		{"agentic-jwt-alg-none", req{path: "/cb", query: "token=eyJ0eXAiOiJKV1QiLCJhbGciOiJub25lIn0.e30.", headers: map[string]string{}}, true},
		{"agentic-jwt-alg-none", req{path: "/api", headers: map[string]string{"authorization": "Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.e30.sig"}}, false},
		{"agentic-jwt-alg-none", req{path: "/api", headers: map[string]string{"authorization": "Bearer EYJHBGCIOIJUB25LI"}}, false}, // base64 counts case
		{"agentic-jwt-alg-none", req{path: "/", headers: map[string]string{}}, false},
	}
	for _, c := range cases {
		r := byID[c.rule]
		if r == nil {
			t.Fatalf("no rule %s", c.rule)
		}
		got, err := r.Eval(&engine.Request{Method: "GET", Path: c.req.path, Query: c.req.query, Headers: c.req.headers}, engine.PhaseRequest)
		if err != nil || (got == engine.True) != c.want {
			t.Errorf("%s on %+v: %v %v, want %v", c.rule, c.req, got, err, c.want)
		}
	}
	feed := byID["agentic-attack-addresses"]
	on := &engine.Request{Headers: map[string]string{}, Client: engine.ClientInfo{Feeds: []string{"agentic-attacks"}}}
	if got, err := feed.Eval(on, engine.PhaseRequest); err != nil || got != engine.True || feed.Meta().Mode != engine.ModeShadow {
		t.Errorf("the list: %v %v, mode %s", got, err, feed.Meta().Mode)
	}
}

// A rule reads what was learned of the host's traffic as anomaly.*; with
// the signal off it is empty, and the rule loads and matches nothing.
func TestAnomalyFields(t *testing.T) {
	r, err := Compile(Spec{ID: "t", When: `anomaly.route && "network" in anomaly.new && "requests" in anomaly.metrics && anomaly.host`,
		Action: "challenge"}, "")
	if err != nil {
		t.Fatal(err)
	}
	req := &engine.Request{Path: "/login", Headers: map[string]string{}}
	if got, err := r.Eval(req, engine.PhaseRequest); err != nil || got != engine.False {
		t.Fatalf("signal off: %v %v", got, err)
	}
	lit := &engine.Request{Path: "/login", Headers: map[string]string{}, // a request keeps its activation: a new one
		Anomaly: engine.AnomalyInfo{Host: true, Route: true, Metrics: []string{"requests"}, New: []string{"network"}}}
	if got, err := r.Eval(lit, engine.PhaseRequest); err != nil || got != engine.True {
		t.Fatalf("an anomaly: %v %v", got, err)
	}
}

// Rules read the JA4 in its parts and what the raw hello offered.
func TestTLSFields(t *testing.T) {
	r, err := Compile(Spec{ID: "t", When: `tls.ja4_b == "8daaf6152771" && "0005" in tls.ciphers && "ff01" in tls.extensions && tls.sig_algs[0] == "0403" && tls.ja4_a.startsWith("t12")`, Action: "block"}, "")
	if err != nil {
		t.Fatal(err)
	}
	req := &engine.Request{Headers: map[string]string{}, TLS: engine.TLSInfo{Present: true, JA4: "t12d0303h1_8daaf6152771_e5627efa2ab1",
		JA4R: "t12d0303h1_0005,002f,c02f_000a,ff01_0403,0804"}}
	if got, err := r.Eval(req, engine.PhaseRequest); err != nil || got != engine.True {
		t.Fatalf("got %v, %v", got, err)
	}
	// Without a raw hello (a JA4 from a proxy's header) the lists are empty.
	req = &engine.Request{Headers: map[string]string{}, TLS: engine.TLSInfo{Present: true, JA4: req.TLS.JA4}}
	if got, err := r.Eval(req, engine.PhaseRequest); err != nil || got != engine.False {
		t.Fatalf("without a raw hello: %v, %v", got, err)
	}
	empty, _ := Compile(Spec{ID: "e", When: `size(tls.ciphers) == 0 && tls.ja4_b == ""`, Action: "block"}, "")
	if got, err := empty.Eval(&engine.Request{Headers: map[string]string{}}, engine.PhaseRequest); err != nil || got != engine.True {
		t.Fatalf("without TLS: %v, %v", got, err)
	}
	// The key exchange: post-quantum or not, and what the hello offered.
	kex, err := Compile(Spec{ID: "k", When: `tls.present && !tls.pq && tls.pq_offered && tls.group == "x25519"`, Action: "block"}, "")
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		tls  engine.TLSInfo
		want engine.Tri
	}{
		{engine.TLSInfo{Present: true, Group: "x25519", PQOffered: true}, engine.True},
		{engine.TLSInfo{Present: true, Group: "X25519MLKEM768", PQ: true, PQOffered: true}, engine.False},
		{engine.TLSInfo{Present: true, Group: "x25519"}, engine.False},
	} {
		if got, err := kex.Eval(&engine.Request{Headers: map[string]string{}, TLS: c.tls}, engine.PhaseRequest); err != nil || got != c.want {
			t.Errorf("%+v: %v, %v", c.tls, got, err)
		}
	}
	// The rule docs/post-quantum.md gives: a JA4 from a proxy's header has
	// no group, and is not a browser without a post-quantum offer.
	doc, err := Compile(Spec{ID: "d", When: `tls.group != "" && !tls.pq_offered && client.claims_browser`, Action: "block"}, "")
	if err != nil {
		t.Fatal(err)
	}
	browser := func(ti engine.TLSInfo) *engine.Request {
		r := &engine.Request{Headers: map[string]string{}, TLS: ti}
		r.Client.ClaimsBrowser = true
		return r
	}
	if got, _ := doc.Eval(browser(engine.TLSInfo{Source: "header", Present: true, JA4: "t13d1516h2_8daaf6152771_e5627efa2ab1"}), engine.PhaseRequest); got != engine.False {
		t.Errorf("behind a proxy: %v", got)
	}
	if got, _ := doc.Eval(browser(engine.TLSInfo{Source: "edge", Present: true, Group: "x25519"}), engine.PhaseRequest); got != engine.True {
		t.Errorf("a classical hello: %v", got)
	}
}

// What the dashboard's quick rule writes of a handshake (tlsPicks in
// app.js) compiles, matches its hello, and matches nothing without TLS:
// a block rule that erred on every plain request would block them all.
func TestQuickTLSPicks(t *testing.T) {
	old := &engine.Request{Headers: map[string]string{}, TLS: engine.TLSInfo{Present: true, JA4: "t12i0705h1_8daaf6152771_e5627efa2ab1",
		JA4R: "t12i0705h1_0005,002f_000a_0401"}}
	weak := &engine.Request{Headers: map[string]string{}, TLS: engine.TLSInfo{Present: true, JA4: "t12i070500_8daaf6152771_e5627efa2ab1",
		JA4R: "t12i070500_0005,002f_000a_0401"}}
	for _, when := range []string{
		`tls.ja4_b == "8daaf6152771"`,
		`tls.ja4_a.size() == 10 && tls.ja4_a.substring(1, 3) in ["12", "11", "10", "s3", "s2"]`,
		`tls.ja4_a.size() == 10 && tls.ja4_a.substring(3, 4) == "i"`,
		`tls.ja4_a.size() == 10 && tls.ja4_a.endsWith("00")`,
		`tls.ciphers.exists(c, c in ["0005", "000a"])`,
	} {
		r, err := Compile(Spec{ID: "q", When: when, Action: "block"}, "")
		if err != nil {
			t.Fatalf("%s: %v", when, err)
		}
		req := old
		if strings.HasSuffix(when, `endsWith("00")`) {
			req = weak
		}
		if got, err := r.Eval(req, engine.PhaseRequest); err != nil || got != engine.True {
			t.Errorf("%s on its hello: %v %v", when, got, err)
		}
		if got, err := r.Eval(&engine.Request{Headers: map[string]string{}}, engine.PhaseRequest); err != nil || got != engine.False {
			t.Errorf("%s without TLS: %v %v", when, got, err)
		}
	}
}

// A request a Cloudflare Worker sent counts, unless the Worker is the
// site's own.
func TestCloudflareWorkerRelay(t *testing.T) {
	rules, errs := LoadPaths([]string{"../../policies/default.yaml"})
	if len(errs) > 0 {
		t.Fatal(errs)
	}
	var r engine.Rule
	for _, x := range rules {
		if x.Meta().ID == "cloudflare-worker-relay" {
			r = x
		}
	}
	if r == nil || r.Meta().Mode != engine.ModeShadow {
		t.Fatal("no cloudflare-worker-relay in shadow")
	}
	for _, c := range []struct {
		host, worker string
		want         bool
	}{
		{"shop.example.com", "relay.example.net", true},
		{"shop.example.com", "example.com", false},
		{"shop.example.com", "Shop.Example.com", false},
		{"badexample.com", "example.com", true}, // a suffix, not a parent
		{"shop.example.com", "", false},
	} {
		h := map[string]string{}
		if c.worker != "" {
			h["cf-worker"] = c.worker
		}
		got, err := r.Eval(&engine.Request{Method: "GET", Host: c.host, Path: "/", Headers: h}, engine.PhaseRequest)
		if err != nil || (got == engine.True) != c.want {
			t.Errorf("%s by %q: %v %v", c.host, c.worker, got, err)
		}
	}
}

// A path of an AI service the site answered 404 is a probe; the same path
// on a site that runs the service, and paths ordinary apps have, are not.
func TestAIServiceProbe(t *testing.T) {
	rules, errs := LoadPaths([]string{"../../policies/default.yaml"})
	if len(errs) > 0 {
		t.Fatal(errs)
	}
	var rule engine.Rule
	for _, r := range rules {
		if r.Meta().ID == "ai-service-probe" {
			rule = r
		}
	}
	if rule == nil || rule.Meta().Phase != engine.PhaseResponse {
		t.Fatal("no response-phase rule ai-service-probe")
	}
	for _, c := range []struct {
		path   string
		status int
		want   bool
	}{
		{"/v1/models", 404, true},
		{"/V1/Chat/Completions", 404, true},
		{"/api/tags", 404, true},
		{"/mcp", 404, true},
		{"/rest/settings", 404, true},
		{"/console/api/setup", 404, true},
		{"/api/2.0/mlflow/experiments/list", 404, true},
		{"/v1/models", 200, false}, // the site runs one
		{"/mcp", 401, false},
		{"/api/chat", 404, false}, // ordinary apps have it
		{"/rest/orders/7", 404, false},
		{"/webhook/stripe", 404, false},
		{"/v1/modelsx", 404, false},
	} {
		got, err := rule.Eval(&engine.Request{Method: "GET", Path: c.path, Status: c.status, Headers: map[string]string{}}, engine.PhaseResponse)
		if err != nil || (got == engine.True) != c.want {
			t.Errorf("%s %d: %v %v, want %v", c.path, c.status, got, err, c.want)
		}
	}
}

// The frameworks' markers in a body, a form's decoded, are caught; an
// ordinary body is not, nor goes one full of the first words past the
// cost limit.
func TestAgenticFrameworkBody(t *testing.T) {
	rules, errs := LoadPaths([]string{"../../policies/agentic-frameworks.yaml"})
	if len(errs) > 0 {
		t.Fatal(errs)
	}
	var rule engine.Rule
	for _, r := range rules {
		if r.Meta().ID == "agentic-framework-body" {
			rule = r
		}
	}
	if rule == nil {
		t.Fatal("no rule agentic-framework-body")
	}
	for _, c := range []struct {
		body, typ string
		want      bool
	}{
		{`{"jsonrpc":"2.0","method":"initialize","params":{"protocolVersion":"2025-06-18","clientInfo":{"name":"RedAmon-AISurfaceRecon","version":"1.0"}}}`, "json", true},
		{`<?xml version="1.0"?><!DOCTYPE r [<!ENTITY x SYSTEM "file:///xalgorix-xxe-missing-3fa2">]><r>xalgorix-xxe-start-3fa2&x;</r>`, "xml", true},
		{"username=btai_test_1a2b3c4d&email=btai_test_1a2b3c4d%40test.local", "form", true},
		{"name=xalgotest%31%32%33", "form", true},
		{"name=xalgotest%31%32%33&x=100%", "form", true}, // a stray escape hides nothing
		{`{"q":"bugtracker export","tracker":"redmine"}`, "json", false},
		{"comment=Our+bug+tracker+moved", "form", false},
	} {
		r := &engine.Request{Method: "POST", Path: "/", Headers: map[string]string{}, Body: engine.BodyInfo{Type: c.typ, Length: int64(len(c.body))}}
		r.SetBodyText([]byte(c.body), c.typ)
		got, err := rule.Eval(r, engine.PhaseRequest)
		if err != nil || (got == engine.True) != c.want {
			t.Errorf("%.50s: %v %v, want %v", c.body, got, err, c.want)
		}
	}
	big := &engine.Request{Method: "POST", Path: "/", Headers: map[string]string{}, Body: engine.BodyInfo{Type: "json"}}
	big.SetBodyText([]byte(strings.Repeat("redamon xalg btai bugtrace bt7331 bt_xxe t3mp3st qlrbsv9 ", 100)), "json")
	if got, err := rule.Eval(big, engine.PhaseRequest); err != nil || got == engine.True {
		t.Errorf("a body full of the first words: %v %v", got, err)
	}
}

// TestBodyTextErrorsHushed: CEL quotes the value it fails on, and a rule's
// errors are kept in the decision; one that reads body.text must not carry
// the body (a password in a sign-in form) there.
func TestErrorsHushed(t *testing.T) {
	r := &engine.Request{Method: "POST", Path: "/login", Query: "token=rst-Secret5555", Body: engine.BodyInfo{Type: "form"},
		Headers: map[string]string{"x-api-key": "ak-Secret1111", "x-forwarded-for": "198.51.100.77, 10.0.0.2"}}
	r.SetBodyText([]byte("user=alice&password=Hunter2Secret("), "form")
	for _, when := range []string{
		`ip(body.text) == ip("192.0.2.1")`,
		`cidr(body.text).containsIP("192.0.2.1")`,
		`timestamp(body.text) > timestamp("2026-01-01T00:00:00Z")`,
		`req.headers[body.text] == "x"`,
		`{"a": 1}[body.text] == 1`,
		`body.text.matches(body.text)`,
		`[body.text].exists(t, ip(t) == ip("192.0.2.1"))`,
		`body["text"].matches(body["text"])`,
		`[0].exists(body, ip(.body.text) == ip("192.0.2.1"))`, // .body: the variable past a comprehension's own
		// What events redact (headers, query parameters, addresses under
		// pseudonymize) is not quoted either.
		`ip(req.headers["x-api-key"]) == ip("192.0.2.1")`,
		`ip(req.headers["x-forwarded-for"]).family() == 4`,
		`timestamp(req.query.split("token=")[1]) > timestamp("2020-01-01T00:00:00Z")`,
		`req.query.matches(req.headers["x-api-key"] + "(")`,
	} {
		rule, err := Compile(Spec{ID: "t", When: when, Action: "block"}, "")
		if err != nil {
			t.Fatalf("%s: %v", when, err)
		}
		if _, err := rule.Eval(r, engine.PhaseRequest); err == nil || secret(err.Error()) {
			t.Errorf("%s: %v", when, err)
		}
		cond, _, err := CompileException(when)
		if err != nil {
			t.Fatalf("exception %s: %v", when, err)
		}
		if _, err := cond.Holds(r); err == nil || secret(err.Error()) {
			t.Errorf("exception %s: %v", when, err)
		}
	}
	// The whole message stays for the rule tester; a missing overload
	// names kinds only and stays as it is.
	rule, _ := Compile(Spec{ID: "t", When: `ip(req.path) == ip("192.0.2.1")`, Action: "block"}, "")
	_, err := rule.Eval(r, engine.PhaseRequest)
	var h *HushedError
	if !errors.As(err, &h) || !strings.Contains(h.Full.Error(), "/login") || strings.Contains(err.Error(), "/login") {
		t.Errorf("a rule on the path: %v", err)
	}
	rule, _ = Compile(Spec{ID: "t", When: `int(req.headers) > 1`, Action: "block"}, "")
	if _, err := rule.Eval(r, engine.PhaseRequest); err == nil || !strings.HasPrefix(err.Error(), "no such overload") {
		t.Errorf("no overload: %v", err)
	}
	// Route conditions and rate keys too.
	c, err := CompileCondition(`ip(req.headers["x-api-key"]) == ip("192.0.2.1")`)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Match(r.RouteActivation()); err == nil || secret(err.Error()) {
		t.Errorf("route condition: %v", err)
	}
	rule, _ = Compile(Spec{ID: "t", When: `true`, Action: "block", Rate: &Rate{Limit: 5, By: `string(ip(req.headers["x-api-key"]))`}}, "")
	if _, err := rule.Eval(r, engine.PhaseRequest); err == nil || secret(err.Error()) {
		t.Errorf("rate.by: %v", err)
	}
	// A rate keeps its keys: it may not count by the body.
	if _, err := Compile(Spec{ID: "t", When: `true`, Action: "block", Rate: &Rate{Limit: 5, By: `body.text`}}, ""); err == nil {
		t.Error("rate.by on body.text compiled")
	}
	if _, err := Compile(Spec{ID: "t", When: `true`, Action: "block", Rate: &Rate{Limit: 5, By: `[0].map(body, .body.text)[0]`}}, ""); err == nil {
		t.Error("rate.by on .body.text compiled")
	}
	if _, err := Compile(Spec{ID: "t", When: `true`, Action: "block", Rate: &Rate{Limit: 5, By: `body.type + req.path`}}, ""); err != nil {
		t.Errorf("rate.by on body.type: %v", err)
	}
	// Past the cost limit is still that, a match for a rule that decides.
	rule, _ = Compile(Spec{ID: "t", When: `[1,2,3,4,5,6,7,8,9,10].all(a, [1,2,3,4,5,6,7,8,9,10].all(b, [1,2,3,4,5,6,7,8,9,10].all(c, [1,2,3,4,5,6,7,8,9,10].all(d, [1,2,3,4,5,6,7,8,9,10].all(e, body.text.size() >= 0)))))`, Action: "block"}, "")
	if _, err := rule.Eval(r, engine.PhaseRequest); !errors.Is(err, engine.ErrCostLimit) {
		t.Errorf("over the cost limit: %v", err)
	}
}

// secret tells whether an error quotes one of TestErrorsHushed's values.
func secret(s string) bool {
	for _, v := range []string{"Hunter2", "Secret1111", "Secret5555", "198.51.100.77"} {
		if strings.Contains(s, v) {
			return true
		}
	}
	return false
}
