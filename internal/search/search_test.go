package search

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/0x3e4/tempeh/internal/engine"
	"github.com/0x3e4/tempeh/internal/events"
)

// decisions to match: a blocked scanner from China, an allowed verified
// Googlebot, a tarpitted curl over IPv6 and a challenged browser.
func decisions() map[string]*events.Event {
	ev := func(id, ip, action, path, ua, country string, asn uint32, status, score int) *events.Event {
		e := &events.Event{}
		e.Request = engine.Request{ID: id, Time: time.Unix(1_800_000_000, 0), ClientIP: ip, Method: "GET", Scheme: "https",
			Host: "Shop.Example.com", Path: path, Proto: "HTTP/2.0", Status: status, Headers: map[string]string{"user-agent": ua}}
		e.Request.Client.Country, e.Request.Client.ASN = country, asn
		e.Decision.Action, e.Decision.ShadowAction, e.Decision.Score = engine.Action(action), engine.Action(action), score
		return e
	}
	scan := ev("req1", "203.0.113.7", "block", "/wp-login.php", "sqlmap/1.8.2#stable", "CN", 4134, 403, 90)
	scan.Decision.Reason = "sqlmap-scanner"
	scan.Decision.Matches = []engine.Match{{Rule: "sqlmap-scanner", Title: "SQLMap user agent"}}
	scan.Request.TLS.JA4 = "t13d1516h2_8daaf6152771_b186095e22b6"
	bot := ev("req2", "66.249.66.1", "allow", "/", "Mozilla/5.0 (compatible; Googlebot/2.1)", "US", 15169, 200, 0)
	bot.Request.Client.Bot, bot.Request.Client.BotVerified = "Googlebot", true
	curl := ev("req3", "2001:db8::5", "tarpit", "/api/items", "curl/8.4.0", "DE", 24940, 0, 55)
	curl.Decision.ShadowAction = "block"
	browser := ev("req4", "198.51.100.20", "challenge", "/login", "Mozilla/5.0 (Windows NT 10.0)", "", 0, 200, 30)
	browser.Request.Query = "next=/admin"
	browser.Request.Login = engine.LoginInfo{Attempt: true, Endpoint: "shop.example.com/login", Account: "ann@example.com", Failed: true}
	return map[string]*events.Event{"scan": scan, "bot": bot, "curl": curl, "browser": browser}
}

func matching(t *testing.T, q string) string {
	t.Helper()
	p, err := Parse(q)
	if err != nil {
		t.Fatalf("Parse(%q): %v", q, err)
	}
	var out []string
	for _, k := range []string{"scan", "bot", "curl", "browser"} {
		if p.Match(decisions()[k]) {
			out = append(out, k)
		}
	}
	return strings.Join(out, " ")
}

func TestMatch(t *testing.T) {
	for _, c := range []struct{ q, want string }{
		{"", "scan bot curl browser"},
		{"*", "scan bot curl browser"},
		// Words: parts of anything, ignoring case; OR between them.
		{"sqlmap", "scan"},
		{"SQLMAP", "scan"},
		{"sqlmap curl", "scan curl"},
		{"sqlmap OR curl", "scan curl"},
		{"sqlmap || curl", "scan curl"},
		{"wp-login", "scan"},
		{"wp-*", "scan"},
		{"/api/it?ms", "curl"},
		{"203.0.113.7", "scan"},
		{"2001:db8::5", "curl"},
		{"8daaf6152771", "scan"},
		{"SQLMap nothing", "scan"},      // sqlmap OR nothing
		{`"SQLMap user agent"`, "scan"}, // a rule's title
		{`"user agent"`, "scan"},
		// AND, NOT, + and -.
		{"mozilla AND googlebot", "bot"},
		{"mozilla && googlebot", "bot"},
		{"mozilla AND NOT googlebot", "browser"},
		{"mozilla -googlebot", "browser"},
		{"mozilla !googlebot", "browser"},
		{"NOT googlebot", "scan curl browser"},
		{"-googlebot -curl", "scan browser"},
		{"+mozilla googlebot", "bot browser"}, // + requires; the rest is optional then
		// Lucene's reading of AND and OR without parentheses: +a b c.
		{"mozilla AND googlebot OR curl", "bot browser"},
		{"(mozilla AND googlebot) OR curl", "bot curl"},
		{"mozilla AND (googlebot OR windows)", "bot browser"},
		{"NOT (sqlmap OR curl)", "bot browser"},
		// Fields: the whole value, ignoring case.
		{"action:block", "scan"},
		{"action:BLOCK", "scan"},
		{"action:bl", ""},
		{"action:bl*", "scan"},
		{"action:(block OR tarpit)", "scan curl"},
		{"action:(block tarpit)", "scan curl"},
		{"-action:(block tarpit)", "bot browser"},
		{"country:cn", "scan"},
		{"NOT country:CN", "bot curl browser"},
		{"ip:203.0.113.7", "scan"},
		{"client_ip:203.0.113.0/24", "scan"},
		{"ip:2001:db8::/32", "curl"},
		{"ip:2001:db8::5", "curl"},
		{"ip:203.0.113.*", "scan"},
		{"ip:::ffff:203.0.113.7", "scan"},
		{"path:/wp-login.php", "scan"},
		// Logins: the endpoint, a failure, the account; none without an attempt.
		{`login:"shop.example.com/login"`, "browser"},
		{"login_failed:true", "browser"},
		{"login_failed:false", ""},
		{`login_account:"ann@example.com"`, "browser"},
		{"NOT _exists_:login", "scan bot curl"},
		{"path:/wp-*", "scan"},
		{"path:/WP-LOGIN.PHP", "scan"},
		{"path:wp-login.php", ""},
		{"host:shop.example.com", "scan bot curl browser"},
		{"http_host:SHOP.example.com.", "scan bot curl browser"},
		{"ua:curl*", "curl"},
		{"ua:*bot*", "bot"},
		{`user_agent:"curl/8.4.0"`, "curl"},
		{"rule:sqlmap-scanner", "scan"},
		{"rules:sqlmap*", "scan"},
		{"bot:googlebot", "bot"},
		{"bot_verified:true", "bot"},
		{"bot_verified:false", ""},
		{"query:*admin*", "browser"},
		{"id:REQ3", "curl"},
		{"shadow_action:block", "curl"},
		{"ja4:t13d1516h2_8daaf6152771_b186095e22b6", "scan"},
		// Numbers and ranges.
		{"status:403", "scan"},
		{"status:4xx", "scan"},
		{"status:[200 TO 299]", "bot browser"},
		{"status:{200 TO 403]", "scan"},
		{"status:[400 TO *]", "scan"},
		{"status:<300", "bot browser"},
		{"score:>=55", "scan curl"},
		{"score:>55", "scan"},
		{"score:<=30", "bot browser"},
		{"asn:AS4134", "scan"},
		{"asn:24940", "curl"},
		{"NOT status:403", "bot curl browser"}, // curl has no status: not 403
		// _exists_.
		{"_exists_:bot", "bot"},
		{"_exists_:status", "scan bot browser"},
		{"NOT _exists_:country", "browser"},
		{"_exists_:query", "browser"},
		// A URL and a route are words, not fields.
		{"https://example", ""},
		{"/api/:id", ""},
		// Escapes.
		{`ua:sqlmap/1.8.2\#stable`, "scan"},
		{`ua:sqlmap\*`, ""},
	} {
		if got := matching(t, c.q); got != c.want {
			t.Errorf("%q matches %q, want %q", c.q, got, c.want)
		}
	}
}

func TestParseErrors(t *testing.T) {
	for _, c := range []struct{ q, want string }{
		{"contry:CN", "contry is not a field"},
		{"status:abc", `status: "abc" is not a number`},
		{"status:4*", "status: a number"},
		{"path:[1 TO 2]", "path: ranges take numbers"},
		{"status:[400 499]", "a range is [low TO high]"},
		{"status:[400 TO 499", "a range is [low TO high]"},
		{"ip:nonsense", "client_ip: an address"},
		{"bot_verified:yes", "bot_verified: true or false"},
		{"(sqlmap", "a ( is not closed"},
		{"sqlmap)", "closes nothing"},
		{`"sqlmap`, "is not closed"},
		{"AND sqlmap", "AND at 1 needs a clause on either side"},
		{"sqlmap OR", "ends in AND or OR"},
		{"sqlmap AND OR curl", "OR at 12 needs a clause"},
		{"sqlmap NOT", "NOT at 8 needs a clause after it"},
		{"NOT AND x", "NOT at 1 needs a clause after it"},
		{"sqlmap - curl", "- at 8 stands right before a clause"},
		{"country:", "country: needs a value"},
		{"country: CN", "country: needs a value"},
		{"_exists_:nope", "nope is not a field"},
		{strings.Repeat("a ", 33), "more than 32 terms"},
		{strings.Repeat("(", 9) + "a" + strings.Repeat(")", 9), "more than 8 groups"},
		{strings.Repeat("a", MaxLen+1), "longer than"},
		{"\xff", "not UTF-8"},
	} {
		_, err := Parse(c.q)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("Parse(%q) = %v, want an error with %q", c.q, err, c.want)
		}
	}
}

func TestPicks(t *testing.T) {
	for q, want := range map[string]bool{
		"":                     false,
		"*":                    false,
		"***":                  false,
		"NOT bot:Googlebot":    false,
		"-a -b":                false,
		"(NOT a)":              false,
		"a":                    true,
		"a -b":                 true,
		"a OR *":               false,
		"+a *":                 true,
		"(a OR b) AND NOT c":   true,
		"_exists_:bot":         true,
		"country:CN":           true,
		"NOT (NOT country:CN)": false, // it does pick, but reading so far is not worth it
		"(country:CN OR -x) y": true,
		"(-x) y":               false,
		"+(-x) y":              false,
	} {
		p, err := Parse(q)
		if err != nil {
			t.Fatal(err)
		}
		if p.Picks() != want {
			t.Errorf("Parse(%q).Picks() = %v, want %v", q, !want, want)
		}
	}
}

func TestRewrite(t *testing.T) {
	p, err := Parse(`ip:203.0.113.7 OR (203.0.113.8 AND path:"/a b") -ua:x*`)
	if err != nil {
		t.Fatal(err)
	}
	got := p.Rewrite(func(t Term) (string, bool) {
		switch {
		case t.Address() && t.Field == "client_ip":
			return "ip-0123456789ab", true
		case t.Address():
			return "ip-ba9876543210", true
		case t.Field == "path":
			return `say "hi"`, true
		}
		return "", false
	})
	if want := `ip:ip-0123456789ab OR (ip-ba9876543210 AND path:"say \"hi\"") -ua:x*`; got != want {
		t.Errorf("Rewrite = %s, want %s", got, want)
	}
	if _, err := Parse(got); err != nil {
		t.Errorf("the rewritten query does not parse: %v", err)
	}
}

func TestQuote(t *testing.T) {
	for _, v := range []string{"plain", "two words", `a"b`, `back\slash`, "a:b", "AND", "-x", "+x", "!x", "x*", "?", "(", "[1", "", ">5", "&&"} {
		p, err := Parse("ua:" + Quote(v))
		if err != nil {
			t.Errorf("ua:%s: %v", Quote(v), err)
			continue
		}
		if len(p.terms) != 1 || p.terms[0].text != v || p.terms[0].glob {
			t.Errorf("ua:%s reads as %+v, want the value %q", Quote(v), p.terms, v)
		}
	}
}

func TestGraylog(t *testing.T) {
	for _, c := range []struct{ q, want string }{
		{"", ""},
		{"sqlmap", ""},
		{"action:BLOCK", `action:"block"`},
		{"action:block sqlmap", ""}, // OR a word: anything
		{"action:block AND sqlmap", `action:"block"`},
		{"+action:block +country:cn", `(action:"block" AND country:"CN")`},
		{"action:(block OR tarpit)", `(action:"block" OR action:"tarpit")`},
		{"NOT country:CN", `(NOT country:"CN")`},
		{"NOT ua:curl", ""},
		{"action:block AND NOT ua:curl", `action:"block"`},
		{"status:4xx", "status:[400 TO 499]"},
		{"status:{400 TO *]", "status:{400 TO *]"},
		{"score:>=50", "score:[50 TO *}"},
		{"asn:AS4134", "asn:4134"},
		{"ip:2001:DB8::5", `client_ip:"2001:db8::5"`},
		{"ip:::ffff:203.0.113.7", `client_ip:"203.0.113.7"`},
		{"ip:203.0.113.0/24", ""},
		{"ip:203.0.113.*", ""},
		{"ip:ip-0123456789ab", `client_ip:"ip-0123456789ab"`},
		{"bot_verified:TRUE", `bot_verified:"true"`},
		{"_exists_:status", ""},
		{"country:C*", ""},
		{"action:block AND (country:CN OR ua:x)", `action:"block"`},
		{`action:block AND NOT (country:CN OR ua:x)`, `action:"block"`},
		{`action:block AND NOT (country:CN OR status:200)`, `(action:"block" AND NOT (country:"CN" OR status:200))`},
		{`country:"C\"N"`, `country:"C\"N"`},
	} {
		p, err := Parse(c.q)
		if err != nil {
			t.Fatalf("Parse(%q): %v", c.q, err)
		}
		if got := p.Graylog(); got != c.want {
			t.Errorf("Parse(%q).Graylog() = %s, want %s", c.q, got, c.want)
		}
	}
}

// FuzzQuery: no query panics; a parsed query's rewrite and its Graylog
// part parse again; and the Graylog part finds every decision the query
// matches (read with this parser, which matches its fields as Graylog does).
func FuzzQuery(f *testing.F) {
	for _, s := range []string{"sqlmap curl", "action:block AND NOT (country:CN OR status:200)", "status:{400 TO *]",
		`ua:"a \" b" -ip:203.0.113.0/24`, "+a -b !(c || d) && e", "_exists_:bot score:>=5", "ip:2001:db8::5 2001:db8::5",
		"country:(CN RU) OR asn:AS1", `path:/wp-\*`, "NOT NOT a", "a AND b OR c"} {
		f.Add(s)
	}
	evs := decisions()
	f.Fuzz(func(t *testing.T, s string) {
		q, err := Parse(s)
		if err != nil {
			return
		}
		// Quoting can take a query near the limit past it: no fault of the rewrite.
		if rw := q.Rewrite(func(t Term) (string, bool) { return t.Value, !t.Pattern }); len(rw) > MaxLen {
			return
		} else if _, err := Parse(rw); err != nil {
			t.Fatalf("the rewrite of %q does not parse: %v", s, err)
		}
		for k, e := range evs {
			if q.Match(e) {
				for _, c := range q.Musts() {
					if !holds(c, e) {
						t.Fatalf("%q matches %s, which fails %+v", s, k, c)
					}
				}
			}
		}
		g := q.Graylog()
		gq, err := Parse(g)
		if err != nil {
			t.Fatalf("the Graylog part of %q, %s, does not parse: %v", s, g, err)
		}
		for k, e := range evs {
			if q.Match(e) && !gq.Match(e) {
				t.Fatalf("%q matches %s, its Graylog part %s does not", s, k, g)
			}
		}
	})
}

// holds checks a condition against a decision as a log system would.
func holds(c Cond, e *events.Event) bool {
	f := lookup(c.Field)
	if c.Number {
		v, ok := f.num(e)
		if !ok {
			return false
		}
		if !c.Range {
			for _, s := range c.Values {
				if formatNumber(v) == s {
					return true
				}
			}
			return false
		}
		return (v > c.Lo || c.IncLo && v == c.Lo) && (v < c.Hi || c.IncHi && v == c.Hi)
	}
	for _, v := range f.text(e) {
		if slices.ContainsFunc(c.Values, func(s string) bool { return strings.EqualFold(s, v) }) {
			return true
		}
	}
	return false
}

func TestMusts(t *testing.T) {
	for q, want := range map[string]string{
		"":                                       "",
		"sqlmap":                                 "",
		"action:block":                           "action=[block]",
		"action:block sqlmap":                    "", // either: nothing required
		"action:block AND sqlmap":                "action=[block]",
		"+action:BLOCK +country:cn -status:200":  "action=[block] country=[CN]",
		"country:(CN OR RU) AND status:4xx":      "country=[CN RU] status=400..499",
		"(country:CN OR asn:1) AND action:block": "action=[block]",
		"ip:2001:DB8::5 AND ip:203.0.113.0/24":   "client_ip=[2001:db8::5]",
		"status:403":                             "status=[403]",
		"score:>=50 AND bot_verified:TRUE":       "score=50..+Inf bot_verified=[true]",
		"((action:block))":                       "action=[block]",
		"score:>=inf AND action:block":           "action=[block]", // no number: nothing to ask for
		"score:<=-inf AND score:<-5":             "score=-Inf..-5",
	} {
		p, err := Parse(q)
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, c := range p.Musts() {
			if c.Range {
				got = append(got, c.Field+"="+formatNumber(c.Lo)+".."+strings.Replace(formatNumber(c.Hi), "+Inf", "+Inf", 1))
			} else {
				got = append(got, c.Field+"="+fmt.Sprint(c.Values))
			}
		}
		if strings.Join(got, " ") != want {
			t.Errorf("%q: %s, want %s", q, strings.Join(got, " "), want)
		}
	}
}

// The TLS fields: the raw JA4, the version and ALPN, and each cipher suite
// the hello offered by its hex code or its name.
func TestTLSFields(t *testing.T) {
	m := func(q string, raw string) bool {
		t.Helper()
		p, err := Parse(q)
		if err != nil {
			t.Fatalf("Parse(%q): %v", q, err)
		}
		e := decisions()["scan"]
		e.Request.TLS.JA4R, e.Request.TLS.Version, e.Request.TLS.ALPN = raw, "12", "http/1.1"
		return p.Match(e)
	}
	const raw = "t12d0303h1_0005,002f,c02f_000a,000b_0401"
	for q, want := range map[string]bool{
		"cipher:0005": true, "cipher:TLS_RSA_WITH_RC4_128_SHA": true, "cipher:*RC4*": true, "cipher:1301": false,
		"cipher:000a":    false, // an extension, not a cipher
		"tls_version:12": true, "tls_version:13": false, "alpn:http/1.1": true, "alpn:h2": false, "ja4_r:*c02f*": true,
	} {
		if got := m(q, raw); got != want {
			t.Errorf("%s: %v", q, got)
		}
	}
	if m("cipher:0005", "t12d0303h1_0005,<x>_000a") { // not a raw JA4: no ciphers
		t.Error("a broken raw JA4 gave ciphers")
	}
}

// The key exchange: the group agreed, and whether it or the hello was
// post-quantum; a request without a group known is neither true nor false.
func TestKexFields(t *testing.T) {
	m := func(q, group string, pq, offered bool) bool {
		t.Helper()
		p, err := Parse(q)
		if err != nil {
			t.Fatalf("Parse(%q): %v", q, err)
		}
		e := decisions()["scan"]
		e.Request.TLS.Group, e.Request.TLS.PQ, e.Request.TLS.PQOffered = group, pq, offered
		return p.Match(e)
	}
	for _, c := range []struct {
		q, group    string
		pq, offered bool
		want        bool
	}{
		{"tls_group:X25519MLKEM768", "X25519MLKEM768", true, true, true},
		{"tls_group:*MLKEM*", "x25519", false, true, false},
		{"tls_pq:true", "X25519MLKEM768", true, true, true},
		{"tls_pq:false", "x25519", false, true, true},
		{"tls_pq:false", "", false, false, false},
		{"tls_pq_offered:true", "x25519", false, true, true},
		{"tls_pq_offered:false", "x25519", false, false, true},
		{"tls_pq_offered:false", "", false, false, false},
	} {
		if got := m(c.q, c.group, c.pq, c.offered); got != c.want {
			t.Errorf("%s on %q: %v", c.q, c.group, got)
		}
	}
}

// An allow rule decided: rules holds the rules that counted, overruled
// those it overruled, trusted the allow rule.
func TestTrustedFields(t *testing.T) {
	e := decisions()["scan"]
	e.Decision.Trusted = "mine"
	e.Decision.Matches = []engine.Match{{Rule: "mine", Mode: engine.ModeEnforce, Action: engine.ActionAllow},
		{Rule: "keyword", Mode: engine.ModeEnforce, Action: engine.ActionScore, Score: 30, Overruled: true}}
	for q, want := range map[string]bool{
		"rule:mine": true, "rule:keyword": false, "overruled:keyword": true, "overruled:mine": false, "trusted:mine": true, "trusted:keyword": false,
	} {
		p, err := Parse(q)
		if err != nil {
			t.Fatal(err)
		}
		if got := p.Match(e); got != want {
			t.Errorf("%s: %v", q, got)
		}
	}
}

// An agent run's decisions are found by its framework's word and a range
// of its step numbers.
func TestIntentFields(t *testing.T) {
	e := decisions()["scan"]
	e.Request.Headers = map[string]string{"user-agent": "artex-verify-i8920"}
	for q, want := range map[string]bool{
		"intent_family:artex": true, "intent_family:pentest": false, "intent_step:8920": true,
		"intent_step:[8900 TO 9000]": true, "intent_step:[9000 TO 9100]": false, "intent_step:>=9000": false,
	} {
		p, err := Parse(q)
		if err != nil {
			t.Fatal(err)
		}
		if got := p.Match(e); got != want {
			t.Errorf("%s: %v", q, got)
		}
	}
	e.Request.Headers = map[string]string{"user-agent": "Mozilla/5.0"}
	if p, _ := Parse("intent_step:[0 TO 99999999]"); p.Match(e) {
		t.Error("a request without a step has one")
	}
}

// A request header is a field by its name, with - in it: headers.<name>
// or header.<name>, ignoring case, its value whole as the decision keeps it.
func TestHeaderFields(t *testing.T) {
	e := decisions()["scan"]
	e.Request.Headers = map[string]string{"user-agent": "sqlmap/1.8", "x-forwarded-for": "198.51.100.9, 10.0.0.1",
		"via": "1.1 squid", "authorization": "[redacted]", "cookie": "sid; theme"}
	for q, want := range map[string]bool{
		"headers.via:\"1.1 squid\"":                      true,
		"headers.via:*squid*":                            true,
		"headers.via:squid":                              false, // whole, as every field
		"header.via:*SQUID*":                             true,
		"Headers.Via:*squid*":                            true,
		"headers.x-forwarded-for:198.51.100.9*":          true,
		"_exists_:headers.via":                           true,
		"_exists_:headers.referer":                       false,
		"headers.referer:*":                              false,
		"headers.authorization:secret":                   false, // never kept
		"headers.cookie:*sid*":                           true,  // its names
		"NOT headers.via:*squid* OR headers.via:nothing": false,
		"headers.user-agent:sqlmap*":                     true,
	} {
		p, err := Parse(q)
		if err != nil {
			t.Fatalf("%s: %v", q, err)
		}
		if got := p.Match(e); got != want {
			t.Errorf("%s: %v", q, got)
		}
	}
	for q, wantErr := range map[string]string{
		"headers.:x":        "name a header after the dot",
		"headers.x$y:1":     "", // not a name: a word
		"x-forwarded-for:1": "", // a word, as before: no field has - without the prefix
	} {
		_, err := Parse(q)
		switch {
		case wantErr == "" && err != nil:
			t.Errorf("%s: %v", q, err)
		case wantErr != "" && (err == nil || !strings.Contains(err.Error(), wantErr)):
			t.Errorf("%s: %v, want %q", q, err, wantErr)
		}
	}
	if p, _ := Parse("headers.via:*squid*"); len(p.Musts()) != 0 {
		t.Errorf("a log system is not asked for a header: %+v", p.Musts())
	}
}
