package search

import (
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
		if _, err := Parse(q.Rewrite(func(t Term) (string, bool) { return t.Value, !t.Pattern })); err != nil {
			t.Fatalf("the rewrite of %q does not parse: %v", s, err)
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
