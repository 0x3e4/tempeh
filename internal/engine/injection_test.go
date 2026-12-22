package engine

import (
	"encoding/json"
	"net/url"
	"reflect"
	"strings"
	"testing"

	"github.com/corazawaf/libinjection-go"
)

func value(v string) (sql, html bool) {
	var j Injections
	j.Value("q", v)
	return len(j.SQLi) > 0, len(j.XSS) > 0
}

func TestInjectionFound(t *testing.T) {
	for _, v := range []string{`' OR 1=1--`, `' OR '1'='1`, `admin'--`, `1 OR 1=1`, `1' UNION SELECT NULL,NULL--`,
		`1 UNION ALL SELECT user,password FROM users`, `'; DROP TABLE users;--`, `1; WAITFOR DELAY '0:0:5'--`,
		`1' AND SLEEP(5)#`, `") OR ("1"="1`, `1/**/UNION/**/SELECT/**/1,2,3`, `1' ORDER BY 10--`, `1 AND pg_sleep(5)`,
		`' AND extractvalue(1,concat(0x7e,version()))--`} {
		if sql, _ := value(v); !sql {
			t.Errorf("no SQL in %q", v)
		}
	}
	for _, v := range []string{`<script>alert(1)</script>`, `<img src=x onerror=alert(1)>`, `"><script>alert(1)</script>`,
		`<svg onload=alert(1)>`, `<a href="javascript:alert(1)">x</a>`, `" onmouseover="alert(1)`, `<details open ontoggle=alert(1)>`} {
		if _, html := value(v); !html {
			t.Errorf("no script in %q", v)
		}
	}
}

// What people write in forms every day.
func TestInjectionOrdinary(t *testing.T) {
	for _, v := range strings.Split(`O'Brien
D'Angelo & Sons
rock 'n' roll
1 or 2 pieces
select your size
Union Square and Select Hotel
I'd like to order 2 of these -- thanks!
it's 5 o'clock and I'm late
C# / C++ or Go?
(555) 123-4567
2026-12-22T10:00:00Z
price < 100 and price > 50
<3 love it
<user@example.com>
drop me a line
update: table for two, from 7pm
delete from cart
https://example.com/?a=1&b=2#top
SGVsbG8gV29ybGQ=
Wie geht's? Und dir?
L'été, c'est l'amour
<p>See <a href="https://example.com">this</a></p>
<ul><li>One</li><li>Two</li></ul>
{"a": "b", "c": [1,2]}
query { user(id: 1) { name } }
6f1e0c5a-6a0e-4c5e-9d58-0c3b5b0f7f11
$ACTION_REF_1
filter[price][$gt]
a'-'b
'x' + 'y'`, "\n") {
		if sql, html := value(v); sql || html {
			t.Errorf("%q: sql %v, html %v", v, sql, html)
		}
	}
}

func TestInjectionNames(t *testing.T) {
	const attack = `' OR 1=1--`
	var j Injections
	for _, n := range []string{"password", "new_password", "userPassword", "user[passwd]", "pwd", "pass", "user_pass", "user[pass]", "Kennwort", "contraseña",
		"pass1", "pass1-text", "pass[pass2]", "user[pass][]", "pass_confirm", "passConfirm", "userPass2Confirm", "user_pw", "psw", "mdp", "user[mdp]", "senha", "密码"} {
		j.Value(n, attack)
		j.Encoded(n, attack)
	}
	if j.SQLi != nil {
		t.Errorf("passwords looked at: %q", j.SQLi)
	}
	for _, n := range []string{"passenger", "compass_id", "desenhar", "id", "id", "", strings.Repeat("n", 300), "bad\xff"} {
		j.Value(n, attack)
	}
	want := []string{"passenger", "compass_id", "desenhar", "id", "(unnamed)", strings.Repeat("n", 128), "bad"}
	if !reflect.DeepEqual(j.SQLi, want) {
		t.Errorf("%q, want %q", j.SQLi, want)
	}
	for _, n := range strings.Split("abcdefghijkl", "") {
		j.Value(n, attack)
	}
	if len(j.SQLi) != maxInputNames {
		t.Errorf("%d names kept", len(j.SQLi))
	}
	var n Injections
	if n.Name(`x' OR 1=1--`); len(n.SQLi) != 1 {
		t.Error("an attack in a field's name is not seen")
	}
}

func TestInjectionLimits(t *testing.T) {
	pad := strings.Repeat("word ", 1000)
	if sql, _ := value(pad[:maxInputValue] + `' OR 1=1--`); sql {
		t.Error("read past the 4 KB of a value")
	}
	var j Injections
	for range maxInputTotal/maxInputValue + 1 {
		j.Value("pad", pad)
	}
	if !j.Done() {
		t.Error("not done after 32 KiB")
	}
	if j.Value("q", `' OR 1=1--`); j.SQLi != nil {
		t.Error("read past the 32 KiB of a request")
	}
	var tiny Injections // two bytes each, as in a='&a='&...
	n := 0
	for ; !tiny.Done() && n < maxInputTotal; n++ {
		tiny.Value("a", "'")
	}
	if n > maxInputTotal/3+1 {
		t.Errorf("%d values looked at", n)
	}
	// Every byte encoded twice, five bytes for one: still 4 KB of the value.
	var enc Injections
	if enc.Encoded("q", strings.Repeat("%2561", maxInputValue-20)+"%2527%2520OR%25201%253D1--"); enc.SQLi == nil {
		t.Error("an encoded value is cut before its 4 KB")
	}
	// A name is read for each of its values, a password's too: it counts,
	// or a list under a long key would cost seconds.
	for _, name := range []string{strings.Repeat("n", 4<<10), strings.Repeat("É", 2<<10) + "PASS", "password"} {
		var j Injections
		n := 0
		for ; !j.Done() && n < maxInputTotal; n++ {
			j.Value(name, "a")
		}
		if most := maxInputTotal/(min(len(name), maxInputName)+3) + 1; n > most {
			t.Errorf("%.12s: %d values looked at, want at most %d", name, n, most)
		}
	}
}

func TestQueryInjections(t *testing.T) {
	for _, c := range []struct {
		query     string
		sqli, xss []string
	}{
		{"", nil, nil},
		{"q=red+shoes&page=2", nil, nil},
		{"id=1%27%20OR%201%3D1--&x=2", []string{"id"}, nil},
		{"id=1'+OR+1=1--", []string{"id"}, nil},
		{"id=1%2527%2520OR%25201%253D1--", []string{"id"}, nil},               // decoded twice
		{"a%5Bb%5D=%3Cscript%3Ealert(1)%3C/script%3E", nil, []string{"a[b]"}}, // the name decoded
		{"x=1&%27%20OR%201%3D1--", []string{"' OR 1=1--"}, nil},               // no value: all name
		{"id=%zz%27%20OR%201%3D1--", []string{"id"}, nil},                     // a broken escape hides nothing
		{"password=%27%20OR%201%3D1--", nil, nil},
	} {
		got := queryInjections(c.query)
		if !reflect.DeepEqual(got.SQLi, c.sqli) || !reflect.DeepEqual(got.XSS, c.xss) {
			t.Errorf("%s: sqli %q, xss %q", c.query, got.SQLi, got.XSS)
		}
	}
}

// req.sqli and req.xss are worked out for the rules that read them alone,
// body.sqli and body.xss are what the body's inspector found; all four
// survive a snapshot and the event log.
func TestInjectionActivation(t *testing.T) {
	r := &Request{Query: "id=" + url.QueryEscape(`' OR 1=1--`), Body: BodyInfo{Type: "json", SQLi: []string{"name"}, XSS: []string{"bio"}}}
	list := func(act map[string]any, root, name string) []string {
		return act[root].(map[string]any)[name].([]string)
	}
	if l := list(r.Activation(), "req", "sqli"); l == nil || len(l) != 0 {
		t.Errorf("worked out unasked: %q", l)
	}
	data, err := json.Marshal(r.Snapshot())
	if err != nil {
		t.Fatal(err)
	}
	var replayed Request
	if err := json.Unmarshal(data, &replayed); err != nil {
		t.Fatal(err)
	}
	for name, req := range map[string]*Request{"live": r, "replayed": &replayed} {
		act := req.InputActivation()
		if !reflect.DeepEqual(list(act, "req", "sqli"), []string{"id"}) || len(list(act, "req", "xss")) != 0 ||
			!reflect.DeepEqual(list(act, "body", "sqli"), []string{"name"}) || !reflect.DeepEqual(list(act, "body", "xss"), []string{"bio"}) {
			t.Errorf("%s: req %v, body %v", name, act["req"], act["body"])
		}
	}
	if l := list((&Request{}).InputActivation(), "req", "xss"); l == nil {
		t.Error("nil list")
	}
}

// A request judged again after more of its body came (gRPC) does not have
// its query looked at again.
func TestQueryReadOnce(t *testing.T) {
	r := &Request{Query: "q=red+shoes"}
	r.InputActivation()
	r.SetBodyText([]byte("x"), "other")
	r.Query = "id=1'+OR+1=1--" // seen only if it is read again
	if l := r.InputActivation()["req"].(map[string]any)["sqli"].([]string); len(l) != 0 {
		t.Errorf("read again: %q", l)
	}
}

func TestBodySummaryInjections(t *testing.T) {
	b := BodyInfo{Type: "form", Length: 9, SQLi: []string{"id"}, XSS: []string{"a", "b"}, Complete: true}
	if s := b.Summary(); !strings.Contains(s, "SQL in id") || !strings.Contains(s, "active HTML in a, b") {
		t.Error(s)
	}
}

// The query's names stay with a request some of whose query is redacted
// when it is kept.
func TestQueryInjectionsKept(t *testing.T) {
	r := Request{Query: "token=1'+OR+1=1--"}
	r.InputActivation()
	other := r.Snapshot()
	if other.SetQuery("q=1"); other.QuerySQLi != nil || len(other.InputActivation()["req"].(map[string]any)["sqli"].([]string)) != 0 {
		t.Errorf("another query has the first one's names: %q", other.QuerySQLi)
	}
	kept := r.Snapshot()
	kept.Query = "token=[redacted]"
	if l := kept.InputActivation()["req"].(map[string]any)["sqli"].([]string); !reflect.DeepEqual(l, []string{"token"}) {
		t.Errorf("%q", l)
	}
}

// Whatever is sent, nothing panics, and what is skipped as plain would
// not have been a hit.
func FuzzInjection(f *testing.F) {
	for _, s := range []string{`' OR 1=1--`, `1/**/UNION/**/SELECT 1`, `<a href="&#x6a;avascript:x">`, `<!--`, `$a$x$a$`, `q'[x]'`, `<%`, "\x00'\xff", `{"a":`} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		if len(s) > maxInputValue {
			return
		}
		sql, html := hasSQL(s), libinjection.IsXSS(s) // a panic fails the target
		if plainInput(s) && (sql || html) {
			t.Fatalf("%q is skipped as plain: sql %v, html %v", s, sql, html)
		}
		queryInjections(s)
	})
}
