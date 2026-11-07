package sigma

import (
	"math/rand/v2"
	"strings"
	"testing"

	"github.com/0x3e4/tempeh/internal/engine"
	"github.com/0x3e4/tempeh/internal/policy"
)

func TestAutomaton(t *testing.T) {
	rng := rand.New(rand.NewPCG(1, 2))
	word := func(n int) string {
		b := make([]byte, n)
		for i := range b {
			b[i] = "abcab/.%"[rng.IntN(8)]
		}
		return string(b)
	}
	for range 200 {
		var pats []string
		for range 1 + rng.IntN(20) {
			pats = append(pats, word(1+rng.IntN(5)))
		}
		a := newAutomaton(pats)
		text := word(rng.IntN(60))
		found := map[int]bool{}
		a.find(text, func(p int) { found[p] = true })
		for i, p := range pats {
			if found[i] != strings.Contains(text, p) {
				t.Fatalf("pattern %q in %q: found %v", p, text, found[i])
			}
		}
	}
}

func TestRegexLiteral(t *testing.T) {
	for expr, want := range map[string]string{
		`etc/passwd`:                "etc/passwd",
		`(?i)union.+select`:         "union", // select has an s, which RE2 folds otherwise
		`(?i)sleep\(`:               "",
		`(foo|barbaz)qux`:           "qux",
		`(foo|barbaz)`:              "", // two literals: a value needs only one
		`a|b`:                       "",
		`x*abc`:                     "abc",
		`(abc)?def`:                 "def",
		`(?i)\.\./\.\./`:            "../../",
		`(?si)^.*WEB-INF.*$`:        "web-inf",
		`(?i)K8S`:                   "",
		`[0-9]+\.(php|asp|jsp)(\?)`: "",
	} {
		lit, _, ok := regexLiteral(expr)
		if !ok {
			lit = ""
		}
		if lit != want {
			t.Errorf("%s: %q, want %q", expr, lit, want)
		}
	}
}

// loadTwice loads the repository's Sigma rules (with SigmaHQ's, when
// synced) twice: one set linked to a prefilter, one evaluated in full.
func loadTwice(t testing.TB) (linked, full []engine.Rule) {
	files, errs := policy.Expand([]string{"../../rules/sigma"})
	if len(errs) > 0 {
		t.Fatal(errs)
	}
	opt := DefaultOptions()
	opt.Categories = append(opt.Categories, "proxy")
	linked, full = Load(files, opt).Loaded, Load(files, opt).Loaded
	for _, src := range []string{sqliRule, extraRules} {
		for _, set := range []*[]engine.Rule{&linked, &full} {
			for _, doc := range strings.Split(src, "\n---\n") {
				r, err := Compile([]byte(doc), opt)
				if err != nil {
					t.Fatal(err)
				}
				*set = append(*set, r)
			}
		}
	}
	Link(linked)
	return linked, full
}

// extraRules cover what the repository's rules may not: keywords, regexes,
// wildcards, |all, negation, quantifiers, a field unknown before the
// response.
const extraRules = `title: keywords
id: 00000000-0000-0000-0000-000000000001
logsource: {category: webserver}
detection:
  keywords: ['wp-login', 'xmlrpc.php']
  condition: keywords
---
title: regex and glob
id: 00000000-0000-0000-0000-000000000002
logsource: {category: webserver}
detection:
  a:
    cs-uri-query|re: '(?i)union.+select'
  b:
    c-useragent: '*sqlmap*'
  condition: a or b
---
title: all and not
id: 00000000-0000-0000-0000-000000000003
logsource: {category: webserver}
detection:
  sel:
    cs-uri-query|contains|all: ['cmd=', 'exec']
  filter:
    c-useragent|contains: 'Googlebot'
  condition: sel and not filter
---
title: quantifier and status
id: 00000000-0000-0000-0000-000000000004
logsource: {category: webserver}
detection:
  s1:
    cs-uri-stem|endswith: '.env'
  s2:
    cs-uri-stem|contains: '/.git/'
  st:
    sc-status: 200
  condition: 1 of s* and st
---
title: only a negation
id: 00000000-0000-0000-0000-000000000005
logsource: {category: webserver}
detection:
  sel:
    cs-method: 'GET'
  filter:
    c-useragent|contains: 'Mozilla'
  condition: sel and not filter`

// corpus is what requests look like: everyday ones, attacks, and one per
// literal the prefilter looks for, in every field at once.
func corpus(linked []engine.Rule) []*engine.Request {
	var out []*engine.Request
	for _, u := range []string{"/", "/products/42?ref=home", "/index.php?id=1%20UNION%20SELECT%201,2",
		"/.env", "/.git/config", "/wp-login.php", "/xmlrpc.php", "/a/../../etc/passwd", "/?cmd=exec+ls",
		"/WEB-INF/web.xml", "/cgi-bin/test.cgi?x=;cat%20/etc/passwd", "/shell.php?c=whoami"} {
		for _, ua := range []string{"Mozilla/5.0 (Windows NT 10.0) Chrome/141.0", "sqlmap/1.8", "curl/8.5.0", "Googlebot/2.1", ""} {
			out = append(out, req("GET", u, ua), req("POST", u, ua))
		}
	}
	seen := map[string]bool{}
	for _, r := range linked {
		sr, ok := r.(*rule)
		if !ok || sr.pre == nil {
			continue
		}
		for _, g := range sr.pre.groups {
			for _, lit := range g.patterns {
				if seen[lit] {
					continue
				}
				seen[lit] = true
				q := strings.ReplaceAll(lit, " ", "%20")
				r := req("GET", "/"+q+"?q="+q, lit)
				r.Headers["referer"] = lit
				r.Headers["cookie"] = lit
				out = append(out, r)
			}
		}
	}
	return out
}

func TestPrefilterSameResults(t *testing.T) {
	linked, full := loadTwice(t)
	skippable := 0
	for _, r := range linked {
		if sr, ok := r.(*rule); ok && sr.pre != nil {
			skippable++
		}
	}
	if skippable == 0 {
		t.Fatal("no rule has a literal it requires")
	}
	t.Logf("%d rules, %d of them with literals they require", len(linked), skippable)
	requests := corpus(linked)
	skipped, total := 0, 0
	for _, r := range requests {
		for _, status := range []int{0, 200, 404} {
			r.Status = status
			phase := engine.PhaseRequest
			if status != 0 {
				phase = engine.PhaseResponse
			}
			for i := range linked {
				a, _ := linked[i].Eval(r, phase)
				b, _ := full[i].Eval(r, phase)
				if a != b {
					t.Fatalf("%s on %s %s?%s (status %d): %v with the prefilter, %v without", linked[i].Meta().ID, r.Method, r.Path, r.Query, status, a, b)
				}
				if sr, ok := linked[i].(*rule); ok && sr.pre != nil {
					total++
					if !sr.pre.may(r, phase, sr.atoms) {
						skipped++
					}
				}
			}
		}
	}
	t.Logf("%d requests: %d of %d rule evaluations skipped", len(requests), skipped, total)
}

func FuzzPrefilterSameResults(f *testing.F) {
	linked, full := loadTwice(f)
	f.Add("GET", "/index.php", "id=1 union select 1", "sqlmap/1.8", 0)
	f.Add("POST", "/.git/config", "", "Mozilla/5.0", 200)
	f.Add("GET", "/wp-login.php", "cmd=exec", "Googlebot", 404)
	f.Fuzz(func(t *testing.T, method, path, query, ua string, status int) {
		r := &engine.Request{Method: method, Path: path, Query: query, Proto: "HTTP/1.1", Host: "example.com",
			Headers: map[string]string{"user-agent": ua, "referer": query}}
		phase := engine.PhaseRequest
		if status > 0 {
			r.Status, phase = 100+status%500, engine.PhaseResponse
		}
		for i := range linked {
			a, _ := linked[i].Eval(r, phase)
			b, _ := full[i].Eval(r, phase)
			if a != b {
				t.Fatalf("%s: %v with the prefilter, %v without", linked[i].Meta().ID, a, b)
			}
		}
	})
}
