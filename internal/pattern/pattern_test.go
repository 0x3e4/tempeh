package pattern

import (
	"fmt"
	"testing"
	"time"

	"github.com/0x3e4/tempeh/internal/policy"
	"gopkg.in/yaml.v3"
)

func req(stopped bool, fs ...Feature) Request { return Request{Features: fs, Stopped: stopped} }

func f(kind, value string) Feature { return Feature{Kind: kind, Value: value} }

func many(n int, r func(i int) Request) []Request {
	out := make([]Request, n)
	for i := range out {
		out[i] = r(i)
	}
	return out
}

var goodTraffic = many(1000, func(i int) Request {
	return req(false, f(Host, "shop.example.com"), f(Route, []string{"/cart", "/login", "/"}[i%3]), f(Method, "GET"),
		f(UA, "Mozilla/5.0 Chrome/142"), f(UAFamily, "chrome"), f(Country, "AT"), f(Network, "8447"))
})

// matches says whether s's features are all in r.
func matches(s Suggestion, r Request) bool {
	for _, x := range s.Features {
		found := false
		for _, y := range r.Features {
			found = found || x == y
		}
		if !found {
			return false
		}
	}
	return true
}

func TestFindSuggestsTheAttack(t *testing.T) {
	targets := many(300, func(i int) Request {
		return req(i%2 == 0, f(Host, "shop.example.com"), f(Route, "/wp-login.php"), f(Method, "POST"),
			f(UA, "sqlmap/1.7"), f(UAFamily, "sqlmap"), f(Country, "BR"), f(Network, "14061"))
	})
	got := Find(targets, goodTraffic, Options{})
	if len(got) != 1 || got[0].Hits != 300 || got[0].Stopped != 150 || got[0].Good != 0 || got[0].GoodOf != 1000 || len(got[0].Features) != 1 {
		t.Fatalf("suggestions: %+v", got)
	}
	if got[0].Features[0].Kind != UAFamily {
		t.Errorf("where before who: %s", got[0].Title) // the tool, not the path: it follows the attacker
	}
}

// Credential stuffing on the route good users log in on, with their browser:
// only what they never had makes the rule.
func TestFindNeverAgainstGood(t *testing.T) {
	targets := many(200, func(i int) Request {
		return req(false, f(Host, "shop.example.com"), f(Route, "/login"), f(Method, "POST"),
			f(UA, "Mozilla/5.0 Chrome/142"), f(UAFamily, "chrome"), f(Country, "AT"), f(Network, "64500"))
	})
	got := Find(targets, goodTraffic, Options{})
	if len(got) == 0 {
		t.Fatal("nothing suggested")
	}
	for _, s := range got {
		for _, g := range goodTraffic {
			if matches(s, g) {
				t.Fatalf("%s matches good traffic", s.Title)
			}
		}
		net := false
		for _, x := range s.Features {
			net = net || x.Kind == Network
		}
		if !net {
			t.Errorf("%s does without the one feature good traffic never had", s.Title)
		}
	}
}

// A value the host's good traffic brought lately, and a kind too broad,
// is no suggestion alone; host and method together neither.
func TestNotAlone(t *testing.T) {
	targets := many(100, func(i int) Request {
		return req(false, f(Host, "shop.example.com"), f(Method, "DELETE"), f(Category, "tool"), f(Country, "RU"),
			f(Route, fmt.Sprintf("/x%d", i)))
	})
	known := func(kind, value string) bool { return kind == Country && value == "RU" }
	for _, s := range Find(targets, nil, Options{Known: known}) {
		if len(s.Features) == 1 {
			t.Errorf("alone: %s", s.Title)
		}
		broad := true
		for _, x := range s.Features {
			broad = broad && notAlone[x.Kind]
		}
		if broad {
			t.Errorf("only broad features: %s", s.Title)
		}
	}
}

// Two attacks, two suggestions, the bigger first; Max holds.
func TestCovering(t *testing.T) {
	targets := append(many(100, func(int) Request { return req(true, f(UA, "evil/1.0"), f(Route, "/a")) }),
		many(50, func(int) Request { return req(true, f(JA4, "t13d0000h1_aaaaaaaaaaaa_bbbbbbbbbbbb"), f(Route, "/b")) })...)
	got := Find(targets, goodTraffic, Options{})
	if len(got) != 2 || got[0].Hits != 100 || got[1].Hits != 50 {
		t.Fatalf("suggestions: %+v", got)
	}
	if got := Find(targets, goodTraffic, Options{Max: 1}); len(got) != 1 {
		t.Errorf("Max 1: %d", len(got))
	}
}

// What is suggested loads as a rule, quotes and backslashes in a
// user-agent included.
func TestYAMLCompiles(t *testing.T) {
	targets := many(30, func(int) Request {
		return req(false, f(UA, `bad "agent" \ 1.0`), f(Route, "/orders/:id"), f(Network, "14061"), f(Country, "BR"))
	})
	got := Find(targets, goodTraffic, Options{Max: 5, MinHits: 10})
	if len(got) == 0 {
		t.Fatal("nothing suggested")
	}
	s := got[0]
	var spec policy.Spec
	if err := yaml.Unmarshal([]byte(s.YAML), &spec); err != nil {
		t.Fatalf("YAML: %v\n%s", err, s.YAML)
	}
	if _, err := policy.Compile(spec, ""); err != nil {
		t.Fatalf("compile: %v\n%s", err, s.YAML)
	}
	for _, x := range []Feature{f(UA, `a"b\c`), f(Route, "/x"), f(Path, "/x"), f(Method, "GET"), f(UAFamily, "curl"), f(JA4, "j"),
		f(H1, "h"), f(Country, "BR"), f(Network, "14061"), f(Category, "tool"), f(Host, "shop.example.com")} {
		sp := policy.Spec{ID: "t", When: x.CEL(), Action: "block"}
		if _, err := policy.Compile(sp, ""); err != nil {
			t.Errorf("%s: %v", x.CEL(), err)
		}
	}
}

// A scope starts every suggestion: a rule made for an anomaly holds on its
// host only.
func TestScope(t *testing.T) {
	targets := many(50, func(int) Request { return req(false, f(UA, "evil/1.0")) })
	got := Find(targets, goodTraffic, Options{Scope: []Feature{f(Host, "shop.example.com")}})
	if len(got) != 1 || len(got[0].Features) != 2 || got[0].Features[0].Kind != Host || got[0].CEL != "req.host_normalized == \"shop.example.com\"\n  && req.ua == \"evil/1.0\"" {
		t.Fatalf("scoped: %+v", got)
	}
}

// Tags go into the rule, and leave its id alone: the same rule suggested
// from an anomaly and from the last hour is one rule.
func TestTags(t *testing.T) {
	targets := many(50, func(int) Request { return req(false, f(UA, "evil/1.0")) })
	plain := Find(targets, goodTraffic, Options{})
	got := Find(targets, goodTraffic, Options{Tags: []string{"anomaly:abc-1"}})
	if len(got) != 1 || got[0].ID != plain[0].ID {
		t.Fatalf("tagged: %+v, plain %+v", got, plain)
	}
	var spec policy.Spec
	if err := yaml.Unmarshal([]byte(got[0].YAML), &spec); err != nil || len(spec.Tags) != 1 || spec.Tags[0] != "anomaly:abc-1" {
		t.Fatalf("tags: %v %+v\n%s", err, spec.Tags, got[0].YAML)
	}
	if _, err := policy.Compile(spec, ""); err != nil {
		t.Fatalf("compile: %v", err)
	}
}

// A known value is no suggestion with only broad kinds beside it either: a
// known country on one host, or with one method, is still that country.
func TestKnownWithBroadIsAlone(t *testing.T) {
	targets := many(100, func(i int) Request {
		return req(false, f(Host, "shop.example.com"), f(Method, "GET"), f(Country, "RU"), f(Route, fmt.Sprintf("/x%d", i)))
	})
	known := func(kind, value string) bool { return kind == Country && value == "RU" }
	if got := Find(targets, nil, Options{Known: known}); len(got) != 0 {
		t.Errorf("a known country with broad kinds: %+v", got[0].Title)
	}
}

// A value cut short where it was recorded, or not valid UTF-8, is no
// feature: a rule with it would match nothing live.
func TestUnusableValues(t *testing.T) {
	targets := many(50, func(int) Request {
		return req(false, f(UA, "Mozilla/5.0 (Win…[truncated]"), f(Path, "/a\xff"), f(JA4, string(make([]byte, 300))))
	})
	if got := Find(targets, nil, Options{}); len(got) != 0 {
		t.Errorf("suggested from unusable values: %+v", got)
	}
}

// A suggestion says all it matches, also what an earlier one covered.
func TestHitsAreAll(t *testing.T) {
	targets := append(many(100, func(int) Request { return req(true, f(UA, "evil/1.0"), f(JA4, "j1")) }),
		many(40, func(int) Request { return req(false, f(JA4, "j1")) })...)
	got := Find(targets, goodTraffic, Options{})
	if len(got) != 1 || got[0].Hits != 140 || got[0].Stopped != 100 {
		t.Fatalf("suggestions: %+v", got)
	}
}

// Thousands of requests with long, varied values: bounded, and quick.
func TestBounded(t *testing.T) {
	long := string(make([]byte, 200))
	targets := many(maxTargets, func(i int) Request {
		return req(false, f(Path, fmt.Sprintf("/%d%s", i%200, long)), f(UA, fmt.Sprintf("ua-%d", (i*7)%200)), f(Method, fmt.Sprint("M", (i*11)%200)),
			f(H1, fmt.Sprint("h", (i*13)%200)), f(JA4, fmt.Sprint("j", (i*17)%200)), f(Route, fmt.Sprintf("/r%d", (i*19)%200)))
	})
	start := time.Now()
	Find(targets, goodTraffic, Options{MinHits: 20})
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("took %s", d)
	}
}
