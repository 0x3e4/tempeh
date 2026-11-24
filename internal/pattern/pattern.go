// Package pattern finds what the requests of an attack have in common and
// good requests do not, and writes it as a rule to suggest: a combination
// of one to three features (a route, a user-agent, a JA4, a network...)
// that many of the targets share and none of the good requests had.
//
// It suggests, never decides: a suggestion goes to the rule tester and to
// shadow mode, as a rule someone wrote would. Every suggestion says how
// many requests it matches, how many of them tempeh stopped already, and
// how many good ones it would have hit (none, or it is not suggested).
//
// An attacker could try to make tempeh suggest a rule against its users:
// send attack traffic that looks like them. A suggestion must hit no good
// request in memory, and a value the host's good traffic brought in the
// last two weeks (known) is never a suggestion alone.
package pattern

import (
	"crypto/sha256"
	"encoding/hex"
	"slices"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Kinds of feature, as a rule says them.
const (
	Host     = "host"
	Route    = "route"
	Path     = "path"
	Method   = "method"
	UA       = "ua"
	UAFamily = "ua_family"
	JA4      = "ja4"
	H1       = "h1"
	Country  = "country"
	Network  = "asn"
	Category = "category"
)

// notAlone are kinds too broad to be a rule by themselves.
var notAlone = map[string]bool{Host: true, Method: true, Category: true}

// Feature is one thing a request had.
type Feature struct {
	Kind  string `json:"kind"`
	Value string `json:"value"`
}

func (f Feature) id() string { return f.Kind + "\x00" + f.Value }

// CEL is the feature as a condition of a rule.
func (f Feature) CEL() string {
	q := strconv.Quote(f.Value)
	switch f.Kind {
	case Host:
		return "req.host_normalized == " + q
	case Route:
		return "req.route == " + q
	case Path:
		return "req.path_normalized == " + q
	case Method:
		return "req.method == " + q
	case UA:
		return "req.ua == " + q
	case UAFamily:
		return "client.ua_family == " + q
	case JA4:
		return "tls.ja4 == " + q
	case H1:
		return "h1.fingerprint == " + q
	case Country:
		return "client.country == " + q
	case Network:
		if _, err := strconv.ParseUint(f.Value, 10, 32); err == nil {
			return "client.asn == " + f.Value
		}
	case Category:
		return "client.category == " + q
	}
	return "false" // a kind this does not know matches nothing
}

// Label is the feature in English, for a rule's title.
func (f Feature) Label() string {
	switch f.Kind {
	case Host:
		return "host " + f.Value
	case Route:
		return "route " + f.Value
	case Path:
		return "path " + f.Value
	case Method:
		return "method " + f.Value
	case UA:
		return "user-agent " + f.Value
	case UAFamily:
		return "user-agent family " + f.Value
	case JA4:
		return "JA4 " + f.Value
	case H1:
		return "HTTP/1.1 headers " + f.Value
	case Country:
		return "country " + f.Value
	case Network:
		return "network AS" + f.Value
	case Category:
		return "category " + f.Value
	}
	return f.Kind + " " + f.Value
}

// Request is a request as seen here: its features, whether it is one of
// the attack's (Target) or good, and whether tempeh stopped it.
type Request struct {
	Features []Feature
	Stopped  bool
}

// Suggestion is a rule to suggest.
type Suggestion struct {
	Features []Feature `json:"features"`
	Hits     int       `json:"hits"`    // targets it matches
	Stopped  int       `json:"stopped"` // of those, stopped already
	Good     int       `json:"good"`    // good requests it matches: 0
	GoodOf   int       `json:"good_of"` // good requests it was held against
	ID       string    `json:"id"`      // the rule's id: pattern- and a hash of its features
	Title    string    `json:"title"`   // in English, as rule titles are
	CEL      string    `json:"cel"`
	YAML     string    `json:"yaml"` // the rule, for the tester or POST /v1/policies
}

// Options bound the search.
type Options struct {
	MinHits int // a suggestion matches at least this many targets
	Max     int // suggestions at most
	// Known says whether a value of a kind is one the host's good traffic
	// brought lately: such a value is no suggestion alone.
	Known func(kind, value string) bool
	// Scope are features every suggestion starts with: the host of an anomaly,
	// so a rule made for it holds there only. The good requests are the
	// scope's already.
	Scope []Feature
	// Tags go into every suggested rule: anomaly:<id> for one made from an
	// anomaly, so the anomaly can name the rules made from it.
	Tags []string
}

const (
	maxTargets  = 5000   // the newest targets looked at
	maxGood     = 20000  // the newest good requests held against
	maxCommon   = 64     // the most frequent features combined
	maxCombos   = 200000 // pairs and triples counted at most
	maxChecked  = 4000   // candidates held against good traffic at most
	maxSafe     = 400    // safe candidates the suggestions are chosen from
	maxValueLen = 256    // a longer value is no feature: no rule says it well
)

// usable says whether a value can be a rule's: not cut short where it was
// recorded (it would match nothing live), valid UTF-8 (CEL reads \xHH as a
// code point, not a byte), not too long.
func usable(v string) bool {
	return v != "" && len(v) <= maxValueLen && utf8.ValidString(v) && !strings.HasSuffix(v, "…[truncated]")
}

// combo is up to three features by index, unused ones -1, in ascending order.
type combo [3]int32

func (c combo) size() int {
	n := 0
	for _, x := range c {
		if x >= 0 {
			n++
		}
	}
	return n
}

// sets are requests as sorted feature indexes, and the features behind them.
type sets struct {
	index map[string]int32
	feats []Feature
}

// of is r's known features, sorted; with add, unknown ones are indexed.
func (s *sets) of(r Request, add bool) []int32 {
	out := make([]int32, 0, len(r.Features))
	for _, f := range r.Features {
		if !usable(f.Value) {
			continue
		}
		i, ok := s.index[f.id()]
		if !ok {
			if !add {
				continue
			}
			i = int32(len(s.feats))
			s.index[f.id()] = i
			s.feats = append(s.feats, f)
		}
		out = append(out, i)
	}
	sort.Slice(out, func(a, b int) bool { return out[a] < out[b] })
	return slices.Compact(out)
}

// has says whether the sorted set r holds every feature of c.
func has(r []int32, c combo) bool {
	for _, x := range c {
		if x >= 0 {
			if _, ok := slices.BinarySearch(r, x); !ok {
				return false
			}
		}
	}
	return true
}

// Find suggests rules that match many targets and no good request.
func Find(targets, good []Request, o Options) []Suggestion {
	if o.MinHits <= 0 {
		o.MinHits = 20
	}
	if o.Max <= 0 {
		o.Max = 5
	}
	if len(targets) > maxTargets {
		targets = targets[:maxTargets]
	}
	if len(good) > maxGood {
		good = good[:maxGood]
	}
	s := &sets{index: map[string]int32{}}
	tsets := make([]([]int32), len(targets))
	single := map[int32]int{}
	for t, r := range targets {
		tsets[t] = s.of(r, true)
		for _, x := range tsets[t] {
			single[x]++
		}
	}
	// The most frequent features, common enough, are what is combined.
	var common []int32
	for x, n := range single {
		if n >= o.MinHits {
			common = append(common, x)
		}
	}
	sort.Slice(common, func(a, b int) bool {
		if single[common[a]] != single[common[b]] {
			return single[common[a]] > single[common[b]]
		}
		return common[a] < common[b]
	})
	if len(common) > maxCommon {
		common = common[:maxCommon]
	}
	isCommon := make(map[int32]bool, len(common))
	for _, x := range common {
		isCommon[x] = true
	}
	counts := map[combo]int{}
	bump := func(c combo) {
		if _, ok := counts[c]; ok || len(counts) < maxCombos {
			counts[c]++
		}
	}
	for _, set := range tsets {
		var ids []int32
		for _, x := range set {
			if isCommon[x] {
				ids = append(ids, x)
			}
		}
		for i := range ids {
			bump(combo{ids[i], -1, -1})
			for j := i + 1; j < len(ids); j++ {
				bump(combo{ids[i], ids[j], -1})
				for k := j + 1; k < len(ids); k++ {
					bump(combo{ids[i], ids[j], ids[k]})
				}
			}
		}
	}
	type cand struct {
		c    combo
		hits int
	}
	var cands []cand
	for c, n := range counts {
		if n >= o.MinHits && s.mayStand(c, o.Known) {
			cands = append(cands, cand{c, n})
		}
	}
	sort.Slice(cands, func(i, j int) bool {
		a, b := cands[i], cands[j]
		if a.hits != b.hits {
			return a.hits > b.hits
		}
		if a.c.size() != b.c.size() {
			return a.c.size() < b.c.size()
		}
		if ra, rb := s.rank(a.c), s.rank(b.c); ra != rb {
			return ra < rb
		}
		return slices.Compare(a.c[:], b.c[:]) < 0
	})
	// Only what no good request had: down the list until enough are safe, a
	// superset of a safe one that matches as many left out.
	gsets := make([]([]int32), len(good))
	for g, r := range good {
		gsets[g] = s.of(r, false)
	}
	var safe []cand
	for i, c := range cands {
		if i >= maxChecked || len(safe) >= maxSafe {
			break
		}
		redundant := false
		for _, x := range safe {
			if x.hits == c.hits && contains(c.c, x.c) {
				redundant = true
				break
			}
		}
		if redundant {
			continue
		}
		hit := false
		for _, g := range gsets {
			if has(g, c.c) {
				hit = true
				break
			}
		}
		if !hit {
			safe = append(safe, c)
		}
	}
	// The fewest suggestions that cover the most: take the one that covers
	// most of what is left, and again. Each says all it matches.
	covered := make([]bool, len(targets))
	var out []Suggestion
	for len(out) < o.Max {
		best, bestLeft := -1, 0
		for i, c := range safe {
			left := 0
			for t, set := range tsets {
				if !covered[t] && has(set, c.c) {
					left++
				}
			}
			if left > bestLeft || (left == bestLeft && best >= 0 && (c.c.size() < safe[best].c.size() ||
				c.c.size() == safe[best].c.size() && s.rank(c.c) < s.rank(safe[best].c))) {
				best, bestLeft = i, left
			}
		}
		if best < 0 || bestLeft < o.MinHits {
			break
		}
		c := safe[best].c
		hits, stopped := 0, 0
		for t, set := range tsets {
			if has(set, c) {
				covered[t] = true
				hits++
				if targets[t].Stopped {
					stopped++
				}
			}
		}
		var fs []Feature
		for _, x := range c {
			if x >= 0 {
				fs = append(fs, s.feats[x])
			}
		}
		out = append(out, suggestion(append(append([]Feature(nil), o.Scope...), fs...), hits, stopped, len(good), o.Tags))
	}
	return out
}

// contains says whether c holds every feature of sub.
func contains(c, sub combo) bool {
	for _, x := range sub {
		if x >= 0 && !slices.Contains(c[:], x) {
			return false
		}
	}
	return true
}

// mayStand says whether a combination may be a rule: without the kinds too
// broad alone (host, method, category) something must be left, and a single
// feature left must not be a value the good traffic brought lately: a known
// country on one host, or with GET, is still that country.
func (s *sets) mayStand(c combo, known func(kind, value string) bool) bool {
	var left []Feature
	for _, x := range c {
		if x >= 0 && !notAlone[s.feats[x].Kind] {
			left = append(left, s.feats[x])
		}
	}
	switch len(left) {
	case 0:
		return false
	case 1:
		return known == nil || !known(left[0].Kind, left[0].Value)
	}
	return true
}

func (s *sets) rank(c combo) int {
	n := 0
	for _, x := range c {
		if x >= 0 {
			n += whoFirst[s.feats[x].Kind]
		}
	}
	return n
}

func suggestion(fs []Feature, hits, stopped, goodOf int, tags []string) Suggestion {
	sort.Slice(fs, func(i, j int) bool { return order(fs[i].Kind) < order(fs[j].Kind) })
	conds := make([]string, len(fs))
	labels := make([]string, len(fs))
	h := sha256.New()
	for i, f := range fs {
		conds[i] = f.CEL()
		labels[i] = f.Label()
		h.Write([]byte(f.id() + "\x01"))
	}
	id := "pattern-" + hex.EncodeToString(h.Sum(nil))[:10]
	title := "Block " + strings.Join(labels, ", ")
	if len(title) > 120 {
		title = title[:119] + "…"
	}
	cel := strings.Join(conds, "\n  && ")
	yaml := "id: " + id + "\ntitle: " + strconv.Quote(title) + "\nwhen: >\n  " + cel + "\naction: block\n"
	if len(tags) > 0 {
		quoted := make([]string, len(tags))
		for i, t := range tags {
			quoted[i] = strconv.Quote(t)
		}
		yaml += "tags: [" + strings.Join(quoted, ", ") + "]\n"
	}
	return Suggestion{Features: fs, Hits: hits, Stopped: stopped, GoodOf: goodOf, ID: id, Title: title, CEL: cel, YAML: yaml}
}

// order puts a rule's conditions where people look for them: where, then
// what, then who.
func order(kind string) int {
	for i, k := range []string{Host, Route, Path, Method, UA, UAFamily, JA4, H1, Category, Country, Network} {
		if k == kind {
			return i
		}
	}
	return 99
}

// whoFirst ranks the kinds when combinations match as many: what says who
// sent them (a tool, a TLS library, a network) before where they went, so a
// rule follows the attacker to the next path.
var whoFirst = map[string]int{UAFamily: 0, UA: 1, JA4: 2, H1: 3, Network: 4, Route: 5, Path: 6, Country: 7, Category: 8, Method: 9, Host: 10}
