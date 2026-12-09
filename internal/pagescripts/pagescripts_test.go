package pagescripts

import (
	"encoding/json"
	"fmt"
	"maps"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

const site = "shop.example.com"

var t0 = time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)

func rep(doc, blocked, directive string) []byte {
	b, _ := json.Marshal(map[string]any{"csp-report": map[string]string{
		"document-uri": doc, "blocked-uri": blocked, "effective-directive": directive,
		"violated-directive": directive + " 'none'", "disposition": "report",
	}})
	return b
}

func store(opt Options) *Store {
	if opt.Learn == 0 {
		opt.Learn = time.Hour
	}
	return NewStore(opt, nil, "w1")
}

func entry(t *testing.T, s *Store, kind, origin string) Entry {
	t.Helper()
	for _, sm := range s.Summaries(t0) {
		for _, e := range sm.Entries {
			if e.Host == site && e.Kind == kind && e.Origin == origin {
				return e
			}
		}
	}
	t.Fatalf("no %s %s in %+v", kind, origin, s.Summaries(t0))
	return Entry{}
}

func TestOriginOf(t *testing.T) {
	cases := map[string]string{
		"https://cdn.example.net/app.js?v=1":  "https://cdn.example.net",
		"HTTPS://CDN.Example.NET:8443/x":      "https://cdn.example.net:8443",
		"wss://live.example.net/socket":       "wss://live.example.net",
		"inline":                              "inline",
		"eval":                                "eval",
		"data":                                "data",
		"data:text/javascript;base64,YWxlcnQ": "data",
		"blob:https://shop.example.com/1234":  "blob",
		"self":                                "https://shop.example.com",
		"":                                    "",
		"javascript:alert(1)":                 "",
		"chrome-extension://abcdef/x.js":      "",
		"https://" + strings.Repeat("a", 400): "",
		"//no-scheme.example.net/x":           "",
	}
	doc := mustURL("https://shop.example.com/cart")
	for in, want := range cases {
		if got := originOf(in, doc); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
	for d, want := range map[string]string{"script-src-elem": Script, "script-src-attr": Script, "script-src": Script, "connect-src": Connect, "img-src": "", "": ""} {
		if got := kindOf(d, ""); got != want {
			t.Errorf("kind %q: %q", d, got)
		}
	}
	if kindOf("", "connect-src 'none'") != Connect {
		t.Error("the violated directive is the old browsers' word")
	}
}

// What the pages load while the host is learned is how it is; what one
// network alone reports is not enough either way.
func TestLearnThenNew(t *testing.T) {
	s := store(Options{Confirm: 2})
	var alerts []Entry
	s.OnNew = func(e Entry) { alerts = append(alerts, e) }
	take := func(blocked, dir, net string, at time.Time) {
		t.Helper()
		if ok, err := s.Take(rep("https://shop.example.com/cart?id=7", blocked, dir), site, net, net, at); !ok || err != nil {
			t.Fatalf("%s from %s: %v %v", blocked, net, ok, err)
		}
	}
	take("https://cdn.example.net/app.js", "script-src-elem", "n1", t0)
	take("https://cdn.example.net/vendor.js?x=1", "script-src-elem", "n2", t0.Add(time.Minute))
	take("https://shop.example.com/api/cart", "connect-src", "n1", t0)
	take("https://planted.example.org/x.js", "script-src-elem", "n1", t0.Add(2*time.Minute)) // one network only

	if e := entry(t, s, Script, "https://cdn.example.net"); e.State != Learned || e.Count != 2 || e.Reports != 2 ||
		len(e.URLs) != 2 || e.Pages[0] != "/cart" || strings.Contains(strings.Join(e.URLs, " "), "?") {
		t.Errorf("cdn: %+v", e)
	}
	if e := entry(t, s, Connect, "https://shop.example.com"); e.State != Known {
		t.Errorf("own origin: %+v", e)
	}
	if e := entry(t, s, Script, "https://planted.example.org"); e.State != Pending {
		t.Errorf("one network while learning: %+v", e)
	}

	// After learning: a new origin needs two networks, alerts once.
	later := t0.Add(2 * time.Hour)
	take("https://skim.example.org/c", "connect-src", "n3", later)
	if len(alerts) != 0 || entry(t, s, Connect, "https://skim.example.org").State != Pending {
		t.Fatal("one network made it new")
	}
	take("https://skim.example.org/c", "connect-src", "n3", later) // the same network again
	if len(alerts) != 0 {
		t.Fatal("the same network counted twice")
	}
	take("https://skim.example.org/c", "connect-src", "n4", later)
	take("https://skim.example.org/c", "connect-src", "n5", later)
	if len(alerts) != 1 || alerts[0].Origin != "https://skim.example.org" || alerts[0].Kind != Connect || alerts[0].State != New {
		t.Fatalf("alerts %+v", alerts)
	}
	// What was planted while learning is new once a second network has it.
	take("https://planted.example.org/x.js", "script-src-elem", "n2", later)
	if e := entry(t, s, Script, "https://planted.example.org"); e.State != New || len(alerts) != 2 {
		t.Errorf("planted: %+v, %d alerts", e, len(alerts))
	}
	sm := s.Summaries(later)
	if len(sm) != 1 || sm[0].New != 2 || sm[0].Learning || sm[0].Entries[0].State != New || s.NewCount() != 2 {
		t.Errorf("summary %+v", sm)
	}
	if sm[0].Entries[0].Networks != nil {
		t.Error("the networks' hashes are no reader's business")
	}

	// A person confirms it: known, never new again.
	if !s.Confirm(site, Connect, "https://skim.example.org", "ops", later) || s.Confirm(site, Connect, "https://other.example", "ops", later) {
		t.Fatal("confirm")
	}
	if e := entry(t, s, Connect, "https://skim.example.org"); e.State != Known || e.By != "ops" {
		t.Errorf("confirmed %+v", e)
	}
}

func TestRefused(t *testing.T) {
	s := store(Options{})
	for name, body := range map[string][]byte{
		"not json":       []byte("{"),
		"no report":      []byte(`{"x":1}`),
		"reporting api":  []byte(`[{"type":"csp-violation","body":{}}]`),
		"another site":   rep("https://other.example.org/", "https://cdn.example.net/a.js", "script-src-elem"),
		"other scheme":   rep("file:///shop.example.com/", "https://cdn.example.net/a.js", "script-src-elem"),
		"other kind":     rep("https://shop.example.com/", "https://img.example.net/a.png", "img-src"),
		"no origin":      rep("https://shop.example.com/", "javascript:void(0)", "script-src-elem"),
		"lookalike host": rep("https://shop.example.com.evil.example/", "https://cdn.example.net/a.js", "script-src-elem"),
	} {
		if ok, _ := s.Take(body, site, "n1", "c1", t0); ok {
			t.Errorf("%s was kept", name)
		}
	}
	if len(s.Summaries(t0)) != 0 || s.Refused.Load() != 8 || s.Accepted.Load() != 0 {
		t.Errorf("refused %d accepted %d", s.Refused.Load(), s.Accepted.Load())
	}
	// A trailing dot names the same host.
	if ok, _ := s.Take(rep("https://shop.example.com./", "inline", "script-src-elem"), site, "n1", "c1", t0); !ok {
		t.Error("trailing dot")
	}
}

func TestBounds(t *testing.T) {
	s := store(Options{})
	// A client's minute.
	for i := range perClient + 5 {
		s.Take(rep("https://shop.example.com/", fmt.Sprintf("https://o%d.example.net/", i), "connect-src"), site, "n1", "c1", t0)
	}
	if got := s.Accepted.Load(); got != perClient {
		t.Errorf("one client kept %d in a minute", got)
	}
	if ok, _ := s.Take(rep("https://shop.example.com/", "https://next.example.net/", "connect-src"), site, "n1", "c1", t0.Add(time.Minute)); !ok {
		t.Error("the next minute")
	}

	// A host full of forged origins pushes out its own kind, never what
	// several networks reported.
	s = store(Options{Confirm: 2})
	for _, n := range []string{"n1", "n2"} {
		s.Take(rep("https://shop.example.com/", "https://cdn.example.net/a.js", "script-src-elem"), site, n, n, t0)
	}
	for i := range maxEntries + 10 {
		c := fmt.Sprintf("c%d", i)
		at := t0.Add(time.Duration(i) * time.Second)
		if ok, _ := s.Take(rep("https://shop.example.com/", fmt.Sprintf("https://f%d.example.net/", i), "connect-src"), site, fmt.Sprintf("n9-%d", i/newPerNetwork), c, at); !ok {
			t.Fatalf("forged %d not kept", i)
		}
	}
	sm := s.Summaries(t0)
	if n := len(sm[0].Entries); n != maxEntries {
		t.Errorf("%d entries", n)
	}
	if entry(t, s, Script, "https://cdn.example.net").State != Learned {
		t.Error("the learned origin was pushed out")
	}
	for _, e := range sm[0].Entries {
		if e.Origin == "https://f0.example.net" {
			t.Error("the oldest forged one stayed")
		}
	}

	// Many lists for one origin stay short.
	s = store(Options{})
	for i := range 20 {
		n := fmt.Sprintf("n%d", i)
		s.Take(rep(fmt.Sprintf("https://shop.example.com/p%d", i), fmt.Sprintf("https://cdn.example.net/%d.js", i), "script-src-elem"), site, n, n, t0)
	}
	e := entry(t, s, Script, "https://cdn.example.net")
	if len(e.Pages) != maxPages || len(e.URLs) != maxURLs || e.Reports != maxNetworks || e.Count != 20 {
		t.Errorf("%+v", e)
	}
}

func TestAlertsPerHour(t *testing.T) {
	s := store(Options{Confirm: 1})
	alerts := 0
	s.OnNew = func(Entry) { alerts++ }
	s.Take(rep("https://shop.example.com/", "inline", "script-src-elem"), site, "n0", "c0", t0) // starts learning
	later := t0.Add(2 * time.Hour)
	for i := range AlertsPerHour + 3 {
		s.Take(rep("https://shop.example.com/", fmt.Sprintf("https://x%d.example.net/", i), "connect-src"), site, "n1", "c1", later)
	}
	if alerts != AlertsPerHour || s.Flagged.Load() != AlertsPerHour+3 || s.Quiet.Load() != 3 {
		t.Errorf("alerts %d flagged %d quiet %d", alerts, s.Flagged.Load(), s.Quiet.Load())
	}
	s.Take(rep("https://shop.example.com/", "https://y.example.net/", "connect-src"), site, "n1", "c2", later.Add(time.Hour))
	if alerts != AlertsPerHour+1 {
		t.Error("the next hour alerts again")
	}
}

func TestSnapshotRestore(t *testing.T) {
	s := store(Options{Confirm: 1})
	s.Take(rep("https://shop.example.com/", "https://cdn.example.net/a.js", "script-src-elem"), site, "n1", "c1", t0)
	s.Take(rep("https://shop.example.com/", "https://x.example.net/", "connect-src"), site, "n1", "c1", t0.Add(2*time.Hour))
	data, err := s.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	r := store(Options{Confirm: 1})
	if err := r.Restore(data); err != nil {
		t.Fatal(err)
	}
	if entry(t, r, Script, "https://cdn.example.net").State != Learned || entry(t, r, Connect, "https://x.example.net").State != New {
		t.Errorf("%+v", r.Summaries(t0))
	}
	if r.Summaries(t0)[0].Since != t0 {
		t.Error("the learning's start")
	}
	// Restoring again changes nothing; a confirmed one stays known.
	r.Confirm(site, Connect, "https://x.example.net", "ops", t0)
	_ = r.Restore(data)
	if e := entry(t, r, Connect, "https://x.example.net"); e.State != Known || e.Count != 1 {
		t.Errorf("%+v", e)
	}
	if r.Restore([]byte("{")) == nil {
		t.Error("a broken snapshot")
	}
}

// fakeSet is a cluster.Set in memory.
type fakeSet struct {
	mu sync.Mutex
	m  map[string]string
	n  int
}

func (f *fakeSet) Load() (map[string]string, int64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return maps.Clone(f.m), int64(f.n), nil
}

func (f *fakeSet) Put(pairs ...string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	for i := 0; i+1 < len(pairs); i += 2 {
		f.m[pairs[i]] = pairs[i+1]
	}
	f.n++
	return nil
}

func (f *fakeSet) Delete(fields ...string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, k := range fields {
		delete(f.m, k)
	}
	f.n++
	return nil
}

func (f *fakeSet) DeleteIf(pairs ...string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	for i := 0; i+1 < len(pairs); i += 2 {
		if f.m[pairs[i]] == pairs[i+1] {
			delete(f.m, pairs[i])
		}
	}
	f.n++
	return nil
}

// Two workers share one inventory: what one learned and what a person
// confirmed on one, the other has after a Sync.
func TestShared(t *testing.T) {
	set := &fakeSet{m: map[string]string{}}
	a := NewStore(Options{Learn: time.Hour, Confirm: 3}, set, "w1")
	b := NewStore(Options{Learn: time.Hour, Confirm: 3}, set, "w2")
	body := rep("https://shop.example.com/", "https://cdn.example.net/a.js", "script-src-elem")
	a.Take(body, site, "n1", "c1", t0)
	b.Take(body, site, "n2", "c2", t0.Add(time.Minute)) // b's first: its own since
	if err := a.Sync(); err != nil {
		t.Fatal(err)
	}
	if err := b.Sync(); err != nil {
		t.Fatal(err)
	}
	if got := b.Summaries(t0)[0].Since; got != t0 {
		t.Errorf("b learns since %s", got)
	}
	if e := entry(t, b, Script, "https://cdn.example.net"); e.Reports != 2 {
		t.Errorf("b %+v", e)
	}
	// Writes are few: a further report a minute later writes nothing.
	n := set.n
	a.Take(body, site, "n1", "c1", t0.Add(2*time.Minute))
	if set.n != n {
		t.Error("an unchanged entry was written again at once")
	}
	a.Confirm(site, Script, "https://cdn.example.net", "ops", t0)
	_ = b.Sync()
	if e := entry(t, b, Script, "https://cdn.example.net"); e.State != Known || e.By != "ops" {
		t.Errorf("b after confirm %+v", e)
	}
	// What is not an entry is left out.
	set.Put("x", "{}", "w3|"+site+" script https://bad.example", `{"host":"other.example","kind":"script","origin":"https://bad.example"}`)
	_ = b.Sync()
	for _, sm := range b.Summaries(t0) {
		if sm.Host == "other.example" {
			t.Error("an entry under another's key")
		}
	}
}

func TestOptions(t *testing.T) {
	var o Options
	if err := o.Check(); err != nil || o.Sample != DefaultSample || o.Learn != DefaultLearn || o.Confirm != DefaultConfirm {
		t.Errorf("%v %+v", err, o)
	}
	for _, bad := range []Options{{Sample: -1}, {Learn: time.Minute}, {Confirm: maxNetworks + 1}, {Confirm: -1}} {
		if bad.Check() == nil {
			t.Errorf("%+v passed", bad)
		}
	}
	if p := Policy(); !strings.Contains(p, "script-src 'none'") || !strings.Contains(p, "connect-src 'none'") || !strings.HasSuffix(p, "report-uri "+Path) {
		t.Error(p)
	}
}

func mustURL(s string) *url.URL {
	u, err := url.Parse(s)
	if err != nil {
		panic(err)
	}
	return u
}

// Forged reports can't make the inventory blind: a full host still takes
// a real new origin in and flags it; what a worker writes to the shared
// inventory stays as bounded as its own; what no network reported for
// maxAge goes, here and there; a full list of hosts makes room for a new
// one, never at the cost of a host that learned.
func TestForgedFillForgotten(t *testing.T) {
	set := &fakeSet{m: map[string]string{}}
	s := NewStore(Options{Learn: time.Hour, Confirm: 3}, set, "w1")
	s.Take(rep("https://shop.example.com/", "https://cdn.example.net/a.js", "script-src-elem"), site, "n1", "c1", t0)
	for _, n := range []string{"n2", "n3"} {
		s.Take(rep("https://shop.example.com/", "https://cdn.example.net/a.js", "script-src-elem"), site, n, n, t0)
	}
	// After learning, forged origins from three networks each fill it: all
	// new, none pending to push out.
	at := t0.Add(2 * time.Hour)
	for i := range maxEntries {
		for _, n := range []string{"f1", "f2", "f3"} {
			s.Take(rep("https://shop.example.com/", fmt.Sprintf("https://f%d.example.net/", i), "connect-src"), site, fmt.Sprintf("%s-%d", n, i/newPerNetwork), fmt.Sprintf("%s-%d", n, i), at.Add(time.Duration(i)*time.Second))
		}
	}
	// The skimmer comes later: kept, and flagged once three networks saw it.
	at = at.Add(time.Hour)
	for _, n := range []string{"v1", "v2", "v3"} {
		if ok, _ := s.Take(rep("https://shop.example.com/pay", "https://skim.example.org/x.js", "script-src-elem"), site, n, n, at); !ok {
			t.Fatal("a full inventory refused a real new origin")
		}
	}
	if e := entry(t, s, Script, "https://skim.example.org"); e.State != New {
		t.Errorf("the skimmer: %+v", e)
	}
	if e := entry(t, s, Script, "https://cdn.example.net"); e.State != Learned {
		t.Errorf("the learned origin went: %+v", e)
	}
	mine := 0
	for f := range set.m {
		if strings.HasPrefix(f, "w1|") {
			mine++
		}
	}
	if mine > maxEntries+1 || len(s.written) > maxEntries {
		t.Errorf("shared: %d fields, %d written", mine, len(s.written))
	}

	// A month on, the forged new origins are forgotten, here and in the
	// shared inventory; the learned one stays.
	s.Tidy(at.Add(maxAge + time.Hour))
	if sm := s.Summaries(at); len(sm) != 1 || len(sm[0].Entries) != 1 || sm[0].Entries[0].Origin != "https://cdn.example.net" {
		t.Errorf("after a month: %+v", sm)
	}
	if len(set.m) != 2 || len(s.written) != 1 {
		t.Errorf("shared after a month: %v, written %d", maps.Keys(set.m), len(s.written))
	}

	// A worker that is gone left a pending origin: Sync drops it when no
	// one reported it for maxAge.
	old, _ := json.Marshal(Entry{Host: site, Kind: Connect, Origin: "https://gone.example.net", First: time.Now().Add(-40 * 24 * time.Hour),
		Last: time.Now().Add(-35 * 24 * time.Hour), Count: 1, State: Pending})
	set.Put("w9|"+site+" connect https://gone.example.net", string(old))
	if err := s.Sync(); err != nil {
		t.Fatal(err)
	}
	if _, ok := set.m["w9|"+site+" connect https://gone.example.net"]; ok {
		t.Error("a stale field stayed")
	}

	// A full list of hosts: one with pending origins only makes room; the
	// learned shop stays.
	for i := range maxHosts {
		h := fmt.Sprintf("h%d.example.com", i)
		s.Take(rep("https://"+h+"/", "https://x.example.net/", "connect-src"), h, "z", fmt.Sprintf("z%d", i), at.Add(time.Duration(i)*time.Millisecond))
	}
	if ok, _ := s.Take(rep("https://new.example.com/", "https://x.example.net/", "connect-src"), "new.example.com", "y", "y", at.Add(time.Minute)); !ok {
		t.Error("a full list of hosts refused a new one")
	}
	hosts := map[string]bool{}
	for _, sm := range s.Summaries(at) {
		hosts[sm.Host] = true
	}
	if !hosts[site] || !hosts["new.example.com"] || len(hosts) > maxHosts {
		t.Errorf("hosts: %d, shop %v, new %v", len(hosts), hosts[site], hosts["new.example.com"])
	}
}

// An origin's host is a host name or an address: nothing that reads as
// markup on the dashboard or in an alert.
func TestOriginHostLike(t *testing.T) {
	doc := mustURL("https://shop.example.com/")
	for in, want := range map[string]string{
		"https://<!channel>/x":           "",
		"https://a!b.example.net/":       "",
		"https://xn--bcher-kva.example/": "https://xn--bcher-kva.example",
		"https://[2001:db8::1]:8443/x":   "https://[2001:db8::1]:8443",
		"https://192.0.2.7/x":            "https://192.0.2.7",
		"https://a_b.example.net/":       "",
	} {
		if got := originOf(in, doc); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}

// One network adds at most newPerNetwork new origins an hour; a full host
// is told of once a day; a person forgets an origin, or a host's origins
// no one marked known, on every worker, and what is reported again comes
// back as new.
func TestForgetCapFull(t *testing.T) {
	s := store(Options{Confirm: 1})
	for i := range newPerNetwork + 20 {
		s.Take(rep("https://shop.example.com/", fmt.Sprintf("https://c%d.example.net/", i), "connect-src"), site, "n1", fmt.Sprintf("c%d", i), t0)
	}
	if n := len(s.Summaries(t0)[0].Entries); n != newPerNetwork {
		t.Errorf("one network added %d in an hour", n)
	}
	if ok, _ := s.Take(rep("https://shop.example.com/", "https://later.example.net/", "connect-src"), site, "n1", "x", t0.Add(time.Hour)); !ok {
		t.Error("the next hour")
	}

	var full []string
	s = store(Options{Confirm: 1})
	s.OnFull = func(site string) { full = append(full, site) }
	for i := range maxEntries + 50 {
		n := fmt.Sprintf("n%d", i/newPerNetwork)
		s.Take(rep("https://shop.example.com/", fmt.Sprintf("https://f%d.example.net/", i), "connect-src"), site, n, n+fmt.Sprint(i), t0.Add(time.Duration(i)*time.Second))
	}
	if sm := s.Summaries(t0); !sm[0].Full || len(full) != 1 || full[0] != site {
		t.Errorf("full: %v, told %v", sm[0].Full, full)
	}
	s.Take(rep("https://shop.example.com/", "https://g.example.net/", "connect-src"), site, "m", "m", t0.Add(25*time.Hour))
	if len(full) != 2 {
		t.Errorf("told again a day later: %v", full)
	}

	// Two workers; one forgets, the other follows on Sync.
	now := time.Now()
	set := &fakeSet{m: map[string]string{}}
	a := NewStore(Options{Learn: time.Hour, Confirm: 1}, set, "w1")
	b := NewStore(Options{Learn: time.Hour, Confirm: 1}, set, "w2")
	for _, o := range []string{"https://forged.example.net/", "https://cdn.example.net/x.js"} {
		a.Take(rep("https://shop.example.com/", o, "script-src-elem"), site, "n1", "c1", now)
	}
	a.Confirm(site, Script, "https://cdn.example.net", "ann", now)
	b.Sync()
	if len(b.Summaries(now)[0].Entries) != 2 {
		t.Fatalf("b has %+v", b.Summaries(now))
	}
	if !a.Forget(site, Script, "https://forged.example.net", now) || a.Forget(site, Script, "https://none.example.net", now) {
		t.Fatal("forget")
	}
	b.Sync()
	if sm := b.Summaries(now); len(sm[0].Entries) != 1 || sm[0].Entries[0].Origin != "https://cdn.example.net" {
		t.Errorf("b after the forget: %+v", sm)
	}
	for f := range set.m {
		if strings.Contains(f, "forged.example.net") && !strings.HasPrefix(f, forgotten) {
			t.Errorf("a field stayed: %s", f)
		}
	}

	// The host's origins, but the known one; its learning stays done.
	since := a.Summaries(now)[0].Since
	a.Take(rep("https://shop.example.com/", "https://f2.example.net/", "connect-src"), site, "n2", "c2", now)
	b.Sync()
	if ok, n := a.ForgetHost(site, now.Add(time.Second)); !ok || n != 1 {
		t.Errorf("forget the host: %v %d", ok, n)
	}
	b.Sync()
	for _, st := range []*Store{a, b} {
		if sm := st.Summaries(now); len(sm) != 1 || len(sm[0].Entries) != 1 || sm[0].Entries[0].State != Known || !sm[0].Since.Equal(since) {
			t.Errorf("after forgetting the host: %+v", sm)
		}
	}
	// Reported again: new, as anything after the learning.
	later := now.Add(2 * time.Hour)
	a.Take(rep("https://shop.example.com/", "https://f2.example.net/", "connect-src"), site, "n3", "c3", later)
	if e := entry(t, a, Connect, "https://f2.example.net"); e.State != New {
		t.Errorf("back: %+v", e)
	}
	if ok, _ := a.ForgetHost("nowhere.example.com", now); ok {
		t.Error("forgot a host it doesn't have")
	}
}

// Forged reports spread over many hosts fill no more than maxTotal
// origins a worker: they push out their own kind, never what several
// networks reported, and the inventory's snapshot stays bounded.
func TestTotalBound(t *testing.T) {
	s := store(Options{Confirm: 2})
	for _, n := range []string{"n1", "n2"} {
		s.Take(rep("https://h0.example.com/", "https://cdn.example.net/a.js", "script-src-elem"), "h0.example.com", n, n, t0)
	}
	for i := range maxTotal + 2000 {
		h := fmt.Sprintf("h%d.example.com", i%100)
		page := fmt.Sprintf("https://%s/%s", h, strings.Repeat("p", 150))
		if ok, _ := s.Take(rep(page, fmt.Sprintf("https://f%d.example.net/%s", i, strings.Repeat("u", 250)), "connect-src"),
			h, fmt.Sprintf("n9-%d", i/newPerNetwork), fmt.Sprintf("c%d", i/50), t0.Add(time.Duration(i)*time.Millisecond)); !ok {
			t.Fatalf("forged %d not kept", i)
		}
	}
	s.mu.Lock()
	n := s.entryCount()
	s.mu.Unlock()
	if n != maxTotal {
		t.Errorf("%d origins held, bound %d", n, maxTotal)
	}
	found := false
	for _, sm := range s.Summaries(t0) {
		for _, e := range sm.Entries {
			if e.Origin == "https://cdn.example.net" {
				found = e.State == Learned
			}
		}
	}
	if !found {
		t.Error("the learned origin was pushed out")
	}
	if b, _ := s.Snapshot(); len(b) > maxTotal*3000 {
		t.Errorf("snapshot of %d bytes", len(b))
	}
}

// Past maxClients networks in an hour, another is let through uncounted:
// forged reports from that many networks cannot keep real visitors'
// reports of a new script out, and the count does not grow.
func TestNewFromPastMaxClients(t *testing.T) {
	s := store(Options{})
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range maxClients {
		if !s.newFrom(fmt.Sprintf("n%d", i), t0) {
			t.Fatalf("network %d refused", i)
		}
	}
	if !s.newFrom("visitor", t0) || len(s.newBy) != maxClients {
		t.Errorf("a network past maxClients: refused, or counted (%d)", len(s.newBy))
	}
	for range newPerNetwork {
		s.newFrom("n7", t0)
	}
	if s.newFrom("n7", t0) {
		t.Error("a counted network past newPerNetwork")
	}
}

// Forged reports whose pages and URLs are made of & take as many bytes
// in the workers' inventory as they have, and past maxShared a worker
// shares its entries without pages and URLs: what it writes there stays
// bounded by bytes, not only by origins.
func TestSharedBytes(t *testing.T) {
	set := &fakeSet{m: map[string]string{}}
	s := NewStore(Options{Learn: time.Hour, Confirm: 3}, set, "w1")
	const origins = 1200
	amps := func(n int) string { return strings.Repeat("&", n) }
	for i := range origins {
		h := fmt.Sprintf("h%d.example.com", i%10)
		for k := range 6 {
			at := t0
			if k == 5 {
				at = t0.Add(11 * time.Minute) // written again, with all five
			}
			page := fmt.Sprintf("https://%s/%d%s", h, k%5, amps(250))
			blocked := fmt.Sprintf("https://f%d.example.net/%d%s", i, k%5, amps(350))
			network := fmt.Sprintf("n%d-%d", i/50, k%3)
			if ok, _ := s.Take(rep(page, blocked, "connect-src"), h, network, fmt.Sprintf("c%d-%d", i, k), at); !ok {
				t.Fatalf("report %d/%d not kept", i, k)
			}
		}
	}
	total, bare := 0, 0
	for f, v := range set.m {
		if !strings.HasPrefix(f, "w1|") || strings.HasPrefix(f, "w1|since ") {
			continue
		}
		total += len(v)
		if strings.Contains(v, `\u0026`) {
			t.Fatalf("an & escaped: %.200s", v)
		}
		if len(v) > 3500 {
			t.Errorf("%d bytes for one origin", len(v))
		}
		if !strings.Contains(v, `"pages"`) {
			bare++
		}
	}
	s.mu.Lock()
	wrote := s.wrote
	s.mu.Unlock()
	if wrote != total {
		t.Errorf("counted %d bytes, wrote %d", wrote, total)
	}
	if total > maxShared+origins*1024 || bare == 0 {
		t.Errorf("%d bytes shared, %d without pages", total, bare)
	}
	// What a person forgets is no longer counted.
	if !s.Forget("h0.example.com", Connect, "https://f0.example.net", t0) {
		t.Fatal("not forgotten")
	}
	s.mu.Lock()
	after := s.wrote
	s.mu.Unlock()
	if after >= wrote {
		t.Errorf("%d bytes counted after Forget, %d before", after, wrote)
	}
	if b, _ := s.Snapshot(); strings.Contains(string(b), `\u0026`) || len(b) > origins*3500 {
		t.Errorf("snapshot of %d bytes", len(b))
	}
	// Started again, the worker counts what it wrote before: it does not
	// share another maxShared with pages.
	again := NewStore(Options{Learn: time.Hour, Confirm: 3}, set, "w1")
	if err := again.Sync(); err != nil {
		t.Fatal(err)
	}
	mine := 0
	for f, v := range set.m {
		if strings.HasPrefix(f, "w1|") && !strings.HasPrefix(f, "w1|since ") {
			mine += len(v)
		}
	}
	again.mu.Lock()
	counted := again.wrote
	again.mu.Unlock()
	if counted != mine {
		t.Errorf("counted %d bytes after a start, %d there", counted, mine)
	}
}
