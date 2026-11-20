package feed

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func addr(s string) netip.Addr { return netip.MustParseAddr(s) }

func TestParse(t *testing.T) {
	got, err := Parse(strings.NewReader(`# a comment
; another
1.2.3.0/24 ; SBL123
5.6.7.8
9.9.9.9   # with a note
2001:db8::/32
{"cidr":"10.1.0.0/16","sblid":"SBL1","rir":"ripe"}
{"type":"metadata","timestamp":1}
not an address

`))
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"1.2.3.0/24", "5.6.7.8/32", "9.9.9.9/32", "2001:db8::/32", "10.1.0.0/16"}
	if len(got) != len(want) {
		t.Fatalf("%v", got)
	}
	for i := range want {
		if got[i].String() != want[i] {
			t.Errorf("%d: %s, want %s", i, got[i], want[i])
		}
	}
	for _, bad := range []string{"", "<html><body>503</body></html>", "# a banner\n<html>503</html>\n", "fe80::1%eth0\n"} {
		if _, err := Parse(strings.NewReader(bad)); err == nil {
			t.Errorf("%q passed as a list", bad)
		}
	}
	// Nothing but comments is a list with nothing on it (Feodo Tracker's, at times).
	if got, err := Parse(strings.NewReader("# Feodo Tracker\n# no entries\n")); err != nil || len(got) != 0 {
		t.Errorf("comments only: %v %v", got, err)
	}
}

func TestLookup(t *testing.T) {
	p := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("10.1.0.0/16"), // inside the first
		netip.MustParsePrefix("192.0.2.128/25"), netip.MustParsePrefix("203.0.113.7/32"),
		netip.MustParsePrefix("2001:db8:1::/48"), netip.MustParsePrefix("255.255.255.255/32")}
	l := build(p, time.Now())
	if l.entries != 6 || len(l.spans) != 5 {
		t.Errorf("%d entries, %d spans", l.entries, len(l.spans))
	}
	for s, want := range map[string]bool{
		"10.0.0.0": true, "10.255.255.255": true, "9.255.255.255": false, "11.0.0.0": false,
		"192.0.2.127": false, "192.0.2.128": true, "192.0.2.255": true, "193.0.0.0": false,
		"203.0.113.7": true, "203.0.113.6": false, "203.0.113.8": false, "255.255.255.255": true,
		"2001:db8:1:ffff::1": true, "2001:db8:2::": false, "::1": false,
	} {
		if got := l.has(addr(s)); got != want {
			t.Errorf("%s: %v", s, got)
		}
	}
}

func TestSet(t *testing.T) {
	body := "203.0.113.0/24\n"
	status := http.StatusOK
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/away" {
			http.Redirect(w, r, "http://example.com/list", http.StatusFound)
			return
		}
		w.WriteHeader(status)
		io.WriteString(w, body)
	}))
	defer srv.Close()
	dir := t.TempDir()
	own := filepath.Join(dir, "own.list")
	os.WriteFile(own, []byte("198.51.100.1\n"), 0o644)
	cache := filepath.Join(dir, "cache")
	sources := []Source{{Name: "remote", URL: srv.URL}, {Name: "own", File: own}}

	s := New(sources, time.Hour, cache, nil)
	s.client.Transport = srv.Client().Transport
	if got := s.Match(addr("203.0.113.9")); got != nil {
		t.Errorf("before the first fetch: %v", got)
	}
	s.Refresh(context.Background())
	for ip, want := range map[string][]string{
		"203.0.113.9":         {"remote"},
		"198.51.100.1":        {"own"},
		"::ffff:198.51.100.1": {"own"},
		"192.0.2.1":           nil,
	} {
		if got := s.Match(addr(ip)); !reflect.DeepEqual(got, want) {
			t.Errorf("%s: %v", ip, got)
		}
	}

	// A failed update keeps the last good list, and says so.
	body, status = "<html>down</html>", http.StatusBadGateway
	s.Refresh(context.Background())
	if len(s.Match(addr("203.0.113.9"))) != 1 {
		t.Error("a failed download emptied the list")
	}
	st := s.Status()
	if len(st) != 2 || st[0].Name != "remote" || st[0].Entries != 1 || st[0].Error == "" || st[1].Error != "" {
		t.Errorf("%+v", st)
	}
	status = http.StatusOK
	s.Refresh(context.Background()) // an error page with 200
	if len(s.Match(addr("203.0.113.9"))) != 1 || s.Status()[0].Error == "" {
		t.Errorf("an HTML page replaced the list: %+v", s.Status()[0])
	}

	// A list that names most of the internet, or lost most of its entries,
	// is refused: a compromised source could otherwise decide about everyone.
	body = "0.0.0.0/0\n"
	s.Refresh(context.Background())
	if len(s.Match(addr("192.0.2.1"))) != 0 || !strings.Contains(s.Status()[0].Error, "wider") {
		t.Errorf("0.0.0.0/0 taken: %+v", s.Status()[0])
	}
	var big strings.Builder
	for i := range 120 {
		big.WriteString(netip.AddrFrom4([4]byte{198, 18, byte(i), 0}).String() + "/24\n")
	}
	body = big.String() + "203.0.113.0/24\n"
	s.Refresh(context.Background())
	body = "192.0.2.7\n"
	s.Refresh(context.Background())
	if len(s.Match(addr("203.0.113.9"))) != 1 || !strings.Contains(s.Status()[0].Error, "refused as broken") {
		t.Errorf("a list that shrank to a hundredth: %+v", s.Status()[0])
	}
	body = "203.0.113.0/24\n"

	// Never off https, and the URL (and any key in it) stays out of errors.
	away := New([]Source{{Name: "away", URL: srv.URL + "/away?key=hunter2"}}, time.Hour, "", nil)
	away.client.Transport = srv.Client().Transport
	away.Refresh(context.Background())
	if e := away.Status()[0].Error; !strings.Contains(e, "not https") || strings.Contains(e, "hunter2") {
		t.Errorf("redirect to http: %q", e)
	}

	// The last good copy survives a restart, before any download.
	again := New(sources, time.Hour, cache, nil)
	if len(again.Match(addr("203.0.113.9"))) != 1 {
		t.Error("the copy did not survive a restart")
	}
	var none *Set
	if none.Match(addr("203.0.113.9")) != nil || none.Status() != nil {
		t.Error("a nil Set")
	}
}

// A reload changes the lists in place: one that stays keeps what it holds,
// a new one is fetched at once, a removed one names no client any more,
// and one taken out while it downloads does not come back.
func TestUpdate(t *testing.T) {
	gate := make(chan struct{})
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/slow" {
			<-gate
		}
		io.WriteString(w, map[string]string{"/a": "203.0.113.0/24\n", "/b": "198.51.100.0/24\n", "/c": "192.0.2.0/24\n", "/slow": "192.0.2.0/24\n"}[r.URL.Path])
	}))
	defer srv.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s := New([]Source{{Name: "a", URL: srv.URL + "/a"}}, time.Hour, t.TempDir(), nil)
	s.client.Transport = srv.Client().Transport
	go s.Run(ctx)
	wait := func(what string, ok func() bool) {
		t.Helper()
		for range 200 {
			if ok() {
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
		t.Fatal(what)
	}
	wait("a fetched", func() bool { return len(s.Match(addr("203.0.113.9"))) == 1 })

	s.Update([]Source{{Name: "a", URL: srv.URL + "/a"}, {Name: "b", URL: srv.URL + "/b"}})
	if len(s.Match(addr("203.0.113.9"))) != 1 {
		t.Error("a, unchanged, lost what it held")
	}
	wait("b fetched at once", func() bool { return len(s.Match(addr("198.51.100.9"))) == 1 })

	// b now comes from elsewhere: what the old address said no longer counts.
	s.Update([]Source{{Name: "a", URL: srv.URL + "/a"}, {Name: "b", URL: srv.URL + "/c"}})
	if len(s.Match(addr("198.51.100.9"))) != 0 {
		t.Error("b kept the old address's entries")
	}
	wait("b fetched from its new address", func() bool { return len(s.Match(addr("192.0.2.9"))) == 1 })

	s.Update([]Source{{Name: "a", URL: srv.URL + "/a"}})
	if got := s.Match(addr("192.0.2.9")); got != nil {
		t.Errorf("a removed list still names a client: %v", got)
	}
	if st := s.Status(); len(st) != 1 || st[0].Name != "a" {
		t.Errorf("status after removing b: %+v", st)
	}

	// Taken out while it downloads: it does not come back when it arrives.
	s.Update([]Source{{Name: "a", URL: srv.URL + "/a"}, {Name: "slow", URL: srv.URL + "/slow"}})
	time.Sleep(50 * time.Millisecond) // the download is on its way
	s.Update([]Source{{Name: "a", URL: srv.URL + "/a"}})
	close(gate)
	time.Sleep(100 * time.Millisecond)
	if got := s.Match(addr("192.0.2.9")); got != nil {
		t.Errorf("a list removed during its download came back: %v", got)
	}
	var none *Set
	none.Update(nil) // a nil Set takes nothing up, and does not panic
}

// A list's address may come from the dashboard: it reaches no further than
// a route set there, so not tempeh itself nor the cloud's metadata.
func TestGuarded(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "203.0.113.0/24\n") }))
	defer srv.Close()
	s := New([]Source{{Name: "local", URL: srv.URL}}, time.Hour, "", nil) // the guarded transport: srv is on loopback
	s.Refresh(context.Background())
	if e := s.Status()[0].Error; !strings.Contains(e, "loopback") || s.Match(addr("203.0.113.9")) != nil {
		t.Errorf("a list on loopback: %q", e)
	}
}

// A GreyNoise list gets the key in a header, from tempeh's keys: never in
// its URL, never to another host, not even through a redirect; a new key
// fetches it again at once.
func TestKeyedList(t *testing.T) {
	var gotKey atomic.Value
	gotKey.Store("")
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotKey.Store(r.Header.Get("key"))
		switch {
		case r.URL.Path == "/away":
			http.Redirect(w, r, "https://evil.example/steal", http.StatusFound)
		case r.Header.Get("key") != "right":
			w.WriteHeader(http.StatusUnauthorized)
		default:
			io.WriteString(w, "203.0.113.7\n198.51.100.0/24\n")
		}
	}))
	defer srv.Close()
	// Every name dials the test server: block.greynoise.io stands in for GreyNoise.
	tr := srv.Client().Transport.(*http.Transport).Clone()
	tr.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, srv.Listener.Addr().String())
	}
	tr.TLSClientConfig = tr.TLSClientConfig.Clone()
	tr.TLSClientConfig.ServerName = "example.com" // the test certificate's name; still verified
	key := "right"
	var mu sync.Mutex
	src := Source{Name: "greynoise", URL: "https://block.greynoise.io/v1/list/abc", Key: KeyGreyNoise}
	s := New([]Source{src}, time.Hour, "", nil)
	s.client.Transport = tr
	s.Secret = func(name string) string {
		mu.Lock()
		defer mu.Unlock()
		if name != KeyGreyNoise {
			return ""
		}
		return key
	}
	s.Refresh(context.Background())
	if got := s.Match(addr("198.51.100.9")); len(got) != 1 || gotKey.Load() != "right" {
		t.Fatalf("keyed list: %v, key sent %q, %+v", got, gotKey.Load(), s.Status())
	}

	// No key: it says so, and the last good list stays.
	mu.Lock()
	key = ""
	mu.Unlock()
	s.Refresh(context.Background())
	if e := s.Status()[0].Error; !strings.Contains(e, "not set") || len(s.Match(addr("203.0.113.7"))) != 1 {
		t.Errorf("without a key: %q", e)
	}

	// A redirect would carry the key elsewhere: refused.
	away := New([]Source{{Name: "away", URL: "https://block.greynoise.io/away", Key: KeyGreyNoise}}, time.Hour, "", nil)
	away.client.Transport = tr
	away.Secret = func(string) string { return "right" }
	away.Refresh(context.Background())
	if e := away.Status()[0].Error; !strings.Contains(e, "with the key: refused") {
		t.Errorf("redirect with the key: %q", e)
	}

	// Never to another host, whatever a hand-made Source says.
	other := New([]Source{{Name: "other", URL: "https://lists.example.com/l", Key: KeyGreyNoise}}, time.Hour, "", nil)
	other.client.Transport = tr
	other.Secret = func(string) string { return "right" }
	gotKey.Store("")
	other.Refresh(context.Background())
	if e := other.Status()[0].Error; !strings.Contains(e, "greynoise.io only") || gotKey.Load() != "" {
		t.Errorf("another host: %q, key sent %q", e, gotKey.Load())
	}

	// A new key: the list is fetched again at once.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	fresh := New([]Source{src}, time.Hour, "", nil)
	fresh.client.Transport = tr
	fresh.Secret = s.Secret
	go fresh.Run(ctx)
	time.Sleep(100 * time.Millisecond) // the first round, without a key
	mu.Lock()
	key = "right"
	mu.Unlock()
	fresh.Rekeyed(KeyGreyNoise)
	for range 200 {
		if len(fresh.Match(addr("203.0.113.7"))) == 1 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if len(fresh.Match(addr("203.0.113.7"))) != 1 {
		t.Errorf("not fetched again with the new key: %+v", fresh.Status())
	}
}

// A link with a token of its own (GreyNoise's tokenized lists) is known by
// its token, shown without it, and fetched from the secret that holds it,
// with no key sent.
func TestTokenURL(t *testing.T) {
	for u, want := range map[string]bool{
		"https://api.greynoise.io/v3/workspaces/w1/blocklists/token/c2VjcmV0": true,
		"https://lists.example.com/drop.txt?key=hunter2":                      true,
		"https://user:pass@lists.example.com/drop.txt":                        true,
		"https://check.torproject.org/torbulkexitlist":                        false,
		"https://api.greynoise.io/v3/blocklist/abc":                           false,
		"https://example.com/tokens/":                                         false,
	} {
		if got := TokenURL(u); got != want {
			t.Errorf("TokenURL(%s) = %v", u, got)
		}
	}
	for u, want := range map[string]string{
		"https://api.greynoise.io/v3/workspaces/w1/blocklists/token/c2VjcmV0": "https://api.greynoise.io/v3/workspaces/w1/blocklists/token/…",
		"https://user:pass@lists.example.com/drop.txt?key=hunter2#x":          "https://lists.example.com/drop.txt",
		"https://threatfox-api.abuse.ch/v2/files/exports/{key}/recent.csv":    "https://threatfox-api.abuse.ch/v2/files/exports/{key}/recent.csv",
	} {
		if got := Shown(u); got != want {
			t.Errorf("Shown(%s) = %s", u, got)
		}
	}

	var gotKey, gotPath atomic.Value
	gotKey.Store("")
	gotPath.Store("")
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotKey.Store(r.Header.Get("key"))
		gotPath.Store(r.URL.Path)
		io.WriteString(w, "203.0.113.7\n")
	}))
	defer srv.Close()
	tr := srv.Client().Transport.(*http.Transport).Clone()
	tr.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, srv.Listener.Addr().String())
	}
	tr.TLSClientConfig = tr.TLSClientConfig.Clone()
	tr.TLSClientConfig.ServerName = "example.com"
	link := "https://api.greynoise.io/v3/workspaces/w1/blocklists/token/c2VjcmV0"
	src := Source{Name: "gn", URL: Shown(link), URLSecret: true}
	if err := src.Check(); err != nil {
		t.Fatal(err)
	}
	s := New([]Source{src}, time.Hour, "", nil)
	s.client.Transport = tr
	secret := ""
	s.Secret = func(name string) string {
		if name == "url:gn" {
			return secret
		}
		return "a key that must not be sent"
	}
	s.Refresh(context.Background())
	if e := s.Status()[0].Error; !strings.Contains(e, "kept as a secret") || strings.Contains(e, "c2VjcmV0") {
		t.Fatalf("no secret yet: %q", e)
	}
	secret = link
	s.Refresh(context.Background())
	if len(s.Match(addr("203.0.113.7"))) != 1 || gotPath.Load() != "/v3/workspaces/w1/blocklists/token/c2VjcmV0" || gotKey.Load() != "" {
		t.Fatalf("fetched %q with key %q: %+v", gotPath.Load(), gotKey.Load(), s.Status())
	}
}

func TestCheck(t *testing.T) {
	abusech := &KeyRule{Header: "Auth-Key", InPath: true, Hosts: []string{"abuse.ch"}}
	pathOnly := &KeyRule{InPath: true, Hosts: []string{"example.com"}}
	for _, c := range []struct {
		s  Source
		ok bool
	}{
		{Source{Name: "tor", URL: "https://example.com/l"}, true},
		{Source{Name: "mine", File: "/data/l"}, true},
		{Source{Name: "Bad Name", URL: "https://a"}, false},
		{Source{Name: "both", URL: "https://a", File: "b"}, false},
		{Source{Name: "none"}, false},
		{Source{Name: "ftp", URL: "ftp://a"}, false},
		{Source{Name: "plain", URL: "http://a/list"}, false},
		{Source{Name: "gn", URL: "https://api.greynoise.io/v3/blocklist/x", Key: "greynoise"}, true},
		{Source{Name: "gn2", URL: "https://greynoise.io.example.com/l", Key: "greynoise"}, false}, // not GreyNoise's
		{Source{Name: "gn3", URL: "https://evilgreynoise.io/l", Key: "greynoise"}, false},
		{Source{Name: "gn4", URL: "https://api.greynoise.io/l?key=sekrit", Key: "greynoise"}, false}, // the key goes in the header
		{Source{Name: "gn5", File: "/data/l", Key: "greynoise"}, false},
		{Source{Name: "gn6", URL: "https://api.greynoise.io/l", Key: "aws"}, false},
		{Source{Name: "tf", URL: "https://threatfox-api.abuse.ch/v2/files/exports/{key}/recent.csv", Key: "abusech", Rule: abusech, Format: "csv", Column: "ioc_value"}, true},
		{Source{Name: "tf2", URL: "https://threatfox-api.abuse.ch/x?k={key}", Key: "abusech", Rule: abusech}, false}, // in the path only
		{Source{Name: "tf3", URL: "https://abuse.ch.example.com/{key}", Key: "abusech", Rule: abusech}, false},
		{Source{Name: "tf4", URL: "https://lists.example.com/{key}/l"}, false},              // {key} without a key
		{Source{Name: "po", URL: "https://example.com/l", Key: "p", Rule: pathOnly}, false}, // that key goes in the path
		{Source{Name: "po2", URL: "https://example.com/{key}", Key: "p", Rule: pathOnly}, true},
		{Source{Name: "unk", URL: "https://example.com/l", Key: "nobody"}, false},
		{Source{Name: "csv", URL: "https://example.com/l", Format: "csv"}, false}, // no column
		{Source{Name: "col", URL: "https://example.com/l", Column: "ip"}, false},  // a column for lines
		{Source{Name: "xml", URL: "https://example.com/l", Format: "xml", Column: "ip"}, false},
		{Source{Name: "itm", URL: "https://example.com/l", Format: "csv", Column: "ip", Items: "data"}, false},
	} {
		s, ok := c.s, c.ok
		if err := s.Check(); (err == nil) != ok {
			t.Errorf("%+v: %v", s, err)
		}
	}
}
