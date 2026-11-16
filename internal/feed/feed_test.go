package feed

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strings"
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
	for _, bad := range []string{"", "<html><body>503</body></html>", "# only comments\n"} {
		if _, err := Parse(strings.NewReader(bad)); err == nil {
			t.Errorf("%q passed as a list", bad)
		}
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
	body = "203.0.113.0/24\n198.51.100.0/24\n192.0.2.0/24\n"
	s.Refresh(context.Background())
	body = "192.0.2.7\n"
	s.Refresh(context.Background())
	if len(s.Match(addr("203.0.113.9"))) != 1 || !strings.Contains(s.Status()[0].Error, "refused as broken") {
		t.Errorf("a list that shrank to a third: %+v", s.Status()[0])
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

func TestCheck(t *testing.T) {
	for s, ok := range map[Source]bool{
		{Name: "tor", URL: "https://example.com/l"}: true,
		{Name: "mine", File: "/data/l"}:             true,
		{Name: "Bad Name", URL: "https://a"}:        false,
		{Name: "both", URL: "https://a", File: "b"}: false,
		{Name: "none"}:                        false,
		{Name: "ftp", URL: "ftp://a"}:         false,
		{Name: "plain", URL: "http://a/list"}: false,
	} {
		if err := s.Check(); (err == nil) != ok {
			t.Errorf("%+v: %v", s, err)
		}
	}
}
