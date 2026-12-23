package cdnlist

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestCheck(t *testing.T) {
	got, err := Check([]string{" 11.2.3.0/24 ", "11.1.0.0/16", "2a00:1::/32", "11.2.3.0/24", "11.9.9.9", "2a00:2::1"}, 1)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"11.1.0.0/16", "11.2.3.0/24", "11.9.9.9/32", "2a00:1::/32", "2a00:2::1/128"}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("Check = %v, want %v (sorted, each once, an address its own range)", got, want)
	}
	for _, bad := range []string{
		"nonsense",
		"11.2.3.4/24",         // host bits
		"11.0.0.0/11",         // wider than any CDN's
		"2a00::/23",           // wider than any CDN's
		"10.1.0.0/16",         // private
		"127.0.0.1",           // loopback
		"0.0.0.0/0",           // everything
		"100.64.0.0/16",       // shared
		"192.0.2.0/24",        // documentation
		"198.18.0.0/16",       // benchmarking
		"240.1.0.0/16",        // reserved
		"2001:db8::/48",       // documentation
		"fd00::/48",           // unique local
		"fe80::1%eth0",        // a zone
		"::ffff:11.1.1.1",     // IPv4 in IPv6
		"ff02::1",             // multicast
		"2002:b01:101::/48",   // 6to4
		"64:ff9b::b01:101",    // NAT64
		"224.0.0.1",           // multicast
		"255.255.255.255",     // broadcast
		"11.1.0.0/16 extra",   // two in one
		"11.1.0.0/16/16",      // nonsense
		"[2a00:1::]/32",       // brackets
		"2a00:1::/32%eth0",    // a zone on a range
		"169.254.1.0/24",      // link local
		"fc00::/7",            // unique local, wide
		"::/0",                // everything
		"2001:0:b01:101::/64", // Teredo
	} {
		if _, err := Check([]string{"11.1.0.0/16", bad}, 1); err == nil {
			t.Errorf("Check took %q", bad)
		}
	}
	if _, err := Check([]string{"11.1.0.0/16", "11.1.0.0/16"}, 2); err == nil {
		t.Error("Check took a list of one range twice as two")
	}
	if _, err := Check(nil, 1); err == nil {
		t.Error("Check took an empty list")
	}
}

func TestGuard(t *testing.T) {
	for _, c := range []struct {
		now, before int
		ok          bool
	}{
		{20, 20, true},
		{10, 20, true},
		{9, 20, false},
		{50, 20, true},
		{51, 20, false},
		{1000, 0, true},
		{0, 0, true},
	} {
		if err := Guard(c.now, c.before); (err == nil) != c.ok {
			t.Errorf("Guard(%d, %d) = %v", c.now, c.before, err)
		}
	}
}

func TestOverlap(t *testing.T) {
	p := netip.MustParsePrefix
	if o := Overlap(map[string][]netip.Prefix{"a": {p("11.1.0.0/16")}, "b": {p("11.2.0.0/16")}, "c": {p("2a00:1::/32")}}); o != "" {
		t.Errorf("Overlap = %q for apart lists", o)
	}
	o := Overlap(map[string][]netip.Prefix{"a": {p("11.2.0.0/16")}, "b": {p("11.1.0.0/16"), p("11.2.3.4/32")}})
	if !strings.Contains(o, "a 11.2.0.0/16") || !strings.Contains(o, "b 11.2.3.4/32") {
		t.Errorf("Overlap = %q, want the two ranges named", o)
	}
}

// lists serves CDN lists over TLS; body is what each path answers.
func lists(t *testing.T, body map[string]*atomic.Value) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var hits atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.Header.Get("User-Agent") != userAgent {
			t.Errorf("User-Agent %q", r.Header.Get("User-Agent"))
		}
		switch r.URL.Path {
		case "/elsewhere":
			http.Redirect(w, r, "https://example.com/list", http.StatusFound)
			return
		case "/plain":
			http.Redirect(w, r, "http://"+r.Host+"/a", http.StatusFound)
			return
		case "/moved":
			http.Redirect(w, r, "/a", http.StatusFound)
			return
		case "/big":
			io.CopyN(w, zeros{}, MaxList+1)
			return
		}
		v, ok := body[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		io.WriteString(w, v.Load().(string))
	}))
	t.Cleanup(srv.Close)
	return srv, &hits
}

type zeros struct{}

func (zeros) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = '1'
	}
	return len(p), nil
}

func val(s string) *atomic.Value {
	v := &atomic.Value{}
	v.Store(s)
	return v
}

// ranges is n single addresses from 11.<b>.0.1 on.
func ranges(b, n int) string {
	var s strings.Builder
	for i := range n {
		fmt.Fprintf(&s, "11.%d.%d.%d\n", b, i/250, i%250+1)
	}
	return s.String()
}

func testLists(t *testing.T, srv *httptest.Server, cache string, builtIn map[string][]netip.Prefix, names ...string) *Lists {
	t.Helper()
	l := New(cache, names, builtIn)
	l.client = srv.Client()
	l.client.CheckRedirect = Client(time.Second).CheckRedirect
	l.sources = []Source{
		{Name: "one", URLs: []string{srv.URL + "/a"}, Min: 3, Read: lines},
		{Name: "two", URLs: []string{srv.URL + "/b", srv.URL + "/b6"}, Min: 3, Read: lines},
		{Name: "three", URLs: []string{srv.URL + "/c"}, Min: 3, Read: lines},
	}
	return l
}

func TestListsRefresh(t *testing.T) {
	a, b := val(ranges(1, 10)), val(ranges(2, 10))
	srv, hits := lists(t, map[string]*atomic.Value{"/a": a, "/b": b, "/b6": val("2a00:2::/32\n"), "/c": val(ranges(3, 10))})
	cache := filepath.Join(t.TempDir(), "cdn.json")
	p := netip.MustParsePrefix
	builtIn := map[string][]netip.Prefix{"one": {p("11.1.0.0/24")}, "two": {p("11.2.9.0/24")}, "three": {p("11.3.0.0/16")}}
	l := testLists(t, srv, cache, builtIn, "one", "two")
	addr := netip.MustParseAddr

	if n := l.Name(addr("11.1.0.5")); n != "" {
		t.Fatalf("Name before any download = %q", n)
	}
	l.Refresh(context.Background())
	for a, want := range map[string]string{"11.1.0.5": "one", "::ffff:11.1.0.5": "one", "11.1.0.200": "", "11.2.0.10": "two",
		"2a00:2::9": "two", "11.3.0.5": "", "11.1.1.1": ""} {
		if n := l.Name(addr(a)); n != want {
			t.Errorf("Name(%s) = %q, want %q", a, n, want)
		}
	}
	st := l.Status()
	if len(st) != 2 || st[0].Proxy != "one" || st[0].Fetched != 10 || st[0].BuiltIn != 1 || st[0].Updated.IsZero() || st[0].Failed != "" ||
		st[1].Fetched != 11 {
		t.Fatalf("Status = %+v", st)
	}

	// A list that lost more than half of the last one is taken while it
	// keeps half of those built in: a list only adds to them. (Less is a
	// broken list: TestListsForgedNotForever.)
	a.Store(ranges(1, 4))
	l.Refresh(context.Background(), "one")
	if st := l.Status(); st[0].Failed != "" || st[0].Fetched != 4 || l.Name(addr("11.1.0.9")) != "" {
		t.Errorf("Status after a shorter list = %+v", st[0])
	}
	a.Store(ranges(1, 10))
	l.Refresh(context.Background(), "one")
	if st := l.Status(); st[0].Failed != "" || st[0].Fetched != 10 {
		t.Errorf("Status after it grew back = %+v", st[0])
	}
	// So is one that grew past twice as many.
	a.Store(ranges(1, 31))
	l.Refresh(context.Background(), "one")
	if st := l.Status(); !strings.Contains(st[0].Failed, "twice") || st[0].Fetched != 10 {
		t.Errorf("Status after a grown list = %+v", st[0])
	}
	// And one that takes another CDN's addresses, built in or fetched.
	a.Store(ranges(1, 9) + "11.3.0.0/24\n")
	l.Refresh(context.Background(), "one")
	if st := l.Status(); !strings.Contains(st[0].Failed, "overlap") {
		t.Errorf("Status after a list into three's range = %+v", st[0])
	}
	a.Store(ranges(1, 9) + "11.2.0.5\n")
	l.Refresh(context.Background(), "one")
	if st := l.Status(); !strings.Contains(st[0].Failed, "overlap") {
		t.Errorf("Status after a list into two's fetched range = %+v", st[0])
	}
	if n := l.Name(addr("11.2.0.5")); n != "two" {
		t.Errorf("Name(11.2.0.5) = %q after one claimed it", n)
	}
	// And one with a private range.
	a.Store(ranges(1, 9) + "10.1.0.0/16\n")
	l.Refresh(context.Background(), "one")
	if st := l.Status(); !strings.Contains(st[0].Failed, "public") {
		t.Errorf("Status after a private range = %+v", st[0])
	}
	// A good one is, and clears the failure.
	a.Store(ranges(1, 12))
	l.Refresh(context.Background(), "one")
	if st := l.Status(); st[0].Failed != "" || st[0].Fetched != 12 {
		t.Errorf("Status after a good list = %+v", st[0])
	}
	if n := l.Name(addr("11.1.0.12")); n != "one" {
		t.Errorf("Name(11.1.0.12) = %q after a good list", n)
	}
	// A CDN not refreshed is never asked for, nor named.
	asked := hits.Load()
	l.Refresh(context.Background(), "three")
	if hits.Load() != asked {
		t.Error("the list of a CDN not refreshed was fetched")
	}
	if n := l.Name(addr("11.3.0.5")); n != "" {
		t.Errorf("Name(11.3.0.5) = %q for a CDN not refreshed", n)
	}

	// The cache holds the last good lists, and a restart starts from them.
	data, err := os.ReadFile(cache)
	if err != nil {
		t.Fatal(err)
	}
	var cached map[string]list
	if err := json.Unmarshal(data, &cached); err != nil || len(cached["one"].Prefixes) != 12 || len(cached["two"].Prefixes) != 11 {
		t.Fatalf("cache = %s (%v)", data, err)
	}
	if fi, err := os.Stat(cache); err != nil {
		t.Fatal(err)
	} else if os.PathSeparator == '/' && fi.Mode().Perm()&0o007 != 0 {
		t.Errorf("cache mode %v: others may read it", fi.Mode())
	}
	again := testLists(t, srv, cache, builtIn, "one", "two")
	if err := again.Load(); err != nil {
		t.Fatal(err)
	}
	if n := again.Name(addr("11.1.0.12")); n != "one" {
		t.Errorf("Name after Load = %q", n)
	}
	if st := again.Status(); st[0].Fetched != 12 || st[0].Updated.IsZero() {
		t.Errorf("Status after Load = %+v", st[0])
	}
	// A CDN no longer refreshed is not read from the cache.
	only := testLists(t, srv, cache, builtIn, "two")
	if err := only.Load(); err != nil {
		t.Fatal(err)
	}
	if n := only.Name(addr("11.1.0.12")); n != "" {
		t.Errorf("Name after Load of a CDN no longer refreshed = %q", n)
	}
}

func TestListsLoadRefused(t *testing.T) {
	srv, _ := lists(t, nil)
	p := netip.MustParsePrefix
	builtIn := map[string][]netip.Prefix{"one": {p("11.1.0.0/24")}, "two": {p("11.2.0.0/24")}}
	dir := t.TempDir()
	for name, body := range map[string]string{
		"private":  `{"one":{"prefixes":["10.0.0.0/8","11.1.0.1/32","11.1.0.2/32"]}}`,
		"overlap":  `{"one":{"prefixes":["11.2.0.0/24","11.1.0.1/32","11.1.0.2/32"]}}`,
		"few":      `{"one":{"prefixes":["11.1.0.1/32"]}}`,
		"wide":     `{"one":{"prefixes":["0.0.0.0/0","11.1.0.1/32","11.1.0.2/32"]}}`,
		"nonsense": `{"one":`,
	} {
		f := filepath.Join(dir, name+".json")
		if err := os.WriteFile(f, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		l := testLists(t, srv, f, builtIn, "one", "two")
		if err := l.Load(); err == nil {
			t.Errorf("Load took the %s cache", name)
		}
		if n := l.Name(netip.MustParseAddr("11.1.0.1")); n != "" {
			t.Errorf("%s cache: Name = %q", name, n)
		}
	}
	// No cache file is no error, nor is no cache.
	if err := testLists(t, srv, filepath.Join(dir, "none.json"), builtIn, "one").Load(); err != nil {
		t.Error(err)
	}
	if err := testLists(t, srv, "", builtIn, "one").Load(); err != nil {
		t.Error(err)
	}
}

// What is never to be banned is known once each list was tried: fetched,
// refused, or read from the cache.
func TestListsTried(t *testing.T) {
	srv, _ := lists(t, map[string]*atomic.Value{"/a": val(ranges(1, 10))})
	builtIn := map[string][]netip.Prefix{"one": {netip.MustParsePrefix("11.1.0.0/24")}, "two": {netip.MustParsePrefix("11.2.0.0/24")}}
	cache := filepath.Join(t.TempDir(), "cdn.json")
	l := testLists(t, srv, cache, builtIn, "one", "two")
	if l.Tried() {
		t.Error("tried before any download")
	}
	l.Refresh(context.Background()) // two is not to be had
	if st := l.Status(); !l.Tried() || st[0].Fetched == 0 || st[1].Failed == "" {
		t.Errorf("after a download: %v, %+v", l.Tried(), st)
	}
	for want, names := range map[bool][]string{true: {"one"}, false: {"one", "two"}} {
		again := testLists(t, srv, cache, builtIn, names...)
		if err := again.Load(); err != nil || again.Tried() != want {
			t.Errorf("%q from the cache: %v, %v; want %v", names, again.Tried(), err, want)
		}
	}
	var none *Lists
	if !none.Tried() || !testLists(t, srv, "", builtIn).Tried() {
		t.Error("no list to try, and not tried")
	}
}

func TestListsFetchRefused(t *testing.T) {
	srv, _ := lists(t, map[string]*atomic.Value{"/a": val(ranges(1, 10))})
	builtIn := map[string][]netip.Prefix{"one": {netip.MustParsePrefix("11.1.0.0/24")}}
	for path, want := range map[string]string{
		"/elsewhere": "off the list's own",
		"/plain":     "off the list's own",
		"/big":       "larger than",
		"/missing":   "404",
	} {
		l := testLists(t, srv, "", builtIn, "one")
		l.sources[0].URLs = []string{srv.URL + path}
		l.Refresh(context.Background())
		if st := l.Status(); !strings.Contains(st[0].Failed, want) || st[0].Fetched != 0 {
			t.Errorf("%s: Status = %+v, want %q", path, st[0], want)
		}
	}
	l := testLists(t, srv, "", builtIn, "one")
	l.sources[0].URLs = []string{srv.URL + "/moved"}
	l.Refresh(context.Background())
	if st := l.Status(); st[0].Failed != "" || st[0].Fetched != 10 {
		t.Errorf("a redirect on the list's own host: Status = %+v", st[0])
	}
	if _, err := Fetch(context.Background(), srv.Client(), strings.Replace(srv.URL, "https:", "http:", 1)+"/a", userAgent); err == nil || !strings.Contains(err.Error(), "not HTTPS") {
		t.Error("Fetch took a list over plain HTTP")
	}
}

func TestListsSoon(t *testing.T) {
	a := val(ranges(1, 10))
	srv, hits := lists(t, map[string]*atomic.Value{"/a": a})
	builtIn := map[string][]netip.Prefix{"one": {netip.MustParsePrefix("11.1.0.0/24")}}
	l := testLists(t, srv, "", builtIn, "one")
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		l.Run(ctx, time.Hour, slog.New(slog.DiscardHandler))
		close(done)
	}()
	wait := func(n int32) {
		t.Helper()
		for i := 0; hits.Load() < n; i++ {
			if i > 500 {
				t.Fatalf("%d downloads, want %d", hits.Load(), n)
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
	wait(1) // at the start
	l.Soon("one")
	wait(2)
	if l.Soon("one") || l.Soon("two") { // within soonEvery; not refreshed
		t.Error("Soon asked again within soonEvery, or for a CDN not refreshed")
	}
	time.Sleep(100 * time.Millisecond)
	if hits.Load() != 2 {
		t.Errorf("%d downloads, want 2: Soon is once in %v", hits.Load(), soonEvery)
	}
	l.soonMu.Lock()
	l.lastSoon["one"] = time.Now().Add(-soonEvery)
	l.soonMu.Unlock()
	if !l.Soon("one") {
		t.Error("Soon did not ask once soonEvery had passed")
	}
	wait(3)
	cancel()
	<-done

	// Nil lists do nothing.
	var none *Lists
	none.Soon("one")
	none.Refresh(context.Background())
	none.Run(context.Background(), time.Hour, nil)
	if none.Name(netip.MustParseAddr("11.1.0.1")) != "" || none.Status() != nil || none.Load() != nil {
		t.Error("nil Lists answered")
	}
}

// Every list is read as its CDN publishes it.
func TestSourcesRead(t *testing.T) {
	for name, c := range map[string]struct {
		bodies [][]byte
		want   []string
	}{
		"cloudflare": {[][]byte{[]byte("11.1.0.0/20\n11.2.0.0/20\n"), []byte("2a00:1::/32\n")}, []string{"11.1.0.0/20", "11.2.0.0/20", "2a00:1::/32"}},
		"cloudfront": {[][]byte{[]byte(`{"prefixes":[{"ip_prefix":"11.1.0.0/20","service":"CLOUDFRONT_ORIGIN_FACING"},{"ip_prefix":"11.2.0.0/20","service":"CLOUDFRONT"},{"ip_prefix":"11.3.0.0/20","service":"EC2"}],
			"ipv6_prefixes":[{"ipv6_prefix":"2a00:1::/32","service":"CLOUDFRONT_ORIGIN_FACING"},{"ipv6_prefix":"2a00:2::/32","service":"AMAZON"}]}`)}, []string{"11.1.0.0/20", "2a00:1::/32"}},
		"fastly": {[][]byte{[]byte(`{"addresses":["11.1.0.0/20"],"ipv6_addresses":["2a00:1::/32"]}`)}, []string{"11.1.0.0/20", "2a00:1::/32"}},
		"bunny":  {[][]byte{[]byte("11.1.0.1\r\n11.1.0.2\r\n"), []byte("2a00:1::1\n")}, []string{"11.1.0.1", "11.1.0.2", "2a00:1::1"}},
	} {
		s, ok := SourceOf(name)
		if !ok {
			t.Fatalf("no source %s", name)
		}
		if len(s.URLs) != len(c.bodies) {
			t.Errorf("%s: %d URLs, %d bodies", name, len(s.URLs), len(c.bodies))
		}
		for _, u := range s.URLs {
			if !strings.HasPrefix(u, "https://") {
				t.Errorf("%s: %s not HTTPS", name, u)
			}
		}
		got, err := s.Read(c.bodies)
		if err != nil || fmt.Sprint(got) != fmt.Sprint(c.want) {
			t.Errorf("%s: Read = %v, %v; want %v", name, got, err, c.want)
		}
	}
	if _, ok := SourceOf("akamai"); ok {
		t.Error("SourceOf(akamai)")
	}
}

// A first list is measured against the ranges built in, and no list grows
// past four times as many (and 100): growth a little at every refresh
// adds up to no more.
func TestListsBounded(t *testing.T) {
	a := val(ranges(1, 10))
	srv, _ := lists(t, map[string]*atomic.Value{"/a": a})
	var built []netip.Prefix
	for i := range 30 {
		built = append(built, netip.MustParsePrefix(fmt.Sprintf("11.1.%d.0/24", 100+i)))
	}
	l := testLists(t, srv, "", map[string][]netip.Prefix{"one": built}, "one")
	l.Refresh(context.Background())
	if st := l.Status(); !strings.Contains(st[0].Failed, "half") || st[0].Fetched != 0 {
		t.Errorf("a first list of a third of the built-in ranges: %+v", st[0])
	}
	l = testLists(t, srv, "", map[string][]netip.Prefix{"one": built[:1]}, "one")
	for _, n := range []int{10, 30, 70, 104} {
		a.Store(ranges(1, n))
		l.Refresh(context.Background())
		if st := l.Status(); st[0].Failed != "" || st[0].Fetched != n {
			t.Fatalf("%d ranges: %+v", n, st[0])
		}
	}
	a.Store(ranges(1, 105))
	l.Refresh(context.Background())
	if st := l.Status(); !strings.Contains(st[0].Failed, "more than the 104") || st[0].Fetched != 104 {
		t.Errorf("105 ranges for one built in: %+v", st[0])
	}
	// What a list held is cut short in the reason.
	a.Store(ranges(1, 103) + strings.Repeat("x", 1<<16) + "\n")
	l.Refresh(context.Background())
	if st := l.Status(); len(st[0].Failed) > 200 || !strings.Contains(st[0].Failed, "is no address") {
		t.Errorf("reason of %d bytes: %.100s", len(st[0].Failed), st[0].Failed)
	}
}

// A fetched list is bounded by the addresses it covers, not only by its
// count: a CDN built in as single addresses cannot get /12s.
func TestWithinSpace(t *testing.T) {
	p := netip.MustParsePrefix
	ps := func(s ...string) []netip.Prefix {
		out := make([]netip.Prefix, len(s))
		for i, x := range s {
			out[i] = p(x)
		}
		return out
	}
	sixteens := func(n int) []netip.Prefix {
		var out []netip.Prefix
		for i := range n {
			out = append(out, p(fmt.Sprintf("11.%d.0.0/16", 10+i)))
		}
		return out
	}
	built := ps("11.1.0.0/16", "2001:db8::/32")
	for name, c := range map[string]struct {
		built, got []netip.Prefix
		err        string
	}{
		"as built":            {built, built, ""},
		"two bits wider":      {built, ps("11.4.0.0/14", "2001:db8::/30"), ""},
		"three bits wider":    {built, ps("11.8.0.0/13"), "wider than a /14"},
		"IPv6 wider":          {built, ps("2001:db8::/29"), "wider than a /30"},
		"five /16s":           {built, sixteens(5), ""},
		"six /16s":            {built, sixteens(6), "addresses of IPv4"},
		"single addresses":    {ps("11.1.0.1/32", "11.1.0.2/32"), ps("11.16.0.0/12"), "wider than a /30"},
		"a few more":          {ps("11.1.0.1/32"), ps("11.1.0.0/30", "11.1.0.4/30"), ""},
		"no IPv6 built in":    {ps("11.1.0.0/16"), ps("2001:db8::/32"), ""},
		"no IPv6, a range":    {ps("11.1.0.0/16"), ps("2001:db8::/31"), "wider than a /32"},
		"no IPv6, two /32s":   {ps("11.1.0.0/16"), ps("2001:db8::/32", "2001:db9::/32"), "addresses of IPv6"},
		"no IPv4, a /15":      {ps("2001:db8::/32"), ps("11.2.0.0/15"), "wider than a /16, the most a list may hold of IPv4, of which none is built in"},
		"nested counts twice": {built, ps("11.4.0.0/14", "11.4.0.0/16", "11.9.0.0/16"), "addresses of IPv4"},
		"IPv4 fine, IPv6 not": {built, ps("11.4.0.0/14", "2001:db8::/29"), "wider than a /30"},
		"no IPv4 built in":    {ps("2001:db8::/32"), ps("11.1.0.0/16"), ""},
	} {
		err := withinSpace(c.got, c.built)
		switch {
		case c.err == "" && err != nil:
			t.Errorf("%s: %v", name, err)
		case c.err != "" && (err == nil || !strings.Contains(err.Error(), c.err)):
			t.Errorf("%s: %v, want %q", name, err, c.err)
		}
	}
	// Single addresses up to four times the space built in and a /16.
	var many []netip.Prefix
	for i := range 4*2 + 1<<16 + 1 {
		many = append(many, netip.PrefixFrom(netip.AddrFrom4([4]byte{11, byte(20 + i>>16), byte(i >> 8), byte(i)}), 32))
	}
	two := ps("11.1.0.1/32", "11.1.0.2/32")
	if err := withinSpace(many[:len(many)-1], two); err != nil {
		t.Error(err)
	}
	if err := withinSpace(many, two); err == nil || !strings.Contains(err.Error(), "65545 addresses of IPv4, more than the 65544") {
		t.Errorf("one address too many: %v", err)
	}
}

// The forged list of the audit: a CDN built in as single addresses, a
// download of /12s, refused by Refresh and by Load.
func TestListsSpaceRefused(t *testing.T) {
	var twelves strings.Builder
	for i := range 20 {
		fmt.Fprintf(&twelves, "%d.0.0.0/12\n", 20+i)
	}
	srv, _ := lists(t, map[string]*atomic.Value{"/a": val(twelves.String())})
	var built []netip.Prefix
	for i := range 20 {
		built = append(built, netip.MustParsePrefix(fmt.Sprintf("11.1.0.%d/32", i+1)))
	}
	l := testLists(t, srv, "", map[string][]netip.Prefix{"one": built}, "one")
	l.Refresh(context.Background())
	if st := l.Status(); !strings.Contains(st[0].Failed, "wider than a /30") || st[0].Fetched != 0 {
		t.Errorf("a list of /12s: %+v", st[0])
	}
	if n := l.Name(netip.MustParseAddr("21.1.2.3")); n != "" {
		t.Errorf("Name = %q", n)
	}
	f := filepath.Join(t.TempDir(), "cache.json")
	if err := os.WriteFile(f, []byte(`{"one":{"prefixes":["20.0.0.0/12","21.0.0.0/12","22.0.0.0/12"]}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := testLists(t, srv, f, map[string][]netip.Prefix{"one": built}, "one").Load(); err == nil || !strings.Contains(err.Error(), "wider than a /30") {
		t.Errorf("Load: %v", err)
	}
}

// A forged list taken once does not keep the CDN's own out: a list may
// lose ranges down to half of those built in, not only of the last list.
func TestListsForgedNotForever(t *testing.T) {
	var forged strings.Builder
	for i := range 50 {
		fmt.Fprintf(&forged, "31.%d.0.0/30\n", i)
	}
	a := val(forged.String())
	srv, _ := lists(t, map[string]*atomic.Value{"/a": a})
	var built []netip.Prefix
	for i := range 20 {
		built = append(built, netip.MustParsePrefix(fmt.Sprintf("11.1.0.%d/32", i+1)))
	}
	l := testLists(t, srv, "", map[string][]netip.Prefix{"one": built}, "one")
	l.Refresh(context.Background())
	if st := l.Status(); st[0].Failed != "" || st[0].Fetched != 50 {
		t.Fatalf("the forged list: %+v", st[0])
	}
	a.Store(ranges(1, 20))
	l.Refresh(context.Background())
	if st := l.Status(); st[0].Failed != "" || st[0].Fetched != 20 || l.Name(netip.MustParseAddr("31.7.0.2")) != "" {
		t.Errorf("the CDN's own list after a forged one: %+v", st[0])
	}
	// Less than half of those built in is still a broken list.
	a.Store(ranges(1, 9))
	l.Refresh(context.Background())
	if st := l.Status(); !strings.Contains(st[0].Failed, "half") || st[0].Fetched != 20 {
		t.Errorf("9 of 20: %+v", st[0])
	}
	// Grown past those built in, cut short, grown back: each is taken.
	for _, n := range []int{40, 10, 40} {
		a.Store(ranges(1, n))
		l.Refresh(context.Background())
		if st := l.Status(); st[0].Failed != "" || st[0].Fetched != n {
			t.Errorf("%d after the last: %+v", n, st[0])
		}
	}
	// Below half of the shorter: refused, with a longer last list too.
	a.Store(ranges(1, 50))
	l.Refresh(context.Background())
	a.Store(ranges(1, 9))
	l.Refresh(context.Background())
	if st := l.Status(); !strings.Contains(st[0].Failed, "half") || st[0].Fetched != 50 {
		t.Errorf("9 after 50, 20 built in: %+v", st[0])
	}
}

func TestGuardBuiltIn(t *testing.T) {
	for _, c := range []struct {
		now, before, built int
		ok                 bool
	}{
		{10, 40, 20, true},  // half of those built in
		{9, 40, 20, false},  // less
		{90, 10, 40, true},  // twice those built in and ten
		{91, 10, 40, false}, // more
		{10, 20, 0, true},   // none built in: Guard
		{9, 20, 0, false},
	} {
		if err := GuardBuiltIn(c.now, c.before, c.built); (err == nil) != c.ok {
			t.Errorf("GuardBuiltIn(%d, %d, %d) = %v", c.now, c.before, c.built, err)
		}
	}
}

// One CDN's cached list refused leaves the others' taken.
func TestListsLoadKeepsTheOthers(t *testing.T) {
	srv, _ := lists(t, nil)
	p := netip.MustParsePrefix
	builtIn := map[string][]netip.Prefix{"one": {p("11.1.0.0/24")}, "two": {p("11.2.0.0/24")}}
	f := filepath.Join(t.TempDir(), "cache.json")
	body := `{"one":{"prefixes":["10.0.0.0/8","11.1.0.1/32","11.1.0.2/32"]},"two":{"prefixes":["11.2.0.1/32","11.2.0.2/32","11.2.0.3/32"]}}`
	if err := os.WriteFile(f, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	l := testLists(t, srv, f, builtIn, "one", "two")
	if err := l.Load(); err == nil || !strings.Contains(err.Error(), "one:") {
		t.Errorf("Load: %v", err)
	}
	if n := l.Name(netip.MustParseAddr("11.2.0.2")); n != "two" {
		t.Errorf("Name = %q, want two", n)
	}
	if n := l.Name(netip.MustParseAddr("11.1.0.1")); n != "" {
		t.Errorf("the refused list: Name = %q", n)
	}
}

func TestCount(t *testing.T) {
	if got := count(big.NewInt(65544)); got != "65544" {
		t.Error(got)
	}
	if got := count(new(big.Int).Lsh(big.NewInt(1), 96)); got != "about 2^96.0" {
		t.Error(got)
	}
}
