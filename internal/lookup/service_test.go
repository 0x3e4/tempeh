package lookup

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/0x3e4/tempeh/internal/intel"
)

// seen is what a fake service got.
type seen struct {
	mu      sync.Mutex
	method  string
	path    string
	query   string
	headers http.Header
	body    string
}

func fakeService(t *testing.T, answer func(path string) (int, string)) (*httptest.Server, *seen) {
	t.Helper()
	got := &seen{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got.mu.Lock()
		got.method, got.path, got.query, got.headers, got.body = r.Method, r.URL.Path, r.URL.RawQuery, r.Header.Clone(), string(b)
		got.mu.Unlock()
		status, body := answer(r.URL.Path)
		w.WriteHeader(status)
		io.WriteString(w, body)
	}))
	t.Cleanup(srv.Close)
	return srv, got
}

func defClient(t *testing.T, id string, srv *httptest.Server, key string, shared Shared) *Client[Answer] {
	t.Helper()
	p := intel.MustBuiltIn().Provider(id)
	return New(ServiceFrom(p), Options{Enabled: true, DailyLimit: 10, Key: key, Endpoint: srv.URL}, shared, nil)
}

// Each service is asked as its definition says: AbuseIPDB with its key in
// a header and the address in the query, ipapi.is by POST with the key in
// the body, InternetDB with neither.
func TestRequestsAsDefined(t *testing.T) {
	ctx := context.Background()
	srv, got := fakeService(t, func(string) (int, string) {
		return 200, `{"data":{"abuseConfidenceScore":91,"totalReports":3},"is_vpn":true,"tags":["proxy"],"ports":[1080],"vulns":["CVE-1"]}`
	})

	a, err := defClient(t, "abuseipdb", srv, "ab-key", nil).Lookup(ctx, addr("203.0.113.7"))
	if err != nil || a.Values["score"] != int64(91) || got.method != "GET" || got.path != "/api/v2/check" ||
		got.query != "ipAddress=203.0.113.7&maxAgeInDays=30" || got.headers.Get("Key") != "ab-key" || got.headers.Get("Accept") != "application/json" {
		t.Fatalf("abuseipdb: %+v %v; %+v", a, err, got)
	}

	a, err = defClient(t, "ipapi", srv, "ip-key", nil).Lookup(ctx, addr("2001:db8::7"))
	var body map[string]string
	_ = json.Unmarshal([]byte(got.body), &body)
	if err != nil || a.Values["vpn"] != true || got.method != "POST" || body["q"] != "2001:db8::7" || body["key"] != "ip-key" ||
		strings.Contains(got.query, "ip-key") || got.headers.Get("Content-Type") != "application/json" {
		t.Fatalf("ipapi: %+v %v; %+v", a, err, got)
	}

	a, err = defClient(t, "internetdb", srv, "", nil).Lookup(ctx, addr("198.51.100.7"))
	if err != nil || got.path != "/198.51.100.7" || !reflect.DeepEqual(a.Values["ports"], []int64{1080}) || a.Values["vulns"] != int64(1) {
		t.Fatalf("internetdb: %+v %v; %+v", a, err, got)
	}
	if _, err := defClient(t, "internetdb", srv, "", nil).Lookup(ctx, addr("2001:db8::9")); err == nil {
		t.Error("InternetDB was asked about an IPv6 address")
	}
	// A key it requires, and none set: nothing goes out.
	before := got.path
	if _, err := defClient(t, "abuseipdb", srv, "", nil).Lookup(ctx, addr("203.0.113.8")); err == nil || got.path != before && strings.Contains(got.query, "203.0.113.8") {
		t.Errorf("without its key: %v", err)
	}
}

// Nothing known (404) is an answer: found false, every field at zero; an
// answer with none of the fields is a failure, not kept.
func TestNotFoundAndChangedAnswers(t *testing.T) {
	ctx := context.Background()
	srv, _ := fakeService(t, func(path string) (int, string) {
		if strings.HasSuffix(path, "198.51.100.1") {
			return 404, `{"detail":"No information available"}`
		}
		return 200, `{"something":"else"}`
	})
	c := defClient(t, "internetdb", srv, "", nil)
	a, err := c.Lookup(ctx, addr("198.51.100.1"))
	if err != nil || a.Found || !reflect.DeepEqual(a.Values["tags"], []string{}) {
		t.Fatalf("not found: %+v %v", a, err)
	}
	if _, err := c.Lookup(ctx, addr("198.51.100.2")); err == nil || c.Known(addr("198.51.100.2")) != nil {
		t.Fatalf("a changed answer: %v", err)
	}
}

// An answer another worker shared through Redis comes back in its types.
func TestSharedAnswerTypes(t *testing.T) {
	sh := &memShared{m: map[string]string{}, n: map[string]int64{}}
	srv, _ := fakeService(t, func(string) (int, string) {
		return 200, `{"tags":["compromised"],"ports":[22,80],"vulns":["a","b"]}`
	})
	if _, err := defClient(t, "internetdb", srv, "", sh).Lookup(context.Background(), addr("198.51.100.3")); err != nil {
		t.Fatal(err)
	}
	other := defClient(t, "internetdb", srv, "", sh)
	a, err := other.Lookup(context.Background(), addr("198.51.100.3"))
	if err != nil || !reflect.DeepEqual(a.Values["ports"], []int64{22, 80}) || a.Values["vulns"] != int64(2) ||
		!reflect.DeepEqual(a.Values["tags"], []string{"compromised"}) {
		t.Fatalf("shared: %#v %v", a, err)
	}
}

// A Set keeps a service's client across a reload, and its answers; a
// changed definition starts afresh; a service gone stops.
func TestSetUpdate(t *testing.T) {
	reg := intel.MustBuiltIn()
	s := NewSet(nil, nil)
	on := func(string) Options { return Options{Enabled: true, DailyLimit: 5, Cache: time.Hour} }
	s.Update(reg, on)
	if ids := s.IDs(); !reflect.DeepEqual(ids, []string{"abuseipdb", "greynoise", "internetdb", "ipapi"}) {
		t.Fatalf("ids %v", ids)
	}
	c := s.Client("internetdb")
	s.Update(reg, func(string) Options { return Options{Enabled: false} })
	if s.Client("internetdb") != c || s.Client("internetdb").Options().Enabled {
		t.Error("a reload replaced the client, or kept its old options")
	}
	defs := Defs(reg)
	if len(defs) != 4 || defs[0].ID != "abuseipdb" || defs[0].Key != "lookup_abuseipdb" || defs[0].Fields[0].Key != "lookup_abuseipdb_score" || defs[0].Fields[0].Zero() != int64(0) {
		t.Errorf("defs: %+v", defs)
	}
	s.Update(intel.MustBuiltIn(), on) // the same definitions, loaded again: the same client
	if s.Client("internetdb") != c {
		t.Error("an unchanged definition got a new client")
	}
}

// A request whose client a service would not look up asks nothing more of
// it: settled is not asked, and nothing counts as spared. One the service
// wants is asked, and counted as spared when settled.
func TestWantsBeforeSettled(t *testing.T) {
	s := NewSet(nil, nil)
	s.Update(intel.MustBuiltIn(), func(id string) Options {
		return Options{Enabled: id == "internetdb", DailyLimit: 5, MinScore: 30, Cache: time.Hour}
	})
	var asked []string
	settled := func(id string) bool { asked = append(asked, id); return true }
	s.Consider(addr("198.51.100.20"), 10, false, settled) // not suspicious enough
	s.Consider(addr("10.0.0.1"), 90, true, settled)       // not a public address
	s.Consider(addr("2001:db8::20"), 90, true, settled)   // InternetDB knows no IPv6
	if len(asked) != 0 || s.Client("internetdb").Skipped.Load() != 0 {
		t.Fatalf("asked %v, spared %d", asked, s.Client("internetdb").Skipped.Load())
	}
	s.Consider(addr("198.51.100.20"), 90, true, settled)
	if !reflect.DeepEqual(asked, []string{"internetdb"}) || s.Client("internetdb").Skipped.Load() != 1 {
		t.Fatalf("asked %v, spared %d", asked, s.Client("internetdb").Skipped.Load())
	}
}

// An address with a zone is nobody's to look up: it would go into the
// request as written.
func TestZoneNotLookable(t *testing.T) {
	if Lookable(addr("2606:4700:4700::1111%x")) || !Lookable(addr("2606:4700:4700::1111")) {
		t.Fatal("a zone was let through, or a plain address refused")
	}
	srv, got := fakeService(t, func(string) (int, string) { return 200, `{"data":{"abuseConfidenceScore":1}}` })
	if _, err := defClient(t, "abuseipdb", srv, "k", nil).Lookup(context.Background(), addr("2606:4700:4700::1111%&maxAgeInDays=365#")); err == nil || got.query != "" {
		t.Fatalf("asked with a zone: %v %q", err, got.query)
	}
}

// A limit raised the same day lets lookups go on at once.
func TestRaisedLimitResumes(t *testing.T) {
	srv, _ := fakeService(t, func(string) (int, string) { return 200, `{"tags":[],"ports":[],"vulns":[]}` })
	c := defClient(t, "internetdb", srv, "", nil)
	c.Configure(Options{Enabled: true, DailyLimit: 1, Endpoint: srv.URL})
	ctx := context.Background()
	if _, err := c.Lookup(ctx, addr("198.51.100.30")); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Lookup(ctx, addr("198.51.100.31")); !errors.Is(err, ErrFull) {
		t.Fatalf("past the limit: %v", err)
	}
	c.Configure(Options{Enabled: true, DailyLimit: 5, Endpoint: srv.URL})
	if _, err := c.Lookup(ctx, addr("198.51.100.32")); err != nil {
		t.Fatalf("after raising the limit: %v", err)
	}
}

// Any change to how a definition asks or reads makes a new client on reload.
func TestSameLookupSeesEveryPart(t *testing.T) {
	orig := intel.MustBuiltIn().Provider("abuseipdb")
	changed := func(f func(l *intel.Lookup, k *intel.Key)) *intel.Provider {
		p := *orig
		l, k := *p.Lookup, *p.Key
		l.Fields = append([]intel.Field(nil), l.Fields...)
		f(&l, &k)
		p.Lookup, p.Key = &l, &k
		return &p
	}
	if !sameLookup(orig, changed(func(*intel.Lookup, *intel.Key) {})) {
		t.Fatal("an unchanged definition differs")
	}
	hundred := 50.0
	for name, f := range map[string]func(l *intel.Lookup, k *intel.Key){
		"not_found": func(l *intel.Lookup, _ *intel.Key) { l.NotFound = []int{404, 410} },
		"max":       func(l *intel.Lookup, _ *intel.Key) { l.Fields[0].Max = &hundred },
		"enum":      func(l *intel.Lookup, _ *intel.Key) { l.Fields[4].Enum = []string{"x"} },
		"key hosts": func(_ *intel.Lookup, k *intel.Key) { k.Hosts = []string{"other.abuseipdb.com"} },
	} {
		if sameLookup(orig, changed(f)) {
			t.Errorf("%s: taken as the same", name)
		}
	}
}
