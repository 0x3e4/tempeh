package nel

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"
)

var now = time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)

// report is one network-error report as Chrome posts it.
func report(url, typ string, age int) string {
	return fmt.Sprintf(`{"age":%d,"type":"network-error","url":%q,"user_agent":"Mozilla/5.0","body":{"elapsed_time":338,"method":"GET","phase":"connection","protocol":"http/1.1","referrer":"https://shop.example.com/","sampling_fraction":1,"server_ip":"::ffff:192.0.2.172","status_code":0,"type":%q}}`, age, url, typ)
}

func posted(rs ...string) []byte { return []byte("[" + strings.Join(rs, ",") + "]") }

func redact(s string) string { return strings.ReplaceAll(s, "token=abc", "token=[redacted]") }

func TestHeaders(t *testing.T) {
	n, r := Headers("https://shop.example.com", time.Hour)
	var nel struct {
		ReportTo string   `json:"report_to"`
		MaxAge   int      `json:"max_age"`
		Failure  *float64 `json:"failure_fraction"`
		Success  *float64 `json:"success_fraction"`
	}
	var to struct {
		Group     string `json:"group"`
		MaxAge    int    `json:"max_age"`
		Endpoints []struct {
			URL string `json:"url"`
		} `json:"endpoints"`
	}
	if json.Unmarshal([]byte(n), &nel) != nil || json.Unmarshal([]byte(r), &to) != nil {
		t.Fatalf("not JSON: %s / %s", n, r)
	}
	if nel.ReportTo != Group || nel.MaxAge != 3600 || *nel.Failure != 1 || *nel.Success != 0 ||
		to.Group != Group || to.MaxAge != 3600 || len(to.Endpoints) != 1 || to.Endpoints[0].URL != "https://shop.example.com"+Path {
		t.Errorf("%s / %s", n, r)
	}
	// A host that would break the JSON stays a string in it.
	if _, r := Headers(`https://a"b`, time.Hour); !json.Valid([]byte(r)) {
		t.Errorf("not JSON: %s", r)
	}
}

// What is kept: this site's network errors over HTTPS, checked word by
// word; nothing else.
func TestTake(t *testing.T) {
	s := NewStore(nil)
	ctx := context.Background()
	n, err := s.Take(ctx, posted(
		report("https://shop.example.com/cart?token=abc&x=1", "tcp.reset", 2000),
		report("https://Shop.Example.com./", "dns.name_not_resolved", 0),
		report("https://evil.example/", "tcp.reset", 0),               // another site's
		report("http://shop.example.com/", "tcp.reset", 0),            // not HTTPS
		report("https://user@shop.example.com/", "tcp.reset", 0),      // a user in the URL
		report("https://shop.example.com/", "tcp.reset<script>", 0),   // not a word
		report("https://shop.example.com/", "tcp.reset", -1),          // a negative age
		report("https://shop.example.com/", "tcp.reset", 8*24*3600e3), // older than a week
		`{"age":0,"type":"csp-violation","url":"https://shop.example.com/","body":{"type":"x"}}`,
	), "shop.example.com", "203.0.113.7", redact, now)
	if err != nil || n != 2 || s.Accepted.Load() != 2 || s.Refused.Load() != 7 {
		t.Fatalf("kept %d (%v), accepted %d refused %d", n, err, s.Accepted.Load(), s.Refused.Load())
	}
	got := s.Latest(ctx)
	e := got[1] // the older failure: 2 s before it was received
	if e.URL != "/cart?token=[redacted]&x=1" || e.Type != "tcp.reset" || !e.At.Equal(now.Add(-2*time.Second)) || e.ServerIP != "192.0.2.172" ||
		e.Client != "203.0.113.7" || e.Host != "shop.example.com" || e.Protocol != "http/1.1" || e.Phase != "connection" || e.ElapsedMS != 338 {
		t.Errorf("entry %+v", e)
	}
	if got[0].Type != "dns.name_not_resolved" || got[0].URL != "/" {
		t.Errorf("newest %+v", got[0])
	}
	if _, err := s.Take(ctx, []byte(`{"not":"a list"}`), "shop.example.com", "x", nil, now); !errors.Is(err, ErrMalformed) {
		t.Errorf("malformed: %v", err)
	}
}

// One client sends so many a minute, and a POST holds so many.
func TestTakeBounds(t *testing.T) {
	s := NewStore(nil)
	ctx := context.Background()
	var rs []string
	for range maxReports + 5 {
		rs = append(rs, report("https://shop.example.com/", "tcp.reset", 0))
	}
	n, _ := s.Take(ctx, posted(rs...), "shop.example.com", "a", nil, now)
	if n != perClient || s.Refused.Load() != uint64(maxReports+5-perClient) {
		t.Errorf("kept %d, refused %d", n, s.Refused.Load())
	}
	if n, _ := s.Take(ctx, posted(rs[0]), "shop.example.com", "b", nil, now); n != 1 {
		t.Errorf("another client: %d", n)
	}
	if n, _ := s.Take(ctx, posted(rs[0]), "shop.example.com", "a", nil, now.Add(time.Minute)); n != 1 {
		t.Errorf("the next minute: %d", n)
	}
	at := now
	for range 2 * keep / perClient {
		for c := range 3 {
			s.Take(ctx, posted(rs[:perClient]...), "shop.example.com", fmt.Sprint("c", c), nil, at.Add(time.Duration(c)*time.Hour))
		}
		at = at.Add(time.Minute)
	}
	if got := s.Latest(ctx); len(got) != keep {
		t.Errorf("kept %d, at most %d", len(got), keep)
	}
}

func TestSummarize(t *testing.T) {
	s := NewStore(nil)
	ctx := context.Background()
	s.Take(ctx, posted(report("https://shop.example.com/a", "tcp.reset", 0), report("https://shop.example.com/b", "tcp.reset", 1000),
		report("https://shop.example.com/c", "tls.cert.name_invalid", 0)), "shop.example.com", "a", nil, now)
	s.Take(ctx, posted(report("https://blog.example.com/", "tcp.reset", 0)), "blog.example.com", "a", nil, now.Add(-25*time.Hour)) // too old
	sum := s.Summarize(ctx, now)
	if sum.Reports != 3 || len(sum.Counts) != 2 || sum.Counts[0] != (Count{Host: "shop.example.com", Type: "tcp.reset", Count: 2, Last: now}) ||
		sum.Counts[1].Type != "tls.cert.name_invalid" || len(sum.Latest) != 3 {
		t.Errorf("%+v", sum)
	}
}

// fakeShared is the workers' list in Redis; down: Redis does not answer.
type fakeShared struct {
	mu   sync.Mutex
	list []string
	down bool
}

func (f *fakeShared) Node() string { return "a" }
func (f *fakeShared) Push(_ context.Context, name, v string, keep int, _ time.Duration) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.down || name != sharedName {
		return errors.New("down")
	}
	f.list = append([]string{v}, f.list...)
	f.list = f.list[:min(len(f.list), keep)]
	return nil
}
func (f *fakeShared) List(_ context.Context, _ string, n int) ([]string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.down {
		return nil, errors.New("down")
	}
	return f.list[:min(len(f.list), n)], nil
}

// With Redis every worker's reports, and this worker's that missed it.
func TestLatestOfAllWorkers(t *testing.T) {
	f := &fakeShared{list: []string{`{"at":"2026-11-30T11:59:00Z","host":"shop.example.com","url":"/","type":"tcp.reset","client":"198.51.100.1","node":"b"}`, `nope`}}
	s := NewStore(f)
	ctx := context.Background()
	s.Take(ctx, posted(report("https://shop.example.com/x", "tcp.timed_out", 0)), "shop.example.com", "203.0.113.7", nil, now)
	if got := s.Latest(ctx); len(got) != 2 || got[0].Node != "a" || got[1].Node != "b" {
		t.Fatalf("both workers': %+v", got)
	}
	f.mu.Lock()
	f.down = true
	f.mu.Unlock()
	s.Take(ctx, posted(report("https://shop.example.com/y", "tcp.timed_out", 0)), "shop.example.com", "203.0.113.7", nil, now.Add(time.Minute))
	if got := s.Latest(ctx); len(got) != 2 || got[0].URL != "/y" {
		t.Errorf("Redis down: this worker's: %+v", got)
	}
	f.mu.Lock()
	f.down = false
	f.mu.Unlock()
	if got := s.Latest(ctx); len(got) != 3 || got[0].URL != "/y" {
		t.Errorf("Redis back: %+v", got)
	}
}

func TestOptions(t *testing.T) {
	o := Options{}
	if err := o.Check(); err != nil || o.MaxAge != DefaultMaxAge {
		t.Errorf("default: %v %s", err, o.MaxAge)
	}
	for _, d := range []time.Duration{time.Second, 400 * 24 * time.Hour} {
		if err := (&Options{MaxAge: d}).Check(); err == nil {
			t.Errorf("%s taken", d)
		}
	}
}
