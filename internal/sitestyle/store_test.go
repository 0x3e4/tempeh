package sitestyle

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/0x3e4/tempeh/internal/page"
	"gopkg.in/yaml.v3"
)

func theme(t *testing.T, src string) *page.Theme {
	t.Helper()
	th := page.Defaults()
	if err := yaml.Unmarshal([]byte(src), &th); err != nil {
		t.Fatal(err)
	}
	if err := th.Prepare(); err != nil {
		t.Fatal(err)
	}
	return &th
}

// upstream answers every host with the same page, and can be made to fail.
type upstream struct {
	mu    sync.Mutex
	fail  bool
	bg    string
	calls map[string]int
}

func (u *upstream) get(_ context.Context, host, target, _ string, _ int64) (*Response, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.calls == nil {
		u.calls = map[string]int{}
	}
	u.calls[host]++
	if u.fail {
		return &Response{Status: 503, Type: "text/html"}, nil
	}
	if target != "/" {
		return &Response{Status: 404}, nil
	}
	return page200(`<html><head><meta property="og:site_name" content="Site of ` + host + `"></head><body style="background:` + u.bg + `;color:#111">`), nil
}

func TestStore(t *testing.T) {
	file := filepath.Join(t.TempDir(), "site-looks.json")
	up := &upstream{bg: "#fafafa"}
	s := New(up.get, file, nil)
	clock := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	s.now = func() time.Time { return clock }
	th := theme(t, `
hosts:
  shop.example.com: {from_site: [colors, name]}
  "*.apps.example.com": {from_site: [colors]}
`)
	s.Configure(th, []string{"shop.example.com", "plain.example.com", "*.apps.example.com"})
	ctx := context.Background()
	s.runDue(ctx)
	if up.calls["shop.example.com"] != 1 || up.calls["plain.example.com"] != 0 {
		t.Fatalf("calls = %v", up.calls)
	}
	shop := th.For("shop.example.com")
	got := s.Apply(shop, "Shop.Example.com:443")
	if got == shop || got.SiteName != "Site of shop.example.com" || got.Light.Background != "#fafafa" {
		t.Fatalf("applied: %q %s", got.SiteName, got.Light.Background)
	}
	if s.Apply(shop, "shop.example.com") != got {
		t.Error("not cached")
	}
	if plain := th.For("plain.example.com"); s.Apply(plain, "plain.example.com") != plain {
		t.Error("a host without from_site changed")
	}

	// A failed read keeps the last good one; the next read waits.
	up.fail = true
	clock = clock.Add(25 * time.Hour)
	s.runDue(ctx)
	st := s.Status("shop.example.com")
	if st.Error == "" || st.Site == nil || !st.Next.After(clock) {
		t.Errorf("after failure: %+v", st)
	}
	if s.Apply(shop, "shop.example.com").Light.Background != "#fafafa" {
		t.Error("last good look lost")
	}
	n := up.calls["shop.example.com"]
	s.runDue(ctx)
	if up.calls["shop.example.com"] != n {
		t.Error("read again before its retry")
	}

	// Kept across a restart; a file changed by hand is checked.
	s2 := New(up.get, file, nil)
	if s2.Site("shop.example.com") == nil || s2.Site("shop.example.com").Name != "Site of shop.example.com" {
		t.Fatalf("not restored: %+v", s2.Site("shop.example.com"))
	}
	data, _ := os.ReadFile(file)
	tampered := strings.Replace(string(data), "#fafafa", "red;}</style><script>", 1)
	if err := os.WriteFile(file, []byte(tampered), 0o600); err != nil {
		t.Fatal(err)
	}
	if s3 := New(up.get, file, nil); s3.Site("shop.example.com") != nil {
		t.Error("a tampered look restored")
	}

	// A reload that takes the host's from_site away forgets it.
	s.Configure(theme(t, ""), []string{"shop.example.com"})
	if s.Site("shop.example.com") != nil || len(s.Statuses()) != 0 {
		t.Error("still kept after from_site went")
	}
}

func TestStoreLearns(t *testing.T) {
	up := &upstream{bg: "#ffffff"}
	s := New(up.get, "", nil)
	clock := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	s.now = func() time.Time { return clock }
	th := theme(t, `hosts: {"*.apps.example.com": {from_site: [name]}}`)
	s.Configure(th, []string{"*.apps.example.com"})
	wild := th.For("a.apps.example.com")
	s.Seen(wild, "a.apps.example.com", none)
	s.Seen(wild, "b.apps.example.com", none) // within learnEvery: not yet
	s.Seen(th, "other.example.com", none)    // its pages take nothing from the site
	s.runDue(context.Background())
	if up.calls["a.apps.example.com"] != 1 || up.calls["b.apps.example.com"] != 0 || up.calls["other.example.com"] != 0 {
		t.Fatalf("calls = %v", up.calls)
	}
	if s.Apply(wild, "a.apps.example.com").SiteName != "Site of a.apps.example.com" {
		t.Error("learned host not applied")
	}
	for i := range maxLearned + 20 {
		clock = clock.Add(learnEvery)
		s.Seen(wild, "h"+strings.Repeat("x", i%3)+string(rune('a'+i%26))+string(rune('a'+i/26))+".apps.example.com", none)
	}
	learned := 0
	for _, st := range s.Statuses() {
		if st.Learned {
			learned++
		}
	}
	if learned != maxLearned {
		t.Errorf("%d learned", learned)
	}
	// Not seen for a week: forgotten.
	clock = clock.Add(forgetAfter + time.Hour)
	s.runDue(context.Background())
	if len(s.Statuses()) != 0 {
		t.Errorf("%d still kept", len(s.Statuses()))
	}
}

func TestRefresh(t *testing.T) {
	up := &upstream{bg: "#ffffff"}
	s := New(up.get, "", nil)
	clock := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	s.now = func() time.Time { return clock }
	th := theme(t, "from_site: [colors]")
	s.Configure(th, []string{"shop.example.com"})
	ctx := context.Background()
	if _, err := s.Refresh(ctx, "nope.example.com"); err != ErrNotTaken {
		t.Errorf("unknown host: %v", err)
	}
	st, err := s.Refresh(ctx, "shop.example.com")
	if err != nil || st.Site == nil {
		t.Fatalf("refresh: %+v %v", st, err)
	}
	if _, err := s.Refresh(ctx, "shop.example.com"); err == nil {
		t.Error("a second read right away")
	}
	clock = clock.Add(minManual)
	up.bg = "#eeeeee"
	if st, err := s.Refresh(ctx, "shop.example.com"); err != nil || st.Site.Light.Background != "#eeeeee" {
		t.Errorf("after the wait: %+v %v", st.Site, err)
	}
	// The new look replaces the cached theme.
	if got := s.Apply(th, "shop.example.com"); got.Light.Background != "#eeeeee" {
		t.Errorf("stale theme: %s", got.Light.Background)
	}
}

// none: no host was added at runtime.
func none(string) bool { return false }

func TestStoreNamedLater(t *testing.T) {
	up := &upstream{bg: "#ffffff"}
	s := New(up.get, "", nil)
	clock := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	s.now = func() time.Time { return clock }
	th := theme(t, "from_site: [name]")
	s.Configure(th, nil)
	// Added at runtime: read like a named host, never forgotten for not
	// being seen.
	s.Seen(th, "added.example.com", func(h string) bool { return h == "added.example.com" })
	clock = clock.Add(learnEvery)
	s.Seen(th, "learned.example.com", none)
	s.runDue(context.Background())
	if st := s.Status("added.example.com"); st.Learned || st.Site == nil {
		t.Errorf("added: %+v", st)
	}
	if st := s.Status("learned.example.com"); !st.Learned || st.Site == nil {
		t.Errorf("learned: %+v", st)
	}
	// Named in tempeh.yaml later: no longer learned, kept unseen.
	s.Configure(th, []string{"learned.example.com"})
	clock = clock.Add(forgetAfter + time.Hour)
	s.runDue(context.Background())
	if st := s.Status("learned.example.com"); st.Learned || st.Site == nil {
		t.Errorf("named later: %+v", st)
	}
	if st := s.Status("nobody.example.com"); st.Wants == nil {
		t.Error("wants is null for a host without a read")
	}
}

// A reload that asks for more while a read runs gets it read at once, not
// a day later.
func TestStoreMoreDuringRead(t *testing.T) {
	clock := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	var s *Store
	reloaded := false
	get := func(ctx context.Context, host, target, accept string, max int64) (*Response, error) {
		if !reloaded {
			reloaded = true
			s.Configure(theme(t, "from_site: [name, colors]"), []string{"shop.example.com"})
		}
		return (&upstream{bg: "#ffffff"}).get(ctx, host, target, accept, max)
	}
	s = New(get, "", nil)
	s.now = func() time.Time { return clock }
	s.Configure(theme(t, "from_site: [name]"), []string{"shop.example.com"})
	h, wants := s.due()
	s.read(context.Background(), h, wants)
	if st := s.Status("shop.example.com"); st.Next.After(clock) {
		t.Errorf("next read %v, want now", st.Next)
	}
}
