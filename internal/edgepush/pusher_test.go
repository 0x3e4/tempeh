package edgepush

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/0x3e4/tempeh/internal/state"
)

// fakeBans are the bans in effect.
type fakeBans struct {
	list []state.Ban
	gen  uint64
	read int
}

func (f *fakeBans) Active() []state.Ban { f.read++; return f.list }
func (f *fakeBans) Gen() uint64         { return f.gen }

// memShared is what workers share, in memory.
type memShared struct {
	mu     sync.Mutex
	data   []byte
	locked bool
	err    error // of Lock
	busy   func()
}

// cutOff is what a worker shares, or nothing while down.
type cutOff struct {
	*memShared
	down error
}

func (c *cutOff) Load(ctx context.Context) ([]byte, error) {
	if c.down != nil {
		return nil, c.down
	}
	return c.memShared.Load(ctx)
}

func (c *cutOff) Lock(wait time.Duration) (func(), error) {
	if c.down != nil {
		return nil, c.down
	}
	return c.memShared.Lock(wait)
}

func (m *memShared) Load(context.Context) ([]byte, error) { return m.data, nil }
func (m *memShared) Save(_ context.Context, d []byte) error {
	m.data = bytes.Clone(d)
	return nil
}

func (m *memShared) Lock(wait time.Duration) (func(), error) {
	if m.err != nil {
		return nil, m.err
	}
	if m.busy != nil {
		m.busy()
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.locked {
		return nil, ErrBusy
	}
	m.locked = true
	return func() { m.mu.Lock(); m.locked = false; m.mu.Unlock() }, nil
}

type worker struct {
	*Pusher
	bans *fakeBans
	log  *bytes.Buffer
	now  time.Time
	opt  Options
	from []netip.Prefix
	cdn  []netip.Prefix // Protected
}

func newWorker(c *Client, l Cloudflare, shared Shared) *worker {
	w := &worker{bans: &fakeBans{list: []state.Ban{ban(1, "8.8.8.8", "", time.Hour), ban(2, "8.8.4.4", "", time.Hour)}}, log: &bytes.Buffer{}, now: t0,
		opt: Options{Mode: ModeDryRun, Cloudflare: l, Resync: 15 * time.Minute, Rules: rules()}}
	w.Pusher = &Pusher{Options: func() *Options { o := w.opt; return &o }, Protected: func() []netip.Prefix { return w.cdn },
		SignedIn: func() []netip.Prefix { return w.from }, Bans: w.bans, Shared: shared, Client: c, Node: "a",
		Log: slog.New(slog.NewTextHandler(w.log, nil)), Now: func() time.Time { return w.now }}
	return w
}

func (w *worker) mustLook(t *testing.T, force bool) *Check {
	t.Helper()
	if err := w.Look(context.Background(), force); err != nil {
		t.Fatal(err)
	}
	return w.Report(false).Look
}

func TestPusherOff(t *testing.T) {
	var none *Pusher
	var out bytes.Buffer
	none.WriteMetrics(&out)
	if r := none.Report(true); r.Mode != ModeOff || r.Look != nil || r.Held != nil || out.Len() > 0 {
		t.Fatalf("%+v %s", r, &out)
	}
	if err := none.Look(context.Background(), true); !errors.Is(err, ErrOff) {
		t.Fatal(err)
	}
	f, c, l := newFake(t)
	w := newWorker(c, l, nil)
	for _, mode := range []string{"", ModeOff} {
		w.opt.Mode = mode
		if err := w.Look(context.Background(), true); !errors.Is(err, ErrOff) || f.reads != 0 || w.bans.read != 0 {
			t.Fatalf("%q: %v, %d reads", mode, err, f.reads)
		}
	}
}

func TestPusherLook(t *testing.T) {
	f, c, l := newFake(t, mine(1, "8.8.8.8"))
	w := newWorker(c, l, nil)
	if r := w.Report(true); r.Look != nil || r.Total != 2 || len(r.Entries) != 2 {
		t.Fatalf("before a look: %+v", r)
	}
	look := w.mustLook(t, false)
	if look == nil || look.Error != "" || look.List != "tempeh_blocks" || look.Entries != 1 || look.Of != "" || look.Node != "a" ||
		!look.Checked.Equal(t0) || !look.Next.Equal(t0.Add(15*time.Minute)) {
		t.Fatalf("%+v", look)
	}
	w.now = t0.Add(14 * time.Minute)
	if w.mustLook(t, false); f.reads != 1 {
		t.Fatal("looked before it was due")
	}
	if w.mustLook(t, true); f.reads != 2 {
		t.Fatal("asked for, and not looked")
	}
	w.now = t0.Add(30 * time.Minute)
	if w.mustLook(t, false); f.reads != 3 {
		t.Fatal("not looked when due")
	}
	// A shorter resync counts at once, a clock set back does not stop it.
	w.opt.Resync = 5 * time.Minute
	w.now = t0.Add(-30 * 24 * time.Hour)
	if w.mustLook(t, false); f.reads != 4 {
		t.Fatal("a clock set back a month stops the looks for a month")
	}
	// What was seen with another token or of another list says nothing.
	w.opt.Cloudflare.Token = strings.Replace(testToken, "a", "b", 1)
	if r := w.Report(false); r.Look != nil {
		t.Fatalf("another token's: %+v", r.Look)
	}
	if look := w.mustLook(t, false); !strings.Contains(look.Error, "Account Filter Lists: Read") || !look.Next.Equal(w.now.Add(5*time.Minute)) {
		t.Fatalf("%+v", look)
	}
}

// What is wrong is said once, and once again after it was right.
func TestPusherErrors(t *testing.T) {
	f, c, l := newFake(t, mine(1, "8.8.8.8"), cfItem{ID: "x", IP: "9.9.9.9", Comment: "office"})
	w := newWorker(c, l, &memShared{})
	step := func(warnings int, want string) {
		t.Helper()
		look := w.mustLook(t, false)
		if !strings.Contains(look.Error, want) || want == "" && look.Error != "" {
			t.Fatalf("%q, want %q", look.Error, want)
		}
		if n := strings.Count(w.log.String(), "cannot be used"); n != warnings {
			t.Fatalf("%d warnings, want %d:\n%s", n, warnings, w.log)
		}
		w.now = look.Next
	}
	step(1, "holds entries tempeh did not make, such as 9.9.9.9")
	step(1, "9.9.9.9")
	if got := w.now.Sub(t0); got != 10*time.Minute {
		t.Fatalf("looked again after %v, want 5m each", got)
	}
	f.items = f.items[:1]
	step(1, "")
	f.items = append(f.items, cfItem{ID: "x", IP: "9.9.9.9"})
	step(2, "9.9.9.9")
	at := w.now
	f.answer = func(w http.ResponseWriter, _ *http.Request) bool {
		w.Header().Set("Retry-After", "86400")
		w.WriteHeader(429)
		return true
	}
	step(3, "too many requests")
	if got := w.now.Sub(at); got != time.Hour {
		t.Fatalf("put off by %v, want an hour at most", got)
	}
	// Another list that is wrong in the same way is another matter.
	f.answer = nil
	w.opt.Cloudflare.List = strings.Repeat("1", 32)
	step(4, "no such list")
	step(4, "no such list")
	w.opt.Cloudflare.List = strings.Repeat("2", 32)
	step(5, "no such list")
	w.opt.Cloudflare.List = testList
	// The network's errors name a port of this side's, another each time.
	f.answer = func(w http.ResponseWriter, _ *http.Request) bool {
		conn, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Error(err)
			return true
		}
		conn.(*net.TCPConn).SetLinger(0)
		conn.Close()
		return true
	}
	for range 3 {
		step(6, "was not reached")
	}
	if strings.Contains(w.log.String(), testToken) {
		t.Fatal("the token is in the log")
	}
}

// Of the workers one looks, and all know what it saw.
func TestPusherShared(t *testing.T) {
	f, c, l := newFake(t, mine(1, "8.8.8.8"))
	shared := &memShared{}
	a, b := newWorker(c, l, shared), newWorker(c, l, shared)
	b.Node = "b"
	a.mustLook(t, false)
	if look := b.mustLook(t, false); f.reads != 1 || look == nil || look.Node != "a" || look.Entries != 1 {
		t.Fatalf("%d reads, %+v", f.reads, look)
	}
	// Another is at it: not waited for, and an error only if asked.
	a.now, b.now = t0.Add(time.Hour), t0.Add(time.Hour)
	unlock, _ := shared.Lock(0)
	if err := b.Look(context.Background(), false); err != nil || f.reads != 1 {
		t.Fatalf("%v, %d reads", err, f.reads)
	}
	if err := b.Look(context.Background(), true); !errors.Is(err, ErrBusy) {
		t.Fatal(err)
	}
	unlock()
	// Another looked while this one waited for it: that counts, asked or not.
	for _, force := range []bool{false, true} {
		a.now, b.now = a.now.Add(time.Hour), b.now.Add(time.Hour)
		n := f.reads
		shared.busy = func() {
			shared.busy = nil
			a.now, b.now = b.now.Add(time.Second), b.now.Add(2*time.Second)
			a.mustLook(t, true)
		}
		b.mustLook(t, force)
		if f.reads != n+1 {
			t.Fatalf("force %v: %d reads for one look", force, f.reads-n)
		}
	}
	// A worker whose clock is an hour ahead stops nobody who asks.
	a.now = b.now.Add(time.Hour)
	a.mustLook(t, true)
	n := f.reads
	if b.mustLook(t, true); f.reads != n+1 {
		t.Fatal("asked for, and not looked, for a look from the future")
	}
	// That they cannot agree is said once, and again after they could.
	for i := range 2 {
		shared.err = errors.New("Redis is gone")
		b.now = b.now.Add(3 * time.Hour)
		for range 2 {
			if err := b.Look(context.Background(), false); err == nil {
				t.Fatal("no lock, no error")
			}
		}
		if n := strings.Count(b.log.String(), "Redis is gone"); n != i+1 {
			t.Fatalf("said %d times, want %d:\n%s", n, i+1, b.log)
		}
		shared.err = nil
		b.mustLook(t, false)
	}
}

// One of the workers says that the list cannot be used, once, whichever
// look at it finds so; and again after another saw it right.
func TestPusherSharedErrors(t *testing.T) {
	f, c, l := newFake(t, mine(1, "8.8.8.8"))
	shared := &memShared{}
	a, b := newWorker(c, l, shared), newWorker(c, l, shared)
	bad, now := false, t0
	f.answer = func(w http.ResponseWriter, _ *http.Request) bool {
		if bad {
			w.WriteHeader(502)
		}
		return bad
	}
	look := func(w *worker, down bool, warnings int) {
		t.Helper()
		bad, now = down, now.Add(16*time.Minute)
		a.now, b.now = now, now
		n := f.reads
		if c := w.mustLook(t, false); (c.Error != "") != down || !c.Checked.Equal(now) {
			t.Fatalf("%+v after %d reads", c, f.reads-n)
		}
		if n := strings.Count(a.log.String()+b.log.String(), "cannot be used"); n != warnings {
			t.Fatalf("%d warnings, want %d:\n%s%s", n, warnings, a.log, b.log)
		}
	}
	look(a, false, 0)
	look(b, false, 0)
	look(a, true, 1)
	look(b, true, 1)
	look(a, true, 1)
	look(b, false, 1)
	look(a, true, 2)
	look(b, false, 2)
	look(b, true, 3)
	// One that starts while the list cannot be used says so in its own log.
	late := newWorker(c, l, shared)
	late.now = now.Add(time.Second)
	for range 2 {
		if look := late.mustLook(t, false); look.Error == "" || !look.Checked.Equal(now) {
			t.Fatalf("%+v", look)
		}
	}
	if n := strings.Count(late.log.String(), "cannot be used"); n != 1 {
		t.Fatalf("%d warnings:\n%s", n, late.log)
	}
	// One that starts when that is long ago sees for itself.
	bad = false
	late = newWorker(c, l, shared)
	late.now = now.Add(6 * time.Minute)
	if look := late.mustLook(t, false); look.Error != "" || !look.Checked.Equal(late.now) || strings.Contains(late.log.String(), "cannot be used") {
		t.Fatalf("%+v\n%s", look, late.log)
	}
}

// Cut off from the others twice, a worker says so twice, though another
// one made every look in between.
func TestPusherCutOff(t *testing.T) {
	_, c, l := newFake(t, mine(1, "8.8.8.8"))
	shared := &memShared{}
	link := &cutOff{memShared: shared}
	a, b := newWorker(c, l, link), newWorker(c, l, shared)
	now := t0
	at := func(d time.Duration) { now = now.Add(d); a.now, b.now = now, now }
	b.mustLook(t, false)
	for i := range 2 {
		at(16 * time.Minute)
		for port := range 3 { // each time from another one
			link.down = fmt.Errorf("read tcp 192.0.2.1:%d->192.0.2.2:6379: i/o timeout", 40000+port)
			if err := a.Look(context.Background(), false); err == nil {
				t.Fatal("no lock, no error")
			}
		}
		if n := strings.Count(a.log.String(), "cannot agree"); n != i+1 {
			t.Fatalf("said %d times, want %d:\n%s", n, i+1, a.log)
		}
		link.down = nil
		b.mustLook(t, false)
		if look := a.mustLook(t, false); !look.Checked.Equal(now) || look.Error != "" {
			t.Fatalf("%+v", look)
		}
	}
}

// With a token for each host, each worker keeps to its own looks, and to
// when Cloudflare wants the next.
func TestPusherSharedTokens(t *testing.T) {
	f, c, l := newFake(t, mine(1, "8.8.8.8"))
	for _, c429 := range []bool{false, true} {
		asked := map[string]int{}
		f.answer = func(w http.ResponseWriter, r *http.Request) bool {
			asked[r.Header.Get("Authorization")]++
			if c429 {
				w.Header().Set("Retry-After", "3600")
				w.WriteHeader(429)
				return true
			}
			body := `{"success":true,"result":{"name":"tempeh_blocks","kind":"ip","num_items":0}}`
			if strings.HasSuffix(r.URL.Path, "/items") {
				body = `{"success":true,"result":[]}`
			}
			io.WriteString(w, body)
			return true
		}
		shared := &memShared{}
		a, b := newWorker(c, l, shared), newWorker(c, l, shared)
		b.opt.Cloudflare.Token = strings.Repeat("b", 40)
		for at := time.Duration(0); at < 14*time.Minute; at += tick {
			for i, w := range []*worker{a, b} {
				w.now = t0.Add(at + time.Duration(i)*time.Second)
				if look := w.mustLook(t, false); look == nil || look.Checked.Sub(t0) > time.Second {
					t.Fatalf("429 %v, after %v: %+v", c429, at, look)
				}
			}
		}
		if len(asked) != 2 {
			t.Fatalf("%v", asked)
		}
		for who, n := range asked {
			if n > 2 {
				t.Errorf("429 %v: %d requests with %s", c429, n, who)
			}
		}
		// Given the other's token, a worker takes over what that one saw,
		// even with a newer look of its own with the old token.
		a.now = a.now.Add(time.Minute)
		a.mustLook(t, true)
		b.now = a.now.Add(-time.Second)
		b.mustLook(t, true)
		a.opt.Cloudflare.Token = b.opt.Cloudflare.Token
		n := asked["Bearer "+b.opt.Cloudflare.Token]
		if look := a.mustLook(t, false); !look.Checked.Equal(b.now) || asked["Bearer "+b.opt.Cloudflare.Token] != n {
			t.Errorf("429 %v: looked again, though another worker just had with that token: %+v", c429, look)
		}
	}
}

// With pseudonymized addresses the error, which is logged and kept, names
// no address of the list's; nor does one kept from before.
func TestPusherNoAddress(t *testing.T) {
	_, c, l := newFake(t, cfItem{ID: "x", IP: "9.9.9.9", Comment: "office"})
	shared := &memShared{}
	if look := newWorker(c, l, shared).mustLook(t, false); !strings.Contains(look.Error, "9.9.9.9") {
		t.Fatalf("%+v", look)
	}
	w := newWorker(c, l, shared)
	w.opt.NoAddress = true
	w.now = t0.Add(time.Minute)
	if look := w.mustLook(t, false); !strings.Contains(look.Error, "tempeh did not make: give") || strings.Contains(look.Error+w.log.String(), "9.9.9.9") {
		t.Fatalf("%+v\n%s", look, w.log)
	}
}

// Run looks by itself, and not while edge_push is off.
func TestPusherRun(t *testing.T) {
	f, c, l := newFake(t, mine(1, "8.8.8.8"))
	read := make(chan struct{}, 100)
	f.answer = func(http.ResponseWriter, *http.Request) bool { read <- struct{}{}; return false }
	run := func(w *worker, wait func()) {
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() { w.Run(ctx); close(done) }()
		wait()
		cancel()
		select {
		case <-done:
		case <-time.After(time.Minute):
			t.Fatal("Run does not end")
		}
	}
	run(newWorker(c, l, nil), func() {
		select {
		case <-read:
		case <-time.After(time.Minute):
			t.Fatal("never looked")
		}
	})
	for len(read) > 0 {
		<-read
	}
	off := newWorker(c, l, nil)
	off.opt.Mode = ModeOff
	run(off, func() { time.Sleep(20 * time.Millisecond) })
	if len(read) > 0 {
		t.Fatal("looked while off")
	}
}

// Cut off as tempeh stops, a look says nothing about the list.
func TestPusherStopped(t *testing.T) {
	f, c, l := newFake(t, mine(1, "8.8.8.8"))
	w := newWorker(c, l, &memShared{})
	w.mustLook(t, false)
	ctx, cancel := context.WithCancel(context.Background())
	f.answer = func(http.ResponseWriter, *http.Request) bool {
		cancel()
		time.Sleep(50 * time.Millisecond)
		return true
	}
	if err := w.Look(ctx, true); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if look := w.Report(false).Look; look.Error != "" {
		t.Fatalf("%+v", look)
	}
}

// The plan is kept for a moment, but not past a change of the bans or the
// settings.
func TestPusherPlan(t *testing.T) {
	_, c, l := newFake(t)
	w := newWorker(c, l, nil)
	want := func(total, reads int) {
		t.Helper()
		if r := w.Report(false); r.Total != total || w.bans.read != reads || r.Entries != nil {
			t.Fatalf("%d entries after %d reads of the bans, want %d after %d", r.Total, w.bans.read, total, reads)
		}
	}
	want(2, 1)
	want(2, 1)
	w.bans.list, w.bans.gen = w.bans.list[:1], 1
	want(1, 2)
	w.opt.Rules.Protected = []netip.Prefix{netip.MustParsePrefix("8.8.8.0/24")}
	want(0, 3)
	w.opt.Rules.Protected = nil
	want(1, 4)
	w.from = []netip.Prefix{netip.MustParsePrefix("8.8.8.8/32")}
	want(1, 4)
	w.now = w.now.Add(planFor)
	want(0, 5)
	if r := w.Report(true); r.Held[WhySignedIn] != 1 || len(r.HeldBans) != 1 || r.HeldBans[0].Value != "8.8.8.8" {
		t.Fatalf("%+v", r)
	}
	// What a CDN added to its ranges since is known only at run time.
	w.from, w.cdn = nil, []netip.Prefix{netip.MustParsePrefix("8.8.8.0/24")}
	w.now = w.now.Add(planFor)
	want(0, 6)
	if r := w.Report(false); r.Held[WhyProtected] != 1 {
		t.Fatalf("%+v", r)
	}
}

func TestPusherMetrics(t *testing.T) {
	f, c, l := newFake(t)
	w := newWorker(c, l, nil)
	w.from = []netip.Prefix{netip.MustParsePrefix("8.8.8.8/32")}
	var out bytes.Buffer
	w.WriteMetrics(&out)
	for _, want := range []string{"\ntempeh_edge_push_entries 1\n", `tempeh_edge_push_held{reason="signed_in"} 1`, `tempeh_edge_push_held{reason="full"} 0`} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("no %s in\n%s", want, &out)
		}
	}
	if strings.Contains(out.String(), "list_ok") {
		t.Fatal("says how the list is before a look")
	}
	for kind, ok := range map[string]int{"asn": 0, "ip": 1} {
		f.kind = kind
		w.mustLook(t, true)
		out.Reset()
		if w.WriteMetrics(&out); !strings.Contains(out.String(), fmt.Sprintf("\ntempeh_edge_push_list_ok %d\n", ok)) {
			t.Fatalf("%s: %s", kind, &out)
		}
	}
}
