package edgepush

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/0x3e4/tempeh/internal/notify"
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
	leader *link
	saves  int
}

// link is a worker's way to what they share; it may be down.
type link struct {
	*memShared
	down error
	ends time.Duration // how long the lead counts; 0: a minute
}

func (m *memShared) link() *link { return &link{memShared: m} }

func (l *link) Load(context.Context) ([]byte, error) { return l.data, l.down }
func (l *link) Save(_ context.Context, d []byte) error {
	if l.down != nil {
		return l.down
	}
	l.saves++
	l.data = bytes.Clone(d)
	return nil
}

func (l *link) Lead(context.Context) (time.Time, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	switch {
	case l.down != nil:
		return time.Time{}, l.down
	case l.leader != nil && l.leader != l:
		return time.Time{}, nil
	}
	l.leader = l
	return time.Now().Add(cmp.Or(l.ends, time.Minute)), nil
}

func (l *link) Free(context.Context) (bool, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.leader == nil, l.down
}

func (l *link) Yield() {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.leader == l {
		l.leader = nil
	}
}

type worker struct {
	*Pusher
	bans *fakeBans
	log  *bytes.Buffer
	now  time.Time
	opt  Options
	from []netip.Prefix
	cdn  []netip.Prefix // Protected
	told []notify.Event
	keys []string
}

func newWorker(t *testing.T, c *Client, l Cloudflare, shared Shared) *worker {
	t.Helper()
	file := filepath.Join(t.TempDir(), "edge-push-lists.json")
	if err := os.WriteFile(file, []byte(`{"id `+testID+`":{"at":"2026-12-22T10:00:00Z"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	lists, err := state.NewEdgeLists(file)
	if err != nil {
		t.Fatal(err)
	}
	w := &worker{bans: &fakeBans{list: []state.Ban{ban(1, "8.8.8.8", "", time.Hour), ban(2, "8.8.4.4", "", time.Hour)}}, log: &bytes.Buffer{}, now: t0,
		opt: Options{Mode: ModeDryRun, Cloudflare: l, Resync: 15 * time.Minute, Rules: rules(), MaxAdds: 5000}}
	w.Pusher = &Pusher{Options: func() *Options { o := w.opt; return &o }, Protected: func() []netip.Prefix { return w.cdn },
		SignedIn: func() []netip.Prefix { return w.from }, Bans: w.bans, Lists: lists, Shared: shared, Client: c, Node: "a",
		Log: slog.New(slog.NewTextHandler(w.log, nil)), Now: func() time.Time { return w.now },
		Tell: func(key string, ev notify.Event) { w.keys = append(w.keys, key); w.told = append(w.told, ev) },
		Rest: func(ctx context.Context, d time.Duration) error { w.now = w.now.Add(d); return ctx.Err() }}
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
	w := newWorker(t, c, l, nil)
	for _, mode := range []string{"", ModeOff} {
		w.opt.Mode = mode
		if err := w.Look(context.Background(), true); !errors.Is(err, ErrOff) || f.reads != 0 || w.bans.read != 0 {
			t.Fatalf("%q: %v, %d reads", mode, err, f.reads)
		}
	}
}

// What of a CDN is not proven is said while it holds bans back.
func TestPusherUnproven(t *testing.T) {
	_, c, l := newFake(t)
	w := newWorker(t, c, l, nil)
	w.bans.list = append(w.bans.list, ban(3, "9.9.9.9", state.OffenderReason, time.Hour))
	var since time.Time
	var unproven []string
	w.Proven = func() (time.Time, []string) { return since, unproven }
	want := func(total, held int, names ...string) {
		t.Helper()
		w.now = w.now.Add(planFor) // the plan is kept for so long
		if r := w.Report(false); r.Total != total || r.Held[WhyUnproven] != held || !slices.Equal(r.Unproven, names) {
			t.Fatalf("%d for the list, %v held back, unproven %q; want %d, %d, %q", r.Total, r.Held, r.Unproven, total, held, names)
		}
	}
	want(3, 0)
	unproven = []string{"cloudflare"}
	want(2, 1, "cloudflare")
	since, unproven = t0.Add(time.Minute), nil // now it is; that ban is older
	want(2, 1)
	since = t0.Add(-time.Hour)
	want(3, 0)
	// Only a person's bans are wanted anyway: nothing to say.
	unproven, w.opt.Rules.Sources = []string{"cloudflare"}, []string{state.FromPerson}
	want(2, 0)
	w.opt.Mode = ModeOff
	want(0, 0)
}

func TestPusherLook(t *testing.T) {
	f, c, l := newFake(t, mine(1, "8.8.8.8"))
	w := newWorker(t, c, l, nil)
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
	// A new token is tried when a look is due, or asked for.
	w.opt.Cloudflare.Token = strings.Replace(testToken, "a", "b", 1)
	if look := w.mustLook(t, true); !strings.Contains(look.Error, "Account Filter Lists: Read") || !look.Next.Equal(w.now.Add(5*time.Minute)) || !look.Since.Equal(w.now) {
		t.Fatalf("%+v", look)
	}
	// What was seen of another list says nothing.
	w.opt.Cloudflare.List = strings.Repeat("1", 32)
	if r := w.Report(false); r.Look != nil {
		t.Fatalf("another list's: %+v", r.Look)
	}
}

// A dry run says how far the list is from what it is to be, and what mode: on
// would refuse.
func TestPusherDryRun(t *testing.T) {
	f, c, l := newFake(t, mine(1, "8.8.8.8"), mine(3, "9.9.9.9"))
	w := newWorker(t, c, l, nil)
	w.bans.list = append(w.bans.list, ban(4, "1.1.1.1", "", 30*time.Minute))
	w.now = t0.Add(26 * time.Minute)
	if look := w.mustLook(t, true); look.Error != "" || look.Entries != 2 || look.Add != 1 || look.Remove != 1 {
		t.Fatalf("%+v", look)
	}
	w.now = w.now.Add(askAgain)
	for text, about := range map[string]string{"changed once a day": "instead of crowdsec", "2 entries of another tempeh's, 1 of them of bans that are over": ""} {
		if f.about = about; about == "" {
			f.items = append(f.items, cfItem{ID: "x", IP: "9.9.9.1", Comment: Mark{Of: "ffffffff", Ban: "0123456789ab"}.String()},
				cfItem{ID: "y", IP: "9.9.9.2", Comment: Mark{Of: "ffffffff", Ban: "0123456789ab", Until: t0}.String()})
		}
		look := w.mustLook(t, true)
		if about == "" && !strings.Contains(look.Error, text) || about != "" && !strings.Contains(look.Error, "once a day") {
			t.Fatalf("%+v, want %q", look, text)
		}
		f.about, f.items = "", f.items[:2]
		w.now = w.now.Add(askAgain)
	}
	if len(f.changes()) > 0 || len(w.Lists.Lists()) > 0 {
		t.Fatal("a dry run wrote")
	}
}

// What is wrong is said once, and once again after it was right.
func TestPusherErrors(t *testing.T) {
	f, c, l := newFake(t, mine(1, "8.8.8.8"), cfItem{ID: "x", IP: "9.9.9.9", Comment: "office"})
	w := newWorker(t, c, l, new(memShared).link())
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
	step(1, "holds entries tempeh did not make: give")
	if look := w.Report(false).Look; look.Example != "9.9.9.9" || !strings.Contains(w.log.String(), "example=9.9.9.9") {
		t.Fatalf("%+v\n%s", look, w.log)
	}
	step(1, "tempeh did not make")
	if got := w.now.Sub(t0); got != 10*time.Minute {
		t.Fatalf("looked again after %v, want 5m each", got)
	}
	f.items = f.items[:1]
	step(1, "")
	f.items = append(f.items, cfItem{ID: "x", IP: "9.9.9.9"})
	step(2, "tempeh did not make")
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
	a, b := newWorker(t, c, l, shared.link()), newWorker(t, c, l, shared.link())
	b.Node = "b"
	a.mustLook(t, false)
	if look := b.mustLook(t, false); f.reads != 1 || look == nil || look.Node != "a" || look.Entries != 1 {
		t.Fatalf("%d reads, %+v", f.reads, look)
	}
	// Asked for, each looks for itself, and the other learns of it.
	a.now, b.now = t0.Add(time.Minute), t0.Add(time.Minute)
	if look := b.mustLook(t, true); f.reads != 2 || look.Node != "b" {
		t.Fatalf("%d reads, %+v", f.reads, look)
	}
	if look := a.mustLook(t, false); f.reads != 2 || look.Node != "b" {
		t.Fatalf("%d reads, %+v", f.reads, look)
	}
	// A worker whose clock is an hour ahead stops nobody who asks.
	a.now = b.now.Add(time.Hour)
	a.mustLook(t, true)
	n := f.reads
	if b.mustLook(t, true); f.reads != n+1 {
		t.Fatal("asked for, and not looked, for a look from the future")
	}
}

// One of the workers says that the list cannot be used, once, whichever
// look at it finds so; and again after another saw it right.
func TestPusherSharedErrors(t *testing.T) {
	f, c, l := newFake(t, mine(1, "8.8.8.8"))
	shared := &memShared{}
	a, b := newWorker(t, c, l, shared.link()), newWorker(t, c, l, shared.link())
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
	late := newWorker(t, c, l, shared.link())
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
	late = newWorker(t, c, l, shared.link())
	late.now = now.Add(6 * time.Minute)
	if look := late.mustLook(t, false); look.Error != "" || !look.Checked.Equal(late.now) || strings.Contains(late.log.String(), "cannot be used") {
		t.Fatalf("%+v\n%s", look, late.log)
	}
}

// Cut off from what the workers share, one says so once, and goes on looking
// for itself.
func TestPusherCutOff(t *testing.T) {
	f, c, l := newFake(t, mine(1, "8.8.8.8"))
	link := new(memShared).link()
	a := newWorker(t, c, l, link)
	for i := range 2 {
		for port := range 3 { // each time from another one
			link.down = fmt.Errorf("read tcp 192.0.2.1:%d->192.0.2.2:6379: i/o timeout", 40000+port)
			a.now = a.now.Add(16 * time.Minute)
			if look := a.mustLook(t, false); !look.Checked.Equal(a.now) {
				t.Fatalf("%+v", look)
			}
		}
		if n := strings.Count(a.log.String(), "do not learn"); n != i+1 {
			t.Fatalf("said %d times, want %d:\n%s", n, i+1, a.log)
		}
		link.down = nil
		a.now = a.now.Add(16 * time.Minute)
		a.mustLook(t, false)
	}
	if f.reads != 8 {
		t.Fatal(f.reads)
	}
}

// A token that is not good for the list is the worker's own matter: another
// one's look stays what the others know.
func TestPusherSharedTokens(t *testing.T) {
	_, c, l := newFake(t, mine(1, "8.8.8.8"))
	shared := &memShared{}
	a, b := newWorker(t, c, l, shared.link()), newWorker(t, c, l, shared.link())
	b.opt.Cloudflare.Token = strings.Repeat("b", 40)
	b.mustLook(t, false)
	if look := b.Report(false).Look; !strings.Contains(look.Error, "may not read this list") {
		t.Fatalf("%+v", look)
	}
	if look := a.mustLook(t, false); look.Error != "" || strings.Contains(a.log.String(), "cannot be used") {
		t.Fatalf("%+v\n%s", look, a.log)
	}
	if look := b.mustLook(t, false); look.Error != "" || !look.Checked.Equal(a.now) {
		t.Fatalf("%+v", look)
	}
}

// With pseudonymized addresses the error, which is logged and kept, names
// no address of the list's; nor does one kept from before.
func TestPusherNoAddress(t *testing.T) {
	_, c, l := newFake(t, cfItem{ID: "x", IP: "9.9.9.9", Comment: "office"})
	shared := &memShared{}
	open := newWorker(t, c, l, shared.link())
	if look := open.mustLook(t, false); look.Example != "9.9.9.9" || strings.Contains(look.Error, "9.9.9.9") {
		t.Fatalf("%+v", look)
	}
	w := newWorker(t, c, l, shared.link())
	w.opt.NoAddress = true
	for _, after := range []time.Duration{time.Minute, retryAfter} { // the other's look, and one of its own
		w.now = t0.Add(after)
		if look := w.mustLook(t, false); !strings.Contains(look.Error, "tempeh did not make: give") || strings.Contains(fmt.Sprint(look, w.log), "9.9.9.9") {
			t.Fatalf("%+v\n%s", look, w.log)
		}
	}
	if strings.Contains(string(shared.data), "9.9.9.9") {
		t.Fatalf("%s", shared.data)
	}
	// Set on a worker that has seen it.
	open.opt.NoAddress = true
	if look := open.Report(false).Look; look == nil || look.Example != "" {
		t.Fatalf("%+v", look)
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
	run(newWorker(t, c, l, nil), func() {
		select {
		case <-read:
		case <-time.After(time.Minute):
			t.Fatal("never looked")
		}
	})
	for len(read) > 0 {
		<-read
	}
	off := newWorker(t, c, l, nil)
	off.opt.Mode = ModeOff
	run(off, func() { time.Sleep(20 * time.Millisecond) })
	if len(read) > 0 {
		t.Fatal("looked while off")
	}
}

// Cut off as tempeh stops, a look says nothing about the list.
func TestPusherStopped(t *testing.T) {
	f, c, l := newFake(t, mine(1, "8.8.8.8"))
	w := newWorker(t, c, l, new(memShared).link())
	w.mustLook(t, false)
	w.now = w.now.Add(askAgain)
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
	w := newWorker(t, c, l, nil)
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
	w := newWorker(t, c, l, nil)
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
		w.now = w.now.Add(askAgain)
		w.mustLook(t, true)
		out.Reset()
		if w.WriteMetrics(&out); !strings.Contains(out.String(), fmt.Sprintf("\ntempeh_edge_push_list_ok %d\n", ok)) {
			t.Fatalf("%s: %s", kind, &out)
		}
	}
}
