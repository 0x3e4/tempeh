package edgepush

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/0x3e4/tempeh/internal/state"
)

// twoLists are two of one account: bad answers for the list by its id with
// that status.
func twoLists(t *testing.T) (first, second *fakeCloudflare, c *Client, l List, bad map[string]int) {
	first, c, l = newFake(t)
	second, _, _ = newFake(t)
	second.list = strings.Repeat("2", 32)
	bad = map[string]int{}
	first.answer = func(w http.ResponseWriter, r *http.Request) bool {
		for list, code := range bad {
			if strings.Contains(r.URL.Path, list) {
				w.WriteHeader(code)
				io.WriteString(w, `{"success":false,"errors":[{"code":1,"message":"x"}]}`)
				return true
			}
		}
		if strings.Contains(r.URL.Path, second.list) || strings.Contains(r.URL.Path, "bulk_operations") && len(second.ops) > 0 {
			second.Config.Handler.ServeHTTP(w, r)
			return true
		}
		return false
	}
	return first, second, c, l, bad
}

// titles are those of what a person was told.
func (w *worker) titles() string {
	var out []string
	for _, ev := range w.told {
		out = append(out, ev.Title)
	}
	return strings.Join(out, "; ")
}

// until lets the workers go on until ok, and says how long that took.
func until(t *testing.T, limit time.Duration, ok func() bool, ws ...*worker) time.Duration {
	t.Helper()
	start := ws[0].now
	for !ok() {
		if ws[0].now.Sub(start) > limit {
			t.Fatalf("not within %v\n%s", limit, ws[0].log)
		}
		run(tick, ws...)
	}
	return ws[0].now.Sub(start)
}

// A list that cannot be read does not keep another one from being kept.
func TestKeepOneListFails(t *testing.T) {
	forever := func(ns ...int) (out []state.Ban) {
		for _, n := range ns {
			out = append(out, ban(n, fmt.Sprintf("8.8.8.%d", n), "", 0))
		}
		return out
	}
	t.Run("the old one", func(t *testing.T) {
		_, second, c, l, bad := twoLists(t)
		w := keeping(t, c, l, new(memShared).link())
		w.set(forever(1, 2)...)
		run(3*time.Minute, w)
		bad[testList] = 500
		w.opt.List.ID = second.list
		run(10*time.Minute, w)
		wantOn(t, second, w, "8.8.8.1", "8.8.8.2")
		w.set(forever(1, 3)...)
		run(3*time.Minute, w)
		wantOn(t, second, w, "8.8.8.1", "8.8.8.3")
		run(time.Hour, w)
		if !strings.Contains(w.titles(), "still refused") {
			t.Fatalf("told %q", w.titles())
		}
	})
	t.Run("the new one", func(t *testing.T) {
		first, second, c, l, bad := twoLists(t)
		w := keeping(t, c, l, new(memShared).link())
		w.set(forever(1, 2)...)
		run(3*time.Minute, w)
		bad[second.list] = 404
		w.opt.List.ID = second.list
		run(3*time.Minute, w)
		wantOn(t, first, w)
	})
}

// With none that can be read the lead goes to a worker that may be better off.
func TestKeepBlind(t *testing.T) {
	f, c, l := newFake(t)
	shared := &memShared{}
	a, b := keeping(t, c, l, shared.link()), keeping(t, c, l, shared.link())
	b.Node, b.Lists = "b", a.Lists
	run(3*time.Minute, a, b)
	a.opt.List.Token = "other_" + strings.Repeat("a", 40)
	a.set(ban(1, "8.8.8.8", "", 0))
	b.set(ban(1, "8.8.8.8", "", 0))
	run(5*time.Minute, a, b)
	if shared.leader != b.Shared {
		t.Fatalf("%s", a.log)
	}
	wantOn(t, f, b, "8.8.8.8")
	// Set right, it need not wait for its rest to end.
	b.yield()
	b.Ready = func() bool { return false }
	run(tick, a, b)
	if a.keeper.leads.Load() {
		t.Fatal("a does not rest")
	}
	a.opt.List.Token = testToken
	run(tick, a, b)
	if !a.keeper.leads.Load() {
		t.Fatal("a rests on")
	}
}

// Of a list that is never read to its end nothing is known for certain, but
// what is seen on it and is to go does go.
func TestKeepPartial(t *testing.T) {
	f, c, l := newFake(t)
	w := keeping(t, c, l, new(memShared).link())
	w.opt.Rules.MaxEntries = 5000
	var bans []state.Ban
	for i := range 600 {
		bans = append(bans, ban(i, fmt.Sprintf("1.1.%d.%d", i>>8, i&255), "", 0))
	}
	w.set(bans...)
	run(3*time.Minute, w)
	wantChanges(t, f, w, "POST 600")
	f.answer = func(w http.ResponseWriter, r *http.Request) bool {
		if r.Method == "GET" && r.URL.Query().Get("cursor") != "" {
			w.WriteHeader(500)
			return true
		}
		return false
	}
	run(20*time.Minute, w)
	lifted := f.on()[:0]
	for _, it := range f.items[:10] {
		lifted = append(lifted, it.IP)
	}
	w.set(append(slices.DeleteFunc(bans, func(b state.Ban) bool { return slices.Contains(lifted, b.Value) }), ban(700, "9.9.9.9", "", 0))...)
	f.reads = 0
	run(12*time.Minute, w)
	wantChanges(t, f, w, "DELETE 10")
	if f.reads > 4 { // its first page, every five minutes
		t.Fatalf("read %d times", f.reads)
	}
	o := w.options()
	if w.keeper.lists[testList].again = true; !ahead(w.keeper.lists[testList].hold, w.now) || w.isDue(o, target{List: o.List, keep: true}) {
		t.Fatal("read again before the time a failed look asks for")
	}
	if !w.keeper.leads.Load() {
		t.Fatal("gave the lead up, and with it the settling began anew")
	}
}

// Set right, a clock that was days ahead holds nothing up.
func TestKeepClockSetRight(t *testing.T) {
	f, c, l := newFake(t)
	w := keeping(t, c, l, new(memShared).link())
	w.now = t0.Add(48 * time.Hour)
	w.begin()
	w.set(ban(1, "8.8.8.8", "", 0), ban(2, "8.8.4.4", "", 0))
	run(3*time.Minute, w)
	f.refusing(429, codeThrottled, "DELETE")
	w.set(ban(1, "8.8.8.8", "", 0))
	run(time.Hour, w)
	if !strings.Contains(w.titles(), "still refused") {
		t.Fatalf("told %q", w.titles())
	}
	w.now = t0
	w.set(ban(1, "8.8.8.8", "", 0))
	run(tick, w)
	if k := &w.keeper; k.since.After(w.now) || k.refusedAt.After(w.now) || k.toldOver.After(w.now) || k.removals.Next.Sub(w.now) > maxRetry || w.begun.After(w.now) {
		t.Fatalf("%+v", k)
	}
	f.answer = nil
	run(3*time.Minute, w)
	wantOn(t, f, w, "8.8.8.8")
	// And nobody misses the one that keeps it a day later.
	w.Ready = func() bool { return false }
	run(time.Hour, w)
	if !strings.Contains(w.titles(), "No worker") {
		t.Fatalf("told %q", w.titles())
	}
	// Nor if the last look was planned by the wrong clock.
	_, c, l = newFake(t)
	w = keeping(t, c, l, new(memShared).link())
	w.now = t0.Add(48 * time.Hour)
	w.begin()
	run(3*time.Minute, w)
	w.now, w.Ready = t0, func() bool { return false }
	run(tellMissed+2*time.Minute, w)
	if !strings.Contains(w.titles(), "No worker") {
		t.Fatalf("told %q", w.titles())
	}
}

// While a change waits for the look that shows it, nobody is told of it: but
// not for ever, as when no look comes about.
func TestKeepUnseenRemoval(t *testing.T) {
	f, c, l := newFake(t)
	w := keeping(t, c, l, nil)
	w.set(ban(1, "8.8.8.8", "", time.Hour), ban(2, "8.8.4.4", "", 0), ban(3, "9.9.9.9", "", 0))
	run(5*time.Minute, w)
	w.set(ban(1, "8.8.8.8", "", time.Hour), ban(3, "9.9.9.9", "", 0))
	until(t, 5*time.Minute, func() bool { return len(f.on()) == 2 }, w)
	f.answer = func(w http.ResponseWriter, r *http.Request) bool {
		w.WriteHeader(429)
		io.WriteString(w, `{"success":false,"errors":[{"code":971,"message":"x"}]}`)
		return true
	}
	w.now = t0.Add(time.Hour)
	w.set(ban(3, "9.9.9.9", "", 0))
	run(tellOverdue+overdueAfter+time.Minute, w)
	if !strings.Contains(w.titles(), "1 visitor is still refused") {
		t.Fatalf("told %q", w.titles())
	}
}

// The account in the settings is wrong for a while: the list is known again
// afterwards, and emptied once edge_push is off.
func TestKeepAccountBack(t *testing.T) {
	f, c, l := newFake(t)
	w := keeping(t, c, l, new(memShared).link())
	w.set(ban(1, "8.8.8.8", "", 0), ban(2, "8.8.4.4", "", 0))
	run(3*time.Minute, w)
	w.opt.List.Account = strings.Repeat("9", 32)
	run(3*time.Minute, w)
	if len(w.Lists.Lists()) > 0 {
		t.Fatal("not forgotten")
	}
	w.opt.List.Account = testAccount
	run(10*time.Minute, w)
	wantChanges(t, f, w, "POST 2")
	if got := w.Lists.Lists(); len(got) != 1 || got[0].List != testList {
		t.Fatalf("%v\n%s", got, w.log)
	}
	w.opt.Mode = ModeOff
	run(5*time.Minute, w)
	wantOn(t, f, w)
}

// Looks do not put off what is to go: with a list that is looked at every few
// minutes, as it has an entry of someone else's, bans still get off it in time.
func TestKeepLooksDelayNothing(t *testing.T) {
	f, c, l := newFake(t)
	w := keeping(t, c, l, nil)
	w.opt.Rules.MaxEntries = 5000
	var bans []state.Ban
	for i := range 120 { // one a minute ends
		b := ban(i, fmt.Sprintf("1.1.%d.%d", i>>8, i&255), "", 0)
		b.Created, b.Expires = t0, t0.Add(time.Duration(30+i)*time.Minute)
		bans = append(bans, b)
	}
	w.set(bans...)
	run(20*time.Minute, w)
	f.items = append(f.items, cfItem{ID: "x", IP: "9.9.9.9", Comment: "our office"})
	f.answer = func(_ http.ResponseWriter, r *http.Request) bool {
		if r.Method == "GET" {
			w.now = w.now.Add(time.Duration(f.reads%3) * time.Second)
		}
		return false
	}
	for w.now.Before(t0.Add(3 * time.Hour)) {
		run(tick, w)
		w.set(slices.DeleteFunc(slices.Clone(bans), func(b state.Ban) bool { return !b.Expires.After(w.now) })...)
		on := f.on()
		for _, b := range bans {
			if late := w.now.Sub(b.Expires); late > paceBusy+paceMin && slices.Contains(on, b.Value) {
				t.Fatalf("%s is still on the list %v after its end", b.Value, late)
			}
		}
	}
}

// Workers whose settings name two lists do not take each other's look for
// theirs, nor look again and again as each finds the other's.
func TestKeepTwoListsNamed(t *testing.T) {
	for _, modes := range [][2]string{{ModeDryRun, ModeDryRun}, {ModeOn, ModeDryRun}} {
		first, second, c, l, _ := twoLists(t)
		shared := &memShared{}
		a, b := keeping(t, c, l, shared.link()), keeping(t, c, l, shared.link())
		b.Node, b.Lists = "b", a.Lists
		a.opt.Mode, b.opt.Mode = modes[0], modes[1]
		b.opt.List.ID = second.list
		run(time.Hour, a, b)
		if first.reads > 8 || second.reads > 6 || strings.Count(b.log.String(), "\n") > 2 {
			t.Errorf("%v: read %d and %d times in an hour\n%s", modes, first.reads, second.reads, b.log)
		}
		if ra, rb := a.Report(false).Look, b.Report(false).Look; ra == nil || rb == nil || ra.ID != testList || rb.ID != second.list {
			t.Errorf("%v: %+v %+v", modes, ra, rb)
		}
		var rec record
		if err := json.Unmarshal(shared.data, &rec); err != nil || rec.ID != testList {
			t.Errorf("%v: the look at the first list was pushed out: %s", modes, shared.data)
		}
	}
	// That the one that leads has another list stays known when this worker
	// looks at its own.
	_, second, c, l, _ := twoLists(t)
	with := &memShared{}
	lead, off := keeping(t, c, l, with.link()), keeping(t, c, l, with.link())
	off.Node, off.Lists = "b", lead.Lists
	off.opt.List.ID = second.list
	run(3*time.Minute, lead, off)
	if off.mustLook(t, true); !off.Report(false).Differs {
		t.Error("not said that the settings differ")
	}
	// Another setting for addresses is no other list.
	f, c, l := newFake(t)
	shared := &memShared{}
	a, b := keeping(t, c, l, shared.link()), keeping(t, c, l, shared.link())
	b.Node, b.Lists = "b", a.Lists
	b.opt.NoAddress = true
	run(time.Hour, a, b)
	if len(a.told)+len(b.told) > 0 || b.Report(false).Look == nil || f.reads > 8 {
		t.Fatalf("read %d times, told %q", f.reads, b.titles())
	}
}

// Redis is away and a look fails: the worker that led goes on all the same, as
// none could take over.
func TestKeepCutOffAndFailing(t *testing.T) {
	f, c, l := newFake(t)
	link := new(memShared).link()
	w := keeping(t, c, l, link)
	run(3*time.Minute, w)
	link.down = errors.New("Redis is away")
	w.keeper.until = time.Now().Add(-time.Second)
	bad := true
	f.answer = func(w http.ResponseWriter, _ *http.Request) bool {
		if bad {
			w.WriteHeader(502)
		}
		return bad
	}
	run(16*time.Minute, w)
	bad = false
	w.now = t0.Add(61 * time.Minute)
	w.set()
	run(retryAfter+2*time.Minute, w)
	wantOn(t, f, w)
}

// A worker that led long ago goes by what the one after it saw.
func TestKeepOldMemory(t *testing.T) {
	f, c, l := newFake(t)
	shared := &memShared{}
	a, b := keeping(t, c, l, shared.link()), keeping(t, c, l, shared.link())
	b.Node, b.Lists = "b", a.Lists
	run(3*time.Minute, a, b)
	a.yield()
	a.keeper.again = a.now.Add(10 * time.Minute)
	b.now = a.now
	a.set()
	b.set()
	run(8*time.Minute, a, b)
	wantOn(t, f, b)
	run(time.Hour, b)
	a.now = b.now
	f.answer = func(w http.ResponseWriter, _ *http.Request) bool { w.WriteHeader(502); return true }
	b.yield()
	b.Ready = func() bool { return false }
	run(30*time.Minute, a)
	if look := a.Report(false).Look; !a.keeper.leads.Load() && a.keeper.again.IsZero() || look.Overdue > 0 || look.Remove > 0 || len(a.told) > 0 {
		t.Fatalf("%+v, told %q", look, a.titles())
	}
}

// A worker that was out of touch does not know what another did meanwhile: it
// looks at once when it leads again.
func TestKeepBackInTouch(t *testing.T) {
	f, c, l := newFake(t)
	shared := &memShared{}
	la := shared.link()
	a, b := keeping(t, c, l, la), keeping(t, c, l, shared.link())
	b.Node, b.Lists = "b", a.Lists
	a.opt.Resync, b.opt.Resync = time.Hour, time.Hour
	a.set(ban(1, "8.8.8.8", "", 0))
	b.set(ban(1, "8.8.8.8", "", 0))
	run(3*time.Minute, a, b)
	la.down = errors.New("a cannot reach Redis")
	a.keeper.until = time.Now().Add(-time.Second)
	shared.leader = nil // its lease runs out
	b.set(ban(1, "8.8.8.8", "", 0), ban(3, "9.9.9.9", "", 0))
	run(4*time.Minute, a, b)
	wantOn(t, f, b, "8.8.8.8", "9.9.9.9")
	b.yield() // and is gone, with the ban lifted
	la.down = nil
	if took := until(t, 5*time.Minute, func() bool { return len(f.on()) == 1 }, a); took > 3*time.Minute {
		t.Fatalf("took %v", took)
	}
	// What the other had come to know counts, such as how long to wait.
	la.down = errors.New("a cannot reach Redis")
	a.keeper.until = time.Now().Add(-time.Second)
	shared.leader = nil
	b.now = a.now
	b.set()
	tries := f.refusing(429, codeThrottled, "DELETE")
	until(t, 2*time.Hour, func() bool { return len(*tries) == 4 }, b) // the next is an hour off
	b.yield()
	la.down = nil
	a.now = b.now
	a.set()
	run(50*time.Minute, a)
	if len(*tries) != 4 || a.Report(false).Removals.Error == "" {
		t.Fatalf("%d tries, %+v", len(*tries), a.Report(false).Removals)
	}
}

// A long list takes longer to read than the lead lasts: it is renewed page by
// page, and the reading ends if another worker has it.
func TestKeepLongRead(t *testing.T) {
	f, c, l := newFake(t)
	for i := range 1200 {
		it := mine(i, fmt.Sprintf("1.1.%d.%d", i>>8, i&255))
		it.Comment = Mark{Of: testID, Ban: "0123456789ab", Until: t0.Add(-time.Hour)}.String()
		f.items = append(f.items, it)
	}
	shared := &memShared{}
	link := shared.link()
	link.ends = settle - time.Second
	w := keeping(t, c, l, link)
	w.set()
	other := shared.link()
	f.answer = func(_ http.ResponseWriter, r *http.Request) bool {
		if r.URL.Query().Get("cursor") != "" {
			shared.leader = other
		}
		return false
	}
	run(tick, w)
	wantChanges(t, f, w)
	if shared.saves > 0 {
		t.Fatalf("writes over what the other knows: %s", shared.data)
	}
	if f.reads != 2 || w.keeper.leads.Load() || strings.Contains(w.log.String(), "WARN") {
		t.Fatalf("read %d pages\n%s", f.reads, w.log)
	}
	f.answer, shared.leader = nil, nil
	run(2*time.Minute, w)
	wantOn(t, f, w)
	// Out of reach, the others are not asked at every page.
	f.items = nil
	for i := range 1200 {
		f.items = append(f.items, mine(i, fmt.Sprintf("1.1.%d.%d", i>>8, i&255)))
	}
	link.down = errors.New("Redis is away")
	w.keeper.until = time.Now().Add(-time.Second)
	asked := 0
	w.Pusher.Shared = counting{link, &asked}
	w.keeper.lists[testList].again = true
	until(t, 3*time.Minute, func() bool { return len(f.changes()) > 0 }, w)
	asked = 0
	each := w.renew(context.Background(), w.options())
	for range 40 {
		if err := each(); err != nil {
			t.Fatal(err)
		}
	}
	if asked != 1 {
		t.Fatalf("asked who leads %d times", asked)
	}
}

type counting struct {
	Shared
	n *int
}

func (c counting) Lead(ctx context.Context) (time.Time, error) { *c.n++; return c.Shared.Lead(ctx) }

// strict saves as Redis does: not for a worker that is told to stop.
type strict struct{ *link }

func (s strict) Save(ctx context.Context, d []byte) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return s.link.Save(ctx, d)
}

// Stopped while Cloudflare carries out a change, a worker leaves word of it.
func TestKeepStopped(t *testing.T) {
	f, c, l := newFake(t)
	shared := &memShared{}
	a, b := keeping(t, c, l, strict{shared.link()}), keeping(t, c, l, strict{shared.link()})
	b.Node, b.Lists = "b", a.Lists
	run(3*time.Minute, a, b)
	f.changes()
	f.slow = 8
	a.set(ban(1, "8.8.8.8", "", 0))
	b.set(ban(1, "8.8.8.8", "", 0))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	a.Rest = func(ctx context.Context, _ time.Duration) error { cancel(); return ctx.Err() }
	for ctx.Err() == nil {
		a.step(ctx)
		a.now = a.now.Add(tick)
	}
	a.yield()
	wantChanges(t, f, a, "DELETE 1")
	var rec record
	if err := json.Unmarshal(shared.data, &rec); err != nil || rec.Open == nil || rec.Open.Kind != kindRemove {
		t.Fatalf("%s", shared.data)
	}
	b.now = a.now
	run(10*time.Minute, b)
	if r := b.Report(false); r.Removals.Error != "" || strings.Contains(b.log.String(), "was not changed") {
		t.Fatalf("%+v\n%s", r.Removals, b.log)
	}
	wantOn(t, f, b, "8.8.8.8")
}

// A person who asks another worker during a pass is not forgotten.
func TestKeepAskedDuringPass(t *testing.T) {
	f, c, l := newFake(t)
	shared := &memShared{}
	a, b := keeping(t, c, l, shared.link()), keeping(t, c, l, shared.link())
	b.Node, b.Lists = "b", a.Lists
	run(3*time.Minute, a, b)
	tries := f.refusing(429, codeThrottled, "DELETE")
	refuse := f.answer
	a.set(ban(1, "8.8.8.8", "", 0))
	b.set(ban(1, "8.8.8.8", "", 0))
	until(t, 2*time.Hour, func() bool { return len(*tries) == 4 }, a, b) // the next is an hour off
	run(10*time.Minute, a, b)
	asked := false
	f.answer = func(w http.ResponseWriter, r *http.Request) bool {
		if !asked && r.Method == "GET" && strings.HasSuffix(r.URL.Path, "/items") {
			asked = true
			b.now = a.now
			if err := b.Look(context.Background(), true); err != nil {
				t.Error(err)
			}
		}
		return refuse(w, r)
	}
	until(t, 20*time.Minute, func() bool { return asked }, a)
	until(t, 3*time.Minute, func() bool { return len(*tries) == 5 }, a)
}

// Whoever asks in a loop costs Cloudflare's limits little, and what Cloudflare
// put off stays put off.
func TestLookLoop(t *testing.T) {
	f, c, l := newFake(t)
	w := keeping(t, c, l, new(memShared).link())
	n := 0
	f.answer = func(http.ResponseWriter, *http.Request) bool { n++; return false }
	for range 100 { // in 200 s
		if err := w.Look(context.Background(), true); err != nil {
			t.Fatal(err)
		}
		w.step(context.Background())
		w.now = w.now.Add(2 * time.Second)
	}
	if n > 30 {
		t.Fatalf("%d requests in 200 s", n)
	}
	for _, mode := range []string{ModeOn, ModeDryRun} {
		f, c, l := newFake(t)
		w := keeping(t, c, l, new(memShared).link())
		w.opt.Mode = mode
		n := 0
		f.answer = func(w http.ResponseWriter, _ *http.Request) bool {
			n++
			w.Header().Set("Retry-After", "3600")
			w.WriteHeader(429)
			io.WriteString(w, `{"success":false,"errors":[{"code":971,"message":"please wait"}]}`)
			return true
		}
		for range 50 {
			if err := w.Look(context.Background(), true); err != nil {
				t.Fatal(err)
			}
			run(time.Minute, w)
		}
		if n != 1 {
			t.Fatalf("%s: %d requests in 50 minutes, told to wait an hour", mode, n)
		}
	}
}

// The answer to a change is lost, Cloudflare makes it late, and edge_push is
// off by then: the list is looked at once more before it is forgotten.
func TestKeepLateChange(t *testing.T) {
	for _, late := range []time.Duration{30 * time.Second, 4 * time.Minute, emptyFor - time.Minute} {
		f, c, l := newFake(t)
		w := keeping(t, c, l, new(memShared).link())
		var due time.Time
		f.answer = func(rw http.ResponseWriter, r *http.Request) bool {
			if r.Method != "POST" {
				return false
			}
			due = w.now.Add(late)
			rw.WriteHeader(504)
			return true
		}
		until(t, 5*time.Minute, func() bool { return !due.IsZero() }, w)
		w.opt.Mode = ModeOff
		until(t, emptyFor, func() bool { return !w.now.Before(due) }, w)
		f.items = append(f.items, mine(1, "8.8.8.8"))
		until(t, emptyFor+3*time.Minute, func() bool { return len(f.on()) == 0 }, w)
		run(emptyFor-time.Minute, w)
		if len(w.Lists.Lists()) != 1 {
			t.Fatalf("%v: forgotten though a late one had come", late)
		}
		run(4*time.Minute, w)
		if r := w.Report(false); !r.Idle() || len(w.Lists.Lists()) > 0 {
			t.Fatalf("%v: %+v", late, r)
		}
	}
}

// A list that is not read to its end is not taken for empty.
func TestKeepNotEmpty(t *testing.T) {
	f, c, l := newFake(t)
	for i := range 500 {
		f.items = append(f.items, cfItem{ID: fmt.Sprintf("%032x", 5000+i), IP: fmt.Sprintf("1.1.%d.%d", i>>8, i&255), Comment: "our office"})
	}
	f.items = append(f.items, mine(1, "8.8.8.8"))
	w := keeping(t, c, l, nil)
	if err := w.Lists.Keep(state.EdgeList{CDN: Cloudflare, Account: testAccount, List: testList}); err != nil {
		t.Fatal(err)
	}
	w.opt.Mode = ModeOff
	f.answer = func(w http.ResponseWriter, r *http.Request) bool {
		if r.URL.Query().Get("cursor") != "" {
			w.WriteHeader(500)
			return true
		}
		return false
	}
	run(time.Hour, w)
	if len(w.Lists.Lists()) != 1 {
		t.Fatalf("forgotten\n%s", w.log)
	}
	f.answer = nil
	run(emptyFor, w)
	if on := f.on(); slices.Contains(on, "8.8.8.8") || len(on) != 500 {
		t.Fatalf("%d on the list", len(on))
	}
}

// What one worker finds wrong is no word on the list for all while another one
// keeps it; and a look forgets nothing of what is overdue. With edge_push off
// the numbers go on for as long as the list is not empty.
func TestLookBesideKeeper(t *testing.T) {
	f, c, l := newFake(t)
	shared := &memShared{}
	a, b := keeping(t, c, l, shared.link()), keeping(t, c, l, shared.link())
	b.Node, b.Lists = "b", a.Lists
	run(3*time.Minute, a, b)
	f.refusing(429, codeThrottled, "DELETE")
	refuse := f.answer
	a.set()
	b.set()
	run(overdueAfter+2*time.Minute, a, b)
	if look := b.mustLook(t, true); look.Overdue != 2 || look.Oldest.IsZero() {
		t.Fatalf("%+v", look)
	}
	run(2*time.Minute, a, b)
	f.answer = func(w http.ResponseWriter, _ *http.Request) bool { w.WriteHeader(500); return true }
	b.mustLook(t, true)
	var rec record
	if err := json.Unmarshal(shared.data, &rec); err != nil || rec.Error != "" || rec.Asked.IsZero() {
		t.Fatalf("%s", shared.data)
	}
	f.answer = refuse
	for _, w := range []*worker{a, b} {
		w.opt.Mode = ModeOff
	}
	run(3*time.Minute, a, b)
	if r := a.Report(false); r.Removals == nil || r.Removals.Error == "" {
		t.Fatalf("%+v", r)
	}
	var out bytes.Buffer
	a.writes[0][1].Store(7)
	a.WriteMetrics(&out)
	since := int(a.now.Sub(a.Report(false).Old[0].Oldest).Seconds())
	for _, want := range []string{"overdue 2", fmt.Sprintf("overdue_seconds %d", since), `writes_total{op="add",result="taken"} 1`, `writes_total{op="add",result="refused"} 7`, `writes_total{op="remove",result="taken"} 0`} {
		if !strings.Contains(out.String(), "\ntempeh_edge_push_"+want+"\n") {
			t.Errorf("no %q in\n%s", want, &out)
		}
	}
}

// What a person asked for long ago was another worker's to do.
func TestWanted(t *testing.T) {
	_, c, l := newFake(t)
	w := keeping(t, c, l, nil)
	for ago, want := range map[time.Duration]bool{time.Minute: true, -time.Minute: true, overdueAfter + time.Second: false} {
		w.rec.Asked = t0.Add(-ago)
		if _, ok := w.wanted(); ok != want {
			t.Errorf("%v ago: %v", ago, ok)
		}
	}
}

// Naming another list is no reason to say that none is kept, and the metrics
// count a list once that a dry run looks at while it is emptied.
func TestKeepNoFalseAlarm(t *testing.T) {
	_, second, c, l, _ := twoLists(t)
	w := keeping(t, c, l, new(memShared).link())
	w.set(ban(1, "8.8.8.8", "", 0))
	run(3*time.Hour, w)
	w.set(ban(1, "8.8.8.8", "", 0), ban(3, "9.9.9.9", "", 0))
	run(2*tick, w)
	w.opt.List.ID = second.list
	run(10*time.Minute, w)
	if len(w.told) > 0 {
		t.Fatalf("told %q", w.titles())
	}

	f, c, l := newFake(t)
	w = keeping(t, c, l, new(memShared).link())
	run(3*time.Minute, w)
	f.refusing(429, codeThrottled, "DELETE")
	w.opt.Mode = ModeDryRun
	run(20*time.Minute, w)
	var out bytes.Buffer
	w.WriteMetrics(&out)
	if !strings.Contains(out.String(), "\ntempeh_edge_push_listed 2\n") || !strings.Contains(out.String(), `{op="remove"} 2`) {
		t.Fatalf("%s", &out)
	}
}

// How the changes are paced and shared out.
func TestKeepNumbers(t *testing.T) {
	entries := func(n int, until time.Time) (out []cfItem) {
		for i := range n {
			it := mine(i, fmt.Sprintf("1.%d.%d.%d", 1+i>>16, i>>8&255, i&255))
			it.Comment = Mark{Of: testID, Ban: "0123456789ab", Until: until}.String()
			out = append(out, it)
		}
		return out
	}
	t.Run("three requests a pass, then five minutes", func(t *testing.T) {
		f, c, l := newFake(t, entries(3500, t0.Add(-time.Hour))...)
		w := keeping(t, c, l, nil)
		w.set()
		run(tick, w)
		wantChanges(t, f, w, "DELETE 1000", "DELETE 1000", "DELETE 1000")
		if took := until(t, 10*time.Minute, func() bool { return len(f.on()) == 0 }, w); took < paceBusy-tick || took > paceBusy+tick {
			t.Fatalf("the rest went after %v", took)
		}
	})
	t.Run("in batches", func(t *testing.T) {
		f, c, l := newFake(t)
		w := keeping(t, c, l, nil)
		var bans []state.Ban
		for i := range 1500 {
			bans = append(bans, ban(i, fmt.Sprintf("1.1.%d.%d", i>>8, i&255), "", 0))
		}
		w.opt.Rules.MaxEntries = 5000
		w.set(bans...)
		run(settle+tick, w)
		wantChanges(t, f, w, "POST 1000")
	})
	t.Run("lifted before ended", func(t *testing.T) {
		f, c, l := newFake(t)
		w := keeping(t, c, l, nil)
		w.set()
		run(3*time.Minute, w)
		f.items = append(entries(3500, w.now.Add(-time.Hour)), cfItem{ID: strings.Repeat("e", 32), IP: "8.8.8.8", Comment: Mark{Of: testID, Ban: "0123456789ab", Until: t0.Add(10 * time.Hour)}.String()})
		w.keeper.lists[testList].again = true
		run(tick, w)
		if slices.Contains(f.on(), "8.8.8.8") || len(f.on()) != 501 {
			t.Fatalf("%d left, 8.8.8.8 among them", len(f.on()))
		}
		// And it does not wait for the pace of those that ended.
		w.keeper.passes = nil
		f.items = append(f.items, cfItem{ID: strings.Repeat("d", 32), IP: "8.8.4.4", Comment: Mark{Of: testID, Ban: "0123456789ab", Until: t0.Add(10 * time.Hour)}.String()})
		run(paceMin+2*tick, w)
		if slices.Contains(f.on(), "8.8.4.4") {
			t.Fatal("waits for the others")
		}
	})
	t.Run("three times as long as a pass", func(t *testing.T) {
		f, c, l := newFake(t)
		w := keeping(t, c, l, nil)
		f.answer = func(_ http.ResponseWriter, r *http.Request) bool {
			if strings.HasSuffix(r.URL.Path, "/items") && r.Method == "GET" {
				w.now = w.now.Add(50 * time.Second)
			}
			return false
		}
		w.step(context.Background())
		if left := w.keeper.soon.Sub(w.now); left != 150*time.Second {
			t.Fatalf("the next in %v", left)
		}
	})
	t.Run("the list to be emptied first", func(t *testing.T) {
		first, second, c, l, _ := twoLists(t)
		first.items = entries(1, t0.Add(time.Hour))
		w := keeping(t, c, l, nil)
		if err := w.Lists.Keep(state.EdgeList{CDN: Cloudflare, Account: testAccount, List: testList}); err != nil {
			t.Fatal(err)
		}
		w.opt.List.ID = second.list
		run(tick, w)
		if first.reads != 1 || second.reads != 0 {
			t.Fatalf("read %d and %d", first.reads, second.reads)
		}
		// Then the one longest without.
		run(2*time.Minute, w)
		o := w.options()
		targets := append(w.old(o), target{List: o.List, keep: true})
		k := &w.keeper
		k.soon = time.Time{}
		for _, kn := range k.lists {
			kn.again, kn.hold = true, time.Time{}
		}
		for i, want := range []string{testList, second.list} {
			k.lists[testList].tried, k.lists[second.list].tried = w.now.Add(time.Duration(i-1)*time.Minute), w.now.Add(time.Duration(-i)*time.Minute)
			if got := w.next(o, targets); got == nil || got.ID != want {
				t.Fatalf("%d: %+v, want %s", i, got, want)
			}
		}
	})
	t.Run("overdue after ten minutes", func(t *testing.T) {
		f, c, l := newFake(t)
		w := keeping(t, c, l, nil)
		w.set(ban(1, "8.8.8.8", "", 0))
		run(3*time.Minute, w)
		f.refusing(429, codeThrottled, "DELETE")
		w.set()
		run(overdueAfter, w)
		if look := w.Report(false).Look; look.Overdue != 0 {
			t.Fatalf("%+v", look)
		}
		run(2*tick, w)
		if look := w.Report(false).Look; look.Overdue != 1 || overdueAfter != 10*time.Minute {
			t.Fatalf("%+v", look)
		}
	})
}

// What an unmade change means for the next ones.
func TestKeepRefusals(t *testing.T) {
	steady := func(t *testing.T) (*fakeCloudflare, *worker) {
		f, c, l := newFake(t)
		w := keeping(t, c, l, new(memShared).link())
		w.set(ban(1, "8.8.8.8", "", 0), ban(2, "8.8.4.4", "", 0))
		run(4*time.Minute, w)
		f.changes()
		return f, w
	}
	t.Run("nothing goes on while something does not come off", func(t *testing.T) {
		f, w := steady(t)
		tries := f.refusing(429, codeThrottled, "DELETE")
		w.set(ban(1, "8.8.8.8", "", 0), ban(3, "9.9.9.9", "", 0))
		run(30*time.Minute, w)
		wantChanges(t, f, w)
		if len(*tries) < 3 {
			t.Fatalf("%d tries", len(*tries))
		}
		f.answer = nil
		run(70*time.Minute, w)
		wantChanges(t, f, w, "DELETE 1", "POST 1")
	})
	t.Run("nor while it is late for another reason", func(t *testing.T) {
		_, w := steady(t)
		o := w.options()
		w.set(ban(1, "8.8.8.8", "", 0), ban(2, "8.8.4.4", "", 0), ban(3, "9.9.9.9", "", 0))
		w.keeper.later = time.Time{}
		kn := w.keeper.lists[testList]
		if _, on := w.allowed(o, target{List: o.List, keep: true}, kn); len(on) != 1 {
			t.Fatalf("%v", on)
		}
		look := w.keeper.checks[testList]
		look.Overdue = 1
		w.keeper.checks[testList] = look
		if _, on := w.allowed(o, target{List: o.List, keep: true}, kn); len(on) != 0 {
			t.Fatalf("%v", on)
		}
	})
	t.Run("nor while Cloudflare is at it", func(t *testing.T) {
		f, w := steady(t)
		f.slow = 1000
		posts := 0
		f.answer = func(_ http.ResponseWriter, r *http.Request) bool {
			if r.Method == "POST" {
				posts++
			}
			return false
		}
		w.set(ban(1, "8.8.8.8", "", 0), ban(3, "9.9.9.9", "", 0))
		run(10*time.Minute, w)
		if posts > 0 {
			t.Fatalf("asked for %d additions", posts)
		}
	})
	t.Run("what need not be done any more has not failed", func(t *testing.T) {
		f, w := steady(t)
		f.refusing(429, codeThrottled, "DELETE")
		w.set(ban(1, "8.8.8.8", "", 0))
		run(3*time.Minute, w)
		if w.Report(false).Removals.Error == "" {
			t.Fatal("not refused")
		}
		w.set(ban(1, "8.8.8.8", "", 0), ban(2, "8.8.4.4", "", 0), ban(3, "9.9.9.9", "", 0))
		run(3*time.Minute, w)
		wantOn(t, f, w, "8.8.4.4", "8.8.8.8", "9.9.9.9")
	})
	t.Run("a look that broke off proves nothing", func(t *testing.T) {
		_, w := steady(t)
		kn := w.keeper.lists[testList]
		kn.removed = []string{kn.entries[0].ID}
		if w.shown(Cloudflare, kn, false); w.keeper.removals.Error != "" || len(kn.removed) != 1 {
			t.Fatalf("%+v", w.keeper.removals)
		}
		if w.shown(Cloudflare, kn, true); w.keeper.removals.Error == "" || len(kn.removed) != 0 {
			t.Fatalf("%+v", w.keeper.removals)
		}
	})
	t.Run("nor while it is not seen to have", func(t *testing.T) {
		f, w := steady(t)
		f.lies = true
		w.set(ban(1, "8.8.8.8", "", 0), ban(3, "9.9.9.9", "", 0))
		run(30*time.Minute, w)
		got := f.changes()
		if len(got) < 4 || got[0] != "DELETE 1" || got[1] != "POST 1" { // the first pass takes Cloudflare's word
			t.Fatalf("%q", got)
		}
		for _, c := range got[2:] {
			if c != "DELETE 1" {
				t.Fatalf("%q", got)
			}
		}
		if look := w.Report(false).Look; look.Overdue != 1 || w.now.Sub(look.Oldest) < 25*time.Minute || !strings.Contains(w.titles(), "still refused") {
			t.Fatalf("%+v, told %q", look, w.titles())
		}
	})
	t.Run("Retry-After counts", func(t *testing.T) {
		f, w := steady(t)
		n := 0
		f.answer = func(w http.ResponseWriter, r *http.Request) bool {
			if r.Method != "POST" {
				return false
			}
			n++
			w.Header().Set("Retry-After", "1800")
			w.WriteHeader(429)
			io.WriteString(w, `{"success":false,"errors":[{"code":10040,"message":"x"}]}`)
			return true
		}
		w.set(ban(1, "8.8.8.8", "", 0), ban(2, "8.8.4.4", "", 0), ban(3, "9.9.9.9", "", 0))
		run(29*time.Minute, w)
		if n != 1 {
			t.Fatalf("%d tries within half an hour", n)
		}
		run(4*time.Minute, w)
		if n != 2 {
			t.Fatalf("%d tries", n)
		}
	})
	t.Run("the waits shrink step by step", func(t *testing.T) {
		w := Writes{Error: "x", Step: 3}
		if w.worked(t0); w.Step != 2 || w.Error != "" || !w.Last.Equal(t0) {
			t.Fatalf("%+v", w)
		}
	})
	t.Run("a lost answer is no refusal", func(t *testing.T) {
		for _, cut := range []bool{false, true} {
			f, w := steady(t)
			f.answer = func(rw http.ResponseWriter, r *http.Request) bool {
				if r.Method != "DELETE" {
					return false
				}
				f.mu.Lock()
				f.items = f.items[:1] // it was made
				f.mu.Unlock()
				if cut {
					conn, _, err := rw.(http.Hijacker).Hijack()
					if err != nil {
						t.Error(err)
						return true
					}
					conn.Close()
					return true
				}
				rw.WriteHeader(502)
				return true
			}
			kept := f.items[0].IP
			w.set(ban(1, kept, "", 0))
			run(3*time.Minute, w)
			if r := w.Report(false); r.Removals.Error != "" || r.Removals.Last.IsZero() {
				t.Fatalf("cut %v: %+v", cut, r.Removals)
			}
		}
	})
	t.Run("the table cannot be written", func(t *testing.T) {
		f, c, l := newFake(t)
		w := keeping(t, c, l, nil)
		full, err := state.NewEdgeLists("")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := full.ID(); err != nil {
			t.Fatal(err)
		}
		full.Pend() // and nothing can be written down
		w.Lists = full
		run(5*time.Minute, w)
		wantChanges(t, f, w)
		if r := w.Report(false); !strings.Contains(r.Adds.Error, "cannot be kept") {
			t.Fatalf("%+v", r.Adds)
		}
	})
}

// What the next worker takes over from the one before.
func TestKeepTakeover(t *testing.T) {
	setup := func(t *testing.T) (f *fakeCloudflare, a, b *worker, hand func()) {
		f, c, l := newFake(t)
		shared := &memShared{}
		a, b = keeping(t, c, l, shared.link()), keeping(t, c, l, shared.link())
		b.Node, b.Lists = "b", a.Lists
		run(4*time.Minute, a, b)
		f.changes()
		return f, a, b, func() {
			a.yield()
			a.Ready = func() bool { return false }
			b.now = a.now
		}
	}
	t.Run("the waits", func(t *testing.T) {
		f, a, b, hand := setup(t)
		tries := f.refusing(429, codeThrottled, "DELETE")
		a.set(ban(1, "8.8.8.8", "", 0))
		b.set(ban(1, "8.8.8.8", "", 0))
		until(t, time.Hour, func() bool { return len(*tries) == 3 }, a, b)
		hand()
		run(12*time.Minute, b)
		if len(*tries) != 3 {
			t.Fatal("tried before it was time")
		}
		run(5*time.Minute, b)
		if len(*tries) != 4 {
			t.Fatalf("%d tries", len(*tries))
		}
	})
	t.Run("the pause", func(t *testing.T) {
		f, a, b, hand := setup(t)
		n := 0
		f.answer = func(w http.ResponseWriter, _ *http.Request) bool {
			n++
			w.Header().Set("Retry-After", "3000")
			w.WriteHeader(429)
			return true
		}
		until(t, 20*time.Minute, func() bool { return n > 0 }, a, b)
		if !a.keeper.leads.Load() {
			t.Fatal("gave the lead up, though it is the whole account that is put off")
		}
		hand()
		n = 0
		run(40*time.Minute, b)
		if n > 0 || !b.keeper.leads.Load() {
			t.Fatalf("%d requests", n)
		}
	})
	t.Run("what was told", func(t *testing.T) {
		f, a, b, hand := setup(t)
		f.refusing(429, codeThrottled, "DELETE")
		a.set(ban(1, "8.8.8.8", "", 0))
		b.set(ban(1, "8.8.8.8", "", 0))
		run(2*time.Hour, a, b)
		if len(a.told) != 1 {
			t.Fatalf("told %q", a.titles())
		}
		hand()
		run(3*time.Hour, b)
		if len(b.told) != 0 {
			t.Fatalf("told again: %q", b.titles())
		}
		run(24*time.Hour, b)
		if len(b.told) != 1 {
			t.Fatalf("told %q a day later", b.titles())
		}
	})
	t.Run("since when they are refused", func(t *testing.T) {
		f, a, b, hand := setup(t)
		hand()
		b.now = t0.Add(3 * time.Hour) // nobody led when the bans ended
		b.set()
		f.refusing(429, codeThrottled, "DELETE")
		run(tick, b)
		if look := b.Report(false).Look; look.Overdue != 2 || !look.Oldest.Equal(t0.Add(time.Hour)) {
			t.Fatalf("%+v", look)
		}
		_ = a
	})
	t.Run("a change of another account's", func(t *testing.T) {
		f, a, b, hand := setup(t)
		hand()
		f.answer = func(_ http.ResponseWriter, r *http.Request) bool {
			if strings.Contains(r.URL.Path, "bulk_operations") {
				t.Error("asked for it")
			}
			return false
		}
		b.rec.Open = &Operation{ID: strings.Repeat("0", 32), Account: strings.Repeat("9", 32), Kind: kindAdd, Since: b.now}
		b.Shared = nil
		run(tick, b)
		if b.keeper.open != nil {
			t.Fatal("waits for it")
		}
		_ = a
	})
}

// A change the worker before asked for comes about after the first look of the
// next: that one looks again.
func TestKeepLooksTwice(t *testing.T) {
	f, c, l := newFake(t)
	w := keeping(t, c, l, new(memShared).link())
	w.opt.Resync = time.Hour
	w.set()
	run(2*tick, w)
	f.items = append(f.items, mine(1, "8.8.8.8"))
	run(3*time.Minute, w)
	wantOn(t, f, w)
}

// The settings change while a list is read: what they say now counts.
func TestKeepRenamedMeanwhile(t *testing.T) {
	first, second, c, l, _ := twoLists(t)
	w := keeping(t, c, l, nil)
	w.set(ban(1, "8.8.8.8", "", 0))
	run(3*time.Minute, w)
	was, during := first.answer, func() {}
	first.answer = func(rw http.ResponseWriter, r *http.Request) bool {
		if r.Method == "GET" && strings.HasSuffix(r.URL.Path, testList+"/items") {
			during()
		}
		return was(rw, r)
	}
	// Another list is named: nothing more goes to this one.
	during = func() { w.opt.List.ID = second.list }
	w.set(ban(1, "8.8.8.8", "", 0), ban(3, "9.9.9.9", "", 0))
	first.changes()
	until(t, 5*time.Minute, func() bool { return w.opt.List.ID == second.list }, w)
	wantChanges(t, first, w)
	// And back, while it is about to be emptied.
	during = func() { w.opt.List.ID = testList }
	until(t, 5*time.Minute, func() bool { return w.opt.List.ID == testList }, w)
	wantChanges(t, first, w)
	during = func() {}
	run(5*time.Minute, w)
	wantOn(t, first, w, "8.8.8.8", "9.9.9.9")
}

// Set to pseudonyms, a worker that leads leaves no address behind.
func TestKeepNoExample(t *testing.T) {
	_, c, l := newFake(t, cfItem{ID: "x", IP: "9.9.9.9", Comment: "office"})
	shared := &memShared{}
	w := keeping(t, c, l, shared.link())
	run(tick, w)
	if !strings.Contains(string(shared.data), "9.9.9.9") {
		t.Fatalf("%s", shared.data)
	}
	w.opt.NoAddress = true
	run(2*tick, w)
	if strings.Contains(string(shared.data), "9.9.9.9") {
		t.Fatalf("%s", shared.data)
	}
}

// A change ends before the lead does.
func TestKeepChangeDeadline(t *testing.T) {
	_, c, l := newFake(t)
	link := new(memShared).link()
	link.ends = 40 * time.Second
	w := keeping(t, c, l, link)
	run(settle, w)
	var ends time.Time
	w.Rest = func(ctx context.Context, _ time.Duration) error { ends, _ = ctx.Deadline(); return ctx.Err() }
	run(3*time.Minute, w)
	if left := time.Until(ends); left > link.ends || left < 0 {
		t.Fatalf("ends in %v", left)
	}
	// Nor does it take longer than another worker waits before it leads, when
	// nobody can tell who does.
	link.down = errors.New("Redis is away")
	w.keeper.until, ends = time.Now().Add(-time.Second), time.Time{}
	w.now = t0.Add(61 * time.Minute)
	w.set()
	run(5*time.Minute, w)
	if left := time.Until(ends); left > unledWrite || left < 0 || unledWrite > 90*time.Second {
		t.Fatalf("ends in %v", left)
	}
}

// Where the proof of a CDN is forgotten, tempeh's own bans come off the list,
// those of a person stay. Seen again, only the bans made since then go on.
func TestKeepUnproven(t *testing.T) {
	f, c, l := newFake(t)
	w := keeping(t, c, l, nil)
	since, unproven := t0.Add(-time.Hour), []string(nil)
	w.Proven = func() (time.Time, []string) { return since, unproven }
	person, own := ban(1, "8.8.8.8", "", 6*time.Hour), ban(2, "8.8.4.4", state.OffenderReason, 6*time.Hour)
	w.set(person, own)
	run(3*time.Minute, w)
	wantOn(t, f, w, "8.8.4.4", "8.8.8.8")
	f.changes()

	since, unproven = time.Time{}, []string{"cloudflare"} // the bans are as before
	run(3*time.Minute, w)
	wantChanges(t, f, w, "DELETE 1")
	wantOn(t, f, w, "8.8.8.8")

	since, unproven = w.now, nil
	run(3*time.Minute, w)
	wantChanges(t, f, w)
	later := ban(3, "9.9.9.9", state.OffenderReason, 6*time.Hour)
	later.Created = w.now
	w.set(person, own, later)
	run(3*time.Minute, w)
	wantChanges(t, f, w, "POST 1")
	wantOn(t, f, w, "8.8.8.8", "9.9.9.9")
	if len(w.told) != 0 {
		t.Fatalf("%v", w.told)
	}
}

// How long one CDN has put tempeh off says nothing about another.
func TestPausePerAccount(t *testing.T) {
	for _, restarted := range []bool{false, true} {
		cf, cc, cl := newFake(t)
		shared := &memShared{}
		a := keeping(t, cc, cl, shared.link())
		run(3*time.Minute, a)
		cf.answer = func(w http.ResponseWriter, _ *http.Request) bool {
			w.Header().Set("Retry-After", "86400")
			w.WriteHeader(429)
			return true
		}
		run(20*time.Minute, a)
		f, fc, fl := newFastly(t)
		w := a
		if restarted {
			a.yield()
			w = keeping(t, fc, fl, shared.link())
			w.Lists, w.now, w.Node = a.Lists, a.now, "b"
		} else {
			w.Client, w.opt.List = fc, fl
		}
		run(3*time.Minute, w)
		if got := f.changes(); len(got) != 1 {
			t.Fatalf("restarted %v: %q\n%s", restarted, got, w.log)
		}
		// What is left behind is named as people know it, and counted.
		if len(w.told) == 0 || !strings.Contains(w.told[len(w.told)-1].Title, "tempeh_blocks") || !strings.Contains(w.log.String(), "entries=2") {
			t.Fatalf("restarted %v: told %+v\n%s", restarted, w.told, w.log)
		}
	}
	// The same account's holds on after a restart.
	cf, cc, cl := newFake(t)
	shared := &memShared{}
	a := keeping(t, cc, cl, shared.link())
	run(3*time.Minute, a)
	asked := 0
	cf.answer = func(w http.ResponseWriter, _ *http.Request) bool {
		asked++
		w.Header().Set("Retry-After", "86400")
		w.WriteHeader(429)
		return true
	}
	run(20*time.Minute, a)
	a.yield()
	b := keeping(t, cc, cl, shared.link())
	b.Lists, b.now, b.Node = a.Lists, a.now, "b"
	was := asked
	run(5*time.Minute, b)
	if asked != was {
		t.Fatalf("asked %d times more", asked-was)
	}
}

// Every list that stays behind for want of a token is named, once.
func TestLeftBehindAll(t *testing.T) {
	_, c, l := newFake(t)
	w := keeping(t, c, l, nil)
	for _, id := range []string{"1", "2"} {
		if err := w.Lists.Keep(state.EdgeList{CDN: Cloudflare, Account: testAccount, List: id + testList[1:]}); err != nil {
			t.Fatal(err)
		}
	}
	w.opt.Mode, w.opt.List.Token = ModeOff, ""
	run(30*time.Minute, w)
	if len(w.told) != 2 {
		t.Fatalf("told %+v", w.told)
	}
}

// A list whose first page cannot be read is not empty: what was on it is.
func TestFirstPageUnread(t *testing.T) {
	f, c, l := newFake(t)
	w := keeping(t, c, l, nil)
	run(3*time.Minute, w)
	f.answer = func(rw http.ResponseWriter, r *http.Request) bool {
		if r.Method != "GET" || !strings.HasSuffix(r.URL.Path, "/items") {
			return false
		}
		rw.WriteHeader(503)
		return true
	}
	run(30*time.Minute, w)
	if r := w.Report(false); r.Look.Error == "" || r.Look.Entries != 2 {
		t.Fatalf("%+v", r.Look)
	}
}

// Nor for a dry run, whether this worker was put off itself or knows it from
// the one that led.
func TestPausePerAccountDry(t *testing.T) {
	for _, shares := range []bool{false, true} {
		cf, cc, cl := newFake(t)
		shared := &memShared{}
		a := keeping(t, cc, cl, shared.link())
		if !shares {
			a.opt.Mode = ModeDryRun
		}
		cf.answer = func(w http.ResponseWriter, _ *http.Request) bool {
			w.Header().Set("Retry-After", "86400")
			w.WriteHeader(429)
			return true
		}
		ctx := context.Background()
		if run(3*time.Minute, a); !shares {
			_ = a.Look(ctx, true)
		}
		f, fc, fl := newFastly(t)
		w := a
		if shares {
			a.yield()
			w = keeping(t, fc, fl, shared.link())
			w.Lists, w.now, w.Node = a.Lists, a.now, "b"
		}
		w.Client, w.opt.List, w.opt.Mode = fc, fl, ModeDryRun
		if err := w.Look(ctx, true); err != nil || f.reads == 0 {
			t.Fatalf("shared %v: %d pages read, %v\n%s", shares, f.reads, err, w.log)
		}
	}
}
