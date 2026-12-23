package edgepush

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/0x3e4/tempeh/internal/notify"
	"github.com/0x3e4/tempeh/internal/state"
)

// keeping is a worker with mode: on.
func keeping(t *testing.T, c *Client, l List, shared Shared) *worker {
	w := newWorker(t, c, l, shared)
	w.opt.Mode = ModeOn
	w.begin()
	return w
}

// run lets the workers go on for d, each a tick at a time.
func run(d time.Duration, ws ...*worker) {
	for end := ws[0].now.Add(d); ws[0].now.Before(end); {
		at := ws[0].now.Add(tick)
		for _, w := range ws {
			w.step(context.Background())
			if w.now.After(at) { // it waited for Cloudflare
				at = w.now
			}
		}
		for _, w := range ws {
			w.now = at
		}
	}
}

func (w *worker) set(bans ...state.Ban) { w.bans.list, w.bans.gen = bans, w.bans.gen+1 }

func wantOn(t *testing.T, f *fakeCloudflare, w *worker, want ...string) {
	t.Helper()
	if got := f.on(); !slices.Equal(got, want) {
		t.Fatalf("on the list %q, want %q\n%s", got, want, w.log)
	}
}

func wantChanges(t *testing.T, f interface{ changes() []string }, w *worker, want ...string) {
	t.Helper()
	if got := f.changes(); !slices.Equal(got, want) {
		t.Fatalf("asked for %q, want %q\n%s", got, want, w.log)
	}
}

// The list follows the bans, within two minutes and with few requests.
func TestKeep(t *testing.T) {
	f, c, l := newFake(t)
	w := keeping(t, c, l, nil)
	run(settle-tick, w)
	wantChanges(t, f, w)
	run(30*time.Second, w)
	wantChanges(t, f, w, "POST 2")
	wantOn(t, f, w, "8.8.4.4", "8.8.8.8")
	if m, ok := ParseMark(f.items[0].Comment); !ok || m.Of != testID || m.Ban != fmt.Sprintf("%012x", 2) && m.Ban != fmt.Sprintf("%012x", 1) || !m.Until.Equal(t0.Add(time.Hour)) {
		t.Fatalf("%q", f.items[0].Comment)
	}
	if got := w.Lists.Lists(); len(got) != 1 || got[0].List != testList {
		t.Fatalf("where its entries are is not kept: %v", got)
	}
	run(20*time.Minute, w)
	wantChanges(t, f, w)
	if f.reads > 6 {
		t.Fatalf("read %d times in 20 quiet minutes", f.reads)
	}
	r := w.Report(false)
	if r.Look == nil || r.Look.Entries != 2 || r.Look.Add+r.Look.Remove+r.Look.Overdue != 0 || r.Adds.Error != "" || r.Adds.Last.IsZero() || r.Differs {
		t.Fatalf("%+v %+v", r.Look, r.Adds)
	}
	// One lifted, one new, one with too little left of it.
	w.set(ban(1, "8.8.8.8", "", time.Hour), ban(3, "9.9.8.0/24", "", 0), ban(4, "9.9.9.9", "", 24*time.Minute))
	run(2*time.Minute, w)
	wantChanges(t, f, w, "DELETE 1", "POST 1")
	wantOn(t, f, w, "8.8.8.8", "9.9.8.0/24")
	// One ends by itself: the bans no longer have it.
	w.now = t0.Add(time.Hour)
	w.set(ban(3, "9.9.8.0/24", "", 0))
	run(2*time.Minute, w)
	wantChanges(t, f, w, "DELETE 1")
	wantOn(t, f, w, "9.9.8.0/24")
	if len(w.told) != 0 || strings.Contains(w.log.String(), "WARN") {
		t.Fatalf("%v\n%s", w.told, w.log)
	}
	for _, ip := range []string{"8.8.8.8", "9.9.8.0"} {
		if strings.Contains(w.log.String(), ip) {
			t.Fatalf("%s is in the log:\n%s", ip, w.log)
		}
	}
}

// Of a worker that has just taken the lead the bans may not all be there: it
// takes off what is over by its own mark, and nothing else.
func TestKeepSettles(t *testing.T) {
	over := mine(1, "8.8.8.8")
	over.Comment = Mark{Of: testID, Ban: "0123456789ab", Until: t0.Add(-time.Hour)}.String()
	holds := mine(2, "8.8.4.4")
	holds.Comment = Mark{Of: testID, Ban: "0123456789ab", Until: t0.Add(time.Hour)}.String()
	f, c, l := newFake(t, over, holds)
	w := keeping(t, c, l, nil)
	w.set()
	run(settle-tick, w)
	wantChanges(t, f, w, "DELETE 1")
	wantOn(t, f, w, "8.8.4.4")
	w.set(ban(2, "8.8.4.4", "", time.Hour))
	run(5*time.Minute, w)
	wantChanges(t, f, w)
	if len(w.told) > 0 {
		t.Fatalf("%+v", w.told)
	}
	// Not ready, it does not lead at all.
	f, c, l = newFake(t, over)
	w = keeping(t, c, l, nil)
	w.set()
	ready := false
	w.Ready = func() bool { return ready }
	run(5*time.Minute, w)
	if f.reads > 0 {
		t.Fatal("read before it was ready")
	}
	ready = true
	run(time.Minute, w)
	wantChanges(t, f, w, "DELETE 1")
}

// A list with entries of someone else's gets none, and none of theirs is
// touched. Those of this tempeh go when their bans end.
func TestKeepRefusedList(t *testing.T) {
	theirs := cfItem{ID: "x", IP: "9.9.9.9", Comment: "our office"}
	other := cfItem{ID: "y", IP: "9.9.9.8", Comment: Mark{Of: "ffffffff", Ban: "0123456789ab", Until: t0.Add(-time.Hour)}.String()}
	for name, c := range map[string]struct {
		items []cfItem
		about string
	}{"foreign": {items: []cfItem{theirs}}, "another tempeh's": {items: []cfItem{other}}, "crowdsec's": {about: "crowdsec"}} {
		t.Run(name, func(t *testing.T) {
			f, client, l := newFake(t)
			for i := range 600 { // the one of theirs is on the first page
				f.items = append(f.items, mine(10+i, fmt.Sprintf("1.1.%d.%d", i>>8, i&255)))
			}
			f.items = append(append(slices.Clone(c.items), f.items...), mine(1, "8.8.8.8"))
			f.about = c.about
			w := keeping(t, client, l, nil)
			run(6*time.Minute, w)
			wantChanges(t, f, w, "DELETE 600")
			if got := f.on(); len(got) != len(c.items)+1 || !slices.Contains(got, "8.8.8.8") {
				t.Fatalf("%q", got)
			}
			if look := w.Report(false).Look; look.Error == "" || look.Entries != 1 || look.Add != 1 {
				t.Fatalf("%+v", look)
			}
			run(tellStuck, w)
			if len(w.told) != 1 || !strings.Contains(w.told[0].Title, "cannot be used") {
				t.Fatalf("%+v", w.told)
			}
			f.items, f.about = f.items[len(c.items):], ""
			w.set()
			run(7*time.Minute, w)
			if got := f.on(); len(got) != 0 { // the bans ended meanwhile
				t.Fatalf("%q", got)
			}
			if len(w.told) != 2 || w.told[1].Severity != notify.Success {
				t.Fatalf("%+v", w.told)
			}
		})
	}
}

// refusing has the fake refuse the changes of the kinds in it.
func (f *fakeCloudflare) refusing(code, errCode int, methods ...string) *[]time.Time {
	var at []time.Time
	f.answer = func(w http.ResponseWriter, r *http.Request) bool {
		if !slices.Contains(methods, r.Method) {
			return false
		}
		at = append(at, time.Time{})
		w.WriteHeader(code)
		fmt.Fprintf(w, `{"success":false,"errors":[{"code":%d,"message":"refused for 8.8.8.8"}]}`, errCode)
		return true
	}
	return &at
}

// While nothing comes off the list, nothing goes on it: more people would be
// refused for longer. A person is told, once a day, with how many.
func TestKeepThrottledRemovals(t *testing.T) {
	f, c, l := newFake(t)
	w := keeping(t, c, l, nil)
	run(2*time.Minute, w)
	wantChanges(t, f, w, "POST 2")
	tries := f.refusing(429, codeThrottled, "DELETE")
	w.set(ban(3, "9.9.9.9", "", 0)) // the other two are lifted
	from := w.now
	var gaps []time.Duration
	for n, last := 0, from; len(gaps) < 6; {
		run(tick, w)
		if len(*tries) > n {
			n = len(*tries)
			gaps = append(gaps, w.now.Sub(last).Round(time.Minute))
			last = w.now
		}
	}
	want := []time.Duration{0, 1 * time.Minute, 5 * time.Minute, 15 * time.Minute, time.Hour, time.Hour}
	for i := range want {
		if d := gaps[i] - want[i]; d < 0 || d > 2*time.Minute {
			t.Fatalf("tried again after %v, want %v", gaps, want)
		}
	}
	wantChanges(t, f, w)
	r := w.Report(false)
	if r.Look.Overdue != 2 || r.Look.Oldest.Sub(from).Abs() > time.Minute || r.Look.Remove != 2 || r.Look.Add != 1 ||
		!strings.Contains(r.Removals.Error, "throttles") || strings.Contains(r.Removals.Error, "8.8.8.8") || !r.Removals.Next.After(w.now) {
		t.Fatalf("%+v %+v", r.Look, r.Removals)
	}
	if len(w.told) != 1 || w.told[0].Severity != notify.Failure || !strings.HasPrefix(w.told[0].Title, "2 visitors are still refused") {
		t.Fatalf("%+v", w.told)
	}
	run(tellAgain, w)
	if len(w.told) != 2 || w.keys[0] == w.keys[1] {
		t.Fatalf("%q %+v", w.keys, w.told)
	}
	for _, ev := range w.told {
		if s := ev.Title + strings.Join(ev.Lines, ""); strings.Contains(s, "8.8.") {
			t.Fatalf("an address is in the message: %s", s)
		}
	}
	// A person asks: one more try, though not in the five minutes after one.
	n := len(*tries)
	for ; len(*tries) == n; run(tick, w) {
	}
	n++
	run(10*time.Minute, w)
	for range 2 {
		if err := w.Look(context.Background(), true); err != nil {
			t.Fatal(err)
		}
		run(2*time.Minute, w)
	}
	if len(*tries) != n+1 {
		t.Fatalf("%d tries after asking twice", len(*tries)-n)
	}
	f.answer = nil
	run(tellAgain/12, w)
	wantOn(t, f, w, "9.9.9.9")
	if len(w.told) != 3 || w.told[2].Severity != notify.Success {
		t.Fatalf("%+v", w.told)
	}
	if n := strings.Count(w.log.String(), "was not changed"); n != 1 {
		t.Fatalf("logged %d times:\n%s", n, w.log)
	}
}

// Bans that do not get on the list keep none from coming off it.
func TestKeepThrottledAdds(t *testing.T) {
	f, c, l := newFake(t)
	w := keeping(t, c, l, nil)
	run(2*time.Minute, w)
	f.changes()
	f.refusing(429, codeThrottled, "POST")
	w.set(ban(1, "8.8.8.8", "", 0), ban(3, "9.9.9.9", "", 0))
	run(2*time.Minute, w)
	wantChanges(t, f, w, "DELETE 1")
	w.set(ban(3, "9.9.9.9", "", 0))
	run(3*time.Minute, w)
	wantChanges(t, f, w, "DELETE 1")
	if r := w.Report(false); r.Adds.Error == "" || r.Removals.Error != "" || r.Look.Add != 1 {
		t.Fatalf("%+v %+v", r.Adds, r.Removals)
	}
	run(tellStuck, w)
	if len(w.told) != 1 || !strings.Contains(w.told[0].Title, "New bans do not reach") {
		t.Fatalf("%+v", w.told)
	}
	// What failed is over when nothing is left of it to do.
	w.set()
	run(time.Minute, w)
	if r := w.Report(false); r.Adds.Error != "" || len(w.told) != 2 {
		t.Fatalf("%+v %+v", r.Adds, w.told)
	}
}

// An account whose lists are full gets no more until something came off.
func TestKeepFull(t *testing.T) {
	for _, late := range []bool{false, true} {
		f, c, l := newFake(t)
		w := keeping(t, c, l, nil)
		w.set(ban(1, "8.8.8.8", "", 0), ban(2, "8.8.4.4", "", 0))
		run(2*time.Minute, w)
		f.changes()
		w.set(ban(1, "8.8.8.8", "", 0), ban(2, "8.8.4.4", "", 0), ban(3, "9.9.9.9", "", 0))
		if late {
			f.fails = "This list is at the maximum number of items"
		} else {
			f.refusing(400, codeFull, "POST")
		}
		run(10*time.Minute, w)
		if got := len(f.changes()); late && got != 1 || !late && got != 0 {
			t.Fatalf("late %v: %d tries", late, got)
		}
		if r := w.Report(false); !strings.Contains(r.Adds.Error, "room for no more") {
			t.Fatalf("%+v", r.Adds)
		}
		f.fails, f.answer = "", nil
		w.set(ban(1, "8.8.8.8", "", 0), ban(3, "9.9.9.9", "", 0))
		run(5*time.Minute, w)
		wantOn(t, f, w, "8.8.8.8", "9.9.9.9")
	}
}

// A change Cloudflare takes long over is waited for, by a new leader too.
func TestKeepSlowOperation(t *testing.T) {
	f, c, l := newFake(t)
	shared := &memShared{}
	a, b := keeping(t, c, l, shared.link()), keeping(t, c, l, shared.link())
	b.Node, b.Lists = "b", a.Lists
	f.slow = 17 // a minute's questions, and then one a minute
	run(75*time.Second, a, b)
	wantChanges(t, f, a, "POST 2")
	if op := b.Report(false).Open; op == nil || op.Kind != kindAdd {
		t.Fatalf("%+v", op)
	}
	a.yield()
	both := []state.Ban{ban(1, "8.8.8.8", "", 0)}
	a.set(both...)
	b.set(both...)
	run(2*time.Minute, b)
	wantChanges(t, f, a)
	run(4*time.Minute, b)
	f.slow = 0
	run(3*time.Minute, b)
	wantChanges(t, f, b, "DELETE 1")
	wantOn(t, f, b, "8.8.8.8")
	if op := b.Report(false).Open; op != nil {
		t.Fatalf("%+v", op)
	}
	// One that never ends holds the next up for an hour, not longer.
	f.slow = 1 << 30
	b.set(ban(1, "8.8.8.8", "", 0), ban(3, "9.9.9.9", "", 0))
	run(30*time.Minute, b)
	wantChanges(t, f, b, "POST 1")
	f.ops, f.slow = map[string]*fakeOp{"00": {left: 0}}, 0
	f.answer = func(w http.ResponseWriter, r *http.Request) bool {
		if strings.Contains(r.URL.Path, "bulk_operations") {
			io.WriteString(w, `{"success":true,"result":{"status":"running"}}`)
			return true
		}
		return false
	}
	run(25*time.Minute, b)
	wantChanges(t, f, b)
	run(15*time.Minute, b)
	if len(f.changes()) == 0 {
		t.Fatal("still waiting")
	}
}

// That Cloudflare says yes is not enough: the list has to show it.
func TestKeepLies(t *testing.T) {
	f, c, l := newFake(t)
	w := keeping(t, c, l, nil)
	run(2*time.Minute, w)
	f.changes()
	f.lies = true
	w.set(ban(1, "8.8.8.8", "", 0))
	run(time.Hour, w)
	if n := len(f.changes()); n < 3 || n > 6 {
		t.Fatalf("asked %d times in an hour", n)
	}
	if r := w.Report(false); !strings.Contains(r.Removals.Error, "does not show it") || r.Look.Remove != 1 || r.Look.Overdue != 1 || len(w.told) != 1 {
		t.Fatalf("%+v %+v %+v", r.Removals, r.Look, w.told)
	}
}

// One worker writes at a time; another takes over when it is gone, at once
// and with the same mark.
func TestKeepLead(t *testing.T) {
	f, c, l := newFake(t)
	shared := &memShared{}
	a, b := keeping(t, c, l, shared.link()), keeping(t, c, l, shared.link())
	b.Node, b.Lists = "b", a.Lists
	run(3*time.Minute, a, b)
	wantChanges(t, f, a, "POST 2")
	if ra, rb := a.Report(false), b.Report(false); rb.Look == nil || rb.Look.Node != "a" || rb.Look.Entries != 2 || rb.Look.Entries != ra.Look.Entries || rb.Differs || len(rb.Old) > 0 {
		t.Fatalf("%+v %+v", ra.Look, rb.Look)
	}
	a.yield()
	b.now = a.now
	b.set(ban(1, "8.8.8.8", "", time.Hour))
	run(settle+30*time.Second, b)
	wantChanges(t, f, b, "DELETE 1")
	// The one that led sees that it does not any more, and keeps away.
	a.now = b.now
	run(10*time.Minute, a, b)
	wantChanges(t, f, a)
	wantOn(t, f, a, "8.8.8.8")
	// Other settings than the leader's are said, once.
	a.opt.Rules.MaxEntries = 7
	run(time.Minute, a, b)
	if !a.Report(false).Differs || b.Report(false).Differs || strings.Count(a.log.String(), "other settings") != 1 {
		t.Fatalf("%s", a.log)
	}
}

// While Redis is away nobody can tell who leads. The one that led last goes on
// taking off what is over by its own mark, as that can do no harm: nothing
// else, as another may lead and know better.
func TestKeepCutOff(t *testing.T) {
	f, c, l := newFake(t)
	link := new(memShared).link()
	link.ends = time.Nanosecond // the lead is certain only for as long as it is renewed
	w := keeping(t, c, l, link)
	run(3*time.Minute, w)
	wantChanges(t, f, w) // never certain: never written
	link.ends = 0
	run(3*time.Minute, w)
	wantChanges(t, f, w, "POST 2")
	link.down = errors.New("Redis is away")
	w.keeper.until = time.Now().Add(-time.Second)
	w.set(ban(1, "8.8.8.8", "", time.Hour), ban(3, "9.9.9.9", "", 0)) // 8.8.4.4 lifted: by what this worker knows
	run(10*time.Minute, w)
	wantChanges(t, f, w)
	w.now = t0.Add(61 * time.Minute)
	w.set(ban(3, "9.9.9.9", "", 0))
	run(3*time.Minute, w)
	wantChanges(t, f, w, "DELETE 2")
	if n := strings.Count(w.log.String(), "cannot agree"); n != 1 {
		t.Fatalf("said %d times:\n%s", n, w.log)
	}
	// Another worker leads by now: this one stops at once.
	link.down = nil
	link.leader = new(memShared).link()
	run(5*time.Minute, w)
	wantChanges(t, f, w)
	// One that never led does nothing.
	link.down = errors.New("Redis is away")
	f.items = append(f.items, mine(1, "8.8.8.8"))
	other := keeping(t, c, l, link)
	other.now = w.now
	run(5*time.Minute, other)
	wantChanges(t, f, other)
}

// With mode: off the entries are taken off: at once by the worker that led
// until then, by another only once nobody has led for a while.
func TestKeepOff(t *testing.T) {
	f, c, l := newFake(t)
	shared := &memShared{}
	a, b := keeping(t, c, l, shared.link()), keeping(t, c, l, shared.link())
	b.Node, b.Lists = "b", a.Lists
	run(3*time.Minute, a, b)
	wantChanges(t, f, a, "POST 2")
	// b has it off already while a goes on, restarts, and goes on.
	b.opt.Mode = ModeOff
	run(5*time.Minute, a, b)
	if r := b.Report(false); r.Mode != ModeOff || r.Idle() || len(r.Old) != 1 || r.Old[0].Entries != 2 || !r.EmptyFrom.IsZero() || r.Look != nil {
		t.Fatalf("%+v", r)
	}
	a.yield()
	run(9*time.Minute, b)
	wantOn(t, f, b, "8.8.4.4", "8.8.8.8")
	if r := b.Report(false); r.EmptyFrom.IsZero() || !r.EmptyFrom.After(b.now) {
		t.Fatalf("%+v", r)
	}
	a.now = b.now
	run(5*time.Minute, a, b)
	wantChanges(t, f, a)
	wantOn(t, f, a, "8.8.4.4", "8.8.8.8")
	// Now a too: it led, so it need not wait.
	a.opt.Mode = ModeOff
	run(3*time.Minute, a, b)
	wantChanges(t, f, a, "DELETE 2")
	run(emptyFor, a, b)
	if len(a.Lists.Lists()) != 0 || !strings.Contains(a.log.String(), "done with") {
		t.Fatalf("%v\n%s", a.Lists.Lists(), a.log)
	}
	n := f.reads
	run(time.Hour, a, b)
	if r := a.Report(false); !r.Idle() || f.reads != n || shared.leader != nil {
		t.Fatalf("%+v after %d reads", r, f.reads-n)
	}
	// And after a restart, with nobody else.
	f.items = []cfItem{mine(1, "8.8.8.8"), {ID: "x", IP: "9.9.9.9", Comment: "our office"}}
	if err := a.Lists.Keep(state.EdgeList{CDN: Cloudflare, Account: testAccount, List: testList}); err != nil {
		t.Fatal(err)
	}
	late := newWorker(t, c, l, shared.link())
	late.opt.Mode, late.Lists = ModeOff, a.Lists
	late.begin()
	run(freeFor, late)
	wantChanges(t, f, late)
	run(5*time.Minute, late)
	wantOn(t, f, late, "9.9.9.9")
	run(emptyFor, late)
	if len(late.told) > 0 || len(late.Lists.Lists()) > 0 {
		t.Fatalf("%+v", late.told)
	}
}

// From on to a dry run: the list is emptied, and then only looked at.
func TestKeepToDryRun(t *testing.T) {
	f, c, l := newFake(t)
	w := keeping(t, c, l, new(memShared).link())
	run(3*time.Minute, w)
	w.opt.Mode = ModeDryRun
	run(20*time.Minute, w)
	wantOn(t, f, w)
	wantChanges(t, f, w, "POST 2", "DELETE 2")
	if r := w.Report(false); r.Look == nil || r.Look.Add != 2 || r.Look.Entries != 0 || len(r.Old) > 0 {
		t.Fatalf("%+v", r.Look)
	}
}

// Another list in the settings: the one before is emptied, the new one filled.
func TestKeepOtherList(t *testing.T) {
	f, c, l := newFake(t)
	second, _, _ := newFake(t)
	second.list = strings.Repeat("2", 32)
	f.answer = func(w http.ResponseWriter, r *http.Request) bool {
		if strings.Contains(r.URL.Path, second.list) || strings.Contains(r.URL.Path, "bulk_operations") && len(second.ops) > 0 {
			second.Config.Handler.ServeHTTP(w, r)
			return true
		}
		return false
	}
	w := keeping(t, c, l, new(memShared).link())
	run(3*time.Minute, w)
	w.opt.List.ID = second.list
	run(5*time.Minute, w)
	wantOn(t, f, w)
	wantOn(t, second, w, "8.8.4.4", "8.8.8.8")
	run(emptyFor, w)
	if len(w.told) > 0 {
		t.Fatalf("%+v", w.told)
	}
	if got := w.Lists.Lists(); len(got) != 1 || got[0].List != second.list {
		t.Fatalf("%v", got)
	}
	// Back, with the second one gone from the account.
	w.opt.List.ID = testList
	f.answer = nil
	run(10*time.Minute, w)
	wantOn(t, f, w, "8.8.4.4", "8.8.8.8")
	if got := w.Lists.Lists(); len(got) != 1 || got[0].List != testList {
		t.Fatalf("%v", got)
	}
}

// A list that cannot be emptied any more is named to a person, once, and does
// not keep the one in use from being kept.
func TestKeepLeft(t *testing.T) {
	f, c, l := newFake(t)
	old := state.EdgeList{CDN: Cloudflare, Account: strings.Repeat("9", 32), List: strings.Repeat("8", 32)}
	w := keeping(t, c, l, new(memShared).link())
	if err := w.Lists.Keep(old); err != nil {
		t.Fatal(err)
	}
	run(3*time.Minute, w)
	wantOn(t, f, w, "8.8.4.4", "8.8.8.8")
	if got := w.Lists.Lists(); len(got) != 1 || got[0].Account != testAccount || len(w.told) != 1 || !strings.Contains(strings.Join(w.told[0].Lines, " "), "names another account") {
		t.Fatalf("%v %+v", got, w.told)
	}
	// Off, and the token is gone with the settings.
	w.opt = Options{Mode: ModeOff, Resync: w.opt.Resync}
	run(time.Hour, w)
	wantOn(t, f, w, "8.8.4.4", "8.8.8.8")
	r := w.Report(false)
	if len(w.told) != 2 || !strings.Contains(strings.Join(w.told[1].Lines, " "), "no token") || !strings.Contains(w.told[1].Title, "tempeh_blocks") || len(r.Old) != 1 || !strings.Contains(r.Old[0].Error, "no token") {
		t.Fatalf("%+v %+v", w.told, r.Old)
	}
	// It is back.
	w.opt.List = l
	run(freeFor+3*time.Minute, w)
	wantOn(t, f, w)
}

// No more than max_adds_per_hour go to the list; the last tenth is for bans a
// person made, which come first.
func TestKeepBudget(t *testing.T) {
	f, c, l := newFake(t)
	w := keeping(t, c, l, nil)
	w.opt.MaxAdds = 20
	var own []state.Ban
	for i := range 50 {
		own = append(own, ban(i, fmt.Sprintf("1.1.1.%d", i), state.OffenderReason+": x", 0))
	}
	w.set(own...)
	run(30*time.Minute, w)
	wantChanges(t, f, w, "POST 18")
	if r := w.Report(false); r.Look.Add != 32 || r.Adds.Error != "" {
		t.Fatalf("%+v", r.Look)
	}
	w.set(append(own, ban(60, "8.8.8.8", "", 0), ban(61, "8.8.4.4", "", 0), ban(62, "9.9.9.9", "", 0))...)
	run(20*time.Minute, w)
	wantChanges(t, f, w, "POST 2")
	run(time.Hour, w)
	if n := len(f.on()); n != 38 || len(w.told) > 0 {
		t.Fatalf("%d on the list, %+v", n, w.told)
	}
}

// With an attack going on for hours the list is changed every five minutes,
// and still each ban gets there and back in time.
func TestKeepPace(t *testing.T) {
	f, c, l := newFake(t)
	w := keeping(t, c, l, nil)
	w.set()
	var bans []state.Ban
	late := time.Duration(0)
	since := map[string]time.Time{}
	for i := range 6 * 60 { // a new ban each minute, for half an hour
		b := ban(i, fmt.Sprintf("1.1.%d.%d", i>>8, i&255), "", 0)
		b.Created, b.Expires = w.now, w.now.Add(30*time.Minute)
		bans = append(slices.DeleteFunc(bans, func(b state.Ban) bool { return !b.Expires.After(w.now) }), b)
		w.set(bans...)
		run(time.Minute, w)
		on := f.on()
		for _, ip := range on {
			if !slices.ContainsFunc(bans, func(b state.Ban) bool { return b.Value == ip && b.Expires.After(w.now) }) {
				if since[ip].IsZero() {
					since[ip] = w.now
				}
				late = max(late, w.now.Sub(since[ip]))
			}
		}
		for _, b := range bans {
			if w.now.Sub(b.Created) > 8*time.Minute && b.Expires.After(w.now) && !slices.Contains(on, b.Value) {
				t.Fatalf("%s is not on the list %v after it was banned", b.Value, w.now.Sub(b.Created))
			}
		}
	}
	if n := len(f.changes()); n > 6*2*16 {
		t.Fatalf("%d changes in six hours", n)
	} else if late > 7*time.Minute || len(w.told) > 0 {
		t.Fatalf("refused %v too long; %+v", late, w.told)
	}
}

// A token that may not change the list: the lead goes to a worker with
// another.
func TestKeepForbidden(t *testing.T) {
	f, c, l := newFake(t)
	shared := &memShared{}
	a, b := keeping(t, c, l, shared.link()), keeping(t, c, l, shared.link())
	b.Node, b.Lists = "b", a.Lists
	a.opt.List.Token = "read_" + strings.Repeat("a", 40)
	f.answer = func(w http.ResponseWriter, r *http.Request) bool {
		if r.Header.Get("Authorization") != "Bearer "+a.opt.List.Token {
			return false
		}
		if r.Method == "GET" {
			r.Header.Set("Authorization", "Bearer "+testToken)
			return false
		}
		w.WriteHeader(403)
		io.WriteString(w, `{"success":false,"errors":[{"code":10000,"message":"Authentication error"}]}`)
		return true
	}
	run(90*time.Second, a, b)
	if !strings.Contains(a.log.String(), "Account Filter Lists: Edit") || shared.leader == nil || shared.leader != b.Shared {
		t.Fatalf("%s", a.log)
	}
	run(3*time.Minute, a, b)
	wantOn(t, f, a, "8.8.4.4", "8.8.8.8")
	if r := b.Report(false); r.Adds.Error != "" {
		t.Fatalf("%+v", r.Adds)
	}
}

// What changes between the look and the change counts: a ban lifted then does
// not go to the list, and none does once the mode is off.
func TestKeepMeanwhile(t *testing.T) {
	for _, what := range []string{"lifted", "never", "off", "old look"} {
		f, c, l := newFake(t)
		w := keeping(t, c, l, nil)
		run(settle-tick, w)
		f.answer = func(_ http.ResponseWriter, r *http.Request) bool {
			if !strings.HasSuffix(r.URL.Path, "/items") || r.Method != "GET" {
				return false
			}
			switch what {
			case "lifted":
				w.set(ban(1, "8.8.8.8", "", time.Hour))
			case "never":
				w.cdn = []netip.Prefix{netip.MustParsePrefix("8.8.4.0/24")}
			case "off":
				w.opt.Mode = ModeOff
			}
			return false
		}
		if what == "old look" {
			reads := 0
			w.Pusher.Now = func() time.Time { // each look takes long
				if f.reads > reads {
					reads = f.reads
				}
				return w.now
			}
			w.Pusher.Bypassed = func() bool { w.now = w.now.Add(fresh + time.Second); return false }
		}
		w.step(context.Background())
		w.now = w.now.Add(tick)
		w.step(context.Background())
		switch got := strings.Join(f.on(), " "); {
		case (what == "lifted" || what == "never") && got != "8.8.8.8", what == "off" && got != "", what == "old look" && got != "":
			t.Errorf("%s: on the list %q\n%s", what, got, w.log)
		}
	}
}

// While everyone is let in, no more go to the list; what is to go still goes.
func TestKeepBypassed(t *testing.T) {
	f, c, l := newFake(t)
	w := keeping(t, c, l, nil)
	open := false
	w.Bypassed = func() bool { return open }
	run(3*time.Minute, w)
	open = true
	w.set(ban(1, "8.8.8.8", "", 0), ban(3, "9.9.9.9", "", 0))
	run(10*time.Minute, w)
	wantChanges(t, f, w, "POST 2", "DELETE 1")
	open = false
	run(2*time.Minute, w)
	wantChanges(t, f, w, "POST 1")
}

// Nobody looks at the list any more: each worker that is still there finds
// out by itself.
func TestKeepMissed(t *testing.T) {
	_, c, l := newFake(t)
	shared := &memShared{}
	a, b := keeping(t, c, l, shared.link()), keeping(t, c, l, shared.link())
	b.Node, b.Lists = "b", a.Lists
	b.Ready = func() bool { return false }
	run(20*time.Minute, a, b)
	if len(b.told) > 0 {
		t.Fatalf("%+v", b.told)
	}
	run(35*time.Minute, b)
	if len(b.told) != 1 || b.told[0].Severity != notify.Failure || !strings.Contains(b.told[0].Title, "No worker") {
		t.Fatalf("%+v", b.told)
	}
	a.now = b.now
	run(10*time.Minute, a, b)
	if len(b.told) != 2 || b.told[1].Severity != notify.Success {
		t.Fatalf("%+v", b.told)
	}
	run(35*time.Minute, b)
	if len(b.told) != 3 || b.told[2].Severity != notify.Failure {
		t.Fatalf("%+v", b.told)
	}
}

// Times a wrong clock set stop nothing for longer than a wait may be.
func TestKeepWrongClock(t *testing.T) {
	f, c, l := newFake(t, mine(1, "8.8.8.8"))
	shared := &memShared{}
	far := t0.Add(48 * time.Hour)
	shared.data, _ = json.Marshal(record{Check: Check{Of: "x", ID: testList, Next: far, Since: far, Oldest: far, Error: "x"}, Pause: far, Told: far, ToldOver: far, Asked: far,
		Adds: Writes{Error: "x", Since: far, Next: far, Step: 99}, Removals: Writes{Error: "x", Since: far, Next: far, Last: far, Step: -4},
		Open: &Operation{ID: strings.Repeat("0", 32), Account: testAccount, Kind: kindAdd, Since: far}})
	w := keeping(t, c, l, shared.link())
	w.set(ban(3, "9.9.9.9", "", 0))
	run(5*time.Minute, w)
	wantOn(t, f, w, "9.9.9.9")
}

// What Cloudflare says of a change may name an address: with pseudonyms it is
// not logged, and never kept or told.
func TestKeepNoAddress(t *testing.T) {
	for _, hide := range []bool{false, true} {
		f, c, l := newFake(t)
		w := keeping(t, c, l, nil)
		w.opt.NoAddress = hide
		w.set(ban(1, "8.8.8.8", "", 0))
		f.refusing(400, 10028, "POST")
		run(2*time.Hour, w)
		if logged := strings.Contains(w.log.String(), "8.8.8.8"); logged == hide {
			t.Errorf("hide %v:\n%s", hide, w.log)
		}
		data, _ := json.Marshal(w.rec)
		if text := string(data) + fmt.Sprint(w.told); strings.Contains(text, "8.8.8.8") || !strings.Contains(text, "code 10028") || len(w.told) != 1 {
			t.Errorf("hide %v: %s", hide, text)
		}
	}
}

// Bans come, end and are lifted while Cloudflare fails, workers restart and
// what they share goes away. Whatever happens, no entry of someone else's is
// touched; and once all is well again the list is what it should be.
func TestKeepAnything(t *testing.T) {
	for seed := range uint64(60) {
		r := rand.New(rand.NewPCG(seed, 1))
		theirs := cfItem{ID: "x", IP: "9.9.9.9", Comment: "our office"}
		f, c, l := newFake(t)
		shared := &memShared{}
		links := []*link{shared.link(), shared.link()}
		ws := []*worker{keeping(t, c, l, links[0]), keeping(t, c, l, links[1])}
		ws[1].Node, ws[1].Lists = "b", ws[0].Lists
		bad := 0
		f.answer = func(w http.ResponseWriter, _ *http.Request) bool {
			if r.IntN(100) >= bad {
				return false
			}
			w.WriteHeader([]int{429, 500, 502, 403}[r.IntN(4)])
			io.WriteString(w, `{"success":false,"errors":[{"code":10040,"message":"x"}]}`)
			return true
		}
		var bans []state.Ban
		n := 0
		tellAll := func() {
			for _, w := range ws {
				w.set(slices.Clone(bans)...)
			}
		}
		for range 80 {
			now := ws[0].now
			bans = slices.DeleteFunc(bans, func(b state.Ban) bool { return !b.Expires.IsZero() && !b.Expires.After(now) })
			switch r.IntN(12) {
			case 0, 1, 2, 3:
				n++
				b := ban(n, fmt.Sprintf("1.1.1.%d", r.IntN(40)), "", 0)
				if b.Created = now; r.IntN(3) > 0 {
					b.Expires = now.Add(time.Duration(10+r.IntN(60)) * time.Minute)
				}
				bans = append(bans, b)
			case 4:
				if len(bans) > 0 {
					bans = slices.Delete(bans, 0, 1)
				}
			case 5:
				bad = []int{0, 0, 20, 60, 100}[r.IntN(5)]
			case 6:
				ws[r.IntN(2)].yield()
			case 7:
				i := r.IntN(2)
				if links[i].down = []error{nil, errors.New("away")}[r.IntN(2)]; links[i].down != nil && r.IntN(2) == 0 {
					ws[i].keeper.until = time.Now().Add(-time.Second) // for long
					if shared.leader == links[i] {
						shared.leader = nil
					}
				}
			case 8:
				f.slow, f.fails = []int{0, 0, 3, 20}[r.IntN(4)], []string{"", "", "", "boom"}[r.IntN(4)]
			case 9: // a restart
				i := r.IntN(2)
				w := keeping(t, c, l, links[i])
				ws[i].yield()
				w.Node, w.Lists, w.now = ws[i].Node, ws[i].Lists, now
				w.begin()
				ws[i] = w
			case 10:
				ws[0].opt.Mode, ws[1].opt.Mode = []string{ModeOn, ModeOn, ModeOff, ModeDryRun}[r.IntN(4)], ModeOn
			case 11:
				if f.mu.Lock(); !slices.Contains(f.items, theirs) {
					f.items = append(f.items, theirs)
				} else {
					f.items = slices.DeleteFunc(f.items, func(it cfItem) bool { return it == theirs })
				}
				f.mu.Unlock()
			}
			had := slices.Contains(f.on(), "9.9.9.9")
			tellAll()
			run(time.Duration(1+r.IntN(8))*time.Minute, ws...)
			if had != slices.Contains(f.on(), "9.9.9.9") {
				t.Fatalf("seed %d: what someone else put on the list was touched", seed)
			}
		}
		bad, f.slow, f.fails = 0, 0, ""
		for _, op := range f.ops {
			for op.left > 0 {
				op.goOn()
			}
		}
		links[0].down, links[1].down = nil, nil
		f.items = slices.DeleteFunc(f.items, func(it cfItem) bool { return it == theirs })
		ws[0].opt.Mode = ModeOn
		now := ws[0].now
		bans = slices.DeleteFunc(bans, func(b state.Ban) bool { return !b.Expires.IsZero() && b.Expires.Before(now.Add(4*time.Hour)) })
		tellAll()
		run(4*time.Hour, ws...)
		want := map[string]bool{}
		for _, b := range bans {
			want[b.Value] = true
		}
		got := f.on()
		for _, ip := range got {
			if !want[ip] {
				t.Fatalf("seed %d: %s is still on the list\n%s\n%s", seed, ip, ws[0].log, ws[1].log)
			}
		}
		if len(got) != len(want) {
			t.Fatalf("seed %d: %q, want %v\n%s\n%s", seed, got, want, ws[0].log, ws[1].log)
		}
	}
}
