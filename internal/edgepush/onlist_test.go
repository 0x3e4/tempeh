package edgepush

import (
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/0x3e4/tempeh/internal/state"
)

// wantOnList checks what w says of each ban for the list: "8.8.8.8 yes", no,
// or ? where it does not know.
func wantOnList(t *testing.T, w *worker, want ...string) {
	t.Helper()
	var got []string
	r := w.Report(true)
	for _, e := range r.Entries {
		s := "?"
		if e.OnList != nil {
			s = map[bool]string{true: "yes", false: "no"}[*e.OnList]
		}
		got = append(got, e.Prefix.Addr().String()+" "+s)
	}
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Fatalf("%s says %q, want %q\n%+v", w.Node, got, want, r.Look)
	}
	if r.Look != nil && r.Look.Known != nil {
		t.Fatalf("what the workers tell each other is in the report: %+v", r.Look.Known)
	}
}

// Which bans are on the list only the worker that keeps it reads; every other
// one says the same.
func TestOnList(t *testing.T) {
	f, c, l := newFake(t)
	shared := &memShared{}
	a, b := keeping(t, c, l, shared.link()), keeping(t, c, l, shared.link())
	b.Node, b.Lists = "b", a.Lists
	for _, w := range []*worker{a, b} {
		wantOnList(t, w, "8.8.8.8 ?", "8.8.4.4 ?") // nobody has looked
	}
	run(tick, a, b)
	run(tick, a, b)
	for _, w := range []*worker{a, b} {
		wantOnList(t, w, "8.8.8.8 no", "8.8.4.4 no") // read, and not settled
	}
	run(3*time.Minute, a, b)
	for _, w := range []*worker{a, b} {
		wantOnList(t, w, "8.8.8.8 yes", "8.8.4.4 yes")
	}
	// One made a moment ago is not there, though nobody has said so yet, nor
	// is one that ends too soon to be put there.
	fresh, late := ban(3, "9.9.9.9", "", time.Hour), ban(4, "9.9.9.10", "", time.Hour)
	fresh.Created, late.Created, late.Expires = a.now, t0.Add(-time.Hour), a.now.Add(3*time.Minute)
	for _, w := range []*worker{a, b} {
		w.set(append(slices.Clone(w.bans.list), fresh)...)
		wantOnList(t, w, "8.8.8.8 yes", "8.8.4.4 yes", "9.9.9.9 no")
		w.set(append(slices.Clone(w.bans.list), late)...)
	}
	run(2*time.Minute, a, b)
	for _, w := range []*worker{a, b} {
		wantOnList(t, w, "8.8.8.8 yes", "8.8.4.4 yes", "9.9.9.9 yes", "9.9.9.10 no")
	}
	// What was on it when it could last be read still is.
	f.answer = func(w http.ResponseWriter, _ *http.Request) bool {
		w.WriteHeader(http.StatusBadGateway)
		return true
	}
	run(20*time.Minute, a, b)
	if r := b.Report(false); r.Look.Error == "" {
		t.Fatalf("%+v", r.Look)
	}
	for _, w := range []*worker{a, b} {
		wantOnList(t, w, "8.8.8.8 yes", "8.8.4.4 yes", "9.9.9.9 yes", "9.9.9.10 no")
	}
	// Neither does a list that is only to be emptied say it, nor what the
	// report has of it.
	if r := b.Report(false); r.Look.Entries != 3 {
		t.Fatalf("%+v", r.Look)
	}
	b.opt.Cloudflare.List = strings.Repeat("0b", 16)
	wantOnList(t, b, "8.8.8.8 ?", "8.8.4.4 ?", "9.9.9.9 ?", "9.9.9.10 ?")
	if r := b.Report(true); len(r.Old) != 1 || r.Old[0].Known != nil || r.Old[0].Entries != 3 {
		t.Fatalf("%+v", r.Old)
	}
	b.opt.Cloudflare.List = l.List
	// A dry run puts nothing there.
	b.opt.Mode = ModeDryRun
	wantOnList(t, b, "8.8.8.8 ?", "8.8.4.4 ?", "9.9.9.9 ?", "9.9.9.10 ?")
}

// A ban counts as on the list as soon as Cloudflare says the change is made,
// not only when the list is read again; while it does not say so, whether it
// is there is not known.
func TestOnListAsked(t *testing.T) {
	f, c, l := newFake(t)
	shared := &memShared{}
	a, b := keeping(t, c, l, shared.link()), keeping(t, c, l, shared.link())
	b.Node, b.Lists = "b", a.Lists
	asked := func() bool { return len(f.changes()) > 0 }
	for range 20 {
		if run(tick, a, b); asked() {
			break
		}
	}
	for _, w := range []*worker{a, b} {
		wantOnList(t, w, "8.8.8.8 yes", "8.8.4.4 yes")
		if r := w.Report(false); r.Look.Entries != 2 || r.Look.Add != 0 {
			t.Fatalf("%+v", r.Look)
		}
	}
	// Lifted before the list is read again: it is known to be on it.
	for _, w := range []*worker{a, b} {
		w.set(w.bans.list[1:]...)
	}
	f.answer = func(w http.ResponseWriter, r *http.Request) bool {
		if r.Method != http.MethodDelete {
			return false
		}
		w.WriteHeader(http.StatusBadGateway)
		return true
	}
	lifted := a.now
	run(tick, a, b)
	if r := b.Report(false); r.Look.Remove != 1 {
		t.Fatalf("%+v", r.Look)
	}
	// How long it is overdue counts from then, not from when the list, read
	// again, tells its id.
	run(overdueAfter+2*tick, a, b)
	if r := b.Report(false); r.Look.Overdue != 1 || r.Look.Oldest.Sub(lifted) > tick {
		t.Fatalf("lifted at %s: %+v", lifted, r.Look)
	}

	f, c, l = newFake(t)
	f.slow = 1000 // never done
	shared = &memShared{}
	a, b = keeping(t, c, l, shared.link()), keeping(t, c, l, shared.link())
	b.Node, b.Lists = "b", a.Lists
	for range 20 {
		if run(tick, a, b); asked() {
			break
		}
	}
	for _, w := range []*worker{a, b} {
		wantOnList(t, w, "8.8.8.8 ?", "8.8.4.4 ?")
	}
	// A person has the other worker look: the list does not have them, and the
	// change may still come.
	b.now = b.now.Add(2 * time.Minute)
	if err := b.Look(t.Context(), true); err != nil {
		t.Fatal(err)
	}
	wantOnList(t, b, "8.8.8.8 ?", "8.8.4.4 ?")
}

// The workers tell each other the fewer of those that are on the list and those
// that are not, and nothing when both are too many.
func TestOnListMany(t *testing.T) {
	entry := func(n int) Entry { return Entry{Ban: fmt.Sprintf("%012x", n)} }
	var plan []Entry
	for n := range 2*maxKnown + 2 {
		plan = append(plan, entry(n))
	}
	for name, c := range map[string]struct {
		plan, on int
		told     int // how many are named; -1: not known
		those    bool
	}{
		"none for it":    {0, 0, 0, true},
		"all are there":  {9, 9, 0, false},
		"none is there":  {9, 0, 0, true},
		"few are there":  {2*maxKnown + 2, maxKnown, maxKnown, true},
		"few are not":    {2*maxKnown + 2, maxKnown + 2, maxKnown, false},
		"half are there": {2*maxKnown + 2, maxKnown + 1, -1, false},
	} {
		k := knownOf(plan[:c.plan], func(e Entry) bool { return e.Ban < entry(c.on).Ban })
		if c.told < 0 {
			if k != nil {
				t.Errorf("%s: %d named", name, len(k.Bans))
			}
			continue
		}
		if k == nil || len(k.Bans) != c.told || k.On != c.those {
			t.Errorf("%s: %+v", name, k)
			continue
		}
		has := k.has()
		for n, e := range plan[:c.plan] {
			if has(e.Ban) != (n < c.on) {
				t.Errorf("%s: %d is said to be there: %v", name, n, has(e.Ban))
				break
			}
		}
	}
}

// The addresses of the bans are not in what the workers share: their ids do.
func TestOnListShared(t *testing.T) {
	_, c, l := newFake(t)
	shared := &memShared{}
	w := keeping(t, c, l, shared.link())
	w.set(ban(1, "8.8.8.8", "", time.Hour), ban(2, "8.8.4.4", state.OffenderReason, time.Hour))
	run(tick, w)
	run(tick, w)
	if s := string(shared.data); !strings.Contains(s, `"known":`) || strings.Contains(s, "8.8.") {
		t.Fatalf("%s", s)
	}
}

// A list that cannot be read to its end says nothing of the bans that were not
// seen on it: what was known before stays, and else none of it is known.
func TestOnListPartial(t *testing.T) {
	f, c, l := newFake(t)
	shared := &memShared{}
	w := keeping(t, c, l, shared.link())
	w.opt.Rules.MaxEntries = 5000
	var bans []state.Ban
	for i := range 600 {
		bans = append(bans, ban(i, fmt.Sprintf("1.1.%d.%d", i>>8, i&255), "", 0))
	}
	w.set(bans...)
	says := func(w *worker, want string) {
		t.Helper()
		n := map[string]int{}
		for _, e := range w.Report(true).Entries {
			switch {
			case e.OnList == nil:
				n["?"]++
			case *e.OnList:
				n["yes"]++
			default:
				n["no"]++
			}
		}
		if len(n) != 1 || n[want] != 600 {
			t.Fatalf("says %v, want %s of all", n, want)
		}
	}
	run(3*time.Minute, w)
	run(20*time.Minute, w)
	says(w, "yes")
	f.answer = func(w http.ResponseWriter, r *http.Request) bool {
		if r.Method == http.MethodGet && r.URL.Query().Get("cursor") != "" {
			w.WriteHeader(http.StatusInternalServerError)
			return true
		}
		return false
	}
	f.reads = 0
	run(20*time.Minute, w)
	if f.reads == 0 || w.Report(false).Look.Error == "" {
		t.Fatalf("read %d times: %+v", f.reads, w.Report(false).Look)
	}
	says(w, "yes")
	// One that knows nothing from before.
	anew := keeping(t, c, l, new(memShared).link())
	anew.opt.Rules.MaxEntries, anew.Lists, anew.now = 5000, w.Lists, w.now
	anew.begin()
	anew.set(bans...)
	run(5*time.Minute, anew)
	says(anew, "?")
}

// What a report says is its own: the plan, which is kept, does not have it.
func TestOnListPlanKept(t *testing.T) {
	_, c, l := newFake(t)
	w := keeping(t, c, l, new(memShared).link())
	run(3*time.Minute, w)
	wantOnList(t, w, "8.8.8.8 yes", "8.8.4.4 yes")
	plan, _ := w.planned(w.options())
	for _, e := range plan {
		if e.OnList != nil {
			t.Fatalf("the plan has it: %+v", e)
		}
	}
}

// A list that is not there any more holds nobody, whatever it held before.
func TestOnListGone(t *testing.T) {
	f, c, l := newFake(t)
	shared := &memShared{}
	a, b := keeping(t, c, l, shared.link()), keeping(t, c, l, shared.link())
	b.Node, b.Lists = "b", a.Lists
	run(3*time.Minute, a, b)
	wantOnList(t, b, "8.8.8.8 yes", "8.8.4.4 yes")
	f.answer = func(w http.ResponseWriter, _ *http.Request) bool {
		w.WriteHeader(http.StatusNotFound)
		return true
	}
	run(20*time.Minute, a, b)
	for _, w := range []*worker{a, b} {
		if r := w.Report(false); r.Look.Error == "" || r.Look.Entries != 0 {
			t.Fatalf("%+v", r.Look)
		}
		wantOnList(t, w, "8.8.8.8 ?", "8.8.4.4 ?")
	}
}
