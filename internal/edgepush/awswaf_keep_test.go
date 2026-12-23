package edgepush

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/0x3e4/tempeh/internal/state"
)

func ban6(n int, ip string) state.Ban { return ban(n, ip, "", time.Hour) }

// The two sets are kept as one list, each noted once it is written to.
func TestAWSKept(t *testing.T) {
	f, c, l := newAWS(t)
	shared := &memShared{}
	a, b := keeping(t, c, l, shared.link()), keeping(t, c, l, shared.link())
	b.Node, b.Lists = "b", a.Lists
	run(3*time.Minute, a, b)
	wantChanges(t, f, a, "tempeh-v4 +2 -0")
	if ls := a.Lists.Lists(); !slices.Equal(ls, awsLists(setV4)) {
		t.Fatalf("%+v", ls)
	}
	wantOnList(t, b, "8.8.8.8 yes", "8.8.4.4 yes")
	for _, w := range []*worker{a, b} {
		w.set(w.bans.list[0], ban6(3, "2620:fe::fe"))
	}
	run(3*time.Minute, a, b)
	wantChanges(t, f, a, "tempeh-v4 +0 -1", "Tempeh_v6 +1 -0")
	wantAWS(t, f, a, "2620:fe::fe/128", "8.8.8.8/32")
	r := b.Report(false)
	if r.Provider != AWSWAF || r.Look.CDN != AWSWAF || r.Look.List != "tempeh-v4 + Tempeh_v6" || r.Look.Entries != 2 || r.Look.V6 != 0 || r.Look.Error != "" || r.Open != nil || r.Adds.Last.IsZero() || r.Removals.Last.IsZero() {
		t.Fatalf("%+v %+v", r, r.Look)
	}
	f.gets = 0
	run(14*time.Minute, a, b)
	if wantChanges(t, f, a); f.gets > 6 {
		t.Fatalf("read %d times in quiet minutes", f.gets)
	}
	// Off, both are emptied, each named with what it holds, and forgotten.
	if ls := a.Lists.Lists(); !slices.Equal(ls, awsLists(setV6, setV4)) {
		t.Fatalf("%+v", ls)
	}
	a.opt.Mode, b.opt.Mode = ModeOff, ModeOff
	for _, w := range []*worker{a, b} {
		r := w.Report(false)
		if len(r.Old) != 2 || r.Old[0].List != "Tempeh_v6" || r.Old[0].Entries != 1 || r.Old[1].List != "tempeh-v4" || r.Old[1].Entries != 1 || r.Old[1].V6 != 0 || r.Old[1].ID != setV4 || r.Old[1].CDN != AWSWAF {
			t.Fatalf("%+v", r.Old)
		}
	}
	run(30*time.Minute, a, b)
	if on, ls := f.on(), a.Lists.Lists(); len(on)+len(ls) != 0 {
		t.Fatalf("%q %+v\n%s", on, ls, a.log)
	}
	if len(a.told)+len(b.told) != 0 {
		t.Fatalf("%+v %+v", a.told, b.told)
	}
	for _, ip := range []string{"8.8.8.8", "2620:fe"} {
		if strings.Contains(a.log.String()+b.log.String(), ip) {
			t.Fatalf("%s is in the log:\n%s", ip, a.log)
		}
	}
}

// All of it goes in one change, whatever the other CDNs take at once.
func TestAWSBatch(t *testing.T) {
	f, c, l := newAWS(t)
	w := keeping(t, c, l, nil)
	w.opt.MaxAdds, w.opt.Rules.MaxEntries = 5000, 5000
	var bans []state.Ban
	for i := range 2500 {
		bans = append(bans, ban(i+1, netipOf(i), "", 0))
	}
	w.set(bans...)
	run(3*time.Minute, w)
	wantChanges(t, f, w, "tempeh-v4 +2500 -0")
	w.set()
	run(3*time.Minute, w)
	wantChanges(t, f, w, "tempeh-v4 +0 -2500")
}

// A set for IPv4 that is full keeps no ban out of the one for IPv6, also one
// that comes when it has been so for hours.
func TestAWSOneFull(t *testing.T) {
	f, c, l := newAWS(t)
	w := keeping(t, c, l, nil)
	w.opt.MaxAdds, w.opt.Rules.MaxEntries, w.opt.Rules.Room = 5000, 5000, 2
	w.set(ban(1, "8.8.8.1", "", 0), ban(2, "8.8.8.2", "", 0), ban(3, "8.8.8.3", "", 0))
	run(3*time.Hour, w)
	wantChanges(t, f, w, "tempeh-v4 +2 -0")
	w.set(append(slices.Clone(w.bans.list), ban(4, "2620:fe::fe", "", 0))...)
	run(3*time.Minute, w)
	wantChanges(t, f, w, "Tempeh_v6 +1 -0")
	if r := w.Report(false); r.Held[WhyFull] != 1 || r.Look.Entries != 3 || r.Adds.Error != "" {
		t.Fatalf("%+v %+v", r, r.Look)
	}
}

func netipOf(i int) string {
	return "8.8." + strconv.Itoa(i>>8) + "." + strconv.Itoa(i&255)
}

// A set with addresses and no mark of tempeh's is someone else's: nothing is
// added to it or taken off it. Nor to one another tempeh marked.
func TestAWSNotOurs(t *testing.T) {
	for want, about := range map[string]string{
		"holds entries tempeh did not make":  "the office",
		"another tempeh's: give each tempeh": awsMark("ffffffff"),
	} {
		f, c, l := newAWS(t, "192.0.2.1/32")
		f.sets[setV4].about = about
		w := keeping(t, c, l, nil)
		run(20*time.Minute, w)
		wantChanges(t, f, w)
		if r := w.Report(false); !strings.Contains(r.Look.Error, want) || r.Look.Entries != 0 || r.Look.Add != 2 || strings.Contains(r.Look.Error, "bans that are over") || about == "the office" && r.Look.Example != "192.0.2.1/32" {
			t.Fatalf("%+v, want %q", r.Look, want)
		}
		if ls := w.Lists.Lists(); len(ls) != 0 {
			t.Fatalf("%+v", ls)
		}
		// Once it is empty it is tempeh's, whatever it says.
		f.sets[setV4].addresses, f.sets[setV4].lock = []string{}, 5
		run(7*time.Minute, w)
		wantAWS(t, f, w, "8.8.4.4/32", "8.8.8.8/32")
		if f.sets[setV4].about != awsMark(w.Lists.IDs()[0]) {
			t.Fatalf("%q", f.sets[setV4].about)
		}
	}
}

// Whoever fills the empty set between tempeh's look and its change keeps what
// they put there.
func TestAWSBetween(t *testing.T) {
	f, c, l := newAWS(t)
	w := keeping(t, c, l, nil)
	f.answer = func(_ http.ResponseWriter, _ *http.Request, op string) bool {
		if op == "UpdateIPSet" {
			f.mu.Lock()
			f.sets[setV4].addresses, f.sets[setV4].lock = []string{"192.0.2.1/32"}, 5
			f.mu.Unlock()
			f.answer = nil
		}
		return false
	}
	until(t, 5*time.Minute, func() bool { return f.answer == nil }, w)
	if r := w.Report(false); !strings.Contains(r.Adds.Error, "someone else changed") {
		t.Fatalf("%+v", r.Adds)
	}
	// Nor is it taken for tempeh's own later, as tempeh never wrote to it.
	run(20*time.Minute, w)
	if r := w.Report(false); !strings.Contains(r.Look.Error, "did not make") {
		t.Fatalf("%+v\n%s", r.Look, w.log)
	}
	w.opt.Mode = ModeOff
	run(30*time.Minute, w)
	wantChanges(t, f, w)
	wantAWS(t, f, w, "192.0.2.1/32")
	if ls := w.Lists.Lists(); len(ls) != 0 {
		t.Fatalf("%+v", ls)
	}
}

// Nor one tempeh was about to fill: the change never got there, or it ended
// before it asked for one. Then a person filled the set.
func TestAWSNeverFilled(t *testing.T) {
	for _, how := range []string{"lost", "ended"} {
		f, c, l := newAWS(t)
		w := keeping(t, c, l, nil)
		var lost atomic.Bool
		if how == "lost" {
			f.answer = func(_ http.ResponseWriter, _ *http.Request, op string) bool {
				if op != "UpdateIPSet" || lost.Swap(true) {
					return false
				}
				panic(http.ErrAbortHandler)
			}
			until(t, 5*time.Minute, lost.Load, w)
		} else if err := w.Lists.Keep(awsLists(setV4)[0]); err != nil {
			t.Fatal(err)
		}
		f.mu.Lock()
		f.sets[setV4] = &fakeSet{version: "IPV4", about: "blocked by hand", addresses: []string{"192.0.2.1/32", "8.8.8.8/32"}, lock: 5}
		f.mu.Unlock()
		run(40*time.Minute, w)
		if r := w.Report(false); !strings.Contains(r.Look.Error, "did not make") {
			t.Fatalf("%s: %+v\n%s", how, r.Look, w.log)
		}
		w.opt.Mode = ModeOff
		run(40*time.Minute, w)
		wantChanges(t, f, w)
		if f.sets[setV4].about != "blocked by hand" {
			t.Fatalf("%s: %q", how, f.sets[setV4].about)
		}
	}
}

// With the wrong sets named, those of others stay as they are, also once that
// is put right, and bans that are over go from tempeh's own.
func TestAWSWrongSets(t *testing.T) {
	const six, four = "office-allow-v6/" + "a1b2c3d4-5678-90ab-cdef-777777777777", "office-v4/" + "a1b2c3d4-5678-90ab-cdef-888888888888"
	for name, id := range map[string]string{"swapped": six + "," + setV4, "two for IPv4": setV4 + "," + four} {
		for _, fixed := range []bool{false, true} {
			f, c, l := newAWS(t)
			f.sets[six] = &fakeSet{version: "IPV6", about: "our office", addresses: []string{"2620:fe::/48"}}
			f.sets[four] = &fakeSet{version: "IPV4", about: "by hand", addresses: []string{"8.8.8.8/32", "192.0.2.1/32"}}
			w := keeping(t, c, l, nil)
			w.opt.List.ID = setV4
			run(3*time.Minute, w)
			wantChanges(t, f, w, "tempeh-v4 +2 -0")
			w.opt.List.ID = id
			if fixed {
				until(t, 5*time.Minute, func() bool { l := w.Report(false).Look; return l != nil && l.ID == id && l.Error != "" }, w)
				w.opt.List.ID = setV4
			}
			run(20*time.Minute, w)
			w.set(w.bans.list[1])
			run(5*time.Minute, w)
			wantChanges(t, f, w, "tempeh-v4 +0 -1")
			w.opt.Mode = ModeOff
			run(30*time.Minute, w)
			wantChanges(t, f, w, "tempeh-v4 +0 -1")
			if ls := w.Lists.Lists(); len(ls) != 0 || len(f.sets[six].addresses) != 1 || len(f.sets[four].addresses) != 2 {
				t.Fatalf("%s, %v: %+v\n%s", name, fixed, ls, w.log)
			}
		}
	}
}

// Of two sets the first was filled and the second not: the first is still
// known as tempeh's.
func TestAWSHalf(t *testing.T) {
	f, c, l := newAWS(t)
	w := keeping(t, c, l, nil)
	w.set(ban(1, "8.8.8.8", "", time.Hour), ban6(2, "2620:fe::fe"))
	n := 0
	f.answer = func(rw http.ResponseWriter, _ *http.Request, op string) bool {
		if op != "UpdateIPSet" {
			return false
		}
		if n++; n != 2 {
			return false
		}
		awsNo(rw, 400, "WAFInvalidParameterException", "x")
		return true
	}
	until(t, 5*time.Minute, func() bool { return n > 1 }, w)
	if !w.Lists.Filled(awsLists(setV4)[0]) || w.Lists.Filled(awsLists(setV6)[0]) {
		t.Fatalf("%+v", w.Lists.Lists())
	}
	w.opt.Mode = ModeOff
	run(20*time.Minute, w)
	if on := f.on(); len(on)+len(w.Lists.Lists()) != 0 {
		t.Fatalf("%q\n%s", on, w.log)
	}
}

// Lifted at once, its ban does not wait there for the next resync, whatever AWS
// said of the second set. Nor does the one set keep people in the other.
func TestAWSHalfLifted(t *testing.T) {
	for _, typ := range []string{"ThrottlingException", "AccessDeniedException", "WAFInvalidParameterException", "WAFInternalErrorException"} {
		for _, stuck := range []string{uuid4, uuid6} {
			f, c, l := newAWS(t)
			w := keeping(t, c, l, nil)
			w.set(ban(1, "8.8.8.8", "", time.Hour), ban6(2, "2620:fe::fe"))
			n := 0
			f.answer = func(rw http.ResponseWriter, r *http.Request, op string) bool {
				if op != "UpdateIPSet" || !asks(r, stuck) {
					return false
				}
				n++
				awsNo(rw, map[bool]int{true: 500, false: 400}[typ == "WAFInternalErrorException"], typ, "x")
				return true
			}
			until(t, 5*time.Minute, func() bool { return n > 0 }, w)
			w.set()
			if took := until(t, time.Hour, func() bool { return len(f.on()) == 0 }, w); took > 4*time.Minute {
				t.Errorf("%s, %s: %s\n%s", typ, stuck, took, w.log)
			}
		}
	}
}

// A set AWS fails to change for hours does not keep people in the other one.
func TestAWSOneStuck(t *testing.T) {
	for status, typ := range map[int]string{500: "WAFInternalErrorException", 403: "AccessDeniedException"} {
		f, c, l := newAWS(t)
		w := keeping(t, c, l, nil)
		w.set(ban(1, "8.8.8.8", "", 0), ban6(2, "2620:fe::fe"))
		run(3*time.Minute, w)
		f.answer = func(rw http.ResponseWriter, r *http.Request, op string) bool {
			if op != "UpdateIPSet" || !asks(r, uuid4) {
				return false
			}
			awsNo(rw, status, typ, "x")
			return true
		}
		w.set()
		run(5*time.Minute, w)
		wantAWS(t, f, w, "8.8.8.8/32")
		run(time.Hour, w)
		if r := w.Report(false); r.Look.Overdue != 1 || r.Removals.Error == "" {
			t.Fatalf("%s: %+v %+v", typ, r.Look, r.Removals)
		}
	}
}

// asks reports whether the request is for the set with this id.
func asks(r *http.Request, id string) bool {
	body, _ := io.ReadAll(r.Body)
	r.Body = io.NopCloser(bytes.NewReader(body))
	return strings.Contains(string(body), id)
}

// Who is in a set that cannot be read stays counted, as does since when they
// were to be out, and is out once it can be read.
func TestAWSHalfUnread(t *testing.T) {
	f, c, l := newAWS(t)
	sh := &memShared{}
	w := keeping(t, c, l, sh.link())
	w.set(ban(1, "8.8.8.8", "", 0), ban6(2, "2620:fe::fe"))
	run(3*time.Minute, w)
	f.answer = func(rw http.ResponseWriter, r *http.Request, _ string) bool {
		if !asks(r, uuid6) {
			return false
		}
		awsNo(rw, 403, "AccessDeniedException", "x")
		return true
	}
	run(20*time.Minute, w)
	w.set(w.bans.list[0])
	run(time.Hour, w)
	if r := w.Report(false); r.Look.Entries != 2 || r.Look.Remove != 1 || r.Look.Overdue != 1 || !r.Look.Blind || !strings.Contains(r.Look.Error, "Tempeh_v6") {
		t.Fatalf("%+v\n%s", r.Look, w.log)
	}
	if last := w.told[len(w.told)-1]; !strings.Contains(last.Title, "still refused") {
		t.Fatalf("told %+v", w.told)
	}
	// Another worker that takes over knows how many there were.
	w.yield()
	was := w.Report(false).Look
	b := keeping(t, c, l, sh.link())
	b.Lists, b.now = w.Lists, w.now
	b.set() // the other one, too, just now
	run(3*time.Hour, b)
	wantAWS(t, f, b, "2620:fe::fe/128")
	if r := b.Report(false); r.Look.Entries != 1 || !r.Look.Blind || r.Look.Remove != 1 || r.Look.Overdue != 1 || !r.Look.Oldest.Equal(was.Oldest) {
		t.Fatalf("%+v, was %+v\n%s", r.Look, was, b.log)
	}
	f.answer = nil
	run(7*time.Minute, b)
	wantAWS(t, f, b)
	if r := b.Report(false); r.Look.Entries != 0 || r.Look.Error != "" || r.Look.Blind || r.Look.Overdue != 0 || r.Look.Remove != 0 {
		t.Fatalf("%+v", r.Look)
	}
	// Whoever is to go from now on is not late yet.
	b.set(ban(3, "9.9.9.9", "", 0))
	run(3*time.Minute, b)
	wantAWS(t, f, b, "9.9.9.9/32")
	f.answer = func(rw http.ResponseWriter, _ *http.Request, op string) bool {
		if op == "UpdateIPSet" {
			awsNo(rw, 403, "AccessDeniedException", "x")
			return true
		}
		return false
	}
	b.set()
	run(3*time.Minute, b)
	if r := b.Report(false); r.Look.Remove != 1 || r.Look.Overdue != 0 {
		t.Fatalf("%+v\n%s", r.Look, b.log)
	}
}

// Nor when edge_push is switched off after another worker took over.
func TestAWSHalfUnreadTwice(t *testing.T) {
	f, c, l := newAWS(t)
	sh := &memShared{}
	w := keeping(t, c, l, sh.link())
	w.set(ban(1, "8.8.8.8", "", 0), ban6(2, "2620:fe::fe"))
	run(3*time.Minute, w)
	f.answer = func(rw http.ResponseWriter, r *http.Request, _ string) bool {
		if !asks(r, uuid6) {
			return false
		}
		awsNo(rw, 403, "AccessDeniedException", "x")
		return true
	}
	run(20*time.Minute, w)
	w.set(w.bans.list[0])
	run(time.Hour, w)
	was := w.Report(false).Look
	if was.Overdue != 1 {
		t.Fatalf("%+v", was)
	}
	w.yield()
	b := keeping(t, c, l, sh.link())
	b.Lists, b.now = w.Lists, w.now
	b.set(w.bans.list...)
	run(time.Hour, b)
	unread := f.answer
	f.answer = func(rw http.ResponseWriter, r *http.Request, op string) bool {
		if op == "UpdateIPSet" {
			awsNo(rw, 403, "AccessDeniedException", "x")
			return true
		}
		return unread(rw, r, op)
	}
	b.set() // the other one is late, too, but not as long
	run(time.Hour, b)
	if c := b.Report(false).Look; c.Overdue != 2 || c.Remove != 2 || !c.Oldest.Equal(was.Oldest) {
		t.Fatalf("%+v, was %+v\n%s", c, was, b.log)
	}
	f.answer = unread
	b.opt.Mode = ModeOff
	run(time.Hour, b)
	if old := b.Report(false).Old; len(old) != 1 || old[0].Overdue != 1 || !old[0].Oldest.Equal(was.Oldest) {
		t.Fatalf("%+v, was %+v\n%s", old, was, b.log)
	}
}

// One set may not be changed, and no answer comes for the other: it is read
// again, as the change may have been made.
func TestAWSOnePart(t *testing.T) {
	f, c, l := newAWS(t)
	w := keeping(t, c, l, nil)
	w.set(ban(1, "8.8.8.8", "", 0), ban(2, "2620:fe::fe", "", 0))
	run(3*time.Minute, w)
	var lost atomic.Bool
	f.answer = func(rw http.ResponseWriter, r *http.Request, op string) bool {
		switch {
		case op != "UpdateIPSet":
			return false
		case asks(r, uuid4):
			awsNo(rw, 403, "AccessDeniedException", "x")
		case lost.Load():
			panic(http.ErrAbortHandler)
		default:
			awsNo(rw, 500, "WAFInternalErrorException", "x")
		}
		return true
	}
	for _, how := range []bool{false, true} {
		lost.Store(how)
		at := seen(t, c, l)
		var a *APIError
		made, err := c.Remove(context.Background(), at, []string{setV4 + " 8.8.8.8/32", setV6 + " 2620:fe::fe/128"})
		if !errors.As(err, &a) || !a.Refused() || made != (Carried{Part: true}) {
			t.Fatalf("no answer %v: %+v %v", how, made, err)
		}
	}
}

// Nor is it forgotten once each set is on its own, or the other one is changed.
func TestAWSHalfUnreadChanged(t *testing.T) {
	const third = "tempeh-v4b/" + "a1b2c3d4-5678-90ab-cdef-999999999999"
	for _, how := range []string{"off", "other set"} {
		f, c, l := newAWS(t)
		f.sets[third] = &fakeSet{version: "IPV4", addresses: []string{}}
		w := keeping(t, c, l, nil)
		w.set(ban(1, "8.8.8.8", "", 0), ban6(2, "2620:fe::fe"))
		run(3*time.Minute, w)
		f.answer = func(rw http.ResponseWriter, r *http.Request, _ string) bool {
			if !asks(r, uuid6) {
				return false
			}
			awsNo(rw, 403, "AccessDeniedException", "x")
			return true
		}
		run(20*time.Minute, w)
		w.set(w.bans.list[0])
		run(time.Hour, w)
		was := w.Report(false).Look
		look := func() Check { return *w.Report(false).Look }
		if how == "off" {
			w.opt.Mode = ModeOff
			look = func() Check { return w.Report(false).Old[0] }
		} else {
			w.opt.List.ID = third + "," + setV6
		}
		run(26*time.Hour, w)
		if c := look(); !strings.Contains(c.ID, setV6) || !strings.Contains(c.List, "Tempeh_v6") || c.Overdue != 1 || !c.Oldest.Equal(was.Oldest) || !c.Blind {
			t.Fatalf("%s: %+v, was %+v\n%s", how, c, was, w.log)
		}
		if last := w.told[len(w.told)-1]; !strings.Contains(last.Title, "still refused") {
			t.Fatalf("%s: told %+v", how, w.told)
		}
		f.answer = nil
		run(15*time.Minute, w)
		if slices.Contains(f.on(), "2620:fe::fe/128") || how == "other set" && look().Overdue != 0 {
			t.Fatalf("%s: %q", how, f.on())
		}
	}
}

// A set that can no longer be read from the moment edge_push is switched off
// keeps people in, too, which is known from the look before.
func TestAWSUnreadFromOff(t *testing.T) {
	f, c, l := newAWS(t)
	w := keeping(t, c, l, nil)
	w.set(ban(1, "8.8.8.8", "", 0), ban(2, "2620:fe::fe", "", 0))
	run(5*time.Minute, w)
	f.answer = func(rw http.ResponseWriter, r *http.Request, _ string) bool {
		if !asks(r, uuid6) {
			return false
		}
		awsNo(rw, 403, "AccessDeniedException", "x")
		return true
	}
	w.opt.Mode = ModeOff
	run(time.Hour, w)
	if old := w.Report(false).Old; len(old) != 1 || old[0].ID != setV6 || old[0].Entries != 1 || old[0].Remove != 1 || old[0].Overdue != 1 {
		t.Fatalf("%+v\n%s", old, w.log)
	}
}

// Started anew with nothing shared, tempeh does not know what the set held that
// it cannot read, and does not say that all goes well.
func TestAWSUnreadAnew(t *testing.T) {
	f, c, l := newAWS(t)
	w := keeping(t, c, l, nil)
	if err := w.Lists.Fill(awsLists(setV6)[0]); err != nil {
		t.Fatal(err)
	}
	f.answer = func(rw http.ResponseWriter, r *http.Request, _ string) bool {
		if asks(r, uuid6) {
			awsNo(rw, 403, "AccessDeniedException", "x")
			return true
		}
		return false
	}
	run(3*time.Minute, w)
	if r := w.Report(false); !r.Look.Blind {
		t.Fatalf("%+v", r.Look)
	}
}

// What stays in a set because both the answer and the mark were lost is told of
// when the set is forgotten.
func TestAWSMarkLost(t *testing.T) {
	f, c, l := newAWS(t)
	w := keeping(t, c, l, nil)
	if err := w.Lists.Keep(awsLists(setV4)[0]); err != nil {
		t.Fatal(err)
	}
	f.sets[setV4].addresses, f.sets[setV4].about = []string{"8.8.8.8/32"}, "written by terraform"
	w.opt.Mode = ModeOff
	run(time.Hour, w)
	if len(w.Lists.Lists()) != 0 || len(w.told) != 1 || !strings.Contains(w.told[0].Title, "stay in the IP set tempeh-v4") || !strings.Contains(w.log.String(), "addresses=1") {
		t.Fatalf("%+v %+v\n%s", w.Lists.Lists(), w.told, w.log)
	}
	wantChanges(t, f, w)
}

// Nor are those lost that were put there just before.
func TestAWSUnreadAtOnce(t *testing.T) {
	f, c, l := newAWS(t)
	w := keeping(t, c, l, nil)
	w.set(ban(1, "8.8.8.8", "", 0), ban6(2, "2620:fe::fe"))
	put := false
	f.answer = func(rw http.ResponseWriter, r *http.Request, op string) bool {
		if !asks(r, uuid6) {
			return false
		}
		if op == "UpdateIPSet" {
			put = true
		} else if put {
			awsNo(rw, 403, "AccessDeniedException", "x")
			return true
		}
		return false
	}
	until(t, 5*time.Minute, func() bool { return put }, w)
	run(3*time.Minute, w)
	if r := w.Report(false); r.Look.Entries != 2 || !r.Look.Blind {
		t.Fatalf("%+v\n%s", r.Look, w.log)
	}
	w.opt.Mode = ModeOff
	if r := w.Report(false); len(r.Old) != 2 || r.Old[0].Entries != 1 || r.Old[1].Entries != 1 {
		t.Fatalf("%+v", r.Old)
	}
}

// AWS does not say since when an entry is to go: the worker that takes over
// has it from the one before.
func TestAWSOverdueStays(t *testing.T) {
	f, c, l := newAWS(t)
	sh := &memShared{}
	a := keeping(t, c, l, sh.link())
	run(3*time.Minute, a)
	f.answer = func(rw http.ResponseWriter, _ *http.Request, op string) bool {
		if op == "UpdateIPSet" {
			awsNo(rw, 500, "WAFInternalErrorException", "x")
		}
		return op == "UpdateIPSet"
	}
	last := a.bans.list[1]
	a.set(last)
	run(time.Hour, a)
	was := a.Report(false).Look
	if was.Overdue != 1 {
		t.Fatalf("%+v", was)
	}
	a.yield()
	b := keeping(t, c, l, sh.link())
	b.Lists, b.now = a.Lists, a.now
	b.set() // the last one, too, just now
	run(2*time.Minute, b)
	if r := b.Report(false); r.Look.Remove != 2 || r.Look.Overdue != 1 || !r.Look.Oldest.Equal(was.Oldest) {
		t.Fatalf("%+v, was %+v", r.Look, was)
	}
}

// While the sets are emptied for a dry run, each entry counts once.
func TestAWSMetrics(t *testing.T) {
	f, c, l := newAWS(t)
	w := keeping(t, c, l, nil)
	w.set(ban(1, "8.8.8.8", "", time.Hour), ban6(2, "2620:fe::fe"))
	run(3*time.Minute, w)
	f.answer = func(rw http.ResponseWriter, _ *http.Request, op string) bool {
		if op == "UpdateIPSet" {
			awsNo(rw, 500, "WAFInternalErrorException", "x")
		}
		return op == "UpdateIPSet"
	}
	w.opt.Mode = ModeDryRun
	run(3*time.Minute, w)
	if err := w.Look(context.Background(), true); err != nil {
		t.Fatal(err)
	}
	var out strings.Builder
	if w.WriteMetrics(&out); !strings.Contains(out.String(), "tempeh_edge_push_listed 2\n") {
		t.Fatalf("%s", out.String())
	}
}

// What a person put into tempeh's set goes, and so does the mark someone took
// away come back: Terraform writes a description over.
func TestAWSByHand(t *testing.T) {
	f, c, l := newAWS(t)
	w := keeping(t, c, l, nil)
	run(3*time.Minute, w)
	wantChanges(t, f, w, "tempeh-v4 +2 -0")
	f.sets[setV4].addresses = append(f.sets[setV4].addresses, "192.0.2.1/32")
	f.sets[setV4].about = "written by terraform"
	f.sets[setV4].lock++
	run(20*time.Minute, w)
	wantChanges(t, f, w, "tempeh-v4 +0 -1")
	wantAWS(t, f, w, "8.8.4.4/32", "8.8.8.8/32")
	// It stays tempeh's though the next change to it is refused, and is made
	// from a new look: the description someone wrote meanwhile counts as one.
	no := 0
	f.answer = func(_ http.ResponseWriter, _ *http.Request, op string) bool {
		if op == "UpdateIPSet" && no == 0 {
			no++
			f.mu.Lock()
			f.sets[setV4].lock++
			f.mu.Unlock()
		}
		return false
	}
	w.set(append(slices.Clone(w.bans.list), ban(3, "9.9.9.9", "", time.Hour))...)
	until(t, 3*time.Minute, func() bool { return no > 0 }, w)
	if ls := w.Lists.Lists(); !slices.Equal(ls, awsLists(setV4)) {
		t.Fatalf("%+v", ls)
	}
	run(3*time.Minute, w)
	wantChanges(t, f, w, "tempeh-v4 +1 -0")
	if f.sets[setV4].about != awsMark(w.Lists.IDs()[0]) {
		t.Fatalf("%q", f.sets[setV4].about)
	}
}

// AWS does not say when an entry was to end. So a worker that takes over takes
// nothing off in its first minute, and counts from its first look.
func TestAWSSettles(t *testing.T) {
	f, c, l := newAWS(t)
	a := keeping(t, c, l, nil)
	run(3*time.Minute, a)
	f.changes()
	b := keeping(t, c, l, nil)
	b.Lists, b.now = a.Lists, a.now
	b.set()
	run(settle-tick, b)
	wantChanges(t, f, b)
	if r := b.Report(false); r.Look.Remove != 2 || r.Look.Overdue != 0 {
		t.Fatalf("%+v", r.Look)
	}
	run(2*time.Minute, b)
	wantChanges(t, f, b, "tempeh-v4 +0 -2")
}

// A set for IPv6 that is named later is taken into the list, and one that is
// named no more is emptied, while the other is left as it is.
func TestAWSSetsChange(t *testing.T) {
	f, c, l := newAWS(t)
	w := keeping(t, c, l, nil)
	w.opt.List.ID, w.opt.Rules.NoIPv6 = setV4, true
	w.set(ban(1, "8.8.8.8", "", time.Hour), ban6(2, "2620:fe::fe"))
	run(3*time.Minute, w)
	wantChanges(t, f, w, "tempeh-v4 +1 -0")
	if r := w.Report(true); r.Held[WhyNoIPv6] != 1 || len(r.HeldBans) != 1 {
		t.Fatalf("%+v", r)
	}
	w.opt.List.ID, w.opt.Rules.NoIPv6 = setV4+","+setV6, false
	run(5*time.Minute, w)
	wantChanges(t, f, w, "Tempeh_v6 +1 -0")
	if r := w.Report(false); len(r.Old) != 0 || r.Look.Entries != 2 {
		t.Fatalf("%+v", r)
	}
	// Another one for IPv6.
	const next = "tempeh-next/" + "a1b2c3d4-5678-90ab-cdef-777777777777"
	f.sets[next] = &fakeSet{version: "IPV6", addresses: []string{}}
	w.opt.List.ID = setV4 + "," + next
	if r := w.Report(false); len(r.Old) != 1 || r.Old[0].ID != setV6 || r.Old[0].Entries != 1 {
		t.Fatalf("%+v", r.Old)
	}
	run(5*time.Minute, w)
	if got := f.changes(); len(got) != 2 || !slices.Contains(got, "Tempeh_v6 +0 -1") || !slices.Contains(got, "tempeh-next +1 -0") {
		t.Fatalf("%q\n%s", got, w.log)
	}
	run(20*time.Minute, w)
	w.opt.List.ID, w.opt.Rules.NoIPv6 = setV4, true
	run(20*time.Minute, w)
	wantAWS(t, f, w, "8.8.8.8/32")
	if ls := w.Lists.Lists(); !slices.Equal(ls, awsLists(setV4)) || len(w.told) > 0 {
		t.Fatalf("%+v, told %+v\n%s", ls, w.told, w.log)
	}
}

// A set that is named again while it is looked at to be emptied is not.
func TestAWSNamedAgain(t *testing.T) {
	f, c, l := newAWS(t)
	w := keeping(t, c, l, nil)
	w.set(ban(1, "8.8.8.8", "", time.Hour), ban6(2, "2620:fe::fe"))
	run(3*time.Minute, w)
	f.changes()
	w.opt.List.ID, w.opt.Rules.NoIPv6 = setV4, true
	again := false
	f.answer = func(_ http.ResponseWriter, r *http.Request, op string) bool {
		body, _ := io.ReadAll(r.Body)
		if r.Body = io.NopCloser(bytes.NewReader(body)); !again && op == "GetIPSet" && strings.Contains(string(body), uuid6) {
			again = true
			w.opt.List.ID, w.opt.Rules.NoIPv6 = setV4+","+setV6, false
		}
		return false
	}
	until(t, 20*time.Minute, func() bool { return again }, w)
	run(20*time.Minute, w)
	wantChanges(t, f, w)
	wantAWS(t, f, w, "2620:fe::fe/128", "8.8.8.8/32")
}

func TestLastAt(t *testing.T) {
	both := Check{ID: setV4 + "," + setV6, Entries: 5, V6: 2, Checked: t0.Add(time.Hour)}
	early := Check{ID: setV4 + ",x/" + uuid6, Entries: 9, V6: 1, Checked: t0}
	alone := Check{ID: setV4, Entries: 7, Checked: t0.Add(-time.Hour)}
	for _, tc := range []struct {
		looks []Check
		id    string
		want  int
	}{
		{[]Check{both, early}, setV4, 3},
		{[]Check{early, both}, setV4, 3},
		{[]Check{both, early}, setV6, 2},
		{[]Check{both, early}, "x/" + uuid6, 1},
		{[]Check{both, early}, both.ID, 5},
		{[]Check{both, alone, early}, setV4, 7}, // which is emptied by itself
		{[]Check{alone}, setV6, 0},
		{nil, setV4, 0},
	} {
		if got := lastAt(tc.id, tc.looks); got.Entries != tc.want || got.V6 != 0 && tc.id != both.ID {
			t.Errorf("%s: %+v, want %d", tc.id, got, tc.want)
		}
	}
}

// Of two sets one that cannot be read holds nobody up in the other.
func TestAWSOneFails(t *testing.T) {
	f, c, l := newAWS(t)
	w := keeping(t, c, l, nil)
	w.set(ban(1, "8.8.8.8", "", time.Hour), ban6(2, "2620:fe::fe"))
	run(3*time.Minute, w)
	f.changes()
	delete(f.sets, setV4)
	w.set()
	run(3*time.Minute, w)
	wantChanges(t, f, w, "Tempeh_v6 +0 -1")
	if r := w.Report(false); !strings.Contains(r.Look.Error, "tempeh-v4") || r.Look.Blind {
		t.Fatalf("%+v", r.Look)
	}
	// Off, the one that is deleted is forgotten, and the other emptied.
	f.sets[setV6].addresses = []string{"2620:fe::fe/128"}
	f.sets[setV6].lock++
	w.opt.Mode = ModeOff
	run(20*time.Minute, w)
	if ls := w.Lists.Lists(); len(ls) != 0 || len(f.on()) != 0 {
		t.Fatalf("%+v %q\n%s", ls, f.on(), w.log)
	}
}

// To a key of another account the set is not there: it is not forgotten.
func TestAWSUnseen(t *testing.T) {
	f, c, l := newAWS(t)
	w := keeping(t, c, l, nil)
	run(3*time.Minute, w)
	f.changes()
	w.opt.Mode, f.whose = ModeOff, "210987654321"
	run(2*time.Hour, w)
	r := w.Report(false)
	if len(w.Lists.Lists()) != 1 || len(r.Old) != 1 || r.Old[0].Entries != 2 || !strings.Contains(r.Old[0].Error, "210987654321") || len(w.told) == 0 {
		t.Fatalf("lists %+v, %+v, told %+v\n%s", w.Lists.Lists(), r.Old, w.told, w.log)
	}
	f.whose = awsNumber
	run(30*time.Minute, w)
	if on := f.on(); len(on)+len(w.Lists.Lists()) != 0 {
		t.Fatalf("%q\n%s", on, w.log)
	}
}

// Bans in the sets of another account or region stay there: a person is told.
func TestAWSMoved(t *testing.T) {
	_, c, l := newAWS(t)
	w := keeping(t, c, l, nil)
	was := state.EdgeList{CDN: AWSWAF, Account: strings.Replace(awsAccount, "global", "regional", 1), List: setV4}
	if err := w.Lists.Keep(was); err != nil {
		t.Fatal(err)
	}
	run(3*time.Minute, w)
	if ls := w.Lists.Lists(); !slices.Equal(ls, awsLists(setV4)) {
		t.Fatalf("%+v", ls)
	}
	if len(w.told) != 1 || !strings.Contains(w.told[0].Title, "the list tempeh-v4 at") || !strings.Contains(strings.Join(w.told[0].Lines, " "), "another account, region or scope now") || !strings.Contains(strings.Join(w.told[0].Lines, " "), "at AWS WAF") {
		t.Fatalf("told %+v", w.told)
	}
	// Without the key, it says that it lacks one.
	w = keeping(t, c, l, nil)
	if err := w.Lists.Keep(awsLists(setV4)[0]); err != nil {
		t.Fatal(err)
	}
	w.opt.Mode, w.opt.List.Token = ModeOff, ""
	run(3*time.Minute, w)
	if r := w.Report(false); len(r.Old) != 1 || r.Old[0].Error != "edge_push.aws_waf has no key for it" || len(w.told) != 1 {
		t.Fatalf("%+v %+v", r.Old, w.told)
	}
}

// Too many requests of all tools of the account together: tempeh waits a
// minute, not longer.
func TestAWSThrottled(t *testing.T) {
	f, c, l := newAWS(t)
	w := keeping(t, c, l, nil)
	w.set(ban(1, "8.8.8.8", "", time.Hour), ban(2, "8.8.4.4", "", time.Hour), ban6(3, "2620:fe::fe"))
	run(3*time.Minute, w)
	f.changes()
	w.set(w.bans.list[0], w.bans.list[2])
	var at []time.Time
	f.answer = func(rw http.ResponseWriter, _ *http.Request, op string) bool {
		if op == "UpdateIPSet" {
			at = append(at, w.now)
		}
		awsNo(rw, 400, "ThrottlingException", "Rate exceeded")
		return true
	}
	run(3*time.Minute, w)
	if r := w.Report(false); len(at) != 0 || !r.Look.Blind || r.Look.Entries != 3 || r.Look.V6 != 0 {
		t.Fatalf("%v: %+v", at, r.Look)
	}
	// What each set held is still known.
	w.opt.Mode = ModeOff
	if r := w.Report(false); len(r.Old) != 2 || r.Old[0].Entries+r.Old[1].Entries != 3 || r.Old[0].Entries != 1 && r.Old[1].Entries != 1 {
		t.Fatalf("%+v", r.Old)
	}
	w.opt.Mode = ModeOn
	if c, l, err := w.see(context.Background(), w.options(), target{List: l, keep: true}, Check{Entries: 3, V6: 1}, nil); err == nil || l != nil || c.Entries != 3 || c.V6 != 1 {
		t.Fatalf("%+v %v", c, err)
	}
	f.answer = nil
	run(3*time.Minute, w)
	wantChanges(t, f, w, "tempeh-v4 +0 -1")
}

// A change whose answer is lost may have been made: the next look tells.
func TestAWSLost(t *testing.T) {
	f, c, l := newAWS(t)
	w := keeping(t, c, l, nil)
	lost := 0
	f.answer = func(_ http.ResponseWriter, r *http.Request, op string) bool {
		if op != "UpdateIPSet" || lost > 1 {
			return false
		}
		if lost++; lost == 2 {
			f.mu.Lock()
			s := f.sets[setV4]
			s.addresses, s.about = []string{"8.8.4.4/32", "8.8.8.8/32"}, awsMark(w.Lists.IDs()[0])
			s.lock++
			f.mu.Unlock()
		}
		panic(http.ErrAbortHandler)
	}
	run(20*time.Minute, w)
	if lost != 2 {
		t.Fatalf("%d lost\n%s", lost, w.log)
	}
	wantAWS(t, f, w, "8.8.4.4/32", "8.8.8.8/32")
	wantChanges(t, f, w)
	wantOnList(t, w, "8.8.8.8 yes", "8.8.4.4 yes")
}

// A dry run reads the sets and writes to none.
func TestAWSDryRun(t *testing.T) {
	f, c, l := newAWS(t)
	w := newWorker(t, c, l, nil)
	w.begin()
	run(20*time.Minute, w)
	wantChanges(t, f, w)
	if err := w.Look(context.Background(), true); err != nil {
		t.Fatal(err)
	}
	if r := w.Report(false); r.Look.Error != "" || r.Look.Add != 2 || r.Look.List != "tempeh-v4 + Tempeh_v6" {
		t.Fatalf("%+v", r.Look)
	}
}
