package edgepush

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"maps"
	"net/netip"
	"slices"
	"sync/atomic"
	"time"

	"github.com/0x3e4/tempeh/internal/notify"
	"github.com/0x3e4/tempeh/internal/state"
)

// How the list is written. Cloudflare names limits for changes to lists
// (30,000 requests and a million entries in 12 hours) but throttles them far
// sooner, for minutes as a rule and now and then for days, the whole
// account's at once. So the numbers here are careful guesses, not limits.
// They keep far below the 1000 changes Fastly allows in an hour, too, and the
// one a second AWS does.
const (
	// settle is how long a worker that has just taken the lead only takes off
	// what is over by its own mark: the bans may not all be there yet, as
	// after a restart of Redis without its data.
	settle = time.Minute
	// freeFor is how long nobody must have led before a worker with edge_push
	// off empties the list: until then another that has it on may restart.
	freeFor = 10 * time.Minute
	// fresh is how old a look may be for a change to go by it.
	fresh = time.Minute
	// maxRemovals is how many requests of a pass take entries off; one more
	// adds some.
	maxRemovals = 3
	// The waits between two passes: paceMin, and paceBusy after one that
	// changed busyChanges entries or with busyPasses that wrote in the last
	// hour.
	paceMin, paceBusy = time.Minute, 5 * time.Minute
	busyChanges       = 1000
	busyPasses        = 6
	// worthwhile is how long a ban must have left to go to the list.
	worthwhile = 5 * time.Minute
	// overdueAfter is how long an entry may take to go before it counts as
	// overdue.
	overdueAfter = 10 * time.Minute
	// emptyFor is how long a list is still looked at once it is empty: a change
	// whose answer was lost may come about late, and nobody would take off what
	// it put there.
	emptyFor = 10 * time.Minute
	// openFor is how long a change that the CDN does not finish keeps the
	// next from being made.
	openFor = time.Hour
	// unledWrite is the time for a change made while the workers cannot agree
	// on who leads (certain).
	unledWrite = 80 * time.Second
)

// steps are the waits after a change that was not made, each longer while it
// goes on.
var steps = []time.Duration{time.Minute, 5 * time.Minute, 15 * time.Minute, maxRetry}

// The kinds of changes, as Operation and the metrics name them.
const (
	kindAdd    = "add"
	kindRemove = "remove"
)

// keeper is what the worker that leads knows. Only Run's goroutine uses it,
// apart from leads.
type keeper struct {
	leads atomic.Bool // as it was last told
	term  int         // counts the times it took the lead
	until time.Time   // the lead is this worker's for certain (the process's clock, not Pusher.Now)
	since time.Time   // it leads since
	again time.Time   // it rests, and does not try to lead before; zero once another worker led
	with  string      // the settings and the token as it last worked with them
	free  time.Time   // since when nobody leads

	lists    map[string]*known // by the list's id
	checks   map[string]Check  // the last look at each
	adds     Writes
	removals Writes
	open     *Operation
	openAt   time.Time // when it was last asked for
	pause    time.Time
	of       string // Options.account the four above are about
	told     time.Time
	toldOver time.Time
	asked    time.Time // record.Asked as last heeded
	urged    bool      // a person asked: one removal may be tried early

	soon, later time.Time // the next pass: for what is urgent, for the rest
	passes      []pass    // those of the last hour that wrote
	refusedAt   time.Time // the last removal that was refused
	saidLeft    bool      // that nobody can empty the lists, as told
}

// pass is what one changed.
type pass struct {
	at            time.Time
	added, change int
}

// known is a list as this worker last read it.
type known struct {
	entries []Listed             // this tempeh's
	sets    *ipSets              // Listing.sets
	missed  map[string]int       // Listing.missed: what entries holds of these is from an earlier look
	read    time.Time            // when it had read them
	good    bool                 // it was read to its end and may be added to
	whole   bool                 // it was read to its end
	over    map[string]time.Time // the entries that are to go, by the CDN's id: since when
	left    int                  // how many the worker before knew to be overdue that no entry was found for yet
	oldest  time.Time            // since when the first of them
	again   bool                 // it is to be read again whatever is planned
	hold    time.Time            // but not before: the last look failed
	blind   bool                 // and showed nothing of it
	empty   time.Time            // since when nothing of tempeh's is on it, if it is to be emptied
	tried   time.Time            // the last pass
	// What the last pass asked for, until a look shows it or not.
	removed []string
	added   []netip.Prefix
	waits   time.Time // since when removed waits for that look
}

// sane takes back the times only a clock that was wrong can have set, once it
// is right: each would hold something up until it has come.
func (k *keeper) sane(now time.Time) {
	for _, t := range []*time.Time{&k.since, &k.openAt, &k.refusedAt, &k.told, &k.toldOver} {
		*t = notAfter(*t, now)
	}
	k.adds, k.removals = k.adds.at(now), k.removals.at(now)
	if k.open != nil && k.open.Since.After(now) {
		k.open = &Operation{ID: k.open.ID, Account: k.open.Account, Kind: k.open.Kind, Since: now}
	}
	if !ahead(k.pause, now) {
		k.pause = time.Time{}
	}
	for id, c := range k.checks {
		c.Since, c.Oldest = notAfter(c.Since, now), notAfter(c.Oldest, now)
		k.checks[id] = c
	}
	for _, kn := range k.lists {
		kn.tried, kn.waits, kn.empty = notAfter(kn.tried, now), notAfter(kn.waits, now), notAfter(kn.empty, now)
	}
}

// push does what is due as the worker that leads.
func (p *Pusher) push(ctx context.Context, o *Options) {
	k := &p.keeper
	targets := p.old(o)
	if o.Mode == ModeOn {
		targets = append(targets, target{List: o.List, keep: true})
	}
	now := p.now()
	k.sane(now.UTC())
	if with := o.settings() + " " + o.List.Token; with != k.with {
		// Whoever sets it right waits for it.
		k.with = with
		k.anew(now)
	}
	if len(targets) == 0 || p.Ready != nil && !p.Ready() {
		p.waits(time.Time{})
		p.yield()
		return
	}
	if o.Mode != ModeOn && !p.mayEmpty(ctx, now) {
		return
	}
	if targets = p.reachable(o, targets); len(targets) == 0 {
		p.yield()
		return
	}
	if _, wanted := p.wanted(); ahead(k.again, now) && !wanted || !p.lead(ctx, o) {
		return
	}
	k.about(o.account())
	p.asked()
	p.count(o, targets)
	if k.open == nil || p.operation(ctx, targets[0].List) {
		if t := p.next(o, targets); t != nil {
			p.pass(ctx, o, *t)
			p.count(o, targets)
		}
	}
	if !k.leads.Load() {
		return // lost meanwhile: the one that leads now knows better
	}
	p.tell(targets)
	p.publish(ctx, o, targets)
	if then := k.blind(targets, p.now()); !then.IsZero() {
		p.rests(then)
	}
	if ahead(k.again, p.now()) {
		p.yield()
	}
}

// about has nothing that one account, or one CDN, put off hold up another.
func (k *keeper) about(account string) {
	if k.of != "" && k.of != account {
		k.adds, k.removals, k.open, k.pause = Writes{}, Writes{}, nil, time.Time{}
	}
	k.of = account
}

// anew has every list tried again whatever failed before.
func (k *keeper) anew(now time.Time) {
	if ahead(k.again, now) {
		k.again = now
	}
	for _, kn := range k.lists {
		kn.again, kn.hold = true, time.Time{}
	}
}

// blind is when the first of the lists is to be tried again, if the last look
// at each showed nothing: zero if one did.
func (k *keeper) blind(targets []target, now time.Time) (then time.Time) {
	for _, t := range targets {
		kn := k.lists[t.ID]
		if kn == nil || !kn.blind || !ahead(kn.hold, now) {
			return time.Time{}
		}
		if then.IsZero() || kn.hold.Before(then) {
			then = kn.hold
		}
	}
	return then
}

// waits notes from when on this worker empties lists.
func (p *Pusher) waits(from time.Time) {
	p.mu.Lock()
	p.from = from
	p.mu.Unlock()
}

// mayEmpty reports whether a worker that does not have edge_push on may
// empty the lists: at once if it led until its settings changed; otherwise
// once nobody has led for a while, as another worker may have it on and be
// restarting.
func (p *Pusher) mayEmpty(ctx context.Context, now time.Time) bool {
	k := &p.keeper
	if k.leads.Load() || p.Shared == nil || !k.again.IsZero() {
		p.waits(now)
		return true
	}
	free, err := p.Shared.Free(ctx)
	if err != nil || !free {
		k.free = time.Time{}
		p.waits(time.Time{})
		return false
	}
	if k.free.IsZero() || k.free.After(now) {
		k.free = now
	}
	p.waits(k.free.Add(freeFor))
	return now.Sub(k.free) >= freeFor
}

// reachable leaves out the targets this worker cannot work on, and says so
// once: those of another account than the settings name, which it forgets,
// and those there is no token for.
func (p *Pusher) reachable(o *Options, targets []target) []target {
	k := &p.keeper
	said := k.saidLeft
	return slices.DeleteFunc(targets, func(t target) bool {
		if t.keep || t.Token != "" {
			return false
		}
		moved := o.List.Account != "" && (o.List.CDN != t.CDN || o.List.Account != t.Account)
		if moved && o.Mode == ModeOn && !k.leads.Load() {
			return true // the one that leads says it
		}
		if !moved && said {
			return true
		}
		name, n := cmp.Or(t.name(), t.ID), 0
		p.mu.Lock()
		last := lastAt(t.ID, append(slices.Clone(p.rec.Old), p.rec.Check))
		p.mu.Unlock()
		if c := k.last(t.ID); c.List != "" { // which the first pass after a change leaves out of the record
			last = c
		}
		if last.List != "" {
			name, n = last.List, last.Entries
		}
		key := CDNs[t.CDN].Key
		how := "edge_push." + t.CDN + " has no " + key + " for it: put the " + key + " back, or delete the rule that uses it and then the list at " + NameOf(t.CDN)
		if moved {
			how = "edge_push names another " + accountOf(o.List, t.List) + " now: delete the rule that uses it and then the list at " + NameOf(t.CDN)
			if err := p.Lists.Drop(t.list()); err != nil {
				return true // again at the next tick
			}
		}
		k.saidLeft = k.saidLeft || !moved
		p.Log.Warn("edge_push: entries of tempeh's stay on a list at the CDN, past the end of their bans", "list", name, "entries", n, "why", how)
		p.note("left:"+t.ID, notify.Warning, "Bans stay on the list "+name+" at the CDN",
			"tempeh does not take them off, so these people stay refused after their bans end.", how)
		return true
	})
}

// lead reports whether this worker leads, or did when it last could be told.
func (p *Pusher) lead(ctx context.Context, o *Options) bool {
	k := &p.keeper
	sure := p.Shared == nil || p.certain()
	until, err := time.Now().Add(settle), error(nil)
	if p.Shared != nil {
		until, err = p.Shared.Lead(ctx)
	}
	if err != nil {
		p.complain(err.Error())
		return k.leads.Load() // certain says how far that goes
	}
	p.complain("")
	if until.IsZero() {
		k.leads.Store(false)
		k.again, k.free = time.Time{}, time.Time{}
		return false
	}
	k.until = until
	if k.leads.Load() {
		if sure {
			return true
		}
		// Out of touch with the others for so long that one of them may have
		// led meanwhile: then what it wrote down counts, not what this one knew.
		k.leads.Store(false)
		p.mu.Lock()
		if !bytes.Equal(p.seen, p.saved) {
			p.seen = nil // as a leader it took no more of it than Asked
		}
		p.mu.Unlock()
		p.reload(ctx, o)
	}
	// What the one before left: its list may be out of date, and a change it
	// asked for may still come about. So the first look is due now.
	p.mu.Lock()
	rec := p.rec
	p.mu.Unlock()
	now := p.now()
	k.term++
	k.since, k.free = now, time.Time{}
	k.adds, k.removals, k.open, k.openAt = rec.Adds, rec.Removals, rec.Open, time.Time{}
	k.told, k.toldOver, k.pause, k.of = rec.Told, rec.ToldOver, rec.Pause, rec.For
	was := k.checks
	k.checks = map[string]Check{}
	for _, c := range append(slices.Clone(rec.Old), rec.Check) {
		if c.ID != "" {
			k.checks[c.ID] = c
		}
	}
	if k.lists == nil {
		k.lists = map[string]*known{}
	}
	for id, kn := range k.lists {
		if a, b := was[id], k.checks[id]; a.Node != b.Node || !a.Checked.Equal(b.Checked) {
			delete(k.lists, id) // another worker has seen it since
			continue
		}
		kn.removed, kn.added = nil, nil
	}
	k.anew(now)
	k.sane(now.UTC())
	k.leads.Store(true)
	return true
}

// notAfter is t, or now if t lies ahead: set by a clock that was wrong.
func notAfter(t, now time.Time) time.Time {
	if t.After(now) {
		return now
	}
	return t
}

// at is w without the times only a wrong clock can have set.
func (w Writes) at(now time.Time) Writes {
	w.Last, w.Since = notAfter(w.Last, now), notAfter(w.Since, now)
	if !ahead(w.Next, now) {
		w.Next = time.Time{}
	}
	w.Step = min(max(w.Step, 0), len(steps))
	return w
}

// certain reports whether this worker leads for certain. If not, whoever
// leads by now may know better which bans hold.
func (p *Pusher) certain() bool { return time.Now().Before(p.keeper.until) }

// yield gives the lead up, if this worker has it.
func (p *Pusher) yield() {
	if k := &p.keeper; k.leads.Load() {
		k.leads.Store(false)
		k.until = time.Time{}
		if p.Shared != nil {
			p.Shared.Yield()
		}
	}
}

// wanted reports whether a person asked for a look since asked, and when;
// not for one so long ago that another worker led then.
func (p *Pusher) wanted() (at time.Time, ok bool) {
	p.mu.Lock()
	at = p.rec.Asked
	p.mu.Unlock()
	return at, !at.IsZero() && !at.Equal(p.keeper.asked) && p.now().Sub(at).Abs() <= overdueAfter
}

// asked takes up that a person asked for a look. What the CDN put off
// stays put off: asking again and again would make it worse.
func (p *Pusher) asked() {
	if at, ok := p.wanted(); ok {
		k := &p.keeper
		k.asked, k.urged = at, true
		k.anew(p.now())
	}
}

// next is the target whose turn it is, if a pass is due for one: the one
// longest without comes first, among those never looked at a list that is
// to be emptied.
func (p *Pusher) next(o *Options, targets []target) *target {
	k, now := &p.keeper, p.now()
	if ahead(k.pause, now) || p.paused(o) || ahead(k.soon, now) {
		return nil
	}
	var out *target
	for i, t := range targets {
		if p.isDue(o, t) && (out == nil || k.tried(t).Before(k.tried(*out))) {
			out = &targets[i]
		}
	}
	return out
}

// last is the last look at the list with this id.
func (k *keeper) last(id string) Check {
	if c, ok := k.checks[id]; ok {
		return c
	}
	return lastAt(id, slices.Collect(maps.Values(k.checks)))
}

func (k *keeper) tried(t target) time.Time {
	if kn := k.lists[t.ID]; kn != nil {
		return kn.tried
	}
	return time.Time{}
}

// isDue reports whether the list t is to be read again, or something is to
// be changed that may be now.
func (p *Pusher) isDue(o *Options, t target) bool {
	k := &p.keeper
	kn := k.lists[t.ID]
	switch {
	case kn == nil:
		return true
	case ahead(kn.hold, p.now()):
		return false
	case kn.again || p.past(k.checks[t.ID].Next, o):
		return true
	}
	off, on := p.allowed(o, t, kn)
	return len(off)+len(on) > 0
}

// diff is what of the entries is to go and which bans are missing.
func (p *Pusher) diff(o *Options, entries []Listed, keep bool) (off []Listed, on []Entry) {
	var plan []Entry
	if keep {
		plan, _ = p.planned(o)
	}
	there := make(map[netip.Prefix]bool, len(plan))
	for _, e := range plan {
		there[e.Prefix] = false
	}
	for _, l := range entries {
		if _, wanted := there[l.Prefix]; wanted {
			there[l.Prefix] = true
		} else {
			off = append(off, l)
		}
	}
	now := p.now()
	for _, e := range plan {
		if !there[e.Prefix] && (e.Until.IsZero() || e.Until.Sub(now) >= worthwhile) {
			on = append(on, e)
		}
	}
	return off, on
}

// allowed is what of the difference may be changed now: what is to go first,
// those whose ban was lifted before those whose ban ended.
func (p *Pusher) allowed(o *Options, t target, kn *known) (off []Listed, on []Entry) {
	k, now := &p.keeper, p.now()
	off, on = p.diff(o, kn.entries, t.keep)
	off = slices.DeleteFunc(off, func(e Listed) bool { _, there := kn.missed[e.set]; return there })
	settled := p.certain() && now.Sub(k.since).Abs() >= settle
	if !settled {
		off = slices.DeleteFunc(off, func(e Listed) bool { return !e.ended(now) })
	}
	slices.SortStableFunc(off, func(a, b Listed) int { return boolFirst(!a.ended(now), !b.ended(now)) })
	held := ahead(k.removals.Next, now)
	if held && k.urged && now.Sub(k.refusedAt).Abs() >= retryAfter {
		held = false
	}
	switch {
	// Nothing goes on the list while what should be off it is not: the
	// throttle is the account's, and it would keep more people out for
	// longer.
	case held:
		return nil, nil
	// Too soon for more than those whose ban was lifted, or is not to be
	// handed on any more.
	case ahead(k.later, now):
		if t.keep && len(off) > 0 && !off[0].ended(now) {
			return off, nil
		}
		return nil, nil
	case !settled || !kn.good || k.removals.Error != "" || k.checks[t.ID].Overdue > 0 ||
		ahead(k.adds.Next, now) || p.Bypassed != nil && p.Bypassed():
		return off, nil
	}
	return off, p.affordable(o, t, on)
}

// affordable is what of the bans may go to the list by max_adds_per_hour, in
// one request. The last tenth is for bans a person made, which come first.
func (p *Pusher) affordable(o *Options, t target, on []Entry) []Entry {
	room := o.MaxAdds
	for _, w := range p.keeper.wrote(p.now()) {
		room -= w.added
	}
	n := 0
	for ; n < min(len(on), room, CDNs[t.CDN].Batch); n++ {
		if on[n].rank > 0 && n >= room-o.MaxAdds/10 {
			break
		}
	}
	return on[:n]
}

// wrote are the passes of the last hour that wrote.
func (k *keeper) wrote(now time.Time) []pass {
	k.passes = slices.DeleteFunc(k.passes, func(w pass) bool { return now.Sub(w.at).Abs() >= time.Hour })
	return k.passes
}

// pass reads the list t, and changes what may be changed.
func (p *Pusher) pass(ctx context.Context, o *Options, t target) {
	k, start := &p.keeper, p.now()
	was := k.last(t.ID)
	c, l, err := p.see(ctx, o, t, was, p.renew(ctx, o))
	if ctx.Err() != nil || errors.Is(err, errLost) {
		return // cut off, which says nothing about the list
	}
	kn := k.lists[t.ID]
	if kn == nil {
		kn = k.inherit(t)
		k.lists[t.ID] = kn
	}
	kn.tried = start
	c.Overdue, c.Oldest = was.Overdue, was.Oldest
	k.checks[t.ID] = c
	if t.keep {
		p.found(c)
	}
	var a *APIError
	errors.As(err, &a)
	switch {
	case a != nil && a.Throttled(): // the whole account's: no other worker could do better
		k.pause = c.Next
		p.paced(start, 0)
		return
	case a != nil && a.Gone && !t.keep:
		p.gone(t, "it is not there any more")
		return
	}
	// The others go on meanwhile: that this one cannot be read says nothing
	// about them, and people wait for their entries to go.
	kn.hold, kn.blind = time.Time{}, l == nil
	if err != nil {
		kn.hold = c.Next
	}
	if l == nil {
		kn.again = false
		p.paced(start, 0)
		return
	}
	for _, e := range kn.entries {
		if _, there := l.missed[e.set]; there {
			l.Entries = append(l.Entries, e)
		}
	}
	kn.sets, kn.missed = l.sets, l.missed
	kn.entries, kn.read, kn.again, kn.good, kn.whole = l.Entries, p.now(), false, c.Error == "" && err == nil, err == nil
	p.shown(t.CDN, kn, err == nil)
	if t.keep {
		listed := make(map[netip.Prefix]bool, len(l.Entries))
		for _, e := range l.Entries {
			listed[e.Prefix] = true
		}
		p.replan(listed)
	}
	if err := p.holding(t, kn); err != nil {
		p.failed(kindAdd, notKept(err))
	}
	p.age(o, t, kn)
	switch {
	case t.keep || len(l.Entries) > 0:
		kn.empty = time.Time{}
	case err != nil:
	case kn.empty.IsZero() || kn.read.Sub(kn.empty) < emptyFor:
		if kn.empty.IsZero() {
			kn.empty = kn.read
		}
		c = k.checks[t.ID]
		c.Next = kn.empty.Add(emptyFor).UTC()
		k.checks[t.ID] = c
		p.paced(start, 0)
		return
	default:
		if t.CDN == AWSWAF && l.Foreign > 0 { // as when the answer to the first change was lost, and then the mark
			how := "They have no mark of tempeh's, so it leaves them there. If nobody else put them in, they are bans of tempeh's: then empty the set."
			p.Log.Warn("edge_push: addresses stay in an IP set that tempeh was to empty", "list", c.List, "addresses", l.Foreign, "why", how)
			p.note("left:"+t.ID, notify.Warning, "Addresses stay in the IP set "+c.List+" at AWS WAF", how)
		}
		p.gone(t, "none of tempeh's is left on it")
		return
	}
	added, removed, ok := 0, 0, true
	for range maxRemovals {
		off, _, going := p.still(ctx, t, kn)
		if !going || len(off) == 0 {
			break
		}
		off = off[:min(len(off), CDNs[t.CDN].Batch)]
		if ok = p.remove(ctx, t, kn, off); !ok {
			break
		}
		removed += len(off)
	}
	if ok && t.keep {
		if _, on, going := p.still(ctx, t, kn); going && len(on) > 0 {
			if p.add(ctx, t, kn, on) {
				added = len(on)
			}
		}
	}
	k.urged = false
	if p.now().Sub(k.since) < settle {
		kn.again = true // a change the one before asked for may come about yet
	}
	if added+removed > 0 {
		p.Log.Info("edge_push: the CDN's list was changed", "list", c.List, "added", added, "removed", removed)
	}
	p.paced(start, len(kn.added)+len(kn.removed))
}

// inherit is what is known of the list t before its first look: of AWS's sets
// what they held as part of another list, both together or one alone.
func (k *keeper) inherit(t target) *known {
	kn := &known{}
	for _, id := range t.lists() {
		var from *known
		for other, x := range k.lists {
			if slices.Contains(List{ID: other}.lists(), id) && (from == nil || x.read.After(from.read)) {
				from = x
			}
		}
		if from == nil || from.read.IsZero() {
			continue
		}
		if kn.over == nil {
			kn.over = map[string]time.Time{}
		}
		if n := from.missed[id]; n > 0 {
			if kn.missed == nil {
				kn.missed = map[string]int{}
			}
			kn.missed[id], kn.read = n, from.read
			kn.left, kn.oldest = min(from.left, n), from.oldest
		}
		for _, e := range from.entries {
			if e.set != id {
				continue
			}
			kn.entries, kn.read = append(kn.entries, e), from.read
			if since, ok := from.over[e.ID]; ok {
				kn.over[e.ID] = since
			}
		}
	}
	return kn
}

// errLost ends the reading of a list by a worker that does not lead any more.
var errLost = errors.New("another worker leads")

// renew has the lead renewed while a long list is read, which may take longer
// than it lasts.
func (p *Pusher) renew(ctx context.Context, o *Options) func() error {
	k, term, next := &p.keeper, p.keeper.term, time.Time{}
	return func() error {
		now := time.Now()
		if p.Shared == nil || k.until.Sub(now) > settle || now.Before(next) {
			return nil
		}
		if !p.lead(ctx, o) || k.term != term {
			return errLost
		}
		if !p.certain() {
			next = now.Add(tick) // the others are out of reach
		}
		return nil
	}
}

// rests has this worker give the lead up until then, once what it knows is
// shared: another one may reach the CDN, or have a token that is good. Not
// while nobody can tell who leads: then none could take over.
func (p *Pusher) rests(then time.Time) {
	if p.Shared != nil && p.certain() {
		p.keeper.again = then
	}
}

// accountOf is what now names another of than was, for a person.
func accountOf(now, was List) string {
	switch {
	case now.CDN != was.CDN:
		return "CDN"
	case was.CDN == Fastly:
		return "service"
	case was.CDN == AWSWAF:
		return "account, region or scope"
	}
	return "account"
}

// gone forgets the list t, which holds nothing of tempeh's any more.
func (p *Pusher) gone(t target, why string) {
	k := &p.keeper
	name := k.checks[t.ID].List
	if err := p.Lists.Drop(t.list()); err != nil {
		k.lists[t.ID].again = true
		p.Log.Warn("edge_push: a list that is empty again is not forgotten", "list", name, "err", err)
		return
	}
	delete(k.lists, t.ID)
	delete(k.checks, t.ID)
	p.Log.Info("edge_push: a list at the CDN is done with", "list", name, "why", why)
}

// paced sets when the next pass may be, after one begun at start that changed
// n entries. One that only read puts off no more than the next: the entries
// that wait to go would otherwise wait for longer with each.
func (p *Pusher) paced(start time.Time, n int) {
	k, now := &p.keeper, p.now()
	k.soon = now.Add(min(max(paceMin, 3*now.Sub(start)), maxRetry))
	if n == 0 {
		return
	}
	k.later = k.soon
	if n >= busyChanges || len(k.wrote(now)) >= busyPasses {
		k.later = now.Add(max(paceBusy, k.soon.Sub(now)))
	}
}

// shown sees whether the list, as read now, shows what the last pass asked
// for: only that says whether a change was made. One look that is whole is
// enough; an entry someone else took off or put back proves nothing, so one
// entry that is as asked for will do.
func (p *Pusher) shown(cdn string, kn *known, whole bool) {
	k, now := &p.keeper, p.now()
	if len(kn.removed)+len(kn.added) == 0 || !whole {
		return
	}
	ids, there := map[string]bool{}, map[netip.Prefix]bool{}
	for _, e := range kn.entries {
		ids[e.ID], there[e.Prefix] = true, true
	}
	no := errors.New(NameOf(cdn) + " took the change, and the list does not show it")
	if n := len(kn.removed); n > 0 {
		if slices.ContainsFunc(kn.removed, func(id string) bool { return !ids[id] }) {
			k.removals.worked(now)
			if k.adds.Error != "" && k.adds.Step == 0 {
				k.adds.Next = time.Time{} // there is room again
			}
		} else {
			p.failed(kindRemove, no)
		}
	}
	if n := len(kn.added); n > 0 {
		if slices.ContainsFunc(kn.added, func(x netip.Prefix) bool { return there[x] }) {
			k.adds.worked(now)
		} else {
			p.failed(kindAdd, no)
		}
	}
	kn.removed, kn.added = nil, nil
}

// worked notes that a change was made.
func (w *Writes) worked(now time.Time) {
	*w = Writes{Last: now.UTC(), Step: max(w.Step-1, 0)}
}

// failed notes that a change was not made, and why: the wait for the next try
// grows with each.
func (p *Pusher) failed(kind string, err error) {
	k, now := &p.keeper, p.now()
	w := &k.adds
	if kind == kindRemove {
		w, k.refusedAt = &k.removals, now
	}
	var a *APIError
	errors.As(err, &a)
	was := w.Error
	w.Error = plain(err.Error(), 400)
	if w.Since.IsZero() {
		w.Since = now.UTC()
	}
	if a != nil && a.Full() {
		// No throttle: once something was taken off there is room again.
		w.Step, w.Next = 0, now.Add(maxRetry).UTC()
	} else {
		wait := steps[min(w.Step, len(steps)-1)]
		if a != nil {
			wait = max(wait, min(a.Retry, maxRetry))
		}
		w.Step, w.Next = min(w.Step+1, len(steps)), now.Add(wait).UTC()
	}
	if same(was, w.Error) {
		return
	}
	attrs := []any{"what", kind, "err", w.Error, "next", w.Next.Format(time.RFC3339)}
	if a != nil && a.Detail != "" && !p.options().NoAddress {
		attrs = append(attrs, "detail", a.Detail)
	}
	p.Log.Warn("edge_push: the CDN's list was not changed; the bans hold in tempeh all the same", attrs...)
}

// still is what may be changed on the list t as the settings and the bans are
// at this moment; going is false once no change may go by this look any more.
func (p *Pusher) still(ctx context.Context, t target, kn *known) (off []Listed, on []Entry, going bool) {
	o := p.options()
	if now := p.now(); now.Sub(kn.read).Abs() > fresh || ctx.Err() != nil {
		return nil, nil, false
	}
	switch keeps := o.Mode == ModeOn && o.List.CDN == t.CDN && o.List.Account == t.Account; {
	case t.keep && !(keeps && o.List.ID == t.ID), !t.keep && keeps && slices.Contains(o.List.lists(), t.ID):
		return nil, nil, false
	}
	if term := p.keeper.term; !p.lead(ctx, o) || p.keeper.term != term {
		return nil, nil, false
	}
	p.replan(nil)
	off, on = p.allowed(o, t, kn)
	return off, on, true
}

// remove takes entries off the list, and reports whether that was done.
func (p *Pusher) remove(ctx context.Context, t target, kn *known, off []Listed) bool {
	ids := make([]string, 0, len(off))
	for _, e := range off {
		ids = append(ids, e.ID)
	}
	l := t.List
	l.sets = kn.sets
	taken, done := p.change(ctx, t, kindRemove, func(ctx context.Context) (Carried, error) { return p.Client.Remove(ctx, l, ids) })
	if taken {
		if len(kn.removed) == 0 {
			kn.waits = p.now()
		}
		kn.removed, kn.again = append(kn.removed, ids...), true
		p.keeper.passed(p.now(), 0, len(ids))
	}
	if done {
		gone := make(map[string]bool, len(ids))
		for _, id := range ids {
			gone[id] = true
		}
		kn.entries = slices.DeleteFunc(slices.Clone(kn.entries), func(e Listed) bool { return gone[e.ID] })
		p.age(p.options(), t, kn)
	}
	return done
}

// add puts bans on the list, and reports whether that was done. That the
// list may hold tempeh's entries is written down first, or nobody would take
// them off again.
func (p *Pusher) add(ctx context.Context, t target, kn *known, on []Entry) bool {
	prefixes, to := make([]netip.Prefix, 0, len(on)), map[string]bool{}
	for _, e := range on {
		prefixes = append(prefixes, e.Prefix)
		to[t.takes(e.Prefix)] = true
	}
	id, err := p.Lists.ID()
	for list := range to {
		if err == nil {
			err = p.Lists.Keep(state.EdgeList{CDN: t.CDN, Account: t.Account, List: list})
		}
	}
	if err != nil {
		p.failed(kindAdd, notKept(err))
		return false
	}
	entries := make([]Listed, 0, len(on))
	for _, e := range on {
		entries = append(entries, Listed{Prefix: e.Prefix, Mark: Mark{Of: id, Ban: e.Ban, Until: e.Until}})
		if t.CDN == AWSWAF {
			entries[len(entries)-1].set = t.takes(e.Prefix)
		}
	}
	l := t.List
	l.sets = kn.sets
	taken, done := p.change(ctx, t, kindAdd, func(ctx context.Context) (Carried, error) { return p.Client.Add(ctx, l, entries) })
	if taken {
		kn.added, kn.again = prefixes, true
		p.keeper.passed(p.now(), len(on), len(on))
	}
	_ = p.holding(t, kn) // or the next look has it written down
	if done {            // until the list is read again, which tells their ids
		for i := range entries {
			entries[i].ID = unread(entries[i].Prefix)
		}
		kn.entries = append(slices.Clone(kn.entries), entries...)
	}
	p.age(p.options(), t, kn)
	return done
}

// unread stands for the id of an entry tempeh added, until the list is read.
func unread(x netip.Prefix) string { return "+" + x.String() }

// holding writes down which lists of t hold entries of tempeh's, as when one was
// forgotten and is named again: of AWS's those with its mark, whatever is in them.
func (p *Pusher) holding(t target, kn *known) error {
	if t.CDN != AWSWAF {
		if len(kn.entries) == 0 {
			return nil
		}
		return p.Lists.Keep(t.list())
	}
	for _, id := range kn.sets.marked(p.Lists.IDs()) {
		if err := p.Lists.Fill(state.EdgeList{CDN: t.CDN, Account: t.Account, List: id}); err != nil {
			return err
		}
	}
	return nil
}

func notKept(err error) error {
	return errors.New("which entries are tempeh's cannot be kept: " + err.Error())
}

// passed notes what a pass changed; the requests of one count as one.
func (k *keeper) passed(now time.Time, added, changed int) {
	if n := len(k.passes); n > 0 && now.Sub(k.passes[n-1].at).Abs() < paceMin {
		k.passes[n-1].added += added
		k.passes[n-1].change += changed
		return
	}
	k.passes = append(k.passes, pass{at: now, added: added, change: changed})
}

// change makes one change and waits until the CDN has carried it out. taken:
// it may have been made, which the next look tells; done: the CDN says it
// was.
func (p *Pusher) change(ctx context.Context, t target, kind string, ask func(context.Context) (Carried, error)) (taken, done bool) {
	k := &p.keeper
	ends := k.until
	if !p.certain() {
		ends = time.Now().Add(unledWrite)
	}
	ctx, cancel := context.WithDeadline(ctx, ends)
	defer cancel()
	c, err := ask(ctx)
	if ctx.Err() != nil && err != nil {
		return true, false
	}
	p.counts(kind, err == nil)
	if err != nil {
		var a *APIError
		known := errors.As(err, &a) && a.Status < 500
		p.failed(kind, err)
		if known && a.Refused() {
			p.rests(p.now().Add(retryAfter))
		}
		if known && (c.Part || t.CDN != Cloudflare && !a.Throttled() && !a.Refused()) {
			// Fastly does not say whether some of the batch was carried out. At AWS
			// one of two sets was changed, or someone else changed it.
			k.lists[t.ID].again = true
		}
		return !known, false
	}
	if c.Done || c.Op == "" {
		return true, c.Done // or the next look tells
	}
	k.open = &Operation{ID: c.Op, Account: t.Account, Kind: kind, Since: p.now().UTC()}
	for _, d := range []time.Duration{1, 2, 4, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5} {
		if p.rest(ctx, d*time.Second) != nil {
			return true, false
		}
		if over, err := p.Client.Operation(ctx, t.List, c.Op); over {
			k.open = nil
			if err != nil {
				p.failed(kind, err)
			}
			return err == nil, err == nil
		} else if err != nil {
			break // asked for again at the next tick
		}
	}
	return true, false
}

func (p *Pusher) counts(kind string, taken bool) {
	i, j := 0, 0
	if kind == kindRemove {
		i = 1
	}
	if !taken {
		j = 1
	}
	p.writes[i][j].Add(1)
}

// operation asks about the change that was not finished, at most once a
// minute, and reports whether it is over. Until then nothing is changed:
// Cloudflare carries out one change of an account's lists at a time.
func (p *Pusher) operation(ctx context.Context, l List) bool {
	k, now := &p.keeper, p.now()
	if k.open.Account != l.Account || now.Sub(k.open.Since) >= openFor {
		k.open = nil // the list says what came of it
		return true
	}
	if ahead(k.pause, now) || now.Sub(k.openAt).Abs() < paceMin {
		return false
	}
	k.openAt = now
	over, err := p.Client.Operation(ctx, l, k.open.ID)
	if !over {
		return false
	}
	if err != nil {
		p.failed(k.open.Kind, err)
		for _, kn := range k.lists {
			kn.removed, kn.added = nil, nil
		}
	}
	k.open = nil
	return true
}

// age notes since when each entry of the list is to go, and counts them in
// its Check.
func (p *Pusher) age(o *Options, t target, kn *known) {
	k, now := &p.keeper, p.now()
	off, on := p.diff(o, kn.entries, t.keep)
	c := k.checks[t.ID]
	c.holds(t.List, kn.entries, kn.missed)
	if kn.over == nil { // the first look since this worker leads
		kn.left, kn.oldest = c.Overdue, c.Oldest
		for _, e := range off {
			if e.ended(now) && now.Sub(e.Until) > overdueAfter {
				kn.left-- // it says so itself
			}
		}
	}
	// Those in a set that cannot be read stay with it until it can be.
	unseen := 0
	for _, n := range kn.missed {
		unseen += n
	}
	hidden := max(min(kn.left, unseen), 0)
	left := kn.left - hidden
	c.Remove, c.Add, c.Overdue, c.Oldest = len(off), len(on), 0, time.Time{}
	over := make(map[string]time.Time, len(off))
	for _, e := range off {
		since, seen := kn.over[e.ID]
		if !seen {
			since, seen = kn.over[unread(e.Prefix)] // added since the last look
		}
		switch {
		case seen:
			since = notAfter(since, now) // set by a clock that was wrong
		case kn.over == nil && e.ended(now): // the first look since this worker leads
			since = e.Until
		case left > 0 && !kn.oldest.IsZero():
			since, left = notAfter(kn.oldest, now), left-1
		default:
			since = now
		}
		over[e.ID] = since
		if now.Sub(since) > overdueAfter {
			if c.Overdue++; c.Oldest.IsZero() || since.Before(c.Oldest) {
				c.Oldest = since.UTC()
			}
		}
	}
	if kn.left = hidden; hidden > 0 {
		c.Remove, c.Overdue = c.Remove+hidden, c.Overdue+hidden
		if c.Oldest.IsZero() || kn.oldest.Before(c.Oldest) {
			c.Oldest = kn.oldest
		}
	}
	for _, id := range kn.removed { // should the list still show it
		if since, ok := kn.over[id]; ok {
			over[id] = since
		}
	}
	kn.over = over
	if t.keep && kn.whole {
		asked := setOf(kn.added)
		p.knows(o, &c, kn.entries, func(e Entry) bool { return asked[e.Prefix] })
	}
	k.checks[t.ID] = c
}

// count brings the numbers of every list up to date, as bans end and new ones
// come without a look at it.
func (p *Pusher) count(o *Options, targets []target) {
	k := &p.keeper
	off, on := 0, 0
	for _, t := range targets {
		if kn := k.lists[t.ID]; kn != nil && !kn.read.IsZero() {
			p.age(o, t, kn)
			off, on = off+len(kn.removed), on+len(kn.added) // asked for, not seen yet
		}
		off += k.checks[t.ID].Remove
		on += k.checks[t.ID].Add
	}
	// What failed is over once there is nothing of it left to do.
	if off == 0 && k.removals.Error != "" {
		k.removals = Writes{Last: k.removals.Last, Step: k.removals.Step}
	}
	if on == 0 && k.adds.Error != "" {
		k.adds = Writes{Last: k.adds.Last, Step: k.adds.Step}
	}
}

// publish has the other workers, and this one's reports, know what the one
// that leads knows.
func (p *Pusher) publish(ctx context.Context, o *Options, targets []target) {
	k := &p.keeper
	rec := record{Adds: k.adds, Removals: k.removals, Open: k.open, Pause: k.pause, For: k.of, Told: k.told, ToldOver: k.toldOver, Settings: o.settings()}
	current := false
	for _, t := range targets {
		c, ok := k.checks[t.ID]
		if o.NoAddress { // set since
			c.Example = ""
		}
		switch {
		case !ok:
		case t.keep:
			rec.Check, current = c, true
		default:
			rec.Old = append(rec.Old, c)
		}
	}
	p.reload(ctx, o) // a person may have asked another worker during the pass
	p.mu.Lock()
	if rec.Asked = p.rec.Asked; !current {
		rec.Check = p.rec.Check // a dry run's look, or the last one of the worker before
	}
	p.rec = rec
	p.mu.Unlock()
	// Even when this worker is to stop: the next one has to know what is under
	// way at the CDN.
	p.save(context.WithoutCancel(ctx), rec)
}
