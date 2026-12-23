package edgepush

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/0x3e4/tempeh/internal/notify"
	"github.com/0x3e4/tempeh/internal/state"
)

// The modes of edge_push.
const (
	ModeOff    = "off"
	ModeDryRun = "dry_run" // the list is read and what it would hold is shown; nothing is written
	ModeOn     = "on"      // the list is kept as Plan says
)

// Options are the settings in effect.
type Options struct {
	Mode    string
	List    List          // with ModeOff too, as far as it is set: what is left on a list is taken off with it
	Resync  time.Duration // how often the list is read
	Rules   Rules         // Protected, SignedIn, Unproven, Proven and Listed are Pusher's to fill
	MaxAdds int           // at most so many bans go to the list in an hour
	// NoAddress leaves an address of the list's out of what is wrong with
	// it (privacy.addresses: pseudonymize): that is logged and kept.
	NoAddress bool
}

// On reports whether bans are looked at for a CDN at all.
func (o *Options) On() bool { return o.Mode != "" && o.Mode != ModeOff }

// of names the list: a look at another one says nothing about this one.
func (o *Options) of() string {
	return o.List.CDN + " " + o.List.Account + " " + o.List.ID
}

// account is whom the list belongs to. How a CDN puts tempeh off is about
// that, and about all of its lists.
func (o *Options) account() string { return o.List.CDN + " " + o.List.Account }

// settings stands for what the options say, to tell whether two workers
// have the same.
func (o *Options) settings() string {
	c := *o
	c.List.Token = "" // each may have its own
	h := sha256.Sum256(fmt.Appendf(nil, "%+v", c))
	return hex.EncodeToString(h[:6])
}

// Check is the last look at a list, by any worker.
type Check struct {
	Of      string    `json:"of,omitempty"` // Options.of
	Checked time.Time `json:"checked,omitzero"`
	Next    time.Time `json:"next,omitzero"`
	Node    string    `json:"node,omitempty"`    // the worker that looked
	CDN     string    `json:"cdn,omitempty"`     // whose list it is; in a Report
	ID      string    `json:"id,omitempty"`      // the list's
	List    string    `json:"list,omitempty"`    // its name
	Entries int       `json:"entries"`           // of this tempeh's on it, as it was last read and changed since
	V6      int       `json:"v6,omitempty"`      // those of them in the second of AWS's sets; not in a Report
	Error   string    `json:"error,omitempty"`   // why the list cannot be used
	Example string    `json:"example,omitempty"` // an entry tempeh did not make, if that is why; not with NoAddress
	Blind   bool      `json:"blind,omitempty"`   // it could not be read, or of AWS's sets not one that may hold some
	Since   time.Time `json:"since,omitzero"`    // since when it cannot
	Add     int       `json:"add"`               // bans the list is to get
	Remove  int       `json:"remove"`            // entries that are to go from it
	// Overdue are those of them that should have gone more than overdueAfter
	// ago: these people are refused at the CDN for nothing, the first since
	// Oldest.
	Overdue int       `json:"overdue"`
	Oldest  time.Time `json:"oldest,omitzero"`
	Known   *Known    `json:"known,omitempty"` // for the other workers; not in a Report
}

// holds notes the entries on the list l; missed is how many there were on those
// of AWS's sets that cannot be read (Listing).
func (c *Check) holds(l List, entries []Listed, missed map[string]int) {
	at := map[string]int{}
	for _, e := range entries {
		at[e.set]++
	}
	for id, n := range missed {
		at[id] = max(at[id], n)
	}
	c.Entries, c.V6 = 0, 0
	for id, n := range at {
		if c.Entries += n; id != "" && id != l.lists()[0] {
			c.V6 += n
		}
	}
}

// at is what c says of the list with this id. A look at two sets of AWS's
// says it of each.
func (c Check) at(id string) (Check, bool) {
	if c.ID == id {
		return c, true
	}
	v4, v6, both := strings.Cut(c.ID, ",")
	if !both || id != v4 && id != v6 {
		return Check{}, false
	}
	n := c.V6
	if id == v4 {
		n = c.Entries - c.V6
	}
	return Check{Of: c.Of, Checked: c.Checked, Next: c.Next, Node: c.Node, ID: id, List: nameOfSet(id), Entries: n, Error: c.Error, Blind: c.Blind, Since: c.Since}, true
}

// lastAt is the last of the looks that says something of the list with this
// id, one at that list alone first.
func lastAt(id string, looks []Check) (last Check) {
	for _, c := range looks {
		part, ok := c.at(id)
		switch {
		case c.ID == id:
			return c
		case ok && !part.Checked.Before(last.Checked):
			last = part
		}
	}
	return last
}

// Known is which of the bans for the list are on it, as it was last read and
// changed since: by their ids those that are, or those that are not, whichever
// are fewer.
type Known struct {
	On   bool     `json:"on"` // Bans are on it, and all others are not
	Bans []string `json:"bans"`
	// Asked are those of them that are not on it as far as is known, while
	// the CDN was asked to add them and has not said what came of it.
	Asked []string `json:"asked,omitempty"`
}

// maxKnown is how many bans Known names at most: with the default
// max_entries it is always enough for the fewer of the two.
const maxKnown = 2500

// knownOf is nil when there are too many of both.
func knownOf(plan []Entry, on func(Entry) bool) *Known {
	there, not := []string{}, []string{}
	for _, e := range plan {
		if on(e) {
			there = append(there, e.Ban)
		} else {
			not = append(not, e.Ban)
		}
	}
	k := &Known{On: true, Bans: there}
	if len(not) < len(there) {
		k = &Known{Bans: not}
	}
	if len(k.Bans) > maxKnown {
		return nil
	}
	slices.Sort(k.Bans) // the same is not shared anew
	return k
}

// has tells of a ban for the list whether it is on it.
func (k *Known) has() func(ban string) bool {
	named := setOf(k.Bans)
	return func(ban string) bool { return named[ban] == k.On }
}

func setOf[T comparable](of []T) map[T]bool {
	set := make(map[T]bool, len(of))
	for _, x := range of {
		set[x] = true
	}
	return set
}

// Writes is how the changes of a kind go, adding or taking off.
type Writes struct {
	Last  time.Time `json:"last,omitzero"`   // when the list last showed one
	Error string    `json:"error,omitempty"` // why the last one was not made
	Since time.Time `json:"since,omitzero"`  // since when none is
	Next  time.Time `json:"next,omitzero"`   // the next try is not before
	Step  int       `json:"step,omitempty"`  // how far the waits have grown (steps)
}

// Operation is a change the CDN has taken and not carried out yet.
type Operation struct {
	ID      string    `json:"id"`
	Account string    `json:"account"`
	Kind    string    `json:"kind"` // add or remove
	Since   time.Time `json:"since"`
}

// record is what the workers know together: the last look, and what the one
// that leads leaves to the next. It informs only and may be lost: what must
// not be is in state.EdgeLists.
type record struct {
	Check
	Old      []Check    `json:"old,omitempty"` // lists that are to be emptied
	Adds     Writes     `json:"adds,omitzero"`
	Removals Writes     `json:"removals,omitzero"`
	Open     *Operation `json:"open,omitempty"`
	Pause    time.Time  `json:"pause,omitzero"`     // the API is asked nothing before
	For      string     `json:"for,omitempty"`      // Options.account the four above are about
	Told     time.Time  `json:"told,omitzero"`      // when it was last told that the list is not kept
	ToldOver time.Time  `json:"told_over,omitzero"` // and that entries are overdue
	Asked    time.Time  `json:"asked,omitzero"`     // when a person last asked for a look
	Settings string     `json:"settings,omitempty"` // Options.settings of the worker that leads
}

// Report is what tempeh hands on, and how the list at the CDN is.
type Report struct {
	Mode     string `json:"mode"`
	Provider string `json:"provider,omitempty"`
	Look     *Check `json:"look,omitempty"` // nil: none yet
	// Old are lists that still hold entries of tempeh's though edge_push is
	// not on for them any more. They are emptied from EmptyFrom on; zero:
	// another worker may still keep them.
	Old       []Check        `json:"old,omitempty"`
	EmptyFrom time.Time      `json:"empty_from,omitzero"`
	Adds      *Writes        `json:"adds,omitempty"` // with mode: on
	Removals  *Writes        `json:"removals,omitempty"`
	Open      *Operation     `json:"open,omitempty"`
	Differs   bool           `json:"differs,omitempty"` // the worker that keeps the list (Look.Node) has other settings than this one
	Total     int            `json:"total"`             // the bans the list is to hold
	Held      map[string]int `json:"held,omitempty"`    // the bans held back, by why
	// Unproven are the CDNs for which none but a person's bans are handed on
	// just now (Rules.Unproven), when others are wanted.
	Unproven []string `json:"unproven,omitempty"`
	Entries  []Entry  `json:"entries,omitempty"`
	HeldBans []Held   `json:"held_bans,omitempty"`
}

// Idle reports whether there is nothing to say: edge_push is off and has
// nothing left at a CDN.
func (r *Report) Idle() bool { return r.Mode == ModeOff && len(r.Old) == 0 }

// Shared is what the workers keep together: the record, and which one of
// them leads.
type Shared interface {
	Load(ctx context.Context) ([]byte, error)
	Save(ctx context.Context, data []byte) error
	// Lead takes the lead, or renews it: this worker has it until then. The
	// zero time: another worker has it. An error says nothing about that.
	Lead(ctx context.Context) (until time.Time, err error)
	// Free reports whether no worker leads.
	Free(ctx context.Context) (bool, error)
	// Yield gives the lead up.
	Yield()
}

// ErrOff refuses what only makes sense with edge_push on.
var ErrOff = errors.New("edge_push is off: set edge_push.mode in tempeh.yaml")

// Bans are the bans in effect (state.Bans).
type Bans interface {
	Active() []state.Ban
	Gen() uint64
}

// Pusher keeps the list at the CDN as the bans are. Each worker knows what
// the list is to hold, as the bans are shared; the one that leads writes it.
// A nil Pusher is one that is off.
type Pusher struct {
	Options   func() *Options       // the settings in effect
	Protected func() []netip.Prefix // what is never handed on, beside Options' own
	SignedIn  func() []netip.Prefix // where people signed in to the dashboard come from
	// Proven says since when nobody but a CDN itself names the client of a
	// request through it, and the CDNs that is not so for (Rules.Unproven,
	// Rules.Proven); nil: no CDN names one.
	Proven   func() (since time.Time, unproven []string)
	Bans     Bans
	Lists    *state.EdgeLists // which entries are this tempeh's, and where
	Ready    func() bool      // whether the bans and all of the above are there; nil: yes
	Bypassed func() bool      // whether everyone is let in just now; nil: no
	Shared   Shared           // nil: this worker is the only one
	Client   *Client
	Tell     func(key string, ev notify.Event) // tells a person, once for each key; nil: nobody
	Node     string
	Log      *slog.Logger
	Now      func() time.Time                                 // tests; nil: time.Now
	Rest     func(ctx context.Context, d time.Duration) error // tests; nil: rest

	keeper keeper // Run's alone

	look       sync.Mutex // one look at a time, beside the passes
	mu         sync.Mutex
	rec        record    // as this worker knows it
	own        Check     // the last look of its own
	lookedWith string    // the settings and the token of Look's last look
	pause      time.Time // a look of its own was put off until then
	pauseFor   string    // by whom: Options.account
	named      string    // the list missed is about, and since when it is
	namedAt    time.Time
	seen       []byte    // the one shared, as last loaded or saved
	saved      []byte    // the last one this worker saved
	unsaved    bool      // the last one could not be saved
	from       time.Time // Report.EmptyFrom
	begun      time.Time // when Run began
	missing    time.Time // when it last told that nobody looks at the list
	other      string    // the worker with other settings, as last logged
	plan       plan
	said       string // why the workers could not agree, as last logged

	writes [2][2]atomic.Uint64 // the changes asked for: add, remove; taken, refused
}

// plan is the last answer of Plan, kept for planFor: a status page and the
// metrics ask again and again.
type plan struct {
	at      time.Time
	gen     uint64
	opt     Options
	listed  map[netip.Prefix]bool // what the list holds, as this worker last read it
	entries []Entry
	held    []Held

	unproven []string // Rules.Unproven
}

const planFor = 15 * time.Second

func (p *Pusher) now() time.Time {
	if p.Now != nil {
		return p.Now()
	}
	return time.Now()
}

func (p *Pusher) rest(ctx context.Context, d time.Duration) error {
	if p.Rest != nil {
		return p.Rest(ctx, d)
	}
	return rest(ctx, d)
}

func (p *Pusher) options() *Options {
	if p == nil || p.Options == nil {
		return &Options{}
	}
	return p.Options()
}

// planned is what the list is to hold now and what is held back. The
// slices must not be changed.
func (p *Pusher) planned(o *Options) ([]Entry, []Held) {
	p.mu.Lock()
	defer p.mu.Unlock()
	now, gen := p.now(), p.Bans.Gen()
	if age := now.Sub(p.plan.at); age >= 0 && age < planFor && p.plan.gen == gen && reflect.DeepEqual(p.plan.opt, *o) {
		return p.plan.entries, p.plan.held
	}
	r := o.Rules
	r.Protected = append(append([]netip.Prefix{}, r.Protected...), p.Protected()...)
	r.SignedIn = p.SignedIn()
	if p.Proven != nil {
		r.Proven, r.Unproven = p.Proven()
	}
	r.Listed = p.plan.listed
	entries, held := Plan(p.Bans.Active(), r)
	p.plan = plan{at: now, gen: gen, opt: *o, listed: r.Listed, entries: entries, held: held, unproven: r.Unproven}
	return entries, held
}

// unproven is Report.Unproven, as the last plan had it.
func (p *Pusher) unproven(o *Options) []string {
	if !slices.ContainsFunc(o.Rules.Sources, func(s string) bool { return s != state.FromPerson }) {
		return nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.plan.unproven
}

// replan has the plan made anew when it is next asked for. listed is what
// the list holds, nil: as before.
func (p *Pusher) replan(listed map[netip.Prefix]bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.plan.at = time.Time{}
	if listed != nil {
		p.plan.listed = listed
	}
}

// target is a list to work on, and whether to keep it as planned or to
// empty it.
type target struct {
	List
	keep bool
}

func (t target) list() state.EdgeList {
	return state.EdgeList{CDN: t.CDN, Account: t.Account, List: t.ID}
}

// old are the lists that may hold entries of tempeh's though edge_push is
// not on for them (any more).
func (p *Pusher) old(o *Options) []target {
	if p == nil {
		return nil
	}
	var out []target
	for _, l := range p.Lists.Lists() {
		t := target{List: List{CDN: l.CDN, Account: l.Account, ID: l.List}}
		if l.CDN == o.List.CDN && l.Account == o.List.Account {
			if t.Token = o.List.Token; o.Mode == ModeOn && slices.Contains(o.List.lists(), l.List) {
				continue
			}
		}
		out = append(out, t)
	}
	return out
}

// Report is how it stands; with all, each entry and each ban held back.
func (p *Pusher) Report(all bool) Report {
	o := p.options()
	old := p.old(o)
	rep := Report{Mode: ModeOff}
	if !o.On() && len(old) == 0 {
		return rep
	}
	if rep.Provider = o.List.CDN; !o.On() {
		rep.Provider = old[0].CDN
	}
	p.mu.Lock()
	rec := p.rec
	rep.EmptyFrom = p.from
	p.mu.Unlock()
	look := p.lastOf(o)
	known := look.Known
	for _, t := range old {
		c := lastAt(t.ID, append(slices.Clone(rec.Old), rec.Check))
		c.ID, c.List = t.ID, cmp.Or(c.List, t.name())
		c.Known, c.V6, c.CDN = nil, 0, t.CDN
		if c.Of = ""; t.Token == "" && !rep.EmptyFrom.IsZero() && c.Error == "" {
			c.Error = "edge_push." + t.CDN + " has no " + CDNs[t.CDN].Key + " for it"
		}
		rep.Old = append(rep.Old, c)
	}
	if o.Mode == ModeOn || len(old) > 0 {
		rep.Adds, rep.Removals, rep.Open = &rec.Adds, &rec.Removals, rec.Open
	}
	if !o.On() {
		return rep
	}
	entries, held := p.planned(o)
	rep.Mode, rep.Total, rep.Held, rep.Unproven = o.Mode, len(entries), map[string]int{}, p.unproven(o)
	for _, h := range held {
		rep.Held[h.Why]++
	}
	if !look.Checked.IsZero() {
		if look.Of = ""; o.NoAddress { // set since
			look.Example = ""
		}
		look.Known, look.V6, look.CDN = nil, 0, o.List.CDN
		rep.Look = &look
	}
	rep.Differs = p.differ(o, &rec)
	if all {
		rep.Entries, rep.HeldBans = p.onList(o, entries, known), held
	}
	return rep
}

// onList is entries with what known says of each. A ban of a moment ago is
// not on the list, though known, which came with the last step of the worker
// that keeps it, may not name it yet.
func (p *Pusher) onList(o *Options, entries []Entry, known *Known) []Entry {
	if o.Mode != ModeOn || known == nil {
		return entries
	}
	made := make(map[string]time.Time)
	for _, b := range p.Bans.Active() {
		made[b.ID] = b.Created
	}
	has, asked, now := known.has(), setOf(known.Asked), p.now()
	entries = slices.Clone(entries)
	for i := range entries {
		e := &entries[i]
		if on := has(e.Ban) && now.Sub(made[e.Ban]) > 2*tick; on || !asked[e.Ban] {
			e.OnList = &on
		}
	}
	return entries
}

// knows sets what c says of the bans for the list, from what is on it, and
// which of them the CDN was asked to add.
func (p *Pusher) knows(o *Options, c *Check, entries []Listed, asked func(Entry) bool) {
	plan, _ := p.planned(o)
	there := make(map[netip.Prefix]bool, len(entries))
	for _, l := range entries {
		there[l.Prefix] = true
	}
	if c.Known = knownOf(plan, func(e Entry) bool { return there[e.Prefix] }); c.Known == nil {
		return
	}
	for _, e := range plan {
		if !there[e.Prefix] && asked(e) {
			c.Known.Asked = append(c.Known.Asked, e.Ban)
		}
	}
}

// differ reports whether the worker that keeps the list, another one, does so
// with other settings than this one has.
func (p *Pusher) differ(o *Options, rec *record) bool {
	return o.Mode == ModeOn && !p.keeper.leads.Load() && rec.Node != p.Node && rec.Settings != "" && rec.Settings != o.settings()
}

// tick is how often Run sees whether something is due and what the other
// workers saw.
const tick = 15 * time.Second

// Run keeps the list, or looks at it, whenever something is due, until ctx
// ends.
func (p *Pusher) Run(ctx context.Context) {
	p.begin()
	t := time.NewTicker(tick)
	defer t.Stop()
	for {
		p.step(ctx)
		select {
		case <-ctx.Done():
			p.yield()
			return
		case <-t.C:
		}
	}
}

func (p *Pusher) begin() {
	p.mu.Lock()
	p.begun = p.now()
	p.mu.Unlock()
}

func (p *Pusher) step(ctx context.Context) {
	o := p.options()
	p.sane(o)
	if o.On() || len(p.old(o)) > 0 {
		p.reload(ctx, o)
	}
	p.push(ctx, o)
	p.mu.Lock()
	rec, said := p.rec, p.other
	if p.other = ""; p.differ(o, &rec) {
		p.other = rec.Node + " " + rec.Settings
	}
	other := p.other
	p.mu.Unlock()
	if other != "" && other != said {
		p.Log.Warn("edge_push: another worker keeps the CDN's list with other settings than this one has: reload it", "node", rec.Node)
	}
	if o.Mode == ModeDryRun {
		_ = p.Look(ctx, false) // logged there
	}
	p.missed(o)
}

// sane is keeper.sane for what the keeper does not know alone.
func (p *Pusher) sane(o *Options) {
	p.mu.Lock()
	defer p.mu.Unlock()
	now := p.now()
	p.begun, p.missing, p.namedAt = notAfter(p.begun, now), notAfter(p.missing, now), notAfter(p.namedAt, now)
	for _, c := range []*Check{&p.own, &p.rec.Check} {
		if c.Next.After(now) && p.past(c.Next, o) {
			c.Next = now.UTC()
		}
		if c.Checked.Sub(now) > time.Minute { // the workers' clocks differ a little
			c.Checked = now.UTC()
		}
	}
}

// Look reads the list at the CDN if a look is due, or now with force: a
// person asked. What is wrong with the list is in the report (Check.Error);
// the error is why it was not looked at. Look changes nothing at the CDN; the
// worker that leads makes a pass of its own when a person asked.
func (p *Pusher) Look(ctx context.Context, force bool) error {
	o := p.options()
	if !o.On() && len(p.old(o)) == 0 {
		return ErrOff
	}
	start := p.now()
	p.look.Lock()
	defer p.look.Unlock()
	p.reload(ctx, o)
	if !o.On() {
		p.share(ctx, o, nil, force) // the worker that empties the lists looks at them
		return nil
	}
	was := p.lastOf(o)
	if !force && (!p.due(o) || p.paused(o)) {
		return nil
	}
	// Asked for, a look that began since will do, this worker's or another's
	// (not one from the future of a wrong clock), and so will one of a moment
	// ago: the requests are the account's, and whoever asks in a loop would use
	// them up for all of its tools.
	enough, with := askAgain, o.settings()+" "+o.List.Token
	p.mu.Lock()
	switch {
	case p.lookedWith != with:
		enough = 0 // not with what is set now
	case was.Error != "":
		enough = askAgainFailed // whoever sets it up tries again at once
	}
	p.mu.Unlock()
	if age := p.now().Sub(was.Checked); force && (p.paused(o) || age >= 0 && (age < enough || was.Checked.After(start))) {
		p.share(ctx, o, nil, true)
		return nil
	}
	c, l, err := p.see(ctx, o, target{List: o.List, keep: true}, was, nil)
	if ctx.Err() != nil {
		return ctx.Err() // cut off, which says nothing about the list
	}
	if l != nil {
		off, on := p.diff(o, l.Entries, true)
		c.Add, c.Remove, c.Overdue, c.Oldest = len(on), len(off), was.Overdue, was.Oldest
		if err == nil {
			asked := map[string]bool{}
			if was.Known != nil {
				asked = setOf(was.Known.Asked)
			}
			p.knows(o, &c, l.Entries, func(e Entry) bool { return asked[e.Ban] })
		}
	}
	p.found(c)
	p.mu.Lock()
	p.lookedWith = with
	p.mu.Unlock()
	// A token that is not good for the list is this worker's own matter:
	// another one's may be. With mode: on the worker that leads sees for
	// itself what is wrong, and says so.
	var a *APIError
	errors.As(err, &a)
	if a != nil && a.Throttled() {
		p.mu.Lock()
		p.pause, p.pauseFor = c.Next, o.account()
		p.mu.Unlock()
	}
	if a != nil && a.Refused() || o.Mode == ModeOn && c.Error != "" {
		p.share(ctx, o, nil, force)
	} else {
		p.share(ctx, o, &c, force)
	}
	return nil
}

// askAgain is how old a look may be to do for a person who asks for one, and
// askAgainFailed one that found the list of no use.
const askAgain, askAgainFailed = time.Minute, 10 * time.Second

// paused reports whether the CDN put this worker, or the one that leads,
// off: then nobody asks it anything, whoever wants to know.
func (p *Pusher) paused(o *Options) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	now := p.now()
	of := o.account()
	return p.pauseFor == of && ahead(p.pause, now) || (p.rec.For == of || p.rec.For == "") && ahead(p.rec.Pause, now)
}

// ahead reports whether t is still to come, and no further off than anything
// is put off: then a clock that was wrong has set it.
func ahead(t, now time.Time) bool { return now.Before(t) && t.Sub(now) <= maxRetry }

// due reports whether the list o names is to be looked at again.
func (p *Pusher) due(o *Options) bool { return p.past(p.lastOf(o).Next, o) }

// past reports whether a look planned for then is due. One further off than
// any is planned was planned with another resync, or by a worker whose clock
// is wrong.
func (p *Pusher) past(then time.Time, o *Options) bool {
	left := then.Sub(p.now())
	return left <= 0 || left > max(o.Resync, maxRetry)
}

// retryAfter is when a list that cannot be used is looked at again, sooner
// than the next look due: whoever sets it up waits for it. maxRetry is the
// longest the CDN may put tempeh off.
const retryAfter, maxRetry = 5 * time.Minute, time.Hour

// see reads the list t and says how it is; was is the look before. Of the
// Listing only this tempeh's entries are left; it is nil when none could be
// read, and with an error it may lack some. To be kept, a list must hold
// nothing else: an allow list named by mistake would let in whom tempeh
// bans, and lose what is on it. each is Client.Read's.
func (p *Pusher) see(ctx context.Context, o *Options, t target, was Check, each func() error) (Check, *Listing, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	now := p.now().UTC()
	c := Check{Of: o.of(), Checked: now, Node: p.Node, ID: t.ID, List: cmp.Or(was.List, t.name()), Next: now.Add(o.Resync)}
	l, err := p.Client.Read(ctx, t.List, each)
	c.Blind = l == nil
	var refused *APIError
	if there := !errors.As(err, &refused) || !refused.Gone; there {
		if c.Blind {
			c.Entries, c.V6 = was.Entries, was.V6 // for all that is known they are still there
		}
		if t.keep {
			c.Known = was.Known // until it is read
		}
	}
	wrong := err
	if l != nil {
		ids := p.Lists.IDs()
		others, over := 0, 0
		l.Entries = slices.DeleteFunc(l.Entries, func(e Listed) bool {
			switch {
			case slices.Contains(ids, e.Of):
				return false
			// A set of AWS's that lost its mark, as when Terraform writes its
			// description: tempeh wrote down that it saw it there. That it was
			// about to fill the set is not enough: who knows who did.
			case e.Of == "" && p.Lists.Filled(state.EdgeList{CDN: t.CDN, Account: t.Account, List: e.set}):
				return false
			case e.Of == "":
				l.found("", e.Prefix.String(), netip.Prefix{}, false, "")
				return true
			}
			if others++; e.ended(now) {
				over++
			}
			return true
		})
		for id := range l.missed { // what they hold is not known to have gone
			part, _ := was.at(id)
			l.missed[id] = part.Entries
			c.Blind = c.Blind || part.Entries > 0 || slices.Contains(p.Lists.Lists(), state.EdgeList{CDN: t.CDN, Account: t.Account, List: id})
		}
		if c.holds(t.List, l.Entries, l.missed); l.Name != "" {
			c.List = l.Name
		} else if c.List == "" {
			c.List = t.ID
		}
		switch {
		case wrong != nil || !t.keep:
		case l.Foreign > 0:
			if !o.NoAddress {
				c.Example = l.Example
			}
			wrong = errors.New("the list " + c.List + " holds entries tempeh did not make: give tempeh a list of its own, empty and in no rule that lets clients in")
		case others > 0:
			ended := fmt.Sprintf(", %d of them of bans that are over", over)
			if t.CDN == AWSWAF { // which does not say
				ended = ""
			}
			wrong = fmt.Errorf("the list %s holds %d entries of another tempeh's%s: give each tempeh a list of its own, or, if they are left over from this one, empty the list at %s", c.List, others, ended, NameOf(t.CDN))
		case l.Unfit != "":
			wrong = errors.New("the list " + c.List + " " + l.Unfit)
		}
	}
	if wrong != nil {
		c.Error = plain(wrong.Error(), 400)
		c.Next = now.Add(min(o.Resync, retryAfter))
		if c.Since = was.Since; c.Since.IsZero() || c.Since.After(now) {
			c.Since = now
		}
		var a *APIError
		if errors.As(err, &a) && a.Retry > 0 {
			c.Next = now.Add(min(a.Retry, maxRetry))
		}
	}
	return c, l, err
}

// found logs what c says that the look before, by whichever worker, did not:
// one of them says that the list cannot be used, once. It takes c as the
// last look of this worker.
func (p *Pusher) found(c Check) {
	p.mu.Lock()
	was := p.latestOf(c.Of)
	p.own = c
	if p.rec.Of == c.Of || p.rec.Of == "" || p.keeper.leads.Load() {
		p.rec.Check = c
	}
	p.mu.Unlock()
	switch {
	case was.Of == c.Of && same(was.Error, c.Error):
	case c.Error != "":
		p.unusable(c)
	default:
		p.Log.Info("edge_push: the CDN's list is there and holds nothing but tempeh's", "list", c.List, "entries", c.Entries)
	}
}

// share shares a look this worker made without leading (nil: none), and
// whether a person asked for it. The rest of the record stays as it is, and so
// does the look at another list, while the workers that name that one go by it:
// two would push out each other's otherwise, and each look again and again.
func (p *Pusher) share(ctx context.Context, o *Options, c *Check, asked bool) {
	if c == nil && !asked {
		return
	}
	p.reload(ctx, o) // the look took a while
	var rec record
	p.mu.Lock()
	_ = json.Unmarshal(p.seen, &rec) // none yet: an empty one
	p.mu.Unlock()
	switch {
	case c != nil && (rec.Of == c.Of || p.past(rec.Next, o)):
		rec.Check = *c
	case !asked:
		return
	}
	if asked {
		rec.Asked = p.now().UTC()
	}
	p.save(ctx, rec)
}

// save shares rec, unless the others have it.
func (p *Pusher) save(ctx context.Context, rec record) {
	data, err := json.Marshal(rec)
	if err != nil {
		p.Log.Warn("edge_push: what it knows of the list is not kept", "err", err)
		return
	}
	p.mu.Lock()
	p.rec.Asked = rec.Asked
	if p.Shared == nil || bytes.Equal(data, p.seen) {
		p.mu.Unlock()
		return
	}
	p.mu.Unlock()
	err = p.Shared.Save(ctx, data)
	p.mu.Lock()
	said := p.unsaved
	if p.unsaved = err != nil; err == nil {
		p.seen, p.saved = data, data
	}
	p.mu.Unlock()
	if err != nil && !said {
		p.Log.Warn("edge_push: the other workers do not learn of the last look at the list", "err", err)
	}
}

// endpoint is an address and port in an error of the network's.
var endpoint = regexp.MustCompile(`\S+:\d+`)

// same reports whether two errors say the same: those of the network name
// this side's port, another one each time, and which of the CDN's
// addresses was tried.
func same(a, b string) bool {
	return endpoint.ReplaceAllLiteralString(a, "") == endpoint.ReplaceAllLiteralString(b, "")
}

func (p *Pusher) unusable(c Check) {
	attrs := []any{"err", c.Error, "next", c.Next.UTC().Format(time.RFC3339)}
	if c.Example != "" {
		attrs = append(attrs, "example", c.Example)
	}
	p.Log.Warn("edge_push: the CDN's list cannot be used; the bans hold in tempeh all the same", attrs...)
}

// complain logs why the workers cannot agree on who leads, once until they
// can again ("").
func (p *Pusher) complain(err string) {
	p.mu.Lock()
	said := p.said
	p.said = err
	p.mu.Unlock()
	if err != "" && !same(said, err) {
		p.Log.Warn("edge_push: no ban goes to the CDN's list, as the workers cannot agree on who writes it", "err", err)
	}
}

// reload takes the record another worker shared since. A worker in a dry run
// that knows of no look yet takes, and logs, only one that still counts: it
// looks itself otherwise.
func (p *Pusher) reload(ctx context.Context, o *Options) {
	if p.Shared == nil {
		return
	}
	data, err := p.Shared.Load(ctx)
	p.mu.Lock()
	defer p.mu.Unlock()
	if err != nil || len(data) == 0 || bytes.Equal(data, p.seen) {
		return
	}
	var rec record
	if json.Unmarshal(data, &rec) != nil {
		return
	}
	p.seen = bytes.Clone(data)
	if o.NoAddress { // of a worker without it
		rec.Example = ""
		for i := range rec.Old {
			rec.Old[i].Example = ""
		}
	}
	first := rec.Of == o.of() && p.latestOf(rec.Of).Checked.IsZero() // since the start, or since the settings changed
	if first && o.Mode == ModeDryRun && p.past(rec.Next, o) {
		return
	}
	if first && rec.Error != "" && o.On() {
		p.unusable(rec.Check)
	}
	if p.keeper.leads.Load() {
		p.rec.Asked = rec.Asked // of the rest this worker knows better
		return
	}
	p.rec = rec
}

// lastOf is the last look at the list o names, this worker's or another's.
func (p *Pusher) lastOf(o *Options) Check {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.latestOf(o.of())
}

func (p *Pusher) latestOf(of string) Check {
	var out Check
	for _, c := range []Check{p.own, p.rec.Check} {
		if c.Of == of && !c.Checked.Before(out.Checked) {
			out = c
		}
	}
	return out
}
