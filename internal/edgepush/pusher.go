package edgepush

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log/slog"
	"net/netip"
	"reflect"
	"regexp"
	"sync"
	"time"

	"github.com/0x3e4/tempeh/internal/state"
)

// The modes of edge_push.
const (
	ModeOff    = "off"
	ModeDryRun = "dry_run" // the list is read and what it would hold is shown; nothing is written
)

// Options are the settings in effect.
type Options struct {
	Mode       string
	Cloudflare Cloudflare
	Resync     time.Duration // how often the list is read
	Rules      Rules         // Protected and SignedIn are Pusher's to fill
	// NoAddress leaves an address of the list's out of what is wrong with
	// it (privacy.addresses: pseudonymize): that is logged and kept.
	NoAddress bool
}

// On reports whether bans are looked at for a CDN at all.
func (o *Options) On() bool { return o.Mode != "" && o.Mode != ModeOff }

// of names the list and the token: a look at another list, or with another
// token, says nothing about this one. With NoAddress, one made without it
// may name an address.
func (o *Options) of() string {
	h := sha256.Sum256([]byte(o.Cloudflare.Token))
	of := "cloudflare " + o.Cloudflare.Account + " " + o.Cloudflare.List + " " + hex.EncodeToString(h[:6])
	if o.NoAddress {
		of += " no address"
	}
	return of
}

// Check is the last look at the list, by any worker.
type Check struct {
	Of      string    `json:"of,omitempty"` // Options.of
	Checked time.Time `json:"checked,omitzero"`
	Next    time.Time `json:"next,omitzero"`
	Node    string    `json:"node,omitempty"`  // the worker that looked
	List    string    `json:"list,omitempty"`  // the list's name
	Entries int       `json:"entries"`         // of tempeh's on it
	Error   string    `json:"error,omitempty"` // why the list cannot be used
}

// Report is what tempeh hands on, and how the list at the CDN is.
type Report struct {
	Mode     string         `json:"mode"`
	Provider string         `json:"provider,omitempty"`
	Look     *Check         `json:"look,omitempty"` // nil: none yet
	Total    int            `json:"total"`          // the bans the list is to hold
	Held     map[string]int `json:"held,omitempty"` // the bans held back, by why
	Entries  []Entry        `json:"entries,omitempty"`
	HeldBans []Held         `json:"held_bans,omitempty"`
}

// Shared is what the workers keep together: the last look at the list, and
// that one of them looks at a time.
type Shared interface {
	Load(ctx context.Context) ([]byte, error)
	Save(ctx context.Context, data []byte) error
	// Lock waits up to wait for another worker that looks; ErrBusy when it
	// is still at it.
	Lock(wait time.Duration) (unlock func(), err error)
}

// ErrBusy is Shared.Lock's while another worker looks.
var ErrBusy = errors.New("another worker is looking at the list right now")

// ErrOff refuses what only makes sense with edge_push on.
var ErrOff = errors.New("edge_push is off: set edge_push.mode in tempeh.yaml")

// Bans are the bans in effect (state.Bans).
type Bans interface {
	Active() []state.Ban
	Gen() uint64
}

// Pusher keeps the bans and the list at the CDN together. Each worker
// knows what the list is to hold, as the bans are shared; one of them at a
// time reads the list. A nil Pusher is one that is off.
type Pusher struct {
	Options   func() *Options       // the settings in effect
	Protected func() []netip.Prefix // what is never handed on, beside Options' own
	SignedIn  func() []netip.Prefix // where people signed in to the dashboard come from
	Bans      Bans
	Shared    Shared // nil: this worker is the only one
	Client    *Client
	Node      string
	Log       *slog.Logger
	Now       func() time.Time // tests; nil: time.Now

	look sync.Mutex // one look at a time in this process
	mu   sync.Mutex
	last Check // the last look, as this worker knows it
	plan plan
	said string // why the workers could not agree, as last logged
	lost bool   // what the workers share could not be read
}

// plan is the last answer of Plan, kept for planFor: a status page and the
// metrics ask again and again.
type plan struct {
	at      time.Time
	gen     uint64
	opt     Options
	entries []Entry
	held    []Held
}

const planFor = 15 * time.Second

func (p *Pusher) now() time.Time {
	if p.Now != nil {
		return p.Now()
	}
	return time.Now()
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
	entries, held := Plan(p.Bans.Active(), r)
	p.plan = plan{at: now, gen: gen, opt: *o, entries: entries, held: held}
	return entries, held
}

// Report is how it stands; with all, each entry and each ban held back.
func (p *Pusher) Report(all bool) Report {
	o := p.options()
	if !o.On() {
		return Report{Mode: ModeOff}
	}
	entries, held := p.planned(o)
	rep := Report{Mode: o.Mode, Provider: "cloudflare", Total: len(entries), Held: map[string]int{}}
	for _, h := range held {
		rep.Held[h.Why]++
	}
	p.mu.Lock()
	if last := p.last; last.Of == o.of() && !last.Checked.IsZero() {
		last.Of = ""
		rep.Look = &last
	}
	p.mu.Unlock()
	if all {
		rep.Entries, rep.HeldBans = entries, held
	}
	return rep
}

// tick is how often Run sees whether a look is due and what the other
// workers saw.
const tick = 15 * time.Second

// Run looks at the list whenever a look is due, until ctx ends.
func (p *Pusher) Run(ctx context.Context) {
	t := time.NewTicker(tick)
	defer t.Stop()
	for {
		if p.options().On() {
			_ = p.Look(ctx, false) // logged there
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// Look reads the list at the CDN if a look is due, or now with force. What
// is wrong with the list is in the report (Check.Error); the error is why
// it was not looked at.
func (p *Pusher) Look(ctx context.Context, force bool) error {
	o := p.options()
	if !o.On() {
		return ErrOff
	}
	start := p.now()
	p.look.Lock()
	defer p.look.Unlock()
	// Asked for, a look that began since will do, this worker's or another's
	// (not one from the future of a wrong clock).
	done := func() bool {
		p.reload(ctx, o)
		if force {
			at := p.lastOf(o).Checked
			return at.After(start) && !at.After(p.now())
		}
		return !p.due(o)
	}
	if done() {
		return nil
	}
	if p.Shared != nil {
		wait := time.Duration(0)
		if force {
			wait = time.Minute
		}
		unlock, err := p.Shared.Lock(wait)
		switch {
		case errors.Is(err, ErrBusy) && !force:
			return nil
		case errors.Is(err, ErrBusy):
			return err
		case err != nil:
			p.complain(err.Error())
			return err
		}
		defer unlock()
		p.complain("")
		if done() {
			return nil // another worker just did
		}
	}
	c := p.read(ctx, o)
	if ctx.Err() != nil {
		return ctx.Err() // cut off, which says nothing about the list
	}
	p.keep(ctx, c)
	return nil
}

// due reports whether the list o names is to be looked at again.
func (p *Pusher) due(o *Options) bool { return p.past(p.lastOf(o), o) }

// past reports whether the look after c is due. One further off than any
// is planned was planned with another resync, or by a worker whose clock
// is wrong.
func (p *Pusher) past(c Check, o *Options) bool {
	left := c.Next.Sub(p.now())
	return left <= 0 || left > max(o.Resync, maxRetry)
}

// retryAfter is when a list that cannot be used is looked at again, sooner
// than the next look due: whoever sets it up waits for it. maxRetry is the
// longest the CDN may put tempeh off.
const retryAfter, maxRetry = 5 * time.Minute, time.Hour

// read looks at the list. One that holds what tempeh did not make is
// refused: an allow list named by mistake would let in whom tempeh bans,
// and lose what is on it.
func (p *Pusher) read(ctx context.Context, o *Options) Check {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	c := Check{Of: o.of(), Checked: p.now().UTC(), Node: p.Node}
	l, err := p.Client.Read(ctx, o.Cloudflare)
	c.Next = c.Checked.Add(o.Resync)
	if l != nil {
		c.List, c.Entries = l.Name, len(l.Entries)
		if l.Foreign > 0 {
			such := ""
			if !o.NoAddress {
				such = ", such as " + l.Example
			}
			err = errors.New("the list " + l.Name + " holds entries tempeh did not make" + such + ": give tempeh a list of its own, empty and in no rule that lets clients in")
		}
	}
	if err != nil {
		c.Error = plain(err.Error(), 400)
		c.Next = c.Checked.Add(min(o.Resync, retryAfter))
		var a *APIError
		if errors.As(err, &a) && a.Retry > 0 {
			c.Next = c.Checked.Add(min(a.Retry, maxRetry))
		}
	}
	return c
}

// keep takes c as the last look, here and for the other workers, and logs
// what changed about it since the look before, by whichever worker: one of
// them says that the list cannot be used, once.
func (p *Pusher) keep(ctx context.Context, c Check) {
	p.mu.Lock()
	was := p.last
	p.last = c
	p.mu.Unlock()
	switch {
	case was.Of == c.Of && same(was.Error, c.Error):
	case c.Error != "":
		p.unusable(c)
	default:
		p.Log.Info("edge_push: the CDN's list is there and holds nothing but tempeh's", "list", c.List, "entries", c.Entries)
	}
	if p.Shared == nil {
		return
	}
	data, err := json.Marshal(c)
	if err == nil {
		err = p.Shared.Save(ctx, data)
	}
	if err != nil {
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
	p.Log.Warn("edge_push: the CDN's list cannot be used; the bans hold in tempeh all the same", "err", c.Error, "next", c.Next.UTC().Format(time.RFC3339))
}

// complain logs why the workers cannot agree on who looks at the list,
// once until they can again ("").
func (p *Pusher) complain(err string) {
	p.mu.Lock()
	said := p.said
	p.said = err
	p.mu.Unlock()
	if err != "" && !same(said, err) {
		p.Log.Warn("edge_push: the CDN's list is not looked at, as the workers cannot agree on who does", "err", err)
	}
}

// reload takes the last look another worker shared, if it was at the list
// o names and with its token: with a token for each host, a worker keeps
// to its own looks and to when the CDN wants the next. A worker that knows
// of none yet takes, and logs, only one that still counts: it looks itself
// otherwise.
func (p *Pusher) reload(ctx context.Context, o *Options) {
	if p.Shared == nil {
		return
	}
	data, err := p.Shared.Load(ctx)
	p.mu.Lock()
	if err == nil && p.lost {
		p.said = "" // what they share is back: when it is lost again, that is said again
	}
	p.lost = err != nil
	p.mu.Unlock()
	if err != nil || len(data) == 0 {
		return
	}
	var c Check
	if json.Unmarshal(data, &c) != nil || c.Of != o.of() {
		return
	}
	p.mu.Lock()
	first := p.last.Of != c.Of // since the start, or since the settings changed
	if first && p.past(c, o) {
		p.mu.Unlock()
		return
	}
	if first || c.Checked.After(p.last.Checked) {
		p.last = c
	}
	p.mu.Unlock()
	if first && c.Error != "" {
		p.unusable(c)
	}
}

// lastOf is the last look, if it was at the list o names.
func (p *Pusher) lastOf(o *Options) Check {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.last.Of != o.of() {
		return Check{}
	}
	return p.last
}
