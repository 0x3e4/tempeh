package edgepush

import (
	"fmt"
	"strconv"
	"time"

	"github.com/0x3e4/tempeh/internal/notify"
)

// When a person is told that the list is not kept as it should be, again
// once a day.
const (
	tellOverdue = 15 * time.Minute // entries are overdue and none goes
	tellStuck   = time.Hour        // the list cannot be used, or gets no more bans
	tellMissed  = 15 * time.Minute // no worker looks at it though a look was due
	tellAgain   = 24 * time.Hour
)

func (p *Pusher) note(key, severity, title string, lines ...string) {
	if p.Tell != nil {
		p.Tell("edge_push:"+key, notify.Event{Kind: notify.EdgePush, Severity: severity, Title: title, Lines: lines})
	}
}

// tell tells a person what the worker that leads cannot set right by itself,
// and that it is right again. It names no address: a message goes to others.
func (p *Pusher) tell(targets []target) {
	k, now := &p.keeper, p.now()
	p.mu.Lock()
	begun := p.begun
	p.mu.Unlock()
	var over, stuck *Check
	at := ""       // the CDN over is at
	waits := false // for a look that says whether the last change was made
	for _, t := range targets {
		c, kn := k.checks[t.ID], k.lists[t.ID]
		waits = waits || kn != nil && len(kn.removed) > 0 && now.Sub(kn.waits) < tellOverdue
		if c.Overdue > 0 && now.Sub(latest(c.Oldest, k.removals.Last, begun)) >= tellOverdue {
			over, at = &c, t.CDN
		}
		if !c.Since.IsZero() && now.Sub(c.Since) >= tellStuck {
			stuck = &c
		}
	}
	adds := !k.adds.Since.IsZero() && now.Sub(k.adds.Since) >= tellStuck
	switch {
	case over != nil && !waits:
		if !k.toldOver.IsZero() && now.Sub(k.toldOver) < tellAgain {
			return
		}
		k.toldOver = now.UTC()
		lines := []string{
			fmt.Sprintf("Their bans are over, the first since %s, but tempeh cannot take them off the list %s.", clock(over.Oldest), over.List),
			"To let them in now, switch off the rule that uses the list at " + NameOf(at) + ".",
		}
		p.note(p.once("over", over.Oldest), notify.Failure, count(over.Overdue, "visitor is", "visitors are")+" still refused at the CDN", append(lines, whyLine)...)
	case stuck != nil || adds:
		if !k.told.IsZero() && now.Sub(k.told) < tellAgain {
			return
		}
		k.told = now.UTC()
		title, since := "New bans do not reach the CDN", k.adds.Since
		if stuck != nil {
			title, since = "The list "+stuck.List+" at the CDN cannot be used", stuck.Since
			if stuck.List == "" {
				title = "The CDN's list cannot be used"
			}
		}
		p.note(p.once("stuck", since), notify.Warning, title, "Since "+clock(since)+". The bans hold in tempeh all the same.", whyLine)
	case !k.told.IsZero() || !k.toldOver.IsZero():
		if over != nil || !k.adds.Since.IsZero() || !k.removals.Since.IsZero() {
			return
		}
		for _, t := range targets {
			if c := k.checks[t.ID]; c.Overdue > 0 || !c.Since.IsZero() {
				return
			}
		}
		p.note(p.once("again", latest(k.told, k.toldOver)), notify.Success, "The CDN's list is kept again", "What tempeh adds and takes off reaches it again.")
		k.told, k.toldOver = time.Time{}, time.Time{}
	}
}

const whyLine = "Why: tempeh ctl edge-push"

// once names a message so that of several workers one sends it, and again a
// day later.
func (p *Pusher) once(what string, since time.Time) string {
	return what + ":" + strconv.FormatInt(since.Unix(), 10) + ":" + strconv.FormatInt(int64(p.now().Sub(since)/tellAgain), 10)
}

// missed tells that nobody looks at the list, as far as this worker knows:
// then the one that leads is not there to say so.
func (p *Pusher) missed(o *Options) {
	name := ""
	if o.Mode == ModeOn {
		name = o.of()
	}
	now, c := p.now(), p.lastOf(o)
	p.mu.Lock()
	if p.named != name { // or this worker has just started
		p.named, p.namedAt, p.missing = name, now, time.Time{}
	}
	if name == "" {
		p.mu.Unlock()
		return
	}
	due := latest(c.Next, p.namedAt)
	if p.rec.Open != nil {
		due = latest(due, p.rec.Open.Since.Add(openFor))
	}
	told := p.missing
	late := now.Sub(due) >= tellMissed
	if !late {
		p.missing = time.Time{}
	}
	if !late || !told.IsZero() && now.Sub(told) < tellAgain {
		p.mu.Unlock()
		if !late && !told.IsZero() {
			p.note(p.once("kept", c.Checked), notify.Success, "The CDN's list is kept again", "A worker looks at it again.")
		}
		return
	}
	p.missing = now
	p.mu.Unlock()
	who := p.Node
	if who == "" {
		who = "this one"
	}
	p.Log.Warn("edge_push: no worker looks at the CDN's list, as far as this one knows: people may stay refused there after their bans end", "due", due.UTC().Format(time.RFC3339))
	p.note(p.once("missed", due), notify.Failure, "No worker keeps the CDN's list",
		"None has looked at it since "+clock(due)+", as far as "+who+" knows. People may stay refused there after their bans end.", whyLine)
}

func latest(ts ...time.Time) time.Time {
	var out time.Time
	for _, t := range ts {
		if t.After(out) {
			out = t
		}
	}
	return out
}

func clock(t time.Time) string { return t.UTC().Format("2006-01-02 15:04") + " UTC" }

func count(n int, one, more string) string {
	if n == 1 {
		return "1 " + one
	}
	return strconv.Itoa(n) + " " + more
}
