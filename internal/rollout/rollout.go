// Package rollout keeps, for each rule in shadow mode, what it would have
// done enforced: day by day for a week, from every decision it matched,
// worked out again as if it had been enforced. It says whether a rule is
// safe to enforce, changes nothing, or would hit visitors or verified bots.
//
// Every worker sees every worker's decisions (the event stream), so each
// keeps the same ledger. It is kept every hour and as tempeh stops (in
// Redis and a file, by the caller), and a watermark keeps the decisions a
// restart replays from being counted twice.
package rollout

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"sort"
	"sync"
	"time"

	"github.com/0x3e4/tempeh/internal/engine"
	"github.com/0x3e4/tempeh/internal/events"
)

// Days is how far back the ledger goes, today included.
const Days = 7

// Bounds on what one rule keeps of one day.
const (
	maxHosts    = 20
	maxClients  = 100 // distinct visitors it would have stopped
	maxExamples = 5
	maxRules    = 2000 // rules in shadow with a ledger: more than any setup loads
)

// Day is what a rule in shadow matched in one day (UTC).
type Day struct {
	Day string `json:"day"` // 2026-11-26
	// Hits are its matches. Each is one of: Stopped (enforced, it would
	// have stopped what was let through), Already (stopped anyway, by
	// another rule or a ban), Allowed (an allow rule: it would have let
	// through what was stopped), Later (a rule on the response: it
	// scores the client's next requests) or none of them (it would have
	// changed nothing, a score below every threshold).
	Hits    uint64 `json:"hits"`
	Stopped uint64 `json:"stopped"`
	Already uint64 `json:"already"`
	Allowed uint64 `json:"allowed"`
	Later   uint64 `json:"later"`
	// Of those it would have stopped (or scored, on the response):
	// Visitors looked like visitors, VerifiedBots were verified bots.
	Visitors     uint64 `json:"visitors"`
	VerifiedBots uint64 `json:"verified_bots"`
	// Actions are what it would have done, by action, of Stopped.
	Actions  map[string]uint64 `json:"actions,omitempty"`
	Hosts    map[string]uint64 `json:"hosts,omitempty"`
	Clients  []string          `json:"clients,omitempty"` // the visitors, a hash each: how many, never who
	Examples []Example         `json:"examples,omitempty"`
}

// Example is a decision it would have changed for a visitor or a verified
// bot, the newest kept.
type Example struct {
	ID   string    `json:"id"`
	Time time.Time `json:"time"`
	Host string    `json:"host"`
	Path string    `json:"path"`
	Kind string    `json:"kind"` // visitor or verified_bot
}

// Ledger is every rule's days.
type Ledger struct {
	mu    sync.Mutex
	rules map[string][]*Day // newest first
	upto  time.Time         // the newest decision counted, kept with the ledger
	skip  time.Time         // from a restored ledger: decisions up to it are a replay, counted before
	since time.Time         // the first decision counted: how long the ledger has watched
	now   func() time.Time
}

// New is an empty ledger.
func New() *Ledger {
	return &Ledger{rules: map[string][]*Day{}, now: time.Now}
}

// Observe counts ev for each rule in shadow that matched it. th are the
// thresholds in effect. A decision older than what a restored ledger
// counted already is left out: it is the replay of one counted before.
func (l *Ledger) Observe(ev *events.Event, th engine.Thresholds) {
	if l == nil {
		return
	}
	t := ev.Request.Time
	l.mu.Lock()
	defer l.mu.Unlock()
	if !l.skip.IsZero() && !t.After(l.skip) {
		return
	}
	if t.After(l.upto) {
		l.upto = t
	}
	if l.since.IsZero() || t.Before(l.since) {
		l.since = t
	}
	seen := map[string]bool{}
	for _, m := range ev.Decision.Matches {
		if m.Mode == engine.ModeShadow && !seen[m.Rule] {
			seen[m.Rule] = true
			l.count(ev, m, false, th)
		}
	}
	for _, m := range ev.ResponseMatches {
		if m.Mode == engine.ModeShadow && !seen[m.Rule] {
			seen[m.Rule] = true
			l.count(ev, m, true, th)
		}
	}
}

// count books one match of a rule in shadow: worked out again with the
// rule enforced, among the request's enforced matches.
func (l *Ledger) count(ev *events.Event, m engine.Match, response bool, th engine.Thresholds) {
	d := l.day(m.Rule, ev.Request.Time)
	if d == nil {
		return
	}
	d.Hits++
	r, dec := &ev.Request, &ev.Decision
	stoppedAnyway := dec.Action != engine.ActionAllow || ev.Ban != ""
	affects := false // what it would have done falls on the client
	switch {
	case response:
		d.Later++
		affects = !stoppedAnyway
	case m.Action == engine.ActionAllow:
		if stoppedAnyway && ev.Ban == "" { // a ban comes before the rules
			d.Allowed++
		}
	case stoppedAnyway:
		d.Already++
	default:
		enforced := make([]engine.Match, 0, len(dec.Matches)+1)
		for _, x := range dec.Matches {
			if x.Mode == engine.ModeEnforce {
				enforced = append(enforced, x)
			}
		}
		m.Mode = engine.ModeEnforce
		if a := engine.Decide(append(enforced, m), th); a != engine.ActionAllow {
			d.Stopped++
			if d.Actions == nil {
				d.Actions = map[string]uint64{}
			}
			d.Actions[string(a)]++
			affects = true
		}
	}
	if !affects {
		return
	}
	host := engine.NormalizeHost(r.Host)
	if d.Hosts == nil {
		d.Hosts = map[string]uint64{}
	}
	if _, ok := d.Hosts[host]; ok || len(d.Hosts) < maxHosts {
		d.Hosts[host]++
	}
	kind := ""
	switch {
	case r.Client.BotVerified:
		d.VerifiedBots++
		kind = "verified_bot"
	case visitor(ev, m, th.GoodBelow()):
		d.Visitors++
		kind = "visitor"
		if c := clientHash(r.ClientIP); !slices.Contains(d.Clients, c) && len(d.Clients) < maxClients {
			d.Clients = append(d.Clients, c)
		}
	}
	if kind != "" {
		d.Examples = append([]Example{{ID: r.ID, Time: r.Time.UTC(), Host: host, Path: clip(r.Path, 200), Kind: kind}}, d.Examples...)
		if len(d.Examples) > maxExamples {
			d.Examples = d.Examples[:maxExamples]
		}
	}
}

// visitor says ev looked like a visitor's, but for rule m: let through,
// not banned, answered below 400 by the site, a low score, and no other
// rule, in shadow or not, finding it suspicious. The measure tempeh
// learns what is normal by (internal/learn), without the rule weighed.
func visitor(ev *events.Event, m engine.Match, goodBelow int) bool {
	dec := &ev.Decision
	if dec.Action != engine.ActionAllow || ev.Ban != "" || ev.Request.Status <= 0 || ev.Request.Status >= 400 || dec.Score >= goodBelow {
		return false
	}
	if dec.ShadowScore-m.Score >= goodBelow {
		return false
	}
	for _, x := range append(slices.Clone(dec.Matches), ev.ResponseMatches...) {
		if x.Rule == m.Rule || x.Source == "state" {
			continue
		}
		switch x.Action {
		case engine.ActionBlock, engine.ActionChallenge, engine.ActionTarpit, engine.ActionLabyrinth:
			return false
		}
	}
	return true
}

// clientHash counts a client without keeping who it is.
func clientHash(ip string) string {
	sum := sha256.Sum256([]byte("rollout\x00" + ip))
	return hex.EncodeToString(sum[:8])
}

func clip(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

// day is rule's day for t, made when new; nil for one past the week or a
// rule past maxRules.
func (l *Ledger) day(rule string, t time.Time) *Day {
	key := t.UTC().Format("2006-01-02")
	if key < l.now().UTC().AddDate(0, 0, -(Days-1)).Format("2006-01-02") {
		return nil
	}
	days := l.rules[rule]
	if days == nil && len(l.rules) >= maxRules {
		return nil
	}
	for _, d := range days {
		if d.Day == key {
			return d
		}
	}
	d := &Day{Day: key}
	days = append(days, d)
	sort.Slice(days, func(i, j int) bool { return days[i].Day > days[j].Day })
	l.rules[rule] = days
	return d
}

// Forget drops the days past the week, and the rules left without one.
func (l *Ledger) Forget() {
	if l == nil {
		return
	}
	cut := l.now().UTC().AddDate(0, 0, -(Days - 1)).Format("2006-01-02")
	l.mu.Lock()
	defer l.mu.Unlock()
	for rule, days := range l.rules {
		kept := days[:0]
		for _, d := range days {
			if d.Day >= cut {
				kept = append(kept, d)
			}
		}
		if len(kept) == 0 {
			delete(l.rules, rule)
		} else {
			l.rules[rule] = kept
		}
	}
	if weekAgo := l.now().AddDate(0, 0, -Days); l.since.Before(weekAgo) {
		l.since = weekAgo
	}
}

// The verdicts.
const (
	NoData       = "no_data"       // it matched nothing this week
	NoEffect     = "no_effect"     // all it matched was stopped anyway, or it would have changed nothing
	Safe         = "safe"          // it would have stopped only what did not look like visitors
	Careful      = "careful"       // a few that looked like visitors, at most 5 and 1%
	Visitors     = "visitors"      // more of them
	VerifiedBots = "verified_bots" // it would have stopped verified bots
	LetsThrough  = "lets_through"  // an allow rule that would let through what was stopped
)

// KV is a key and its count.
type KV struct {
	Key   string `json:"key"`
	Count uint64 `json:"count"`
}

// Check is a rule's week, summed, with its verdict.
type Check struct {
	Verdict      string            `json:"verdict"`
	Watched      float64           `json:"watched_days"` // how long the ledger has watched, at most Days
	Hits         uint64            `json:"hits"`
	Stopped      uint64            `json:"stopped"`
	Already      uint64            `json:"already"`
	Allowed      uint64            `json:"allowed"`
	Later        uint64            `json:"later"`
	Visitors     uint64            `json:"visitors"`
	VisitorsSeen int               `json:"visitor_clients"` // distinct, at most maxClients a day
	VerifiedBots uint64            `json:"verified_bots"`
	Actions      map[string]uint64 `json:"actions,omitempty"`
	Hosts        []KV              `json:"hosts,omitempty"`
	Examples     []Example         `json:"examples,omitempty"`
	Days         []Day             `json:"days"` // newest first, without hosts, clients and examples
}

// Check is rule's week. A rule the ledger has no day of has NoData.
func (l *Ledger) Check(rule string) Check {
	c := Check{Verdict: NoData, Days: []Day{}}
	if l == nil {
		return c
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if !l.since.IsZero() {
		c.Watched = min(l.now().Sub(l.since).Hours()/24, Days)
	}
	hosts := map[string]uint64{}
	clients := map[string]bool{}
	for _, d := range l.rules[rule] {
		c.Hits += d.Hits
		c.Stopped += d.Stopped
		c.Already += d.Already
		c.Allowed += d.Allowed
		c.Later += d.Later
		c.Visitors += d.Visitors
		c.VerifiedBots += d.VerifiedBots
		for a, n := range d.Actions {
			if c.Actions == nil {
				c.Actions = map[string]uint64{}
			}
			c.Actions[a] += n
		}
		for h, n := range d.Hosts {
			hosts[h] += n
		}
		for _, x := range d.Clients {
			clients[x] = true
		}
		c.Examples = append(c.Examples, d.Examples...)
		c.Days = append(c.Days, Day{Day: d.Day, Hits: d.Hits, Stopped: d.Stopped, Already: d.Already, Allowed: d.Allowed,
			Later: d.Later, Visitors: d.Visitors, VerifiedBots: d.VerifiedBots})
	}
	c.VisitorsSeen = len(clients)
	for h, n := range hosts {
		c.Hosts = append(c.Hosts, KV{Key: h, Count: n})
	}
	sort.Slice(c.Hosts, func(i, j int) bool {
		if c.Hosts[i].Count != c.Hosts[j].Count {
			return c.Hosts[i].Count > c.Hosts[j].Count
		}
		return c.Hosts[i].Key < c.Hosts[j].Key
	})
	if len(c.Hosts) > 10 {
		c.Hosts = c.Hosts[:10]
	}
	sort.Slice(c.Examples, func(i, j int) bool { return c.Examples[i].Time.After(c.Examples[j].Time) })
	if len(c.Examples) > maxExamples {
		c.Examples = c.Examples[:maxExamples]
	}
	c.Verdict = verdict(&c)
	return c
}

func verdict(c *Check) string {
	switch {
	case c.Hits == 0:
		return NoData
	case c.Allowed > 0:
		return LetsThrough
	case c.VerifiedBots > 0:
		return VerifiedBots
	}
	affected := c.Stopped + c.Later
	switch {
	case affected == 0:
		return NoEffect
	case c.Visitors == 0:
		return Safe
	case c.Visitors <= 5 && c.Visitors*100 <= affected:
		return Careful
	}
	return Visitors
}

// snapshot is what is kept between runs.
type snapshot struct {
	Version int               `json:"version"`
	Upto    time.Time         `json:"upto"`
	Since   time.Time         `json:"since"`
	Rules   map[string][]*Day `json:"rules"`
}

// Snapshot is the ledger, gzipped JSON, for Restore.
func (l *Ledger) Snapshot() ([]byte, error) {
	l.mu.Lock()
	data, err := json.Marshal(snapshot{Version: 1, Upto: l.upto, Since: l.since, Rules: l.rules})
	l.mu.Unlock()
	if err != nil {
		return nil, err
	}
	var b bytes.Buffer
	zw := gzip.NewWriter(&b)
	if _, err := zw.Write(data); err != nil {
		return nil, err
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

// maxSnapshot bounds what Restore reads: a ledger at its bounds is far less.
const maxSnapshot = 64 << 20

// Restore takes a kept ledger when it is newer than what this one counted
// (a file and Redis: the newer wins). From then on, decisions up to what
// it counted are a replay and left out.
func (l *Ledger) Restore(data []byte) error {
	zr, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return fmt.Errorf("rollout ledger: %w", err)
	}
	raw, err := io.ReadAll(io.LimitReader(zr, maxSnapshot+1))
	if err != nil {
		return fmt.Errorf("rollout ledger: %w", err)
	}
	if len(raw) > maxSnapshot {
		return errors.New("rollout ledger: too large")
	}
	var s snapshot
	if err := json.Unmarshal(raw, &s); err != nil {
		return fmt.Errorf("rollout ledger: %w", err)
	}
	if s.Version != 1 {
		return fmt.Errorf("rollout ledger: version %d", s.Version)
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if !s.Upto.After(l.upto) {
		return nil
	}
	rules := map[string][]*Day{}
	for rule, days := range s.Rules {
		if len(rules) >= maxRules {
			break
		}
		var kept []*Day
		for _, d := range days {
			if d == nil {
				continue
			}
			bound(d)
			kept = append(kept, d)
		}
		sort.Slice(kept, func(i, j int) bool { return kept[i].Day > kept[j].Day })
		if len(kept) > Days {
			kept = kept[:Days]
		}
		if len(kept) > 0 {
			rules[rule] = kept
		}
	}
	l.rules, l.upto, l.skip, l.since = rules, s.Upto, s.Upto, s.Since
	return nil
}

// bound cuts what a kept day holds to what one counts at most.
func bound(d *Day) {
	if len(d.Hosts) > maxHosts {
		keys := make([]string, 0, len(d.Hosts))
		for k := range d.Hosts {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys[maxHosts:] {
			delete(d.Hosts, k)
		}
	}
	if len(d.Clients) > maxClients {
		d.Clients = d.Clients[:maxClients]
	}
	if len(d.Examples) > maxExamples {
		d.Examples = d.Examples[:maxExamples]
	}
}
