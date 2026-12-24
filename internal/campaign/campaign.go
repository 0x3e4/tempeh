// Package campaign gathers what tempeh refused, and what got through that
// it should not have, into attacks: the requests of one actor (a swarm,
// one TLS fingerprint, one network, one client) of one kind (recon, an
// exploit, credentials, scraping, a flood, automation) on one host, from
// the first until it falls quiet. It says which of them matter most: what
// got through, what is new (a path no attack used before and visitors do
// not use, a TLS fingerprint never seen, a rule's first hit), how spread
// out and how large.
//
// It watches and tells, it never decides. Every worker sees every
// worker's decisions (the event stream), so each keeps the same attacks;
// they are kept every hour and as tempeh stops, by the caller, and a
// watermark keeps a restart's replay from being counted twice.
package campaign

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"math"
	"math/bits"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/0x3e4/tempeh/internal/cost"
	"github.com/0x3e4/tempeh/internal/engine"
	"github.com/0x3e4/tempeh/internal/events"
)

// The kinds of attack, the strongest first: a request is of the strongest
// kind among the rules it matched.
const (
	Exploit     = "exploit"     // an attempt to break in: injection, a CVE, a webshell, smuggled bodies
	Credentials = "credentials" // logins tried: stuffing, guessing
	Recon       = "recon"       // looking for what is there: secrets, admin pages, scanners
	Relay       = "relay"       // asking tempeh to pass requests on to other sites, as a proxy
	Scraping    = "scraping"    // taking the content: AI crawlers, robots.txt ignored, the labyrinth
	Flood       = "flood"       // too much, too fast, too costly
	Automation  = "automation"  // scripts and bots refused for what they are, not for what they did
)

// Kinds are the kinds, the strongest first.
var Kinds = []string{Exploit, Credentials, Recon, Relay, Scraping, Flood, Automation}

// alarming are the kinds whose requests let through mean something got
// past: a break-in, a login, a secret found. That a scraper or a script
// was let through says a rule in shadow, not a breach.
var alarming = []string{Exploit, Credentials, Recon}

// Bounds.
const (
	quiet       = 30 * time.Minute    // an attack this long without a request has ended
	keep        = 7 * 24 * time.Hour  // ended attacks are kept this long
	maxOpen     = 1000                // attacks under way; the quietest ends early past it
	maxEnded    = 3000                // ended attacks kept
	maxTop      = 30                  // keys per list of an attack (paths, clients, ...)
	maxClients  = 500                 // distinct clients counted exactly per attack; estimated past it
	sketchBits  = 4096                // the estimate's bitmap (linear counting)
	maxExamples = 6                   // decisions kept per attack
	maxBuckets  = 240                 // timeline buckets; the step doubles past them
	maxNovel    = 10                  // what is new, per attack
	maxSeen     = 50000               // paths, fingerprints and rules seen in attacks
	seenFor     = 30 * 24 * time.Hour // what an attack used stays "seen" this long
	watchFirst  = 24 * time.Hour      // nothing is new before the tracker watched this long
)

// Knower is what the host's good traffic knows (internal/learn): a value
// its visitors bring, a route they use.
type Knower interface {
	Known(host, dim, value string) bool
	KnownRoute(host, route string) bool
}

// Actor is whom an attack's requests come from: a swarm (look-alike
// clients, internal/swarm), one TLS fingerprint and User-Agent family, one
// network, or one client.
type Actor struct {
	Kind  string `json:"kind"` // agent, swarm, ja4, network or client
	Value string `json:"value"`
}

// Novelty is something an attack brought that tempeh had not seen: a path
// no attack used before and visitors do not use, a TLS fingerprint never
// seen on the host, a rule's first hit in an attack.
type Novelty struct {
	Kind  string    `json:"kind"` // path, ja4 or rule
	Value string    `json:"value"`
	At    time.Time `json:"at"`
}

// Example is one of an attack's decisions.
type Example struct {
	ID      string    `json:"id"`
	Time    time.Time `json:"time"`
	Path    string    `json:"path"`
	Action  string    `json:"action"` // block, challenge, tarpit, labyrinth, banned, allowed
	Status  int       `json:"status,omitempty"`
	Through string    `json:"through,omitempty"` // why a request let through got past (Attack.Through)
}

// Series is an attack's requests over time: per bucket of Step seconds
// from From, how many were stopped, challenged, and let through.
type Series struct {
	From    time.Time   `json:"from"`
	Step    int         `json:"step"` // seconds
	Buckets [][3]uint32 `json:"buckets"`
}

// Attack is one actor's requests of one kind on one host.
type Attack struct {
	ID       string    `json:"id"`
	Host     string    `json:"host"`
	Kind     string    `json:"kind"`
	Actor    Actor     `json:"actor"`
	Start    time.Time `json:"start"`
	Last     time.Time `json:"last"`
	End      time.Time `json:"end,omitzero"` // set once it fell quiet
	Requests uint64    `json:"requests"`
	// Outcome counts its requests by what tempeh did: block, challenge,
	// tarpit, labyrinth, banned, allowed (let through).
	Outcome map[string]uint64 `json:"outcome"`
	// Through counts the requests let through that got past, of the
	// alarming kinds, by why: shadow (a rule in shadow would have stopped
	// it), response (a rule matched the site's answer, below 400),
	// answered (a rule saw a break-in or a login in it and the site
	// answered 2xx).
	Through   map[string]uint64 `json:"through,omitempty"`
	Novel     []Novelty         `json:"novel,omitempty"`
	Clients   int               `json:"clients"` // distinct: exact up to maxClients, estimated past it
	Paths     map[string]uint64 `json:"paths,omitempty"`
	ClientIPs map[string]uint64 `json:"client_ips,omitempty"`
	Networks  map[string]uint64 `json:"networks,omitempty"` // "AS24940 Hetzner Online GmbH"
	Countries map[string]uint64 `json:"countries,omitempty"`
	JA4s      map[string]uint64 `json:"ja4s,omitempty"`
	UAs       map[string]uint64 `json:"uas,omitempty"`
	Rules     map[string]uint64 `json:"rules,omitempty"`
	Examples  []Example         `json:"examples,omitempty"`
	// Steps: an agent run's step numbers (Intent), for an attack by one.
	Steps  *Steps `json:"steps,omitempty"`
	Series Series `json:"series"`
	// While under way: the clients, keyed hashes (exact up to maxClients),
	// and a bitmap of them that estimates past it.
	Hashes []string `json:"hashes,omitempty"`
	Sketch []byte   `json:"sketch,omitempty"`

	key    string
	hashes map[string]struct{}
}

// Ended says whether the attack fell quiet.
func (a *Attack) Ended() bool { return !a.End.IsZero() }

// GotThrough is how many of its requests got past (Through).
func (a *Attack) GotThrough() uint64 {
	var n uint64
	for _, c := range a.Through {
		n += c
	}
	return n
}

// Tracker is every attack, under way and ended.
type Tracker struct {
	mu    sync.Mutex
	open  map[string]*Attack // by key
	ended []*Attack          // newest end first
	seen  map[string]int64   // "path host /x", "ja4 host t13...", "rule id": the unix day last seen in an attack
	key   []byte
	since time.Time // the first decision counted
	upto  time.Time // the newest decision counted
	skip  time.Time // from a restored tracker: decisions up to it are a replay
	now   func() time.Time
	// Ignore leaves decisions out that are no attack of a served host (a
	// host tempeh does not serve); may be nil.
	Ignore func(*events.Event) bool
}

// New is an empty tracker.
func New() *Tracker {
	key := make([]byte, 32)
	_, _ = rand.Read(key)
	return &Tracker{open: map[string]*Attack{}, seen: map[string]int64{}, key: key, now: time.Now}
}

// kindOfTag is the kind a rule's tag names: a kind's own name (recon,
// exploit, ...), or a Sigma tag of the ATT&CK tactic or technique.
func kindOfTag(tag string) string {
	t := strings.ToLower(tag)
	if slices.Contains(Kinds, t) {
		return t
	}
	switch {
	case strings.HasPrefix(t, "attack.credential"), t == "attack.t1110" || strings.HasPrefix(t, "attack.t1110."):
		return Credentials
	case t == "attack.reconnaissance", t == "attack.discovery", strings.HasPrefix(t, "attack.t1595"), t == "attack.t1083", t == "attack.t1592":
		return Recon
	case t == "attack.initial-access", t == "attack.initial_access", t == "attack.execution", t == "attack.persistence",
		strings.HasPrefix(t, "attack.t1190"), strings.HasPrefix(t, "attack.t1505"), strings.HasPrefix(t, "attack.t1059"):
		return Exploit
	}
	return ""
}

// kindOf is the kind a match says: by its rule's tags; a Sigma rule
// without one is an exploit (the webserver rules mostly are); what the
// edge adds: a body or MCP limit an exploit, the labyrinth and the bot
// rules scraping. "" for a match that says nothing of the kind (the
// client's reputation, a fingerprint).
func kindOf(m engine.Match) string {
	best := ""
	for _, tag := range m.Tags {
		if k := kindOfTag(tag); k != "" && (best == "" || rank(k) < rank(best)) {
			best = k
		}
	}
	if best != "" {
		return best
	}
	switch {
	case m.Source == "state" && m.Rule == "relay": // read back from the log, without its tag
		return Relay
	case m.Source == "sigma":
		return Exploit
	case m.Source == "limit", m.Source == "mcp" && m.Action != engine.ActionAllow:
		return Exploit
	case m.Source == "labyrinth", m.Source == "state" && strings.HasPrefix(m.Rule, "bots."):
		return Scraping
	}
	return ""
}

func rank(kind string) int {
	if i := slices.Index(Kinds, kind); i >= 0 {
		return i
	}
	return len(Kinds)
}

// stops says whether a match is one that refuses (or would, in shadow).
func stops(m engine.Match) bool {
	switch m.Action {
	case engine.ActionBlock, engine.ActionChallenge, engine.ActionTarpit, engine.ActionLabyrinth:
		return true
	}
	return false
}

// classify says whether ev belongs to an attack, of which kind, and, for
// one let through that got past, why. ok is false for a decision that is
// no attack: let through with nothing a rule in shadow or on the response
// held against it, or only a low score. A rule on the response of an
// answer the site refused (401, 403: a wrong password) says nothing got
// past.
func classify(ev *events.Event) (kind, through string, ok bool) {
	d := &ev.Decision
	if d.Action == engine.ActionAllow && d.Trusted != "" {
		// The operator's own allow rule let it through: what they trust,
		// however another rule sees it, is no attack. A clearance, a
		// verified bot or an MCP client let through is no such trust.
		return "", "", false
	}
	refused := ev.Request.Status >= 400
	consider := func(m engine.Match) bool {
		return m.Mode != engine.ModeOff && m.Action != engine.ActionAllow && !m.Overruled
	}
	for _, m := range d.Matches {
		if k := kindOf(m); consider(m) && k != "" && (kind == "" || rank(k) < rank(kind)) {
			kind = k
		}
	}
	// A rule on the answer: on content, what the request got (responds);
	// on a refusal (a probe answered 404, a login 401), what it looked
	// for and did not find (probed). An attack all the same, of its rule's
	// kind, and nothing got past.
	responds, probed := false, false
	for _, m := range ev.ResponseMatches {
		if !consider(m) || m.Source != "policy" && m.Source != "sigma" || !stops(m) && m.Score <= 0 {
			continue
		}
		k := kindOf(m)
		if refused {
			if k == "" {
				continue
			}
			probed = true
		} else {
			responds = true
		}
		if k != "" && (kind == "" || rank(k) < rank(kind)) {
			kind = k
		}
	}
	shadowStops := d.ShadowAction != "" && d.ShadowAction != engine.ActionAllow
	if d.ForEveryone() && !shadowStops {
		return "", "", false
	}
	if d.Action == engine.ActionAllow && ev.Ban == "" {
		// A rule that saw a break-in or a login, with too few points to
		// stop it, and the site answered it with content.
		answered := ev.Request.Status >= 200 && ev.Request.Status < 300 && slices.ContainsFunc(d.Matches, func(m engine.Match) bool {
			k := kindOf(m)
			return m.Mode == engine.ModeEnforce && !m.Overruled && (k == Exploit || k == Credentials)
		})
		switch {
		case shadowStops:
			through = "shadow"
		case responds:
			through = "response"
		case answered:
			through = "answered"
		case probed:
			through = "" // it found nothing
		default:
			return "", "", false
		}
	}
	if kind == "" {
		switch {
		case ev.Request.Login.Attempt:
			kind = Credentials
		case strings.Contains(d.Reason, "concurrent requests"):
			kind = Flood
		default:
			kind = Automation
		}
	}
	if !slices.Contains(alarming, kind) {
		through = "" // let through, of a kind that is no breach: counted, no alarm
	}
	return kind, through, true
}

// actorOf is whom ev comes from.
func actorOf(r *engine.Request) Actor {
	switch {
	case r.Swarm.ID != "":
		return Actor{"swarm", r.Swarm.ID}
	case r.TLS.JA4 != "":
		ua := r.Client.UAFamily
		if ua == "" {
			ua = "-"
		}
		return Actor{"ja4", r.TLS.JA4 + " " + ua}
	case r.Client.ASN != 0:
		return Actor{"network", "AS" + strconv.FormatUint(uint64(r.Client.ASN), 10)}
	}
	return Actor{"client", r.ClientIP}
}

// outcomeOf is what tempeh did with a request of an attack.
func outcomeOf(ev *events.Event) string {
	switch {
	case ev.Ban != "":
		return "banned"
	case ev.Decision.Action == engine.ActionAllow:
		return "allowed"
	}
	return string(ev.Decision.Action)
}

// Observe takes a decision into its attack. k is what the host's good
// traffic knows (nil: nothing is new by it). A decision older than what a
// restored tracker counted already is left out: the replay of one counted
// before. An attack ends by the decisions' own time, so a replay of old
// ones gathers them as they came; Tick and List end, by the clock, those
// no decision came to.
func (t *Tracker) Observe(ev *events.Event, k Knower) {
	if t == nil || t.Ignore != nil && t.Ignore(ev) {
		return
	}
	kind, through, ok := classify(ev)
	if !ok {
		return
	}
	r := &ev.Request
	host := engine.NormalizeHost(r.Host)
	// A relay's host is the site it wanted to reach through tempeh: its
	// attack is the actor's, whichever sites, and they are its "paths".
	if kind == Relay {
		host = ""
	}
	at := r.Time
	t.mu.Lock()
	defer t.mu.Unlock()
	if !t.skip.IsZero() && !at.After(t.skip) {
		return
	}
	if at.After(t.upto) {
		t.upto = at
	}
	if t.since.IsZero() || at.Before(t.since) {
		t.since = at
	}
	actor := actorOf(r)
	in, hasIntent := IntentOf(r) // once: add books it too
	if hasIntent {               // an agent run, whatever address it sends from
		actor = t.runOf(in, at)
	}
	// What only says it was refused (a ban, the concurrency cap) joins
	// the actor's attack under way on the host, of whatever kind.
	if kind == Automation && len(ev.Decision.Matches) == 0 {
		for _, k := range Kinds {
			if _, ok := t.open[attackKey(host, k, actor)]; ok {
				kind = k
				break
			}
		}
	}
	key := attackKey(host, kind, actor)
	a := t.open[key]
	if a != nil && at.Sub(a.Last) >= quiet {
		t.end(key, a) // fell quiet before this one: this one starts the next
		a = nil
	}
	if a == nil {
		if len(t.open) >= maxOpen {
			t.endQuietest()
		}
		a = &Attack{Host: host, Kind: kind, Actor: actor, Start: at, Last: at, Outcome: map[string]uint64{}, key: key,
			Series: Series{From: at.Truncate(time.Minute), Step: 60}, Sketch: make([]byte, sketchBits/8), hashes: map[string]struct{}{}}
		a.ID = attackID(key, at)
		t.open[key] = a
	}
	t.add(a, ev, through, k, in, hasIntent)
}

func attackKey(host, kind string, a Actor) string {
	return host + "\x00" + kind + "\x00" + a.Kind + "\x00" + a.Value
}

// attackID names an attack: its key's hash, then its first minute. Every
// worker gets the same once it saw the same first decision; Get finds an
// attack by the key's part too, for a worker that saw it start a little
// later.
func attackID(key string, start time.Time) string {
	sum := sha256.Sum256([]byte(key))
	return hex.EncodeToString(sum[:5]) + "-" + strconv.FormatInt(start.Unix()/60, 36)
}

// add books ev in a; in is its step number, if it has one (hasIntent).
func (t *Tracker) add(a *Attack, ev *events.Event, through string, k Knower, in Intent, hasIntent bool) {
	if hasIntent {
		if a.Steps == nil {
			a.Steps = &Steps{}
		}
		a.Steps.add(in.Step)
	}
	kind, target := a.Kind, engine.NormalizeHost(ev.Request.Host) // a relay's: the site it wanted to reach
	r := &ev.Request
	at := r.Time
	if at.After(a.Last) {
		a.Last = at
	}
	if at.Before(a.Start) { // another worker's, seen late: the attack began earlier
		a.Start = at
		a.ID = attackID(a.key, at)
	}
	a.Requests++
	out := outcomeOf(ev)
	a.Outcome[out]++
	if through != "" {
		if a.Through == nil {
			a.Through = map[string]uint64{}
		}
		a.Through[through]++
	}
	path := cost.Template(engine.NormalizePath(r.Path))
	if kind == Relay {
		path = target
	}
	pathKept := count(&a.Paths, path) && kind != Relay // a site another one wants to reach is nothing new of a host's
	count(&a.ClientIPs, r.ClientIP)
	if r.Client.ASN != 0 {
		count(&a.Networks, strings.TrimSpace("AS"+strconv.FormatUint(uint64(r.Client.ASN), 10)+" "+clip(r.Client.ASOrg, 60)))
	}
	count(&a.Countries, r.Client.Country)
	ja4Kept := count(&a.JA4s, r.TLS.JA4)
	count(&a.UAs, r.Client.UAFamily)
	for _, list := range [][]engine.Match{ev.Decision.Matches, ev.ResponseMatches} {
		for _, m := range list {
			if (m.Source == "policy" || m.Source == "sigma") && !m.Overruled && count(&a.Rules, m.Rule) {
				t.novel(a, "rule", m.Rule, "rule "+m.Rule, at, func() bool { return true })
			}
		}
	}
	t.countClient(a, r.ClientIP)
	// Only what the attack keeps counts towards what attacks used: one
	// that sends a thousand paths fills its own list, not the tracker's.
	if pathKept {
		t.novel(a, "path", path, "path "+a.Host+" "+path, at, func() bool { return k == nil || !k.KnownRoute(a.Host, path) })
	}
	if ja4Kept {
		t.novel(a, "ja4", r.TLS.JA4, "ja4 "+a.Host+" "+r.TLS.JA4, at, func() bool { return k == nil || !k.Known(a.Host, "ja4", r.TLS.JA4) })
	}
	a.Series.add(at, out)
	ex := Example{ID: r.ID, Time: at.UTC(), Path: clip(r.Path, 200), Action: out, Status: r.Status, Through: through}
	if kind == Relay {
		ex.Path = clip(target+r.Path, 200)
	}
	// The newest, but one that got past stays over those that did not.
	a.Examples = append([]Example{ex}, a.Examples...)
	if len(a.Examples) > maxExamples {
		drop := len(a.Examples) - 1
		for i := len(a.Examples) - 1; i > 0; i-- {
			if a.Examples[i].Through == "" {
				drop = i
				break
			}
		}
		a.Examples = slices.Delete(a.Examples, drop, drop+1)
	}
}

// countClient counts a client once: exactly up to maxClients, then by the
// bitmap (linear counting), which every client marks.
func (t *Tracker) countClient(a *Attack, ip string) {
	mac := hmac.New(sha256.New, t.key)
	mac.Write([]byte(ip))
	sum := mac.Sum(nil)
	if len(a.Sketch) == sketchBits/8 {
		b := binary.BigEndian.Uint16(sum[8:10]) % sketchBits
		a.Sketch[b/8] |= 1 << (b % 8)
	}
	h := hex.EncodeToString(sum[:8])
	if a.hashes == nil {
		a.hashes = make(map[string]struct{}, len(a.Hashes))
		for _, x := range a.Hashes {
			a.hashes[x] = struct{}{}
		}
	}
	if _, ok := a.hashes[h]; ok {
		return
	}
	if len(a.Hashes) < maxClients {
		a.hashes[h] = struct{}{}
		a.Hashes = append(a.Hashes, h)
		a.Clients = len(a.Hashes)
		return
	}
	if est := estimate(a.Sketch); est > a.Clients {
		a.Clients = est
	}
}

// estimate is how many distinct clients marked the bitmap.
func estimate(sketch []byte) int {
	if len(sketch) == 0 {
		return 0
	}
	ones := 0
	for _, b := range sketch {
		ones += bits.OnesCount8(b)
	}
	m := float64(len(sketch) * 8)
	zero := m - float64(ones)
	if zero < 1 {
		zero = 1 // full: the most it can tell
	}
	return int(math.Round(-m * math.Log(zero/m)))
}

// novel notes value as new for a when no attack used it before (seen,
// by key) and fresh says the host's good traffic does not know it either;
// nothing is new before the tracker watched for a day, nor once the seen
// list is full (it could not tell). Each value is seen from then on.
func (t *Tracker) novel(a *Attack, kind, value, key string, at time.Time, fresh func() bool) {
	day := at.Unix() / 86400
	_, was := t.seen[key]
	if !was && len(t.seen) >= maxSeen {
		return
	}
	t.seen[key] = day
	if was || at.Sub(t.since) < watchFirst || len(a.Novel) >= maxNovel || !fresh() {
		return
	}
	for _, n := range a.Novel {
		if n.Kind == kind && n.Value == value {
			return
		}
	}
	a.Novel = append(a.Novel, Novelty{Kind: kind, Value: clip(value, 200), At: at.UTC()})
}

// count adds one to key in a list bounded to maxTop keys, and says
// whether the list holds it: a key past the bound is left out, "" too.
func count(m *map[string]uint64, key string) bool {
	if key == "" {
		return false
	}
	if *m == nil {
		*m = map[string]uint64{}
	}
	if _, ok := (*m)[key]; ok || len(*m) < maxTop {
		(*m)[key]++
		return true
	}
	return false
}

func (s *Series) add(at time.Time, out string) {
	if s.Step <= 0 {
		s.Step = 60
	}
	if at.Before(s.From) { // another worker's, seen late: into the first bucket
		at = s.From
	}
	i := int(at.Sub(s.From) / (time.Duration(s.Step) * time.Second))
	for i >= maxBuckets { // twice the step, the buckets merged in pairs
		merged := make([][3]uint32, 0, maxBuckets/2+1)
		for j := 0; j < len(s.Buckets); j += 2 {
			b := s.Buckets[j]
			if j+1 < len(s.Buckets) {
				for c := range b {
					b[c] += s.Buckets[j+1][c]
				}
			}
			merged = append(merged, b)
		}
		s.Buckets, s.Step = merged, s.Step*2
		i = int(at.Sub(s.From) / (time.Duration(s.Step) * time.Second))
	}
	for len(s.Buckets) <= i {
		s.Buckets = append(s.Buckets, [3]uint32{})
	}
	switch out {
	case "allowed":
		s.Buckets[i][2]++
	case "challenge":
		s.Buckets[i][1]++
	default:
		s.Buckets[i][0]++
	}
}

func clip(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

// Tick ends the attacks that fell quiet and lets go of what is past
// keeping: ended attacks older than a week, what attacks used older than
// a month.
func (t *Tracker) Tick() {
	if t == nil {
		return
	}
	now := t.now()
	t.mu.Lock()
	defer t.mu.Unlock()
	t.endQuiet(now)
	cut := now.Add(-keep)
	t.ended = slices.DeleteFunc(t.ended, func(a *Attack) bool { return a.End.Before(cut) })
	day := now.Add(-seenFor).Unix() / 86400
	for k, d := range t.seen {
		if d < day {
			delete(t.seen, k)
		}
	}
}

// endQuiet ends the attacks without a request for quiet.
func (t *Tracker) endQuiet(now time.Time) {
	for key, a := range t.open {
		if now.Sub(a.Last) >= quiet {
			t.end(key, a)
		}
	}
}

// endQuietest ends the attack under way that has been quiet longest, to
// make room.
func (t *Tracker) endQuietest() {
	var oldest *Attack
	for _, a := range t.open {
		if oldest == nil || a.Last.Before(oldest.Last) {
			oldest = a
		}
	}
	if oldest != nil {
		t.end(oldest.key, oldest)
	}
}

// end moves an attack to the ended ones; one that never mattered (a few
// requests, nothing got past, nothing new) is let go.
func (t *Tracker) end(key string, a *Attack) {
	delete(t.open, key)
	a.End = a.Last
	a.Hashes, a.hashes, a.Sketch = nil, nil, nil
	if !Notable(a) {
		return
	}
	i := sort.Search(len(t.ended), func(i int) bool { return !t.ended[i].End.After(a.End) })
	t.ended = slices.Insert(t.ended, i, a)
	if len(t.ended) > maxEnded {
		t.ended = t.ended[:maxEnded]
	}
}

// Notable says whether an attack is worth showing: something got past,
// something was new in more than a stray request, it came from several
// clients, or it was not small.
func Notable(a *Attack) bool {
	return a.GotThrough() > 0 || len(a.Novel) > 0 && a.Requests >= 3 || a.Clients >= 3 || a.Requests >= 20
}

// Interest orders attacks: what got past first, then what is new, the
// stronger kinds, how many clients and requests, and one under way over
// one ended.
func Interest(a *Attack) float64 {
	s := 0.0
	if a.GotThrough() > 0 {
		s += 1000
	}
	s += 100 * float64(min(len(a.Novel), 3))
	s += []float64{40, 30, 10, 25, 5, 20, 0}[min(rank(a.Kind), len(Kinds)-1)]
	s += 20*math.Log2(1+float64(a.Clients)) + 5*math.Log2(1+float64(a.Requests))
	if a.Actor.Kind == "agent" { // an attack framework's own run, by its steps
		s += 30
	}
	if !a.Ended() {
		s += 50
	}
	return s
}

// Of says which attack a decision would belong to: the kind and the actor
// it is gathered by; ok is false for one that is no attack.
func (t *Tracker) Of(ev *events.Event) (kind string, actor Actor, ok bool) {
	kind, _, ok = classify(ev)
	actor = actorOf(&ev.Request)
	if in, has := IntentOf(&ev.Request); has && t != nil {
		t.mu.Lock()
		actor = t.runOf(in, ev.Request.Time)
		t.mu.Unlock()
	}
	return kind, actor, ok
}
