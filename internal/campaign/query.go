package campaign

import (
	"bytes"
	"compress/gzip"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
)

// KV is a key and its count.
type KV struct {
	Key   string `json:"key"`
	Count uint64 `json:"count"`
}

// View is an attack as the API shows it: its lists sorted, the largest
// first, cut to a few in a list and to more for one attack alone.
type View struct {
	ID         string            `json:"id"`
	Host       string            `json:"host"`
	Kind       string            `json:"kind"`
	Actor      Actor             `json:"actor"`
	Start      time.Time         `json:"start"`
	Last       time.Time         `json:"last"`
	End        time.Time         `json:"end,omitzero"`
	Requests   uint64            `json:"requests"`
	Outcome    map[string]uint64 `json:"outcome"`
	Through    map[string]uint64 `json:"through,omitempty"`
	GotThrough uint64            `json:"got_through"` // the requests that got past (Through)
	// BanJA4 says a ban of the actor's TLS fingerprint spares visitors: none
	// of any host's good traffic had it. Set by the API (internal/learn).
	BanJA4    bool      `json:"ban_ja4,omitempty"`
	Novel     []Novelty `json:"novel,omitempty"`
	Clients   int       `json:"clients"`
	Paths     []KV      `json:"paths,omitempty"`
	ClientIPs []KV      `json:"client_ips,omitempty"`
	Networks  []KV      `json:"networks,omitempty"`
	Countries []KV      `json:"countries,omitempty"`
	JA4s      []KV      `json:"ja4s,omitempty"`
	UAs       []KV      `json:"uas,omitempty"`
	Rules     []KV      `json:"rules,omitempty"`
	Examples  []Example `json:"examples,omitempty"`
	Steps     *Steps    `json:"steps,omitempty"` // an agent run's step numbers
	Series    Series    `json:"series"`
	Interest  float64   `json:"interest"`
	Summary   string    `json:"summary"` // in English, for alerts, the CLI and MCP; the dashboard says it in its own words
	// Related are the same actor's other attacks on the host this week, of
	// other kinds: recon, then an exploit, say. Only for one attack alone.
	Related []Related `json:"related,omitempty"`
}

// Related is another attack of the same actor on the same host.
type Related struct {
	ID    string    `json:"id"`
	Kind  string    `json:"kind"`
	Start time.Time `json:"start"`
	Last  time.Time `json:"last"`
}

func view(a *Attack, n int) View {
	v := View{ID: a.ID, Host: a.Host, Kind: a.Kind, Actor: a.Actor, Start: a.Start, Last: a.Last, End: a.End,
		Requests: a.Requests, Outcome: clone(a.Outcome), Through: clone(a.Through), Novel: append([]Novelty(nil), a.Novel...),
		Clients: a.Clients, Paths: top(a.Paths, n), ClientIPs: top(a.ClientIPs, n), Networks: top(a.Networks, n),
		Countries: top(a.Countries, n), JA4s: top(a.JA4s, n), UAs: top(a.UAs, n), Rules: top(a.Rules, n),
		Examples: append([]Example(nil), a.Examples...), Interest: Interest(a), GotThrough: a.GotThrough()}
	v.Series = Series{From: a.Series.From, Step: a.Series.Step, Buckets: append([][3]uint32(nil), a.Series.Buckets...)}
	if a.Steps != nil {
		s := *a.Steps
		v.Steps = &s
	}
	if v.Series.Buckets == nil {
		v.Series.Buckets = [][3]uint32{}
	}
	v.Summary = summary(&v)
	return v
}

func clone(m map[string]uint64) map[string]uint64 {
	if m == nil {
		return nil
	}
	out := make(map[string]uint64, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

func top(m map[string]uint64, n int) []KV {
	out := make([]KV, 0, len(m))
	for k, c := range m {
		out = append(out, KV{k, c})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}
		return out[i].Key < out[j].Key
	})
	if len(out) > n {
		out = out[:n]
	}
	return out
}

// Filter narrows a list of attacks.
type Filter struct {
	Host  string // normalized; "" every host
	Kind  string // "" every kind
	All   bool   // also those that are not Notable
	Limit int    // per list; 0: 100
}

// List is the attacks under way and ended, each list ordered by Interest.
type List struct {
	Since time.Time `json:"since,omitzero"` // the first decision counted
	Open  []View    `json:"open"`
	Ended []View    `json:"ended"`
}

// List is the attacks the filter lets through.
func (t *Tracker) List(f Filter) List {
	out := List{Open: []View{}, Ended: []View{}}
	if t == nil {
		return out
	}
	if f.Limit <= 0 {
		f.Limit = 100
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.endQuiet(t.now())
	out.Since = t.since
	keep := func(a *Attack) bool {
		return (f.Host == "" || a.Host == f.Host) && (f.Kind == "" || a.Kind == f.Kind) && (f.All || Notable(a))
	}
	pick := func(list []*Attack) []View {
		views := []View{}
		for _, a := range list {
			if keep(a) {
				views = append(views, view(a, 5))
			}
		}
		sort.SliceStable(views, func(i, j int) bool {
			if views[i].Interest != views[j].Interest {
				return views[i].Interest > views[j].Interest
			}
			return views[i].Last.After(views[j].Last)
		})
		if len(views) > f.Limit {
			views = views[:f.Limit]
		}
		return views
	}
	open := make([]*Attack, 0, len(t.open))
	for _, a := range t.open {
		open = append(open, a)
	}
	out.Open, out.Ended = pick(open), pick(t.ended)
	return out
}

// Get is one attack, with longer lists and the same actor's other attacks
// on the host.
func (t *Tracker) Get(id string) (View, bool) {
	if t == nil {
		return View{}, false
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	var found *Attack
	all := make([]*Attack, 0, len(t.open)+len(t.ended))
	for _, a := range t.open {
		all = append(all, a)
	}
	all = append(all, t.ended...)
	for _, a := range all {
		if a.ID == id {
			found = a
			break
		}
	}
	if found == nil { // named by a worker that saw it start a little later: its key and time
		keyPart, minute, ok := strings.Cut(id, "-")
		m, err := strconv.ParseInt(minute, 36, 64)
		if ok && err == nil {
			at := time.Unix(m*60, 0)
			for _, a := range all {
				if strings.HasPrefix(a.ID, keyPart+"-") && !at.Before(a.Start.Add(-quiet)) && !at.After(a.Last.Add(quiet)) {
					found = a
					break
				}
			}
		}
	}
	if found == nil {
		return View{}, false
	}
	v := view(found, maxTop)
	for _, a := range all {
		if a != found && a.Host == found.Host && a.Actor == found.Actor {
			v.Related = append(v.Related, Related{ID: a.ID, Kind: a.Kind, Start: a.Start, Last: a.Last})
		}
	}
	sort.Slice(v.Related, func(i, j int) bool { return v.Related[i].Start.Before(v.Related[j].Start) })
	return v, true
}

// kindWords say each kind in a sentence, %s the host.
var kindWords = map[string]string{
	Exploit:     "tried to break into %s",
	Credentials: "tried logins on %s",
	Recon:       "probed %s for what is there",
	Relay:       "tried to reach other sites through tempeh%s",
	Scraping:    "scraped %s",
	Flood:       "flooded %s",
	Automation:  "came to %s as scripts and bots",
}

// summary is the attack in a sentence: "312 clients of one swarm probed
// shop.example.com for what is there (/.env, /wp-login.php), 2000 requests:
// all stopped".
func summary(v *View) string {
	who := plural(v.Clients, "client", "clients")
	switch kind := v.Actor.Kind; {
	case kind == "agent":
		family, _, _ := strings.Cut(v.Actor.Value, " ")
		who = "an agent run of " + family
		if v.Steps != nil {
			who += fmt.Sprintf(" (steps i%d to i%d)", v.Steps.First, v.Steps.Last)
		}
		who += " from " + plural(v.Clients, "client", "clients")
	case v.Clients == 1 && kind != "network":
		if len(v.ClientIPs) > 0 {
			who = v.ClientIPs[0].Key
		}
	case kind == "swarm":
		who += " of one swarm"
	case kind == "ja4":
		who += " with one TLS fingerprint"
	case kind == "network":
		who += " from " + v.Actor.Value
		if len(v.Networks) > 0 {
			who = plural(v.Clients, "client", "clients") + " from " + v.Networks[0].Key
		}
	}
	if len(v.Networks) > 1 && v.Actor.Kind != "network" {
		who += fmt.Sprintf(" in %d networks", len(v.Networks))
	}
	s := who + " " + fmt.Sprintf(kindWords[v.Kind], v.Host)
	var paths []string
	for _, p := range v.Paths {
		if len(paths) == 3 {
			break
		}
		paths = append(paths, p.Key)
	}
	if len(paths) > 0 {
		s += " (" + strings.Join(paths, ", ") + ")"
	}
	s += fmt.Sprintf(", %s: ", plural(int(v.Requests), "request", "requests"))
	allowed := v.Outcome["allowed"]
	switch {
	case allowed == v.Requests:
		s += "all let through"
	case allowed > 0:
		s += fmt.Sprintf("%d let through", allowed)
	case v.Outcome["challenge"] == v.Requests:
		s += "all challenged"
	default:
		s += "all stopped"
	}
	if v.GotThrough > 0 {
		s += fmt.Sprintf("; %d got past", v.GotThrough)
	}
	if len(v.Novel) > 0 {
		s += fmt.Sprintf("; new: %s %s", v.Novel[0].Kind, v.Novel[0].Value)
	}
	return s
}

func plural(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", n, many)
}

// snapshot is what is kept between runs.
type snapshot struct {
	Version int              `json:"version"`
	Upto    time.Time        `json:"upto"`
	Since   time.Time        `json:"since"`
	Key     string           `json:"key"`
	Open    []*Attack        `json:"open"`
	Ended   []*Attack        `json:"ended"`
	Seen    map[string]int64 `json:"seen"`
}

// Snapshot is the tracker, gzipped JSON, for Restore.
func (t *Tracker) Snapshot() ([]byte, error) {
	// Copied under the lock, written out without it: the requests that
	// come meanwhile wait for the copy only.
	t.mu.Lock()
	s := snapshot{Version: 1, Upto: t.upto, Since: t.since, Key: hex.EncodeToString(t.key), Seen: make(map[string]int64, len(t.seen))}
	for k, d := range t.seen {
		s.Seen[k] = d
	}
	for _, a := range t.open {
		s.Open = append(s.Open, a.copy())
	}
	for _, a := range t.ended {
		s.Ended = append(s.Ended, a.copy())
	}
	t.mu.Unlock()
	data, err := json.Marshal(s)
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

const maxSnapshot = 256 << 20

// Restore takes a kept tracker when it is newer than what this one
// counted (a file and Redis: the newer wins). From then on, decisions up
// to what it counted are a replay and left out.
func (t *Tracker) Restore(data []byte) error {
	zr, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return fmt.Errorf("attacks: %w", err)
	}
	raw, err := io.ReadAll(io.LimitReader(zr, maxSnapshot+1))
	if err != nil {
		return fmt.Errorf("attacks: %w", err)
	}
	if len(raw) > maxSnapshot {
		return errors.New("attacks: too large")
	}
	var s snapshot
	if err := json.Unmarshal(raw, &s); err != nil {
		return fmt.Errorf("attacks: %w", err)
	}
	if s.Version != 1 {
		return fmt.Errorf("attacks: version %d", s.Version)
	}
	key, err := hex.DecodeString(s.Key)
	if err != nil || len(key) < 16 {
		return errors.New("attacks: no key")
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if !s.Upto.After(t.upto) {
		return nil
	}
	open := map[string]*Attack{}
	s.Open = slices.DeleteFunc(s.Open, func(a *Attack) bool { return a == nil })
	sort.Slice(s.Open, func(i, j int) bool { return s.Open[i].Last.After(s.Open[j].Last) }) // past the bound, the quietest go
	for _, a := range s.Open {
		if a == nil || len(open) >= maxOpen {
			continue
		}
		bound(a)
		a.key = attackKey(a.Host, a.Kind, a.Actor)
		open[a.key] = a
	}
	var ended []*Attack
	for _, a := range s.Ended {
		if a == nil || len(ended) >= maxEnded {
			continue
		}
		bound(a)
		a.Hashes = nil
		ended = append(ended, a)
	}
	sort.SliceStable(ended, func(i, j int) bool { return ended[i].End.After(ended[j].End) })
	seen := map[string]int64{}
	for k, d := range s.Seen {
		if len(seen) >= maxSeen {
			break
		}
		seen[k] = d
	}
	t.open, t.ended, t.seen, t.key = open, ended, seen, key
	t.upto, t.skip, t.since = s.Upto, s.Upto, s.Since
	return nil
}

// bound cuts what a kept attack holds to what one counts at most.
func bound(a *Attack) {
	if a.Outcome == nil {
		a.Outcome = map[string]uint64{}
	}
	for _, m := range []map[string]uint64{a.Paths, a.ClientIPs, a.Networks, a.Countries, a.JA4s, a.UAs, a.Rules} {
		if len(m) > maxTop {
			for _, kv := range top(m, len(m))[maxTop:] {
				delete(m, kv.Key)
			}
		}
	}
	if len(a.Hashes) > maxClients {
		a.Hashes = a.Hashes[:maxClients]
	}
	if len(a.Sketch) != sketchBits/8 {
		a.Sketch = nil
	}
	a.hashes = nil
	if len(a.Examples) > maxExamples {
		a.Examples = a.Examples[:maxExamples]
	}
	if len(a.Novel) > maxNovel {
		a.Novel = a.Novel[:maxNovel]
	}
	if len(a.Series.Buckets) > maxBuckets {
		a.Series.Buckets = a.Series.Buckets[:maxBuckets]
	}
	if a.Series.Step <= 0 {
		a.Series.Step = 60
	}
}

// copy is a deep copy of the attack, for a snapshot written without the
// lock.
func (a *Attack) copy() *Attack {
	c := *a
	c.Outcome, c.Through = clone(a.Outcome), clone(a.Through)
	c.Paths, c.ClientIPs, c.Networks, c.Countries = clone(a.Paths), clone(a.ClientIPs), clone(a.Networks), clone(a.Countries)
	c.JA4s, c.UAs, c.Rules = clone(a.JA4s), clone(a.UAs), clone(a.Rules)
	c.Novel, c.Examples = slices.Clone(a.Novel), slices.Clone(a.Examples)
	c.Series.Buckets = slices.Clone(a.Series.Buckets)
	c.Hashes, c.Sketch = slices.Clone(a.Hashes), slices.Clone(a.Sketch)
	if a.Steps != nil {
		s := *a.Steps
		c.Steps = &s
	}
	c.hashes = nil
	return &c
}
