package sigma

import (
	"errors"
	"fmt"
	"net/netip"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/0x3e4/tempeh/internal/cluster"
	"github.com/0x3e4/tempeh/internal/engine"
	"github.com/0x3e4/tempeh/internal/onion"
)

// Correlation rules (Sigma 2.0) count what other rules matched, per group
// of requests (a client, a host, ...) over a timespan, and match once
// there are enough: event_count (matches), value_count (distinct values of
// a field among them), temporal (every referenced rule matched) and
// temporal_ordered (in the order listed). Inline, the count includes the
// request being decided, so the correlation can act on it: the tenth
// failed login of a client in five minutes is the one refused.
//
// Counts live in memory, per worker, and survive reloads that keep the
// rule as it was.

type correlation struct {
	meta     engine.Meta
	name     string
	kind     string // event_count, value_count, temporal, temporal_ordered
	refs     []string
	groupBy  []groupField
	field    *groupField // value_count
	timespan time.Duration
	cond     condition
	generate bool
	def      string // what identifies its counts across reloads

	bases []engine.Rule // the referenced rules (Link)
	state *corrState
}

type groupField struct {
	name string
	get  getter
	ip   bool // the client address: counted per /64 for IPv6
}

// condition is a correlation's threshold: gte, gt, lte, lt, eq, neq, all
// of which must hold.
type condition map[string]int

func (c condition) holds(n int) bool {
	for op, v := range c {
		ok := true
		switch op {
		case "gte":
			ok = n >= v
		case "gt":
			ok = n > v
		case "lte":
			ok = n <= v
		case "lt":
			ok = n < v
		case "eq":
			ok = n == v
		case "neq":
			ok = n != v
		}
		if !ok {
			return false
		}
	}
	return true
}

func (c *correlation) Meta() *engine.Meta { return &c.meta }

// Counts says the correlation counts what it judges.
func (c *correlation) Counts() bool { return true }

// compileCorrelation reads a correlation rule. Its referenced rules are
// found when the rule set is linked.
func compileCorrelation(d *doc, file string, opt Options) (engine.Rule, string, error) {
	co := d.Correlation
	str := func(k string) string { s, _ := co[k].(string); return s }
	c := &correlation{name: d.Name, kind: str("type"), generate: co["generate"] == true}
	switch c.kind {
	case "event_count", "value_count", "temporal", "temporal_ordered":
	case "":
		return nil, "", errors.New("correlation: missing type")
	default:
		return nil, "", fmt.Errorf("correlation: type %q is not supported (event_count, value_count, temporal, temporal_ordered)", c.kind)
	}
	if _, ok := co["aliases"]; ok {
		return nil, "", errors.New("correlation: aliases are not supported")
	}
	switch r := co["rules"].(type) {
	case string:
		c.refs = []string{r}
	case []any:
		for _, x := range r {
			if s := scalarString(x); s != "" {
				c.refs = append(c.refs, s)
			}
		}
	}
	if len(c.refs) == 0 {
		return nil, "", errors.New("correlation: no rules to correlate")
	}
	fieldMap := fieldMapOf(opt)
	var groups []string
	switch g := co["group-by"].(type) {
	case string:
		groups = []string{g}
	case []any:
		for _, x := range g {
			groups = append(groups, scalarString(x))
		}
	}
	for _, name := range groups {
		gf, err := newGroupField(name, fieldMap)
		if err != nil {
			return nil, "", fmt.Errorf("correlation: group-by: %w", err)
		}
		c.groupBy = append(c.groupBy, gf)
	}
	span, err := parseTimespan(str("timespan"))
	if err != nil {
		return nil, "", fmt.Errorf("correlation: %w", err)
	}
	c.timespan = span
	c.cond = condition{}
	if m, ok := co["condition"].(map[string]any); ok {
		for k, v := range m {
			switch k {
			case "gte", "gt", "lte", "lt", "eq", "neq":
				n, err := strconv.Atoi(scalarString(v))
				if err != nil {
					return nil, "", fmt.Errorf("correlation: condition %s: %q is not a number", k, scalarString(v))
				}
				c.cond[k] = n
			case "field":
				f, err := newGroupField(scalarString(v), fieldMap)
				if err != nil {
					return nil, "", fmt.Errorf("correlation: condition field: %w", err)
				}
				c.field = &f
			default:
				return nil, "", fmt.Errorf("correlation: condition %q is not supported", k)
			}
		}
	}
	switch {
	case c.kind == "value_count" && c.field == nil:
		return nil, "", errors.New("correlation: value_count needs condition.field")
	case strings.HasPrefix(c.kind, "temporal") && len(c.cond) == 0:
		c.cond["gte"] = len(c.refs) // every referenced rule
	case len(c.cond) == 0:
		return nil, "", errors.New("correlation: missing condition")
	}
	id := d.ID
	if id == "" {
		id = strings.TrimSuffix(filepath.Base(file), filepath.Ext(file))
	}
	m, err := metaOf(d, id, file, opt)
	if err != nil {
		return nil, "", err
	}
	c.meta = m
	var gs []string
	for _, g := range c.groupBy {
		gs = append(gs, g.name)
	}
	f := ""
	if c.field != nil {
		f = c.field.name
	}
	c.def = fmt.Sprintf("%s|%s|%s|%s|%s|%s", id, c.kind, strings.Join(c.refs, ","), strings.Join(gs, ","), span, f)
	return c, "", nil
}

func newGroupField(name string, fieldMap map[string]string) (groupField, error) {
	if name == "" {
		return groupField{}, errors.New("empty field name")
	}
	get, _, err := resolveField(name, fieldMap)
	if err != nil {
		return groupField{}, err
	}
	return groupField{name: name, get: get, ip: fieldMap[strings.ToLower(name)] == "ip"}, nil
}

// parseTimespan reads Sigma's timespans: 30s, 5m, 1h, 1d.
func parseTimespan(s string) (time.Duration, error) {
	if len(s) < 2 {
		return 0, fmt.Errorf("timespan %q: a number and s, m, h or d", s)
	}
	n, err := strconv.Atoi(s[:len(s)-1])
	unit := map[byte]time.Duration{'s': time.Second, 'm': time.Minute, 'h': time.Hour, 'd': 24 * time.Hour}[s[len(s)-1]]
	if err != nil || n <= 0 || unit == 0 {
		return 0, fmt.Errorf("timespan %q: a number and s, m, h or d", s)
	}
	d := time.Duration(n) * unit
	if d > 7*24*time.Hour {
		return 0, fmt.Errorf("timespan %q: at most 7d", s)
	}
	return d, nil
}

// Eval counts the request if one of the referenced rules matched it, and
// matches once the count meets the condition.
func (c *correlation) Eval(req *engine.Request, phase engine.Phase) (engine.Tri, error) {
	if len(c.bases) == 0 || c.state == nil {
		return engine.False, nil
	}
	var matched []int
	unknown := false
	for i, b := range c.bases {
		switch baseResult(b, req, phase) {
		case engine.True:
			matched = append(matched, i)
		case engine.Unknown:
			unknown = true
		}
	}
	if len(matched) == 0 {
		if unknown {
			return engine.Unknown, nil // decided once the response is in
		}
		return engine.False, nil
	}
	value := ""
	if c.field != nil {
		value = firstValue(*c.field, req)
	}
	now := req.Time
	if now.IsZero() {
		now = time.Now()
	}
	var n int
	group := c.groupOf(req)
	if dry := req.DryRun || req.Uncounted; !dry && !req.CountOnce(corrKey{c.state, group}) {
		n = c.state.peek(c, group, now) // judged again, and counted: as it stands
	} else {
		n = c.state.add(c, group, matched, value, now, dry)
	}
	return tri(c.cond.holds(n)), nil
}

// baseResult is a referenced rule's result for the request, worked out
// once however many correlations refer to it.
func baseResult(b engine.Rule, req *engine.Request, phase engine.Phase) engine.Tri {
	key := "sigma.result." + b.Meta().ID + "." + phase.String()
	return req.MemoAny(key, func(r *engine.Request) any {
		res, err := b.Eval(r, phase)
		if err != nil {
			return engine.Unknown
		}
		return res
	}).(engine.Tri)
}

// ClientGroup, if set, is what a correlation counts a client under: its
// pseudonym with privacy.addresses: pseudonymize, so the counts shared
// through Redis name no address.
var ClientGroup func(addr string) string

// GroupText, if set, is what a correlation counts any other group-by value
// under: with privacy.addresses: pseudonymize, its addresses replaced by
// their pseudonyms, for a field mapped to a header that carries one
// (x-real-ip, x-forwarded-for) or a query that does.
var GroupText func(v string) string

func firstValue(f groupField, req *engine.Request) string {
	vals, known := f.get(req)
	if !known || len(vals.Raw) == 0 {
		return ""
	}
	v := vals.Raw[0]
	if f.ip {
		if a, err := netip.ParseAddr(v); err == nil && a.Is6() && !a.Is4In6() {
			v = onion.Prefix(a, 64).String() // a Tor circuit: its own
		}
		if ClientGroup != nil {
			return ClientGroup(v)
		}
		return v
	}
	if GroupText != nil {
		v = GroupText(v)
	}
	if len(v) > 512 {
		v = v[:512]
	}
	return v
}

func (c *correlation) groupOf(req *engine.Request) string {
	parts := make([]string, len(c.groupBy))
	for i, g := range c.groupBy {
		parts[i] = firstValue(g, req)
	}
	return strings.Join(parts, "\x00")
}

// The counts: per group, a ring of buckets that together span the
// timespan.
const (
	corrBuckets   = 16
	maxGroups     = 100_000
	maxValues     = 4096 // distinct values a group keeps per bucket (value_count)
	corrRegistrar = 4096 // correlation definitions remembered across reloads
)

type corrState struct {
	id   string        // defID: the same on every worker
	span time.Duration // the correlation's timespan

	mu     sync.Mutex
	groups map[string]*corrGroup
	dirty  map[string]bool // groups changed since the last Export (sharing)
}

type corrGroup struct {
	buckets [corrBuckets]corrBucket
	last    []int64 // per referenced rule: when it last matched (temporal)
	touched int64
	others  *corrGroup // the other workers' counts (Import)
}

type corrBucket struct {
	id     int64
	count  int
	values map[uint64]struct{}
}

func newCorrState(def string, span time.Duration) *corrState {
	return &corrState{id: defID(def), span: span, groups: map[string]*corrGroup{}, dirty: map[string]bool{}}
}

// add counts an event of the referenced rules matched, and returns the
// number the condition is checked against. A dry run (the rule tester)
// counts it without keeping it.
func (s *corrState) add(c *correlation, group string, matched []int, value string, now time.Time, dry bool) int {
	width := c.timespan.Nanoseconds() / corrBuckets
	if width <= 0 {
		width = 1
	}
	at := now.UnixNano()
	id := at / width
	s.mu.Lock()
	defer s.mu.Unlock()
	g := s.groups[group]
	if g == nil {
		if dry {
			g = &corrGroup{}
		} else {
			if len(s.groups) >= maxGroups {
				s.evict(at, c.timespan)
			}
			g = &corrGroup{}
			s.groups[group] = g
		}
	}
	if dry {
		g = g.clone()
	} else if sharing.Load() {
		s.dirty[group] = true
	}
	g.touched = at
	switch c.kind {
	case "temporal", "temporal_ordered":
		if g.last == nil {
			g.last = make([]int64, len(c.bases))
		}
		for _, i := range matched {
			g.last[i] = at
		}
		return g.temporal(c, at)
	}
	b := &g.buckets[id%corrBuckets]
	if b.id != id {
		*b = corrBucket{id: id}
	}
	b.count++
	if c.kind == "value_count" && value != "" {
		if b.values == nil {
			b.values = map[uint64]struct{}{}
		}
		if len(b.values) < maxValues {
			// Keyed the same on every worker, so their values merge.
			b.values[cluster.Hash(value)] = struct{}{}
		}
	}
	return g.total(c.kind, id)
}

// corrKey is what a request is counted in a correlation under (CountOnce).
type corrKey struct {
	state *corrState
	group string
}

// peek is what add said last for group, as it stands at now: nothing is
// added, for a request judged again that was counted (Request.CountOnce).
func (s *corrState) peek(c *correlation, group string, now time.Time) int {
	width := c.timespan.Nanoseconds() / corrBuckets
	if width <= 0 {
		width = 1
	}
	at := now.UnixNano()
	s.mu.Lock()
	defer s.mu.Unlock()
	g := s.groups[group]
	if g == nil {
		return 0
	}
	switch c.kind {
	case "temporal", "temporal_ordered":
		if g.last == nil {
			return 0
		}
		return g.temporal(c, at)
	}
	return g.total(c.kind, at/width)
}

// total sums the buckets still inside the timespan: the events, or the
// distinct values among them.
func (g *corrGroup) total(kind string, id int64) int {
	n := 0
	var seen map[uint64]struct{}
	if kind == "value_count" {
		seen = map[uint64]struct{}{}
	}
	for _, grp := range []*corrGroup{g, g.others} {
		if grp == nil {
			continue
		}
		for i := range grp.buckets {
			b := &grp.buckets[i]
			if b.count == 0 || b.id <= id-corrBuckets || b.id > id {
				continue
			}
			if seen == nil {
				n += b.count
				continue
			}
			for v := range b.values {
				seen[v] = struct{}{}
			}
		}
	}
	if seen != nil {
		return len(seen)
	}
	return n
}

// temporal counts the referenced rules that matched within the timespan;
// for temporal_ordered, those that did in the order listed, from the first.
func (g *corrGroup) temporal(c *correlation, at int64) int {
	from := at - c.timespan.Nanoseconds()
	n := 0
	prev := int64(0)
	for i, t := range g.last {
		if o := g.others; o != nil && i < len(o.last) {
			t = max(t, o.last[i]) // a rule another worker saw match
		}
		inside := t > from
		if c.kind == "temporal_ordered" {
			if !inside || t < prev {
				break
			}
			prev = t
		}
		if inside {
			n++
		}
	}
	return n
}

func (g *corrGroup) clone() *corrGroup {
	cp := *g
	cp.last = slices.Clone(g.last)
	for i := range cp.buckets {
		if v := g.buckets[i].values; v != nil {
			m := make(map[uint64]struct{}, len(v))
			for k := range v {
				m[k] = struct{}{}
			}
			cp.buckets[i].values = m
		}
	}
	return &cp
}

// evict drops the groups idle for longer than the timespan, and if that
// frees too little, a tenth of the rest; caller holds mu.
func (s *corrState) evict(at int64, span time.Duration) {
	for k, g := range s.groups {
		if at-g.touched > span.Nanoseconds() {
			delete(s.groups, k)
		}
	}
	if len(s.groups) < maxGroups {
		return
	}
	n := len(s.groups) / 10
	for k := range s.groups {
		if n--; n < 0 {
			break
		}
		delete(s.groups, k)
	}
}

// registry keeps each correlation's counts across reloads, by its
// definition: a reload that keeps the rule keeps its counts.
var registry = struct {
	sync.Mutex
	m     map[string]*corrState
	byID  map[string]*corrState
	order []string
}{m: map[string]*corrState{}, byID: map[string]*corrState{}}

func stateFor(def string, span time.Duration) *corrState {
	registry.Lock()
	defer registry.Unlock()
	if s, ok := registry.m[def]; ok {
		return s
	}
	if len(registry.order) >= corrRegistrar {
		old := registry.m[registry.order[0]]
		delete(registry.byID, old.id)
		delete(registry.m, registry.order[0])
		registry.order = registry.order[1:]
	}
	s := newCorrState(def, span)
	registry.m[def] = s
	registry.byID[s.id] = s
	registry.order = append(registry.order, def)
	return s
}

func registeredStates() []*corrState {
	registry.Lock()
	defer registry.Unlock()
	out := make([]*corrState, 0, len(registry.m))
	for _, s := range registry.m {
		out = append(out, s)
	}
	return out
}

func stateByID(id string) *corrState {
	registry.Lock()
	defer registry.Unlock()
	return registry.byID[id]
}

// linkCorrelations finds the rules each correlation refers to, by name or
// id, and quiets those only correlations use (generate: false, Sigma's
// default): they still show in the trace, at no score.
func linkCorrelations(rules []engine.Rule) []Issue {
	byRef := map[string]engine.Rule{}
	for _, r := range rules {
		if _, isCorr := r.(*correlation); isCorr {
			continue
		}
		byRef[r.Meta().ID] = r
		if sr, ok := r.(*rule); ok && sr.name != "" {
			byRef[sr.name] = r
		}
	}
	var issues []Issue
	quiet := map[engine.Rule]bool{}
	loud := map[engine.Rule]bool{}
	for _, r := range rules {
		c, ok := r.(*correlation)
		if !ok {
			continue
		}
		c.bases = nil
		var missing []string
		for _, ref := range c.refs {
			b, ok := byRef[ref]
			if !ok {
				missing = append(missing, ref)
				continue
			}
			c.bases = append(c.bases, b)
			if c.generate {
				loud[b] = true
			} else {
				quiet[b] = true
			}
		}
		if len(missing) > 0 {
			c.bases = nil
			issues = append(issues, Issue{File: c.meta.File, ID: c.meta.ID, Title: c.meta.Title,
				Reason: "correlation: no rule named " + strings.Join(missing, ", ")})
			continue
		}
		c.state = stateFor(c.def, c.timespan)
	}
	for b := range quiet {
		if !loud[b] {
			m := b.Meta()
			m.Action, m.Score = engine.ActionScore, 0
		}
	}
	return issues
}
