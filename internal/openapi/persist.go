package openapi

import (
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"
)

// Store keeps each worker's snapshot of what it learned: a file per worker
// on the data volume, or a field per worker in the cluster's Redis.
type Store interface {
	Save(node string, data []byte) error
	// Load returns every worker's snapshot by worker.
	Load() (map[string][]byte, error)
}

// maxSnapshot bounds one worker's snapshot.
const maxSnapshot = 32 << 20

// snapshot is what one worker learned, per API. An API's entry counts
// only for the same settings (key): changed, it learns anew.
type snapshot struct {
	Saved time.Time              `json:"saved"`
	APIs  map[string]snapLearner `json:"apis"`
}

type snapLearner struct {
	Key       string         `json:"key"`
	Since     time.Time      `json:"since"`
	Dropped   int64          `json:"dropped,omitempty"`
	Endpoints []*snapLearned `json:"endpoints"`
}

type snapLearned struct {
	Method    string                `json:"method"`
	Template  string                `json:"path"`
	Operation string                `json:"operation,omitempty"`
	InDoc     bool                  `json:"in_document,omitempty"`
	Calls     int64                 `json:"calls"`
	WithBody  int64                 `json:"with_body,omitempty"`
	Bodies    int64                 `json:"bodies,omitempty"`
	Status    [6]int64              `json:"status"`
	First     time.Time             `json:"first"`
	Last      time.Time             `json:"last"`
	Params    map[string]*snapShape `json:"params,omitempty"`
	Query     map[string]*snapShape `json:"query,omitempty"`
	Types     map[string]int64      `json:"types,omitempty"`
	Body      *snapShape            `json:"body,omitempty"`
}

type snapShape struct {
	N        int64                 `json:"n"`
	Types    int                   `json:"t,omitempty"`
	Objects  int64                 `json:"o,omitempty"`
	Props    map[string]*snapShape `json:"p,omitempty"`
	Items    *snapShape            `json:"i,omitempty"`
	Format   string                `json:"f,omitempty"`
	NoFormat bool                  `json:"nf,omitempty"`
	Repeated bool                  `json:"r,omitempty"`
}

// key names an API's settings: what it learned counts only for these.
func (a API) key() string {
	return fmt.Sprintf("%s|%s|%s|%s|%s|%s", a.Name, a.host, a.Path, a.Base, a.Spec, a.File)
}

func (sh *shape) snap(depth int) *snapShape {
	if sh == nil || depth > maxShapeDepth+1 {
		return nil
	}
	out := &snapShape{N: sh.n, Types: sh.types, Objects: sh.objects, Format: sh.format, NoFormat: sh.noFormat,
		Repeated: sh.repeated, Items: sh.items.snap(depth + 1)}
	if len(sh.props) > 0 {
		out.Props = make(map[string]*snapShape, len(sh.props))
		for k, p := range sh.props {
			out.Props[k] = p.snap(depth + 1)
		}
	}
	return out
}

// shapeOf reads a snapshot's shape back, within what one worker learns.
func shapeOf(s *snapShape, depth int) *shape {
	if s == nil || depth > maxShapeDepth+1 {
		return nil
	}
	out := &shape{n: s.N, types: s.Types & (tNull | tBool | tInteger | tNumber | tString | tArray | tObject),
		objects: s.Objects, noFormat: s.NoFormat, repeated: s.Repeated, items: shapeOf(s.Items, depth+1)}
	for _, f := range formats {
		if f.name == s.Format {
			out.format = s.Format
		}
	}
	for k, p := range s.Props {
		if len(out.props) >= maxProps || len(k) > 64 {
			break
		}
		if ps := shapeOf(p, depth+1); ps != nil {
			if out.props == nil {
				out.props = map[string]*shape{}
			}
			out.props[k] = ps
		}
	}
	return out
}

func shapes(m map[string]*shape) map[string]*snapShape {
	if len(m) == 0 {
		return nil
	}
	out := make(map[string]*snapShape, len(m))
	for k, sh := range m {
		out[k] = sh.snap(0)
	}
	return out
}

func unshapes(m map[string]*snapShape, max int) map[string]*shape {
	out := map[string]*shape{}
	for k, s := range m {
		if len(out) >= max || len(k) > 64 {
			break
		}
		if sh := shapeOf(s, 0); sh != nil {
			out[k] = sh
		}
	}
	return out
}

// snap writes down what l learned; the caller holds no lock on it.
func (l *learner) snap(key string) snapLearner {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := snapLearner{Key: key, Since: l.since, Dropped: l.dropped, Endpoints: make([]*snapLearned, 0, len(l.eps))}
	for _, e := range l.eps {
		out.Endpoints = append(out.Endpoints, &snapLearned{Method: e.method, Template: e.template, Operation: e.operation,
			InDoc: e.inDoc, Calls: e.calls, WithBody: e.withBody, Bodies: e.bodies, Status: e.status, First: e.first, Last: e.last,
			Params: shapes(e.params), Query: shapes(e.query), Types: maps.Clone(e.types), Body: e.body.snap(0)})
	}
	return out
}

// restore reads a snapshot into a new learner.
func restore(s snapLearner) *learner {
	l := newLearner()
	l.since, l.dropped = s.Since, s.Dropped
	for _, se := range s.Endpoints {
		if se == nil || len(l.eps) >= maxEndpoints || len(se.Template) > 600 || !strings.HasPrefix(se.Template, "/") ||
			!slices.Contains(methods, strings.ToLower(se.Method)) || se.Method != strings.ToUpper(se.Method) {
			continue
		}
		if _, err := segments(se.Template); err != nil {
			continue // not a path a document can hold
		}
		e := &learned{method: se.Method, template: se.Template, operation: clip(se.Operation, 256), inDoc: se.InDoc,
			calls: se.Calls, withBody: se.WithBody, bodies: se.Bodies, status: se.Status, first: se.First, last: se.Last,
			query: unshapes(se.Query, maxParams), types: map[string]int64{}, body: shapeOf(se.Body, 0)}
		if len(se.Params) > 0 {
			e.params = unshapes(se.Params, maxParams)
		}
		for t, n := range se.Types {
			if len(e.types) < maxTypes && len(t) <= 80 {
				e.types[t] = n
			}
		}
		l.eps[e.method+" "+e.template] = e
	}
	return l
}

// merge adds what o learned to sh.
func (sh *shape) merge(o *shape, depth int) {
	if o == nil || depth > maxShapeDepth+1 {
		return
	}
	sh.n += o.n
	sh.types |= o.types
	sh.objects += o.objects
	sh.repeated = sh.repeated || o.repeated
	switch {
	case sh.noFormat || o.noFormat || sh.format != "" && o.format != "" && sh.format != o.format:
		sh.format, sh.noFormat = "", sh.noFormat || o.noFormat || sh.format != o.format
	case sh.format == "":
		sh.format = o.format
	}
	if o.items != nil {
		if sh.items == nil {
			sh.items = &shape{}
		}
		sh.items.merge(o.items, depth+1)
	}
	for k, p := range o.props {
		q := sh.props[k]
		if q == nil {
			if len(sh.props) >= maxProps {
				continue
			}
			if sh.props == nil {
				sh.props = map[string]*shape{}
			}
			q = &shape{}
			sh.props[k] = q
		}
		q.merge(p, depth+1)
	}
}

func mergeShapes(dst map[string]*shape, src map[string]*shape, max int) map[string]*shape {
	for k, s := range src {
		d := dst[k]
		if d == nil {
			if len(dst) >= max {
				continue
			}
			if dst == nil {
				dst = map[string]*shape{}
			}
			d = &shape{}
			dst[k] = d
		}
		d.merge(s, 0)
	}
	return dst
}

// merge adds what o learned to l. Neither is shared with requests: l is a
// view being built, o a snapshot read back.
func (l *learner) merge(o *learner) {
	l.dropped += o.dropped
	if !o.since.IsZero() && (l.since.IsZero() || o.since.Before(l.since)) {
		l.since = o.since
	}
	for key, oe := range o.eps {
		e := l.eps[key]
		if e == nil {
			if len(l.eps) >= maxEndpoints {
				l.dropped += oe.calls
				continue
			}
			e = &learned{method: oe.method, template: oe.template, first: oe.first,
				query: map[string]*shape{}, types: map[string]int64{}}
			l.eps[key] = e
		}
		e.add(oe)
	}
}

// add merges what oe holds of the same endpoint into e.
func (e *learned) add(oe *learned) {
	e.calls += oe.calls
	e.withBody += oe.withBody
	e.bodies += oe.bodies
	for i := range e.status {
		e.status[i] += oe.status[i]
	}
	if oe.first.Before(e.first) {
		e.first = oe.first
	}
	if e.last.IsZero() || oe.last.After(e.last) { // the document as the last request found it
		e.last, e.inDoc, e.operation = oe.last, oe.inDoc, oe.operation
	}
	e.params = mergeShapes(e.params, oe.params, maxParams)
	e.query = mergeShapes(e.query, oe.query, maxParams)
	for t, n := range oe.types {
		if _, ok := e.types[t]; ok || len(e.types) < maxTypes {
			e.types[t] += n
		}
	}
	if oe.body != nil {
		if e.body == nil {
			e.body = &shape{}
		}
		e.body.merge(oe.body, 0)
	}
}

// settle goes by the document as it is now: an endpoint learned before the
// document had it (or under another name of its parameters) is the
// document's, and counts for it; one the document no longer has is not. l
// is a view, not a learner requests write to.
func (l *learner) settle(sp *Spec) {
	was := l.eps
	l.eps = make(map[string]*learned, len(was))
	for _, key := range slices.Sorted(maps.Keys(was)) {
		e := was[key]
		e.method, e.template, e.operation, e.inDoc = sp.locate(e.method, e.template)
		if e.inDoc {
			e.params = nil // the document says what they are
		}
		key = e.method + " " + e.template
		if d := l.eps[key]; d != nil {
			d.add(e)
			continue
		}
		l.eps[key] = e
	}
}

// Persist keeps what this worker learns in st, under node, and takes up
// what it had learned before it restarted. Call it after the first
// Configure.
func (s *Set) Persist(st Store, node string) error {
	if s == nil || st == nil {
		return nil
	}
	all, err := st.Load()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.store, s.node = st, node
	if err != nil {
		return err
	}
	if own, ok := all[node]; ok {
		var snap snapshot
		if len(own) <= maxSnapshot && json.Unmarshal(own, &snap) == nil {
			s.restored = snap.APIs
			for _, e := range s.entries {
				s.restoreEntry(e)
			}
		}
	}
	s.readOthers(all)
	return nil
}

// restoreEntry gives a new entry what this worker had learned for the
// same API before it restarted; caller holds mu.
func (s *Set) restoreEntry(e *entry) {
	if sl, ok := s.restored[e.api.Name]; ok && sl.Key == e.api.key() {
		e.lrn = restore(sl)
		delete(s.restored, e.api.Name) // once: the learner carries on from here
	}
}

// readOthers takes up the other workers' snapshots; caller holds mu.
func (s *Set) readOthers(all map[string][]byte) {
	s.others = map[string][]*learner{}
	for node, data := range all {
		if node == s.node || len(data) > maxSnapshot {
			continue
		}
		var snap snapshot
		if json.Unmarshal(data, &snap) != nil {
			continue
		}
		for name, sl := range snap.APIs {
			for _, e := range s.entries {
				if e.api.Name == name && sl.Key == e.api.key() {
					s.others[name] = append(s.others[name], restore(sl))
				}
			}
		}
	}
}

// Sync saves what this worker learned and reads what the others did. run
// calls it every minute, and once more on the way out.
func (s *Set) Sync(now time.Time) error {
	if s == nil {
		return nil
	}
	type kept struct {
		api API
		lrn *learner
	}
	s.mu.Lock()
	st, node := s.store, s.node
	entries := make([]kept, 0, len(s.entries))
	for _, e := range s.entries {
		entries = append(entries, kept{e.api, e.lrn})
	}
	s.mu.Unlock()
	if st == nil {
		return nil
	}
	snap := snapshot{Saved: now.UTC(), APIs: map[string]snapLearner{}}
	for _, e := range entries {
		snap.APIs[e.api.Name] = e.lrn.snap(e.api.key())
	}
	data, err := json.Marshal(snap)
	if err != nil {
		return err
	}
	if err := st.Save(node, data); err != nil {
		return err
	}
	all, err := st.Load()
	if err != nil {
		return err
	}
	s.mu.Lock()
	s.readOthers(all)
	s.mu.Unlock()
	return nil
}

// view is what every worker learned of an API: a copy of this worker's
// learner with the others' snapshots added, as the document is now.
func (s *Set) view(name string) (*learner, *entry, bool) {
	s.mu.Lock()
	var e *entry
	var own *learner
	for _, x := range s.entries {
		if x.api.Name == name {
			e, own = x, x.lrn
		}
	}
	others := s.others[name]
	var sp *Spec
	if e != nil {
		if sp = e.spec; e.api.Spec == "none" {
			sp = &Spec{}
		}
	}
	s.mu.Unlock()
	if e == nil {
		return nil, nil, false
	}
	v := restore(own.snap(""))
	for _, o := range others {
		v.merge(o)
	}
	if sp != nil { // not loaded yet: as it was when they were learned
		v.settle(sp)
	}
	return v, e, true
}
