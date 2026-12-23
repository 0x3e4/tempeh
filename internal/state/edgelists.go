package state

import (
	"crypto/rand"
	"encoding/hex"
	"regexp"
	"slices"
	"strings"
	"time"
)

// EdgeKept is an entry of EdgeLists.
type EdgeKept struct {
	At     time.Time `json:"at"`
	Filled bool      `json:"filled,omitempty"` // see EdgeLists.Fill
}

// EdgeList is a list at a CDN: the CDN's name ("cloudflare"), the id of the
// account or service it belongs to, and its own. Of AWS's each IP set is one.
type EdgeList struct{ CDN, Account, List string }

// maxEdgeLists bounds the table: there is one id and one list as a rule.
const maxEdgeLists = 16

// EdgeLists keeps what edge_push has to know of the lists at a CDN whatever
// happens to a worker: the ids that mark an entry there as this tempeh's,
// and the lists that may hold such entries. Without the first tempeh would
// take its own entries for another's, without the second nobody would take
// them off once edge_push is off. Next to the bans, or in Redis with
// cluster.redis.
//
// An id is never dropped: should two have come about, the entries of both
// are tempeh's.
type EdgeLists struct {
	r *Records[EdgeKept]
}

var edgeKey = regexp.MustCompile(`^(id [0-9a-f]{8}|list [0-9a-f]{32} [0-9a-f]{32}|list fastly [0-9A-Za-z]{15,40} [0-9A-Za-z]{15,40}` +
	`|list aws_waf aws[a-z-]{0,20}:[a-z0-9-]{5,40}:[0-9]{12}:(global|regional) [0-9A-Za-z_-]{1,128}/[0-9a-f-]{36})$`)

// NewEdgeLists loads the table from file if it exists ("" keeps it in
// memory).
func NewEdgeLists(file string) (*EdgeLists, error) {
	r, err := newRecords(file, maxEdgeLists, func(key string, e EdgeKept) bool {
		return edgeKey.MatchString(key) && !e.At.IsZero()
	}, nil)
	if err != nil {
		return nil, err
	}
	r.fresh = true // an id another worker made a moment ago counts
	return &EdgeLists{r: r}, nil
}

// IDs are this tempeh's, sorted: the first marks new entries.
func (e *EdgeLists) IDs() []string {
	if e == nil {
		return nil
	}
	return edgeIDs(e.r.Snapshot())
}

func edgeIDs(m map[string]EdgeKept) []string {
	var out []string
	for k := range m {
		if id, ok := strings.CutPrefix(k, "id "); ok {
			out = append(out, id)
		}
	}
	slices.Sort(out)
	return out
}

// ID is the one that marks new entries, made now if there is none.
func (e *EdgeLists) ID() (string, error) {
	if ids := e.IDs(); len(ids) > 0 {
		return ids[0], nil
	}
	b := make([]byte, 4)
	rand.Read(b)
	id := hex.EncodeToString(b)
	entry := map[string]EdgeKept{"id " + id: {At: time.Now().UTC()}}
	err := e.r.change(func(m map[string]EdgeKept) (put, del []string, err error) {
		if ids := edgeIDs(m); len(ids) > 0 {
			id = ids[0]
			return nil, nil, nil
		}
		m["id "+id] = entry["id "+id]
		return []string{"id " + id}, nil, nil
	}, entry)
	return id, err
}

// Lists are those that may hold entries of this tempeh's, sorted.
func (e *EdgeLists) Lists() []EdgeList {
	if e == nil {
		return nil
	}
	var out []EdgeList
	for k := range e.r.Snapshot() {
		switch f := strings.Fields(k); {
		case f[0] != "list":
		case len(f) == 3:
			out = append(out, EdgeList{CDN: "cloudflare", Account: f[1], List: f[2]})
		default:
			out = append(out, EdgeList{CDN: f[1], Account: f[2], List: f[3]})
		}
	}
	slices.SortFunc(out, func(a, b EdgeList) int { return strings.Compare(a.key(), b.key()) })
	return out
}

// key is the list's in the table. One at Cloudflare is written without the
// CDN's name, as when tempeh knew no other.
func (l EdgeList) key() string {
	if l.CDN == "cloudflare" {
		return "list " + l.Account + " " + l.List
	}
	return "list " + l.CDN + " " + l.Account + " " + l.List
}

// Keep writes down that l may hold entries of this tempeh's from now on.
func (e *EdgeLists) Keep(l EdgeList) error {
	if _, ok := e.r.Snapshot()[l.key()]; ok {
		return nil
	}
	return e.r.Put(map[string]EdgeKept{l.key(): {At: time.Now().UTC()}}, true)
}

// Fill writes down that l was seen to be this tempeh's, by a mark on the list as
// a whole: entries on it stay tempeh's if someone takes the mark away. That it
// may hold some (Keep) says less, as it is written down before the first.
func (e *EdgeLists) Fill(l EdgeList) error {
	was, ok := e.r.Snapshot()[l.key()]
	if was.Filled {
		return nil
	}
	if !ok {
		was.At = time.Now().UTC()
	}
	was.Filled = true
	return e.r.Put(map[string]EdgeKept{l.key(): was}, false)
}

// Filled reports whether l was.
func (e *EdgeLists) Filled(l EdgeList) bool {
	return e != nil && e.r.Snapshot()[l.key()].Filled
}

// Drop forgets l: it holds none any more.
func (e *EdgeLists) Drop(l EdgeList) error {
	_, err := e.r.Remove(l.key())
	return err
}

// Pend and Refresh are those of the shared tables (Records).
func (e *EdgeLists) Pend()          { e.r.Pend() }
func (e *EdgeLists) Refresh() error { return e.r.Refresh() }

// Share is that of the shared tables, but what this worker had of its own
// stays, when the others have a table already: entries at the CDN marked with
// its id would be nobody's otherwise.
func (e *EdgeLists) Share(st Store) error {
	had := e.r.Snapshot()
	if err := e.r.Share(st); err != nil {
		return err
	}
	now, lacks := e.r.Snapshot(), map[string]EdgeKept{}
	for k, v := range had {
		if _, ok := now[k]; !ok || v.Filled && !now[k].Filled {
			lacks[k] = v
		}
	}
	if len(lacks) == 0 {
		return nil
	}
	return e.r.Put(lacks, false)
}
