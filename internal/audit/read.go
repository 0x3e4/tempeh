package audit

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"
)

// Query picks records: those in [Since, Until) that match the rest, newest
// first, from Offset on.
type Query struct {
	Since, Until time.Time // zero: no bound
	Kind         string    // KindChange and the others; "" for every kind
	Actor        string    // as Entry.Actor names it
	Action       string    // as Entry.Action names it
	Text         string    // a part of the record, ignoring case
	Offset       int
	Limit        int // 1 to 500 (50)
}

// MaxOffset bounds how far a query pages: past it, narrow the window.
const MaxOffset = 10_000

// Page is what a query found.
type Page struct {
	Entries []Entry `json:"entries"`
	Total   int     `json:"total"` // records that match, in all
	// Kinds counts the records of each kind that match everything but the
	// kind, for the tabs; Actors and Actions are those in the window, for
	// the pickers (200 at most, the most frequent).
	Kinds   map[string]int `json:"kinds"`
	Actors  []string       `json:"actors"`
	Actions []string       `json:"actions"`
	// Source is where the records were read: "files" (this worker's and
	// those beside it) or "cluster" (the stream all workers share).
	Source string `json:"source"`
	// Error says why the shared stream could not be read; the page then
	// holds this host's files.
	Error string `json:"error,omitempty"`
}

// Back reads a source's records newest first until fn returns false.
type Back func(ctx context.Context, fn func(line []byte) bool) error

// Reader reads the records back for the dashboard and the API.
type Reader struct {
	Opt Options
	// Shared reads the stream the workers share (cluster.redis), newest
	// first; nil reads the files.
	Shared Back
}

// Read answers a query.
func (r *Reader) Read(ctx context.Context, q Query) Page {
	if q.Limit <= 0 || q.Limit > 500 {
		q.Limit = 50
	}
	q.Offset = min(max(q.Offset, 0), MaxOffset)
	q.Text = strings.ToLower(q.Text)
	var errText string
	if r.Shared != nil {
		p, err := collect(ctx, q, []Back{r.Shared})
		if err == nil {
			p.Source = "cluster"
			return p
		}
		errText = err.Error()
	}
	p, _ := collect(ctx, q, r.files())
	p.Source, p.Error = "files", errText
	return p
}

// fileName matches a worker's file beside Path: audit.jsonl and
// audit.<node>.jsonl, as cluster.node names workers.
func (r *Reader) files() []Back {
	if r.Opt.Path == "" || r.Opt.Path == "-" {
		return nil
	}
	dir, base := filepath.Split(r.Opt.Path)
	ext := filepath.Ext(base)
	stem := strings.TrimSuffix(base, ext)
	own := regexp.MustCompile("^" + regexp.QuoteMeta(stem) + `(\.[a-z][a-z0-9_-]*)?` + regexp.QuoteMeta(ext) + "$")
	ents, _ := os.ReadDir(filepath.Clean(dir + "."))
	var out []Back
	for _, e := range ents {
		if e.Type().IsRegular() && own.MatchString(e.Name()) {
			path := filepath.Join(dir, e.Name())
			out = append(out, func(ctx context.Context, fn func([]byte) bool) error {
				// The file, then the generation before it.
				more := true
				for _, p := range []string{path, path + ".1"} {
					if !more {
						break
					}
					err := scanBack(ctx, p, func(line []byte) bool { more = fn(line); return more })
					if err != nil && !os.IsNotExist(err) {
						return err
					}
				}
				return nil
			})
		}
	}
	return out
}

// collect reads every source newest first, stopping each one at the
// window's start, and keeps the newest Offset+Limit matches of each: the
// page is among them.
func collect(ctx context.Context, q Query, srcs []Back) (Page, error) {
	p := Page{Kinds: map[string]int{}}
	keep := q.Offset + q.Limit
	var found []Entry
	actors, actions := map[string]int{}, map[string]int{}
	for _, src := range srcs {
		var mine []Entry
		err := src(ctx, func(line []byte) bool {
			if ctx.Err() != nil {
				return false
			}
			var e Entry
			if json.Unmarshal(line, &e) != nil || e.Time.IsZero() {
				return true
			}
			if !q.Since.IsZero() && e.Time.Before(q.Since) {
				// Older than the window, as is all that comes after it
				// in this source but a record or two written in the same
				// moment by another goroutine: a little slack.
				return e.Time.After(q.Since.Add(-time.Second))
			}
			if !q.Until.IsZero() && !e.Time.Before(q.Until) {
				return true
			}
			actors[e.Actor]++
			if e.Action != "" {
				actions[e.Action]++
			}
			if q.Actor != "" && e.Actor != q.Actor || q.Action != "" && e.Action != q.Action ||
				q.Text != "" && !bytes.Contains(bytes.ToLower(line), []byte(q.Text)) {
				return true
			}
			p.Kinds[e.Kind]++
			if q.Kind != "" && e.Kind != q.Kind {
				return true
			}
			p.Total++
			if len(mine) < keep {
				mine = append(mine, e)
			}
			return true
		})
		if err != nil {
			return Page{}, err
		}
		found = append(found, mine...)
	}
	if err := ctx.Err(); err != nil {
		return Page{}, err
	}
	sort.SliceStable(found, func(i, j int) bool { return found[i].Time.After(found[j].Time) })
	if q.Offset < len(found) {
		p.Entries = found[q.Offset:min(len(found), keep)]
	}
	if p.Entries == nil {
		p.Entries = []Entry{}
	}
	p.Actors, p.Actions = top(actors), top(actions)
	return p, nil
}

// top lists the keys, the most frequent first, 200 at most.
func top(m map[string]int) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		if k != "" {
			out = append(out, k)
		}
	}
	slices.SortFunc(out, func(a, b string) int {
		if m[a] != m[b] {
			return m[b] - m[a]
		}
		return strings.Compare(a, b)
	})
	return out[:min(len(out), 200)]
}

// scanBack calls fn for each line of the file, the last first, reading
// it in blocks from the end, until fn returns false.
func scanBack(ctx context.Context, path string, fn func([]byte) bool) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return err
	}
	const block = 64 << 10
	pos := st.Size()
	var rest []byte // the start of a line whose head is in the block before
	buf := make([]byte, block)
	for pos > 0 {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		n := int64(block)
		if pos < n {
			n = pos
		}
		pos -= n
		if _, err := f.ReadAt(buf[:n], pos); err != nil && err != io.EOF {
			return err
		}
		chunk := append(buf[:n:n], rest...)
		for {
			i := bytes.LastIndexByte(chunk, '\n')
			if i < 0 {
				break
			}
			if line := bytes.TrimSpace(chunk[i+1:]); len(line) > 0 && !fn(line) {
				return nil
			}
			chunk = chunk[:i]
		}
		if len(chunk) > maxLine {
			chunk = nil // a line too long to be a record: skipped
		}
		rest = append([]byte(nil), chunk...)
	}
	if line := bytes.TrimSpace(rest); len(line) > 0 {
		fn(line)
	}
	return nil
}
