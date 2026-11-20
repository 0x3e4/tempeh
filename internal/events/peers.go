package events

import (
	"bufio"
	"container/heap"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/0x3e4/tempeh/internal/cluster"
	"github.com/0x3e4/tempeh/internal/flock"
)

// NodeName is what a worker name may look like. It becomes part of a file
// name.
var NodeName = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,31}$`)

// lockPath is the file a worker holds a lock on while it writes file. It
// is hidden, so it never looks like a log itself.
func lockPath(file string) string {
	dir, base := filepath.Split(file)
	return filepath.Join(dir, "."+base+".lock")
}

// maxLine bounds one line of a log that is read back. Events are bounded
// when they are recorded; anything longer is not ours.
const maxLine = 16 << 20

// tail reads a log file line by line as it grows. It survives the writer
// rotating the file: the old file is read to its end, then the new one
// from the start.
type tail struct {
	path string
	f    *os.File
	r    *bufio.Reader
	part []byte // an incomplete last line, until the rest arrives
	skip bool   // discarding an oversized line up to its end
}

func openTail(path string) (*tail, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	return &tail{path: path, f: f, r: bufio.NewReaderSize(f, 64<<10)}, nil
}

func (t *tail) close() {
	if t.f != nil {
		t.f.Close()
		t.f = nil
	}
}

// line returns the next complete line, or nil once the end of what has
// been written so far is reached. The slice is valid until the next call.
func (t *tail) line() ([]byte, error) {
	for {
		chunk, err := t.r.ReadSlice('\n')
		switch {
		case err == nil:
			if t.skip {
				t.skip = false
				continue
			}
			if len(t.part) == 0 {
				return chunk, nil
			}
			line := append(t.part, chunk...)
			t.part = t.part[:0]
			return line, nil
		case errors.Is(err, bufio.ErrBufferFull) || errors.Is(err, io.EOF):
			if !t.skip {
				t.part = append(t.part, chunk...)
			}
			if len(t.part) > maxLine {
				t.part, t.skip = t.part[:0], true
			}
			if errors.Is(err, io.EOF) {
				return nil, nil
			}
		default:
			return nil, err
		}
	}
}

// event returns the next event from or after since; nil at the end.
// Lines that do not parse, such as one cut off by a crash, are skipped.
func (t *tail) event(since time.Time) (*Event, error) {
	for {
		line, err := t.line()
		if line == nil || err != nil {
			return nil, err
		}
		var ev Event
		if json.Unmarshal(line, &ev) == nil && !ev.Request.Time.Before(since) {
			return &ev, nil
		}
	}
}

// rotated reports whether path is now a different file than the one being
// read.
func (t *tail) rotated() bool {
	info, err := os.Stat(t.path)
	if err != nil {
		return errors.Is(err, os.ErrNotExist)
	}
	cur, err := t.f.Stat()
	return err == nil && !os.SameFile(info, cur)
}

// peerFiles lists the logs of the other workers next to ours: the unnamed
// log and every events.<node>.jsonl except this worker's own.
func (l *Log) peerFiles() []string {
	if l.opt.Path == "" || l.opt.Path == "-" {
		return nil
	}
	dir, base := filepath.Split(l.opt.Path)
	ext := filepath.Ext(base)
	stem := strings.TrimSuffix(base, ext)
	entries, err := os.ReadDir(filepath.Clean(dir))
	if err != nil {
		return nil
	}
	var out []string
	for _, e := range entries {
		name := e.Name()
		path := filepath.Join(dir, name)
		if e.IsDir() || path == filepath.Clean(l.file) {
			continue
		}
		if name == base {
			out = append(out, path)
			continue
		}
		node, ok := strings.CutPrefix(name, stem+".")
		if !ok {
			continue
		}
		if node, ok = strings.CutSuffix(node, ext); ok && NodeName.MatchString(node) {
			out = append(out, path)
		}
	}
	sort.Strings(out)
	return out
}

// source is one worker's log for Restore: its rotated file, then the
// current one.
type source struct {
	cur   string // the current file
	files []string
	t     *tail
	head  *Event
	// stream: the other workers' decisions come from the cluster's
	// stream, not from files.
	stream *streamPager
}

// advance moves head to the next event, moving on to the next file at the
// end of one. The last file stays open, for Follow.
func (s *source) advance(since time.Time) error {
	if s.stream != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		ev, err := s.stream.next(ctx)
		s.head = ev
		return err
	}
	for {
		if s.t != nil {
			ev, err := s.t.event(since)
			if err != nil {
				return fmt.Errorf("%s: %w", s.t.path, err)
			}
			if ev != nil {
				s.head = ev
				return nil
			}
			if len(s.files) == 0 {
				s.head = nil
				return nil
			}
			s.t.close()
			s.t = nil
		}
		if len(s.files) == 0 {
			s.head = nil
			return nil
		}
		path := s.files[0]
		s.files = s.files[1:]
		t, err := openTail(path)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		s.t = t
	}
}

// byTime orders sources by the time of their next event.
type byTime []*source

func (h byTime) Len() int           { return len(h) }
func (h byTime) Less(i, j int) bool { return h[i].head.Request.Time.Before(h[j].head.Request.Time) }
func (h byTime) Swap(i, j int)      { h[i], h[j] = h[j], h[i] }
func (h *byTime) Push(x any)        { *h = append(*h, x.(*source)) }
func (h *byTime) Pop() any {
	old := *h
	s := old[len(old)-1]
	*h = old[:len(old)-1]
	return s
}

// Restore refills the ring buffer after a restart from the event logs of
// this worker and of the other workers sharing the directory (each with
// its rotated predecessor), keeping events from since on, merged in time
// order. fn sees each restored event, to rebuild stats. Lines that do not
// parse are skipped. Follow then continues where Restore stopped in the
// other workers' logs.
func (l *Log) Restore(since time.Time, fn func(*Event)) (int, error) {
	var sources []*source
	if l.ownFile() {
		sources = append(sources, &source{cur: l.file, files: []string{l.file + ".1", l.file}})
	}
	var pager *streamPager
	if l.stream != nil {
		pager = &streamPager{l: l, start: cluster.From(since)}
		sources = append(sources, &source{stream: pager})
		defer func() { l.streamPos = pager.position() }()
	} else {
		for _, p := range l.peerFiles() {
			sources = append(sources, &source{cur: p, files: []string{p + ".1", p}})
		}
	}
	var errs []error
	h := byTime{}
	for _, s := range sources {
		if err := s.advance(since); err != nil {
			errs = append(errs, err)
		}
		if s.head != nil {
			h = append(h, s)
		}
	}
	heap.Init(&h)
	n := 0
	for h.Len() > 0 {
		s := h[0]
		l.keep(*s.head)
		if fn != nil {
			fn(s.head)
		}
		n++
		if err := s.advance(since); err != nil {
			errs = append(errs, err)
			s.head = nil
		}
		if s.head == nil {
			heap.Pop(&h)
		} else {
			heap.Fix(&h, 0)
		}
	}
	// Our own log is written, not followed; the others are followed from
	// where this stopped.
	l.peerMu.Lock()
	for i, s := range sources {
		switch {
		case s.t == nil:
		case i > 0 && s.t.path == s.cur:
			l.peers[s.cur] = s.t
		default:
			s.t.close()
		}
	}
	l.peerMu.Unlock()
	return n, errors.Join(errs...)
}

// Follow reads what the other workers sharing the directory record, every
// interval until ctx ends: their events go into the ring buffer and to fn
// (stats), so every worker shows all decisions. Logs that appear later,
// from a worker that starts after this one, are read from the beginning.
func (l *Log) Follow(ctx context.Context, every time.Duration, fn func(*Event)) {
	if l.stream != nil {
		t := time.NewTicker(every)
		defer t.Stop()
		for {
			l.followStream(fn)
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			}
		}
	}
	if !l.ownFile() {
		return
	}
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		l.followOnce(fn)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func (l *Log) followOnce(fn func(*Event)) {
	l.peerMu.Lock()
	defer l.peerMu.Unlock()
	for _, path := range l.peerFiles() {
		if _, ok := l.peers[path]; ok {
			continue
		}
		if t, err := openTail(path); err == nil {
			l.peers[path] = t
		}
	}
	read := func(t *tail) {
		for {
			ev, err := t.event(time.Time{})
			if ev == nil || err != nil {
				return
			}
			l.keep(*ev)
			if fn != nil {
				fn(ev)
			}
		}
	}
	for path, t := range l.peers {
		// Check for rotation first: what the old file got before the
		// rename is read completely below, then the new file.
		rotated := t.rotated()
		read(t)
		if !rotated {
			continue
		}
		t.close()
		delete(l.peers, path)
		if nt, err := openTail(path); err == nil {
			l.peers[path] = nt
			read(nt)
		}
	}
}

// Node is a worker that shares the event log directory.
type Node struct {
	Name string `json:"name"` // "" for a worker without cluster.node
	Self bool   `json:"self,omitempty"`
	// Up is whether the worker is running; nil if that cannot be told.
	Up *bool `json:"up,omitempty"`
	// LastEvent is when its log was last written; with cluster.redis, its
	// last heartbeat.
	LastEvent time.Time `json:"last_event,omitzero"`
	// Version and Started are what its heartbeat says (cluster.redis): the
	// tempeh it runs, empty for one older than the field, and since when.
	Version string    `json:"version,omitempty"`
	Started time.Time `json:"started,omitzero"`
	// Routing is a hash of the routes and backends it runs with, from its
	// heartbeat (cluster.redis); empty where that is not known.
	Routing string `json:"routing,omitempty"`
}

// Nodes lists this worker and the others whose log was written within the
// last day or that are running now.
func (l *Log) Nodes() []Node {
	if l.cluster != nil {
		return l.streamNodes()
	}
	up := true
	out := []Node{{Name: l.opt.Node, Self: true, Up: &up}}
	if l.opt.Path == "" || l.opt.Path == "-" {
		return out
	}
	if st, err := os.Stat(l.file); err == nil {
		out[0].LastEvent = st.ModTime().UTC()
	}
	base := filepath.Base(l.opt.Path)
	ext := filepath.Ext(base)
	stem := strings.TrimSuffix(base, ext)
	for _, path := range l.peerFiles() {
		st, err := os.Stat(path)
		if err != nil {
			continue
		}
		n := Node{LastEvent: st.ModTime().UTC()}
		if name := filepath.Base(path); name != base {
			n.Name = strings.TrimSuffix(strings.TrimPrefix(name, stem+"."), ext)
		}
		if held, ok := flock.Held(lockPath(path)); ok {
			n.Up = &held
		}
		if (n.Up != nil && *n.Up) || time.Since(n.LastEvent) < 24*time.Hour {
			out = append(out, n)
		}
	}
	return out
}
