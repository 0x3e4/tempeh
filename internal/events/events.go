// Package events records every decision: in a ring buffer for the admin
// API and as JSON lines on disk for analysis, SIEM ingestion and replay.
package events

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"math/rand/v2"
	"os"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/0x3e4/tempeh/internal/engine"
)

// Event is one request and what tempeh did with it.
type Event struct {
	Request         engine.Request  `json:"request"`
	Decision        engine.Decision `json:"decision"`
	ResponseMatches []engine.Match  `json:"response_matches,omitempty"`
	Ban             string          `json:"ban,omitempty"`
	DurationMS      float64         `json:"duration_ms"`
}

// Options configure the event log.
type Options struct {
	Path          string   `yaml:"path"`           // JSONL file; "-" for stdout, "" to disable
	MaxSizeMB     int      `yaml:"max_size_mb"`    // rotate to <path>.1 beyond this size
	Ring          int      `yaml:"ring"`           // events kept in memory for the API
	SampleAllowed float64  `yaml:"sample_allowed"` // fraction of clean allowed requests written to disk
	Redact        []string `yaml:"redact_headers"` // header values never stored
}

// Log is safe for concurrent use. Disk writes happen on a background
// goroutine so a slow disk never stalls request handling; if the queue is
// full, events are dropped (and counted) rather than blocking.
type Log struct {
	opt    Options
	redact map[string]bool

	mu   sync.Mutex
	ring []Event
	next int
	full bool

	queue   chan []byte
	done    chan struct{}
	Dropped atomic.Uint64
}

// Open creates the log and starts its writer.
func Open(opt Options) (*Log, error) {
	if opt.Ring <= 0 {
		opt.Ring = 10000
	}
	l := &Log{opt: opt, redact: map[string]bool{}, ring: make([]Event, opt.Ring), done: make(chan struct{})}
	for _, h := range opt.Redact {
		l.redact[strings.ToLower(h)] = true
	}
	if opt.Path == "" {
		close(l.done)
		return l, nil
	}
	var w io.Writer = os.Stdout
	var f *os.File
	var size int64
	if opt.Path != "-" {
		var err error
		f, err = os.OpenFile(opt.Path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o640)
		if err != nil {
			return nil, err
		}
		if st, err := f.Stat(); err == nil {
			size = st.Size()
		}
		w = f
	}
	l.queue = make(chan []byte, 8192)
	go l.writer(w, f, size)
	return l, nil
}

func (l *Log) writer(w io.Writer, f *os.File, size int64) {
	defer close(l.done)
	bw := bufio.NewWriterSize(w, 64<<10)
	max := int64(l.opt.MaxSizeMB) << 20
	for line := range l.queue {
		n, _ := bw.Write(line)
		size += int64(n)
		if len(l.queue) == 0 {
			bw.Flush()
		}
		if f != nil && max > 0 && size > max {
			bw.Flush()
			if nf, err := rotate(f, l.opt.Path); err == nil {
				f, size = nf, 0
				bw.Reset(f)
			}
		}
	}
	bw.Flush()
	if f != nil {
		f.Close()
	}
}

func rotate(f *os.File, path string) (*os.File, error) {
	f.Close()
	if err := os.Rename(path, path+".1"); err != nil {
		return nil, err
	}
	return os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o640)
}

// Close flushes pending events.
func (l *Log) Close() {
	if l.queue != nil {
		close(l.queue)
	}
	<-l.done
}

// Record stores an event. Header values listed in Redact are replaced and
// cookies keep only their names.
func (l *Log) Record(ev Event) {
	ev.Request.Headers = l.redacted(ev.Request.Headers)

	l.mu.Lock()
	l.ring[l.next] = ev
	l.next = (l.next + 1) % len(l.ring)
	if l.next == 0 {
		l.full = true
	}
	l.mu.Unlock()

	if l.queue == nil {
		return
	}
	clean := ev.Decision.Action == engine.ActionAllow && ev.Decision.ShadowAction == engine.ActionAllow &&
		len(ev.Decision.Matches) == 0 && len(ev.ResponseMatches) == 0
	if clean && l.opt.SampleAllowed < 1 && rand.Float64() >= l.opt.SampleAllowed {
		return
	}
	line, err := json.Marshal(ev)
	if err != nil {
		return
	}
	select {
	case l.queue <- append(line, '\n'):
	default:
		l.Dropped.Add(1)
	}
}

func (l *Log) redacted(h map[string]string) map[string]string {
	out := make(map[string]string, len(h))
	for k, v := range h {
		switch {
		case k == "cookie":
			out[k] = cookieNames(v)
		case l.redact[k]:
			out[k] = "[redacted]"
		default:
			out[k] = v
		}
	}
	return out
}

func cookieNames(v string) string {
	parts := strings.Split(v, ";")
	for i, p := range parts {
		name, _, _ := strings.Cut(strings.TrimSpace(p), "=")
		parts[i] = name + "=*"
	}
	return strings.Join(parts, "; ")
}

// Recent returns up to n newest events matching filter (nil: all).
func (l *Log) Recent(n int, filter func(*Event) bool) []Event {
	l.mu.Lock()
	defer l.mu.Unlock()
	size := l.next
	if l.full {
		size = len(l.ring)
	}
	var out []Event
	for i := 0; i < size && len(out) < n; i++ {
		idx := (l.next - 1 - i + len(l.ring)) % len(l.ring)
		if filter == nil || filter(&l.ring[idx]) {
			out = append(out, l.ring[idx])
		}
	}
	return out
}

// Get finds an event by request id in the ring buffer.
func (l *Log) Get(id string) (Event, bool) {
	evs := l.Recent(len(l.ring), func(e *Event) bool { return e.Request.ID == id })
	if len(evs) == 0 {
		return Event{}, false
	}
	return evs[0], true
}

// ReadFile streams events from a JSONL file.
func ReadFile(path string, fn func(Event) error) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 16<<20)
	line := 0
	for sc.Scan() {
		line++
		var ev Event
		if err := json.Unmarshal(sc.Bytes(), &ev); err != nil {
			return fmt.Errorf("%s:%d: %w", path, line, err)
		}
		if err := fn(ev); err != nil {
			return err
		}
	}
	return sc.Err()
}
