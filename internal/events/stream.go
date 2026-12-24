package events

import (
	"context"
	"encoding/json"
	"log/slog"
	"time"

	"github.com/0x3e4/tempeh/internal/cluster"
)

// ShareVia carries the decisions through the cluster's stream instead of
// the other workers' files: this worker adds what it writes to its own log,
// and reads the others' from the stream. Call it before Restore.
func (l *Log) ShareVia(c *cluster.Cluster) {
	l.cluster, l.stream = c, c.Events()
}

// fromStream reports whether an entry is one to read: another worker's,
// or one this worker's name recorded before this process started and its
// own log doesn't have (it keeps none, or started on an empty disk).
func (l *Log) fromStream(e *cluster.StreamEntry) bool {
	switch {
	case e.Instance == l.cluster.Instance():
		return false // recorded here
	case e.Node != l.opt.Node:
		return true
	}
	return !l.ownFile() || l.fresh
}

// ownFile reports whether this worker writes a log file.
func (l *Log) ownFile() bool { return l.opt.Path != "" && l.opt.Path != "-" }

// streamPager reads the stream from start on, a page at a time.
type streamPager struct {
	l     *Log
	start string
	page  []cluster.StreamEntry
	last  string // id of the last entry read
	done  bool
}

const streamPage = 1000

// next returns the next event to read, nil at the end.
func (p *streamPager) next(ctx context.Context) (*Event, error) {
	for {
		for len(p.page) > 0 {
			e := p.page[0]
			p.page = p.page[1:]
			p.last = e.ID
			if !p.l.fromStream(&e) {
				continue
			}
			var ev Event
			if json.Unmarshal(e.Data, &ev) == nil {
				return &ev, nil
			}
		}
		if p.done {
			return nil, nil
		}
		start := p.start
		if p.last != "" {
			start = cluster.After(p.last)
		}
		page, err := p.l.stream.Range(ctx, start, streamPage)
		if err != nil {
			return nil, err
		}
		p.page, p.done = page, len(page) < streamPage
	}
}

// position is where reading goes on after the pager: after the last entry
// it read, or from where it started.
func (p *streamPager) position() string {
	if p.last != "" {
		return cluster.After(p.last)
	}
	return p.start
}

// followStream reads what the other workers added since the last call.
func (l *Log) followStream(fn func(*Event)) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	l.peerMu.Lock()
	defer l.peerMu.Unlock()
	if l.streamPos == "" {
		l.streamPos = cluster.From(time.Now())
	}
	p := &streamPager{l: l, start: l.streamPos}
	for {
		ev, err := p.next(ctx)
		// Said once, not at every try: the others' decisions are missing here
		// until it works again.
		if err != nil && !l.streamFailed {
			slog.Warn("the other workers' decisions cannot be read from redis; they are missing here until it works again", "err", err)
		}
		l.streamFailed = err != nil
		if ev == nil || err != nil {
			break
		}
		l.keep(*ev)
		if fn != nil {
			fn(ev)
		}
	}
	l.streamPos = p.position()
}

// streamNodes lists the workers from their heartbeats.
func (l *Log) streamNodes() []Node {
	up := true
	out := []Node{{Name: l.opt.Node, Self: true, Up: &up}}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	ws, err := l.cluster.Workers(ctx)
	if err != nil {
		return out
	}
	for _, w := range ws {
		if w.Node == l.opt.Node {
			continue
		}
		alive := time.Since(w.Beat) < l.cluster.Alive()
		n := Node{Name: w.Node, Up: &alive, LastEvent: w.Beat.UTC(), Version: w.Version, Started: w.Started.UTC(), Routing: w.Routing}
		out = append(out, n)
	}
	return out
}
