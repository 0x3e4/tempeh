package cluster

import (
	"context"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

// Stream carries the workers' decisions: each worker adds its own, and
// reads the others'. It keeps about the last max entries.
type Stream struct {
	c       *Cluster
	key     string
	max     int
	queue   chan []byte
	dropped atomic.Uint64
}

// StreamEntry is one decision in the stream.
type StreamEntry struct {
	ID       string // the stream's id, for reading on after it
	Node     string
	Instance string // the worker process (Cluster.Instance)
	Data     []byte
}

func newStream(c *Cluster, key string, max int) *Stream {
	if max <= 0 {
		max = 100_000
	}
	return &Stream{c: c, key: key, max: max, queue: make(chan []byte, 8192)}
}

// Add queues data for the stream; when the queue is full (Redis is slow
// or gone) it is dropped and counted.
func (s *Stream) Add(data []byte) {
	select {
	case s.queue <- data:
	default:
		s.dropped.Add(1)
	}
}

// run writes what is queued, in batches.
func (s *Stream) run(ctx context.Context) {
	var cmds [][]any
	flush := func() {
		if len(cmds) == 0 {
			return
		}
		wctx, cancel := context.WithTimeout(ctx, 2*time.Second)
		_, err := s.c.rdb.Pipeline(wctx, cmds)
		cancel()
		if err != nil {
			s.dropped.Add(uint64(len(cmds)))
		}
		cmds = cmds[:0]
	}
	t := time.NewTicker(100 * time.Millisecond)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			// What is queued still goes out, briefly.
		drain:
			for {
				select {
				case data := <-s.queue:
					cmds = append(cmds, s.add(data))
				default:
					break drain
				}
			}
			ctx = context.Background()
			flush()
			return
		case data := <-s.queue:
			cmds = append(cmds, s.add(data))
			if len(cmds) >= batch {
				flush()
			}
		case <-t.C:
			flush()
		}
	}
}

func (s *Stream) add(data []byte) []any {
	return []any{"XADD", s.key, "MAXLEN", "~", s.max, "*", "n", s.c.node, "i", s.c.instance, "e", data}
}

// From is where Range starts: the entries from t on.
func From(t time.Time) string { return strconv.FormatInt(t.UnixMilli(), 10) }

// After is where Range starts: the entries after id.
func After(id string) string { return "(" + id }

// Range returns up to n entries from start on (From or After), oldest
// first.
func (s *Stream) Range(ctx context.Context, start string, n int) ([]StreamEntry, error) {
	v, err := s.c.rdb.Do(ctx, "XRANGE", s.key, start, "+", "COUNT", n)
	if err != nil {
		return nil, err
	}
	var out []StreamEntry
	for _, item := range v.Array() {
		parts := item.Array()
		if len(parts) != 2 {
			continue
		}
		e := StreamEntry{ID: parts[0].String()}
		kv := parts[1].Array()
		for i := 0; i+1 < len(kv); i += 2 {
			switch kv[i].String() {
			case "n":
				e.Node = kv[i+1].String()
			case "i":
				e.Instance = kv[i+1].String()
			case "e":
				e.Data = []byte(kv[i+1].String())
			}
		}
		out = append(out, e)
	}
	return out, nil
}

// Time is when the entry with id was added.
func Time(id string) time.Time {
	ms, _, _ := strings.Cut(id, "-")
	n, _ := strconv.ParseInt(ms, 10, 64)
	return time.UnixMilli(n)
}
