package edge

import (
	"bytes"
	"hash/maphash"
	"io"
	"net/http"
	"net/netip"
	"sync"

	"github.com/0x3e4/tempeh/internal/state"
)

// inflight counts concurrent requests per client so one client cannot hold
// an unbounded number of upstream connections.
type inflight struct {
	max    int
	seed   maphash.Seed
	shards [64]struct {
		mu sync.Mutex
		m  map[netip.Addr]int
	}
}

func newInflight(max int) *inflight {
	l := &inflight{max: max, seed: maphash.MakeSeed()}
	for i := range l.shards {
		l.shards[i].m = make(map[netip.Addr]int)
	}
	return l
}

func (l *inflight) shard(k netip.Addr) *struct {
	mu sync.Mutex
	m  map[netip.Addr]int
} {
	b := k.As16()
	return &l.shards[maphash.Bytes(l.seed, b[:])%uint64(len(l.shards))]
}

// acquire reserves a slot for the client; false means it is at the limit.
// Every successful acquire must be paired with release.
func (l *inflight) acquire(a netip.Addr) bool {
	if l.max <= 0 || !a.IsValid() {
		return true
	}
	k := state.Key(a)
	s := l.shard(k)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.m[k] >= l.max {
		return false
	}
	s.m[k]++
	return true
}

func (l *inflight) release(a netip.Addr) {
	if l.max <= 0 || !a.IsValid() {
		return
	}
	k := state.Key(a)
	s := l.shard(k)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.m[k] <= 1 {
		delete(s.m, k) // keeps the map as small as the set of active clients
	} else {
		s.m[k]--
	}
}

// bufferBody reads request bodies up to max bytes completely before the
// request is forwarded, so a client trickling its body only costs a
// goroutine here, never an upstream connection. Larger bodies are streamed
// (bounded by the server's ReadTimeout). It reports false after answering
// the client itself, when the body could not be read.
func bufferBody(w http.ResponseWriter, r *http.Request, max int64) bool {
	if max <= 0 || r.Body == nil || r.Body == http.NoBody || r.ContentLength > max {
		return true
	}
	data, err := io.ReadAll(io.LimitReader(r.Body, max+1))
	if err != nil {
		// Read deadline (ReadTimeout) or client went away.
		w.Header().Set("Connection", "close")
		http.Error(w, "request body not received in time", http.StatusRequestTimeout)
		return false
	}
	if int64(len(data)) > max {
		// Chunked body larger than the buffer: send what we have, stream the rest.
		r.Body = struct {
			io.Reader
			io.Closer
		}{io.MultiReader(bytes.NewReader(data), r.Body), r.Body}
		return true
	}
	r.Body = io.NopCloser(bytes.NewReader(data))
	r.ContentLength = int64(len(data))
	r.TransferEncoding = nil
	return true
}
