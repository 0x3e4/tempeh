package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/0x3e4/tempeh/internal/api"
	"github.com/0x3e4/tempeh/internal/cluster"
	"github.com/0x3e4/tempeh/internal/confedit"
)

type fakeStream struct {
	mu      sync.Mutex
	entries []cluster.StreamEntry
}

func (f *fakeStream) add(instance string, ops []api.ConfigOp) {
	b, _ := json.Marshal(ops)
	f.mu.Lock()
	defer f.mu.Unlock()
	node, _, _ := strings.Cut(instance, "/")
	f.entries = append(f.entries, cluster.StreamEntry{ID: fmt.Sprintf("%d-0", len(f.entries)+1), Node: node, Instance: instance, Data: b})
}

func (f *fakeStream) Add(b []byte) {}

func seq(id string) int {
	n, _ := strconv.Atoi(strings.TrimSuffix(strings.TrimPrefix(id, "("), "-0"))
	return n
}

func (f *fakeStream) Range(_ context.Context, start string, n int) ([]cluster.StreamEntry, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []cluster.StreamEntry
	for _, e := range f.entries {
		if seq(e.ID) > seq(start) && len(out) < n {
			out = append(out, e)
		}
	}
	return out, nil
}

func (f *fakeStream) Back(_ context.Context, fn func(cluster.StreamEntry) bool) error {
	f.mu.Lock()
	es := append([]cluster.StreamEntry(nil), f.entries...)
	f.mu.Unlock()
	for i := len(es) - 1; i >= 0; i-- {
		if !fn(es[i]) {
			return nil
		}
	}
	return nil
}

// The changes of workers on other hosts are made here in order, this
// worker's own are not, a restart goes on where it read to, and the first
// start reads what the stream holds, from the oldest.
func TestFollowConfig(t *testing.T) {
	w := &confedit.Writer{History: t.TempDir()}
	s := &fakeStream{}
	s.add("a/1111", []api.ConfigOp{{Set: []string{"x"}, Value: "before this worker"}})
	var mu sync.Mutex
	var got []string
	apply := func(from string, ops []api.ConfigOp) error {
		mu.Lock()
		defer mu.Unlock()
		got = append(got, from+":"+fmt.Sprint(ops[0].Value))
		return nil
	}
	run := func(add func()) {
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() {
			followConfig(ctx, s, "b/2222", w, apply, 10*time.Millisecond, slog.New(slog.NewTextHandler(io.Discard, nil)))
			close(done)
		}()
		time.Sleep(50 * time.Millisecond)
		add()
		time.Sleep(80 * time.Millisecond)
		cancel()
		<-done
	}
	run(func() {
		s.add("a/1111", []api.ConfigOp{{Value: 1}})
		s.add("b/2222", []api.ConfigOp{{Value: "its own"}})
		s.add("c/3333", []api.ConfigOp{{Value: 2}})
	})
	mu.Lock()
	if strings.Join(got, " ") != "a:before this worker a:1 c:2" {
		t.Fatalf("made %v", got)
	}
	got = nil
	mu.Unlock()
	// While it was down.
	s.add("a/1111", []api.ConfigOp{{Value: 3}})
	run(func() {})
	mu.Lock()
	defer mu.Unlock()
	if strings.Join(got, " ") != "a:3" {
		t.Errorf("after a restart: %v", got)
	}
}
