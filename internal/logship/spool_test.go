package logship

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// A record comes back from the spool as it went in.
func TestSpoolRecordRoundTrip(t *testing.T) {
	ev := blockedEvent("/.env")
	in := eventRecord(ev, true, true) // the whole event too (include_event)
	in.Fields = append(in.Fields, Field{"none", nil}, Field{"ratio", 0.25}, Field{"nested", json.RawMessage(`{"a":[1,2]}`)})
	line := in.appendJSON(nil)
	out, err := decodeRecord(append(line, '\n'))
	if err != nil {
		t.Fatal(err)
	}
	if !out.Time.Equal(in.Time) || out.Stream != in.Stream || out.Level != in.Level || out.Message != in.Message || out.Full == "" || out.Full != in.Full {
		t.Fatalf("%+v\n%+v", in, out)
	}
	if got := out.appendJSON(nil); !bytes.Equal(got, line) {
		t.Fatalf("\n%s\n%s", line, got)
	}
	for _, f := range out.Fields {
		switch f.Key {
		case "headers":
			if _, ok := f.Value.(map[string]string); !ok {
				t.Errorf("headers: %T", f.Value)
			}
		case "rules":
			if _, ok := f.Value.([]string); !ok {
				t.Errorf("rules: %T", f.Value)
			}
		case "score":
			if _, ok := f.Value.(int64); !ok {
				t.Errorf("score: %T", f.Value)
			}
		}
	}
	for _, bad := range []string{"", "[]", `{"time":"x"}`, `{"stream":"app"}`, "{"} {
		if _, err := decodeRecord([]byte(bad)); err == nil {
			t.Errorf("%q was read", bad)
		}
	}
}

// collector is an HTTP log destination that can be down.
type collector struct {
	mu   sync.Mutex
	msgs []string
	down atomic.Int32 // 0 up, else the status it answers
}

func (c *collector) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if code := c.down.Load(); code != 0 {
		http.Error(w, "down", int(code))
		return
	}
	b, _ := io.ReadAll(r.Body)
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, l := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		var m struct{ Msg string }
		json.Unmarshal([]byte(l), &m)
		c.msgs = append(c.msgs, m.Msg)
	}
}

func (c *collector) got() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]string(nil), c.msgs...)
}

func (c *collector) waitFor(t *testing.T, n int) []string {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		if g := c.got(); len(g) >= n {
			return g
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("got %d of %d", len(c.got()), n)
	return nil
}

func spoolOutput(url, dir string) Output {
	return Output{Type: "json", URL: url, Streams: []string{StreamApp}, SpoolMB: 4, SpoolDir: dir,
		BatchSize: 10, BatchWait: 10 * time.Millisecond}
}

func logN(s *Shipper, from, to int) {
	log := slog.New(s.Handler(slog.NewTextHandler(io.Discard, nil)))
	for i := from; i < to; i++ {
		log.Info(fmt.Sprintf("m%03d", i))
	}
}

func wantInOrder(t *testing.T, got []string, n int) {
	t.Helper()
	seen := map[string]bool{}
	last := -1
	for _, m := range got {
		var i int
		if _, err := fmt.Sscanf(m, "m%d", &i); err != nil {
			t.Fatalf("unexpected %q", m)
		}
		if !seen[m] && i < last {
			t.Fatalf("%s after m%03d: %v", m, last, got)
		}
		seen[m] = true
		last = max(last, i)
	}
	for i := range n {
		if !seen[fmt.Sprintf("m%03d", i)] {
			t.Fatalf("m%03d is missing: %v", i, got)
		}
	}
}

// A destination that is down for a while gets everything once it is back,
// in order; nothing counts as failed.
func TestSpoolOutlastsAnOutage(t *testing.T) {
	c := &collector{}
	c.down.Store(http.StatusServiceUnavailable)
	srv := httptest.NewServer(c)
	defer srv.Close()
	s := newShipper(t, spoolOutput(srv.URL, t.TempDir()))
	defer closeShipper(s)
	logN(s, 0, 100)
	deadline := time.Now().Add(10 * time.Second) // three tries take 3 s
	for time.Now().Before(deadline) && s.Status()[0].State != "down" {
		time.Sleep(20 * time.Millisecond)
	}
	st := s.Status()[0]
	if st.State != "down" || st.Spooled != 100 || st.Failed != 0 || st.SpoolBytes == 0 {
		t.Fatalf("while down: %+v", st)
	}
	c.down.Store(0)
	wantInOrder(t, c.waitFor(t, 100), 100)
	time.Sleep(100 * time.Millisecond)
	if st := s.Status()[0]; st.State != "up" || st.Spooled != 0 || st.Failed != 0 || st.Sent < 100 {
		t.Fatalf("after: %+v", st)
	}
}

// What was not delivered at shutdown is sent after the next start.
func TestSpoolOutlastsARestart(t *testing.T) {
	c := &collector{}
	c.down.Store(http.StatusBadGateway)
	srv := httptest.NewServer(c)
	defer srv.Close()
	dir := t.TempDir()
	s := newShipper(t, spoolOutput(srv.URL, dir))
	logN(s, 0, 50)
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	s.Close(ctx)
	cancel()

	c.down.Store(0)
	s = newShipper(t, spoolOutput(srv.URL, dir))
	defer closeShipper(s)
	logN(s, 50, 60)
	wantInOrder(t, c.waitFor(t, 60), 60)
}

// A refused batch is given up, not sent again forever.
func TestSpoolGivesUpRefused(t *testing.T) {
	c := &collector{}
	c.down.Store(http.StatusBadRequest)
	srv := httptest.NewServer(c)
	defer srv.Close()
	s := newShipper(t, spoolOutput(srv.URL, t.TempDir()))
	defer closeShipper(s)
	logN(s, 0, 5)
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) && s.Status()[0].Failed < 5 {
		time.Sleep(20 * time.Millisecond)
	}
	if st := s.Status()[0]; st.Failed != 5 || st.Spooled != 0 {
		t.Fatalf("%+v", st)
	}
}

// A full spool drops its oldest records, and only those.
func TestSpoolFullDropsOldest(t *testing.T) {
	dir := t.TempDir()
	sp, err := openSpool(dir, 256<<10)
	if err != nil {
		t.Fatal(err)
	}
	line := []byte(strings.Repeat("x", 1023) + "\n")
	var dropped uint64
	for range 1000 { // ~1 MB into 256 KB
		d, err := sp.append(line, 1)
		if err != nil {
			t.Fatal(err)
		}
		dropped += d
	}
	n, size := sp.pending()
	if dropped == 0 || n+dropped != 1000 || size > 256<<10 {
		t.Fatalf("dropped %d, kept %d in %d bytes", dropped, n, size)
	}
	if sp.done.seq != dropped || sp.read.seq != dropped {
		t.Fatalf("done %+v read %+v after dropping %d", sp.done, sp.read, dropped)
	}
	files, _ := filepath.Glob(filepath.Join(dir, "*.log"))
	if len(files) > 5 {
		t.Errorf("%d segments", len(files))
	}
	sp.close()
}

// Reading, acknowledging and rewinding across segments, and back after a
// restart where the acknowledged position was saved.
func TestSpoolReadAckRewind(t *testing.T) {
	dir := t.TempDir()
	sp, err := openSpool(dir, 1<<20) // segments of 128 KB
	if err != nil {
		t.Fatal(err)
	}
	rec := func(i int) []byte {
		r := &Record{Time: t0, Stream: StreamApp, Level: slog.LevelInfo, Message: fmt.Sprintf("m%03d", i),
			Fields: []Field{{"pad", strings.Repeat("p", 2000)}}}
		return append(r.appendJSON(nil), '\n')
	}
	for i := range 200 { // ~400 KB: several segments
		if _, err := sp.append(rec(i), 1); err != nil {
			t.Fatal(err)
		}
	}
	take := func(n int) (msgs []string) {
		for range n {
			r, ok := sp.take()
			if !ok {
				t.Fatalf("nothing after %v", msgs)
			}
			msgs = append(msgs, r.Message)
		}
		return msgs
	}
	if m := take(70); m[0] != "m000" || m[69] != "m069" {
		t.Fatal(m)
	}
	sp.ack(60)
	sp.rewind()
	if m := take(1); m[0] != "m060" {
		t.Fatalf("after rewind %v", m)
	}
	sp.ack(1)
	if n, _ := sp.pending(); n != 139 {
		t.Fatalf("pending %d", n)
	}
	if err := sp.close(); err != nil {
		t.Fatal(err)
	}
	// A crash cut the last line short.
	files, _ := filepath.Glob(filepath.Join(dir, "*.log"))
	f, _ := os.OpenFile(files[len(files)-1], os.O_APPEND|os.O_WRONLY, 0)
	f.WriteString(`{"time":"2026-`)
	f.Close()

	sp, err = openSpool(dir, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	defer sp.close()
	if m := take(139); m[0] != "m061" || m[138] != "m199" {
		t.Fatalf("after restart %v ... %v", m[0], m[138])
	}
	if _, ok := sp.take(); ok {
		t.Fatal("more than was written")
	}
	sp.append(rec(200), 1)
	if m := take(1); m[0] != "m200" {
		t.Fatal(m)
	}
}

// Over TCP, records logged while the destination was down arrive once it
// listens again.
func TestSpoolStreamReconnect(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	s := newShipper(t, Output{Type: "json", URL: "tcp://" + addr, Streams: []string{StreamApp}, SpoolMB: 1, SpoolDir: t.TempDir()})
	defer closeShipper(s)
	logN(s, 0, 30)
	time.Sleep(200 * time.Millisecond)
	ln, err = net.Listen("tcp", addr)
	if err != nil {
		t.Skip("port reuse not possible here:", err)
	}
	defer ln.Close()
	lines := make(chan string, 100)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				sc := bufio.NewScanner(c)
				for sc.Scan() {
					var m struct{ Msg string }
					json.Unmarshal(sc.Bytes(), &m)
					lines <- m.Msg
				}
			}()
		}
	}()
	var got []string
	deadline := time.After(20 * time.Second)
	for len(got) < 30 {
		select {
		case l := <-lines:
			got = append(got, l)
		case <-deadline:
			t.Fatalf("got %v", got)
		}
	}
	wantInOrder(t, got, 30)
}

func TestSpoolNeedsADirectory(t *testing.T) {
	outs := []Output{{Type: "json", URL: "tcp://127.0.0.1:1", SpoolMB: 1}}
	if err := Prepare(outs); err != nil {
		t.Fatal(err)
	}
	if _, err := New(outs, slog.NewTextHandler(io.Discard, nil)); err == nil || !strings.Contains(err.Error(), "spool_dir") {
		t.Fatal(err)
	}
	if err := Prepare([]Output{{Type: "json", URL: "tcp://127.0.0.1:1", SpoolMB: -1}}); err == nil {
		t.Fatal("negative spool_mb accepted")
	}
}
