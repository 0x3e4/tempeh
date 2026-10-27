package events

import (
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/0x3e4/tempeh/internal/engine"
)

func ids(evs []Event) string {
	var out []string
	for _, e := range evs {
		out = append(out, e.Request.ID)
	}
	return strings.Join(out, ",")
}

// waitWritten waits until the writer has put id into file.
func waitWritten(t *testing.T, file, id string) {
	t.Helper()
	for i := 0; i < 200; i++ {
		data, _ := os.ReadFile(file)
		if strings.Contains(string(data), `"id":"`+id+`"`) {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("%s never reached %s", id, file)
}

func TestWorkers(t *testing.T) {
	claimWait = 200 * time.Millisecond
	dir := t.TempDir()
	path := filepath.Join(dir, "events.jsonl")
	now := time.Now().UTC()
	at := func(id string, age time.Duration) Event {
		return Event{Request: engine.Request{ID: id, Time: now.Add(-age)}}
	}
	// A log from before the workers had names.
	os.WriteFile(path, []byte(`{"request":{"id":"legacy","time":"`+now.Add(-2*time.Hour).Format(time.RFC3339Nano)+`"}}`+"\n"), 0o640)

	a, err := Open(Options{Path: path, Ring: 100, Node: "a"})
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	b, err := Open(Options{Path: path, Ring: 100, Node: "b"})
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	if a.file != filepath.Join(dir, "events.a.jsonl") {
		t.Fatalf("worker a writes %s", a.file)
	}
	if runtime.GOOS != "windows" {
		if _, err := Open(Options{Path: path, Ring: 10, Node: "a"}); err == nil || !strings.Contains(err.Error(), "cluster.node") {
			t.Errorf("a second worker a was allowed: %v", err)
		}
	}

	a.Record(at("a1", 3*time.Minute))
	b.Record(at("b1", 2*time.Minute))
	a.Record(at("a2", time.Minute))
	waitWritten(t, a.file, "a2")
	waitWritten(t, b.file, "b1")
	if got, _ := a.Get("a1"); got.Node != "a" {
		t.Errorf("event node %q", got.Node)
	}

	// A worker starting later restores everyone's decisions, in time order.
	c, err := Open(Options{Path: path, Ring: 100, Node: "c"})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	var seen []string
	if n, err := c.Restore(now.Add(-24*time.Hour), func(e *Event) { seen = append(seen, e.Request.ID) }); n != 4 || err != nil {
		t.Fatalf("restored %d: %v", n, err)
	}
	if got := strings.Join(seen, ","); got != "legacy,a1,b1,a2" {
		t.Errorf("restore order %s", got)
	}

	// ... and follows what the others decide from then on.
	b.Record(at("b2", 0))
	waitWritten(t, b.file, "b2")
	seen = nil
	c.followOnce(func(e *Event) { seen = append(seen, e.Request.ID) })
	if got := strings.Join(seen, ","); got != "b2" {
		t.Errorf("followed %q, want b2", got)
	}
	if got := ids(c.Recent(2, nil)); got != "b2,a2" {
		t.Errorf("ring %s", got)
	}

	// A worker that appears later is read from its first line; a line
	// still being written waits for its end; a rotation loses nothing.
	d := filepath.Join(dir, "events.d.jsonl")
	line := func(id string) string {
		return `{"request":{"id":"` + id + `","time":"` + now.Format(time.RFC3339Nano) + `"}}` + "\n"
	}
	os.WriteFile(d, []byte(line("d1")+line("d2")[:10]), 0o640)
	seen = nil
	c.followOnce(func(e *Event) { seen = append(seen, e.Request.ID) })
	f, _ := os.OpenFile(d, os.O_APPEND|os.O_WRONLY, 0)
	f.WriteString(line("d2")[10:] + line("d3"))
	f.Close()
	os.Rename(d, d+".1")
	os.WriteFile(d, []byte(line("d4")), 0o640)
	c.followOnce(func(e *Event) { seen = append(seen, e.Request.ID) })
	if got := strings.Join(seen, ","); got != "d1,d2,d3,d4" {
		t.Errorf("followed %q, want d1,d2,d3,d4", got)
	}

	var names []string
	for _, n := range c.Nodes() {
		names = append(names, n.Name)
		if runtime.GOOS == "windows" {
			continue
		}
		switch n.Name {
		case "a", "b", "c":
			if n.Up == nil || !*n.Up {
				t.Errorf("worker %s not up", n.Name)
			}
		case "d", "":
			if n.Up != nil && *n.Up {
				t.Errorf("worker %q without a lock is up", n.Name)
			}
		}
	}
	slices.Sort(names)
	if got := strings.Join(names, ","); got != ",a,b,c,d" {
		t.Errorf("nodes %q", got)
	}
}
