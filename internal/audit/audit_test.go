package audit

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/0x3e4/tempeh/internal/logship"
)

// A record as each writer sends it: who acted, its kind and its outcome
// come out right.
func TestClassify(t *testing.T) {
	audit := []any{logship.StreamKey, logship.StreamAudit}
	for _, c := range []struct {
		name                            string
		level                           slog.Level
		msg                             string
		attrs                           []any
		actor, actorType, kind, outcome string
	}{
		{"dashboard change", slog.LevelInfo, "admin api: POST /api/bans",
			[]any{"action", "POST /api/bans", "status", 201, "remote", "10.0.0.5:4711", "user", "alice", "role", "operator", "value", "203.0.113.7"},
			"alice", ActorUser, KindChange, OutcomeSuccess},
		{"dashboard refused", slog.LevelWarn, "admin api: DELETE /api/hosts/{name}",
			[]any{"action", "DELETE /api/hosts/{name}", "status", 403, "remote", "10.0.0.5:4711", "user", "bob", "role", "viewer"},
			"bob", ActorUser, KindRefused, OutcomeDenied},
		{"token change", slog.LevelInfo, "admin api: PUT /v1/rules/{id}/mode",
			[]any{"action", "PUT /v1/rules/{id}/mode", "status", 200, "remote", "127.0.0.1:1", "token", "admin token", "role", "admin"},
			"admin token", ActorToken, KindChange, OutcomeSuccess},
		{"failed change", slog.LevelWarn, "admin api: POST /v1/bans",
			[]any{"action", "POST /v1/bans", "status", 400, "remote", "127.0.0.1:1", "token", "admin token"},
			"admin token", ActorToken, KindChange, OutcomeFailure},
		{"no token", slog.LevelWarn, "admin api: refused",
			[]any{"action", "POST /v1/bans", "status", 401, "remote", "198.51.100.9:1", "had_token", false},
			"anonymous", ActorAnonymous, KindRefused, OutcomeDenied},
		{"sign-in", slog.LevelInfo, "dashboard sign-in", []any{"remote", "10.0.0.5:1", "user", "alice", "role", "admin"},
			"alice", ActorUser, KindSignIn, OutcomeSuccess},
		{"sign-in failed", slog.LevelWarn, "dashboard sign-in failed", []any{"remote", "10.0.0.5:1", "err", "state mismatch"},
			"anonymous", ActorAnonymous, KindSignIn, OutcomeFailure},
		{"sign-out", slog.LevelInfo, "admin api: POST /auth/logout", []any{"action", "POST /auth/logout", "status", 204, "user", "alice"},
			"alice", ActorUser, KindSignIn, OutcomeSuccess},
		{"repeat offender", slog.LevelInfo, "repeat offender banned", []any{"client", "203.0.113.7", "ban", "abc", "for", "1h0m0s"},
			"tempeh", ActorSystem, KindAutomatic, OutcomeSuccess},
		{"response withheld", slog.LevelWarn, "response withheld", []any{"cookie", "sid", "client", "203.0.113.7"},
			"tempeh", ActorSystem, KindAutomatic, OutcomeSuccess},
		{"reload failed", slog.LevelError, "config reload failed", []any{"trigger", "SIGHUP", "outcome", OutcomeFailure, "err", "bad yaml"},
			"tempeh", ActorSystem, KindAutomatic, OutcomeFailure},
		{"share viewed", slog.LevelInfo, "shared decision viewed", []any{"actor_type", "anonymous", "audit_kind", "view", "share", "abcd"},
			"anonymous", ActorAnonymous, KindView, OutcomeSuccess},
	} {
		var stored []Entry
		h := &handler{next: slog.NewJSONHandler(&bytes.Buffer{}, nil), log: nil}
		r := slog.NewRecord(time.Now(), c.level, c.msg, 0)
		r.Add(append(append([]any{}, audit...), c.attrs...)...)
		stored = append(stored, entryOf(r, h.attrs))
		e := stored[0]
		if e.Actor != c.actor || e.ActorType != c.actorType || e.Kind != c.kind || e.Outcome != c.outcome {
			t.Errorf("%s: %s %s %s %s, want %s %s %s %s", c.name, e.Actor, e.ActorType, e.Kind, e.Outcome, c.actor, c.actorType, c.kind, c.outcome)
		}
		for _, k := range []string{"actor_type", "audit_kind", "outcome", logship.StreamKey} {
			if _, ok := e.Fields[k]; ok {
				t.Errorf("%s: %s left in the fields", c.name, k)
			}
		}
	}
}

// The handler stores audit records whatever the console's level, passes
// them on with who acted, and leaves the others alone.
func TestHandler(t *testing.T) {
	dir := t.TempDir()
	l, err := Open(Options{Path: filepath.Join(dir, "audit.jsonl"), Node: "a"})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	var console bytes.Buffer
	log := slog.New(Handler(slog.NewJSONHandler(&console, &slog.HandlerOptions{Level: slog.LevelWarn}), l)).With("node", "a")
	log.Info("admin api: POST /v1/bans", logship.StreamKey, logship.StreamAudit, "action", "POST /v1/bans", "status", 201,
		"remote", "127.0.0.1:1", "token", "admin token", "kind", "ip", "value", "203.0.113.7", "ttl", time.Hour)
	log.Info("an app line", "x", 1)
	log.Warn("admin api: refused", logship.StreamKey, logship.StreamAudit, "action", "GET /v1/bans", "status", 401, "remote", "198.51.100.1:2")
	log.With(logship.StreamKey, logship.StreamAudit).Info("repeat offender banned", "client", "203.0.113.9")
	log.WithGroup("g").Info("grouped", logship.StreamKey, logship.StreamAudit) // not an audit record: inside a group

	data, err := os.ReadFile(l.Path())
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	if len(lines) != 3 || filepath.Base(l.Path()) != "audit.a.jsonl" {
		t.Fatalf("%s holds %d records:\n%s", l.Path(), len(lines), data)
	}
	var e Entry
	if err := json.Unmarshal([]byte(lines[0]), &e); err != nil {
		t.Fatal(err)
	}
	if e.Node != "a" || e.Action != "POST /v1/bans" || e.Status != 201 || e.Actor != "admin token" || e.Kind != KindChange ||
		e.Fields["kind"] != "ip" || e.Fields["ttl"] != "1h0m0s" || e.ID == "" || e.Remote != "127.0.0.1:1" {
		t.Errorf("the ban: %+v", e)
	}
	if strings.Contains(console.String(), "admin api: POST") || strings.Contains(console.String(), "an app line") {
		t.Errorf("the console got what its level leaves out: %s", console.String())
	}
	if !strings.Contains(console.String(), `"actor":"anonymous","actor_type":"anonymous","audit_kind":"refused","outcome":"denied"`) {
		t.Errorf("the refusal goes on without who it was: %s", console.String())
	}
	if !strings.Contains(lines[2], `"actor":"tempeh","actor_type":"system","outcome":"success"`) {
		t.Errorf("an audit stream from With: %s", lines[2])
	}
}

// Without an audit file the handler still names who acted, for the log
// systems.
func TestHandlerWithoutFile(t *testing.T) {
	var out bytes.Buffer
	log := slog.New(Handler(slog.NewJSONHandler(&out, nil), nil))
	log.Info("admin api: POST /api/bans", logship.StreamKey, logship.StreamAudit, "status", 201, "user", "alice")
	if !strings.Contains(out.String(), `"actor":"alice","actor_type":"user","audit_kind":"change","outcome":"success"`) {
		t.Errorf("%s", out.String())
	}
}

func TestRotateAndLock(t *testing.T) {
	defer func(w time.Duration) { claimWait = w }(claimWait)
	claimWait = 200 * time.Millisecond
	dir := t.TempDir()
	o := Options{Path: filepath.Join(dir, "audit.jsonl"), MaxSizeMB: 1}
	l, err := Open(o)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	if _, err := Open(o); !errors.Is(err, ErrInUse) {
		t.Errorf("a second writer of the file: %v", err)
	}
	big := strings.Repeat("x", 4000)
	for i := range 600 { // about 2.5 MB
		l.Add(Entry{Time: time.Now(), Message: "m", Kind: KindChange, Fields: map[string]any{"i": i, "pad": big}})
	}
	st, err := os.Stat(o.Path)
	if err != nil || st.Size() > 1<<20 {
		t.Fatalf("the file grew past max_size_mb: %v %d", err, st.Size())
	}
	if _, err := os.Stat(o.Path + ".1"); err != nil {
		t.Errorf("no older generation: %v", err)
	}
	if _, err := os.Stat(o.Path + ".1.1"); err == nil {
		t.Errorf("more than one older generation")
	}
	l.Add(Entry{Time: time.Now(), Fields: map[string]any{"huge": strings.Repeat("y", maxLine)}})
	r := &Reader{Opt: o}
	p := r.Read(context.Background(), Query{Limit: 1})
	if len(p.Entries) != 1 || p.Entries[0].Fields["truncated"] != true {
		t.Errorf("a record too long to keep whole: %+v", p.Entries)
	}
}

// writeRecords writes records of a worker straight to its file.
func writeRecords(t *testing.T, path string, es ...Entry) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o640)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	for _, e := range es {
		b, _ := encode(e)
		f.Write(b)
	}
}

// The records of every worker beside this one, newest first, within the
// window, filtered, paged and counted.
func TestRead(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.jsonl")
	now := time.Date(2026, 11, 16, 12, 0, 0, 0, time.UTC)
	at := func(m int) time.Time { return now.Add(time.Duration(m) * time.Minute) }
	writeRecords(t, filepath.Join(dir, "audit.a.jsonl.1"),
		Entry{Time: at(-600), ID: "a0", Actor: "alice", ActorType: ActorUser, Kind: KindChange, Action: "POST /api/bans"})
	writeRecords(t, filepath.Join(dir, "audit.a.jsonl"),
		Entry{Time: at(-30), ID: "a1", Actor: "alice", ActorType: ActorUser, Kind: KindChange, Action: "POST /api/bans", Fields: map[string]any{"value": "203.0.113.7"}},
		Entry{Time: at(-10), ID: "a2", Actor: "anonymous", ActorType: ActorAnonymous, Kind: KindRefused, Action: "GET /v1/bans"},
		Entry{Time: at(-1), ID: "a3", Actor: "tempeh", ActorType: ActorSystem, Kind: KindAutomatic, Message: "repeat offender banned"})
	writeRecords(t, filepath.Join(dir, "audit.b.jsonl"),
		Entry{Time: at(-20), ID: "b1", Actor: "admin token", ActorType: ActorToken, Kind: KindChange, Action: "PUT /v1/rules/{id}/mode"},
		Entry{Time: at(-5), ID: "b2", Actor: "alice", ActorType: ActorUser, Kind: KindSignIn, Message: "dashboard sign-in"})
	os.WriteFile(filepath.Join(dir, "audit.jsonl.lock"), nil, 0o640)        // not a worker's file
	os.WriteFile(filepath.Join(dir, "events.a.jsonl"), []byte("{}"), 0o640) // nor this
	writeRecords(t, filepath.Join(dir, "audit.c.jsonl"))
	os.WriteFile(filepath.Join(dir, "audit.c.jsonl"), []byte("not json\n{\"time\":\"bad\"}\n"), 0o640)

	r := &Reader{Opt: Options{Path: path}}
	ids := func(p Page) string {
		var out []string
		for _, e := range p.Entries {
			out = append(out, e.ID)
		}
		return strings.Join(out, " ")
	}
	ctx := context.Background()
	for _, c := range []struct {
		q     Query
		want  string
		total int
	}{
		{Query{}, "a3 b2 a2 b1 a1 a0", 6},
		{Query{Since: at(-60)}, "a3 b2 a2 b1 a1", 5},
		{Query{Since: at(-60), Until: at(-5)}, "a2 b1 a1", 3},
		{Query{Kind: KindChange}, "b1 a1 a0", 3},
		{Query{Actor: "alice"}, "b2 a1 a0", 3},
		{Query{Action: "POST /api/bans"}, "a1 a0", 2},
		{Query{Text: "203.0.113"}, "a1", 1},
		{Query{Text: "REPEAT OFFENDER"}, "a3", 1},
		{Query{Limit: 2}, "a3 b2", 6},
		{Query{Offset: 2, Limit: 2}, "a2 b1", 6},
		{Query{Offset: 9}, "", 6},
	} {
		p := r.Read(ctx, c.q)
		if ids(p) != c.want || p.Total != c.total || p.Source != "files" {
			t.Errorf("%+v: %q (%d, %s), want %q (%d)", c.q, ids(p), p.Total, p.Source, c.want, c.total)
		}
	}
	p := r.Read(ctx, Query{Since: at(-60), Kind: KindChange})
	if p.Kinds[KindChange] != 2 || p.Kinds[KindRefused] != 1 || p.Kinds[KindSignIn] != 1 || p.Kinds[KindAutomatic] != 1 {
		t.Errorf("the counts per kind: %v", p.Kinds)
	}
	if strings.Join(p.Actors, ",") != "alice,admin token,anonymous,tempeh" || len(p.Actions) != 3 {
		t.Errorf("actors %v, actions %v", p.Actors, p.Actions)
	}

	// The shared stream when there is one; this host's files when it fails.
	r.Shared = func(ctx context.Context, fn func([]byte) bool) error {
		b, _ := encode(Entry{Time: at(-2), ID: "s1", Kind: KindChange})
		fn(bytes.TrimSpace(b))
		return nil
	}
	if p := r.Read(ctx, Query{}); ids(p) != "s1" || p.Source != "cluster" {
		t.Errorf("from the stream: %q %s", ids(p), p.Source)
	}
	r.Shared = func(context.Context, func([]byte) bool) error { return errors.New("redis down") }
	if p := r.Read(ctx, Query{Limit: 1}); ids(p) != "a3" || p.Source != "files" || p.Error != "redis down" {
		t.Errorf("when the stream fails: %q %s %q", ids(p), p.Source, p.Error)
	}
}

// Lines that cross the blocks scanBack reads come back whole, the last
// first.
func TestScanBack(t *testing.T) {
	path := filepath.Join(t.TempDir(), "f")
	var want []string
	var buf bytes.Buffer
	for i := range 3000 {
		line := strings.Repeat(string(rune('a'+i%26)), 1+i%97) + "|" + time.Duration(i).String()
		want = append(want, line)
		buf.WriteString(line + "\n")
	}
	buf.WriteString("no newline at the end")
	want = append(want, "no newline at the end")
	os.WriteFile(path, buf.Bytes(), 0o640)
	var got []string
	if err := scanBack(context.Background(), path, func(l []byte) bool { got = append(got, string(l)); return true }); err != nil {
		t.Fatal(err)
	}
	if len(got) != len(want) {
		t.Fatalf("%d lines, want %d", len(got), len(want))
	}
	for i := range got {
		if got[i] != want[len(want)-1-i] {
			t.Fatalf("line %d: %q, want %q", i, got[i], want[len(want)-1-i])
		}
	}
	n := 0
	scanBack(context.Background(), path, func([]byte) bool { n++; return n < 5 })
	if n != 5 {
		t.Errorf("did not stop: %d", n)
	}
}
