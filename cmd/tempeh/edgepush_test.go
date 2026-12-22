package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/0x3e4/tempeh/internal/cluster"
	"github.com/0x3e4/tempeh/internal/config"
	"github.com/0x3e4/tempeh/internal/edgepush"
	"github.com/0x3e4/tempeh/internal/redis"
)

func checkEdgeShared(t *testing.T, a, b edgepush.Shared) {
	t.Helper()
	ctx := context.Background()
	if data, err := a.Load(ctx); err != nil || len(data) != 0 {
		t.Fatalf("before any look: %q, %v", data, err)
	}
	if err := a.Save(ctx, []byte(`{"list":"x"}`)); err != nil {
		t.Fatal(err)
	}
	if data, err := b.Load(ctx); err != nil || string(data) != `{"list":"x"}` {
		t.Fatalf("the other worker: %q, %v", data, err)
	}
	unlock, err := a.Lock(0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.Lock(0); !errors.Is(err, edgepush.ErrBusy) {
		t.Fatalf("both at once: %v", err)
	}
	unlock()
	if unlock, err = b.Lock(time.Second); err != nil {
		t.Fatal(err)
	}
	unlock()
}

func TestEdgeSharedFiles(t *testing.T) {
	cfg := &config.Config{}
	if s := newEdgeShared(cfg, nil); s != nil {
		t.Fatal("nothing to share, and shared")
	}
	cfg.State.BansFile = filepath.Join(t.TempDir(), "bans.json")
	checkEdgeShared(t, newEdgeShared(cfg, nil), newEdgeShared(cfg, nil))
}

func TestEdgeSharedRedis(t *testing.T) {
	addr := os.Getenv("TEMPEH_TEST_REDIS")
	if addr == "" {
		t.Skip("TEMPEH_TEST_REDIS is not set (redis://host:6379)")
	}
	b := make([]byte, 4)
	rand.Read(b)
	var both []edgepush.Shared
	for _, n := range []string{"a", "b"} {
		cl, err := cluster.New(cluster.Options{Redis: redis.Options{URL: addr}, Prefix: "test-" + hex.EncodeToString(b), Node: n, Sync: 200 * time.Millisecond, Version: "test"}, nil)
		if err != nil || !cl.Up() {
			t.Fatal("redis is down", err)
		}
		both = append(both, newEdgeShared(&config.Config{}, cl))
	}
	checkEdgeShared(t, both[0], both[1])
}

// An address of the list's stays out of the log for as long as tempeh runs
// with pseudonyms, whatever a reload says.
func TestEdgeOptions(t *testing.T) {
	keep, pseudonyms := config.Default(), config.Default()
	keep.EdgePush.Mode = edgepush.ModeDryRun
	pseudonyms.Privacy.Addresses = "pseudonymize"
	if o := edgeOptions(keep, pseudonyms); !o.NoAddress || !o.On() {
		t.Errorf("%+v", o)
	}
	if o := edgeOptions(pseudonyms, keep); o.NoAddress || o.On() {
		t.Errorf("%+v", o)
	}
}

func TestLogEdgePush(t *testing.T) {
	var out bytes.Buffer
	log := slog.New(slog.NewTextHandler(&out, nil))
	off, on := &config.Config{}, &config.Config{}
	on.EdgePush.Mode = edgepush.ModeDryRun
	on.EdgePush.Cloudflare.Token = "s3cret"
	for i, c := range []struct {
		was, now *config.Config
		want     string
	}{{nil, off, ""}, {off, off, ""}, {nil, on, "does not name cloudflare"}, {on, on, ""}, {off, on, "mode=dry_run"}, {on, off, "is off"}} {
		out.Reset()
		logEdgePush(log, c.was, c.now)
		if s := out.String(); !strings.Contains(s, c.want) || (c.want == "") != (s == "") || strings.Contains(s, "s3cret") {
			t.Errorf("%d: %q, want %q", i, s, c.want)
		}
	}
}

// edge-push only asks how it stands; with sync, the list is read first.
func TestCtlEdgePush(t *testing.T) {
	var asked []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked = append(asked, r.Method+" "+r.URL.Path)
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"mode":"dry_run","provider":"cloudflare","total":1,"held":{"short":1},"entries":[{"prefix":"8.8.8.8/32","ban":"ab","source":"manual"}],"held_bans":[{"value":"8.8.4.4","ban":"cd","why":"short"}]}`)
	}))
	defer srv.Close()
	for want, args := range map[string][]string{"GET /v1/edge-push": nil, "POST /v1/edge-push/sync": {"sync"}} {
		said, err := os.Create(filepath.Join(t.TempDir(), "said"))
		if err != nil {
			t.Fatal(err)
		}
		asked = nil
		out := os.Stdout
		os.Stdout = said
		err = (&ctl{base: srv.URL}).edgePush(args)
		os.Stdout = out
		said.Close()
		b, _ := os.ReadFile(said.Name())
		if s := string(b); err != nil || !slices.Equal(asked, []string{want}) || !strings.Contains(s, "8.8.8.8/32") || !strings.Contains(s, heldWhy["short"]) {
			t.Errorf("%q asked %q, %v:\n%s", args, asked, err, s)
		}
	}
	if err := (&ctl{base: srv.URL}).edgePush([]string{"now"}); err == nil {
		t.Error("an unknown argument is taken")
	}
}

func TestEdgePushLine(t *testing.T) {
	for _, why := range edgepush.Whys {
		if heldWhy[why] == "" {
			t.Errorf("%s is not said in words", why)
		}
	}
	rep := &edgepush.Report{Mode: "dry_run", Provider: "cloudflare", Total: 3, Held: map[string]int{"short": 2, "wide": 1}}
	for want, look := range map[string]*edgepush.Check{
		"edge push: dry_run, cloudflare: 3 bans for its list, 3 held back; the list was not looked at yet": nil,
		"the list tempeh_blocks holds 2 of tempeh's, looked at ":                                           {List: "tempeh_blocks", Entries: 2, Checked: time.Now()},
		"the list cannot be used: no such list, looked at ":                                                {Error: "no such list", Checked: time.Now()},
	} {
		if rep.Look = look; !strings.Contains(edgePushLine(rep), want) {
			t.Errorf("%q, want %q", edgePushLine(rep), want)
		}
	}
	if s := edgePushLine(&edgepush.Report{Mode: "off"}); !strings.Contains(s, "off") {
		t.Error(s)
	}
}
