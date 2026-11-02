package state

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestBotsKeptAndChecked(t *testing.T) {
	file := filepath.Join(t.TempDir(), "bots.json")
	b, err := NewBots(file)
	if err != nil {
		t.Fatal(err)
	}
	if err := b.Set(BotRule{Category: "ai_crawler", Action: BotBlock, By: "alice", Added: time.Now()}); err != nil {
		t.Fatal(err)
	}
	again, err := NewBots(file)
	if err != nil {
		t.Fatal(err)
	}
	if r := again.Snapshot()["ai_crawler"]; r.Action != BotBlock || r.By != "alice" {
		t.Fatalf("not kept: %+v", again.List())
	}
	// What a file says that no rule can be is dropped.
	os.WriteFile(file, []byte(`{"seo": {"category": "seo", "action": "maybe"}, "tool": {"category": "scanner", "action": "block"}}`), 0o600)
	if odd, err := NewBots(file); err != nil || len(odd.List()) != 0 {
		t.Fatalf("%v %+v", err, odd.List())
	}
	if found, _ := b.Remove("ai_crawler"); !found || len(b.List()) != 0 {
		t.Fatal("not removed")
	}
	var none *Bots
	if none.Snapshot() != nil {
		t.Fatal("a nil store has rules")
	}
}
