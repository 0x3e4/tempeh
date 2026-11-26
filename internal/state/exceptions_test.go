package state

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// The exceptions made on the dashboard survive a restart in their file,
// an entry that is not one (broken, past its bounds, under another key) is
// left out, and while a store is pending changes are refused; shared,
// another worker sees them.
func TestExceptionsStore(t *testing.T) {
	file := filepath.Join(t.TempDir(), "rule_exceptions.json")
	x, err := NewExceptions(file)
	if err != nil {
		t.Fatal(err)
	}
	e := RuleException{Rule: "keyword", When: ` req.host_normalized == "git.example.com" `, Note: "our git server", By: "ops", Added: time.Now()}
	if err := x.Add(e); err != nil {
		t.Fatal(err)
	}
	again, _ := NewExceptions(file)
	if l := again.List(); len(l) != 1 || l[0].When != `req.host_normalized == "git.example.com"` || l[0].Note != "our git server" {
		t.Fatalf("after a restart: %+v", l)
	}
	if ok, err := again.Remove("keyword", `req.host_normalized == "git.example.com"`); !ok || err != nil || len(again.List()) != 0 {
		t.Errorf("removed: %v %v %+v", ok, err, again.List())
	}

	// What the file holds that is no exception is left out.
	bad := `{"x": {"rule": "keyword", "when": "true"}, "` + ExceptionKey("keyword", "") + `": {"rule": "keyword", "when": ""}}`
	if err := os.WriteFile(file, []byte(bad), 0o640); err != nil {
		t.Fatal(err)
	}
	if y, err := NewExceptions(file); err != nil || len(y.List()) != 0 {
		t.Errorf("odd entries kept: %v %+v", err, y.List())
	}

	// Pending a store, changes are refused; shared, they are the others'.
	a, _ := NewExceptions("")
	a.Pend()
	if err := a.Add(e); !errors.Is(err, ErrNotShared) {
		t.Errorf("pending: %v", err)
	}
	st := &memStore{m: map[string]string{}}
	b, _ := NewExceptions("")
	if err := a.Share(st); err != nil {
		t.Fatal(err)
	}
	if err := b.Share(st); err != nil {
		t.Fatal(err)
	}
	gen := b.Gen()
	if err := a.Add(e); err != nil {
		t.Fatal(err)
	}
	if err := b.Refresh(); err != nil || len(b.List()) != 1 || b.Gen() == gen {
		t.Errorf("not shared: %v %+v", err, b.List())
	}
}
