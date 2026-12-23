package state

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

var listA, listB = EdgeList{"cloudflare", strings.Repeat("a", 32), strings.Repeat("1", 32)}, EdgeList{"cloudflare", strings.Repeat("a", 32), strings.Repeat("2", 32)}

func TestEdgeLists(t *testing.T) {
	file := filepath.Join(t.TempDir(), "edge-push-lists.json")
	a, err := NewEdgeLists(file)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := NewEdgeLists(file)
	if len(a.IDs())+len(a.Lists()) != 0 {
		t.Fatal("not empty at first")
	}
	id, err := a.ID()
	if err != nil || len(id) != 8 {
		t.Fatalf("%q, %v", id, err)
	}
	// Another worker that has not read the table since makes no second one.
	if other, err := b.ID(); err != nil || other != id || len(b.IDs()) != 1 {
		t.Fatalf("%q beside %q, %v", other, id, err)
	}
	for _, l := range []EdgeList{listB, listA, listA} {
		if err := a.Keep(l); err != nil {
			t.Fatal(err)
		}
	}
	// What a restart and another worker find.
	if err := b.Refresh(); err != nil || !slices.Equal(b.Lists(), []EdgeList{listA, listB}) {
		t.Fatalf("%v, %v", b.Lists(), err)
	}
	if err := b.Drop(listA); err != nil {
		t.Fatal(err)
	}
	again, err := NewEdgeLists(file)
	if err != nil || !slices.Equal(again.Lists(), []EdgeList{listB}) || !slices.Equal(again.IDs(), []string{id}) {
		t.Fatalf("%v, %v, %v", again.Lists(), again.IDs(), err)
	}
}

// Nothing but ids and lists comes out of the file: what it names goes into
// the paths of requests.
func TestEdgeListsValid(t *testing.T) {
	file := filepath.Join(t.TempDir(), "edge-push-lists.json")
	bad := []string{"id 1a2b3c4", "id 1A2B3C4D", "list " + listA.Account, "list " + listA.Account + " ../../zones", "list  " + listA.List, ""}
	text := `{"id 1a2b3c4d":{"at":"2026-12-22T10:00:00Z"},"id 0a2b3c4d":{"at":"2026-12-22T10:00:00Z"}`
	for _, k := range bad {
		text += `,"` + k + `":{"at":"2026-12-22T10:00:00Z"}`
	}
	if err := os.WriteFile(file, []byte(text+"}"), 0o600); err != nil {
		t.Fatal(err)
	}
	e, err := NewEdgeLists(file)
	if err != nil || len(e.Lists()) != 0 || !slices.Equal(e.IDs(), []string{"0a2b3c4d", "1a2b3c4d"}) {
		t.Fatalf("%v, %v, %v", e.Lists(), e.IDs(), err)
	}
	if id, err := e.ID(); err != nil || id != "0a2b3c4d" {
		t.Fatalf("%q, %v", id, err)
	}
}

// Until Redis answers no id is made: it could be a second one. One in the
// file moves to Redis with the bans.
func TestEdgeListsShared(t *testing.T) {
	st := &memStore{m: map[string]string{}}
	e, _ := NewEdgeLists("")
	e.Pend()
	if _, err := e.ID(); !errors.Is(err, ErrNotShared) {
		t.Fatal(err)
	}
	if err := e.Share(st); err != nil {
		t.Fatal(err)
	}
	id, err := e.ID()
	if err != nil {
		t.Fatal(err)
	}
	late, _ := NewEdgeLists("")
	if err := late.Share(st); err != nil || !slices.Equal(late.IDs(), []string{id}) {
		t.Fatalf("%v, want %s: %v", late.IDs(), id, err)
	}
	// Of two that start with an empty table the second finds what the first
	// made a moment ago.
	st = &memStore{m: map[string]string{}}
	a, _ := NewEdgeLists("")
	b, _ := NewEdgeLists("")
	if err := errors.Join(a.Share(st), b.Share(st)); err != nil {
		t.Fatal(err)
	}
	first, err := a.ID()
	if err != nil {
		t.Fatal(err)
	}
	if second, err := b.ID(); err != nil || second != first {
		t.Fatalf("%q beside %q, %v", second, first, err)
	}
	var none *EdgeLists
	if none.IDs() != nil || none.Lists() != nil {
		t.Fatal("a nil table holds something")
	}
}

// Two tempehs that each had a list, made one by Redis: the entries of both are
// known, and both lists.
func TestEdgeListsJoined(t *testing.T) {
	st := &memStore{m: map[string]string{}}
	var ids []string
	var both []*EdgeLists
	for _, l := range []EdgeList{listA, listB} {
		e, err := NewEdgeLists(filepath.Join(t.TempDir(), "edge-push-lists.json"))
		if err != nil {
			t.Fatal(err)
		}
		id, err := e.ID()
		if err == nil {
			err = e.Keep(l)
		}
		if err != nil {
			t.Fatal(err)
		}
		e.Pend()
		if err := e.Share(st); err != nil {
			t.Fatal(err)
		}
		ids, both = append(ids, id), append(both, e)
	}
	slices.Sort(ids)
	for i, e := range both {
		if err := e.Refresh(); err != nil || !slices.Equal(e.IDs(), ids) || !slices.Equal(e.Lists(), []EdgeList{listA, listB}) {
			t.Errorf("%d: %v, %v, %v; want %v", i, err, e.IDs(), e.Lists(), ids)
		}
	}
}
