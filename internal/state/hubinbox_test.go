package state

import (
	"errors"
	"fmt"
	"path/filepath"
	"testing"
	"time"
)

func TestHubInbox(t *testing.T) {
	file := filepath.Join(t.TempDir(), "inbox.json")
	h, err := NewHubInbox(file)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	const a, b = "aaaaaaaa", "bbbbbbbb"
	put := func(node, rule, yaml string) (HubProposal, bool, error) {
		return h.Put(HubProposal{Node: node, Name: "n", Rule: rule, YAML: yaml, Hash: "h" + yaml}, now)
	}
	p, news, err := put(a, "cart", "v1")
	if err != nil || !news || p.State != HubWaiting {
		t.Fatalf("%+v %v %v", p, news, err)
	}
	if q, news, err := put(a, "cart", "v1"); err != nil || news || q.ID != p.ID {
		t.Errorf("the same again: %+v %v %v", q, news, err)
	}
	p2, news, _ := put(a, "cart", "v2")
	if news || p2.ID == p.ID || len(h.Waiting()) != 1 {
		t.Errorf("a newer version: %+v %v, %d wait", p2, news, len(h.Waiting()))
	}
	if _, err := h.Decide(p.ID, "hv1", "x", "", true, now); !errors.Is(err, ErrHubProposalGone) {
		t.Errorf("the version before: %v", err)
	}
	if _, err := h.Decide(p2.ID, "hv1", "x", "", true, now); !errors.Is(err, ErrHubProposalOther) {
		t.Errorf("another version than looked at: %v", err)
	}
	if _, news, _ := put(b, "cart", "v9"); !news {
		t.Error("another node's of the same name")
	}

	// Another worker sees it, and only one decides.
	w, err := NewHubInbox(file)
	if err != nil {
		t.Fatal(err)
	}
	was, err := h.Decide(p2.ID, "hv2", "anna", "", true, now)
	if err != nil || was.YAML != "v2" {
		t.Fatalf("%+v, %v", was, err)
	}
	if _, err := w.Decide(p2.ID, "hv2", "ben", "", false, now); !errors.Is(err, ErrHubProposalGone) {
		t.Errorf("decided twice: %v", err)
	}
	if err := w.Refresh(); err != nil {
		t.Fatal(err)
	}
	of := w.Of(a)
	if len(of) != 1 || of[0].State != HubTaken || of[0].By != "anna" || of[0].YAML != "" {
		t.Errorf("what became of it: %+v", of)
	}
	if err := h.Reopen(was); err != nil || len(h.Waiting()) != 2 {
		t.Errorf("not put back: %v", err)
	}
	if err := h.Reopen(was); err != nil || len(h.Waiting()) != 2 {
		t.Errorf("put back twice: %v", err)
	}

	// A node fills its own share only, and what was decided makes room.
	for i := range 9 {
		if _, _, err := put(a, fmt.Sprint("r", i), "x"); err != nil {
			t.Fatal(i, err)
		}
	}
	if _, _, err := put(a, "one-more", "x"); !errors.Is(err, ErrHubNodeFull) {
		t.Errorf("an eleventh: %v", err)
	}
	if _, _, err := put(a, "r3", "newer"); err != nil {
		t.Errorf("a newer version with its share full: %v", err)
	}
	if _, _, err := put(b, "other", "x"); err != nil {
		t.Errorf("another node's: %v", err)
	}
	if err := h.Forget(a); err != nil || len(h.Of(a)) != 0 || len(h.Waiting()) != 2 {
		t.Errorf("a node removed: %v, %+v", err, h.Waiting())
	}
	if _, _, err := h.Put(HubProposal{Node: "../x", Rule: "a", YAML: "x", Hash: "h"}, now); err == nil {
		t.Error("took a node that cannot be one")
	}

	for i := range maxHubKept + 5 {
		node := fmt.Sprintf("%08x", i)
		q, _, err := h.Put(HubProposal{Node: node, Rule: "x", YAML: "x", Hash: "h"}, now.Add(time.Duration(i)*time.Second))
		if err == nil {
			_, err = h.Decide(q.ID, "h", "", "", false, now.Add(time.Duration(i)*time.Second))
		}
		if err != nil {
			t.Fatal(i, err)
		}
	}
	if n := len(h.r.Snapshot()); n > maxHubKept+2 {
		t.Errorf("%d kept", n)
	}
	if _, _, err := h.Put(HubProposal{Node: b, Rule: "late", YAML: "x", Hash: "h"}, now.Add(60*24*time.Hour)); err != nil || len(h.r.Snapshot()) != 3 {
		t.Errorf("after two months %d are kept, %v", len(h.r.Snapshot()), err)
	}
}

func TestHubInboxFull(t *testing.T) {
	h, _ := NewHubInbox("")
	for i := range maxHubInbox {
		if _, _, err := h.Put(HubProposal{Node: fmt.Sprintf("%08x", i), Rule: "x", YAML: "x", Hash: "h"}, time.Now()); err != nil {
			t.Fatal(err)
		}
	}
	if _, _, err := h.Put(HubProposal{Node: "ffffffff", Rule: "x", YAML: "x", Hash: "h"}, time.Now()); !errors.Is(err, ErrHubInboxFull) {
		t.Errorf("one more: %v", err)
	}
}

// With Redis, a change is a read and a write: who claims it first decides.
func TestHubInboxDecidedOnce(t *testing.T) {
	h, _ := NewHubInbox("")
	claimed := map[string]bool{}
	h.Claim = func(name string, _ time.Time) (bool, error) {
		first := !claimed[name]
		claimed[name] = true
		return first, nil
	}
	now := time.Now()
	put := func(yaml string) HubProposal {
		p, _, err := h.Put(HubProposal{Node: "aaaaaaaa", Name: "n", Rule: "cart", YAML: yaml, Hash: "h" + yaml}, now)
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	p := put("v1")
	claimed["rule-hub-inbox:"+p.ID] = true // the other host, a moment ago
	if _, err := h.Decide(p.ID, p.Hash, "ben", "", true, now); !errors.Is(err, ErrHubProposalGone) {
		t.Errorf("decided on two hosts: %v", err)
	}

	// One that could not be stored can be decided again, under another id.
	p = put("v2")
	was, err := h.Decide(p.ID, p.Hash, "ben", "", true, now)
	if err != nil {
		t.Fatal(err)
	}
	if err := h.Reopen(was); err != nil {
		t.Fatal(err)
	}
	w := h.Waiting()
	if len(w) != 1 || w[0].ID == p.ID || w[0].YAML != "v2" || len(h.Of("aaaaaaaa")) != 1 {
		t.Fatalf("open again: %+v", w)
	}
	if _, err := h.Decide(w[0].ID, p.Hash, "ben", "", true, now); err != nil {
		t.Error(err)
	}

	// One that runs here already replaces what waits, and is told as taken.
	put("v3")
	r, news, err := h.PutTaken(HubProposal{Node: "aaaaaaaa", Name: "n", Rule: "cart", YAML: "v4", Hash: "hv4"}, now)
	if of := h.Of("aaaaaaaa"); err != nil || len(h.Waiting()) != 0 || len(of) != 1 || of[0].State != HubTaken || of[0].Hash != "hv4" || of[0].YAML != "" {
		t.Errorf("%+v %v %v: %+v", r, news, err, of)
	}
}
