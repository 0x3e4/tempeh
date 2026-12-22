package state

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestHubNodes(t *testing.T) {
	dir := t.TempDir()
	file, looks := filepath.Join(dir, "nodes.json"), filepath.Join(dir, "looks.json")
	h, err := NewHubNodes(file, looks)
	if err != nil {
		t.Fatal(err)
	}
	other, _ := NewHubNodes(file, looks)
	now := time.Now()
	n, token, err := h.Add("office", "ada", now)
	if err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(file); strings.Contains(string(b), token) || strings.Contains(string(b), token[len(token)-20:]) {
		t.Error("the token is kept")
	}
	if _, _, err := h.Add("Office", "ada", now); err != ErrHubNode {
		t.Errorf("the same name: %v", err)
	}
	for _, name := range []string{"", " x", "a b", strings.Repeat("x", 64), "x\n"} {
		if _, _, err := h.Add(name, "", now); err != ErrHubNodeName {
			t.Errorf("%q: %v", name, err)
		}
	}
	if got, ok := h.Match(token, now); !ok || got.Name != "office" {
		t.Errorf("its token: %+v, %v", got, ok)
	}
	// Made on another worker a moment ago; looked up once a second at most.
	if _, ok := other.Match(hubPrefix+"00000000_x", now); ok {
		t.Error("a token nobody has")
	}
	if _, ok := other.Match(token, now.Add(time.Millisecond)); !ok {
		t.Error("the other worker has read the file and knows it now")
	}
	for _, bad := range []string{"", "x", token + "x", token[:len(token)-1], strings.Replace(token, n.ID, "00000000", 1), hubPrefix + n.ID, hubPrefix + n.ID + "_"} {
		if _, ok := h.Match(bad, now); ok {
			t.Errorf("%q passes", bad)
		}
	}

	if news, err := h.Looked(n.ID, 7, now); !news || err != nil {
		t.Errorf("the first look: %v, %v", news, err)
	}
	was, _ := os.ReadFile(looks)
	if news, _ := h.Looked(n.ID, 7, now.Add(time.Minute)); news {
		t.Error("the same release is news")
	}
	if is, _ := os.ReadFile(looks); string(is) != string(was) {
		t.Error("every look is written")
	}
	h.Looked(n.ID, 7, now.Add(6*time.Minute))
	other.Refresh()
	if list, l := other.List(); len(list) != 1 || !l[n.ID].Seen.Equal(now.Add(6*time.Minute).UTC()) || l[n.ID].Release != 7 {
		t.Errorf("on the other worker: %+v, %+v", list, l)
	}

	// Removed as it was asking on another worker: its look goes with the
	// next one, and the node does not come back.
	if ok, err := h.Remove(n.ID); !ok || err != nil {
		t.Fatal(ok, err)
	}
	other.Looked(n.ID, 8, now.Add(12*time.Minute))
	other.Refresh()
	if _, ok := other.Match(token, now); ok {
		t.Error("the token still counts on the other worker")
	}
	m, _, _ := other.Add("second", "", now)
	h.Refresh()
	if ok, _ := h.Remove(m.ID); !ok {
		t.Error("made on the other worker, not removed here")
	}
	if list, l := h.List(); len(list) != 0 || len(l) != 0 {
		t.Errorf("left: %+v, %+v", list, l)
	}
	if ok, err := h.Remove("00000000"); ok || err != nil {
		t.Errorf("one that is not there: %v, %v", ok, err)
	}
}

func TestRuleSourceSecrets(t *testing.T) {
	for name, ok := range map[string]bool{
		SecretRuleHub: true, SecretRuleSource + "team": true, SecretRuleSource: false,
		SecretRuleSource + strings.Repeat("x", 33): false, "rule_hub.other": false,
	} {
		if ValidSecret(name, "x") != ok {
			t.Errorf("%s: %v", name, !ok)
		}
	}
}

// A made-up token makes the table look again, and nothing more: what waits
// for changes (the live dashboard) is not woken by whoever asks.
func TestHubNodesUnknownTokenIsNoChange(t *testing.T) {
	h, err := NewHubNodes(filepath.Join(t.TempDir(), "nodes.json"), "")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := h.Add("office", "", time.Now()); err != nil {
		t.Fatal(err)
	}
	h.Match(hubPrefix+"x", time.Now()) // times as the file has them
	gen := h.Gen()
	if _, ok := h.Match(hubPrefix+"x", time.Now().Add(time.Minute)); ok || h.Gen() != gen {
		t.Errorf("gen %d after %d", h.Gen(), gen)
	}
}
