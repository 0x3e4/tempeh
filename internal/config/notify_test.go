package config

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/0x3e4/tempeh/internal/notify"
)

func TestHosts(t *testing.T) {
	load := func(yaml string) (*Config, error) {
		f := filepath.Join(t.TempDir(), "c.yaml")
		os.WriteFile(f, []byte(yaml), 0o644)
		return Load(f)
	}
	c, err := load("{}")
	if err != nil || !c.Serves("anything.example") {
		t.Fatalf("without hosts every name is served: %v", err)
	}
	c, err = load("{hosts: [Shop.Example.com., '*.example.org', 203.0.113.5]}")
	if err != nil {
		t.Fatal(err)
	}
	for host, want := range map[string]bool{"shop.example.com": true, "a.example.org": true, "example.org": false,
		"203.0.113.5": true, "evil.example": false, "": false} {
		if c.Serves(host) != want {
			t.Errorf("%q: %v", host, !want)
		}
	}
	if _, err := load("{hosts: ['a b']}"); err == nil {
		t.Error("a name with a space passed")
	}
}

// Turning protection off is what a stolen token is for: its alert must be
// possible, and on unless someone turns it off.
func TestNotifyBypass(t *testing.T) {
	load := func(yaml string) (*Config, error) {
		f := filepath.Join(t.TempDir(), "c.yaml")
		os.WriteFile(f, []byte(yaml), 0o644)
		return Load(f)
	}
	c, err := load("{}")
	if err != nil || !slices.Contains(c.Notify.Events, notify.Bypass) {
		t.Fatalf("default events: %v %v", c.Notify.Events, err)
	}
	if _, err := load("{notify: {events: [bypass, ban]}}"); err != nil {
		t.Fatalf("bypass refused: %v", err)
	}
	if _, err := load("{notify: {events: [nonsense]}}"); err == nil {
		t.Fatal("an unknown event passed")
	}
}
