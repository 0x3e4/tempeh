package config

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestSignatureDetectsChanges(t *testing.T) {
	dir := t.TempDir()
	cfg := Default()
	cfg.Policies = []string{dir}
	cfg.Sigma.Paths = nil
	write := func(name, body string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("a.yaml", "rules: []")
	s1 := Signature(cfg.WatchedFiles(""))
	if s1 != Signature(cfg.WatchedFiles("")) {
		t.Fatal("signature not stable")
	}
	write("b.yaml", "rules: []") // new file
	s2 := Signature(cfg.WatchedFiles(""))
	if s2 == s1 {
		t.Fatal("new file not detected")
	}
	later := time.Now().Add(time.Second)
	os.Chtimes(filepath.Join(dir, "a.yaml"), later, later) // edited in place
	if Signature(cfg.WatchedFiles("")) == s2 {
		t.Fatal("modification not detected")
	}
}

func TestLoadRejectsUnknownKeys(t *testing.T) {
	f := filepath.Join(t.TempDir(), "c.yaml")
	os.WriteFile(f, []byte("thresholds: {blok: 10}\n"), 0o644)
	if _, err := Load(f); err == nil {
		t.Fatal("typo in config key accepted")
	}
}
