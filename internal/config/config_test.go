package config

import (
	"net/netip"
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

func TestMayEscalate(t *testing.T) {
	c, err := Load("")
	if err != nil {
		t.Fatal(err)
	}
	for addr, want := range map[string]bool{
		"203.0.113.9": true, "2001:db8::1": true,
		"10.1.2.3": false, "172.20.0.1": false, "192.168.0.9": false, "100.100.1.1": false, "fd12::1": false,
		"::ffff:10.0.0.1": false, // IPv4-mapped private address
	} {
		if got := c.MayEscalate(netip.MustParseAddr(addr)); got != want {
			t.Errorf("MayEscalate(%s) = %v, want %v", addr, got, want)
		}
	}
	f := filepath.Join(t.TempDir(), "c.yaml")
	os.WriteFile(f, []byte("kernel: {never_escalate: [nope]}\n"), 0o644)
	if _, err := Load(f); err == nil {
		t.Error("invalid never_escalate accepted")
	}
}
