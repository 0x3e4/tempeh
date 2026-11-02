package config

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestListenDrain(t *testing.T) {
	load := func(yaml string) (*Config, error) {
		f := filepath.Join(t.TempDir(), "tempeh.yaml")
		if err := os.WriteFile(f, []byte("upstream: http://127.0.0.1:8081\n"+yaml), 0o644); err != nil {
			t.Fatal(err)
		}
		return Load(f)
	}
	if c, err := load(""); err != nil || c.Listen.Drain != 5*time.Second {
		t.Fatalf("default: %v %v", c.Listen.Drain, err)
	}
	if c, err := load("listen: {drain: 0s}\n"); err != nil || c.Listen.Drain != 0 {
		t.Fatalf("off: %v %v", c.Listen.Drain, err)
	}
	for _, bad := range []string{"listen: {drain: -1s}\n", "listen: {drain: 2m}\n"} {
		if _, err := load(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}
