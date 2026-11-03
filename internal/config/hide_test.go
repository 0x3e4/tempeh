package config

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestHideResponseHeaders(t *testing.T) {
	load := func(yaml string) (*Config, error) {
		f := filepath.Join(t.TempDir(), "tempeh.yaml")
		if err := os.WriteFile(f, []byte("upstream: http://127.0.0.1:8081\n"+yaml), 0o644); err != nil {
			t.Fatal(err)
		}
		return Load(f)
	}
	if c, err := load(""); err != nil || !slices.Contains(c.HideResponseHeaders, "Server") || !slices.Contains(c.HideResponseHeaders, "X-Powered-By") {
		t.Fatalf("default: %v %v", c.HideResponseHeaders, err)
	}
	if c, err := load("hide_response_headers: []\n"); err != nil || len(c.HideResponseHeaders) != 0 {
		t.Fatalf("none: %v %v", c.HideResponseHeaders, err)
	}
	for _, bad := range []string{"hide_response_headers: [\"X Bad\"]\n", "hide_response_headers: [\"X:Y\"]\n", "hide_response_headers: [\"\"]\n"} {
		if _, err := load(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}
