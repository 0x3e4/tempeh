package main

import (
	"bytes"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A key or token set by hand shorter than 32 characters is taken, with a
// warning; one tempeh made, or a long one, goes without.
func TestShortTokenWarning(t *testing.T) {
	dir := t.TempDir()
	for _, c := range []struct {
		name, value, file string // file content, "" for none (tempeh makes one)
		warn              bool
	}{
		{name: "short file", file: "changeme", warn: true},
		{name: "31 characters", file: strings.Repeat("a", 31), warn: true},
		{name: "32 characters", file: strings.Repeat("a", 32)},
		{name: "made by tempeh"},
		{name: "short value", value: "hunter2", warn: true},
		{name: "long value", value: strings.Repeat("b", 48)},
	} {
		t.Run(c.name, func(t *testing.T) {
			path := filepath.Join(dir, strings.ReplaceAll(c.name, " ", "-"))
			if c.file != "" {
				if err := os.WriteFile(path, []byte(c.file+"\n"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			var buf bytes.Buffer
			log := slog.New(slog.NewTextHandler(&buf, nil))
			tok, err := sharedToken(nil, "challenge-key", c.value, path, 0o600, true, log)
			if err != nil || tok == "" {
				t.Fatalf("%q %v", tok, err)
			}
			if c.file != "" && tok != c.file || c.value != "" && tok != c.value {
				t.Errorf("token %q", tok)
			}
			if got := strings.Contains(buf.String(), "short enough to be guessed"); got != c.warn {
				t.Errorf("warned %v:\n%s", got, buf.String())
			}
		})
	}
}
