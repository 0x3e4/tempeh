package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestFileLearned(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "openapi-learned")
	st := fileLearned{dir}
	if m, err := st.Load(); err != nil || len(m) != 0 {
		t.Fatalf("before anything was saved: %v %v", m, err)
	}
	for node, data := range map[string]string{"tempeh-a": "a", "../b": "b", "": "c"} {
		if err := st.Save(safeName(node), []byte(data)); err != nil {
			t.Fatal(err)
		}
	}
	_ = os.WriteFile(filepath.Join(dir, "notes.txt"), []byte("x"), 0o600)
	m, err := st.Load()
	if err != nil {
		t.Fatal(err)
	}
	if len(m) != 3 || string(m["tempeh-a"]) != "a" || string(m["..-b"]) != "b" || string(m["worker"]) != "c" {
		t.Errorf("loaded %q", m)
	}
}
