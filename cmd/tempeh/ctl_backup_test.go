package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/0x3e4/tempeh/internal/api"
)

// "all" puts back what differs and may be put back, and tells what differs
// but may not; the sealed secrets are named on their own.
func TestSectionsForAll(t *testing.T) {
	take, refused := sectionsForAll([]api.BackupSection{
		{Key: "hosts", State: "changed"},
		{Key: "thresholds", State: "same"},
		{Key: "origin_lock", State: "changed", Refused: "set only in tempeh.yaml"},
		{Key: "dashboard", State: "same", Refused: "set only in tempeh.yaml"},
		{Key: "secrets", State: "changed"},
	})
	if !slices.Equal(take, []string{"hosts"}) || !slices.Equal(refused, []string{"origin_lock"}) {
		t.Errorf("take %q, refused %q", take, refused)
	}
}

// With nothing but refused sections to put back, "all" restores nothing.
func TestRestoreAllRefusedOnly(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Errorf("%s %s", r.Method, r.URL.Path)
		}
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"sections":[{"key":"origin_lock","state":"changed","refused":"set only in tempeh.yaml"}]}`))
	}))
	defer srv.Close()
	out, errOut := os.Stdout, os.Stderr
	said, err := os.Create(filepath.Join(t.TempDir(), "said"))
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout, os.Stderr = said, said
	err = (&ctl{base: srv.URL}).restoreBackup("20261222T101500Z-manual", []string{"all"})
	os.Stdout, os.Stderr = out, errOut
	said.Close()
	if err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(said.Name())
	if s := string(b); !strings.Contains(s, "otherwise: origin_lock;") || !strings.Contains(s, "nothing restored") || strings.Contains(s, "is what the snapshot holds") {
		t.Errorf("said %q", s)
	}
}
