package geo

import (
	"net/netip"
	"os"
	"path/filepath"
	"testing"

	"github.com/0x3e4/tempeh/internal/geo/geotest"
)

func TestNormalize(t *testing.T) {
	for in, want := range map[string]string{
		"de": "DE", "US": "US", "T1": "T1", "XX": "", "xx": "", "": "", "DEU": "", "D-": "", "\x00\x00": "",
	} {
		if got := Normalize(in); got != want {
			t.Errorf("Normalize(%q) = %q, want %q", in, got, want)
		}
	}
}

func mmdb(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "test.mmdb")
	if err := os.WriteFile(path, geotest.MMDB(), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestDB(t *testing.T) {
	db, err := Open(mmdb(t))
	if err != nil {
		t.Fatal(err)
	}
	for ip, want := range map[string]string{"8.8.8.8": "US", "::ffff:8.8.8.8": "US", "203.0.113.9": "DE"} {
		if got := db.Country(netip.MustParseAddr(ip)); got != want {
			t.Errorf("Country(%s) = %q, want %q", ip, got, want)
		}
	}
	if got := (*DB)(nil).Country(netip.MustParseAddr("8.8.8.8")); got != "" {
		t.Errorf("nil DB: %q", got)
	}
	if info := db.Info(); info != "Test-Country built 1970-01-01" {
		t.Errorf("info: %q", info)
	}
}

func TestReload(t *testing.T) {
	src := mmdb(t)
	path := filepath.Join(t.TempDir(), "geo.mmdb")

	// Configured before the first download: no error, no answers yet.
	db, err := Open(path)
	if err != nil || db.Loaded() || db.Country(netip.MustParseAddr("8.8.8.8")) != "" {
		t.Fatalf("missing file: err %v, loaded %v", err, db.Loaded())
	}
	data, _ := os.ReadFile(src)
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatal(err)
	}
	if changed, err := db.Reload(); !changed || err != nil {
		t.Fatalf("first reload: %v %v", changed, err)
	}
	if got := db.Country(netip.MustParseAddr("8.8.8.8")); got != "US" {
		t.Fatalf("after reload: %q", got)
	}
	if changed, _ := db.Reload(); changed {
		t.Error("unchanged file reloaded")
	}

	// A broken update keeps the previous version.
	os.WriteFile(path, []byte("not a database"), 0o644)
	if _, err := db.Reload(); err == nil {
		t.Error("broken file: no error")
	}
	if got := db.Country(netip.MustParseAddr("8.8.8.8")); got != "US" {
		t.Errorf("after a failed reload: %q", got)
	}
	if _, err := Open(path); err == nil {
		t.Error("broken file at startup: no error")
	}
	if _, err := Check([]byte("not a database")); err == nil {
		t.Error("Check accepted garbage")
	}
	if info, err := Check(data); err != nil || info == "" {
		t.Errorf("Check: %q %v", info, err)
	}
}
