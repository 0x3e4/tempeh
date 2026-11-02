package main

import (
	"bytes"
	"compress/gzip"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/0x3e4/tempeh/internal/geo/geotest"
)

func TestDBIPURLs(t *testing.T) {
	got := dbipURLs("country", time.Date(2026, 1, 3, 0, 0, 0, 0, time.UTC))
	want := []string{
		"https://download.db-ip.com/free/dbip-country-lite-2026-01.mmdb.gz",
		"https://download.db-ip.com/free/dbip-country-lite-2025-12.mmdb.gz",
	}
	if len(got) != 2 || got[0] != want[0] || got[1] != want[1] {
		t.Errorf("got %q", got)
	}
}

func TestGeoIPDownload(t *testing.T) {
	var gz bytes.Buffer
	w := gzip.NewWriter(&gz)
	w.Write(geotest.MMDB())
	w.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/db.mmdb.gz":
			rw.Write(gz.Bytes())
		case "/db.mmdb":
			rw.Write(geotest.MMDB())
		case "/junk":
			rw.Write([]byte("<html>not a database</html>"))
		default:
			http.NotFound(rw, r)
		}
	}))
	defer srv.Close()
	dest := filepath.Join(t.TempDir(), "geo.mmdb")

	for _, p := range []string{"/db.mmdb.gz", "/db.mmdb"} {
		os.Remove(dest)
		if info, err := geoipDownload(srv.URL+p, dest); err != nil || info != "Test-Country built 1970-01-01" {
			t.Fatalf("%s: %q %v", p, info, err)
		}
		if data, _ := os.ReadFile(dest); !bytes.Equal(data, geotest.MMDB()) {
			t.Fatalf("%s: written file differs", p)
		}
	}

	// A bad download leaves the previous database alone.
	if _, err := geoipDownload(srv.URL+"/junk", dest); err == nil {
		t.Error("junk accepted")
	}
	if _, err := geoipDownload(srv.URL+"/next-month.mmdb.gz", dest); !errors.Is(err, errNotPublished) {
		t.Errorf("404: %v", err)
	}
	if data, _ := os.ReadFile(dest); !bytes.Equal(data, geotest.MMDB()) {
		t.Error("previous database was touched")
	}
	if left, _ := filepath.Glob(filepath.Join(filepath.Dir(dest), ".geoip-*")); len(left) != 0 {
		t.Errorf("temporary files left: %v", left)
	}
}
