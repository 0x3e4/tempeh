// Package geo maps client addresses to countries. tempeh takes the country
// from a header set by a trusted proxy (Cloudflare's CF-IPCountry, for
// example) or looks it up in a MaxMind-format country database
// (DB-IP IP to Country Lite, GeoLite2-Country).
package geo

import (
	"fmt"
	"net/netip"
	"os"
	"sync/atomic"
	"time"

	"github.com/oschwald/maxminddb-golang/v2"
)

// DB looks up countries in an MMDB file. The file is read into memory, so
// Reload can swap in a new version while lookups are running.
type DB struct {
	path string
	cur  atomic.Pointer[loaded]
}

type loaded struct {
	r    *maxminddb.Reader
	mod  time.Time
	size int64
}

// Open loads the database at path. A missing file is not an error: the DB
// answers "" until Reload finds it (after `tempeh geoip sync`, say). A
// file that is not a valid database is.
func Open(path string) (*DB, error) {
	d := &DB{path: path}
	if _, err := d.Reload(); err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	return d, nil
}

// Reload loads the file again when its size or modification time changed
// and reports whether a new version is now in use. On error the previous
// version stays.
func (d *DB) Reload() (bool, error) {
	st, err := os.Stat(d.path)
	if err != nil {
		return false, err
	}
	if l := d.cur.Load(); l != nil && l.mod.Equal(st.ModTime()) && l.size == st.Size() {
		return false, nil
	}
	data, err := os.ReadFile(d.path)
	if err != nil {
		return false, err
	}
	r, err := maxminddb.OpenBytes(data)
	if err != nil {
		return false, err
	}
	d.cur.Store(&loaded{r: r, mod: st.ModTime(), size: st.Size()})
	return true, nil
}

// Path is the database file.
func (d *DB) Path() string { return d.path }

// Loaded reports whether a database is in use.
func (d *DB) Loaded() bool { return d != nil && d.cur.Load() != nil }

// Info describes the database in use, e.g. "DBIP-Country-Lite built 2026-10-01".
func (d *DB) Info() string {
	l := d.cur.Load()
	if l == nil {
		return "none"
	}
	return describe(l.r.Metadata)
}

func describe(m maxminddb.Metadata) string {
	return fmt.Sprintf("%s built %s", m.DatabaseType, time.Unix(int64(m.BuildEpoch), 0).UTC().Format(time.DateOnly))
}

// Check validates database contents (as downloaded by `tempeh geoip sync`)
// and describes them.
func Check(data []byte) (string, error) {
	r, err := maxminddb.OpenBytes(data)
	if err != nil {
		return "", err
	}
	return describe(r.Metadata), nil
}

type record struct {
	Country struct {
		ISOCode string `maxminddb:"iso_code"`
	} `maxminddb:"country"`
	Registered struct {
		ISOCode string `maxminddb:"iso_code"`
	} `maxminddb:"registered_country"`
}

// Country returns the ISO 3166-1 alpha-2 code for addr, or "" when no
// database is loaded or it has no country for addr. A nil DB returns "".
func (d *DB) Country(addr netip.Addr) string {
	if d == nil || !addr.IsValid() {
		return ""
	}
	l := d.cur.Load()
	if l == nil {
		return ""
	}
	var rec record
	if err := l.r.Lookup(addr.Unmap()).Decode(&rec); err != nil {
		return ""
	}
	if rec.Country.ISOCode != "" {
		return Normalize(rec.Country.ISOCode)
	}
	return Normalize(rec.Registered.ISOCode)
}

// Normalize returns code as two uppercase letters or digits, or "" when it
// is not a country code. "XX" (Cloudflare's "unknown") becomes ""; "T1"
// (Cloudflare's Tor) is kept.
func Normalize(code string) string {
	if len(code) != 2 {
		return ""
	}
	b := []byte{code[0], code[1]}
	for i, c := range b {
		if c >= 'a' && c <= 'z' {
			c -= 'a' - 'A'
			b[i] = c
		}
		if (c < 'A' || c > 'Z') && (c < '0' || c > '9') {
			return ""
		}
	}
	if b[0] == 'X' && b[1] == 'X' {
		return ""
	}
	return string(b)
}
