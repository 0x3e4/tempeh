package api

import (
	"encoding/base64"
	"encoding/binary"
	"regexp"
	"strconv"
	"testing"
)

// The dashboard's world map is land where there is land and sea where
// there is sea: a ring across the antimeridian once filled a band of the
// Arctic Ocean from Alaska to Norway, and once filled the Caspian Sea
// (scripts/landmask.go).
func TestWorldMask(t *testing.T) {
	const cols, rows, north, south = 180, 68, 78.0, -58.0
	src, err := dashboardFiles.ReadFile("dashboard/map.js")
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`const COLS = (\d+);\s*export const ROWS = (\d+);\s*export const NORTH = (-?\d+);\s*export const SOUTH = (-?\d+);`).FindSubmatch(src)
	if m == nil || string(m[1]) != "180" || string(m[2]) != "68" || string(m[3]) != "78" || string(m[4]) != "-58" {
		t.Fatalf("map.js's grid is not 180 by 68 from 78°N to 58°S: %q", m)
	}
	mask := regexp.MustCompile(`const MASK = "([^"]*)";`).FindSubmatch(src)
	if mask == nil {
		t.Fatal("map.js has no MASK")
	}
	bits, err := base64.StdEncoding.DecodeString(string(mask[1]))
	if err != nil || len(bits) != (cols*rows+7)/8 {
		t.Fatalf("mask: %d bytes, %v", len(bits), err)
	}
	land := func(lon, lat float64) bool {
		c := int((lon + 180) / 360 * cols)
		r := int((north - lat) / (north - south) * rows)
		i := r*cols + c
		return bits[i>>3]&(1<<(i&7)) != 0
	}
	for _, c := range []struct {
		name     string
		lon, lat float64
		land     bool
	}{
		{"Norwegian Sea", 1, 71, false},
		{"Chukchi Sea", -169, 71, false},
		{"Bering Sea", -177, 59, false},
		{"Barents Sea", 41, 73, false},
		{"Taymyr", 101, 73, true},
		{"Chukotka", 175, 67, true},
		{"Alaska", -151, 65, true},
		{"Greenland", -41, 73, true},
		{"Sahara", 11, 25, true},
		{"mid-Atlantic", -31, 31, false},
		{"Pacific", -151, 1, false},
		{"Australia", 135, -25, true},
		{"Amazon", -61, -5, true},
		{"Indian Ocean", 79, -21, false},
		{"Austria", 15, 47.5, true},
		{"Caspian Sea", 51, 42, false}, // a hole in Afro-Eurasia, whose ring crosses the antimeridian
		{"Kazakhstan", 67, 47, true},
	} {
		if land(c.lon, c.lat) != c.land {
			t.Errorf("%s (%g, %g): land %v, want %v", c.name, c.lon, c.lat, !c.land, c.land)
		}
	}
	n := 0
	for _, b := range bits {
		for ; b != 0; b &= b - 1 {
			n++
		}
	}
	if n < 3000 || n > 4500 { // about 30% of the cells: the land between 78°N and 58°S
		t.Errorf("%d land cells of %d", n, cols*rows)
	}
}

// Each land cell is the country it is (countries.js, scripts/countrymask.go),
// the overseas parts their own, and a country too small for a cell has a spot.
func TestWorldCountries(t *testing.T) {
	const cols, rows, north, south = 180, 68, 78.0, -58.0
	mapJS, _ := dashboardFiles.ReadFile("dashboard/map.js")
	src, err := dashboardFiles.ReadFile("dashboard/countries.js")
	if err != nil {
		t.Fatal(err)
	}
	mask, _ := base64.StdEncoding.DecodeString(string(regexp.MustCompile(`const MASK = "([^"]*)";`).FindSubmatch(mapJS)[1]))
	list := regexp.MustCompile(`export const CODES = \[([^\]]*)\];`).FindSubmatch(src)
	owner := regexp.MustCompile(`export const OWNER = "([^"]*)";`).FindSubmatch(src)
	if list == nil || owner == nil {
		t.Fatal("countries.js has no CODES or OWNER")
	}
	var codes []string
	for _, m := range regexp.MustCompile(`"([A-Z]{2})?"`).FindAllSubmatch(list[1], -1) {
		codes = append(codes, string(m[1]))
	}
	own, _ := base64.StdEncoding.DecodeString(string(owner[1]))
	cell := map[int]string{} // row*cols+col -> code
	n := 0
	for i := 0; i < cols*rows; i++ {
		if mask[i>>3]&(1<<(i&7)) != 0 {
			if n >= len(own) {
				t.Fatalf("OWNER has %d cells, the mask more", len(own))
			}
			cell[i] = codes[own[n]]
			n++
		}
	}
	if n != len(own) {
		t.Fatalf("OWNER has %d cells, the mask %d", len(own), n)
	}
	at := func(lon, lat float64) string {
		return cell[int((north-lat)/(north-south)*rows)*cols+int((lon+180)/360*cols)]
	}
	for _, c := range []struct {
		name     string
		lon, lat float64
		code     string
	}{
		{"Styria", 15, 47, "AT"}, {"Paris", 2.3, 48.9, "FR"}, {"Madrid", -3.7, 40.4, "ES"},
		{"Kansas", -98, 38.5, "US"}, {"Ontario", -85, 50, "CA"}, {"Brasilia", -47.9, -15.8, "BR"},
		{"French Guiana", -53, 4, "GF"}, {"Tokyo", 139.7, 35.7, "JP"}, {"Delhi", 77.2, 28.6, "IN"},
		{"Sahara in Algeria", 3, 27, "DZ"}, {"Queensland", 145, -22, "AU"}, {"Siberia", 100, 62, "RU"},
		{"Atlantic", -30, 30, ""},
	} {
		if got := at(c.lon, c.lat); got != c.code {
			t.Errorf("%s (%g, %g): %q, want %q", c.name, c.lon, c.lat, got, c.code)
		}
	}
	for _, small := range []string{"MT", "SG", "LU", "MC", "RE"} {
		if !regexp.MustCompile(`\["` + small + `", `).Match(src) {
			t.Errorf("%s has no spot", small)
		}
	}
}

// The finer grids for zooming in decode to their whole size, and know the
// countries where they are.
func TestWorldZoomGrids(t *testing.T) {
	codes := regexp.MustCompile(`"([A-Z]{2})?"`).FindAllSubmatch(regexp.MustCompile(`export const CODES = \[([^\]]*)\];`).FindSubmatch(mustRead(t, "dashboard/countries.js"))[1], -1)
	for _, f := range []struct {
		file string
		deg  float64
	}{{"dashboard/world-1.js", 1}, {"dashboard/world-05.js", 0.5}} {
		src := mustRead(t, f.file)
		num := func(name string) int {
			m := regexp.MustCompile(`export const ` + name + ` = (\d+);`).FindSubmatch(src)
			if m == nil {
				t.Fatalf("%s: no %s", f.file, name)
			}
			n, _ := strconv.Atoi(string(m[1]))
			return n
		}
		cols, rows := num("COLS"), num("ROWS")
		if cols != int(360/f.deg) || rows != int(136/f.deg) {
			t.Fatalf("%s: %d by %d", f.file, cols, rows)
		}
		runs, err := base64.StdEncoding.DecodeString(string(regexp.MustCompile(`export const RUNS = "([^"]*)";`).FindSubmatch(src)[1]))
		if err != nil {
			t.Fatal(err)
		}
		owner := make([]string, 0, cols*rows)
		for i := 0; i < len(runs); {
			k, a := binary.Uvarint(runs[i:])
			n, b := binary.Uvarint(runs[i+a:])
			if a <= 0 || b <= 0 || int(k) >= len(codes) {
				t.Fatalf("%s: a bad run at %d", f.file, i)
			}
			for range n {
				owner = append(owner, string(codes[k][1]))
			}
			i += a + b
		}
		if len(owner) != cols*rows {
			t.Fatalf("%s: %d cells, want %d", f.file, len(owner), cols*rows)
		}
		at := func(lon, lat float64) string {
			return owner[int((78-lat)/f.deg)*cols+int((lon+180)/f.deg)]
		}
		for _, c := range []struct {
			lon, lat float64
			code     string
		}{{16.4, 48.2, "AT"}, {2.3, 48.9, "FR"}, {4.4, 50.8, "BE"}, {139.7, 35.7, "JP"}, {-30, 30, ""}} {
			if got := at(c.lon, c.lat); got != c.code {
				t.Errorf("%s (%g, %g): %q, want %q", f.file, c.lon, c.lat, got, c.code)
			}
		}
	}
}

func mustRead(t *testing.T, name string) []byte {
	t.Helper()
	b, err := dashboardFiles.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
