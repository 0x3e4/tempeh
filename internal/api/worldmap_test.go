package api

import (
	"encoding/base64"
	"regexp"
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
