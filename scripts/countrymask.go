//go:build ignore

// countrymask makes the countries of the dashboard's world map
// (internal/api/dashboard/countries.js) from Natural Earth's countries,
// public domain, and the land mask in map.js (scripts/landmask.go):
//
//	curl -sfLO https://raw.githubusercontent.com/nvkelso/natural-earth-vector/v5.1.2/geojson/ne_50m_admin_0_countries.geojson
//	go run scripts/countrymask.go ne_50m_admin_0_countries.geojson
//
// Each land cell of the mask gets the country its centre lies in, or the
// one most of the cell lies in. A country too small for a cell of its own
// (Malta, Singapore, Monaco) gets a spot at its label point instead.
// Countries are named by ISO 3166-1 alpha-2, as IP geolocation names them:
// Somaliland is SO and Northern Cyprus CY; the Siachen Glacier is no one's;
// the overseas parts Natural Earth keeps in their country (French Guiana in
// France, Svalbard in Norway) are their own (overseas).
//
// For zooming in it writes finer grids too, world-1.js and world-05.js
// (1 and 0.5 degree cells over the same extent): there, a cell is land
// where a country is, and the grid is stored as runs along the rows.
package main

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"sort"
	"strings"
)

const (
	cols, rows   = 180, 68
	north, south = 78.0, -58.0
	maskFile     = "internal/api/dashboard/map.js"
	target       = "internal/api/dashboard/countries.js"
)

// as names the territories Natural Earth leaves without a code.
var as = map[string]string{"Somaliland": "SO", "N. Cyprus": "CY"}

// overseas are the parts of a country with a code of their own in IP
// geolocation: a polygon of country whose first point lies in the box
// (west, south, east, north) is code's.
var overseas = []struct {
	country, code string
	box           [4]float64
}{
	{"FR", "GF", [4]float64{-55, 1.5, -51, 6.5}},       // French Guiana
	{"FR", "GP", [4]float64{-62, 15.8, -60.9, 16.6}},   // Guadeloupe
	{"FR", "MQ", [4]float64{-61.4, 14.3, -60.7, 15}},   // Martinique
	{"FR", "RE", [4]float64{55, -21.5, 56, -20.8}},     // Reunion
	{"FR", "YT", [4]float64{44.9, -13.1, 45.4, -12.5}}, // Mayotte
	{"NO", "SJ", [4]float64{10, 74, 35, 81}},           // Svalbard and Bear Island
	{"NL", "BQ", [4]float64{-69, 11.9, -62.8, 18}},     // Bonaire, Sint Eustatius and Saba
}

type point [2]float64

type country struct {
	code     string
	polygons [][][]point  // each: the outer ring, then its holes
	boxes    [][4]float64 // each polygon's west, south, east, north: most points are far from it
	label    point
}

// bound gives each polygon its box.
func (c *country) bound() {
	c.boxes = c.boxes[:0]
	for _, p := range c.polygons {
		b := [4]float64{180, 90, -180, -90}
		for _, q := range p[0] {
			b[0], b[1], b[2], b[3] = min(b[0], q[0]), min(b[1], q[1]), max(b[2], q[0]), max(b[3], q[1])
		}
		c.boxes = append(c.boxes, b)
	}
}

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: go run scripts/countrymask.go ne_50m_admin_0_countries.geojson")
		os.Exit(2)
	}
	raw, err := os.ReadFile(os.Args[1])
	check(err)
	var fc struct {
		Features []struct {
			Properties map[string]any `json:"properties"`
			Geometry   struct {
				Type        string          `json:"type"`
				Coordinates json.RawMessage `json:"coordinates"`
			} `json:"geometry"`
		} `json:"features"`
	}
	check(json.Unmarshal(raw, &fc))
	var countries []*country
	for _, f := range fc.Features {
		code, _ := f.Properties["ISO_A2_EH"].(string)
		name, _ := f.Properties["NAME"].(string)
		if c, ok := as[name]; ok {
			code = c
		}
		if len(code) != 2 || code[0] < 'A' || code[0] > 'Z' {
			continue
		}
		var list [][][][2]float64
		switch f.Geometry.Type {
		case "Polygon":
			var p [][][2]float64
			check(json.Unmarshal(f.Geometry.Coordinates, &p))
			list = [][][][2]float64{p}
		case "MultiPolygon":
			check(json.Unmarshal(f.Geometry.Coordinates, &list))
		}
		x, _ := f.Properties["LABEL_X"].(float64)
		y, _ := f.Properties["LABEL_Y"].(float64)
		c := find(countries, code)
		if c == nil {
			c = &country{code: code, label: point{x, y}}
			countries = append(countries, c)
		}
		for _, p := range list {
			var rings [][]point
			for _, r := range p {
				ring := make([]point, len(r))
				for i, q := range r {
					ring[i] = point(q)
				}
				rings = append(rings, ring)
			}
			c.polygons = append(c.polygons, rings)
		}
	}
	for _, o := range overseas {
		from := find(countries, o.country)
		if from == nil || find(countries, o.code) != nil {
			continue
		}
		part := &country{code: o.code, label: point{(o.box[0] + o.box[2]) / 2, (o.box[1] + o.box[3]) / 2}}
		kept := from.polygons[:0]
		for _, p := range from.polygons {
			if q := p[0][0]; q[0] >= o.box[0] && q[0] <= o.box[2] && q[1] >= o.box[1] && q[1] <= o.box[3] {
				part.polygons = append(part.polygons, p)
			} else {
				kept = append(kept, p)
			}
		}
		from.polygons = kept
		if len(part.polygons) > 0 {
			countries = append(countries, part)
		}
	}
	sort.Slice(countries, func(i, j int) bool { return countries[i].code < countries[j].code })
	for _, c := range countries {
		c.bound()
	}

	// The land cells, in map.js's order: row by row from the north.
	js, err := os.ReadFile(maskFile)
	check(err)
	m := regexp.MustCompile(`const MASK = "([^"]*)";`).FindSubmatch(js)
	if m == nil {
		check(fmt.Errorf("%s has no MASK", maskFile))
	}
	bits, err := base64.StdEncoding.DecodeString(string(m[1]))
	check(err)
	type cell struct{ col, row int }
	var land []cell
	for i := 0; i < cols*rows; i++ {
		if bits[i>>3]&(1<<(i&7)) != 0 {
			land = append(land, cell{i % cols, i / cols})
		}
	}
	lon := func(col float64) float64 { return -180 + col*360/cols }
	lat := func(row float64) float64 { return north - row*(north-south)/rows }

	index := map[string]int{}
	for i, c := range countries {
		index[c.code] = i + 1 // 0 is no one's
	}
	owner := make([]byte, len(land))
	has := map[string]bool{}
	unowned := 0
	for i, l := range land {
		// The centre decides; else most of a 5 by 5 grid in the cell.
		best := at(countries, lon(float64(l.col)+0.5), lat(float64(l.row)+0.5))
		if best == nil {
			votes := map[*country]int{}
			for a := 0; a < 5; a++ {
				for b := 0; b < 5; b++ {
					if c := at(countries, lon(float64(l.col)+0.1+0.2*float64(a)), lat(float64(l.row)+0.1+0.2*float64(b))); c != nil {
						votes[c]++
					}
				}
			}
			for c, n := range votes {
				if best == nil || n > votes[best] || n == votes[best] && c.code < best.code {
					best = c
				}
			}
		}
		if best == nil {
			unowned++
			continue
		}
		owner[i] = byte(index[best.code])
		has[best.code] = true
	}
	// Countries without a cell: a spot at their label point.
	var spots []string
	for _, c := range countries {
		if has[c.code] {
			continue
		}
		col := (c.label[0] + 180) / 360 * cols
		row := (north - c.label[1]) / (north - south) * rows
		if row < 0 || row >= rows {
			continue // past the map's north or south
		}
		spots = append(spots, fmt.Sprintf("[%q, %.2f, %.2f]", c.code, col, row))
	}
	codes := make([]string, len(countries)+1)
	for i, c := range countries {
		codes[i+1] = fmt.Sprintf("%q", c.code)
	}
	codes[0] = `""`

	var out bytes.Buffer
	fmt.Fprintf(&out, `// The countries of the dashboard's world map (map.js): which country each
// land cell is, and a spot for each country too small for a cell of its
// own. From Natural Earth's countries, public domain, v5.1.2 (50m); made
// by scripts/countrymask.go, not by hand.

// CODES are the countries, ISO 3166-1 alpha-2; index 0 is no one's.
export const CODES = [%s];

// OWNER is one byte per land cell, in the order map.js's land() lists
// them: the index in CODES of the country it is.
export const OWNER = "%s";

// SPOTS are [code, column, row] at the label point of a country with no
// cell, in map.js's grid (fractions are within a cell).
export const SPOTS = [
  %s,
];
`, strings.Join(codes, ", "), base64.StdEncoding.EncodeToString(owner), strings.Join(spots, ",\n  "))
	check(os.WriteFile(target, out.Bytes(), 0o644))
	fmt.Printf("%d countries, %d with cells, %d spots, %d land cells no one's, written to %s\n", len(countries), len(has), len(spots), unowned, target)
	detail(countries, index, 1, "internal/api/dashboard/world-1.js")
	detail(countries, index, 0.5, "internal/api/dashboard/world-05.js")
}

// detail writes a grid of deg-degree cells over the map's extent: each
// cell the country its centre is in, or one that holds 3 of 9 points in it,
// else the sea; stored as runs along the rows, row by row from the north,
// each a varint pair (index in CODES, length).
func detail(countries []*country, index map[string]int, deg float64, file string) {
	cols, rows := int(360/deg+0.5), int((north-south)/deg+0.5)
	var runs []byte
	cur, n, nruns := -1, 0, 0
	flush := func() {
		if n > 0 {
			runs = binary.AppendUvarint(binary.AppendUvarint(runs, uint64(cur)), uint64(n))
			nruns++
		}
	}
	has := map[string]bool{}
	for r := 0; r < rows; r++ {
		for c := 0; c < cols; c++ {
			x, y := -180+(float64(c)+0.5)*deg, north-(float64(r)+0.5)*deg
			best := at(countries, x, y)
			if best == nil {
				votes := map[*country]int{}
				for a := 0; a < 3; a++ {
					for b := 0; b < 3; b++ {
						if k := at(countries, -180+(float64(c)+0.2+0.3*float64(a))*deg, north-(float64(r)+0.2+0.3*float64(b))*deg); k != nil {
							votes[k]++
						}
					}
				}
				for k, v := range votes {
					if v >= 3 && (best == nil || v > votes[best] || v == votes[best] && k.code < best.code) {
						best = k
					}
				}
			}
			v := 0
			if best != nil {
				v = index[best.code]
				has[best.code] = true
			}
			if v == cur {
				n++
			} else {
				flush()
				cur, n = v, 1
			}
		}
	}
	flush()
	var spots []string
	for _, c := range countries {
		if has[c.code] {
			continue
		}
		col, row := (c.label[0]+180)/deg, (north-c.label[1])/deg
		if row >= 0 && row < float64(rows) {
			spots = append(spots, fmt.Sprintf("[%q, %.2f, %.2f]", c.code, col, row))
		}
	}
	var out bytes.Buffer
	fmt.Fprintf(&out, `// A finer grid of the dashboard's world map for zooming in: %g-degree
// cells over map.js's extent (78°N to 58°S). From Natural Earth's countries,
// public domain, v5.1.2 (50m); made by scripts/countrymask.go, not by hand.

export const COLS = %d;
export const ROWS = %d;

// RUNS are the cells row by row from the north, as varint pairs: the index
// of the country in countries.js's CODES (0: the sea), and how many cells.
export const RUNS = "%s";

// SPOTS are [code, column, row] at the label point of a country with no
// cell at this size.
export const SPOTS = [
  %s,
];
`, deg, cols, rows, base64.StdEncoding.EncodeToString(runs), strings.Join(spots, ",\n  "))
	check(os.WriteFile(file, out.Bytes(), 0o644))
	fmt.Printf("%s: %d by %d, %d runs (%d bytes), %d countries with cells, %d spots\n", file, cols, rows, nruns, len(runs), len(has), len(spots))
}

func find(cs []*country, code string) *country {
	for _, c := range cs {
		if c.code == code {
			return c
		}
	}
	return nil
}

// at is the country (x, y) lies in, or nil.
func at(cs []*country, x, y float64) *country {
	for _, c := range cs {
		for i, p := range c.polygons {
			if b := c.boxes[i]; x < b[0] || x > b[2] || y < b[1] || y > b[3] {
				continue
			}
			if inside(x, y, p[0]) {
				hole := false
				for _, h := range p[1:] {
					hole = hole || inside(x, y, h)
				}
				if !hole {
					return c
				}
			}
		}
	}
	return nil
}

// inside reports whether (x, y) is inside the ring, by the even-odd rule.
func inside(x, y float64, r []point) bool {
	in := false
	for i, j := 0, len(r)-1; i < len(r); j, i = i, i+1 {
		xi, yi, xj, yj := r[i][0], r[i][1], r[j][0], r[j][1]
		if (yi > y) != (yj > y) && x < (xj-xi)*(y-yi)/(yj-yi)+xi {
			in = !in
		}
	}
	return in
}

func check(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
