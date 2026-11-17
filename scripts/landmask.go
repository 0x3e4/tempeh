//go:build ignore

// landmask makes the land mask of the dashboard's world map
// (internal/api/dashboard/map.js) from world-atlas's land-50m.json, which
// is Natural Earth's land, public domain:
//
//	curl -sfLO https://cdn.jsdelivr.net/npm/world-atlas@2.0.2/land-50m.json
//	go run scripts/landmask.go land-50m.json
//
// It writes the mask into map.js: one bit per 2-degree cell, 180 columns
// from 180°W, 68 rows from 78°N to 58°S, set where the cell's centre is on
// land.
package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"regexp"
)

const (
	cols, rows   = 180, 68
	north, south = 78.0, -58.0
	target       = "internal/api/dashboard/map.js"
)

type topology struct {
	Transform struct {
		Scale     [2]float64 `json:"scale"`
		Translate [2]float64 `json:"translate"`
	} `json:"transform"`
	Arcs    [][][2]float64 `json:"arcs"`
	Objects struct {
		Land struct {
			Geometries []struct {
				Type string          `json:"type"`
				Arcs json.RawMessage `json:"arcs"`
			} `json:"geometries"`
		} `json:"land"`
	} `json:"objects"`
}

type point [2]float64

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: go run scripts/landmask.go land-50m.json")
		os.Exit(2)
	}
	raw, err := os.ReadFile(os.Args[1])
	check(err)
	var t topology
	check(json.Unmarshal(raw, &t))

	// The arcs, delta-encoded and quantized, as longitudes and latitudes.
	arcs := make([][]point, len(t.Arcs))
	for i, arc := range t.Arcs {
		var x, y float64
		for _, d := range arc {
			x += d[0]
			y += d[1]
			arcs[i] = append(arcs[i], point{x*t.Transform.Scale[0] + t.Transform.Translate[0], y*t.Transform.Scale[1] + t.Transform.Translate[1]})
		}
	}
	// ring joins a ring's arcs, its longitudes unwrapped: a ring that
	// crosses the antimeridian (Chukotka, Fiji) jumps from 180 to -180,
	// and that edge, straight across the whole map, would fill a band of
	// sea at its latitude. Unwrapped, it runs past 180 instead, and land
	// tests a cell at its longitude and 360 degrees either side.
	ring := func(ids []int) []point {
		var out []point
		for _, id := range ids {
			a := arcs[id]
			if id < 0 {
				a = reversed(arcs[^id])
			}
			if len(out) > 0 {
				a = a[1:]
			}
			out = append(out, a...)
		}
		for i := 1; i < len(out); i++ {
			for out[i][0]-out[i-1][0] > 180 {
				out[i][0] -= 360
			}
			for out[i][0]-out[i-1][0] < -180 {
				out[i][0] += 360
			}
		}
		// Then into one frame, its westernmost point in [-180, 180): a ring
		// unwrapped from a start past the antimeridian (Afro-Eurasia's,
		// from Chukotka) would sit 360 degrees off its holes (the Caspian
		// Sea), and the holes would no longer cut it.
		west := math.Inf(1)
		for _, p := range out {
			west = math.Min(west, p[0])
		}
		shift := -360 * math.Floor((west+180)/360)
		for i := range out {
			out[i][0] += shift
		}
		return out
	}
	var polygons [][][]point // each: the outer ring, then its holes
	for _, g := range t.Objects.Land.Geometries {
		var list [][][]int
		switch g.Type {
		case "Polygon":
			var p [][]int
			check(json.Unmarshal(g.Arcs, &p))
			list = [][][]int{p}
		case "MultiPolygon":
			check(json.Unmarshal(g.Arcs, &list))
		}
		for _, p := range list {
			var rings [][]point
			for _, r := range p {
				rings = append(rings, ring(r))
			}
			polygons = append(polygons, rings)
		}
	}
	in := func(x, y float64, p [][]point) bool {
		if !inside(x, y, p[0]) {
			return false
		}
		for _, h := range p[1:] {
			if inside(x, y, h) {
				return false
			}
		}
		return true
	}
	land := func(x, y float64) bool {
		for _, p := range polygons {
			for _, shift := range []float64{0, 360, -360} {
				if in(x+shift, y, p) {
					return true
				}
			}
		}
		return false
	}

	bits := make([]byte, (cols*rows+7)/8)
	n := 0
	for r := 0; r < rows; r++ {
		lat := north - (float64(r)+0.5)*(north-south)/rows
		for c := 0; c < cols; c++ {
			lon := -180 + (float64(c)+0.5)*360/cols
			if land(lon, lat) {
				i := r*cols + c
				bits[i>>3] |= 1 << (i & 7)
				n++
			}
		}
	}
	js, err := os.ReadFile(target)
	check(err)
	mask := regexp.MustCompile(`const MASK = "[^"]*";`)
	if !mask.Match(js) {
		check(fmt.Errorf("%s has no MASK line", target))
	}
	js = mask.ReplaceAll(js, []byte(`const MASK = "`+base64.StdEncoding.EncodeToString(bits)+`";`))
	check(os.WriteFile(target, bytes.ReplaceAll(js, []byte("\r\n"), []byte("\n")), 0o644))
	fmt.Printf("%d land cells of %d written to %s\n", n, cols*rows, target)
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

func reversed(a []point) []point {
	out := make([]point, len(a))
	for i, p := range a {
		out[len(a)-1-i] = p
	}
	return out
}

func check(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
