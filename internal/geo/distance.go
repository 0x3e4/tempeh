package geo

import (
	"math"
	"strings"
	"sync"
)

// Distance between countries, for a login that moves faster than anyone
// travels: at least how far apart two countries' land is. It is measured
// on the dashboard's world map (cells.go), whose cells are 2 degrees: the
// nearest two of the countries' cells, less the most the cells add, so
// neighbours are 0 apart and a coast across a strait is too. A country too
// small for a cell is its spot on the map.

const (
	earthKM = 6371.0
	// cellReach is how far a 2-degree cell's centre is from its corners, at
	// the equator, where cells are widest: what a cell adds to a distance
	// between centres, at most.
	cellReach = 157.0
)

type place struct {
	x, y, z float64 // a unit vector
	reach   float64 // cellReach for a cell, 0 for a spot
}

var (
	placesOnce sync.Once
	places     map[string][]place
	distances  sync.Map // "AT US" -> float64
)

func unit(lon, lat float64) place {
	lo, la := lon*math.Pi/180, lat*math.Pi/180
	return place{x: math.Cos(la) * math.Cos(lo), y: math.Cos(la) * math.Sin(lo), z: math.Sin(la)}
}

func loadPlaces() {
	places = make(map[string][]place, len(countryCells)+len(countrySpots))
	for c, cells := range countryCells {
		for _, i := range cells {
			col, row := float64(int(i)%cellCols), float64(int(i)/cellCols)
			p := unit(-180+(col+0.5)*2, 78-(row+0.5)*2)
			p.reach = cellReach
			places[c] = append(places[c], p)
		}
	}
	for c, s := range countrySpots {
		if _, ok := places[c]; !ok {
			places[c] = []place{unit(-180+s[0]*2, 78-s[1]*2)}
		}
	}
}

// Distance is at least how many km apart the land of two countries is
// (ISO 3166-1 alpha-2), 0 for neighbours and for one country; false for a
// code the map does not have (T1, A1, XX).
func Distance(a, b string) (float64, bool) {
	a, b = strings.ToUpper(a), strings.ToUpper(b)
	placesOnce.Do(loadPlaces)
	pa, pb := places[a], places[b]
	if len(pa) == 0 || len(pb) == 0 {
		return 0, false
	}
	if a == b {
		return 0, true
	}
	key := a + " " + b
	if b < a {
		key = b + " " + a
	}
	if d, ok := distances.Load(key); ok {
		return d.(float64), true
	}
	best := math.Inf(1)
	for _, p := range pa {
		for _, q := range pb {
			// The angle between them; the cells' reach comes off after.
			dot := min(1, max(-1, p.x*q.x+p.y*q.y+p.z*q.z))
			if d := math.Acos(dot)*earthKM - p.reach - q.reach; d < best {
				best = d
			}
		}
	}
	best = max(0, best)
	distances.Store(key, best)
	return best, true
}
