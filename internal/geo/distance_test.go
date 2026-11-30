package geo

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// Distances are at least the real ones, and 0 for neighbours.
func TestDistance(t *testing.T) {
	for _, c := range []struct {
		a, b     string
		min, max float64 // km
	}{
		{"AT", "AT", 0, 0},
		{"AT", "DE", 0, 0},       // neighbours
		{"FR", "GB", 0, 0},       // across the Channel
		{"SG", "MY", 0, 200},     // a spot beside a neighbour
		{"AT", "US", 5000, 7000}, // Europe to Maine is about 5600 km
		{"de", "au", 9000, 13000},
		{"AT", "BR", 6500, 8800},
		{"JP", "KR", 0, 300},
		{"NZ", "AU", 1000, 2200}, // the Tasman Sea
	} {
		d, ok := Distance(c.a, c.b)
		if !ok || d < c.min || d > c.max {
			t.Errorf("%s-%s: %.0f km %v, want %.0f to %.0f", c.a, c.b, d, ok, c.min, c.max)
		}
		if back, _ := Distance(c.b, c.a); back != d {
			t.Errorf("%s-%s: %.0f one way, %.0f the other", c.a, c.b, d, back)
		}
	}
	for _, code := range []string{"T1", "XX", ""} {
		if _, ok := Distance("AT", code); ok {
			t.Errorf("%q has a distance", code)
		}
	}
}

// cells.go is what scripts/countrycells.go makes of the dashboard's map.
func TestCellsCurrent(t *testing.T) {
	if testing.Short() {
		t.Skip("runs the generator")
	}
	want, err := os.ReadFile("cells.go")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("no go command")
	}
	to := filepath.Join(t.TempDir(), "cells.out") // not .go: go run would take it for a source file
	cmd := exec.Command("go", "run", "scripts/countrycells.go", to)
	cmd.Dir = "../.."
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	got, err := os.ReadFile(to)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(want) {
		t.Error("cells.go was not made from the map as it is: run go run scripts/countrycells.go")
	}
}
