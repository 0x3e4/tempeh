package main

import (
	"log/slog"
	"path/filepath"
	"testing"
	"time"

	"github.com/0x3e4/tempeh/internal/engine"
	"github.com/0x3e4/tempeh/internal/learn"
)

func TestGoodBelow(t *testing.T) {
	for _, c := range []struct {
		th   engine.Thresholds
		want int
	}{
		{engine.Thresholds{Tarpit: 50, Block: 80}, 25},
		{engine.Thresholds{Challenge: 30, Tarpit: 50, Block: 80}, 15},
		{engine.Thresholds{Block: 80}, 40},
		{engine.Thresholds{Block: 1}, 1},
	} {
		if got := goodBelow(c.th); got != c.want {
			t.Errorf("%+v: %d, want %d", c.th, got, c.want)
		}
	}
}

// What was learned outlives a restart through its file.
func TestTrafficKeptInAFile(t *testing.T) {
	file := filepath.Join(t.TempDir(), "stats", "learned-traffic.json.gz")
	l := learn.New(learn.Config{})
	start := time.Now().Add(-5 * time.Hour)
	for h := 0; h < 3; h++ {
		l.Add(learn.Sample{Time: start.Add(time.Duration(h) * time.Hour), Host: "shop.example.com", Route: "/", Status: 200,
			Allowed: true, Country: "AT"})
	}
	if err := saveTraffic(nil, l, file); err != nil {
		t.Fatal(err)
	}
	l2 := learn.New(learn.Config{})
	restoreTraffic(nil, l2, file, slog.New(slog.DiscardHandler))
	if !l2.Known("shop.example.com", learn.Country, "AT") {
		t.Error("not restored from the file")
	}
}
