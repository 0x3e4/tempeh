package main

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/0x3e4/tempeh/internal/api"
	"github.com/0x3e4/tempeh/internal/state"
)

func TestPrintShares(t *testing.T) {
	until := time.Date(2026, 11, 4, 12, 0, 0, 0, time.Local)
	var b bytes.Buffer
	printShareLink(&b, &api.ShareLink{URL: "https://shop.example.com/.tempeh/share/k9Vb2HfQx0LrT7wNpZcA1e",
		ShareInfo: state.ShareInfo{ID: "7791c77099404489", Detail: "summary", Views: 1, Expires: until}})
	if out := b.String(); !strings.HasPrefix(out, "https://shop.example.com/.tempeh/share/k9Vb2HfQx0LrT7wNpZcA1e\nsummary detail, one view, until 2026-11-04 12:00:00 (id 7791c77099404489)\n") {
		t.Errorf("%q", out)
	}
	b.Reset()
	printShares(&b, []state.ShareInfo{
		{ID: "7791c77099404489", Event: "6c1f0a9e2b7d4410", Host: "shop.example.com", Detail: "summary", Views: 1, Viewed: 1, Expires: until, By: "alex"},
		{ID: "c926214a40469d01", Event: "e315cba788403b43", Host: "shop.example.com", Detail: "technical", Views: 0, Viewed: 4, Expires: until},
	})
	out := b.String()
	if !strings.Contains(out, "1 of 1") || !strings.Contains(out, "technical  4 ") || !strings.Contains(out, "alex") {
		t.Errorf("%q", out)
	}
	b.Reset()
	printShares(&b, nil)
	if b.String() != "no shared links\n" {
		t.Errorf("%q", b.String())
	}
}
