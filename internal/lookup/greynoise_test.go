package lookup

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

// greyNoise answers as GreyNoise's community API does.
func greyNoise(path string) (int, string) {
	switch strings.TrimPrefix(path, "/v3/community/") {
	case "203.0.113.7":
		return 200, `{"ip":"203.0.113.7","noise":true,"riot":false,"classification":"malicious","name":"unknown\u0007 scanner","link":"https://viz.greynoise.io/ip/203.0.113.7","last_seen":"2026-11-20"}`
	case "198.51.100.9":
		return 404, `{"ip":"198.51.100.9","noise":false,"riot":false,"message":"IP not observed scanning the internet or contained in RIOT data set."}`
	case "192.0.2.44":
		return 429, ``
	case "192.0.2.55":
		return 401, ``
	}
	return 200, `{"noise":false,"riot":true,"classification":"benign","name":"Example CDN"}`
}

// GreyNoise is one of the lookups: its definition asks the community API
// with the key in its key header, reads its answer into the fields rules
// see as client.lookups.greynoise, takes 404 for an address it never saw,
// and stops for the day at a 429.
func TestGreyNoiseDefinition(t *testing.T) {
	ctx := context.Background()
	srv, got := fakeService(t, greyNoise)
	c := defClient(t, "greynoise", srv, "gn-key", nil)

	a, err := c.Lookup(ctx, addr("203.0.113.7"))
	if err != nil || !a.Found || a.Values["classification"] != "malicious" || a.Values["noise"] != true || a.Values["riot"] != false ||
		a.Values["name"] != "unknown scanner" || a.Values["last_seen"] != "2026-11-20" {
		t.Fatalf("malicious: %+v %v", a, err)
	}
	got.mu.Lock()
	path, key := got.path, got.headers.Get("key")
	got.mu.Unlock()
	if path != "/v3/community/203.0.113.7" || key != "gn-key" {
		t.Errorf("asked %s with key %q", path, key)
	}
	if a, err := c.Lookup(ctx, addr("198.51.100.9")); err != nil || a.Found || a.Values["classification"] != "" || a.Values["noise"] != false {
		t.Errorf("never seen: %+v %v", a, err)
	}
	if a, err := c.Lookup(ctx, addr("192.0.2.66")); err != nil || a.Values["riot"] != true || a.Values["classification"] != "benign" {
		t.Errorf("a business service: %+v %v", a, err)
	}
	if _, err := c.Lookup(ctx, addr("192.0.2.55")); err == nil || strings.Contains(err.Error(), "gn-key") {
		t.Errorf("a refused key: %v", err)
	}
	if _, err := c.Lookup(ctx, addr("192.0.2.44")); err == nil || !c.Status().Full {
		t.Errorf("429: %v, %+v", err, c.Status())
	}
	if _, err := c.Lookup(ctx, addr("192.0.2.77")); !errors.Is(err, ErrFull) || !strings.Contains(err.Error(), "GreyNoise") {
		t.Errorf("past GreyNoise's limit: %v", err)
	}

	// Without a key it still asks, and sends none.
	k := defClient(t, "greynoise", srv, "", nil)
	if _, err := k.Lookup(ctx, addr("203.0.113.7")); err != nil {
		t.Fatalf("without a key: %v", err)
	}
	got.mu.Lock()
	defer got.mu.Unlock()
	if v, ok := got.headers["Key"]; ok {
		t.Errorf("a key went along: %q", v)
	}
}

// An answer the old GreyNoise lookups kept in Redis, under the same name
// and in another shape, is asked again, not read as one that found
// nothing.
func TestOldShapeAskedAgain(t *testing.T) {
	ctx := context.Background()
	srv, _ := fakeService(t, greyNoise)
	sh := &memShared{m: map[string]string{}, n: map[string]int64{}}
	sh.m["greynoise:203.0.113.7"] = `{"r":{"seen":true,"classification":"malicious","noise":true},"at":"` + time.Now().UTC().Format(time.RFC3339Nano) + `"}`
	c := defClient(t, "greynoise", srv, "", sh)
	a, err := c.Lookup(ctx, addr("203.0.113.7"))
	if err != nil || !a.Found || a.Values["classification"] != "malicious" {
		t.Fatalf("%+v %v", a, err)
	}
	if c.Status().Looked != 1 {
		t.Errorf("not asked again: %+v", c.Status())
	}
}
