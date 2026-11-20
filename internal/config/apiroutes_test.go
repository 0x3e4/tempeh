package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// An API whose requests can go to several routes, or to a route that picks
// by a condition or methods, is named; one served by one route is not.
func TestAPIRouteWarnings(t *testing.T) {
	load := func(body string) *Config {
		t.Helper()
		f := filepath.Join(t.TempDir(), "c.yaml")
		os.WriteFile(f, []byte(body), 0o644)
		c, err := Load(f)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	for name, c := range map[string]struct {
		routes string
		warn   bool
	}{
		"one route":            {"    - {path: /api, upstream: http://192.0.2.1}\n    - {upstream: http://192.0.2.2}\n", false},
		"split by a condition": {"    - {path: /api, when: 'req.headers[\"x-v\"] == \"2\"', upstream: http://192.0.2.1}\n    - {upstream: http://192.0.2.2}\n", true},
		"split by methods":     {"    - {path: /api, methods: [POST], upstream: http://192.0.2.1}\n    - {path: /api, upstream: http://192.0.2.2}\n", true},
		"a part elsewhere":     {"    - {path: /api/v2, upstream: http://192.0.2.1}\n    - {upstream: http://192.0.2.2}\n", true},
		"other paths only":     {"    - {path: /static, upstream: http://192.0.2.1}\n    - {path: /api, upstream: http://192.0.2.2}\n", false},
	} {
		cfg := load("routes:\n  shop.example.com:\n" + c.routes + "openapi:\n  apis:\n    - {host: shop.example.com, path: /api}\n")
		w := cfg.APIRouteWarnings()
		if (len(w) > 0) != c.warn {
			t.Errorf("%s: %v", name, w)
		}
		if c.warn && len(w) > 0 && !strings.Contains(w[0], "shop.example.com/api") {
			t.Errorf("%s: %q", name, w[0])
		}
	}
}

// Routes that send to the same backend, an API with a document of its
// own, and an API without a path are not named; *.domain routes are found.
func TestAPIRouteWarningsQuiet(t *testing.T) {
	load := func(body string) *Config {
		t.Helper()
		f := filepath.Join(t.TempDir(), "c.yaml")
		os.WriteFile(f, []byte(body), 0o644)
		c, err := Load(f)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	doc := filepath.Join(t.TempDir(), "api.json")
	os.WriteFile(doc, []byte(`{"openapi":"3.0.3","info":{"title":"t","version":"1"},"paths":{}}`), 0o644)
	split := "    - {path: /api/v2, upstream: http://192.0.2.1}\n    - {upstream: http://192.0.2.2}\n"
	for name, c := range map[string]struct {
		body string
		warn bool
	}{
		"same backend":  {"backends: {app: {upstream: http://192.0.2.1}}\nroutes:\n  shop.example.com:\n    - {path: /api/upload, backend: app, timeout: {read: 30m}}\n    - {backend: app}\nopenapi: {apis: [{host: shop.example.com, path: /api}]}\n", false},
		"file":          {"routes:\n  shop.example.com:\n" + split + "openapi: {apis: [{host: shop.example.com, path: /api, file: " + doc + "}]}\n", false},
		"no path":       {"routes:\n  shop.example.com:\n" + split + "openapi: {apis: [{host: shop.example.com}]}\n", false},
		"wildcard host": {"routes:\n  \"*.example.com\":\n" + split + "openapi: {apis: [{host: Shop.Example.com., path: /api}]}\n", true},
	} {
		cfg := load(c.body)
		if w := cfg.APIRouteWarnings(); (len(w) > 0) != c.warn {
			t.Errorf("%s: %v", name, w)
		}
	}
}
