package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestCookieNames(t *testing.T) {
	load := func(yaml string) (*Config, error) {
		f := filepath.Join(t.TempDir(), "tempeh.yaml")
		if err := os.WriteFile(f, []byte("upstream: http://127.0.0.1:8081\n"+yaml), 0o644); err != nil {
			t.Fatal(err)
		}
		return Load(f)
	}
	if c, err := load(""); err != nil || c.VisitorCookie.Name != "tempeh_visit" || c.Challenge.Cookie != "tempeh_clearance" {
		t.Fatalf("defaults: %+v %q %v", c.VisitorCookie, c.Challenge.Cookie, err)
	}
	if c, err := load("visitor_cookie: {name: _v}\nchallenge: {cookie: cf_ok}\n"); err != nil || c.VisitorCookie.Name != "_v" || c.Challenge.Cookie != "cf_ok" {
		t.Fatalf("set: %+v %q %v", c.VisitorCookie, c.Challenge.Cookie, err)
	}
	for _, bad := range []string{
		"visitor_cookie: {name: \"\"}\n",
		"visitor_cookie: {name: \"a b\"}\n",
		"visitor_cookie: {name: \"a=b\"}\n",
		"challenge: {cookie: \"a;b\"}\n",
		"challenge: {cookie: \"ä\"}\n",
		"challenge: {cookie: \"__Host-c\"}\n",
		"visitor_cookie: {name: \"__secure-v\"}\n",
		"visitor_cookie: {name: same}\nchallenge: {cookie: same}\n",
		"challenge: {cookie: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa}\n",
	} {
		if _, err := load(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}
