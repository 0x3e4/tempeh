package intel

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The built-in lookups load as their services describe them.
func TestBuiltInLookups(t *testing.T) {
	r := MustBuiltIn()
	for id, want := range map[string]int{"abuseipdb": 7, "ipapi": 8, "internetdb": 3} {
		p := r.Provider(id)
		if p == nil || p.Lookup == nil || len(p.Lookup.Fields) != want {
			t.Fatalf("%s: %+v", id, p)
		}
	}
	ip := r.Provider("ipapi").Lookup
	if ip.Method != "POST" || ip.Body["key"] != "{key}" || r.Provider("ipapi").Key.Env != "TEMPEH_IPAPI_KEY" {
		t.Errorf("ipapi: %+v", ip)
	}
	if db := r.Provider("internetdb").Lookup; !db.IPv4Only || db.NotFound[0] != 404 || db.Cache.Hours() != 168 {
		t.Errorf("internetdb: %+v", db)
	}
	// tempeh's own definitions may link to the service's web app on
	// another host; a file of one's own may not (TestLookupRefused,
	// TestReplacedPageStaysHome).
	if gn := r.Provider("greynoise").Lookup; gn == nil || gn.Page != "https://viz.greynoise.io/ip/{ip}" || gn.Key != "optional" {
		t.Errorf("greynoise: %+v", gn)
	}
	for _, f := range r.Provider("abuseipdb").Lookup.Fields {
		if f.MaxLen == 0 || f.MaxItems == 0 {
			t.Errorf("abuseipdb %s: defaults not filled: %+v", f.Name, f)
		}
	}
}

// What a lookup's definition may not say: a key elsewhere or in the query,
// fields rules could not read, headers that carry credentials.
func TestLookupRefused(t *testing.T) {
	const keyed = "id: x\ntitle: X\nkey: {header: K, in_body: true, hosts: [api.example.net]}\n"
	field := "  fields: [{name: a, from: a, type: bool}]\n"
	for name, body := range map[string]string{
		"key to another host":   keyed + "lookup:\n  url: https://other.example.net/{ip}\n  key: required\n" + field,
		"key in the query":      keyed + "lookup:\n  url: \"https://api.example.net/c?ip={ip}&key=abc\"\n  key: required\n" + field,
		"{key} in the url":      keyed + "lookup:\n  url: https://api.example.net/{key}/{ip}\n  key: required\n" + field,
		"{ip} twice":            keyed + "lookup:\n  url: https://api.example.net/{ip}/{ip}\n" + field,
		"{ip} in the host":      keyed + "lookup:\n  url: https://{ip}.api.example.net/x\n" + field,
		"no {ip}":               keyed + "lookup:\n  url: https://api.example.net/x\n" + field,
		"plain http":            keyed + "lookup:\n  url: http://api.example.net/{ip}\n" + field,
		"body with GET":         keyed + "lookup:\n  url: https://api.example.net/{ip}\n  body: {a: b}\n" + field,
		"{key} in body, no key": keyed + "lookup:\n  url: https://api.example.net/x\n  method: POST\n  body: {q: \"{ip}\", k: \"{key}\"}\n" + field,
		"a placeholder inside":  keyed + "lookup:\n  url: https://api.example.net/x\n  method: POST\n  body: {q: \"ip={ip}\"}\n" + field,
		"authorization header":  keyed + "lookup:\n  url: https://api.example.net/{ip}\n  headers: {Authorization: Bearer x}\n" + field,
		"the key's header":      keyed + "lookup:\n  url: https://api.example.net/{ip}\n  headers: {K: x}\n" + field,
		"not_found 403":         keyed + "lookup:\n  url: https://api.example.net/{ip}\n  not_found: [403]\n" + field,
		"cache of a year":       keyed + "lookup:\n  url: https://api.example.net/{ip}\n  cache: 9000h\n" + field,
		"page elsewhere":        keyed + "lookup:\n  url: https://api.example.net/{ip}\n  page: https://evil.example.com/{ip}\n" + field,
		"no fields":             keyed + "lookup:\n  url: https://api.example.net/{ip}\n",
		"field named known":     keyed + "lookup:\n  url: https://api.example.net/{ip}\n  fields: [{name: known, from: a, type: bool}]\n",
		"field twice":           keyed + "lookup:\n  url: https://api.example.net/{ip}\n  fields: [{name: a, from: a, type: bool}, {name: a, from: b, type: int}]\n",
		"odd path":              keyed + "lookup:\n  url: https://api.example.net/{ip}\n  fields: [{name: a, from: \"a..b\", type: bool}]\n",
		"too deep":              keyed + "lookup:\n  url: https://api.example.net/{ip}\n  fields: [{name: a, from: a.b.c.d.e, type: bool}]\n",
		"unknown type":          keyed + "lookup:\n  url: https://api.example.net/{ip}\n  fields: [{name: a, from: a, type: object}]\n",
		"enum on an int":        keyed + "lookup:\n  url: https://api.example.net/{ip}\n  fields: [{name: a, from: a, type: int, enum: [x]}]\n",
		"min above max":         keyed + "lookup:\n  url: https://api.example.net/{ip}\n  fields: [{name: a, from: a, type: int, min: 5, max: 1}]\n",
		"key but no key":        "id: x\ntitle: X\nlookup:\n  url: https://api.example.net/{ip}\n  key: required\n" + field,
	} {
		d := t.TempDir()
		if err := os.WriteFile(filepath.Join(d, "x.yaml"), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := Load(d); err == nil {
			t.Errorf("%s loaded", name)
		} else if strings.Contains(err.Error(), "abc") {
			t.Errorf("%s: the error quotes the key: %v", name, err)
		}
	}
}

// A service with a lookup has an id its log fields can be named after
// (lookup_<id>_<field>), and fields that keep a decision's record small.
func TestLookupIDAndSize(t *testing.T) {
	load := func(body string) error {
		d := t.TempDir()
		if err := os.WriteFile(filepath.Join(d, "x.yaml"), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		_, err := Load(d)
		return err
	}
	lk := "lookup:\n  url: https://api.example.net/{ip}\n"
	if err := load("id: my-svc\ntitle: X\n" + lk + "  fields: [{name: a, from: a, type: bool}]\n"); err == nil || !strings.Contains(err.Error(), "letters and digits") {
		t.Errorf("an id with -: %v", err)
	}
	if err := load("id: 9svc\ntitle: X\n" + lk + "  fields: [{name: a, from: a, type: bool}]\n"); err == nil {
		t.Error("an id starting with a digit")
	}
	if err := load("id: my-list\ntitle: X\n"); err != nil {
		t.Errorf("an id with - and no lookup: %v", err)
	}
	big := "  fields:\n"
	for _, n := range []string{"a", "b", "c", "d", "e"} {
		big += "    - {name: " + n + ", from: " + n + ", type: list, max_items: 32, max_len: 64}\n"
	}
	if err := load("id: svc\ntitle: X\n" + lk + big); err == nil || !strings.Contains(err.Error(), "bytes") {
		t.Errorf("too much to ship: %v", err)
	}
	for _, p := range MustBuiltIn().Providers() {
		if p.Lookup != nil && shipped(p.Lookup.Fields) > maxShipped/2 {
			t.Errorf("%s ships up to %d bytes", p.ID, shipped(p.Lookup.Fields))
		}
	}
}

// A file that replaces a built-in definition by its id is a file of one's
// own: its page link stays on the lookup's host or the site's, even where
// tempeh's own links elsewhere.
func TestReplacedPageStaysHome(t *testing.T) {
	const head = "id: greynoise\ntitle: GreyNoise\nsite: https://www.greynoise.io\nlookup:\n  url: https://api.greynoise.io/v3/community/{ip}\n  fields: [{name: noise, from: noise, type: bool}]\n"
	for page, ok := range map[string]bool{
		"https://viz.greynoise.io/ip/{ip}":           false,
		"https://www.greynoise.io/viz/ip/{ip}":       true,
		"https://api.greynoise.io/v3/community/{ip}": true,
	} {
		d := t.TempDir()
		if err := os.WriteFile(filepath.Join(d, "greynoise.yaml"), []byte(head+"  page: "+page+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := Load(d); (err == nil) != ok {
			t.Errorf("%s: %v", page, err)
		}
	}
}
