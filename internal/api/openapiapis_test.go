package api

import (
	"encoding/json"
	"net/http"
	"os"
	"strings"
	"testing"
)

const apisFile = `hosts: [api.example.com, shop.example.com]
openapi:
  apis:
    # the shop's, its document elsewhere
    - name: shop
      host: shop.example.com
      path: /api
      spec: https://docs.example.com/shop/openapi.json   # published there
    - host: api.example.com
`

func apisReport(t *testing.T, c actionClient) APIsConfig {
	t.Helper()
	var rep APIsConfig
	code, b := c.do("GET", "/api/openapi/apis", "", nil)
	if code != 200 {
		t.Fatalf("list: %d %s", code, b)
	}
	if err := json.Unmarshal([]byte(b), &rep); err != nil {
		t.Fatal(err)
	}
	return rep
}

func apiBody(t *testing.T, d APIDoc, version string) string {
	t.Helper()
	b, err := json.Marshal(APIRequest{API: d, Version: version})
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// APIs are added at the end, changed where they stand and taken out, in
// tempeh.yaml; a document's URL or file stays the file's.
func TestOpenAPIs(t *testing.T) {
	e := setupWith(t, apisFile)
	path := withConfigFile(t, e)
	withAudit(t, e)
	c := dashboardActions(t, e)

	rep := apisReport(t, c)
	if rep.File == nil || rep.File.Pending || len(rep.File.APIs) != 2 || rep.File.APIs[1].Name != "" || !rep.Config.Writes {
		t.Fatalf("the file's: %+v %+v", rep.File, rep.Config)
	}

	// Added, defaults left out.
	add := APIDoc{Name: "v2", Host: "API.example.com", Path: "/v2", Spec: "/v2/openapi.json", Refresh: "10m", MaxBody: "1M",
		Unchecked: []string{"/v2/docs"}}
	if code, b := c.do("POST", "/api/openapi/apis", apiBody(t, add, ""), nil); code != 200 {
		t.Fatalf("add: %d %s", code, b)
	}
	fileHas(t, path, "    - host: api.example.com\n    - name: v2\n      host: api.example.com\n      path: /v2\n      spec: /v2/openapi.json\n      unchecked:\n        - /v2/docs\n")
	if apis := e.a.Config().OpenAPI.APIs; len(apis) != 3 || apis[2].Name != "v2" {
		t.Fatalf("in effect: %+v", apis)
	}
	if code, _ := c.do("POST", "/api/openapi/apis", apiBody(t, add, ""), nil); code != http.StatusBadRequest {
		t.Errorf("a second v2: %d", code)
	}

	// Changed where it stands: its URL stays, the comment above it too.
	rep = apisReport(t, c)
	shop := rep.File.APIs[0]
	shop.Unchecked = []string{"/api/docs"}
	if code, b := c.do("PUT", "/api/openapi/apis/shop", apiBody(t, shop, rep.File.Version), nil); code != 200 {
		t.Fatalf("change: %d %s", code, b)
	}
	fileHas(t, path, "    # the shop's, its document elsewhere\n    - name: shop\n      host: shop.example.com\n      path: /api\n      spec: https://docs.example.com/shop/openapi.json\n      unchecked:\n        - /api/docs\n    - host: api.example.com\n")
	rep = apisReport(t, c)
	shop = rep.File.APIs[0]
	shop.Spec = "http://169.254.169.254/latest/meta-data/"
	if code, b := c.do("PUT", "/api/openapi/apis/shop", apiBody(t, shop, rep.File.Version), nil); code != http.StatusBadRequest || !strings.Contains(b, "tempeh.yaml") {
		t.Errorf("another URL: %d %s", code, b)
	}
	if code, _ := c.do("PUT", "/api/openapi/apis/shop", apiBody(t, rep.File.APIs[0], "stale"), nil); code != http.StatusConflict {
		t.Errorf("a stale change: %d", code)
	}

	// The unnamed one, by host and path; then out.
	rep = apisReport(t, c)
	plain := rep.File.APIs[1]
	plain.Spec = "none"
	if code, b := c.do("PUT", "/api/openapi/apis/api.example.com", apiBody(t, plain, rep.File.Version), nil); code != 200 {
		t.Fatalf("change the unnamed one: %d %s", code, b)
	}
	fileHas(t, path, "    - host: api.example.com\n      spec: none\n")
	rep = apisReport(t, c)
	if code, b := c.do("DELETE", "/api/openapi/apis/v2?version="+rep.File.Version, "", nil); code != 200 {
		t.Fatalf("remove: %d %s", code, b)
	}
	fileLacks(t, path, "name: v2")
	if code, _ := c.do("DELETE", "/api/openapi/apis/shop?version=stale", "", nil); code != http.StatusConflict {
		t.Errorf("a stale remove: %d", code)
	}
}

// A document URL's key (user, password, query) is never shown, to viewers
// or admins; sent back as shown, the URL with its key stays in the file.
func TestOpenAPISpecKeyHidden(t *testing.T) {
	e := setupWith(t, `hosts: [shop.example.com]
openapi:
  apis:
    - name: shop
      host: shop.example.com
      spec: https://docsuser:docspass@docs.example.com/shop/openapi.json?access_token=SECRET123#x
`)
	path := withConfigFile(t, e)
	withAudit(t, e)
	c := dashboardActions(t, e)

	const shown = "https://docs.example.com/shop/openapi.json"
	var viewer APIsConfig
	if code := e.call("GET", "/v1/openapi/apis", "reader", nil, &viewer); code != 200 || viewer.File == nil {
		t.Fatalf("a viewer's list: %d %+v", code, viewer.File)
	}
	rep := apisReport(t, c)
	for who, f := range map[string]*APIsFile{"viewer": viewer.File, "admin": rep.File} {
		b, _ := json.Marshal(f)
		if f.APIs[0].Spec != shown || strings.Contains(string(b), "docspass") || strings.Contains(string(b), "SECRET123") {
			t.Errorf("%s sees %s", who, b)
		}
	}

	shop := rep.File.APIs[0]
	shop.Refresh = "1h"
	if code, b := c.do("PUT", "/api/openapi/apis/shop", apiBody(t, shop, rep.File.Version), nil); code != 200 {
		t.Fatalf("change with the shown URL: %d %s", code, b)
	}
	fileHas(t, path, "spec: https://docsuser:docspass@docs.example.com/shop/openapi.json?access_token=SECRET123#x\n      refresh: 1h\n")

	for in, want := range map[string]string{
		"https://docsuser:docspass@docs.example.com/x": "https://docs.example.com/x",
		"https://docs.example.com/a?k=1":               "https://docs.example.com/a",
		"https://us%zzer@docs.example.com/":            "https://…",
		"/v2/openapi.json":                             "/v2/openapi.json",
		"none":                                         "none",
	} {
		if got := shownSpec(in); got != want {
			t.Errorf("shownSpec(%q) = %q, want %q", in, got, want)
		}
	}
}

// Where a document comes from is the upstream, from the dashboard: never a
// URL or a file a page names, and the rest as tempeh would load it.
func TestOpenAPIRefused(t *testing.T) {
	e := setupWith(t, apisFile)
	path := withConfigFile(t, e)
	c := dashboardActions(t, e)
	before, _ := os.ReadFile(path)
	ok := APIDoc{Host: "api.example.com", Path: "/v3"}
	for name, edit := range map[string]func(d *APIDoc){
		"a URL":              func(d *APIDoc) { d.Spec = "https://docs.example.com/openapi.json" },
		"an internal URL":    func(d *APIDoc) { d.Spec = "http://169.254.169.254/" },
		"a file":             func(d *APIDoc) { d.File = "/etc/passwd" },
		"an unclean spec":    func(d *APIDoc) { d.Spec = "/a/../openapi.json" },
		"a host not served":  func(d *APIDoc) { d.Host = "other.example.org" },
		"an unclean path":    func(d *APIDoc) { d.Path = "/v3/../x" },
		"a base":             func(d *APIDoc) { d.Base = "api" },
		"a short refresh":    func(d *APIDoc) { d.Refresh = "1s" },
		"a refresh":          func(d *APIDoc) { d.Refresh = "soon" },
		"a size":             func(d *APIDoc) { d.MaxBody = "1G" },
		"unchecked /":        func(d *APIDoc) { d.Unchecked = []string{"/"} },
		"an unchecked glob":  func(d *APIDoc) { d.Unchecked = []string{"/v3/*"} },
		"a name":             func(d *APIDoc) { d.Name = "a b" },
		"a taken name":       func(d *APIDoc) { d.Name = "shop" },
		"a taken default":    func(d *APIDoc) { d.Path = "" },
		"a document host":    func(d *APIDoc) { d.DocumentHost = "other.example.org" },
		"a wildcard, no doc": func(d *APIDoc) { d.Host = "*.example.com" },
	} {
		d := ok
		edit(&d)
		if code, b := c.do("POST", "/api/openapi/apis", apiBody(t, d, ""), nil); code != http.StatusBadRequest {
			t.Errorf("%s: %d %s", name, code, b)
		}
	}
	if after, _ := os.ReadFile(path); string(after) != string(before) {
		t.Fatalf("the file changed:\n%s", after)
	}
	// Viewers read, admins change.
	var rep APIsConfig
	if code := e.call("GET", "/v1/openapi/apis", "reader", nil, &rep); code != 200 || rep.File == nil {
		t.Errorf("a viewer reads: %d", code)
	}
	if code := e.call("POST", "/v1/openapi/apis", "reader", []byte(apiBody(t, ok, "")), nil); code != http.StatusForbidden {
		t.Errorf("a viewer adds: %d", code)
	}
}

// Without any API, none is pending; the first one makes the section.
func TestOpenAPIFirst(t *testing.T) {
	e := setupWith(t, "hosts: [api.example.com]\n")
	path := withConfigFile(t, e)
	c := dashboardActions(t, e)
	if rep := apisReport(t, c); rep.File == nil || rep.File.Pending || rep.File.Version != "absent" {
		t.Fatalf("none yet: %+v", rep.File)
	}
	if code, b := c.do("POST", "/api/openapi/apis", apiBody(t, APIDoc{Host: "api.example.com", Path: "/api", Spec: "auto"}, ""), nil); code != 200 {
		t.Fatalf("add: %d %s", code, b)
	}
	fileHas(t, path, "\nopenapi:\n  apis:\n    - host: api.example.com\n      path: /api\n")
	if rep := apisReport(t, c); rep.File.Pending || len(e.a.Config().OpenAPI.APIs) != 1 {
		t.Errorf("after the first: %+v", rep.File)
	}
}
