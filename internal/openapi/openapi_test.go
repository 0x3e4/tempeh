package openapi

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// A document the way FastAPI writes one: OpenAPI 3.1, JSON, mounted below
// /api.
const fastapi = `{
  "openapi": "3.1.0",
  "info": {"title": "Shop", "version": "2.4.0"},
  "servers": [{"url": "/api"}],
  "paths": {
    "/items": {
      "get": {
        "operationId": "list_items",
        "parameters": [
          {"name": "limit", "in": "query", "schema": {"type": "integer", "minimum": 1, "maximum": 100}},
          {"name": "tag", "in": "query", "schema": {"type": "array", "items": {"type": "string", "enum": ["new", "sale"]}}},
          {"name": "X-Request-Id", "in": "header", "required": false, "schema": {"type": "string", "format": "uuid", "maxLength": 36}}
        ]
      },
      "post": {
        "operationId": "create_item",
        "requestBody": {"required": true, "content": {"application/json": {"schema": {"$ref": "#/components/schemas/ItemIn"}}}}
      }
    },
    "/items/{item_id}": {
      "parameters": [{"name": "item_id", "in": "path", "required": true, "schema": {"type": "integer"}}],
      "get": {"operationId": "get_item"},
      "delete": {"operationId": "delete_item"}
    },
    "/items/latest": {"get": {"operationId": "latest_item"}},
    "/files/{name}.json": {"get": {"operationId": "file"}},
    "/login": {
      "post": {
        "operationId": "login",
        "requestBody": {"content": {"application/x-www-form-urlencoded": {"schema": {
          "type": "object", "required": ["username", "password"],
          "properties": {"username": {"type": "string"}, "password": {"type": "string"}, "remember": {"type": "boolean"}}
        }}}}
      }
    }
  },
  "components": {
    "schemas": {
      "ItemIn": {
        "type": "object",
        "required": ["name", "price"],
        "additionalProperties": false,
        "properties": {
          "name": {"type": "string", "minLength": 1, "maxLength": 20},
          "price": {"type": "number", "exclusiveMinimum": 0, "multipleOf": 0.01},
          "tags": {"type": "array", "items": {"type": "string"}, "maxItems": 3, "uniqueItems": true},
          "parent": {"anyOf": [{"$ref": "#/components/schemas/ItemIn"}, {"type": "null"}]},
          "kind": {"oneOf": [{"const": "physical"}, {"const": "digital"}]}
        }
      }
    }
  }
}`

// OpenAPI 3.0 in YAML: nullable, readOnly, boolean exclusiveMaximum.
const petstore = `
openapi: 3.0.3
info: {title: Pets, version: "1"}
paths:
  /pets:
    post:
      requestBody:
        content:
          application/json:
            schema: {$ref: '#/components/schemas/Pet'}
      responses:
        201: {description: created}
  /pets/{petId}:
    put:
      parameters:
        - {name: petId, in: path, required: true, schema: {type: string, pattern: '^[a-z0-9-]+$'}}
      requestBody:
        required: true
        content:
          application/json:
            schema: {$ref: '#/components/schemas/Pet'}
components:
  schemas:
    Pet:
      type: object
      required: [id, name]
      properties:
        id: {type: integer, readOnly: true}
        name: {type: string}
        age: {type: integer, maximum: 30, exclusiveMaximum: true}
        owner: {type: string, nullable: true}
`

func get(q string) url.Values {
	v, _ := url.ParseQuery(q)
	return v
}

func TestCheck(t *testing.T) {
	shop, err := Load([]byte(fastapi))
	if err != nil {
		t.Fatal(err)
	}
	if shop.Base != "/api" || shop.Operations() != 7 || shop.Title != "Shop" || shop.Version != "2.4.0" {
		t.Fatalf("loaded %+v, %d operations", shop, shop.Operations())
	}
	pets, err := Load([]byte(petstore))
	if err != nil {
		t.Fatal(err)
	}
	headers := func(h map[string]string) func(string) (string, bool) {
		return func(n string) (string, bool) { v, ok := h[n]; return v, ok }
	}
	jsonBody := func(b string) Request {
		return Request{ContentType: "application/json; charset=utf-8", HasBody: true, BodyKnown: true, Body: []byte(b)}
	}
	with := func(r Request, method, path string) *Request {
		r.Method, r.Path = method, path
		return &r
	}
	for _, c := range []struct {
		name string
		spec *Spec
		req  *Request
		op   string
		want []string // violations, or "unknown:path" / "unknown:method"
	}{
		{"plain get", shop, &Request{Method: "GET", Path: "/items", Query: get("limit=10&tag=new&tag=sale")}, "list_items", nil},
		{"trailing slash", shop, &Request{Method: "GET", Path: "/items/"}, "list_items", nil},
		{"head is get", shop, &Request{Method: "HEAD", Path: "/items"}, "list_items", nil},
		{"preflight", shop, &Request{Method: "OPTIONS", Path: "/items/7"}, "OPTIONS /items/{item_id}", nil},
		{"literal beats template", shop, &Request{Method: "GET", Path: "/items/latest"}, "latest_item", nil},
		{"path parameter", shop, &Request{Method: "GET", Path: "/items/42"}, "get_item", nil},
		{"partial template", shop, &Request{Method: "GET", Path: "/files/report.json"}, "file", nil},
		{"bad path parameter", shop, &Request{Method: "DELETE", Path: "/items/abc"}, "delete_item", []string{"path.item_id: must be an integer"}},
		{"unknown path", shop, &Request{Method: "GET", Path: "/admin"}, "", []string{"unknown:path"}},
		{"too deep", shop, &Request{Method: "GET", Path: "/items/1/2"}, "", []string{"unknown:path"}},
		{"unknown method", shop, &Request{Method: "PATCH", Path: "/items/1"}, "", []string{"unknown:method"}},
		{"query out of range", shop, &Request{Method: "GET", Path: "/items", Query: get("limit=500")}, "list_items", []string{"query.limit: is more than 100"}},
		{"query not a number", shop, &Request{Method: "GET", Path: "/items", Query: get("limit=abc")}, "list_items", []string{"query.limit: must be an integer"}},
		{"query enum in array", shop, &Request{Method: "GET", Path: "/items", Query: get("tag=new&tag=x")}, "list_items", []string{`query.tag[1]: must be one of "new", "sale"`}},
		{"header too long", shop, &Request{Method: "GET", Path: "/items", Header: headers(map[string]string{"x-request-id": strings.Repeat("a", 40)})},
			"list_items", []string{"header.x-request-id: is longer than 36 characters"}},
		{"body ok", shop, with(jsonBody(`{"name":"Lamp","price":19.99,"tags":["a","b"],"parent":null,"kind":"digital"}`), "POST", "/items"), "create_item", nil},
		{"body recursive", shop, with(jsonBody(`{"name":"Lamp","price":1,"parent":{"name":"Room","price":2,"parent":{"name":"House","price":3}}}`), "POST", "/items"), "create_item", nil},
		{"body missing", shop, &Request{Method: "POST", Path: "/items"}, "create_item", []string{"body: is required"}},
		{"body not json", shop, with(jsonBody(`{"name":`), "POST", "/items"), "create_item", []string{"body: is not valid JSON"}},
		{"body two values", shop, with(jsonBody(`{"name":"a","price":1} {}`), "POST", "/items"), "create_item", []string{"body: is not valid JSON (more after the value)"}},
		{"body wrong type", shop, with(Request{ContentType: "text/xml", HasBody: true, BodyKnown: true, Body: []byte("<x/>")}, "POST", "/items"),
			"create_item", []string{"body: is text/xml; it takes application/json"}},
		{"body violations", shop, with(jsonBody(`{"name":"","price":-1,"tags":["a","a","b","c"],"admin":true,"kind":"x"}`), "POST", "/items"), "create_item", []string{
			"body.admin: is not a property it may have",
			"body.kind: matches none of the schemas it may be (a schema; a schema)",
			"body.name: is shorter than 1 characters",
			"body.price: must be more than 0",
			"body.tags: has more than 3 items",
			"body.tags: has the same item twice (0 and 1)",
		}},
		{"body precision", shop, with(jsonBody(`{"name":"a","price":0.015}`), "POST", "/items"), "create_item", []string{"body.price: is not a multiple of 1/100"}},
		{"body nested", shop, with(jsonBody(`{"name":"a","price":1,"parent":{"name":5,"price":1}}`), "POST", "/items"), "create_item",
			[]string{"body.parent: matches none of the schemas it may be (an object; null)"}},
		{"body too large", shop, with(Request{ContentType: "application/json", HasBody: true}, "POST", "/items"), "create_item", nil},
		{"body where none", shop, with(jsonBody(`{}`), "GET", "/items/1"), "get_item", []string{"body: is sent, but the operation takes none"}},
		{"form ok", shop, with(Request{ContentType: "application/x-www-form-urlencoded", HasBody: true, BodyKnown: true, Body: []byte("username=a&password=b&remember=true")}, "POST", "/login"), "login", nil},
		{"form bad", shop, with(Request{ContentType: "application/x-www-form-urlencoded", HasBody: true, BodyKnown: true, Body: []byte("username=a&remember=maybe")}, "POST", "/login"), "login",
			[]string{"body.password: is required", "body.remember: must be true or false"}},
		{"3.0 readOnly not required", pets, with(jsonBody(`{"name":"Rex","owner":null}`), "POST", "/pets"), "POST /pets", nil},
		{"3.0 exclusive maximum", pets, with(jsonBody(`{"name":"Rex","age":30}`), "POST", "/pets"), "POST /pets", []string{"body.age: must be less than 30"}},
		{"3.0 not nullable", pets, with(jsonBody(`{"name":null}`), "POST", "/pets"), "POST /pets", []string{"body.name: must be a string"}},
		{"3.0 pattern", pets, with(jsonBody(`{"name":"Rex"}`), "PUT", "/pets/REX!"), "PUT /pets/{petId}", []string{"path.petId: does not match ^[a-z0-9-]+$"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			res := c.spec.Check(c.req)
			got := res.Violations
			if res.Unknown != "" {
				got = []string{"unknown:" + res.Unknown}
			}
			if res.Operation != c.op || !slices.Equal(got, c.want) {
				t.Errorf("got %q %q, want %q %q", res.Operation, got, c.op, c.want)
			}
		})
	}
	if res := shop.Check(with(Request{ContentType: "application/json", HasBody: true}, "POST", "/items")); !res.BodyUnchecked {
		t.Error("a body tempeh did not have is not reported as unchecked")
	}
}

func TestLoadRefuses(t *testing.T) {
	for name, doc := range map[string]string{
		"swagger 2":  `{"swagger": "2.0", "paths": {}}`,
		"no version": `{"paths": {}}`,
		"not a map":  `[1, 2]`,
		"bad json":   `{"openapi": "3.1.0"`,
		"bad yaml":   "openapi: [3",
		"bomb":       "openapi: 3.0.0\na: &a [x,x,x,x,x,x,x,x,x,x]\nb: &b [*a,*a,*a,*a,*a,*a,*a,*a,*a,*a]\nc: &c [*b,*b,*b,*b,*b,*b,*b,*b,*b,*b]\nd: &d [*c,*c,*c,*c,*c,*c,*c,*c,*c,*c]\ne: &e [*d,*d,*d,*d,*d,*d,*d,*d,*d,*d]\nf: &f [*e,*e,*e,*e,*e,*e,*e,*e,*e,*e]\ng: &g [*f,*f,*f,*f,*f,*f,*f,*f,*f,*f]\n",
		"open brace": `{"openapi": "3.1.0", "paths": {"/a/{b": {"get": {}}}}`,
	} {
		if _, err := Load([]byte(doc)); err == nil {
			t.Errorf("%s: loaded", name)
		}
	}
}

// A schema that refers to itself without end must not run away.
func TestSelfReference(t *testing.T) {
	s, err := Load([]byte(`{"openapi": "3.1.0", "paths": {"/x": {"post": {"requestBody": {"content": {"application/json": {"schema": {"$ref": "#/components/schemas/A"}}}}}}},
	  "components": {"schemas": {"A": {"$ref": "#/components/schemas/B"}, "B": {"allOf": [{"$ref": "#/components/schemas/A"}]}}}}`))
	if err != nil {
		t.Fatal(err)
	}
	res := s.Check(&Request{Method: "POST", Path: "/x", ContentType: "application/json", HasBody: true, BodyKnown: true, Body: []byte(`{}`)})
	if len(res.Violations) != 1 || !strings.Contains(res.Violations[0], "too large or nested too deep") {
		t.Errorf("got %q", res.Violations)
	}
}

func TestPrepare(t *testing.T) {
	dir := t.TempDir()
	good := filepath.Join(dir, "shop.json")
	bad := filepath.Join(dir, "bad.json")
	_ = os.WriteFile(good, []byte(fastapi), 0o600)
	_ = os.WriteFile(bad, []byte(`{"swagger":"2.0"}`), 0o600)
	apis := []API{{Host: "API.example.com.", Path: "/api"}, {Host: "*.example.com", File: good}}
	if err := Prepare(apis); err != nil {
		t.Fatal(err)
	}
	if a := apis[0]; a.Name != "api.example.com/api" || a.Spec != "auto" || a.Refresh != 10*time.Minute || a.MaxBody != 1<<20 {
		t.Errorf("defaults: %+v", a)
	}
	for name, a := range map[string]API{
		"no host":    {},
		"bad host":   {Host: "a*.example.com"},
		"port":       {Host: "example.com:443"},
		"bad path":   {Host: "example.com", Path: "api"},
		"both":       {Host: "example.com", Spec: "auto", File: good},
		"bad file":   {Host: "example.com", File: bad},
		"no file":    {Host: "example.com", File: filepath.Join(dir, "none")},
		"bad url":    {Host: "example.com", Spec: "ftp://example.com/x"},
		"messy path": {Host: "example.com", Spec: "/a/../b"},
		"fast":       {Host: "example.com", Refresh: time.Second},
	} {
		if err := Prepare([]API{a}); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestSet(t *testing.T) {
	var asked []string
	fetch := func(_ context.Context, host, p string) ([]byte, error) {
		asked = append(asked, host+p)
		if p == "/api/openapi.json" {
			return []byte(fastapi), nil
		}
		return nil, errors.New("HTTP 404")
	}
	set := NewSet(fetch, slog.New(slog.NewTextHandler(io.Discard, nil)))
	apis := []API{{Host: "shop.example.com"}}
	if err := Prepare(apis); err != nil {
		t.Fatal(err)
	}
	set.Configure(apis)
	if b := set.For("shop.example.com", "/api/items"); b != nil {
		t.Fatal("covered before the document was in")
	}
	waitLoaded(t, set)
	if !slices.Equal(asked, []string{"shop.example.com/openapi.json", "shop.example.com/openapi.yaml", "shop.example.com/api/openapi.json"}) {
		t.Errorf("asked %q", asked)
	}
	for p, want := range map[string]string{
		"/api/items":        "/items",
		"/api":              "/",
		"/":                 "", // the site, not the API below /api
		"/assets/app.js":    "",
		"/api/openapi.json": "", // the document itself
		"/apiary":           "",
	} {
		b := set.For("SHOP.example.com:443", p)
		switch {
		case want == "" && b != nil:
			t.Errorf("%s: covered as %q", p, b.Path)
		case want != "" && (b == nil || b.Path != want):
			t.Errorf("%s: got %+v, want %q", p, b, want)
		}
	}
	if b := set.For("other.example.com", "/api/items"); b != nil {
		t.Error("another host is covered")
	}
	st := set.Status()
	if len(st) != 1 || !st[0].Loaded || st[0].From != "upstream /api/openapi.json" || st[0].Operations != 7 || st[0].Base != "/api" {
		t.Errorf("status %+v", st)
	}

	// A reload that keeps the API keeps its document; asked again, the
	// path found first.
	set.Configure(apis)
	if set.For("shop.example.com", "/api/items") == nil {
		t.Error("reload dropped the document")
	}
	if c := candidates("/v1", "/api/openapi.json"); c[0] != "/api/openapi.json" || c[1] != "/v1/openapi.json" {
		t.Errorf("candidates %q", c[:2])
	}
}

func waitLoaded(t *testing.T, set *Set) {
	t.Helper()
	for range 200 {
		if st := set.Status(); len(st) > 0 && (st[0].Loaded || st[0].Error != "") {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("document never loaded")
}

func TestSetPath(t *testing.T) {
	set := NewSet(func(context.Context, string, string) ([]byte, error) {
		return []byte(`{"openapi":"3.0.0","paths":{"/v1/users":{"get":{}}}}`), nil
	}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	apis := []API{{Host: "example.com", Path: "/api", Base: "/api"}}
	_ = Prepare(apis)
	set.Configure(apis)
	set.For("example.com", "/api/v1/users")
	waitLoaded(t, set)
	if b := set.For("example.com", "/api/v1/users"); b == nil || b.Path != "/v1/users" {
		t.Fatalf("got %+v", b)
	}
	if b := set.For("example.com", "/other"); b != nil {
		t.Error("a path outside the API is covered")
	}
}

// Unchecked paths (the API's own documentation pages) and what is below
// them are not checked against the document, and what was learned there
// before no longer counts as missing from it.
func TestUnchecked(t *testing.T) {
	set := NewSet(func(context.Context, string, string) ([]byte, error) {
		return []byte(`{"openapi":"3.0.0","paths":{"/v1/users":{"get":{}}}}`), nil
	}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	apis := []API{{Host: "example.com", Path: "/api", Base: "/api"}}
	_ = Prepare(apis)
	set.Configure(apis)
	set.For("example.com", "/api/v1/users")
	waitLoaded(t, set)
	b := set.For("example.com", "/api/docs")
	set.Learn(b, &Seen{Method: "GET", Path: b.Path, Route: b.Path, Status: 200, Time: time.Now()})
	if st := set.Status(); st[0].Learned != 1 || st[0].Undocumented != 1 {
		t.Fatalf("before: %+v", st[0])
	}

	apis[0].Unchecked = []string{"/api/docs", "/api/redoc"}
	if err := Prepare(apis); err != nil {
		t.Fatal(err)
	}
	set.Configure(apis)
	set.For("example.com", "/api/v1/users")
	waitLoaded(t, set)
	for p, covered := range map[string]bool{"/api/docs": false, "/api/docs/oauth2-redirect": false, "/api/redoc": false,
		"/api/docsx": true, "/api/v1/users": true} {
		if got := set.For("example.com", p) != nil; got != covered {
			t.Errorf("%s: covered %v, want %v", p, got, covered)
		}
	}
	if st := set.Status(); st[0].Learned != 0 || st[0].Undocumented != 0 {
		t.Errorf("after: %+v", st[0])
	}
	if eps, _ := set.Endpoints(apis[0].Name); len(eps) != 0 {
		t.Errorf("endpoints after: %+v", eps)
	}
	for _, bad := range []string{"docs", "/", "/api/../docs", "/api/docs*", "/api/{id}"} {
		if err := Prepare([]API{{Host: "example.com", Unchecked: []string{bad}}}); err == nil {
			t.Errorf("unchecked %q taken", bad)
		}
	}
}

// Regression: a spec URL's credentials (user and password, a key in the
// query) are not shown in the status that viewers read, loaded or not, nor
// in the error net/http writes the URL into.
func TestStatusHidesSpecURLCredentials(t *testing.T) {
	docs := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("access_token") != "TOKEN123" {
			http.Error(w, "no", http.StatusForbidden)
			return
		}
		io.WriteString(w, `{"openapi":"3.0.0","info":{"title":"t","version":"1"},"paths":{"/items":{"get":{}}}}`)
	}))
	defer docs.Close()
	u, _ := url.Parse(docs.URL)
	apis := []API{
		{Host: "a.example.com", Spec: "http://docs-user:s3cr3t-pass@" + u.Host + "/openapi.json?access_token=TOKEN123"},
		{Host: "b.example.com", Spec: "http://docs-user:s3cr3t-pass@127.0.0.1:1/openapi.json?access_token=TOKEN456"},
	}
	if err := Prepare(apis); err != nil {
		t.Fatal(err)
	}
	set := NewSet(nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
	set.Configure(apis)
	set.For("a.example.com", "/items")
	set.For("b.example.com", "/items")
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		st := set.Status()
		if len(st) == 2 && (st[0].Loaded || st[0].Error != "") && (st[1].Loaded || st[1].Error != "") {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	st := set.Status()
	for _, s := range st {
		all := s.Source + " " + s.From + " " + s.Error
		for _, secret := range []string{"s3cr3t-pass", "docs-user", "TOKEN123", "TOKEN456"} {
			if strings.Contains(all, secret) {
				t.Errorf("%s shows %s: %+v", s.Name, secret, s)
			}
		}
	}
	if !st[0].Loaded || st[1].Error == "" {
		t.Errorf("one should be loaded and one failing: %+v", st)
	}
}

// Regression: a *. API whose document comes from the upstream needs a
// fixed document_host, so no request's Host decides the document every
// subdomain is checked against; and it is fetched under that name only.
func TestWildcardDocumentHost(t *testing.T) {
	for name, a := range map[string]API{
		"auto without document_host": {Host: "*.example.com"},
		"path without document_host": {Host: "*.example.com", Spec: "/api/openapi.json"},
		"document_host elsewhere":    {Host: "*.example.com", DocumentHost: "shop.example.org"},
		"document_host a wildcard":   {Host: "*.example.com", DocumentHost: "*.example.com"},
		"document_host, exact host":  {Host: "shop.example.com", DocumentHost: "shop.example.com"},
		"document_host with a URL":   {Host: "*.example.com", Spec: "https://docs.example.net/o.json", DocumentHost: "a.example.com"},
	} {
		if err := Prepare([]API{a}); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	var mu sync.Mutex
	var hosts []string
	set := NewSet(func(_ context.Context, host, p string) ([]byte, error) {
		mu.Lock()
		hosts = append(hosts, host)
		mu.Unlock()
		return []byte(`{"openapi":"3.0.0","info":{"title":"t","version":"1"},"paths":{"/items":{"get":{}}}}`), nil
	}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	apis := []API{{Host: "*.example.com", DocumentHost: "Shop.Example.com."}}
	if err := Prepare(apis); err != nil {
		t.Fatal(err)
	}
	set.Configure(apis)
	set.For("evil.example.com", "/items")
	waitLoaded(t, set)
	mu.Lock()
	defer mu.Unlock()
	for _, h := range hosts {
		if h != "shop.example.com" {
			t.Errorf("document fetched under %s", h)
		}
	}
}

// Regression: a body key that is a declared property only without case
// ("ROLE" for role) is a violation. As an additional property it passed
// unchecked, while Go's encoding/json binds it to the property, so
// {"role":"user","ROLE":"admin"} passed an enum [user] that the upstream
// then bound as admin.
func TestCaseFoldedKeys(t *testing.T) {
	sp, err := Load([]byte(`{"openapi":"3.0.3","info":{"title":"t","version":"1"},"paths":{"/users":{"post":{
	  "requestBody":{"content":{"application/json":{"schema":{"type":"object","required":["name"],
	    "properties":{"name":{"type":"string"},"role":{"type":"string","enum":["user"]}}}}}},
	  "responses":{"201":{"description":"made"}}}}}}`))
	if err != nil {
		t.Fatal(err)
	}
	check := func(body string) []string {
		res := sp.Check(&Request{Method: "POST", Path: "/users", ContentType: "application/json", HasBody: true, BodyKnown: true, Body: []byte(body)})
		return res.Violations
	}
	if v := check(`{"name":"a","role":"user","extra":1}`); len(v) != 0 {
		t.Errorf("fine body: %v", v)
	}
	for _, body := range []string{
		`{"name":"a","role":"user","ROLE":"admin"}`,
		`{"name":"a","Role":"admin"}`,
		`{"name":"a","rOLE":"admin"}`,
		`{"NAME":"a","name":"b"}`,
	} {
		if v := check(body); len(v) == 0 || !strings.Contains(strings.Join(v, " "), "only in case") {
			t.Errorf("%s: %v", body, v)
		}
	}
}

// A path parameter is one segment, and an encoded slash stays in it: a
// client that sends /targets/ghcr.io%2Forg%2Fimage:1/history names the
// target ghcr.io/org/image:1. A dot hidden between encoded slashes falls
// back to the decoded path, which an upstream that decodes would route.
func TestEncodedSlashInPathParameter(t *testing.T) {
	sp, err := Load([]byte(`{"openapi":"3.0.3","info":{"title":"t","version":"1"},"paths":{
	  "/scans/targets/{target}":{"get":{"parameters":[{"name":"target","in":"path","required":true,"schema":{"type":"string"}}],"responses":{"200":{"description":"ok"}}}},
	  "/scans/targets/{target}/history":{"get":{"parameters":[{"name":"target","in":"path","required":true,"schema":{"type":"string"}}],"responses":{"200":{"description":"ok"}}}}}}`))
	if err != nil {
		t.Fatal(err)
	}
	check := func(raw string) Result {
		norm := path.Clean("/" + mustUnescape(t, raw))
		b := &Bound{Spec: sp, base: "/api/v1", Path: strings.TrimPrefix(norm, "/api/v1")}
		return sp.Check(&Request{Method: "GET", Path: b.Path, Segments: b.Segments(raw)})
	}
	for raw, want := range map[string]string{
		"/api/v1/scans/targets/ghcr.io%2Forg%2Fimage%3A1":                      "GET /scans/targets/{target}",
		"/api/v1/scans/targets/ghcr.io%2Forg%2Fimage%3A1/history":              "GET /scans/targets/{target}/history",
		"/api/v1/scans/targets/https%3A%2F%2Fgit.example.com%2Fo%2Fr/history/": "GET /scans/targets/{target}/history",
		"/api/v1//scans/./targets/plain":                                       "GET /scans/targets/{target}",
	} {
		if res := check(raw); res.Unknown != "" || res.Operation != want {
			t.Errorf("%s: %+v, want %s", raw, res, want)
		}
	}
	// Dots between encoded slashes: the decoded path, which names no
	// operation here.
	if res := check("/api/v1/scans/targets/x%2F..%2F..%2Fadmin"); res.Unknown == "" {
		t.Errorf("a dot between encoded slashes matched %s", res.Operation)
	}
}

func mustUnescape(t *testing.T, s string) string {
	t.Helper()
	d, err := url.PathUnescape(s)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

// A document fetched through a route that takes a prefix off counts its
// paths from the prefix, unless its base names the prefix already.
func TestMounted(t *testing.T) {
	for _, c := range [][3]string{
		{"", "/api", "/api"},
		{"/v1", "/api", "/api/v1"},
		{"/api", "/api", "/api"},
		{"/api/v1", "/api", "/api/v1"},
		{"/apiary", "/api", "/api/apiary"},
		{"/v1", "", "/v1"},
	} {
		if got := mounted(c[0], c[1]); got != c[2] {
			t.Errorf("mounted(%q, %q) = %q, want %q", c[0], c[1], got, c[2])
		}
	}
}
