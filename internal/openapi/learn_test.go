package openapi

import (
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

func learnSet(t *testing.T, apis []API) *Set {
	t.Helper()
	if err := Prepare(apis); err != nil {
		t.Fatal(err)
	}
	set := NewSet(nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
	set.Configure(apis)
	return set
}

// An API without a document: tempeh learns its endpoints and writes them
// as a draft.
func TestLearnWithoutDocument(t *testing.T) {
	set := learnSet(t, []API{{Name: "orders", Host: "api.example.com", Path: "/v2", Base: "/v2", Spec: "none"}})
	now := time.Date(2026, 11, 7, 12, 0, 0, 0, time.UTC)
	seen := func(method, p, route, query, ctype, body string, status int) {
		t.Helper()
		b := set.For("api.example.com", "/v2"+p)
		if b == nil || b.Spec != nil || b.Path != p {
			t.Fatalf("%s: covered as %+v", p, b)
		}
		q, _ := url.ParseQuery(query)
		set.Learn(b, &Seen{Method: method, Path: p, Route: route, Query: q, ContentType: ctype,
			HasBody: body != "", BodyKnown: true, Body: []byte(body), Status: status, Time: now})
	}
	for i := range 6 {
		id := []string{"17", "18", "19", "20", "21", "22"}[i]
		seen("GET", "/orders/"+id, "/orders/:id", "expand=items", "", "", 200)
		seen("POST", "/orders", "/orders", "", "application/json",
			`{"customer":"c-1","email":"a@example.com","items":[{"sku":"x","qty":2}],"note":`+[]string{`"a"`, `null`}[i%2]+`}`, 201)
	}
	seen("GET", "/orders", "/orders", "page=2&page=3", "", "", 200)
	seen("GET", "/orders/abc/items/7f3a9c2e-1b4d-4e8a-9c3f-2a1b0c9d8e7f", "/orders/abc/items/:id", "", "", "", 200)
	seen("GET", "/admin", "/admin", "", "", "", 404)             // not learned: a 404
	seen("DELETE", "/orders/99", "/orders/:id", "", "", "", 500) // nor a 5xx
	seen("GET", "/a/b/c/d/e/f/g/h/i", "/a/b/c/d/e/f/g/h/…", "", "", "", 200)

	eps, ok := set.Endpoints("orders")
	if !ok {
		t.Fatal("no such API")
	}
	var got []string
	for _, e := range eps {
		got = append(got, e.Method+" "+e.Path)
	}
	if want := []string{"GET /orders", "POST /orders", "GET /orders/abc/items/{id}", "GET /orders/{id}"}; !slices.Equal(got, want) {
		t.Fatalf("learned %q, want %q", got, want)
	}
	if e := eps[1]; e.Calls != 6 || e.Statuses["2xx"] != 6 || !slices.Equal(e.Fields, []string{"customer", "email", "items", "note"}) || e.InDocument {
		t.Errorf("POST /orders: %+v", e)
	}
	st := set.Status()[0]
	if st.Learned != 4 || st.Undocumented != 4 || st.Source != "none" || st.Loaded {
		t.Errorf("status %+v", st)
	}

	raw, ok := set.Draft("orders", now)
	if !ok {
		t.Fatal("no draft")
	}
	// The draft is a document tempeh itself reads, and one its learned
	// requests pass.
	spec, err := Load(raw)
	if err != nil {
		t.Fatalf("draft does not load: %v\n%s", err, raw)
	}
	if spec.Base != "/v2" || spec.Operations() != 4 {
		t.Errorf("draft: base %q, %d operations", spec.Base, spec.Operations())
	}
	ok1 := spec.Check(&Request{Method: "POST", Path: "/orders", ContentType: "application/json", HasBody: true, BodyKnown: true,
		Body: []byte(`{"customer":"c-2","email":"b@example.com","items":[{"sku":"y","qty":1}],"note":null}`)})
	if ok1.Unknown != "" || len(ok1.Violations) != 0 {
		t.Errorf("a request like the learned ones: %+v", ok1)
	}
	bad := spec.Check(&Request{Method: "POST", Path: "/orders", ContentType: "application/json", HasBody: true, BodyKnown: true,
		Body: []byte(`{"customer":5,"items":[{"sku":"y","qty":"many"}]}`)})
	if !slices.Equal(bad.Violations, []string{"body.email: is required", "body.note: is required", "body.customer: must be a string", "body.items[0].qty: must be an integer"}) {
		t.Errorf("a request unlike them: %q", bad.Violations)
	}

	var doc map[string]any
	_ = json.Unmarshal(raw, &doc)
	paths := doc["paths"].(map[string]any)
	get := paths["/orders/{id}"].(map[string]any)["get"].(map[string]any)
	params := get["parameters"].([]any)
	want := []any{
		map[string]any{"name": "id", "in": "path", "required": true, "schema": map[string]any{"type": "integer"}},
		map[string]any{"name": "expand", "in": "query", "required": true, "schema": map[string]any{"type": "string"}},
	}
	if !reflect.DeepEqual(params, want) || get["x-tempeh-undocumented"] != true {
		t.Errorf("GET /orders/{id}: %v", get)
	}
	item := paths["/orders/abc/items/{id}"].(map[string]any)["get"].(map[string]any)["parameters"].([]any)[0].(map[string]any)
	if !reflect.DeepEqual(item["schema"], map[string]any{"type": "string", "format": "uuid"}) {
		t.Errorf("uuid path parameter: %v", item)
	}
	page := paths["/orders"].(map[string]any)["get"].(map[string]any)["parameters"].([]any)[0].(map[string]any)
	if !reflect.DeepEqual(page["schema"], map[string]any{"type": "array", "items": map[string]any{"type": "integer"}}) {
		t.Errorf("repeated query parameter: %v", page)
	}
	note := paths["/orders"].(map[string]any)["post"].(map[string]any)["requestBody"].(map[string]any)["content"].(map[string]any)["application/json"].(map[string]any)["schema"].(map[string]any)["properties"].(map[string]any)["note"]
	if !reflect.DeepEqual(note, map[string]any{"type": []any{"string", "null"}}) {
		t.Errorf("nullable property: %v", note)
	}
}

// An API with a document: endpoints in it are learned under its paths and
// operations; those its clients use besides are marked.
func TestLearnUndocumented(t *testing.T) {
	set := learnSet(t, []API{{Name: "shop", Host: "shop.example.com", Path: "/api", File: writeTemp(t, fastapi)}})
	set.For("shop.example.com", "/api/items")
	waitLoaded(t, set)
	seen := func(method, p, route string) {
		b := set.For("shop.example.com", "/api"+p)
		res := b.Spec.Check(&Request{Method: method, Path: b.Path})
		set.Learn(b, &Seen{Method: method, Path: b.Path, Route: route, Result: &res, Status: 200, Time: time.Now()})
	}
	seen("GET", "/items/42", "/items/:id")
	seen("HEAD", "/items/43", "/items/:id")
	seen("GET", "/items/42/export", "/items/:id/export")
	seen("POST", "/internal/reindex", "/internal/reindex")
	eps, _ := set.Endpoints("shop")
	var got []string
	for _, e := range eps {
		got = append(got, e.Method+" "+e.Path+" "+e.Operation+" "+map[bool]string{true: "in", false: "out"}[e.InDocument])
	}
	want := []string{"POST /internal/reindex  out", "GET /items/{id}/export  out", "GET /items/{item_id} get_item in"}
	if !slices.Equal(got, want) {
		t.Fatalf("learned %q, want %q", got, want)
	}
	if eps[2].Calls != 2 {
		t.Errorf("HEAD did not count as GET: %+v", eps[2])
	}
	if st := set.Status()[0]; st.Learned != 3 || st.Undocumented != 2 {
		t.Errorf("status %+v", st)
	}
}

// An endpoint learned before the document had it is in it once it does, and
// the other way round: what counts is the document as it is now, and the
// requests from before count for the operation they were.
func TestLearnDocumentChanges(t *testing.T) {
	const head = `{"openapi":"3.1.0","info":{"title":"shop","version":"1"},"paths":{`
	with := func(paths string) string { return head + paths + "}}" }
	old := with(`"/items/{item_id}":{"get":{"operationId":"get_item"}}, "/files/{name}.json":{"get":{"operationId":"get_file"}}, "/gone":{"get":{"operationId":"gone"}}`)
	now := with(`"/items/{item_id}":{"get":{"operationId":"get_item"}}, "/files/{name}.json":{"get":{"operationId":"get_file"}},
		"/orders":{"get":{"operationId":"list_orders"},"post":{"operationId":"new_order"}}, "/orders/{order_id}":{"get":{"operationId":"get_order"}},
		"/orders/{order_id}/lines/{line}":{"put":{"operationId":"put_line"}}`)
	file := writeTemp(t, old)
	set := learnSet(t, []API{{Name: "shop", Host: "shop.example.com", File: file, Refresh: 10 * time.Second}})
	at := time.Now()
	set.now = func() time.Time { return at }
	set.For("shop.example.com", "/items")
	waitLoaded(t, set)
	seen := func(method, p, route string) {
		b := set.For("shop.example.com", p)
		res := b.Spec.Check(&Request{Method: method, Path: b.Path})
		set.Learn(b, &Seen{Method: method, Path: b.Path, Route: route, Result: &res, Status: 200, Time: at})
	}
	all := func() {
		seen("GET", "/items/42", "/items/:id")
		seen("GET", "/orders", "/orders")
		seen("GET", "/orders/7", "/orders/:id")
		seen("HEAD", "/orders/8", "/orders/:id")
		seen("DELETE", "/orders/7", "/orders/:id")
		seen("PUT", "/orders/7/lines/2", "/orders/:id/lines/:id2")
		seen("GET", "/files/7", "/files/:id")
		seen("GET", "/gone", "/gone")
	}
	list := func() []string {
		eps, _ := set.Endpoints("shop")
		var got []string
		for _, e := range eps {
			got = append(got, fmt.Sprintf("%s %s %s %v %d", e.Method, e.Path, e.Operation, e.InDocument, e.Calls))
		}
		return got
	}
	all()
	if st := set.Status()[0]; st.Learned != 8 || st.Undocumented != 6 {
		t.Fatalf("before: %d learned, %d not in the document: %q", st.Learned, st.Undocumented, list())
	}
	if err := os.WriteFile(file, []byte(now), 0o600); err != nil {
		t.Fatal(err)
	}
	at = at.Add(time.Minute)
	for range 200 { // the next request has the document read again
		set.For("shop.example.com", "/items")
		if set.Status()[0].Operations == 6 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	want := func(calls int64) []string {
		return []string{
			fmt.Sprintf("GET /files/{id}  false %d", calls), // {name}.json is another
			fmt.Sprintf("GET /gone  false %d", calls),
			fmt.Sprintf("GET /items/{item_id} get_item true %d", calls),
			fmt.Sprintf("GET /orders list_orders true %d", calls),
			fmt.Sprintf("DELETE /orders/{id}  false %d", calls),
			fmt.Sprintf("GET /orders/{order_id} get_order true %d", 2*calls), // with HEAD's
			fmt.Sprintf("PUT /orders/{order_id}/lines/{line} put_line true %d", calls),
		}
	}
	if got := list(); !slices.Equal(got, want(1)) {
		t.Errorf("the document has them now:\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want(1), "\n"))
	}
	all()
	if got := list(); !slices.Equal(got, want(2)) {
		t.Errorf("after more requests:\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want(2), "\n"))
	}
	if st := set.Status()[0]; st.Learned != 7 || st.Undocumented != 3 {
		t.Errorf("status %+v", st)
	}
	raw, _ := set.Draft("shop", at)
	if n := strings.Count(string(raw), "x-tempeh-undocumented"); n != 3 {
		t.Errorf("the draft marks %d as not in the document, want 3", n)
	}
}

func TestLearnBounds(t *testing.T) {
	set := learnSet(t, []API{{Name: "x", Host: "x.example.com", Spec: "none"}})
	b := set.For("x.example.com", "/")
	for i := range maxEndpoints + 10 {
		p := "/e" + string(rune('a'+i%26)) + "/" + url.PathEscape(time.Duration(i).String())
		set.Learn(b, &Seen{Method: "GET", Path: p, Route: p, Status: 200, Time: time.Now()})
	}
	if st := set.Status()[0]; st.Learned != maxEndpoints || st.Dropped != 10 {
		t.Errorf("status %+v", st)
	}
	// A body nested past what is learned, and wide past maxProps, stays bounded.
	deep := ""
	for range 50 {
		deep = `{"a":` + cmpOr(deep, "1") + `}`
	}
	wide := "{"
	for i := range 200 {
		if i > 0 {
			wide += ","
		}
		wide += `"k` + time.Duration(i).String() + `":1`
	}
	wide += "}"
	for _, body := range []string{deep, wide} {
		set.Learn(b, &Seen{Method: "POST", Path: "/b", Route: "/b", ContentType: "application/json", HasBody: true, BodyKnown: true, Body: []byte(body), Status: 200, Time: time.Now()})
	}
	if _, ok := set.Draft("x", time.Now()); !ok {
		t.Error("no draft")
	}
}

func writeTemp(t *testing.T, doc string) string {
	t.Helper()
	f := filepath.Join(t.TempDir(), "openapi.json")
	if err := os.WriteFile(f, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	return f
}
