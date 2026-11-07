package openapi

import (
	"encoding/json"
	"net/url"
	"testing"
)

// FuzzCheckBody: a body the shop's document lets through is JSON, and an
// object with the properties ItemIn requires, of the types it asks for. A
// body tempeh lets through that the upstream reads otherwise is a way past
// the schema.
func FuzzCheckBody(f *testing.F) {
	shop, err := Load([]byte(fastapi))
	if err != nil {
		f.Fatal(err)
	}
	for _, s := range []string{
		`{"name":"Lamp","price":19.99}`,
		`{"name":"Lamp","price":1,"parent":{"name":"a","price":2}}`,
		`{"name":"Lamp","price":1e2,"tags":["a"]}`,
		`{"name":"Lamp","price":1,"name":"again"}`,
		`{"name":"\u004c","price":0.01}`,
		`[{"name":"a","price":1}]`,
		`{"name":"a","price":1} x`,
	} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		res := shop.Check(&Request{Method: "POST", Path: "/items", ContentType: "application/json",
			HasBody: true, BodyKnown: true, Body: data})
		if len(res.Violations) > 0 {
			return
		}
		if !json.Valid(data) {
			t.Fatalf("passed, not JSON: %q", data)
		}
		var m map[string]any
		if err := json.Unmarshal(data, &m); err != nil {
			t.Fatalf("passed, not an object: %q", data)
		}
		name, ok := m["name"].(string)
		if !ok || name == "" {
			t.Fatalf("passed without a name: %q", data)
		}
		if p, ok := m["price"].(float64); !ok || p <= 0 {
			t.Fatalf("passed without a price above 0: %q", data)
		}
	})
}

// FuzzLoad: any document either loads or is refused, and checking a
// request against one that loads ends.
func FuzzLoad(f *testing.F) {
	f.Add([]byte(fastapi))
	f.Add([]byte(petstore))
	f.Add([]byte(`{"openapi":"3.1.0","paths":{"/{a}{b}/x":{"get":{"parameters":[{"name":"a","in":"path","schema":{"$ref":"#"}}]}}}}`))
	f.Add([]byte("openapi: 3.0.0\npaths:\n  /a:\n    post:\n      requestBody:\n        content:\n          '*/*': {schema: {not: {}}}\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		s, err := Load(data)
		if err != nil {
			return
		}
		q, _ := url.ParseQuery("a=1&b=x&b=2")
		for _, p := range []string{"/", "/a", "/a/b/x", "/items/1"} {
			for _, m := range []string{"GET", "POST", "OPTIONS"} {
				s.Check(&Request{Method: m, Path: p, Query: q, ContentType: "application/json",
					HasBody: m == "POST", BodyKnown: true, Body: []byte(`{"a":[1,{"b":null}],"c":"d"}`)})
			}
		}
	})
}
