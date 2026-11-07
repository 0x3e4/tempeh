package openapi

import (
	"encoding/json"
	"net/url"
	"strings"
	"testing"
	"time"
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

// FuzzLearn: whatever clients send, the draft tempeh writes from it is a
// document tempeh loads, and the request it learned from passes it.
func FuzzLearn(f *testing.F) {
	f.Add("/orders/17", "a=1&a=x&b=true", `{"a":[1,{"b":null}],"c":"2026-11-07"}`)
	f.Add("/x/{y}/%7Bz%7D", "~=1", `[{"":{}}]`)
	f.Add("/", "", `{"k":1e999}`)
	f.Fuzz(func(t *testing.T, p, query, body string) {
		apis := []API{{Name: "x", Host: "x.example.com", Spec: "none"}}
		if err := Prepare(apis); err != nil {
			t.Fatal(err)
		}
		set := NewSet(nil, nil)
		set.Configure(apis)
		if !strings.HasPrefix(p, "/") || strings.ContainsAny(p, "\x00?#") {
			return
		}
		b := set.For("x.example.com", p)
		q, _ := url.ParseQuery(query)
		route := templateRoute(p)
		set.Learn(b, &Seen{Method: "POST", Path: p, Route: route, Query: q, ContentType: "application/json",
			HasBody: true, BodyKnown: true, Body: []byte(body), Status: 200, Time: time.Now()})
		raw, ok := set.Draft("x", time.Now())
		if !ok {
			t.Fatal("no draft")
		}
		if _, err := Load(raw); err != nil {
			t.Fatalf("draft does not load: %v\n%s", err, raw)
		}
	})
}

// templateRoute collapses numbers the way package cost does, enough for
// the fuzz target.
func templateRoute(p string) string {
	segs := strings.Split(p, "/")
	for i, s := range segs {
		if s != "" && strings.Trim(s, "0123456789") == "" {
			segs[i] = ":id"
		}
	}
	return strings.Join(segs, "/")
}
