package sitestyle

import (
	"context"
	"testing"
)

// FuzzRead feeds whatever a site may send as its page and stylesheet: no
// panic, and only checked values come out.
func FuzzRead(f *testing.F) {
	f.Add(`<html><head><link rel="stylesheet" href="/a.css"><title>A | B</title></head><body class="x" style="color:#000">`,
		`:root{--primary:oklch(0.5 0.2 30)} body{background:var(--bg, #fff)} @media (prefers-color-scheme:dark){.x{background:#000}}`)
	f.Add(`<style>@media{{{</style><meta name=theme-color content="light-dark(#fff,">`, `@import "a.css"; a{color:rgb(1 2 3 / 50%`)
	f.Add(`<body style="background:var(--a)">`, `:root{--a:var(--b);--b:var(--a)}`)
	f.Fuzz(func(t *testing.T, page, sheet string) {
		get := func(_ context.Context, _, target, _ string, max int64) (*Response, error) {
			body := page
			typ := "text/html"
			if target != "/" {
				body, typ = sheet, "text/css"
			}
			if int64(len(body)) > max {
				body = body[:max]
			}
			return &Response{Status: 200, Type: typ, Body: []byte(body)}, nil
		}
		st, _, err := Read(context.Background(), get, "a.example.com", []string{"colors", "font", "logo", "name"})
		if err != nil {
			return
		}
		if !valid(&st) {
			t.Fatalf("unchecked values: %+v", st)
		}
	})
}
