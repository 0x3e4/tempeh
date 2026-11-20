package api

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The documentation is served under docs/ from dashboard.docs_dir: its
// pages, folders as their index.html, a page of its own for what is not there, no
// folder listings, nothing outside the folder; Material's hashed files may
// be kept, the rest is asked for again. The header's link goes there while
// docs_url is left at its default.
func TestDocs(t *testing.T) {
	e := setup(t)
	dir := t.TempDir()
	write := func(name, body string) {
		p := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("index.html", "<h1>Tempeh</h1>")
	write("404.html", `<link href="/assets/x.css"><a href="/architecture/">`) // MkDocs links to the root of its site
	write("architecture/index.html", "<h1>Architecture</h1>")
	write("assets/stylesheets/main.57a0d79d.min.css", "body{}")
	write("assets/extra.css", "a{}")
	write("empty/readme.txt", "x")
	outside := t.TempDir()
	if err := os.WriteFile(filepath.Join(outside, "secret.txt"), []byte("secret"), 0o644); err != nil {
		t.Fatal(err)
	}
	link := os.Symlink(filepath.Join(outside, "secret.txt"), filepath.Join(dir, "leak.txt")) == nil
	e.a.Config().Dashboard.DocsDir = dir

	srv := httptest.NewServer(e.a.DashboardHandler())
	defer srv.Close()
	noRedirect := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	get := func(p string) (*http.Response, string) {
		t.Helper()
		resp, err := noRedirect.Get(srv.URL + p)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp, string(b)
	}
	for p, want := range map[string]struct {
		status   int
		body     string
		location string
	}{
		"/docs":                   {301, "", "docs/"},
		"/docs/":                  {200, "Tempeh", ""},
		"/docs/architecture":      {301, "", "architecture/"},
		"/docs/architecture/":     {200, "Architecture", ""},
		"/docs/nothing":           {404, `href="./"`, ""},
		"/docs/empty/":            {404, `href="../"`, ""},
		"/docs/../index.html":     {200, "Tempeh", ""},
		"/docs/assets/extra.css":  {200, "a{}", ""},
		"/docs/%2e%2e/secret.txt": {404, "Not in the documentation", ""},
	} {
		resp, body := get(p)
		if resp.StatusCode != want.status || !strings.Contains(body, want.body) || resp.Header.Get("Location") != want.location {
			t.Errorf("%s: %d %q %q", p, resp.StatusCode, resp.Header.Get("Location"), body)
		}
		if resp.StatusCode == 200 && !strings.Contains(resp.Header.Get("Content-Security-Policy"), "script-src 'self' 'unsafe-inline'") {
			t.Errorf("%s: CSP %q", p, resp.Header.Get("Content-Security-Policy"))
		}
	}
	if resp, _ := get("/docs/assets/stylesheets/main.57a0d79d.min.css"); !strings.Contains(resp.Header.Get("Cache-Control"), "immutable") {
		t.Errorf("hashed asset: %q", resp.Header.Get("Cache-Control"))
	}
	if resp, _ := get("/docs/assets/extra.css"); resp.Header.Get("Cache-Control") != "no-cache" {
		t.Errorf("extra.css: %q", resp.Header.Get("Cache-Control"))
	}
	if link {
		if resp, body := get("/docs/leak.txt"); resp.StatusCode == 200 || strings.Contains(body, "secret") {
			t.Errorf("a link out of the folder was followed: %d %q", resp.StatusCode, body)
		}
	}
	// The dashboard's own pages keep their strict policy.
	if resp, _ := get("/"); strings.Contains(resp.Header.Get("Content-Security-Policy"), "unsafe") {
		t.Error("the dashboard got the docs' policy")
	}

	docsLink := func() string {
		t.Helper()
		_, b := get("/api/actions")
		var a struct {
			Docs string `json:"docs"`
		}
		_ = json.Unmarshal([]byte(b), &a)
		return a.Docs
	}
	if l := docsLink(); l != "docs/" {
		t.Errorf("link with the docs here: %q", l)
	}
	e.a.Config().Dashboard.DocsURL = "https://docs.example.com/"
	if l := docsLink(); l != "https://docs.example.com/" {
		t.Errorf("link set: %q", l)
	}
	e.a.Config().Dashboard.DocsURL = "https://github.com/0x3e4/tempeh#readme"
	e.a.Config().Dashboard.DocsDir = t.TempDir() // no index.html
	if l := docsLink(); l != "https://github.com/0x3e4/tempeh#readme" {
		t.Errorf("link without docs here: %q", l)
	}
	if resp, _ := get("/docs/"); resp.StatusCode != 404 {
		t.Errorf("docs without a site: %d", resp.StatusCode)
	}
}
