package api

import (
	"io"
	"io/fs"
	"net/http"
	"os"
	"path"
	"regexp"
	"strings"

	"github.com/0x3e4/tempeh/internal/config"
)

// docsCSP lets the documentation load nothing from elsewhere, as the site
// is built: fonts, search and diagrams come with it. Material's pages carry
// inline scripts and styles, which the dashboard's own policy refuses.
const docsCSP = "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; " +
	"font-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'none'"

// hashedAsset is a file of Material's own whose name carries its hash
// (main.57a0d79d.min.css): a new version is a new name, so a browser may
// keep it. Every other file keeps its name from one version to the next.
var hashedAsset = regexp.MustCompile(`^/assets/(stylesheets|javascripts)/[^/]+\.[0-9a-f]{8}\.min\.(css|js)$`)

// docsServed reports whether dashboard.docs_dir holds a documentation site.
func (a *API) docsServed() bool {
	dir := a.Config().Dashboard.DocsDir
	if dir == "" {
		return false
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return false
	}
	defer root.Close()
	fi, err := root.Stat("index.html")
	return err == nil && fi.Mode().IsRegular()
}

// docsLink is where the header's docs link goes: dashboard.docs_url, or
// the documentation served here while docs_url is left at its default.
func (a *API) docsLink() string {
	u := a.Config().Dashboard.DocsURL
	if u == config.DefaultDocsURL && a.docsServed() {
		return "docs/"
	}
	return u
}

// serveDocs serves the documentation site of dashboard.docs_dir under
// docs/: its files only (os.Root keeps a link inside the folder from
// leading out of it), no folder listings, a page of its own for what is
// not there.
func (a *API) serveDocs(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	p := strings.TrimPrefix(r.URL.Path, "/docs")
	if p == "" {
		// Relative, so a path in front of the dashboard stays.
		docsRedirect(w, "docs/")
		return
	}
	dir := a.Config().Dashboard.DocsDir
	root, err := os.OpenRoot(dir)
	if dir == "" || err != nil {
		http.Error(w, "no documentation here: dashboard.docs_dir names none", http.StatusNotFound)
		return
	}
	defer root.Close()
	fsys := root.FS()
	h := w.Header()
	h.Set("Content-Security-Policy", docsCSP)
	if hashedAsset.MatchString(p) {
		h.Set("Cache-Control", "public, max-age=31536000, immutable")
	} else {
		h.Set("Cache-Control", "no-cache")
	}
	name := strings.TrimPrefix(path.Clean(p), "/")
	if name == "" {
		name = "."
	}
	if strings.HasSuffix(p, "/") {
		name = path.Join(name, "index.html")
	} else if fi, err := fs.Stat(fsys, name); err == nil && fi.IsDir() {
		// /docs/architecture to /docs/architecture/, relative as above.
		docsRedirect(w, path.Base(p)+"/")
		return
	}
	if !docsFile(w, r, fsys, name) {
		docsNotFound(w, r, p)
	}
}

// docsNotFound answers a page the site does not have. MkDocs' own 404.html
// links to the root of the site it was built for (/assets/, /architecture/),
// which under docs/ is the dashboard's: this page links back relatively.
func docsNotFound(w http.ResponseWriter, r *http.Request, p string) {
	start := strings.Repeat("../", max(strings.Count(p, "/")-1, 0))
	if start == "" {
		start = "./"
	}
	h := w.Header()
	h.Set("Cache-Control", "no-cache")
	h.Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusNotFound)
	if r.Method == http.MethodHead {
		return
	}
	_, _ = io.WriteString(w, `<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width">`+
		`<title>Not in the documentation</title><body style="font:16px/1.5 system-ui,sans-serif;max-width:40rem;margin:4rem auto;padding:0 1rem">`+
		`<h1>Not in the documentation</h1><p>No page of tempeh's documentation is here. <a href="`+start+`">Its first page</a> has the others.</p>`)
}

// docsFile writes one regular file of the site, reporting false if there
// is none of that name.
func docsFile(w http.ResponseWriter, r *http.Request, fsys fs.FS, name string) bool {
	f, err := fsys.Open(name)
	if err != nil {
		return false
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() {
		return false
	}
	rs, ok := f.(io.ReadSeeker)
	if !ok {
		return false
	}
	http.ServeContent(w, r, fi.Name(), fi.ModTime(), rs)
	return true
}

// docsRedirect sends a relative Location as it is (http.Redirect would
// make it absolute), so a path in front of the dashboard stays.
func docsRedirect(w http.ResponseWriter, to string) {
	w.Header().Set("Location", to)
	w.WriteHeader(http.StatusMovedPermanently)
}
