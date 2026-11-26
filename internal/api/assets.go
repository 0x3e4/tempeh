package api

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"io/fs"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"
)

// The dashboard's files carry one version, taken from all of them: the
// page asks for app.js?v=<version>, and a module's imports of its siblings
// name it too ("./map.js?v=<version>"). A new tempeh is a new address for
// every file, so a browser never runs the old scripts with the new page,
// even behind a CDN that makes a browser keep a file for hours whatever
// the answer says (Cloudflare's Browser Cache TTL turns no-cache into
// max-age=14400).
var assets = loadAssets()

type assetSet struct {
	version string
	body    map[string][]byte // what each file is served as: a module's imports with the version
	tags    map[string]string // an ETag per file, of what it is served as
}

// moduleImports are a module's imports of its siblings, "./map.js" in
// either quotes: import ... from "./map.js", import("./worldmap.js").
var moduleImports = []*regexp.Regexp{
	regexp.MustCompile(`"\./([A-Za-z0-9_.-]+\.js)"`),
	regexp.MustCompile(`'\./([A-Za-z0-9_.-]+\.js)'`),
}

func loadAssets() *assetSet {
	static, err := fs.Sub(dashboardFiles, "dashboard")
	if err != nil {
		panic(err)
	}
	files := map[string][]byte{}
	var paths []string
	_ = fs.WalkDir(static, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		data, err := fs.ReadFile(static, p)
		if err != nil {
			return nil
		}
		files[p] = data
		paths = append(paths, p)
		return nil
	})
	slices.Sort(paths)
	h := sha256.New()
	for _, p := range paths {
		h.Write([]byte(p))
		h.Write([]byte{0})
		h.Write(files[p])
		h.Write([]byte{0})
	}
	s := &assetSet{version: hex.EncodeToString(h.Sum(nil))[:12], body: map[string][]byte{}, tags: map[string]string{}}
	for _, p := range paths {
		if p == "index.html" { // served as a page, never stored
			continue
		}
		data := files[p]
		if strings.HasSuffix(p, ".js") {
			for i, re := range moduleImports {
				q := `"`
				if i == 1 {
					q = `'`
				}
				data = re.ReplaceAll(data, []byte(q+`./${1}?v=`+s.version+q))
			}
		}
		s.body[p] = data
		sum := sha256.Sum256(data)
		s.tags[p] = `"` + hex.EncodeToString(sum[:12]) + `"`
	}
	return s
}

// url is a file's address with the version.
func (s *assetSet) url(name string) string { return name + "?v=" + s.version }

// pageAssets are the scripts and styles a page names. Icons keep their
// address: chat apps and home screens ask for them by it, and they seldom
// change.
var pageAssets = regexp.MustCompile(`(src|href)="([A-Za-z0-9_.-]+\.(?:js|css))"`)

// versioned is a page with each file it names asked for with the version.
func (s *assetSet) versioned(page string) string {
	return pageAssets.ReplaceAllString(page, `$1="$2?v=`+s.version+`"`)
}

// serve answers a file of the dashboard, false for none. One asked for with
// this version is kept for a year: the next version is another address.
// Asked for without one, or with another (a page of an older tempeh), it
// is kept and asked after (a 304 when unchanged).
func (s *assetSet) serve(w http.ResponseWriter, r *http.Request, name string) bool {
	body, ok := s.body[name]
	if !ok {
		return false
	}
	if r.URL.Query().Get("v") == s.version {
		w.Header().Set("Cache-Control", "public, max-age=31536000, immutable, no-transform")
	} else {
		w.Header().Set("Cache-Control", "no-cache, no-transform")
	}
	w.Header().Set("ETag", s.tags[name])
	http.ServeContent(w, r, name, time.Time{}, bytes.NewReader(body))
	return true
}
