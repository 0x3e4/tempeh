package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"path"
	"strings"
	"time"

	"github.com/0x3e4/tempeh/internal/body"
	"github.com/0x3e4/tempeh/internal/config"
	"github.com/0x3e4/tempeh/internal/openapi"

	"gopkg.in/yaml.v3"
)

// The APIs tempeh checks against their OpenAPI documents (openapi.apis) as
// the dashboard adds and changes them: settings of tempeh.yaml only, as the
// MCP endpoints are (mcpendpoints.go). A change keeps the API's place in
// the list. Where its document comes from is limited to the upstream
// (auto, a path, or none): a URL or a file on disk would have tempeh fetch
// or read what a page names, and an error it shows tell what is there, so
// those stay the file's, kept as they are when an API that has one is
// changed.

// openapiAPIsPath is where tempeh.yaml lists them.
var openapiAPIsPath = []string{"openapi", "apis"}

// APIDoc is an API as tempeh.yaml writes it: only what is set.
type APIDoc struct {
	Name         string   `yaml:"name,omitempty" json:"name,omitempty"`
	Host         string   `yaml:"host" json:"host"`
	Path         string   `yaml:"path,omitempty" json:"path,omitempty"`
	Base         string   `yaml:"base,omitempty" json:"base,omitempty"`
	Spec         string   `yaml:"spec,omitempty" json:"spec,omitempty"`
	File         string   `yaml:"file,omitempty" json:"file,omitempty"`
	DocumentHost string   `yaml:"document_host,omitempty" json:"document_host,omitempty"`
	Refresh      string   `yaml:"refresh,omitempty" json:"refresh,omitempty"`
	MaxBody      string   `yaml:"max_body,omitempty" json:"max_body,omitempty"`
	Unchecked    []string `yaml:"unchecked,omitempty" json:"unchecked,omitempty"`
}

// APIsFile is openapi.apis as tempeh.yaml holds it now, with its version.
type APIsFile struct {
	Version string   `json:"version"`
	APIs    []APIDoc `json:"apis"`
	// Pending: the file holds other APIs than those in effect.
	Pending bool `json:"pending,omitempty"`
}

// APIsConfig is the answer of GET /v1/openapi/apis: what an editor of
// openapi.apis needs, beside the APIs' state (GET /v1/openapi).
type APIsConfig struct {
	File   *APIsFile       `json:"file,omitempty"`
	Config ConfigFileState `json:"config"`
}

// APIRequest is the body of POST /v1/openapi/apis and PUT
// /v1/openapi/apis/{name}.
type APIRequest struct {
	API     APIDoc `json:"api"`
	Version string `json:"version"`
}

// defaultAPIName is the name openapi.Prepare gives an API without one.
func defaultAPIName(host, p string) string {
	return strings.ToLower(strings.TrimSuffix(host, ".")) + strings.TrimSuffix(p, "/")
}

func sameAPI(n string) func(*yaml.Node) bool { return sameNamed(n, defaultAPIName) }

func apisNamed(docs []APIDoc, n string) int {
	c := 0
	for _, d := range docs {
		if d.Name == n || d.Name == "" && defaultAPIName(d.Host, d.Path) == n {
			c++
		}
	}
	return c
}

func (a *API) fileAPIs() (*APIsFile, error) {
	if a.ConfigFile == nil {
		return nil, nil
	}
	var docs []APIDoc
	_, version, err := a.ConfigFile.Get(openapiAPIsPath, &docs)
	if err != nil {
		return nil, err
	}
	if docs == nil {
		docs = []APIDoc{}
	}
	return &APIsFile{Version: version, APIs: docs}, nil
}

// preparedAPIs is docs as tempeh would load them.
func preparedAPIs(docs []APIDoc) ([]openapi.API, error) {
	b, err := yaml.Marshal(docs)
	if err != nil {
		return nil, err
	}
	var apis []openapi.API
	if err := yaml.Unmarshal(b, &apis); err != nil {
		return nil, err
	}
	return apis, openapi.Prepare(apis)
}

func (a *API) listAPIsConfig(w http.ResponseWriter, _ *http.Request) {
	rep := APIsConfig{Config: a.configFileState()}
	if f, err := a.fileAPIs(); err == nil && f != nil {
		apis, err := preparedAPIs(f.APIs)
		inEffect := a.Config().OpenAPI.APIs
		f.Pending = err != nil || len(apis) != len(inEffect)
		for i := 0; !f.Pending && i < len(apis); i++ {
			x, _ := json.Marshal(apis[i])
			y, _ := json.Marshal(inEffect[i])
			f.Pending = string(x) != string(y)
		}
		for i := range f.APIs {
			f.APIs[i].Spec = shownSpec(f.APIs[i].Spec)
		}
		rep.File = f
	}
	writeJSON(w, http.StatusOK, rep)
}

// specURL tells whether spec names a document elsewhere by URL.
func specURL(spec string) bool {
	return strings.HasPrefix(spec, "http://") || strings.HasPrefix(spec, "https://")
}

// shownSpec is a spec as the list shows it to everyone who may read it: a
// URL without user, password, query and fragment, where a document host
// takes its key (?access_token=), as the status shows it. A URL tempeh
// can't read shows only its scheme. Paths, auto and none stay.
func shownSpec(spec string) string {
	if !specURL(spec) {
		return spec
	}
	u, err := url.Parse(spec)
	if err != nil || u.Host == "" {
		scheme, _, _ := strings.Cut(spec, ":")
		return scheme + "://…"
	}
	u.User, u.RawQuery, u.ForceQuery, u.Fragment, u.RawFragment = nil, "", false, "", ""
	return u.String()
}

// checkAPI checks an API as the dashboard writes it; the checks tempeh
// makes when it loads the file run on the result too. old is the API being
// changed as the file holds it (nil for a new one): a URL or a file it
// takes its document from stays, and no other is taken.
func (a *API) checkAPI(d *APIDoc, oldName string, old *APIDoc) error {
	host, ok := config.HostPattern(d.Host)
	if !ok || strings.Contains(host, ":") {
		return errors.New("host: a host name, like api.example.com, or *.example.com for its subdomains")
	}
	d.Host = host
	if !a.Edge.Serves(host) {
		return fmt.Errorf("host: tempeh does not serve %s; add it to the hosts first", host)
	}
	for _, p := range []struct {
		key string
		v   *string
	}{{"path", &d.Path}, {"base", &d.Base}} {
		if *p.v == "/" {
			*p.v = ""
		}
		if *p.v != "" && (!strings.HasPrefix(*p.v, "/") || path.Clean(*p.v) != *p.v || strings.ContainsAny(*p.v, "?#;\\")) {
			return fmt.Errorf("%s: a clean absolute path, like /api", p.key)
		}
	}
	defaultName := defaultAPIName(host, d.Path)
	if d.Name == defaultName {
		d.Name = ""
	}
	if d.Name != "" && !endpointName.MatchString(d.Name) {
		return errors.New("name: up to 64 letters, digits and . _ / -")
	}
	name := d.Name
	if name == "" {
		name = defaultName
	}
	for _, e := range a.Config().OpenAPI.APIs {
		if e.Name == name && name != oldName {
			return fmt.Errorf("name: there is an API named %s already", name)
		}
	}
	// Where the document comes from: the upstream, or what the file has.
	// The list shows a URL without its key (shownSpec): sent back as shown,
	// it keeps the file's URL with the key.
	keepURL := old != nil && specURL(old.Spec) && (d.Spec == old.Spec || d.Spec == shownSpec(old.Spec))
	if keepURL {
		d.Spec = old.Spec
	}
	switch {
	case d.File != "" && (old == nil || d.File != old.File):
		return errors.New("file: a document on disk is set in tempeh.yaml, not here")
	case d.Spec == "", d.Spec == "none", keepURL:
	case d.Spec == "auto":
		d.Spec = ""
	case strings.HasPrefix(d.Spec, "/"):
		if path.Clean(d.Spec) != d.Spec || strings.ContainsAny(d.Spec, "?#;\\") || len(d.Spec) > 200 {
			return errors.New("spec: a clean path on the upstream, like /api/openapi.json")
		}
	default:
		return errors.New("spec: auto, none, or a path on the upstream; a URL elsewhere is set in tempeh.yaml")
	}
	if d.File != "" && d.Spec != "" {
		return errors.New("spec: the document is the file tempeh.yaml names; leave spec empty")
	}
	if d.DocumentHost != "" {
		dh, ok := config.HostPattern(d.DocumentHost)
		if !ok || strings.ContainsAny(dh, ":*") || !a.Edge.Serves(dh) {
			return errors.New("document_host: a name tempeh serves that the host covers")
		}
		d.DocumentHost = dh
	}
	if d.Refresh != "" {
		r, err := time.ParseDuration(d.Refresh)
		if err != nil || r < 10*time.Second || r > 7*24*time.Hour {
			return errors.New("refresh: how often the document is fetched again, from 10s to 168h, like 10m")
		}
		if r == 10*time.Minute {
			d.Refresh = ""
		}
	}
	if d.MaxBody != "" {
		n, err := body.ParseSize(d.MaxBody)
		if err != nil || n <= 0 || n > 64<<20 {
			return errors.New("max_body: a size up to 64M, like 1M")
		}
		if n == 1<<20 {
			d.MaxBody = ""
		}
	}
	if len(d.Unchecked) > 100 {
		return errors.New("unchecked: at most 100")
	}
	for _, u := range d.Unchecked {
		if !strings.HasPrefix(u, "/") || u == "/" || path.Clean(u) != u || strings.ContainsAny(u, "*?{}#;\\") {
			return fmt.Errorf("unchecked: %q is not a clean path other than /", u)
		}
	}
	return nil
}

func (a *API) apiChange(w http.ResponseWriter, r *http.Request, oldName string, old *APIDoc) (APIRequest, bool) {
	var req APIRequest
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return req, false
	}
	if err := a.checkAPI(&req.API, oldName, old); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return req, false
	}
	return req, true
}

func (a *API) apisToFile(w http.ResponseWriter) bool {
	if st := a.configFileState(); !st.Writes {
		writeErr(w, http.StatusConflict, "APIs are settings of tempeh.yaml, which tempeh does not write ("+st.Why+"): change them there")
		return false
	}
	return true
}

// fileAPI is the one API of the file named n, with the list's version.
func (a *API) fileAPI(w http.ResponseWriter, n string) (*APIDoc, string, bool) {
	f, err := a.fileAPIs()
	if err != nil {
		failed(w, err)
		return nil, "", false
	}
	switch apisNamed(f.APIs, n) {
	case 0:
		writeErr(w, http.StatusNotFound, "tempeh.yaml has no API named "+n)
		return nil, "", false
	case 1:
	default:
		writeErr(w, http.StatusConflict, "tempeh.yaml has more than one API named "+n+": give them names of their own there")
		return nil, "", false
	}
	for i, d := range f.APIs {
		if d.Name == n || d.Name == "" && defaultAPIName(d.Host, d.Path) == n {
			return &f.APIs[i], f.Version, true
		}
	}
	return nil, "", false
}

func (a *API) addOpenAPI(w http.ResponseWriter, r *http.Request) {
	req, ok := a.apiChange(w, r, "", nil)
	if !ok || !a.apisToFile(w) {
		return
	}
	d := req.API
	name := d.Name
	if name == "" {
		name = defaultAPIName(d.Host, d.Path)
	}
	note(r, "api", name, "host", d.Host, "path", d.Path)
	f, err := a.fileAPIs()
	if err != nil {
		failed(w, err)
		return
	}
	if apisNamed(f.APIs, name) > 0 {
		writeErr(w, http.StatusConflict, "tempeh.yaml has an API named "+name+" already, not in effect yet: reload, or name this one otherwise")
		return
	}
	if !a.inFile(w, r, ConfigOp{Append: openapiAPIsPath, Item: d, API: name}) {
		return
	}
	a.listAPIsConfig(w, r)
}

func (a *API) setOpenAPI(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if !a.apisToFile(w) {
		return
	}
	old, version, ok := a.fileAPI(w, name)
	if !ok {
		return
	}
	req, ok := a.apiChange(w, r, name, old)
	if !ok {
		return
	}
	if req.Version == "" {
		writeErr(w, http.StatusBadRequest, "version: the version of openapi.apis the change was made on")
		return
	}
	if req.Version != version {
		writeErr(w, http.StatusConflict, "tempeh.yaml changed since it was read: openapi.apis: open it again to see what changed")
		return
	}
	note(r, "api", name, "host", req.API.Host, "path", req.API.Path)
	if !a.inFile(w, r, ConfigOp{Replace: openapiAPIsPath, Item: req.API, API: name, Expect: req.Version}) {
		return
	}
	a.listAPIsConfig(w, r)
}

func (a *API) removeOpenAPI(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	version := r.URL.Query().Get("version")
	if !a.apisToFile(w) {
		return
	}
	if version == "" {
		writeErr(w, http.StatusBadRequest, "version: the version of openapi.apis the change was made on")
		return
	}
	if _, cur, ok := a.fileAPI(w, name); !ok {
		return
	} else if cur != version {
		writeErr(w, http.StatusConflict, "tempeh.yaml changed since it was read: openapi.apis: open it again to see what changed")
		return
	}
	note(r, "api", name)
	if !a.inFile(w, r, ConfigOp{Remove: openapiAPIsPath, API: name, Expect: version}) {
		return
	}
	a.listAPIsConfig(w, r)
}
