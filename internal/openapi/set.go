package openapi

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"reflect"
	"strings"
	"sync"
	"time"

	"github.com/0x3e4/tempeh/internal/body"
	"github.com/0x3e4/tempeh/internal/netguard"
)

// API is one API whose requests are checked against its OpenAPI document,
// as openapi.apis in tempeh.yaml lists it.
type API struct {
	// Name identifies the API in decisions (default: host+path).
	Name string `yaml:"name"`
	// Host is matched exactly, or "*.example.com" for its subdomains.
	Host string `yaml:"host"`
	// Path: requests at and below it are checked (default: the document's
	// base path, or the whole host).
	Path string `yaml:"path"`
	// Base is the path the document's paths are relative to (default: the
	// path of its first server's URL).
	Base string `yaml:"base"`
	// Spec is where the document is: "auto" (default) looks for it on the
	// upstream at the usual places (/openapi.json, /api/openapi.json,
	// /swagger.json, /v3/api-docs, ...); a path ("/api/openapi.json") is
	// fetched from the upstream; an http(s) URL from there. "none": the API
	// has no document; tempeh only learns its endpoints.
	Spec string `yaml:"spec"`
	// File is a document on disk, in place of Spec.
	File string `yaml:"file"`
	// DocumentHost is the served name a "*.example.com" API's document is
	// fetched under from the upstream (spec auto or a path). It is fixed,
	// so no request's Host decides which document every subdomain is
	// checked against.
	DocumentHost string `yaml:"document_host"`
	// Refresh is how often the document is fetched again (default 10m).
	Refresh time.Duration `yaml:"refresh"`
	// MaxBody is how much of a request body is read to check it against
	// its schema (default 1M); a larger body is not checked.
	MaxBody body.Size `yaml:"max_body"`
	// Unchecked are paths, as visitors request them, that the document is
	// not about, each with what is below it: the pages of the API's own
	// documentation (/api/docs, /api/redoc), say. Their requests are not
	// checked against the document and not learned as missing from it;
	// the rules still see them.
	Unchecked []string `yaml:"unchecked"`

	host string
}

// uncheckedTemplate reports whether a learned endpoint (its path relative
// to the document's base) lies in one of the API's unchecked paths: it was
// learned before the path was made unchecked. Caller holds the Set's mu.
func (e *entry) uncheckedTemplate() func(string) bool {
	base := e.api.Base
	if base == "" && e.spec != nil {
		base = e.spec.Base
	}
	base, a := strings.TrimSuffix(base, "/"), e.api
	return func(t string) bool { return a.unchecked(base + t) }
}

// unchecked reports whether p, a normalized path, is one of a's unchecked
// paths or below one.
func (a *API) unchecked(p string) bool {
	for _, u := range a.Unchecked {
		if under(p, u) {
			return true
		}
	}
	return false
}

// AutoPaths are where Spec "auto" looks for the document, first below
// Path, then from the root. The first OpenAPI 3 document found is used.
var AutoPaths = []string{
	"/openapi.json", "/openapi.yaml", "/api/openapi.json", "/api/openapi.yaml",
	"/swagger.json", "/api/swagger.json", "/v3/api-docs", "/api-docs",
	"/api/v1/openapi.json", "/docs/openapi.json", "/swagger/v1/swagger.json",
	"/.well-known/openapi.json",
}

// Prepare checks the APIs of a configuration and fills in their defaults.
// A document on disk is read now, so a broken one stops the start.
func Prepare(apis []API) error {
	names := map[string]bool{}
	for i := range apis {
		a := &apis[i]
		a.host = strings.ToLower(strings.TrimSuffix(a.Host, "."))
		if a.host == "" || strings.ContainsAny(a.host, "/:") || strings.Contains(strings.TrimPrefix(a.host, "*."), "*") {
			return fmt.Errorf("openapi.apis[%d]: host must be a host name, like api.example.com or *.example.com", i)
		}
		for _, p := range []struct{ key, v string }{{"path", a.Path}, {"base", a.Base}} {
			if p.v != "" && (!strings.HasPrefix(p.v, "/") || path.Clean(p.v) != p.v) {
				return fmt.Errorf("openapi.apis[%d]: %s must be a clean absolute path, like /api", i, p.key)
			}
		}
		a.Base = strings.TrimSuffix(a.Base, "/")
		if a.Name == "" {
			a.Name = a.host + strings.TrimSuffix(a.Path, "/")
		}
		if names[a.Name] {
			return fmt.Errorf("openapi.apis: %s is listed twice; give one a name of its own", a.Name)
		}
		names[a.Name] = true
		switch {
		case a.File != "" && a.Spec != "":
			return fmt.Errorf("openapi %s: spec and file name the document twice; give one", a.Name)
		case a.File != "":
			data, err := readFile(a.File)
			if err == nil {
				_, err = Load(data)
			}
			if err != nil {
				return fmt.Errorf("openapi %s: %s: %w", a.Name, a.File, err)
			}
		case a.Spec == "":
			a.Spec = "auto"
		case a.Spec == "auto", a.Spec == "none":
		case strings.HasPrefix(a.Spec, "/"):
			if path.Clean(a.Spec) != a.Spec {
				return fmt.Errorf("openapi %s: spec %q must be a clean path on the upstream", a.Name, a.Spec)
			}
		default:
			u, err := url.Parse(a.Spec)
			if err != nil || u.Scheme != "https" && u.Scheme != "http" || u.Host == "" {
				return fmt.Errorf("openapi %s: spec must be auto, a path on the upstream (/api/openapi.json) or an http(s) URL", a.Name)
			}
		}
		fromUpstream := a.File == "" && (a.Spec == "auto" || strings.HasPrefix(a.Spec, "/"))
		switch dh := strings.ToLower(strings.TrimSuffix(a.DocumentHost, ".")); {
		case strings.HasPrefix(a.host, "*.") && fromUpstream && dh == "":
			return fmt.Errorf("openapi %s: a *. host needs document_host, the served name its document is fetched under (or spec as a URL, or file)", a.Name)
		case dh != "" && (!fromUpstream || !strings.HasPrefix(a.host, "*.")):
			return fmt.Errorf("openapi %s: document_host is for a *. host whose document comes from the upstream", a.Name)
		case dh != "" && (strings.Contains(dh, "*") || !hostMatch(a.host, dh)):
			return fmt.Errorf("openapi %s: document_host %q must be a name %s covers", a.Name, a.DocumentHost, a.host)
		default:
			a.DocumentHost = dh
		}
		if a.Refresh == 0 {
			a.Refresh = 10 * time.Minute
		}
		if a.Refresh < 10*time.Second {
			return fmt.Errorf("openapi %s: refresh must be at least 10s", a.Name)
		}
		if a.MaxBody == 0 {
			a.MaxBody = 1 << 20
		}
		if a.MaxBody < 0 || a.MaxBody > 64<<20 {
			return fmt.Errorf("openapi %s: max_body must be up to 64M", a.Name)
		}
		for _, u := range a.Unchecked {
			if !strings.HasPrefix(u, "/") || u == "/" || path.Clean(u) != u || strings.ContainsAny(u, "*?{}") {
				return fmt.Errorf("openapi %s: unchecked %q must be a clean path other than / (it holds what is below it; no globs)", a.Name, u)
			}
		}
	}
	return nil
}

func readFile(name string) ([]byte, error) {
	f, err := os.Open(name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, MaxSize+1))
}

// Fetch reads a path from the upstream that serves host.
type Fetch func(ctx context.Context, host, path string) ([]byte, error)

// mounted is base under mount: the path a document's paths are relative
// to, as visitors see them, when the route to its upstream takes mount off
// (strip_prefix). A base under mount already comes from an upstream that
// knows where it is mounted, and stays.
func mounted(base, mount string) string {
	if mount == "" || base == mount || strings.HasPrefix(base, mount+"/") {
		return base
	}
	return mount + base
}

// Set keeps the documents of the configured APIs, fetched the first time a
// request needs one and again after refresh. It never holds up a request:
// until a document is in, the API's requests are not checked.
type Set struct {
	upstream Fetch
	// Mount, if set, says what the route to the upstream takes off a path
	// on host before the upstream sees it: a document fetched there gets
	// it in front of its base.
	Mount func(host, path string) string
	// SameRoute, if set, says whether two paths on host go to the same
	// route: spec auto takes no document from a path another route
	// serves, which describes another backend.
	SameRoute func(host, a, b string) bool
	client    *http.Client
	log       *slog.Logger
	now       func() time.Time
	inflight  chan struct{}

	mu      sync.Mutex
	entries []*entry
	// With Persist: where snapshots go, this worker's name, what it had
	// learned before it restarted (for APIs not configured yet), and what
	// the other workers learned, by API.
	store    Store
	node     string
	restored map[string]snapLearner
	others   map[string][]*learner
}

type entry struct {
	api API
	lrn *learner

	spec     *Spec
	from     string // where the document came from
	self     string // its path on this host, when it came from the upstream
	loadedAt time.Time
	err      string
	loading  bool
	next     time.Time
	failures int
}

// NewSet fetches documents on upstreams with fetch.
func NewSet(fetch Fetch, log *slog.Logger) *Set {
	return &Set{upstream: fetch, log: log, now: time.Now, inflight: make(chan struct{}, 4), client: specClient()}
}

// specClient fetches a document from a URL elsewhere (spec: https://...).
// Never from the cloud's instance metadata, nor by a redirect to it or to
// another scheme; loopback stays, where an internal docs server on the
// same host may serve it.
func specClient() *http.Client {
	t := http.DefaultTransport.(*http.Transport).Clone()
	d := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second, Control: netguard.MetadataControl}
	t.DialContext = d.DialContext
	return &http.Client{Timeout: 15 * time.Second, Transport: t, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if len(via) >= 3 {
			return errors.New("too many redirects")
		}
		if req.URL.Scheme != "http" && req.URL.Scheme != "https" {
			return fmt.Errorf("a redirect to a %s URL", req.URL.Scheme)
		}
		return nil
	}}
}

// Configure takes up the APIs of a (reloaded) configuration. Documents
// already loaded for an API that did not change are kept.
func (s *Set) Configure(apis []API) {
	s.mu.Lock()
	defer s.mu.Unlock()
	old := s.entries
	s.entries = make([]*entry, 0, len(apis))
	for _, a := range apis {
		var e *entry
		for _, o := range old {
			if reflect.DeepEqual(o.api, a) {
				e = o
				break
			}
		}
		if e == nil {
			for _, o := range old {
				if o.api.key() == a.key() {
					// Only what does not change what was learned (unchecked,
					// refresh, max_body): keep it, fetch the document anew.
					e = &entry{api: a, lrn: o.lrn}
					break
				}
			}
		}
		if e == nil {
			e = &entry{api: a, lrn: newLearner()}
			s.restoreEntry(e)
			delete(s.others, a.Name) // learned for other settings; the next Sync reads them again
		}
		s.entries = append(s.entries, e)
	}
}

// Bound is the API that covers a request, and its document.
type Bound struct {
	Name string
	Spec *Spec // nil: the API has no document (spec: none)
	// Path is the request's path relative to the document's base path.
	Path    string
	MaxBody int64
	lrn     *learner
	base    string // the document's base path, normalized
}

// For returns the document that covers a request to host and the
// normalized path p, or nil: no API there, its document is not in (yet),
// or p is the document itself.
func (s *Set) For(host, p string) *Bound {
	if s == nil {
		return nil
	}
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	now := s.now()
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, e := range s.entries {
		if !hostMatch(e.api.host, host) {
			continue
		}
		if e.api.Path != "" && !under(p, e.api.Path) {
			continue
		}
		none := e.api.Spec == "none"
		if !none && !e.loading && !now.Before(e.next) {
			from := host
			if e.api.DocumentHost != "" {
				from = e.api.DocumentHost // fixed: one document for every subdomain
			}
			select {
			case s.inflight <- struct{}{}:
				e.loading = true
				go s.load(e, from)
			default: // busy: the next request asks again
			}
		}
		if e.spec == nil && !none {
			if e.api.Path == "" {
				continue // the path it covers comes from the document
			}
			return nil
		}
		base := e.api.Base
		if base == "" && e.spec != nil {
			base = e.spec.Base
		}
		if e.api.Path == "" && base != "" && !under(p, base) {
			continue
		}
		if p == e.self || e.api.unchecked(p) {
			return nil // the document itself, or what it is not about
		}
		b := &Bound{Name: e.api.Name, Spec: e.spec, MaxBody: int64(e.api.MaxBody), lrn: e.lrn, base: base}
		rel, ok := strings.CutPrefix(p, base)
		if !ok || rel != "" && rel[0] != '/' {
			b.Path = "\x00" // matches no path
		} else {
			b.Path = cmpOr(rel, "/")
		}
		return b
	}
	return nil
}

func cmpOr(s, def string) string {
	if s == "" {
		return def
	}
	return s
}

func hostMatch(pattern, host string) bool {
	if rest, ok := strings.CutPrefix(pattern, "*."); ok {
		return strings.HasSuffix(host, "."+rest)
	}
	return pattern == host
}

// under reports whether p is prefix or below it.
func under(p, prefix string) bool {
	if prefix == "/" || prefix == "" {
		return true
	}
	rest, ok := strings.CutPrefix(p, prefix)
	return ok && (rest == "" || rest[0] == '/')
}

func (s *Set) load(e *entry, host string) {
	defer func() { <-s.inflight }()
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	s.mu.Lock()
	a, self := e.api, e.self
	s.mu.Unlock()
	spec, from, selfPath, err := s.fetch(ctx, a, host, self)
	now := s.now()
	s.mu.Lock()
	defer s.mu.Unlock()
	e.loading = false
	if err != nil {
		e.failures++
		wait := min(time.Minute<<min(e.failures-1, 6), a.Refresh)
		e.next = now.Add(wait)
		if msg := err.Error(); msg != e.err {
			e.err = msg
			s.log.Warn("openapi: could not load the API's document; its requests are checked against the last one, if any",
				"api", a.Name, "err", msg, "retry_in", wait.String())
		}
		return
	}
	e.failures, e.err, e.next = 0, "", now.Add(a.Refresh)
	if e.spec == nil || e.from != from || e.spec.Operations() != spec.Operations() || e.spec.Version != spec.Version {
		s.log.Info("openapi: loaded the API's document", "api", a.Name, "from", shownURL(from),
			"title", spec.Title, "version", spec.Version, "operations", spec.Operations())
	}
	e.spec, e.from, e.self, e.loadedAt = spec, from, selfPath, now
}

// fetch reads an API's document from where its configuration says.
func (s *Set) fetch(ctx context.Context, a API, host, found string) (*Spec, string, string, error) {
	switch {
	case a.File != "":
		data, err := readFile(a.File)
		if err != nil {
			return nil, "", "", err
		}
		sp, err := Load(data)
		return sp, a.File, "", err
	case strings.HasPrefix(a.Spec, "http://") || strings.HasPrefix(a.Spec, "https://"):
		data, err := s.get(ctx, a.Spec)
		if err != nil {
			return nil, "", "", err
		}
		sp, err := Load(data)
		return sp, a.Spec, "", err
	case a.Spec != "auto":
		if s.upstream == nil {
			return nil, "", "", errors.New("no upstream to fetch it from")
		}
		data, err := s.upstream(ctx, host, a.Spec)
		if err != nil {
			return nil, "", "", err
		}
		sp, err := Load(data)
		s.mount(sp, host, a.Spec)
		return sp, "upstream " + a.Spec, a.Spec, err
	}
	if s.upstream == nil {
		return nil, "", "", errors.New("no upstream to look on")
	}
	var firstErr error
	var tried, skipped []string
	for _, p := range candidates(a.Path, found) {
		// With a path, the document must come from the route that serves
		// it: one another route serves describes another backend's API.
		// Without one, the document's own base says what it covers.
		if a.Path != "" && s.SameRoute != nil && !s.SameRoute(host, a.Path, p) {
			skipped = append(skipped, p)
			continue
		}
		tried = append(tried, p)
		data, err := s.upstream(ctx, host, p)
		if err != nil {
			if ctx.Err() != nil {
				return nil, "", "", ctx.Err()
			}
			continue
		}
		sp, err := Load(data)
		if err != nil {
			if firstErr == nil {
				firstErr = fmt.Errorf("%s: %w", p, err)
			}
			continue
		}
		s.mount(sp, host, p)
		return sp, "upstream " + p, p, nil
	}
	note := ""
	if len(skipped) > 0 {
		note = "; not tried, another route serves them: " + strings.Join(skipped, ", ")
	}
	if firstErr != nil {
		return nil, "", "", fmt.Errorf("no OpenAPI 3 document found on the upstream (%w)%s", firstErr, note)
	}
	return nil, "", "", fmt.Errorf("no OpenAPI document found on the upstream at %s%s", strings.Join(tried, ", "), note)
}

// candidates are the paths auto tries, the one found last time first.
func candidates(below, found string) []string {
	var out []string
	seen := map[string]bool{}
	add := func(p string) {
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	if found != "" {
		add(found)
	}
	if b := strings.TrimSuffix(below, "/"); b != "" {
		for _, p := range AutoPaths {
			add(b + p)
		}
	}
	for _, p := range AutoPaths {
		add(p)
	}
	return out
}

func (s *Set) get(ctx context.Context, u string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, "GET", u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "tempeh openapi")
	req.Header.Set("Accept", "application/json, application/yaml;q=0.9, */*;q=0.1")
	resp, err := s.client.Do(req)
	if err != nil {
		var ue *url.Error // net/http names the URL, query and user included
		if errors.As(err, &ue) {
			err = fmt.Errorf("%s %q: %w", ue.Op, shownURL(ue.URL), ue.Err)
		}
		return nil, err
	}
	defer resp.Body.Close()
	return ReadDocument(resp)
}

// shownURL is a document URL as the status and the log show it: without
// credentials, query and fragment, where a document host takes its key
// (?access_token=). Anything that is no URL with a host is kept.
func shownURL(s string) string {
	u, err := url.Parse(s)
	if err != nil || u.Host == "" {
		return s
	}
	u.User, u.RawQuery, u.ForceQuery, u.Fragment = nil, "", false, ""
	return u.String()
}

// ReadDocument reads a response that should hold an OpenAPI document.
func ReadDocument(resp *http.Response) ([]byte, error) {
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, MaxSize+1))
	if err != nil {
		return nil, err
	}
	if len(data) > MaxSize {
		return nil, fmt.Errorf("larger than %d MB", MaxSize>>20)
	}
	return data, nil
}

// Status is what is known about one API's document.
type Status struct {
	Name       string    `json:"name"`
	Host       string    `json:"host"`
	Path       string    `json:"path,omitempty"`
	Base       string    `json:"base,omitempty"`
	Source     string    `json:"source"`
	Loaded     bool      `json:"loaded"`
	From       string    `json:"from,omitempty"`
	Title      string    `json:"title,omitempty"`
	Version    string    `json:"version,omitempty"`
	OpenAPI    string    `json:"openapi,omitempty"`
	Operations int       `json:"operations,omitempty"`
	LoadedAt   time.Time `json:"loaded_at,omitzero"`
	Error      string    `json:"error,omitempty"`
	// Learned is how many endpoints tempeh learned from the API's
	// traffic, Undocumented how many of them its document lacks, Dropped
	// the requests to endpoints beyond what one API learns.
	Learned      int   `json:"learned"`
	Undocumented int   `json:"undocumented"`
	Dropped      int64 `json:"dropped,omitempty"`
}

// Status lists the configured APIs and their documents.
func (s *Set) Status() []Status {
	if s == nil {
		return []Status{}
	}
	s.mu.Lock()
	out := make([]Status, 0, len(s.entries))
	for _, e := range s.entries {
		st := Status{Name: e.api.Name, Host: e.api.Host, Path: e.api.Path, Base: e.api.Base,
			Source: cmpOr(e.api.File, shownURL(e.api.Spec)), Error: e.err}
		if e.spec != nil {
			st.Loaded, st.From, st.LoadedAt = true, shownURL(e.from), e.loadedAt
			st.Title, st.Version, st.OpenAPI, st.Operations = e.spec.Title, e.spec.Version, e.spec.OpenAPI, e.spec.Operations()
			if st.Base == "" {
				st.Base = e.spec.Base
			}
		}
		out = append(out, st)
	}
	s.mu.Unlock()
	for i := range out {
		if l, e, ok := s.view(out[i].Name); ok {
			s.mu.Lock()
			skip := e.uncheckedTemplate()
			s.mu.Unlock()
			out[i].Learned, out[i].Undocumented, out[i].Dropped = l.counts(skip)
		}
	}
	return out
}

// mount puts what the route to the upstream takes off a path on host in
// front of the base of sp, fetched from there.
func (s *Set) mount(sp *Spec, host, p string) {
	if sp == nil || s.Mount == nil {
		return
	}
	if m := s.Mount(host, p); m != "" {
		sp.Base = mounted(sp.Base, m)
	}
}
