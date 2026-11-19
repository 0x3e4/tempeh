// Package intel describes the services tempeh asks about clients: who they
// are, the key they take and where that key may go, and the address lists
// they offer. A service is a definition file, not code. tempeh ships some
// (providers/*.yaml, built in), and integrations.dir adds or replaces them,
// so a new list or service needs no new tempeh.
//
// A definition says what to fetch and how to read it; tempeh enforces the
// rest itself: a key goes only to the hosts its definition names, over
// https, and a list is checked as every list is (feed).
package intel

import (
	"bytes"
	"embed"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"

	"gopkg.in/yaml.v3"

	"github.com/0x3e4/tempeh/internal/feed"
)

//go:embed providers/*.yaml
var builtIn embed.FS

// Provider is a service: a definition file.
type Provider struct {
	ID    string `yaml:"id"`
	Title string `yaml:"title"`
	Site  string `yaml:"site"`
	// License says what its data may be used for, as the service puts it:
	// the dashboard shows it beside each list.
	License string `yaml:"license"`
	Key     *Key   `yaml:"key"`
	Lists   []List `yaml:"lists"`

	// From is where the definition came from: "built in" or its file.
	From string `yaml:"-"`
}

// Key is the key a service takes: in a header, or in the path of its
// lists' URLs ({key}). It goes to Hosts only (and their subdomains).
type Key struct {
	Header string   `yaml:"header"`
	InPath bool     `yaml:"in_path"`
	Hosts  []string `yaml:"hosts"`
	// Get is where one gets a key, for the dashboard.
	Get string `yaml:"get"`
	// Secret is the name the dashboard keeps it under; default
	// intel.<id>.key. Env is the variable that sets it instead; default
	// TEMPEH_<ID>_KEY.
	Secret string `yaml:"secret"`
	Env    string `yaml:"env"`
}

// List is a list a service offers: what feeds.lists takes as
// preset: <provider>/<name>.
type List struct {
	Name  string `yaml:"name"`
	Title string `yaml:"title"`
	// URL is where it comes from; "{key}" in its path takes the key. Own:
	// every account has a URL of its own (a GreyNoise Block or CrowdSec
	// list), given when the list is added; it must be on the key's hosts.
	URL string `yaml:"url"`
	Own bool   `yaml:"own"`
	// Hosts an own URL may be on, for a list without the service's key;
	// with the key, the key's hosts.
	Hosts []string `yaml:"hosts"`
	// Keyed: fetched with the service's key.
	Keyed bool `yaml:"keyed"`
	// How to read it (feed.Format): lines (the default), csv or json.
	Format string            `yaml:"format"`
	Column string            `yaml:"column"`
	Items  string            `yaml:"items"`
	Where  map[string]string `yaml:"where"`
	// Note is a line for people choosing it: what it holds, how much to
	// trust it.
	Note string `yaml:"note"`
}

// Registry is the services known: built in, then integrations.dir.
type Registry struct {
	byID map[string]*Provider
	ids  []string
}

var validID = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)
var validName = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)

// Load reads the built-in definitions and those in dir ("" for none). A
// file in dir with the id of a built-in one replaces it.
func Load(dir string) (*Registry, error) {
	r := &Registry{byID: map[string]*Provider{}}
	files, _ := fs.Glob(builtIn, "providers/*.yaml")
	for _, f := range files {
		data, err := builtIn.ReadFile(f)
		if err != nil {
			return nil, err
		}
		if err := r.add(data, "built in"); err != nil {
			return nil, fmt.Errorf("built-in %s: %w", f, err)
		}
	}
	if dir != "" {
		own, err := filepath.Glob(filepath.Join(dir, "*.yaml"))
		if err != nil {
			return nil, err
		}
		yml, _ := filepath.Glob(filepath.Join(dir, "*.yml"))
		own = append(own, yml...)
		sort.Strings(own)
		for _, f := range own {
			data, err := os.ReadFile(f)
			if err != nil {
				return nil, fmt.Errorf("integrations.dir: %w", err)
			}
			if len(data) > 256<<10 {
				return nil, fmt.Errorf("integrations.dir: %s is larger than 256 KiB", filepath.Base(f))
			}
			if err := r.add(data, f); err != nil {
				return nil, fmt.Errorf("integrations.dir: %s: %w", filepath.Base(f), err)
			}
		}
	}
	return r, nil
}

// MustBuiltIn is the built-in definitions alone, for a configuration made
// by hand, tests and tools. It is loaded once.
func MustBuiltIn() *Registry {
	builtOnce.Do(func() {
		var err error
		if builtReg, err = Load(""); err != nil {
			panic(err)
		}
	})
	return builtReg
}

var (
	builtOnce sync.Once
	builtReg  *Registry
)

func (r *Registry) add(data []byte, from string) error {
	var p Provider
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&p); err != nil {
		return err
	}
	if err := p.check(); err != nil {
		return err
	}
	p.From = from
	if _, had := r.byID[p.ID]; !had {
		r.ids = append(r.ids, p.ID)
		sort.Strings(r.ids)
	}
	r.byID[p.ID] = &p
	return nil
}

func (p *Provider) check() error {
	if !validID.MatchString(p.ID) {
		return fmt.Errorf("id %q: lowercase letters, digits and -", p.ID)
	}
	if strings.TrimSpace(p.Title) == "" {
		return fmt.Errorf("%s: a title", p.ID)
	}
	if p.Site != "" && !strings.HasPrefix(p.Site, "https://") {
		return fmt.Errorf("%s: site: an https:// address", p.ID)
	}
	if k := p.Key; k != nil {
		if k.Header == "" && !k.InPath {
			return fmt.Errorf("%s: key: a header, or in_path", p.ID)
		}
		if k.Header != "" && !validHeader.MatchString(k.Header) {
			return fmt.Errorf("%s: key: header %q is no header name", p.ID, k.Header)
		}
		if len(k.Hosts) == 0 {
			return fmt.Errorf("%s: key: hosts it may go to", p.ID)
		}
		for i, h := range k.Hosts {
			h = strings.ToLower(strings.TrimSpace(h))
			if !validHost.MatchString(h) || !strings.Contains(h, ".") {
				return fmt.Errorf("%s: key: host %q: a name such as example.com", p.ID, h)
			}
			k.Hosts[i] = h
		}
		if k.Get != "" && !strings.HasPrefix(k.Get, "https://") {
			return fmt.Errorf("%s: key: get: an https:// address", p.ID)
		}
		if k.Secret == "" {
			k.Secret = "intel." + p.ID + ".key"
		}
		if k.Env == "" {
			k.Env = "TEMPEH_" + strings.ToUpper(strings.ReplaceAll(p.ID, "-", "_")) + "_KEY"
		}
		if !validEnv.MatchString(k.Env) {
			return fmt.Errorf("%s: key: env %q", p.ID, k.Env)
		}
	}
	seen := map[string]bool{}
	for i := range p.Lists {
		l := &p.Lists[i]
		if !validName.MatchString(l.Name) || seen[l.Name] {
			return fmt.Errorf("%s: list %q: a name of its own, lowercase letters, digits, - and _", p.ID, l.Name)
		}
		seen[l.Name] = true
		if strings.TrimSpace(l.Title) == "" {
			return fmt.Errorf("%s/%s: a title", p.ID, l.Name)
		}
		if l.Own == (l.URL != "") {
			return fmt.Errorf("%s/%s: a url, or own: true", p.ID, l.Name)
		}
		if l.Keyed && p.Key == nil {
			return fmt.Errorf("%s/%s: keyed, but %s takes no key", p.ID, l.Name, p.ID)
		}
		if err := (feed.Format{Kind: l.Format, Column: l.Column, Items: l.Items, Where: l.Where}).Check(); err != nil {
			return fmt.Errorf("%s/%s: %w", p.ID, l.Name, err)
		}
		if l.URL != "" {
			if err := p.checkURL(l.URL, l.Keyed); err != nil {
				return fmt.Errorf("%s/%s: %w", p.ID, l.Name, err)
			}
		}
		for j, h := range l.Hosts {
			h = strings.ToLower(strings.TrimSpace(h))
			if !validHost.MatchString(h) || !strings.Contains(h, ".") {
				return fmt.Errorf("%s/%s: host %q: a name such as example.com", p.ID, l.Name, h)
			}
			l.Hosts[j] = h
		}
		if l.Own && len(l.Hosts) == 0 && (p.Key == nil || !l.Keyed) {
			return fmt.Errorf("%s/%s: own: hosts its link may be on (or keyed, for the key's)", p.ID, l.Name)
		}
	}
	return nil
}

var (
	validHeader = regexp.MustCompile(`^[A-Za-z0-9-]{1,64}$`)
	validHost   = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*$`)
	validEnv    = regexp.MustCompile(`^TEMPEH_[A-Z0-9_]{1,48}$`)
)

// checkURL checks a list's URL: https, and with the key in it only to the
// key's hosts and only in its path.
func (p *Provider) checkURL(raw string, keyed bool) error {
	u, err := url.Parse(strings.ReplaceAll(raw, "{key}", "KEY"))
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil {
		return fmt.Errorf("url %q: https://, without a user", raw)
	}
	inPath := strings.Contains(raw, "{key}")
	switch {
	case inPath && (!keyed || p.Key == nil || !p.Key.InPath):
		return fmt.Errorf("url: {key} where the key does not go in the path")
	case inPath && strings.Contains(u.RawQuery+u.Fragment, "KEY"):
		return fmt.Errorf("url: {key} in the path only")
	case keyed && !p.KeyHost(u.Hostname()):
		return fmt.Errorf("url: the key goes to %s only, not %s", strings.Join(p.Key.Hosts, ", "), u.Hostname())
	}
	return nil
}

// KeyHost reports whether the key may go to host.
func (p *Provider) KeyHost(host string) bool {
	if p.Key == nil {
		return false
	}
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	for _, h := range p.Key.Hosts {
		if host == h || strings.HasSuffix(host, "."+h) {
			return true
		}
	}
	return false
}

// OwnHost reports whether an own link of l may be on host: the list's
// hosts, or the key's for a keyed one.
func (p *Provider) OwnHost(l *List, host string) bool {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	for _, h := range l.Hosts {
		if host == h || strings.HasSuffix(host, "."+h) {
			return true
		}
	}
	return l.Keyed && p.KeyHost(host)
}

// Provider is the service with id, nil if none.
func (r *Registry) Provider(id string) *Provider {
	if r == nil {
		return nil
	}
	return r.byID[id]
}

// Providers lists the services by id.
func (r *Registry) Providers() []*Provider {
	if r == nil {
		return nil
	}
	out := make([]*Provider, 0, len(r.ids))
	for _, id := range r.ids {
		out = append(out, r.byID[id])
	}
	return out
}

// Preset finds a list by "<provider>/<name>".
func (r *Registry) Preset(ref string) (*Provider, *List, error) {
	if r == nil {
		r = MustBuiltIn()
	}
	id, name, ok := strings.Cut(ref, "/")
	p := r.Provider(id)
	if !ok || p == nil {
		return nil, nil, fmt.Errorf("preset %q: no such service (%s)", ref, strings.Join(r.ids, ", "))
	}
	i := slices.IndexFunc(p.Lists, func(l List) bool { return l.Name == name })
	if i < 0 {
		names := make([]string, 0, len(p.Lists))
		for _, l := range p.Lists {
			names = append(names, l.Name)
		}
		return nil, nil, fmt.Errorf("preset %q: %s offers no such list (%s)", ref, id, strings.Join(names, ", "))
	}
	return p, &p.Lists[i], nil
}
