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
	"maps"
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
	License string  `yaml:"license"`
	Key     *Key    `yaml:"key"`
	Lists   []List  `yaml:"lists"`
	Lookup  *Lookup `yaml:"lookup"` // what it says of one address, asked about it (lookup.go)

	// From is where the definition came from: "built in" or its file.
	From string `yaml:"-"`
}

// Key is the key a service takes: in a header, or in the path of its
// lists' URLs ({key}). It goes to Hosts only (and their subdomains).
type Key struct {
	Header string `yaml:"header"`
	InPath bool   `yaml:"in_path"`
	// InBody: the key goes in a lookup's POST body ({key}), lookups only.
	InBody bool     `yaml:"in_body"`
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
		if err := r.add(data, builtInFrom, nil); err != nil {
			return nil, fmt.Errorf("built-in %s: %w", f, err)
		}
	}
	builtins := maps.Clone(r.byID) // what a file of one's own may replace, and within what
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
			if err := r.add(data, f, builtins); err != nil {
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

// builtInFrom is From for the definitions tempeh ships.
const builtInFrom = "built in"

// BuiltIn reports whether tempeh ships the definition.
func (p *Provider) BuiltIn() bool { return p.From == builtInFrom }

// add loads one definition. builtins is nil for tempeh's own; for a file of
// one's own it is tempeh's, which such a file may replace by id, but only
// within what the replaced one's key may reach.
func (r *Registry) add(data []byte, from string, builtins map[string]*Provider) error {
	var p Provider
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&p); err != nil {
		return err
	}
	p.From = from
	if err := p.check(builtins == nil, builtins[p.ID]); err != nil {
		return err
	}
	if _, had := r.byID[p.ID]; !had {
		r.ids = append(r.ids, p.ID)
		sort.Strings(r.ids)
	}
	r.byID[p.ID] = &p
	return nil
}

// check validates a definition and fills in its defaults. ownFile is false
// for tempeh's own definitions; a file of one's own never names the secret
// or the variable its key comes from (tempeh does, from the id), so it can
// claim no other credential: not another service's key, not the Apprise
// URL, not TEMPEH_ADMIN_TOKEN. One that replaces a built-in definition (base)
// keeps that one's secret and variable, and its key goes to that one's
// hosts or fewer, never to others.
func (p *Provider) check(builtIn bool, base *Provider) error {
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
		if k.Header == "" && !k.InPath && !k.InBody {
			return fmt.Errorf("%s: key: a header, in_path or in_body", p.ID)
		}
		if k.Header != "" && !validHeader.MatchString(k.Header) {
			return fmt.Errorf("%s: key: header %q is no header name", p.ID, k.Header)
		}
		if len(k.Hosts) == 0 {
			return fmt.Errorf("%s: key: hosts it may go to", p.ID)
		}
		for i, h := range k.Hosts {
			h = asciiLower(strings.TrimSpace(h))
			if !validHost.MatchString(h) || !strings.Contains(h, ".") {
				return fmt.Errorf("%s: key: host %q: a name such as example.com", p.ID, h)
			}
			k.Hosts[i] = h
		}
		if k.Get != "" && !strings.HasPrefix(k.Get, "https://") {
			return fmt.Errorf("%s: key: get: an https:// address", p.ID)
		}
		if !builtIn {
			if k.Secret != "" || k.Env != "" {
				return fmt.Errorf("%s: key: leave secret and env out: tempeh names them after the id (intel.%s.key, %s)", p.ID, p.ID, envFor(p.ID))
			}
			if base != nil && base.Key != nil {
				for _, h := range k.Hosts {
					if !feed.HostWithin(h, base.Key.Hosts) {
						return fmt.Errorf("%s: key: it replaces tempeh's %s, whose key goes to %s only, not to %s", p.ID, p.ID, strings.Join(base.Key.Hosts, ", "), h)
					}
				}
				k.Secret, k.Env = base.Key.Secret, base.Key.Env
			}
		}
		if k.Secret == "" {
			k.Secret = "intel." + p.ID + ".key"
		}
		if k.Env == "" {
			k.Env = envFor(p.ID)
		}
		if !validEnv.MatchString(k.Env) {
			return fmt.Errorf("%s: key: env %q", p.ID, k.Env)
		}
		if !builtIn && (base == nil || base.Key == nil) && slices.Contains(reservedEnv, k.Env) {
			return fmt.Errorf("%s: key: %s is a variable tempeh reads for something else: choose another id", p.ID, k.Env)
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
			h = asciiLower(strings.TrimSpace(h))
			if !validHost.MatchString(h) || !strings.Contains(h, ".") {
				return fmt.Errorf("%s/%s: host %q: a name such as example.com", p.ID, l.Name, h)
			}
			l.Hosts[j] = h
		}
		if l.Own && len(l.Hosts) == 0 && (p.Key == nil || !l.Keyed) {
			return fmt.Errorf("%s/%s: own: hosts its link may be on (or keyed, for the key's)", p.ID, l.Name)
		}
	}
	if p.Lookup != nil {
		if err := p.checkLookup(); err != nil {
			return fmt.Errorf("%s: lookup: %w", p.ID, err)
		}
	}
	return nil
}

var (
	validHeader = regexp.MustCompile(`^[A-Za-z0-9-]{1,64}$`)
	validHost   = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*$`)
	validEnv    = regexp.MustCompile(`^TEMPEH_[A-Z0-9_]{1,48}$`)
)

// asciiLower lowercases A to Z only. strings.ToLower would make the "İ" of
// "exİmple.net" an ASCII "i", so the check passed a name that net/http then
// dials in its IDNA form, another domain; left as it is, validHost refuses it.
func asciiLower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if 'A' <= c && c <= 'Z' {
			b[i] = c + ('a' - 'A')
		}
	}
	return string(b)
}

// envFor is the variable a service's key comes from: TEMPEH_, the id in
// upper case with - as _, and _KEY.
func envFor(id string) string {
	return "TEMPEH_" + strings.ToUpper(strings.ReplaceAll(id, "-", "_")) + "_KEY"
}

// reservedEnv are the variables tempeh reads for its own settings: no
// service of one's own may take its key from one of them.
var reservedEnv = []string{"TEMPEH_ADMIN_TOKEN", "TEMPEH_ADMIN_TOKEN_FILE", "TEMPEH_ADMIN_URL", "TEMPEH_APPRISE_URL",
	"TEMPEH_APPRISE_URLS", "TEMPEH_CONFIG", "TEMPEH_DASHBOARD_AUTH", "TEMPEH_DASHBOARD_DEFAULT_USER", "TEMPEH_DASHBOARD_DOCS_URL",
	"TEMPEH_DASHBOARD_GROUPS_HEADER", "TEMPEH_DASHBOARD_USER_HEADER", "TEMPEH_GREYNOISE_KEY", "TEMPEH_NODE", "TEMPEH_OIDC_CLIENT_ID",
	"TEMPEH_OIDC_CLIENT_SECRET", "TEMPEH_OIDC_ISSUER", "TEMPEH_PROXY_PROTOCOL", "TEMPEH_READ_TOKEN", "TEMPEH_REDIS_URL",
	"TEMPEH_TRUSTED_PROXIES", "TEMPEH_UPSTREAM", "TEMPEH_UPSTREAM_TLS_VERIFY"}

// checkURL checks a list's URL: https, and with the key in it only to the
// key's hosts and only in its path. An error shows the URL without a user
// or a query, which could hold a credential.
func (p *Provider) checkURL(raw string, keyed bool) error {
	shown := feed.Shown(raw)
	u, err := url.Parse(strings.ReplaceAll(raw, "{key}", feed.KeySpot))
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil {
		return fmt.Errorf("url %q: https://, without a user", shown)
	}
	inPath := strings.Contains(raw, "{key}")
	switch {
	case inPath && (!keyed || p.Key == nil || !p.Key.InPath):
		return fmt.Errorf("url: {key} where the key does not go in the path")
	case inPath && (strings.Contains(u.Host+u.RawQuery+u.Fragment, feed.KeySpot) || !strings.Contains(u.EscapedPath(), feed.KeySpot)):
		return fmt.Errorf("url: {key} in the path only")
	case keyed && !p.KeyHost(u.Hostname()):
		return fmt.Errorf("url: the key goes to %s only, not %s", strings.Join(p.Key.Hosts, ", "), u.Hostname())
	}
	return nil
}

// KeyHost reports whether the key may go to host.
func (p *Provider) KeyHost(host string) bool {
	return p.Key != nil && feed.HostWithin(host, p.Key.Hosts)
}

// OwnHost reports whether an own link of l may be on host: the list's
// hosts, or the key's for a keyed one.
func (p *Provider) OwnHost(l *List, host string) bool {
	return feed.HostWithin(host, l.Hosts) || l.Keyed && p.KeyHost(host)
}

// OwnHosts are the hosts an own link of l may be on, and its redirects too.
func (p *Provider) OwnHosts(l *List) []string {
	hosts := slices.Clone(l.Hosts)
	if l.Keyed && p.Key != nil {
		hosts = append(hosts, p.Key.Hosts...)
	}
	return hosts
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
