package config

import (
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// Upstreams are the addresses one upstream answers at: one, or several
// that serve the same sites (two nginx, say). tempeh spreads requests over
// them by weight and leaves one out while it fails (README "Several
// upstreams"). In tempeh.yaml it is a URL or a list, whose items are URLs
// or {url, weight, backup}.
type Upstreams []Address

// Address is one address of an upstream.
type Address struct {
	URL string `yaml:"url"`
	// Weight is its share of the requests against the others' (1 to 100,
	// default 1): weight 3 gets three requests to another's one.
	Weight int `yaml:"weight"`
	// Backup takes requests only while every other address is out.
	Backup bool `yaml:"backup"`
}

// UnmarshalYAML takes a URL, or a list of URLs and {url, weight, backup}.
func (u *Upstreams) UnmarshalYAML(n *yaml.Node) error {
	switch n.Kind {
	case yaml.ScalarNode:
		*u = Upstreams{{URL: n.Value}}
		return nil
	case yaml.SequenceNode:
		out := make(Upstreams, 0, len(n.Content))
		for _, item := range n.Content {
			var a Address
			switch item.Kind {
			case yaml.ScalarNode:
				a.URL = item.Value
			case yaml.MappingNode:
				for i := 0; i+1 < len(item.Content); i += 2 {
					switch k := item.Content[i].Value; k {
					case "url", "weight", "backup":
					default:
						return fmt.Errorf("upstream: line %d: %q is not url, weight or backup", item.Content[i].Line, k)
					}
				}
				if err := item.Decode(&a); err != nil {
					return err
				}
			default:
				return errors.New("upstream: each address is a URL or {url, weight, backup}")
			}
			out = append(out, a)
		}
		*u = out
		return nil
	}
	return errors.New("upstream: a URL, or a list of them")
}

// URLs are the addresses' URLs.
func (u Upstreams) URLs() []string {
	out := make([]string, len(u))
	for i, a := range u {
		out[i] = a.URL
	}
	return out
}

// String lists the URLs, comma separated.
func (u Upstreams) String() string { return strings.Join(u.URLs(), ", ") }

// ParseUpstreams reads a comma-separated list, as TEMPEH_UPSTREAM takes it.
func ParseUpstreams(s string) Upstreams {
	var out Upstreams
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, Address{URL: p})
		}
	}
	return out
}

// maxUpstreams bounds the addresses of one upstream.
const maxUpstreams = 32

// check validates the addresses and fills in the weights: http:// or
// https:// URLs, https:// only when https is set, one path for all (a
// request keeps its path whichever address it goes to), and one that is
// no backup.
func (u Upstreams) check(key string, https bool) error {
	if len(u) == 0 {
		return fmt.Errorf("%s: no address", key)
	}
	if len(u) > maxUpstreams {
		return fmt.Errorf("%s: at most %d addresses", key, maxUpstreams)
	}
	path, seen, primary := "", map[string]bool{}, false
	for i := range u {
		a := &u[i]
		p, err := url.Parse(a.URL)
		if err != nil || p.Host == "" || (p.Scheme != "http" && p.Scheme != "https") {
			return fmt.Errorf("%s: must be an http:// or https:// URL, not %q", key, a.URL)
		}
		if https && p.Scheme != "https" {
			return fmt.Errorf("%s: %q is not https://", key, a.URL)
		}
		if seen[strings.ToLower(p.Host)] {
			return fmt.Errorf("%s: %s is listed twice", key, p.Host)
		}
		seen[strings.ToLower(p.Host)] = true
		if pp := strings.TrimSuffix(p.EscapedPath(), "/"); i == 0 {
			path = pp
		} else if pp != path {
			return fmt.Errorf("%s: every address needs the same path (%q and %q differ)", key, path, pp)
		}
		switch {
		case a.Weight == 0:
			a.Weight = 1
		case a.Weight < 1 || a.Weight > 100:
			return fmt.Errorf("%s: %s: weight must be 1 to 100", key, p.Host)
		}
		primary = primary || !a.Backup
	}
	if !primary {
		return fmt.Errorf("%s: every address is a backup; one must not be", key)
	}
	return nil
}

// Health is an upstream's health check: tempeh asks each address for Path
// every Interval, and leaves out one that failed Fall times in a row until
// it passed Rise times in a row. Without Path there is none, and an address
// counts as down only while requests fail there.
type Health struct {
	Path     string        `yaml:"path"`     // e.g. /healthz; empty: no check
	Interval time.Duration `yaml:"interval"` // default 5s
	Timeout  time.Duration `yaml:"timeout"`  // default 2s, at most Interval
	// Status are the statuses that pass; empty: any 2xx or 3xx.
	Status []int `yaml:"status"`
	// Host is the Host header the check sends; empty: the one requests
	// get, else the address's own name. Needed with sni_from_host.
	Host string `yaml:"host"`
	// Port asks another port of each address (Traefik's ping entry point,
	// say); 0: the address's own.
	Port int `yaml:"port"`
	Fall int `yaml:"fall"` // failures in a row to leave it out, default 3
	Rise int `yaml:"rise"` // passes in a row to take it back, default 2
}

// set reports whether any of the health check is set.
func (h Health) set() bool {
	return h.Path != "" || h.Interval != 0 || h.Timeout != 0 || len(h.Status) > 0 || h.Host != "" || h.Port != 0 || h.Fall != 0 || h.Rise != 0
}

// check validates the health check and fills in its defaults.
func (h *Health) check(key string, sniFromHost bool) error {
	if h.Path == "" {
		if h.Interval != 0 || h.Timeout != 0 || len(h.Status) > 0 || h.Host != "" || h.Port != 0 || h.Fall != 0 || h.Rise != 0 {
			return fmt.Errorf("%s: path is missing", key)
		}
		return nil
	}
	if !strings.HasPrefix(h.Path, "/") || strings.ContainsAny(h.Path, " \t\r\n#") {
		return fmt.Errorf("%s: path must start with / (%q)", key, h.Path)
	}
	if h.Interval == 0 {
		h.Interval = 5 * time.Second
	}
	if h.Timeout == 0 {
		h.Timeout = min(2*time.Second, h.Interval)
	}
	if h.Fall == 0 {
		h.Fall = 3
	}
	if h.Rise == 0 {
		h.Rise = 2
	}
	switch {
	case h.Interval < time.Second || h.Interval > 10*time.Minute:
		return fmt.Errorf("%s: interval must be 1s to 10m", key)
	case h.Timeout < 100*time.Millisecond || h.Timeout > h.Interval:
		return fmt.Errorf("%s: timeout must be 100ms to the interval", key)
	case h.Fall < 1 || h.Fall > 10 || h.Rise < 1 || h.Rise > 10:
		return fmt.Errorf("%s: fall and rise must be 1 to 10", key)
	case h.Port < 0 || h.Port > 65535:
		return fmt.Errorf("%s: port must be 1 to 65535, or 0 for the address's own", key)
	case strings.ContainsAny(h.Host, "/ \t\r\n"):
		return fmt.Errorf("%s: host must be a host name", key)
	case sniFromHost && h.Host == "":
		return fmt.Errorf("%s: with sni_from_host the check needs a host to ask for", key)
	}
	for _, s := range h.Status {
		if s < 100 || s > 599 {
			return fmt.Errorf("%s: %d is no HTTP status", key, s)
		}
	}
	return nil
}
