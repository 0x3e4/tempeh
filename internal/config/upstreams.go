package config

import (
	"errors"
	"fmt"
	"net/url"
	"strings"

	"gopkg.in/yaml.v3"
)

// Upstreams are the addresses one upstream answers at: one, or several
// that serve the same sites (two nginx, say). tempeh spreads requests over
// them and leaves one out for a while when it does not answer. In
// tempeh.yaml it is a URL or a list of them.
type Upstreams []string

// UnmarshalYAML takes a URL or a list of URLs.
func (u *Upstreams) UnmarshalYAML(n *yaml.Node) error {
	switch n.Kind {
	case yaml.ScalarNode:
		*u = Upstreams{n.Value}
		return nil
	case yaml.SequenceNode:
		var l []string
		if err := n.Decode(&l); err != nil {
			return err
		}
		*u = l
		return nil
	}
	return errors.New("upstream: a URL, or a list of URLs")
}

// String lists the addresses, comma separated.
func (u Upstreams) String() string { return strings.Join(u, ", ") }

// ParseUpstreams reads a comma-separated list, as TEMPEH_UPSTREAM takes it.
func ParseUpstreams(s string) Upstreams {
	var out Upstreams
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// maxUpstreams bounds the addresses of one upstream.
const maxUpstreams = 32

// check validates the addresses: http:// or https:// URLs, https:// only
// when https is set, and one path for all, as each request keeps its path
// whichever address it goes to.
func (u Upstreams) check(key string, https bool) error {
	if len(u) == 0 {
		return fmt.Errorf("%s: no address", key)
	}
	if len(u) > maxUpstreams {
		return fmt.Errorf("%s: at most %d addresses", key, maxUpstreams)
	}
	path, seen := "", map[string]bool{}
	for i, raw := range u {
		p, err := url.Parse(raw)
		if err != nil || p.Host == "" || (p.Scheme != "http" && p.Scheme != "https") {
			return fmt.Errorf("%s: must be an http:// or https:// URL, not %q", key, raw)
		}
		if https && p.Scheme != "https" {
			return fmt.Errorf("%s: %q is not https://", key, raw)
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
	}
	return nil
}
