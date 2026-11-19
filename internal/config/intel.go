package config

import (
	"fmt"
	"net/url"
	"strings"

	"github.com/0x3e4/tempeh/internal/feed"
	"github.com/0x3e4/tempeh/internal/intel"
)

// ResolveFeed fills in a list from the service definitions: what its
// preset gives (URL, key, format) where the list leaves it out, and for
// a key, where that key may go. A list sets what it names itself.
func ResolveFeed(src *feed.Source, reg *intel.Registry) error {
	if src.Preset != "" {
		p, l, err := reg.Preset(src.Preset)
		if err != nil {
			return fmt.Errorf("feeds: %s: %w", src.Name, err)
		}
		if src.Name == "" {
			src.Name = l.Name
		}
		switch {
		case src.File != "":
		case l.Own && src.URL == "":
			return fmt.Errorf("feeds: %s: %s is a list of your own: give its url", src.Name, src.Preset)
		case l.Own:
			u, err := url.Parse(src.URL)
			if err != nil || !p.OwnHost(l, u.Hostname()) {
				return fmt.Errorf("feeds: %s: %s comes from %s, not from that url", src.Name, src.Preset, ownHosts(p, l))
			}
		case src.URL == "":
			src.URL = l.URL
		}
		if src.Key == "" && l.Keyed && !src.URLSecret && !feed.TokenURL(src.URL) {
			src.Key = p.ID // a link that signs itself in needs no key
		}
		if src.Format == "" && src.Column == "" && src.Items == "" && len(src.Where) == 0 {
			src.Format, src.Column, src.Items, src.Where = l.Format, l.Column, l.Items, l.Where
		}
	}
	if reg == nil {
		reg = intel.MustBuiltIn()
	}
	if src.Key != "" {
		p := reg.Provider(src.Key)
		if p == nil || p.Key == nil {
			return fmt.Errorf("feeds: %s: key: %q: no service of that name takes a key", src.Name, src.Key)
		}
		src.Rule = &feed.KeyRule{Header: p.Key.Header, InPath: p.Key.InPath, Hosts: p.Key.Hosts, Env: p.Key.Env, Title: p.Title}
	}
	return nil
}

func ownHosts(p *intel.Provider, l *intel.List) string {
	hosts := append([]string{}, l.Hosts...)
	if l.Keyed && p.Key != nil {
		hosts = append(hosts, p.Key.Hosts...)
	}
	return strings.Join(hosts, ", ")
}

// Services is the service definitions in effect: those loaded with the
// configuration, or the built-in ones for a configuration made by hand.
func (c *Config) Services() *intel.Registry {
	if c != nil && c.Intel != nil {
		return c.Intel
	}
	return intel.MustBuiltIn()
}
