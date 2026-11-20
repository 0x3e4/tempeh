package config

import (
	"fmt"
	"net/url"
	"regexp"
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
		// A link of the account's own that signs itself in (a token in it)
		// needs no key; the definition's own URL always takes it, whatever
		// query it has.
		if src.Key == "" && l.Keyed && !src.URLSecret && !(l.Own && feed.TokenURL(src.URL)) {
			src.Key = p.ID
		}
		if l.Own {
			src.Hosts = p.OwnHosts(l) // where the link, and its redirects, may lead
		}
		// What the list leaves out of the format comes from the preset,
		// field by field, unless the list reads it another way altogether.
		if src.Format == "" || src.Format == l.Format {
			if src.Format == "" {
				src.Format = l.Format
			}
			if src.Column == "" {
				src.Column = l.Column
			}
			if src.Items == "" {
				src.Items = l.Items
			}
			if src.Where == nil {
				src.Where = l.Where
			}
		}
	}
	if reg == nil {
		reg = intel.MustBuiltIn()
	}
	if src.Key != "" {
		if !serviceID.MatchString(src.Key) {
			// Perhaps the key itself, pasted here: never quoted, as the error
			// goes to the log, the audit log and alerts.
			return fmt.Errorf("feeds: %s: key: names the service whose key tempeh sends (such as abusech), not the key itself: set that under service keys or its variable", src.Name)
		}
		p := reg.Provider(src.Key)
		if p == nil || p.Key == nil {
			return fmt.Errorf("feeds: %s: key: %q: no service of that name takes a key", src.Name, src.Key)
		}
		src.Rule = &feed.KeyRule{Header: p.Key.Header, InPath: p.Key.InPath, Hosts: p.Key.Hosts, Env: p.Key.Env, Title: p.Title}
	}
	return nil
}

// serviceID is how a service's id looks (intel).
var serviceID = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)

func ownHosts(p *intel.Provider, l *intel.List) string { return strings.Join(p.OwnHosts(l), ", ") }

// Services is the service definitions in effect: those loaded with the
// configuration, or the built-in ones for a configuration made by hand.
func (c *Config) Services() *intel.Registry {
	if c != nil && c.Intel != nil {
		return c.Intel
	}
	return intel.MustBuiltIn()
}
