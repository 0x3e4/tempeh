package config

import (
	"net"
	"net/netip"
	"net/url"
	"os"
	"reflect"
	"regexp"
	"slices"
	"strings"

	"golang.org/x/net/publicsuffix"

	"github.com/0x3e4/tempeh/internal/rulesource"
)

// OwnNames is what in the configuration names this machine: the hosts it
// serves, and every host, address and secret a setting has. A setting is
// found by what it looks like, so that a new one is not forgotten here;
// what is there by default names nobody.
func (c *Config) OwnNames() rulesource.Own {
	var o rulesource.Own
	o.Sites = append(o.Sites, c.hosts...)
	for h := range c.Routes {
		o.Sites = append(o.Sites, h)
	}
	o.Sites = append(o.Sites, c.Dashboard.Hosts...)
	if h := c.RuleHub.Host; h != "" {
		o.Sites = append(o.Sites, hostOf(h))
	}
	usual := map[string]bool{}
	settings(reflect.ValueOf(Default()), 0, func(s string, _ bool) { usual[s] = true })
	settings(reflect.ValueOf(c), 0, func(s string, secret bool) {
		if usual[s] || s == "" {
			return
		}
		if name, ok := strings.CutPrefix(s, "env:"); ok {
			o.AddSecret(os.Getenv(name))
			return
		}
		if name, ok := strings.CutPrefix(s, "file:"); ok {
			if b, err := os.ReadFile(name); err == nil && len(b) < 64<<10 {
				o.AddSecret(string(b))
			}
			return
		}
		if secret {
			o.AddSecret(s)
			return
		}
		o.AddLink(s)
		if p, ok := asNet(s); ok {
			o.Nets = append(o.Nets, p)
		} else if h := hostOf(s); h != "" {
			o.Hosts = append(o.Hosts, h)
		}
	})
	for _, l := range []*[]string{&o.Sites, &o.Hosts, &o.Secrets} {
		slices.Sort(*l)
		*l = slices.Compact(*l)
	}
	return o
}

// settings calls each with every text in v, and whether it is a secret.
func settings(v reflect.Value, depth int, each func(s string, secret bool)) {
	if depth > 16 || !v.IsValid() {
		return
	}
	if v.CanInterface() {
		switch t := v.Interface().(type) {
		case netip.Addr:
			each(t.String(), false)
			return
		case netip.Prefix:
			each(t.String(), false)
			return
		case url.URL:
			each(t.String(), false)
			return
		}
	}
	switch v.Kind() {
	case reflect.String:
		each(v.String(), false)
	case reflect.Pointer, reflect.Interface:
		settings(v.Elem(), depth+1, each)
	case reflect.Slice, reflect.Array:
		if v.Type().Elem().Kind() == reflect.Uint8 {
			return
		}
		for i := range v.Len() {
			settings(v.Index(i), depth+1, each)
		}
	case reflect.Map:
		for it := v.MapRange(); it.Next(); {
			settings(it.Key(), depth+1, each)
			settings(it.Value(), depth+1, each)
		}
	case reflect.Struct:
		for i := range v.NumField() {
			f := v.Type().Field(i)
			if !f.IsExported() {
				continue
			}
			if f.Tag.Get("yaml") == "-" {
				// Worked out, not written: of these only the secrets matter.
				if slices.Contains([]string{"Token", "ReadToken", "Key", "Secrets"}, f.Name) {
					settings(v.Field(i), depth+1, func(s string, _ bool) { each(s, true) })
				}
				continue
			}
			if f.Name == "ClientSecret" || f.Name == "Password" { // written there, or read into it
				settings(v.Field(i), depth+1, func(s string, _ bool) { each(s, true) })
				continue
			}
			settings(v.Field(i), depth+1, each)
		}
	}
}

func asNet(s string) (netip.Prefix, bool) {
	if p, err := netip.ParsePrefix(s); err == nil {
		return p.Masked(), true
	}
	h := s
	if u, err := url.Parse(s); err == nil && u.Host != "" {
		h = u.Hostname()
	} else if ap, err := netip.ParseAddrPort(s); err == nil {
		h = ap.Addr().String()
	}
	a, err := netip.ParseAddr(h)
	if err != nil {
		return netip.Prefix{}, false
	}
	a = a.Unmap().WithZone("")
	return netip.PrefixFrom(a, a.BitLen()), true
}

var (
	hostShape = regexp.MustCompile(`^(\*\.)?([a-z0-9_]([a-z0-9_-]*[a-z0-9])?\.)+([a-z]{2,63}|xn--[a-z0-9-]+)$`)
	// inHouse are endings no registry has, and people use at home and at work.
	inHouse = []string{"local", "lan", "home", "internal", "intranet", "corp", "arpa", "onion", "localdomain", "private", "test", "example"}
)

// hostOf is the host a setting names: as it is, with a port, in an address
// or an email address. "" for a setting that is something else, such as a
// file's name.
func hostOf(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	if u, err := url.Parse(s); err == nil && u.Host != "" {
		s = u.Hostname()
	} else if _, domain, ok := strings.Cut(s, "@"); ok {
		s = domain
	} else if h, _, err := net.SplitHostPort(s); err == nil {
		s = h
	}
	s = strings.TrimSuffix(s, ".")
	if len(s) > 253 || !hostShape.MatchString(s) {
		return ""
	}
	s = strings.TrimPrefix(s, "*.")
	if _, icann := publicsuffix.PublicSuffix(s); icann || slices.Contains(inHouse, s[strings.LastIndexByte(s, '.')+1:]) {
		return s
	}
	return ""
}
