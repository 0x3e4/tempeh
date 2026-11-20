package config

import (
	"fmt"
	"strings"
)

// APIRouteWarnings names the OpenAPI APIs whose requests can go to more
// than one place: routes of their host that send to different backends or
// addresses. tempeh fetches such an API's document (spec auto, or a path on
// the upstream) along one route and checks every request under the API's
// path against it, so the other backends are judged by a document that is
// not theirs. An API with a document of its own (file, a URL, none), or
// without a path (the document's base decides), is not named.
func (c *Config) APIRouteWarnings() []string {
	var out []string
	for _, a := range c.OpenAPI.APIs {
		if a.File != "" || a.Spec == "none" || strings.HasPrefix(a.Spec, "http://") || strings.HasPrefix(a.Spec, "https://") {
			continue
		}
		path := a.Path
		if path == "" {
			continue
		}
		list := c.routesFor(a.Host)
		var takers []string
		dests := map[string]bool{}
		for _, r := range list {
			if !overlaps(r.Path, path) {
				continue
			}
			takers = append(takers, routeName(r))
			dests[routeDest(r)] = true
			if r.When == "" && len(r.Methods) == 0 && (r.Path == "" || under(path, r.Path)) {
				break // takes every request under the API's path the routes before it leave
			}
		}
		if len(dests) > 1 {
			name := a.Name
			if name == "" {
				name = a.Host + path
			}
			out = append(out, fmt.Sprintf("openapi %s: requests under %s can go to %s, which send to different places, "+
				"and one document is held against all of them: give each backend's API an entry with its own path, "+
				"or point spec or file at one document for them all", name, path, strings.Join(takers, ", ")))
		}
	}
	return out
}

// routesFor is the route list host takes: its own, else the closest
// *.domain's, as the edge picks (names compared without case or a
// trailing dot).
func (c *Config) routesFor(host string) RouteList {
	h := strings.TrimSuffix(strings.ToLower(host), ".")
	for k, l := range c.Routes {
		if strings.TrimSuffix(strings.ToLower(k), ".") == h {
			return l
		}
	}
	for d := h; ; {
		_, rest, ok := strings.Cut(d, ".")
		if !ok || rest == "" {
			return nil
		}
		for k, l := range c.Routes {
			if strings.TrimSuffix(strings.ToLower(k), ".") == "*."+rest {
				return l
			}
		}
		d = rest
	}
}

// routeDest is where a route sends requests: its backend, or its
// addresses, and the prefix it takes off.
func routeDest(r Route) string {
	d := "backend " + r.Backend
	if r.Backend == "" {
		urls := make([]string, len(r.Upstream))
		for i, a := range r.Upstream {
			urls[i] = a.URL
		}
		d = strings.Join(urls, " ")
	}
	if r.StripPrefix {
		d += " strip " + r.Path
	}
	return d
}

// overlaps says whether a route at path rp (empty: all) can take requests
// under the API path ap.
func overlaps(rp, ap string) bool {
	return rp == "" || under(ap, rp) || under(rp, ap)
}

// under says p is prefix or below it.
func under(p, prefix string) bool {
	return prefix == "/" || p == prefix || strings.HasPrefix(p, strings.TrimSuffix(prefix, "/")+"/")
}

// routeName names a route for people: its name, else its path, methods
// and condition.
func routeName(r Route) string {
	if r.Name != "" {
		return r.Name
	}
	var parts []string
	if r.Path != "" {
		parts = append(parts, r.Path)
	}
	if len(r.Methods) > 0 {
		parts = append(parts, strings.Join(r.Methods, ","))
	}
	if r.When != "" {
		parts = append(parts, "when "+r.When)
	}
	if len(parts) == 0 {
		return "the route for the rest"
	}
	return "the route " + strings.Join(parts, " ")
}
