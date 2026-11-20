package api

import (
	"encoding/json"
	"net/http"
	"time"
)

// Earlier versions of a host's routes or a backend, from the versions of
// tempeh.yaml kept in the config history: each the entry as it was before
// a change of it, the newest first. The editor takes one as its draft,
// which is checked and saved as any other, on the version in effect.

// RoutesVersion is a host's routes as they were.
type RoutesVersion struct {
	Name   string       `json:"name"` // what the editor sends back as from
	At     time.Time    `json:"at"`   // when the change after it was made
	Exists bool         `json:"exists"`
	Routes RouteListDoc `json:"routes"`
}

// BackendVersion is a backend as it was.
type BackendVersion struct {
	Name    string     `json:"name"`
	At      time.Time  `json:"at"`
	Exists  bool       `json:"exists"`
	Backend BackendDoc `json:"backend"`
}

const versionsShown = 20

// versionsOf lists, newest first, the earlier versions in which the value
// at path differs from the next newer one (or from the file as it is):
// each change of it once.
func (a *API) versionsOf(path []string, decode func(name string) (any, bool)) []string {
	if a.ConfigFile == nil {
		return nil
	}
	var cur any
	_, _, _ = a.ConfigFile.Get(path, &cur)
	last, _ := json.Marshal(cur)
	var out []string
	for _, v := range a.ConfigFile.Versions() {
		val, ok := decode(v.Name)
		if !ok {
			continue
		}
		b, _ := json.Marshal(val)
		if string(b) == string(last) {
			continue
		}
		last = b
		out = append(out, v.Name)
		if len(out) == versionsShown {
			break
		}
	}
	return out
}

func (a *API) routesVersions(w http.ResponseWriter, r *http.Request) {
	host, ok := a.routesHost(w, r)
	if !ok {
		return
	}
	if a.ConfigFile == nil {
		writeJSON(w, http.StatusOK, []RoutesVersion{})
		return
	}
	key := a.fileKey(host)
	at := map[string]time.Time{}
	for _, v := range a.ConfigFile.Versions() {
		at[v.Name] = v.At
	}
	vals := map[string]RouteListDoc{}
	found := map[string]bool{}
	names := a.versionsOf([]string{"routes", key}, func(name string) (any, bool) {
		var l RouteListDoc
		ok, err := a.ConfigFile.GetIn(name, []string{"routes", key}, &l)
		if err != nil {
			return nil, false
		}
		var raw any
		_, _ = a.ConfigFile.GetIn(name, []string{"routes", key}, &raw)
		vals[name], found[name] = l, ok
		return raw, true
	})
	out := []RoutesVersion{}
	for _, n := range names {
		l := shownRoutes(vals[n])
		if l == nil {
			l = RouteListDoc{}
		}
		out = append(out, RoutesVersion{Name: n, At: at[n], Exists: found[n], Routes: l})
	}
	writeJSON(w, http.StatusOK, out)
}

func (a *API) backendVersions(w http.ResponseWriter, r *http.Request) {
	name, ok := backendNameOf(w, r)
	if !ok {
		return
	}
	if a.ConfigFile == nil {
		writeJSON(w, http.StatusOK, []BackendVersion{})
		return
	}
	at := map[string]time.Time{}
	for _, v := range a.ConfigFile.Versions() {
		at[v.Name] = v.At
	}
	vals := map[string]BackendDoc{}
	found := map[string]bool{}
	names := a.versionsOf([]string{"backends", name}, func(v string) (any, bool) {
		var b BackendDoc
		ok, err := a.ConfigFile.GetIn(v, []string{"backends", name}, &b)
		if err != nil {
			return nil, false
		}
		var raw any
		_, _ = a.ConfigFile.GetIn(v, []string{"backends", name}, &raw)
		vals[v], found[v] = b, ok
		return raw, true
	})
	out := []BackendVersion{}
	for _, n := range names {
		b := vals[n]
		b.Upstream = shownUpstream(b.Upstream)
		out = append(out, BackendVersion{Name: n, At: at[n], Exists: found[n], Backend: b})
	}
	writeJSON(w, http.StatusOK, out)
}

// earlierRoutes are the addresses a host's routes had in an earlier
// version: where a secret of a draft taken from it may come from.
func (a *API) earlierRoutes(host, version string) UpstreamDoc {
	if version == "" || a.ConfigFile == nil {
		return nil
	}
	var l RouteListDoc
	if _, err := a.ConfigFile.GetIn(version, []string{"routes", a.fileKey(host)}, &l); err != nil {
		return nil
	}
	var out UpstreamDoc
	for _, rt := range l {
		out = append(out, rt.Upstream...)
	}
	return out
}

func (a *API) earlierBackend(name, version string) UpstreamDoc {
	if version == "" || a.ConfigFile == nil {
		return nil
	}
	var b BackendDoc
	if _, err := a.ConfigFile.GetIn(version, []string{"backends", name}, &b); err != nil {
		return nil
	}
	return b.Upstream
}
