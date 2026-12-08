package api

import (
	"encoding/json"
	"fmt"
	"os"
	"reflect"
	"slices"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

// A restore puts back what the dashboard and the API could have set, and
// what tempeh.yaml already holds; never more. An archive has no signature,
// so a snapshot taken in from elsewhere is only as trusted as the admin
// who imports it, and an admin on the dashboard may not point tempeh at
// this machine's files, at the cloud's instance metadata or past the
// route guard. What follows says, per section, why a restore of it is
// refused; the worker that restores asks it of the snapshot, and every
// other worker asks it again of its own file (sharedRefused).

// fileOnlyPaths are settings inside sections a restore puts back that only
// tempeh.yaml sets, by hand: the dashboard and the API never write them.
// The issuers whose tokens clear a challenge are such: a restore may not
// add one, nor change where their keys are read.
var fileOnlyPaths = [][]string{{"challenge", "private_tokens"}}

// machinePathKey reports a key that names a file or a directory of this
// machine: dir, file, and any ..._dir or ..._file. Whatever section it is
// in, a restore leaves it as it is (as localPaths, by rule instead of by
// name), and the diff shows it, as a path is no secret.
func machinePathKey(k string) bool {
	return k == "dir" || k == "file" || strings.HasSuffix(k, "_dir") || strings.HasSuffix(k, "_file")
}

// restoreRefused says why section k as from has it (then: a snapshot's,
// or what another worker passed on) may not be put over the file (now),
// "" when it may.
func restoreRefused(k string, now, then map[string]any, from string) string {
	if why := machineRefused(k, now, then, from); why != "" {
		return why
	}
	for _, p := range fileOnlyPaths {
		if p[0] == k && !reflect.DeepEqual(valueAt(now, p), valueAt(then, p)) {
			return fmt.Sprintf("%s is set only in tempeh.yaml, by hand, and %s has it otherwise: change it there, or put %s back by hand", strings.Join(p, "."), from, k)
		}
	}
	switch k {
	case "openapi":
		if u := newSpecURL(valueAt(now, []string{k}), valueAt(then, []string{k})); u != "" {
			return fmt.Sprintf("openapi: %s fetches a document from %s, which this file does not name: a URL elsewhere is set only in tempeh.yaml, by hand", from, redactURL(u))
		}
	case "routes":
		if host := newUnguarded(valueAt(now, []string{k}), valueAt(then, []string{k}), true); host != "" {
			return fmt.Sprintf("routes: %s has a route of %s off the guard, to addresses this file has no such route of %s to: only tempeh.yaml takes a route off the guard (guarded: false); put routes back by hand", from, host, host)
		}
	case "backends":
		if name := newUnguarded(valueAt(now, []string{k}), valueAt(then, []string{k}), false); name != "" {
			return fmt.Sprintf("backends: %s has backend %s off the guard, to addresses this file does not have it off the guard for: only tempeh.yaml does that (guarded: false); put backends back by hand", from, name)
		}
	}
	return ""
}

// machineRefused says why section k as in (the snapshot's, or what another
// worker passed on) would change a setting of this machine in now: one of
// localPaths, or a file or directory named anywhere in it.
func machineRefused(k string, now, in map[string]any, from string) string {
	for _, p := range localPaths {
		if p[0] == k && !reflect.DeepEqual(valueAt(now, p), valueAt(in, p)) {
			return fmt.Sprintf("%s is a setting of this machine, and %s has it otherwise: change it in tempeh.yaml to what %s has first, or put %s back by hand", strings.Join(p, "."), from, from, k)
		}
	}
	if p := machinePathDiff(k, valueAt(now, []string{k}), valueAt(in, []string{k})); p != "" {
		return fmt.Sprintf("%s names a file or directory of this machine, and %s has it otherwise: change it in tempeh.yaml to what %s has first, or put %s back by hand", p, from, from, k)
	}
	return ""
}

// machinePathDiff is the first setting under a and b (the same section)
// that names a file or directory and differs between them, "" for none.
func machinePathDiff(at string, a, b any) string {
	pa, pb := map[string]any{}, map[string]any{}
	machinePaths(at, a, pa)
	machinePaths(at, b, pb)
	keys := make([]string, 0, len(pa)+len(pb))
	for k := range pa {
		keys = append(keys, k)
	}
	for k := range pb {
		if _, ok := pa[k]; !ok {
			keys = append(keys, k)
		}
	}
	slices.Sort(keys)
	for _, k := range keys {
		if !reflect.DeepEqual(pa[k], pb[k]) {
			return k
		}
	}
	return ""
}

func machinePaths(at string, v any, out map[string]any) {
	switch x := v.(type) {
	case map[string]any:
		for k, e := range x {
			if machinePathKey(k) {
				out[at+"."+k] = e
			} else {
				machinePaths(at+"."+k, e, out)
			}
		}
	case []any:
		for i, e := range x {
			machinePaths(at+"["+strconv.Itoa(i)+"]", e, out)
		}
	}
}

// newSpecURL is a URL an API's document is fetched from in the snapshot's
// openapi section that the file's does not name, "" for none. A spec of
// auto, none or a path on the upstream is what the API sets as well.
func newSpecURL(now, then any) string {
	have := map[string]bool{}
	for _, u := range specURLs(now) {
		have[u] = true
	}
	for _, u := range specURLs(then) {
		if !have[u] {
			return u
		}
	}
	return ""
}

func specURLs(section any) []string {
	m, _ := section.(map[string]any)
	apis, _ := m["apis"].([]any)
	var out []string
	for _, a := range apis {
		am, _ := a.(map[string]any)
		s, _ := am["spec"].(string)
		if l := strings.ToLower(strings.TrimSpace(s)); strings.HasPrefix(l, "http://") || strings.HasPrefix(l, "https://") {
			out = append(out, strings.TrimSpace(s))
		}
	}
	return out
}

// newUnguarded is a host (routes) or a backend's name (backends) that the
// snapshot has off the route guard, to where the file has nothing of it
// off the guard; "" for none. The route editor keeps a route unguarded
// only while everything its connections go by is the file's, and writes
// guarded: true on anything else (prepareRoutes): a restore may do no more.
func newUnguarded(now, then any, routes bool) string {
	nm, _ := now.(map[string]any)
	tm, _ := then.(map[string]any)
	names := make([]string, 0, len(tm))
	for n := range tm {
		names = append(names, n)
	}
	slices.Sort(names)
	for _, n := range names {
		had := map[string]bool{}
		for _, d := range unguardedOf(nm[n], routes) {
			had[d] = true
		}
		for _, d := range unguardedOf(tm[n], routes) {
			if !had[d] {
				return n
			}
		}
	}
	return ""
}

// unguardedOf is where each unguarded upstream of a host's routes (or of a
// backend) connects: its addresses, its health check's port and Host, the
// Host it sends and whether the handshake names it (destinationOf).
func unguardedOf(v any, routes bool) []string {
	var list []any
	switch x := v.(type) {
	case []any:
		list = x
	case map[string]any:
		list = []any{x}
	}
	if !routes {
		list = []any{v}
	}
	var out []string
	for _, e := range list {
		m, ok := e.(map[string]any)
		if !ok || m["backend"] != nil || m["upstream"] == nil {
			continue // a route to a backend is the backend's
		}
		if g, _ := m["guarded"].(bool); g {
			continue
		}
		h, _ := m["health"].(map[string]any)
		d := map[string]any{"urls": addressURLs(m["upstream"]), "port": h["port"], "check_host": h["host"], "host": m["host"], "sni_from_host": m["sni_from_host"]}
		b, _ := json.Marshal(d)
		out = append(out, string(b))
	}
	return out
}

// addressURLs are an upstream's addresses as written: one URL, a list of
// them, or a list of {url: ...}.
func addressURLs(v any) []string {
	switch x := v.(type) {
	case string:
		return []string{x}
	case []any:
		var out []string
		for _, e := range x {
			switch a := e.(type) {
			case string:
				out = append(out, a)
			case map[string]any:
				u, _ := a["url"].(string)
				out = append(out, u)
			}
		}
		return out
	case map[string]any:
		u, _ := x["url"].(string)
		return []string{u}
	}
	return nil
}

// sharedRefused says why ops another worker passed on would change a
// setting of this machine in this worker's own file, or give more than
// the API could, "" when they would not. The worker that restored checked
// its own file only, and this one's ports, paths, key files and routes
// off the guard may well differ (docs "Several hosts"). A change inside a
// section is the API's, which every worker takes alike.
func (a *API) sharedRefused(ops []ConfigOp) (string, error) {
	b, err := os.ReadFile(a.ConfigFile.Path)
	if err != nil {
		return "", err
	}
	var own map[string]any
	if err := yaml.Unmarshal(b, &own); err != nil {
		return "", err
	}
	for _, o := range ops {
		for _, p := range [][]string{o.Set, o.Delete, o.Append, o.Remove, o.Replace} {
			if len(p) > 0 && slices.Contains(localSections, p[0]) {
				return p[0] + " is a setting of this machine, which another worker does not change", nil
			}
		}
		k := opKey(o)
		if k == "" {
			continue // a change inside a section, as the API makes them
		}
		in := map[string]any{}
		switch {
		case o.Section != "":
			if err := yaml.Unmarshal([]byte(o.Section), &in); err != nil {
				return "", err
			}
		case len(o.Set) == 1:
			// A worker of an older version passes Value only; as JSON, a
			// whole number came back as a float.
			in[k] = yamlShaped(wholeNumbers(o.Value))
		}
		if why := restoreRefused(k, own, in, "the change"); why != "" {
			return why, nil
		}
	}
	return "", nil
}

// yamlShaped is v as yaml.v3 decodes the same into an any: whole numbers
// as int, so a value passed on compares equal to the file's.
func yamlShaped(v any) any {
	b, err := yaml.Marshal(v)
	if err != nil {
		return v
	}
	var out any
	if yaml.Unmarshal(b, &out) != nil {
		return v
	}
	return out
}
