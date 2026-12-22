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

// fileOnlyPaths are settings only tempeh.yaml sets, by hand: the
// dashboard and the API never write them, and each decides who is
// trusted, or where tempeh reads, writes or connects. A restore leaves
// them as the file has them. They are who may sign in to the dashboard
// and as what (dashboard), which peers name the client (trusted_proxies,
// proxy_proof, proxy_lists, whose cache tempeh writes), which header
// names its JA4 (ja4_header), which hosts are reached only through those
// peers (origin_lock), how the default upstream is checked and verified,
// the issuers whose tokens clear a challenge, where the crawlers' ranges
// are fetched from and kept, the labyrinth's text, the error pages' logo,
// where the Sigma rules are synced from, and which CDN list refuses
// clients before they reach tempeh (edge_push).
var fileOnlyPaths = [][]string{
	{"dashboard"}, {"trusted_proxies"}, {"proxy_proof"}, {"proxy_lists"}, {"ja4_header"}, {"origin_lock"},
	{"upstream_health"}, {"upstream_sni_from_host"}, {"upstream_tls_verify"},
	{"challenge", "private_tokens"}, {"bots", "ranges"}, {"labyrinth", "corpus"},
	{"pages", "logo"}, {"sigma", "sync"}, {"features"}, {"edge_push"},
}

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
	return refusedBy(k, now, then, from, machinePathDiff)
}

// refusedBy is restoreRefused, with the files and directories of the
// section compared by paths: machinePathDiff for a section put back whole,
// machinePathAdded for what a change did to it.
func refusedBy(k string, now, then map[string]any, from string, paths func(at string, a, b any) string) string {
	if why := machineRefused(k, now, then, from, paths); why != "" {
		return why
	}
	for _, p := range fileOnlyPaths {
		if p[0] == k && !reflect.DeepEqual(valueAt(now, p), valueAt(then, p)) {
			return fmt.Sprintf("%s is set only in tempeh.yaml, by hand, and %s has it otherwise: change it there, or put %s back by hand", strings.Join(p, "."), from, k)
		}
	}
	switch k {
	case "pages":
		// A host's own logo is a file read as the page's is.
		nh, _ := valueAt(now, []string{"pages", "hosts"}).(map[string]any)
		th, _ := valueAt(then, []string{"pages", "hosts"}).(map[string]any)
		for _, hosts := range []map[string]any{nh, th} {
			for h := range hosts {
				if !reflect.DeepEqual(valueAt(nh, []string{h, "logo"}), valueAt(th, []string{h, "logo"})) {
					return fmt.Sprintf("pages.hosts.%s.logo is set only in tempeh.yaml, by hand, and %s has it otherwise: change it there, or put pages back by hand", h, from)
				}
			}
		}
	case "rule_sources":
		if name := movedToken(valueAt(now, []string{k}), valueAt(then, []string{k})); name != "" {
			return fmt.Sprintf("rule_sources: %s sends the token in %s's token_file to an address this file does not send it to: only tempeh.yaml does that, by hand", from, name)
		}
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
func machineRefused(k string, now, in map[string]any, from string, paths func(at string, a, b any) string) string {
	for _, p := range localPaths {
		if p[0] == k && !reflect.DeepEqual(valueAt(now, p), valueAt(in, p)) {
			return fmt.Sprintf("%s is a setting of this machine, and %s has it otherwise: change it in tempeh.yaml to what %s has first, or put %s back by hand", strings.Join(p, "."), from, from, k)
		}
	}
	if p := paths(k, valueAt(now, []string{k}), valueAt(in, []string{k})); p != "" {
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

// machinePathAdded is the first file or directory that b (a section as a
// change left it) names and a (as the file has it) does not, at the same
// setting, "" for none: a list's items are matched by what they hold, not
// where they stand, so one taken out before another moves nothing. What a
// change takes away names nothing more of this machine.
func machinePathAdded(at string, a, b any) string {
	have := map[string][]any{}
	pa, pb := map[string]any{}, map[string]any{}
	machinePaths(at, a, pa)
	machinePaths(at, b, pb)
	for k, v := range pa {
		have[unindexed(k)] = append(have[unindexed(k)], v)
	}
	keys := make([]string, 0, len(pb))
	for k := range pb {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, k := range keys {
		u := unindexed(k)
		i := slices.IndexFunc(have[u], func(v any) bool { return reflect.DeepEqual(v, pb[k]) })
		if i < 0 {
			return k
		}
		have[u] = slices.Delete(have[u], i, i+1) // each the file has counts once
	}
	return ""
}

// unindexed is a setting's path without its list positions.
func unindexed(p string) string {
	var b strings.Builder
	for i := 0; i < len(p); i++ {
		if p[i] == '[' {
			if j := strings.IndexByte(p[i:], ']'); j > 0 {
				b.WriteString("[]")
				i += j
				continue
			}
		}
		b.WriteByte(p[i])
	}
	return b.String()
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

// movedToken is a source (rule_sources) of then whose token_file now does
// not name for the same URL, "" for none: its token would be sent to
// whoever the snapshot names.
func movedToken(now, then any) string {
	sources := func(section any) [][3]string {
		m, _ := section.(map[string]any)
		list, _ := m["sources"].([]any)
		var out [][3]string
		for _, s := range list {
			sm, _ := s.(map[string]any)
			if f, ok := sm["token_file"]; ok && f != nil && f != "" {
				out = append(out, [3]string{fmt.Sprint(sm["name"]), fmt.Sprint(f), fmt.Sprint(sm["url"])})
			}
		}
		return out
	}
	have := map[[2]string]bool{}
	for _, s := range sources(now) {
		have[[2]string{s[1], s[2]}] = true
	}
	for _, s := range sources(then) {
		if !have[[2]string{s[1], s[2]}] {
			return s[0]
		}
	}
	return ""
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
		if !ok || m["upstream"] == nil {
			continue // a route to a backend is the backend's (the loader takes no route with both)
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
// off the guard may well differ (docs "Several hosts"). The config stream
// has no signature, so an op is judged by what it does to this file, not
// by its shape: one that sets a key deep inside a section, or appends to
// a list, is held to the same rules as one that puts back the section.
func (a *API) sharedRefused(ops []ConfigOp) (string, error) {
	b, err := os.ReadFile(a.ConfigFile.Path)
	if err != nil {
		return "", err
	}
	own, err := decodeConfig(b)
	if err != nil {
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
			continue // a change inside a section: judged below by what it does
		}
		in := map[string]any{}
		switch {
		case o.Section != "":
			if in, err = decodeConfig([]byte(o.Section)); err != nil {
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
	// A route or backend saved in the editor there kept off the guard
	// what that worker's file had off it: here, only what this file has.
	// What cannot be planned is not judged, and not made.
	changes, err := a.changes(copyOps(ops))
	if err != nil {
		return "", err
	}
	_, after, err := a.ConfigFile.Plan(changes...)
	if err != nil {
		return "", err
	}
	then, err := decodeConfig(after)
	if err != nil {
		return "", err
	}
	// Whatever their path or kind, what the ops do to a section's
	// file-only settings, this machine's settings, and the URLs API
	// documents are fetched from is judged as a restore of it would be;
	// its files and directories by what they add (sharedPaths). Only what
	// they change can differ, so a change the API makes passes.
	var touched []string
	for _, o := range ops {
		for _, p := range [][]string{o.Set, o.Delete, o.Append, o.Remove, o.Replace} {
			if len(p) > 0 && !slices.Contains(touched, p[0]) && p[0] != "routes" && p[0] != "backends" {
				touched = append(touched, p[0])
			}
		}
	}
	slices.Sort(touched)
	for _, k := range touched {
		if why := refusedBy(k, own, then, "the change", machinePathAdded); why != "" {
			return why, nil
		}
	}
	for _, k := range []string{"routes", "backends"} {
		if n := newUnguarded(own[k], then[k], k == "routes"); n != "" {
			return fmt.Sprintf("%s: the change has %s off the route guard, to addresses this file does not have it off the guard for: only tempeh.yaml does that (guarded: false)", k, n), nil
		}
	}
	return "", nil
}

// decodeConfig is tempeh.yaml (or a part of it) as the guards walk it:
// every mapping keyed by text, as the loader reads a key such as 1: as
// "1" where yaml.v3 alone would make it a map[any]any the walk passes by.
func decodeConfig(b []byte) (map[string]any, error) {
	var v any
	if err := yaml.Unmarshal(b, &v); err != nil {
		return nil, err
	}
	m, _ := jsonable(v).(map[string]any)
	if m == nil {
		m = map[string]any{}
	}
	return m, nil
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
