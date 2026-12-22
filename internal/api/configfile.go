package api

import (
	"errors"
	"math"
	"net/http"
	"net/netip"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"

	"github.com/0x3e4/tempeh/internal/confedit"
	"github.com/0x3e4/tempeh/internal/config"
	"github.com/0x3e4/tempeh/internal/logship"

	"gopkg.in/yaml.v3"
)

// Changes made on the dashboard or through the admin API to what
// tempeh.yaml holds (hosts, routes, bot rules, rule modes, pages) go into
// the file itself when tempeh may write it (write_config), so the file is
// what runs and either side can change either. Otherwise they stay in the
// data directory, as before, and the file's own settings stay fixed.

// ConfigFileState says where such changes go, for the page.
type ConfigFileState struct {
	Writes bool   `json:"writes"`           // into tempeh.yaml
	Why    string `json:"why,omitempty"`    // why not
	Path   string `json:"path,omitempty"`   // the file
	Policy string `json:"policy,omitempty"` // write_config
}

func (a *API) configFileState() ConfigFileState {
	st := ConfigFileState{Policy: a.Config().WriteConfig}
	switch {
	case a.ConfigFile == nil:
		st.Why = "tempeh runs without a config file"
	case st.Policy == "off":
		st.Why = "write_config is off"
	default:
		st.Path = a.ConfigFile.Path
		if err := a.ConfigFile.Writable(); err != nil {
			st.Why = strings.TrimPrefix(err.Error(), confedit.ErrNotWritable.Error()+": ")
		} else {
			st.Writes = true
		}
	}
	return st
}

// toFile reports whether a change goes into tempeh.yaml; with write_config
// on and a file tempeh cannot write, it answers the request with why and
// reports false, as handled.
func (a *API) toFile(w http.ResponseWriter) (yes, handled bool) {
	st := a.configFileState()
	if st.Writes {
		return true, false
	}
	if st.Policy == "on" {
		writeErr(w, http.StatusServiceUnavailable, "write_config is on, but tempeh.yaml cannot be written: "+st.Why)
		return false, true
	}
	return false, false
}

// ConfigOp is a change to tempeh.yaml as a worker makes it and passes it on
// to the others (cluster.redis), each of which makes it in its own file:
// what confedit.Change says, the one match it needs (a host) as data.
// Every op can come twice and is made once.
type ConfigOp struct {
	Set    []string `json:"set,omitempty"`
	Delete []string `json:"delete,omitempty"`
	Append []string `json:"append,omitempty"`
	Remove []string `json:"remove,omitempty"`
	// Replace: the one item Endpoint names, written as Item where it stands.
	Replace []string `json:"replace,omitempty"`
	Value   any      `json:"value"`
	Item    any      `json:"item"`
	// Host: Append adds Item only when no item names this host; Remove
	// takes the items that do.
	Host string `json:"host,omitempty"`
	// KeyHost: the path's last key is a host, written in each file as
	// that file writes it (Shop.Example.com, quoted).
	KeyHost bool `json:"key_host,omitempty"`
	// Named: as Host, for items that are mappings with a name (an address
	// list): Append adds Item only when none has this name, Remove takes
	// the one that does.
	Named string `json:"named,omitempty"`
	// When: as Named, for the exceptions of a rule (rule_exceptions), by
	// their condition.
	When string `json:"when,omitempty"`
	// Endpoint: as Named, for the MCP endpoints (mcp.endpoints): by name,
	// or by host and path for one without (sameEndpoint).
	Endpoint string `json:"endpoint,omitempty"`
	// API: as Endpoint, for the APIs (openapi.apis).
	API string `json:"api,omitempty"`
	// Shape: Value is a route list or a backend (routedoc.go), decoded back
	// into that form from the JSON it came in, so every file writes it alike.
	Shape string `json:"shape,omitempty"`
	// Section: with a Set of one top-level key, the setting as a snapshot's
	// file writes it (confedit.Section), put back comments and all. Value
	// holds the same as data, for a worker of an older version, which
	// knows no Section and writes Value.
	Section string `json:"section,omitempty"`
	// Expect: the version (confedit.ValueVersion) the value at Set or Delete
	// must have in this worker's file, as an editor read it; never passed
	// on, as the other files may differ.
	Expect string `json:"-"`
}

// wholeNumbers is v with each whole number in it an int64: a number
// another worker passed on came back from JSON as a float, and written as
// one, 1000000 would read 1e+06. Anything but JSON's own shapes stays.
func wholeNumbers(v any) any {
	switch x := v.(type) {
	case float64:
		if x == math.Trunc(x) && math.Abs(x) < 1<<53 {
			return int64(x)
		}
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, e := range x {
			out[k] = wholeNumbers(e)
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, e := range x {
			out[i] = wholeNumbers(e)
		}
		return out
	}
	return v
}

// changes makes ops changes to this file: host keys as it writes them.
func (a *API) changes(ops []ConfigOp) ([]confedit.Change, error) {
	out := make([]confedit.Change, 0, len(ops))
	for _, o := range ops {
		c := confedit.Change{Set: o.Set, Delete: o.Delete, Append: o.Append, Remove: o.Remove, Replace: o.Replace,
			Value: o.Value, Item: o.Item, Text: o.Section, Expect: o.Expect}
		if o.Shape != "" {
			v, err := reshape(o.Shape, o.Value)
			if err != nil {
				return nil, err
			}
			c.Value = v
		} else {
			c.Value = wholeNumbers(o.Value)
		}
		c.Item = wholeNumbers(o.Item)
		if o.Host != "" {
			c.Match = sameHost(o.Host)
			c.Unique = o.Append != nil
		}
		if o.Named != "" {
			c.Match = sameName(o.Named)
			c.Unique = o.Append != nil
		}
		if o.When != "" {
			c.Match = sameWhen(o.When)
			c.Unique = o.Append != nil
		}
		if o.Endpoint != "" {
			c.Match = sameEndpoint(o.Endpoint)
			c.Unique = o.Append != nil
		}
		if o.API != "" {
			c.Match = sameAPI(o.API)
			c.Unique = o.Append != nil
		}
		if o.KeyHost {
			for _, path := range [][]string{c.Set, c.Delete} {
				if len(path) > 1 {
					if k := a.keyIn(path[:len(path)-1], path[len(path)-1], hostKey); k != "" {
						path[len(path)-1] = k
					}
				}
			}
		}
		out = append(out, c)
	}
	return out, nil
}

// copyOps copies ops, so resolving keys for this file leaves them as they
// go to the others.
func copyOps(ops []ConfigOp) []ConfigOp {
	out := make([]ConfigOp, len(ops))
	for i, o := range ops {
		o.Set, o.Delete, o.Append, o.Remove = slices.Clone(o.Set), slices.Clone(o.Delete), slices.Clone(o.Append), slices.Clone(o.Remove)
		o.Replace = slices.Clone(o.Replace)
		out[i] = o
	}
	return out
}

// inFile makes the changes in tempeh.yaml, takes them up and passes them
// on to the other workers: the audit record gets what changed in the file.
// It answers the request itself and reports false when that fails.
func (a *API) inFile(w http.ResponseWriter, r *http.Request, ops ...ConfigOp) bool {
	_, ok := a.inFileResult(w, r, ops...)
	return ok
}

// inFileResult is inFile, with what the write did (the versions of what it
// set, read under the file's lock).
func (a *API) inFileResult(w http.ResponseWriter, r *http.Request, ops ...ConfigOp) (confedit.Result, bool) {
	res, code, err := a.writeOps(r, ops...)
	if err != nil {
		writeErr(w, code, err.Error())
		return res, false
	}
	if !res.Changed {
		return res, true
	}
	if _, err := a.Reload(); err != nil {
		writeErr(w, http.StatusInternalServerError, "written to tempeh.yaml, but the reload failed: "+redactSecrets(err.Error()))
		return res, false
	}
	return res, true
}

// writeOps makes the changes in tempeh.yaml and passes them on to the
// other workers, without taking them up (the caller reloads): the audit
// record gets what changed in the file. On failure it says the status to
// answer with, and why, with no secret in it.
func (a *API) writeOps(r *http.Request, ops ...ConfigOp) (confedit.Result, int, error) {
	return a.writeOpsShared(r, true, ops...)
}

// writeOpsShared is writeOps; with unchanged false, what left this file
// as it was is not passed on either: a change made here or nowhere.
func (a *API) writeOpsShared(r *http.Request, unchanged bool, ops ...ConfigOp) (confedit.Result, int, error) {
	changes, err := a.changes(copyOps(ops))
	if err != nil {
		return confedit.Result{}, http.StatusBadRequest, err
	}
	res, err := a.ConfigFile.Apply(changes...)
	// What would not load may quote a URL it holds: not its password.
	switch {
	case errors.Is(err, confedit.ErrChanged):
		return res, http.StatusConflict, errors.New(redactSecrets(err.Error()) + ": open it again to see what changed")
	case errors.Is(err, confedit.ErrOddFile):
		return res, http.StatusConflict, errors.New(redactSecrets(err.Error()))
	case errors.Is(err, confedit.ErrNotWritable):
		return res, http.StatusServiceUnavailable, errors.New(redactSecrets(err.Error()))
	case err != nil:
		return res, http.StatusBadRequest, errors.New(redactSecrets(err.Error()))
	}
	if a.ShareConfig != nil && (res.Changed || unchanged) {
		// Even when this file had it already: another may not.
		a.ShareConfig(ops)
	}
	if res.Changed {
		note(r, "config_file", a.ConfigFile.Path, "config_diff", redactDiff(res.Diff))
		if res.Backup != "" {
			note(r, "config_before", filepath.Base(res.Backup))
		}
	}
	return res, 0, nil
}

// ApplyShared makes in this worker's tempeh.yaml the changes another
// worker made in its own (cluster.redis), takes them up, and puts it in
// the audit log, as having worked or not and why.
func (a *API) ApplyShared(from string, ops []ConfigOp) error {
	log := a.auditLog().With(logship.StreamKey, logship.StreamAudit, "from_node", from)
	if st := a.configFileState(); !st.Writes {
		err := errors.New("tempeh.yaml is not written here: " + st.Why)
		log.Warn("config change from another worker not written", "outcome", "failure", "err", err)
		return err
	}
	why, err := a.sharedRefused(ops)
	if err == nil && why != "" {
		err = errors.New(why + ": change it here by hand")
	}
	if err != nil {
		log.Warn("config change from another worker not written", "outcome", "failure", "err", redactSecrets(err.Error()))
		return err
	}
	var res confedit.Result
	changes, err := a.changes(copyOps(ops))
	if err == nil {
		res, err = a.ConfigFile.Apply(changes...)
	}
	if err != nil {
		log.Warn("config change from another worker not written", "outcome", "failure", "err", redactSecrets(err.Error()))
		return err
	}
	if !res.Changed {
		return nil
	}
	diff := redactDiff(res.Diff)
	if _, err := a.Reload(); err != nil {
		log.Warn("config change from another worker written, not reloaded", "outcome", "failure", "config_diff", diff, "err", redactSecrets(err.Error()))
		return err
	}
	log.Info("config change from another worker written", "config_file", a.ConfigFile.Path, "config_diff", diff)
	return nil
}

// secretInURL finds what a URL in a config diff may carry that is nobody
// else's: a user and password before the host, a query after the path.
var (
	anyURL   = regexp.MustCompile(`([a-zA-Z][a-zA-Z0-9+.-]*)://[^\s"']+`)
	urlUser  = regexp.MustCompile(`^([a-zA-Z][a-zA-Z0-9+.-]*://)[^/]*@`) // up to the last @ before the path
	urlQuery = regexp.MustCompile(`[?#].*$`)
)

// redactSecrets takes what URLs carry that is nobody else's out of a
// config diff or an error, which the audit log keeps and ships: an http
// URL keeps its host and path, without a user, password, query or
// fragment; any other (an Apprise URL keeps its tokens in its path, such
// as discord://id/token) keeps its scheme only.
func redactSecrets(s string) string {
	return anyURL.ReplaceAllStringFunc(s, func(u string) string {
		scheme, _, _ := strings.Cut(u, "://")
		switch strings.ToLower(scheme) {
		case "http", "https":
			u = urlUser.ReplaceAllString(u, "${1}…@")
			return urlQuery.ReplaceAllString(u, "?…")
		}
		return scheme + "://…"
	})
}

// keyIn is the key under path in tempeh.yaml that stands for name (as
// norm makes them both), written as the file writes it; "" for none.
func (a *API) keyIn(path []string, name string, norm func(string) (string, bool)) string {
	keys, _ := a.ConfigFile.Keys(path)
	for _, k := range keys {
		if n, ok := norm(k); ok && n == name {
			return k
		}
	}
	return ""
}

// sameHost matches a list item that names the host n.
func sameHost(n string) func(*yaml.Node) bool {
	return func(item *yaml.Node) bool {
		h, ok := config.HostPattern(item.Value)
		return item.Kind == yaml.ScalarNode && ok && h == n
	}
}

// sameName matches a list item that is a mapping with name: n.
func sameName(n string) func(*yaml.Node) bool {
	return func(item *yaml.Node) bool {
		if item.Kind != yaml.MappingNode {
			return false
		}
		preset := ""
		for i := 0; i+1 < len(item.Content); i += 2 {
			k, v := item.Content[i].Value, item.Content[i+1]
			if k == "name" {
				return v.Kind == yaml.ScalarNode && v.Value == n
			}
			if k == "preset" && v.Kind == yaml.ScalarNode {
				preset = v.Value
			}
		}
		// A list by preset without a name of its own is named after the
		// preset's list (abusech/threatfox is threatfox).
		// A rule source by preset is named as the preset.
		_, list, ok := strings.Cut(preset, "/")
		if !ok {
			list = preset
		}
		return list != "" && list == n
	}
}

// simpleRoute is a host's route as the dashboard makes one: a single route
// to one address, nothing more. Only such a route does the dashboard
// replace in tempeh.yaml; one with conditions, a backend, a health check,
// timeouts or balancing is changed in the file.
func simpleRoute(l config.RouteList) bool {
	if len(l) != 1 {
		return false
	}
	r := l[0]
	return r.Name == "" && r.Path == "" && len(r.Methods) == 0 && r.When == "" && !r.StripPrefix && r.Backend == "" &&
		len(r.Upstream) <= 1 && reflect.ValueOf(r.Timeout).IsZero() && reflect.ValueOf(r.Balance).IsZero() && reflect.ValueOf(r.Health).IsZero()
}

// hostKey reads a key of routes: a host name or *.domain.
func hostKey(k string) (string, bool) { return config.HostPattern(k) }

// A config diff's context lines come from parts of tempeh.yaml the change
// did not touch, and can hold a secret written inline there (an OIDC
// client_secret, a log output's Authorization header): the copy that is
// kept and shipped shows their keys only. A changed line keeps its value
// only when it is one tempeh's settings are made of: `key: value` under a
// key that names no secret and is not a header's (written with capitals),
// or a list item that is a host name or an address. Anything else (a
// value over several lines, a {flow} or [flow] value, a list item, a
// comment) shows its shape only, and a URL its host only.
var (
	diffKey       = regexp.MustCompile(`^(\s*(?:-\s+)?(?:"[^"]*"|'[^']*'|[A-Za-z0-9_.\-]+)\s*:)(\s+\S.*)?$`)
	diffSecretKey = regexp.MustCompile(`(?i)secret|token|pass|authori[sz]ation|key|cookie|private|bearer|credential|signature|session|salt|hmac|hook|team|license`)
	diffBlock     = regexp.MustCompile(`^\s+[|>][-+0-9]*\s*$`)
	diffItem      = regexp.MustCompile(`^(\s*-\s+)(.*)$`)
	diffURLPath   = regexp.MustCompile(`(?i)(https?://[^/\s"']+)/[^\s"']*`)
	diffLabel     = regexp.MustCompile(`^(?i:[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)$`)
)

// redactDiff is redactSecrets for a config diff that the audit log, the
// log or the dashboard shows.
func redactDiff(d string) string {
	lines := strings.Split(redactSecrets(d), "\n")
	for i, l := range lines {
		if l == "" || !strings.ContainsRune(" +-", rune(l[0])) {
			continue // @@ line N, ... N lines more
		}
		body := l[1:]
		indent := body[:len(body)-len(strings.TrimLeft(body, " "))]
		m := diffKey.FindStringSubmatch(body)
		switch {
		case strings.TrimSpace(body) == "":
		case m == nil && l[0] == ' ':
			lines[i] = " …"
		case m != nil && m[2] == "":
		case m != nil && (l[0] == ' ' || !plainValue(m[1], m[2])):
			lines[i] = l[:1] + m[1] + " …"
		case m != nil:
			lines[i] = l[:1] + m[1] + diffURLPath.ReplaceAllString(m[2], "$1/…")
		case strings.HasPrefix(strings.TrimSpace(body), "#"):
			lines[i] = l[:1] + indent + "# …"
		default:
			if it := diffItem.FindStringSubmatch(body); it != nil {
				switch v := strings.TrimSpace(it[2]); {
				case plainItem(v):
				case diffURLPath.MatchString(v) || strings.Contains(v, "://") && !strings.ContainsAny(v, " \t"):
					lines[i] = l[:1] + it[1] + diffURLPath.ReplaceAllString(v, "$1/…")
				default:
					lines[i] = l[:1] + it[1] + "…"
				}
				continue
			}
			lines[i] = l[:1] + indent + "…"
		}
	}
	return strings.Join(lines, "\n")
}

// plainValue reports whether a changed `key: value` may show its value:
// a key that names no secret and no header, and a value on this line
// alone that is neither a {flow} nor a [flow]. A block's | or > shows; the
// block's own lines have no key and show their shape only.
func plainValue(key, value string) bool {
	if diffSecretKey.MatchString(key) || strings.ToLower(key) != key {
		return false
	}
	if diffBlock.MatchString(value) {
		return true
	}
	v := strings.TrimSpace(value)
	return v != "" && !strings.ContainsAny(v[:1], "{[&*!|>")
}

// plainItem reports whether a changed list item may show itself: a host
// name (*.example.com), an address or network, or a request method, as
// tempeh's lists of hosts, addresses and methods hold them. A URL shows
// its host (redactDiff).
func plainItem(v string) bool {
	v = strings.Trim(strings.TrimSpace(v), `"'`)
	if slices.Contains([]string{"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "CONNECT", "TRACE"}, strings.ToUpper(v)) {
		return true
	}
	if _, err := netip.ParsePrefix(v); err == nil {
		return true
	}
	if _, err := netip.ParseAddr(v); err == nil {
		return true
	}
	labels := strings.Split(strings.TrimPrefix(v, "*."), ".")
	if len(labels) < 2 {
		return false
	}
	for _, l := range labels {
		if !diffLabel.MatchString(l) {
			return false
		}
	}
	tld := labels[len(labels)-1]
	return len(tld) >= 2 && strings.Trim(strings.ToLower(tld), "abcdefghijklmnopqrstuvwxyz") == ""
}
