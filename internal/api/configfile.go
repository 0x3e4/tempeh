package api

import (
	"errors"
	"net/http"
	"path/filepath"
	"reflect"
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
	Value  any      `json:"value"`
	Item   any      `json:"item"`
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
}

// changes makes ops changes to this file: host keys as it writes them.
func (a *API) changes(ops []ConfigOp) []confedit.Change {
	out := make([]confedit.Change, 0, len(ops))
	for _, o := range ops {
		c := confedit.Change{Set: o.Set, Delete: o.Delete, Append: o.Append, Remove: o.Remove, Value: o.Value, Item: o.Item}
		if o.Host != "" {
			c.Match = sameHost(o.Host)
			c.Unique = o.Append != nil
		}
		if o.Named != "" {
			c.Match = sameName(o.Named)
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
	return out
}

// copyOps copies ops, so resolving keys for this file leaves them as they
// go to the others.
func copyOps(ops []ConfigOp) []ConfigOp {
	out := make([]ConfigOp, len(ops))
	for i, o := range ops {
		o.Set, o.Delete, o.Append, o.Remove = slices.Clone(o.Set), slices.Clone(o.Delete), slices.Clone(o.Append), slices.Clone(o.Remove)
		out[i] = o
	}
	return out
}

// inFile makes the changes in tempeh.yaml, takes them up and passes them
// on to the other workers: the audit record gets what changed in the file.
// It answers the request itself and reports false when that fails.
func (a *API) inFile(w http.ResponseWriter, r *http.Request, ops ...ConfigOp) bool {
	res, err := a.ConfigFile.Apply(a.changes(copyOps(ops))...)
	switch {
	case errors.Is(err, confedit.ErrOddFile):
		writeErr(w, http.StatusConflict, err.Error())
		return false
	case errors.Is(err, confedit.ErrNotWritable):
		writeErr(w, http.StatusServiceUnavailable, err.Error())
		return false
	case err != nil:
		writeErr(w, http.StatusBadRequest, err.Error())
		return false
	}
	if a.ShareConfig != nil {
		// Even when this file had it already: another may not.
		a.ShareConfig(ops)
	}
	if !res.Changed {
		return true
	}
	note(r, "config_file", a.ConfigFile.Path, "config_diff", res.Diff)
	if res.Backup != "" {
		note(r, "config_before", filepath.Base(res.Backup))
	}
	if _, err := a.Reload(); err != nil {
		writeErr(w, http.StatusInternalServerError, "written to tempeh.yaml, but the reload failed: "+err.Error())
		return false
	}
	return true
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
	res, err := a.ConfigFile.Apply(a.changes(copyOps(ops))...)
	if err != nil {
		log.Warn("config change from another worker not written", "outcome", "failure", "err", err)
		return err
	}
	if !res.Changed {
		return nil
	}
	if _, err := a.Reload(); err != nil {
		log.Warn("config change from another worker written, not reloaded", "outcome", "failure", "config_diff", res.Diff, "err", err)
		return err
	}
	log.Info("config change from another worker written", "config_file", a.ConfigFile.Path, "config_diff", res.Diff)
	return nil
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
		_, list, ok := strings.Cut(preset, "/")
		return ok && list == n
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
