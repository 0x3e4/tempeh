package api

import (
	"errors"
	"net/http"
	"path/filepath"
	"reflect"
	"strings"

	"github.com/0x3e4/tempeh/internal/confedit"
	"github.com/0x3e4/tempeh/internal/config"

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

// inFile makes the changes in tempeh.yaml and takes them up: the audit
// record gets what changed in the file. It answers the request itself and
// reports false when that fails.
func (a *API) inFile(w http.ResponseWriter, r *http.Request, changes ...confedit.Change) bool {
	res, err := a.ConfigFile.Apply(changes...)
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
