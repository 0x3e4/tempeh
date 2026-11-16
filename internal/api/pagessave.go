package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"

	"github.com/0x3e4/tempeh/internal/confedit"
	"github.com/0x3e4/tempeh/internal/config"
)

// PagesSave is the body of POST /api/pages: what the pages editor changes,
// for every host (Host empty) or for one.
type PagesSave struct {
	Host     string         `json:"host"`
	Settings map[string]any `json:"settings"`
}

// pageKeys are what the editor changes; the rest of pages: is changed in
// the file.
var pageKeys = []string{"site_name", "lang", "font", "translate", "light", "dark", "texts", "links"}

// savePages writes the editor's changes into tempeh.yaml: for every host
// key by key, so what the file sets beside them stays; for one host its
// override whole, as the editor shows it. Only into the file: the pages
// have no store of their own.
func (a *API) savePages(w http.ResponseWriter, r *http.Request) {
	var req PagesSave
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	for k, v := range req.Settings {
		if !slices.Contains(pageKeys, k) {
			writeErr(w, http.StatusBadRequest, fmt.Sprintf("settings: %s is not one of %s", k, strings.Join(pageKeys, ", ")))
			return
		}
		if k == "light" || k == "dark" || k == "texts" {
			if _, ok := v.(map[string]any); !ok {
				writeErr(w, http.StatusBadRequest, "settings: "+k+" is a mapping")
				return
			}
		}
	}
	host := ""
	if req.Host != "" {
		var ok bool
		if host, ok = config.HostPattern(req.Host); !ok {
			writeErr(w, http.StatusBadRequest, "host: a host name or *.domain")
			return
		}
	}
	note(r, "host", host, "settings", strings.Join(sortedKeys(req.Settings), " "))
	yes, handled := a.toFile(w)
	switch {
	case handled:
		return
	case !yes:
		writeErr(w, http.StatusConflict, "tempeh.yaml is not written ("+a.configFileState().Why+"): copy the YAML into it")
		return
	}
	var changes []confedit.Change
	if host != "" {
		key := a.keyIn([]string{"pages", "hosts"}, host, hostKey)
		if key == "" {
			key = host
		}
		changes = append(changes, confedit.Change{Set: []string{"pages", "hosts", key}, Value: req.Settings})
	} else {
		for _, k := range sortedKeys(req.Settings) {
			if sub, ok := req.Settings[k].(map[string]any); ok {
				for _, s := range sortedKeys(sub) {
					changes = append(changes, confedit.Change{Set: []string{"pages", k, s}, Value: sub[s]})
				}
				continue
			}
			changes = append(changes, confedit.Change{Set: []string{"pages", k}, Value: req.Settings[k]})
		}
	}
	if len(changes) > 0 && !a.inFile(w, r, changes...) {
		return
	}
	a.pages(w, r)
}

func sortedKeys(m map[string]any) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}
