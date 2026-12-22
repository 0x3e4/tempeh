package main

import (
	"reflect"
	"strings"

	"github.com/0x3e4/tempeh/internal/config"
)

// reloaded says which settings a reload takes up (true), by their path in
// tempeh.yaml; the longest path that matches decides, so a setting read at
// the start inside a section a reload takes up is listed as false. Every
// setting this table does not name needs a restart, so a setting added to
// config.Config is named on reload until it is entered here as taken up.
var reloaded = map[string]bool{
	"tls":                      true,  // ReloadCertificates
	"tls.reload":               false, // the ticker starts with the process
	"routes":                   true,  // SetLimits rebuilds the routes and backends
	"backends":                 true,
	"hosts":                    true,
	"feeds.lists":              true, // Feeds.Update; every and dir stay as started
	"integrations":             true, // config.Load reads the definitions; the lists and the API take the new ones
	"lookups":                  true, // Lookups.Update
	"reports":                  true, // Reporter.Configure
	"notify":                   true, // Notifier.Configure
	"anomalies":                true, // SetAnomalySignal
	"hide_response_headers":    true,
	"policies":                 true, // BuildRules
	"policies_dir":             true,
	"sigma":                    true, // BuildRules; the syncer and the mirror read the current config
	"thresholds":               true,
	"challenge":                true, // newChallengeOpts
	"challenge.private_tokens": false,
	"challenge.key_file":       false,
	"pages":                    true,
	"visitor_cookie":           true,
	"limits.body":              true,
	"limits.session_cookies":   true,
	"costs.default":            true,
	"costs.routes":             true,
	"mcp":                      true,
	"openapi":                  true, // APIs.Configure
	"kernel.include_bans":      true, // the admin API reads the current config
	"share.max_ttl":            true,
	"dashboard":                true, // roles, hosts, actions, headers: the admin API reads the current config
	"dashboard.listen":         false,
	"dashboard.auth":           false,
	"dashboard.oidc":           false,
	"dashboard.oidc.ask_name":  true,  // the sign-in pages read the current config
	"dashboard.mcp.listen":     false, // the MCP listener, its store and key are made at the start
	"rule_sources":             true,  // BuildRules; the syncer reads the current config
	"rule_hub":                 true,  // the hub reads the current config
	"write_config":             true,  // the API reads the current config
	"rule_modes":               true,  // BuildRules
	"edge_push":                true,  // the pusher reads the current config
	"rule_exceptions":          true,  // BuildRules
	"agent_canary":             true,  // SetLimits
	"bots.categories":          true,  // SetLimits
	"origin_lock":              true,  // SetLimits; with trusted_proxies changed, at the restart
	"onion_location":           true,  // SetLimits
	"nel":                      true,  // SetLimits; the store is there from the start
	"waiting_room":             true,  // SetLimits: Room.Configure, the cookie's name
	"features":                 true,  // SetLimits: roomsOff; the admin API and the dashboard read the current config
	"page_scripts":             true,  // SetLimits: PageScripts.Configure; the store is there from the start
	"markdown":                 true,  // SetLimits: markdownFor
	"agent_search":             true,  // configureSearch
	"agent_search.dir":         false, // where the indexes are, from the start
	"cache":                    true,  // SetLimits: cacheFor, and the store resized
	"backup.daily":             true,  // the daily snapshot reads the current config; dir and keep stay as started
	"robots.hosts":             true,  // SetLimits: robotsFor, the cache reset; enabled, ttl and max_hosts stay as started
}

// restartOnly names what changed between two configurations that only a
// restart takes up: every changed setting a reload does not take up
// (reloaded), by its path in tempeh.yaml, two levels deep at most
// (state.max_clients, upstream_timeout.response) unless reloaded names it
// deeper (dashboard.mcp.listen).
func restartOnly(old, fresh *config.Config) []string {
	var out []string
	seen := map[string]bool{}
	note := func(path string) {
		if _, listed := reloaded[path]; !listed {
			if parts := strings.SplitN(path, ".", 3); len(parts) > 2 {
				path = parts[0] + "." + parts[1]
			}
		}
		if !seen[path] {
			seen[path] = true
			out = append(out, path)
		}
	}
	walkSettings(reflect.ValueOf(old).Elem(), reflect.ValueOf(fresh).Elem(), "", func(path string, a, b reflect.Value) {
		if !takenUp(path) && !reflect.DeepEqual(a.Interface(), b.Interface()) {
			note(path)
		}
	})
	return out
}

// takenUp reports whether a reload takes up the setting at path.
func takenUp(path string) bool {
	best, hot := -1, false
	for p, v := range reloaded {
		if (path == p || strings.HasPrefix(path, p+".")) && len(p) > best {
			best, hot = len(p), v
		}
	}
	return hot
}

// walkSettings calls leaf for every setting of two configurations of the
// same type: the fields of structs, one by one, by their yaml name; a
// list, map or value whole. A field tempeh fills itself rather than from
// tempeh.yaml (yaml:"-") counts under the setting it comes from.
func walkSettings(a, b reflect.Value, path string, leaf func(path string, a, b reflect.Value)) {
	if a.Kind() != reflect.Struct || a.Type().PkgPath() == "time" {
		leaf(path, a, b)
		return
	}
	t := a.Type()
	for i := 0; i < t.NumField(); i++ {
		f := t.Field(i)
		if !f.IsExported() {
			continue
		}
		name, opts, _ := strings.Cut(f.Tag.Get("yaml"), ",")
		switch {
		case name == "-":
			name = fromSetting[path+"."+f.Name]
			if name == "" {
				continue
			}
		case name == "":
			name = strings.ToLower(f.Name)
		}
		p := name
		switch {
		case opts == "inline":
			p = path // its fields are the section's own
		case path != "":
			p = path + "." + name
		}
		walkSettings(a.Field(i), b.Field(i), p, leaf)
	}
}

// fromSetting names the setting a field tempeh fills itself comes from.
var fromSetting = map[string]string{
	"admin.Token":     "token_file",
	"admin.ReadToken": "read_token_file",
}
