package api

import (
	"errors"
	"fmt"
	"strings"

	"github.com/0x3e4/tempeh/internal/confedit"
	"github.com/0x3e4/tempeh/internal/logship"
)

// Before tempeh wrote its config file, the hosts, routes, bot rules, rule
// modes and rule exceptions changed on the dashboard were kept in the data directory (or
// Redis). TakeIntoFile moves them into tempeh.yaml, once, where tempeh may
// write it: into the file in one change, passed on to the other workers,
// then out of the stores, which only hold them until then.

// TakeIntoFile moves the settings kept in the data directory into
// tempeh.yaml and reports how many it moved; nothing when tempeh does not
// write the file or nothing is left. On a failure they stay where they
// were, in effect as before, and the next call tries again.
func (a *API) TakeIntoFile() (int, error) {
	if !a.configFileState().Writes {
		return 0, nil
	}
	hosts, routes, bots, modes, excepts := a.Edge.Hosts.List(), a.Edge.Routes.List(), a.Edge.Bots.List(), a.Modes.All(), a.Exceptions.List()
	if len(hosts)+len(routes)+len(bots)+len(modes)+len(excepts) == 0 {
		return 0, nil
	}
	cfg := a.Config()
	var ops []ConfigOp
	var taken, dropped []string
	by := func(who string) string {
		if who == "" {
			return ""
		}
		return " (by " + who + ")"
	}
	for _, h := range hosts {
		ops = append(ops, ConfigOp{Append: []string{"hosts"}, Item: h.Name, Host: h.Name})
		taken = append(taken, "host "+h.Name+by(h.By))
	}
	for _, r := range routes {
		if _, there := cfg.Routes[r.Host]; there {
			// The file's route won over it, so it never took a request.
			dropped = append(dropped, "route "+r.Host+": tempeh.yaml has one")
			continue
		}
		route := map[string]any{"upstream": r.Upstream, "guarded": true} // guarded as it was in the data directory
		if r.SendHost != "" {
			route["host"] = r.SendHost
		}
		if r.SNIFromHost {
			route["sni_from_host"] = true
		}
		if r.TLSVerify != "" {
			route["tls_verify"] = r.TLSVerify
		}
		ops = append(ops, ConfigOp{Set: []string{"routes", r.Host}, Value: route, KeyHost: true})
		taken = append(taken, "route "+r.Host+" to "+redactURL(r.Upstream)+by(r.By))
	}
	for _, b := range bots {
		ops = append(ops, ConfigOp{Set: []string{"bots", "categories", b.Category}, Value: b.Action})
		taken = append(taken, "bot rule "+b.Category+" "+b.Action+by(b.By))
	}
	for _, id := range sortedKeys(anyMap(modes)) {
		ops = append(ops, ConfigOp{Set: []string{"rule_modes", id}, Value: string(modes[id])})
		taken = append(taken, "rule mode "+id+" "+string(modes[id]))
	}
	for _, e := range excepts {
		ops = append(ops, ConfigOp{Append: []string{"rule_exceptions", e.Rule}, Item: exceptionItem(e.When, e.Note), When: e.When})
		taken = append(taken, "rule exception "+e.Rule+" where "+e.When+by(e.By))
	}
	log := a.auditLog().With(logship.StreamKey, logship.StreamAudit)
	changes, err := a.changes(copyOps(ops))
	var res confedit.Result
	if err == nil {
		res, err = a.ConfigFile.Apply(changes...)
	}
	if err != nil {
		log.Warn("settings kept in the data directory not taken into tempeh.yaml", "outcome", "failure", "err", err)
		return 0, err
	}
	if a.ShareConfig != nil && len(ops) > 0 {
		a.ShareConfig(ops)
	}
	// Out of the stores: in the file they are in effect, and a store's
	// entry would stand over a later change made there.
	var errs []error
	for _, h := range hosts {
		_, err := a.Edge.Hosts.Remove(h.Name)
		errs = append(errs, err)
	}
	for _, r := range routes {
		_, err := a.Edge.Routes.Remove(r.Host)
		errs = append(errs, err)
	}
	for _, b := range bots {
		_, err := a.Edge.Bots.Remove(b.Category)
		errs = append(errs, err)
	}
	for id := range modes {
		errs = append(errs, a.Modes.Set(id, ""))
	}
	for _, e := range excepts {
		_, err := a.Exceptions.Remove(e.Rule, e.When)
		errs = append(errs, err)
	}
	if _, err := a.Reload(); err != nil {
		errs = append(errs, err)
	}
	attrs := []any{"taken", strings.Join(taken, "; "), "config_file", a.ConfigFile.Path}
	if res.Changed {
		attrs = append(attrs, "config_diff", redactSecrets(res.Diff))
	}
	if len(dropped) > 0 {
		attrs = append(attrs, "dropped", strings.Join(dropped, "; "))
	}
	if err := errors.Join(errs...); err != nil {
		log.Warn("settings taken into tempeh.yaml, not all out of the data directory yet", append(attrs, "outcome", "failure", "err", err)...)
		return len(taken), fmt.Errorf("taken into tempeh.yaml, not all out of the data directory: %w", err)
	}
	log.Info("settings kept in the data directory taken into tempeh.yaml", attrs...)
	return len(taken), nil
}

func anyMap[V any](m map[string]V) map[string]any {
	out := make(map[string]any, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}
