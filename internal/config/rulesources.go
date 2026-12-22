package config

import (
	"errors"
	"fmt"
	"maps"
	"path/filepath"
	"slices"
	"time"

	"github.com/0x3e4/tempeh/internal/engine"
	"github.com/0x3e4/tempeh/internal/policy"
	"github.com/0x3e4/tempeh/internal/rulesource"
)

// checkRuleSources checks rule_sources and fills in what presets bring.
func (c *Config) checkRuleSources() error {
	names := map[string]bool{}
	for i := range c.RuleSources.Sources {
		s := &c.RuleSources.Sources[i]
		if err := s.Resolve(); err != nil {
			return err
		}
		if names[s.Name] {
			return fmt.Errorf("rule_sources: %s is listed twice", s.Name)
		}
		names[s.Name] = true
	}
	if len(names) == 0 {
		return nil
	}
	if c.RuleSources.Every != 0 && c.RuleSources.Every < 10*time.Minute {
		return errors.New("rule_sources.every must be at least 10m, or 0s to look only when asked")
	}
	if c.RuleSourcesDir() == "" {
		return errors.New("rule_sources.dir must be set: a writable directory, as there is no state.bans_file to keep it next to")
	}
	return nil
}

// RuleSourcesDir is where what the rule sources brought is kept.
func (c *Config) RuleSourcesDir() string {
	if c.RuleSources.Dir != "" || c.State.BansFile == "" {
		return c.RuleSources.Dir
	}
	return filepath.Join(filepath.Dir(c.State.BansFile), "rule-sources")
}

// RuleSourceFiles are the files that hold it.
func (c *Config) RuleSourceFiles() []string {
	var out []string
	for _, s := range c.RuleSources.Sources {
		out = append(out, rulesource.StateFile(c.RuleSourcesDir(), s.Name))
	}
	return out
}

// PolicyFiles are the policy files of this machine: those of policies and
// the rules added at runtime.
func (c *Config) PolicyFiles() []string {
	files, _ := policy.Expand(c.policyPaths())
	return files
}

// policyRules loads the policy files and what the rule sources brought. A
// file that is one of a source's own, unchanged, is left out: the source's
// rules stand in for it. Otherwise a file's rule wins over one of the same
// id from a source. It also gives the files that were loaded, the first
// error of one that was not, or not whole, and the hub's rules that are one
// of a file's here too (rulesource.State.Twins).
func (c *Config) policyRules() ([]engine.Rule, []engine.RuleFile, error, map[string]string, []error) {
	type brought struct {
		src rulesource.Source
		st  *rulesource.State
	}
	var from []brought
	var errs []error
	for _, s := range c.RuleSources.Sources {
		st, err := rulesource.ReadState(c.RuleSourcesDir(), s.Name)
		if err != nil {
			errs = append(errs, fmt.Errorf("rule_sources: %s: %w", s.Name, err))
		} else if st != nil {
			from = append(from, brought{s, st})
		}
	}
	var loaded []engine.RuleFile
	added := c.CustomPolicies()
	files, ferrs := policy.LoadPathsExcept(c.policyPaths(), func(file string, data []byte) bool {
		for _, b := range from {
			if b.st.CopyOf(b.src, file, data) {
				return true
			}
		}
		loaded = append(loaded, engine.RuleFile{Path: file, Text: string(data), Added: added != "" && filepath.Dir(file) == filepath.Clean(added)})
		return false
	})
	errs = append(errs, ferrs...)
	var ferr error
	if len(ferrs) > 0 {
		ferr = ferrs[0]
	}
	ids := make(map[string]bool, len(files))
	for _, r := range files {
		ids[r.Meta().ID] = true
	}
	var rules []engine.Rule
	twins := map[string]string{}
	for _, b := range from {
		got, gerrs := b.st.Load(b.src, rulesource.StateFile(c.RuleSourcesDir(), b.src.Name), func(id string) bool { return ids[id] })
		rules, errs = append(rules, got...), append(errs, gerrs...)
		maps.Copy(twins, b.st.Twins(b.src, loaded, func(id string) bool { return ids[id] }))
	}
	return append(rules, files...), loaded, ferr, twins, errs
}

// standBack leaves out the hub's rules one of this machine's own, enforced,
// stands for: both would count. One that is not enforced here stops nobody,
// so the hub's stays. It also gives the modes of those left out.
func standBack(rules []engine.Rule, twins map[string]string) ([]engine.Rule, map[string]engine.Mode) {
	if len(twins) == 0 {
		return rules, nil
	}
	enforced := map[string]bool{}
	for _, r := range rules {
		if m := r.Meta(); m.Origin == "" && m.Mode == engine.ModeEnforce {
			enforced[m.ID] = true
		}
	}
	back := map[string]engine.Mode{}
	rules = slices.DeleteFunc(rules, func(r engine.Rule) bool {
		m := r.Meta()
		own, twin := twins[rulesource.BaseID(m.ID)]
		if m.Origin == "" || !twin || !enforced[own] {
			return false
		}
		if !rulesource.IsNext(m.ID) {
			back[m.ID] = m.Mode
		}
		return true
	})
	return rules, back
}
