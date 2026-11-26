// Package sigma compiles Sigma detection rules (https://sigmahq.io) into
// engine rules, so community detections for web servers and proxies can
// run inline against live requests.
//
// Sigma rules were written for alerting on logs, not for blocking. tempeh
// therefore maps a rule's level to a risk-score weight rather than blocking
// outright, and runs rules whose status is not in the enforced list in
// shadow mode.
package sigma

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/0x3e4/tempeh/internal/engine"
)

// Options control how Sigma rules become engine rules.
type Options struct {
	Categories      []string            `yaml:"categories"`       // logsource categories to load
	LevelScores     map[string]int      `yaml:"level_scores"`     // level -> score
	EnforceStatuses []string            `yaml:"enforce_statuses"` // other statuses run in shadow mode
	FieldMap        map[string]string   `yaml:"field_map"`        // extra or overriding field mappings
	Overrides       map[string]Override `yaml:"overrides"`        // per rule id
}

// Override changes how one rule is applied.
type Override struct {
	Mode   string `yaml:"mode"`
	Action string `yaml:"action"`
	Score  *int   `yaml:"score"`
}

// DefaultOptions are sensible defaults for an inline deployment.
func DefaultOptions() Options {
	return Options{
		Categories:      []string{"webserver"},
		LevelScores:     map[string]int{"informational": 0, "low": 10, "medium": 30, "high": 60, "critical": 90},
		EnforceStatuses: []string{"stable", "test"},
	}
}

// doc is the subset of the Sigma format tempeh reads.
type doc struct {
	Title       string         `yaml:"title"`
	ID          string         `yaml:"id"`
	Name        string         `yaml:"name"` // what correlation rules refer to it by (Sigma 2.0)
	Status      string         `yaml:"status"`
	Description string         `yaml:"description"`
	Level       string         `yaml:"level"`
	Tags        []string       `yaml:"tags"`
	Action      string         `yaml:"action"` // "global" etc. in legacy rule collections
	Correlation map[string]any `yaml:"correlation"`
	LogSource   struct {
		Category string `yaml:"category"`
		Product  string `yaml:"product"`
		Service  string `yaml:"service"`
	} `yaml:"logsource"`
	Detection map[string]any `yaml:"detection"`
}

type rule struct {
	meta engine.Meta
	name string
	cond node
	// pre skips the rule when none of its atoms is in the request (Link);
	// nil: always evaluated.
	pre   *Prefilter
	atoms []int
}

func (r *rule) Meta() *engine.Meta { return &r.meta }

func (r *rule) Eval(req *engine.Request, phase engine.Phase) (engine.Tri, error) {
	if r.pre != nil && !r.pre.may(req, phase, r.atoms) {
		return engine.False, nil // it needs a literal the request does not have
	}
	return r.cond.eval(req, phase), nil
}

// Report describes the outcome of loading a set of Sigma files.
type Report struct {
	Loaded  []engine.Rule
	Skipped []Issue // valid, but not for this logsource / not a detection rule
	Failed  []Issue // could not be compiled
}

// Issue is one rule that was not loaded.
type Issue struct {
	File   string `json:"file"`
	ID     string `json:"id,omitempty"`
	Title  string `json:"title,omitempty"`
	Reason string `json:"reason"`
}

// Load compiles every Sigma rule found in paths (files or directories).
func Load(files []string, opt Options) *Report {
	rep := &Report{}
	seen := map[string]bool{}
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			rep.Failed = append(rep.Failed, Issue{File: f, Reason: err.Error()})
			continue
		}
		dec := yaml.NewDecoder(bytes.NewReader(data))
		for {
			var d doc
			err := dec.Decode(&d)
			if errors.Is(err, io.EOF) {
				break
			}
			if err != nil {
				rep.Failed = append(rep.Failed, Issue{File: f, Reason: "yaml: " + err.Error()})
				break
			}
			issue := Issue{File: f, ID: d.ID, Title: d.Title}
			r, skip, err := compile(&d, f, opt)
			switch {
			case err != nil:
				issue.Reason = err.Error()
				rep.Failed = append(rep.Failed, issue)
			case skip != "":
				issue.Reason = skip
				rep.Skipped = append(rep.Skipped, issue)
			case seen[r.Meta().ID]:
				issue.Reason = "duplicate rule id"
				rep.Skipped = append(rep.Skipped, issue)
			default:
				seen[r.Meta().ID] = true
				rep.Loaded = append(rep.Loaded, r)
			}
		}
	}
	return rep
}

// Compile parses a single Sigma rule from YAML. Files with several YAML
// documents are rejected.
func Compile(data []byte, opt Options) (engine.Rule, error) {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	var d doc
	if err := dec.Decode(&d); err != nil {
		return nil, err
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return nil, errors.New("expected a single Sigma rule, found several YAML documents")
	}
	r, skip, err := compile(&d, "", opt)
	if err != nil {
		return nil, err
	}
	if skip != "" {
		return nil, errors.New(skip)
	}
	return r, nil
}

func compile(d *doc, file string, opt Options) (engine.Rule, string, error) {
	switch {
	case d.Correlation != nil:
		return compileCorrelation(d, file, opt)
	case d.Action != "":
		return nil, "legacy rule collection (action: " + d.Action + ")", nil
	case d.Detection == nil:
		return nil, "no detection section", nil
	case d.Status == "deprecated" || d.Status == "unsupported":
		return nil, "status " + d.Status, nil
	}
	ls := d.LogSource
	if ls.Product != "tempeh" && !slices.Contains(opt.Categories, ls.Category) {
		return nil, fmt.Sprintf("logsource %s/%s not enabled", ls.Category, ls.Product), nil
	}
	if ls.Service == "error" {
		// e.g. Apache/nginx error-log rules: no request to match.
		return nil, "logsource service 'error' (error logs, not requests)", nil
	}

	fieldMap := fieldMapOf(opt)

	sels := map[string]selection{}
	var conditions []string
	for name, item := range d.Detection {
		switch name {
		case "condition":
			switch c := item.(type) {
			case string:
				conditions = []string{c}
			case []any:
				for _, x := range c {
					conditions = append(conditions, scalarString(x))
				}
			default:
				return nil, "", fmt.Errorf("invalid condition")
			}
			continue
		case "timeframe":
			continue
		}
		sel, err := compileSelection(item, fieldMap)
		if err != nil {
			return nil, "", fmt.Errorf("%s: %w", name, err)
		}
		sels[name] = sel
	}
	if len(conditions) == 0 {
		return nil, "", errors.New("missing condition")
	}
	var nodes []node
	for _, c := range conditions {
		n, err := parseCondition(c, sels)
		if err != nil {
			return nil, "", err
		}
		nodes = append(nodes, n)
	}
	cond := nodes[0]
	if len(nodes) > 1 {
		cond = orNode(nodes)
	}

	id := d.ID
	if id == "" {
		id = strings.TrimSuffix(filepath.Base(file), filepath.Ext(file))
	}
	m, err := metaOf(d, id, file, opt)
	if err != nil {
		return nil, "", err
	}
	return &rule{meta: m, name: d.Name, cond: cond}, "", nil
}

// fieldMapOf is the field mapping with sigma.field_map's additions.
func fieldMapOf(opt Options) map[string]string {
	if len(opt.FieldMap) == 0 {
		return DefaultFieldMap
	}
	fieldMap := make(map[string]string, len(DefaultFieldMap)+len(opt.FieldMap))
	for k, v := range DefaultFieldMap {
		fieldMap[k] = v
	}
	for k, v := range opt.FieldMap {
		fieldMap[strings.ToLower(k)] = v
	}
	return fieldMap
}

// metaOf is a rule's metadata: its level's score, its status's mode, and
// the overrides for its id.
func metaOf(d *doc, id, file string, opt Options) (engine.Meta, error) {
	m := engine.Meta{
		ID: id, Title: d.Title, Source: "sigma", File: file, Level: d.Level, Tags: d.Tags,
		Action: engine.ActionScore, Score: opt.LevelScores[d.Level], Mode: engine.ModeShadow,
		Def: fmt.Sprintf("%v\x00%v\x00%v", d.LogSource, d.Detection, d.Correlation),
	}
	if slices.Contains(opt.EnforceStatuses, d.Status) {
		m.Mode = engine.ModeEnforce
	}
	if ov, ok := opt.Overrides[id]; ok {
		switch engine.Mode(ov.Mode) {
		case "":
		case engine.ModeEnforce, engine.ModeShadow, engine.ModeOff:
			m.Mode = engine.Mode(ov.Mode)
		default:
			return m, fmt.Errorf("override: unknown mode %q", ov.Mode)
		}
		switch engine.Action(ov.Action) {
		case "":
		case engine.ActionAllow, engine.ActionBlock, engine.ActionLabyrinth, engine.ActionTarpit, engine.ActionChallenge, engine.ActionScore:
			m.Action = engine.Action(ov.Action)
		default:
			return m, fmt.Errorf("override: unknown action %q", ov.Action)
		}
		if ov.Score != nil {
			m.Score = *ov.Score
		}
	}
	return m, nil
}

func compileSelection(item any, fieldMap map[string]string) (selection, error) {
	switch v := item.(type) {
	case map[string]any:
		return compileMap(v, fieldMap)
	case []any:
		if len(v) == 0 {
			return nil, errors.New("empty list")
		}
		if _, isMap := v[0].(map[string]any); !isMap {
			return compileKeywords(v)
		}
		var alts anySelection
		for _, x := range v {
			m, ok := x.(map[string]any)
			if !ok {
				return nil, errors.New("mixed list of maps and values")
			}
			s, err := compileMap(m, fieldMap)
			if err != nil {
				return nil, err
			}
			alts = append(alts, s)
		}
		return alts, nil
	case string:
		return compileKeywords([]any{v})
	}
	return nil, fmt.Errorf("unsupported detection item type %T", item)
}

func compileMap(m map[string]any, fieldMap map[string]string) (selection, error) {
	var sel mapSelection
	for key, value := range m {
		c, err := compileField(key, value, fieldMap)
		if err != nil {
			return nil, err
		}
		sel = append(sel, c)
	}
	// Cheap, selective conditions (a single value such as cs-method: GET)
	// first, so a mismatch short-circuits before long value lists.
	sort.SliceStable(sel, func(i, j int) bool { return len(sel[i].matchers) < len(sel[j].matchers) })
	return sel, nil
}
