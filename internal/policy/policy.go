// Package policy loads rules written in CEL (Common Expression Language,
// https://cel.dev) from YAML files and compiles them into engine rules.
package policy

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"cel.dev/cel-go/cel"
	"cel.dev/cel-go/ext"
	"cel.dev/cel-go/interpreter"
	"gopkg.in/yaml.v3"

	"github.com/0x3e4/tempeh/internal/engine"
	"github.com/0x3e4/tempeh/internal/report"
)

// File is the on-disk format of a policy file.
type File struct {
	Rules []Spec `yaml:"rules"`
}

// Spec is one policy rule as written by a user.
type Spec struct {
	ID          string   `yaml:"id"`
	Title       string   `yaml:"title"`
	Description string   `yaml:"description"`
	When        string   `yaml:"when"`
	Action      string   `yaml:"action"` // allow | block | tarpit | challenge | score (default)
	Score       int      `yaml:"score"`
	Mode        string   `yaml:"mode"`  // enforce (default) | shadow | off
	Phase       string   `yaml:"phase"` // request (default) | response
	Tags        []string `yaml:"tags"`
	Rate        *Rate    `yaml:"rate"`
	// Report: what to report a client the rule blocked as, to AbuseIPDB
	// with reports.abuseipdb (category names, internal/report).
	Report []string `yaml:"report"`
}

// costLimit caps the work a single expression may do per request, so a
// careless policy (e.g. nested comprehensions over headers) cannot become a
// CPU sink under load.
const costLimit = 100_000

var env = mustEnv()

func mustEnv() *cel.Env {
	dyn := cel.MapType(cel.StringType, cel.DynType)
	e, err := cel.NewEnv(
		cel.Variable("req", dyn),
		cel.Variable("tls", dyn),
		cel.Variable("tcp", dyn),
		cel.Variable("h2", dyn),
		cel.Variable("h1", dyn),
		cel.Variable("client", dyn),
		cel.Variable("resp", dyn),
		cel.Variable("body", dyn),
		cel.Variable("mcp", dyn),
		cel.Variable("api", dyn),
		cel.Variable("swarm", dyn),
		cel.Variable("login", dyn),
		cel.Variable("session", dyn),
		cel.Variable("anomaly", dyn),
		ext.Strings(),
		ext.Network(),
		ext.Sets(),
		ext.Lists(),
	)
	if err != nil {
		panic(err)
	}
	return e
}

type rule struct {
	meta  engine.Meta
	prg   cel.Program
	rate  *rateRule // nil: every match counts
	paths []path    // what the condition reads (Reads)
	// mismatch: comparisons of a value with a constant of another kind
	// (mismatches), said at load and in the rule tester.
	mismatch  []string
	readsBody bool // reads body.text, which no recorded request keeps (HistoryWarnings)
	inputs    inputs
}

func (r *rule) Meta() *engine.Meta { return &r.meta }

// Counts says whether the rule counts what it judges: a rate does.
func (r *rule) Counts() bool { return r.rate != nil }

func (r *rule) Eval(req *engine.Request, _ engine.Phase) (engine.Tri, error) {
	out, _, err := r.prg.Eval(r.inputs.vars(req))
	if err != nil {
		return engine.False, hush(err)
	}
	if b, ok := out.Value().(bool); !ok || !b {
		return engine.False, nil
	}
	if r.rate != nil {
		if over, err := r.rate.over(req); err != nil || !over {
			return engine.False, hush(err)
		}
	}
	return engine.True, nil
}

// evalErr is err, as engine.ErrCostLimit where the expression went past
// its cost limit: the engine counts that as a match for a rule that
// decides, whatever fail_open says.
func evalErr(err error) error {
	var c interpreter.EvalCancelledError
	if errors.As(err, &c) && c.Cause == interpreter.CostLimitExceeded {
		return fmt.Errorf("%w (%s)", engine.ErrCostLimit, c.Message)
	}
	return err
}

// HushedError is an evaluation error without CEL's message. CEL quotes
// the value it failed on (ip() or cidr() of a header, timestamp() of a
// query value, a regular expression made of the request, a missing key),
// and a rule's errors are kept in the decision, past what events redact:
// headers, query parameters, the body's text, addresses under
// pseudonymize. Full is the whole error, for the one who sent the request
// (the rule tester shows it with the request pasted there).
type HushedError struct{ Full error }

func (e *HushedError) Error() string {
	return "evaluation failed (the message is left out: it can quote the request)"
}

// hush is evalErr(err) without CEL's message, as a HushedError. Past the
// cost limit stays that (it quotes nothing), and so does a function with
// no overload for the kinds it got, which names kinds only.
func hush(err error) error {
	err = evalErr(err)
	if err == nil || errors.Is(err, engine.ErrCostLimit) || strings.HasPrefix(err.Error(), "no such overload") {
		return err
	}
	return &HushedError{Full: err}
}

// readsBodyText says whether an expression reading paths may see
// body.text: it reads it, or the body variable as a whole (body[k],
// a comprehension over it).
func readsBodyText(paths []path) bool {
	for _, p := range paths {
		if root, _, _ := strings.Cut(strings.SplitN(p.name, "[", 2)[0], "."); root != "body" {
			continue
		}
		if len(p.segs) == 0 || p.segs[0] == "text" {
			return true
		}
	}
	return false
}

// inputs says which of the variables made by looking at a request's
// values an expression may read. They cost more than the others, so they
// are worked out only for one that does.
type inputs struct {
	query bool // req.sqli, req.xss
	body  bool // body.sqli, body.xss
}

func inputsOf(paths []path) (in inputs) {
	for _, p := range paths {
		if len(p.segs) > 0 && p.segs[0] != "sqli" && p.segs[0] != "xss" {
			continue
		}
		switch root, _, _ := strings.Cut(strings.SplitN(p.name, "[", 2)[0], "."); root { // req and body whole count: req[k]
		case "req":
			in.query = true
		case "body":
			in.body = true
		}
	}
	return in
}

func (in inputs) vars(req *engine.Request) map[string]any {
	if in.query {
		return req.InputActivation()
	}
	return req.Activation()
}

// ReadsBodyValues says whether the rule, its rate's by included, may read
// body.sqli or body.xss (engine.BodyValueReader).
func (r *rule) ReadsBodyValues() bool {
	return r.inputs.body || r.rate != nil && r.rate.inputs.body
}

// Compile turns one spec into an engine rule.
func Compile(s Spec, file string) (engine.Rule, error) {
	if s.ID == "" {
		return nil, errors.New("rule without id")
	}
	if strings.TrimSpace(s.When) == "" {
		return nil, fmt.Errorf("%s: empty 'when'", s.ID)
	}
	ast, iss := env.Compile(s.When)
	if iss.Err() != nil {
		return nil, fmt.Errorf("%s: %w", s.ID, iss.Err())
	}
	if ast.OutputType() != cel.BoolType && ast.OutputType() != cel.DynType {
		return nil, fmt.Errorf("%s: 'when' must be a boolean expression, got %s", s.ID, ast.OutputType())
	}
	prg, err := env.Program(ast, cel.CostLimit(costLimit), cel.EvalOptions(cel.OptOptimize))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", s.ID, err)
	}

	m := engine.Meta{ID: s.ID, Title: s.Title, Source: "policy", File: file, Tags: s.Tags, Score: s.Score,
		Def: fmt.Sprintf("%s\x00%s\x00%s", s.When, s.Phase, rateDef(s.Rate))}
	switch s.Action {
	case "", "score":
		m.Action = engine.ActionScore
	case "allow", "block", "labyrinth", "tarpit", "challenge":
		m.Action = engine.Action(s.Action)
	default:
		return nil, fmt.Errorf("%s: unknown action %q", s.ID, s.Action)
	}
	switch s.Mode {
	case "", "enforce":
		m.Mode = engine.ModeEnforce
	case "shadow", "off":
		m.Mode = engine.Mode(s.Mode)
	default:
		return nil, fmt.Errorf("%s: unknown mode %q", s.ID, s.Mode)
	}
	switch s.Phase {
	case "", "request":
		m.Phase = engine.PhaseRequest
	case "response":
		m.Phase = engine.PhaseResponse
		if m.Action == engine.ActionAllow {
			return nil, fmt.Errorf("%s: response-phase rules cannot allow", s.ID)
		}
	default:
		return nil, fmt.Errorf("%s: unknown phase %q", s.ID, s.Phase)
	}
	if m.Title == "" {
		m.Title = s.Description
	}
	if len(s.Report) > 0 {
		if m.Phase == engine.PhaseResponse {
			return nil, fmt.Errorf("%s: report: a response-phase rule blocks nothing to report", s.ID)
		}
		if _, err := report.ParseCategories(s.Report); err != nil {
			return nil, fmt.Errorf("%s: report: %w", s.ID, err)
		}
		m.Report = s.Report
	}
	m.ThirdParty = ThirdParty(s.When)
	out := &rule{meta: m, prg: prg, paths: readPaths(ast.NativeRep().Expr()), mismatch: mismatches(ast.NativeRep().Expr())}
	out.readsBody = readsBodyText(out.paths)
	out.inputs = inputsOf(out.paths)
	if s.Rate != nil {
		if out.rate, err = compileRate(&s, file); err != nil {
			return nil, err
		}
		window := s.Rate.Window
		if window == 0 {
			window = time.Minute
		}
		out.meta.Rate = fmt.Sprintf("%d per %s", s.Rate.Limit, window)
	}
	return out, nil
}

// LoadPaths loads every .yml/.yaml file in the given files or directories.
// Errors are collected per rule so one broken rule does not hide the rest.
func LoadPaths(paths []string) ([]engine.Rule, []error) { return LoadPathsExcept(paths, nil) }

// LoadPathsExcept is LoadPaths without the files skip names (nil: none).
func LoadPathsExcept(paths []string, skip func(file string, data []byte) bool) ([]engine.Rule, []error) {
	var rules []engine.Rule
	var errs []error
	seen := map[string]string{}
	for _, file := range expand(paths, &errs) {
		data, err := os.ReadFile(file)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if skip != nil && skip(file, data) {
			continue
		}
		var f File
		if err := yaml.Unmarshal(data, &f); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", file, err))
			continue
		}
		for _, s := range f.Rules {
			r, err := Compile(s, file)
			if err != nil {
				errs = append(errs, fmt.Errorf("%s: %w", file, err))
				continue
			}
			if prev, dup := seen[s.ID]; dup {
				errs = append(errs, fmt.Errorf("%s: duplicate rule id %q (first in %s)", file, s.ID, prev))
				continue
			}
			seen[s.ID] = file
			rules = append(rules, r)
		}
	}
	return rules, errs
}

// expand resolves directories into the YAML files they contain (recursively,
// in lexical order so evaluation order is predictable).
func expand(paths []string, errs *[]error) []string {
	var files []string
	for _, p := range paths {
		info, err := os.Stat(p)
		if err != nil {
			*errs = append(*errs, err)
			continue
		}
		if !info.IsDir() {
			files = append(files, p)
			continue
		}
		_ = filepath.WalkDir(p, func(path string, d os.DirEntry, err error) error {
			if err != nil {
				*errs = append(*errs, err) // its rules are missing: say so
			} else if !d.IsDir() && isYAML(path) {
				files = append(files, path)
			}
			return nil
		})
	}
	return files
}

func isYAML(p string) bool {
	ext := strings.ToLower(filepath.Ext(p))
	return ext == ".yml" || ext == ".yaml"
}

// Expand is exported for other rule loaders.
func Expand(paths []string) ([]string, []error) {
	var errs []error
	return expand(paths, &errs), errs
}

// thirdParty finds client.feeds, client.lookups, or the client map indexed
// (client["..."]), outside string literals.
var (
	thirdParty = regexp.MustCompile(`\bclient\s*(\.\s*(feeds|lookups)\b|\[)`)
	literals   = regexp.MustCompile(`(?s)[rRbB]*("""(?:\\.|[^\\])*?"""|'''(?:\\.|[^\\])*?'''|"(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])*')`)
)

// ThirdParty reports whether a condition reads what others say of the
// client: address lists, services' lookups. A block by
// such a rule is never reported to AbuseIPDB: it would pass on a third
// party's word (AbuseIPDB's own, for a rule on its score) as tempeh's.
func ThirdParty(when string) bool {
	return thirdParty.MatchString(literals.ReplaceAllString(when, `""`))
}
