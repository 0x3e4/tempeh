package rulesource

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	"gopkg.in/yaml.v3"

	"github.com/0x3e4/tempeh/internal/engine"
	"github.com/0x3e4/tempeh/internal/policy"
)

var ruleID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)

// entry is a rule of a release, read. One without a hash has a setting
// this version does not know.
type entry struct {
	Rule
	spec policy.Spec
	hash string
}

func title(s policy.Spec) string {
	if s.Title != "" {
		return s.Title
	}
	return s.Description
}

// read is the rules of the packs src takes, and those that cannot be taken.
func read(rel *Release, src Source) (out []entry, refused []Refused) {
	seen := map[string]bool{}
	n := 0
	for _, p := range rel.Packs {
		if !src.Wants(p.Name) {
			continue
		}
		list, err := entries(p)
		if err != nil {
			refused = append(refused, Refused{Pack: p.Name, Why: "the pack does not read: " + err.Error()})
			continue
		}
		if n += len(list); n > maxRules {
			refused = append(refused, Refused{Pack: p.Name, Why: fmt.Sprintf("more than %d rules", maxRules)})
			continue
		}
		for _, e := range list {
			why := e.refusedFor(src)
			if seen[e.ID] {
				why = "its id is there twice: the first one counts"
			}
			if why != "" {
				refused = append(refused, Refused{ID: clip(e.ID), Why: why})
				continue
			}
			seen[e.ID] = true
			out = append(out, e)
		}
	}
	return out, refused
}

// refusedFor says why a rule is not taken from src, "" when it is.
func (e *entry) refusedFor(src Source) string {
	if !ruleID.MatchString(src.ID(e.ID)) {
		return "its id must be letters, digits, '.', '_' or '-', 128 at most"
	}
	if e.hash == "" {
		return "it has a setting this version of tempeh does not know, or cannot be read by itself"
	}
	if _, err := policy.Compile(e.spec, ""); err != nil {
		return "it does not load in this version of tempeh: " + err.Error()
	}
	if src.Trust == TrustFull || src.stands {
		return ""
	}
	// Someone else's rules watch and refuse; whom to let in, and whom to
	// report in this gateway's name, is not theirs to say.
	switch {
	case e.spec.Action == string(engine.ActionAllow):
		return "it lets requests through (action: allow)" + needsFull(src)
	case e.spec.Score < 0:
		return "it lowers the score" + needsFull(src)
	case len(e.spec.Report) > 0:
		return "it reports clients to AbuseIPDB (report)" + needsFull(src)
	}
	return ""
}

// entries cuts a pack into its rules. One this version cannot read whole
// (a setting it does not know) has no hash: read without the setting, the
// rule could match more than its author meant.
func entries(p Pack) ([]entry, error) {
	var doc struct {
		Rules []yaml.Node `yaml:"rules"`
	}
	if err := yaml.Unmarshal([]byte(p.YAML), &doc); err != nil {
		return nil, err
	}
	lines := strings.Split(unixLines(p.YAML), "\n")
	out := make([]entry, 0, len(doc.Rules))
	for i := range doc.Rules {
		n := doc.Rules[i]
		var id struct {
			ID string `yaml:"id"`
		}
		if err := n.Decode(&id); err != nil {
			return nil, fmt.Errorf("rule %d: %w", i+1, err)
		} else if id.ID == "" {
			return nil, fmt.Errorf("rule %d has no id", i+1)
		}
		e := entry{Rule: Rule{ID: id.ID, Pack: p.Name}}
		var whole policy.Spec
		werr := n.Decode(&whole)
		// As it was written, comments and all; written anew where it cannot
		// be cut out. Either way it must read as it did in the pack, which
		// one with an alias does not.
		next := len(lines)
		if i+1 < len(doc.Rules) {
			next = doc.Rules[i+1].Line - 1
		}
		for _, text := range []string{cut(lines, &n, next), encoded(&n)} {
			spec, err := Spec(text)
			if e.YAML == "" || err == nil {
				e.YAML = text
			}
			if err == nil && werr == nil && reflect.DeepEqual(spec, whole) {
				e.YAML, e.spec, e.hash = text, spec, specHash(spec)
				break
			}
		}
		out = append(out, e)
	}
	return out, nil
}

// cut is the text of a list item, from its first line to the one before
// the line next (counted from 0), "" when it does not start the way an
// item does.
func cut(lines []string, n *yaml.Node, next int) string {
	in := n.Column - 1 // what its lines are indented by
	first := n.Line - 1
	if first < 0 || next <= first || next > len(lines) || in > len(lines[first]) || strings.TrimSpace(lines[first][:in]) != "-" {
		return ""
	}
	item := []string{lines[first][in:]}
	kept := 1
	for _, l := range lines[first+1 : next] {
		text := strings.TrimLeft(l, " ")
		if text != "" && len(l)-len(text) < in {
			if !strings.HasPrefix(text, "#") {
				break // past the end of the list
			}
			item = append(item, text)
			continue // about what comes next, unless more of the item does
		}
		item = append(item, l[min(in, len(l)):])
		if text != "" {
			kept = len(item)
		}
	}
	return strings.Join(item[:kept], "\n") + "\n"
}

// encoded is a list item written anew. The encoder does not keep every
// text folded with ">" as it was, so those are written line by line.
func encoded(n *yaml.Node) string {
	c := *n
	c.HeadComment = "" // the section it stands in, not the rule
	c.Style &^= yaml.FlowStyle
	c.Content = slices.Clone(c.Content)
	for i, v := range c.Content {
		if v.Style&yaml.FoldedStyle != 0 {
			w := *v
			w.Style = w.Style&^yaml.FoldedStyle | yaml.LiteralStyle
			c.Content[i] = &w
		}
	}
	var b bytes.Buffer
	enc := yaml.NewEncoder(&b)
	enc.SetIndent(2)
	if err := enc.Encode(&c); err != nil {
		return ""
	}
	return b.String()
}

func clip(s string) string {
	const most = 128 // a rule's id whole
	if len(s) <= most {
		return s
	}
	n := most
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n] + "…"
}

// Spec reads a rule's entry; a setting it does not know is an error.
func Spec(text string) (policy.Spec, error) {
	var s policy.Spec
	dec := yaml.NewDecoder(strings.NewReader(text))
	dec.KnownFields(true)
	err := dec.Decode(&s)
	return s, err
}

// specHash names what a rule does: another when anything but its title and
// description changes.
func specHash(s policy.Spec) string {
	s.Title, s.Description = "", ""
	if s.Action == "" {
		s.Action = "score"
	}
	if s.Mode == "" {
		s.Mode = "enforce"
	}
	if s.Phase == "" {
		s.Phase = "request"
	}
	s.When = strings.TrimSpace(s.When)
	if len(s.Tags) == 0 {
		s.Tags = nil
	}
	if len(s.Report) == 0 {
		s.Report = nil
	}
	b, _ := json.Marshal(s)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:12])
}

func hashOf(r Rule) string {
	s, err := Spec(r.YAML)
	if err != nil {
		return "unread"
	}
	return specHash(s)
}
