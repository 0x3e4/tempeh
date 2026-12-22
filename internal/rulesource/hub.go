package rulesource

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/0x3e4/tempeh/internal/engine"
	"github.com/0x3e4/tempeh/internal/policy"
)

// A hub (rule_hub) is a tempeh that publishes its own policy rules to
// others, its nodes: the same signed file a web server would serve, made
// anew whenever the rules change, for those with a token only.

// HubPath is where a hub answers, on the one host rule_hub names.
const HubPath = "/.tempeh/rules/v1/release.json"

// HubName is what a hub is called when it has no name.
const HubName = "hub"

// AddedPack holds the rules added on the dashboard or through the API,
// each of which is a file of its own.
const AddedPack = "added"

// ownPacks are the files every image has. A hub does not share them: a
// node has them already, and would count each of their rules twice.
var ownPacks = []string{"agentic-attacks", "agentic-frameworks", "default", "exploits", "injection"}

// IsOwnPack reports whether pack is one of the image's.
func IsOwnPack(pack string) bool { return slices.Contains(ownPacks, pack) }

// Hub is what a hub shares.
type Hub struct {
	// Host is the name it answers under, with a port where it is not 443.
	Host string `yaml:"host" json:"host"`
	// Name is what a node calls it unless it chooses otherwise.
	Name string `yaml:"name" json:"name"`
	// Packs are those shared; none named: all, those to come too.
	Packs []string `yaml:"packs" json:"packs"`
	// Inbox takes rules from the nodes: they wait until someone here takes
	// them (Proposal).
	Inbox bool `yaml:"inbox" json:"inbox"`
}

// On reports whether the hub is on.
func (h Hub) On() bool { return h.Host != "" }

// URL is where its nodes look.
func (h Hub) URL() string { return "https://" + h.Host + HubPath }

var hubHost = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*(:[0-9]{1,5})?$`)

// Resolve fills in the defaults and checks the hub.
func (h *Hub) Resolve() error {
	h.Host = strings.ToLower(strings.TrimSpace(h.Host))
	if h.Host == "" {
		if h.Name != "" || len(h.Packs) > 0 || h.Inbox {
			return errors.New("rule_hub: host is missing: the name its nodes ask it under")
		}
		return nil
	}
	if len(h.Host) > 260 || !hubHost.MatchString(h.Host) {
		return fmt.Errorf("rule_hub: host %.80q: a host name, such as rules.example.com, with a port where it is not 443", h.Host)
	}
	if h.Name == "" {
		h.Name = HubName
	}
	// As a node would: a source it could not add is of no use.
	src := Source{Name: h.Name, URL: h.URL(), Key: KeyText(make([]byte, ed25519.PublicKeySize)), Packs: h.Packs}
	if err := src.Resolve(); err != nil {
		return fmt.Errorf("rule_hub: %s", strings.TrimPrefix(err.Error(), "rule_sources: "))
	}
	for _, p := range h.Packs {
		if IsOwnPack(p) {
			return fmt.Errorf("rule_hub: %s is a pack every tempeh has: its nodes keep it current with preset: tempeh", p)
		}
	}
	return nil
}

// HubPacks makes the packs a hub can share of its policy files, as they
// were loaded: one for each file, and AddedPack for those made at runtime.
// mode is the mode a rule runs in here: it is published with that, so
// turning a rule on or off here does so on nodes that trust the hub in
// full. nil: as the files have it.
//
// A rule that has no mode here, or that would not read on a node, is an
// error, not one left out or passed on as its file has it: published in
// shadow is what an admin of the hub counts on.
func HubPacks(files []engine.RuleFile, mode func(id string) engine.Mode) ([]Pack, error) {
	texts := map[string]*strings.Builder{}
	for _, f := range files {
		name := hubPackName(f.Path)
		if f.Added {
			name = AddedPack
		} else if IsOwnPack(name) {
			continue
		}
		list, err := entries(Pack{Name: name, YAML: unixLines(f.Text)})
		if err != nil {
			return nil, fmt.Errorf("%s: %w", f.Path, err)
		}
		b := texts[name]
		if b == nil {
			b = &strings.Builder{}
			b.WriteString("rules:\n")
			texts[name] = b
		}
		for _, e := range list {
			if e.hash == "" {
				return nil, fmt.Errorf("%s: rule %s does not read on its own: write out what it takes from elsewhere in the file (a YAML anchor)", f.Path, e.ID)
			}
			text := e.YAML
			if mode != nil {
				m := mode(e.ID)
				if m == "" {
					return nil, fmt.Errorf("%s: rule %s is not loaded here", f.Path, e.ID)
				}
				if text, err = withMode(e, m); err != nil {
					return nil, fmt.Errorf("%s: %w", f.Path, err)
				}
			}
			b.WriteString(item(text))
		}
	}
	out := make([]Pack, 0, len(texts))
	for name, b := range texts {
		out = append(out, Pack{Name: name, YAML: b.String()})
	}
	slices.SortFunc(out, func(a, b Pack) int { return strings.Compare(a.Name, b.Name) })
	return out, nil
}

// item is an entry as an item of rules:, as it was written.
func item(text string) string {
	var b strings.Builder
	for i, l := range strings.Split(strings.TrimRight(text, "\n"), "\n") {
		switch {
		case i == 0:
			b.WriteString("  - " + l + "\n")
		case l == "":
			b.WriteString("\n")
		default:
			b.WriteString("    " + l + "\n")
		}
	}
	return b.String()
}

var notInPack = regexp.MustCompile(`[^a-z0-9]+`)

// hubPackName is the pack of a policy file: its name, in what a pack's may
// have.
func hubPackName(file string) string {
	name := strings.Trim(notInPack.ReplaceAllString(strings.ToLower(packOf(file)), "-"), "-")
	if name == "" {
		return "rules"
	}
	return strings.TrimRight(name[:min(len(name), 64)], "-")
}

// withMode is the text of a rule with another mode, the rest as written.
func withMode(e entry, m engine.Mode) (string, error) {
	want := e.spec
	if want.Mode == string(m) || want.Mode == "" && m == engine.ModeEnforce {
		return e.YAML, nil
	}
	want.Mode = string(m)
	var doc yaml.Node
	if err := yaml.Unmarshal([]byte(e.YAML), &doc); err != nil {
		return "", err
	}
	n := doc.Content[0]
	at := -1
	for i := 0; i+1 < len(n.Content); i += 2 {
		if n.Content[i].Value == "mode" {
			at = i
		}
	}
	if n.Style&yaml.FlowStyle == 0 && at < 0 {
		if text := strings.TrimRight(e.YAML, "\n") + "\nmode: " + string(m) + "\n"; sameRule(text, want) {
			return text, nil // comments and all
		}
	}
	if at < 0 {
		n.Content = append(n.Content, &yaml.Node{Kind: yaml.ScalarNode, Value: "mode"}, &yaml.Node{Kind: yaml.ScalarNode, Value: string(m)})
	} else {
		v := n.Content[at+1]
		*v = yaml.Node{Kind: yaml.ScalarNode, Value: string(m), LineComment: v.LineComment}
		if m == engine.ModeOff { // a plain off is false to some readers
			v.Style = yaml.DoubleQuotedStyle
		}
	}
	if text := encoded(n); sameRule(text, want) {
		return text, nil
	}
	return "", fmt.Errorf("rule %s cannot be written with the mode %s", e.ID, m)
}

func sameRule(text string, want policy.Spec) bool {
	got, err := Spec(text)
	return err == nil && specHash(got) == specHash(want)
}

// NextHub is what the hub publishes now: prev, when it holds the same, or
// the release after it. Its number is the time, so a hub that lost what it
// had, or was put back to an older state, still counts on from what its
// nodes saw.
func NextHub(prev *Release, h Hub, packs []Pack, version string, now time.Time) (*Release, error) {
	var out []Pack
	for _, p := range packs {
		if len(h.Packs) == 0 || slices.Contains(h.Packs, p.Name) {
			out = append(out, p)
		}
	}
	for _, name := range h.Packs {
		// Its rules would go from the nodes for a file moved, or misspelt.
		if name != AddedPack && !slices.ContainsFunc(out, func(p Pack) bool { return p.Name == name }) {
			return nil, fmt.Errorf("rule_hub.packs names %s, and no policy file here has that name", name)
		}
	}
	if len(out) == 0 { // nothing (more) to share: a node has to hear that
		out = []Pack{{Name: AddedPack, YAML: "rules: []\n"}}
	}
	n := 0
	for _, p := range out {
		n += PackRules(p)
	}
	if n > maxRules {
		return nil, fmt.Errorf("%d rules: a node takes %d at most", n, maxRules)
	}
	rel := NewRelease(h.Name, version, out, nil, nil, now)
	rel.Known = nil // for a preset's files only
	rel.Sequence = max(now.Unix(), 1)
	if prev != nil {
		if rel.Same(prev) {
			return prev, nil
		}
		rel.Sequence = max(rel.Sequence, prev.Sequence+1)
	}
	return rel, rel.check()
}

// PackRules is how many rules a pack has.
func PackRules(p Pack) int {
	list, _ := entries(p)
	return len(list)
}

// joinPrefix starts a connection code, and says which form it has.
const joinPrefix = "tempeh-join-1."

// Join is what a node needs to subscribe to a hub, as one connection code.
type Join struct {
	Name  string `json:"n"`
	URL   string `json:"u"`
	Key   string `json:"k"`
	Token string `json:"t"`
}

// Code is j as one word to copy. It holds the token: whoever has it reads
// the hub's rules.
func (j Join) Code() string {
	b, _ := json.Marshal(j)
	return joinPrefix + base64.RawURLEncoding.EncodeToString(b)
}

// ErrJoin: what was pasted is no connection code.
var ErrJoin = errors.New("not a connection code: it starts with " + joinPrefix + " and the hub shows it once, when it adds a node")

// ParseJoin reads a connection code. Its errors do not quote it.
func ParseJoin(code string) (Join, error) {
	var j Join
	// Copied out of a chat or a terminal, it may have been broken into lines.
	s, ok := strings.CutPrefix(strings.Join(strings.Fields(code), ""), joinPrefix)
	if !ok || len(s) > 4096 {
		return j, ErrJoin
	}
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil || json.Unmarshal(b, &j) != nil || !ValidToken(j.Token) {
		return Join{}, ErrJoin
	}
	return j, nil
}

var tokenText = regexp.MustCompile(`^[A-Za-z0-9._~+/=-]{16,512}$`)

// ValidToken reports whether s can be sent as a source's token.
func ValidToken(s string) bool { return tokenText.MatchString(s) }
