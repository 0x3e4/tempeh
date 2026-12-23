package rulesource

import (
	"errors"
	"fmt"
	"io"

	"net/url"
	"regexp"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/0x3e4/tempeh/internal/engine"
	"github.com/0x3e4/tempeh/internal/policy"
)

// Community is the preset of the rules others contributed: packs in
// rules/community/ of tempeh's repository, each read by a person in a pull
// request and signed with the rest of them. Wherever they run they are
// someone else's rules all the same: their ids start with its name, they
// start in shadow, and trust: full is not to be had for them.
const Community = "community"

// newPack is where GitHub makes a file in rules/community/, in a copy of
// the repository of whoever opens it.
const newPack = "https://github.com/0x3e4/tempeh/new/main/rules/community"

const (
	maxCommunityPack = 128 << 10
	maxAbout         = 300
	// maxFilled bounds the address that carries a file to GitHub, which
	// refuses longer ones.
	maxFilled = 6000
)

var (
	communityID = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{2,63}$`)
	readsHost   = regexp.MustCompile(`\breq\s*(?:\.\s*host(?:_normalized)?\b|\[)`)
	readsIP     = regexp.MustCompile(`\b(?:req|client)\s*(?:\.\s*ip\b|\[)`)
)

// About is what a pack says of itself: the first paragraph of the comment
// its file starts with. It is the publisher's text.
func (p Pack) About() string {
	var words []string
	for l := range strings.Lines(p.YAML) {
		l = strings.TrimSpace(l)
		text, comment := strings.CutPrefix(l, "#")
		text = strings.TrimSpace(text)
		switch {
		case !comment && l != "":
			return oneLine(strings.Join(words, " "), maxAbout)
		case text != "":
			words = append(words, text)
		case len(words) > 0:
			return oneLine(strings.Join(words, " "), maxAbout)
		}
	}
	return oneLine(strings.Join(words, " "), maxAbout)
}

// Told reports whether the pack says what it is for.
func (p Pack) Told() bool { return len(p.About()) >= 10 }

// CheckCommunity says what keeps packs from being published for everyone,
// and notes what a person should look at. own are tempeh's own packs, which
// every subscriber runs already.
func CheckCommunity(packs, own []Pack) (problems, notes []string) {
	if len(packs) > maxPacks {
		problems = append(problems, fmt.Sprintf("%d packs: a release holds %d", len(packs), maxPacks))
	}
	there := map[string]string{} // what a rule looks for, and which one does
	for _, p := range own {
		list, err := entries(Pack{Name: p.Name, YAML: unixLines(p.YAML)})
		if err != nil {
			problems = append(problems, p.Name+": "+err.Error())
		}
		for _, e := range list {
			there[looksFor(e.spec)] = "tempeh's own " + e.ID
		}
	}
	ids := map[string]string{}
	for _, p := range packs {
		p.YAML = unixLines(p.YAML)
		bad := func(format string, args ...any) {
			problems = append(problems, p.Name+": "+fmt.Sprintf(format, args...))
		}
		if err := checkPack(p); err != nil {
			bad("%v", err)
			continue
		}
		list, err := entries(p)
		if err != nil {
			bad("%v", err)
			continue
		}
		if len(list) == 0 {
			bad("it has no rules")
		}
		for _, e := range list {
			if in, twice := ids[e.ID]; twice {
				bad("%s: the id is there twice, first in %s", clip(e.ID), in)
				continue
			}
			ids[e.ID] = p.Name
			spec, err := checkEntry(e)
			if err != nil {
				bad("%s: %v", clip(e.ID), err)
				continue
			}
			if same, ok := there[looksFor(spec)]; ok {
				bad("%s: it looks for the same as %s, so a request would count twice", e.ID, same)
				continue
			}
			there[looksFor(spec)] = e.ID
			look := func(format string, args ...any) {
				notes = append(notes, p.Name+": "+e.ID+": "+fmt.Sprintf(format, args...))
			}
			if named := Named(conditions(spec)); len(named) > 0 {
				look("it names %s", strings.Join(named, ", "))
			}
			if readsHost.MatchString(spec.When) {
				look("its condition reads req.host, which is another on every site")
			}
			if readsIP.MatchString(spec.When) {
				look("its condition reads the client's address, which another client may have tomorrow")
			}
		}
	}
	return problems, notes
}

// ImagePacks are tempeh's own packs among the files loaded.
func ImagePacks(files []engine.RuleFile) []Pack {
	var out []Pack
	for _, f := range files {
		if name := hubPackName(f.Path); !f.Added && IsOwnPack(name) {
			out = append(out, Pack{Name: name, YAML: f.Text})
		}
	}
	return out
}

// checkPack checks a contributed file as a whole.
func checkPack(p Pack) error {
	switch {
	case !packName.MatchString(p.Name):
		return errors.New("its name must be lowercase letters, digits and -")
	case IsOwnPack(p.Name) || p.Name == AddedPack:
		return errors.New("the name is one of tempeh's own packs: give it another")
	case len(p.YAML) > maxCommunityPack:
		return fmt.Errorf("it is longer than %d KB", maxCommunityPack>>10)
	}
	if r, ok := unseen(p.YAML); ok {
		return fmt.Errorf("it has a character nobody sees (U+%04X), which can make it look like another", r)
	}
	if !p.Told() {
		return errors.New("its first comment must say what the pack is for, in a sentence or two")
	}
	// Whoever reads the file must have read all of it: no key that is
	// passed over, and no second document.
	dec := yaml.NewDecoder(strings.NewReader(p.YAML))
	var doc struct {
		Rules []yaml.Node `yaml:"rules"`
	}
	dec.KnownFields(true)
	if err := dec.Decode(&doc); err != nil {
		return fmt.Errorf("it does not read: %w", err)
	}
	if err := dec.Decode(new(yaml.Node)); !errors.Is(err, io.EOF) {
		return errors.New("it must be one document, without --- in it")
	}
	var all yaml.Node
	if err := yaml.Unmarshal([]byte(p.YAML), &all); err != nil {
		return fmt.Errorf("it does not read: %w", err)
	}
	return plainYAML(&all)
}

// plainYAML refuses what makes a file read otherwise than it looks.
func plainYAML(n *yaml.Node) error {
	switch {
	case n.Kind == yaml.AliasNode || n.Anchor != "" || n.Tag == "!!merge":
		return fmt.Errorf("line %d: write out what it takes from elsewhere in the file (a YAML anchor)", n.Line)
	case n.Style&yaml.TaggedStyle != 0:
		return fmt.Errorf("line %d: leave out the YAML tag %s", n.Line, clip(n.Tag))
	}
	for _, c := range n.Content {
		if err := plainYAML(c); err != nil {
			return err
		}
	}
	return nil
}

// checkEntry checks a contributed rule by itself.
func checkEntry(e entry) (policy.Spec, error) {
	if !communityID.MatchString(e.ID) {
		return e.spec, errors.New("its id must be 3 to 64 lowercase letters, digits, - and _")
	}
	spec, err := ReadProposal(e.YAML)
	if err != nil {
		return spec, err
	}
	if e.hash == "" {
		return spec, errors.New("it does not read by itself as it does in the file")
	}
	for _, ask := range Asks(spec) {
		switch ask {
		case "allow":
			return spec, errors.New("it lets requests through (action: allow): whom to let in is up to each site")
		case "lowers":
			return spec, errors.New("it lowers the score: whom to trust is up to each site")
		default:
			return spec, errors.New("it reports clients to AbuseIPDB (report): each site reports in its own name only")
		}
	}
	scores := spec.Action == "" || spec.Action == string(engine.ActionScore)
	switch {
	case strings.TrimSpace(spec.Title) == "":
		return spec, errors.New("it has no title: say in a few words what it finds")
	case spec.Mode == string(engine.ModeOff):
		return spec, errors.New("it is off: leave the mode out, new rules start in shadow everywhere")
	case scores && spec.Score == 0:
		return spec, errors.New("it does nothing: give it a score or an action")
	}
	// Of clients only: an attack may well name one in its request.
	if readsIP.MatchString(spec.When) {
		for _, s := range quoted.FindAllString(spec.When, -1) {
			for _, a := range addresses(plainText(s)) {
				return spec, fmt.Errorf("it names clients by their address (%s): addresses change hands, so they belong in a list (feeds)", prefixText(a))
			}
		}
	}
	// As it would run once someone enforces it, and as if it decided by
	// itself: that a costly rule only scores makes it no cheaper.
	run := spec
	run.Mode = string(engine.ModeEnforce)
	if scores {
		run.Action, run.Score = string(engine.ActionBlock), 0
	}
	r, err := policy.Compile(run, "")
	if err != nil {
		return spec, err
	}
	if w := policy.Warnings(r); len(w) > 0 {
		return spec, errors.New(strings.Join(w, "; "))
	}
	if policy.CostWarnings([]engine.Rule{r}) != nil {
		return spec, errors.New("it goes past its cost limit on an ordinary large request: make its costly part wait behind a cheap condition")
	}
	return spec, nil
}

// looksFor is what a rule waits for, however it is written and whatever it
// does then.
func looksFor(s policy.Spec) string {
	when := strings.Join(strings.Fields(s.When), " ")
	if s.Phase == "response" {
		when = "response " + when
	}
	if s.Rate != nil {
		when += fmt.Sprintf(" %+v", *s.Rate)
	}
	return when
}

// Contributed is a rule of this machine as a file for the community.
type Contributed struct {
	File string `json:"file"` // its name in rules/community/
	YAML string `json:"yaml"`
	// URL opens GitHub with the file, for a pull request by whoever opens
	// it. Filled: the file's text is in it; else it was too long for that.
	URL    string `json:"url"`
	Filled bool   `json:"filled"`
}

// Pack is the file as a pack.
func (c Contributed) Pack() Pack {
	return Pack{Name: strings.TrimSuffix(c.File, ".yaml"), YAML: c.YAML}
}

var fileNot = regexp.MustCompile(`[^a-z0-9]+`)

// Contribution makes a rule's entry the file someone would contribute.
// Nothing is sent: that is up to whoever opens its address.
func Contribution(entry string) (Contributed, error) {
	spec, err := Spec(entry)
	if err != nil {
		return Contributed{}, err
	}
	about := spec.Description
	if strings.TrimSpace(about) == "" {
		about = spec.Title
	}
	var b strings.Builder
	line := "#"
	for _, w := range strings.Fields(oneLine(about, maxAbout)) {
		if len(line) > 1 && len(line)+len(w) > 76 {
			b.WriteString(line + "\n")
			line = "#"
		}
		line += " " + w
	}
	if line != "#" {
		b.WriteString(line + "\n\n")
	}
	b.WriteString("rules:\n" + item(entry))
	name := strings.Trim(fileNot.ReplaceAllString(strings.ToLower(spec.ID), "-"), "-")
	c := Contributed{File: name + ".yaml", YAML: b.String(), Filled: true}
	at := newPack + "?filename=" + url.QueryEscape(c.File)
	c.URL = at + "&value=" + url.QueryEscape(c.YAML)
	if len(c.URL) > maxFilled {
		c.URL, c.Filled = at, false
	}
	return c, nil
}

// needsFull says how a rule of src might be taken that is not.
func needsFull(src Source) string {
	if src.Preset != "" {
		return ", which no rule of " + src.Name + " may"
	}
	return ", which needs trust: full"
}
