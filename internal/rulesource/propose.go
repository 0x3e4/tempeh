package rulesource

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/0x3e4/tempeh/internal/engine"
	"github.com/0x3e4/tempeh/internal/policy"
)

// A node can send a rule of its own up to its hub (rule_hub.inbox). There it
// waits until a person takes it: nothing a node sends runs by itself.

// InboxPath is where a hub takes rules from its nodes (POST), and tells each
// what became of its own (GET).
const InboxPath = "/.tempeh/rules/v1/inbox"

const (
	// MaxProposal bounds a rule sent, MaxNote the note with it.
	MaxProposal = 16 << 10
	MaxNote     = 500
	// MaxProposalBody bounds the request that carries both.
	MaxProposalBody = 128 << 10
	maxAnswer       = 256 << 10
	maxAnswers      = 200
)

// Proposal is what a node sends: this and its token, nothing else.
type Proposal struct {
	Rule string `json:"rule"` // the rule's entry, as its policy file has it
	Note string `json:"note,omitempty"`
}

// What became of a rule sent.
const (
	Waiting  = "waiting"
	Taken    = "taken"
	Rejected = "rejected"
	// Gone: the hub does not know it any more.
	Gone = "gone"
)

// Answer is what the hub says of a rule sent.
type Answer struct {
	Rule  string    `json:"rule"` // its id
	Hash  string    `json:"hash"` // TextHash of what was sent
	State string    `json:"state"`
	At    time.Time `json:"at,omitzero"` // since when
	Note  string    `json:"note,omitempty"`
}

// Answers is what the hub says of all a node sent.
type Answers struct {
	Rules []Answer `json:"rules"`
}

// Sent is a rule of this machine sent to a source, a hub.
type Sent struct {
	Hash  string    `json:"hash"`
	At    time.Time `json:"at"`
	By    string    `json:"by,omitempty"`
	State string    `json:"state"`
	Since time.Time `json:"since,omitzero"`
	Note  string    `json:"note,omitempty"` // the hub's
	// Taken: the hub took this, or a version sent before it, so what it
	// has under the id came from here.
	Taken bool `json:"taken,omitempty"`
}

// sentKept is how long a rule sent is remembered once it was decided on.
const sentKept = 30 * 24 * time.Hour

// TextHash names a text, to the last character: what someone looked at.
func TextHash(text string) string {
	sum := sha256.Sum256([]byte(text))
	return hex.EncodeToString(sum[:16])
}

// SameRule reports whether two entries do the same, whatever mode, title
// and comments each has.
func SameRule(a, b string) bool {
	x, err1 := Spec(a)
	y, err2 := Spec(b)
	if err1 != nil || err2 != nil {
		return false
	}
	x.Mode, y.Mode = "", ""
	return specHash(x) == specHash(y)
}

// OwnRule is the entry of a rule of this machine's own policy files, as
// written: one a hub could share, so none of the image's packs.
func OwnRule(files []engine.RuleFile, id string) (string, error) {
	for _, f := range files {
		if !f.Added && IsOwnPack(hubPackName(f.Path)) {
			continue
		}
		list, err := entries(Pack{Name: AddedPack, YAML: unixLines(f.Text)})
		if err != nil {
			continue
		}
		for _, e := range list {
			switch {
			case e.ID != id:
			case e.hash == "":
				return "", fmt.Errorf("the rule %s does not read on its own: write out what it takes from elsewhere in its file (a YAML anchor)", id)
			default:
				return strings.TrimRight(e.YAML, "\n") + "\n", nil
			}
		}
	}
	return "", ErrNotOwn
}

// OwnRules are the ids OwnRule knows.
func OwnRules(files []engine.RuleFile) []string {
	out := []string{}
	for _, f := range files {
		if !f.Added && IsOwnPack(hubPackName(f.Path)) {
			continue
		}
		list, _ := entries(Pack{Name: AddedPack, YAML: unixLines(f.Text)})
		for _, e := range list {
			if e.hash != "" {
				out = append(out, e.ID)
			}
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// ErrNotOwn: the rule is a source's, tempeh's own, or not there.
var ErrNotOwn = errors.New("not a rule of your own policy files, or added here: only those can be sent")

// ReadProposal checks a rule sent, before it is sent and where it arrives:
// one rule that reads the same for whoever looks at it, for this version of
// tempeh, and once it is stored.
func ReadProposal(text string) (policy.Spec, error) {
	var none policy.Spec
	switch {
	case len(text) > MaxProposal:
		return none, fmt.Errorf("the rule is longer than %d KB", MaxProposal>>10)
	case !utf8.ValidString(text):
		return none, errors.New("the rule is not UTF-8")
	}
	if r, ok := unseen(text); ok {
		return none, fmt.Errorf("the rule has a character nobody sees (U+%04X), which can make it look like another: "+
			`in a CEL string write it as an escape, such as "\u%04x"`, r, r)
	}
	spec, err := Spec(text)
	if err != nil {
		return none, fmt.Errorf("the rule does not read here: %w", err)
	}
	if !ruleID.MatchString(spec.ID) {
		return none, errors.New("the rule needs an id of letters, digits, '.', '_' or '-', 128 at most")
	}
	// Stored it is an entry of a list, and has to read as it does here.
	list, err := entries(Pack{Name: AddedPack, YAML: "rules:\n" + item(text)})
	if err != nil || len(list) != 1 || list[0].hash == "" || !reflect.DeepEqual(list[0].spec, spec) {
		return none, errors.New("the rule reads otherwise once stored: send one rule, without rules: around it")
	}
	// The hub publishes it with the mode it runs in there.
	for _, m := range []engine.Mode{engine.ModeEnforce, engine.ModeShadow, engine.ModeOff} {
		if _, err := withMode(list[0], m); err != nil {
			return none, fmt.Errorf("the %w: write its mode without a YAML anchor", err)
		}
	}
	if commented(spec.When) || spec.Rate != nil && commented(spec.Rate.By) {
		return none, errors.New("its condition has a // comment, and YAML may fold the lines after it into the comment: " +
			"write it as a YAML comment (#) above the condition")
	}
	if policy.Deeper(spec, maxDepth) {
		return none, fmt.Errorf("the rule nests deeper than %d levels: split it, or write it flatter", maxDepth)
	}
	if _, err := policy.Compile(spec, ""); err != nil {
		return none, fmt.Errorf("the rule does not load here: %w", err)
	}
	return spec, nil
}

// commented reports whether a CEL expression has a comment. Whoever reads a
// rule sees its lines; where YAML folds them into one, the comment takes the
// rest of the condition with it.
func commented(expr string) bool {
	for i := 0; i < len(expr); i++ {
		c := expr[i]
		if c == '/' && strings.HasPrefix(expr[i:], "//") {
			return true
		}
		if c != '"' && c != '\'' {
			continue
		}
		// A string, to its end: in a raw one (r"...") \ is a character.
		raw := i > 0 && (expr[i-1] == 'r' || expr[i-1] == 'R')
		end := string(c)
		if triple := strings.Repeat(end, 3); strings.HasPrefix(expr[i:], triple) {
			end = triple
		}
		for i += len(end); i < len(expr) && !strings.HasPrefix(expr[i:], end); i++ {
			if expr[i] == '\\' && !raw {
				i++
			}
		}
		i += len(end) - 1
	}
	return false
}

// maxDepth bounds how deep a rule sent nests: what checking it costs grows
// with that. tempeh's own rules are 12 deep at most.
const maxDepth = 32

// Proposals reads rules sent, one at a time and each text once: what one
// costs is up to whoever wrote it, and it is looked at again and again
// while it waits.
type Proposals struct {
	mu   sync.Mutex
	read map[string]readProposal
}

type readProposal struct {
	spec policy.Spec
	err  error
}

// Read is ReadProposal.
func (p *Proposals) Read(text string) (policy.Spec, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	k := TextHash(text)
	if r, ok := p.read[k]; ok {
		return r.spec, r.err
	}
	var r readProposal
	r.spec, r.err = ReadProposal(text)
	if p.read == nil || len(p.read) >= 500 {
		p.read = map[string]readProposal{}
	}
	p.read[k] = r
	return r.spec, r.err
}

// CheckNote checks the note sent with a rule, or back.
func CheckNote(s string) error {
	if utf8.RuneCountInString(s) > MaxNote {
		return fmt.Errorf("the note is longer than %d characters", MaxNote)
	}
	s = strings.ReplaceAll(s, "\ufe0f", "") // an emoji's, from a phone
	if r, ok := unseen(s); ok || !utf8.ValidString(s) {
		return fmt.Errorf("the note has a character nobody sees (U+%04X)", r)
	}
	return nil
}

// unseen finds a character that does not show, or changes the order of
// those around it: a rule could look harmless to whoever takes it.
func unseen(s string) (rune, bool) {
	for _, r := range s {
		if r == '\n' || r == '\t' {
			continue
		}
		if unicode.IsControl(r) || r == utf8.RuneError || r == '\u2800' || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp, unicode.Co,
			unicode.Variation_Selector, unicode.Other_Default_Ignorable_Code_Point) {
			return r, true
		}
	}
	return 0, false
}

// Asks says what a rule would do besides watching and refusing: what
// whoever takes it should not miss.
func Asks(s policy.Spec) []string {
	out := []string{}
	if s.Action == string(engine.ActionAllow) {
		out = append(out, "allow")
	}
	if s.Score < 0 {
		out = append(out, "lowers")
	}
	if len(s.Report) > 0 {
		out = append(out, "reports")
	}
	return out
}

// InboxURL is where the source takes rules, "" when it is no hub.
func (s Source) InboxURL() string {
	base, ok := strings.CutSuffix(s.URL, HubPath)
	if !ok || s.stands {
		return ""
	}
	return base + InboxPath
}

// Propose sends a rule to the hub.
func Propose(ctx context.Context, c *http.Client, src Source, p Proposal) (Answer, error) {
	body, err := json.Marshal(p)
	if err != nil {
		return Answer{}, err
	}
	var a Answer
	if err := inbox(ctx, c, src, http.MethodPost, body, &a); err != nil {
		return Answer{}, err
	}
	if spec, err := Spec(p.Rule); err != nil || a.Rule != spec.ID || !a.valid() {
		return Answer{}, unsure{errors.New("the hub's answer does not read")}
	}
	return a, nil
}

// AskInbox asks the hub what became of the rules sent, by id.
func AskInbox(ctx context.Context, c *http.Client, src Source) (map[string]Answer, error) {
	var as Answers
	if err := inbox(ctx, c, src, http.MethodGet, nil, &as); err != nil {
		return nil, err
	}
	out := map[string]Answer{}
	for i := range as.Rules {
		if a := as.Rules[i]; i < maxAnswers && a.valid() {
			out[a.Rule] = a
		}
	}
	return out, nil
}

// valid reads an answer as the hub's, someone else's: its note is shown.
func (a *Answer) valid() bool {
	a.Note = oneLine(a.Note, MaxNote)
	return ruleID.MatchString(a.Rule) && len(a.Hash) <= 64 && (a.State == Waiting || a.State == Taken || a.State == Rejected)
}

func inbox(ctx context.Context, c *http.Client, src Source, method string, body []byte, out any) error {
	at := src.InboxURL()
	if at == "" {
		return errors.New(src.Name + " is no hub: it takes no rules")
	}
	if src.Token == "" {
		return errors.New("there is no token for " + src.Name + ": connect it with a connection code of the hub")
	}
	var wrote atomic.Bool
	ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{WroteHeaders: func() { wrote.Store(true) }})
	req, err := http.NewRequestWithContext(ctx, method, at, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "tempeh")
	req.Header.Set("Authorization", "Bearer "+src.Token)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		err = fmt.Errorf("the hub does not answer: %w", err)
		if wrote.Load() {
			return unsure{err}
		}
		return err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxAnswer))
	if err != nil {
		return unsure{fmt.Errorf("the hub's answer: %w", err)}
	}
	if resp.StatusCode != http.StatusOK {
		if resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusMethodNotAllowed {
			// An older hub passes the path on to the site behind it.
			return ErrNoInbox
		}
		why := ""
		if strings.HasPrefix(resp.Header.Get("Content-Type"), "text/plain") {
			why = ": " + oneLine(string(data), 300)
		}
		err := fmt.Errorf("the hub answers HTTP %d%s", resp.StatusCode, why)
		if resp.StatusCode < 400 || resp.StatusCode >= 500 {
			return unsure{err} // maybe a proxy's, before it
		}
		return err
	}
	if err := json.Unmarshal(data, out); err != nil {
		return unsure{errors.New("the hub's answer does not read")}
	}
	return nil
}

// unsure is an error after which the hub may have what was sent.
type unsure struct{ error }

func (u unsure) Unwrap() error { return u.error }

// Unsure reports whether the hub may have what was sent despite err.
func Unsure(err error) bool {
	var u unsure
	return errors.As(err, &u)
}

// ErrNoInbox: the hub takes no rules.
var ErrNoInbox = errors.New("the hub takes no rules from its nodes: turn that on there (rule_hub.inbox), under Rules you share")

// oneLine is a text of someone else's as one line that shows whole.
func oneLine(s string, most int) string {
	s = strings.Map(func(r rune) rune {
		if _, bad := unseen(string(r)); bad || r == '\n' || r == '\t' {
			return ' '
		}
		return r
	}, strings.ToValidUTF8(s, " "))
	s = strings.Join(strings.Fields(s), " ")
	if rs := []rune(s); len(rs) > most {
		s = string(rs[:most]) + "…"
	}
	return s
}

// WithSent is st with a rule sent noted.
func (st *State) WithSent(id string, s Sent) *State {
	out := *st
	s.Taken = s.Taken || s.State == Taken || st.Sent[id].Taken
	out.Sent = map[string]Sent{id: s}
	for k, v := range st.Sent {
		if k != id {
			out.Sent[k] = v
		}
	}
	return &out
}

// Asked is st with what the hub said of the rules sent, and without those
// long decided. An answer about another version of a rule is none. local
// reports a rule of this machine's own: one taken is kept for as long as
// that runs, as the hub's stands back for it (Twins). It also reports
// whether anything changed.
func (st *State) Asked(said map[string]Answer, local func(id string) bool, now time.Time) (*State, bool) {
	out := *st
	out.Sent = map[string]Sent{}
	changed := false
	for id, s := range st.Sent {
		a, ok := said[id]
		ok = ok && a.Hash == s.Hash
		switch {
		case ok && (a.State != s.State || a.Note != s.Note):
			s.State, s.Note, s.Since, changed = a.State, a.Note, a.At, true
			if s.Since.IsZero() || s.Since.After(now) {
				s.Since = now.UTC()
			}
			s.Taken = s.Taken || s.State == Taken
		case !ok && s.State == Waiting:
			s.State, s.Note, s.Since, changed = Gone, "", now.UTC(), true
		}
		if s.State != Waiting && now.Sub(s.Since) > sentKept && (!s.Taken || !local(id)) {
			changed = true
			continue
		}
		out.Sent[id] = s
	}
	if len(out.Sent) == 0 {
		out.Sent = nil
	}
	return &out, changed
}

// Open reports whether a rule sent waits at the hub.
func (st *State) Open() bool {
	if st != nil {
		for _, s := range st.Sent {
			if s.State == Waiting {
				return true
			}
		}
	}
	return false
}

// Twins are the hub's rules that one of this machine's own files stands
// for, by the id each runs under: it took them from here, or they do the
// same. Both would count, so the hub's stands back while the own one is
// enforced. files are this machine's, loaded those of their rules that are.
func (st *State) Twins(src Source, files []engine.RuleFile, loaded func(id string) bool) map[string]string {
	if st.Identity != src.identity() || src.InboxURL() == "" {
		return nil
	}
	out := map[string]string{}
	for _, r := range st.Rules {
		if !src.Wants(r.Pack) || !loaded(r.ID) {
			continue
		}
		twin := st.Sent[r.ID].Taken
		if !twin {
			own, err := OwnRule(files, r.ID)
			twin = err == nil && SameRule(own, r.YAML)
		}
		if twin {
			out[src.ID(r.ID)] = r.ID
		}
	}
	return out
}
