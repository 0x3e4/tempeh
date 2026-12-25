package engine

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"slices"
	"strings"
	"sync/atomic"
	"time"
)

// Tri is a three-valued match result. Unknown means the rule depends on
// data that does not exist yet (the response status during the request
// phase); such rules are re-evaluated once the response is known.
type Tri int8

const (
	False Tri = iota
	True
	Unknown
)

// Phase says when a rule is evaluated.
type Phase int

const (
	PhaseRequest  Phase = iota // inline, before the request reaches upstream
	PhaseResponse              // after upstream answered; can only affect later requests
)

func (p Phase) String() string {
	if p == PhaseResponse {
		return "response"
	}
	return "request"
}

// Action is what a matching rule asks for.
type Action string

const (
	ActionAllow  Action = "allow"  // trusted: skip everything else
	ActionBlock  Action = "block"  // reject with 403
	ActionTarpit Action = "tarpit" // hold the connection, then reject
	// ActionChallenge asks the client to solve a proof of work in a browser;
	// a solved one counts for a while (see the edge's clearance cookie).
	ActionChallenge Action = "challenge"
	// ActionLabyrinth answers with generated pages that lead to more of them,
	// for crawlers that take what they were refused (see the edge's
	// labyrinth): it wins over a block by score, an explicit block wins over
	// it.
	ActionLabyrinth Action = "labyrinth"
	ActionScore     Action = "score" // add the rule's score to the risk score
)

// Mode controls whether a rule's action is applied.
type Mode string

const (
	ModeEnforce Mode = "enforce"
	ModeShadow  Mode = "shadow" // recorded as "would have", never applied
	ModeOff     Mode = "off"
)

// Meta describes a rule independent of where it came from.
type Meta struct {
	ID     string `json:"id"`
	Title  string `json:"title,omitempty"`
	Source string `json:"source"` // "policy" or "sigma"
	File   string `json:"file,omitempty"`
	// Origin is the source a rule was subscribed from (rule_sources).
	Origin string   `json:"origin,omitempty"`
	Level  string   `json:"level,omitempty"`
	Tags   []string `json:"tags,omitempty"`
	Action Action   `json:"action"`
	Score  int      `json:"score"`
	Mode   Mode     `json:"mode"`
	Phase  Phase    `json:"-"`
	Rate   string   `json:"rate,omitempty"` // "10 per 1m0s": it only matches past that
	// Report names what to report a client blocked by the rule as
	// (AbuseIPDB's categories, internal/report); ThirdParty: the rule reads
	// what others say of the client (lists, lookups), so a block
	// by it is never reported.
	Report     []string `json:"report,omitempty"`
	ThirdParty bool     `json:"third_party,omitempty"`
	// Def is what the rule matches by, as its source gives it (a policy's
	// when, phase and rate; a Sigma rule's detection): a rule edited has
	// another. RuleSet.Version hashes it with the action and the score.
	Def string `json:"-"`
}

// ErrCostLimit is a rule that went past its cost limit on a request. An
// enforced rule that decides counts it as a match whatever fail_open says
// (RuleSet.FailClosed).
var ErrCostLimit = errors.New("cost limit exceeded: the request is too large for this rule")

// closedOn reports whether a rule's error err counts as a match, for an
// enforced rule that decides.
func (s *RuleSet) closedOn(err error) bool {
	return s.FailClosed || errors.Is(err, ErrCostLimit)
}

// Rule is implemented by every rule source.
type Rule interface {
	Meta() *Meta
	Eval(req *Request, phase Phase) (Tri, error)
}

// Thresholds turn the accumulated risk score into an action.
type Thresholds struct {
	Challenge int `yaml:"challenge" json:"challenge"` // 0: no challenges by score
	Tarpit    int `yaml:"tarpit" json:"tarpit"`
	Block     int `yaml:"block" json:"block"`
}

// RuleSet is an immutable, compiled set of rules. Reloading builds a new set
// and swaps it in atomically, so requests never see a half-loaded state.
type RuleSet struct {
	Rules      []Rule
	Thresholds Thresholds
	// Hosts are thresholds.hosts, the closest first (SortHostRules): For
	// says which a request is decided by.
	Hosts []HostRule
	// FailClosed counts a rule that errors as matched, if it is enforced
	// and decides: a client could make a rule error on purpose (a header
	// it reads left out) to get past it. Without it, such a rule is
	// skipped (fail_open). A rule past its cost limit (ErrCostLimit)
	// counts as matched either way: the client sizes the request, and a
	// few kilobytes of padding would switch the rule off.
	FailClosed bool
	// Files are the policy files of this machine the rules were read from,
	// and FilesErr why some of theirs are not in the set: a rule hub shares
	// what runs here, not what a file says by now.
	Files    []RuleFile
	FilesErr error
	// StoodBack are the rules of a hub left out, by id, with the mode each
	// would run in: one of this machine's own, enforced, is the same one.
	StoodBack map[string]Mode
	// Counters per rule, shared by rule ID with the set this one replaced
	// (Engine.Swap): a reload keeps the counts, and requests still on the
	// old set count towards them too.
	hits     []*atomic.Uint64
	errs     []*atomic.Uint64
	excepted []*atomic.Uint64  // matches an exception took
	versions map[string]string // by rule ID, Version
	byID     map[string]int    // by rule ID, its first place in Rules
	// except are each rule's exceptions, by its index (SetExceptions).
	except map[int][]Exception
	// bodyValues: a rule in use, or an exception, reads body.sqli or
	// body.xss.
	bodyValues bool
}

// RuleFile is a policy file as it was loaded.
type RuleFile struct {
	Path  string
	Added bool // made at runtime, on the dashboard
	Text  string
}

// BodyValueReader is a rule or condition that can say whether it reads
// what the body's values look like (body.sqli, body.xss).
type BodyValueReader interface{ ReadsBodyValues() bool }

func readsBodyValues(x any) bool {
	r, ok := x.(BodyValueReader)
	return ok && r.ReadsBodyValues()
}

// ReadsBodyValues says whether the body's values have to be looked at for
// this set: nothing else needs them.
func (s *RuleSet) ReadsBodyValues() bool { return s.bodyValues }

// Cond is a condition on a request: an exception's.
type Cond interface {
	Holds(req *Request) (bool, error)
}

// Exception takes a rule's match where When holds (rule_exceptions): the
// operator knows the rule is wrong there. The match is kept, overruled,
// and counts nowhere, the rule's own rate included.
type Exception struct {
	When string `json:"when"`
	Note string `json:"note,omitempty"`
	// From: where it is kept, FromConfig or FromDashboard; By and Added
	// say who made one on the dashboard, and when.
	From  string    `json:"from,omitempty"`
	By    string    `json:"by,omitempty"`
	Added time.Time `json:"added,omitzero"`
	Cond  Cond      `json:"-"`
}

// Where an exception is kept: rule_exceptions in tempeh.yaml, or the
// table of those made on the dashboard where tempeh.yaml is not written.
const (
	FromConfig    = "tempeh.yaml"
	FromDashboard = "dashboard"
)

// name is how a match names the exception that took it.
func (e *Exception) name() string {
	if e.Note != "" {
		return e.Note
	}
	return e.When
}

// SetExceptions gives the rules their exceptions, by rule ID, before the
// set is used. An exception changes what the rule matches, so the rule's
// version changes with it.
func (s *RuleSet) SetExceptions(by map[string][]Exception) {
	s.except = map[int][]Exception{}
	for i, r := range s.Rules {
		m := r.Meta()
		ex := by[m.ID]
		if len(ex) == 0 {
			continue
		}
		s.except[i] = ex
		for j := range ex {
			s.bodyValues = s.bodyValues || m.Mode != ModeOff && readsBodyValues(ex[j].Cond)
		}
		whens := make([]string, len(ex))
		for j := range ex {
			whens[j] = ex[j].When
		}
		sum := sha256.Sum256([]byte(s.versions[m.ID] + "\x00" + strings.Join(whens, "\x00")))
		s.versions[m.ID] = hex.EncodeToString(sum[:8])
	}
}

// exception is the exception of rule i that holds for req, if any. One
// that fails to evaluate does not hold, and the rule keeps watching;
// except of an allow rule, whose trust a client must not get back by
// making its exception fail (a header left out, a body past the cost
// limit): there, failing is holding.
func (s *RuleSet) exception(i int, req *Request, d *Decision) *Exception {
	allow := s.Rules[i].Meta().Action == ActionAllow
	for j := range s.except[i] {
		e := &s.except[i][j]
		ok, err := e.Cond.Holds(req)
		if err != nil {
			if len(d.Errors) < maxErrors {
				d.Errors = append(d.Errors, s.Rules[i].Meta().ID+": exception: "+err.Error())
			}
			if allow {
				return e
			}
			continue
		}
		if ok {
			return e
		}
	}
	return nil
}

// countKey is what one of a rule's counters counts a request under
// (Request.CountOnce).
type countKey struct {
	set   *RuleSet
	i     int
	what  byte // 'h' a hit, 'e' an error, 'x' an exception
	phase Phase
}

// counts says whether rule i's counter what counts req: never a request the
// rule tester made up, and once for a request the rules judge again.
func (s *RuleSet) counts(req *Request, i int, what byte, p Phase) bool {
	return !req.DryRun && req.CountOnce(countKey{s, i, what, p})
}

// except1 records what rule i did where its exception ex held: a match,
// overruled and named after the exception, and no hit. One that waits for
// the response is deferred (deferred nil: in the response phase), and the
// exception is asked again then. An error is counted and shown, and no
// match: the operator said the rule is wrong here.
func (s *RuleSet) except1(i int, m *Meta, p Phase, res Tri, err error, ex *Exception, req *Request, d *Decision, matches *[]Match, deferred *[]int) {
	if err != nil {
		if s.counts(req, i, 'e', p) {
			s.errs[i].Add(1)
		}
		if len(d.Errors) < maxErrors {
			d.Errors = append(d.Errors, m.ID+": "+err.Error())
		}
		return
	}
	switch res {
	case Unknown:
		if deferred != nil {
			*deferred = append(*deferred, i)
		}
	case True:
		if s.counts(req, i, 'x', p) {
			s.excepted[i].Add(1)
		}
		mt := matchOf(m, p)
		mt.Overruled, mt.Exception = true, ex.name()
		*matches = append(*matches, mt)
	}
}

// Counter is a rule that counts what it judges, a rate or a correlation:
// its exceptions are asked first, so it judges an excepted request
// without counting it.
type Counter interface {
	Counts() bool
}

// eval evaluates rule i in phase, and an exception of its that holds. A
// rule that counts judges an excepted request without counting it; any
// other is evaluated first, and its exceptions asked only when it did not
// come out false: they cost nothing where the rule does not match.
func (s *RuleSet) eval(i int, req *Request, phase Phase, d *Decision) (Tri, error, *Exception) {
	r := s.Rules[i]
	if len(s.except[i]) == 0 {
		res, err := r.Eval(req, phase)
		return res, err, nil
	}
	if c, ok := r.(Counter); !ok || !c.Counts() {
		res, err := r.Eval(req, phase)
		if res == False && err == nil {
			return res, nil, nil
		}
		return res, err, s.exception(i, req, d)
	}
	ex := s.exception(i, req, d)
	if ex == nil {
		res, err := r.Eval(req, phase)
		return res, err, nil
	}
	was := req.Uncounted
	req.Uncounted = true
	res, err := r.Eval(req, phase)
	req.Uncounted = was
	return res, err, ex
}

// NewRuleSet wraps compiled rules.
func NewRuleSet(rules []Rule, th Thresholds) *RuleSet {
	s := &RuleSet{
		Rules:      rules,
		Thresholds: th,
		hits:       make([]*atomic.Uint64, len(rules)),
		errs:       make([]*atomic.Uint64, len(rules)),
		excepted:   make([]*atomic.Uint64, len(rules)),
	}
	for i := range rules {
		s.hits[i], s.errs[i], s.excepted[i] = new(atomic.Uint64), new(atomic.Uint64), new(atomic.Uint64)
	}
	s.versions = make(map[string]string, len(rules))
	s.byID = make(map[string]int, len(rules))
	for i, r := range rules {
		s.bodyValues = s.bodyValues || r.Meta().Mode != ModeOff && readsBodyValues(r)
		if m := r.Meta(); m.ID != "" {
			if _, seen := s.versions[m.ID]; !seen {
				s.byID[m.ID] = i
				sum := sha256.Sum256([]byte(fmt.Sprintf("%s\x00%s\x00%d\x00%d", m.Def, m.Action, m.Score, m.Phase)))
				s.versions[m.ID] = hex.EncodeToString(sum[:8])
			}
		}
	}
	return s
}

// Version is a hash of what the rule with id matches by and does: another
// when it is edited, the same when only its mode changes. ok is false for
// a rule the set does not hold.
func (s *RuleSet) Version(id string) (v string, ok bool) {
	v, ok = s.versions[id]
	return v, ok
}

// Retag gives matches the tags of their rules, by id. The tags are not
// written to the event log: a decision read back from it, or another
// worker's, carries none, and what sorts by them (the attacks) would
// take it for another kind.
func (s *RuleSet) Retag(ms []Match) {
	for i := range ms {
		if ms[i].Tags != nil {
			continue
		}
		if j, ok := s.byID[ms[i].Rule]; ok {
			ms[i].Tags = s.Rules[j].Meta().Tags
		}
	}
}

// inherit takes over old's counters for the rules with the same ID. A rule
// whose ID comes twice keeps one counter of its own per place: the first
// takes the old one.
func (s *RuleSet) inherit(old *RuleSet) {
	if old == nil {
		return
	}
	type counters struct{ hits, errs, excepted *atomic.Uint64 }
	prev := make(map[string]counters, len(old.Rules))
	for i, r := range old.Rules {
		if id := r.Meta().ID; id != "" {
			if _, seen := prev[id]; !seen {
				prev[id] = counters{old.hits[i], old.errs[i], old.excepted[i]}
			}
		}
	}
	for i, r := range s.Rules {
		id := r.Meta().ID
		if c, ok := prev[id]; ok {
			s.hits[i], s.errs[i], s.excepted[i] = c.hits, c.errs, c.excepted
			delete(prev, id)
		}
	}
}

// Match records one rule that fired.
type Match struct {
	Rule   string `json:"rule"`
	Title  string `json:"title,omitempty"`
	Source string `json:"source"`
	Mode   Mode   `json:"mode"`
	Action Action `json:"action"`
	Score  int    `json:"score,omitempty"`
	Phase  string `json:"phase"`
	// Overruled: this match did nothing. An enforced allow rule decided the
	// request (Decision.Trusted), or an exception of the rule's held
	// (Exception). It is kept to show it, and counts nowhere: no score, no
	// hit, no reputation.
	Overruled bool `json:"overruled,omitempty"`
	// Exception: the rule's exception (rule_exceptions) that held, by its
	// note or its condition. Its match is Overruled as well.
	Exception string `json:"exception,omitempty"`
	// What reporting needs of the rule, on a live decision only.
	Report     []string `json:"-"`
	Tags       []string `json:"-"`
	ThirdParty bool     `json:"-"`
	// Errored: the rule failed to evaluate and fail_open: false took that
	// for a match. Nothing an attack was shown to do: never reported.
	Errored bool `json:"-"`
}

// Decision is the outcome of evaluating a request, including a full trace of
// why. ShadowAction is what would have happened with shadow rules enforced.
type Decision struct {
	Action       Action   `json:"action"`
	Score        int      `json:"score"`
	Reason       string   `json:"reason"`
	ShadowAction Action   `json:"shadow_action"`
	ShadowScore  int      `json:"shadow_score"`
	Matches      []Match  `json:"matches,omitempty"`
	Errors       []string `json:"errors,omitempty"`
	// Trusted is the enforced allow rule that decided the request: what
	// the operator trusts skips everything else. The other rules that
	// matched are Overruled, after the response too.
	Trusted  string `json:"trusted,omitempty"`
	deferred []int
}

// What stops a request for no reason of its own: the waiting room, and
// everyone being challenged for a while (matches of the source "state").
const (
	RuleWaitingRoom = "waiting-room"
	RuleUnderAttack = "under-attack"
)

// ForEveryone says whether d stops a request as it does every visitor's: it
// waits in the waiting room, or everyone is challenged. Only one the rules
// let through comes to either, so it says nothing against the client.
func (d *Decision) ForEveryone() bool {
	return d.Action == ActionChallenge && slices.ContainsFunc(d.Matches, func(m Match) bool {
		return m.Source == "state" && (m.Rule == RuleWaitingRoom || m.Rule == RuleUnderAttack)
	})
}

// tally accumulates the effect of matches for one view (enforced or shadow).
type tally struct {
	score                                      int
	allow, block, labyrinth, tarpit, challenge string // id of the first rule asking for it
}

func (t *tally) add(m *Meta) {
	switch m.Action {
	case ActionAllow:
		if t.allow == "" {
			t.allow = m.ID
		}
	case ActionBlock:
		if t.block == "" {
			t.block = m.ID
		}
	case ActionLabyrinth:
		if t.labyrinth == "" {
			t.labyrinth = m.ID
		}
	case ActionTarpit:
		if t.tarpit == "" {
			t.tarpit = m.ID
		}
	case ActionChallenge:
		if t.challenge == "" {
			t.challenge = m.ID
		}
	default:
		t.score += m.Score
	}
}

func (t *tally) decide(th Thresholds) (Action, string) {
	switch {
	case t.allow != "":
		return ActionAllow, t.allow
	case t.block != "":
		return ActionBlock, t.block
	case t.labyrinth != "":
		return ActionLabyrinth, t.labyrinth
	case th.Block > 0 && t.score >= th.Block:
		return ActionBlock, fmt.Sprintf("score %d >= %d", t.score, th.Block)
	case t.tarpit != "":
		return ActionTarpit, t.tarpit
	case th.Tarpit > 0 && t.score >= th.Tarpit:
		return ActionTarpit, fmt.Sprintf("score %d >= %d", t.score, th.Tarpit)
	case t.challenge != "":
		return ActionChallenge, t.challenge
	case th.Challenge > 0 && t.score >= th.Challenge:
		return ActionChallenge, fmt.Sprintf("score %d >= %d", t.score, th.Challenge)
	}
	return ActionAllow, ""
}

// Decide is what matches decide under th, as a request's enforced rules
// do: for working out what a rule in shadow would have done enforced.
func Decide(matches []Match, th Thresholds) Action {
	var t tally
	for i := range matches {
		m := &matches[i]
		t.add(&Meta{ID: m.Rule, Action: m.Action, Score: m.Score})
	}
	a, _ := t.decide(th)
	return a
}

// GoodBelow is the score a request a visitor sends stays under: half the
// lowest threshold that acts. What tempeh learns from (internal/learn) and
// what it takes for a visitor (internal/rollout) score less.
func (th Thresholds) GoodBelow() int {
	low := th.Block
	for _, t := range []int{th.Challenge, th.Tarpit} {
		if t > 0 && t < low {
			low = t
		}
	}
	return max(low/2, 1)
}

// OnlyReputation reports whether d blocks for nothing but what the client
// earned before: no rule decided it, the reputation alone reaches the
// block threshold, and the request's own rules score below the lowest
// threshold (they would not have refused it at all). Held against the
// client again, such a block would keep its reputation up by itself,
// ordinary requests included.
func (d *Decision) OnlyReputation(th Thresholds) bool {
	if d.Action != ActionBlock || th.Block <= 0 || !strings.HasPrefix(d.Reason, "score ") {
		return false
	}
	lowest := th.Block
	for _, t := range []int{th.Challenge, th.Tarpit} {
		if t > 0 && t < lowest {
			lowest = t
		}
	}
	for _, m := range d.Matches {
		if m.Rule == "reputation" && m.Source == "state" {
			return m.Score >= th.Block && d.Score-m.Score < lowest
		}
	}
	return false
}

// RuleFakeGooglebot is the default policy that refuses a Googlebot whose
// address is not Google's.
const RuleFakeGooglebot = "googlebot-fake"

// OnlyRule reports whether d blocks for nothing but the policy id: no other
// enforced rule refuses the request, and what the rules score, without the
// client's reputation, stays below the block threshold.
func (d *Decision) OnlyRule(id string, th Thresholds) bool {
	if d.Action != ActionBlock || d.Reason != id {
		return false
	}
	score := d.Score
	for _, m := range d.Matches {
		switch {
		case m.Rule == "reputation" && m.Source == "state":
			score -= m.Score
		case m.Rule != id && m.Mode == ModeEnforce && !m.Overruled && m.Action != ActionScore && m.Action != ActionAllow:
			return false
		}
	}
	return th.Block <= 0 || score < th.Block
}

const maxErrors = 5

// Evaluate runs all request-phase rules against req.
func (s *RuleSet) Evaluate(req *Request) Decision {
	var d Decision
	var enforced, shadow tally
	th := s.For(req.Host) // thresholds.hosts: the host's own, else thresholds

	// A client's reputation counts up to the host's block: whatever it
	// earned elsewhere, it is refused here for no more than that.
	if p := int(math.Round(math.Min(req.Client.Penalty, float64(th.Block)))); p > 0 {
		// Reputation from earlier requests (e.g. response-phase matches).
		d.Matches = append(d.Matches, Match{Rule: "reputation", Source: "state",
			Mode: ModeEnforce, Action: ActionScore, Score: p, Phase: "request"})
		enforced.score += p
		shadow.score += p
	}

	// The enforced allow rules first: when one trusts the request, the
	// others judge it without counting it, in a rate or a Sigma
	// correlation, as they do for the rule tester.
	type result struct {
		res Tri
		err error
		ex  *Exception
	}
	var allows map[int]result
	for i, r := range s.Rules {
		if m := r.Meta(); m.Mode != ModeEnforce || m.Action != ActionAllow || m.Phase == PhaseResponse {
			continue
		}
		res, err, ex := s.eval(i, req, PhaseRequest, &d)
		if allows == nil {
			allows = map[int]result{}
		}
		allows[i] = result{res, err, ex}
		if res == True && err == nil && ex == nil {
			req.Uncounted = true
		}
	}

	var hit []int // the rules that matched, counted once it is known which count
	for i, r := range s.Rules {
		m := r.Meta()
		if m.Mode == ModeOff {
			continue
		}
		if m.Phase == PhaseResponse {
			d.deferred = append(d.deferred, i)
			continue
		}
		var res Tri
		var err error
		var ex *Exception
		if a, ok := allows[i]; ok {
			res, err, ex = a.res, a.err, a.ex
		} else {
			res, err, ex = s.eval(i, req, PhaseRequest, &d)
		}
		if ex != nil {
			s.except1(i, m, PhaseRequest, res, err, ex, req, &d, &d.Matches, &d.deferred)
			continue
		}
		if err != nil {
			if s.counts(req, i, 'e', PhaseRequest) {
				s.errs[i].Add(1)
			}
			if len(d.Errors) < maxErrors {
				d.Errors = append(d.Errors, m.ID+": "+err.Error())
			}
			// A shadow rule's counts in the shadow tally only: what
			// enforcing it would do.
			if !s.closedOn(err) || m.Action == ActionScore || m.Action == ActionAllow {
				continue
			}
			res = True
		}
		switch res {
		case Unknown:
			d.deferred = append(d.deferred, i)
		case True:
			hit = append(hit, i)
			mt := matchOf(m, PhaseRequest)
			mt.Errored = err != nil // an error taken for a match (a cost overrun, or fail_open: false)
			d.Matches = append(d.Matches, mt)
			shadow.add(m)
			if m.Mode == ModeEnforce {
				enforced.add(m)
			}
		}
	}

	if enforced.allow != "" {
		// The operator trusts this request: the rest did nothing, in the
		// shadow view too, and is no rule's hit.
		d.Trusted = enforced.allow
		enforced.score, shadow.score = 0, 0
		for i := range d.Matches {
			d.Matches[i].Overruled = d.Matches[i].Overruled || d.Matches[i].Action != ActionAllow
		}
	}
	for _, i := range hit {
		if (d.Trusted == "" || s.Rules[i].Meta().Action == ActionAllow) && s.counts(req, i, 'h', PhaseRequest) {
			s.hits[i].Add(1)
		}
	}

	d.Action, d.Reason = enforced.decide(th)
	d.Score = enforced.score
	d.ShadowAction, _ = shadow.decide(th)
	d.ShadowScore = shadow.score
	return d
}

// EvaluateResponse runs the rules that were deferred during the request
// phase, now that req.Status is set. It returns the new matches and the
// penalty to add to the client's reputation (enforced rules only): a
// response can no longer be blocked, but the client's next requests can.
func (s *RuleSet) EvaluateResponse(req *Request, d *Decision) ([]Match, float64) {
	var matches []Match
	var penalty float64
	th := s.For(req.Host)
	if d.Trusted != "" {
		req.Uncounted = true // as in the request phase
	}
	for _, i := range d.deferred {
		m := s.Rules[i].Meta()
		res, err, ex := s.eval(i, req, PhaseResponse, d)
		if ex != nil {
			s.except1(i, m, PhaseResponse, res, err, ex, req, d, &matches, nil)
			continue
		}
		if err != nil {
			if s.counts(req, i, 'e', PhaseResponse) {
				s.errs[i].Add(1)
			}
			if !s.closedOn(err) || m.Action == ActionScore || m.Action == ActionAllow {
				continue
			}
			res = True // as in the request phase
		}
		if res != True {
			continue
		}
		mt := matchOf(m, PhaseResponse)
		mt.Errored = err != nil
		mt.Overruled = d.Trusted != "" && m.Action != ActionAllow
		matches = append(matches, mt)
		if mt.Overruled {
			continue // the operator trusts the request: nothing held against its client
		}
		if s.counts(req, i, 'h', PhaseResponse) {
			s.hits[i].Add(1)
		}
		if m.Mode != ModeEnforce {
			continue
		}
		switch m.Action {
		case ActionBlock, ActionLabyrinth: // the answer is out: the next requests pay
			penalty += float64(th.Block)
		case ActionTarpit:
			penalty += float64(th.Tarpit)
		case ActionChallenge:
			penalty += float64(th.Challenge)
		case ActionScore:
			penalty += float64(m.Score)
		}
	}
	return matches, penalty
}

func matchOf(m *Meta, p Phase) Match {
	return Match{Rule: m.ID, Title: m.Title, Source: m.Source, Mode: m.Mode,
		Action: m.Action, Score: m.Score, Phase: p.String(), Report: m.Report, Tags: m.Tags, ThirdParty: m.ThirdParty}
}

// RuleStat is a rule's metadata plus counters, for the admin API.
type RuleStat struct {
	Meta
	Phase  string `json:"phase"`
	Hits   uint64 `json:"hits"`
	Errors uint64 `json:"errors"`
	// Excepted: the matches its exceptions took, on this worker.
	Excepted   uint64      `json:"excepted,omitempty"`
	Exceptions []Exception `json:"exceptions,omitempty"`
}

// Stats lists every rule with its hit and error counters.
func (s *RuleSet) Stats() []RuleStat {
	out := make([]RuleStat, len(s.Rules))
	for i, r := range s.Rules {
		m := r.Meta()
		out[i] = RuleStat{Meta: *m, Phase: m.Phase.String(), Hits: s.hits[i].Load(), Errors: s.errs[i].Load(),
			Excepted: s.excepted[i].Load(), Exceptions: s.except[i]}
	}
	return out
}

// Engine holds the active rule set.
type Engine struct {
	set atomic.Pointer[RuleSet]
}

// New returns an engine using rs.
func New(rs *RuleSet) *Engine {
	e := &Engine{}
	e.set.Store(rs)
	return e
}

// Rules returns the active rule set. Callers should use the same set for
// the request and the response phase of one request.
func (e *Engine) Rules() *RuleSet { return e.set.Load() }

// Swap atomically replaces the active rule set. The new set keeps the hit
// and error counts of the rules it shares IDs with. Swaps must not run
// concurrently (reloads hold a lock).
func (e *Engine) Swap(rs *RuleSet) {
	rs.inherit(e.set.Load())
	e.set.Store(rs)
}
