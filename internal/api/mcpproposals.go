package api

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/0x3e4/tempeh/internal/audit"
	"github.com/0x3e4/tempeh/internal/classify"
	"github.com/0x3e4/tempeh/internal/config"
	"github.com/0x3e4/tempeh/internal/engine"
	"github.com/0x3e4/tempeh/internal/notify"
	"github.com/0x3e4/tempeh/internal/policy"
	"github.com/0x3e4/tempeh/internal/report"
	"github.com/0x3e4/tempeh/internal/rulesource"
	"github.com/0x3e4/tempeh/internal/state"
	"gopkg.in/yaml.v3"
)

// Proposals (dashboard.mcp.propose): an MCP client with the scope
// tempeh:propose proposes a change, and tempeh makes it only when a person
// confirms it on the dashboard: the person who allowed the client, or with
// dashboard.mcp.four_eyes an admin other than them. It is made through the
// dashboard's own handler for that change, as the person who confirmed it,
// with their role and the page's checks (dashboard.actions, Origin); the
// audit record names the proposal, the client and whom it came from. A
// proposal that waits longer than 30 minutes, or whose target changed
// since, is never made.

// proposalKind is what tempeh knows of a kind of proposal.
type proposalKind struct {
	// role is what confirming it takes: what the same change takes on the
	// dashboard.
	role Role
	// now is the target's value now (what Base is compared with); false
	// when there is no such target.
	now func(a *API, rules ruleIndex, target string) (string, bool)
	// valid checks a proposed value for its target; the error is told the
	// client.
	valid func(a *API, target, value string) error
	// fresh says why a change may not be proposed while its target is base
	// ("" when it may).
	fresh func(base, value string) string
	// title is the proposal in a line, for the notification.
	title func(target, value string) string
	// name is how a value reads in a message (nil: as it is).
	name func(value string) string
	// apply makes the change through the dashboard's own handler.
	apply func(a *API, w http.ResponseWriter, r *http.Request, p state.MCPProposal)
}

var proposalKinds = map[string]proposalKind{
	"rule_mode": {
		role: RoleOperator,
		now: func(_ *API, rules ruleIndex, id string) (string, bool) {
			st, ok := rules[id]
			return string(st.Mode), ok
		},
		valid: func(_ *API, id, v string) error {
			if rulesource.IsNext(id) {
				return errors.New("this is the new version of a subscribed rule, which waits: a person takes it on the dashboard")
			}
			if v == string(engine.ModeEnforce) || v == string(engine.ModeShadow) || v == string(engine.ModeOff) {
				return nil
			}
			return errors.New("not a value this proposal may have")
		},
		fresh: func(base, v string) string {
			if base == v {
				return "it is " + base + " already"
			}
			return ""
		},
		title: func(id, v string) string { return "rule " + id + " to " + v },
		apply: func(a *API, w http.ResponseWriter, r *http.Request, p state.MCPProposal) {
			// Once more, just before: what changed since the check is not
			// overwritten. A change on another host this worker has not
			// loaded yet is out of its sight (it takes them up within
			// moments).
			if st, ok := a.findRule(p.Target); !ok || string(st.Mode) != p.Base {
				writeErr(w, http.StatusConflict, "the rule changed since it was proposed")
				return
			}
			body, _ := json.Marshal(ModeRequest{Mode: p.Value})
			req := r.Clone(r.Context()) // the same audit record
			req.Body, req.ContentLength = io.NopCloser(bytes.NewReader(body)), int64(len(body))
			req.SetPathValue("id", p.Target)
			a.setRuleMode(w, req)
		},
	},
	"new_rule": {
		role: RoleAdmin, // as adding a rule on the dashboard
		now:  newRuleNow,
		valid: func(a *API, id, src string) error {
			_, err := a.proposedRule(id, src)
			return err
		},
		fresh: func(base, _ string) string {
			if base != ruleNew {
				return "a rule with this id is there already: a proposal adds a new rule only"
			}
			return ""
		},
		title: func(id, _ string) string { return "new rule " + id + " in shadow" },
		apply: func(a *API, w http.ResponseWriter, r *http.Request, p state.MCPProposal) {
			// One at a time here: two proposals of the same id, confirmed
			// at once, would each find it free.
			newRuleMu.Lock()
			defer newRuleMu.Unlock()
			if _, err := a.proposedRule(p.Target, p.Value); err != nil {
				writeErr(w, http.StatusUnprocessableEntity, err.Error())
				return
			}
			if now, _ := newRuleNow(a, a.ruleIndex(), p.Target); now != p.Base {
				writeErr(w, http.StatusConflict, "a rule with this id came since it was proposed")
				return
			}
			if a.PolicyStore != nil { // added on another host, not taken up here yet
				shared, _, err := a.PolicyStore.Load()
				if err != nil {
					failed(w, err)
					return
				}
				if _, ok := shared[p.Target]; ok {
					writeErr(w, http.StatusConflict, "a rule with this id came since it was proposed")
					return
				}
			}
			dir, ok := a.policyDir(w)
			if !ok {
				return
			}
			a.storePolicy(w, r.Clone(r.Context()), dir, p.Value, string(engine.ModeShadow))
		},
	},
	"bot_action": {
		role: RoleAdmin, // as on the dashboard's bots page
		now:  botActionNow,
		valid: func(_ *API, cat, v string) error {
			if !slices.Contains(classify.BotCategories, cat) {
				return errors.New("category must be one of " + strings.Join(classify.BotCategories, ", "))
			}
			// Never allow or verified: both let bots past the rules.
			if v != state.BotChallenge && v != state.BotBlock {
				return errors.New("a proposal challenges or blocks a category, nothing else")
			}
			return nil
		},
		fresh: func(base, v string) string {
			switch {
			case base == v:
				return "it is " + v + " already"
			case v == state.BotChallenge && (base == state.BotBlock || base == state.BotVerified):
				// Unverified bots would be challenged where they are blocked.
				return "it is " + base + ": challenge would let more through; a proposal only makes a category stricter"
			}
			return ""
		},
		title: func(cat, v string) string { return "bots " + cat + " to " + v },
		name: func(v string) string {
			if v == "" {
				return "rules decide"
			}
			return v
		},
		apply: func(a *API, w http.ResponseWriter, r *http.Request, p state.MCPProposal) {
			// One at a time here, with what the other workers set taken up
			// first: two proposals for a category, confirmed at once,
			// would each find it as it was.
			botActionMu.Lock()
			defer botActionMu.Unlock()
			if b := a.Edge.Bots; b != nil {
				if err := b.Refresh(); err != nil {
					failed(w, err)
					return
				}
			}
			if now, _ := botActionNow(a, nil, p.Target); now != p.Base {
				writeErr(w, http.StatusConflict, "the category's setting changed since it was proposed")
				return
			}
			body, _ := json.Marshal(BotRuleRequest{Action: p.Value})
			req := r.Clone(r.Context())
			req.Body, req.ContentLength = io.NopCloser(bytes.NewReader(body)), int64(len(body))
			req.SetPathValue("category", p.Target)
			a.setBotRule(w, req)
		},
	},
	"thresholds": {
		role: RoleAdmin, // as on the dashboard's thresholds page
		now:  thresholdsNow,
		valid: func(a *API, target, v string) error {
			if _, ok := thresholdsNow(a, nil, target); !ok {
				return errors.New("thresholds for every host, or a host name, an address or *.domain")
			}
			th, ok := parseThresholds(v)
			if !ok {
				return errors.New("thresholds as: challenge N, tarpit N, block N")
			}
			if err := checkThresholds(th); err != nil {
				return err
			}
			cfg := a.Config()
			return stricterThresholds(th, thresholdsDeciding(cfg, target), cfg.Tarpit.Then == "block")
		},
		fresh: func(base, v string) string {
			if base == v {
				return "it is " + v + " already"
			}
			return ""
		},
		title: func(target, v string) string { return target + " to " + v },
		apply: func(a *API, w http.ResponseWriter, r *http.Request, p state.MCPProposal) {
			thresholdsMu.Lock()
			defer thresholdsMu.Unlock()
			if now, _ := thresholdsNow(a, nil, p.Target); now != p.Base {
				writeErr(w, http.StatusConflict, "the thresholds changed since they were proposed")
				return
			}
			th, _ := parseThresholds(p.Value) // valid, checked before
			// What decides those hosts may have gone lower meanwhile (every
			// host's, or a *.domain's): still stricter than that?
			cfg := a.Config()
			if err := stricterThresholds(th, thresholdsDeciding(cfg, p.Target), cfg.Tarpit.Then == "block"); err != nil {
				writeErr(w, http.StatusConflict, err.Error())
				return
			}
			var host string // "": every host's
			if h, ok := strings.CutPrefix(p.Target, thTargetHost); ok {
				host = h
			}
			// Under the lock still: setThresholds would take it again.
			a.putThresholds(w, r.Clone(r.Context()), ThresholdsRequest{Host: host, Thresholds: th})
		},
	},
	"room_event": {
		role: RoleAdmin, // as on the waiting rooms page
		now:  roomEventNow,
		valid: func(a *API, name, v string) error {
			_, err := a.proposedRoomEvent(name, v)
			return err
		},
		fresh: func(base, _ string) string {
			if base != ruleNew {
				return "an event of that name is there already: a proposal adds a new one only"
			}
			return ""
		},
		title: roomEventTitle,
		apply: func(a *API, w http.ResponseWriter, r *http.Request, p state.MCPProposal) {
			roomEventMu.Lock()
			defer roomEventMu.Unlock()
			if now, _ := roomEventNow(a, nil, p.Target); now != p.Base {
				writeErr(w, http.StatusConflict, "an event of that name came since it was proposed")
				return
			}
			// The room's numbers now, and the other events of the host.
			e, err := a.proposedRoomEvent(p.Target, p.Value)
			if err != nil {
				writeErr(w, http.StatusConflict, err.Error())
				return
			}
			a.addRoomEvent(w, r, e)
		},
	},
	"ban": {
		role: RoleOperator, // as banning on the dashboard
		now:  banNow,
		valid: func(a *API, target, v string) error {
			_, _, _, err := a.proposedBan(target, v)
			return err
		},
		fresh: func(base, _ string) string {
			if base != ruleNew {
				return "it is banned already: change that ban on the dashboard"
			}
			return ""
		},
		title: banTitle,
		apply: func(a *API, w http.ResponseWriter, r *http.Request, p state.MCPProposal) { a.applyBan(w, r, p) },
	},
}

var botActionMu sync.Mutex

// botActionNow is what a category of bots gets now: its setting, "" when
// the rules decide.
func botActionNow(a *API, _ ruleIndex, cat string) (string, bool) {
	if !slices.Contains(classify.BotCategories, cat) {
		return "", false
	}
	r, _ := a.Edge.BotRule(cat)
	return r.Action, true
}

// A proposal of thresholds is for thTargetAll, every host, or
// thTargetHost and a pattern of thresholds.hosts. Its values read as
// thresholdsText writes them; thNone is the Base of a host without an
// entry of its own.
const (
	thTargetAll  = "thresholds"
	thTargetHost = "thresholds.hosts."
	thNone       = "none of its own"
)

var thresholdsMu sync.Mutex

func thresholdsNow(a *API, _ ruleIndex, target string) (string, bool) {
	cfg := a.Config()
	if target == thTargetAll {
		return thresholdsText(cfg.Thresholds.Thresholds), true
	}
	p, ok := strings.CutPrefix(target, thTargetHost)
	if q, valid := config.HostPattern(p); !ok || !valid || q != p {
		return "", false
	}
	for _, h := range cfg.ThresholdHosts() {
		if h.Pattern == p {
			return thresholdsText(h.Over(cfg.Thresholds.Thresholds)), true
		}
	}
	return thNone, true
}

// thresholdsDeciding are the thresholds target's hosts are decided by now:
// its own entry, else the closest entry over it, else thresholds. (A host
// under a *.domain with an entry of its own keeps it either way.)
func thresholdsDeciding(cfg *config.Config, target string) engine.Thresholds {
	all := cfg.Thresholds.Thresholds
	p, ok := strings.CutPrefix(target, thTargetHost)
	if !ok {
		return all
	}
	name := strings.TrimPrefix(p, "*.")
	for _, h := range cfg.ThresholdHosts() { // the closest first
		rest, wild := strings.CutPrefix(h.Pattern, "*.")
		if h.Pattern == p || wild && strings.HasSuffix(name, "."+rest) {
			return h.Over(all)
		}
	}
	return all
}

func parseThresholds(v string) (engine.Thresholds, bool) {
	var th engine.Thresholds
	if _, err := fmt.Sscanf(v, "challenge %d, tarpit %d, block %d", &th.Challenge, &th.Tarpit, &th.Block); err != nil || thresholdsText(th) != v {
		return th, false
	}
	return th, true
}

// stricterThresholds: a proposal only acts earlier, never later, and
// changes something. No threshold goes up, and none that acts is turned
// off (0); one that is off may be turned on. The tarpit's only where a
// tarpitted request is blocked after the wait (tarpit.then: block): with
// forward it goes on to the upstream, and a request challenged before
// would get through, slowly, where it was stopped.
func stricterThresholds(th, now engine.Thresholds, tarpitBlocks bool) error {
	later := func(to, from int) bool { return from > 0 && (to == 0 || to > from) }
	switch {
	case th == now:
		return fmt.Errorf("those hosts are decided by %s already", thresholdsText(now))
	case !tarpitBlocks && th.Tarpit != now.Tarpit:
		return fmt.Errorf("tarpit stays %d: with tarpit.then forward, a tarpitted request goes on after the wait, where a challenge stops it", now.Tarpit)
	case later(th.Block, now.Block):
		return fmt.Errorf("block %d now: a proposal only lowers thresholds", now.Block)
	case later(th.Tarpit, now.Tarpit):
		return fmt.Errorf("tarpit %d now: a proposal only lowers thresholds, and never turns one off", now.Tarpit)
	case later(th.Challenge, now.Challenge):
		return fmt.Errorf("challenge %d now: a proposal only lowers thresholds, and never turns one off", now.Challenge)
	}
	return nil
}

// ruleNew is the Base of a new rule's proposal: no rule has its id.
const ruleNew = "new"

var newRuleMu sync.Mutex

// newRuleNow says whether a rule has the id: loaded, or a file of the
// rules added on the dashboard (one that does not load is still there).
func newRuleNow(a *API, rules ruleIndex, id string) (string, bool) {
	if _, ok := rules[id]; ok {
		return "exists", true
	}
	if dir := a.Config().CustomPolicies(); dir != "" && ruleID.MatchString(id) && fileThere(filepath.Join(dir, id+".yml")) {
		return "exists", true
	}
	return ruleNew, true
}

// maxProposedRule bounds a proposed rule's YAML.
const maxProposedRule = 8 << 10

// proposedRule checks a new rule an MCP client proposes, as YAML of one
// rule: it parses and compiles as on the dashboard, has the id proposed,
// starts in shadow, and never lets anything through: no allow, no score
// below zero, and no reports to AbuseIPDB. Whoever turns it to enforce
// later decides that on its own.
func (a *API) proposedRule(id, src string) (policy.Spec, error) {
	if a.Config().CustomPolicies() == "" {
		return policy.Spec{}, errors.New("rules can't be added here: policies_dir (or state.bans_file) is not set")
	}
	if len(src) > maxProposedRule {
		return policy.Spec{}, fmt.Errorf("the rule is longer than %d bytes", maxProposedRule)
	}
	if wrappedRule(src) {
		return policy.Spec{}, errors.New("one rule, without rules: around it")
	}
	if strings.ContainsAny(src, "\r\u0085  ") {
		// Line breaks to YAML that wrapRule does not indent: what is
		// stored would read otherwise than what was checked.
		return policy.Spec{}, errors.New(`the rule has a line break other than \n as it is (\r, U+0085, U+2028 or U+2029): ` +
			`in a CEL string write it as an escape, such as "\u2028"`)
	}
	spec, err := policySpec(src)
	switch {
	case err != nil:
		return spec, errors.New("invalid rule: " + err.Error())
	case !ruleID.MatchString(id):
		return spec, errors.New("the rule needs an id of letters, digits, '.', '_' or '-'")
	case spec.ID != id:
		return spec, errors.New("the rule's id is not the one proposed")
	case spec.Mode != string(engine.ModeShadow):
		return spec, errors.New("a proposed rule starts in shadow")
	case spec.Action == string(engine.ActionAllow):
		return spec, errors.New("a proposed rule never allows")
	case spec.Score < 0:
		return spec, errors.New("a proposed rule never lowers a score")
	case len(spec.Report) > 0:
		return spec, errors.New("a proposed rule reports no one to AbuseIPDB")
	}
	// What is stored is the rule wrapped in rules:, and that must read
	// as what was checked, to the last field.
	var stored policy.File
	dec := yaml.NewDecoder(strings.NewReader(wrapRule(src)))
	dec.KnownFields(true)
	if err := dec.Decode(&stored); err != nil || len(stored.Rules) != 1 || !reflect.DeepEqual(stored.Rules[0], spec) {
		return spec, errors.New("the rule reads otherwise once stored")
	}
	if _, err := policy.Compile(spec, ""); err != nil {
		return spec, errors.New("invalid rule: " + err.Error())
	}
	// reports.abuseipdb.rules reports by id, pattern or tag as well:
	// whether reporting is on now or not, it may be later.
	for k, c := range a.Config().Reports.AbuseIPDB.RuleCategories() {
		if len(c) > 0 && report.Fits(k, id, spec.Tags) {
			return spec, fmt.Errorf("reports.abuseipdb.rules reports what it blocks (%s): pick another id or tags", clip(k, 64))
		}
	}
	return spec, nil
}

// ruleIndex is the loaded rules by id, read once for a whole list.
type ruleIndex map[string]engine.RuleStat

func (a *API) ruleIndex() ruleIndex {
	stats := a.Edge.Engine.Rules().Stats()
	out := make(ruleIndex, len(stats))
	for _, st := range stats {
		out[st.ID] = st
	}
	return out
}

// mayPropose reports whether grant g may propose now: the scope,
// dashboard.mcp.propose, and its person an operator as dashboard.roles
// reads them today. The scope to act has no part in it.
func (a *API) mayPropose(g state.MCPGrant) bool {
	d := &a.Config().Dashboard
	return hasScope(g.Scope, scopePropose) && d.MCP.Propose && roleFor(d.Roles, g.Auth, grantNames(g)) >= RoleOperator
}

// proposedBy is the grant a proposal came from, as far as ownedBy asks.
func proposedBy(p state.MCPProposal) state.MCPGrant {
	return state.MCPGrant{User: p.User, Owner: p.Owner}
}

// MCPProposalRule is what a proposal to change a rule's mode changes, as
// tempeh has it now. Title comes from the rule's file: from a shared rule
// set, someone else wrote it.
type MCPProposalRule struct {
	Title  string `json:"title,omitempty"`
	Action string `json:"action"`
	Mode   string `json:"mode"`
	Level  string `json:"level,omitempty"`
	Hits   uint64 `json:"hits"` // since the rules were loaded, on this worker
}

// MCPProposalView is a proposal as GET /api/mcp/proposals lists it.
type MCPProposalView struct {
	ID     string `json:"id"`
	Kind   string `json:"kind"`
	Target string `json:"target"`
	Value  string `json:"value"`
	Base   string `json:"base"`
	// Reason is what the client gave as its reason: its own text.
	Reason    string           `json:"reason,omitempty"`
	User      string           `json:"user"`
	Client    string           `json:"client"`
	State     string           `json:"state"`
	Created   time.Time        `json:"created"`
	Expires   time.Time        `json:"expires"`
	Decided   time.Time        `json:"decided,omitzero"`
	DecidedBy string           `json:"decided_by,omitempty"`
	Note      string           `json:"note,omitempty"`
	Rule      *MCPProposalRule `json:"rule,omitempty"`
	// Deciding: for thresholds, those the target's hosts are decided by
	// now (for a host without its own, every host's or a *.domain's).
	Deciding string `json:"deciding,omitempty"`
	// Why says why the one asking may not confirm it now ("" when they
	// may); CanReject whether they may reject it.
	Why        string `json:"why,omitempty"`
	CanConfirm bool   `json:"can_confirm"`
	CanReject  bool   `json:"can_reject"`
}

// MCPProposals is what GET /api/mcp/proposals and /v1/mcp/proposals
// answer.
type MCPProposals struct {
	Enabled   bool              `json:"enabled"`
	Propose   bool              `json:"propose"`
	FourEyes  bool              `json:"four_eyes"`
	Proposals []MCPProposalView `json:"proposals"`
}

// confirmRefused says why p may not confirm proposal pr now, "" when they
// may. The page's own checks (dashboard.actions, Origin) are the
// handler's.
func (a *API) confirmRefused(pr state.MCPProposal, p who, rules ruleIndex) string {
	m := a.mcpConf()
	k, ok := proposalKinds[pr.Kind]
	switch {
	case !ok:
		return "tempeh does not know this kind of proposal"
	case !pr.Open(time.Now()):
		return "it is no longer open"
	case pr.Kind == "room_event" && !roomsOffered(a):
		return roomsOffWhy // refused before it is taken: on again, it can still be confirmed
	case !m.Propose:
		return "dashboard.mcp.propose is off"
	case !a.Config().Dashboard.Actions:
		return "changes through the dashboard are off (dashboard.actions)"
	}
	// The client's standing as it is now: what it could no longer propose
	// is not made either.
	g, alive := a.MCP.Grant(pr.Grant)
	switch {
	case !alive:
		return "the client that proposed it was taken back"
	case !a.mayPropose(g):
		return "the client may no longer propose: its scope, or the role of whoever allowed it, changed"
	case !a.grantClientAllowed(g):
		return "dashboard.mcp.clients no longer lets the client in"
	}
	if m.FourEyes {
		if pr.Owner == "" {
			// Allowed before tempeh kept whom a grant belongs to stably:
			// a name alone cannot tell two people apart for certain.
			return "with dashboard.mcp.four_eyes, the client must be allowed again first"
		}
		if p.role < RoleAdmin {
			return "with dashboard.mcp.four_eyes, an admin confirms proposals"
		}
		if ownedBy(proposedBy(pr), p) {
			return "with dashboard.mcp.four_eyes, another admin confirms what your own client proposed"
		}
	} else {
		if !ownedBy(proposedBy(pr), p) {
			return "only " + pr.User + ", who allowed the client, confirms it"
		}
		if p.role < k.role {
			return fmt.Sprintf("this takes the %s role", k.role)
		}
	}
	now, ok := k.now(a, rules, pr.Target)
	if !ok {
		return "tempeh no longer has " + pr.Target
	}
	if now != pr.Base {
		name := k.name
		if name == nil {
			name = func(v string) string { return v }
		}
		return fmt.Sprintf("it changed since it was proposed (%s then, %s now)", name(pr.Base), name(now))
	}
	return ""
}

func (a *API) proposalView(pr state.MCPProposal, p who, rules ruleIndex) MCPProposalView {
	v := MCPProposalView{ID: pr.ID, Kind: pr.Kind, Target: pr.Target, Value: pr.Value, Base: pr.Base, Reason: pr.Reason,
		User: pr.User, Client: pr.Client, State: pr.State, Created: pr.Created, Expires: pr.Expires,
		Decided: pr.Decided, DecidedBy: pr.DecidedBy, Note: pr.Note}
	if pr.Kind == "rule_mode" {
		if st, ok := rules[pr.Target]; ok {
			v.Rule = &MCPProposalRule{Title: st.Title, Action: string(st.Action), Mode: string(st.Mode), Level: st.Level, Hits: st.Hits}
		}
	}
	if pr.Kind == "thresholds" {
		if _, ok := thresholdsNow(a, nil, pr.Target); ok {
			v.Deciding = thresholdsText(thresholdsDeciding(a.Config(), pr.Target))
		}
	}
	if pr.Open(time.Now()) {
		v.Why = a.confirmRefused(pr, p, rules)
		v.CanConfirm = v.Why == ""
		v.CanReject = p.role >= RoleAdmin || ownedBy(proposedBy(pr), p)
	}
	return v
}

// listProposals: an admin sees every proposal, everyone else those of
// their own clients.
func (a *API) listProposals(w http.ResponseWriter, r *http.Request) {
	p := whoFrom(r)
	if !strings.HasPrefix(r.URL.Path, "/api/") { // the admin API: its token's role decides (withRole)
		p = who{user: callerName(r), role: RoleAdmin}
	}
	m := a.mcpConf()
	out := MCPProposals{Enabled: m.Enabled() && a.MCP != nil, Propose: m.Propose, FourEyes: m.FourEyes, Proposals: []MCPProposalView{}}
	if out.Enabled {
		rules := a.ruleIndex()
		for _, pr := range a.MCP.Proposals() {
			if p.role >= RoleAdmin || ownedBy(proposedBy(pr), p) {
				out.Proposals = append(out.Proposals, a.proposalView(pr, p, rules))
			}
		}
	}
	writeJSON(w, http.StatusOK, out)
}

// callerName is the admin API token a request came with, for the record
// of who decided.
func callerName(r *http.Request) string {
	if c, ok := r.Context().Value(callerKey{}).(caller); ok {
		return "token:" + c.name
	}
	return "token"
}

func (a *API) noteProposal(r *http.Request, pr state.MCPProposal) {
	note(r, "kind", pr.Kind, "target", pr.Target, "value", clip(strings.ReplaceAll(pr.Value, "\n", "; "), 1024), // a new rule whole is in its file
		"proposed_by", pr.User, "client", pr.Client, "mcp_grant", pr.Grant)
}

// confirmProposal confirms a proposal and makes the change, as the person
// confirming. Only on the dashboard, behind its checks (dashboardAction):
// a person decides there, with the change in front of them.
func (a *API) confirmProposal(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	note(r, "proposal", id)
	if a.MCP == nil {
		writeErr(w, http.StatusNotFound, "no such proposal")
		return
	}
	p := whoFrom(r)
	pr, ok := a.MCP.Proposal(id)
	if !ok || p.role < RoleAdmin && !ownedBy(proposedBy(pr), p) {
		writeErr(w, http.StatusNotFound, "no such proposal")
		return
	}
	a.noteProposal(r, pr)
	rules := a.ruleIndex()
	if why := a.confirmRefused(pr, p, rules); why != "" {
		writeErr(w, http.StatusConflict, why)
		return
	}
	// What it holds is checked as when it was proposed: the table is
	// shared, and an older tempeh may have taken what this one does not.
	if err := proposalKinds[pr.Kind].valid(a, pr.Target, pr.Value); err != nil {
		writeErr(w, http.StatusConflict, "tempeh does not make this proposal: "+err.Error())
		return
	}
	// Taken out of waiting once, whatever worker and host: then made.
	took, err := a.MCP.Decide(id, p.user, true, "", func(e state.MCPProposal) error {
		if why := a.confirmRefused(e, p, rules); why != "" {
			return errors.New(why)
		}
		return nil
	})
	if err != nil {
		if errors.Is(err, state.ErrProposalGone) {
			writeErr(w, http.StatusConflict, err.Error())
		} else {
			failed(w, err)
		}
		return
	}
	mw := &memWriter{h: http.Header{}}
	proposalKinds[took.Kind].apply(a, mw, r, took)
	made, why := mw.code < 300, ""
	if !made {
		var e struct {
			Error string `json:"error"`
		}
		_ = json.Unmarshal(mw.buf.Bytes(), &e)
		why = clip(cmpOr(e.Error, fmt.Sprintf("tempeh answered %d", mw.code)), 300)
		if mw.code >= 500 {
			// Saved, then the reload failed, say: it may be in effect.
			why = "it may have been made, look: " + why
		}
	}
	note(r, "made", made)
	fin, err := a.MCP.Finish(id, made, why)
	if err != nil {
		note(r, "finish_error", err.Error()) // the proposal shows as failed after two minutes
		fin = took
	}
	if !made {
		writeErr(w, http.StatusConflict, "confirmed, but not made: "+why)
		return
	}
	writeJSON(w, http.StatusOK, a.proposalView(fin, p, a.ruleIndex()))
}

// rejectProposal: the person whose client proposed it, or an admin. On
// the dashboard, like taking a grant back, it takes no dashboard.actions
// (refusing a change is always safe) but a request from its pages.
func (a *API) rejectProposal(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	note(r, "proposal", id)
	dash := strings.HasPrefix(r.URL.Path, "/api/")
	p := whoFrom(r)
	if dash {
		note(r, "user", p.user, "role", p.role.String())
		if !actionAsked(r) || !sameOrigin(r, a.Config().Dashboard.Hosts) {
			writeErr(w, http.StatusForbidden, "not from a page of this dashboard")
			return
		}
	} else {
		p = who{user: callerName(r), role: RoleAdmin}
	}
	if a.MCP == nil {
		writeErr(w, http.StatusNotFound, "no such proposal")
		return
	}
	pr, ok := a.MCP.Proposal(id)
	if !ok || p.role < RoleAdmin && !ownedBy(proposedBy(pr), p) {
		writeErr(w, http.StatusNotFound, "no such proposal")
		return
	}
	a.noteProposal(r, pr)
	took, err := a.MCP.Decide(id, p.user, false, "", nil)
	if err != nil {
		if errors.Is(err, state.ErrProposalGone) {
			writeErr(w, http.StatusConflict, err.Error())
		} else {
			failed(w, err)
		}
		return
	}
	writeJSON(w, http.StatusOK, a.proposalView(took, p, a.ruleIndex()))
}

// ProposalRequest is what the tools that propose send, in process.
type ProposalRequest struct {
	Kind   string `json:"kind"`
	Target string `json:"target"`
	Value  string `json:"value"`
	Reason string `json:"reason"`
}

// addProposal keeps what an MCP client proposes (in process only: the
// tools that propose call it, behind the grant's own checks).
func (a *API) addProposal(w http.ResponseWriter, r *http.Request, g state.MCPGrant) {
	var req ProposalRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 6*maxProposedRule+4<<10)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	reason, _ := clean(clip(req.Reason, 200)).(string)
	note(r, "kind", req.Kind, "target", clip(req.Target, 128), "value", clip(req.Value, 32), "reason", reason)
	k, ok := proposalKinds[req.Kind]
	if !ok {
		writeErr(w, http.StatusBadRequest, "tempeh does not take this kind of proposal")
		return
	}
	m := a.mcpConf()
	if m.FourEyes && g.Owner == "" {
		writeErr(w, http.StatusForbidden, "with dashboard.mcp.four_eyes, the person allows this client again before it proposes")
		return
	}
	if !m.FourEyes && roleFor(a.Config().Dashboard.Roles, g.Auth, grantNames(g)) < k.role {
		// Only they confirm it, and they could not.
		writeErr(w, http.StatusForbidden, fmt.Sprintf("this takes the %s role, which %s does not have", k.role, g.User))
		return
	}
	// After who may: checking a rule compiles it.
	if err := k.valid(a, req.Target, req.Value); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	base, ok := k.now(a, a.ruleIndex(), req.Target)
	if !ok {
		writeErr(w, http.StatusNotFound, "tempeh has no "+clip(req.Target, 128))
		return
	}
	if why := k.fresh(base, req.Value); why != "" {
		writeErr(w, http.StatusConflict, why)
		return
	}
	pr, existed, err := a.MCP.Propose(state.MCPProposal{Grant: g.ID, User: g.User, Owner: g.Owner, Client: clientLabel(g),
		Kind: req.Kind, Target: req.Target, Value: req.Value, Base: base, Reason: reason})
	if errors.Is(err, state.ErrProposalLimit) || errors.Is(err, state.ErrProposalsFull) {
		writeErr(w, http.StatusTooManyRequests, err.Error())
		return
	}
	if err != nil {
		failed(w, err)
		return
	}
	note(r, "proposal", pr.ID, "existed", existed)
	link := m.DashboardURL + "?page=settings&sec=mcp"
	whom := "the person who allowed this client (" + g.User + ")"
	if m.FourEyes {
		whom = "an admin other than " + g.User
	}
	if !existed && a.Edge != nil && a.Edge.Notifier.Enabled(notify.MCP) {
		a.Edge.Notifier.Notify(notify.Event{Kind: notify.MCP, Severity: notify.Info,
			Title: "MCP proposal: " + notify.Untrusted(k.title(req.Target, req.Value), 120),
			Lines: []string{"from " + notify.Untrusted(clientLabel(g), 80) + " for " + notify.Untrusted(g.User, 80),
				"confirm or reject by " + pr.Expires.UTC().Format("15:04 UTC") + ": " + link}})
	}
	writeJSON(w, http.StatusOK, map[string]any{"proposal": pr.ID, "state": pr.State, "expires": pr.Expires,
		"already_proposed": existed, "confirm_at": link,
		"next": "Nothing changed yet: " + whom + " confirms or rejects it on the dashboard, by " + pr.Expires.UTC().Format(time.RFC3339) + ". tempeh_proposals tells what became of it."})
}

// proposeRuleModeTool proposes a rule's mode.
func proposeRuleModeTool(a *API, c *toolCall) (any, error) {
	return a.asGrant(c, http.MethodPost, "/api/mcp/proposals", ProposalRequest{Kind: "rule_mode", Target: c.str("rule"), Value: c.str("mode"), Reason: c.str("reason")})
}

// newRuleYAML is a proposed rule as tempeh writes it: in this order,
// without what is not set.
type newRuleYAML struct {
	ID          string       `yaml:"id"`
	Title       string       `yaml:"title,omitempty"`
	Description string       `yaml:"description,omitempty"`
	When        string       `yaml:"when"`
	Action      string       `yaml:"action"`
	Score       int          `yaml:"score,omitempty"`
	Mode        string       `yaml:"mode"`
	Phase       string       `yaml:"phase,omitempty"`
	Tags        []string     `yaml:"tags,omitempty,flow"`
	Rate        *newRateYAML `yaml:"rate,omitempty"`
}

type newRateYAML struct {
	Limit  int    `yaml:"limit"`
	Window string `yaml:"window,omitempty"`
	By     string `yaml:"by,omitempty"`
}

// proposeRuleTool proposes a new rule, in shadow. tempeh writes its YAML
// from the arguments: what the person confirms is what is stored.
func proposeRuleTool(a *API, c *toolCall) (any, error) {
	rule := newRuleYAML{ID: c.str("id"), Title: c.str("title"), Description: c.str("description"), When: c.str("when"),
		Action: c.str("action"), Mode: string(engine.ModeShadow), Phase: c.str("phase")}
	if t := c.str("tags"); t != "" {
		rule.Tags = strings.Split(t, ",")
	}
	if n := c.num("score", 0); n > 0 {
		if rule.Action != string(engine.ActionScore) {
			return nil, errors.New("score: only with action score")
		}
		rule.Score = n
	}
	if n := c.num("rate_limit", 0); n > 0 {
		rule.Rate = &newRateYAML{Limit: n, Window: c.str("rate_window"), By: c.str("rate_by")}
	} else if c.str("rate_window") != "" || c.str("rate_by") != "" {
		return nil, errors.New("rate_window and rate_by: only with rate_limit")
	}
	src, err := yaml.Marshal(rule)
	if err != nil {
		return nil, err
	}
	return a.asGrant(c, http.MethodPost, "/api/mcp/proposals", ProposalRequest{Kind: "new_rule", Target: rule.ID, Value: string(src), Reason: c.str("reason")})
}

// proposeBotActionTool proposes what a category of bots gets.
func proposeBotActionTool(a *API, c *toolCall) (any, error) {
	return a.asGrant(c, http.MethodPost, "/api/mcp/proposals", ProposalRequest{Kind: "bot_action", Target: c.str("category"), Value: c.str("action"), Reason: c.str("reason")})
}

// proposeThresholdsTool proposes thresholds, for every host or one.
func proposeThresholdsTool(a *API, c *toolCall) (any, error) {
	target := thTargetAll
	if h := c.str("host"); h != "" {
		p, ok := config.HostPattern(h)
		if !ok {
			return nil, errors.New("host: a host name, an address or *.domain, or none for every host")
		}
		target = thTargetHost + p
	}
	th := engine.Thresholds{Challenge: c.num("challenge", 0), Tarpit: c.num("tarpit", 0), Block: c.num("block", 0)}
	return a.asGrant(c, http.MethodPost, "/api/mcp/proposals", ProposalRequest{Kind: "thresholds", Target: target, Value: thresholdsText(th), Reason: c.str("reason")})
}

// proposalsTool lists what the calling client proposed, and what became of
// it.
func proposalsTool(a *API, c *toolCall) (any, error) {
	out := []map[string]any{}
	for _, pr := range a.MCP.Proposals() {
		if pr.Grant != c.g.ID {
			continue
		}
		e := map[string]any{"proposal": pr.ID, "kind": pr.Kind, "target": pr.Target, "value": pr.Value, "state": pr.State,
			"created": pr.Created, "expires": pr.Expires}
		if !pr.Decided.IsZero() {
			e["decided"] = pr.Decided // not by whom: the model needs no names of the people deciding
		}
		if pr.Note != "" {
			e["note"] = pr.Note
		}
		out = append(out, e)
	}
	return map[string]any{"proposals": out}, nil
}

// proposeHandler is the in-process endpoint the tools that propose call.
func (a *API) proposeHandler() http.HandlerFunc {
	return a.audited(func(w http.ResponseWriter, r *http.Request) {
		g, ok := r.Context().Value(mcpGrantKey{}).(state.MCPGrant)
		if !ok || g.ID == "" || !a.mayPropose(g) || a.MCP == nil {
			writeErr(w, http.StatusForbidden, "a proposal takes an operator's grant with tempeh:propose") // again here: no path to it without one
			return
		}
		note(r, "actor_type", audit.ActorMCP, "actor", g.User, "client", clientLabel(g), "mcp_grant", g.ID)
		a.addProposal(w, r, g)
	})
}
