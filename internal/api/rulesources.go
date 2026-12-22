package api

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/0x3e4/tempeh/internal/confedit"
	"github.com/0x3e4/tempeh/internal/engine"
	"github.com/0x3e4/tempeh/internal/rulesource"
	"github.com/0x3e4/tempeh/internal/state"
)

// Subscribed rules (rule_sources): where they come from, what each source
// brought, and the changes to enforced rules that wait for someone to take
// them. A source added, changed or removed here goes into tempeh.yaml, as
// address lists do.

// RuleSourcer takes the rules of the sources.
type RuleSourcer interface {
	// Checked is the last look at a source, by any worker.
	Checked(src rulesource.Source) RuleSourceCheck
	// Sync looks at a source now.
	Sync(ctx context.Context, src rulesource.Source) (*rulesource.Diff, error)
	// Decide takes the change of the rule running under id that waits, or
	// keeps the rule. hash is the change's, as it was looked at.
	Decide(src rulesource.Source, id, hash string, take bool) error
	// Send sends a rule of this machine to a source that is a hub.
	Send(ctx context.Context, src rulesource.Source, p rulesource.Proposal, by string) (rulesource.Sent, error)
}

// RuleSourceCheck is when a source was looked at.
type RuleSourceCheck struct {
	Checked time.Time `json:"checked,omitzero"`
	Next    time.Time `json:"next,omitzero"`
	Error   string    `json:"error,omitempty"`
}

// RuleSourceView is a source and what it brought.
type RuleSourceView struct {
	rulesource.Source
	RuleSourceCheck
	Every   string                `json:"every,omitempty"`   // its own, when it has one
	Private bool                  `json:"private,omitempty"` // it asks for a token, which is here
	Release int64                 `json:"release,omitempty"` // its number
	Created time.Time             `json:"created,omitzero"`
	Rules   int                   `json:"rules"` // of it that run
	Offers  []rulesource.PackInfo `json:"offers"`
	Changes []RuleChange          `json:"changes"`
	Refused []rulesource.Refused  `json:"refused,omitempty"`
	// Own are the rules a file of this machine has too: the file's run.
	Own []string `json:"own,omitempty"`
	// Hub: it is another tempeh, which may take rules from this one.
	Hub  bool       `json:"hub,omitempty"`
	Sent []RuleSent `json:"sent,omitempty"` // those sent there, by id
}

// RuleSent is a rule of this machine sent to a hub.
type RuleSent struct {
	Rule string `json:"rule"`
	rulesource.Sent
	// Runs: this machine's own is enforced, and the hub's stands back.
	Runs bool `json:"runs,omitempty"`
}

// RuleChange is a change that waits.
type RuleChange struct {
	ID    string `json:"id"` // as it runs
	Title string `json:"title,omitempty"`
	Pack  string `json:"pack"`
	Kind  string `json:"kind"` // changed or removed
	Hash  string `json:"hash"`
	Old   string `json:"old"`
	New   string `json:"new,omitempty"`
	Diff  string `json:"diff,omitempty"` // from old to new, as confedit.Diff writes it
}

// RuleSources is GET /v1/rule-sources.
type RuleSources struct {
	Sources []RuleSourceView `json:"sources"`
	// Presets are the sources built in that are not subscribed to.
	Presets []RulePreset `json:"presets"`
	// Sendable are the rules of this machine that can go to a hub, when one
	// is among the sources.
	Sendable []string `json:"sendable,omitempty"`
	Every    string   `json:"every,omitempty"`
	Writes   bool     `json:"writes"` // changes go into tempeh.yaml
	Why      string   `json:"why,omitempty"`
}

// RulePreset is a source built in.
type RulePreset struct {
	Name  string `json:"name"`
	Title string `json:"title"`
	URL   string `json:"url"`
}

func (a *API) ruleSources() RuleSources {
	cfg := a.Config()
	rep := RuleSources{Sources: []RuleSourceView{}, Presets: []RulePreset{}}
	if cfg.RuleSources.Every > 0 {
		rep.Every = cfg.RuleSources.Every.String()
	}
	secrets := a.Secrets.Values()
	origin := map[string]string{}
	count := map[string]int{}
	back := a.Edge.Engine.Rules().StoodBack
	for _, r := range a.Edge.Engine.Rules().Rules {
		m := r.Meta()
		origin[m.ID] = m.Origin
		if m.Origin != "" && !rulesource.IsNext(m.ID) {
			count[m.Origin]++
		}
	}
	for _, src := range cfg.RuleSources.Sources {
		v := RuleSourceView{Source: src, Offers: []rulesource.PackInfo{}, Changes: []RuleChange{}, Rules: count[src.Name],
			Private: src.TokenFile != "" || state.RuleSourceToken(secrets, src.Name, src.URL) != ""}
		if v.Hub = v.Private && src.InboxURL() != ""; v.Hub && rep.Sendable == nil {
			rep.Sendable = rulesource.OwnRules(a.Edge.Engine.Rules().Files)
		}
		if src.Every > 0 {
			v.Every = src.Every.String()
		}
		if a.RuleSources != nil {
			v.RuleSourceCheck = a.RuleSources.Checked(src)
		}
		st, err := rulesource.ReadState(cfg.RuleSourcesDir(), src.Name)
		if err != nil {
			v.Error = err.Error()
		}
		if st != nil {
			v.Release, v.Created, v.Refused, v.Offers = st.Sequence, st.Created, st.Refused, st.PackInfos(src)
			for _, id := range slices.Sorted(maps.Keys(st.Sent)) {
				_, runs := back[src.ID(id)]
				v.Sent = append(v.Sent, RuleSent{Rule: id, Sent: st.Sent[id], Runs: runs})
			}
			for _, r := range st.Rules {
				if id := src.ID(r.ID); src.Wants(r.Pack) && origin[id] == "" {
					v.Own = append(v.Own, id)
				}
			}
			for _, c := range st.Changes {
				id := src.ID(c.ID)
				if _, twin := back[id]; !src.Wants(c.Pack) || slices.Contains(v.Own, id) && !twin {
					continue // the file's rule runs: nothing of it changes
				}
				ch := RuleChange{ID: id, Pack: c.Pack, Kind: c.Kind, Hash: c.Hash, Old: st.Text(src, id), New: c.YAML}
				if s, err := rulesource.Spec(ch.Old); err == nil {
					ch.Title = s.Title
				}
				if ch.New != "" {
					ch.Diff = confedit.Diff([]byte(ch.Old), []byte(ch.New))
				}
				v.Changes = append(v.Changes, ch)
			}
		}
		rep.Sources = append(rep.Sources, v)
	}
	for _, p := range rulesource.Presets {
		if !slices.ContainsFunc(cfg.RuleSources.Sources, func(s rulesource.Source) bool { return s.Name == p.Name }) {
			rep.Presets = append(rep.Presets, RulePreset{Name: p.Name, Title: p.Title, URL: p.URL})
		}
	}
	fs := a.configFileState()
	rep.Writes, rep.Why = fs.Writes, fs.Why
	return rep
}

func (a *API) listRuleSources(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, a.ruleSources())
}

// namedSource is the source the request names, or it answers that there is
// none.
func (a *API) namedSource(w http.ResponseWriter, name string) (rulesource.Source, bool) {
	for _, s := range a.Config().RuleSources.Sources {
		if s.Name == name {
			return s, true
		}
	}
	writeErr(w, http.StatusNotFound, "no rule source is named "+name)
	return rulesource.Source{}, false
}

// ruleSourcesInFile reports whether a change can go into tempeh.yaml; the
// sources have no other place, so otherwise it answers why.
func (a *API) ruleSourcesInFile(w http.ResponseWriter) bool {
	yes, handled := a.toFile(w)
	if !handled && !yes {
		writeErr(w, http.StatusConflict, "tempeh.yaml is not written here ("+a.configFileState().Why+"): change rule_sources.sources there")
	}
	return yes && !handled
}

// sourceItem is a source as tempeh.yaml has it.
func sourceItem(s rulesource.Source) map[string]any {
	item := map[string]any{}
	if s.Preset != "" {
		item["preset"] = s.Preset
	} else {
		item["name"], item["url"], item["key"] = s.Name, s.URL, s.Key
	}
	if len(s.Packs) > 0 {
		packs := make([]any, len(s.Packs))
		for i, p := range s.Packs {
			packs[i] = p
		}
		item["packs"] = packs
	}
	if s.Trust == rulesource.TrustFull {
		item["trust"] = s.Trust
	}
	if s.Every > 0 {
		item["every"] = shortDuration(s.Every)
	}
	if s.TokenFile != "" {
		item["token_file"] = s.TokenFile
	}
	return item
}

// RuleSourceRequest is the body of POST and PUT /v1/rule-sources: a source,
// or the connection code a hub gave.
type RuleSourceRequest struct {
	rulesource.Source
	// Join brings the address, the key and a token of its own, which is kept
	// as a secret; the name unless one is given.
	Join string `json:"join,omitempty"`
}

// joinEvery is how often a hub is looked at: it is one's own, and an answer
// that nothing changed costs it nothing.
const joinEvery = 5 * time.Minute

func readRuleSource(w http.ResponseWriter, r *http.Request) (src rulesource.Source, ok bool) {
	var req RuleSourceRequest
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return src, false
	}
	src = req.Source
	src.URL, src.Key = strings.TrimSpace(src.URL), strings.TrimSpace(src.Key)
	if req.Join != "" {
		j, err := rulesource.ParseJoin(req.Join)
		if err == nil && (src.URL != "" || src.Key != "" || src.Preset != "") {
			err = errors.New("a connection code brings the address and the key: leave them out")
		}
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return src, false
		}
		src.URL, src.Key, src.Token, src.Every = j.URL, j.Key, j.Token, joinEvery
		if src.Name == "" {
			src.Name = j.Name
		}
	}
	return src, true
}

// keepToken keeps the token a connection code brought as a secret, with
// the address it is for; it answers when that fails.
func (a *API) keepToken(w http.ResponseWriter, r *http.Request, src rulesource.Source) bool {
	if src.Token == "" {
		return true
	}
	note(r, "token", "kept as a secret")
	if a.Secrets == nil {
		writeErr(w, http.StatusConflict, "no secrets are kept here: name the source in tempeh.yaml, with token_file")
		return false
	}
	if err := a.Secrets.Set(state.SecretRuleSource+src.Name, src.URL+" "+src.Token, a.actor(r)); err != nil {
		failed(w, err)
		return false
	}
	return true
}

// dropToken removes a source's token.
func (a *API) dropToken(r *http.Request, name string) {
	if a.Secrets != nil {
		_ = a.Secrets.Set(state.SecretRuleSource+name, "", a.actor(r))
	}
}

// addRuleSource subscribes to a source and takes its rules.
func (a *API) addRuleSource(w http.ResponseWriter, r *http.Request) {
	src, ok := readRuleSource(w, r)
	if !ok {
		return
	}
	if err := src.Resolve(); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	note(r, "source", src.Name, "url", src.URL, "key", src.Key, "trust", src.Trust)
	if slices.ContainsFunc(a.Config().RuleSources.Sources, func(s rulesource.Source) bool { return s.Name == src.Name }) {
		writeErr(w, http.StatusConflict, "a rule source named "+src.Name+" is there already")
		return
	}
	if a.Config().RuleSourcesDir() == "" {
		writeErr(w, http.StatusConflict, "set rule_sources.dir to a writable directory first: there is no state.bans_file to keep the rules next to")
		return
	}
	if !a.ruleSourcesInFile(w) {
		return
	}
	// The token first: the first look needs it.
	if !a.keepToken(w, r, src) {
		return
	}
	if a.inFile(w, r, ConfigOp{Append: []string{"rule_sources", "sources"}, Item: sourceItem(src), Named: src.Name}) {
		a.takeRules(w, r, src.Name)
	} else {
		a.dropToken(r, src.Name) // the source did not come: nor does its token stay
	}
}

// setRuleSource changes which packs of a source are taken, and its trust,
// or with a new connection code of the same hub only the token.
func (a *API) setRuleSource(w http.ResponseWriter, r *http.Request) {
	req, ok := readRuleSource(w, r)
	if !ok {
		return
	}
	src, ok := a.namedSource(w, r.PathValue("name"))
	if !ok {
		return
	}
	if req.Token != "" {
		if req.Name = ""; req.URL != src.URL || req.Key != src.Key {
			writeErr(w, http.StatusBadRequest, "this connection code is of another hub than "+src.Name+", or of the same with a new key: remove the source and add it with the code")
			return
		}
		if src.TokenFile != "" {
			writeErr(w, http.StatusConflict, "the token of "+src.Name+" is in a file (token_file): change it there")
			return
		}
	}
	if req.URL != "" && req.URL != src.URL || req.Key != "" && req.Key != src.Key || req.Name != "" && req.Name != src.Name {
		writeErr(w, http.StatusBadRequest, "the name, address and key of a source stay: remove it and add the other one")
		return
	}
	if req.Token != "" {
		src.Token = req.Token
		note(r, "source", src.Name)
		if a.keepToken(w, r, src) {
			a.takeRules(w, r, src.Name)
		}
		return
	}
	src.Packs, src.Trust = req.Packs, req.Trust
	if src.Preset != "" {
		src.Name, src.URL = "", ""
	}
	if err := src.Resolve(); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	note(r, "source", src.Name, "packs", strings.Join(src.Packs, ","), "trust", src.Trust)
	if !a.ruleSourcesInFile(w) {
		return
	}
	if a.inFile(w, r, ConfigOp{Replace: []string{"rule_sources", "sources"}, Item: sourceItem(src), Named: src.Name}) {
		a.takeRules(w, r, src.Name)
	}
}

// removeRuleSource ends a subscription: its rules go, and the files of this
// machine a preset stood in for run again.
func (a *API) removeRuleSource(w http.ResponseWriter, r *http.Request) {
	src, ok := a.namedSource(w, r.PathValue("name"))
	if !ok {
		return
	}
	note(r, "source", src.Name)
	if !a.ruleSourcesInFile(w) {
		return
	}
	if !a.inFile(w, r, ConfigOp{Remove: []string{"rule_sources", "sources"}, Named: src.Name}) {
		return
	}
	if slices.ContainsFunc(a.Config().RuleSources.Sources, func(s rulesource.Source) bool { return s.Name == src.Name }) {
		writeErr(w, http.StatusConflict, "the source "+src.Name+" is still in tempeh.yaml: take it out there")
		return
	}
	a.dropToken(r, src.Name)
	a.listRuleSources(w, r)
}

func (a *API) syncRuleSource(w http.ResponseWriter, r *http.Request) {
	src, ok := a.namedSource(w, r.PathValue("name"))
	if !ok {
		return
	}
	note(r, "source", src.Name)
	a.takeRules(w, r, src.Name)
}

// takeRules looks at a source and answers with all of them. A look that
// failed is in the answer (RuleSourceView.Error), not a failure of the
// request: the subscription stands, and tempeh looks again.
func (a *API) takeRules(w http.ResponseWriter, r *http.Request, name string) {
	src, ok := a.namedSource(w, name)
	if !ok {
		return
	}
	if a.RuleSources != nil {
		d, err := a.RuleSources.Sync(r.Context(), src)
		switch {
		case err != nil:
			note(r, "err", err.Error())
		case d != nil:
			note(r, "new", len(d.New), "updated", len(d.Updated), "removed", len(d.Removed), "waiting", len(d.Waiting),
				"ids", firstOf(20, d.New, d.Updated, d.Removed, d.Waiting))
		}
	}
	a.listRuleSources(w, r)
}

// RuleDecision is the body of POST /v1/rule-sources/{name}/changes/{id}.
type RuleDecision struct {
	Hash string `json:"hash"` // of the change, as it was looked at
	Take bool   `json:"take"` // false: the rule stays as it is
}

func (a *API) decideRuleChange(w http.ResponseWriter, r *http.Request) {
	src, ok := a.namedSource(w, r.PathValue("name"))
	if !ok {
		return
	}
	var req RuleDecision
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	id := r.PathValue("id")
	note(r, "source", src.Name, "rule", id, "take", req.Take, "change", req.Hash)
	if a.RuleSources == nil {
		writeErr(w, http.StatusNotFound, rulesource.ErrNoChange.Error())
		return
	}
	switch err := a.RuleSources.Decide(src, id, req.Hash, req.Take); {
	case errors.Is(err, rulesource.ErrNoChange):
		writeErr(w, http.StatusNotFound, err.Error())
	case errors.Is(err, rulesource.ErrChanged):
		writeErr(w, http.StatusConflict, err.Error())
	case err != nil:
		failed(w, err)
	default:
		a.listRuleSources(w, r)
	}
}

// subscribedText is the entry of a rule that came from a source, "" when
// it did not.
func (a *API) subscribedText(m *engine.Meta) string {
	for _, src := range a.Config().RuleSources.Sources {
		if src.Name != m.Origin {
			continue
		}
		if st, err := rulesource.ReadState(a.Config().RuleSourcesDir(), src.Name); err == nil && st != nil {
			return st.Text(src, m.ID)
		}
	}
	return ""
}
