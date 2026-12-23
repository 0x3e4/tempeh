package api

import (
	"cmp"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/0x3e4/tempeh/internal/confedit"
	"github.com/0x3e4/tempeh/internal/engine"
	"github.com/0x3e4/tempeh/internal/policy"
	"github.com/0x3e4/tempeh/internal/report"
	"github.com/0x3e4/tempeh/internal/rulesource"
	"github.com/0x3e4/tempeh/internal/state"
)

// Rules sent up: a node sends one of its own to its hub, after a look at
// what exactly goes out; at the hub it waits until someone takes it.

// RuleSendPreview is what would be sent, and why it would not be.
type RuleSendPreview struct {
	Source string `json:"source"`
	URL    string `json:"url"` // where to
	Rule   string `json:"rule"`
	Title  string `json:"title,omitempty"`
	YAML   string `json:"yaml"` // as it is sent, to the last character
	Hash   string `json:"hash"`
	// Own is what of this tempeh the rule names: with any, it is not sent.
	Own []string `json:"own"`
	// Named are the other hosts and addresses in it.
	Named []string `json:"named"`
	// Why it cannot be sent as it is.
	Why string `json:"why,omitempty"`
}

// ownNames is what names this tempeh: its settings, and what was added on
// the dashboard and is not in the file.
func (a *API) ownNames() rulesource.Own {
	own := a.Config().OwnNames()
	if a.Edge.Hosts != nil {
		for _, h := range a.Edge.Hosts.List() {
			own.Sites = append(own.Sites, h.Name)
		}
	}
	if a.Edge.Routes != nil {
		for h := range a.Edge.Routes.Snapshot() {
			own.Sites = append(own.Sites, h)
		}
	}
	for name, v := range a.Secrets.Values() {
		if strings.HasPrefix(name, state.SecretRuleSource) {
			_, v, _ = strings.Cut(v, " ") // "address token"
		}
		own.AddSecret(v)
	}
	for _, p := range a.Config().Services().Providers() {
		if p.Key != nil && p.Key.Env != "" {
			own.AddSecret(os.Getenv(p.Key.Env))
		}
	}
	return own
}

// sendPreview is the rule as it would be sent. It answers itself when there
// is nothing to look at.
func (a *API) sendPreview(w http.ResponseWriter, r *http.Request) (RuleSendPreview, rulesource.Source, bool) {
	src, ok := a.namedSource(w, r.PathValue("name"))
	if !ok {
		return RuleSendPreview{}, src, false
	}
	id := r.PathValue("id")
	p := RuleSendPreview{Source: src.Name, URL: src.InboxURL(), Rule: id, Named: []string{}}
	if p.URL == "" {
		writeErr(w, http.StatusConflict, src.Name+" is no hub: only another tempeh that shares its rules can take one")
		return p, src, false
	}
	if p.YAML, ok = a.ownRule(w, id); !ok {
		return p, src, false
	}
	p.Hash = rulesource.TextHash(p.YAML)
	spec, err := rulesource.ReadProposal(p.YAML)
	if err != nil {
		p.Why = err.Error()
	}
	p.Title = spec.Title
	p.Own, p.Named = a.namesIn(p.YAML, spec)
	return p, src, true
}

// ownRule is a rule of this machine's own as written, or it answers why
// there is none to give away.
func (a *API) ownRule(w http.ResponseWriter, id string) (string, bool) {
	text, err := rulesource.OwnRule(a.Edge.Engine.Rules().Files, id)
	if err != nil {
		code := http.StatusConflict
		if errors.Is(err, rulesource.ErrNotOwn) {
			code = http.StatusNotFound
		}
		writeErr(w, code, err.Error())
	}
	return text, err == nil
}

// namesIn is what of this tempeh a rule about to leave it names, and the
// other hosts and addresses in it.
func (a *API) namesIn(text string, spec policy.Spec) (own, named []string) {
	names := a.ownNames()
	// In its text, and in what that reads as: YAML has escapes of its own.
	read, _ := json.Marshal(spec)
	own = append([]string{}, names.In(text+"\n"+spec.When+"\n"+string(read))...)
	named = slices.DeleteFunc(rulesource.Named(spec.When), func(n string) bool { return len(names.In(n)) > 0 })
	return own, named
}

// RuleContribution is a rule of this tempeh as a file for the community.
// tempeh sends it nowhere: whoever opens its address, at GitHub, does.
type RuleContribution struct {
	Rule string `json:"rule"`
	rulesource.Contributed
	// Own is what of this tempeh it names, and Why it would not be taken:
	// with either there is no address.
	Own   []string `json:"own"`
	Named []string `json:"named"`
	Why   string   `json:"why,omitempty"`
}

// tempehsPacks are tempeh's own packs that run here, off the disk or
// subscribed to.
func (a *API) tempehsPacks() []rulesource.Pack {
	out := rulesource.ImagePacks(a.Edge.Engine.Rules().Files)
	cfg := a.Config()
	for _, src := range cfg.RuleSources.Sources {
		if st, err := rulesource.ReadState(cfg.RuleSourcesDir(), src.Name); err == nil && st != nil {
			out = append(out, st.OwnPacks(src)...)
		}
	}
	return out
}

func (a *API) contributeRule(w http.ResponseWriter, r *http.Request) {
	c := RuleContribution{Rule: r.PathValue("id")}
	text, ok := a.ownRule(w, c.Rule)
	if !ok {
		return
	}
	var err error
	if c.Contributed, err = rulesource.Contribution(text); err != nil {
		writeErr(w, http.StatusConflict, err.Error())
		return
	}
	spec, _ := rulesource.Spec(text)
	c.Own, _ = a.namesIn(c.YAML, spec)
	names := a.ownNames()
	c.Named = slices.DeleteFunc(rulesource.Told(c.YAML, spec), func(n string) bool { return len(names.In(n)) > 0 })
	pack := c.Pack()
	problems, _ := rulesource.CheckCommunity([]rulesource.Pack{pack}, a.tempehsPacks())
	for i, p := range problems {
		problems[i] = strings.TrimPrefix(p, pack.Name+": ")
	}
	if !pack.Told() { // its first comment is the rule's description
		problems = []string{"give it a description first: a sentence or two on what it finds"}
	}
	if c.Why = strings.Join(problems, "; "); c.Why != "" || len(c.Own) > 0 {
		c.URL = ""
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, c)
}

func (a *API) previewRuleSend(w http.ResponseWriter, r *http.Request) {
	if p, _, ok := a.sendPreview(w, r); ok {
		w.Header().Set("Cache-Control", "no-store")
		writeJSON(w, http.StatusOK, p)
	}
}

// RuleSend is the body of POST /v1/rule-sources/{name}/send/{id}.
type RuleSend struct {
	Hash string `json:"hash"` // of the text that was looked at
	Note string `json:"note,omitempty"`
}

func (a *API) sendRule(w http.ResponseWriter, r *http.Request) {
	var req RuleSend
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8<<10)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	req.Note = strings.TrimSpace(req.Note)
	p, src, ok := a.sendPreview(w, r)
	if !ok {
		return
	}
	note(r, "source", src.Name, "rule", p.Rule, "hash", p.Hash, "url", p.URL)
	switch err := rulesource.CheckNote(req.Note); {
	case req.Hash != p.Hash:
		writeErr(w, http.StatusConflict, "the rule is not the one you looked at any more: look at it again")
		return
	case p.Why != "":
		writeErr(w, http.StatusUnprocessableEntity, p.Why)
		return
	case err != nil:
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if len(p.Own) > 0 {
		writeErr(w, http.StatusConflict, "not sent: the rule names what is this tempeh's own ("+strings.Join(p.Own, ", ")+")")
		return
	}
	if own := a.ownNames().In(req.Note); len(own) > 0 {
		writeErr(w, http.StatusConflict, "not sent: the note names what is this tempeh's own ("+strings.Join(own, ", ")+")")
		return
	}
	if a.RuleSources == nil {
		writeErr(w, http.StatusConflict, "this tempeh takes no rules from others, and sends none")
		return
	}
	sent, err := a.RuleSources.Send(r.Context(), src, rulesource.Proposal{Rule: p.YAML, Note: req.Note}, a.actor(r))
	if err != nil {
		note(r, "err", err.Error())
		writeErr(w, http.StatusBadGateway, err.Error())
		return
	}
	note(r, "state", sent.State)
	a.listRuleSources(w, r)
}

// RuleHubSent is a rule a node sent, for whoever decides on it. Title, YAML
// and Note are the node's.
type RuleHubSent struct {
	ID    string    `json:"id"`
	Node  string    `json:"node"`
	Rule  string    `json:"rule"`
	Title string    `json:"title,omitempty"`
	Note  string    `json:"note,omitempty"`
	YAML  string    `json:"yaml"`
	Hash  string    `json:"hash"`
	At    time.Time `json:"at"`
	// Asks is what it would do besides watching and refusing: allow, lowers
	// (the score) or reports (to AbuseIPDB).
	Asks []string `json:"asks"`
	// Replaces: a rule added here has the id, in Mode; Diff is from that one
	// to this, when it shows whole.
	Replaces bool   `json:"replaces,omitempty"`
	Mode     string `json:"mode,omitempty"`
	Diff     string `json:"diff,omitempty"`
	// Local: once taken it runs here only, as the pack is not shared.
	Local bool `json:"local,omitempty"`
	// Why it cannot be taken.
	Why string `json:"why,omitempty"`
}

// hubWaiting are the rules that wait. One of a node removed as it was
// sending does not.
func (a *API) hubWaiting() []RuleHubSent {
	out := []RuleHubSent{}
	if a.RuleHub == nil {
		return out
	}
	names := a.hubNodeNames()
	for _, p := range a.RuleHub.Inbox().Waiting() {
		if name, ok := names[p.Node]; ok {
			out = append(out, a.hubSent(p, name))
		}
	}
	return out
}

func (a *API) hubNodeNames() map[string]string {
	names := map[string]string{}
	nodes, _ := a.RuleHub.Nodes().List()
	for _, n := range nodes {
		names[n.ID] = n.Name
	}
	return names
}

func (a *API) hubSent(p state.HubProposal, node string) RuleHubSent {
	v := RuleHubSent{ID: p.ID, Node: node, Rule: p.Rule, Title: p.Title, Note: p.Note, YAML: p.YAML, Hash: p.Hash, At: p.At, Asks: []string{}}
	hub := a.Config().RuleHub
	v.Local = !hub.On() || len(hub.Packs) > 0 && !slices.Contains(hub.Packs, rulesource.AddedPack)
	// Checked as when it came: the table is shared, and an older tempeh may
	// have taken what this one does not.
	spec, err := a.hubProposals.Read(p.YAML)
	if err == nil && (spec.ID != p.Rule || rulesource.TextHash(p.YAML) != p.Hash) {
		err = errors.New("it is not what the node sent")
	}
	if err != nil {
		v.Why = err.Error()
		return v
	}
	v.Asks = rulesource.Asks(spec)
	if !slices.Contains(v.Asks, "reports") {
		// reports.abuseipdb.rules names rules by id, pattern or tag too.
		for k, c := range a.Config().Reports.AbuseIPDB.RuleCategories() {
			if len(c) > 0 && report.Fits(k, spec.ID, spec.Tags) {
				v.Asks = append(v.Asks, "reports")
				break
			}
		}
	}
	for _, f := range a.Edge.Engine.Rules().Files {
		if !f.Added {
			continue
		}
		if here, err := rulesource.OwnRule([]engine.RuleFile{f}, p.Rule); err == nil {
			v.Replaces = true
			// A longer one is cut, and what matters may be in the rest.
			if strings.Count(here+p.YAML, "\n") <= 150 {
				v.Diff = confedit.Diff([]byte(here), []byte(p.YAML))
			}
		}
	}
	if st, ok := a.findRule(p.Rule); ok {
		if v.Mode = string(st.Mode); !v.Replaces {
			v.Why = "the id " + p.Rule + " is a rule's of a file here: the node has to send it under another"
			v.Mode = ""
		}
	}
	dir := a.Config().CustomPolicies()
	if v.Why == "" && dir == "" {
		v.Why = "rules can't be added here: policies_dir (or state.bans_file) is not set"
	}
	if dir != "" && !v.Replaces && fileThere(filepath.Join(dir, p.Rule+".yml")) {
		v.Replaces = true // one that does not load
	}
	return v
}

// RuleHubDecision is the body of POST /v1/rule-hub/inbox/{id}.
type RuleHubDecision struct {
	Hash string `json:"hash"` // of the version that was looked at
	Take bool   `json:"take"`
	// Mode it runs in here once taken: keep (the default) leaves a rule it
	// replaces in its mode and starts a new one in shadow.
	Mode string `json:"mode,omitempty"`
	Note string `json:"note,omitempty"` // for the node
}

// decideHubRule takes a rule a node sent, which then is one added here and
// shared like any, or rejects it.
func (a *API) decideHubRule(w http.ResponseWriter, r *http.Request) {
	var req RuleHubDecision
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8<<10)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	req.Note = strings.TrimSpace(req.Note)
	id := r.PathValue("id")
	note(r, "proposal", id, "take", req.Take)
	if err := rulesource.CheckNote(req.Note); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	switch req.Mode {
	case "":
		req.Mode = modeKeep
	case modeKeep, string(engine.ModeShadow), string(engine.ModeEnforce), string(engine.ModeOff):
	default:
		writeErr(w, http.StatusBadRequest, "mode must be keep, shadow, enforce or off")
		return
	}
	if a.RuleHub == nil {
		writeErr(w, http.StatusNotFound, state.ErrHubProposalGone.Error())
		return
	}
	sent, waits := a.RuleHub.Inbox().Get(id)
	node, there := a.hubNodeNames()[sent.Node]
	if !waits || !there {
		writeErr(w, http.StatusNotFound, state.ErrHubProposalGone.Error())
		return
	}
	note(r, "node", node, "rule", sent.Rule, "hash", sent.Hash)
	dir := ""
	if req.Take {
		v := a.hubSent(sent, node)
		if req.Mode == modeKeep && v.Replaces {
			// The mode it was shown with, said outright: that of the rule here
			// may come from its text, which goes.
			req.Mode = cmp.Or(v.Mode, string(engine.ModeShadow))
		}
		if v.Why != "" {
			writeErr(w, http.StatusConflict, v.Why)
			return
		}
		var ok bool
		if dir, ok = a.policyDir(w); !ok {
			return
		}
	}
	// Out of waiting first, once, whoever is first: then it is stored.
	p, err := a.RuleHub.Inbox().Decide(id, req.Hash, a.actor(r), req.Note, req.Take, time.Now())
	switch {
	case errors.Is(err, state.ErrHubProposalGone), errors.Is(err, state.ErrHubProposalOther):
		writeErr(w, http.StatusConflict, err.Error())
		return
	case err != nil:
		failed(w, err)
		return
	}
	if req.Take {
		mw := &memWriter{h: http.Header{}}
		if a.storePolicy(mw, r, dir, p.YAML, req.Mode); mw.code >= 300 {
			// Not stored, or not whole: it waits again, to be taken once more.
			if err := a.RuleHub.Inbox().Reopen(p); err != nil {
				note(r, "err", err.Error())
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(mw.code)
			_, _ = w.Write(mw.buf.Bytes())
			return
		}
		a.RuleHub.Look()
	}
	a.getRuleHub(w, r)
}
