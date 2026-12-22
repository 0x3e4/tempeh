package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/0x3e4/tempeh/internal/rulesource"
	"github.com/0x3e4/tempeh/internal/state"
)

// The rule hub (rule_hub): this tempeh's own rules, shared with others, its
// nodes. Turned on or changed here it goes into tempeh.yaml; the nodes and
// their tokens are kept beside the bans.

// RuleHubber publishes the rules.
type RuleHubber interface {
	// Published is what the nodes get now.
	Published() RuleHubRelease
	// Key is the public key they check it with.
	Key() (string, error)
	// Look publishes anew, soon, when something changed.
	Look()
	Nodes() *state.HubNodes
	// Inbox are the rules the nodes sent.
	Inbox() *state.HubInbox
}

// RuleHubRelease is what is published.
type RuleHubRelease struct {
	Number  int64         `json:"release,omitempty"`
	Created time.Time     `json:"created,omitzero"`
	Packs   []RuleHubPack `json:"published"`
	Error   string        `json:"error,omitempty"` // why the rules now are not in it
}

// RuleHubPack is a pack that can be shared, or is.
type RuleHubPack struct {
	Name   string `json:"name"`
	Rules  int    `json:"rules"`
	Shared bool   `json:"shared,omitempty"`
}

// RuleHubNode is a node, for people.
type RuleHubNode struct {
	ID      string    `json:"id"`
	Name    string    `json:"name"`
	By      string    `json:"by,omitempty"`
	Added   time.Time `json:"added"`
	Seen    time.Time `json:"seen,omitzero"` // when it last asked, to five minutes
	Release int64     `json:"release,omitempty"`
	Current bool      `json:"current,omitempty"` // it has what is published
}

// RuleHubView is GET /v1/rule-hub.
type RuleHubView struct {
	On   bool   `json:"on"`
	Host string `json:"host,omitempty"`
	Name string `json:"name,omitempty"`
	URL  string `json:"url,omitempty"`
	Key  string `json:"key,omitempty"`
	RuleHubRelease
	// Offers are the packs there are to share.
	Offers []RuleHubPack `json:"offers"`
	Nodes  []RuleHubNode `json:"nodes"`
	// Inbox: rules are taken from the nodes. Waiting are those that wait for
	// someone to decide on them, also once no more are taken.
	Inbox   bool          `json:"inbox"`
	Waiting []RuleHubSent `json:"waiting"`
	Writes  bool          `json:"writes"` // changes go into tempeh.yaml
	Why     string        `json:"why,omitempty"`
}

func (a *API) ruleHub() RuleHubView {
	cfg := a.Config()
	hub := cfg.RuleHub
	v := RuleHubView{On: hub.On(), Host: hub.Host, Name: hub.Name, Offers: []RuleHubPack{}, Nodes: []RuleHubNode{}, Inbox: hub.Inbox}
	packs, err := rulesource.HubPacks(a.Edge.Engine.Rules().Files, nil)
	for _, p := range packs {
		v.Offers = append(v.Offers, RuleHubPack{Name: p.Name, Rules: rulesource.PackRules(p), Shared: len(hub.Packs) == 0 || slices.Contains(hub.Packs, p.Name)})
	}
	if a.RuleHub != nil {
		if v.On {
			v.URL, v.RuleHubRelease = hub.URL(), a.RuleHub.Published()
			if k, kerr := a.RuleHub.Key(); kerr != nil {
				v.Error = kerr.Error()
			} else {
				v.Key = k
			}
		}
		nodes, looks := a.RuleHub.Nodes().List()
		for _, n := range nodes {
			l := looks[n.ID]
			v.Nodes = append(v.Nodes, RuleHubNode{ID: n.ID, Name: n.Name, By: n.By, Added: n.Added, Seen: l.Seen, Release: l.Release,
				Current: l.Release != 0 && l.Release == v.Number})
		}
	}
	v.Waiting = a.hubWaiting()
	if v.Packs == nil {
		v.Packs = []RuleHubPack{}
	}
	if err != nil && v.Error == "" {
		v.Error = err.Error()
	}
	fs := a.configFileState()
	v.Writes, v.Why = fs.Writes, fs.Why
	return v
}

func (a *API) getRuleHub(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, a.ruleHub())
}

// ruleHubInFile reports whether a change can go into tempeh.yaml; otherwise
// it answers why.
func (a *API) ruleHubInFile(w http.ResponseWriter) bool {
	if a.RuleHub == nil {
		writeErr(w, http.StatusConflict, "this tempeh cannot share rules")
		return false
	}
	yes, handled := a.toFile(w)
	if !handled && !yes {
		writeErr(w, http.StatusConflict, "tempeh.yaml is not written here ("+a.configFileState().Why+"): change rule_hub there")
	}
	return yes && !handled
}

// setRuleHub turns the hub on, or changes what it shares.
func (a *API) setRuleHub(w http.ResponseWriter, r *http.Request) {
	var hub rulesource.Hub
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&hub); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	hub.Name = strings.TrimSpace(hub.Name)
	if err := hub.Resolve(); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if !hub.On() {
		writeErr(w, http.StatusBadRequest, "name the host the nodes ask, such as rules.example.com")
		return
	}
	note(r, "host", hub.Host, "name", hub.Name, "packs", strings.Join(hub.Packs, ","), "inbox", hub.Inbox)
	if a.Config().State.BansFile == "" {
		writeErr(w, http.StatusConflict, "set state.bans_file first: the hub's key and its nodes are kept next to it")
		return
	}
	if !a.ruleHubInFile(w) {
		return
	}
	item := map[string]any{"host": hub.Host}
	if hub.Name != rulesource.HubName {
		item["name"] = hub.Name
	}
	if len(hub.Packs) > 0 {
		packs := make([]any, len(hub.Packs))
		for i, p := range hub.Packs {
			packs[i] = p
		}
		item["packs"] = packs
	}
	if hub.Inbox {
		item["inbox"] = true
	}
	if a.inFile(w, r, ConfigOp{Set: []string{"rule_hub"}, Value: item}) {
		a.RuleHub.Look()
		a.getRuleHub(w, r)
	}
}

// removeRuleHub turns the hub off: no node gets anything any more. They
// keep the rules they have, and their tokens count again once it is on.
func (a *API) removeRuleHub(w http.ResponseWriter, r *http.Request) {
	if !a.ruleHubInFile(w) {
		return
	}
	if a.inFile(w, r, ConfigOp{Delete: []string{"rule_hub"}}) {
		a.getRuleHub(w, r)
	}
}

// RuleHubJoin answers POST /v1/rule-hub/nodes.
type RuleHubJoin struct {
	Node RuleHubNode `json:"node"`
	// Code is what the node subscribes with, shown this once.
	Code string `json:"code"`
}

// addHubNode makes a node and its connection code.
func (a *API) addHubNode(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name string `json:"name"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	req.Name = strings.TrimSpace(req.Name)
	note(r, "node", clip(req.Name, 64))
	hub := a.Config().RuleHub
	if a.RuleHub == nil || !hub.On() {
		writeErr(w, http.StatusConflict, "turn the hub on first (rule_hub)")
		return
	}
	key, err := a.RuleHub.Key()
	if err != nil {
		failed(w, err)
		return
	}
	n, token, err := a.RuleHub.Nodes().Add(req.Name, a.actor(r), time.Now())
	switch {
	case errors.Is(err, state.ErrHubNode):
		writeErr(w, http.StatusConflict, err.Error())
		return
	case errors.Is(err, state.ErrHubNodeName):
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	case err != nil:
		failed(w, err)
		return
	}
	note(r, "node_id", n.ID)
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusCreated, RuleHubJoin{Node: RuleHubNode{ID: n.ID, Name: n.Name, By: n.By, Added: n.Added},
		Code: rulesource.Join{Name: hub.Name, URL: hub.URL(), Key: key, Token: token}.Code()})
}

// removeHubNode takes a node's token back.
func (a *API) removeHubNode(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	note(r, "node_id", id)
	if a.RuleHub != nil {
		ok, err := a.RuleHub.Nodes().Remove(id)
		if err != nil {
			failed(w, err)
			return
		}
		if ok {
			// What it sent goes with it; hubWaiting shows none of it meanwhile.
			if err := a.RuleHub.Inbox().Forget(id); err != nil {
				note(r, "err", err.Error())
			}
			a.getRuleHub(w, r)
			return
		}
	}
	writeErr(w, http.StatusNotFound, "no such node")
}
