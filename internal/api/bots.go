package api

import (
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/0x3e4/tempeh/internal/classify"
	"github.com/0x3e4/tempeh/internal/confedit"
	"github.com/0x3e4/tempeh/internal/state"
)

// BotsReport is the answer of GET /v1/bots: what happens to the bots of
// each category, and the bots tempeh knows by name.
type BotsReport struct {
	Rules      []state.BotRule    `json:"rules"`
	Categories []string           `json:"categories"` // those a rule can be set for
	Actions    []string           `json:"actions"`
	Catalog    []classify.BotInfo `json:"catalog"`
}

// BotRuleRequest is the body of PUT /v1/bots/{category}.
type BotRuleRequest struct {
	Action string `json:"action"` // allow, verified, challenge or block
}

func (a *API) listBots(w http.ResponseWriter, _ *http.Request) {
	// Those kept here, then those in tempeh.yaml that none kept here hides.
	rules := a.Edge.Bots.List()
	for _, cat := range classify.BotCategories {
		if action, ok := a.Edge.BotRulesInConfig()[cat]; ok && !slices.ContainsFunc(rules, func(r state.BotRule) bool { return r.Category == cat }) {
			rules = append(rules, state.BotRule{Category: cat, Action: action, By: "tempeh.yaml"})
		}
	}
	writeJSON(w, http.StatusOK, BotsReport{Rules: rules, Categories: classify.BotCategories,
		Actions: state.BotActions, Catalog: classify.Catalog()})
}

// botCategory checks the {category} of a request.
func botCategory(w http.ResponseWriter, r *http.Request) (string, bool) {
	cat := r.PathValue("category")
	if !slices.Contains(classify.BotCategories, cat) {
		writeErr(w, http.StatusBadRequest, "category must be one of "+strings.Join(classify.BotCategories, ", "))
		return "", false
	}
	return cat, true
}

func (a *API) setBotRule(w http.ResponseWriter, r *http.Request) {
	cat, ok := botCategory(w, r)
	if !ok {
		return
	}
	var req BotRuleRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<10)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	if !slices.Contains(state.BotActions, req.Action) {
		writeErr(w, http.StatusBadRequest, "action must be one of "+strings.Join(state.BotActions, ", "))
		return
	}
	note(r, "category", cat, "bot_action", req.Action)
	if yes, handled := a.toFile(w); handled {
		return
	} else if yes {
		if !a.inFile(w, r, confedit.Change{Set: []string{"bots", "categories", cat}, Value: req.Action}) {
			return
		}
		if _, err := a.Edge.Bots.Remove(cat); err != nil { // one kept here before is the file's now
			failed(w, err)
			return
		}
		a.listBots(w, r)
		return
	}
	if err := a.Edge.Bots.Set(state.BotRule{Category: cat, Action: req.Action, By: a.actor(r), Added: time.Now()}); err != nil {
		failed(w, err)
		return
	}
	a.listBots(w, r)
}

func (a *API) removeBotRule(w http.ResponseWriter, r *http.Request) {
	cat, ok := botCategory(w, r)
	if !ok {
		return
	}
	note(r, "category", cat)
	if _, inConfig := a.Edge.BotRulesInConfig()[cat]; inConfig {
		yes, handled := a.toFile(w)
		switch {
		case handled:
			return
		case !yes:
			writeErr(w, http.StatusConflict, "the rule for "+cat+" is in bots.categories in tempeh.yaml, which tempeh does not write: remove it there")
			return
		case !a.inFile(w, r, confedit.Change{Delete: []string{"bots", "categories", cat}}):
			return
		}
	}
	if _, err := a.Edge.Bots.Remove(cat); err != nil {
		failed(w, err)
		return
	}
	a.listBots(w, r)
}

// actor names who changed something: the dashboard's user, or the admin API.
func (a *API) actor(r *http.Request) string {
	if strings.HasPrefix(r.URL.Path, "/api/") {
		return whoFrom(r).user
	}
	if c, ok := r.Context().Value(callerKey{}).(caller); ok && c.name != "admin token" {
		return "admin api, " + c.name
	}
	return "admin api"
}
