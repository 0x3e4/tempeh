package api

import (
	"net/http"

	"github.com/0x3e4/tempeh/internal/agentsearch"
	"github.com/0x3e4/tempeh/internal/stats"
)

// The search for agents (agent_search): each host's index and how its
// last crawl went, and a crawl asked for now.

func (a *API) agentSearch(w http.ResponseWriter, _ *http.Request) {
	if a.searchOff(w) {
		return
	}
	out := []agentsearch.Status{}
	if a.Edge != nil && a.Edge.AgentSearch != nil {
		out = append(out, a.Edge.AgentSearch.Statuses()...)
	}
	writeJSON(w, http.StatusOK, out)
}

func (a *API) crawlNow(w http.ResponseWriter, r *http.Request) {
	if a.searchOff(w) {
		return
	}
	host := stats.Host(r.PathValue("host"))
	note(r, "host", host)
	if a.Edge == nil || a.Edge.AgentSearch == nil || !a.Edge.AgentSearch.CrawlNow(host) {
		writeErr(w, http.StatusNotFound, "no search of "+host+": agent_search.hosts names the hosts searched")
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]string{"host": host, "crawl": "within a minute"})
}
