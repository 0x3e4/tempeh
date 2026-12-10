package api

import (
	"encoding/json"
	"net/http"
	"slices"
	"sort"
	"strings"

	"github.com/0x3e4/tempeh/internal/agentsearch"
	"github.com/0x3e4/tempeh/internal/config"
)

// The dashboard's AI agents block (hosts): for each host, whether agents
// get its pages as Markdown (markdown.hosts) and may search it
// (agent_search.hosts), its index, and the switches that write them into
// tempeh.yaml.

// AgentsHost is a host as the block lists it.
type AgentsHost struct {
	Host string `json:"host"`
	// Markdown: agents get its pages as Markdown; All: by markdown.hosts
	// "*" (or a *.domain), which its switch does not change.
	Markdown   bool                `json:"markdown"`
	MarkdownBy string              `json:"markdown_by,omitempty"` // the entry that names it, when not its own name
	Search     bool                `json:"search"`
	CanSearch  bool                `json:"can_search"` // a name a crawl can start at, not *.domain
	Index      *agentsearch.Status `json:"index,omitempty"`
}

// AgentsReport is GET /api/agents.
type AgentsReport struct {
	Hosts []AgentsHost    `json:"hosts"`
	File  ConfigFileState `json:"config"`
}

// AgentsChange is POST /api/agents/{host}: a switch turned.
type AgentsChange struct {
	Markdown *bool `json:"markdown,omitempty"`
	Search   *bool `json:"search,omitempty"`
}

func (a *API) listAgents(w http.ResponseWriter, _ *http.Request) {
	cfg := a.Config()
	mdOn, searchOn := cfg.Features.MarkdownOn(), cfg.Features.AgentSearchOn()
	if !mdOn && !searchOn {
		writeErr(w, http.StatusNotFound, "Markdown and search for agents are off (features.markdown, features.agent_search in tempeh.yaml)")
		return
	}
	status := map[string]agentsearch.Status{}
	if a.Edge.AgentSearch != nil && searchOn {
		for _, st := range a.Edge.AgentSearch.Statuses() {
			status[st.Host] = st
		}
	}
	fromConfig, added := a.Edge.HostsList()
	var mdHosts, searchHosts []string // of a feature off: none, nor its entries
	if mdOn {
		mdHosts = cfg.Markdown.Hosts
	}
	if searchOn {
		searchHosts = cfg.AgentSearchHosts()
	}
	names := slices.Concat(fromConfig, added, mdHosts, searchHosts)
	seen := map[string]bool{}
	rep := AgentsReport{Hosts: []AgentsHost{}, File: a.configFileState()}
	for _, raw := range names {
		n, ok := config.HostPattern(raw)
		if !ok || seen[n] {
			continue
		}
		seen[n] = true
		h := AgentsHost{Host: n, CanSearch: !strings.HasPrefix(n, "*.")}
		h.Markdown, h.MarkdownBy = markdownBy(mdHosts, n)
		h.Search = slices.Contains(searchHosts, n)
		if st, ok := status[n]; ok {
			h.Index = &st
		}
		rep.Hosts = append(rep.Hosts, h)
	}
	sort.Slice(rep.Hosts, func(i, j int) bool { return rep.Hosts[i].Host < rep.Hosts[j].Host })
	writeJSON(w, http.StatusOK, rep)
}

// markdownBy says whether markdown.hosts takes host, and by which entry
// when not by the host's own: "*", or a *.domain.
func markdownBy(list []string, host string) (bool, string) {
	on, by := false, ""
	for _, raw := range list {
		if strings.TrimSpace(raw) == "*" {
			on, by = true, "*"
			continue
		}
		n, ok := config.HostPattern(raw)
		if !ok {
			continue
		}
		if n == host {
			return true, ""
		}
		if config.HostMatches([]string{n}, host) {
			on, by = true, n
		}
	}
	return on, by
}

// setAgents turns a host's switches: its name put into markdown.hosts or
// agent_search.hosts, or taken out.
func (a *API) setAgents(w http.ResponseWriter, r *http.Request) {
	host, ok := config.HostPattern(r.PathValue("host"))
	if !ok {
		writeErr(w, http.StatusBadRequest, "not a host name, an address or *.domain")
		return
	}
	var req AgentsChange
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<10)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	f := a.Config().Features
	if !f.MarkdownOn() && !f.AgentSearchOn() {
		writeErr(w, http.StatusNotFound, "Markdown and search for agents are off (features.markdown, features.agent_search in tempeh.yaml)")
		return
	}
	if req.Markdown != nil && featureOff(w, f.MarkdownOn(), "Markdown for agents", "markdown") ||
		req.Search != nil && featureOff(w, f.AgentSearchOn(), "search for agents", "agent_search") {
		return
	}
	note(r, "host", host)
	if yes, handled := a.toFile(w); handled {
		return
	} else if !yes {
		writeErr(w, http.StatusConflict, "tempeh.yaml is not written: set markdown.hosts and agent_search.hosts there")
		return
	}
	cfg := a.Config()
	var ops []ConfigOp
	if req.Markdown != nil {
		note(r, "markdown", *req.Markdown)
		on, by := markdownBy(cfg.Markdown.Hosts, host)
		switch {
		case *req.Markdown && on:
		case *req.Markdown:
			ops = append(ops, ConfigOp{Append: []string{"markdown", "hosts"}, Item: host, Host: host})
		case by != "":
			writeErr(w, http.StatusConflict, "markdown.hosts names "+by+", which takes "+host+": change it in tempeh.yaml")
			return
		case on:
			ops = append(ops, ConfigOp{Remove: []string{"markdown", "hosts"}, Host: host})
		}
	}
	if req.Search != nil {
		note(r, "search", *req.Search)
		on := slices.Contains(cfg.AgentSearchHosts(), host)
		switch {
		case *req.Search && strings.HasPrefix(host, "*."):
			writeErr(w, http.StatusBadRequest, "a search crawls a host by its name, not *.domain")
			return
		case *req.Search && !on:
			ops = append(ops, ConfigOp{Append: []string{"agent_search", "hosts"}, Item: host, Host: host})
		case !*req.Search && on:
			ops = append(ops, ConfigOp{Remove: []string{"agent_search", "hosts"}, Host: host})
		}
	}
	if len(ops) == 0 {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if a.inFile(w, r, ops...) {
		w.WriteHeader(http.StatusNoContent)
	}
}
