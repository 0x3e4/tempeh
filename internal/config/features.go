package config

// Features turns whole features of tempeh off, each with false; one not
// named is on, as before there was this section. A feature turned off does
// not run, the dashboard does not show it, and the admin API, the MCP
// tools and tempeh ctl refuse it. Its own section is still checked, so
// turning it on again finds it as written. Set only in tempeh.yaml, by
// hand: a restore and the workers' config stream leave it as it is.
// Applied on reload.
type Features struct {
	// WaitingRoom: rooms by hand (the guard's waiting room), by load
	// (waiting_room.auto), by event (waiting_room.events) and per path
	// (waiting_room.rooms).
	WaitingRoom *bool `yaml:"waiting_room"`
	// Cache: the response cache of cache.hosts, its purges and what it
	// keeps.
	Cache *bool `yaml:"cache"`
	// Markdown: pages as Markdown for agents (markdown.hosts).
	Markdown *bool `yaml:"markdown"`
	// AgentSearch: /.well-known/search and its crawler
	// (agent_search.hosts); the indexes on disk stay.
	AgentSearch *bool `yaml:"agent_search"`
	// PageScripts: the report-only policy on pages, its reports and the
	// inventory's alerts (page_scripts).
	PageScripts *bool `yaml:"page_scripts"`
}

// FeatureNames are the keys of features, as the dashboard and the docs
// name them.
var FeatureNames = []string{"waiting_room", "cache", "markdown", "agent_search", "page_scripts"}

func on(b *bool) bool { return b == nil || *b }

// WaitingRoomOn reports whether the waiting room may run.
func (f Features) WaitingRoomOn() bool { return on(f.WaitingRoom) }

// CacheOn reports whether the response cache may run.
func (f Features) CacheOn() bool { return on(f.Cache) }

// MarkdownOn reports whether agents may get pages as Markdown.
func (f Features) MarkdownOn() bool { return on(f.Markdown) }

// AgentSearchOn reports whether agents may search the sites, and the
// crawler run.
func (f Features) AgentSearchOn() bool { return on(f.AgentSearch) }

// PageScriptsOn reports whether pages' scripts are inventoried.
func (f Features) PageScriptsOn() bool { return on(f.PageScripts) }

// Off is the keys of the features turned off.
func (f Features) Off() []string {
	out := []string{}
	for i, ok := range []bool{f.WaitingRoomOn(), f.CacheOn(), f.MarkdownOn(), f.AgentSearchOn(), f.PageScriptsOn()} {
		if !ok {
			out = append(out, FeatureNames[i])
		}
	}
	return out
}
