// Package api is the admin API used by `tempeh ctl`. It must never be
// exposed to the internet: bind it to localhost or an internal network.
package api

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/0x3e4/tempeh/internal/audit"
	"github.com/0x3e4/tempeh/internal/backup"
	"github.com/0x3e4/tempeh/internal/cdnlist"
	"github.com/0x3e4/tempeh/internal/clientmeta"
	"github.com/0x3e4/tempeh/internal/confedit"
	"github.com/0x3e4/tempeh/internal/config"
	"github.com/0x3e4/tempeh/internal/cost"
	"github.com/0x3e4/tempeh/internal/edge"
	"github.com/0x3e4/tempeh/internal/edgepush"
	"github.com/0x3e4/tempeh/internal/engine"
	"github.com/0x3e4/tempeh/internal/events"
	"github.com/0x3e4/tempeh/internal/explain"
	"github.com/0x3e4/tempeh/internal/feed"
	"github.com/0x3e4/tempeh/internal/history"
	"github.com/0x3e4/tempeh/internal/logship"
	"github.com/0x3e4/tempeh/internal/notify"
	"github.com/0x3e4/tempeh/internal/privacy"
	"github.com/0x3e4/tempeh/internal/rollout"
	"github.com/0x3e4/tempeh/internal/rulesource"
	"github.com/0x3e4/tempeh/internal/search"
	"github.com/0x3e4/tempeh/internal/state"
	"github.com/0x3e4/tempeh/internal/stats"
	"github.com/0x3e4/tempeh/internal/swarm"
	"github.com/0x3e4/tempeh/internal/tlslink"
	"github.com/0x3e4/tempeh/internal/verify"
)

// refused records a request the admin API turned away for its token: on
// the audit stream, at most once a minute with how many there were.
func (a *API) refused(r *http.Request, hadToken bool) {
	n := a.refusals.Add(1)
	now := time.Now().Unix()
	last := a.refusedAt.Load()
	if now-last < 60 || !a.refusedAt.CompareAndSwap(last, now) {
		return
	}
	a.refusals.Store(0)
	log := a.Log
	if log == nil {
		log = slog.Default()
	}
	attrs := append([]any{logship.StreamKey, logship.StreamAudit, "action", r.Method + " " + r.URL.Path,
		"status", http.StatusUnauthorized}, a.remote(r)...)
	log.Warn("admin api: refused", append(attrs, "had_token", hadToken, "refused_since_last", n)...)
}

// auditLog is where audit records go.
func (a *API) auditLog() *slog.Logger {
	if a.Log != nil {
		return a.Log
	}
	return slog.Default()
}

// API serves the admin endpoints.
type API struct {
	refusals  atomic.Int64 // requests refused for their token, since the last log line
	reverts   reverts      // route changes to the dashboard's own host, undone unless confirmed (routing.go)
	patterns  patternCache // GET /v1/patterns of the last minute (patterns.go)
	refusedAt atomic.Int64 // unix seconds of that line
	// The same for dashboard requests without dashboard.proxy_proof.
	unprovenN, unprovenAt atomic.Int64
	Version               string // of this binary
	Edge                  *edge.Server
	Token                 string // full access
	ReadToken             string // GET endpoints only (dashboards); optional
	Reload                func() (*config.Diagnostics, error)
	Config                func() *config.Config // the configuration currently in effect
	Modes                 *state.RuleModes
	// Exceptions are the rule exceptions made on the dashboard where
	// tempeh.yaml is not written (rule_exceptions is where it is).
	Exceptions *state.Exceptions
	// RuleHits are the rules' hits of every worker together, kept across
	// restarts; nil: this worker's since it started.
	RuleHits *state.RuleHits
	Started  time.Time
	// MetricsAuth requires the read or admin token on /metrics.
	MetricsAuth bool
	// Log receives one audit record per admin-token request (default:
	// slog.Default()).
	Log *slog.Logger
	// LogShipper adds the log output counters to /metrics (optional).
	LogShipper interface {
		WriteMetrics(io.Writer)
		Status() []logship.OutputStatus
		Test(node string, wait time.Duration) []logship.OutputStatus
	}
	// Storage says where each kind of state lives (optional).
	Storage func() []Storage
	// SigmaSync keeps the SigmaHQ rules current (optional).
	SigmaSync SigmaSyncer
	// RuleSources takes the rules of rule_sources (optional).
	RuleSources RuleSourcer
	// EdgePush hands the bans on to a CDN (edge_push); nil is off.
	EdgePush *edgepush.Pusher
	// SignedIn is where the dashboard is used from, for EdgePush (optional).
	SignedIn *state.SignedIn
	// RuleHub shares this machine's rules with its nodes (optional).
	RuleHub RuleHubber
	// hubProposals are the rules nodes sent, as read for whoever decides.
	hubProposals rulesource.Proposals
	// SigmaStore passes uploaded Sigma rules on to workers on other hosts
	// (cluster.redis; optional): rule id, YAML.
	SigmaStore state.Store
	// PolicyStore does the same for added CEL rules.
	PolicyStore state.Store
	// Auth signs people in to the dashboard (dashboard.auth: oidc); nil
	// behind a login proxy.
	Auth *DashboardAuth
	// Tokens are the API tokens made with a role (optional).
	Tokens *state.Tokens
	// History reads decisions older than the ring back (events.history;
	// optional).
	History history.Source
	// HistoryOff says why events.history is set but off (its token, its CA
	// file), for the status.
	HistoryOff string
	// Audit reads the audit records back (audit.path); nil without one.
	Audit *audit.Reader
	// ConfigFile writes changes into tempeh.yaml (write_config); nil when
	// tempeh runs without a config file.
	ConfigFile *confedit.Writer
	// Backups keeps the snapshots of the setup (backup.dir); nil keeps none.
	Backups *backup.Store
	// ShareConfig passes a change made in tempeh.yaml on to the workers on
	// other hosts (cluster.redis), which make it in their own; nil alone.
	ShareConfig func([]ConfigOp)
	// Secrets are what the dashboard sets that holds credentials (the
	// Apprise server, its destinations and key); nil keeps none.
	Secrets *state.Secrets
	// Shared is what workers keep in Redis (cluster.redis), nil without: a
	// route change confirmed on another worker than the one that made it.
	Shared interface {
		Get(ctx context.Context, name string) (string, error)
		PutFor(ctx context.Context, name, value string, ttl time.Duration) error
	}
	// Cluster is this worker's link to the others through Redis
	// (cluster.redis), for the status; nil without.
	Cluster interface {
		Up() bool
		Every() time.Duration
		Synced() time.Time
	}

	// MCP keeps the grants people gave MCP clients, and ClientMeta fetches
	// the clients' metadata documents (dashboard.mcp); MCPKey signs the
	// consent page's form. Nil without dashboard.mcp.
	MCP        *state.MCP
	ClientMeta *clientmeta.Fetcher
	MCPKey     []byte

	live      liveStreams // the dashboard's live streams (live.go)
	mcpLimit  mcpLimits   // the MCP server's rate limits (mcpauth.go)
	mcpOnce   sync.Once
	mcpReads  *http.ServeMux // what the MCP tools call in process (mcptools.go)
	testing   atomic.Bool    // a rule test is running
	searching atomic.Int32   // history searches running
	auditing  atomic.Int32   // audit reads running
	restoring sync.Mutex     // one restore at a time
}

func tokenMatches(got, want string) bool {
	return want != "" && subtle.ConstantTimeCompare([]byte(got), []byte(want)) == 1
}

// Handler returns the HTTP handler. /healthz needs no token; /metrics needs
// one when MetricsAuth is set.
func (a *API) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		if a.Edge != nil && a.Edge.Draining() {
			http.Error(w, "draining", http.StatusServiceUnavailable) // stopping: send clients elsewhere
			return
		}
		w.Write([]byte("ok\n"))
	})

	// The role each takes, as on the dashboard: read for a viewer, op for
	// what an incident needs, write (admin) for what changes the setup.
	read := func(h http.HandlerFunc) http.HandlerFunc { return a.withRole(RoleViewer, h) }
	op := func(h http.HandlerFunc) http.HandlerFunc { return a.withRole(RoleOperator, a.audited(noted(h))) }
	write := func(h http.HandlerFunc) http.HandlerFunc { return a.withRole(RoleAdmin, a.audited(noted(h))) }

	if a.MetricsAuth {
		mux.HandleFunc("GET /metrics", read(a.metrics))
	} else {
		mux.HandleFunc("GET /metrics", a.metrics)
	}
	mux.HandleFunc("GET /v1/status", read(a.status))
	mux.HandleFunc("DELETE /v1/proxy_proof/{proxy}/seen", write(a.forgetProof))
	mux.HandleFunc("GET /v1/stats", read(a.stats))
	mux.HandleFunc("GET /v1/rules", read(a.rules))
	mux.HandleFunc("GET /v1/rules/{id}/source", read(a.ruleSource))
	mux.HandleFunc("GET /v1/rules/{id}/contribution", read(a.contributeRule))
	mux.HandleFunc("POST /v1/rules/{id}/exceptions/test", read(a.testException))
	mux.HandleFunc("PATCH /v1/rules/{id}", op(a.setRuleMode))
	mux.HandleFunc("POST /v1/rules/{id}/exceptions", op(a.addException))
	mux.HandleFunc("DELETE /v1/rules/{id}/exceptions", op(a.removeException))
	mux.HandleFunc("POST /v1/reload", write(a.reload))
	mux.HandleFunc("POST /v1/thresholds/preview", read(a.previewThresholds))
	mux.HandleFunc("GET /v1/thresholds", read(a.getThresholds))
	mux.HandleFunc("PUT /v1/thresholds", write(a.setThresholds))
	mux.HandleFunc("DELETE /v1/thresholds/hosts/{host}", write(a.removeHostThresholds))
	mux.HandleFunc("POST /v1/logs/test", write(a.testLogs))
	mux.HandleFunc("GET /v1/sigma", read(a.listSigma))
	mux.HandleFunc("POST /v1/sigma", write(a.addSigma))
	mux.HandleFunc("POST /v1/sigma/test", write(a.testSigma))
	mux.HandleFunc("POST /v1/sigma/sync", write(a.syncSigma))
	mux.HandleFunc("DELETE /v1/sigma/{id}", write(a.removeSigma))
	mux.HandleFunc("GET /v1/rule-sources", read(a.listRuleSources))
	mux.HandleFunc("POST /v1/rule-sources", write(a.addRuleSource))
	mux.HandleFunc("PUT /v1/rule-sources/{name}", write(a.setRuleSource))
	mux.HandleFunc("DELETE /v1/rule-sources/{name}", write(a.removeRuleSource))
	mux.HandleFunc("POST /v1/rule-sources/{name}/sync", write(a.syncRuleSource))
	mux.HandleFunc("POST /v1/rule-sources/{name}/changes/{id}", write(a.decideRuleChange))
	mux.HandleFunc("GET /v1/rule-sources/{name}/send/{id}", read(a.previewRuleSend))
	mux.HandleFunc("POST /v1/rule-sources/{name}/send/{id}", write(a.sendRule))
	mux.HandleFunc("GET /v1/rule-hub", read(a.getRuleHub))
	mux.HandleFunc("POST /v1/rule-hub/inbox/{id}", write(a.decideHubRule))
	mux.HandleFunc("PUT /v1/rule-hub", write(a.setRuleHub))
	mux.HandleFunc("DELETE /v1/rule-hub", write(a.removeRuleHub))
	mux.HandleFunc("POST /v1/rule-hub/nodes", write(a.addHubNode))
	mux.HandleFunc("DELETE /v1/rule-hub/nodes/{id}", write(a.removeHubNode))
	mux.HandleFunc("GET /v1/bans", read(a.listBans))
	mux.HandleFunc("GET /v1/anomalies", read(a.listAnomalies))
	mux.HandleFunc("GET /v1/anomalies/{id}", read(a.getAnomaly))
	mux.HandleFunc("GET /v1/attacks", read(a.listAttacks))
	mux.HandleFunc("GET /v1/attacks/{id}", read(a.getAttack))
	mux.HandleFunc("GET /v1/patterns", read(a.listPatterns))
	mux.HandleFunc("GET /v1/nel", read(a.nelReport))
	mux.HandleFunc("GET /v1/network", read(a.networkReport))
	mux.HandleFunc("PUT /v1/network", write(a.setNetwork))
	mux.HandleFunc("DELETE /v1/network/hosts/{host}", write(a.removeNetworkHost))
	mux.HandleFunc("GET /v1/robots", read(a.robotsReport))
	mux.HandleFunc("GET /v1/robots/{host}", read(a.robotsView))
	mux.HandleFunc("POST /v1/robots/preview", read(a.previewRobots))
	mux.HandleFunc("PUT /v1/robots", write(a.setRobots))
	mux.HandleFunc("DELETE /v1/robots/hosts/{host}", write(a.removeRobots))
	mux.HandleFunc("GET /v1/rooms", read(a.roomsReport))
	mux.HandleFunc("PUT /v1/rooms/settings", write(a.setRoomSettings))
	mux.HandleFunc("DELETE /v1/rooms/settings/hosts/{host}", write(a.removeRoomHost))
	mux.HandleFunc("PUT /v1/rooms/events/{name}", write(a.setRoomEvent))
	mux.HandleFunc("DELETE /v1/rooms/events/{name}", write(a.removeRoomEvent))
	mux.HandleFunc("PUT /v1/rooms/paths/{name}", write(a.setRoomPath))
	mux.HandleFunc("DELETE /v1/rooms/paths/{name}", write(a.removeRoomPath))
	mux.HandleFunc("PUT /v1/rooms/except", write(a.setRoomExcept))
	mux.HandleFunc("GET /v1/pagescripts", read(a.pageScriptsReport))
	mux.HandleFunc("POST /v1/pagescripts/known", op(a.knownOrigin))
	mux.HandleFunc("POST /v1/pagescripts/forget", op(a.forgetOrigins))
	mux.HandleFunc("GET /v1/tls/names", read(a.tlsNames))
	mux.HandleFunc("GET /v1/edge-push", read(a.getEdgePush))
	mux.HandleFunc("POST /v1/edge-push/sync", op(a.syncEdgePush))
	mux.HandleFunc("POST /v1/bans", op(a.addBan))
	mux.HandleFunc("DELETE /v1/bans/{id}", op(a.removeBan))
	mux.HandleFunc("GET /v1/events", read(a.listEvents))
	mux.HandleFunc("GET /v1/events/summary", read(a.eventSummary))
	mux.HandleFunc("GET /v1/events/history", read(a.eventHistory))
	mux.HandleFunc("GET /v1/events/{id}", read(a.getEvent))
	mux.HandleFunc("GET /v1/events/{id}/trace", read(a.eventTrace))
	mux.HandleFunc("POST /v1/events/{id}/share", op(a.createShare))
	mux.HandleFunc("GET /v1/shares", read(a.listShares))
	mux.HandleFunc("POST /v1/shares", op(a.createShares))
	mux.HandleFunc("DELETE /v1/shares/{id}", op(a.removeShare))
	mux.HandleFunc("GET /v1/clients/{ip}", read(a.client))
	mux.HandleFunc("POST /v1/clients/{ip}/forgive", op(a.forgiveClient))
	mux.HandleFunc("POST /v1/clients/{ip}/allow", op(a.allowClient))
	mux.HandleFunc("GET /v1/swarms", read(a.swarms))
	mux.HandleFunc("GET /v1/costs", read(a.costs))
	mux.HandleFunc("GET /v1/blocklist", read(a.getBlocklist))
	mux.HandleFunc("DELETE /v1/blocklist", op(a.removeBlock))
	mux.HandleFunc("GET /v1/bypass", read(a.listBypass))
	mux.HandleFunc("POST /v1/bypass", op(a.setBypass))
	mux.HandleFunc("DELETE /v1/bypass/{host}", op(a.removeBypass))
	mux.HandleFunc("GET /v1/hosts", read(a.listHosts))
	mux.HandleFunc("POST /v1/hosts", write(a.addHosts))
	mux.HandleFunc("DELETE /v1/hosts/{name}", write(a.removeHost))
	mux.HandleFunc("GET /v1/routes", read(a.listRoutes))
	mux.HandleFunc("POST /v1/routes", write(a.addRoute))
	mux.HandleFunc("DELETE /v1/routes/{host}", write(a.removeRoute))
	// The route editor, as the dashboard has it: ctl routes show, versions,
	// plan, set and restore, the way back in over the admin port.
	adminRead := func(h http.HandlerFunc) http.HandlerFunc { return a.withRole(RoleAdmin, h) } // as on the dashboard
	mux.HandleFunc("GET /v1/routes/{host}/source", adminRead(a.routesSource))
	mux.HandleFunc("GET /v1/routes/{host}/versions", adminRead(a.routesVersions))
	mux.HandleFunc("POST /v1/routes/{host}/plan", write(a.planRoutes))
	mux.HandleFunc("POST /v1/routes/{host}/try", write(a.tryRoutes))
	mux.HandleFunc("PUT /v1/routes/{host}", write(a.saveRoutes))
	mux.HandleFunc("POST /v1/routing/confirm/{id}", write(a.confirmRoutes))
	mux.HandleFunc("GET /v1/routing/workers", adminRead(a.routingWorkers))
	mux.HandleFunc("GET /v1/backends/{name}/source", adminRead(a.backendSource))
	mux.HandleFunc("GET /v1/backends/{name}/versions", adminRead(a.backendVersions))
	mux.HandleFunc("POST /v1/backends/{name}/plan", write(a.planBackend))
	mux.HandleFunc("PUT /v1/backends/{name}", write(a.saveBackend))
	mux.HandleFunc("DELETE /v1/backends/{name}", write(a.removeBackend))
	mux.HandleFunc("GET /v1/servers", read(a.listServers))
	mux.HandleFunc("POST /v1/servers", op(a.setServer))
	mux.HandleFunc("GET /v1/cache", read(a.cacheView))
	mux.HandleFunc("POST /v1/cache/purge", op(a.purgeCache))
	mux.HandleFunc("GET /v1/bots", read(a.listBots))
	mux.HandleFunc("PUT /v1/bots/{category}", write(a.setBotRule))
	mux.HandleFunc("DELETE /v1/bots/{category}", write(a.removeBotRule))
	mux.HandleFunc("GET /v1/logins", read(a.logins))
	mux.HandleFunc("GET /v1/openapi", read(a.openapis))
	mux.HandleFunc("GET /v1/openapi/endpoints", read(a.apiEndpoints))
	mux.HandleFunc("GET /v1/openapi/draft", read(a.apiDraft))
	mux.HandleFunc("GET /v1/policies", read(a.listPolicies))
	mux.HandleFunc("POST /v1/policies", write(a.addPolicy))
	mux.HandleFunc("DELETE /v1/policies/{id}", write(a.removePolicy))
	mux.HandleFunc("GET /v1/tokens", a.withRole(RoleAdmin, a.listTokens))
	mux.HandleFunc("GET /v1/audit", a.withRole(RoleAdmin, a.listAudit))
	mux.HandleFunc("GET /v1/agent-search", read(a.agentSearch))
	mux.HandleFunc("POST /v1/agent-search/{host}/crawl", write(a.crawlNow))
	mux.HandleFunc("GET /v1/backups", a.withRole(RoleAdmin, a.listBackups))
	mux.HandleFunc("POST /v1/backups", write(a.createBackup))
	mux.HandleFunc("GET /v1/backups/{id}", a.withRole(RoleAdmin, a.getBackup))
	mux.HandleFunc("POST /v1/backups/{id}/restore", write(a.restoreBackup))
	mux.HandleFunc("GET /v1/backups/{id}/export", write(a.exportBackup)) // audited: it holds the whole configuration
	mux.HandleFunc("POST /v1/backups/{id}/export", write(a.exportBackup))
	mux.HandleFunc("POST /v1/backups/import", write(a.importBackup))
	mux.HandleFunc("DELETE /v1/backups/{id}", write(a.removeBackup))
	mux.HandleFunc("POST /v1/tokens", write(a.createToken))
	mux.HandleFunc("DELETE /v1/tokens/{id}", write(a.removeToken))
	mux.HandleFunc("GET /v1/mcp/grants", a.withRole(RoleAdmin, a.listMCPGrants))
	mux.HandleFunc("DELETE /v1/mcp/grants/{id}", write(a.endMCPGrant))
	mux.HandleFunc("GET /v1/mcp/proposals", a.withRole(RoleAdmin, a.listProposals))
	mux.HandleFunc("POST /v1/mcp/proposals/{id}/reject", write(a.rejectProposal)) // confirmed only on the dashboard, by a person
	mux.HandleFunc("GET /v1/mcp/endpoints", read(a.listMCPEndpoints))
	mux.HandleFunc("POST /v1/mcp/endpoints", write(a.addMCPEndpoint))
	mux.HandleFunc("PUT /v1/mcp/endpoints/{name...}", write(a.setMCPEndpoint))
	mux.HandleFunc("DELETE /v1/mcp/endpoints/{name...}", write(a.removeMCPEndpoint))
	mux.HandleFunc("POST /v1/mcp/allow", write(a.allowMCP))
	mux.HandleFunc("GET /v1/openapi/apis", read(a.listAPIsConfig))
	mux.HandleFunc("POST /v1/openapi/apis", write(a.addOpenAPI))
	mux.HandleFunc("PUT /v1/openapi/apis/{name...}", write(a.setOpenAPI))
	mux.HandleFunc("DELETE /v1/openapi/apis/{name...}", write(a.removeOpenAPI))
	return mux
}

type auditKey struct{}

type auditNote struct{ attrs []any }

// note adds details to the audit record of the current admin request.
func note(r *http.Request, kv ...any) {
	if n, ok := r.Context().Value(auditKey{}).(*auditNote); ok {
		n.attrs = append(n.attrs, kv...)
	}
}

type statusWriter struct {
	http.ResponseWriter
	code int
}

func (w *statusWriter) WriteHeader(code int) {
	w.code = code
	w.ResponseWriter.WriteHeader(code)
}

// audited logs every request made with the admin token to the audit
// stream: what was changed, by which peer, and whether it worked.
func (a *API) audited(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		n := &auditNote{}
		sw := &statusWriter{ResponseWriter: w, code: http.StatusOK}
		// Written even when the handler panics: a change that broke
		// half way is the one the log must not miss.
		defer func() {
			p := recover()
			if p != nil {
				sw.code = http.StatusInternalServerError
				n.attrs = append(n.attrs, "panic", fmt.Sprint(p))
			}
			level := slog.LevelInfo
			if sw.code >= 400 {
				level = slog.LevelWarn
			}
			attrs := append(append([]any{logship.StreamKey, logship.StreamAudit, "action", r.Pattern, "status", sw.code},
				a.remote(r)...), n.attrs...)
			a.auditLog().Log(r.Context(), level, "admin api: "+r.Pattern, attrs...)
			if p != nil {
				panic(p) // net/http logs it and closes the connection, as before
			}
		}()
		h(sw, r.WithContext(context.WithValue(r.Context(), auditKey{}, n)))
	}
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	_ = enc.Encode(v)
}

func writeErr(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}

// failed answers a change that could not be made: 503 while a cluster is
// configured and Redis has not answered yet (the change would be lost when
// it does), 500 otherwise.
func failed(w http.ResponseWriter, err error) {
	if errors.Is(err, state.ErrNotShared) {
		w.Header().Set("Retry-After", "5")
		writeErr(w, http.StatusServiceUnavailable, err.Error())
		return
	}
	writeErr(w, http.StatusInternalServerError, err.Error())
}

// Status is the response of GET /v1/status.
type Status struct {
	Version   string            `json:"version"`
	Uptime    string            `json:"uptime"`
	Rules     map[string]int    `json:"rules"`
	Counters  map[string]uint64 `json:"counters"`
	Clients   int               `json:"tracked_clients"`
	Bans      int               `json:"bans"`
	Dropped   uint64            `json:"events_dropped"`
	Threshold engine.Thresholds `json:"thresholds"`
	// Labyrinth: a rule loaded (in enforce or shadow) may send requests into
	// the labyrinth, so the dashboard offers its filter.
	Labyrinth bool `json:"labyrinth,omitempty"`
	// Node is this worker's name and Nodes every worker sharing its data
	// directory, this one first (only with cluster.node). Counters,
	// tracked clients and uptime are this worker's own.
	Node  string        `json:"node,omitempty"`
	Nodes []events.Node `json:"nodes,omitempty"`
	// SigmaSync is set with sigma.sync.dir.
	SigmaSync *SigmaSync `json:"sigma_sync,omitempty"`
	// Feeds are the address lists, with geoip.asn_database's state in Networks.
	Feeds []feed.Status `json:"feeds,omitempty"`
	// BotLists are the address lists bot operators publish, which verify
	// their bots' claims.
	BotLists *verify.Status `json:"bot_lists,omitempty"`
	Networks string         `json:"networks,omitempty"`
	// ProxyProof is what the requests through proxy_proof's named proxies
	// proved on this worker.
	ProxyProof []edge.ProofStatus `json:"proxy_proof,omitempty"`
	// ProxyLists are the ranges fetched for the named proxies whose proof is
	// required (proxy_lists).
	ProxyLists cdnlist.Status `json:"proxy_lists,omitempty"`
	// Hosts are the names tempeh serves: hosts from tempeh.yaml, then those
	// added at runtime. Empty: any.
	Hosts []string `json:"hosts,omitempty"`
	// LogOutputs are logging.outputs and how each is doing.
	LogOutputs []logship.OutputStatus `json:"log_outputs,omitempty"`
	// Storage is where this worker keeps each kind of state.
	Storage []Storage `json:"storage,omitempty"`
	// Privacy says how client addresses are kept: "" as they are, or
	// pseudonymized with the day of the key in use.
	Privacy string `json:"privacy,omitempty"`
	// History names where decisions older than the ring are read back
	// from (events.history): "graylog", "loki", "opensearch",
	// "elasticsearch", or "".
	History string `json:"history,omitempty"`
	// HistoryOff says why events.history is set and off.
	HistoryOff string `json:"history_off,omitempty"`
	// Upstreams are the addresses requests go to, the main upstream's and
	// the routes', and whether this worker sends them requests.
	Upstreams []edge.UpstreamTarget `json:"upstreams,omitempty"`
	// TLSLinks are the TLS connections this worker opened itself, the
	// upstream's, Redis' and the log system's among them, with how their
	// latest handshake went: post-quantum or classical.
	TLSLinks []tlslink.Link `json:"tls_links,omitempty"`
	// Cluster is how the workers share their state, with cluster.node.
	Cluster *ClusterStatus `json:"cluster,omitempty"`
	// EdgePush is how the bans handed on to a CDN stand (edge_push), while
	// it is on: GET /v1/edge-push names each.
	EdgePush *edgepush.Report `json:"edge_push,omitempty"`
	// Lookups are the services' lookups turned on in tempeh.yaml: how
	// each stands, and the fields the search takes of it.
	Lookups []LookupState `json:"lookups,omitempty"`
}

// ClusterStatus is how the workers share their state: through Redis
// (cluster.redis), with how often and when this worker last did it whole,
// or through the data directory they share.
type ClusterStatus struct {
	Via    string    `json:"via"`             // "redis" or "files"
	Up     bool      `json:"up"`              // Redis answered the last exchange; true for files
	Every  string    `json:"every,omitempty"` // cluster.sync
	Synced time.Time `json:"synced,omitzero"` // the last exchange with Redis that worked
}

// Storage is where one kind of state lives: file, redis, memory (or a
// mix, memory+redis), with the paths or keys and a note.
type Storage struct {
	What   string `json:"what"`
	Where  string `json:"where"`
	Detail string `json:"detail,omitempty"`
	Note   string `json:"note,omitempty"`
}

func (a *API) counters() map[string]uint64 {
	c := &a.Edge.Counters
	return map[string]uint64{
		"requests":      c.Requests.Load(),
		"allowed":       c.Allowed.Load(),
		"blocked":       c.Blocked.Load(),
		"tarpitted":     c.Tarpitted.Load(),
		"challenged":    c.Challenged.Load(),
		"labyrinth":     c.Labyrinth.Load(),
		"solved":        c.ChallengesSolved.Load(),
		"tokens":        c.TokensRedeemed.Load(),
		"ban_hits":      c.BannedHits.Load(),
		"shadow_blocks": c.ShadowBlocks.Load(),
		"engine_errors": c.EngineErrors.Load(),
		"upstream_errs": c.UpstreamErrs.Load(),
		"limited":       c.Limited.Load(),
	}
}

func (a *API) status(w http.ResponseWriter, _ *http.Request) {
	rs := a.Edge.Engine.Rules()
	rules := map[string]int{}
	maze := false
	for _, r := range rs.Rules {
		m := r.Meta()
		rules[m.Source+"/"+string(m.Mode)]++
		maze = maze || m.Action == engine.ActionLabyrinth && m.Mode != engine.ModeOff
	}
	st := Status{
		Version:   a.Version,
		Uptime:    time.Since(a.Started).Round(time.Second).String(),
		Rules:     rules,
		Counters:  a.counters(),
		Clients:   a.Edge.Tracker.Len(),
		Bans:      len(a.Edge.Bans.List()),
		Dropped:   a.Edge.Events.Dropped.Load(),
		Threshold: rs.Thresholds,
		Labyrinth: maze || a.Edge.Counters.Labyrinth.Load() > 0,
	}
	if nodes := a.Edge.Events.Nodes(); nodes[0].Name != "" {
		nodes[0].Version, nodes[0].Started = a.Version, a.Started.UTC() // this worker knows its own
		st.Node, st.Nodes = nodes[0].Name, nodes
		st.Cluster = &ClusterStatus{Via: "files", Up: true}
		if c := a.Config(); c != nil && c.Cluster.Sync > 0 {
			st.Cluster.Every = c.Cluster.Sync.String()
		}
		if a.Cluster != nil {
			st.Cluster.Via, st.Cluster.Up, st.Cluster.Synced = "redis", a.Cluster.Up(), a.Cluster.Synced().UTC()
			st.Cluster.Every = a.Cluster.Every().String()
		}
	}
	if a.SigmaSync != nil {
		st.SigmaSync = a.SigmaSync.Status()
	}
	st.Feeds = a.Edge.Feeds.Status()
	if id := a.Edge.Identity; id != nil && id.Ranges != nil {
		bl := id.Ranges.Status()
		st.BotLists = &bl
	}
	st.ProxyProof = a.Edge.ProofStatus()
	st.ProxyLists = a.Edge.CDN.Status()
	fromConfig, added := a.Edge.HostsList()
	st.Hosts = append(append([]string{}, fromConfig...), added...)
	if a.Edge.Networks.Loaded() {
		st.Networks = a.Edge.Networks.Info()
	}
	if a.LogShipper != nil {
		st.LogOutputs = a.LogShipper.Status()
	}
	if a.Storage != nil {
		st.Storage = a.Storage()
	}
	st.Upstreams = a.Edge.UpstreamTargets()
	st.TLSLinks = tlslink.Default.List()
	st.Lookups = a.lookupStates()
	if rep := a.EdgePush.Report(false); !rep.Idle() {
		st.EdgePush = &rep
	}
	if p := a.Edge.Privacy; p != nil {
		st.Privacy = "pseudonymized, key of " + p.Day()
	}
	if a.History != nil {
		st.History = a.History.Name()
	}
	st.HistoryOff = a.HistoryOff
	writeJSON(w, http.StatusOK, st)
}

// testLogs sends every log output a test record and reports how each
// fared within a few seconds.
func (a *API) testLogs(w http.ResponseWriter, r *http.Request) {
	var out []logship.OutputStatus
	if a.LogShipper != nil {
		out = a.LogShipper.Test(a.Config().Cluster.Node, 3*time.Second)
	}
	// Each output sent a test record: which, and how it went.
	results := make([]string, len(out))
	for i, o := range out {
		results[i] = o.Name + "=" + o.State
	}
	note(r, "outputs", strings.Join(results, ","))
	if len(out) == 0 {
		writeErr(w, http.StatusNotFound, "no logging.outputs are running: they are read at startup, so restart tempeh after adding one")
		return
	}
	writeJSON(w, http.StatusOK, out)
}

func (a *API) metrics(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/plain; version=0.0.4")
	a.Edge.WriteMetrics(w)
	a.EdgePush.WriteMetrics(w)
	if a.LogShipper != nil {
		a.LogShipper.WriteMetrics(w)
	}
}

// RuleView is a loaded rule as GET /v1/rules lists it: with every worker's
// hits, and for one in shadow what it would have done enforced this week
// (internal/rollout).
type RuleView struct {
	engine.RuleStat
	IfEnforced *rollout.Check `json:"if_enforced,omitempty"`
}

func (a *API) rules(w http.ResponseWriter, r *http.Request) {
	src := r.URL.Query().Get("source")
	out := []RuleView{}
	rs := a.Edge.Engine.Rules()
	for _, st := range rs.Stats() {
		if src == "" || st.Source == src {
			st.Hits = a.RuleHits.Total(st.ID, st.Hits) // every worker's, since the rule was added
			v := RuleView{RuleStat: st}
			if st.Mode == engine.ModeShadow && a.Edge.Rollout != nil {
				ver, _ := rs.Version(st.ID)
				c := a.Edge.Rollout.Check(st.ID, ver)
				v.IfEnforced = &c
			}
			out = append(out, v)
		}
	}
	writeJSON(w, http.StatusOK, out)
}

// ReloadResult is the response of POST /v1/reload.
type ReloadResult struct {
	Policies     int          `json:"policies"`
	Sigma        int          `json:"sigma"`
	SigmaSkipped int          `json:"sigma_skipped"`
	Errors       []string     `json:"errors,omitempty"`
	SigmaFailed  []sigmaIssue `json:"sigma_failed,omitempty"`
	// Warnings names rules that would refuse ordinary large requests for
	// their cost, APIs whose requests can go to several routes, and
	// dashboard.roles entries that name more, or less, than they seem.
	Warnings []string `json:"warnings,omitempty"`
	// Restart names what changed in tempeh.yaml that only a restart takes up.
	Restart []string `json:"restart,omitempty"`
}

type sigmaIssue struct {
	File   string `json:"file"`
	Reason string `json:"reason"`
}

func (a *API) reload(w http.ResponseWriter, r *http.Request) {
	d, err := a.Reload()
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	res := ReloadResult{Policies: d.Policies, Sigma: len(d.Sigma.Loaded), SigmaSkipped: len(d.Sigma.Skipped), Restart: d.Restart,
		Warnings: d.PolicyWarnings}
	note(r, "policies", res.Policies, "sigma", res.Sigma, "failed", len(d.PolicyErrors)+len(d.Sigma.Failed))
	for _, e := range d.PolicyErrors {
		res.Errors = append(res.Errors, e.Error())
	}
	for _, f := range d.Sigma.Failed {
		res.SigmaFailed = append(res.SigmaFailed, sigmaIssue{f.File, f.Reason})
	}
	writeJSON(w, http.StatusOK, res)
}

// listBans lists the active bans. A ban made before bans kept their country,
// or without one known then, gets the GeoIP database's if it has one.
func (a *API) listBans(w http.ResponseWriter, _ *http.Request) {
	bans := a.Edge.Bans.List()
	for i := range bans {
		if bans[i].Country == "" {
			if addr, ok := banAddr(bans[i].Kind, bans[i].Value); ok {
				bans[i].Country = a.Edge.Geo.Country(addr)
			}
		}
	}
	writeJSON(w, http.StatusOK, bans)
}

// BanRequest is the body of POST /v1/bans.
type BanRequest struct {
	Kind   string `json:"kind"`
	Value  string `json:"value"`
	Reason string `json:"reason"`
	TTL    string `json:"ttl"` // Go duration, e.g. "1h"; empty: permanent
}

func (a *API) addBan(w http.ResponseWriter, r *http.Request) {
	var req BanRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	var ttl time.Duration
	if req.TTL != "" {
		var err error
		if ttl, err = time.ParseDuration(req.TTL); err != nil || ttl < 0 {
			writeErr(w, http.StatusBadRequest, "invalid ttl")
			return
		}
	}
	if privacy.IsPseudonym(req.Value) {
		// A client the dashboard shows by its pseudonym: banned by its address.
		addr, err := a.addrOf(req.Value)
		if err != nil || req.Kind != "ip" {
			writeErr(w, http.StatusBadRequest, "a pseudonym is banned as kind ip, for a client this worker saw today or yesterday")
			return
		}
		req.Value = addr.String()
	}
	// Who made a ban is told by its reason: an MCP client's, which one may
	// lift (tempeh_unban), and tempeh's own for a client's reputation, which
	// one may lift too and which counts towards state.offender_bans.max_active,
	// or for following the agent canary. Nobody else's starts so.
	_, fromMCP := r.Context().Value(mcpGrantKey{}).(state.MCPGrant)
	switch {
	case !fromMCP && strings.HasPrefix(req.Reason, mcpReason):
		writeErr(w, http.StatusBadRequest, "reason: "+strings.TrimSpace(mcpReason)+" at its start marks what an MCP client banned")
		return
	case strings.HasPrefix(req.Reason, state.OffenderReason):
		writeErr(w, http.StatusBadRequest, "reason: "+strings.TrimSpace(state.OffenderReason)+" at its start marks what tempeh banned for a client's reputation")
		return
	case strings.HasPrefix(req.Reason, state.CanaryReason):
		writeErr(w, http.StatusBadRequest, "reason: "+strings.TrimSpace(state.CanaryReason)+" at its start marks what tempeh banned for following the agent canary")
		return
	}
	if req.Kind == "swarm" && a.Edge.Swarms == nil {
		writeErr(w, http.StatusBadRequest, "swarms are disabled (swarms.enabled in tempeh.yaml)")
		return
	}
	ban, err := a.Edge.Bans.AddFrom(req.Kind, req.Value, req.Reason, a.banCountry(req.Kind, req.Value), ttl)
	note(r, "kind", req.Kind, "value", a.shown(req.Value), "ttl", req.TTL, "reason", req.Reason)
	if errors.Is(err, state.ErrTooManyBans) {
		writeErr(w, http.StatusConflict, err.Error())
		return
	}
	if errors.Is(err, state.ErrNotShared) {
		failed(w, err)
		return
	}
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if a.Edge.Notifier.Enabled(notify.Ban) {
		exp := "permanent"
		if !ban.Expires.IsZero() {
			exp = "for " + time.Until(ban.Expires).Round(time.Second).String()
		}
		a.Edge.Notifier.Notify(notify.Event{Kind: notify.Ban, Severity: notify.Info,
			Title: "ban " + ban.Kind + " " + notify.Untrusted(a.shown(ban.Value), 80),
			Lines: []string{exp + ", reason: " + notify.Untrusted(ban.Reason, 120)}})
	}
	note(r, "ban_id", ban.ID)
	writeJSON(w, http.StatusCreated, ban)
}

func (a *API) removeBan(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	note(r, "ban_id", id)
	var lifted *state.Ban
	for _, b := range a.Edge.Bans.List() {
		if b.ID == id && strings.HasPrefix(b.Reason, state.OffenderReason) {
			lifted = &b
		}
	}
	ok, err := a.Edge.Bans.Remove(id)
	switch {
	case err != nil:
		failed(w, err)
	case !ok:
		writeErr(w, http.StatusNotFound, "no such ban")
	default:
		if lifted != nil {
			// A ban tempeh made for the client's reputation: lifted, the client
			// starts over, or its next request would ban it again, for longer.
			if p, err := netip.ParsePrefix(lifted.Value); err == nil {
				_, _ = a.startOver(p.Addr())
			} else if addr, err := netip.ParseAddr(lifted.Value); err == nil {
				_, _ = a.startOver(addr)
			}
		}
		w.WriteHeader(http.StatusNoContent)
	}
}

// startOver lets a client start over: the bans tempeh made for its
// reputation are lifted, its count of them and its reputation cleared.
// Bans an operator made stay: they have their own way out. It returns the
// ids of the bans it lifted, and why one could not be.
func (a *API) startOver(addr netip.Addr) (lifted []string, err error) {
	for _, id := range a.offenderBans(addr) {
		switch ok, e := a.Edge.Bans.Remove(id); {
		case e != nil:
			err = e
		case ok:
			lifted = append(lifted, id)
		}
	}
	if _, e := a.Edge.Offenders.Forget(state.OffenderKey(addr)); err == nil {
		err = e
	}
	a.Edge.Tracker.Forgive(addr)
	return lifted, err
}

// startsOver lets a client start over and answers the request that asked for it.
func (a *API) startsOver(w http.ResponseWriter, r *http.Request, addr netip.Addr) {
	lifted, err := a.startOver(addr)
	if len(lifted) > 0 {
		note(r, "ban_id", strings.Join(lifted, ","))
	}
	if err != nil {
		failed(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// offenderBans are the ids of the bans tempeh made for a client's reputation.
func (a *API) offenderBans(addr netip.Addr) []string {
	p := state.OffenderKey(addr)
	var ids []string
	for _, b := range a.Edge.Bans.List() {
		if strings.HasPrefix(b.Reason, state.OffenderReason) && (b.Value == p.String() || b.Value == p.Addr().String()) {
			ids = append(ids, b.ID)
		}
	}
	return ids
}

func (a *API) offenderBanned(addr netip.Addr) bool { return len(a.offenderBans(addr)) > 0 }

// listEvents supports the filters of eventFilter and ?limit=, and pages with
// ?before=<request id>. X-Total-Count and X-Offset report the matching
// events in memory and the page's position.
func (a *API) listEvents(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	limit, _ := strconv.Atoi(q.Get("limit"))
	if limit <= 0 || limit > 1000 {
		limit = 50
	}
	filter, err := a.eventFilter(q)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	evs, offset, total := a.Edge.Events.Page(limit, q.Get("before"), filter)
	w.Header().Set("X-Total-Count", strconv.Itoa(total))
	w.Header().Set("X-Offset", strconv.Itoa(offset))
	if evs == nil {
		evs = []events.Event{}
	}
	writeJSON(w, http.StatusOK, evs)
}

// eventFilter reads ?action= (allow|challenge|tarpit|block|shadow), ?ip=,
// ?rule=, ?country=, ?asn= (24940 or AS24940), ?host=, ?path= (as the top-N
// tables list it), ?category= (unknown for none), ?status= (404, or a class:
// 4xx), ?mcp= (an endpoint, or a call as the MCP calls list names it),
// ?bot= with ?verified= (yes, no: not verified, unverifiable), ?q= (a query
// in Lucene's syntax: package search) and ?time= (as timestamp: takes it:
// >=now-1h, [2026-11-30 TO 2026-12-01]), its dates in ?tz= (an IANA zone,
// UTC without one).
func eventFilter(q url.Values) (func(*events.Event) bool, error) { return eventFilterAt(q, time.Now()) }

// eventFilterAt is eventFilter with now what the times count from, so a
// search of older decisions narrows by the same window the filter takes.
func eventFilterAt(q url.Values, now time.Time) (func(*events.Event) bool, error) {
	action, ip, rule, country := q.Get("action"), q.Get("ip"), q.Get("rule"), strings.ToUpper(q.Get("country"))
	host, path := stats.Host(q.Get("host")), q.Get("path")
	loc, err := zone(q.Get("tz"))
	if err != nil {
		return nil, err
	}
	query, err := search.ParseIn(q.Get("q"), now, loc)
	if err != nil {
		return nil, errors.New("q: " + err.Error())
	}
	var during *search.Query
	if v := q.Get("time"); v != "" {
		if during, err = search.ParseTime(v, now, loc); err != nil {
			return nil, errors.New("time: " + strings.TrimPrefix(err.Error(), "timestamp: "))
		}
	}
	category, mcpCall, bot, verified := q.Get("category"), q.Get("mcp"), q.Get("bot"), q.Get("verified")
	if category == "unknown" {
		category = "" // as the category list names clients without one
	}
	statusLo, statusHi := 0, 0
	if s := strings.ToLower(q.Get("status")); s != "" {
		if len(s) == 3 && s[1:] == "xx" && s[0] >= '1' && s[0] <= '5' {
			statusLo = int(s[0]-'0') * 100
			statusHi = statusLo + 99
		} else if n, err := strconv.Atoi(s); err == nil && n >= 100 && n <= 599 {
			statusLo, statusHi = n, n
		} else {
			return nil, errors.New("status: a code such as 404, or a class such as 4xx")
		}
	}
	switch verified {
	case "", "yes", "no", "unverifiable":
	default:
		return nil, errors.New("verified: yes, no or unverifiable")
	}
	// ip: one address, or a network (203.0.113.0/24, 2001:db8:1::/64).
	var ipNet netip.Prefix
	pseudonym := "" // ip= as privacy.addresses: pseudonymize names a client
	if privacy.IsPseudonym(ip) {
		pseudonym = ip
	} else if ip != "" {
		p, err := netip.ParsePrefix(ip)
		if err != nil {
			a, aerr := netip.ParseAddr(ip)
			if aerr != nil {
				return nil, errors.New("ip: an address, or a network such as 203.0.113.0/24")
			}
			p = netip.PrefixFrom(a.Unmap(), a.Unmap().BitLen())
		}
		ipNet = netip.PrefixFrom(p.Addr().Unmap(), min(p.Bits(), p.Addr().Unmap().BitLen())).Masked()
	}
	// api: the API as openapi.apis names it; op: one of its operations, as
	// the trace names it, or "unknown" for what the document lacks.
	apiName, op := q.Get("api"), q.Get("op")
	// backend: the route that took the request (req.backend); "-" for the
	// main upstream and unnamed routes.
	backend := q.Get("backend")
	var asn uint64
	if s := q.Get("asn"); s != "" {
		var err error
		if asn, err = strconv.ParseUint(strings.TrimPrefix(strings.ToUpper(s), "AS"), 10, 32); err != nil || asn == 0 {
			return nil, errors.New("invalid asn")
		}
	}
	return func(e *events.Event) bool {
		switch {
		case action == "shadow":
			if e.Decision.ShadowAction == e.Decision.Action {
				return false
			}
		case action != "" && string(e.Decision.Action) != action:
			return false
		}
		if pseudonym != "" {
			if e.Request.ClientIP != pseudonym {
				return false
			}
		} else if ip != "" {
			a, err := netip.ParseAddr(e.Request.ClientIP)
			if err != nil || !ipNet.Contains(a.Unmap()) {
				return false
			}
		}
		if apiName != "" && e.Request.API.Name != apiName {
			return false
		}
		if backend == "-" && e.Request.Backend != "" || backend != "" && backend != "-" && e.Request.Backend != backend {
			return false
		}
		switch {
		case op == "unknown":
			if e.Request.API.Unknown == "" {
				return false
			}
		case op != "" && e.Request.API.Operation != op:
			return false
		}
		if rule != "" && !matched(e, rule) {
			return false
		}
		if country != "" && e.Request.Client.Country != country {
			return false
		}
		if asn != 0 && uint64(e.Request.Client.ASN) != asn {
			return false
		}
		if host != "" && stats.Host(e.Request.Host) != host {
			return false
		}
		if path != "" && stats.PathKey(e.Request.Path) != path {
			return false
		}
		c := &e.Request.Client
		if q.Has("category") && c.Category != category {
			return false
		}
		if statusLo != 0 && (e.Request.Status < statusLo || e.Request.Status > statusHi) {
			return false
		}
		if mcpCall != "" && e.Request.MCP.Endpoint != mcpCall && edge.MCPCall(&e.Request.MCP) != mcpCall {
			return false
		}
		if bot != "" && !strings.EqualFold(c.Bot, bot) {
			return false
		}
		if verified != "" && c.Bot == "" {
			return false // whether a claim held asks for a claim
		}
		switch verified {
		case "yes":
			if !c.BotVerified {
				return false
			}
		case "no":
			if c.BotVerified || !c.Verifiable {
				return false
			}
		case "unverifiable":
			if c.BotVerified || c.Verifiable {
				return false
			}
		}
		if !during.Match(e) || !query.Match(e) {
			return false
		}
		return true
	}, nil
}

// zone reads ?tz=: an IANA zone (Europe/Vienna) a query's dates without an
// offset are in, as the dashboard sends the browser's; UTC without one.
// Local is refused: what the server's clock is set to says nothing about
// whoever asks. Only a name as the zone database spells it is read
// (letters, digits, '_', '-' and '+' between single slashes): a system's
// zoneinfo directory would take ./Europe/Vienna or Europe//Vienna too,
// each a new name to keep.
func zone(name string) (*time.Location, error) {
	if name == "" {
		return time.UTC, nil
	}
	if len(name) > 64 || name == "Local" || !zoneName(name) {
		return nil, errors.New("tz: a time zone such as Europe/Vienna or UTC")
	}
	if loc, ok := zones.Load(name); ok {
		return loc.(*time.Location), nil
	}
	loc, err := time.LoadLocation(name)
	if err != nil {
		return nil, errors.New("tz: a time zone such as Europe/Vienna or UTC")
	}
	// Bounded however a file system folds the names' case: past
	// maxZones a zone is read each time it is asked for.
	if zoneCount.Load() < maxZones {
		if _, loaded := zones.LoadOrStore(name, loc); !loaded {
			zoneCount.Add(1) // counted once, however many read it at once
		}
	}
	return loc, nil
}

// zoneName reports whether name is spelled as the zone database spells
// its names.
func zoneName(name string) bool {
	for _, seg := range strings.Split(name, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return false
		}
		for _, c := range seg {
			if !('a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9' || c == '_' || c == '-' || c == '+') {
				return false
			}
		}
	}
	return true
}

// zones are the zones ?tz= named, read once each, at most maxZones (the
// zone database has some 600 names).
var (
	zones     sync.Map
	zoneCount atomic.Int64
)

const maxZones = 1024

func matched(e *events.Event, rule string) bool {
	for _, m := range e.Decision.Matches {
		if m.Rule == rule && !m.Overruled {
			return true
		}
	}
	for _, m := range e.ResponseMatches {
		if m.Rule == rule && !m.Overruled {
			return true
		}
	}
	return false
}

func (a *API) getEvent(w http.ResponseWriter, r *http.Request) {
	ev, ok := a.Edge.Events.Get(r.PathValue("id"))
	if !ok {
		writeErr(w, http.StatusNotFound, "event not in memory (it may be older than the ring buffer; check the event log file)")
		return
	}
	writeJSON(w, http.StatusOK, ev)
}

// eventTrace is one decision as text, as tempeh ctl why prints it.
func (a *API) eventTrace(w http.ResponseWriter, r *http.Request) {
	ev, ok := a.Edge.Events.Get(r.PathValue("id"))
	if !ok {
		writeErr(w, http.StatusNotFound, "event not in memory (it may be older than the ring buffer; check the event log file)")
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	explain.Write(w, &ev)
}

func (a *API) client(w http.ResponseWriter, r *http.Request) {
	addr, ok := a.clientAddr(w, r)
	if !ok {
		return
	}
	st, ok := a.Edge.Tracker.Lookup(addr)
	if !ok {
		writeErr(w, http.StatusNotFound, "client not tracked")
		return
	}
	writeJSON(w, http.StatusOK, st)
}

// Swarms is the answer of /v1/swarms: the swarms of the last minute with
// the most clients, as this worker counts them.
type Swarms struct {
	Node    string          `json:"node,omitempty"`
	Tracked int             `json:"tracked"`
	Swarms  []swarm.Summary `json:"swarms"`
}

func (a *API) swarms(w http.ResponseWriter, r *http.Request) {
	if a.Edge.Swarms == nil {
		writeErr(w, http.StatusNotFound, "swarms are disabled")
		return
	}
	top, _ := strconv.Atoi(r.URL.Query().Get("top"))
	if top <= 0 || top > 200 {
		top = 20
	}
	out := Swarms{Node: a.Edge.Events.Nodes()[0].Name, Tracked: a.Edge.Swarms.Len(),
		Swarms: a.Edge.Swarms.Top(stats.Host(r.URL.Query().Get("host")), top)}
	if out.Swarms == nil {
		out.Swarms = []swarm.Summary{}
	}
	for i := range out.Swarms {
		s := &out.Swarms[i]
		if ban := a.Edge.Bans.Find(state.Identity{Swarm: s.ID, Host: s.Host}); ban != nil {
			s.Ban = ban.ID
		}
	}
	writeJSON(w, http.StatusOK, out)
}

// Costs is the answer of /v1/costs: the most expensive routes this worker
// learned, compared with their host's typical request.
type Costs struct {
	Node   string           `json:"node,omitempty"`
	Routes []cost.RouteCost `json:"routes"`
}

func (a *API) costs(w http.ResponseWriter, r *http.Request) {
	if a.Edge.Costs == nil {
		writeErr(w, http.StatusNotFound, "cost learning is off")
		return
	}
	top, _ := strconv.Atoi(r.URL.Query().Get("top"))
	if top <= 0 || top > 200 {
		top = 20
	}
	out := Costs{Node: a.Edge.Events.Nodes()[0].Name, Routes: a.Edge.Costs.Top(stats.Host(r.URL.Query().Get("host")), top)}
	if out.Routes == nil {
		out.Routes = []cost.RouteCost{}
	}
	writeJSON(w, http.StatusOK, out)
}
