// Package config loads tempeh's YAML configuration and builds the rule set
// it describes.
package config

import (
	"bytes"
	"errors"
	"fmt"
	"hash/fnv"
	"io"
	"maps"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"gopkg.in/yaml.v3"

	"github.com/0x3e4/tempeh/internal/audit"
	"github.com/0x3e4/tempeh/internal/body"
	"github.com/0x3e4/tempeh/internal/certs"
	"github.com/0x3e4/tempeh/internal/classify"
	"github.com/0x3e4/tempeh/internal/cost"
	"github.com/0x3e4/tempeh/internal/edgepush"
	"github.com/0x3e4/tempeh/internal/engine"
	"github.com/0x3e4/tempeh/internal/events"
	"github.com/0x3e4/tempeh/internal/feed"
	"github.com/0x3e4/tempeh/internal/intel"
	"github.com/0x3e4/tempeh/internal/login"
	"github.com/0x3e4/tempeh/internal/logship"
	"github.com/0x3e4/tempeh/internal/lookup"
	"github.com/0x3e4/tempeh/internal/mcp"
	"github.com/0x3e4/tempeh/internal/nel"
	"github.com/0x3e4/tempeh/internal/notify"
	"github.com/0x3e4/tempeh/internal/onion"
	"github.com/0x3e4/tempeh/internal/openapi"
	"github.com/0x3e4/tempeh/internal/page"
	"github.com/0x3e4/tempeh/internal/pagescripts"
	"github.com/0x3e4/tempeh/internal/policy"
	"github.com/0x3e4/tempeh/internal/room"
	"github.com/0x3e4/tempeh/internal/rulesource"
	"github.com/0x3e4/tempeh/internal/sigma"
	"github.com/0x3e4/tempeh/internal/state"
	"github.com/0x3e4/tempeh/internal/verify"
)

// Config is the whole configuration file.
type Config struct {
	Listen struct {
		HTTP  string `yaml:"http"`
		HTTPS string `yaml:"https"`
		// ProxyProtocol accepts the PROXY protocol (v1 and v2) from
		// trusted_proxies: a TCP load balancer in front passes on the
		// client address that way and leaves TLS to tempeh, so JA4 and
		// kernel blocking keep working. Connections from those peers must
		// then start with the header; other peers connect as usual.
		ProxyProtocol bool `yaml:"proxy_protocol"`
		// Onion serves an onion service: tor's HiddenServicePort points
		// here, with HiddenServiceExportCircuitID haproxy, so every
		// connection starts with a PROXY header naming the visitor's
		// circuit. Connections without one, or naming another address,
		// are closed: whoever reaches the port can at most pose as a
		// circuit. Plain HTTP; the onion service is the encryption. Read
		// at startup.
		Onion string `yaml:"onion"`
		// Drain is how long tempeh goes on serving after SIGTERM before it
		// closes its listeners: connections close after each answer, and
		// /healthz says draining, so a load balancer moves clients to other
		// workers before this one stops taking them. 0: close at once.
		Drain time.Duration `yaml:"drain"`
		// HTTP3 serves HTTP/3 (QUIC) on the UDP port of listen.https, and
		// announces it with Alt-Svc on HTTPS answers: for tempeh as the
		// first hop, without a CDN or UDP load balancer that hides the
		// client in front. HTTP3Port is the public UDP port Alt-Svc names
		// (default: listen.https's port). Above HTTP3Retry new
		// connections a second, a client must prove its address with a
		// Retry first (0: always). No 0-RTT: it can be replayed. Read at
		// startup.
		HTTP3      bool `yaml:"http3"`
		HTTP3Port  int  `yaml:"http3_port"`
		HTTP3Retry int  `yaml:"http3_retry"`
	} `yaml:"listen"`
	// TLS holds the certificates for listen.https. A client gets the one
	// for the name it asks for (SNI), else one whose wildcard covers it,
	// else Cert, else the first. The files are checked every Reload and on
	// every config reload, so a renewed certificate needs no restart; so
	// are the lists.
	TLS struct {
		Cert         string       `yaml:"cert"`
		Key          string       `yaml:"key"`
		Certificates []certs.Pair `yaml:"certificates"`
		// Dir holds a subdirectory per certificate with fullchain.pem and
		// privkey.pem, as certbot's live directory does.
		Dir        string        `yaml:"dir"`
		Reload     time.Duration `yaml:"reload"`      // 0: only on config reload
		SelfSigned bool          `yaml:"self_signed"` // generate a certificate if none is configured (testing only)
		// RequirePostQuantum names the hosts whose clients must agree a
		// post-quantum key exchange: TLS 1.3 with an ML-KEM group, over
		// HTTPS and HTTP/3. A host name, *.domain for its subdomains, or
		// "*" for every name and connections without one.
		RequirePostQuantum []string `yaml:"require_post_quantum"`
	} `yaml:"tls"`
	// Upstream is where requests go: a URL, or a list of URLs that serve the
	// same sites, which tempeh spreads requests over (docs "Several
	// upstreams").
	Upstream Upstreams `yaml:"upstream"`
	// UpstreamFailTimeout is how long an address of an upstream with
	// several is left out after it failed to answer (default 10s).
	UpstreamFailTimeout time.Duration `yaml:"upstream_fail_timeout"`
	// UpstreamHealth checks each address of the upstream (docs "Several
	// upstreams"); without a path there is no check.
	UpstreamHealth Health `yaml:"upstream_health"`
	// UpstreamTimeout bounds the waits for the main upstream: connect,
	// response and idle (docs "Timeouts"); read is limits.read_timeout.
	UpstreamTimeout Timeouts `yaml:"upstream_timeout"`
	// UpstreamBalance spreads requests over the main upstream's addresses
	// (docs "Balancing").
	UpstreamBalance Balance `yaml:"upstream_balance"`
	// UpstreamSNIFromHost: with an https:// upstream, connect to its
	// address but ask for the request's host name in the TLS handshake and
	// check the certificate against that name. For a reverse proxy behind
	// tempeh that keeps a certificate per site.
	UpstreamSNIFromHost bool `yaml:"upstream_sni_from_host"`
	// UpstreamTLSVerify says how much of an https upstream's certificate
	// is checked: TLSVerifyFull, TLSVerifyIgnoreExpiry or TLSVerifyOff (or
	// TEMPEH_UPSTREAM_TLS_VERIFY).
	UpstreamTLSVerify string `yaml:"upstream_tls_verify"`
	// UpstreamPostQuantum says whether a connection to an https upstream
	// may be classical: PostQuantumPrefer offers the post-quantum groups
	// first and takes what the upstream can, PostQuantumRequire refuses
	// an upstream that cannot (TLS 1.3 with an ML-KEM group only).
	UpstreamPostQuantum string `yaml:"upstream_post_quantum"`
	// Routes send the requests for a host to an upstream of its own, such
	// as a service hosted elsewhere. Keys are host names or *.domain, which
	// stands for the subdomains. A key holds one route, or a list whose
	// first match takes the request: one that matches none is answered
	// 404 (docs "Routes and backends").
	Routes map[string]RouteList `yaml:"routes"`
	// Backends are upstreams with a name, which routes send requests to:
	// one health check and one set of addresses for every route naming it.
	Backends map[string]Backend `yaml:"backends"`
	// UpstreamAllow are addresses a guarded route or backend may still
	// connect to (a local app on 127.0.0.1:3000): an address with a port,
	// or a network (all its ports). Only in tempeh.yaml by hand: the
	// dashboard never writes it. Applied on reload.
	UpstreamAllow []string `yaml:"upstream_allow"`
	Admin         struct {
		Listen    string `yaml:"listen"`
		TokenFile string `yaml:"token_file"`
		Token     string `yaml:"-"` // from TEMPEH_ADMIN_TOKEN or token_file
		// A read-only token (GET endpoints only), e.g. for Grafana.
		ReadTokenFile string `yaml:"read_token_file"`
		ReadToken     string `yaml:"-"` // from TEMPEH_READ_TOKEN or read_token_file
		// MetricsAuth requires the read (or admin) token on /metrics. Turn it
		// on when stats.prometheus_top is set and anything besides your
		// Prometheus can reach the admin port: the top-N series contain
		// client addresses and request paths.
		MetricsAuth bool `yaml:"metrics_auth"`
	} `yaml:"admin"`

	// Dashboard serves a web page (stats, decisions, bans) on its own
	// listener. It has no login: put it behind an authenticating proxy and
	// never publish it. Empty disables it.
	Dashboard struct {
		Listen string `yaml:"listen"`
		// Actions lets the page change things: bypass, bans, rules. Whoever
		// passes the proxy can then turn tempeh off, so it is off by default
		// and needs Hosts. Applied on reload.
		Actions bool `yaml:"actions"`
		// UserHeader names the header the proxy puts the signed-in user in,
		// for the audit log: X-authentik-username (Authentik),
		// X-Forwarded-User (oauth2-proxy), Remote-User (Authelia), or
		// TEMPEH_DASHBOARD_USER_HEADER. Applied on reload.
		UserHeader string `yaml:"user_header"`
		// DefaultUser names whoever acts when no header is named or the
		// proxy sent none (TEMPEH_DASHBOARD_DEFAULT_USER).
		DefaultUser string `yaml:"default_user"`
		// Auth is how people get in: "proxy" (the default: an
		// authenticating proxy in front decides, user_header and
		// groups_header say who it was) or "oidc" (tempeh signs them in
		// with an OpenID Connect provider itself; see OIDC).
		// TEMPEH_DASHBOARD_AUTH. Needs a restart.
		Auth string `yaml:"auth"`
		// GroupsHeader names the header the proxy lists the signed-in
		// user's groups in, for Roles: X-authentik-groups (Authentik),
		// X-Forwarded-Groups (oauth2-proxy), Remote-Groups (Authelia), or
		// TEMPEH_DASHBOARD_GROUPS_HEADER. Applied on reload.
		GroupsHeader string `yaml:"groups_header"`
		// ProxyProof is the secret the login proxy sends with every request
		// (Auth "proxy"), so whoever reaches the listener past it gets
		// nothing. Applied on reload.
		ProxyProof DashboardProof `yaml:"proxy_proof"`
		// Roles say who may do what, by group, user name, email address
		// or subject (see Roles). Applied on reload.
		Roles Roles `yaml:"roles"`
		// OIDC is the provider people sign in with when Auth is "oidc".
		// Needs a restart.
		OIDC OIDC `yaml:"oidc"`
		// DocsURL is where the header's docs link goes: the documentation
		// you host (scripts/docs.sh), or TEMPEH_DASHBOARD_DOCS_URL; "" in
		// tempeh.yaml hides the link.
		// Left at DefaultDocsURL, it goes to the documentation tempeh serves
		// itself under docs/ when DocsDir holds it.
		DocsURL string `yaml:"docs_url"`
		// DocsDir holds the documentation site tempeh serves under docs/ to
		// those signed in (the image brings it along); "" or a folder without
		// an index.html serves none.
		DocsDir string `yaml:"docs_dir"`
		// Hosts, if set, are the only Host headers it answers to (the
		// name the authenticating proxy forwards). A page whose name was
		// pointed at the dashboard (DNS rebinding) gets 421. Applied on
		// reload.
		Hosts []string `yaml:"hosts"`
		// MCP is tempeh's own MCP server, with its OAuth endpoints; see
		// MCPServer.
		MCP MCPServer `yaml:"mcp"`
	} `yaml:"dashboard"`

	// Cluster runs several workers that share one data directory, for
	// updates without downtime: a load balancer in front keeps each client
	// on one worker and moves it when that worker restarts.
	Cluster struct {
		// Node names this worker (or TEMPEH_NODE): lowercase letters,
		// digits, - and _, starting with a letter. Each worker writes its
		// own event log next to events.path and reads the others', so
		// every worker shows all decisions; bans, rule modes and uploaded
		// Sigma rules are shared through their files. Empty: one worker.
		Node string `yaml:"node"`
		// Sync is how often a worker picks up the others' changes and
		// decisions.
		Sync time.Duration `yaml:"sync"`
		// Redis lets workers on different hosts share everything a data
		// directory shares, and also the counters each worker otherwise
		// keeps to itself: reputation, per-minute counts, swarms, the
		// kernel blocklist (docs "Several hosts"). Needs cluster.node.
		Redis struct {
			// URL is redis://[user:password@]host[:port][/db], or rediss://
			// for TLS (or TEMPEH_REDIS_URL).
			URL string `yaml:"url"`
			// PasswordFile holds the password, if the URL has none.
			PasswordFile string `yaml:"password_file"`
			// CAFile verifies the server's certificate (rediss://).
			CAFile string `yaml:"ca_file"`
			// Prefix starts every key, so several clusters can share a
			// server.
			Prefix string `yaml:"prefix"`
			// Events is how many decisions the shared stream keeps, for
			// the dashboard, ctl why and rule tests on every worker.
			Events int `yaml:"events"`
		} `yaml:"redis"`
	} `yaml:"cluster"`

	// TrustedProxies may set X-Forwarded-For and the JA4 header. Leave
	// empty when tempeh is the first hop.
	TrustedProxies []string `yaml:"trusted_proxies"`
	// ProxyProof is, per named proxy of trusted_proxies (cloudflare), the
	// proof that a request came through your own account with it rather
	// than another customer's: its ranges are shared by all of them.
	ProxyProof map[string]ProxyProof `yaml:"proxy_proof"`
	// ProxyLists refreshes the ranges of a named proxy whose proof is required
	// (proxy_proof require: true) every Refresh, adding to those built in;
	// Cache keeps the last good lists across restarts.
	ProxyLists struct {
		Refresh time.Duration `yaml:"refresh"`
		Cache   string        `yaml:"cache"`
	} `yaml:"proxy_lists"`
	JA4Header string `yaml:"ja4_header"`
	// OriginLock are hosts only to be reached through a trusted proxy (a
	// CDN in front): a request to one that comes straight to tempeh, round
	// the proxy, is refused. Patterns as hosts has them.
	OriginLock []string `yaml:"origin_lock"`

	// Hosts are the names tempeh serves ("shop.example.com",
	// "*.example.com"). A request naming another gets 421: otherwise an
	// unknown Host reaches the upstream's default site past the checks of
	// endpoints configured for a host. Empty: any name.
	Hosts []string `yaml:"hosts"`
	hosts []string // normalized

	// OnionLocation names a host's onion service, by host name (not a
	// pattern: an onion service is one site): shop.example.com:
	// <56 letters>.onion. The host's HTML answers over HTTPS then carry
	// Onion-Location, the same path on the onion service, and Tor Browser
	// offers to switch to it (docs "Onion services"). Applied on reload.
	OnionLocation map[string]string `yaml:"onion_location"`
	onionLocation map[string]string // normalized host -> scheme://name.onion

	// NEL asks browsers to report what fails on the way to a site
	// (Network Error Logging) to tempeh: name resolution, TLS, connection
	// and HTTP errors it never sees itself (docs "Network errors browsers
	// report"). Applied on reload.
	NEL      nel.Options `yaml:"nel"`
	nelHosts []string    // NEL.Hosts, normalized

	// Features turns whole features off (docs "Configuration"): each is on
	// unless set false. Applied on reload.
	Features Features `yaml:"features"`

	// PageScripts keeps an inventory of the scripts a site's pages run and
	// where they send data, as browsers report it on a sample of page
	// views, and alerts on a new origin (docs "Page scripts"). Applied on
	// reload.
	PageScripts      pagescripts.Options `yaml:"page_scripts"`
	pageScriptsHosts []string            // PageScripts.Hosts, normalized

	// Markdown serves a site's pages as Markdown to the AI agents that
	// ask for it (Accept: text/markdown), on the hosts it names (docs
	// "Markdown for agents"). Applied on reload.
	Markdown      MarkdownConfig `yaml:"markdown"`
	markdownHosts []string       // Markdown.Hosts, normalized; "*" every host served
	markdownSigs  []hostValue    // Markdown.ContentSignals, normalized, the closest first

	// Network is how requests travel to the upstream for what needs more
	// than plain HTTP (gRPC), and what the upstream is told of the client
	// (docs "Network"). Applied on reload.
	Network        NetworkConfig `yaml:"network"`
	networkHosts   []networkHost // Network.Hosts, normalized, the closest first
	robotsHosts    []robotsHost  // Robots.Hosts, normalized, the closest first
	countryHeaders []string      // every network.country_header, of every host

	// AgentSearch lets AI agents search the content of the hosts it names
	// at /.well-known/search, from an index tempeh crawls (docs "Search
	// for agents"). Applied on reload, but dir.
	AgentSearch      AgentSearchConfig `yaml:"agent_search"`
	agentSearchHosts []string          // AgentSearch.Hosts, normalized

	// Cache keeps the upstream answers of the hosts it names that may be
	// shared, and answers from them (docs "Caching"). Applied on reload;
	// the memory a worker takes too.
	Cache      CacheConfig `yaml:"cache"`
	cacheHosts []string    // Cache.Hosts, normalized; "*" every host served
	cacheRules []cacheRule // Cache.Rules, compiled, in order

	// WaitingRoom is how many visitors a host takes while its waiting room
	// is open (tempeh ctl wait, the dashboard): those over it wait their
	// turn (docs "Waiting room"). Applied on reload.
	WaitingRoom struct {
		Active int           `yaml:"active"` // visitors inside at once, per host; default 1000
		Idle   time.Duration `yaml:"idle"`   // a visitor without a request this long has left; default 5m
		Cookie string        `yaml:"cookie"` // default tempeh_room
		// NewPerMinute bounds the visitors let in over a minute, new and from
		// the queue; 0, the default, none.
		NewPerMinute int `yaml:"new_per_minute"`
		// JSON lets a client that asks for JSON wait with a ticket and be told
		// where it stands in JSON, as an app shows it; off, such a client is
		// turned away with 503 while others wait.
		JSON bool `yaml:"json"`
		// Queue is how those who wait get in: fifo (the default, in the order
		// they came), random (by lot) or reject (no queue).
		Queue string `yaml:"queue"`
		// Hosts set Active), and NewPerMinute, for a host name or *.domain;
		// 0 takes every host's.
		Hosts map[string]struct {
			Active       int    `yaml:"active"`
			NewPerMinute int    `yaml:"new_per_minute"` // 0: waiting_room.new_per_minute; -1: no bound
			Queue        string `yaml:"queue"`          // "": waiting_room.queue
			JSON         *bool  `yaml:"json"`           // nil: waiting_room.json
		} `yaml:"hosts"`
		// Auto opens a host's waiting room by itself when its upstream is
		// overloaded, for For after the last overload; Hosts narrows it (as
		// hosts takes them; empty: every host). Off with no threshold set.
		Auto struct {
			room.Auto `yaml:",inline"`
			Hosts     []string `yaml:"hosts"`
		} `yaml:"auto"`
		// Events are rooms set for a time, a launch or a sale: from start
		// less prequeue to end the host's room is open, with the event's
		// numbers; before start, those who come wait for it.
		Events []RoomEvent `yaml:"events"`
		// Rooms are rooms of their own for some paths of a host; Except are
		// the paths that wait in no room, every host's.
		Rooms  []RoomPaths `yaml:"rooms"`
		Except []string    `yaml:"except"`
	} `yaml:"waiting_room"`
	roomHosts  []roomHost  // WaitingRoom.Hosts, normalized, the exact names first
	roomAuto   []string    // WaitingRoom.Auto.Hosts, normalized
	roomEvents []roomEvent // WaitingRoom.Events, checked, the exact names first
	roomPaths  []roomPaths // WaitingRoom.Rooms, checked, the exact names first
	roomExcept [][]string  // WaitingRoom.Except, as segments

	// HideResponseHeaders are taken out of every upstream response: the
	// headers that name the software and version behind tempeh. An empty
	// list keeps them all.
	HideResponseHeaders []string `yaml:"hide_response_headers"`

	// GeoIP sets client.country. Header (e.g. CF-IPCountry) is read only
	// from trusted proxies; Database, a MaxMind-format country file, is
	// used when the header is absent. Both are read at startup.
	GeoIP struct {
		Header   string `yaml:"header"`
		Database string `yaml:"database"`
		// ASNDatabase finds each client's network: client.asn, client.as_org
		// and client.hosting.
		ASNDatabase string `yaml:"asn_database"`
	} `yaml:"geoip"`

	// Login watches login endpoints for credential stuffing. Rules see the
	// counts as login.*. Read at startup.
	Login struct {
		Window time.Duration `yaml:"window"`
		// LongWindow counts each swarm's logins over a day as well (docs
		// "Logins"): no longer than Window turns it off.
		LongWindow time.Duration    `yaml:"long_window"`
		Endpoints  []login.Endpoint `yaml:"endpoints"`
		// Sessions follows the sessions good logins start, and those the
		// answers of Paths (an identity provider's callback) start, for TTL
		// each: rules see them as session.* (docs "Logins").
		Sessions struct {
			Enabled bool                `yaml:"enabled"`
			TTL     time.Duration       `yaml:"ttl"`
			Paths   []login.SessionPath `yaml:"paths"`
		} `yaml:"sessions"`
		// Unusual learns each account's good logins, and says what is new
		// about a login's place once it learned enough: a country, a data
		// centre, Tor (login.unusual; docs "Logins"). On by default with
		// login endpoints. Read at startup.
		Unusual struct {
			Enabled            *bool `yaml:"enabled"`
			login.KnownOptions `yaml:",inline"`
		} `yaml:"unusual"`
	} `yaml:"login"`

	// Feeds are address lists for rules to ask about: client.feeds names
	// the ones a client is on. Read at startup.
	Feeds struct {
		Every time.Duration `yaml:"every"`
		// Dir keeps the last good copies. Default: feeds next to
		// state.bans_file.
		Dir   string        `yaml:"dir"`
		Lists []feed.Source `yaml:"lists"`
	} `yaml:"feeds"`

	// Integrations are the services tempeh may ask about clients, as
	// definition files (intel): those built in, and Dir's, which add one or
	// replace a built-in one by its id. Read at startup and on reload.
	Integrations struct {
		Dir string `yaml:"dir"`
	} `yaml:"integrations"`
	// Intel is the definitions loaded: built in and from Integrations.Dir.
	Intel *intel.Registry `yaml:"-"`

	// VerifyCrawlers checks what bots claim to be: with the address lists
	// their operators publish, reverse DNS, and Web Bot Auth signatures
	// (see Bots).
	VerifyCrawlers bool `yaml:"verify_crawlers"`
	Bots           struct {
		// Ranges are the published address lists, downloaded every
		// Refresh. Cache keeps the last good copies across restarts.
		Ranges struct {
			Sources []verify.Source `yaml:"sources"`
			Refresh time.Duration   `yaml:"refresh"`
			Cache   string          `yaml:"cache"`
		} `yaml:"ranges"`
		// WebBotAuth verifies signed requests (HTTP message signatures) of
		// the listed agents, by origin. Keys are fetched only from these.
		WebBotAuth struct {
			Agents map[string]BotAgent `yaml:"agents"`
			// MaxAge is the longest signature lifetime (expires - created)
			// accepted; a signature can be replayed until it expires.
			MaxAge time.Duration `yaml:"max_age"`
		} `yaml:"web_bot_auth"`
		// Categories say what to do with the clients of a category of bots
		// (ai_crawler, search_engine, ...): allow, verified (only those
		// whose claim held), challenge or block. The dashboard's bot rules
		// write here when tempeh.yaml is writable. Applied on reload.
		Categories map[string]string `yaml:"categories"`
	} `yaml:"bots"`

	Policies []string `yaml:"policies"`
	// PoliciesDir holds the CEL rules added at runtime. It must be writable.
	// Default: policies next to state.bans_file.
	PoliciesDir string `yaml:"policies_dir"`
	// RuleSources are the places tempeh takes policy rules from by itself
	// (docs "Subscribing to rules"): each publishes one signed file, which
	// a worker looks at every Every. What a source brought is kept in Dir,
	// which must be writable. Default: rule-sources next to
	// state.bans_file. Applied on reload.
	RuleSources struct {
		Every   time.Duration       `yaml:"every"`
		Dir     string              `yaml:"dir"`
		Sources []rulesource.Source `yaml:"sources"`
	} `yaml:"rule_sources"`
	// RuleHub shares this machine's own policy rules with other tempehs,
	// its nodes (docs "Subscribing to rules"). Off without a host. Applied
	// on reload.
	RuleHub rulesource.Hub `yaml:"rule_hub"`
	Sigma   struct {
		Paths []string `yaml:"paths"`
		// CustomDir holds rules uploaded through the admin API. It must be
		// writable (in Docker: inside the /data volume).
		CustomDir string `yaml:"custom_dir"`
		// Sync keeps the SigmaHQ rules current between image updates: one
		// worker downloads them into Dir (shared by the workers), checks
		// that they load and switches over; the others follow. A synced
		// rule replaces the image's copy of it.
		Sync struct {
			// Every: how often (at least 10m); 0 syncs only on
			// `tempeh ctl sigma sync`. Dir must be set either way.
			Every time.Duration `yaml:"every"`
			Dir   string        `yaml:"dir"`
			URL   string        `yaml:"url"`
			// NewRules: "shadow" (default) starts rules that were not
			// loaded before, and rules whose file changed, in shadow mode;
			// "rule" uses their status.
			NewRules string `yaml:"new_rules"`
		} `yaml:"sync"`
		sigma.Options `yaml:",inline"`
	} `yaml:"sigma"`

	// WatchRules polls policy and Sigma files (and this config file) at
	// this interval and reloads when they change. 0 disables watching.
	WatchRules time.Duration `yaml:"watch_rules"`
	// RuleModes override the mode of rules by id: enforce, shadow or off
	// (the dashboard's mode picker writes here when tempeh.yaml is
	// writable). Applied on reload.
	RuleModes map[string]engine.Mode `yaml:"rule_modes"`
	// RuleExceptions take a rule's matches where a condition holds, by
	// rule id (policy or Sigma): the rule is wrong there, and keeps
	// watching everywhere else. Applied on reload.
	RuleExceptions map[string][]RuleException `yaml:"rule_exceptions"`
	// WriteConfig says whether changes made on the dashboard or through
	// the admin API go into this file (hosts, routes, bot rules, rule
	// modes, pages): auto (the default) when tempeh may write it, on
	// (refuse a change it cannot write), or off (keep them in the data
	// directory, as before). Applied on reload.
	WriteConfig string `yaml:"write_config"`
	// Backup keeps snapshots of tempeh.yaml and the rules added on the
	// dashboard (docs "Backup and restore").
	Backup BackupConfig `yaml:"backup"`

	// Thresholds turn a request's score into an action; hosts gives some
	// hosts their own (docs "How a decision is made"). Applied on reload.
	Thresholds     ThresholdsConfig  `yaml:"thresholds"`
	thresholdHosts []engine.HostRule // Thresholds.Hosts, normalized, the closest first
	// Challenge is what a "challenge" decision asks of the client: a
	// browser gets a page that solves a proof of work and then gets a
	// clearance cookie, bound to its address, TLS fingerprint and
	// User-Agent; other requests without one get 403. Taken on reload,
	// except the key.
	Challenge struct {
		// Difficulty: leading zero bits of the SHA-256 the client must find,
		// 2^difficulty hashes on average (16: well under a second).
		Difficulty int `yaml:"difficulty"`
		// MaxDifficulty: a riskier request works longer, one bit more (twice
		// the hashes) for every DifficultyStep points of its score, up to
		// this (default: Difficulty + 4, sixteen times the work).
		MaxDifficulty  int `yaml:"max_difficulty"`
		DifficultyStep int `yaml:"difficulty_step"`
		// TTL is how long a solved challenge counts.
		TTL time.Duration `yaml:"ttl"`
		// KeyFile holds the key that signs challenges and clearances, created
		// on first start. Workers must share it; without one every start
		// makes a new key and earlier clearances end.
		KeyFile string `yaml:"key_file"`
		// Method is how a browser proves itself: work (a proof of work in
		// JavaScript), wait (no JavaScript: the page reloads itself after
		// Wait, which simple scripts do not do) or either (the proof of
		// work, and the wait for browsers without JavaScript).
		Method string `yaml:"method"`
		// Wait is how long the wait holds the page (1s to 30s).
		Wait time.Duration `yaml:"wait"`
		// Checks are the browser checks of the proof of work (docs
		// "Challenges"): enforce refuses an answer from a browser under
		// automation and asks one that does not add up for a harder proof of
		// work; shadow only records what it would do; off measures nothing.
		Checks string `yaml:"checks"`
		// Cookie is the name of the clearance cookie a solved challenge sets
		// (default tempeh_clearance). Changing it ends the clearances given
		// under the old name.
		Cookie string `yaml:"cookie"`
		// PrivateTokens: Privacy Pass issuers (their server names) whose
		// tokens clear a client in place of the challenge. Safari on iOS
		// and macOS fetches one without the visitor noticing (Apple's
		// Private Access Tokens); other browsers solve the challenge as
		// before. MaxAge is how long a challenge's token is taken (1m to
		// 1h, default 5m). Read at startup.
		PrivateTokens struct {
			Issuers []string      `yaml:"issuers"`
			MaxAge  time.Duration `yaml:"max_age"`
		} `yaml:"private_tokens"`
	} `yaml:"challenge"`
	// Auth answers subrequests from a reverse proxy that forwards requests
	// itself (nginx auth_request, Traefik forwardAuth, Caddy forward_auth)
	// at /.tempeh/auth, and renders its pages at /.tempeh/page (docs
	// "Auth requests"). Only trusted_proxies may ask.
	Auth struct {
		Enabled bool `yaml:"enabled"`
	} `yaml:"auth"`
	// Share lets a decision be shown to someone without the dashboard: a
	// link at /.tempeh/share/<token> to a report of one request, made on
	// the dashboard, with tempeh ctl share or POST /v1/events/{id}/share
	// (docs "Sharing a decision").
	Share struct {
		Enabled bool `yaml:"enabled"` // read at startup
		// MaxTTL caps how long a link works (1m to 30 days); applies on
		// reload to the links made from then on.
		MaxTTL time.Duration `yaml:"max_ttl"`
	} `yaml:"share"`
	// Pages is how the pages tempeh shows visitors look and what they say:
	// the challenge and the notice that a request was blocked (docs
	// "Pages"). Settings, not markup. Applied on reload, logos included.
	Pages page.Theme `yaml:"pages"`
	// AgentCanary puts a notice only AI agents read on what tempeh refuses
	// (the blocked page, hidden, and the line scripts get): it tells them to
	// stop and to confirm at a URL of tempeh's. A client that requests it
	// acted on text written to an AI agent, and is banned for Ban (0: not
	// banned; never an AI operator's fetcher). Applied on reload.
	AgentCanary struct {
		Enabled bool          `yaml:"enabled"`
		Ban     time.Duration `yaml:"ban"`
	} `yaml:"agent_canary"`
	Tarpit struct {
		Delay         time.Duration `yaml:"delay"`
		MaxConcurrent int           `yaml:"max_concurrent"`
		Then          string        `yaml:"then"` // forward (default) or block
	} `yaml:"tarpit"`
	// Privacy: with Addresses pseudonymize, what tempeh keeps, ships and
	// shows names clients by a keyed hash of their address, with a key that
	// changes every day and cannot be taken back (docs "Privacy"). keep
	// (the default) keeps addresses. Read at startup.
	Privacy struct {
		Addresses string `yaml:"addresses"`
	} `yaml:"privacy"`
	// Labyrinth is what action: labyrinth answers with: generated pages of
	// nonsense that link to more of them (docs "Labyrinth"). Delay holds
	// each page in a place of the tarpit's, Links is the links per page,
	// Corpus a text file of one's own to make them from ("": tempeh's).
	// Read at startup.
	Labyrinth struct {
		Delay  time.Duration `yaml:"delay"`
		Links  int           `yaml:"links"`
		Corpus string        `yaml:"corpus"`
	} `yaml:"labyrinth"`
	State struct {
		MaxClients      int           `yaml:"max_clients"`
		PenaltyHalfLife time.Duration `yaml:"penalty_half_life"`
		BansFile        string        `yaml:"bans_file"`
		// RuleModesFile persists rule mode overrides set through the API.
		RuleModesFile string `yaml:"rule_modes_file"`
		// BlockPenalty is added to a client's reputation each time one of
		// its requests is blocked, so persistent attackers escalate.
		BlockPenalty float64 `yaml:"block_penalty"`
		// OffenderBans ban a client whose reputation reaches Penalty, for First,
		// twice as long each time it comes back to it, up to Max; a client
		// clear of trouble for Forget after its last ban starts over (docs
		// "Repeat offenders"). Penalty 0 turns them off. Read at startup.
		OffenderBans struct {
			Penalty float64       `yaml:"penalty"`
			First   time.Duration `yaml:"first"`
			Max     time.Duration `yaml:"max"`
			Forget  time.Duration `yaml:"forget"`
			// MaxActive bounds the repeat offenders' bans in effect (on
			// every worker together), PerMinute the new ones each worker
			// makes a minute. A client past either is not banned, and its
			// reputation goes on blocking it: what it loses is only the
			// longer ban next time. Every new ban rewrites bans.json (or
			// reads the bans from Redis) whole, so an attacker with many
			// addresses must not be able to make them without end.
			MaxActive int `yaml:"max_active"`
			PerMinute int `yaml:"per_minute"`
		} `yaml:"offender_bans"`
	} `yaml:"state"`
	Events events.Options `yaml:"events"`
	// Audit keeps the audit records (who changed what, who signed in, what
	// was refused, what tempeh did by itself) for the dashboard's Audit
	// page: audit.jsonl next to events.path by default, rotated at
	// max_size_mb (50) with one older generation. Needs a restart.
	Audit audit.Options `yaml:"audit"`

	// Limits protect the upstream from clients that hold connections open
	// and from bodies and responses no application should see. Body and
	// SessionCookies take effect on reload.
	Limits struct {
		// ReadTimeout bounds reading a whole request, body included. Large
		// uploads over slow links need it raised.
		ReadTimeout time.Duration `yaml:"read_timeout"`
		// SendTimeout bounds each write of an answer to the client: one
		// that takes nothing of it for this long is cut off, so a client
		// that stops reading holds no answer and no upstream connection.
		// The whole answer, and the wait between two writes of a stream,
		// may take longer. 0 sets no bound.
		SendTimeout time.Duration `yaml:"send_timeout"`
		// BufferBody: request bodies up to this size are read completely
		// before the rules run (they see the form fields) and before
		// anything is sent upstream, so a slow sender never ties up an
		// upstream connection. Of larger bodies this much is read first,
		// the rest is streamed.
		BufferBody int64 `yaml:"buffer_body"`
		// Body bounds the shape of request bodies: size, form fields, their
		// nesting, multipart part headers. The whole body is checked as it
		// streams, also without a Content-Length.
		Body body.Limits `yaml:"body"`
		// SessionCookies: a response that sets one of these cookies to
		// anything but a session id (letters, digits, ',' and '-') is
		// withheld. PHP2Shell leaks process memory through PHPSESSID.
		SessionCookies []string `yaml:"session_cookies"`
		// MaxInflightPerClient caps concurrent requests per client (per IP,
		// per /64 for IPv6); excess requests get 429. 0 disables the cap.
		MaxInflightPerClient int `yaml:"max_inflight_per_client"`
	} `yaml:"limits"`

	// Kernel configures the blocklist that `tempeh enforce` applies with
	// nftables, so repeat offenders are dropped before any handshake.
	Kernel struct {
		// EscalatePenalty: a client whose reputation penalty reaches this is
		// added to the kernel blocklist for EscalateTTL (0 disables). Only
		// direct peers are escalated: an address learned from
		// X-Forwarded-For cannot be blocked in the kernel (the packets come
		// from the proxy).
		EscalatePenalty float64       `yaml:"escalate_penalty"`
		EscalateTTL     time.Duration `yaml:"escalate_ttl"`
		MaxEntries      int           `yaml:"max_entries"`
		// IncludeBans also publishes ip and cidr bans to the kernel.
		IncludeBans bool `yaml:"include_bans"`
		// NeverEscalate: addresses that are never escalated, whatever their
		// reputation. Defaults to private, CGNAT and unique-local ranges,
		// where load balancers and proxies live: if one were missing from
		// trusted_proxies, every client would share its address and one
		// attacker could get it dropped in the kernel. Bans still apply.
		NeverEscalate []string `yaml:"never_escalate"`
	} `yaml:"kernel"`

	// Robots holds bots to the site's robots.txt: tempeh reads each host's
	// file from the upstream when a bot first asks for the host, keeps it
	// for TTL, and sets req.robots. Read at startup.
	Robots struct {
		Enabled  bool          `yaml:"enabled"`
		TTL      time.Duration `yaml:"ttl"`
		MaxHosts int           `yaml:"max_hosts"`
		// Hosts are the robots.txt tempeh answers itself, for a host or
		// *.domain (the closest name decides): the upstream's file with
		// lines added, or lines of its own in its place. Taken up on
		// reload; the bots are held to it and the search crawls by it.
		Hosts map[string]RobotsHost `yaml:"hosts,omitempty"`
	} `yaml:"robots"`

	// Swarms groups each host's requests by how their clients look, so a
	// scraper spread over many addresses shows up as one (docs
	// "Swarms"), and sets swarm.*. Read at startup.
	Swarms struct {
		Enabled    bool `yaml:"enabled"`
		MaxTracked int  `yaml:"max_tracked"` // about 1 KB each
		// NetworkPrefix groups IPv6 clients by the network they are in (the
		// /48 by default), so one that rotates through its /64s shows up:
		// client.net_*. MaxNetworks bounds the networks tracked, 2 KB each.
		NetworkPrefix int `yaml:"network_prefix"`
		// NetworkPrefixV4 does the same for IPv4 clients in a hosting
		// network (client.hosting), the /24 by default; 0 turns it off.
		// Elsewhere an IPv4 range is many unrelated customers.
		NetworkPrefixV4 int `yaml:"network_prefix_v4"`
		MaxNetworks     int `yaml:"max_networks"`
	} `yaml:"swarms"`

	// VisitorCookie is a cookie tempeh gives browsers that load a page, to
	// see who comes back: client.returning and swarm.returning (docs
	// "Swarms"). It holds no id, only when it was issued, sealed and bound
	// to the client's network, TLS fingerprint, User-Agent and host, and
	// the upstream never sees it. Applied on reload.
	VisitorCookie struct {
		Enabled bool          `yaml:"enabled"`
		MaxAge  time.Duration `yaml:"max_age"`
		Name    string        `yaml:"name"` // default tempeh_visit
	} `yaml:"visitor_cookie"`

	// Costs estimates what each request costs the upstream, in typical
	// requests of its host (docs "Costs"), and sets req.cost,
	// client.cost_1m and swarm.cost_1m: a fixed cost for the routes listed,
	// otherwise learned from the upstream's response times. Default and
	// routes apply on reload; learn and max_routes are read at startup.
	Costs struct {
		Default   int          `yaml:"default"`
		Routes    []cost.Route `yaml:"routes"`
		Learn     bool         `yaml:"learn"`
		MaxRoutes int          `yaml:"max_routes"`
	} `yaml:"costs"`

	// MCP lists Model Context Protocol servers behind tempeh. Their clients
	// are programs, so browser checks and challenges don't apply there;
	// MCP's own checks do. Applied on reload.
	MCP struct {
		Endpoints []mcp.Endpoint `yaml:"endpoints"`
	} `yaml:"mcp"`

	// OpenAPI lists APIs whose requests are checked against their OpenAPI
	// documents: api.* for the rules. Applied on reload.
	OpenAPI struct {
		APIs []openapi.API `yaml:"apis"`
	} `yaml:"openapi"`

	// Notify sends alerts through Apprise (apprise-api).
	Notify notify.Options `yaml:"notify"`

	// OldGreyNoise catches the greynoise section of before GreyNoise became
	// one of the lookups (lookups.greynoise), so Load can say where it went
	// instead of naming an unknown key.
	OldGreyNoise yaml.Node `yaml:"greynoise,omitempty"`
	// Lookups turn on the lookups of the services whose definitions have one
	// (integrations), by id: GreyNoise, AbuseIPDB, ipapi.is, Shodan InternetDB and those
	// of integrations.dir. Rules read their answers as
	// client.lookups.<id>.<field>.
	Lookups map[string]LookupSetting `yaml:"lookups"`
	// Reports tell AbuseIPDB of the addresses tempeh blocked for an attack
	// (see Reports).
	Reports Reports `yaml:"reports"`

	// EdgePush hands the bans of addresses on to the CDN in front (see
	// EdgePush). A reload takes it up.
	EdgePush EdgePush `yaml:"edge_push"`

	// Anomalies are what tempeh learned of each host's traffic (internal/learn).
	// Signal lets rules read it as anomaly.host, anomaly.route,
	// anomaly.metrics and anomaly.new; off, they read it empty. A reload
	// takes it up.
	Anomalies struct {
		Signal bool `yaml:"signal"`
	} `yaml:"anomalies"`

	Stats struct {
		Retention time.Duration `yaml:"retention"` // per-minute aggregates kept for /v1/stats
		TopK      int           `yaml:"top_k"`     // keys tracked per minute and top-N table
		// PrometheusTop exports the top N clients, rules, paths and JA4
		// fingerprints of the last PrometheusTopWindow as gauges on
		// /metrics (0: off). The values include client IP addresses.
		PrometheusTop       int           `yaml:"prometheus_top"`
		PrometheusTopWindow time.Duration `yaml:"prometheus_top_window"`
		// HistoryDir keeps a file per day, which outlives the retention:
		// window=all, and the total of what was saved. Default: stats next
		// to state.bans_file.
		HistoryDir string `yaml:"history_dir"`
		// Hosts with stats of their own (/v1/stats?host=): the listed ones,
		// or without a list the first MaxHosts seen (0 disables). Read at
		// startup.
		Hosts    []string `yaml:"hosts"`
		MaxHosts int      `yaml:"max_hosts"`
	} `yaml:"stats"`

	// Logging configures tempeh's own log on stderr and ships logs and
	// decisions to external systems (syslog, GELF, JSON lines, Loki).
	// Outputs are read at startup; changing them needs a restart.
	Logging struct {
		Level   string           `yaml:"level"`  // stderr: debug, info, warn, error
		Format  string           `yaml:"format"` // stderr: json or text
		Outputs []logship.Output `yaml:"outputs"`
		// SpoolDir holds the spools of outputs with spool_mb, one
		// directory per worker and output. Default: logspool next to
		// state.bans_file.
		SpoolDir string `yaml:"spool_dir"`
	} `yaml:"logging"`

	// FailOpen lets requests through if evaluation itself fails (a bug or
	// panic). Blocking everything on an internal error is usually worse.
	// With false, a rule that errors counts as matched if it is enforced
	// and blocks, tarpits or challenges, so a client can't make a rule
	// fail to get past it.
	FailOpen bool `yaml:"fail_open"`

	trusted       []proxyRange
	originLock    []string // origin_lock, normalized
	neverEscalate []netip.Prefix
	upstreamAllow Allow
}

// Roles list who has each role on the dashboard, each entry with its kind
// before it: group:ops, user:alice, email:boss@example.com, or sub: and
// the provider's subject. An entry without one names a group, a user or
// an email alike, as before kinds; a user who may pick their name at the
// provider could take a group's (RoleWarnings). Compared without case,
// ASCII letters only; a subject exactly. Someone named in several has the
// highest. viewer reads; operator also bans, bypasses and sets rule
// modes; admin also adds and removes rules, hosts, routes and bot rules.
// Empty viewer means everyone who gets in may read.
type Roles struct {
	Admin    []string `yaml:"admin"`
	Operator []string `yaml:"operator"`
	Viewer   []string `yaml:"viewer"`
}

// Empty reports whether no role names anyone.
func (r Roles) Empty() bool { return len(r.Admin)+len(r.Operator)+len(r.Viewer) == 0 }

// RoleKinds are the kinds a dashboard.roles entry may name.
var RoleKinds = []string{"user", "sub", "email", "group"}

// RoleEntry splits a dashboard.roles entry into its kind (one of
// RoleKinds, any case) and the name; kind "" for an entry without one.
func RoleEntry(e string) (kind, name string) {
	e = strings.TrimSpace(e)
	if k, n, ok := strings.Cut(e, ":"); ok {
		if k = strings.ToLower(strings.TrimSpace(k)); slices.Contains(RoleKinds, k) {
			return k, strings.TrimSpace(n)
		}
	}
	return "", e
}

// RoleWarnings names, for each role, the entries without a kind: such an
// entry gives the role to a user name, an email or a group alike, so a
// user who may pick their name at the provider (or the login proxy) can
// take an admin group's or an admin's address. One whose word before a
// colon is no kind tempeh knows (groups:ops) is said to be. And behind a
// login proxy, email: and sub: name nobody: only OIDC gives them.
func (c *Config) RoleWarnings() []string {
	var out []string
	for _, role := range []struct {
		name    string
		entries []string
	}{{"admin", c.Dashboard.Roles.Admin}, {"operator", c.Dashboard.Roles.Operator}, {"viewer", c.Dashboard.Roles.Viewer}} {
		var untyped, oidcOnly []string
		for _, e := range role.entries {
			k, n := RoleEntry(e)
			switch {
			case k == "":
				q := strconv.Quote(n)
				if word, _, ok := strings.Cut(n, ":"); ok && word != "" && !strings.ContainsFunc(word, func(r rune) bool { return !('a' <= r && r <= 'z' || 'A' <= r && r <= 'Z') }) {
					q += fmt.Sprintf(" (no kind %q)", word)
				}
				untyped = append(untyped, q)
			case (k == "email" || k == "sub") && c.Dashboard.Auth != "oidc":
				oidcOnly = append(oidcOnly, strconv.Quote(strings.TrimSpace(e)))
			}
		}
		if len(untyped) > 0 {
			out = append(out, fmt.Sprintf("dashboard.roles.%s: %s name a group, a user or an email alike; write group:, user:, email: or sub: before each, or a user who picks such a name gets the role",
				role.name, strings.Join(untyped, ", ")))
		}
		if len(oidcOnly) > 0 {
			out = append(out, fmt.Sprintf("dashboard.roles.%s: %s name nobody behind a login proxy: it gives a user and groups, email: and sub: come with auth: oidc",
				role.name, strings.Join(oidcOnly, ", ")))
		}
	}
	return out
}

// OIDC is the OpenID Connect provider the dashboard signs people in with.
type OIDC struct {
	// Issuer as the provider names itself, exactly (with or without its
	// trailing slash): https://id.example.com/application/o/tempeh/
	Issuer   string `yaml:"issuer"`
	ClientID string `yaml:"client_id"`
	// ClientSecret, or a file holding it; neither for a public client.
	// TEMPEH_OIDC_CLIENT_SECRET.
	ClientSecret     string `yaml:"client_secret"`
	ClientSecretFile string `yaml:"client_secret_file"`
	// RedirectURL is registered with the provider: by default
	// https://<the first dashboard.hosts>/auth/callback. Under a path of
	// another site, https://example.com/tempeh/auth/callback.
	RedirectURL string   `yaml:"redirect_url"`
	Scopes      []string `yaml:"scopes"`       // default openid, profile, email
	UserClaim   string   `yaml:"user_claim"`   // default preferred_username, then email, then sub
	GroupsClaim string   `yaml:"groups_claim"` // default groups
	// Session is how long a sign-in lasts (8h).
	Session time.Duration `yaml:"session"`
	// AskName (on by default) asks for an email or user name before the
	// provider, and hands it on as login_hint, so the provider's page
	// opens with it. Every name goes on alike: who may in is decided
	// after the sign-in. false sends people to the provider at once.
	AskName bool `yaml:"ask_name"`
}

// BotAgent describes a signature agent.
type BotAgent struct {
	Name     string `yaml:"name"`
	Operator string `yaml:"operator"`
	Purpose  string `yaml:"purpose"` // agent, user, search or training (AI clients); "" otherwise
}

// Serves reports whether tempeh serves host, normalized as
// engine.NormalizeHost makes it: hosts lists it, or hosts is empty.
func (c *Config) Serves(host string) bool {
	return len(c.hosts) == 0 || HostMatches(c.hosts, host)
}

// HostList is hosts, normalized.
func (c *Config) HostList() []string { return c.hosts }

// OnionLocations are onion_location, normalized: a host's name to its
// onion service's scheme and name (http://<name>.onion).
func (c *Config) OnionLocations() map[string]string { return c.onionLocation }

// LoginUnusual reports whether tempeh learns the accounts' good logins
// (login.unusual): with login endpoints, unless turned off.
func (c *Config) LoginUnusual() bool {
	return len(c.Login.Endpoints) > 0 && (c.Login.Unusual.Enabled == nil || *c.Login.Unusual.Enabled)
}

// NELFor reports whether tempeh asks browsers for network error reports
// for host (normalized): nel is on, tempeh serves the host, and nel.hosts
// names it or is empty.
func (c *Config) NELFor(host string) bool {
	return c.NEL.Enabled && c.Serves(host) && (len(c.nelHosts) == 0 || HostMatches(c.nelHosts, host))
}

// PageScriptsFor reports whether tempeh asks browsers what host's pages
// (normalized) load: page_scripts is on, tempeh serves the host, and
// page_scripts.hosts names it or is empty.
func (c *Config) PageScriptsFor(host string) bool {
	return c.PageScripts.Enabled && c.Serves(host) && (len(c.pageScriptsHosts) == 0 || HostMatches(c.pageScriptsHosts, host))
}

// LoginWatched says whether tempeh watches logins: endpoints, or the
// session paths of an identity provider's callback.
func (c *Config) LoginWatched() bool {
	return len(c.Login.Endpoints) > 0 || c.Login.Sessions.Enabled && len(c.Login.Sessions.Paths) > 0
}

// HostPattern normalizes a name for hosts: a host name or address, or
// *.domain for its subdomains. It reports false for anything else.
func HostPattern(s string) (string, bool) {
	name, wild := strings.CutPrefix(strings.TrimSpace(s), "*.")
	n := engine.NormalizeHost(name)
	if n == "" {
		return "", false
	}
	if wild {
		return "*." + n, true
	}
	return n, true
}

// HostMatches reports whether host (normalized) is one of patterns, or
// under one of their *.domains.
func HostMatches(patterns []string, host string) bool {
	if host == "" {
		return false
	}
	for _, h := range patterns {
		if rest, ok := strings.CutPrefix(h, "*."); ok {
			if strings.HasSuffix(host, "."+rest) {
				return true
			}
		} else if h == host {
			return true
		}
	}
	return false
}

// Agents returns the configured signature agents.
func (c *Config) Agents() []classify.Agent {
	out := make([]classify.Agent, 0, len(c.Bots.WebBotAuth.Agents))
	for origin, a := range c.Bots.WebBotAuth.Agents {
		out = append(out, classify.Agent{Origin: origin, Name: a.Name, Operator: a.Operator, Purpose: a.Purpose})
	}
	return out
}

// Default returns the built-in defaults; a config file overrides them.
func Default() *Config {
	c := &Config{}
	c.Listen.HTTP = ":8080"
	c.TLS.Reload = time.Minute
	c.Upstream = Upstreams{{URL: "http://127.0.0.1:80"}}
	c.UpstreamFailTimeout = 10 * time.Second
	c.UpstreamTLSVerify = TLSVerifyFull
	c.UpstreamPostQuantum = PostQuantumPrefer
	c.Feeds.Every = 6 * time.Hour
	c.Login.Window = 10 * time.Minute
	c.Login.LongWindow = 24 * time.Hour
	c.Login.Sessions.Enabled = true
	c.Login.Sessions.TTL = 24 * time.Hour
	c.Admin.Listen = "127.0.0.1:9000"
	c.Policies = []string{"policies"}
	c.Sigma.Options = sigma.DefaultOptions()
	c.Sigma.Sync.URL = sigma.DefaultArchive
	c.Sigma.Sync.NewRules = "shadow"
	c.Thresholds.Thresholds = engine.Thresholds{Tarpit: 50, Block: 80}
	c.Pages = page.Defaults()
	c.Challenge.Difficulty = 16
	c.Challenge.DifficultyStep = 20
	c.Challenge.TTL = time.Hour
	c.Challenge.Method = "work"
	c.Challenge.Checks = "enforce"
	c.Challenge.Wait = 5 * time.Second
	c.Dashboard.DefaultUser = "dashboard"
	c.Dashboard.Auth = "proxy"
	c.Dashboard.OIDC.Scopes = []string{"openid", "profile", "email"}
	c.Dashboard.OIDC.Session = 8 * time.Hour
	c.Dashboard.OIDC.AskName = true
	c.defaultMCPServer()
	c.Dashboard.DocsURL = DefaultDocsURL
	c.Dashboard.DocsDir = DefaultDocsDir
	c.Share.Enabled = true
	c.Share.MaxTTL = 7 * 24 * time.Hour
	c.Tarpit.Delay = 10 * time.Second
	c.Tarpit.MaxConcurrent = 256
	c.Privacy.Addresses = "keep"
	c.Labyrinth.Delay = 2 * time.Second
	c.Labyrinth.Links = 6
	c.State.MaxClients = 200_000
	c.State.PenaltyHalfLife = 10 * time.Minute
	c.State.BlockPenalty = 25
	c.State.OffenderBans.Penalty = 300
	c.State.OffenderBans.First = 10 * time.Minute
	c.State.OffenderBans.Max = 24 * time.Hour
	c.State.OffenderBans.Forget = 7 * 24 * time.Hour
	c.State.OffenderBans.MaxActive = 5000
	c.State.OffenderBans.PerMinute = 60
	c.Audit.MaxSizeMB = 50
	c.WriteConfig = "auto"
	c.RuleSources.Every = 6 * time.Hour
	c.EdgePush = defaultEdgePush()
	c.Backup.Daily, c.Backup.Keep = true, 14
	c.AgentCanary.Enabled, c.AgentCanary.Ban = true, time.Hour
	c.Events = events.Options{Ring: 10000, MaxSizeMB: 100, SampleAllowed: 1,
		Redact: []string{"authorization", "proxy-authorization", "x-api-key", "x-auth-token", "mcp-session-id",
			"x-nf-sign", "x-vercel-protection-bypass"}, // Netlify's signed word, Vercel's bypass secret
		RedactQuery: append([]string(nil), events.DefaultRedactQuery...)}
	c.FailOpen = true
	c.Limits.ReadTimeout = 60 * time.Second
	c.Limits.SendTimeout = 60 * time.Second
	c.HideResponseHeaders = []string{"Server", "X-Powered-By", "X-AspNet-Version", "X-AspNetMvc-Version", "X-Generator"}
	c.Listen.Drain = 5 * time.Second
	c.Listen.HTTP3Retry = 200
	c.Limits.BufferBody = 64 << 10
	c.Limits.MaxInflightPerClient = 256
	c.Limits.Body = body.DefaultLimits()
	c.Limits.SessionCookies = []string{"PHPSESSID"}
	c.Kernel.EscalatePenalty = 300
	c.Kernel.EscalateTTL = 10 * time.Minute
	c.Kernel.MaxEntries = 100_000
	c.Kernel.IncludeBans = true
	c.Kernel.NeverEscalate = []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "fc00::/7"}
	c.Notify.Events = []string{notify.Escalation, notify.AttackStart, notify.Bypass, notify.ReloadError, notify.SigmaSync, notify.RuleSource, notify.MCP, notify.Anomaly, notify.EdgePush}
	c.Notify.Batch = 30 * time.Second
	c.Notify.Timeout = 10 * time.Second
	c.Notify.AttackBlocksPerMin = 300
	c.VerifyCrawlers = true
	c.Robots.Enabled = true
	c.Robots.TTL = 10 * time.Minute
	c.Robots.MaxHosts = 1000
	c.Swarms.Enabled = true
	c.VisitorCookie.Enabled = true
	c.VisitorCookie.MaxAge = 30 * 24 * time.Hour
	c.VisitorCookie.Name = "tempeh_visit"
	c.Challenge.Cookie = "tempeh_clearance"
	c.Swarms.MaxTracked = 10_000
	c.Swarms.NetworkPrefix = 48
	c.Swarms.NetworkPrefixV4 = 24
	c.Swarms.MaxNetworks = 10_000
	c.Costs.Default = 1
	c.Costs.Learn = true
	c.Costs.MaxRoutes = 5000
	c.Bots.Ranges.Sources = append([]verify.Source(nil), verify.DefaultSources...)
	c.Bots.Ranges.Refresh = 12 * time.Hour
	c.ProxyLists.Refresh = 24 * time.Hour
	c.Bots.WebBotAuth.MaxAge = time.Hour
	c.Bots.WebBotAuth.Agents = map[string]BotAgent{
		"https://chatgpt.com": {Name: "ChatGPT agent", Operator: "openai", Purpose: "agent"},
	}
	c.Stats.Retention = 24 * time.Hour
	c.Stats.TopK = 32
	c.Stats.PrometheusTopWindow = 15 * time.Minute
	c.Stats.MaxHosts = 16
	c.Cluster.Sync = time.Second
	c.Cluster.Redis.Prefix = "tempeh"
	c.Cluster.Redis.Events = 100_000
	return c
}

// How much of an https upstream's certificate is checked.
const (
	TLSVerifyFull         = "full"          // the chain, the name and the dates
	TLSVerifyIgnoreExpiry = "ignore_expiry" // the chain and the name: an expired certificate passes
	TLSVerifyOff          = "off"           // nothing: self-signed certificates, any name

	PostQuantumPrefer  = "prefer"  // post-quantum groups first, a classical one if that is all the other side can
	PostQuantumRequire = "require" // TLS 1.3 with a post-quantum group, or no connection
)

// Route takes a host's requests, or those of them its conditions pick (a
// host may have a list of routes: the first that matches takes the
// request), to a backend of backends or an upstream of its own.
type Route struct {
	// Name is what req.backend says for the requests it takes (default:
	// the backend's name).
	Name string `yaml:"name"`
	// Path picks the requests at and below it (/api: /api and /api/…, not
	// /apiary), compared with letter case; Methods those with one of them;
	// When (CEL over policy.RouteFields) those it holds for. All must hold.
	Path    string   `yaml:"path"`
	Methods []string `yaml:"methods"`
	When    string   `yaml:"when"`
	// StripPrefix takes Path off the requests before they go upstream
	// (/api/orders reaches it as /orders) and puts it back on the
	// redirects and cookie paths that come back (docs "Taking a path
	// prefix off").
	StripPrefix bool `yaml:"strip_prefix"`
	// Timeout for the requests it takes: response, read and idle over
	// those of its backend; connect too for an upstream of its own.
	Timeout Timeouts `yaml:"timeout"`
	// Balance for an upstream of its own; a backend has its own.
	Balance Balance `yaml:"balance"`
	// Backend names an entry of backends; else Upstream and the fields
	// below are the route's own.
	Backend string `yaml:"backend"`

	Upstream Upstreams `yaml:"upstream"` // one URL, or several that serve the same sites
	Health   Health    `yaml:"health"`   // the route's health check, as upstream_health
	// Host is the Host header the upstream gets: empty keeps the visitor's,
	// "upstream" sends the upstream's own name, and anything else is sent
	// as it is. A hosted service usually wants "upstream".
	Host string `yaml:"host"`
	// SNIFromHost is upstream_sni_from_host for this route.
	SNIFromHost bool `yaml:"sni_from_host"`
	// TLSVerify is upstream_tls_verify for this route; empty inherits it.
	TLSVerify string `yaml:"tls_verify"`
	// PostQuantum is upstream_post_quantum for this route; empty inherits it.
	PostQuantum string `yaml:"post_quantum"`
	// Guarded: every connection to its addresses (and its health check's)
	// is refused to loopback, link-local and metadata addresses and to
	// tempeh's own ports, after the name was resolved, unless
	// upstream_allow names it. The dashboard writes it on what it adds.
	Guarded bool `yaml:"guarded"`
}

// validHeaderName reports whether h is an HTTP header name (a token).
func validHeaderName(h string) bool {
	return h != "" && !strings.ContainsFunc(h, func(r rune) bool { return r <= ' ' || r >= 0x7f || strings.ContainsRune("()<>@,;:\\\"/[]?={}", r) })
}

// Names events.history takes: a Loki label, an index (or pattern, or a list
// of them, or another cluster's), a field.
var (
	labelName = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z0-9_]{0,63}$`)
	indexName = regexp.MustCompile(`^[a-z0-9*][a-z0-9*._+:-]{0,254}$`)
	fieldName = regexp.MustCompile(`^[a-zA-Z0-9_@][a-zA-Z0-9_@.-]{0,127}$`)
)

// checkHistory checks events.history and fills in its defaults. The token
// itself is read when tempeh starts (history.New), not here.
func checkHistory(h *events.HistoryOptions) error {
	what := map[string]string{
		"graylog":       "Graylog's web interface",
		"loki":          "Loki (or the gateway in front of it)",
		"opensearch":    "OpenSearch",
		"elasticsearch": "Elasticsearch",
	}[h.From]
	switch {
	case h.From == "":
		return nil
	case what == "":
		return fmt.Errorf("events.history.from must be graylog, loki, opensearch or elasticsearch (or empty), not %q", h.From)
	}
	u, err := url.Parse(h.URL)
	if err != nil || u.Scheme != "https" && u.Scheme != "http" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return fmt.Errorf("events.history.url must be the http(s) URL of %s, without credentials or query", what)
	}
	secretRef := strings.HasPrefix(h.Token, "env:") || strings.HasPrefix(h.Token, "file:")
	switch {
	case h.Token != "" && (!secretRef || len(h.Token) < 5):
		return errors.New("events.history.token must be env:NAME (or file:/path): the token itself stays out of tempeh.yaml")
	case h.Token == "" && h.From == "graylog":
		return errors.New("events.history.token is needed for Graylog: env:NAME (or file:/path) with an access token")
	case h.User != "" && h.From == "graylog":
		return errors.New("events.history.user: Graylog takes an access token (token) only")
	case h.User != "" && h.Token == "":
		return errors.New("events.history.user needs its password in token (env:NAME or file:/path)")
	case strings.ContainsFunc(h.User, func(r rune) bool { return r < ' ' || r == ':' || r == 0x7f }):
		return errors.New("events.history.user: no colon or control characters")
	}
	// What each log system is searched by, and nothing that would go unused.
	only := func(key string, set bool, from ...string) error {
		if set && !slices.Contains(from, h.From) {
			return fmt.Errorf("events.history.%s is for %s only", key, strings.Join(from, " and "))
		}
		return nil
	}
	if err := errors.Join(only("streams", len(h.Streams) > 0, "graylog"), only("tenant", h.Tenant != "", "loki"),
		only("labels", len(h.Labels) > 0, "loki"), only("index", h.Index != "", "opensearch", "elasticsearch"),
		only("time_field", h.TimeField != "", "opensearch", "elasticsearch")); err != nil {
		return err
	}
	for _, s := range h.Streams {
		if s == "" || strings.ContainsAny(s, " \"\\") {
			return fmt.Errorf("events.history.streams: %q is no stream id", s)
		}
	}
	if h.Tenant != "" && (len(h.Tenant) > 256 || strings.ContainsFunc(h.Tenant, func(r rune) bool { return r <= ' ' || r >= 0x7f })) {
		return errors.New("events.history.tenant: up to 256 characters, no spaces or control characters")
	}
	for k := range h.Labels {
		switch {
		case !labelName.MatchString(k):
			return fmt.Errorf("events.history.labels: %q is no Loki label name", k)
		case k == "app" || k == "stream" || k == "level" || k == "action":
			return fmt.Errorf("events.history.labels: %s is the loki output's own label", k)
		}
	}
	if h.From == "opensearch" || h.From == "elasticsearch" {
		parts := strings.Split(h.Index, ",")
		if h.Index == "" || len(parts) > 16 || slices.ContainsFunc(parts, func(p string) bool { return !indexName.MatchString(p) }) {
			return errors.New("events.history.index must name the index (or pattern) holding tempeh's records: logs-tempeh-*")
		}
		if h.TimeField == "" {
			h.TimeField = "@timestamp"
		}
		if !fieldName.MatchString(h.TimeField) {
			return fmt.Errorf("events.history.time_field: %q is no field name", h.TimeField)
		}
	}
	if h.MaxAge == 0 {
		h.MaxAge = 30 * 24 * time.Hour
	}
	if h.Timeout == 0 {
		h.Timeout = 10 * time.Second
	}
	if h.MaxAge < time.Hour || h.Timeout < time.Second || h.Timeout > 2*time.Minute {
		return errors.New("events.history: max_age at least 1h, timeout 1s to 2m")
	}
	if h.TLSVerify == "" {
		h.TLSVerify = TLSVerifyFull
	}
	return checkTLSVerify("events.history.tls_verify", h.TLSVerify)
}

func checkTLSVerify(key, v string) error {
	switch v {
	case TLSVerifyFull, TLSVerifyIgnoreExpiry, TLSVerifyOff:
		return nil
	}
	return fmt.Errorf("%s must be %s, %s or %s, not %q", key, TLSVerifyFull, TLSVerifyIgnoreExpiry, TLSVerifyOff, v)
}

func checkPostQuantum(key, v string) error {
	switch v {
	case PostQuantumPrefer, PostQuantumRequire:
		return nil
	}
	return fmt.Errorf("%s must be %s or %s, not %q", key, PostQuantumPrefer, PostQuantumRequire, v)
}

// checkUpstreams validates the routes and normalizes their keys and
// defaults.
func (c *Config) checkUpstreams() error {
	allow, err := parseAllow(c.UpstreamAllow)
	if err != nil {
		return err
	}
	c.upstreamAllow = allow
	if err := checkTLSVerify("upstream_tls_verify", c.UpstreamTLSVerify); err != nil {
		return err
	}
	if err := checkPostQuantum("upstream_post_quantum", c.UpstreamPostQuantum); err != nil {
		return err
	}
	if c.UpstreamPostQuantum == PostQuantumRequire {
		if err := c.Upstream.check("upstream_post_quantum: require needs an https:// upstream", true); err != nil {
			return err
		}
	}
	if err := c.checkBackends(); err != nil {
		return err
	}
	routes := make(map[string]RouteList, len(c.Routes))
	for host, list := range c.Routes {
		key, list, err := c.checkRouteList(host, list)
		if err != nil {
			return fmt.Errorf("routes: %w", err)
		}
		if _, dup := routes[key]; dup {
			return fmt.Errorf("routes: %q is listed twice", key)
		}
		routes[key] = list
	}
	c.Routes = routes
	return nil
}

// Load reads a config file (if path is non-empty) on top of the defaults
// and applies environment overrides.
func Load(path string) (*Config, error) {
	c := Default()
	if path != "" {
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		dec := yaml.NewDecoder(bytes.NewReader(data))
		dec.KnownFields(true) // typos in keys are errors, not silently ignored
		if err := dec.Decode(c); err != nil && !errors.Is(err, io.EOF) {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		if !c.OldGreyNoise.IsZero() {
			return nil, fmt.Errorf("%s: greynoise: GreyNoise is one of the lookups now: move enabled, daily_limit, min_score and cache to lookups.greynoise, and read client.lookups.greynoise in rules (client.greynoise is gone)", path)
		}
	}
	if v := os.Getenv("TEMPEH_UPSTREAM"); v != "" {
		c.Upstream = ParseUpstreams(v) // comma separated for several
	}
	if v := os.Getenv("TEMPEH_UPSTREAM_TLS_VERIFY"); v != "" {
		c.UpstreamTLSVerify = v
	}
	if err := c.Upstream.check("upstream", false); err != nil {
		return nil, err
	}
	if c.UpstreamSNIFromHost {
		if err := c.Upstream.check("upstream_sni_from_host needs an https:// upstream", true); err != nil {
			return nil, err
		}
	}
	if t := c.UpstreamFailTimeout; t < time.Second || t > 10*time.Minute {
		return nil, errors.New("upstream_fail_timeout must be 1s to 10m")
	}
	if err := c.UpstreamHealth.check("upstream_health", c.UpstreamSNIFromHost); err != nil {
		return nil, err
	}
	if c.UpstreamTimeout.Read != 0 {
		return nil, errors.New("upstream_timeout: read is limits.read_timeout for the main upstream")
	}
	if err := c.UpstreamTimeout.check("upstream_timeout", true); err != nil {
		return nil, err
	}
	if err := c.UpstreamBalance.check("upstream_balance"); err != nil {
		return nil, err
	}
	if err := c.checkUpstreams(); err != nil {
		return nil, err
	}
	if c.LoginWatched() && c.Login.Window < time.Minute {
		return nil, errors.New("login.window must be at least 1m")
	}
	if c.Login.LongWindow < 0 || c.Login.LongWindow > login.MaxLongWindow {
		return nil, errors.New("login.long_window must be between 0s (off) and 168h")
	}
	if s := &c.Login.Sessions; s.Enabled && (s.TTL < time.Minute || s.TTL > login.MaxLongWindow) {
		return nil, errors.New("login.sessions.ttl must be between 1m and 168h")
	}
	for i := range c.Login.Sessions.Paths {
		if err := c.Login.Sessions.Paths[i].Check(); err != nil {
			return nil, err
		}
	}
	if u := &c.Login.Unusual; u.Learn < 0 || u.Learn > 100 || u.Forget != 0 && (u.Forget < 24*time.Hour || u.Forget > 730*24*time.Hour) || u.MaxAccounts < 0 || u.MaxAccounts > 10_000_000 {
		return nil, errors.New("login.unusual: learn from 1 to 100 good logins, forget from 24h to 17520h, max_accounts at most 10000000")
	}
	for i := range c.Login.Endpoints {
		if err := c.Login.Endpoints[i].Check(); err != nil {
			return nil, err
		}
	}
	reg, ierr := intel.Load(c.Integrations.Dir)
	if ierr != nil {
		return nil, ierr
	}
	c.Intel = reg
	if err := checkReports(&c.Reports); err != nil {
		return nil, err
	}
	if err := checkLookups(c.Lookups, reg); err != nil {
		return nil, err
	}
	if err := c.checkRuleSources(); err != nil {
		return nil, err
	}
	if err := c.EdgePush.check(); err != nil {
		return nil, err
	}
	if err := c.RuleHub.Resolve(); err != nil {
		return nil, err
	}
	if c.RuleHub.On() && c.State.BansFile == "" {
		return nil, errors.New("rule_hub needs state.bans_file: its key and its nodes' tokens are kept next to it, and lost with every restart otherwise")
	}
	names := map[string]bool{}
	for i := range c.Feeds.Lists {
		if err := ResolveFeed(&c.Feeds.Lists[i], reg); err != nil {
			return nil, err
		}
		s := c.Feeds.Lists[i]
		if err := s.Check(); err != nil {
			return nil, err
		}
		if names[s.Name] {
			return nil, fmt.Errorf("feeds: %s is listed twice", s.Name)
		}
		names[s.Name] = true
	}
	if len(c.Feeds.Lists) > 0 && c.Feeds.Every < time.Minute {
		return nil, errors.New("feeds.every must be at least 1m")
	}
	if v := os.Getenv("TEMPEH_DASHBOARD_USER_HEADER"); v != "" {
		c.Dashboard.UserHeader = v
	}
	if v := os.Getenv("TEMPEH_DASHBOARD_DEFAULT_USER"); v != "" {
		c.Dashboard.DefaultUser = v
	}
	if v := os.Getenv("TEMPEH_DASHBOARD_DOCS_URL"); v != "" {
		c.Dashboard.DocsURL = v
	}
	if u := c.Dashboard.DocsURL; u != "" {
		p, err := url.Parse(u)
		if err != nil || p.Scheme != "https" && p.Scheme != "http" || p.Host == "" || len(u) > 2000 {
			return nil, fmt.Errorf("dashboard.docs_url %q: an http or https address", u)
		}
	}
	if h := c.Dashboard.UserHeader; h != "" && !validHeaderName(h) {
		return nil, fmt.Errorf("dashboard.user_header %q is not a header name", h)
	}
	if u := c.Dashboard.DefaultUser; u == "" || len(u) > 100 || strings.ContainsFunc(u, unicode.IsControl) {
		return nil, errors.New("dashboard.default_user: a name of 1 to 100 characters")
	}
	if c.Dashboard.Actions && len(c.Dashboard.Hosts) == 0 {
		return nil, errors.New("dashboard.actions needs dashboard.hosts: the name the authenticating proxy forwards")
	}
	if err := c.checkDashboardAuth(); err != nil {
		return nil, err
	}
	if err := c.loadDashboardProof(); err != nil {
		return nil, err
	}
	if err := c.checkMCPServer(); err != nil {
		return nil, err
	}
	// For compose files that run the image's config unchanged.
	if v := os.Getenv("TEMPEH_TRUSTED_PROXIES"); v != "" {
		c.TrustedProxies = strings.FieldsFunc(v, func(r rune) bool { return r == ',' || r == ' ' })
	}
	if v := os.Getenv("TEMPEH_PROXY_PROTOCOL"); v != "" {
		on, err := strconv.ParseBool(v)
		if err != nil {
			return nil, fmt.Errorf("TEMPEH_PROXY_PROTOCOL: %w", err)
		}
		c.Listen.ProxyProtocol = on
	}
	if o := c.Listen.Onion; o != "" {
		if _, port, err := net.SplitHostPort(o); err != nil || port == "" {
			return nil, fmt.Errorf("listen.onion %q: an address and port, such as 127.0.0.1:8090", o)
		}
		if o == c.Listen.HTTP || o == c.Listen.HTTPS {
			return nil, fmt.Errorf("listen.onion %q: a port of its own, not listen.http's or listen.https's", o)
		}
	}
	if v := os.Getenv("TEMPEH_NODE"); v != "" {
		c.Cluster.Node = v
	}
	if c.Cluster.Node != "" && !events.NodeName.MatchString(c.Cluster.Node) {
		return nil, fmt.Errorf("cluster.node %q: use up to 32 lowercase letters, digits, - and _, starting with a letter", c.Cluster.Node)
	}
	if c.Cluster.Sync <= 0 {
		return nil, errors.New("cluster.sync must be > 0")
	}
	if v := os.Getenv("TEMPEH_REDIS_URL"); v != "" {
		c.Cluster.Redis.URL = v
	}
	if err := c.redisURL(); err != nil {
		return nil, err
	}
	c.Events.Node = c.Cluster.Node
	if err := c.auditPath(); err != nil {
		return nil, err
	}
	if err := c.checkWritten(); err != nil {
		return nil, err
	}
	if err := checkHistory(&c.Events.History); err != nil {
		return nil, err
	}
	if v := os.Getenv("TEMPEH_ADMIN_TOKEN"); v != "" {
		c.Admin.Token = v
	}
	if v := os.Getenv("TEMPEH_READ_TOKEN"); v != "" {
		c.Admin.ReadToken = v
	}
	// Notification settings from the environment keep service credentials
	// (Apprise URLs contain tokens) out of the config file.
	if v := os.Getenv("TEMPEH_APPRISE_URL"); v != "" {
		c.Notify.AppriseURL = v
	}
	if v := os.Getenv("TEMPEH_APPRISE_URLS"); v != "" {
		c.Notify.URLs = strings.FieldsFunc(v, func(r rune) bool { return r == ',' || r == ' ' || r == '\n' })
	}
	if c.EdgePush.Mode == edgepush.ModeOn && c.State.BansFile == "" && c.Cluster.Redis.URL == "" {
		return nil, errors.New("edge_push.mode: on needs state.bans_file or cluster.redis: which entries at the CDN are tempeh's is kept there, and nobody would take them off after a restart otherwise")
	}
	var kinds []string
	for _, k := range notify.Kinds {
		kinds = append(kinds, k.Kind)
	}
	for _, e := range c.Notify.Events {
		if !slices.Contains(kinds, e) {
			return nil, fmt.Errorf("notify.events: unknown event %q (%s)", e, strings.Join(kinds, ", "))
		}
	}
	if _, err := logship.ParseLevel(c.Logging.Level); err != nil {
		return nil, fmt.Errorf("logging.level: %w", err)
	}
	if c.Logging.Format != "" && c.Logging.Format != "json" && c.Logging.Format != "text" {
		return nil, fmt.Errorf("logging.format must be json or text, got %q", c.Logging.Format)
	}
	if err := logship.Prepare(c.Logging.Outputs); err != nil {
		return nil, err
	}
	for i := range c.Logging.Outputs {
		o := &c.Logging.Outputs[i]
		if o.SpoolMB == 0 {
			continue
		}
		dir := c.LogSpoolDir()
		if dir == "" {
			return nil, fmt.Errorf("logging.outputs[%s]: spool_mb needs logging.spool_dir or state.bans_file", o.Name)
		}
		// Workers share the data directory: each keeps its own spool.
		if c.Cluster.Node != "" {
			dir = filepath.Join(dir, c.Cluster.Node)
		}
		o.SpoolDir = filepath.Join(dir, o.Name)
	}
	for _, h := range c.Hosts {
		n, ok := HostPattern(h)
		if !ok {
			return nil, fmt.Errorf("hosts: %q is not a host name, an address or *.domain", h)
		}
		c.hosts = append(c.hosts, n)
	}
	for h, v := range c.OnionLocation {
		n, ok := HostPattern(h)
		switch {
		case !ok || strings.HasPrefix(n, "*."):
			return nil, fmt.Errorf("onion_location: %q is not a host name (an onion service is one site: no *.domain)", h)
		case strings.HasSuffix(n, ".onion"):
			return nil, fmt.Errorf("onion_location: %q is an onion name already; the key is the host on the clear web", h)
		}
		loc, ok := onion.Location(v)
		if !ok {
			return nil, fmt.Errorf("onion_location[%s]: %q is not a v3 onion name (56 letters a-z and digits 2-7, then .onion), alone or after http:// or https://", h, v)
		}
		if c.onionLocation == nil {
			c.onionLocation = map[string]string{}
		}
		if _, dup := c.onionLocation[n]; dup {
			return nil, fmt.Errorf("onion_location: %q is named twice", n)
		}
		c.onionLocation[n] = loc
	}
	if err := c.NEL.Check(); err != nil {
		return nil, err
	}
	for _, h := range c.NEL.Hosts {
		n, ok := HostPattern(h)
		if !ok {
			return nil, fmt.Errorf("nel.hosts: %q is not a host name, an address or *.domain", h)
		}
		c.nelHosts = append(c.nelHosts, n)
	}
	if err := c.PageScripts.Check(); err != nil {
		return nil, err
	}
	for _, h := range c.PageScripts.Hosts {
		n, ok := HostPattern(h)
		if !ok {
			return nil, fmt.Errorf("page_scripts.hosts: %q is not a host name, an address or *.domain", h)
		}
		c.pageScriptsHosts = append(c.pageScriptsHosts, n)
	}
	if err := c.loadMarkdown(); err != nil {
		return nil, err
	}
	if err := c.loadRobots(); err != nil {
		return nil, err
	}
	if err := c.loadNetwork(); err != nil {
		return nil, err
	}
	if err := c.loadAgentSearch(); err != nil {
		return nil, err
	}
	if err := c.loadCache(); err != nil {
		return nil, err
	}
	if err := c.loadWaitingRoom(); err != nil {
		return nil, err
	}
	var err error
	if c.trusted, err = parseProxies(c.TrustedProxies); err != nil {
		return nil, err
	}
	if err := c.loadProxyProof(); err != nil {
		return nil, err
	}
	for _, h := range c.OriginLock {
		if strings.TrimSpace(h) == "*" {
			c.originLock = append(c.originLock, "*")
			continue
		}
		n, ok := HostPattern(h)
		if !ok {
			return nil, fmt.Errorf("origin_lock: %q is not a host name, an address or *.domain", h)
		}
		c.originLock = append(c.originLock, n)
	}
	if len(c.originLock) > 0 && len(c.trusted) == 0 {
		return nil, errors.New("origin_lock needs trusted_proxies: the proxies its hosts are reached through, such as cloudflare")
	}
	if len(c.originLock) > 0 && len(c.Hosts) == 0 && !c.LocksAll() {
		// With any name served, a request round the proxy would ask for
		// the same site by another (its address, a made-up name).
		return nil, errors.New(`origin_lock needs hosts, or "*" for every host: with any name served, a request round the proxy asks for the site by another name`)
	}
	if c.neverEscalate, err = parsePrefixes("kernel.never_escalate", c.Kernel.NeverEscalate); err != nil {
		return nil, err
	}
	if c.Tarpit.Then != "" && c.Tarpit.Then != "forward" && c.Tarpit.Then != "block" {
		return nil, fmt.Errorf("tarpit.then must be forward or block, got %q", c.Tarpit.Then)
	}
	for _, h := range c.HideResponseHeaders {
		if !validHeaderName(h) {
			return nil, fmt.Errorf("hide_response_headers: %q is not a header name", h)
		}
	}
	if c.Thresholds.Block <= 0 {
		return nil, errors.New("thresholds.block must be > 0")
	}
	if l := &c.Listen; l.HTTP3 {
		_, port, err := net.SplitHostPort(l.HTTPS)
		if l.HTTPS == "" || err != nil {
			return nil, errors.New("listen.http3 needs listen.https: HTTP/3 takes the same port, over UDP")
		}
		if l.HTTP3Port == 0 {
			l.HTTP3Port, _ = strconv.Atoi(port)
		}
		if l.HTTP3Port < 1 || l.HTTP3Port > 65535 {
			return nil, errors.New("listen.http3_port must be the public UDP port, 1 to 65535")
		}
		if l.HTTP3Retry < 0 {
			return nil, errors.New("listen.http3_retry must be 0 (always) or more new connections a second")
		}
	}
	if d := c.Listen.Drain; d < 0 || d > time.Minute {
		return nil, fmt.Errorf("listen.drain must be 0 to 1m, got %s", d)
	}
	if th := c.Thresholds; th.Challenge < 0 || th.Challenge > 0 &&
		(th.Challenge >= th.Block || th.Tarpit > 0 && th.Challenge >= th.Tarpit) {
		return nil, errors.New("thresholds.challenge must be below thresholds.tarpit (unless that is 0) and thresholds.block")
	}
	if err := c.loadThresholdHosts(); err != nil {
		return nil, err
	}
	if d := c.Challenge.Difficulty; d < 1 || d > 28 {
		return nil, fmt.Errorf("challenge.difficulty must be 1 to 28 (leading zero bits), got %d", d)
	}
	if c.Challenge.MaxDifficulty == 0 {
		c.Challenge.MaxDifficulty = min(c.Challenge.Difficulty+4, 28)
	}
	if m := c.Challenge.MaxDifficulty; m < c.Challenge.Difficulty || m > 28 {
		return nil, fmt.Errorf("challenge.max_difficulty must be challenge.difficulty (%d) to 28, got %d", c.Challenge.Difficulty, m)
	}
	if c.Challenge.DifficultyStep < 1 {
		return nil, errors.New("challenge.difficulty_step must be at least 1 (points of score per extra bit)")
	}
	if c.Challenge.TTL < time.Minute {
		return nil, errors.New("challenge.ttl must be at least 1m")
	}
	if m := c.Challenge.Method; m != "work" && m != "wait" && m != "either" {
		return nil, fmt.Errorf("challenge.method must be work, wait or either, got %q", m)
	}
	if m := c.Challenge.Checks; m != "enforce" && m != "shadow" && m != "off" {
		return nil, fmt.Errorf("challenge.checks must be enforce, shadow or off, got %q", m)
	}
	if a := c.Privacy.Addresses; a != "keep" && a != "pseudonymize" {
		return nil, fmt.Errorf("privacy.addresses must be keep or pseudonymize, got %q", a)
	}
	if l := c.Labyrinth; l.Delay < 0 || l.Delay > 30*time.Second || l.Links < 1 || l.Links > 20 {
		return nil, errors.New("labyrinth: delay 0 to 30s, links 1 to 20")
	}
	if ob := c.State.OffenderBans; ob.Penalty < 0 || ob.Penalty > 0 && (ob.First < time.Minute || ob.Max < ob.First || ob.Max > 30*24*time.Hour || ob.Forget < time.Hour) {
		return nil, errors.New("state.offender_bans: penalty at least 0; first at least 1m, max from first to 720h (30 days), forget at least 1h")
	}
	if ob := c.State.OffenderBans; ob.Penalty > 0 && (ob.MaxActive < 1 || ob.MaxActive > 40000 || ob.PerMinute < 1 || ob.PerMinute > 6000) {
		return nil, errors.New("state.offender_bans: max_active 1 to 40000 (bans altogether stop at 50000), per_minute 1 to 6000")
	}
	pt := &c.Challenge.PrivateTokens
	if pt.MaxAge == 0 {
		pt.MaxAge = 5 * time.Minute
	}
	if pt.MaxAge < time.Minute || pt.MaxAge > time.Hour {
		return nil, errors.New("challenge.private_tokens.max_age must be 1m to 1h")
	}
	for _, name := range pt.Issuers {
		if u, err := url.Parse("https://" + name); err != nil || u.Host != name || u.Hostname() == "" || strings.ContainsAny(name, "/?#@") {
			return nil, fmt.Errorf("challenge.private_tokens.issuers: %q must be an issuer's server name, like issuer.example.net", name)
		}
	}
	if w := c.Challenge.Wait; w < time.Second || w > 30*time.Second || w%time.Second != 0 {
		return nil, errors.New("challenge.wait must be whole seconds from 1s to 30s")
	}
	if t := c.Share.MaxTTL; t < time.Minute || t > 30*24*time.Hour {
		return nil, errors.New("share.max_ttl must be from 1m to 720h (30 days)")
	}
	if (c.TLS.Cert == "") != (c.TLS.Key == "") {
		return nil, errors.New("tls.cert and tls.key go together")
	}
	for i, p := range c.TLS.Certificates {
		if p.Cert == "" || p.Key == "" {
			return nil, fmt.Errorf("tls.certificates[%d] needs cert and key", i)
		}
	}
	if r := c.TLS.Reload; r != 0 && r < 10*time.Second {
		return nil, errors.New("tls.reload must be 0 or at least 10s")
	}
	for i, h := range c.TLS.RequirePostQuantum {
		if strings.TrimSpace(h) == "*" {
			c.TLS.RequirePostQuantum[i] = "*"
			continue
		}
		n, ok := HostPattern(h)
		if _, err := netip.ParseAddr(strings.Trim(n, "[]")); !ok || err == nil {
			// A client sends no name in the handshake for an address.
			return nil, fmt.Errorf("tls.require_post_quantum: %q is not a host name, *.domain or *", h)
		}
		c.TLS.RequirePostQuantum[i] = n
	}
	if len(c.TLS.RequirePostQuantum) > 0 && c.Listen.HTTPS == "" {
		return nil, errors.New("tls.require_post_quantum needs listen.https: without it tempeh ends no TLS of its own")
	}
	if c.Auth.Enabled && !slices.ContainsFunc(c.trusted, func(r proxyRange) bool { return r.name == "trusted" }) {
		return nil, errors.New("auth.enabled needs trusted_proxies with the address of the proxy that asks: only it may (a named range such as cloudflare does not count, anyone can connect from it)")
	}
	if s := c.Sigma.Sync; s.Every != 0 && (s.Every < 10*time.Minute || s.Dir == "") {
		return nil, errors.New("sigma.sync.every must be at least 10m, with sigma.sync.dir set")
	}
	if u := c.Sigma.Sync.URL; !strings.HasPrefix(u, "https://") {
		return nil, fmt.Errorf("sigma.sync.url must be https://, got %q", u)
	}
	if n := c.Sigma.Sync.NewRules; n != "shadow" && n != "rule" {
		return nil, fmt.Errorf("sigma.sync.new_rules must be shadow or rule, got %q", n)
	}
	if c.Robots.TTL < time.Minute || c.Robots.MaxHosts < 1 {
		return nil, errors.New("robots.ttl must be at least 1m and robots.max_hosts at least 1")
	}
	if a := c.VisitorCookie.MaxAge; a < time.Hour || a > 400*24*time.Hour {
		return nil, errors.New("visitor_cookie.max_age must be 1h to 9600h (400 days)")
	}
	if err := cookieNames(c.VisitorCookie.Name, c.Challenge.Cookie); err != nil {
		return nil, err
	}
	if err := c.checkStickyCookies(); err != nil {
		return nil, err
	}
	if c.Swarms.MaxTracked < 100 {
		return nil, errors.New("swarms.max_tracked must be at least 100")
	}
	if p := c.Swarms.NetworkPrefix; p < 32 || p > 64 {
		return nil, errors.New("swarms.network_prefix must be 32 to 64 (the IPv6 network a client's /64 is counted in)")
	}
	if p := c.Swarms.NetworkPrefixV4; p != 0 && (p < 16 || p > 31) {
		return nil, errors.New("swarms.network_prefix_v4 must be 16 to 31 (the IPv4 range a client in a hosting network is counted in), or 0 for none")
	}
	if c.Swarms.MaxNetworks < 100 {
		return nil, errors.New("swarms.max_networks must be at least 100")
	}
	if _, err := cost.NewTable(c.Costs.Default, c.Costs.Routes); err != nil {
		return nil, err
	}
	if c.Costs.MaxRoutes < 100 {
		return nil, errors.New("costs.max_routes must be at least 100")
	}
	if c.Bots.Ranges.Refresh < time.Hour {
		return nil, errors.New("bots.ranges.refresh must be at least 1h")
	}
	if c.ProxyLists.Refresh < time.Hour {
		return nil, errors.New("proxy_lists.refresh must be at least 1h")
	}
	if a := c.Bots.WebBotAuth.MaxAge; a < time.Minute || a > 7*24*time.Hour {
		return nil, errors.New("bots.web_bot_auth.max_age must be between 1m and 168h")
	}
	agents := make(map[string]BotAgent, len(c.Bots.WebBotAuth.Agents))
	for origin, a := range c.Bots.WebBotAuth.Agents {
		u, err := url.Parse(origin)
		if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || (u.Path != "" && u.Path != "/") || u.RawQuery != "" {
			return nil, fmt.Errorf("bots.web_bot_auth.agents: %q must be an https origin, like https://chatgpt.com", origin)
		}
		switch a.Purpose {
		case "", "agent", "user", "search", "training":
		default:
			return nil, fmt.Errorf("bots.web_bot_auth.agents: %s: purpose must be agent, user, search or training", origin)
		}
		agents["https://"+strings.ToLower(u.Host)] = a
	}
	c.Bots.WebBotAuth.Agents = agents
	for _, s := range c.Bots.Ranges.Sources {
		if u, err := url.Parse(s.URL); err != nil || u.Scheme != "https" || len(s.Bots) == 0 {
			return nil, fmt.Errorf("bots.ranges.sources: %q needs an https url and the bots it lists", s.URL)
		}
	}
	if err := mcp.Prepare(c.MCP.Endpoints); err != nil {
		return nil, err
	}
	if err := openapi.Prepare(c.OpenAPI.APIs); err != nil {
		return nil, err
	}
	if err := c.Limits.Body.Prepare(); err != nil {
		return nil, fmt.Errorf("limits.body: %w", err)
	}
	if t := c.Limits.SendTimeout; t < 0 || t > 0 && t < time.Second {
		return nil, fmt.Errorf("limits.send_timeout: 0 (no bound) or 1s and more, got %s", t)
	}
	if err := c.Pages.Prepare(); err != nil {
		return nil, fmt.Errorf("pages: %w", err)
	}
	return c, nil
}

// parsePrefixes accepts CIDRs and single addresses.
func parsePrefixes(field string, list []string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, s := range list {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			a, aerr := netip.ParseAddr(s)
			if aerr != nil {
				return nil, fmt.Errorf("%s: %q: %w", field, s, err)
			}
			p = netip.PrefixFrom(a, a.BitLen())
		}
		out = append(out, p.Masked())
	}
	return out, nil
}

// MayEscalate reports whether a client address may be escalated to the
// kernel blocklist.
func (c *Config) MayEscalate(a netip.Addr) bool {
	a = a.Unmap()
	if onion.Circuit(a) {
		return false // the packets come from tor, not from this address
	}
	for _, p := range c.neverEscalate {
		if p.Contains(a) {
			return false
		}
	}
	return true
}

// MayEscalateRange reports whether a range may be on the kernel blocklist:
// none of it is never escalated. An IPv6 client is escalated with its
// whole /64, which must not take a never_escalate range inside it along.
func (c *Config) MayEscalateRange(p netip.Prefix) bool {
	if !p.IsValid() || p.Addr().Is4In6() || onion.Within(p) {
		return false
	}
	for _, n := range c.neverEscalate {
		if n.Overlaps(p) {
			return false
		}
	}
	return true
}

// Diagnostics lists problems found while loading rules.
type Diagnostics struct {
	PolicyErrors []error
	// PolicyWarnings names rules that would refuse ordinary large requests
	// (policy.CostWarnings), APIs whose requests can go to several routes
	// (APIRouteWarnings), role entries without a kind (RoleWarnings) and a
	// search that has nowhere to keep its indexes (AgentSearchWarnings).
	PolicyWarnings []string
	Sigma          *sigma.Report
	Policies       int
	// Restart names changes a reload cannot take up (set by the caller).
	Restart []string
}

// OK reports whether every rule loaded.
func (d *Diagnostics) OK() bool {
	return len(d.PolicyErrors) == 0 && len(d.Sigma.Failed) == 0
}

// SigmaPaths returns every Sigma rule path: the custom rule directory and
// the synced SigmaHQ rules, if they exist, and the configured paths.
func (c *Config) SigmaPaths() []string {
	var paths []string
	for _, l := range c.sigmaLayers() {
		paths = append(paths, l...)
	}
	return paths
}

// sigmaLayers groups the Sigma paths by priority: a rule in an earlier
// group replaces the rule with the same id in a later one.
func (c *Config) sigmaLayers() [][]string {
	var layers [][]string
	if c.Sigma.CustomDir != "" {
		if _, err := os.Stat(c.Sigma.CustomDir); err == nil {
			layers = append(layers, []string{c.Sigma.CustomDir})
		}
	}
	if d := c.SyncedSigma(); d != "" {
		layers = append(layers, []string{d})
	}
	return append(layers, c.Sigma.Paths)
}

// shadowImageSigmaHQ runs the SigmaHQ rules that came with the image (a
// "sigmahq" directory in sigma.paths) in shadow mode where their status
// would enforce them. They were taken from the unsigned SigmaHQ archive when
// the image was built, without the review the runtime sync gives new rules
// (new_rules: shadow): one rule on SigmaHQ's master that day could otherwise
// block everyone in every image built from it. A rule the runtime sync
// brings replaces the image's copy and runs in its own mode; a mode in
// sigma.overrides, or one set at runtime, enforces it before that.
func (c *Config) shadowImageSigmaHQ(rep *sigma.Report) {
	for _, r := range rep.Loaded {
		m := r.Meta()
		if m.Mode != engine.ModeEnforce || !slices.Contains(strings.Split(filepath.ToSlash(m.File), "/"), "sigmahq") {
			continue
		}
		if ov, set := c.Sigma.Overrides[m.ID]; set && ov.Mode != "" {
			continue // the operator chose
		}
		m.Mode = engine.ModeShadow
	}
}

// SyncedSigmaPointer is the file in sigma.sync.dir that names the current
// rule set.
const SyncedSigmaPointer = "current"

// SyncedSigma returns the directory of the current synced SigmaHQ rule set,
// or "" before the first sync.
func (c *Config) SyncedSigma() string {
	dir := c.Sigma.Sync.Dir
	if dir == "" {
		return ""
	}
	data, err := os.ReadFile(filepath.Join(dir, SyncedSigmaPointer))
	if err != nil {
		return ""
	}
	v := strings.TrimSpace(string(data))
	if v == "" || v != filepath.Base(v) || strings.HasPrefix(v, ".") {
		return ""
	}
	if st, err := os.Stat(filepath.Join(dir, v)); err != nil || !st.IsDir() {
		return ""
	}
	return filepath.Join(dir, v)
}

// BuildRules compiles policies and Sigma rules into a rule set. modes
// overrides the mode of individual rules by id (nil for none); more are
// the exceptions made at runtime, beside rule_exceptions.
func (c *Config) BuildRules(modes map[string]engine.Mode, more []state.RuleException) (*engine.RuleSet, *Diagnostics) {
	d := &Diagnostics{}
	// Rules read client.lookups.<id> for every service with a lookup.
	engine.SetLookups(lookup.Defs(c.Services()))
	rules, files, ferr, twins, errs := c.policyRules()
	d.PolicyErrors = errs
	d.Policies = len(rules)

	d.Sigma = &sigma.Report{}
	layers := c.sigmaLayers()
	for i, layer := range layers {
		files, ferrs := policy.Expand(layer)
		rep := sigma.Load(files, c.Sigma.Options)
		for _, e := range ferrs {
			rep.Failed = append(rep.Failed, sigma.Issue{Reason: e.Error()})
		}
		if i == len(layers)-1 {
			c.shadowImageSigmaHQ(rep)
		}
		d.Sigma.Merge(rep)
	}
	rules = append(rules, d.Sigma.Loaded...)
	// Correlations find the rules they count; one Aho–Corasick pass skips
	// the rules a request cannot match.
	if _, issues := sigma.Link(d.Sigma.Loaded); len(issues) > 0 {
		d.Sigma.Failed = append(d.Sigma.Failed, issues...)
	}
	// rule_modes in tempeh.yaml, then the overrides kept in the data
	// directory (or Redis), which were made before tempeh wrote its file.
	for _, r := range rules {
		if rulesource.IsNext(r.Meta().ID) {
			continue // a version that waits decides nothing until it is taken
		}
		if m, ok := c.RuleModes[r.Meta().ID]; ok {
			r.Meta().Mode = m
		}
		if m, ok := modes[r.Meta().ID]; ok {
			r.Meta().Mode = m
		}
	}
	all := len(rules)
	rules, back := standBack(rules, twins)
	d.Policies -= all - len(rules)
	// Measured on the modes the rules run with.
	d.PolicyWarnings = slices.Concat(policy.CostWarnings(rules), policy.TypeWarnings(rules), c.APIRouteWarnings(), c.RoleWarnings(), c.AgentSearchWarnings())
	rs := engine.NewRuleSet(rules, c.Thresholds.Thresholds)
	rs.Files, rs.FilesErr, rs.StoodBack = files, ferr, back
	rs.Hosts = c.thresholdHosts
	rs.FailClosed = !c.FailOpen
	rs.SetExceptions(c.exceptions(rules, more, d))
	return rs, d
}

// LogSpoolDir is where log outputs keep their spools.
func (c *Config) LogSpoolDir() string {
	if c.Logging.SpoolDir != "" || c.State.BansFile == "" {
		return c.Logging.SpoolDir
	}
	return filepath.Join(filepath.Dir(c.State.BansFile), "logspool")
}

// CustomPolicies is the directory of the CEL rules added at runtime.
func (c *Config) CustomPolicies() string {
	if c.PoliciesDir != "" || c.State.BansFile == "" {
		return c.PoliciesDir
	}
	return filepath.Join(filepath.Dir(c.State.BansFile), "policies")
}

func (c *Config) policyPaths() []string {
	paths := slices.Clone(c.Policies)
	if d := c.CustomPolicies(); d != "" {
		// Not there yet is fine; one that cannot be read is an error.
		if _, err := os.Stat(d); !errors.Is(err, os.ErrNotExist) {
			paths = append(paths, d)
		}
	}
	return paths
}

// WatchedFiles lists every file whose change should trigger a reload.
func (c *Config) WatchedFiles(configPath string) []string {
	files, _ := policy.Expand(append(c.policyPaths(), c.SigmaPaths()...))
	if configPath != "" {
		files = append(files, configPath)
	}
	if c.Sigma.Sync.Dir != "" {
		files = append(files, filepath.Join(c.Sigma.Sync.Dir, SyncedSigmaPointer))
	}
	return append(files, c.RuleSourceFiles()...)
}

// Signature summarizes names, sizes and modification times of files, so a
// poller can detect changes cheaply.
func Signature(files []string) string {
	h := fnv.New64a()
	for _, f := range files {
		st, err := os.Stat(f)
		if err != nil {
			fmt.Fprintf(h, "%s|missing\n", f)
			continue
		}
		fmt.Fprintf(h, "%s|%d|%d\n", f, st.Size(), st.ModTime().UnixNano())
	}
	return fmt.Sprintf("%x", h.Sum64())
}

// auditPath puts the audit file next to the events when audit.path is not
// set: "-" or an events log on stdout or nowhere keeps none.
func (c *Config) auditPath() error {
	a := &c.Audit
	a.Node = c.Cluster.Node
	if a.Path == "" {
		if p := c.Events.Path; p != "" && p != "-" {
			a.Path = filepath.Join(filepath.Dir(p), "audit.jsonl")
		}
	}
	if a.Path == "-" {
		a.Path = ""
	}
	if a.MaxSizeMB < 1 || a.MaxSizeMB > 10_000 {
		return fmt.Errorf("audit.max_size_mb must be 1 to 10000, got %d", a.MaxSizeMB)
	}
	if a.Path != "" && a.Path == c.Events.Path {
		return errors.New("audit.path must not be events.path")
	}
	return nil
}

// checkWritten checks the settings the dashboard writes into this file:
// write_config, bots.categories and rule_modes.
func (c *Config) checkWritten() error {
	switch c.WriteConfig {
	case "auto", "on", "off":
	default:
		return fmt.Errorf("write_config %q: auto, on or off", c.WriteConfig)
	}
	if c.Backup.Keep < 1 || c.Backup.Keep > 1000 {
		return fmt.Errorf("backup.keep %d: 1 to 1000", c.Backup.Keep)
	}
	for cat, action := range c.Bots.Categories {
		if !slices.Contains(classify.BotCategories, cat) {
			return fmt.Errorf("bots.categories: %q is not a category (%s)", cat, strings.Join(classify.BotCategories, ", "))
		}
		if !slices.Contains(state.BotActions, action) {
			return fmt.Errorf("bots.categories.%s: %q is not one of %s", cat, action, strings.Join(state.BotActions, ", "))
		}
	}
	if b := c.AgentCanary.Ban; b < 0 || b > 30*24*time.Hour {
		return fmt.Errorf("agent_canary.ban: %s is not between 0 and 720h", b)
	}
	for id, m := range c.RuleModes {
		if m != engine.ModeEnforce && m != engine.ModeShadow && m != engine.ModeOff {
			return fmt.Errorf("rule_modes.%s: %q is not enforce, shadow or off", id, m)
		}
	}
	for id, list := range c.RuleExceptions {
		for i, e := range list {
			if _, _, err := policy.CompileException(e.When); err != nil {
				return fmt.Errorf("rule_exceptions.%s[%d]: %w", id, i, err)
			}
			if len(e.Note) > maxExceptionNote {
				return fmt.Errorf("rule_exceptions.%s[%d]: note longer than %d characters", id, i, maxExceptionNote)
			}
		}
	}
	return nil
}

// RuleException is one exception of a rule: When is CEL over the request,
// as a rule's when; Note says why, for the trace.
type RuleException struct {
	When string `yaml:"when" json:"when"`
	Note string `yaml:"note,omitempty" json:"note,omitempty"`
}

const maxExceptionNote = 200

// exceptions compiles rule_exceptions for rules: an exception that reads
// the response, of a rule that is done before there is one, is an error
// and left out; one of a rule that is not there is a warning.
func (c *Config) exceptions(rules []engine.Rule, more []state.RuleException, d *Diagnostics) map[string][]engine.Exception {
	if len(c.RuleExceptions) == 0 && len(more) == 0 {
		return nil
	}
	phase := map[string]engine.Phase{}
	for _, r := range rules {
		phase[r.Meta().ID] = r.Meta().Phase
	}
	out := map[string][]engine.Exception{}
	seen := map[string]bool{} // rule and condition: tempeh.yaml's first
	add := func(id, where string, e engine.Exception) {
		p, ok := phase[id]
		if !ok {
			d.PolicyWarnings = append(d.PolicyWarnings, fmt.Sprintf("%s: no rule has this id", where))
			return
		}
		e.When, e.Note = strings.TrimSpace(e.When), strings.TrimSpace(e.Note)
		key := state.ExceptionKey(id, e.When)
		if seen[key] {
			return
		}
		seen[key] = true
		cond, resp, err := policy.CompileException(e.When)
		if err == nil && resp && p != engine.PhaseResponse {
			err = errors.New("reads resp, but the rule is done before the response")
		}
		if err != nil {
			d.PolicyErrors = append(d.PolicyErrors, fmt.Errorf("%s: %w", where, err))
			return
		}
		e.Cond = cond
		out[id] = append(out[id], e)
	}
	for _, id := range slices.Sorted(maps.Keys(c.RuleExceptions)) {
		for i, e := range c.RuleExceptions[id] {
			add(id, fmt.Sprintf("rule_exceptions.%s[%d]", id, i), engine.Exception{When: e.When, Note: e.Note, From: engine.FromConfig})
		}
	}
	// Those made on the dashboard where tempeh.yaml is not written.
	for _, e := range more {
		add(e.Rule, "the exception of "+e.Rule+" made on the dashboard", engine.Exception{When: e.When, Note: e.Note, From: engine.FromDashboard, By: e.By, Added: e.Added})
	}
	// The new version of a subscribed rule watches with the exceptions it
	// would have once taken.
	for id, p := range phase {
		if base := rulesource.BaseID(id); base != id && p == phase[base] && len(out[base]) > 0 {
			out[id] = out[base]
		}
	}
	return out
}

// DefaultDocsURL is where the dashboard's docs link goes without the
// documentation served by tempeh, and DefaultDocsDir where the image puts
// that documentation.
const (
	DefaultDocsURL = "https://github.com/0x3e4/tempeh#readme"
	DefaultDocsDir = "/usr/share/tempeh/docs"
)

// BackupConfig is where snapshots of the configuration are kept, and how
// many of the automatic ones.
type BackupConfig struct {
	// Dir holds the snapshots; default <data>/backups, next to the bans.
	Dir string `yaml:"dir"`
	// Daily makes a snapshot once a day when the setup changed since the
	// newest one (default true).
	Daily bool `yaml:"daily"`
	// Keep is how many of each automatic kind are kept: the daily ones and
	// those made before a restore (default 14). Those made by hand stay
	// until removed.
	Keep int `yaml:"keep"`
}

// BackupDir is where snapshots are kept: backup.dir, or backups next to
// the bans; "" for none.
func (c *Config) BackupDir() string {
	if c.Backup.Dir != "" || c.State.BansFile == "" {
		return c.Backup.Dir
	}
	return filepath.Join(filepath.Dir(c.State.BansFile), "backups")
}
