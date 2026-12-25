package edge

import (
	"bytes"
	"cmp"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net"
	"net/http"
	"net/netip"
	"net/textproto"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/0x3e4/tempeh/internal/agentsearch"
	"github.com/0x3e4/tempeh/internal/body"
	"github.com/0x3e4/tempeh/internal/cache"
	"github.com/0x3e4/tempeh/internal/campaign"
	"github.com/0x3e4/tempeh/internal/cdnlist"
	"github.com/0x3e4/tempeh/internal/certs"
	"github.com/0x3e4/tempeh/internal/classify"
	"github.com/0x3e4/tempeh/internal/cluster"
	"github.com/0x3e4/tempeh/internal/config"
	"github.com/0x3e4/tempeh/internal/cost"
	"github.com/0x3e4/tempeh/internal/engine"
	"github.com/0x3e4/tempeh/internal/events"
	"github.com/0x3e4/tempeh/internal/feed"
	"github.com/0x3e4/tempeh/internal/fingerprint"
	"github.com/0x3e4/tempeh/internal/geo"
	"github.com/0x3e4/tempeh/internal/labyrinth"
	"github.com/0x3e4/tempeh/internal/learn"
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
	"github.com/0x3e4/tempeh/internal/privacy"
	"github.com/0x3e4/tempeh/internal/privacypass"
	"github.com/0x3e4/tempeh/internal/report"
	"github.com/0x3e4/tempeh/internal/robots"
	"github.com/0x3e4/tempeh/internal/rollout"
	"github.com/0x3e4/tempeh/internal/room"
	"github.com/0x3e4/tempeh/internal/rulesource"
	"github.com/0x3e4/tempeh/internal/sitestyle"
	"github.com/0x3e4/tempeh/internal/state"
	"github.com/0x3e4/tempeh/internal/stats"
	"github.com/0x3e4/tempeh/internal/swarm"
	"github.com/0x3e4/tempeh/internal/verify"
)

// Counters are exported through the admin API and /metrics.
type Counters struct {
	Requests     atomic.Uint64
	Allowed      atomic.Uint64
	Blocked      atomic.Uint64
	Tarpitted    atomic.Uint64
	Challenged   atomic.Uint64 // challenge pages (or 403s) served
	BannedHits   atomic.Uint64
	ShadowBlocks atomic.Uint64 // requests shadow rules would have blocked
	EngineErrors atomic.Uint64
	UpstreamErrs atomic.Uint64
	Limited      atomic.Uint64 // requests rejected by the per-client concurrency cap
	// UntrustedForwarded counts requests carrying forwarding headers from
	// peers outside trusted_proxies (a misconfiguration hint).
	UntrustedForwarded  atomic.Uint64
	ChallengesSolved    atomic.Uint64
	ChallengesFailed    atomic.Uint64 // answers that were not ours or wrong; expired ones are not counted
	ChallengesAutomated atomic.Uint64 // answers refused because the browser checks found automation (also failed)
	ChallengesHarder    atomic.Uint64 // answers the browser checks asked for a harder proof of work
	Labyrinth           atomic.Uint64 // pages of the labyrinth served
	// TokensRedeemed counts Privacy Pass tokens that cleared a client in
	// place of a challenge; TokensRefused those that did not verify.
	TokensRedeemed atomic.Uint64
	TokensRefused  atomic.Uint64
	// OnionRefused counts connections to listen.onion closed for want of
	// a PROXY header naming a Tor circuit.
	OnionRefused atomic.Uint64
	// OffenderBansSkipped counts repeat offenders left unbanned because
	// state.offender_bans.max_active or per_minute was reached.
	OffenderBansSkipped atomic.Uint64
	// RouteMisses counts requests no route of their host took (404);
	// RouteErrors the routes' when that failed to evaluate.
	RouteMisses atomic.Uint64
	RouteErrors atomic.Uint64
}

// Server is the inline proxy.
type Server struct {
	draining atomic.Bool // stopping: answering, but no longer keeping connections
	// altSvc is the Alt-Svc header of HTTPS answers with listen.http3 (a
	// string; empty: none).
	altSvc  atomic.Value
	cfg     *config.Config
	Engine  *engine.Engine
	Tracker *state.Tracker
	Bans    *state.Bans
	Events  *events.Log
	Stats   *stats.Aggregator // optional
	// Learn learns what each host's traffic looks like, from every
	// worker's decisions (optional).
	Learn *learn.Learner
	// Rollout keeps what each rule in shadow would have done enforced, from
	// every worker's decisions (optional).
	Rollout *rollout.Ledger
	// Attacks gathers what was refused, and what got through, into attacks,
	// from every worker's decisions (optional).
	Attacks *campaign.Tracker
	// Blocklist receives clients escalated to the kernel (optional).
	Blocklist *state.Blocklist
	maze      *labyrinth.Maze // writes the labyrinth's pages
	// Privacy turns client addresses into pseudonyms in what tempeh keeps,
	// ships and shows (privacy.addresses: pseudonymize; nil keeps them).
	Privacy *privacy.Pseudonyms
	// Offenders remembers the clients banned for their reputation, so the
	// next ban lasts longer (state.offender_bans; optional).
	Offenders *state.Offenders
	// Notifier sends alerts (optional; nil disables).
	Notifier *notify.Notifier
	// Geo looks up client.country when no trusted header set it (optional).
	Geo *geo.DB
	// Swarms counts requests by fingerprint and host (nil: swarms.enabled
	// is off).
	Swarms *swarm.Tracker
	// Nets counts the networks clients are in (swarms.network_prefix, and
	// network_prefix_v4 for IPv4 clients in hosting networks):
	// each network, and each look-alike group in it, as a swarm of its own
	// across all hosts (nil: swarms.enabled is off).
	Nets *swarm.Tracker
	// Bypass suspends enforcement for a while (nil: never).
	Bypass *state.Bypasses
	// Hosts are the names added at runtime, served next to hosts.
	Hosts *state.Hosts
	// Routes are the routes added at runtime, next to those in tempeh.yaml.
	Routes *state.Routes
	// Servers are the upstream addresses drained or in maintenance.
	Servers *state.Servers
	// Bots say what happens to the bots of a category (the bots page).
	Bots *state.Bots
	// routeControl sees every connection of a route added at runtime
	// (routeDialControl).
	routeControl func(network, address string, c syscall.RawConn) error
	// Shares are the links that show one decision to someone without the
	// dashboard (nil: share.enabled is off).
	Shares *state.Shares
	// RuleHub shares the rules with other tempehs (rule_hub); nil: none.
	RuleHub RuleHub
	// Networks finds a client's network (nil: geoip.asn_database is off).
	Networks *geo.DB
	// Feeds are the address lists rules can ask about (nil: none).
	Feeds *feed.Set
	// Lookups are the services' lookups (integrations: GreyNoise, AbuseIPDB
	// and others): what they said of the clients they looked up, and the
	// suspicious ones looked up in the background (nil: none).
	Lookups *lookup.Set
	// Reporter tells AbuseIPDB of enforced blocks for an attack (reports), nil
	// for none.
	Reporter *report.Reporter
	// NEL keeps the network error reports browsers send (nel); nil: none
	// are asked for or taken.
	NEL *nel.Store
	// PageScripts keeps what the sites' pages load, as browsers report it
	// (page_scripts); nil: none are asked for or taken.
	PageScripts *pagescripts.Store
	// Room is the waiting room of the hosts that have one open (nil: none).
	Room *room.Room
	// Load measures how each host's upstream copes, for the waiting room
	// to open by itself (waiting_room.auto); nil: not measured.
	Load *room.Load
	// Known learns the accounts' good logins and says what is unusual
	// about a login's place (login.unusual; nil: off).
	Known *login.Known
	// Logins counts what happens at login endpoints (nil: none).
	Logins *login.Tracker
	// Costs learns what routes cost the upstream (nil: costs.learn is
	// off).
	Costs *cost.Learner
	// Certs serves the certificates for listen.https (nil without it).
	Certs *certs.Store
	// Identity verifies bots and agents (with verify_crawlers); run.go
	// keeps its address lists and keys current.
	Identity *verify.Identity
	// CDN are the ranges fetched while tempeh runs for the named proxies whose
	// proof is required (proxy_lists); nil-safe.
	CDN      *cdnlist.Lists
	Counters Counters
	metrics  metrics

	upstream  *upstream
	routing   atomic.Pointer[routeTable] // hosts with an upstream of their own
	pq        pqHosts                    // tls.require_post_quantum
	routingMu sync.Mutex
	limits    atomic.Pointer[hotLimits]
	tarpit    chan struct{}
	inflight  *inflight
	signal    atomic.Bool // anomalies.signal: rules read anomaly.*
	verifier  classify.Verifier
	// operators counts requests per verified operator and host.
	operators *state.Rates
	// mcpRates counts messages per MCP session (or client).
	mcpRates *state.Rates
	// shareRates counts the shared-link pages each client opens.
	shareRates *state.Rates
	// hubRates counts the looks at the hub's rules, by node and by client.
	hubRates *state.Rates
	// mcpBuffered is how many bytes MCP messages being read may take
	// (reserved at their Content-Length, else max_body), against
	// mcpBufferBudget; mcpHeld is the same per client, against mcpClientShare.
	mcpBuffered atomic.Int64
	mcpHeld     held
	// mcpSessions are the session ids MCP servers started.
	mcpSessions *sessions
	// robots holds each host's robots.txt (nil: robots.enabled is off).
	robots *robots.Cache
	// robotsAnswers keeps the robots.txt tempeh answers for a host of
	// robots.hosts a short while.
	robotsAnswers robotsAnswers
	// Tokens are the Privacy Pass issuers whose tokens clear a client in
	// place of a challenge (nil: challenge.private_tokens has none).
	Tokens      *privacypass.Issuers
	tokenNonces *nonces
	// APIs keeps the OpenAPI documents of openapi.apis.
	APIs *openapi.Set
	// Sites keeps the look read off each host's own pages, for
	// pages.from_site (nil: none read).
	Sites *sitestyle.Store
	// AgentSearch answers agents' searches of the hosts that offer them
	// (agent_search.hosts) from its index (nil: none).
	AgentSearch *agentsearch.Service
	// cache keeps the answers of cache.hosts (one store, every upstream's).
	cache *cache.Store
	// CachePurges are the purges every worker applies to its cache
	// (ApplyPurges); purged the ones this worker did.
	CachePurges *state.CachePurges
	purgeMu     sync.Mutex
	purged      map[string]bool
	// apiBuffered is how many bytes bodies read whole for their API's
	// schema may take, against apiBufferBudget.
	apiBuffered atomic.Int64

	// challengeKey signs challenges and clearances (SetChallengeKey).
	challengeKey atomic.Pointer[[]byte]
	// cluster shares the counters with workers on other hosts (ShareVia).
	cluster *cluster.Cluster

	proofs       map[string]*proofStat // proxy_proof's proxies, by name
	proofsSeen   *state.ProofsSeen     // the proofs a worker has seen, kept (KeepProofs)
	warnedPeers  sync.Map              // peers already reported by noteUntrustedForwarding
	warned       atomic.Int64
	warnedOwn    atomic.Int64   // noteOwnForwarding's warnings
	onionWarned  atomic.Int64   // when onionRefused last logged (Unix seconds)
	banBudget    offenderBudget // the repeat offenders' bans made this minute
	canaryBudget offenderBudget // the agent canary's bans made this minute
	log          *slog.Logger
}

// New builds a server. The engine, tracker, bans and event log are shared
// with the admin API.
func New(cfg *config.Config, eng *engine.Engine, tr *state.Tracker, bans *state.Bans, ev *events.Log, log *slog.Logger) (*Server, error) {
	var err error
	s := &Server{cfg: cfg, Engine: eng, Tracker: tr, Bans: bans, Events: ev, log: log,
		tarpit: make(chan struct{}, max(cfg.Tarpit.MaxConcurrent, 1)), inflight: newInflight(cfg.Limits.MaxInflightPerClient)}
	s.proofs = make(map[string]*proofStat, len(cfg.ProxyProof))
	for name := range cfg.ProxyProof {
		s.proofs[name] = &proofStat{}
	}
	for _, name := range cfg.NamedProxies() {
		if _, ok := cfg.Proof(name); !ok {
			log.Warn("a named proxy of trusted_proxies has no proxy_proof: every customer of it can name any client to tempeh; see proxy_proof", "proxy", name)
		}
	}
	cdns := config.BuiltInRanges()
	s.CDN = cdnlist.New(cfg.ProxyLists.Cache, cfg.RefreshedProxies(), cdns)
	if cfg.VerifyCrawlers {
		s.Identity = &verify.Identity{
			DNS:        verify.New(50_000),
			Ranges:     verify.NewRanges(cfg.Bots.Ranges.Sources, cfg.Bots.Ranges.Cache),
			Signatures: verify.NewSignatures(cfg.Agents(), cfg.Bots.WebBotAuth.MaxAge, log),
		}
		s.Identity.Signatures.Serves = s.servesName
		s.Identity.Relay = func(a netip.Addr) bool { // a proxy of trusted_proxies, or a CDN missing in it
			if s.trustedAddr(a) {
				return true
			}
			for _, ranges := range cdns {
				if slices.ContainsFunc(ranges, func(p netip.Prefix) bool { return p.Contains(a) }) {
					return true
				}
			}
			return false
		}
		s.verifier = s.Identity
	}
	s.Hosts, _ = state.NewHosts("") // in memory, until run gives it a file
	s.Routes, _ = state.NewRoutes("")
	s.Bypass, _ = state.NewBypasses("")
	s.Servers, _ = state.NewServers("")
	s.CachePurges, _ = state.NewCachePurges("")
	s.routeControl = routeDialControl(ownPorts(cfg), func() config.Allow {
		if l := s.limits.Load(); l != nil {
			return l.upstreamAllow
		}
		return config.Allow{}
	})
	s.Bots, _ = state.NewBots("")
	ps, _ := state.NewProofsSeen("")
	s.KeepProofs(ps)
	s.operators = state.NewRates(10_000)
	s.mcpRates = state.NewRates(100_000)
	s.shareRates = state.NewRates(10_000)
	s.hubRates = state.NewRates(10_000)
	s.mcpSessions = newSessions(100_000)
	if cfg.Costs.Learn {
		s.Costs = cost.NewLearner(1000, cfg.Costs.MaxRoutes)
	}
	if cfg.Swarms.Enabled {
		s.Swarms = swarm.NewTracker(cfg.Swarms.MaxTracked, cfg.State.PenaltyHalfLife)
		if cfg.Swarms.NetworkPrefix > 0 {
			// Two entries per network: all of it, and its look-alikes.
			s.Nets = swarm.NewTracker(2*cfg.Swarms.MaxNetworks, cfg.State.PenaltyHalfLife)
		}
	}
	s.APIs = openapi.NewSet(s.fetchDocument, log)
	s.APIs.Mount = s.mountOf
	s.APIs.SameRoute = s.sameRoute
	s.cache = newCache(cfg)
	s.SetLimits(cfg)
	if cfg.Listen.HTTPS != "" {
		if s.Certs, err = s.certificates(); err != nil {
			return nil, err
		}
	}
	s.pq.set(cfg.TLS.RequirePostQuantum)
	key := make([]byte, 32)
	_, _ = rand.Read(key)
	s.SetChallengeKey(key)
	corpus := ""
	if p := cfg.Labyrinth.Corpus; p != "" {
		b, err := os.ReadFile(p)
		if err != nil {
			return nil, fmt.Errorf("labyrinth.corpus: %w", err)
		}
		corpus = string(b)
	}
	if s.maze, err = labyrinth.New(corpus); err != nil {
		return nil, err
	}

	if s.upstream, err = s.newUpstream(cfg.Upstream, cfg.UpstreamHealth, "", cfg.UpstreamSNIFromHost, cfg.UpstreamTLSVerify, cfg.UpstreamPostQuantum == config.PostQuantumRequire, false, cfg.UpstreamTimeout); err != nil {
		return nil, err
	}
	s.upstream.setBalance(cfg.UpstreamBalance, "tempeh_srv")
	// Checked now, so a bad one stops the start.
	for name, b := range cfg.Backends {
		if _, err = s.newUpstream(b.Upstream, b.Health, b.Host, b.SNIFromHost, b.TLSVerify, b.PostQuantum == config.PostQuantumRequire, false, b.Timeout); err != nil {
			return nil, fmt.Errorf("backends: %s: %w", name, err)
		}
	}
	for host, list := range cfg.Routes {
		for _, r := range list {
			if r.Backend != "" {
				continue
			}
			if _, err = s.newUpstream(r.Upstream, r.Health, r.Host, r.SNIFromHost, r.TLSVerify, r.PostQuantum == config.PostQuantumRequire, false, r.Timeout); err != nil {
				return nil, fmt.Errorf("routes: %s: %w", host, err)
			}
		}
	}
	if cfg.Robots.Enabled {
		s.robots = robots.NewCache(cfg.Robots.TTL, cfg.Robots.MaxHosts, s.robotsFile)
	}
	if pt := cfg.Challenge.PrivateTokens; len(pt.Issuers) > 0 {
		s.Tokens = privacypass.NewIssuers(pt.Issuers, time.Hour, log)
		s.tokenNonces = newNonces(2*pt.MaxAge, 100_000)
	}
	return s, nil
}

// upstreamError answers for an upstream that failed.
func (s *Server) upstreamError(w http.ResponseWriter, r *http.Request, err error) {
	rc := r.Context().Value(reqKey{}).(*reqCtx)
	// The page tempeh answers with goes at the client's pace: the request
	// leaves the host's load before it, as failed or not as decided below.
	w = flightEnd{ResponseWriter: w, rc: rc}
	switch {
	case rc.withheld != "" || rc.notSwitched:
		s.errorPage(w, r, rc.req, http.StatusBadGateway)
		return
	case rc.enforceBody && rc.body.Err() != nil:
		rc.bodyDenied = true
		rc.clientEnded = true
		s.deny(w, r, rc.req) // the body was cut off: the upstream never saw the rest
		return
	case lateRefused(rc):
		rc.bodyDenied = true
		rc.clientEnded = true
		s.deny(w, r, rc.req) // refused on its first message (grpcCheck), which the upstream never got
		return
	}
	s.Counters.UpstreamErrs.Add(1)
	if errors.Is(err, context.Canceled) {
		rc.clientEnded = true
		w.WriteHeader(http.StatusBadGateway) // the client is gone
		return
	}
	// The client's doing, not the upstream's: its body broke off, or came
	// too slowly. As the pool does, this counts against no upstream, nor
	// opens the waiting room (waiting_room.auto).
	if r.Context().Err() != nil || rc.bodyFailed.Load() || errors.As(err, new(errVisitorSlow)) {
		rc.clientEnded = true
		s.errorPage(w, r, rc.req, http.StatusBadGateway)
		return
	}
	// Nor a gRPC call the upstream did not take (one that speaks no
	// HTTP/2): its event says why.
	if grpcNotTheUpstreams(rc, err) {
		rc.upFailed = upstreamFailure(err)
		s.log.Debug("gRPC call failed at the upstream", "err", err)
		s.errorPage(w, r, rc.req, http.StatusBadGateway)
		return
	}
	rc.upstreamBad = true // no answer, not for the client's going: the upstream's
	rc.upFailed = upstreamFailure(err)
	if errors.Is(err, errNoServer) {
		w.Header().Set("Retry-After", "30")
		s.errorPage(w, r, rc.req, http.StatusServiceUnavailable)
		return
	}
	s.log.Warn("upstream error", "err", err)
	status := http.StatusBadGateway
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		status = http.StatusGatewayTimeout
	}
	s.errorPage(w, r, rc.req, status)
}

// maxMethodLen bounds the request method (the longest registered HTTP
// method, UPDATEREDIRECTREF, has 17 characters).
const maxMethodLen = 32

type reqKey struct{}

// reqCtx travels with the request through the reverse proxy.
type reqCtx struct {
	req         *engine.Request
	aborted     bool // the client went away while the response was copied
	decision    engine.Decision
	trustedPeer bool
	// vouched: the peer's word on the client holds; not where a named
	// proxy's proof (proxy_proof) was required and not there.
	vouched bool
	// named: the named proxy it came through (cloudflare), "" for none
	named string
	// ownPeer: the peer is a proxy of your own (trusted_proxies by address)
	ownPeer      bool
	body         *body.Inspector // nil without a body
	enforceBody  bool
	bodyFailed   atomic.Bool // the streamed body ended on the client's side (inspected)
	cross        bool        // a browser's request another site's page made (crossSite)
	bypassed     bool        // enforcement is suspended for this host
	misdirected  bool        // a host tempeh does not serve (hosts)
	classicalPQ  bool        // a host of tls.require_post_quantum over a classical connection (also misdirected)
	relay        bool        // of those, one asked to pass on to it, as of a proxy (relayed)
	canary       bool        // the agent canary's URL, asked for (canary.go)
	canaryHeld   bool        // and that is held against the client (canaryHeld)
	originLocked bool        // a host of origin_lock, reached round its proxy
	loginFull    bool        // turned away: the login endpoint had no place
	loginAnswer  bool        // the upstream answered the login: loginFailed says how
	loginFailed  bool
	attack       bool            // everyone on this host has to pass a challenge
	wait         bool            // the host's waiting room is open (state.ModeWait)
	inRoom       bool            // the request waits its turn in roomKey's room, if full
	roomKey      string          // the room it is in: its host's, or one of waiting_room.rooms (room.KeyOf)
	room         *room.Verdict   // the waiting room said to wait: answerRoom answers
	roomJSON     bool            // and it waits as a client asking JSON (waiting_room.json)
	upstreamBad  bool            // the upstream failed it: no answer, or 502, 503, 504 (room.Load)
	cleared      bool            // solved a challenge earlier (clearance cookie)
	visits       []entry         // what its visitor cookie holds
	privateToken bool            // cleared by a Privacy Pass token in place of a challenge
	login        *login.Endpoint // the login endpoint this request is for
	sessionPath  bool            // its answer starts a session (login.sessions.paths)
	setCookies   []string        // the upstream's Set-Cookie, for a login, a session path or a session
	bodyNoted    bool            // a body violation is in the decision
	bodyDenied   bool            // the client got 403 for it (not an early upstream answer)
	withheld     string          // the session cookie that got the response withheld
	notSwitched  bool            // it asked for a WebSocket and the upstream answered with content, withheld
	raw          []byte          // the whole body, when it was buffered completely
	mcp          *mcp.Endpoint
	mcpExact     bool             // the path names the endpoint as written: no challenge, no attack mode
	mcpRefused   *mcp.Violation   // answered with the violation's status
	mcpReserved  int64            // bytes of mcpBufferBudget this message holds
	mcpKey       string           // the client it holds them for (clientKey)
	api          *openapi.Bound   // the OpenAPI document that covers the request
	apiReserved  int64            // bytes of apiBufferBudget its body holds
	apiIn        *openapi.Request // what was checked, kept to learn from
	apiResult    *openapi.Result
	auth         bool // asked about by a reverse proxy (auth.enabled): answered, never forwarded
	grpc         bool // a gRPC call to a host of network.grpc (grpc.go)
	// lateReq is a gRPC call as the rules judged it, which they judge
	// again with its first message (grpcCheck); late is what they said
	// then, if it refuses the call or would have in shadow.
	lateReq   *engine.Request
	late      atomic.Pointer[engine.Decision]
	lateNoted bool // late is in the decision (noteLate)
	// flight is the request in the host's load (room.Load), over once the
	// response headers came: what follows goes at the client's pace (a
	// slow reader, a stream), not the upstream's.
	flight *room.Flight
	// visitor is the request's body as the upstream takes it, which knows
	// how long tempeh waited for the visitor to send it (pacedBody).
	visitor *pacedBody
	// paced: the visitor had a part in how long the answer took
	// (measureAnswer); wall is that time, the wait on it included.
	paced bool
	wall  time.Duration
	early bool // the answer began while the visitor's body was still awaited
	// clientEnded: the request ended on the client's side (it went, its
	// body broke off or was refused): no answer of the upstream's.
	clientEnded bool
	fixedCost   bool // req.Cost comes from costs.routes
	// route is where the request goes: chosen before the rules, so they
	// see req.backend.
	route routeChoice
	// sticky is the address its sticky cookie names (balance.sticky: cookie).
	sticky string
	// upstreamStart is when the request went upstream; ttfb how long the
	// upstream took to send the response headers.
	upstreamStart time.Time
	ttfb          time.Duration
	// upOpened: the answer came on a connection opened for it, which took
	// upConnect to look up and connect and upTLS for its handshake (send).
	// upFailed says why the upstream gave no answer (upstreamFailure);
	// upStatus is the status it answered with, where the client may get
	// tempeh's own (a response withheld).
	upOpened         bool
	upConnect, upTLS time.Duration
	upFailed         string
	upStatus         int
	// markdown is set for a request an agent asks Markdown for, on a host
	// that serves it (markdown.hosts); what was done with its answer goes
	// into it.
	markdown *markdownAsk
	// cache is set for a request the cache may answer (cache.hosts); what it
	// did goes into it.
	cache *cache.Ask
	// stickCookie is the sticky cookie to send (balance.sticky: cookie), set
	// when the request went to an address: added once the cache is past,
	// so the upstream's answer can be kept.
	stickCookie string
}

// ServeHTTP is called by net/http for every request, each on its own
// goroutine.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	if d := s.cfg.Limits.SendTimeout; d > 0 {
		sd := newSendDeadline(w, d)
		defer sd.finish()
		w = sd
	}
	auth := s.cfg.Auth.Enabled && (r.URL.Path == AuthPath || r.URL.Path == PagePath)
	if auth {
		if r = s.askedByProxy(w, r); r == nil {
			return
		}
	} else if v, _ := s.altSvc.Load().(string); v != "" && r.TLS != nil && r.ProtoMajor < 3 {
		w.Header().Set("Alt-Svc", v) // the same site over HTTP/3; upstreams' own are dropped
	}
	s.Counters.Requests.Add(1)
	if len(r.Method) > maxMethodLen {
		// Real methods are short words; a huge token only costs memory.
		w.Header().Set("Connection", "close")
		http.Error(w, "invalid method", http.StatusBadRequest)
		return
	}
	// A shared link of a host that requires post-quantum TLS, asked over a
	// classical connection, goes on to the 421 below like any request.
	if s.Shares != nil && !auth && strings.HasPrefix(r.URL.Path, SharePath) && !(s.pq.required(stats.Host(r.Host)) && classicalTLS(r)) {
		s.serveShare(w, r)
		return
	}

	if (r.URL.Path == rulesource.HubPath || r.URL.Path == rulesource.InboxPath) && s.RuleHub != nil && !auth && s.forRuleHub(r) && !(s.pq.required(stats.Host(r.Host)) && classicalTLS(r)) {
		s.serveRuleHub(w, r)
		return
	}

	peer := peerAddr(r.RemoteAddr)
	v := s.via(r, peer)
	s.noteProof(v)
	s.dropProof(r)
	rc := &reqCtx{trustedPeer: v.trustedPeer, vouched: v.trustedPeer && !v.unproven, named: v.named, ownPeer: v.ownPeer, auth: auth}
	defer func() { s.releaseMCP(rc, rc.mcpReserved) }() // the message is held until the request is done
	defer func() { s.apiBuffered.Add(-rc.apiReserved) }()
	req := s.buildRequest(r, peer, v)
	if auth && !v.unproven {
		req.Proxy = s.hopProxy(r)
	}
	rc.req = req
	if !auth { // a proxy's question is never forwarded: it has no route
		rc.route = s.chooseRoute(req, false)
		req.Backend = rc.route.backendName()
		rc.grpc = s.grpcCall(r)
		// The time for the request to arrive, body included: the route's
		// own (an upload) in place of limits.read_timeout. HTTP/1.1 and
		// HTTP/2 hold limits.read_timeout themselves (http.Server); an
		// HTTP/3 stream has no deadline unless it is set here.
		d := rc.route.readTimeout()
		if d > 0 || r.ProtoMajor == 3 && s.cfg.Limits.ReadTimeout > 0 {
			_ = http.NewResponseController(w).SetReadDeadline(start.Add(cmp.Or(d, s.cfg.Limits.ReadTimeout)))
		}
	}
	client, _ := netip.ParseAddr(req.ClientIP)
	limited := !s.inflight.acquire(client)
	if !limited {
		defer s.inflight.release(client)
	}
	rc.login = s.Logins.Match(stats.Host(req.Host), req.Method, engine.NormalizePath(req.Path))
	rc.sessionPath = s.Logins.MatchSessionPath(stats.Host(req.Host), req.Method, engine.NormalizePath(req.Path))

	s.priceRequest(req, rc)
	// Classified before it is counted: a browser's request another site's
	// page made counts apart (crossSite), so such a page cannot run up
	// the counts its visitor's own requests are judged by.
	classify.Apply(req, s.verifier)
	rc.cross = crossSite(req)
	if s.Learn != nil && s.signal.Load() {
		s.anomalySignal(req)
	}
	st := s.Tracker.ObserveRequestSite(client, req.Path, req.Cost, rc.cross)
	req.Client.Rate1m, req.Client.Errors1m, req.Client.NotFound1m = st.Rate1m, st.Errors1m, st.NotFound1m
	req.Client.DistinctPaths1m, req.Client.Cost1m, req.Client.Penalty = st.DistinctPaths1m, st.Cost1m, st.Penalty
	req.Client.EarlyRetries1m = st.EarlyRetries1m
	req.Client.Returning, rc.visits = s.returning(r, req, time.Now())
	rc.cleared = s.cleared(r, req)
	if !rc.cleared && !auth && s.redeemToken(r, req, time.Now()) {
		rc.cleared, rc.privateToken = true, true
	}
	req.Client.BotScore = classify.Score(req, rc.cleared)
	if c := &req.Client; c.BotVerified && c.Operator != "" {
		c.OperatorRate1m = s.operators.Add(c.Operator + "\x00" + strings.ToLower(req.Host))
	}
	s.observeSwarm(req, client, rc.cleared)
	s.observeNet(req, client, rc.cleared)
	if !auth { // MCP checks need the body, which a proxy's question lacks
		s.matchMCP(r, rc)
	}
	// Only for a site served here: a Host refused as misdirected must not
	// fetch an API's document or robots.txt from the upstream, nor take a
	// served host's place in their caches.
	if h := stats.Host(req.Host); h != "" && s.Serves(h) {
		s.matchAPI(r, rc)
		s.checkRobots(req)
	}

	bypass, bypassed := s.Bypass.Active(stats.Host(req.Host))
	roomsOn := s.roomsOn() // off: pickRoom puts no one in a room, a wait bypass left open included
	if !roomsOn && bypassed && bypass.Mode == state.ModeWait {
		// A room left open for this host holds no one: it does not stand
		// in for an attack mode on *.domain or every host. Never for a
		// wider bypass: the host stays enforced as it was.
		if wider, ok := s.Bypass.ActiveSkipping(stats.Host(req.Host), state.ModeWait); ok && wider.Mode == state.ModeAttack {
			bypass = wider
		}
	}
	rc.attack = bypassed && bypass.Mode == state.ModeAttack
	rc.wait = bypassed && bypass.Mode == state.ModeWait
	if roomsOn && (!bypassed || rc.attack) && s.Room != nil && s.Room.Scheduled(stats.Host(req.Host), time.Now()) {
		rc.wait = true // an event holds the room open (waiting_room.events); a bypass a person set goes over it
	}
	s.pickRoom(r, rc, !bypassed || rc.attack || rc.wait)
	bypassed = bypassed && !rc.attack && !rc.wait
	rc.bypassed = bypassed
	rec := &statusRecorder{ResponseWriter: w}
	if rc.grpc {
		rec.ResponseWriter = &grpcAnswer{ResponseWriter: w, id: req.ID}
	}
	rs := s.Engine.Rules()
	ev := events.Event{}
	received := true
	// A Host that normalizes to nothing names no site, so no per-host
	// control (bypass, attack mode, login and MCP endpoints) could apply.
	if h := stats.Host(req.Host); h == "" || !s.Serves(h) || r.Method == http.MethodConnect && r.ProtoMajor == 1 || oddTarget(r) {
		// HTTP/1 has no CONNECT for a site's own use (a WebSocket upgrades):
		// one is a relay whatever host it names, hosts set or not. Nor has a
		// site a request target other than a path or an absolute URI.
		rc.misdirected = true
		rc.decision = engine.Decision{Action: engine.ActionBlock, ShadowAction: engine.ActionBlock,
			Reason: ReasonMisdirected}
		if relayed(r) {
			rc.relay = true
			rc.decision.Reason = ReasonRelay
			rc.decision.Matches = []engine.Match{{Rule: "relay", Title: "asked to pass the request on to another site, as a proxy would",
				Source: "state", Mode: engine.ModeEnforce, Action: engine.ActionBlock, Phase: engine.PhaseRequest.String(), Tags: []string{"relay"}}}
		}
	} else if s.pq.required(h) && classicalTLS(r) {
		// A connection made for another name, which a browser may reuse
		// for this one (HTTP/2 and HTTP/3 coalescing): 421 has it ask
		// again on a connection of this name's own, whose handshake must
		// then be post-quantum.
		s.pq.refused.Add(1)
		rc.misdirected, rc.classicalPQ = true, true
		rc.decision = engine.Decision{Action: engine.ActionBlock, ShadowAction: engine.ActionBlock,
			Reason: ReasonClassicalTLS}
	} else if s.roundTheProxy(req) {
		rc.originLocked = true
		rc.decision = engine.Decision{Action: engine.ActionBlock, ShadowAction: engine.ActionBlock,
			Reason: ReasonOriginLock}
	} else if limited {
		s.Counters.Limited.Add(1)
		rc.decision = engine.Decision{Action: engine.ActionBlock, ShadowAction: engine.ActionBlock,
			Reason: fmt.Sprintf("more than %d concurrent requests from this client", s.cfg.Limits.MaxInflightPerClient)}
	} else if refused, own, ok := s.canaryHit(req, time.Now()); ok {
		// An AI agent acting on the notice on what tempeh refused it.
		rc.canary, rc.canaryHeld = true, canaryHeld(req, own)
		rc.decision = engine.Decision{Action: engine.ActionBlock, ShadowAction: engine.ActionBlock,
			Reason: ReasonCanary + " (the refused request " + refused + ")",
			Matches: []engine.Match{{Rule: "agent-canary", Title: "requested the URL a notice written to AI agents gave, on a refused request",
				Source: "state", Mode: engine.ModeEnforce, Action: engine.ActionBlock, Phase: engine.PhaseRequest.String(), Tags: []string{"agentic", "recon"}}}}
		switch {
		case !own:
			rc.decision.Reason += ", handed on by another client: held against no one"
		case rc.canaryHeld && !rc.bypassed: // nothing done during a bypass is held against anyone
			if id := s.canaryBan(req, refused); id != "" {
				rc.decision.Reason += ", banned: " + id
			}
		}
	} else if ban := s.banOf(rc, client); ban != nil {
		s.Counters.BannedHits.Add(1)
		ev.Ban = ban.ID
		rc.decision = engine.Decision{Action: engine.ActionBlock, ShadowAction: engine.ActionBlock,
			Reason: "ban " + ban.ID + " (" + ban.Kind + " " + s.shown(ban.Value) + ")"}
	} else if h := doubled(r.Header); h != "" {
		// The body would be read one way here and another way upstream.
		rc.decision = engine.Decision{Action: engine.ActionBlock, ShadowAction: engine.ActionBlock,
			Reason: "two " + h + " headers"}
	} else if rc.auth && overrideLeft(r, req.Method) {
		// The proxy passes the request on as it is: the app would run the
		// method a header names, which tempeh did not judge.
		rc.decision = engine.Decision{Action: engine.ActionBlock, ShadowAction: engine.ActionBlock,
			Reason: "a method override header the proxy passes on (network.method_override)"}
	} else if p := rc.route.ambiguous; p != "" {
		// The path is under a route's as sent and not as normalized, or
		// the other way round: tempeh would pick by the one and the
		// upstream read the other.
		rc.decision = engine.Decision{Action: engine.ActionBlock, ShadowAction: engine.ActionBlock,
			Reason: "path ambiguous for the route at " + p + ": under it as sent or as normalized, not both"}
	} else if l := rc.route.tooLarge; l != "" {
		// Past the cost limit of a route's condition: padding must not
		// push a request onto a route after it.
		rc.decision = engine.Decision{Action: engine.ActionBlock, ShadowAction: engine.ActionBlock,
			Reason: "request too large for the condition of route " + l}
	} else if s.refuseMCPEarly(r, rc) {
		// Refused on its headers: the body is never read.
	} else if !s.reserveMCP(r, rc) {
		// Too many MCP messages being read at once.
	} else if received = s.readBody(rec, r, rc); !received {
		rc.decision = engine.Decision{Action: engine.ActionAllow, ShadowAction: engine.ActionAllow,
			Reason: "request body not received in time"}
	} else {
		s.settleMCP(rc)
		s.parseMCP(rc)
		s.checkAPI(r, rc)
		s.noteLogin(r, rc)
		s.noteSession(r, rc)
		t0 := time.Now()
		rc.decision = s.evaluate(rs, req)
		s.metrics.evalTime.observe(time.Since(t0))
		s.noteBody(rc, 0)
		s.applyBots(rc)
		underAttack(rc)
		s.clearDecision(rc, &rc.decision)
		if rc.privateToken && rc.decision.Action != engine.ActionBlock {
			s.setClearance(rec, r, rc, time.Now()) // the token is spent: the cookie clears what follows
		}
		s.checkMCP(r, rc)
		if !auth {
			s.waitingRoom(rec, r, rc) // after every rule: what they refuse stays refused
		}
	}
	d := &rc.decision
	d.Errors = append(d.Errors, rc.route.errs...) // a route's when that failed to evaluate
	// Not waived: the concurrency cap protects tempeh itself, the origin
	// lock the CDN in front.
	if bypassed && !limited && !rc.misdirected && !rc.originLocked {
		waive(d, bypass)
	}
	s.considerLookups(rc, d, ev.Ban != "", bypassed)
	s.considerReport(rc, d, bypassed)
	intoLabyrinth(rc) // a link of the labyrinth's is no page of the upstream's
	if d.ShadowAction == engine.ActionBlock && d.Action != engine.ActionBlock {
		s.Counters.ShadowBlocks.Add(1)
	}

	if auth && (d.Action == engine.ActionBlock || d.Action == engine.ActionChallenge || d.Action == engine.ActionTarpit || d.Action == engine.ActionLabyrinth) {
		rec.Header().Set(pageTicketHeader, s.pageTicket(req, d.Action == engine.ActionChallenge, s.limits.Load().challenge.difficultyFor(d.Score)))
	}
	proxied := false
	switch {
	case !received: // readBody answered
		s.Counters.Allowed.Add(1)
	case r.URL.Path == ChallengePath && d.Action != engine.ActionBlock:
		// Never forwarded; blocked clients get no clearance either.
		s.answerChallenge(rec, r, rc)
		if d.Action == engine.ActionBlock {
			s.Counters.Blocked.Add(1)
		} else {
			s.Counters.Allowed.Add(1)
		}
	case rc.room != nil:
		// The host's waiting room is open and full: its turn has not come.
		s.answerRoom(rec, r, rc)
		s.Counters.Challenged.Add(1)
	case r.URL.Path == nel.Path && d.Action != engine.ActionBlock:
		// tempeh's own, never forwarded: a browser's network error reports.
		s.answerReports(rec, r, rc)
		s.Counters.Allowed.Add(1)
	case r.URL.Path == pagescripts.Path && d.Action != engine.ActionBlock:
		// tempeh's own, never forwarded: what a browser saw a page load.
		s.answerScripts(rec, r, rc)
		s.Counters.Allowed.Add(1)
	case d.Action == engine.ActionBlock:
		s.Counters.Blocked.Add(1)
		switch {
		case rc.canary && !auth:
			http.NotFound(rec, r) // nothing to tell it
		case rc.relay && !auth:
			http.Error(rec, "this is no proxy", http.StatusForbidden)
		case rc.classicalPQ && !auth:
			s.showPage(rec, r, req, http.StatusMisdirectedRequest, http.StatusMisdirectedRequest, "This site takes post-quantum connections only.")
		case rc.misdirected && !auth:
			s.showPage(rec, r, req, http.StatusMisdirectedRequest, http.StatusMisdirectedRequest, "This site is not served here.")
		case limited && !auth: // a proxy takes nothing but 2xx, 401 and 403 for an answer
			rec.Header().Set("Retry-After", "1")
			http.Error(rec, "too many concurrent requests", http.StatusTooManyRequests)
		case rc.mcpRefused != nil:
			s.refuseMCP(rec, req, rc)
		default:
			s.deny(rec, r, req)
		}
	case d.Action == engine.ActionLabyrinth:
		s.serveLabyrinth(rec, r, rc, auth)
	case d.Action == engine.ActionTarpit:
		s.Counters.Tarpitted.Add(1)
		if proxied = s.doTarpit(rec, r, req); proxied && auth {
			rec.Header().Del(pageTicketHeader)
			s.authAllow(rec, rc)
			proxied = false
		} else if proxied {
			if proxied = s.forwardLogin(rec, r, rc); proxied {
				proxied = !s.noteBody(rc, rec.code())
			}
		}
	case d.Action == engine.ActionChallenge:
		s.Counters.Challenged.Add(1)
		opts := s.limits.Load().challenge
		bits := opts.difficultyFor(d.Score)
		if opts.work && bits > opts.difficulty {
			d.Reason += fmt.Sprintf(" (proof of work: %d bits for score %d)", bits, d.Score)
		}
		s.challenge(rec, r, req, bits, !auth)
	case auth:
		s.authAllow(rec, rc)
		s.Counters.Allowed.Add(1)
	case r.URL.Path == agentsearch.Path && s.AgentSearch.Serves(stats.Host(req.Host)):
		// A search of the site (agent_search.hosts), once the rules let it
		// through: tempeh answers from its index, the upstream sees nothing.
		s.AgentSearch.Serve(rec, r, stats.Host(req.Host), s.searchAllows(rc))
		s.Counters.Allowed.Add(1)
	case s.servesRobots(r, stats.Host(req.Host)):
		// The host's own robots.txt (robots.hosts), once the rules let it
		// through: the upstream's file with lines added, or lines instead.
		s.answerRobots(rec, r, rc)
		s.Counters.Allowed.Add(1)
	default:
		if !s.forwardLogin(rec, r, rc) {
			s.Counters.Blocked.Add(1)
		} else if proxied = !s.noteBody(rc, rec.code()); proxied {
			s.Counters.Allowed.Add(1)
		} else {
			s.Counters.Blocked.Add(1) // cut off while the body streamed
		}
	}

	// Response phase: rules that needed the status, and reputation. Only
	// upstream statuses count towards the client's error counters.
	req.Status = rec.code()
	var penalty float64
	upstreamStatus := 0
	if proxied {
		upstreamStatus = req.Status
		ev.ResponseMatches, penalty = rs.EvaluateResponse(req, d)
		if rc.withheld != "" {
			ev.ResponseMatches = append(ev.ResponseMatches, engine.Match{Rule: "limits.session_cookies",
				Title:  "set cookie " + rc.withheld + " to something other than a session id; response withheld",
				Source: "limit", Mode: engine.ModeEnforce, Action: engine.ActionBlock, Phase: engine.PhaseResponse.String()})
			penalty += float64(rs.For(req.Host).Block)
			s.log.Warn("response withheld: a session cookie does not look like a session id (PHP2Shell memory disclosure?)",
				logship.StreamKey, logship.StreamAudit, "cookie", rc.withheld, "client", s.shown(req.ClientIP), "request_id", req.ID)
		}
		if rc.notSwitched { // no penalty: a site's own page may ask for a WebSocket that is not there
			ev.ResponseMatches = append(ev.ResponseMatches, engine.Match{Rule: "websocket-not-switched",
				Title:  "a WebSocket asked for, and the upstream answered with content; response withheld",
				Source: "limit", Mode: engine.ModeEnforce, Action: engine.ActionBlock, Phase: engine.PhaseResponse.String()})
		}
	} else if d.Action == engine.ActionBlock && ev.Ban == "" && !limited && !rc.loginFull && (!rc.misdirected || rc.relay) && !rc.originLocked && rc.mcpRefused == nil && !(rc.canary && !rc.canaryHeld) {
		// No penalty for the concurrency cap: it is usually a busy NAT, not
		// abuse. Nor for MCP refusals: one AI platform's address serves
		// many people's MCP clients. Nor for a host not served here: that
		// is a name missing from hosts as often as a scanner's guess, and
		// held against a client it would block it on the sites that are.
		// Nor for a request round the proxy of origin_lock: a range of the
		// proxy's missing from trusted_proxies would ban the proxy itself.
		// Nor for a block that only the client's reputation decided:
		// held against it again, its ordinary requests would keep it up.
		// Nor for the agent canary's URL a page made a browser load (any
		// page can hold it) or another client had handed on (canaryHeld).
		// Nor for a Googlebot refused for its address alone: a proxy missing
		// from trusted_proxies would be banned for passing on the real one.
		if th := rs.For(req.Host); !d.OnlyReputation(th) && !d.OnlyRule(engine.RuleFakeGooglebot, th) {
			penalty = s.cfg.State.BlockPenalty
		}
	}
	// A browser's request that another site's page made (an image, a
	// frame, a form, a fetch there) is refused as any other, but its
	// visitor may not know of it: such pages would otherwise get their
	// visitors, and everyone behind their address, banned. It builds
	// reputation only to below the block threshold, and no network,
	// swarm, kernel or repeat-offender penalty. A scanner that forges the
	// headers is still refused on every rule it meets.
	cross := rc.cross
	ceiling := math.Inf(1)
	if cross {
		ceiling = s.crossCeiling(rs) // taken under the tracker's lock: no burst gets past it
	}
	extra := 0
	if proxied {
		extra = s.spend(req, rc)
		ev.ResponseBytes = rec.bytes
		if rc.markdown != nil {
			ev.Markdown = rc.markdown.outcome
		}
		if rc.cache != nil {
			ev.Cache, ev.CacheReason = string(rc.cache.Outcome), rc.cache.Reason
			s.metrics.cacheOutcome(rc.cache)
		}
		if rc.markdown == nil {
			s.noteSize(req, rec.bytes) // asked for Markdown, what came says nothing of what the upstream sends
		}
		s.noteLoginResult(rc)
		s.noteSessionResult(rc)
		s.learnAPI(rc)
	} else if s.keptFromUpstream(r, rc, auth) {
		ev.Saved = true
		ev.SavedBytes = s.expectedSize(req)
	}
	if s.Swarms != nil && req.Swarm.ID != "" {
		// The swarm remembers what its clients earned: the next address it
		// takes starts clean, the swarm does not. The concurrency cap is
		// usually a busy NAT and counts for nothing.
		// So do the waiting room and everyone being challenged, which stop
		// people as they stop anyone.
		refused := !limited && !rc.loginFull && !d.ForEveryone() && (!rc.misdirected || rc.relay) && !rc.originLocked && !cross && (d.Action == engine.ActionBlock || d.Action == engine.ActionLabyrinth || d.Action == engine.ActionChallenge && r.URL.Path != ChallengePath)
		judged := penalty
		if cross {
			judged = 0
		}
		s.Swarms.Judge(stats.Host(req.Host), req.Swarm.ID, refused, judged)
		s.judgeNet(req, refused, judged) // and so does its network
	}
	if bypassed {
		penalty, extra = 0, 0 // nothing done during a bypass is held against anyone
	}
	wait := retryAfter(req.Status, rec.Header().Get("Retry-After"), time.Now())
	reputation := s.Tracker.ObserveResponseUpTo(client, upstreamStatus, penalty, extra, wait, ceiling, cross)
	if !cross {
		s.escalate(client, rc.trustedPeer, reputation, req, d)
		s.banOffender(client, reputation, req, d)
	}

	if rc.body != nil {
		rc.body.Release()
		req.Body = rc.body.Info() // the whole body now, not just what the rules saw
	}
	ev.ContentType = mediaType(rec.Header().Get("Content-Type"))
	ev.Upstream = upstreamOf(rc)
	ev.Request = req.Snapshot()
	ev.Decision = *d
	s.pseudonymize(&ev) // privacy.addresses: from here on the event names no address
	ev.DurationMS = float64(time.Since(start).Microseconds()) / 1000
	s.Events.Record(ev)

	s.metrics.decision(string(d.Action), req.Client.Category)
	s.metrics.status(req.Status)
	if s.Stats != nil {
		s.Stats.Add(Observation(&ev))
	}
	if s.Learn != nil {
		s.Learn.Add(LearnSample(&ev))
	}
	if s.Rollout != nil {
		s.Rollout.Observe(&ev, rs) // the rules that judged it, not ones reloaded since
	}
	if s.Attacks != nil {
		s.Attacks.Observe(&ev, s.knower())
	}
	if rc.aborted {
		panic(http.ErrAbortHandler) // recorded and counted: now drop the connection
	}
}

// noteLogin counts a login attempt and gives the rules what is known about
// it, before they decide and before the upstream hashes a password.
func (s *Server) noteLogin(r *http.Request, rc *reqCtx) {
	if rc.login == nil {
		return
	}
	req := rc.req
	names, ambiguous := login.Accounts(rc.raw, r.Header.Get("Content-Type"), r.Header.Get("Content-Encoding"), r.URL.RawQuery, rc.login.Account)
	accounts := make([]string, 0, len(names))
	for _, n := range names {
		accounts = append(accounts, s.Logins.Account(n))
	}
	key := s.loginKey(req.ClientIP)
	req.Login = s.Logins.AttemptAll(rc.login, key, accounts, req.Swarm.ID, time.Now())
	if s.Privacy != nil {
		req.Login.Client = key // what the other workers count it under, from the event log
	}
	req.Login.AccountAmbiguous = ambiguous
	// The endpoint names a field and it isn't there: a body too large to
	// read, a type tempeh doesn't parse, or a client hiding the account.
	req.Login.AccountMissing = rc.login.Account != "" && len(names) == 0
	// What is new about where it comes from, for one account named plainly:
	// before the upstream checks the password.
	if len(accounts) == 1 && !ambiguous {
		j := s.Known.Judge(accounts[0], PlaceOf(req), time.Now())
		req.Login.Unusual, req.Login.KnownLogins, req.Login.NewNetwork, req.Login.NewDevice = j.Unusual, j.Known, j.NewNetwork, j.NewDevice
		req.Login.TravelFrom, req.Login.TravelKM, req.Login.TravelMinutes = j.TravelFrom, j.TravelKM, j.TravelMinutes
	}
}

// PlaceOf is where a login comes from, as the accounts' good logins are
// learned (login.Known).
func PlaceOf(req *engine.Request) login.Place {
	c := &req.Client
	return login.Place{Country: c.Country, ASN: c.ASN, Hosting: c.Hosting, Tor: c.Onion || c.Country == onion.Country,
		Device: login.DeviceKey(c.UAFamily, req.TLS.JA4)}
}

// LearnLogin takes a good login of one account in (login.Known): this
// worker's as it happens, the others' from their events.
func LearnLogin(k *login.Known, req *engine.Request, at time.Time) {
	l := &req.Login
	if k == nil || !l.Good || l.Account == "" || len(l.Accounts) > 1 || l.AccountAmbiguous {
		return
	}
	k.Learn(l.Account, PlaceOf(req), at)
}

func (s *Server) noteLoginResult(rc *reqCtx) {
	req := rc.req
	if rc.login == nil || !req.Login.Attempt {
		return
	}
	// What the upstream answered, as the endpoint tells a failed login.
	// Without its answer (it failed, the client went) the login neither
	// failed nor got in: it counts as the attempt it was, never in the
	// share of failures, as a login tempeh refused itself.
	if !rc.loginAnswer {
		return
	}
	failed := rc.loginFailed
	req.Login.Answered, req.Login.Failed = true, failed
	s.Logins.Answered(&req.Login, s.loginKey(req.ClientIP), req.Swarm.ID, time.Now(), failed)
	// The upstream let it in: its place becomes the account's usual.
	if req.Login.Good = !failed && req.Status >= 200 && req.Status < 400; req.Login.Good {
		s.loginGood(req)
	}
}

// loginGood learns a good login, and tells people when it was unusual:
// once an hour per account at most.
func (s *Server) loginGood(req *engine.Request) {
	now := time.Now()
	LearnLogin(s.Known, req, now)
	l := &req.Login
	if len(l.Unusual) == 0 || s.Notifier == nil || !s.Notifier.Enabled(notify.LoginUnusual) || !s.Known.Alert(l.Account, now) {
		return
	}
	c := &req.Client
	where := c.Country
	if c.ASN != 0 {
		where += fmt.Sprintf(", AS%d %s", c.ASN, c.ASOrg)
	}
	lines := []string{
		"account " + l.Account + " (a pseudonym), after " + strconv.Itoa(l.KnownLogins) + " good logins learned",
		"unusual: " + strings.Join(l.Unusual, ", "),
		"from " + strings.TrimPrefix(where, ", ") + ", client " + s.shown(req.ClientIP),
	}
	if l.TravelKM > 0 {
		lines = append(lines, fmt.Sprintf("its last good login was from %s, at least %d km away, %d minutes before", l.TravelFrom, l.TravelKM, l.TravelMinutes))
	}
	s.Notifier.Notify(notify.Event{Kind: notify.LoginUnusual, Severity: notify.Warning,
		Title: "Unusual login at " + l.Endpoint, Lines: append(lines, "request "+req.ID)})
}

// noteLoginAnswer reads the upstream's answer to a login: whether it
// failed, by its status, its redirect or the start of its body. The body
// is read only for an endpoint that names what a failed one holds, and
// handed on whole.
func noteLoginAnswer(resp *http.Response, rc *reqCtx) {
	if rc.login == nil || !rc.req.Login.Attempt {
		return
	}
	a := login.Answer{Status: resp.StatusCode, Location: resp.Header.Get("Location"), Encoding: resp.Header.Get("Content-Encoding")}
	if rc.login.ReadsBody() && resp.Body != nil && resp.Body != http.NoBody {
		head, _ := io.ReadAll(io.LimitReader(resp.Body, login.MaxAnswerBody))
		a.Body = head
		resp.Body = struct {
			io.Reader
			io.Closer
		}{io.MultiReader(bytes.NewReader(head), resp.Body), resp.Body}
	}
	rc.loginAnswer, rc.loginFailed = true, rc.login.Failed(a)
}

// loginKey is what a client's login counts are kept under here: ClientKey,
// or with privacy.addresses: pseudonymize its pseudonym.
func (s *Server) loginKey(ip string) string { return s.Privacy.Of(ClientKey(ip)) }

// ClientKey is what a client's login counts are kept under: its address, or
// for IPv6 its /64.
func ClientKey(ip string) string {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return ip
	}
	return state.Key(a).String()
}

// considerLookups queues a suspicious client, not looked up yet, with the
// services, in the background, for its next request. Not a client of a
// host with a bypass (nothing of it should go out then), not one only
// attack mode challenged or the waiting room holds (that is everyone),
// never a trusted proxy's own address; and not where the answer would
// change nothing (settled).
func (s *Server) considerLookups(rc *reqCtx, d *engine.Decision, banned, bypassed bool) {
	if s.Lookups == nil || bypassed {
		return
	}
	req := rc.req
	ip, err := netip.ParseAddr(req.ClientIP)
	if err != nil || s.trustedAddr(ip) {
		return
	}
	acted := !d.ForEveryone() && (d.Action == engine.ActionBlock || d.Action == engine.ActionChallenge || d.Action == engine.ActionTarpit ||
		d.Action == engine.ActionLabyrinth) || d.ShadowAction == engine.ActionBlock
	var lists map[string]string // list name -> the service it comes from, read once if needed
	s.Lookups.Consider(ip, d.Score, acted, func(id string) bool {
		if lookupSettled(banned, req, d) {
			return true
		}
		if len(req.Client.Feeds) == 0 {
			return false
		}
		if lists == nil {
			lists = map[string]string{}
			for _, src := range s.Feeds.Sources() {
				if svc, _, ok := strings.Cut(src.Preset, "/"); ok {
					lists[src.Name] = svc
				} else if src.Key != "" {
					lists[src.Name] = src.Key
				}
			}
		}
		for _, f := range req.Client.Feeds {
			if lists[f] == id {
				return true // on the service's own list already
			}
		}
		return false
	})
}

// lookupSettled reports whether a service's answer about the client could
// change nothing, so no lookup is spent on it: it is banned, an enforced
// rule blocks it outright (not its score), or a bot whose identity was
// confirmed. Being on the service's own list already settles it too
// (considerLookups).
func lookupSettled(banned bool, req *engine.Request, d *engine.Decision) bool {
	if banned || req.Client.BotVerified {
		return true
	}
	if d.Action == engine.ActionBlock {
		for _, m := range d.Matches {
			if m.Action == engine.ActionBlock && m.Mode == engine.ModeEnforce && !m.Overruled {
				return true
			}
		}
	}
	return false
}

// underAttack challenges whoever would have been let through. Those a rule
// allows stay allowed, as do verified bots and MCP clients, which can't solve
// a challenge. Solving one clears a client as for any other challenge.
func underAttack(rc *reqCtx) {
	d := &rc.decision
	if !rc.attack || d.Action != engine.ActionAllow || rc.req.Client.BotVerified || rc.mcpExact {
		return
	}
	for _, m := range d.Matches {
		if m.Action == engine.ActionAllow && m.Mode == engine.ModeEnforce && !m.Overruled {
			return
		}
	}
	d.Action, d.Reason = engine.ActionChallenge, "under attack"
	d.Matches = append(d.Matches, engine.Match{Rule: engine.RuleUnderAttack, Title: "Everyone is challenged for a while", Source: "state",
		Mode: engine.ModeEnforce, Action: engine.ActionChallenge, Phase: engine.PhaseRequest.String()})
}

// applyBots does what the bots page set for the request's category, to a
// client that names a bot. An enforced allow rule that matched wins, as it
// does over attack mode; block and challenge never soften what the rules
// decided, and allow lets a verified bot past them.
func (s *Server) applyBots(rc *reqCtx) {
	s.botsTo(&rc.req.Client, &rc.decision)
}

// botsTo applies the bots page's rule for client c's category to d.
func (s *Server) botsTo(c *engine.ClientInfo, d *engine.Decision) {
	if c.Bot == "" {
		return
	}
	rule, ok := s.BotRule(c.Category)
	if !ok {
		return
	}
	var to engine.Action
	switch {
	case rule.Action == state.BotAllow && c.BotVerified, rule.Action == state.BotVerified && c.BotVerified:
		to = engine.ActionAllow
	case rule.Action == state.BotVerified, rule.Action == state.BotBlock:
		to = engine.ActionBlock
	case rule.Action == state.BotChallenge:
		to = engine.ActionChallenge
	default:
		return
	}
	if to != engine.ActionAllow {
		for _, m := range d.Matches {
			if m.Action == engine.ActionAllow && m.Mode == engine.ModeEnforce && !m.Overruled {
				return
			}
		}
	}
	title := map[engine.Action]string{engine.ActionAllow: "verified " + c.Category + " bots are allowed",
		engine.ActionBlock: c.Category + " bots are blocked", engine.ActionChallenge: c.Category + " bots are challenged"}[to]
	if rule.Action == state.BotVerified && to == engine.ActionBlock {
		title = "unverified " + c.Category + " bots are blocked"
	}
	d.Matches = append(d.Matches, engine.Match{Rule: "bots." + c.Category, Title: title, Source: "state",
		Mode: engine.ModeEnforce, Action: to, Phase: engine.PhaseRequest.String()})
	if a := botAction(d.Action, to); a != d.Action {
		d.Action, d.Reason = a, title
	}
	d.ShadowAction = botAction(d.ShadowAction, to)
}

// botAction is what an action becomes under a bot rule's: allow wins, and
// otherwise the stricter of the two.
func botAction(had, to engine.Action) engine.Action {
	if to == engine.ActionAllow || severity(to) > severity(had) {
		return to
	}
	return had
}

// severity orders actions from the mildest.
func severity(a engine.Action) int {
	switch a {
	case engine.ActionBlock:
		return 3
	case engine.ActionTarpit:
		return 2
	case engine.ActionChallenge:
		return 1
	}
	return 0
}

// banOf finds the ban on this request. During a bypass there is none.
func (s *Server) banOf(rc *reqCtx, client netip.Addr) *state.Ban {
	if rc.bypassed {
		return nil
	}
	req := rc.req
	return s.Bans.Match(state.Identity{Addr: client, JA4: req.TLS.JA4, Swarm: req.Swarm.ID, Host: stats.Host(req.Host)})
}

// waive turns a decision into what it would have been: the rules ran, and
// the record says what they wanted, as for a rule in shadow mode.
func waive(d *engine.Decision, by state.Bypass) {
	if d.Action == engine.ActionAllow {
		return
	}
	d.ShadowAction = d.Action
	d.Reason = strings.TrimSuffix("bypass: would "+string(d.Action)+", "+d.Reason, ", ")
	d.Action = engine.ActionAllow
}

// Observation is what an event contributes to the stats, for live requests
// and for events restored from the log after a restart.
// ReasonMisdirected is the reason of a request for a host tempeh does not
// serve (hosts). The stats count such hosts on a list of their own.
const ReasonMisdirected = "a host tempeh does not serve"

// ReasonClassicalTLS is the reason of a request for a host of
// tls.require_post_quantum that came over a classical TLS connection, one
// made for another name: answered 421, to be asked again on its own.
const ReasonClassicalTLS = "post-quantum TLS required"

// ReasonRelay is the reason of a request that asked tempeh to pass it on
// to a host it does not serve, as a proxy: in absolute form (GET
// http://bank.example/) or CONNECT. Agent attack frameworks try it on
// every server they find, to go out through it. Unlike a host missing
// from hosts, it is held against the client.
const ReasonRelay = "relay: asked to pass the request on to a host tempeh does not serve, as a proxy"

// ReasonOriginLock is the reason of a request for a host of origin_lock
// that came straight to tempeh, not through a trusted proxy.
const ReasonOriginLock = "origin lock: this host is reached only through its proxy, and this came straight to tempeh"

func Observation(ev *events.Event) stats.Observation {
	r, d := &ev.Request, &ev.Decision
	host, refused := stats.Host(r.Host), ""
	if d.Reason == ReasonRelay {
		host = "" // the site it wanted to reach through tempeh: neither served here nor a name missing from hosts
	}
	if d.Reason == ReasonMisdirected {
		refused, host = host, ""
		if refused == "" { // not a host name at all: show what it was
			refused = strings.ToLower(r.Host)
		}
	}
	rules := make([]string, 0, len(d.Matches)+len(ev.ResponseMatches))
	for _, m := range d.Matches {
		if m.Source != "state" && !m.Overruled {
			rules = append(rules, m.Rule)
		}
	}
	for _, m := range ev.ResponseMatches {
		if !m.Overruled {
			rules = append(rules, m.Rule)
		}
	}
	o := stats.Observation{
		Time: r.Time, Action: string(d.Action), ShadowAction: string(d.ShadowAction), Banned: ev.Ban != "",
		Category: r.Client.Category, Client: r.ClientIP, Path: engine.NormalizePath(r.Path),
		JA4: r.TLS.JA4, Country: r.Client.Country, Host: host, RefusedHost: refused, Rules: rules, Status: r.Status,
		AIClient: AIClient(&r.Client), MCPCall: MCPCall(&r.MCP), Network: NetworkName(&r.Client),
		Bot: BotName(&r.Client), BotBand: classify.ScoreBand(r.Client.BotScore),
		ResponseBytes: ev.ResponseBytes, Saved: ev.Saved, SavedBytes: ev.SavedBytes,
		CacheAsked: ev.Cache != "", Cached: cache.Outcome(ev.Cache).Served(),
		RoomState: r.Room.State, RoomWaited: r.Room.Waited,
		Login: loginOf(&r.Login), LoginFailed: r.Login.Failed, LoginAccount: r.Login.Account,
		UserAgent: userAgent(r.Header("user-agent")), Proto: r.Proto, ContentType: ev.ContentType, CacheStatus: ev.Cache,
		UpstreamMS: ev.Upstream.MS, UpstreamOpened: ev.Upstream.Opened, UpstreamConnectMS: ev.Upstream.ConnectMS,
		UpstreamTLSMS: ev.Upstream.TLSMS, UpstreamError: ev.Upstream.Error, UpstreamStatus: ev.Upstream.Status,
	}
	o.PageView, o.Visit, o.Referrer = pageView(r, d.Action == engine.ActionAllow, ev.ContentType, host)
	if o.UpstreamMS > 0 || o.UpstreamError != "" || o.Cached {
		// An endpoint: what the upstream or the cache answered. The route
		// is the one priced on arrival; an event from before had none.
		o.Method, o.Route = r.Method, r.Route
		if o.Route == "" {
			o.Route = cost.Template(o.Path)
		}
	}
	TLSKeys(&o, &r.TLS)
	return o
}

// LearnSample is what tempeh learns from a decision: its host (none for
// one tempeh does not serve), the route its path belongs to, how it went
// and what the client came with.
func LearnSample(ev *events.Event) learn.Sample {
	r, d := &ev.Request, &ev.Decision
	host := stats.Host(r.Host)
	if d.Reason == ReasonMisdirected || d.Reason == ReasonRelay {
		host = ""
	}
	network := ""
	if r.Client.ASN != 0 {
		network = "AS" + strconv.FormatUint(uint64(r.Client.ASN), 10)
	}
	return learn.Sample{
		Time: r.Time, Host: host, Route: cost.Template(engine.NormalizePath(r.Path)), Status: r.Status,
		Allowed: d.Action == engine.ActionAllow && (d.ShadowAction == "" || d.ShadowAction == engine.ActionAllow),
		Stopped: d.Action != engine.ActionAllow || ev.Ban != "",
		Banned:  ev.Ban != "", Score: max(d.Score, d.ShadowScore), Client: r.ClientIP,
		Country: r.Client.Country, Network: network, JA4: r.TLS.JA4, UAFamily: r.Client.UAFamily,
	}
}

// loginOf is the login endpoint a request tried, for the stats.
func loginOf(l *engine.LoginInfo) string {
	if !l.Attempt {
		return ""
	}
	return l.Endpoint
}

// checkRobots sets req.Robots for clients that claim to be crawlers or AI
// fetchers: they say they honour robots.txt, so the site's own file says
// what they may fetch.
func (s *Server) checkRobots(req *engine.Request) {
	c := &req.Client
	if s.robots == nil || c.Bot == "" {
		return
	}
	switch c.Category {
	case classify.AICrawler, classify.AIAssistant, classify.SearchEngine, classify.SEO:
	default:
		return
	}
	if host := stats.Host(req.Host); host != "" {
		req.Robots = s.robots.Check(s.robotsKey(host, req), c.Bot, req.URI())
	}
}

// robotsKey is what a bot's robots.txt is kept under: its host, and the
// route the bot's own GET of /robots.txt takes where the host has several
// (a route for some user agents may serve another robots.txt).
func (s *Server) robotsKey(host string, req *engine.Request) string {
	list, ok := s.routes().routesOf(host)
	if !ok || len(list) == 1 && list[0].when == nil && len(list[0].methods) == 0 {
		return host // one route takes every GET: the one a visitor's takes
	}
	probe := *req
	probe.Method, probe.Path, probe.Query = http.MethodGet, "/robots.txt", ""
	i, _, _, _ := pickRoute(list, &probe)
	return host + "\x00" + strconv.Itoa(i)
}

// robotsUpstream is where robots.txt under key (robotsKey) is fetched
// from: the route it names, or the route a visitor's GET takes, and the
// prefix that route takes off the path (strip_prefix).
func (s *Server) robotsUpstream(key string) (host string, u *upstream, strip string) {
	host, idx, routed := strings.Cut(key, "\x00")
	if routed {
		if i, err := strconv.Atoi(idx); err == nil {
			if list, ok := s.routes().routesOf(host); ok && i >= 0 && i < len(list) {
				return host, list[i].up, list[i].strip
			}
			if i < 0 {
				return host, nil, "" // no route takes it: no rules
			}
		}
	}
	c := s.routeAt(host, RobotsPath)
	if c.route != nil {
		strip = c.route.strip
	}
	return host, c.up, strip
}

// mcpCall names what a message asked of an MCP endpoint: the tool it
// called, or its first method.
// MCPCall is what the MCP calls list names a message by: its endpoint and
// method, or the tool it calls ("docs: tools/call search").
func MCPCall(m *engine.MCPInfo) string {
	switch {
	case m.Endpoint == "" || m.Kind != "message":
		return ""
	case len(m.Tools) > 0:
		return m.Endpoint + ": tools/call " + m.Tools[0]
	case len(m.Methods) > 0:
		return m.Endpoint + ": " + m.Methods[0]
	}
	return ""
}

// maxUserAgent bounds the User-Agent the stats read: a client's header can
// have 64 KB, and its tables read and keep less (stats.Browser,
// stats.UserAgents).
const maxUserAgent = 512

// userAgent is the start of a User-Agent the stats read, a copy of it.
func userAgent(ua string) string {
	if len(ua) <= maxUserAgent {
		return ua
	}
	return strings.Clone(ua[:maxUserAgent])
}

// maxMediaType bounds the media type an event keeps: the upstream's to
// write, as long as it likes.
const maxMediaType = 100

// mediaType is a Content-Type without its parameters, lower case, only
// printable ASCII of it, and cut: what an event keeps of it.
func mediaType(ct string) string {
	ct = ct[:min(len(ct), 4*maxMediaType)] // the upstream's, as long as it likes: read no more of it
	ct, _, _ = strings.Cut(ct, ";")
	ct = strings.Map(func(c rune) rune {
		if c <= ' ' || c > '~' {
			return -1
		}
		return c
	}, strings.ToLower(ct))
	if len(ct) > maxMediaType {
		ct = ct[:maxMediaType]
	}
	return strings.Clone(ct) // kept in the ring: not the header it was cut from
}

// NetworkName names a client's network for the stats.
func NetworkName(c *engine.ClientInfo) string {
	if c.ASN == 0 {
		return ""
	}
	return strings.TrimSpace(fmt.Sprintf("AS%d %s", c.ASN, c.ASOrg))
}

// BotName names a bot for the stats: the bot a client claims to be, and
// whether that held. "Googlebot (verified)" passed the check its operator
// documents; "(not verified)" failed it, most likely someone else using
// the name; "(unverifiable)" is a bot tempeh has no way to check.
func BotName(c *engine.ClientInfo) string {
	switch {
	case c.Bot == "":
		return ""
	case c.BotVerified:
		return c.Bot + " (verified)"
	case c.Verifiable:
		return c.Bot + " (not verified)"
	}
	return c.Bot + " (unverifiable)"
}

// AIClient is what the AI bots list names a client by: BotName, for AI bots
// and agents only.
func AIClient(c *engine.ClientInfo) string {
	if !strings.HasPrefix(c.Category, "ai_") {
		return ""
	}
	return BotName(c)
}

// crossCeiling is how much reputation a browser's request another site's
// page made may build: just below whatever a client's own next request
// would be blocked, banned or dropped in the kernel at. The reputation is
// one for every host, so it stays below the lowest block any host is
// decided by, not the block of the host the page named.
func (s *Server) crossCeiling(rs *engine.RuleSet) float64 {
	low := math.Inf(1)
	if b := rs.LowestBlock(); b > 0 {
		low = float64(b)
	}
	for _, p := range []float64{s.cfg.State.OffenderBans.Penalty, s.cfg.Kernel.EscalatePenalty} {
		if p > 0 {
			low = math.Min(low, p)
		}
	}
	return low - 1
}

// escalate adds persistent offenders to the kernel blocklist. Only direct
// TCP peers qualify: their address is proven by the handshake, whereas an
// address from X-Forwarded-For cannot be dropped in the kernel at all.
func (s *Server) escalate(client netip.Addr, viaProxy bool, reputation float64, req *engine.Request, d *engine.Decision) {
	th := s.cfg.Kernel.EscalatePenalty
	// Not a verified crawler: anyone can lead it to a blocked URL by
	// publishing links, and its address serves the whole crawl.
	// Nor a proxy's own address: a CDN edge an unproven sender came
	// from (proxy_proof) carries your visitors too.
	if s.Blocklist == nil || th <= 0 || reputation < th || viaProxy || !client.IsValid() || client.IsLoopback() ||
		!s.cfg.MayEscalate(client) || s.trustedAddr(client) || req.Client.BotVerified {
		return
	}
	p := state.KernelPrefix(client)
	if !s.cfg.MayEscalateRange(p) {
		return // its /64 holds a range never escalated
	}
	ttl := s.cfg.Kernel.EscalateTTL
	if !s.Blocklist.Add(p, ttl, fmt.Sprintf("reputation %.0f >= %.0f", reputation, th)) {
		return
	}
	s.log.Info("client escalated to the kernel blocklist", logship.StreamKey, logship.StreamAudit,
		"prefix", s.shown(p.String()), "reputation", reputation, "ttl", ttl, "request_id", req.ID)
	if s.Notifier.Enabled(notify.Escalation) {
		// Only facts tempeh derived itself, plus a sanitized path: the
		// User-Agent and query string are attacker-chosen free text (and
		// the query may carry secrets), so they stay in the event log.
		client := req.Client.Category + ", " + req.Client.UAFamily
		if req.Client.Bot != "" {
			client += " (" + req.Client.Bot + ")"
		}
		lines := []string{
			fmt.Sprintf("reputation %.0f (threshold %.0f), blocked for %s", reputation, th, ttl),
			"last request: " + notify.Path(req.Method, 10) + " " + notify.Path(engine.NormalizePath(req.Path), 100),
			"client: " + notify.Untrusted(client, 80),
			"details: tempeh ctl why " + req.ID,
		}
		if d.Reason != "" {
			lines = append(lines, "decision: "+string(d.Action)+" ("+notify.Untrusted(d.Reason, 80)+")")
		}
		if ja4Format.MatchString(req.TLS.JA4) { // from a trusted proxy header it could be anything
			lines = append(lines, "ja4: "+req.TLS.JA4)
		}
		s.Notifier.Notify(notify.Event{Kind: notify.Escalation, Severity: notify.Warning,
			Title: "kernel block " + s.shown(p.String()), Lines: lines})
	}
}

var ja4Format = regexp.MustCompile(`^[tqd][0-9a-z]{9}_[0-9a-f]{12}_[0-9a-f]{12}$`)

// evaluate runs the engine, converting a panic into the configured
// fail-open or fail-closed decision.
func (s *Server) evaluate(rs *engine.RuleSet, req *engine.Request) (d engine.Decision) {
	defer func() {
		if p := recover(); p != nil {
			if !req.DryRun { // a search asks for up to 20 pages: the page's own request tells it
				s.Counters.EngineErrors.Add(1)
				s.log.Error("engine panic", "panic", p, "request", req.ID)
			}
			d = engine.Decision{Action: engine.ActionAllow, ShadowAction: engine.ActionAllow, Reason: "engine error (fail open)"}
			if !s.cfg.FailOpen {
				d.Action, d.ShadowAction, d.Reason = engine.ActionBlock, engine.ActionBlock, "engine error (fail closed)"
			}
		}
	}()
	d = rs.Evaluate(req)
	if len(d.Errors) > 0 && !req.DryRun {
		// A request made up to ask the rules (a search's pages, a crawl)
		// is no request that failed: a rule that errs would count many
		// times for one search.
		s.Counters.EngineErrors.Add(1)
	}
	return d
}

func (s *Server) forward(w http.ResponseWriter, r *http.Request, rc *reqCtx) {
	// The method override headers go unless buildRequest judged the POST as
	// the method they name (decided once: a reload in between changes
	// nothing); in a spelling with "_" they always go.
	keep := rc.req.Method != r.Method
	for k := range r.Header {
		if untrustedHeader(k, rc.vouched && (rc.named == "" || s.saidByProxy(k, rc.named) || rc.ownPeer && forwardedBy[k])) || otherProxys(k, rc.named) ||
			s.otherClientHeader(k, rc.vouched, rc.named) || isOverrideHeader(k) && (!keep || !isOwnSpelling(k)) {
			r.Header.Del(k)
		}
	}
	// Trailers neither the rules nor the filter above see: an HTTP/2
	// upstream would get them as sent, X-Original-URL or a client's
	// address among them, and a server that merges them into the headers
	// would take them for some.
	r.Trailer = nil
	r.Header.Del("Trailer")
	// h2c would make the connection HTTP/2 to the upstream, and none of the
	// requests on it would pass tempeh. Without the Upgrade the request is
	// an ordinary one; a WebSocket stays what it is.
	if slices.ContainsFunc(r.Header.Values("Upgrade"), func(v string) bool {
		return slices.ContainsFunc(strings.Split(v, ","), func(t string) bool { return strings.EqualFold(strings.TrimSpace(t), "h2c") })
	}) {
		r.Header.Del("Upgrade")
		r.Header.Del("Http2-Settings")
	}
	if c := r.Header.Values("Cookie"); len(c) > 0 {
		lim := s.limits.Load()
		// The rooms': the host's and, by its prefix, each of its own, of
		// rooms renamed or taken out too.
		room := s.roomCookie("")
		names := []string{lim.clearanceName, lim.visitorName, room}
		if u := rc.route.up; u != nil && u.sticky == config.StickyCookie {
			if sc, err := r.Cookie(u.cookie); err == nil {
				rc.sticky = sc.Value // read here: the upstream never sees it
			}
			names = append(names, u.cookie)
		}
		if c = withoutOwnCookies(c, room+"_", names...); len(c) > 0 {
			r.Header["Cookie"] = c
		} else {
			r.Header.Del("Cookie")
		}
	}
	rc.upstreamStart = time.Now()
	// A client that goes away while the response is copied makes the
	// proxy panic with http.ErrAbortHandler. Caught here, the request is
	// still judged, recorded and counted; ServeHTTP raises it again last.
	defer func() {
		if p := recover(); p != nil {
			if p != http.ErrAbortHandler {
				panic(p)
			}
			rc.aborted = true
		}
	}()
	u := rc.route.up
	if u == nil {
		// No route of the host takes it: what an upstream without the
		// page would answer, held against the client as that would be.
		s.Counters.RouteMisses.Add(1)
		if rc.decision.Reason == "" {
			rc.decision.Reason = ReasonNoRoute
		}
		s.showPage(w, r, rc.req, http.StatusNotFound, http.StatusNotFound, "Nothing is served at this address.")
		return
	}
	if rc.grpc && !rc.bypassed {
		// As the rules judged it, for grpcCheck: its own copy, read by the
		// body's reader alone, as the upstream takes the body.
		late := rc.req.Snapshot()
		rc.lateReq = &late
	}
	s.askMarkdown(r, rc)
	s.askCache(rc, u)
	ctx := context.WithValue(r.Context(), reqKey{}, rc)
	if rc.cache != nil {
		ctx = cache.With(ctx, rc.cache)
	}
	out := r.WithContext(ctx)
	if p := rc.route.route; p != nil && p.strip != "" {
		to := *r.URL // the visitor's path stays the request's: rules and events saw it
		if !stripPrefix(&to, p.strip) {
			s.errorPage(w, r, rc.req, http.StatusBadRequest)
			return
		}
		out.URL = &to
	}
	if d := rc.route.idleTimeout(); d > 0 && out.Header.Get("Upgrade") != "" {
		w = idleHijacker{ResponseWriter: w, idle: d} // a WebSocket that falls silent is closed
	}
	if s.Load != nil {
		// Counted until the answer begins (checkResponse), a WebSocket's
		// 101 too, or tempeh's own page in its place (flightEnd).
		rc.flight = s.Load.Begin(stats.Host(rc.req.Host), rc.upstreamStart)
		defer rc.endFlight() // no answer, no page: the client went
	}
	if out.Body != nil && out.Body != http.NoBody && out.ContentLength != 0 { // as the proxy sends one
		rc.visitor = &pacedBody{ReadCloser: out.Body, flight: rc.flight}
		out.Body = rc.visitor
	}
	u.proxy.ServeHTTP(w, out)
}

// setByTempeh are the headers tempeh sets for the upstream, or takes out
// of the client's request (the proxy's Rewrite drops X-Forwarded-* and
// Forwarded).
var setByTempeh = map[string]bool{"X-Real-Ip": true, "X-Forwarded-For": true, "X-Forwarded-Host": true,
	"X-Forwarded-Proto": true, "Forwarded": true}

// clientSaid are headers through which a proxy in front tells an app who
// the client is or what it asked for. From a peer tempeh does not trust,
// they are the client's own word: an app that believes True-Client-IP, or
// routes by X-Original-URL (IIS, Symfony) to a path tempeh never judged,
// would believe the client.
var clientSaid = map[string]bool{"True-Client-Ip": true, "X-Client-Ip": true, "Cf-Connecting-Ip": true,
	"Cf-Connecting-Ipv6": true, "Fastly-Client-Ip": true, "X-Cluster-Client-Ip": true, "X-Original-Forwarded-For": true,
	"X-Forwarded-Port": true, "X-Forwarded-Prefix": true, "X-Forwarded-Server": true, "X-Forwarded-Ssl": true,
	"X-Original-Url": true, "X-Rewrite-Url": true, "Cf-Ipcountry": true, "Cloudfront-Viewer-Address": true,
	"Cloudfront-Viewer-Country": true}

// forwardedBy are the headers of clientSaid that say how a proxy of your own
// was reached (Traefik's StripPrefix, an ALB's port): from it they go on
// with a CDN in front too, as nothing routes or names a client by them.
var forwardedBy = map[string]bool{"X-Forwarded-Port": true, "X-Forwarded-Prefix": true, "X-Forwarded-Server": true, "X-Forwarded-Ssl": true}

// untrustedHeader reports whether the header named k must not reach the
// upstream: tempeh's own (X-Tempeh-*) as a client sent them; the same, or
// one tempeh sets, spelled with "_" for "-", which CGI-style servers (Puma,
// Gunicorn, Werkzeug) read as the same HTTP_X_REAL_IP; and from untrusted
// peers, clientSaid.
func untrustedHeader(k string, trusted bool) bool {
	dashed := textproto.CanonicalMIMEHeaderKey(strings.ReplaceAll(k, "_", "-"))
	switch {
	case strings.HasPrefix(dashed, "X-Tempeh-"):
		return true
	case dashed != k && (setByTempeh[dashed] || clientSaid[dashed]):
		return true
	}
	return !trusted && clientSaid[dashed]
}

// deny answers 403: a browser navigating gets the blocked page, everything
// else a line of text.
func (s *Server) deny(w http.ResponseWriter, r *http.Request, req *engine.Request) {
	s.showPage(w, r, req, http.StatusForbidden, 0, "Request blocked.")
}

// errorPage answers with an error of tempeh's own, such as the upstream
// not answering: a browser navigating gets the error page, everything else
// a line of text.
func (s *Server) errorPage(w http.ResponseWriter, r *http.Request, req *engine.Request, status int) {
	s.showPage(w, r, req, status, status, http.StatusText(status)+".")
}

// showPage answers with status. A browser navigating gets the error page
// for errStatus, or the blocked page without one; everything else line.
// A form posted gets the page too: the browser shows whatever comes back.
func (s *Server) showPage(w http.ResponseWriter, r *http.Request, req *engine.Request, status, errStatus int, line string) {
	h := w.Header()
	h.Set("Cache-Control", "no-store, no-transform")
	h.Set("X-Tempeh-Request-Id", req.ID)
	notice := ""
	if errStatus == 0 { // refused: the notice to AI agents (canary.go)
		notice = s.agentNotice(r, req)
	}
	if !showsDocument(r) {
		h.Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(status)
		fmt.Fprintf(w, "%s\nReference: %s\n", line, req.ID)
		if notice != "" {
			fmt.Fprintf(w, "\n%s\n", notice)
		}
		return
	}
	nonce := page.Nonce()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Content-Security-Policy", page.CSP(nonce, false, false))
	h.Set("Referrer-Policy", "no-referrer")
	s.pageHeaders(h, req)
	w.WriteHeader(status)
	if r.Method != http.MethodHead {
		_ = s.theme(s.limits.Load(), r.Host).In(r.Header.Get("Accept-Language")).Render(w,
			page.Page{Nonce: nonce, Reference: req.ID, Error: errStatus, Notice: notice})
	}
}

// doTarpit holds the request for the configured delay. It reports whether
// the request should then be forwarded. Tarpitting costs the attacker time
// (one fewer request in flight) while a false positive only sees a slow
// response. The number of held requests is capped so tarpitting cannot
// exhaust our own resources; beyond the cap requests are rejected.
func (s *Server) doTarpit(w *statusRecorder, r *http.Request, req *engine.Request) bool {
	select {
	case s.tarpit <- struct{}{}:
		defer func() { <-s.tarpit }()
	default:
		s.deny(w, r, req)
		return false
	}
	t := time.NewTimer(s.cfg.Tarpit.Delay)
	defer t.Stop()
	select {
	case <-t.C:
	case <-r.Context().Done():
		w.status = 499 // client gave up (nginx's convention)
		return false
	}
	if s.cfg.Tarpit.Then == "block" {
		s.deny(w, r, req)
		return false
	}
	return true
}

// HostsList returns the names served: hosts from tempeh.yaml as it was
// last loaded, then those added at runtime. Empty: any name.
func (s *Server) HostsList() (fromConfig, added []string) {
	return s.limits.Load().hosts, s.Hosts.Names()
}

// HostsListed reports whether any name is listed, so that only the listed
// ones are served.
func (s *Server) HostsListed() bool {
	cfg, added := s.HostsList()
	return len(cfg)+len(added) > 0
}

// Serves reports whether tempeh serves host (normalized): it is listed, or
// nothing is.
func (s *Server) Serves(host string) bool {
	cfg, added := s.HostsList()
	return len(cfg)+len(added) == 0 || config.HostMatches(cfg, host) || config.HostMatches(added, host)
}

// servesName reports whether host is a site of this deployment, for Web
// Bot Auth: listed in hosts, or, without hosts, named by a certificate
// tempeh serves itself. Behind a proxy that ends TLS with no hosts set,
// nothing is: a signature for any site would do.
func (s *Server) servesName(host string) bool {
	host = engine.NormalizeHost(host)
	if host == "" {
		return false
	}
	if s.HostsListed() {
		return s.Serves(host)
	}
	return s.Certs != nil && s.Certs.Covers(host)
}

// doubled names a header that says how to read the body and comes twice:
// tempeh reads the first, some apps the last (grpc-go takes the last
// grpc-encoding, connect-go the first Connect-Content-Encoding).
func doubled(h http.Header) string {
	for _, k := range []string{"Content-Type", "Content-Encoding", "Grpc-Encoding", "Connect-Content-Encoding"} {
		if len(h.Values(k)) > 1 {
			return k
		}
	}
	return ""
}

// forwardLogin forwards a request, unless it is a login and its endpoint
// has as many at the upstream as login.endpoints[].concurrency allows.
// The place is taken only now: a client dripping its body, or waiting in
// the tarpit, holds none of them.
func (s *Server) forwardLogin(w http.ResponseWriter, r *http.Request, rc *reqCtx) bool {
	if rc.login != nil {
		if !rc.login.Acquire() {
			rc.loginFull = true
			s.Counters.Limited.Add(1)
			rc.decision.Action, rc.decision.ShadowAction = engine.ActionBlock, engine.ActionBlock
			rc.decision.Reason = "too many logins at the upstream at once"
			w.Header().Set("Retry-After", "1")
			http.Error(w, "too many logins at once", http.StatusTooManyRequests)
			return false
		}
		defer rc.login.Release()
	}
	s.forward(w, r, rc)
	return true
}

// buildRequest converts an *http.Request into the engine's request model.
func (s *Server) buildRequest(r *http.Request, peer netip.Addr, v via) *engine.Request {
	trustedPeer := v.trustedPeer
	req := &engine.Request{
		ID:      newID(),
		Time:    time.Now().UTC(),
		Method:  r.Method,
		Host:    r.Host,
		Proto:   r.Proto,
		Scheme:  "http",
		Headers: make(map[string]string, len(r.Header)+1),
	}
	// The scheme the client used: a trusted proxy that terminated TLS says
	// so in X-Forwarded-Proto (auth requests always do).
	if r.TLS != nil || trustedPeer && strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https") {
		req.Scheme = "https"
	}
	if strings.HasPrefix(r.RequestURI, "/") || oddTarget(r) { // as sent: what the request asked for
		req.Path, req.Query, _ = strings.Cut(r.RequestURI, "?")
	} else {
		req.Path, req.Query = r.URL.EscapedPath(), r.URL.RawQuery
	}
	// A POST the app runs as the method its override headers name, where
	// network.method_override keeps them, is judged as that method.
	if m := s.methodOverride(r, req.Path); m != "" {
		req.Method = m
	}
	for k, v := range r.Header {
		req.Headers[strings.ToLower(k)] = strings.Join(v, ", ")
	}
	req.Headers["host"] = r.Host

	req.ClientIP = peer.String()
	if !trustedPeer && !onion.Circuit(peer) && s.proxyOf(peer) == "" { // a visitor's headers, not a proxy left out
		s.noteUntrustedForwarding(r, peer)
	}
	req.ClientIP, req.Proxy, req.ProxyProof = v.client.String(), v.proxy, v.proof
	// What the named proxy says of the client (its country, its JA4) is
	// the sender's own words when its proof was required and not there.
	vouched := trustedPeer && !v.unproven
	if vouched && s.cfg.GeoIP.Header != "" && !otherProxys(s.cfg.GeoIP.Header, v.named) {
		req.Client.Country = geo.Normalize(r.Header.Get(s.cfg.GeoIP.Header))
	}
	// A trusted proxy that forwards another client's request: the connection
	// is the proxy's, so are its TLS handshake, TCP SYN, HTTP/2 settings,
	// header order and round trips. Held against the client, they would make
	// every browser behind a CDN look like a script. Only the proxy's JA4
	// header (ja4_header) speaks for the client then.
	proxied := trustedPeer && req.ClientIP != peer.String()

	if ip, err := netip.ParseAddr(req.ClientIP); err == nil && onion.Circuit(ip) {
		// A visitor of the onion service: no country, no network, no
		// list knows a circuit; "T1" is what Cloudflare says for Tor.
		req.Client.Onion, req.Client.Country = true, onion.Country
	} else if err == nil {
		if s.Geo != nil {
			// The header wins; the database is asked anyway, so a client
			// the two place apart shows both (Client.CountryDB).
			if db := s.Geo.Country(ip); req.Client.Country == "" {
				req.Client.Country = db
			} else if db != "" && db != req.Client.Country {
				req.Client.CountryDB = db
			}
		}
		req.Client.ASN, req.Client.ASOrg = s.Networks.Network(ip)
		req.Client.Hosting = geo.Hosting(req.Client.ASN)
		req.Client.Feeds = s.Feeds.Match(ip)
		req.Client.Lookups = s.Lookups.Known(ip) // what earlier lookups found; never a network trip
	}

	if h := helloFrom(r.Context()); h != nil && !proxied {
		req.TLS = engine.TLSInfo{
			Source:      "edge",
			Present:     true,
			JA4:         fingerprint.JA4(h),
			JA4R:        fingerprint.JA4R(h),
			Version:     tlsVersionName(r.TLS),
			SNI:         h.ServerName,
			GREASE:      h.HasGREASE(),
			CipherCount: len(h.CipherSuites),
		}
		if len(h.ALPN) > 0 {
			req.TLS.ALPN = h.ALPN[0]
		}
		req.TLS.Group, req.TLS.PQ = tlsGroup(r.TLS)
		// A group agreed is one offered, whatever the hello was read from.
		req.TLS.PQOffered = h.OffersPostQuantum() || req.TLS.PQ
	} else if r.TLS != nil && !proxied {
		// TLS terminated here, but the ClientHello could not be parsed.
		req.TLS = engine.TLSInfo{Source: "edge", Present: true, Version: tlsVersionName(r.TLS)}
		req.TLS.Group, req.TLS.PQ = tlsGroup(r.TLS)
		req.TLS.PQOffered = req.TLS.PQ // it offered the one agreed, at least
	} else if vouched && s.cfg.JA4Header != "" && !otherProxys(s.cfg.JA4Header, v.named) {
		if ja4 := r.Header.Get(s.cfg.JA4Header); ja4 != "" {
			req.TLS = engine.TLSInfo{Source: "header", Present: true, JA4: ja4, ALPN: alpnFromJA4(ja4)}
		}
	}
	if cc := connFrom(r.Context()); cc != nil && !proxied {
		if syn := cc.syn; syn != nil {
			req.TCP = engine.TCPInfo{Present: true, Fingerprint: syn.Fingerprint(), OS: syn.OS(), TTL: syn.TTL,
				Hops: syn.InitialTTL - syn.TTL, MSS: max(syn.MSS, 0)}
		}
		if h := cc.http2(); h != nil && r.ProtoMajor == 2 {
			req.HTTP2 = engine.HTTP2Info{Present: true, Fingerprint: h.Fingerprint(), WindowUpdate: int64(h.WindowUpdate),
				Priorities: len(h.Priorities), PseudoOrder: h.PseudoOrder, HeaderOrder: h.Headers}
			req.HTTP2.Settings, _, _ = strings.Cut(req.HTTP2.Fingerprint, "|")
		}
		// Behind a trusted proxy the order is the proxy's, not the client's.
		if h := cc.http1(); h != nil && r.ProtoMajor == 1 && !trustedPeer {
			req.HTTP1 = engine.HTTP1Info{Present: true, Fingerprint: h.Fingerprint(), HeaderOrder: h.Names}
		}
		tcpRTT, tlsRTT := cc.rtts()
		req.TCP.RTTms, req.TLS.RTTms = millis(tcpRTT), millis(tlsRTT)
	}
	req.Labyrinth = s.maze != nil && s.isMazeLink(req.Host, req.Path)
	return req
}

// millis is a duration in milliseconds, to the microsecond.
func millis(d time.Duration) float64 {
	return float64(d.Microseconds()) / 1000
}

// noteUntrustedForwarding logs (once per peer, for a bounded number of
// peers) when a peer that is not in trusted_proxies sends forwarding
// headers. Clients sometimes do that, but a proxy or load balancer missing
// from trusted_proxies does it on every request, and then all its clients
// share one address and one reputation.
func (s *Server) noteUntrustedForwarding(r *http.Request, peer netip.Addr) {
	if r.Header.Get("X-Forwarded-For") == "" && r.Header.Get("Forwarded") == "" {
		return
	}
	s.Counters.UntrustedForwarded.Add(1)
	if s.warned.Load() >= 100 {
		return
	}
	if _, seen := s.warnedPeers.LoadOrStore(peer, struct{}{}); !seen {
		s.warned.Add(1)
		s.log.Warn("peer sends X-Forwarded-For but is not in trusted_proxies; if it is your proxy or load balancer, add it, otherwise all its clients share one address",
			"peer", s.shown(peer.String()))
	}
}

// ownListenerPeer is a peer that sent forwarding headers to one of
// tempeh's own listeners, by the address it reached.
type ownListenerPeer struct {
	listener string
	peer     netip.Addr
}

// noteOwnForwarding is noteUntrustedForwarding for tempeh's own listeners
// (the MCP listener, the dashboard, the admin API): logged once per
// listener and peer, for a bounded number of them kept apart from the
// edge's, so visitors of the edge cannot use up the warnings. A proxy that
// publishes such a listener and is missing from trusted_proxies makes all
// its clients one address: one rate limit for the MCP token endpoint, one
// allow_from entry, one remote in the audit log. Not counted in
// UntrustedForwarded, which counts the edge's requests (and a listener
// asks Forwarded more than once a request).
func (s *Server) noteOwnForwarding(r *http.Request, peer netip.Addr) {
	if r.Header.Get("X-Forwarded-For") == "" { // Forwarded alone is not read here: trusting the peer would change nothing
		return
	}
	if s.warnedOwn.Load() >= maxOwnWarnings {
		return
	}
	listener := ""
	if a, ok := r.Context().Value(http.LocalAddrContextKey).(net.Addr); ok {
		listener = a.String()
	}
	if _, seen := s.warnedPeers.LoadOrStore(ownListenerPeer{listener, peer}, struct{}{}); !seen {
		s.warnedOwn.Add(1)
		s.log.Warn("a request to tempeh's own listener carries X-Forwarded-For from a peer not in trusted_proxies; if the peer is the proxy that publishes the listener, add it, otherwise all its clients share one address, one rate limit and one allow_from entry",
			"listener", listener, "peer", s.shown(peer.String()))
	}
}

// maxOwnWarnings bounds noteOwnForwarding's warnings.
const maxOwnWarnings = 20

// onionRefused logs, at most once a minute, a connection to listen.onion
// that was closed for want of a circuit: tor without
// HiddenServiceExportCircuitID refuses every visitor that way.
func (s *Server) onionRefused(err error) {
	s.Counters.OnionRefused.Add(1)
	now := time.Now().Unix()
	last := s.onionWarned.Load()
	if now-last < 60 || !s.onionWarned.CompareAndSwap(last, now) {
		return
	}
	s.log.Warn("onion connection closed", "err", err, "refused", s.Counters.OnionRefused.Load())
}

// Forwarded names who sent a request to one of tempeh's own listeners (the
// admin API, the dashboard, the MCP listener): the peer that connected, and
// the client, which
// is the peer unless the peer is in trusted_proxies and says in
// X-Forwarded-For who it forwards, read from the right as for the requests
// the edge checks. It takes trusted_proxies as the edge does, from the
// start: a reload does not change it. Neither is valid when RemoteAddr is
// no address. A request the edge passed on to the listener (a route
// to it) is the edge's client (fromOwnEdge). A peer not in trusted_proxies
// that sends X-Forwarded-For is warned about (noteOwnForwarding).
func (s *Server) Forwarded(r *http.Request) (client, peer netip.Addr) {
	peer = peerAddr(r.RemoteAddr)
	if !peer.IsValid() {
		return peer, peer
	}
	if client, ok := fromOwnEdge(r); ok { // a route of the edge to this listener
		return client, peer
	}
	v := s.via(r, peer)
	s.arm(v)
	if s.proxyOf(peer) == "" { // neither trusted nor named (a named one's proof is reported apart)
		s.noteOwnForwarding(r, peer)
	}
	return v.client, peer
}

// clientFromXFF walks X-Forwarded-For from the right, skipping trusted
// proxies; the first untrusted address is the real client. Taking the
// leftmost entry instead would let any client spoof its address.
// hopProxy is, for a reverse proxy's question (auth), the trusted proxy
// the visitor came through to that proxy: the address the proxy put last
// in X-Forwarded-For, the one that connected to it. The proxy asking is
// trusted itself, so its own address says nothing of the way the visitor
// took. "" for a visitor that came to the proxy straight.
func (s *Server) hopProxy(r *http.Request) string {
	var hops []string
	for _, v := range r.Header.Values("X-Forwarded-For") {
		hops = append(hops, strings.Split(v, ",")...)
	}
	if len(hops) == 0 {
		return ""
	}
	a, err := netip.ParseAddr(strings.TrimSpace(hops[len(hops)-1]))
	if err != nil {
		return ""
	}
	return s.proxyOf(a)
}

func clientFromXFF(values []string, trusted func(netip.Addr) bool) netip.Addr {
	var hops []string
	for _, v := range values {
		hops = append(hops, strings.Split(v, ",")...)
	}
	var last netip.Addr
	for i := len(hops) - 1; i >= 0; i-- {
		a, err := netip.ParseAddr(strings.TrimSpace(hops[i]))
		if err != nil {
			break
		}
		last = a.Unmap()
		if !trusted(last) {
			return last
		}
	}
	return last
}

func alpnFromJA4(ja4 string) string {
	if len(ja4) < 10 {
		return ""
	}
	switch ja4[8:10] {
	case "h2":
		return "h2"
	case "h3":
		return "h3"
	case "h1":
		return "http/1.1"
	}
	return ""
}

// tlsGroup is the key exchange a TLS connection agreed, by name, and
// whether it is post-quantum; "" when none was (TLS 1.2 with RSA key
// exchange) or the connection is not known.
func tlsGroup(cs *tls.ConnectionState) (string, bool) {
	if cs == nil || cs.CurveID == 0 {
		return "", false
	}
	return fingerprint.GroupName(uint16(cs.CurveID)), fingerprint.PostQuantum(uint16(cs.CurveID))
}

func tlsVersionName(cs *tls.ConnectionState) string {
	if cs == nil {
		return ""
	}
	return fingerprint.VersionName(cs.Version)
}

func peerAddr(remote string) netip.Addr {
	if ap, err := netip.ParseAddrPort(remote); err == nil {
		return ap.Addr().Unmap()
	}
	host, _, _ := net.SplitHostPort(remote)
	a, _ := netip.ParseAddr(host)
	return a.Unmap()
}

func newID() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// statusRecorder remembers the status code written to the client.
type statusRecorder struct {
	http.ResponseWriter
	status int
	bytes  int64 // of the body
}

// WriteHeader keeps the final status. The proxy passes on the upstream's
// informational ones too: 100 Continue for a client that sent Expect, 103
// Early Hints. Kept, they would stand for the 401 that follows, and a
// login that failed would not count.
func (s *statusRecorder) WriteHeader(code int) {
	if s.status == 0 && (code >= 200 || code == http.StatusSwitchingProtocols) {
		s.status = code
	}
	s.ResponseWriter.WriteHeader(code)
}

func (s *statusRecorder) Write(b []byte) (int, error) {
	if s.status == 0 {
		s.status = http.StatusOK
	}
	n, err := s.ResponseWriter.Write(b)
	s.bytes += int64(n)
	return n, err
}

func (s *statusRecorder) code() int {
	if s.status == 0 {
		return http.StatusOK
	}
	return s.status
}

// Flush supports streaming responses (server-sent events etc.).
func (s *statusRecorder) Flush() {
	if f, ok := s.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

// Unwrap lets http.ResponseController reach the underlying writer.
func (s *statusRecorder) Unwrap() http.ResponseWriter { return s.ResponseWriter }

// BotRule is what to do with a category of bots: bots.categories in
// tempeh.yaml, or a rule kept in the data directory, which was made before
// tempeh wrote its file and wins until it is taken into it.
func (s *Server) BotRule(category string) (state.BotRule, bool) {
	if r, ok := s.Bots.Snapshot()[category]; ok {
		return r, true
	}
	if lim := s.limits.Load(); lim != nil {
		if a, ok := lim.botCategories[category]; ok {
			return state.BotRule{Category: category, Action: a, By: "tempeh.yaml"}, true
		}
	}
	return state.BotRule{}, false
}

// BotRulesInConfig are the bot rules in tempeh.yaml.
func (s *Server) BotRulesInConfig() map[string]string {
	if lim := s.limits.Load(); lim != nil {
		return lim.botCategories
	}
	return nil
}

// considerReport hands an enforced block to the reporter, which reports it
// if a rule that blocked it names what the attack was. Never reported: a
// host under bypass, a trusted proxy's address or one never escalated
// (private networks, onion circuits), a bot whose identity was confirmed,
// and any request a browser sent (Sec-Fetch-Site): a page, a link from a
// mail or chat app, an image on a forum can make a victim's browser ask
// for /.env. Tools that attack send no such header; one that fakes it is
// only not reported.
// crossSite reports whether req is a browser's request that another site's
// page made: Sec-Fetch-Site cross-site or same-site (a page on another
// name of the site's domain can be anyone's too), with its Sec-Fetch-Mode,
// from a client that looks like a browser with nothing a browser always
// sends missing.
func crossSite(req *engine.Request) bool {
	site := req.Headers["sec-fetch-site"]
	return (site == "cross-site" || site == "same-site") && req.Headers["sec-fetch-mode"] != "" &&
		req.Client.Category == classify.Browser && len(req.Client.BrowserGaps) == 0 &&
		(req.Client.UAFamily == "firefox" || !classify.WebSocket(req)) // the others send no Sec-Fetch with one
}

func (s *Server) considerReport(rc *reqCtx, d *engine.Decision, bypassed bool) {
	if s.Reporter == nil || bypassed || d.Action != engine.ActionBlock {
		return
	}
	req := rc.req
	ip, err := netip.ParseAddr(req.ClientIP)
	if err != nil || s.trustedAddr(ip) || !s.cfg.MayEscalate(ip) || !lookup.Lookable(ip) || req.Client.BotVerified {
		return
	}
	if _, browser := req.Headers["sec-fetch-site"]; browser {
		return
	}
	s.Reporter.Consider(ip, d, req.Time)
}

// relayed says whether r asks to be passed on, as a proxy is asked: a
// CONNECT, or a request line in absolute form (GET http://bank.example/).
// Asked of a request for a host tempeh does not serve, or with an odd
// target (oddTarget): in absolute form to a host it serves, HTTP lets any
// client send it, and an HTTP/2 CONNECT with :protocol carries a WebSocket.
func relayed(r *http.Request) bool {
	return r.Method == http.MethodConnect || r.RequestURI != "" && r.RequestURI != "*" && !strings.HasPrefix(r.RequestURI, "/") || oddTarget(r)
}

// oddTarget reports an HTTP/1 request target that is neither a path, nor
// an absolute URI with a host (net/http makes that host r.Host), nor "*"
// for OPTIONS. "x:http://site/path" parses as an opaque URI with no path:
// the rules would judge an empty path while the upstream, sent the target
// as it came, reads it as an absolute URI, of another site even.
func oddTarget(r *http.Request) bool {
	switch {
	case r.Method == http.MethodConnect, r.RequestURI == "", strings.HasPrefix(r.RequestURI, "/"):
		return false
	case r.RequestURI == "*":
		return r.Method != http.MethodOptions
	}
	return r.URL.Opaque != "" || r.URL.Host == ""
}
