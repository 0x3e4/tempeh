// Package engine holds the request model and the decision engine that every
// rule source (CEL policies, Sigma rules) plugs into.
package engine

import (
	"net"
	"net/netip"
	"net/url"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/0x3e4/tempeh/internal/fingerprint"
)

// Request is everything the engine knows about one HTTP request. It is also
// what gets written to the event log, so recorded traffic can be replayed
// against new rules later ("simulate").
type Request struct {
	ID       string    `json:"id"`
	Time     time.Time `json:"time"`
	ClientIP string    `json:"client_ip"`
	Method   string    `json:"method"`
	Scheme   string    `json:"scheme"`
	Host     string    `json:"host"`
	Path     string    `json:"path"` // raw, still percent-encoded
	// DryRun marks a request the rule tester made up: the rules judge it,
	// and nothing counts it, not their hits, not a rate.
	DryRun bool `json:"-"`
	// Uncounted: an enforced allow rule trusts the request (Evaluate sets
	// it). The other rules judge it, and count it in no rate or
	// correlation: what the operator trusts pushes no one else over a limit.
	Uncounted bool              `json:"-"`
	Query     string            `json:"query"` // raw, without the leading '?'
	Proto     string            `json:"proto"`
	Headers   map[string]string `json:"headers"` // lowercase name -> values joined with ", "
	TLS       TLSInfo           `json:"tls"`
	TCP       TCPInfo           `json:"tcp,omitzero"`
	HTTP2     HTTP2Info         `json:"h2,omitzero"`
	HTTP1     HTTP1Info         `json:"h1,omitzero"`
	Client    ClientInfo        `json:"client"`
	Body      BodyInfo          `json:"body,omitzero"`
	MCP       MCPInfo           `json:"mcp,omitzero"`
	API       APIInfo           `json:"api,omitzero"`
	Swarm     SwarmInfo         `json:"swarm,omitzero"`
	Login     LoginInfo         `json:"login,omitzero"`
	// Session is the session a login started that the request carries,
	// and the ones its answer started (internal/login).
	Session SessionInfo `json:"session,omitzero"`
	// Anomaly is what tempeh learned of the host's traffic says of this
	// request (anomalies.signal): empty with the signal off.
	Anomaly AnomalyInfo `json:"anomaly,omitzero"`
	// Robots is what the host's robots.txt says about this request for the
	// bot the client claims to be: "allow", "disallow", or "" (not a bot,
	// or not known yet).
	Robots string `json:"robots,omitempty"`
	// Labyrinth: the request asks for a page of the labyrinth, by a link only
	// its pages hold (see the edge): a crawler following them.
	Labyrinth bool `json:"labyrinth,omitempty"`
	// Room is what the waiting room said of the request, while one was
	// open for its host (internal/room).
	Room RoomInfo `json:"room,omitzero"`
	// Route is the path with its ids collapsed ("/repo/:id/blame"), and
	// Cost what the request is expected to cost the upstream, in typical
	// requests of the host (package cost). CostSpent is what it did cost,
	// once the upstream answered; the rules don't see it.
	Route string `json:"route,omitempty"`
	Cost  int    `json:"cost,omitempty"`
	// Backend is the route of routes: that took the request (its name,
	// else its backend's); "" for the main upstream or an unnamed route.
	Backend   string `json:"backend,omitempty"`
	CostSpent int    `json:"cost_spent,omitempty"`
	// Proxy is the trusted proxy the request came through: "cloudflare"
	// (trusted_proxies: [cloudflare]), "trusted" (another of
	// trusted_proxies), "" for one that came straight to tempeh, or whose
	// named proxy's proof (proxy_proof) was required and not there.
	Proxy string `json:"proxy,omitempty"`
	// ProxyProof is what the named proxy's proof said: "ok", "missing" or
	// "wrong"; "" without proxy_proof for it, or no named proxy.
	ProxyProof string `json:"proxy_proof,omitempty"`

	// QuerySQLi and QueryXSS name the query parameters whose values read as
	// an injection (Injections), once a rule asked (InputActivation).
	QuerySQLi []string `json:"query_sqli,omitempty"`
	QueryXSS  []string `json:"query_xss,omitempty"`

	// Status is the upstream response status. It is 0 while the request
	// phase is evaluated and set before the response phase.
	Status int `json:"status,omitempty"`

	// queryRead: QuerySQLi and QueryXSS are worked out, also where they are
	// empty (SetBodyText drops the memo, and gRPC calls are judged again).
	queryRead bool

	memo *memo // values derived once per request and shared by all rules
	// bodyText is the start of the body as the rules read it (body.text):
	// for this request's rules only. Unexported, and left out of a
	// Snapshot: a login's password is in it, and nothing stores, ships or
	// shows it.
	bodyText string
	// counted is what the request was counted in so far (CountOnce).
	counted []any
}

// Snapshot returns a copy without the per-request caches and the body's
// text, for storing. It keeps what the request was counted in, as its own.
func (r Request) Snapshot() Request {
	r.memo = nil
	r.bodyText = ""
	r.counted = slices.Clone(r.counted)
	return r
}

// CountOnce says whether to count the request under key (a rule's hit, a
// rate's key, a correlation's group): true the first time, false after,
// for the request and its snapshots. The rules may judge a request again
// (a gRPC call, once its first messages came): it is counted then where
// it was not yet, and nowhere twice. key must be comparable.
func (r *Request) CountOnce(key any) bool {
	if slices.Contains(r.counted, key) {
		return false
	}
	r.counted = append(r.counted, key)
	return true
}

type memo struct {
	act   map[string]any
	vals  map[string]Values
	other map[string]any
	input bool // act holds req.sqli and req.xss
}

// Values are the candidate strings of a field and their lowercase forms.
type Values struct {
	Raw, Lower []string
}

// NewValues pairs raw strings with their lowercase forms.
func NewValues(raw []string) Values {
	lower := make([]string, len(raw))
	for i, s := range raw {
		lower[i] = strings.ToLower(s)
	}
	return Values{Raw: raw, Lower: lower}
}

// Memo returns f(r) for key, computing it only once per request. Rules
// evaluate the same fields over and over (decoding the URI, lowercasing it),
// so this keeps the per-rule cost to the actual comparison. f must not
// depend on Status, which changes between phases.
func (r *Request) Memo(key string, f func(*Request) []string) Values {
	if r.memo == nil {
		r.memo = &memo{}
	}
	if v, ok := r.memo.vals[key]; ok {
		return v
	}
	if r.memo.vals == nil {
		r.memo.vals = make(map[string]Values, 8)
	}
	v := NewValues(f(r))
	r.memo.vals[key] = v
	return v
}

// TLSInfo describes the TLS handshake, when tempeh terminated TLS itself or
// received a fingerprint from a trusted proxy.
type TLSInfo struct {
	Present     bool   `json:"present"`
	JA4         string `json:"ja4,omitempty"`
	Version     string `json:"version,omitempty"`
	SNI         string `json:"sni,omitempty"`
	ALPN        string `json:"alpn,omitempty"` // first ALPN value offered
	GREASE      bool   `json:"grease,omitempty"`
	CipherCount int    `json:"cipher_count,omitempty"`
	// JA4R is the JA4's raw form (fingerprint.JA4R): the cipher suites,
	// extensions and signature algorithms as hex. Only where tempeh read
	// the hello itself, and only up to fingerprint.MaxJA4R.
	JA4R string `json:"ja4_r,omitempty"`
	// RTTms is how long the client took to answer tempeh's handshake: one
	// round trip to the far end of the TLS session, which a proxy that only
	// relays TCP makes longer than tcp.rtt_ms. 0 when unknown.
	RTTms float64 `json:"rtt_ms,omitempty"`
	// Source is "edge" when tempeh parsed the ClientHello itself and
	// "header" when the JA4 came from a trusted proxy (GREASE and the
	// cipher count are then unknown).
	Source string `json:"source,omitempty"`
	// Group is the key exchange agreed, by its IANA name (x25519,
	// X25519MLKEM768), and PQ says it holds against a quantum computer
	// (fingerprint.PostQuantum); PQOffered says the hello offered such a
	// group. Only where tempeh ended TLS itself.
	Group     string `json:"group,omitempty"`
	PQ        bool   `json:"pq,omitempty"`
	PQOffered bool   `json:"pq_offered,omitempty"`
}

// TCPInfo describes the client's TCP connection, when tempeh accepted it
// itself on Linux: its SYN and the kernel's round-trip time.
type TCPInfo struct {
	Present     bool   `json:"present,omitempty"`
	Fingerprint string `json:"fingerprint,omitempty"` // initial TTL, window, options, MSS, window scale
	// OS is what the SYN looks like: linux, windows, darwin or "".
	OS    string  `json:"os,omitempty"`
	TTL   int     `json:"ttl,omitempty"`  // as it arrived
	Hops  int     `json:"hops,omitempty"` // from the likely initial TTL
	MSS   int     `json:"mss,omitempty"`
	RTTms float64 `json:"rtt_ms,omitempty"` // to the TCP peer, from the kernel
}

// HTTP1Info describes the client's HTTP/1.1 stack, when the connection
// came from the client itself (not a trusted proxy): the header names of
// its first request, in the order and the letter case it sent them. It
// belongs to the connection; every request on it carries the same.
type HTTP1Info struct {
	Present     bool     `json:"present,omitempty"`
	Fingerprint string   `json:"fingerprint,omitempty"` // a short hash of HeaderOrder
	HeaderOrder []string `json:"header_order,omitempty"`
}

// HTTP2Info describes the client's HTTP/2 stack, when tempeh terminated
// TLS and the connection speaks HTTP/2: what its first frames asked for.
// It belongs to the connection; every request on it carries the same.
type HTTP2Info struct {
	Present bool `json:"present,omitempty"`
	// Fingerprint in Akamai's format: settings | window update |
	// priorities | pseudo-header order.
	Fingerprint  string `json:"fingerprint,omitempty"`
	Settings     string `json:"settings,omitempty"`      // "1:65536;2:0;4:6291456;6:262144"
	WindowUpdate int64  `json:"window_update,omitempty"` // the first connection-level WINDOW_UPDATE
	Priorities   int    `json:"priorities,omitempty"`    // PRIORITY frames before the first request
	PseudoOrder  string `json:"pseudo_order,omitempty"`  // "m,a,s,p"
	// HeaderOrder is the header names of the connection's first request,
	// in the order sent.
	HeaderOrder []string `json:"header_order,omitempty"`
}

// MCPInfo describes a request to a configured MCP endpoint (Streamable
// HTTP) or to the OAuth metadata on its host.
type MCPInfo struct {
	Endpoint string `json:"endpoint,omitempty"` // its name
	// Kind: message (POST), stream (GET), end (DELETE), preflight
	// (OPTIONS) or discovery (OAuth metadata).
	Kind      string   `json:"kind,omitempty"`
	Methods   []string `json:"methods,omitempty"`   // JSON-RPC methods in a message
	Tools     []string `json:"tools,omitempty"`     // tools/call names
	Resources []string `json:"resources,omitempty"` // resources/read URIs
	Prompts   []string `json:"prompts,omitempty"`   // prompts/get names
	Batch     bool     `json:"batch,omitempty"`
	// Valid: the message is well-formed JSON-RPC 2.0 (messages only).
	Valid           bool   `json:"valid,omitempty"`
	Session         bool   `json:"session,omitempty"` // has an Mcp-Session-Id (its value is never recorded)
	ProtocolVersion string `json:"protocol_version,omitempty"`
	Rate1m          int    `json:"rate_1m,omitempty"` // messages of this session (or client) in the last minute
}

// APIInfo is what an API's OpenAPI document says about a request (package
// openapi), when one covers it.
type APIInfo struct {
	Name      string `json:"name,omitempty"`      // the API, as openapi.apis names it
	Operation string `json:"operation,omitempty"` // its operationId, or "GET /pets/{id}"
	// Unknown is "path" when no path in the document matches, "method"
	// when the path has no operation for the method.
	Unknown string `json:"unknown,omitempty"`
	// Violations are what the parameters and the body do otherwise than
	// the operation says ("query.limit: must be an integer").
	Violations []string `json:"violations,omitempty"`
	// BodyUnchecked: the operation describes the body, and tempeh did not
	// have all of it to check.
	BodyUnchecked bool `json:"body_unchecked,omitempty"`
}

// SwarmInfo describes the swarm a request belongs to: the requests to the
// same host in the last minute from clients that look the same (package
// swarm). Shares are fractions of the swarm's requests.
type SwarmInfo struct {
	ID          string  `json:"id,omitempty"`
	Rate1m      int     `json:"rate_1m,omitempty"`
	IPs1m       int     `json:"ips_1m,omitempty"`  // distinct clients (IPv6 per /64)
	URIs1m      int     `json:"uris_1m,omitempty"` // distinct paths with their query
	PerIP       float64 `json:"per_ip,omitempty"`
	Spread      float64 `json:"spread,omitempty"` // distinct URIs per request, 0..1
	Cookieless  float64 `json:"cookieless,omitempty"`
	Refererless float64 `json:"refererless,omitempty"`
	Cleared     float64 `json:"cleared,omitempty"` // carried a challenge clearance
	// Returning carried a visitor cookie tempeh gave that client; 1 when the
	// visitor cookie is off.
	Returning float64 `json:"returning,omitempty"`
	Cost1m    int     `json:"cost_1m,omitempty"`
	// Blocked is the share of its requests tempeh blocked or challenged in
	// the last minute; Penalty the reputation its requests earned, decaying
	// like a client's.
	Blocked float64 `json:"blocked,omitempty"`
	Penalty float64 `json:"penalty,omitempty"`
}

// BodyInfo describes the request body. Rules see what tempeh read before
// they ran (limits.buffer_body); the event log keeps the whole body's.
type BodyInfo struct {
	Type        string   `json:"type,omitempty"`   // form, multipart, json, xml, text or other; "" without a body
	Length      int64    `json:"length,omitempty"` // Content-Length; -1 if not declared (chunked)
	Fields      []string `json:"fields,omitempty"` // form field names, the first few
	FieldCount  int      `json:"field_count,omitempty"`
	Files       int      `json:"files,omitempty"`        // file parts, empty ones included
	Depth       int      `json:"depth,omitempty"`        // deepest [ ] nesting of a field name
	PartHeaders int      `json:"part_headers,omitempty"` // most header lines in one multipart part
	Complete    bool     `json:"complete,omitempty"`     // the whole body was inspected
	// SQLi and XSS name the fields of a form, upload or JSON body whose
	// values read as an injection (Injections), in what tempeh read before
	// the rules ran, and only while a rule reads them.
	SQLi []string `json:"sqli,omitempty"`
	XSS  []string `json:"xss,omitempty"`
}

// Summary describes the body in one line, for people.
func (b BodyInfo) Summary() string {
	if b.Type == "" {
		return ""
	}
	n := func(v int64, one, many string) string {
		if v == 1 {
			return "1 " + one
		}
		return strconv.FormatInt(v, 10) + " " + many
	}
	parts := []string{b.Type}
	if b.Length >= 0 {
		parts = append(parts, n(b.Length, "byte", "bytes"))
	} else {
		parts = append(parts, "no Content-Length")
	}
	if b.FieldCount > 0 {
		f := n(int64(b.FieldCount), "field", "fields")
		if len(b.Fields) > 0 {
			f += " (" + strings.Join(b.Fields[:min(len(b.Fields), 8)], ", ")
			if len(b.Fields) > 8 || b.FieldCount > len(b.Fields) {
				f += ", ..."
			}
			f += ")"
		}
		parts = append(parts, f)
	}
	if b.Files > 0 {
		parts = append(parts, n(int64(b.Files), "file", "files"))
	}
	if b.Depth > 0 {
		parts = append(parts, "nesting "+strconv.Itoa(b.Depth))
	}
	if b.PartHeaders > 0 {
		parts = append(parts, n(int64(b.PartHeaders), "header line", "header lines")+" in a part")
	}
	parts = append(parts, InjectionNotes(b.SQLi, b.XSS)...)
	if !b.Complete {
		parts = append(parts, "not inspected to the end")
	}
	return strings.Join(parts, ", ")
}

// InjectionNotes says where an injection was seen, for people.
func InjectionNotes(sqli, xss []string) []string {
	var notes []string
	if len(sqli) > 0 {
		notes = append(notes, "SQL in "+strings.Join(sqli, ", "))
	}
	if len(xss) > 0 {
		notes = append(notes, "active HTML in "+strings.Join(xss, ", "))
	}
	return notes
}

// ClientInfo is derived knowledge about the client: classification of its
// User-Agent, consistency checks and behaviour counters from recent requests.
type ClientInfo struct {
	UAFamily      string `json:"ua_family"`
	Category      string `json:"category"`
	Bot           string `json:"bot,omitempty"`
	BotVerified   bool   `json:"bot_verified,omitempty"` // the claimed identity was confirmed (VerifiedBy says how)
	ClaimsBrowser bool   `json:"claims_browser"`
	// BotScore is how likely the client is automated, from 0 (a person in
	// a browser) to 100 (a bot that says so); see classify.Score.
	BotScore int `json:"bot_score"`
	// Operator runs the bot or agent ("openai", "anthropic", ...); AIPurpose
	// is what an AI client fetches for: training, search, user (a fetch a
	// person asked for) or agent (acting for a person in a browser).
	Operator  string `json:"operator,omitempty"`
	AIPurpose string `json:"ai_purpose,omitempty"`
	// VerifiedBy is how the claim was confirmed: dns, ip_ranges or
	// signature. Verifiable says the operator publishes how to check the
	// claim, so an unverified one is most likely false. BotRefuted says it
	// is: the check was made, on the client's own address, and failed. A
	// lookup without an answer refutes nothing.
	VerifiedBy string `json:"verified_by,omitempty"`
	Verifiable bool   `json:"verifiable,omitempty"`
	BotRefuted bool   `json:"bot_refuted,omitempty"`
	// SignatureAgent is the origin of a valid Web Bot Auth signature.
	SignatureAgent string `json:"signature_agent,omitempty"`
	// OperatorRate1m counts the requests of this verified operator to this
	// host in the last minute, across all its addresses.
	OperatorRate1m int  `json:"operator_rate_1m,omitempty"`
	UATLSMismatch  bool `json:"ua_tls_mismatch"`
	// UAOSMismatch: the User-Agent names an operating system whose TCP
	// stack would send another SYN than tcp.os.
	UAOSMismatch bool `json:"ua_os_mismatch,omitempty"`
	// UAH2Mismatch: the User-Agent names a browser whose HTTP/2 stack
	// sends its pseudo-headers in another order than h2.pseudo_order.
	UAH2Mismatch bool `json:"ua_h2_mismatch,omitempty"`
	// RTTGapms is tls.rtt_ms minus tcp.rtt_ms: near 0 when the client's own
	// TCP stack answers, the leg behind a relay (a residential proxy) when
	// TCP ends there. 0 when unknown.
	RTTGapms float64 `json:"rtt_gap_ms,omitempty"`
	// BrowserGaps lists what the browser the User-Agent names always sends
	// over HTTPS and the request lacks: sec-fetch, br, client-hints.
	BrowserGaps []string `json:"browser_gaps,omitempty"`
	HeaderHash  string   `json:"header_hash"`
	// Returning: the request carries a visitor cookie tempeh gave this
	// client (visitor_cookie).
	Returning bool `json:"returning,omitempty"`
	// Onion: the client came through Tor to the onion service
	// (listen.onion); its address is its circuit, and Country is "T1".
	Onion   bool   `json:"onion,omitempty"`
	Country string `json:"country,omitempty"` // ISO 3166-1 alpha-2, from geoip
	// CountryDB is the country geoip.database names when it differs from
	// the one geoip.header gave (a VPN whose address is registered in one
	// country and routed from another, say); "" when they agree or either
	// is unknown.
	CountryDB string `json:"country_db,omitempty"`
	// ASN and ASOrg are the client's network, from geoip.asn_database.
	// Hosting: that network rents out servers.
	ASN     uint32 `json:"asn,omitempty"`
	ASOrg   string `json:"as_org,omitempty"`
	Hosting bool   `json:"hosting,omitempty"`
	// Feeds names the address lists the client is on.
	Feeds []string `json:"feeds,omitempty"`
	// Lookups are what the services of the definitions with a lookup said of
	// the client's address, by service id, once looked up.
	Lookups map[string]Looked `json:"lookups,omitempty"`

	Rate1m          int `json:"rate_1m"`
	Errors1m        int `json:"errors_1m"`
	NotFound1m      int `json:"not_found_1m"`
	DistinctPaths1m int `json:"distinct_paths_1m"`
	Cost1m          int `json:"cost_1m,omitempty"`
	// EarlyRetries1m counts requests that came while a 429 or 503 had asked
	// the client to wait (Retry-After).
	EarlyRetries1m int     `json:"early_retries_1m,omitempty"`
	Penalty        float64 `json:"penalty"`

	// Net is the network the client is in: its IPv6 network
	// (swarms.network_prefix, the /48 by default), or for an IPv4 client
	// in a hosting network its range (swarms.network_prefix_v4, the /24);
	// "" for other IPv4 clients. In the last minute, on every worker: its
	// requests and its clients, /64s or addresses (NetClients1m), those of
	// its clients that look like this one (the same swarm id), and the
	// penalty its clients earned, decaying like theirs. A client that
	// rotates through its network's addresses starts each one clean; its
	// network does not.
	Net               string  `json:"net,omitempty"`
	NetRate1m         int     `json:"net_rate_1m,omitempty"`
	NetClients1m      int     `json:"net_clients_1m,omitempty"`
	NetAlikeRate1m    int     `json:"net_alike_rate_1m,omitempty"`
	NetAlikeClients1m int     `json:"net_alike_clients_1m,omitempty"`
	NetPenalty        float64 `json:"net_penalty,omitempty"`
}

// LoginInfo is what package login knows about an attempt at a login
// endpoint: counts over the last window, this attempt included. Account is a
// pseudonym, never the name.
type LoginInfo struct {
	Attempt        bool   `json:"attempt,omitempty"`
	Endpoint       string `json:"endpoint,omitempty"`
	Account        string `json:"account,omitempty"`
	AccountMissing bool   `json:"account_missing,omitempty"` // the endpoint names a field, the request lacks it
	// Accounts are all the pseudonyms when the login names more than one;
	// AccountAmbiguous says it is shaped to hide which one the app takes.
	Accounts         []string `json:"accounts,omitempty"`
	AccountAmbiguous bool     `json:"account_ambiguous,omitempty"`
	// Client is what the client's counts are kept under, set with
	// privacy.addresses: pseudonymize (its pseudonym), so the other workers
	// count it from the event log under the same name.
	Client          string `json:"client,omitempty"`
	Failed          bool   `json:"failed,omitempty"`
	ClientAttempts  int    `json:"client_attempts,omitempty"`
	ClientFailures  int    `json:"client_failures,omitempty"`
	ClientAccounts  int    `json:"client_accounts,omitempty"`
	AccountFailures int    `json:"account_failures,omitempty"`
	AccountClients  int    `json:"account_clients,omitempty"`
	SwarmAttempts   int    `json:"swarm_attempts,omitempty"`
	SwarmFailures   int    `json:"swarm_failures,omitempty"`
	SwarmAccounts   int    `json:"swarm_accounts,omitempty"`
	// The swarm over login.long_window: a swarm too slow for the window.
	SwarmLongAttempts int `json:"swarm_long_attempts,omitempty"`
	SwarmLongFailures int `json:"swarm_long_failures,omitempty"`
	SwarmLongAccounts int `json:"swarm_long_accounts,omitempty"`
	GlobalAttempts    int `json:"global_attempts,omitempty"`
	GlobalFailures    int `json:"global_failures,omitempty"`
	// Answered: the upstream answered this login (Failed says how). The
	// *Answered counts are the logins it answered: the shares of failures
	// are of these, not of every attempt, as a login tempeh refused itself
	// neither failed nor got in.
	Answered          bool `json:"answered,omitempty"`
	SwarmAnswered     int  `json:"swarm_answered,omitempty"`
	SwarmLongAnswered int  `json:"swarm_long_answered,omitempty"`
	GlobalAnswered    int  `json:"global_answered,omitempty"`
	// What is new about the login's place for its account, once tempeh
	// learned the account's good logins (login.Known): new_country,
	// datacenter, tor, fast_travel. KnownLogins is how many it learned.
	Unusual     []string `json:"unusual,omitempty"`
	KnownLogins int      `json:"known_logins,omitempty"`
	// Good: the upstream answered, and not as the endpoint says a failed
	// login looks: what the other workers learn the account from.
	Good bool `json:"good,omitempty"`
	// Said, not counted as unusual.
	NewNetwork bool `json:"new_network,omitempty"`
	NewDevice  bool `json:"new_device,omitempty"`
	// From another country than the account's last good login: that
	// country, at least how many km apart the two are, the minutes between
	// (fast_travel in Unusual when no one travels that fast).
	TravelFrom    string `json:"travel_from,omitempty"`
	TravelKM      int    `json:"travel_km,omitempty"`
	TravelMinutes int    `json:"travel_minutes,omitempty"`
}

// Waiting room states (RoomInfo.State).
const (
	RoomInside   = "inside"   // it holds a place
	RoomLetIn    = "let_in"   // it took a place now: a free one, or its ticket's turn
	RoomWaiting  = "waiting"  // a ticket, not its turn yet
	RoomDrawing  = "drawing"  // a ticket, waiting to be drawn by lot (waiting_room.queue: random)
	RoomPrequeue = "prequeue" // a ticket, waiting for an event to start (waiting_room.events)
	RoomFull     = "full"     // no place, and it can't wait on a page: 503
	RoomRejected = "rejected" // no place, and no queue (waiting_room.queue: reject): 503
	RoomPassed   = "passed"   // not a browser, and places were free: through, holding none
)

// RoomInfo is what the waiting room said of a request.
type RoomInfo struct {
	State  string `json:"state,omitempty"`
	Ticket int64  `json:"ticket,omitempty"`
	Ahead  int64  `json:"ahead,omitempty"`
	// Waited: let in from the queue, how long its ticket waited, in seconds.
	Waited int64 `json:"waited,omitempty"`
	// Event: the event that holds the room open (waiting_room.events).
	Event string `json:"event,omitempty"`
	// Room: the host's room of its own the request was in
	// (waiting_room.rooms); "" the host's.
	Room string `json:"room,omitempty"`
}

// TravelKMH is how fast the account would have travelled since its last
// good login, at least, in km/h; 0 from the same country or not known.
func (l *LoginInfo) TravelKMH() int {
	if l.TravelKM == 0 {
		return 0
	}
	return l.TravelKM * 60 / max(l.TravelMinutes, 1)
}

// SessionInfo is a session tempeh saw a good login, or an identity
// provider's callback, start: a pseudonym of its cookie, never the cookie,
// and never the account, which stays in memory.
type SessionInfo struct {
	ID  string `json:"id,omitempty"`  // the session the request carries
	Via string `json:"via,omitempty"` // how it started: login or callback
	Age int    `json:"age,omitempty"` // seconds since
	// It comes from another device (User-Agent, TLS fingerprint), another
	// address, than the login.
	DeviceChanged bool `json:"device_changed,omitempty"`
	ClientChanged bool `json:"client_changed,omitempty"`
	// The accounts whose sessions this client and this swarm used over
	// login.window, and the share of logins that failed in the swarm that
	// logged in.
	ClientAccounts      int `json:"client_accounts,omitempty"`
	SwarmAccounts       int `json:"swarm_accounts,omitempty"`
	LoginFailurePercent int `json:"login_failure_percent,omitempty"`
	// Client is the client's key with privacy.addresses: pseudonymize, as
	// in LoginInfo, so the other workers count it under the same name.
	Client string `json:"client,omitempty"`
	// Started are the sessions the answer started, as cookie=pseudonym,
	// and how; Moved the pseudonyms the carried session moved to when the
	// answer set its cookie anew.
	Started    []string `json:"started,omitempty"`
	StartedVia string   `json:"started_via,omitempty"`
	Moved      []string `json:"moved,omitempty"`
	// Ended: the answer deleted the carried session's cookie (a logout).
	Ended bool `json:"ended,omitempty"`
	// LoginUnusual: what was unusual about the good login that started the
	// session it carries (LoginInfo.Unusual).
	LoginUnusual []string `json:"login_unusual,omitempty"`
}

// FailurePercent is the share of logins the upstream answered that
// failed, on all accounts.
func (l *LoginInfo) FailurePercent() int { return Percent(l.GlobalFailures, l.GlobalAnswered) }

// SwarmFailurePercent is the share of the swarm's logins the upstream
// answered that failed, over the window.
func (l *LoginInfo) SwarmFailurePercent() int { return Percent(l.SwarmFailures, l.SwarmAnswered) }

// SwarmLongFailurePercent is the share of the swarm's logins the upstream
// answered that failed, over the long window.
func (l *LoginInfo) SwarmLongFailurePercent() int {
	return Percent(l.SwarmLongFailures, l.SwarmLongAnswered)
}

// Percent is part of whole in percent, at most 100: a failure counted from
// another worker's log can come before its answer.
func Percent(part, whole int) int {
	if whole <= 0 {
		return 0
	}
	return min(part*100/whole, 100)
}

// Header returns a request header by lowercase name.
func (r *Request) Header(name string) string { return r.Headers[name] }

// URI returns path and query as sent by the client.
func (r *Request) URI() string {
	if r.Query == "" {
		return r.Path
	}
	return r.Path + "?" + r.Query
}

// Decode percent-decodes s, tolerating malformed escapes (left as is) and
// treating '+' as a space like form encoding does.
func Decode(s string) string { return decode(s, true) }

func decode(s string, plus bool) string {
	if !strings.Contains(s, "%") && !(plus && strings.Contains(s, "+")) {
		return s
	}
	if plus {
		if d, err := url.QueryUnescape(s); err == nil {
			return d
		}
	} else if d, err := url.PathUnescape(s); err == nil {
		return d
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		switch {
		case plus && s[i] == '+':
			b.WriteByte(' ')
		case s[i] == '%' && i+2 < len(s):
			if v, err := strconv.ParseUint(s[i+1:i+3], 16, 8); err == nil {
				b.WriteByte(byte(v))
				i += 2
				continue
			}
			b.WriteByte(s[i])
		default:
			b.WriteByte(s[i])
		}
	}
	return b.String()
}

// Variants returns the raw value plus its decoded forms (decoded once and
// twice), so rules written against plain text also catch encoded payloads
// such as %252e%252e%252f.
func Variants(s string) []string {
	d1 := Decode(s)
	if d1 == s {
		return []string{s}
	}
	d2 := Decode(d1)
	if d2 == d1 {
		return []string{s, d1}
	}
	return []string{s, d1, d2}
}

// NormalizePath returns the path the way a web server resolves it: decoded
// once, duplicate slashes merged and "." / ".." segments resolved. Rules on
// paths should use this form, or "/%6cogin", "//login" and "/./login" all
// slip past a check for "/login".
func NormalizePath(p string) string {
	d := decode(p, false)
	n := path.Clean("/" + d)
	if strings.HasSuffix(d, "/") && n != "/" {
		n += "/"
	}
	return n
}

// EndpointPath is a path from NormalizePath the way the most lenient
// routers match it: case folded, without ;parameters, "\" as "/", without a
// trailing slash, and "." and ".." resolved after all that. Express and
// ASP.NET ignore case, Tomcat drops ";x=1" before it resolves "/x/..;/mcp"
// to "/mcp", IIS takes "\" for "/": an MCP or login endpoint compared any
// stricter is skipped by one of them. It does not decode again: the path
// is decoded once, as a web server decodes it.
func EndpointPath(p string) string {
	segs := strings.Split(strings.ReplaceAll(p, "\\", "/"), "/")
	for i, s := range segs {
		s, _, _ = strings.Cut(s, ";")
		segs[i] = strings.ToLower(strings.ToUpper(s)) // "ſ" is "s", "K" (Kelvin) is "k"
	}
	return path.Clean("/" + strings.Join(segs, "/"))
}

// PathVariants is Variants for a path, plus its normalized form.
func PathVariants(p string) []string {
	out := []string{p}
	add := func(v string) {
		for _, o := range out {
			if o == v {
				return
			}
		}
		out = append(out, v)
	}
	d1 := decode(p, false)
	add(d1)
	add(decode(d1, false))
	add(NormalizePath(p))
	return out
}

// URIVariants is Variants for path and query, plus the normalized path with
// the raw query.
func (r *Request) URIVariants() []string {
	out := Variants(r.URI())
	n := NormalizePath(r.Path)
	if r.Query != "" {
		n += "?" + r.Query
	}
	for _, o := range out {
		if o == n {
			return out
		}
	}
	return append(out, n)
}

// Activation renders the request as the variables visible to CEL policies.
// It is built once per request; only resp.status is refreshed.
func (r *Request) Activation() map[string]any {
	if r.memo == nil {
		r.memo = &memo{}
	}
	if r.memo.act == nil {
		r.memo.act = r.activation()
	}
	r.memo.act["resp"].(map[string]any)["status"] = r.Status
	return r.memo.act
}

// SetQuery gives a copy of a request another query, and drops what was
// worked out of the one before.
func (r *Request) SetQuery(q string) {
	r.Query, r.QuerySQLi, r.QueryXSS, r.queryRead, r.memo = q, nil, nil, false, nil
}

// InputActivation is Activation with req.sqli and req.xss, for a rule that
// reads them: they are worked out once per request, and for no other. The
// names stay with the request: some of the query is redacted when it is
// kept, and would no longer give them.
func (r *Request) InputActivation() map[string]any {
	act := r.Activation()
	if !r.memo.input {
		r.memo.input = true
		if !r.queryRead && r.QuerySQLi == nil && r.QueryXSS == nil {
			j := queryInjections(r.Query)
			r.QuerySQLi, r.QueryXSS, r.queryRead = j.SQLi, j.XSS, true
		}
		req := act["req"].(map[string]any)
		req["sqli"], req["xss"] = append([]string{}, r.QuerySQLi...), append([]string{}, r.QueryXSS...)
	}
	return act
}

// RouteActivation is what a route's condition sees (policy.RouteFields):
// the request as it arrived, before anything about it is counted.
func (r *Request) RouteActivation() map[string]any {
	names := make([]string, 0, len(r.Headers))
	for k := range r.Headers {
		names = append(names, k)
	}
	return map[string]any{
		"req": map[string]any{
			"ip":              r.ClientIP,
			"method":          r.Method,
			"scheme":          r.Scheme,
			"host":            r.Host,
			"host_normalized": NormalizeHost(r.Host),
			"path":            r.Path,
			"path_decoded":    decode(decode(r.Path, false), false),
			"path_normalized": NormalizePath(r.Path),
			"query":           r.Query,
			"query_decoded":   Decode(Decode(r.Query)),
			"uri":             r.URI(),
			"proto":           r.Proto,
			"ua":              r.Header("user-agent"),
			"headers":         r.Headers,
			"header_names":    names,
			"proxy":           r.Proxy,
			"proxy_proof":     r.ProxyProof,
		},
		"client": map[string]any{
			"ip":      r.ClientIP,
			"country": r.Client.Country,
			"asn":     int64(r.Client.ASN),
			"as_org":  r.Client.ASOrg,
			"hosting": r.Client.Hosting,
			"onion":   r.Client.Onion,
		},
		"tls": map[string]any{
			"present": r.TLS.Present,
			"ja4":     r.TLS.JA4,
			"version": r.TLS.Version,
			"sni":     r.TLS.SNI,
			"alpn":    r.TLS.ALPN,
		},
	}
}

// activation is what rules read as tls: the JA4 in its three parts, and
// what the raw form lists, as 4-digit hex (empty where tempeh did not read
// the hello, or it was too long to keep).
func (t *TLSInfo) activation() map[string]any {
	parts := strings.Split(t.JA4, "_")
	if len(parts) != 3 {
		parts = []string{"", "", ""}
	}
	raw, _ := fingerprint.ParseJA4R(t.JA4R)
	list := func(l []string) []string {
		if l == nil {
			return []string{}
		}
		return l
	}
	return map[string]any{
		"present":      t.Present,
		"ja4":          t.JA4,
		"ja4_a":        parts[0],
		"ja4_b":        parts[1],
		"ja4_c":        parts[2],
		"ja4_r":        t.JA4R,
		"version":      t.Version,
		"sni":          t.SNI,
		"alpn":         t.ALPN,
		"grease":       t.GREASE,
		"cipher_count": t.CipherCount,
		"ciphers":      list(raw.Ciphers),
		"extensions":   list(raw.Extensions),
		"sig_algs":     list(raw.Sigs),
		"rtt_ms":       t.RTTms,
		"group":        t.Group,
		"pq":           t.PQ,
		"pq_offered":   t.PQOffered,
	}
}

func (r *Request) activation() map[string]any {
	names := make([]string, 0, len(r.Headers))
	for k := range r.Headers {
		names = append(names, k)
	}
	return map[string]any{
		"req": map[string]any{
			"id":              r.ID,
			"ip":              r.ClientIP,
			"method":          r.Method,
			"scheme":          r.Scheme,
			"host":            r.Host,
			"host_normalized": NormalizeHost(r.Host),
			"path":            r.Path,
			"path_decoded":    decode(decode(r.Path, false), false),
			"path_normalized": NormalizePath(r.Path),
			"query":           r.Query,
			"query_decoded":   Decode(Decode(r.Query)),
			"uri":             r.URI(),
			"proto":           r.Proto,
			"ua":              r.Header("user-agent"),
			"headers":         r.Headers,
			"header_names":    names,
			"bad_base64":      append([]string{}, badBase64(r)...),
			"sqli":            []string{}, // InputActivation
			"xss":             []string{},
			"robots":          r.Robots,
			"labyrinth":       r.Labyrinth,
			"route":           r.Route,
			"cost":            r.Cost,
			"backend":         r.Backend,
			"proxy":           r.Proxy,
			"proxy_proof":     r.ProxyProof,
		},
		"tls": r.TLS.activation(),
		"tcp": map[string]any{
			"present":     r.TCP.Present,
			"fingerprint": r.TCP.Fingerprint,
			"os":          r.TCP.OS,
			"ttl":         r.TCP.TTL,
			"hops":        r.TCP.Hops,
			"mss":         r.TCP.MSS,
			"rtt_ms":      r.TCP.RTTms,
		},
		"h2": map[string]any{
			"present":       r.HTTP2.Present,
			"fingerprint":   r.HTTP2.Fingerprint,
			"settings":      r.HTTP2.Settings,
			"window_update": r.HTTP2.WindowUpdate,
			"priorities":    r.HTTP2.Priorities,
			"pseudo_order":  r.HTTP2.PseudoOrder,
			"header_order":  append([]string{}, r.HTTP2.HeaderOrder...),
		},
		"h1": map[string]any{
			"present":      r.HTTP1.Present,
			"fingerprint":  r.HTTP1.Fingerprint,
			"header_order": append([]string{}, r.HTTP1.HeaderOrder...),
			"host_first":   len(r.HTTP1.HeaderOrder) > 0 && strings.EqualFold(r.HTTP1.HeaderOrder[0], "host"),
		},
		"client": map[string]any{
			"ip":                   r.ClientIP,
			"ua_family":            r.Client.UAFamily,
			"category":             r.Client.Category,
			"bot":                  r.Client.Bot,
			"bot_verified":         r.Client.BotVerified,
			"verified_by":          r.Client.VerifiedBy,
			"verifiable":           r.Client.Verifiable,
			"bot_refuted":          r.Client.BotRefuted,
			"operator":             r.Client.Operator,
			"ai_purpose":           r.Client.AIPurpose,
			"signature_agent":      r.Client.SignatureAgent,
			"operator_rate_1m":     r.Client.OperatorRate1m,
			"claims_browser":       r.Client.ClaimsBrowser,
			"bot_score":            r.Client.BotScore,
			"ua_tls_mismatch":      r.Client.UATLSMismatch,
			"browser_gaps":         append([]string{}, r.Client.BrowserGaps...),
			"ua_os_mismatch":       r.Client.UAOSMismatch,
			"ua_h2_mismatch":       r.Client.UAH2Mismatch,
			"rtt_gap_ms":           r.Client.RTTGapms,
			"header_hash":          r.Client.HeaderHash,
			"returning":            r.Client.Returning,
			"onion":                r.Client.Onion,
			"country":              r.Client.Country,
			"asn":                  int64(r.Client.ASN),
			"as_org":               r.Client.ASOrg,
			"hosting":              r.Client.Hosting,
			"feeds":                append([]string{}, r.Client.Feeds...),
			"lookups":              lookupVars(r.Client.Lookups),
			"rate_1m":              r.Client.Rate1m,
			"errors_1m":            r.Client.Errors1m,
			"not_found_1m":         r.Client.NotFound1m,
			"distinct_paths_1m":    r.Client.DistinctPaths1m,
			"cost_1m":              r.Client.Cost1m,
			"early_retries_1m":     r.Client.EarlyRetries1m,
			"penalty":              r.Client.Penalty,
			"net":                  r.Client.Net,
			"net_rate_1m":          r.Client.NetRate1m,
			"net_clients_1m":       r.Client.NetClients1m,
			"net_alike_rate_1m":    r.Client.NetAlikeRate1m,
			"net_alike_clients_1m": r.Client.NetAlikeClients1m,
			"net_penalty":          r.Client.NetPenalty,
		},
		"mcp": map[string]any{
			"endpoint":         r.MCP.Endpoint != "",
			"name":             r.MCP.Endpoint,
			"kind":             r.MCP.Kind,
			"method":           first(r.MCP.Methods),
			"methods":          append([]string{}, r.MCP.Methods...),
			"tools":            append([]string{}, r.MCP.Tools...),
			"resources":        append([]string{}, r.MCP.Resources...),
			"prompts":          append([]string{}, r.MCP.Prompts...),
			"batch":            r.MCP.Batch,
			"valid":            r.MCP.Valid,
			"session":          r.MCP.Session,
			"protocol_version": r.MCP.ProtocolVersion,
			"rate_1m":          r.MCP.Rate1m,
		},
		"api": map[string]any{
			"checked":        r.API.Name != "",
			"name":           r.API.Name,
			"operation":      r.API.Operation,
			"unknown":        r.API.Unknown != "",
			"violations":     append([]string{}, r.API.Violations...),
			"body_unchecked": r.API.BodyUnchecked,
		},
		"login": map[string]any{
			"attempt":                    r.Login.Attempt,
			"endpoint":                   r.Login.Endpoint,
			"account":                    r.Login.Account,
			"account_missing":            r.Login.AccountMissing,
			"account_ambiguous":          r.Login.AccountAmbiguous,
			"client_attempts":            r.Login.ClientAttempts,
			"client_failures":            r.Login.ClientFailures,
			"client_accounts":            r.Login.ClientAccounts,
			"account_failures":           r.Login.AccountFailures,
			"account_clients":            r.Login.AccountClients,
			"swarm_attempts":             r.Login.SwarmAttempts,
			"swarm_failures":             r.Login.SwarmFailures,
			"swarm_failure_percent":      r.Login.SwarmFailurePercent(),
			"swarm_accounts":             r.Login.SwarmAccounts,
			"swarm_long_attempts":        r.Login.SwarmLongAttempts,
			"swarm_long_failures":        r.Login.SwarmLongFailures,
			"swarm_long_accounts":        r.Login.SwarmLongAccounts,
			"swarm_long_failure_percent": r.Login.SwarmLongFailurePercent(),
			"global_attempts":            r.Login.GlobalAttempts,
			"global_failures":            r.Login.GlobalFailures,
			"global_failure_percent":     r.Login.FailurePercent(),
			"unusual":                    append([]string{}, r.Login.Unusual...),
			"known_logins":               r.Login.KnownLogins,
			"new_network":                r.Login.NewNetwork,
			"new_device":                 r.Login.NewDevice,
			"travel_from":                r.Login.TravelFrom,
			"travel_kmh":                 r.Login.TravelKMH(),
		},
		"session": map[string]any{
			"known":                 r.Session.ID != "",
			"via":                   r.Session.Via,
			"age":                   r.Session.Age,
			"device_changed":        r.Session.DeviceChanged,
			"client_changed":        r.Session.ClientChanged,
			"client_accounts":       r.Session.ClientAccounts,
			"swarm_accounts":        r.Session.SwarmAccounts,
			"login_failure_percent": r.Session.LoginFailurePercent,
			"login_unusual":         append([]string{}, r.Session.LoginUnusual...),
		},
		"anomaly": map[string]any{
			"host":    r.Anomaly.Host,
			"route":   r.Anomaly.Route,
			"metrics": append([]string{}, r.Anomaly.Metrics...),
			"new":     append([]string{}, r.Anomaly.New...),
		},
		"swarm": map[string]any{
			"id":          r.Swarm.ID,
			"rate_1m":     r.Swarm.Rate1m,
			"ips_1m":      r.Swarm.IPs1m,
			"uris_1m":     r.Swarm.URIs1m,
			"per_ip":      r.Swarm.PerIP,
			"spread":      r.Swarm.Spread,
			"cookieless":  r.Swarm.Cookieless,
			"refererless": r.Swarm.Refererless,
			"cleared":     r.Swarm.Cleared,
			"returning":   r.Swarm.Returning,
			"blocked":     r.Swarm.Blocked,
			"penalty":     r.Swarm.Penalty,
			"cost_1m":     r.Swarm.Cost1m,
		},
		"body": map[string]any{
			"type":         r.Body.Type,
			"length":       r.Body.Length,
			"fields":       append([]string{}, r.Body.Fields...),
			"field_count":  r.Body.FieldCount,
			"files":        r.Body.Files,
			"depth":        r.Body.Depth,
			"part_headers": r.Body.PartHeaders,
			"complete":     r.Body.Complete,
			"text":         r.bodyText,
			"sqli":         append([]string{}, r.Body.SQLi...),
			"xss":          append([]string{}, r.Body.XSS...),
		},
		"resp": map[string]any{
			"status": r.Status,
		},
	}
}

func first(s []string) string {
	if len(s) == 0 {
		return ""
	}
	return s[0]
}

// NormalizeHost is a Host header as a site's name: lowercase, without the
// port and a trailing dot. Rules that decide by host want it, because a
// proxy behind tempeh serves "SHOP.example:443." like "shop.example". Anything
// that is not a plausible host name or IP address becomes "", so junk headers
// never get stats of their own.
func NormalizeHost(h string) string {
	h = strings.ToLower(h)
	if host, _, err := net.SplitHostPort(h); err == nil {
		h = host
	}
	h = strings.TrimSuffix(strings.TrimSuffix(strings.TrimPrefix(h, "["), "]"), ".")
	if h == "" || len(h) > 253 {
		return ""
	}
	if a, err := netip.ParseAddr(h); err == nil {
		if a.Zone() != "" {
			return "" // "fe80::1%eth0": no site's name, and the zone can be anything
		}
		return h
	}
	for i := 0; i < len(h); i++ {
		c := h[i]
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' && c != '.' && c != '_' {
			return ""
		}
	}
	return h
}

// MemoAny is Memo for any value: f(r) for key, computed once per request.
// The same caveat holds: f must not depend on Status, or key must say
// which phase it is for.
func (r *Request) MemoAny(key string, f func(*Request) any) any {
	if r.memo == nil {
		r.memo = &memo{}
	}
	if v, ok := r.memo.other[key]; ok {
		return v
	}
	if r.memo.other == nil {
		r.memo.other = make(map[string]any, 2)
	}
	v := f(r)
	r.memo.other[key] = v
	return v
}

// AnomalyInfo is what tempeh learned of a host's traffic says of a request
// (internal/learn), for rules, with anomalies.signal on.
type AnomalyInfo struct {
	// Host and Route say whether the request's host, and its route, have
	// an anomaly open now: traffic far from what is normal for the hour.
	Host  bool `json:"host,omitempty"`
	Route bool `json:"route,omitempty"`
	// Metrics are the metrics of those anomalies: "requests", "status_4xx",
	// "novel_network" and so on.
	Metrics []string `json:"metrics,omitempty"`
	// New are the kinds of what the request brings that the host's good
	// traffic never brought: "country", "network", "ja4", "ua_family".
	// Only once the host has learned a week: before, everything is new.
	New []string `json:"new,omitempty"`
}

// MaxBodyText is how much of a body the rules read as body.text.
const MaxBodyText = 4 << 10

// SetBodyText gives the rules the start of the body as text (body.text):
// at most MaxBodyText bytes, a form's decoded, what is not UTF-8 dropped.
// It is the request's own and leaves with it: never in a Snapshot, never
// stored, shipped or shown.
func (r *Request) SetBodyText(data []byte, typ string) {
	if len(data) > MaxBodyText {
		data = data[:MaxBodyText]
	}
	s := string(data)
	if typ == "form" {
		s = formUnescape(s)
	}
	r.bodyText = strings.ToValidUTF8(s, "")
	// The activation, if one was made, read it without. Call it before the
	// rules run: a fresh memo after them would count the request's
	// correlations again.
	r.memo = nil
}

// formUnescape decodes a form as url.QueryUnescape does, '+' as a space
// and %XX as its byte, but leaves an escape that is none as it is (a
// lone %, %zz, a %4 the 4 KB cut through): QueryUnescape refuses the
// whole text then, and one stray % would hide every value from the rules.
func formUnescape(s string) string {
	if !strings.ContainsAny(s, "%+") {
		return s
	}
	b := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case c == '+':
			b = append(b, ' ')
		case c == '%' && i+2 < len(s) && ishex(s[i+1]) && ishex(s[i+2]):
			b = append(b, unhex(s[i+1])<<4|unhex(s[i+2]))
			i += 2
		default:
			b = append(b, c)
		}
	}
	return string(b)
}

func ishex(c byte) bool {
	return '0' <= c && c <= '9' || 'a' <= c && c <= 'f' || 'A' <= c && c <= 'F'
}

func unhex(c byte) byte {
	switch {
	case c >= 'a':
		return c - 'a' + 10
	case c >= 'A':
		return c - 'A' + 10
	}
	return c - '0'
}
