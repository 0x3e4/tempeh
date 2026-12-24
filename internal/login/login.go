// Package login watches login endpoints for credential stuffing: many
// accounts from one client, many clients on one account, a swarm working
// through a list. It decides nothing. It counts, and rules see the counts as
// login.* before the request reaches the upstream, so a verdict can come
// before an expensive password hash.
//
// A swarm is counted over a long window too, a day, for the ones that try a
// few accounts every window and keep it up.
//
// Accounts are pseudonyms: an HMAC of the name, never the name, in memory as
// in the event log. Counts fade with the window, so nobody is locked out for
// good. Every worker counts the decisions of the others too, from the event
// logs, so they agree without Redis.
package login

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"hash/fnv"
	"io"
	"math"
	"mime/multipart"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	reqbody "github.com/0x3e4/tempeh/internal/body"
	"github.com/0x3e4/tempeh/internal/engine"
)

// Endpoint is a login form or API.
type Endpoint struct {
	Host   string `yaml:"host"`   // optional; *.domain for the subdomains
	Path   string `yaml:"path"`   // the normalized path
	Method string `yaml:"method"` // default POST
	// Account names the field that holds the account, in a form or JSON
	// body: "email", or "user.email" for a nested one.
	Account string `yaml:"account"`
	// FailureStatus are the statuses of a failed login. Default: 401, 403.
	FailureStatus []int `yaml:"failure_status"`
	// What else tells a failed login from a good one, for apps and
	// identity providers that answer both with the same status (docs
	// "Logins"). SuccessStatus: the statuses of a good login; any other
	// below 500 (but 429) failed. FailureLocation: text a redirect's
	// Location holds when it failed (/login?error). FailureBody: text the
	// first 64 KiB of the answer hold when it failed.
	SuccessStatus   []int  `yaml:"success_status"`
	FailureLocation string `yaml:"failure_location"`
	FailureBody     string `yaml:"failure_body"`
	// IdP fills in what an identity provider's login takes, unless set:
	// keycloak, authentik or adfs (presets).
	IdP string `yaml:"idp"`
	// Concurrency bounds the logins at the upstream at once, because each
	// one costs a password hash. Those over it get 429. 0: no bound.
	Concurrency int `yaml:"concurrency"`

	slots chan struct{}
}

var validPath = regexp.MustCompile(`^/\S*$`)

// Check validates the endpoint and fills in its defaults.
func (e *Endpoint) Check() error {
	if !validPath.MatchString(e.Path) {
		return fmt.Errorf("login: path %q must start with /", e.Path)
	}
	if e.IdP != "" {
		p, ok := presets[strings.ToLower(e.IdP)]
		if !ok {
			return fmt.Errorf("login: %s: idp %q: keycloak, authentik or adfs", e.Path, e.IdP)
		}
		if e.Account == "" {
			e.Account = p.account
		}
		if len(e.SuccessStatus) == 0 && e.FailureLocation == "" && e.FailureBody == "" {
			e.SuccessStatus, e.FailureLocation, e.FailureBody = p.success, p.location, p.body
		}
	}
	for _, s := range append(slices.Clone(e.FailureStatus), e.SuccessStatus...) {
		if s < 100 || s > 599 {
			return fmt.Errorf("login: %s: %d is no HTTP status", e.Path, s)
		}
	}
	if len(e.FailureBody) > 200 || len(e.FailureLocation) > 200 {
		return fmt.Errorf("login: %s: failure_body and failure_location are at most 200 characters", e.Path)
	}
	if e.Method == "" {
		e.Method = "POST"
	}
	e.Method = strings.ToUpper(e.Method)
	if len(e.FailureStatus) == 0 {
		e.FailureStatus = []int{401, 403}
	}
	if e.Concurrency < 0 {
		return fmt.Errorf("login: %s: concurrency must not be negative", e.Path)
	}
	e.Host = strings.ToLower(e.Host)
	return nil
}

// Name names the endpoint for people.
func (e *Endpoint) Name() string { return e.Host + e.Path }

func (e *Endpoint) matches(host, method, path string) bool {
	return matchesAt(e.Host, e.Method, e.Path, host, method, path)
}

// matchesAt says whether a request is for the host, method and path of an
// endpoint: paths as lenient routers read them, *.domain for subdomains.
func matchesAt(eHost, eMethod, ePath, host, method, path string) bool {
	if engine.EndpointPath(ePath) != engine.EndpointPath(path) || !strings.EqualFold(eMethod, method) {
		return false
	}
	if rest, ok := strings.CutPrefix(eHost, "*."); ok {
		return strings.HasSuffix(host, "."+rest)
	}
	return eHost == "" || eHost == host
}

// preset is what an identity provider's login form takes and how it
// answers a failed login, in its stock theme: an assumption to check with
// one wrong password (docs "Logins").
type preset struct {
	account  string
	success  []int
	location string
	body     string
}

var presets = map[string]preset{
	// The login form posts username and password; a failed one shows the
	// form again, with the error under the field.
	"keycloak": {account: "username", body: `id="input-error"`},
	// The flow executor answers 200 either way; a challenge that failed
	// carries response_errors.
	"authentik": {account: "uid_field", body: `"response_errors"`},
	// Forms sign-in posts UserName; a good one redirects, a failed one
	// shows the form again.
	"adfs": {account: "UserName", success: []int{302}},
}

// Answer is what the upstream said to a login.
type Answer struct {
	Status   int
	Location string
	Body     []byte // the start of it, as sent
	Encoding string // its Content-Encoding
}

// MaxAnswerBody is how much of an answer FailureBody looks at.
const MaxAnswerBody = 64 << 10

// ReadsBody says whether telling a failed login needs the answer's body.
func (e *Endpoint) ReadsBody() bool { return e.FailureBody != "" }

// Failed says whether the upstream's answer is a failed login. A status in
// FailureStatus is; a server error or 429 is not, as it says nothing about
// the password; else a status outside SuccessStatus, a redirect to
// FailureLocation or a body holding FailureBody is.
func (e *Endpoint) Failed(a Answer) bool {
	switch {
	case slices.Contains(e.FailureStatus, a.Status):
		return true
	case a.Status >= 500 || a.Status == 429:
		return false
	case len(e.SuccessStatus) > 0 && !slices.Contains(e.SuccessStatus, a.Status):
		return true
	case e.FailureLocation != "" && a.Status/100 == 3 && strings.Contains(a.Location, e.FailureLocation):
		return true
	case e.FailureBody != "":
		return bytes.Contains(inflated(a.Body, a.Encoding), []byte(e.FailureBody))
	}
	return false
}

// FailureSays is what tells a failed login, in words, as Failed reads it:
// "status 401 or 403, any status but 200, or a redirect to /login?error".
func (e *Endpoint) FailureSays() string {
	statuses := func(s []int) string {
		words := make([]string, len(s))
		for i, n := range s {
			words[i] = strconv.Itoa(n)
		}
		if len(words) < 2 {
			return strings.Join(words, "")
		}
		return strings.Join(words[:len(words)-1], ", ") + " or " + words[len(words)-1]
	}
	var says []string
	if len(e.FailureStatus) > 0 {
		says = append(says, "status "+statuses(e.FailureStatus))
	}
	if len(e.SuccessStatus) > 0 {
		says = append(says, "any status but "+statuses(e.SuccessStatus))
	}
	// A text that carries its own quotes (a JSON key) gets no more.
	quoted := func(s string) string {
		if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
			return s
		}
		return "“" + s + "”"
	}
	if e.FailureLocation != "" {
		says = append(says, "a redirect to "+quoted(e.FailureLocation))
	}
	if e.FailureBody != "" {
		says = append(says, "an answer holding "+quoted(e.FailureBody))
	}
	if len(says) < 2 {
		return strings.Join(says, "")
	}
	// A comma before the last "or": the statuses have one of their own.
	return strings.Join(says[:len(says)-1], ", ") + ", or " + says[len(says)-1]
}

// Acquire takes a place at the upstream. It reports false when they are all
// taken. Release gives it back.
func (e *Endpoint) Acquire() bool {
	if e.slots == nil {
		return true
	}
	select {
	case e.slots <- struct{}{}:
		return true
	default:
		return false
	}
}

// Release gives back what Acquire took.
func (e *Endpoint) Release() {
	if e.slots != nil {
		<-e.slots
	}
}

// Accounts reads the accounts a login names, from a body tempeh read
// completely and from the query. It reads them as leniently as the apps
// behind it do, or a client could hide the account from tempeh and still
// log in: PHP and Rails take ";" and a broken "%zz" in a form, ASP.NET
// binds "Email" to email, and many apps read the query as well.
//
// Each distinct value is an account: which one the app takes is the app's
// business, so each one counts. ambiguous says the request is shaped to
// hide which: more than one value, or a body without one next to a query
// with one (a decoy in the query, the real name where tempeh can't read
// it). Values are folded, so "Me@Example.com " is one account.
func Accounts(body []byte, contentType, contentEncoding, query, field string) (names []string, ambiguous bool) {
	if field == "" {
		return nil, false
	}
	var vals []string
	sent := len(body) > 0
	body = inflated(body, contentEncoding)
	// The type as the body inspector reads it: as leniently as the most
	// lenient backend (PHP takes "application/x-www-form-urlencoded,x" for
	// a form, Go's mime does not), so no backend reads a name tempeh missed.
	kind := ""
	if len(body) > 0 {
		kind = reqbody.MediaType(contentType)
	}
	switch kind {
	case "form":
		vals = formValues(string(body), field)
	case "multipart":
		b, ok, two := reqbody.Boundary(contentType)
		if two {
			ambiguous = true // each backend would read other parts
		} else if ok {
			vals = multipartValues(body, b, field)
		}
	case "json":
		vals = jsonValues(body, field)
	}
	inBody := len(vals)
	// Beyond maxAccounts values, the ones at both ends are kept, as sent:
	// frameworks bind the first (Go, Flask) or the last (PHP, Rails,
	// Django), so eight decoys in front can't push the real name out.
	qvals := ends(formValues(query, field), 2)
	vals = append(ends(vals, maxAccounts-len(qvals)), qvals...)
	seen := map[string]bool{}
	for _, v := range vals {
		v = strings.ToLower(strings.ToUpper(strings.TrimSpace(v))) // "ſ" is "s"
		if v != "" && len(v) <= 320 && !seen[v] {
			seen[v] = true
			names = append(names, v)
		}
	}
	sort.Strings(names)
	return names, ambiguous || len(names) > 1 || sent && inBody == 0 && len(names) > 0
}

// maxAccounts bounds the accounts one request counts for.
const maxAccounts = 8

// ends keeps up to n of vals: the first and the last ones, taken before
// folding and deduplication, which would put a value sent in the middle and
// again last in its middle place.
func ends(vals []string, n int) []string {
	if len(vals) <= n {
		return vals
	}
	h := (n + 1) / 2
	return append(append([]string(nil), vals[:h]...), vals[len(vals)-(n-h):]...)
}

// maxAccountBody bounds what is inflated to find an account.
const maxAccountBody = 64 << 10

func inflated(body []byte, encoding string) []byte {
	var r io.Reader
	switch strings.ToLower(strings.TrimSpace(encoding)) {
	case "", "identity":
		return body
	case "gzip", "x-gzip":
		gz, err := gzip.NewReader(bytes.NewReader(body))
		if err != nil {
			return nil
		}
		r = gz
	case "deflate":
		zr, err := zlib.NewReader(bytes.NewReader(body))
		if err != nil {
			r = flate.NewReader(bytes.NewReader(body)) // raw deflate, as some clients send it
		} else {
			r = zr
		}
	default:
		return nil
	}
	out, _ := io.ReadAll(io.LimitReader(r, maxAccountBody))
	return out
}

// formValues reads field from a form or query: pairs split at & and ;,
// names compared without case, values decoded where they decode.
func formValues(form, field string) []string {
	var out []string
	for _, pair := range strings.FieldsFunc(form, func(r rune) bool { return r == '&' || r == ';' }) {
		k, v, _ := strings.Cut(pair, "=")
		if strings.EqualFold(unescape(k), field) {
			out = append(out, unescape(v))
		}
	}
	return out
}

func unescape(s string) string {
	if d, err := url.QueryUnescape(s); err == nil {
		return d
	}
	return strings.ReplaceAll(s, "+", " ")
}

func multipartValues(body []byte, boundary, field string) []string {
	if boundary == "" {
		return nil
	}
	mr := multipart.NewReader(bytes.NewReader(body), boundary)
	var out []string
	for range 100 {
		p, err := mr.NextPart()
		if err != nil {
			break
		}
		if p.FileName() == "" && strings.EqualFold(p.FormName(), field) {
			v, _ := io.ReadAll(io.LimitReader(p, 1024))
			out = append(out, string(v))
		}
		p.Close()
	}
	return out
}

// jsonValues follows a dotted field through objects, matching names
// without case: every object key that folds to the segment is followed.
func jsonValues(body []byte, field string) []string {
	var root any
	if json.Unmarshal(body, &root) != nil {
		return nil
	}
	cur := []any{root}
	for _, seg := range strings.Split(field, ".") {
		var next []any
		for _, c := range cur {
			m, ok := c.(map[string]any)
			if !ok {
				continue
			}
			for k, v := range m {
				if strings.EqualFold(k, seg) {
					next = append(next, v)
				}
			}
		}
		cur = next
	}
	var out []string
	for _, c := range cur {
		if s, ok := c.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

// maxKeys bounds each table: an attack is the moment it would grow, and a
// key dropped early only counts lower. The long table's entries hold 50
// counts instead of 4, and a client that makes up a new look with every
// login gets a swarm of its own each time, so it keeps fewer: a swarm worth
// a day's count comes back often enough to stay.
const (
	maxKeys     = 200_000
	maxLongKeys = 50_000
	maxSeen     = 256
)

// entry counts over a table's n buckets and the one before them, which is
// weighted by how much of it is still inside the window. seen holds who
// else came along: the accounts of a client, the clients of an account,
// each with the bucket it was last seen in.
type entry struct {
	slot     int64 // the newest bucket
	attempts []int // [0] the newest bucket, [i] the one i before it: n+1
	failures []int
	// answered are the logins the upstream answered, failed or not (nil
	// until one): a share of failures is of these, as a login tempeh
	// refused itself was neither.
	answered []int
	seen     map[uint32]int64
}

func (e *entry) rotate(slot int64, n int) {
	d := slot - e.slot
	switch {
	case d <= 0:
		return
	case d > int64(n):
		clear(e.attempts)
		clear(e.failures)
		clear(e.answered)
	default:
		k := int(d)
		for _, v := range [][]int{e.attempts, e.failures, e.answered} {
			if len(v) == 0 {
				continue
			}
			copy(v[k:], v[:len(v)-k])
			clear(v[:k])
		}
	}
	e.slot = slot
}

// table counts per key over a window of n buckets. The short window has
// one, as an older window weighted by what is left of it is good enough
// for minutes; the long one has 24, so a burst leaves it bucket by bucket
// instead of lingering a whole second window. A table without a map is
// off: it counts nothing and reads zero.
type table struct {
	mu     sync.Mutex
	m      map[string]*entry
	bucket time.Duration
	n      int
	max    int // keys at most
}

func (t *table) init(window time.Duration, n, max int) {
	t.m, t.bucket, t.n, t.max = map[string]*entry{}, window/time.Duration(n), n, max
}

// at is the bucket a time falls in and how far into it it is.
func (t *table) at(now time.Time) (int64, float64) {
	b := int64(t.bucket)
	ns := now.UnixNano()
	return ns / b, float64(ns%b) / float64(b)
}

func (t *table) entry(key string, slot int64) *entry {
	e := t.m[key]
	if e == nil {
		if len(t.m) >= t.max {
			n := 0
			for k, old := range t.m {
				if old.slot < slot-int64(t.n) || n == 64 {
					delete(t.m, k)
					break
				}
				n++
			}
		}
		counts := make([]int, 2*(t.n+1))
		e = &entry{slot: slot, attempts: counts[:t.n+1], failures: counts[t.n+1:]}
		t.m[key] = e
	}
	e.rotate(slot, t.n)
	return e
}

func hash(s string) uint32 {
	h := fnv.New32a()
	h.Write([]byte(s))
	return h.Sum32()
}

// add counts an attempt or a failure in the bucket it happened in. An event
// older than the window and the bucket before it counts for nothing. key ""
// counts nothing.
func (t *table) add(key, other string, now time.Time, failure bool) {
	if key == "" || t.m == nil {
		return
	}
	slot, _ := t.at(now)
	t.mu.Lock()
	defer t.mu.Unlock()
	e := t.entry(key, slot)
	i := int(e.slot - slot)
	if i < 0 || i > t.n {
		return
	}
	if failure {
		e.failures[i]++
		return
	}
	e.attempts[i]++
	e.see(other, slot)
}

// answer counts a login the upstream answered, in the bucket it happened
// in.
func (t *table) answer(key string, now time.Time) {
	if key == "" || t.m == nil {
		return
	}
	slot, _ := t.at(now)
	t.mu.Lock()
	defer t.mu.Unlock()
	e := t.entry(key, slot)
	i := int(e.slot - slot)
	if i < 0 || i > t.n {
		return
	}
	if e.answered == nil {
		e.answered = make([]int, t.n+1)
	}
	e.answered[i]++
}

// note records other under key without counting an attempt: the second
// account one login names.
func (t *table) note(key, other string, now time.Time) {
	if key == "" || t.m == nil {
		return
	}
	slot, _ := t.at(now)
	t.mu.Lock()
	defer t.mu.Unlock()
	if e := t.entry(key, slot); e.slot-slot >= 0 && e.slot-slot <= int64(t.n) {
		e.see(other, slot)
	}
}

func (e *entry) see(other string, slot int64) {
	if other == "" {
		return
	}
	if e.seen == nil {
		e.seen = map[uint32]int64{}
	}
	if len(e.seen) < maxSeen {
		e.seen[hash(other)] = max(e.seen[hash(other)], slot)
	} else if _, ok := e.seen[hash(other)]; ok {
		e.seen[hash(other)] = slot
	}
}

// counts are a key's counts over the last window.
type counts struct {
	attempts, failures, answered, seen int
}

// read returns the counts over the last window, as of now.
func (t *table) read(key string, now time.Time) (c counts) {
	if key == "" || t.m == nil {
		return c
	}
	slot, into := t.at(now)
	t.mu.Lock()
	defer t.mu.Unlock()
	e := t.m[key]
	if e == nil {
		return c
	}
	e.rotate(slot, t.n)
	weigh := func(v []int) int {
		if len(v) == 0 {
			return 0
		}
		sum := 0
		for _, c := range v[:t.n] {
			sum += c
		}
		return sum + int(math.Round(float64(v[t.n])*(1-into)))
	}
	for k, s := range e.seen {
		if s >= slot-int64(t.n) {
			c.seen++
		} else {
			delete(e.seen, k)
		}
	}
	c.attempts, c.failures, c.answered = weigh(e.attempts), weigh(e.failures), weigh(e.answered)
	return c
}

// Tracker counts per client, account, swarm and endpoint.
type Tracker struct {
	endpoints    []*Endpoint
	window, long time.Duration
	key          []byte

	clients, accounts, swarms, global table
	// swarmsLong counts the swarms over the long window, when there is one.
	swarmsLong table
	// sess follows the sessions logins start (session.go); nil: off.
	sess *sessions
}

// longBuckets is how many buckets the long window has.
const longBuckets = 24

// MaxLongWindow bounds the long window.
const MaxLongWindow = 7 * 24 * time.Hour

// New tracks the endpoints. key makes pseudonyms: without it a stolen event
// log could be tried against a list of addresses. Workers must share it.
func New(endpoints []Endpoint, window time.Duration, key []byte) *Tracker {
	t := &Tracker{window: window, key: key}
	for _, tb := range []*table{&t.clients, &t.accounts, &t.swarms, &t.global} {
		tb.init(window, 1, maxKeys)
	}
	// Its own copy: the slots are no setting, and in the configuration's they
	// would look like one that changed on every reload.
	endpoints = slices.Clone(endpoints)
	for i := range endpoints {
		e := &endpoints[i]
		if e.Concurrency > 0 {
			e.slots = make(chan struct{}, e.Concurrency)
		}
		t.endpoints = append(t.endpoints, e)
	}
	return t
}

// WithLong counts each swarm over d as well: a swarm that tries a few
// accounts every window and never stops stays under every count of the
// window, not under these. Only the swarm gets a long window. One for an
// account would let anyone who knows a name keep its owner's logins
// suspicious for a day, and one for a client would add up the people
// behind an office's address. d no longer than the window turns it off.
// Call it before the tracker counts.
func (t *Tracker) WithLong(d time.Duration) *Tracker {
	if d > t.window {
		t.long = min(d, MaxLongWindow)
		t.swarmsLong.init(t.long, longBuckets, maxLongKeys)
	}
	return t
}

// Long is the long window, 0 when it is off.
func (t *Tracker) Long() time.Duration {
	if t == nil {
		return 0
	}
	return t.long
}

// Match finds the endpoint a request is for. host is normalized, as
// stats.Host makes it, and path as engine.NormalizePath does.
func (t *Tracker) Match(host, method, path string) *Endpoint {
	if t == nil {
		return nil
	}
	for _, e := range t.endpoints {
		if e.matches(host, method, path) {
			return e
		}
	}
	return nil
}

// Account turns a name into its pseudonym.
func (t *Tracker) Account(name string) string {
	if name == "" {
		return ""
	}
	m := hmac.New(sha256.New, t.key)
	m.Write([]byte(name))
	return hex.EncodeToString(m.Sum(nil)[:8])
}

// count counts one login: once for the client, its swarm and the
// endpoint, and once for each account it names, so a decoy beside the real
// name doesn't make a new account of the pair.
func (t *Tracker) count(name, client string, accounts []string, swarm string, now time.Time, failure bool) {
	first := ""
	if len(accounts) > 0 {
		first = accounts[0]
	}
	t.clients.add(client, first, now, failure)
	t.swarms.add(swarm, first, now, failure)
	t.swarmsLong.add(swarm, first, now, failure)
	t.global.add(name, first, now, failure)
	for i, a := range accounts {
		t.accounts.add(a, client, now, failure)
		if i > 0 && !failure {
			t.clients.note(client, a, now)
			t.swarms.note(swarm, a, now)
			t.swarmsLong.note(swarm, a, now)
			t.global.note(name, a, now)
		}
	}
}

// accountsOf lists the pseudonyms of a login.
func accountsOf(l *engine.LoginInfo) []string {
	if len(l.Accounts) > 0 {
		return l.Accounts
	}
	if l.Account != "" {
		return []string{l.Account}
	}
	return nil
}

// Attempt counts a login naming one account (or none) and returns the
// signals for the rules, this attempt included.
func (t *Tracker) Attempt(e *Endpoint, client, account, swarm string, now time.Time) engine.LoginInfo {
	var accounts []string
	if account != "" {
		accounts = []string{account}
	}
	return t.AttemptAll(e, client, accounts, swarm, now)
}

// AttemptAll counts a login naming accounts, pseudonyms all. The account
// signals are those of the most attacked of them.
func (t *Tracker) AttemptAll(e *Endpoint, client string, accounts []string, swarm string, now time.Time) engine.LoginInfo {
	name := e.Name()
	t.count(name, client, accounts, swarm, now, false)
	l := engine.LoginInfo{Attempt: true, Endpoint: name}
	if len(accounts) > 0 {
		l.Account = accounts[0]
	}
	if len(accounts) > 1 {
		l.Accounts = accounts
	}
	c := t.clients.read(client, now)
	l.ClientAttempts, l.ClientFailures, l.ClientAccounts = c.attempts, c.failures, c.seen
	for _, a := range accounts {
		c := t.accounts.read(a, now)
		l.AccountFailures, l.AccountClients = max(l.AccountFailures, c.failures), max(l.AccountClients, c.seen)
	}
	c = t.swarms.read(swarm, now)
	l.SwarmAttempts, l.SwarmFailures, l.SwarmAnswered, l.SwarmAccounts = c.attempts, c.failures, c.answered, c.seen
	c = t.swarmsLong.read(swarm, now)
	l.SwarmLongAttempts, l.SwarmLongFailures, l.SwarmLongAnswered, l.SwarmLongAccounts = c.attempts, c.failures, c.answered, c.seen
	c = t.global.read(name, now)
	l.GlobalAttempts, l.GlobalFailures, l.GlobalAnswered = c.attempts, c.failures, c.answered
	return l
}

// Answered counts a login the upstream answered, and a failure when it
// refused it. Only these make the share of failed logins: a login tempeh
// answered itself (a rule's challenge or block, attack mode, the waiting
// room) counts as an attempt, never in the share, so refusing a swarm's
// logins doesn't lower the share that has it refused.
func (t *Tracker) Answered(l *engine.LoginInfo, client, swarm string, now time.Time, failed bool) {
	if failed {
		t.count(l.Endpoint, client, accountsOf(l), swarm, now, true)
	}
	t.answer(l.Endpoint, swarm, now)
}

// answer counts an answered login for the swarm and the endpoint, whose
// shares the rules read.
func (t *Tracker) answer(name, swarm string, now time.Time) {
	t.swarms.answer(swarm, now)
	t.swarmsLong.answer(swarm, now)
	t.global.answer(name, now)
}

// Seen counts a login of another worker, or one restored from the log.
func (t *Tracker) Seen(l engine.LoginInfo, client, swarm string, at time.Time) {
	if t == nil || !l.Attempt {
		return
	}
	// Another worker's clock, or its log, can't move the window ahead:
	// counts at a future slot would hide every one that comes now.
	if now := time.Now(); at.After(now) {
		at = now
	}
	accounts := accountsOf(&l)
	if len(accounts) > maxAccounts {
		accounts = accounts[:maxAccounts]
	}
	t.count(l.Endpoint, client, accounts, swarm, at, false)
	if l.Failed {
		t.count(l.Endpoint, client, accounts, swarm, at, true)
	}
	// Events from before Answered was kept: a failed or good login was
	// answered.
	if l.Answered || l.Failed || l.Good {
		t.answer(l.Endpoint, swarm, at)
	}
}

// Status is an endpoint over the last window.
type Status struct {
	Endpoint string `json:"endpoint"`
	Window   string `json:"window"`
	Attempts int    `json:"attempts"`
	Failures int    `json:"failures"`
	Accounts int    `json:"accounts"` // at most 256
	// How the endpoint is set up, for the dashboard: its method, the
	// identity provider it follows, the field that names the account, what
	// tells a failed login, and how many may be at the upstream at once
	// (and are now).
	Method      string `json:"method"`
	IdP         string `json:"idp,omitempty"`
	Account     string `json:"account,omitempty"`
	Failure     string `json:"failure"`
	Concurrency int    `json:"concurrency,omitempty"`
	Busy        int    `json:"busy,omitempty"`
}

// Status lists the endpoints.
func (t *Tracker) Status(now time.Time) []Status {
	if t == nil {
		return nil
	}
	out := []Status{}
	for _, e := range t.endpoints {
		st := Status{Endpoint: e.Name(), Window: t.window.String(), Method: e.Method, IdP: strings.ToLower(e.IdP),
			Account: e.Account, Failure: e.FailureSays(), Concurrency: e.Concurrency}
		if e.slots != nil {
			st.Busy = len(e.slots)
		}
		c := t.global.read(e.Name(), now)
		st.Attempts, st.Failures, st.Accounts = c.attempts, c.failures, c.seen
		out = append(out, st)
	}
	return out
}
