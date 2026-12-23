package edgepush

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/0x3e4/tempeh/internal/state"
	"github.com/0x3e4/tempeh/internal/tlslink"
)

// The CDNs that can refuse tempeh's bans, as edge_push names them. AWS's WAF
// does it for CloudFront and for load balancers.
const Cloudflare, Fastly, AWSWAF = "cloudflare", "fastly", "aws_waf"

// About is what there is to know of a CDN beside its API.
type About struct {
	Name    string // as it calls itself
	Key     string // what lets tempeh in there: a token, a key
	Entries int    // how many bans go to a list there unless max_entries says otherwise
	Room    int    // how many entries there are room for, as a rule
	RoomIn  string // where that is, and what takes more
	Batch   int    // how many entries one change adds or takes off at most
}

// CDNs are those by their names in tempeh.yaml.
var CDNs = map[string]About{
	Cloudflare: {Name: "Cloudflare", Key: "token", Entries: 5000, Room: 10_000, RoomIn: "in all lists of an account together, below its Enterprise plan", Batch: 1000},
	Fastly:     {Name: "Fastly", Key: "token", Entries: 1000, Room: 1000, RoomIn: "in an ACL, unless its support has raised that", Batch: 1000}, // the most it takes
	AWSWAF:     {Name: "AWS WAF", Key: "key", Entries: 5000, Room: awsRoom, RoomIn: "in an IP set, for IPv4 and for IPv6 each, and never more", Batch: awsRoom},
}

// NameOf is what the CDN calls itself; "the CDN" for none tempeh knows.
func NameOf(cdn string) string {
	if a, ok := CDNs[cdn]; ok {
		return a.Name
	}
	return "the CDN"
}

// List is a list of addresses at a CDN which a rule there refuses by: a
// custom list of a Cloudflare account, an ACL of a Fastly service, the IP sets
// of AWS WAF for IPv4 and IPv6 together.
type List struct {
	CDN     string // Cloudflare, Fastly or AWSWAF
	Account string // the id of whom it belongs to: the account, the service (AWSSets)
	ID      string // its own (AWSSets)
	Token   string // an API token that may read and change it (ReadAWSCredentials)

	sets *ipSets // what a change is made to: Listing.sets
}

// lists are the ids of the lists l is made of: one, but for AWS's.
func (l List) lists() []string { return strings.Split(l.ID, ",") }

// takes is which of them an address goes to.
func (l List) takes(p netip.Prefix) string {
	v4, v6, both := strings.Cut(l.ID, ",")
	if both && !p.Addr().Is4() {
		return v6
	}
	return v4
}

// name is what the list is called, as far as its id tells.
func (l List) name() string {
	if l.CDN != AWSWAF {
		return ""
	}
	names := l.lists()
	for i, id := range names {
		names[i] = nameOfSet(id)
	}
	return strings.Join(names, " + ")
}

// Proxy is what trusted_proxies calls the CDN in front whose list it is, ""
// if it has no name for it, as for AWS's load balancers.
func (l List) Proxy() string {
	switch {
	case l.CDN != AWSWAF:
		return l.CDN
	case strings.HasSuffix(l.Account, ":global"):
		return "cloudfront"
	}
	return ""
}

const (
	// maxListed bounds the entries read: tempeh never has more bans.
	maxListed = state.MaxBans
	// maxAnswer bounds an answer: a page of entries, each with a comment.
	maxAnswer = 4 << 20
	// askTimeout is for one request.
	askTimeout = 20 * time.Second
	// pageTries is how often a page of a list is asked for.
	pageTries = 3
)

// api is what tempeh asks of a CDN. A Client does for each what it says here.
type api interface {
	// read reads the list to its end, whatever it finds there. It refuses
	// one that holds no addresses, and one with more entries than tempeh ever
	// has. With an error there may still be a Listing: what was read before.
	// each, if not nil, is called before every page, and ends the reading
	// with its error.
	read(ctx context.Context, l List, each func() error) (*Listing, error)
	// add puts entries on the list.
	add(ctx context.Context, l List, entries []Listed) (Carried, error)
	// remove takes the entries with these ids of the CDN's off it.
	remove(ctx context.Context, l List, ids []string) (Carried, error)
	// operation asks how a change goes that the CDN took and did not carry
	// out at once: whether it came to its end, and the error with which it
	// failed.
	operation(ctx context.Context, l List, op string) (done bool, err error)
}

// Carried is how far the CDN is with a change it took. With neither, the next
// look at the list tells what came of it.
type Carried struct {
	Part bool   // with an error: some of it was made, or may have been
	Done bool   // it is carried out
	Op   string // it is not yet: what Operation is asked about
}

// Client asks the CDNs' APIs.
type Client struct {
	http *http.Client
	base string        // a test's server; "": the CDN's own
	rest time.Duration // before a page is asked for again, and between two changes at AWS

	mu      sync.Mutex
	changed time.Time // the last change asked for at AWS
}

// NewClient is a client over transport. It follows no redirect: the token
// goes where it was meant to and nowhere else.
func NewClient(transport http.RoundTripper) *Client {
	return &Client{rest: time.Second, http: &http.Client{Timeout: askTimeout, Transport: tlslink.Transport(tlslink.EdgePush, transport),
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
}

func (c *Client) at(cdn string) api {
	switch cdn {
	case Fastly:
		return fastly{c}
	case AWSWAF:
		return aws{c}
	}
	return cloudflare{c}
}

// Read, Add, Remove and Operation are those of api.
func (c *Client) Read(ctx context.Context, l List, each func() error) (*Listing, error) {
	return c.at(l.CDN).read(ctx, l, each)
}

func (c *Client) Add(ctx context.Context, l List, entries []Listed) (Carried, error) {
	return c.at(l.CDN).add(ctx, l, entries)
}

func (c *Client) Remove(ctx context.Context, l List, ids []string) (Carried, error) {
	return c.at(l.CDN).remove(ctx, l, ids)
}

func (c *Client) Operation(ctx context.Context, l List, op string) (done bool, err error) {
	return c.at(l.CDN).operation(ctx, l, op)
}

// Listing is what a list at a CDN holds.
type Listing struct {
	Name    string   // the list's, as rules name it
	Entries []Listed // those with a mark of tempeh's, whichever tempeh's; at AWS all
	Foreign int      // how many others there are
	Example string   // one of them
	// Unfit is why tempeh adds nothing to a list of this name and
	// description ("": it does).
	Unfit string

	sets   *ipSets        // AWS's, for List.sets
	missed map[string]int // the sets of AWS's that could not be read; see counts what was in each
}

// found takes in an entry: tempeh's if it says so and names an address,
// else someone else's.
func (l *Listing) found(id, ip string, p netip.Prefix, ok bool, comment string) {
	if m, mine := ParseMark(comment); mine && ok {
		l.Entries = append(l.Entries, Listed{ID: id, Prefix: p, Mark: m})
		return
	}
	if l.Foreign++; l.Example == "" {
		l.Example = plain(ip, 60)
	}
}

// Listed is an entry of tempeh's on the list.
type Listed struct {
	ID     string // the CDN's
	Prefix netip.Prefix
	Mark   // at AWS its set's: of whom ("": no tempeh's), and no more

	set string // the id of the IP set of AWS's it is in
}

// Mark is what tempeh writes as an entry's comment: which tempeh made it,
// for which ban, and until when. It is how tempeh knows its own entries, and
// what tells a person at the CDN when one was to go, should tempeh be gone.
// It names no reason: who reads the list there need not know.
type Mark struct {
	Of    string // the tempeh's id (state.EdgeLists)
	Ban   string
	Until time.Time // zero: for good
}

// ended reports whether the ban the entry was made for is over.
func (m Mark) ended(now time.Time) bool { return !m.Until.IsZero() && !now.Before(m.Until) }

func (m Mark) String() string {
	until := "lifted"
	if !m.Until.IsZero() {
		until = m.Until.UTC().Format(time.RFC3339)
	}
	return "tempeh " + m.Of + " ban " + m.Ban + " until " + until
}

var markForm = regexp.MustCompile(`^tempeh ([0-9a-f]{8}) ban ([0-9a-f]{12}) until (lifted|[0-9TZ:-]{20})$`)

// ParseMark reads a comment as String writes it.
func ParseMark(s string) (Mark, bool) {
	p := markForm.FindStringSubmatch(s)
	if p == nil {
		return Mark{}, false
	}
	m := Mark{Of: p[1], Ban: p[2]}
	if p[3] == "lifted" {
		return m, true
	}
	var err error
	m.Until, err = time.Parse(time.RFC3339, p[3])
	return m, err == nil
}

// APIError is an answer of a CDN's API that is no yes.
type APIError struct {
	CDN    string
	Status int           // the HTTP status
	Code   int           // the API's own, 0 without one
	Type   string        // the same at AWS, which has names for them
	Detail string        // what the API said of it
	Retry  time.Duration // when to ask again, if it said so
	Write  bool          // of a change to the list
	// Gone: the list is not there. That whom it belongs to is not there may
	// be the token's fault, and says nothing about the list.
	Gone  bool
	Whose string        // the account the key is of, if AWS says that it does not know the set
	Off   time.Duration // how fast this server's clock is, if AWS refuses the key for that
}

// Throttled reports whether the API was asked too much, whoever by.
func (e *APIError) Throttled() bool {
	return e.Status == http.StatusTooManyRequests || e.CDN == Cloudflare && (e.Code == codeThrottled || e.Code == codeTooFast) ||
		e.CDN == AWSWAF && slices.Contains(awsThrottled, e.Type)
}

// Full reports whether there is no room for more entries.
func (e *APIError) Full() bool {
	switch e.CDN {
	case Fastly:
		return e.Write && strings.Contains(strings.ToLower(e.Detail), "exceeding max")
	case AWSWAF:
		return e.Write && e.Type == awsNoRoom
	}
	return e.Write && (e.Code == codeFull || strings.Contains(e.Detail, "maximum number of items"))
}

// Refused reports whether the token is not good for what was asked.
func (e *APIError) Refused() bool {
	return e.Status == http.StatusUnauthorized || e.Status == http.StatusForbidden || e.CDN == AWSWAF && slices.Contains(awsRefused, e.Type)
}

// Error says what it means. What the API said of a change is left out, as
// it may name an address of the list's: Detail has it.
func (e *APIError) Error() string {
	s := NameOf(e.CDN) + " answered " + strconv.Itoa(e.Status)
	switch e.CDN {
	case Fastly:
		s = e.fastly(s)
	case AWSWAF:
		s = e.aws(s)
	default:
		s = e.cloudflare(s)
	}
	switch {
	case e.Write && e.Code != 0:
		s += " (code " + strconv.Itoa(e.Code) + ")"
	case e.Write && e.Type != "":
		s += " (" + e.Type + ")"
	case !e.Write && e.Detail != "":
		s += ": " + e.Detail
	}
	return s
}

// request is one to a CDN's API.
type request struct {
	list   List
	method string
	url    string
	header [2]string // the one that carries the token
	body   any       // nil: none; bytes go as they are
	// sign, in place of header, signs the request with the body as it goes out.
	sign func(r *http.Request, body []byte)
}

// answer is what came of a request.
type answer struct {
	status int
	header http.Header
	body   []byte
}

// send sends r and reads the answer. No error it gives names the token.
func (c *Client) send(ctx context.Context, r request) (*answer, error) {
	name := NameOf(r.list.CDN)
	var send io.Reader
	data, raw := r.body.([]byte)
	if r.body != nil {
		if !raw {
			var err error
			if data, err = json.Marshal(r.body); err != nil {
				return nil, err
			}
		}
		send = bytes.NewReader(data)
	}
	req, err := http.NewRequestWithContext(ctx, r.method, r.url, send)
	if err != nil {
		return nil, err
	}
	if r.body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "tempeh")
	if r.sign != nil {
		r.sign(req, data)
	} else {
		req.Header.Set(r.header[0], r.header[1])
	}
	resp, err := c.http.Do(req)
	if err != nil {
		var ue *url.Error // names the address asked, which says nothing here
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return nil, errors.New(name + "'s API was not reached: " + scrub(err.Error(), r.list.Token))
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxAnswer+1))
	if err != nil {
		return nil, errors.New(name + "'s answer broke off: " + scrub(err.Error(), r.list.Token))
	}
	return &answer{status: resp.StatusCode, header: resp.Header, body: body}, nil
}

// again asks for a page of a list, again if that fails and trying again may
// help: without it, what is on the later ones stays unknown.
func (c *Client) again(ctx context.Context, page func() error) (err error) {
	for i := range pageTries {
		if i > 0 && rest(ctx, c.rest) != nil {
			break
		}
		err = page()
		var a *APIError
		if err == nil || errors.As(err, &a) && a.Status < 500 && !(a.CDN == AWSWAF && a.Throttled()) { // which AWS means for a second
			break
		}
	}
	return err
}

// rest waits for d, or until ctx ends.
func rest(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

var errTooMany = errors.New("the list holds more entries than tempeh ever makes: give tempeh a list of its own")

// prefixOf reads an address or network as the CDN writes it.
func prefixOf(s string) (netip.Prefix, error) {
	if p, err := netip.ParsePrefix(s); err == nil {
		return p.Masked(), nil
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, err
	}
	return netip.PrefixFrom(a, a.BitLen()), nil
}

// scrub takes the token out of s, each part of one of AWS's.
func scrub(s, token string) string {
	for _, part := range strings.Fields(token) {
		s = strings.ReplaceAll(s, part, "[token]")
	}
	return s
}

// plain is s, which others wrote, on one line, without control characters,
// at most n characters.
func plain(s string, n int) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Bidi_Control, r) || r == 0x2028 || r == 0x2029 {
			return ' '
		}
		return r
	}, strings.ToValidUTF8(s, ""))
	s = strings.Join(strings.Fields(s), " ")
	if c := []rune(s); len(c) > n {
		s = string(c[:n])
	}
	return s
}
