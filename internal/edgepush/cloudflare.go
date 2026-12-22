package edgepush

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/0x3e4/tempeh/internal/state"
	"github.com/0x3e4/tempeh/internal/tlslink"
)

// CloudflareAPI is where Cloudflare's API is.
const CloudflareAPI = "https://api.cloudflare.com/client/v4"

const (
	// cloudflarePage is how many entries a request reads, the most it may.
	cloudflarePage = 500
	// maxListed bounds the entries read: tempeh never has more bans.
	maxListed = state.MaxBans
	// maxAnswer bounds an answer: a page of entries, each with a comment
	// of 500 characters at most.
	maxAnswer = 4 << 20
	// cloudflareTimeout is for one request.
	cloudflareTimeout = 20 * time.Second
)

// Cloudflare is an IP list of a Cloudflare account (a custom list), which a
// rule of the account's zones blocks by.
type Cloudflare struct {
	Account, List string // their ids, 32 hex digits (CloudflareID)
	Token         string // an API token that may read the account's lists
}

var (
	cloudflareID    = regexp.MustCompile(`^[0-9a-f]{32}$`)
	cloudflareToken = regexp.MustCompile(`^[A-Za-z0-9_-]{30,200}$`)
	// The Global API Key as it was written before keys began with cfk_; an
	// API token of that time has 40 characters.
	cloudflareOldKey = regexp.MustCompile(`^[0-9a-f]{37}$`)
)

// CloudflareID reports whether s is written as Cloudflare writes the id of
// an account or a list.
func CloudflareID(s string) bool { return cloudflareID.MatchString(s) }

// CheckCloudflareToken says what is wrong with an API token, before it is
// used.
func CheckCloudflareToken(s string) error {
	switch {
	case strings.HasPrefix(s, "cfk_") || cloudflareOldKey.MatchString(s):
		return errors.New("this is the Global API Key, which may do everything in every account: make an API token that may only read the account's lists")
	case !cloudflareToken.MatchString(s):
		return errors.New("not an API token of Cloudflare's: one line with the token alone")
	}
	return nil
}

// Listing is what a list at a CDN holds.
type Listing struct {
	Name    string // the list's, as rules name it
	Entries []Listed
	// Foreign are the entries tempeh did not make, as far as it read: it
	// stops at the first page with one.
	Foreign int
	// Example is one of them.
	Example string
}

// Listed is an entry of tempeh's on the list.
type Listed struct {
	ID     string // the CDN's
	Prefix netip.Prefix
	Mark
}

// Mark is what tempeh writes as an entry's comment: which ban it is, and
// until when. It is how tempeh knows its own entries, and what tells a
// person at the CDN when one was to go, should tempeh be gone. It names no
// reason: who reads the list there need not know.
type Mark struct {
	Ban   string
	Until time.Time // zero: for good
}

func (m Mark) String() string {
	until := "lifted"
	if !m.Until.IsZero() {
		until = m.Until.UTC().Format(time.RFC3339)
	}
	return "tempeh ban " + m.Ban + " until " + until
}

var markForm = regexp.MustCompile(`^tempeh ban ([0-9a-f]{12}) until (lifted|[0-9TZ:-]{20})$`)

// ParseMark reads a comment as String writes it.
func ParseMark(s string) (Mark, bool) {
	p := markForm.FindStringSubmatch(s)
	if p == nil {
		return Mark{}, false
	}
	m := Mark{Ban: p[1]}
	if p[2] == "lifted" {
		return m, true
	}
	var err error
	m.Until, err = time.Parse(time.RFC3339, p[2])
	return m, err == nil
}

// APIError is an answer of the CDN's API that is no yes.
type APIError struct {
	Status int           // the HTTP status
	Detail string        // what the API said of it
	Retry  time.Duration // when to ask again, if it said so
}

func (e *APIError) Error() string {
	s := "Cloudflare answered " + strconv.Itoa(e.Status)
	switch e.Status {
	case http.StatusUnauthorized, http.StatusForbidden:
		s += ": the token may not read this list (it takes Account Filter Lists: Read on this account, and this server's address if the token is bound to one)"
	case http.StatusNotFound:
		s += ": no such list in this account (edge_push.cloudflare.account_id, list_id)"
	case http.StatusTooManyRequests:
		s += ": too many requests, which all of your user's tools at Cloudflare count towards"
	}
	if e.Detail != "" {
		s += ": " + e.Detail
	}
	return s
}

// Client asks the CDNs' APIs.
type Client struct {
	http *http.Client
	base string // CloudflareAPI, or a test's server
}

// NewClient is a client over transport. It follows no redirect: the token
// goes where it was meant to and nowhere else.
func NewClient(transport http.RoundTripper) *Client {
	return &Client{base: CloudflareAPI, http: &http.Client{Timeout: cloudflareTimeout, Transport: tlslink.Transport(tlslink.EdgePush, transport),
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
}

// Read reads the list. It refuses one that holds no addresses, and one
// with more entries than tempeh ever has.
func (c *Client) Read(ctx context.Context, l Cloudflare) (*Listing, error) {
	path := "/accounts/" + l.Account + "/rules/lists/" + l.List
	var list struct {
		Name  string `json:"name"`
		Kind  string `json:"kind"`
		Items int    `json:"num_items"`
	}
	if _, err := c.get(ctx, l.Token, path, nil, &list); err != nil {
		return nil, err
	}
	switch {
	case list.Kind != "ip":
		return nil, fmt.Errorf("the list %q holds no addresses but %q: make one of the type IP", plain(list.Name, 60), plain(list.Kind, 20))
	case list.Items > maxListed:
		return nil, fmt.Errorf("the list %q holds %d entries, more than tempeh ever makes: give tempeh a list of its own", plain(list.Name, 60), list.Items)
	}
	out := &Listing{Name: plain(list.Name, 60)}
	cursor := ""
	for range maxListed/cloudflarePage + 1 {
		var items []struct {
			ID      string `json:"id"`
			IP      string `json:"ip"`
			Comment string `json:"comment"`
		}
		q := url.Values{"per_page": {strconv.Itoa(cloudflarePage)}}
		if cursor != "" {
			q.Set("cursor", cursor)
		}
		next, err := c.get(ctx, l.Token, path+"/items", q, &items)
		if err != nil {
			return nil, err
		}
		for _, it := range items {
			m, mine := ParseMark(it.Comment)
			p, err := prefixOf(it.IP)
			if !mine || err != nil {
				if out.Foreign++; out.Example == "" {
					out.Example = plain(it.IP, 60)
				}
				continue
			}
			out.Entries = append(out.Entries, Listed{ID: it.ID, Prefix: p, Mark: m})
		}
		if len(out.Entries) > maxListed { // whatever num_items and per_page said
			return nil, errTooMany
		}
		if next == "" || out.Foreign > 0 {
			return out, nil
		}
		if next == cursor {
			return nil, errors.New("Cloudflare's answer goes round in circles: the same page of the list twice")
		}
		cursor = next
	}
	return nil, errTooMany
}

var errTooMany = errors.New("the list holds more entries than tempeh ever makes: give tempeh a list of its own")

// get reads a path of the API into result, and returns the cursor of the
// next page.
func (c *Client) get(ctx context.Context, token, path string, q url.Values, result any) (string, error) {
	u := c.base + path
	if len(q) > 0 {
		u += "?" + q.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("User-Agent", "tempeh")
	resp, err := c.http.Do(req)
	if err != nil {
		var ue *url.Error // names the address asked, which says nothing here
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return "", errors.New("Cloudflare's API was not reached: " + scrub(err.Error(), token))
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxAnswer+1))
	if err != nil {
		return "", errors.New("Cloudflare's answer broke off: " + scrub(err.Error(), token))
	}
	var a struct {
		Success bool `json:"success"`
		Errors  []struct {
			Code    int    `json:"code"`
			Message string `json:"message"`
		} `json:"errors"`
		Result json.RawMessage `json:"result"`
		Info   struct {
			Cursors struct {
				After string `json:"after"`
			} `json:"cursors"`
		} `json:"result_info"`
	}
	jerr := json.Unmarshal(body, &a)
	if resp.StatusCode != http.StatusOK || jerr == nil && !a.Success {
		e := &APIError{Status: resp.StatusCode}
		if len(a.Errors) > 0 {
			e.Detail = plain(scrub(a.Errors[0].Message, token), 200)
		}
		if s, err := strconv.Atoi(resp.Header.Get("Retry-After")); err == nil && s > 0 {
			e.Retry = time.Duration(min(s, 24*3600)) * time.Second
		}
		return "", e
	}
	switch {
	case len(body) > maxAnswer:
		return "", errors.New("Cloudflare's answer is too large to be a page of a list")
	case jerr != nil:
		return "", errors.New("Cloudflare's answer is not what its API gives")
	}
	if err := json.Unmarshal(a.Result, result); err != nil {
		return "", errors.New("Cloudflare's answer is not what its API gives for a list")
	}
	return a.Info.Cursors.After, nil
}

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

func scrub(s, token string) string {
	if token == "" {
		return s
	}
	return strings.ReplaceAll(s, token, "[token]")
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
