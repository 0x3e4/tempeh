package edgepush

import (
	"bytes"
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
	// cloudflareBatch is how many entries one request adds or takes off.
	// Cloudflare names no limit.
	cloudflareBatch = 1000
	// pageTries is how often a page of the list is asked for.
	pageTries = 3
)

// The codes of Cloudflare's that say more than the status does.
const (
	codeTooFast   = 971   // too many requests
	codeThrottled = 10040 // too many changes to lists, or one is under way
	codeFull      = 10020 // the account's lists have room for no more entries
)

// Cloudflare is an IP list of a Cloudflare account (a custom list), which a
// rule of the account's zones blocks by.
type Cloudflare struct {
	Account, List string // their ids, 32 hex digits (CloudflareID)
	Token         string // an API token that may read and edit the account's lists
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
		return errors.New("this is the Global API Key, which may do everything in every account: make an API token for the account's lists alone")
	case !cloudflareToken.MatchString(s):
		return errors.New("not an API token of Cloudflare's: one line with the token alone")
	}
	return nil
}

// Listing is what a list at a CDN holds.
type Listing struct {
	Name    string   // the list's, as rules name it
	Entries []Listed // those with a mark of tempeh's, whichever tempeh's
	Foreign int      // how many others there are
	Example string   // one of them
	// Unfit is why tempeh adds nothing to a list of this name and
	// description ("": it does).
	Unfit string
}

// Listed is an entry of tempeh's on the list.
type Listed struct {
	ID     string // the CDN's
	Prefix netip.Prefix
	Mark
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

// APIError is an answer of the CDN's API that is no yes.
type APIError struct {
	Status int           // the HTTP status
	Code   int           // the API's own, 0 without one
	Detail string        // what the API said of it
	Retry  time.Duration // when to ask again, if it said so
	Write  bool          // of a change to the list
}

// Throttled reports whether the API was asked too much, whoever by.
func (e *APIError) Throttled() bool {
	return e.Status == http.StatusTooManyRequests || e.Code == codeThrottled || e.Code == codeTooFast
}

// Full reports whether the account's lists have room for no more.
func (e *APIError) Full() bool {
	return e.Write && (e.Code == codeFull || strings.Contains(e.Detail, "maximum number of items"))
}

// Refused reports whether the token is not good for what was asked.
func (e *APIError) Refused() bool {
	return e.Status == http.StatusUnauthorized || e.Status == http.StatusForbidden
}

// Error says what it means. What the API said of a change is left out, as
// it may name an address of the list's: Detail has it.
func (e *APIError) Error() string {
	s := "Cloudflare answered " + strconv.Itoa(e.Status)
	switch {
	case e.Write && e.Throttled():
		s = "Cloudflare throttles changes to the lists of this account, made by hand too: there is nothing to do but wait"
	case e.Full():
		s = "the lists of this account have room for no more entries: lower edge_push.max_entries, or empty other lists"
	case e.Write && e.Refused():
		s += ": the token may read this list but not change it: it takes the permission Account Filter Lists: Edit, which a token of the account's own calls Account Rule Lists: Edit"
	case e.Refused():
		s += ": the token may not read this list (it takes the permission Account Filter Lists: Read on this account, for mode: on Edit too, and this server's address if the token is bound to one)"
	case e.Throttled():
		s += ": too many requests, which all of your user's tools at Cloudflare count towards"
	case e.Status == http.StatusNotFound:
		s += ": no such list in this account (edge_push.cloudflare.account_id, list_id)"
	}
	switch {
	case e.Write && e.Code != 0:
		s += " (code " + strconv.Itoa(e.Code) + ")"
	case !e.Write && e.Detail != "":
		s += ": " + e.Detail
	}
	return s
}

// Client asks the CDNs' APIs.
type Client struct {
	http *http.Client
	base string        // CloudflareAPI, or a test's server
	rest time.Duration // before a page is asked for again
}

// NewClient is a client over transport. It follows no redirect: the token
// goes where it was meant to and nowhere else.
func NewClient(transport http.RoundTripper) *Client {
	return &Client{base: CloudflareAPI, rest: time.Second, http: &http.Client{Timeout: cloudflareTimeout, Transport: tlslink.Transport(tlslink.EdgePush, transport),
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
}

// listPath is where the list l is in the API.
func listPath(l Cloudflare) string { return "/accounts/" + l.Account + "/rules/lists/" + l.List }

// unfit is why nothing is added to a list of this name and description.
// Taking the id of the wrong list must not fill it with the addresses of
// attackers: a rule may let in whoever is on it, which the API does not say.
func unfit(name, description string) string {
	s := strings.ToLower(name + " " + description)
	switch {
	case strings.Contains(s, "crowdsec"):
		return "has crowdsec in its name or description, and Cloudflare lets such a list be changed once a day only: make another one for tempeh"
	case !strings.Contains(s, "tempeh"):
		return "does not say that it is for tempeh: write tempeh into its description at Cloudflare, once you are sure that no rule lets in who is on it"
	}
	return ""
}

// Read reads the list to its end, whatever it finds there. It refuses one
// that holds no addresses, and one with more entries than tempeh ever has.
// With an error there may still be a Listing: what was read before. each, if
// not nil, is called before every page, and ends the reading with its error.
func (c *Client) Read(ctx context.Context, l Cloudflare, each func() error) (*Listing, error) {
	path := listPath(l)
	var list struct {
		Name        string `json:"name"`
		Description string `json:"description"`
		Kind        string `json:"kind"`
		Items       int    `json:"num_items"`
	}
	if _, err := c.do(ctx, l.Token, http.MethodGet, path, nil, nil, &list); err != nil {
		return nil, err
	}
	switch {
	case list.Kind != "ip":
		return nil, fmt.Errorf("the list %q holds no addresses but %q: make one of the type IP", plain(list.Name, 60), plain(list.Kind, 20))
	case list.Items > maxListed:
		return nil, fmt.Errorf("the list %q holds %d entries, more than tempeh ever makes: give tempeh a list of its own", plain(list.Name, 60), list.Items)
	}
	out := &Listing{Name: plain(list.Name, 60), Unfit: unfit(list.Name, list.Description)}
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
		if each != nil {
			if err := each(); err != nil {
				return out, err
			}
		}
		next, err := c.page(ctx, l.Token, path+"/items", q, &items)
		if err != nil {
			return out, err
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
		n := len(out.Entries) + out.Foreign
		switch {
		case n > maxListed: // whatever num_items and per_page said
			return out, errTooMany
		case next == "" && n < list.Items:
			return out, fmt.Errorf("Cloudflare gave only %d of the %d entries of the list %q", n, list.Items, out.Name)
		case next == "":
			return out, nil
		case next == cursor:
			return out, errors.New("Cloudflare's answer goes round in circles: the same page of the list twice")
		}
		cursor = next
	}
	return out, errTooMany
}

// page reads a page of the list, again if that fails and trying again may
// help: without it, what is on the later ones stays unknown.
func (c *Client) page(ctx context.Context, token, path string, q url.Values, items any) (next string, err error) {
	for i := range pageTries {
		if i > 0 && rest(ctx, c.rest) != nil {
			break
		}
		next, err = c.do(ctx, token, http.MethodGet, path, q, nil, items)
		var a *APIError
		if err == nil || errors.As(err, &a) && a.Status < 500 {
			break
		}
	}
	return next, err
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

// Add puts entries on the list. One that is there already gets the new
// comment. Cloudflare carries it out later: Operation says when, by the id
// returned ("": it named none).
func (c *Client) Add(ctx context.Context, l Cloudflare, entries []Listed) (op string, err error) {
	type item struct {
		IP      string `json:"ip"`
		Comment string `json:"comment"`
	}
	items := make([]item, 0, len(entries))
	for _, e := range entries {
		ip := e.Prefix.String()
		if e.Prefix.IsSingleIP() {
			ip = e.Prefix.Addr().String()
		}
		items = append(items, item{IP: ip, Comment: e.Mark.String()})
	}
	return c.change(ctx, l, http.MethodPost, items)
}

// Remove takes the entries with these ids of the CDN's off the list, as Add
// puts them on.
func (c *Client) Remove(ctx context.Context, l Cloudflare, ids []string) (op string, err error) {
	type item struct {
		ID string `json:"id"`
	}
	items := make([]item, 0, len(ids))
	for _, id := range ids {
		items = append(items, item{id})
	}
	return c.change(ctx, l, http.MethodDelete, map[string]any{"items": items})
}

func (c *Client) change(ctx context.Context, l Cloudflare, method string, body any) (string, error) {
	var op struct {
		ID string `json:"operation_id"`
	}
	if _, err := c.do(ctx, l.Token, method, listPath(l)+"/items", nil, body, &op); err != nil {
		return "", err
	}
	if !CloudflareID(op.ID) { // it goes into a path
		return "", nil
	}
	return op.ID, nil
}

// Operation asks how a change of the account's lists goes: whether it came
// to its end, and the error with which it failed.
func (c *Client) Operation(ctx context.Context, l Cloudflare, op string) (done bool, err error) {
	var o struct {
		Status string `json:"status"`
		Error  string `json:"error"`
	}
	_, err = c.do(ctx, l.Token, http.MethodGet, "/accounts/"+l.Account+"/rules/lists/bulk_operations/"+op, nil, nil, &o)
	var a *APIError
	switch {
	case errors.As(err, &a) && a.Status == http.StatusNotFound:
		return true, nil // long over: the list says what came of it
	case err != nil:
		return false, err
	case o.Status == "failed":
		return true, &APIError{Status: http.StatusOK, Detail: plain(o.Error, 200), Write: true}
	}
	return o.Status == "completed", nil
}

var errTooMany = errors.New("the list holds more entries than tempeh ever makes: give tempeh a list of its own")

// do asks a path of the API and reads the answer into result; it returns the
// cursor of the next page.
func (c *Client) do(ctx context.Context, token, method, path string, q url.Values, body, result any) (string, error) {
	u := c.base + path
	if len(q) > 0 {
		u += "?" + q.Encode()
	}
	var send io.Reader
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			return "", err
		}
		send = bytes.NewReader(data)
	}
	req, err := http.NewRequestWithContext(ctx, method, u, send)
	if err != nil {
		return "", err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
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
	answer, err := io.ReadAll(io.LimitReader(resp.Body, maxAnswer+1))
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
	jerr := json.Unmarshal(answer, &a)
	if resp.StatusCode/100 != 2 || jerr == nil && !a.Success {
		e := &APIError{Status: resp.StatusCode, Write: method != http.MethodGet}
		if len(a.Errors) > 0 {
			e.Code, e.Detail = a.Errors[0].Code, plain(scrub(a.Errors[0].Message, token), 200)
		}
		if s, err := strconv.Atoi(resp.Header.Get("Retry-After")); err == nil && s > 0 {
			e.Retry = time.Duration(min(s, 24*3600)) * time.Second
		}
		return "", e
	}
	switch {
	case len(answer) > maxAnswer:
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
