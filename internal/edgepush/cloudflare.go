package edgepush

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// CloudflareAPI is where Cloudflare's API is.
const CloudflareAPI = "https://api.cloudflare.com/client/v4"

// cloudflarePage is how many entries a request reads, the most it may.
const cloudflarePage = 500

// The codes of Cloudflare's that say more than the status does.
const (
	codeTooFast   = 971   // too many requests
	codeThrottled = 10040 // too many changes to lists, or one is under way
	codeFull      = 10020 // the account's lists have room for no more entries
)

var (
	cloudflareID = regexp.MustCompile(`^[0-9a-f]{32}$`)
	apiToken     = regexp.MustCompile(`^[A-Za-z0-9_-]{30,200}$`)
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
	case !apiToken.MatchString(s):
		return errors.New("not an API token of Cloudflare's: one line with the token alone")
	}
	return nil
}

// cloudflare is the API of Cloudflare's custom lists. A rule of the account's
// zones blocks by one.
type cloudflare struct{ *Client }

// listPath is where the list l is in the API.
func listPath(l List) string { return "/accounts/" + l.Account + "/rules/lists/" + l.ID }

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

func (c cloudflare) read(ctx context.Context, l List, each func() error) (*Listing, error) {
	path := listPath(l)
	var list struct {
		Name        string `json:"name"`
		Description string `json:"description"`
		Kind        string `json:"kind"`
		Items       int    `json:"num_items"`
	}
	if _, err := c.do(ctx, l, http.MethodGet, path, nil, nil, &list); err != nil {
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
		next := ""
		err := c.again(ctx, func() (err error) {
			next, err = c.do(ctx, l, http.MethodGet, path+"/items", q, nil, &items)
			return err
		})
		if err != nil && cursor == "" {
			return nil, err
		}
		if err != nil {
			return out, err
		}
		for _, it := range items {
			p, err := prefixOf(it.IP)
			out.found(it.ID, it.IP, p, err == nil, it.Comment)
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

// add gives an entry that is there already the new comment. Cloudflare
// carries it out later.
func (c cloudflare) add(ctx context.Context, l List, entries []Listed) (Carried, error) {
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

func (c cloudflare) remove(ctx context.Context, l List, ids []string) (Carried, error) {
	type item struct {
		ID string `json:"id"`
	}
	items := make([]item, 0, len(ids))
	for _, id := range ids {
		items = append(items, item{id})
	}
	return c.change(ctx, l, http.MethodDelete, map[string]any{"items": items})
}

func (c cloudflare) change(ctx context.Context, l List, method string, body any) (Carried, error) {
	var op struct {
		ID string `json:"operation_id"`
	}
	if _, err := c.do(ctx, l, method, listPath(l)+"/items", nil, body, &op); err != nil {
		return Carried{}, err
	}
	if !CloudflareID(op.ID) { // it goes into a path
		return Carried{}, nil
	}
	return Carried{Op: op.ID}, nil
}

func (c cloudflare) operation(ctx context.Context, l List, op string) (done bool, err error) {
	if !CloudflareID(op) {
		return true, nil // none of Cloudflare's: the list says what came of it
	}
	var o struct {
		Status string `json:"status"`
		Error  string `json:"error"`
	}
	_, err = c.do(ctx, l, http.MethodGet, "/accounts/"+l.Account+"/rules/lists/bulk_operations/"+op, nil, nil, &o)
	var a *APIError
	switch {
	case errors.As(err, &a) && a.Status == http.StatusNotFound:
		return true, nil // long over: the list says what came of it
	case err != nil:
		return false, err
	case o.Status == "failed":
		return true, &APIError{CDN: Cloudflare, Status: http.StatusOK, Detail: plain(o.Error, 200), Write: true}
	}
	return o.Status == "completed", nil
}

// cloudflare says what an answer of Cloudflare's means; s is its status.
func (e *APIError) cloudflare(s string) string {
	switch {
	case e.Write && e.Throttled():
		return "Cloudflare throttles changes to the lists of this account, made by hand too: there is nothing to do but wait"
	case e.Full():
		return "the lists of this account have room for no more entries: lower edge_push.max_entries, or empty other lists"
	case e.Write && e.Refused():
		return s + ": the token may read this list but not change it: it takes the permission Account Filter Lists: Edit, which a token of the account's own calls Account Rule Lists: Edit"
	case e.Refused():
		return s + ": the token may not read this list (it takes the permission Account Filter Lists: Read on this account, for mode: on Edit too, and this server's address if the token is bound to one)"
	case e.Throttled():
		return s + ": too many requests, which all of your user's tools at Cloudflare count towards"
	case e.Status == http.StatusNotFound:
		return s + ": no such list in this account (edge_push.cloudflare.account_id, list_id)"
	}
	return s
}

// do asks a path of the API and reads the answer into result; it returns the
// cursor of the next page.
func (c cloudflare) do(ctx context.Context, l List, method, path string, q url.Values, body, result any) (string, error) {
	u := c.base
	if u == "" {
		u = CloudflareAPI
	}
	if u += path; len(q) > 0 {
		u += "?" + q.Encode()
	}
	resp, err := c.send(ctx, request{list: l, method: method, url: u, header: [2]string{"Authorization", "Bearer " + l.Token}, body: body})
	if err != nil {
		return "", err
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
	jerr := json.Unmarshal(resp.body, &a)
	if resp.status/100 != 2 || jerr == nil && !a.Success {
		e := &APIError{CDN: Cloudflare, Status: resp.status, Write: method != http.MethodGet, Gone: resp.status == http.StatusNotFound}
		if len(a.Errors) > 0 {
			e.Code, e.Detail = a.Errors[0].Code, plain(scrub(a.Errors[0].Message, l.Token), 200)
		}
		if s, err := strconv.Atoi(resp.header.Get("Retry-After")); err == nil && s > 0 {
			e.Retry = time.Duration(min(s, 24*3600)) * time.Second
		}
		return "", e
	}
	switch {
	case len(resp.body) > maxAnswer:
		return "", errors.New("Cloudflare's answer is too large to be a page of a list")
	case jerr != nil:
		return "", errors.New("Cloudflare's answer is not what its API gives")
	}
	if err := json.Unmarshal(a.Result, result); err != nil {
		return "", errors.New("Cloudflare's answer is not what its API gives for a list")
	}
	return a.Info.Cursors.After, nil
}
