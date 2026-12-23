package edgepush

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// FastlyAPI is where Fastly's API is.
const FastlyAPI = "https://api.fastly.com"

// fastlyPage is how many entries a request reads. Fastly names no limit; its
// own client asks for no more.
const fastlyPage = 100

var fastlyID = regexp.MustCompile(`^[0-9A-Za-z]{15,40}$`)

// FastlyID reports whether s is written as Fastly writes the id of a service
// or an ACL.
func FastlyID(s string) bool { return fastlyID.MatchString(s) }

// CheckFastlyToken says what is wrong with an API token, before it is used.
func CheckFastlyToken(s string) error {
	if !apiToken.MatchString(s) {
		return errors.New("not an API token of Fastly's: one line with the token alone")
	}
	return nil
}

// fastly is the API of the ACLs of Fastly's CDN services. Their entries
// belong to no version of the service: a change holds at once, wherever the
// ACL is in the active version. VCL of the service blocks by it.
type fastly struct{ *Client }

func (c fastly) read(ctx context.Context, l List, each func() error) (*Listing, error) {
	name, unfit, nerr := c.name(ctx, l)
	var a *APIError
	switch {
	case nerr == nil:
	case errors.As(nerr, &a) && a.Status < 500 || ctx.Err() != nil:
		return nil, nerr
	default: // what is on it may have to go, whatever it is called
		unfit = "cannot be looked up in its service: " + nerr.Error()
	}
	var out *Listing
	var err error
	for i := range pageTries {
		if i > 0 && rest(ctx, c.rest) != nil {
			break
		}
		if out, err = c.entries(ctx, l, each); err != errShifted {
			break
		}
	}
	if nerr != nil && errors.As(err, &a) {
		a.Gone = false // it may be the service that is not there for this token
	}
	if out != nil {
		out.Name, out.Unfit = name, unfit
	}
	return out, err
}

var errShifted = errors.New("the ACL changed while it was read, so some of its entries may be missing")

// entries reads all pages. Nothing but their numbers names them: an entry
// that comes twice says that they shifted, and that another one was missed.
func (c fastly) entries(ctx context.Context, l List, each func() error) (*Listing, error) {
	out := &Listing{}
	seen, shifted := map[string]bool{}, false
	for page := 1; ; page++ {
		if each != nil {
			if err := each(); err != nil {
				return out, err
			}
		}
		var items []fastlyEntry
		var h http.Header
		err := c.again(ctx, func() (err error) {
			items = nil
			h, err = c.do(ctx, l, http.MethodGet, entriesPath(l)+"?per_page="+strconv.Itoa(fastlyPage)+"&page="+strconv.Itoa(page), nil, &items)
			return err
		})
		if err != nil && page == 1 {
			return nil, err
		}
		if err != nil {
			return out, err
		}
		some := false
		for _, it := range items {
			if seen[it.ID] {
				shifted = true
				continue
			}
			some, seen[it.ID] = true, true
			p, ok := it.prefix()
			out.found(it.ID, it.IP, p, ok, it.Comment)
		}
		// After a full page the next is asked for whatever the header Link
		// says; one that is not full may have a next one all the same.
		switch {
		case len(items) == 0 || len(items) < fastlyPage && !strings.Contains(strings.Join(h.Values("Link"), ","), "next"):
			if shifted {
				return out, errShifted
			}
			return out, nil
		case !some:
			return out, errors.New("Fastly's answer goes round in circles: the same page of the ACL twice")
		case len(seen) > maxListed:
			return out, errTooMany
		}
	}
}

// name is what VCL calls the ACL, and why nothing is added to it ("": it is).
// Fastly keeps the name with the service's versions, not with the entries.
func (c fastly) name(ctx context.Context, l List) (name, unfit string, err error) {
	var versions []struct {
		Number int  `json:"number"`
		Active bool `json:"active"`
	}
	path := "/service/" + l.Account + "/version"
	if err := c.again(ctx, func() error {
		_, err := c.do(ctx, l, http.MethodGet, path, nil, &versions)
		return err
	}); err != nil {
		return "", "", err
	}
	active := 0
	for _, v := range versions {
		if v.Active {
			active = v.Number
		}
	}
	if active <= 0 {
		return l.ID, "is in no active version of its service: activate one that has it", nil
	}
	var acls []struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	}
	if err := c.again(ctx, func() error {
		_, err := c.do(ctx, l, http.MethodGet, path+"/"+strconv.Itoa(active)+"/acl", nil, &acls)
		return err
	}); err != nil {
		return "", "", err
	}
	for _, a := range acls {
		if a.ID != l.ID {
			continue
		}
		name = plain(a.Name, 60)
		if !strings.Contains(strings.ToLower(name), "tempeh") {
			// Taking the id of the wrong ACL must not fill it with the
			// addresses of attackers: VCL may let in whoever is on it.
			return name, "does not say that it is for tempeh: make an ACL for tempeh alone, with tempeh in its name", nil
		}
		return name, "", nil
	}
	return l.ID, "is not in the active version of its service (" + strconv.Itoa(active) + "): make it there and activate the version, or name the id of one that is (edge_push.fastly.acl_id). A Compute service has no such ACLs", nil
}

func entriesPath(l List) string { return "/service/" + l.Account + "/acl/" + l.ID + "/entries" }

// fastlyEntry is an entry of an ACL, as Fastly gives it: numbers as numbers or
// in quotes.
type fastlyEntry struct {
	ID      string          `json:"id"`
	IP      string          `json:"ip"`
	Subnet  json.RawMessage `json:"subnet"`
	Negated json.RawMessage `json:"negated"`
	Comment string          `json:"comment"`
}

// prefix is what the entry matches; not ok for one tempeh cannot have made,
// such as an exception (negated), which lets in whom another entry refuses.
func (e *fastlyEntry) prefix() (netip.Prefix, bool) {
	switch bare(e.Negated) {
	case "", "0", "false", "null":
	default:
		return netip.Prefix{}, false
	}
	a, err := netip.ParseAddr(e.IP)
	if err != nil || a.Zone() != "" {
		return netip.Prefix{}, false
	}
	bits := a.BitLen()
	if s := bare(e.Subnet); s != "" && s != "null" {
		if bits, err = strconv.Atoi(s); err != nil {
			return netip.Prefix{}, false
		}
	}
	p, err := a.Prefix(bits)
	return p, err == nil
}

func bare(v json.RawMessage) string { return strings.Trim(string(v), `"`) }

// fastlyOp is an operation of a batch.
type fastlyOp struct {
	Op      string `json:"op"`
	ID      string `json:"id,omitempty"`
	IP      string `json:"ip,omitempty"`
	Subnet  int    `json:"subnet,omitempty"` // 0: the address alone
	Negated string `json:"negated,omitempty"`
	Comment string `json:"comment,omitempty"`
}

func (c fastly) add(ctx context.Context, l List, entries []Listed) (Carried, error) {
	ops := make([]fastlyOp, 0, len(entries))
	for _, e := range entries {
		op := fastlyOp{Op: "create", IP: e.Prefix.Addr().String(), Negated: "0", Comment: e.Mark.String()}
		if !e.Prefix.IsSingleIP() {
			op.Subnet = e.Prefix.Bits()
		}
		ops = append(ops, op)
	}
	return c.change(ctx, l, ops)
}

func (c fastly) remove(ctx context.Context, l List, ids []string) (Carried, error) {
	ops := make([]fastlyOp, 0, len(ids))
	for _, id := range ids {
		ops = append(ops, fastlyOp{Op: "delete", ID: id})
	}
	return c.change(ctx, l, ops)
}

func (c fastly) change(ctx context.Context, l List, ops []fastlyOp) (Carried, error) {
	var a struct {
		Status string `json:"status"`
	}
	_, err := c.do(ctx, l, http.MethodPatch, entriesPath(l), map[string]any{"entries": ops}, &a)
	return Carried{Done: err == nil && a.Status == "ok"}, err
}

// operation: Fastly carries a change out before it answers.
func (c fastly) operation(context.Context, List, string) (bool, error) { return true, nil }

// fastly says what an answer of Fastly's means; s is its status.
func (e *APIError) fastly(s string) string {
	switch {
	case e.Full():
		return "the ACL has room for no more entries: lower edge_push.max_entries, or have Fastly's support raise its limit"
	case e.Write && e.Throttled():
		return "Fastly takes no more changes for now: an account's user or automation token may make 1000 in an hour, with every tool that uses it"
	case e.Throttled():
		return s + ": too many requests, which all tools with this token count towards"
	case e.Write && e.Refused():
		return s + ": the token may read this ACL but not change it: it takes the scope global on this service, and a user or role that may change it"
	case e.Refused():
		return s + ": the token may not read this service: it takes the scope global:read, for mode: on global, and access to this service"
	case e.Write && e.Status == http.StatusNotFound:
		return s + ": the ACL, or an entry that was to go, is not there any more"
	case e.Status == http.StatusNotFound:
		return s + ": no such service or ACL for this token (edge_push.fastly.service_id, acl_id)"
	}
	return s
}

// do asks a path of the API and reads the answer into result; it returns the
// answer's header.
func (c fastly) do(ctx context.Context, l List, method, path string, body, result any) (http.Header, error) {
	base := c.base
	if base == "" {
		base = FastlyAPI
	}
	resp, err := c.send(ctx, request{list: l, method: method, url: base + path, header: [2]string{"Fastly-Key", l.Token}, body: body})
	if err != nil {
		return nil, err
	}
	if resp.status/100 != 2 {
		e := &APIError{CDN: Fastly, Status: resp.status, Write: method != http.MethodGet,
			Gone: resp.status == http.StatusNotFound && strings.HasPrefix(path, entriesPath(l))}
		var a struct {
			Msg    string `json:"msg"`
			Detail string `json:"detail"`
			Errors []struct {
				Title  string `json:"title"`
				Detail string `json:"detail"`
			} `json:"errors"`
		}
		_ = json.Unmarshal(resp.body, &a) // whatever it is, the status says enough
		if len(a.Errors) > 0 {
			a.Msg, a.Detail = a.Errors[0].Title, a.Errors[0].Detail
		}
		e.Detail = plain(scrub(strings.TrimSpace(a.Msg+" "+a.Detail), l.Token), 200)
		if resp.status == http.StatusTooManyRequests {
			e.Retry = resetIn(resp.header)
		}
		return nil, e
	}
	if len(resp.body) > maxAnswer {
		return nil, errors.New("Fastly's answer is too large")
	}
	if err := json.Unmarshal(resp.body, result); err != nil {
		return nil, errors.New("Fastly's answer is not what its API gives")
	}
	return resp.header, nil
}

// resetIn is how long the limit of requests lasts, by the clock of the
// answer; 0 if it does not say.
func resetIn(h http.Header) time.Duration {
	at, err := strconv.ParseInt(h.Get("Fastly-RateLimit-Reset"), 10, 64)
	if err != nil {
		return 0
	}
	now, err := http.ParseTime(h.Get("Date"))
	if err != nil {
		now = time.Now()
	}
	return min(max(time.Unix(at, 0).Sub(now), 0), 24*time.Hour)
}
