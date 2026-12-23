package edgepush

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// awsRoom is how many addresses an IP set holds, whatever one pays.
const awsRoom = 10_000

var (
	ipSetARN = regexp.MustCompile(`^arn:(aws(?:-[a-z]+)*):wafv2:([a-z]{2,8}(?:-[a-z]{2,12}){1,3}-[0-9]{1,2}):([0-9]{12}):(global|regional)/ipset/([0-9A-Za-z_-]{1,128}/[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12})$`)
	// awsDomains are where the APIs of each of AWS's partitions are.
	awsDomains = map[string]string{"aws": "amazonaws.com", "aws-us-gov": "amazonaws.com", "aws-cn": "amazonaws.com.cn", "aws-eusc": "amazonaws.eu"}
)

// AWSSets reads the ARNs of AWS WAF's IP sets, the one for IPv4 and the one
// for IPv6 ("": none), into whom a List of them belongs to and its id. The
// first is what all of its requests go by: partition, region, account and
// scope. The id is that of each set, its name and its id, with a comma between.
func AWSSets(v4, v6 string) (account, id string, err error) {
	const form = "arn:aws:wafv2:<region>:<account>:<global or regional>/ipset/<name>/<id>"
	if v4 == "" {
		return "", "", errors.New("ipv4_set is missing (" + form + ")")
	}
	for i, arn := range []string{v4, v6} {
		if arn == "" {
			continue
		}
		key := []string{"ipv4_set", "ipv6_set"}[i]
		p := ipSetARN.FindStringSubmatch(arn)
		if p == nil || awsDomains[p[1]] == "" {
			return "", "", fmt.Errorf("%s: %q is not the ARN of an IP set (%s)", key, arn, form)
		}
		if p[1] == "aws" && p[4] == "global" && p[2] != "us-east-1" {
			return "", "", fmt.Errorf("%s: the IP sets for CloudFront (global) are in us-east-1, not in %s", key, p[2])
		}
		of := strings.Join(p[1:5], ":")
		switch {
		case i == 0:
			account, id = of, p[5]
		case of != account:
			return "", "", errors.New("ipv6_set is of another account, region or scope than ipv4_set: one rule cannot use both")
		case p[5] == id:
			return "", "", errors.New("ipv6_set names the same set as ipv4_set: AWS keeps IPv6 addresses in a set of their own")
		default:
			id += "," + p[5]
		}
	}
	return account, id, nil
}

// aws is the API of AWS WAF's IP sets. Its lists differ from those of the
// other CDNs in three ways:
//
// IPv4 and IPv6 each take a set of their own. A List here is both, and one that
// is to be emptied a set alone.
//
// An address has no comment. So a set is tempeh's as a whole, by a mark in its
// description, and AWS does not tell of an entry which ban it is for and when
// that ends.
//
// A change replaces the whole set. It is made to what the last read found
// (List.sets), and AWS refuses it if anyone changed the set since: then
// nothing of theirs is written over, and nothing of it is tempeh's.
type aws struct{ *Client }

// ipSet is an IP set as it was last read, or written since.
type ipSet struct {
	id    string // its name and its id
	v6    bool
	about string // its description
	lock  string // what the next change has to name
	on    map[netip.Prefix]bool
	odd   []string // what is in it and no address
}

type ipSets []*ipSet

// awsMark is the description of a set of the tempeh with this id. AWS takes
// letters, digits, spaces and +=:#@/-,._ there.
func awsMark(of string) string {
	return "tempeh " + of + ": the addresses it bans. It takes off what others add."
}

var awsMarkForm = regexp.MustCompile(`^tempeh ([0-9a-f]{8})(?::|$)`)

// awsOwner is the id of the tempeh whose set it is by its description, or "".
func awsOwner(about string) string {
	if p := awsMarkForm.FindStringSubmatch(about); p != nil {
		return p[1]
	}
	return ""
}

func (c aws) read(ctx context.Context, l List, each func() error) (*Listing, error) {
	out := &Listing{Name: l.name(), sets: &ipSets{}, missed: map[string]int{}}
	var failed error
	for i, id := range l.lists() {
		if each != nil {
			if err := each(); err != nil {
				return out, err
			}
		}
		s, err := c.set(ctx, l, id)
		if err != nil {
			var a, was *APIError
			errors.As(err, &a)
			gone := a != nil && a.Gone
			if failed == nil || !gone && errors.As(failed, &was) && was.Gone {
				failed = inSet(id, err)
			}
			if !gone {
				out.missed[id] = 0
			}
			if ctx.Err() != nil || a != nil && a.Throttled() {
				return nil, failed
			}
			continue // the other one is of use without it: who is to go goes
		}
		*out.sets = append(*out.sets, s)
		name := nameOfSet(id)
		switch {
		case out.Unfit != "":
		case i == 0 && s.v6:
			out.Unfit = "cannot be used: edge_push.aws_waf.ipv4_set takes a set for IPv4, and " + name + " is one for IPv6"
		case i == 1 && !s.v6:
			out.Unfit = "cannot be used: edge_push.aws_waf.ipv6_set takes a set for IPv6, and " + name + " is one for IPv4"
		// Naming the wrong set must not fill it with the addresses of
		// attackers: a rule may let in whoever is in it.
		case !strings.Contains(strings.ToLower(name), "tempeh"):
			out.Unfit = "has a set that does not say that it is for tempeh, " + name + ": make one for tempeh alone, with tempeh in its name"
		}
		of := awsOwner(s.about)
		for _, p := range sorted(s.on) {
			out.Entries = append(out.Entries, Listed{ID: id + " " + p.String(), Prefix: p, Mark: Mark{Of: of}, set: id})
		}
		for _, x := range s.odd {
			out.found("", x, netip.Prefix{}, false, "")
		}
	}
	if len(*out.sets) == 0 {
		return nil, failed
	}
	return out, failed
}

func nameOfSet(id string) string {
	name, _, _ := strings.Cut(id, "/")
	return name
}

func inSet(id string, err error) error { return fmt.Errorf("the IP set %s: %w", nameOfSet(id), err) }

func sorted(on map[netip.Prefix]bool) []netip.Prefix {
	return slices.SortedFunc(maps.Keys(on), netip.Prefix.Compare)
}

// set reads one of the sets of l.
func (c aws) set(ctx context.Context, l List, id string) (*ipSet, error) {
	type answer struct {
		IPSet struct {
			Description      string
			IPAddressVersion string
			Addresses        []string
		}
		LockToken string
	}
	var a answer
	if err := c.again(ctx, func() error {
		a = answer{}
		return c.do(ctx, l, "GetIPSet", ofSet(l, id), &a)
	}); err != nil {
		return nil, err
	}
	s := &ipSet{id: id, v6: a.IPSet.IPAddressVersion == "IPV6", about: a.IPSet.Description, lock: a.LockToken, on: map[netip.Prefix]bool{}}
	if s.lock == "" || !s.v6 && a.IPSet.IPAddressVersion != "IPV4" {
		return nil, errors.New("AWS WAF's answer is not what its API gives")
	}
	for _, x := range a.IPSet.Addresses {
		if p, err := prefixOf(x); err == nil {
			s.on[p] = true
		} else {
			s.odd = append(s.odd, x)
		}
	}
	return s, nil
}

// ofSet is what names a set in a request.
func ofSet(l List, id string) map[string]any {
	name, id, _ := strings.Cut(id, "/")
	scope := "REGIONAL"
	if strings.HasSuffix(l.Account, ":global") {
		scope = "CLOUDFRONT"
	}
	return map[string]any{"Name": name, "Id": id, "Scope": scope}
}

func (c aws) add(ctx context.Context, l List, entries []Listed) (Carried, error) {
	of, put := "", 0
	return c.change(ctx, l, func(s *ipSet, on map[netip.Prefix]bool) string {
		for _, e := range entries {
			if e.Prefix.Addr().Is4() != s.v6 {
				on[e.Prefix], of = true, e.Of
				put++
			}
		}
		return awsMark(of)
	}, func() error {
		if put != len(entries) {
			return errors.New("edge_push.aws_waf names no IP set for some of the addresses")
		}
		return nil
	})
}

func (c aws) remove(ctx context.Context, l List, ids []string) (Carried, error) {
	gone := setOf(ids)
	return c.change(ctx, l, func(s *ipSet, on map[netip.Prefix]bool) string {
		maps.DeleteFunc(on, func(p netip.Prefix, _ bool) bool { return gone[s.id+" "+p.String()] })
		return s.about
	}, func() error { return nil })
}

// change makes a change to the sets of l as they were last read: edit makes it
// to what is in each, and gives the description that goes with it; once all
// are edited, check says whether it may be made. It is done if AWS says so of
// every set it concerns; that one set takes none does not keep it from the
// other, unless AWS takes none at all just now.
func (c aws) change(ctx context.Context, l List, edit func(s *ipSet, on map[netip.Prefix]bool) string, check func() error) (made Carried, failed error) {
	if l.sets == nil {
		return made, errors.New("the IP sets were not read before they were to be changed")
	}
	type edited struct {
		on    map[netip.Prefix]bool
		about string
	}
	next := make([]edited, 0, len(*l.sets))
	for _, s := range *l.sets {
		on := maps.Clone(s.on)
		about := edit(s, on)
		next = append(next, edited{on, about})
	}
	if err := check(); err != nil {
		return made, err
	}
	done := true
	for i, s := range *l.sets {
		if maps.Equal(next[i].on, s.on) {
			continue
		}
		var sure bool
		var err error
		if len(next[i].on)+len(s.odd) > awsRoom && len(next[i].on) > len(s.on) {
			err = &APIError{CDN: AWSWAF, Status: http.StatusBadRequest, Type: awsNoRoom, Write: true}
		} else {
			sure, err = c.put(ctx, l, s, next[i].on, next[i].about)
		}
		if err == nil {
			made.Part, done = true, done && sure
			continue
		}
		if failed == nil {
			failed = inSet(s.id, err)
		}
		var no *APIError
		made.Part = made.Part || !errors.As(err, &no) || no.Status >= 500
		if ctx.Err() != nil || no != nil && no.Throttled() {
			break
		}
	}
	if failed != nil {
		return made, failed
	}
	return Carried{Done: done}, nil
}

// put replaces what is in the set s, unless someone else changed it since.
// Not sure: the answer does not say that it was done.
func (c aws) put(ctx context.Context, l List, s *ipSet, on map[netip.Prefix]bool, about string) (sure bool, err error) {
	addresses := make([]string, 0, len(on)+len(s.odd))
	for _, p := range sorted(on) {
		addresses = append(addresses, p.String())
	}
	body := ofSet(l, s.id)
	body["Addresses"], body["LockToken"] = append(addresses, s.odd...), s.lock
	if about != "" { // without it, it would be gone
		body["Description"] = about
	}
	var a struct{ NextLockToken string }
	for i := range pageTries {
		if i > 0 && rest(ctx, c.rest) != nil {
			break
		}
		if e := c.turn(ctx); e != nil {
			return false, e
		}
		err = c.do(ctx, l, "UpdateIPSet", body, &a)
		var no *APIError
		if !errors.As(err, &no) || !no.Throttled() {
			break // made, or perhaps, or never
		}
	}
	if err != nil || a.NextLockToken == "" {
		return false, err
	}
	s.on, s.about, s.lock = on, about, a.NextLockToken
	return true, nil
}

// turn waits until a change may be asked for: AWS takes one in a second.
func (c aws) turn(ctx context.Context) error {
	c.mu.Lock()
	wait := c.rest - time.Since(c.changed)
	c.mu.Unlock()
	if err := rest(ctx, wait); err != nil {
		return err
	}
	c.mu.Lock()
	c.changed = time.Now()
	c.mu.Unlock()
	return nil
}

// operation: AWS carries a change out before it answers, though it takes a
// while until it holds everywhere.
func (c aws) operation(context.Context, List, string) (bool, error) { return true, nil }

// marked are the sets that were marked as one of these when they were last read
// or written.
func (ss *ipSets) marked(ids []string) (out []string) {
	for _, s := range *ss {
		if slices.Contains(ids, awsOwner(s.about)) {
			out = append(out, s.id)
		}
	}
	return out
}

// The errors of AWS's that say more than the status does.
const (
	awsNoRoom   = "WAFLimitsExceededException"
	awsNotThere = "WAFNonexistentItemException"
	awsChanged  = "WAFOptimisticLockException"
	awsDenied   = "AccessDeniedException"
	awsExpired  = "ExpiredTokenException"
	awsUnsigned = "InvalidSignatureException"
)

// AWS calls these a bad request at times.
var (
	awsThrottled = []string{"ThrottlingException", "Throttling", "ThrottledException", "TooManyRequestsException", "RequestLimitExceeded"}
	awsRefused   = []string{awsDenied, "AccessDenied", awsExpired, "ExpiredToken", awsUnsigned, "SignatureDoesNotMatch", "UnrecognizedClientException", "InvalidClientTokenId",
		"IncompleteSignature", "IncompleteSignatureException", "MissingAuthenticationToken", "MissingAuthenticationTokenException", "NotAuthorized", "OptInRequired"}
)

// aws says what an answer of AWS's means; s is its status.
func (e *APIError) aws(s string) string {
	switch {
	case e.Full():
		return "it has room for no more addresses: AWS takes " + strconv.Itoa(awsRoom) + " in each, so lower edge_push.max_entries"
	case e.Throttled():
		return s + ": AWS takes few requests in a second, of all tools of the account together"
	case e.Type == awsChanged:
		return "someone else changed it at the same moment, so tempeh reads it again before it changes anything"
	case e.Off > 0:
		return s + ": this server's clock is " + minutes(e.Off) + " fast: AWS takes no request until it is right"
	case e.Off < 0:
		return s + ": this server's clock is " + minutes(-e.Off) + " slow: AWS takes no request until it is right"
	case strings.HasPrefix(e.Type, "ExpiredToken"):
		return s + ": the key in edge_push.aws_waf.credentials_file has expired: put a new one there and reload tempeh"
	case e.Write && strings.HasPrefix(e.Type, "AccessDenied"):
		return s + ": the key may read this set but not change it: its policy needs wafv2:UpdateIPSet on the set's ARN"
	case strings.HasPrefix(e.Type, "AccessDenied"):
		return s + ": the key may not read this set: its policy needs wafv2:GetIPSet on the set's ARN, for mode: on wafv2:UpdateIPSet too, and this server's address if it is bound to one"
	case e.Refused():
		return s + ": AWS does not know this key, or its secret is wrong (edge_push.aws_waf.credentials_file)"
	case e.Type == awsNotThere && e.Write:
		return s + ": it is not there any more"
	case e.Type == awsNotThere && e.Gone:
		return s + ": no such IP set (edge_push.aws_waf.ipv4_set, ipv6_set)"
	case e.Type == awsNotThere && e.Whose != "":
		return s + ": the key in edge_push.aws_waf.credentials_file is of the account " + e.Whose + ", not of the one in the set's ARN"
	case e.Type == awsNotThere:
		return s + ": no such IP set for this key"
	}
	return s
}

// minutes is d for a person, in minutes, or in hours if it is more than two.
func minutes(d time.Duration) string {
	if d >= 2*time.Hour {
		return strconv.Itoa(int(d/time.Hour)) + " hours"
	}
	return strconv.Itoa(int(d.Round(time.Minute)/time.Minute)) + " minutes"
}

// clockOff is how far off this server's clock may be before AWS takes no
// request for it, less a little: it goes by five minutes.
const clockOff = 4 * time.Minute

// do asks AWS WAF for an operation and reads the answer into result.
func (c aws) do(ctx context.Context, l List, op string, body, result any) error {
	resp, err := c.call(ctx, l, "wafv2", func(h http.Header) {
		h.Set("Content-Type", "application/x-amz-json-1.1")
		h.Set("X-Amz-Target", "AWSWAF_20190729."+op)
	}, body)
	if err != nil {
		return err
	}
	if resp.status/100 != 2 {
		e := &APIError{CDN: AWSWAF, Status: resp.status, Write: op == "UpdateIPSet"}
		var a struct {
			Type    string `json:"__type"`
			Message string // or message
		}
		_ = json.Unmarshal(resp.body, &a) // whatever it is, the status says enough
		if a.Type == "" {
			a.Type = resp.header.Get("X-Amzn-Errortype")
		}
		if _, after, ok := strings.Cut(a.Type, "#"); ok {
			a.Type = after
		}
		a.Type, _, _ = strings.Cut(a.Type, ":")
		e.Type, e.Detail = plain(a.Type, 60), plain(scrub(a.Message, l.Token), 200)
		if e.Throttled() {
			e.Retry = time.Minute
		}
		if e.Refused() && !strings.HasPrefix(e.Type, "AccessDenied") {
			if at, err := http.ParseTime(resp.header.Get("Date")); err == nil && time.Since(at).Abs() > clockOff {
				e.Off = time.Since(at)
			}
			// It may show what was signed, the session token among it.
			e.Detail = ""
		}
		if e.Type == awsNotThere && !e.Write {
			e.Whose = c.whose(ctx, l)
			e.Gone = e.Whose != "" && e.Whose == strings.Split(l.Account+":::", ":")[2]
		}
		return e
	}
	if len(resp.body) > maxAnswer {
		return errors.New("AWS WAF's answer is too large")
	}
	if err := json.Unmarshal(resp.body, result); err != nil {
		return errors.New("AWS WAF's answer is not what its API gives")
	}
	return nil
}

var awsAccountForm = regexp.MustCompile(`(?:<Account>|"Account" *: *")([0-9]{12})(?:</Account>|")`)

// whose is the account the key is of, "" if AWS does not say. A set of another
// account is not there for the key, which looks just like one that was
// deleted: that must not have tempeh forget a set that is full.
func (c aws) whose(ctx context.Context, l List) string {
	resp, err := c.call(ctx, l, "sts", func(h http.Header) {
		h.Set("Content-Type", "application/x-www-form-urlencoded; charset=utf-8")
	}, []byte("Action=GetCallerIdentity&Version=2011-06-15")) // which takes no permission
	if err != nil || resp.status != http.StatusOK {
		return ""
	}
	if p := awsAccountForm.FindSubmatch(resp.body); p != nil {
		return string(p[1])
	}
	return ""
}

// call sends a signed request to a service of AWS's in the region of l.
func (c aws) call(ctx context.Context, l List, service string, headers func(http.Header), body any) (*answer, error) {
	region := strings.Split(l.Account+":", ":")[1]
	return c.send(ctx, request{list: l, method: http.MethodPost, url: c.url(l, service), body: body, sign: func(r *http.Request, body []byte) {
		headers(r.Header)
		signV4(r, body, keyOf(l.Token), region, service, time.Now())
	}})
}

// url is where the service is. The region comes from an ARN AWSSets has seen.
func (c aws) url(l List, service string) string {
	if c.base != "" {
		return c.base + "/"
	}
	p := strings.Split(l.Account+":", ":")
	return "https://" + service + "." + p[1] + "." + awsDomains[p[0]] + "/"
}
