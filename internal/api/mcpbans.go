package api

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/netip"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/0x3e4/tempeh/internal/netguard"
	"github.com/0x3e4/tempeh/internal/privacy"
	"github.com/0x3e4/tempeh/internal/state"
)

// A proposal of a ban (kind "ban") bans wider than tempeh_ban does: a
// network wider than an IPv4 /24 or an IPv6 /48, down to a /16 or a /32;
// or a TLS fingerprint (JA4) that no host's visitors bring. Its target is
// kind:value as the ban list holds them, its value how long (30m, 12h, 7d
// at most: never for good). A person confirms it, so the ban is theirs:
// never one an MCP client may lift. Never a swarm: its id is a hash of what
// a client sends, which anyone can send, so a crowd's swarm can be made to
// look like a crawl for the minute tempeh looks.

var banMu sync.Mutex

// The widest network a proposal bans.
const wideBanV4, wideBanV6 = 16, 32

var (
	ja4Form    = regexp.MustCompile(`^[a-z][0-9a-z]{2}[di][0-9]{4}[0-9a-z]{2}_[0-9a-f]{12}_[0-9a-f]{12}$`)
	banTTLForm = regexp.MustCompile(`^[1-9][0-9]{0,4}(m|h|d)$`)
)

// proposedBan checks a proposed ban: its target kind:value as tempeh
// writes them, v how long. Whom a network must not reach (where the person
// allowed the client from, the caller, the person confirming) is checked
// where they are known: banReaches.
func (a *API) proposedBan(target, v string) (kind, value string, ttl time.Duration, err error) {
	kind, value, _ = strings.Cut(target, ":")
	if !banTTLForm.MatchString(v) {
		return kind, value, 0, errors.New("duration: such as 30m, 12h or 7d")
	}
	if ttl, err = parseBanDuration(v); err != nil {
		return kind, value, 0, err
	}
	switch kind {
	case "cidr":
		return kind, value, ttl, a.wideNetwork(value)
	case "ja4":
		if !ja4Form.MatchString(value) {
			return kind, value, ttl, errors.New("ja4: a fingerprint as tempeh shows it, such as t13d1516h2_8daaf6152771_02713d6af862")
		}
		return kind, value, ttl, a.ja4Unknown(value)
	}
	return kind, value, ttl, errors.New("kind: cidr or ja4; tempeh_ban bans an address or a narrow network itself, a person a swarm on the dashboard")
}

// wideNetwork checks a network a proposal bans: as tempeh writes it,
// wider than tempeh_ban's and at most a /16 or /32, on the internet in
// every address, and clear of what tempeh must not ban.
func (a *API) wideNetwork(s string) error {
	p, err := netip.ParsePrefix(s)
	if err != nil || p.Addr().Is4In6() || p.Addr().Zone() != "" || p.Masked().String() != s {
		return errors.New("cidr: a network as tempeh writes it, such as 198.51.0.0/16")
	}
	v4 := p.Addr().Is4()
	switch {
	case v4 && p.Bits() >= 24 || !v4 && p.Bits() >= 48:
		return errors.New("cidr: a network this narrow tempeh_ban bans itself, without a proposal")
	case v4 && p.Bits() < wideBanV4 || !v4 && p.Bits() < wideBanV6:
		return fmt.Errorf("cidr: at most an IPv4 /%d or an IPv6 /%d; wider ones on the dashboard", wideBanV4, wideBanV6)
	}
	if why := netguard.PublicPrefix(p); why != "" {
		return fmt.Errorf("cidr: %s is %s; a proposal bans addresses on the internet only", p, why)
	}
	for _, q := range a.Config().Protected() {
		if q.IsValid() && overlaps(q, p) {
			return fmt.Errorf("cidr: %s overlaps %s, which tempeh must not ban this way (trusted_proxies, kernel.never_escalate, dashboard.mcp.allow_from)", p, q)
		}
	}
	return nil
}

// ja4Unknown says why a fingerprint may not be banned on every host: what
// visitors bring is a browser's, its people's. What tempeh learns of every
// host together holds each host's: a fingerprint good requests brought
// lately on any host, known yet or not (a rare browser), is never banned.
// Nor before tempeh has counted long enough to have seen it, nor without
// what it learns.
func (a *API) ja4Unknown(ja4 string) error {
	if a.Edge == nil || a.Edge.Learn == nil {
		return errors.New("ja4: tempeh learns nothing of the visitors here, so it cannot tell whether people bring it")
	}
	l := a.Edge.Learn
	if !l.Settled() {
		return errors.New("ja4: tempeh has counted the visitors here for less than 3 hours, so it cannot tell yet whether people bring it")
	}
	if l.Seen("ja4", ja4) {
		return errors.New("ja4: visitors brought it lately; banning it would ban people")
	}
	// And now: requests of it that came back with tempeh's visitor cookie
	// or a passed challenge, whose scores may be too high to teach the
	// learner. Counted, not as a share: requests added to dilute them do
	// not take those away.
	if a.Edge.Swarms != nil {
		for _, s := range a.Edge.Swarms.Top("", math.MaxInt) {
			if s.JA4 == ja4 && (s.Returning*float64(s.Rate1m) >= 0.5 || s.Cleared*float64(s.Rate1m) >= 0.5) {
				return fmt.Errorf("ja4: visitors of %s bring it now: requests of it came back with tempeh's visitor cookie or a passed challenge", s.Host)
			}
		}
	}
	return nil
}

// banReaches says why the network of a proposed ban may not be banned for
// grant g: it holds where the person allowed the client from, or the
// address of at (the caller, the person confirming). Where that place is
// a pseudonym of their /24 or /48, or not kept, no network is safe: one
// this wide may hold it, whatever it reads as.
func (a *API) banReaches(g state.MCPGrant, kind, value string, at ...netip.Addr) error {
	if kind != "cidr" {
		return nil
	}
	p, err := netip.ParsePrefix(value)
	if err != nil {
		return errors.New("cidr: not a network")
	}
	ca, err := netip.ParseAddr(g.ConsentAddr)
	switch {
	case privacy.IsPseudonym(g.ConsentAddr):
		return errors.New("cidr: this client was allowed while client addresses were pseudonymized, so where from cannot be told: it proposes no network")
	case err != nil:
		return errors.New("cidr: tempeh kept no address this client was allowed from: allow it again before it proposes a network")
	case overlaps(single(ca), p):
		return fmt.Errorf("cidr: %s holds where the person who allowed this client allowed it from", p)
	}
	for _, x := range at {
		if x.IsValid() && overlaps(single(x), p) {
			return fmt.Errorf("cidr: %s holds %s, where this comes from", p, x)
		}
	}
	return nil
}

// banNow: "banned" while a ban of the same kind and value is in effect,
// else ruleNew.
func banNow(a *API, _ ruleIndex, target string) (string, bool) {
	kind, value, _ := strings.Cut(target, ":")
	if a.Edge == nil {
		return ruleNew, true
	}
	for _, b := range a.Edge.Bans.List() {
		if b.Kind == kind && b.Value == value {
			return "banned", true
		}
	}
	return ruleNew, true
}

// applyBan makes a confirmed ban through the dashboard's handler, after
// every check once more: the confirming person's own address among them.
func (a *API) applyBan(w http.ResponseWriter, r *http.Request, p state.MCPProposal) {
	banMu.Lock()
	defer banMu.Unlock()
	kind, value, ttl, err := a.proposedBan(p.Target, p.Value)
	if err != nil {
		writeErr(w, http.StatusConflict, err.Error())
		return
	}
	g, ok := a.MCP.Grant(p.Grant)
	if !ok {
		writeErr(w, http.StatusConflict, "the client was taken back")
		return
	}
	if err := a.banReaches(g, kind, value, a.mcpAddr(r)); err != nil {
		writeErr(w, http.StatusConflict, err.Error())
		return
	}
	if now, _ := banNow(a, nil, p.Target); now != p.Base {
		writeErr(w, http.StatusConflict, "it was banned since it was proposed")
		return
	}
	body, _ := json.Marshal(BanRequest{Kind: kind, Value: value, TTL: ttl.String(),
		Reason: clip("confirmed proposal "+p.ID+": "+p.Reason, 240)})
	req := r.Clone(r.Context()) // the same audit record
	req.Body, req.ContentLength = io.NopCloser(bytes.NewReader(body)), int64(len(body))
	a.addBan(w, req)
}

// proposeBanTool proposes a wide ban.
func proposeBanTool(a *API, c *toolCall) (any, error) {
	kind, value := c.str("kind"), strings.TrimSpace(c.str("value"))
	switch kind {
	case "cidr":
		// As tempeh writes it: masked, an IPv4-mapped one as IPv4.
		if p, err := netip.ParsePrefix(value); err == nil {
			if p.Addr().Is4In6() && p.Bits() >= 96 {
				p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
			}
			value = p.Masked().String()
		}
	case "ja4":
		value = strings.ToLower(value)
	}
	target := kind + ":" + value
	if _, _, _, err := a.proposedBan(target, c.str("duration")); err != nil {
		return nil, err
	}
	if err := a.banReaches(c.g, kind, value, a.mcpAddr(c.r)); err != nil {
		return nil, err
	}
	return a.asGrant(c, http.MethodPost, "/api/mcp/proposals", ProposalRequest{Kind: "ban", Target: target, Value: c.str("duration"), Reason: c.str("reason")})
}

// banTitle is a proposed ban in a line, for the notification.
func banTitle(target, v string) string {
	kind, value, _ := strings.Cut(target, ":")
	return "ban " + kind + " " + value + " for " + v
}
