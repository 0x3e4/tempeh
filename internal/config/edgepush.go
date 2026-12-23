package config

import (
	"errors"
	"fmt"
	"maps"
	"math"
	"net/netip"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/0x3e4/tempeh/internal/edgepush"
	"github.com/0x3e4/tempeh/internal/state"
)

// EdgePush hands tempeh's bans of addresses on to the CDN in front of it,
// which refuses the banned clients at its edge. A person tempeh would let
// back in is refused there without tempeh seeing them, so little is handed
// on by default and what must never be refused is held back.
type EdgePush struct {
	// Mode: off, dry_run: the CDN's list is read, and what it would hold is
	// shown, or on: the list is kept so.
	Mode string `yaml:"mode"`
	// The CDN whose list it is: one of these. A list at another one could
	// not be kept as well while the first puts tempeh off.
	Cloudflare EdgePushCloudflare `yaml:"cloudflare"`
	Fastly     EdgePushFastly     `yaml:"fastly"`
	AWSWAF     EdgePushAWSWAF     `yaml:"aws_waf"`
	// Sources: whose bans are handed on (state.BanSources).
	Sources []string `yaml:"sources"`
	// MinTTL: a ban made for less is not worth the CDN's while, and is
	// gone before it is there everywhere.
	MinTTL time.Duration `yaml:"min_ttl"`
	// MaxEntries: unless it is set, what the CDN has room for
	// (edgepush.CDNs).
	MaxEntries int `yaml:"max_entries"`
	// MaxAdds is how many bans go to the list in an hour: a CDN throttles
	// an account that changes its lists a lot.
	MaxAdds int `yaml:"max_adds_per_hour"`
	// Never are addresses and ranges no ban of which is handed on, beside
	// Protected and the CDNs' own.
	Never []string `yaml:"never"`
	// Resync is how often the CDN's list is read.
	Resync time.Duration `yaml:"resync"`

	never []netip.Prefix
}

// EdgePushCloudflare is the list at Cloudflare.
type EdgePushCloudflare struct {
	AccountID string `yaml:"account_id"`
	// ListID is a list of the account of the type IP, for tempeh alone.
	ListID string `yaml:"list_id"`
	// TokenFile holds an API token for the account's lists.
	TokenFile string `yaml:"token_file"`
	Token     string `yaml:"-"` // from token_file; with mode: off "" if it cannot be read
}

// EdgePushFastly is the ACL of a CDN service at Fastly.
type EdgePushFastly struct {
	ServiceID string `yaml:"service_id"`
	// ACLID is an ACL in the active version of the service, for tempeh alone.
	ACLID string `yaml:"acl_id"`
	// TokenFile holds an API token for the service.
	TokenFile string `yaml:"token_file"`
	Token     string `yaml:"-"` // as Cloudflare's
}

// EdgePushAWSWAF are IP sets of AWS WAF, for CloudFront or for load balancers.
type EdgePushAWSWAF struct {
	// IPv4Set and IPv6Set are the ARNs of two IP sets for tempeh alone. Without
	// the second no ban of IPv6 addresses is handed on.
	IPv4Set string `yaml:"ipv4_set"`
	IPv6Set string `yaml:"ipv6_set"`
	// CredentialsFile holds an access key as AWS's own tools keep it.
	CredentialsFile string `yaml:"credentials_file"`
	Token           string `yaml:"-"` // as Cloudflare's; the key (edgepush.ReadAWSCredentials)
}

// byCDN stands for a max_entries that is not set.
const byCDN = math.MinInt

func defaultEdgePush() EdgePush {
	return EdgePush{Mode: edgepush.ModeOff, Sources: slices.Clone(state.BanSources), MinTTL: 30 * time.Minute, MaxEntries: byCDN, MaxAdds: 500, Resync: 15 * time.Minute}
}

// On reports whether edge_push looks at bans and the CDN's list.
func (e *EdgePush) On() bool { return e.Mode != "" && e.Mode != edgepush.ModeOff }

// CDN is whose list it is, as edge_push names it; "" if none is set.
func (e *EdgePush) CDN() string {
	switch {
	case e.Cloudflare != EdgePushCloudflare{}:
		return edgepush.Cloudflare
	case e.Fastly != EdgePushFastly{}:
		return edgepush.Fastly
	case e.AWSWAF != EdgePushAWSWAF{}:
		return edgepush.AWSWAF
	}
	return ""
}

// List is the list, with what is set of it.
func (e *EdgePush) List() edgepush.List {
	switch c, f, a := &e.Cloudflare, &e.Fastly, &e.AWSWAF; e.CDN() {
	case edgepush.Cloudflare:
		return edgepush.List{CDN: edgepush.Cloudflare, Account: c.AccountID, ID: c.ListID, Token: c.Token}
	case edgepush.Fastly:
		return edgepush.List{CDN: edgepush.Fastly, Account: f.ServiceID, ID: f.ACLID, Token: f.Token}
	case edgepush.AWSWAF:
		account, id, _ := edgepush.AWSSets(a.IPv4Set, a.IPv6Set) // checked, unless it is off
		return edgepush.List{CDN: edgepush.AWSWAF, Account: account, ID: id, Token: a.Token}
	}
	return edgepush.List{}
}

// maxEdgeAdds is the most max_adds_per_hour may be. maxKeptResync is how
// often a list that is kept is read at the least: someone else may change it.
const maxEdgeAdds, maxKeptResync = 5000, time.Hour

// check checks the settings and reads the token. With mode: off one that
// cannot be read is no error: it is wanted only for as long as entries are
// left at the CDN.
func (e *EdgePush) check() error {
	var err error
	switch e.Mode {
	case "", edgepush.ModeOff, edgepush.ModeDryRun, edgepush.ModeOn:
	default:
		return fmt.Errorf("edge_push.mode: %q is none of off, dry_run and on", e.Mode)
	}
	if e.On() && len(e.Sources) == 0 {
		return fmt.Errorf("edge_push.sources: name at least one of %s, or set mode: off", strings.Join(state.BanSources, ", "))
	}
	for _, s := range e.Sources {
		if !slices.Contains(state.BanSources, s) {
			return fmt.Errorf("edge_push.sources: %q is none of %s", s, strings.Join(state.BanSources, ", "))
		}
	}
	if e.MinTTL < time.Minute || e.MinTTL > 30*24*time.Hour {
		return errors.New("edge_push.min_ttl must be from 1m to 720h")
	}
	cdn := e.CDN()
	var named []string
	for _, c := range []struct {
		name string
		set  bool
	}{{edgepush.Cloudflare, e.Cloudflare != EdgePushCloudflare{}}, {edgepush.Fastly, e.Fastly != EdgePushFastly{}}, {edgepush.AWSWAF, e.AWSWAF != EdgePushAWSWAF{}}} {
		if c.set {
			named = append(named, c.name)
		}
	}
	if len(named) > 1 {
		return fmt.Errorf("edge_push names a list at more than one CDN (%s): it keeps one. To change to another, leave the first with mode: off until tempeh ctl status no longer names its list", strings.Join(named, ", "))
	}
	if e.MaxEntries == byCDN {
		if e.MaxEntries = edgepush.CDNs[cdn].Entries; cdn == "" {
			e.MaxEntries = edgepush.CDNs[edgepush.Cloudflare].Entries // nothing is counted against it
		}
	}
	if e.MaxEntries < 1 || e.MaxEntries > state.MaxBans {
		return fmt.Errorf("edge_push.max_entries must be from 1 to %d", state.MaxBans)
	}
	if e.MaxAdds < 1 || e.MaxAdds > maxEdgeAdds {
		return fmt.Errorf("edge_push.max_adds_per_hour must be from 1 to %d", maxEdgeAdds)
	}
	if e.Resync < 5*time.Minute || e.Resync > 24*time.Hour {
		return errors.New("edge_push.resync must be from 5m to 24h")
	}
	if e.Mode == edgepush.ModeOn && e.Resync > maxKeptResync {
		return errors.New("edge_push.resync must be at most 1h with mode: on")
	}
	if e.never, err = parsePrefixes("edge_push.never", e.Never); err != nil {
		return err
	}
	c, f, a := &e.Cloudflare, &e.Fastly, &e.AWSWAF
	readC := func() error {
		return readEdgeToken("edge_push.cloudflare.token_file", c.TokenFile, alone(edgepush.CheckCloudflareToken), &c.Token)
	}
	readF := func() error {
		return readEdgeToken("edge_push.fastly.token_file", f.TokenFile, alone(edgepush.CheckFastlyToken), &f.Token)
	}
	readA := func() error {
		return readEdgeToken("edge_push.aws_waf.credentials_file", a.CredentialsFile, edgepush.ReadAWSCredentials, &a.Token)
	}
	if !e.On() {
		if edgepush.CloudflareID(c.AccountID) && c.TokenFile != "" {
			_ = readC()
		}
		if edgepush.FastlyID(f.ServiceID) && f.TokenFile != "" {
			_ = readF()
		}
		if _, _, err := edgepush.AWSSets(a.IPv4Set, a.IPv6Set); err == nil && a.CredentialsFile != "" {
			_ = readA()
		}
		return nil
	}
	switch cdn {
	case edgepush.Cloudflare:
		switch {
		case !edgepush.CloudflareID(c.AccountID):
			return fmt.Errorf("edge_push.cloudflare.account_id: %q is not an account's id: 32 characters, 0-9 and a-f", c.AccountID)
		case !edgepush.CloudflareID(c.ListID):
			return fmt.Errorf("edge_push.cloudflare.list_id: %q is not a list's id: 32 characters, 0-9 and a-f (not its name)", c.ListID)
		case c.TokenFile == "":
			return errors.New("edge_push.cloudflare.token_file is missing: a file with the API token alone")
		}
		return readC()
	case edgepush.Fastly:
		switch {
		case !edgepush.FastlyID(f.ServiceID):
			return fmt.Errorf("edge_push.fastly.service_id: %q is not a service's id: about 22 letters and digits (not its name)", f.ServiceID)
		case !edgepush.FastlyID(f.ACLID):
			return fmt.Errorf("edge_push.fastly.acl_id: %q is not an ACL's id: about 22 letters and digits (not its name)", f.ACLID)
		case f.TokenFile == "":
			return errors.New("edge_push.fastly.token_file is missing: a file with the API token alone")
		}
		return readF()
	case edgepush.AWSWAF:
		if _, _, err := edgepush.AWSSets(a.IPv4Set, a.IPv6Set); err != nil {
			return fmt.Errorf("edge_push.aws_waf.%w", err)
		}
		if a.CredentialsFile == "" {
			return errors.New("edge_push.aws_waf.credentials_file is missing: a file with an access key, as AWS's own tools keep it (aws_access_key_id, aws_secret_access_key)")
		}
		return readA()
	}
	return errors.New("edge_push needs a list at a CDN: edge_push.cloudflare (account_id, list_id, token_file), edge_push.fastly (service_id, acl_id, token_file) or edge_push.aws_waf (ipv4_set, ipv6_set, credentials_file)")
}

// alone reads a file with a token alone, which check checks.
func alone(check func(string) error) func(string) (string, error) {
	return func(text string) (string, error) {
		s := strings.TrimSpace(text)
		return s, check(s)
	}
}

// readEdgeToken reads the token in file, the setting key, into token.
func readEdgeToken(key, file string, read func(string) (string, error), token *string) error {
	data, err := os.ReadFile(file)
	if err != nil {
		return fmt.Errorf("%s: %w", key, err)
	}
	s, err := read(string(data))
	if err != nil {
		return fmt.Errorf("%s: %w", key, err)
	}
	*token = s
	return nil
}

// EdgePushOptions are the settings of edge_push. What is never handed on:
// what an MCP client may not ban either (Protected), edge_push.never, and
// the address ranges of every CDN tempeh knows, trusted or not: a ban of
// one of those would refuse a CDN's customers and its own checks.
func (c *Config) EdgePushOptions() *edgepush.Options {
	e := &c.EdgePush
	o := &edgepush.Options{Mode: e.Mode, Resync: e.Resync, MaxAdds: e.MaxAdds,
		List:  e.List(),
		Rules: edgepush.Rules{Sources: e.Sources, MinTTL: e.MinTTL, MaxEntries: e.MaxEntries, NoIPv6: e.CDN() == edgepush.AWSWAF && e.AWSWAF.IPv6Set == ""}}
	if e.CDN() == edgepush.AWSWAF { // each family has a set of its own
		o.Rules.Room = edgepush.CDNs[edgepush.AWSWAF].Room
	}
	if !e.On() {
		return o
	}
	o.Rules.Protected = append(c.Protected(), e.never...)
	names := BuiltInRanges()
	for _, n := range slices.Sorted(maps.Keys(names)) { // in one order: the options are compared
		o.Rules.Protected = append(o.Rules.Protected, names[n]...)
	}
	return o
}
