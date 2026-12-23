package config

import (
	"errors"
	"fmt"
	"maps"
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
	Mode       string             `yaml:"mode"`
	Cloudflare EdgePushCloudflare `yaml:"cloudflare"`
	// Sources: whose bans are handed on (state.BanSources).
	Sources []string `yaml:"sources"`
	// MinTTL: a ban made for less is not worth the CDN's while, and is
	// gone before it is there everywhere.
	MinTTL     time.Duration `yaml:"min_ttl"`
	MaxEntries int           `yaml:"max_entries"`
	// MaxAdds is how many bans go to the list in an hour: Cloudflare
	// throttles an account that changes its lists a lot.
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

func defaultEdgePush() EdgePush {
	return EdgePush{Mode: edgepush.ModeOff, Sources: slices.Clone(state.BanSources), MinTTL: 30 * time.Minute, MaxEntries: 5000, MaxAdds: 500, Resync: 15 * time.Minute}
}

// On reports whether edge_push looks at bans and the CDN's list.
func (e *EdgePush) On() bool { return e.Mode != "" && e.Mode != edgepush.ModeOff }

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
	c := &e.Cloudflare
	if !e.On() {
		if edgepush.CloudflareID(c.AccountID) && c.TokenFile != "" {
			_ = c.readToken()
		}
		return nil
	}
	switch {
	case !edgepush.CloudflareID(c.AccountID):
		return fmt.Errorf("edge_push.cloudflare.account_id: %q is not an account's id: 32 characters, 0-9 and a-f", c.AccountID)
	case !edgepush.CloudflareID(c.ListID):
		return fmt.Errorf("edge_push.cloudflare.list_id: %q is not a list's id: 32 characters, 0-9 and a-f (not its name)", c.ListID)
	case c.TokenFile == "":
		return errors.New("edge_push.cloudflare.token_file is missing: a file with the API token alone")
	}
	return c.readToken()
}

func (c *EdgePushCloudflare) readToken() error {
	data, err := os.ReadFile(c.TokenFile)
	if err != nil {
		return fmt.Errorf("edge_push.cloudflare.token_file: %w", err)
	}
	token := strings.TrimSpace(string(data))
	if err := edgepush.CheckCloudflareToken(token); err != nil {
		return fmt.Errorf("edge_push.cloudflare.token_file: %w", err)
	}
	c.Token = token
	return nil
}

// EdgePushOptions are the settings of edge_push. What is never handed on:
// what an MCP client may not ban either (Protected), edge_push.never, and
// the address ranges of every CDN tempeh knows, trusted or not: a ban of
// one of those would refuse a CDN's customers and its own checks.
func (c *Config) EdgePushOptions() *edgepush.Options {
	e := &c.EdgePush
	o := &edgepush.Options{Mode: e.Mode, Resync: e.Resync, MaxAdds: e.MaxAdds,
		Cloudflare: edgepush.Cloudflare{Account: e.Cloudflare.AccountID, List: e.Cloudflare.ListID, Token: e.Cloudflare.Token},
		Rules:      edgepush.Rules{Sources: e.Sources, MinTTL: e.MinTTL, MaxEntries: e.MaxEntries}}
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
