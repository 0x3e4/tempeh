package rulesource

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/0x3e4/tempeh/internal/netguard"
	"github.com/0x3e4/tempeh/internal/state"
)

// Trust says what a source's rules may do unasked.
const (
	// TrustReview (the default): a new rule starts in shadow, a changed
	// one waits beside the version in force until someone takes it.
	TrustReview = "review"
	// TrustFull: the rules run as published, at once.
	TrustFull = "full"
)

// Source is a place that publishes rules, as rule_sources.sources names it.
type Source struct {
	// Preset is a source tempeh knows: its address and key are built in.
	Preset string `yaml:"preset,omitempty" json:"preset,omitempty"`
	// Name says which source a rule is from: the ids of its rules start
	// with it. A preset has its own.
	Name string `yaml:"name,omitempty" json:"name"`
	// URL is the published file, or the folder of a release.json.
	URL string `yaml:"url,omitempty" json:"url"`
	// Key is the publisher's public key, ed25519:….
	Key string `yaml:"key,omitempty" json:"key"`
	// Packs are those taken; none named: all, those to come too.
	Packs []string `yaml:"packs,omitempty" json:"packs,omitempty"`
	Trust string   `yaml:"trust,omitempty" json:"trust"`
	// Every is how often this one is looked at, in place of
	// rule_sources.every: a hub of one's own more often.
	Every time.Duration `yaml:"every,omitempty" json:"-"`
	// TokenFile holds the token a private source asks for. One joined with
	// a connection code has its token among the secrets instead.
	// Only tempeh.yaml names it: through the API it would send any file.
	TokenFile string `yaml:"token_file,omitempty" json:"-"`
	// Token is sent with every look; it is never written or shown.
	Token string `yaml:"-" json:"-"`

	// keys are Key's, or the preset's; stands: its rules keep their ids
	// and stand in for the copies in the image (a preset's).
	keys   []string
	stands bool
}

// Preset is a source built in.
type Preset struct {
	Name, Title, URL string
	Keys             []string
	// Stands: its rules keep their ids and stand in for the copies in the
	// image. Those of one that does not are other people's.
	Stands bool
}

// Presets are the sources built in, as tempeh's repository publishes them:
// its own rules, and those others contributed. One key signs both; which of
// the two a release is stands in it (Accepts).
var Presets = []Preset{{
	Name: "tempeh", Title: "tempeh's own rules",
	URL:    "https://raw.githubusercontent.com/0x3e4/tempeh/main/rules/release.json",
	Keys:   []string{tempehKey},
	Stands: true,
}, {
	Name: Community, Title: "rules from the community",
	URL:  "https://raw.githubusercontent.com/0x3e4/tempeh/main/rules/community.json",
	Keys: []string{tempehKey},
}}

var sourceName = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)

// Resolve fills in what a preset brings and the defaults, and checks the
// source.
func (s *Source) Resolve() error {
	if s.Preset != "" {
		i := slices.IndexFunc(Presets, func(p Preset) bool { return p.Name == s.Preset })
		if i < 0 {
			return fmt.Errorf("rule_sources: no preset %q (there are: tempeh, %s)", s.Preset, Community)
		}
		p := Presets[i]
		if s.Name != "" && s.Name != p.Name || s.URL != "" && s.URL != p.URL || s.Key != "" {
			return fmt.Errorf("rule_sources: preset %s brings its name, url and key: leave them out", s.Preset)
		}
		s.Name, s.URL, s.keys, s.stands = p.Name, p.URL, p.Keys, p.Stands
		if !p.Stands && s.Trust == TrustFull {
			return fmt.Errorf("rule_sources: preset %s: its rules start in shadow and changes wait, always: leave trust out", s.Preset)
		}
	} else {
		if !sourceName.MatchString(s.Name) {
			return fmt.Errorf("rule_sources: name %q: up to 32 lowercase letters, digits and -", s.Name)
		}
		// A source of one's own may be named community: some were before
		// there was the preset.
		if slices.ContainsFunc(Presets, func(p Preset) bool { return p.Stands && p.Name == s.Name }) {
			return fmt.Errorf("rule_sources: %s is a preset's name: write preset: %s, or give yours another", s.Name, s.Name)
		}
		if err := checkURL(s.URL); err != nil {
			return fmt.Errorf("rule_sources: %s: %w", s.Name, err)
		}
		if _, err := ParseKey(s.Key); err != nil {
			return fmt.Errorf("rule_sources: %s: key: %w", s.Name, err)
		}
		s.keys, s.stands = []string{s.Key}, false
	}
	for _, p := range s.Packs {
		if !packName.MatchString(p) {
			return fmt.Errorf("rule_sources: %s: %q is not the name of a pack", s.Name, p)
		}
	}
	if s.Every != 0 && s.Every < time.Minute {
		return fmt.Errorf("rule_sources: %s: every must be at least 1m", s.Name)
	}
	if s.TokenFile != "" && s.Preset != "" {
		return fmt.Errorf("rule_sources: preset %s takes no token", s.Preset)
	}
	switch s.Trust {
	case "":
		s.Trust = TrustReview
	case TrustReview, TrustFull:
	default:
		return fmt.Errorf("rule_sources: %s: trust: review or full, not %q", s.Name, s.Trust)
	}
	return nil
}

// Bearer is the token to send to the source: its file's, or the one among
// the secrets that was given for this address. "" when it asks for none.
func (s Source) Bearer(secrets map[string]string) (string, error) {
	if s.TokenFile == "" {
		return state.RuleSourceToken(secrets, s.Name, s.URL), nil
	}
	b, err := os.ReadFile(s.TokenFile)
	if err != nil {
		return "", fmt.Errorf("token_file: %w", err)
	}
	t := strings.TrimSpace(string(b))
	if !ValidToken(t) {
		return "", fmt.Errorf("token_file: %s holds no token: one line of 16 to 512 letters, digits and -._~+/=", s.TokenFile)
	}
	return t, nil
}

func checkURL(raw string) error {
	u, err := url.Parse(raw)
	switch {
	case err != nil || u.Hostname() == "":
		return errors.New("url: not an address")
	case u.Scheme != "https":
		return errors.New("url: only https")
	case u.User != nil || u.RawQuery != "" || u.Fragment != "":
		// tempeh.yaml, the audit log and the dashboard show it.
		return errors.New("url: without a password, a query or a fragment")
	}
	// An address is checked now; a name is checked at every connection.
	if ip, err := netip.ParseAddr(u.Hostname()); err == nil {
		if why := netguard.Refused(ip); why != "" {
			return fmt.Errorf("url: %s is %s", ip, why)
		}
	}
	return nil
}

// fileURL is where the published file is.
func (s Source) fileURL() string {
	if strings.HasSuffix(s.URL, "/") {
		return s.URL + "release.json"
	}
	return s.URL
}

// Wants reports whether pack is one of those taken.
func (s Source) Wants(pack string) bool { return len(s.Packs) == 0 || slices.Contains(s.Packs, pack) }

// ID is the id a rule of the source runs under.
func (s Source) ID(id string) string {
	if s.stands {
		return id
	}
	return s.Name + "." + id
}

// identity names who signs: with another key the count of releases starts
// anew, and what is there does not say what the new one brings.
func (s Source) identity() string {
	sum := sha256.Sum256([]byte(strings.Join(s.keys, " ")))
	return hex.EncodeToString(sum[:8])
}

// settings is what a plan depends on besides the release.
func (s Source) settings() string {
	packs := slices.Clone(s.Packs)
	slices.Sort(packs)
	return s.identity() + " " + s.Trust + " " + strings.Join(packs, ",")
}
