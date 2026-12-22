package state

import (
	"regexp"
	"slices"
	"strings"
	"time"
)

// Secrets are values set on the dashboard that are never shown again: a
// credential, or what holds one (an Apprise URL with its token). They live
// in a file of their own in the data directory, readable by tempeh alone
// (0600), or with cluster.redis in a table every worker reads; never in
// tempeh.yaml, which ends up in backups and repositories, and never in an
// API answer. An environment variable for the same setting wins over them.
type Secrets struct {
	r *Records[SecretEntry]
}

// SecretEntry is one secret, with who set it and when.
type SecretEntry struct {
	Value string    `json:"value"`
	By    string    `json:"by,omitempty"`
	Set   time.Time `json:"set"`
}

// Secret names: the settings that may be kept as a secret.
const (
	SecretAppriseURL  = "notify.apprise_url"
	SecretAppriseURLs = "notify.urls" // one per line
	SecretAppriseKey  = "notify.key"
	SecretGreyNoise   = "greynoise.key"
)

// SecretFeedURL is the start of the name of a list's link kept as a
// secret, its token in it: feeds.url.<the list's name>.
const SecretFeedURL = "feeds.url."

// maxFeedSecrets bounds the lists' links kept as secrets.
const maxFeedSecrets = 64

// SecretIntelKey names a service's key (an integrations definition):
// intel.<id>.key. maxIntelSecrets bounds them.
var SecretIntelKey = regexp.MustCompile(`^intel\.[a-z0-9][a-z0-9-]{0,31}\.key$`)

const maxIntelSecrets = 32

// SecretRuleSource is the start of the name of a private rule source's
// token: rule_sources.token.<the source's name>. It is kept with the
// address it is for (RuleSourceToken), and sent nowhere else.
const SecretRuleSource = "rule_sources.token."

// SecretRuleHub is the private key this tempeh signs the rules with that it
// shares (rule_hub).
const SecretRuleHub = "rule_hub.key"

const maxRuleSourceSecrets = 64

// RuleSourceToken is the token of the source name for the address url, ""
// when there is none.
func RuleSourceToken(values map[string]string, name, url string) string {
	at, token, _ := strings.Cut(values[SecretRuleSource+name], " ")
	if at != url {
		return ""
	}
	return token
}

// SecretNames are the names a secret may have, besides the lists' links
// (SecretFeedURL).
var SecretNames = []string{SecretAppriseURL, SecretAppriseURLs, SecretAppriseKey, SecretGreyNoise}

const maxSecret = 16 << 10

// NewSecrets loads the secrets from file if it exists; an empty file name
// keeps them in memory. onChange is called after every change, also one
// another worker made, with the values as they are now; it runs with the
// table locked and must not change it.
func NewSecrets(file string, onChange func(map[string]string)) (*Secrets, error) {
	var hook func(map[string]SecretEntry)
	if onChange != nil {
		hook = func(m map[string]SecretEntry) { onChange(values(m)) }
	}
	r, err := newRecords(file, len(SecretNames)+maxFeedSecrets+maxIntelSecrets+maxRuleSourceSecrets+1, func(name string, e SecretEntry) bool {
		return ValidSecret(name, e.Value)
	}, hook)
	if err != nil {
		return nil, err
	}
	r.perm = 0o600
	return &Secrets{r: r}, nil
}

func values(m map[string]SecretEntry) map[string]string {
	out := make(map[string]string, len(m))
	for k, e := range m {
		out[k] = e.Value
	}
	return out
}

// Values are the secrets set, by name. A nil Secrets has none.
func (s *Secrets) Values() map[string]string {
	if s == nil {
		return map[string]string{}
	}
	return values(s.r.Snapshot())
}

// Set keeps a secret; an empty value removes it.
func (s *Secrets) Set(name, value, by string) error {
	if value == "" {
		_, err := s.r.Delete(name)
		return err
	}
	return s.r.Put(map[string]SecretEntry{name: {Value: value, By: by, Set: time.Now().UTC()}}, false)
}

// Refresh picks up what other workers changed.
func (s *Secrets) Refresh() error { return s.r.Refresh() }

// Share moves the secrets to st, for workers on different hosts.
func (s *Secrets) Share(st Store) error { return s.r.Share(st) }

// Pend refuses changes until Share; see Records.Pend.
func (s *Secrets) Pend() { s.r.Pend() }

// Gen grows with every change, here or from another worker: the
// dashboard's live stream watches it. A nil Secrets has none.
func (x *Secrets) Gen() uint64 {
	if x == nil {
		return 0
	}
	return x.r.Gen()
}

// ValidSecret reports whether a secret may be kept by this name, with this
// value.
func ValidSecret(name, value string) bool {
	named := slices.Contains(SecretNames, name) || strings.HasPrefix(name, SecretFeedURL) && len(name) <= len(SecretFeedURL)+64 ||
		SecretIntelKey.MatchString(name) || name == SecretRuleHub ||
		strings.HasPrefix(name, SecretRuleSource) && len(name) > len(SecretRuleSource) && len(name) <= len(SecretRuleSource)+32
	return named && value != "" && len(value) <= maxSecret
}

// SetMany keeps the secrets, over those of the same names, all or none.
func (s *Secrets) SetMany(values map[string]string, by string) error {
	now := time.Now().UTC()
	m := make(map[string]SecretEntry, len(values))
	for n, v := range values {
		m[n] = SecretEntry{Value: v, By: by, Set: now}
	}
	return s.r.Put(m, false)
}

// Fits says whether secrets by these names could be set now (SetMany).
func (s *Secrets) Fits(names []string) error { return s.r.Fits(names) }
