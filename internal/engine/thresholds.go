package engine

import (
	"slices"
	"strings"
)

// HostThresholds is what thresholds.hosts sets for some hosts: any of the
// three, the rest as thresholds says.
type HostThresholds struct {
	Challenge *int `yaml:"challenge,omitempty" json:"challenge,omitempty"`
	Tarpit    *int `yaml:"tarpit,omitempty" json:"tarpit,omitempty"`
	Block     *int `yaml:"block,omitempty" json:"block,omitempty"`
}

// Over is base with what h sets.
func (h HostThresholds) Over(base Thresholds) Thresholds {
	if h.Challenge != nil {
		base.Challenge = *h.Challenge
	}
	if h.Tarpit != nil {
		base.Tarpit = *h.Tarpit
	}
	if h.Block != nil {
		base.Block = *h.Block
	}
	return base
}

// HostRule is one entry of thresholds.hosts: a host name or *.domain
// (normalized) and what it sets.
type HostRule struct {
	Pattern string
	HostThresholds
}

// Covers reports whether the rule is for host (normalized).
func (r *HostRule) Covers(host string) bool {
	if rest, ok := strings.CutPrefix(r.Pattern, "*."); ok {
		return strings.HasSuffix(host, "."+rest)
	}
	return host != "" && host == r.Pattern
}

// SortHostRules puts the closest first: the exact names, then the
// longest *.domain.
func SortHostRules(list []HostRule) {
	slices.SortFunc(list, func(a, b HostRule) int {
		aw, bw := strings.HasPrefix(a.Pattern, "*."), strings.HasPrefix(b.Pattern, "*.")
		switch {
		case aw != bw && !aw:
			return -1
		case aw != bw:
			return 1
		case len(a.Pattern) != len(b.Pattern):
			return len(b.Pattern) - len(a.Pattern)
		}
		return strings.Compare(a.Pattern, b.Pattern)
	})
}

// ThresholdsFor are the thresholds for host (any case, with or without a
// port): the closest of hosts (sorted by SortHostRules) over base.
func ThresholdsFor(base Thresholds, hosts []HostRule, host string) Thresholds {
	if len(hosts) == 0 {
		return base
	}
	h := NormalizeHost(host)
	for i := range hosts {
		if hosts[i].Covers(h) {
			return hosts[i].Over(base)
		}
	}
	return base
}

// For are the thresholds requests to host are decided by.
func (s *RuleSet) For(host string) Thresholds {
	return ThresholdsFor(s.Thresholds, s.Hosts, host)
}

// LowestBlock is the lowest block threshold any host is decided by (0:
// none blocks by score). A client's reputation counts on every host, so
// what must stay below every host's block stays below this.
func (s *RuleSet) LowestBlock() int {
	low := s.Thresholds.Block
	for i := range s.Hosts {
		if b := s.Hosts[i].Over(s.Thresholds).Block; b > 0 && (low <= 0 || b < low) {
			low = b
		}
	}
	return low
}

// Valid says what is wrong with th as tempeh.yaml takes it, "" for
// nothing: block above 0, challenge 0 (off) or below tarpit (unless 0)
// and block.
func (th Thresholds) Valid() string {
	switch {
	case th.Block <= 0:
		return "block must be > 0"
	case th.Tarpit < 0:
		return "tarpit must be 0 (off) or more"
	case th.Challenge < 0 || th.Challenge > 0 && (th.Challenge >= th.Block || th.Tarpit > 0 && th.Challenge >= th.Tarpit):
		return "challenge must be below tarpit (unless that is 0) and block"
	}
	return ""
}
