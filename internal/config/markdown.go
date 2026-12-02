package config

import (
	"fmt"
	"sort"
	"strings"
)

// MarkdownConfig says which hosts serve their pages as Markdown to the AI
// agents that ask for it, and what tempeh says the site allows its
// content for.
type MarkdownConfig struct {
	// Hosts are the names (or *.domain) whose pages an agent may get as
	// Markdown; "*" all tempeh serves. Empty: none, the default.
	Hosts []string `yaml:"hosts"`
	// ContentSignal is sent with a page converted when the upstream sent
	// none (Content-Signal, contentsignals.org): such as "search=yes,
	// ai-input=yes, ai-train=no". Empty: none; tempeh never says it for
	// the site.
	ContentSignal string `yaml:"content_signal"`
	// ContentSignals are a host's own (name or *.domain), the closest
	// name deciding, over ContentSignal.
	ContentSignals map[string]string `yaml:"content_signals"`
}

// hostValue is a value for a host pattern.
type hostValue struct{ host, value string }

// maxContentSignal bounds a Content-Signal value.
const maxContentSignal = 256

func checkContentSignal(where, v string) error {
	if len(v) > maxContentSignal {
		return fmt.Errorf("%s: at most %d characters", where, maxContentSignal)
	}
	for _, r := range v {
		if r < 0x20 || r > 0x7e {
			return fmt.Errorf("%s: printable ASCII on one line, as a header takes it", where)
		}
	}
	return nil
}

func (c *Config) loadMarkdown() error {
	m := &c.Markdown
	c.markdownHosts, c.markdownSigs = nil, nil
	for _, h := range m.Hosts {
		if strings.TrimSpace(h) == "*" {
			c.markdownHosts = append(c.markdownHosts, "*")
			continue
		}
		n, ok := HostPattern(h)
		if !ok {
			return fmt.Errorf("markdown.hosts: %q is not a host name, an address, *.domain or *", h)
		}
		c.markdownHosts = append(c.markdownHosts, n)
	}
	m.ContentSignal = strings.TrimSpace(m.ContentSignal)
	if err := checkContentSignal("markdown.content_signal", m.ContentSignal); err != nil {
		return err
	}
	for h, v := range m.ContentSignals {
		n, ok := HostPattern(h)
		if !ok {
			return fmt.Errorf("markdown.content_signals: %q is not a host name, an address or *.domain", h)
		}
		v = strings.TrimSpace(v)
		if err := checkContentSignal("markdown.content_signals."+h, v); err != nil {
			return err
		}
		c.markdownSigs = append(c.markdownSigs, hostValue{n, v})
	}
	// The closest first: names before *.domain, a longer domain before a
	// shorter one.
	sort.Slice(c.markdownSigs, func(i, j int) bool {
		a, b := c.markdownSigs[i].host, c.markdownSigs[j].host
		if wa, wb := strings.HasPrefix(a, "*."), strings.HasPrefix(b, "*."); wa != wb {
			return !wa
		}
		if len(a) != len(b) {
			return len(a) > len(b)
		}
		return a < b
	})
	return nil
}

// MarkdownFor says whether host (normalized) serves its pages as Markdown
// to agents that ask (tempeh serves it, markdown.hosts names it), and the
// Content-Signal to send with them ("" for none).
func (c *Config) MarkdownFor(host string) (bool, string) {
	if len(c.markdownHosts) == 0 || !c.Serves(host) {
		return false, ""
	}
	on := false
	for _, h := range c.markdownHosts {
		if h == "*" || HostMatches([]string{h}, host) {
			on = true
			break
		}
	}
	if !on {
		return false, ""
	}
	for _, s := range c.markdownSigs {
		if HostMatches([]string{s.host}, host) {
			return true, s.value
		}
	}
	return true, c.Markdown.ContentSignal
}
