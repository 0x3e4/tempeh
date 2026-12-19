package config

import (
	"errors"
	"fmt"
	"sort"
	"strings"
	"unicode/utf8"
)

// RobotsHost is an entry of robots.hosts: the robots.txt tempeh answers
// itself for a host (docs "Your own robots.txt lines").
type RobotsHost struct {
	// Mode is add (the upstream's file, Text after it) or replace (Text
	// alone, the upstream never asked).
	Mode string `yaml:"mode" json:"mode"`
	// Text is robots.txt lines: groups of User-agent and Allow or
	// Disallow lines, Sitemap, comments.
	Text string `yaml:"text" json:"text"`
}

// Robots modes.
const (
	RobotsAdd     = "add"
	RobotsReplace = "replace"
)

// MaxRobotsText bounds an entry's lines: tempeh's own, which the upstream's
// file (up to the 500 KiB crawlers read) still has to fit beside.
const MaxRobotsText = 64 << 10

// MaxRobotsHosts bounds robots.hosts.
const MaxRobotsHosts = 1000

// robotsHost is an entry by its normalized pattern, its text with \n
// line ends.
type robotsHost struct {
	host  string
	entry RobotsHost
}

func (c *Config) loadRobots() error {
	c.robotsHosts = nil
	if len(c.Robots.Hosts) > MaxRobotsHosts {
		return fmt.Errorf("robots.hosts: at most %d", MaxRobotsHosts)
	}
	seen := map[string]string{}
	for h, e := range c.Robots.Hosts {
		n, ok := HostPattern(h)
		if !ok || n == "*" {
			return fmt.Errorf("robots.hosts: %q is not a host name, an address or *.domain", h)
		}
		if first, dup := seen[n]; dup {
			return fmt.Errorf("robots.hosts: %q and %q name the same host", first, h)
		}
		seen[n] = h
		if err := CheckRobotsHost(e); err != nil {
			return fmt.Errorf("robots.hosts.%s: %w", h, err)
		}
		e.Text = RobotsLines(e.Text)
		c.robotsHosts = append(c.robotsHosts, robotsHost{n, e})
	}
	// The closest first: names before *.domain, a longer domain before a
	// shorter one.
	sort.Slice(c.robotsHosts, func(i, j int) bool {
		a, b := c.robotsHosts[i].host, c.robotsHosts[j].host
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

// RobotsFor is the entry of robots.hosts closest to host (normalized),
// its text with \n line ends; false where none names it.
func (c *Config) RobotsFor(host string) (RobotsHost, bool) {
	for _, h := range c.robotsHosts {
		if HostMatches([]string{h.host}, host) {
			return h.entry, true
		}
	}
	return RobotsHost{}, false
}

// RobotsLines is text the way tempeh serves it: \n line ends, no space
// or tab around a line, no empty line before the first or after the
// last, and a newline after the last ("" for no lines). Crawlers read the
// lines the same either way.
func RobotsLines(text string) string {
	lines := strings.Split(strings.ReplaceAll(strings.ReplaceAll(text, "\r\n", "\n"), "\r", "\n"), "\n")
	for i, l := range lines {
		lines[i] = strings.Trim(l, " \t")
	}
	if text = strings.Trim(strings.Join(lines, "\n"), "\n"); text == "" {
		return ""
	}
	return text + "\n"
}

// CheckRobotsHost checks an entry of robots.hosts: its mode, and that its
// text is robots.txt lines a crawler reads as they are meant.
func CheckRobotsHost(e RobotsHost) error {
	switch e.Mode {
	case RobotsAdd, RobotsReplace:
	default:
		return errors.New("mode: add or replace")
	}
	text := RobotsLines(e.Text)
	if len(text) > MaxRobotsText {
		return fmt.Errorf("text: at most %d KiB", MaxRobotsText>>10)
	}
	if !utf8.ValidString(text) {
		return errors.New("text: not UTF-8")
	}
	grouped := false // a User-agent line came
	rules := false   // a line other than a comment
	// Line numbers as written: before RobotsLines drops empty lines at the
	// start.
	for i, line := range strings.Split(strings.ReplaceAll(strings.ReplaceAll(e.Text, "\r\n", "\n"), "\r", "\n"), "\n") {
		for _, r := range line {
			if r < 0x20 && r != '\t' || r == 0x7f || r == 0x85 || r == 0x2028 || r == 0x2029 || r == 0xfeff {
				return fmt.Errorf("text: line %d: a control character or line separator (%U)", i+1, r)
			}
		}
		l := line
		if j := strings.IndexByte(l, '#'); j >= 0 {
			l = l[:j]
		}
		if strings.TrimSpace(l) == "" {
			continue
		}
		key, value, ok := strings.Cut(l, ":")
		key = strings.ToLower(strings.TrimSpace(key))
		if !ok || !robotsField(key) {
			return fmt.Errorf("text: line %d: not a field (User-agent: GPTBot, Disallow: /, a # comment)", i+1)
		}
		rules = true
		switch key {
		case "user-agent":
			// The bot is the value up to a space or slash, as crawlers read
			// it: a line naming none is skipped by some, and the rules after
			// it would then join the group before.
			bot := strings.FieldsFunc(value, func(r rune) bool { return r == ' ' || r == '\t' || r == '/' })
			if len(bot) == 0 {
				return fmt.Errorf("text: line %d: User-agent names no bot (a name such as GPTBot, or * for every bot)", i+1)
			}
			grouped = true
		case "sitemap": // for every group: no User-agent line needed
		default:
			// After the upstream's lines, a rule before any User-agent line
			// would join the upstream's last group.
			if !grouped && e.Mode == RobotsAdd {
				return fmt.Errorf("text: line %d: lines added to the upstream's file start with User-agent:, or they would join its last group", i+1)
			}
		}
	}
	if !rules && e.Mode == RobotsAdd {
		return errors.New("text: nothing to add (replace with an empty text allows every bot everything)")
	}
	return nil
}

// robotsField reports whether key is a field's name: letters, digits and
// '-', starting with a letter (User-agent, Disallow, Crawl-delay).
func robotsField(key string) bool {
	if key == "" || len(key) > 64 || key[0] < 'a' || key[0] > 'z' {
		return false
	}
	for i := 0; i < len(key); i++ {
		if c := key[i]; !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
			return false
		}
	}
	return true
}
