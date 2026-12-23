package rulesource

import (
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"golang.org/x/net/idna"
	"golang.org/x/net/publicsuffix"

	"github.com/0x3e4/tempeh/internal/policy"
)

// Own is what names this machine and its sites. A rule or a note that has
// any of it is not sent anywhere.
type Own struct {
	Sites   []string // served here: any name of their domains counts
	Hosts   []string // named in the configuration: these, and names under them
	Nets    []netip.Prefix
	Secrets []string // values nobody else may see; never shown
}

// AddSecret adds a value nobody else may see: each line of it, and what
// signs in within a link.
func (o *Own) AddSecret(v string) {
	for l := range strings.Lines(v) {
		if l = strings.TrimSpace(l); l != "" {
			o.Secrets = append(o.Secrets, l)
			o.AddLink(l)
		}
	}
}

// AddLink adds what in a link of the settings signs in: a password, or a
// token anywhere in it, as in a webhook's or an Apprise address.
func (o *Own) AddLink(s string) {
	_, rest, ok := strings.Cut(s, "://")
	if !ok {
		return
	}
	if u, err := url.Parse(s); err == nil && u.User != nil {
		if pw, set := u.User.Password(); set {
			o.Secrets = append(o.Secrets, pw)
		} else {
			o.Secrets = append(o.Secrets, u.User.Username())
		}
	}
	for _, p := range strings.FieldsFunc(rest, func(r rune) bool { return strings.ContainsRune("/@:?&=#,", r) }) {
		if len(p) >= 16 && !strings.Contains(p, ".") && strings.ContainsAny(p, "0123456789") {
			o.Secrets = append(o.Secrets, p)
		}
	}
}

// In says what of o is in text; "a secret" stands for one.
func (o Own) In(text string) []string {
	var out []string
	add := func(s string) {
		if !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	for _, s := range o.Secrets {
		if len(s) >= 8 && strings.Contains(text, s) {
			add("a secret")
		}
	}
	plain := plainText(text)
	hosts := slices.Clone(o.Hosts)
	for _, h := range o.Sites {
		h = bareHost(h)
		hosts = append(hosts, h)
		if d, err := publicsuffix.EffectiveTLDPlusOne(h); err == nil {
			hosts = append(hosts, d)
		}
	}
	for _, h := range hosts {
		h = bareHost(h)
		if !strings.Contains(h, ".") {
			continue // "app", "localhost": a word like any other
		}
		names := []string{h}
		if u, err := idna.ToUnicode(h); err == nil && u != h {
			names = append(names, u)
		}
		for _, n := range names {
			if hasName(plain, n) {
				add(h)
			}
		}
	}
	for _, p := range addresses(plain) {
		for _, own := range o.Nets {
			// All of the internet, or an eighth of it, tells nobody anything.
			if own.Bits() > 7 && p.Bits() > 8 && own.Overlaps(p) && !own.Addr().IsLoopback() && !own.Addr().IsUnspecified() {
				add(prefixText(p))
			}
		}
	}
	slices.Sort(out)
	return out
}

// Named is the hosts and addresses a rule names in its strings, for whoever
// sends it to look at: those In does not know may still be private.
func Named(when string) []string { return named(quoted.FindAllString(when, 200)) }

// Told is Named for a rule that everyone will read: what its strings name,
// and what its words do, the comments of text included.
func Told(text string, spec policy.Spec) []string {
	said := []string{spec.Title, spec.Description, strings.Join(spec.Tags, " ")}
	for _, c := range comment.FindAllStringSubmatch(text, 500) {
		said = append(said, c[1])
	}
	return named(append(quoted.FindAllString(conditions(spec), 200), said...))
}

func named(texts []string) []string {
	out := []string{}
	for _, s := range texts {
		s = plainText(s)
		for _, h := range hostText.FindAllString(s, 50) {
			if d, icann := publicsuffix.PublicSuffix(h); icann && d != h {
				out = append(out, h)
			}
		}
		for _, p := range addresses(s) {
			out = append(out, prefixText(p))
		}
	}
	slices.Sort(out)
	out = slices.Compact(out)
	return out[:min(len(out), 20)]
}

// conditions is what of a rule is CEL.
func conditions(s policy.Spec) string {
	if s.Rate == nil {
		return s.When
	}
	return s.When + "\n" + s.Rate.By
}

var (
	comment   = regexp.MustCompile(`(?m)(?:^|\s)#(.*)$`)
	quoted    = regexp.MustCompile(`"(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'`)
	hostText  = regexp.MustCompile(`[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)*\.(?:[a-z]{2,}|xn--[a-z0-9-]+)`)
	addrText  = regexp.MustCompile(`[0-9a-f:]*:[0-9a-f:]*:[0-9a-f:.]*(?:/[0-9]{1,3})?|[0-9]{1,3}(?:\.[0-9]{1,3}){3}(?:/[0-9]{1,2})?`)
	escapedCh = regexp.MustCompile(`\\+([./-])`)
	escaped   = regexp.MustCompile(`\\+[a-z]`)
)

// plainText is text in lower case, with a name written for a regular
// expression (shop\.example\.com, shop[.]example[.]com) as the name.
func plainText(text string) string {
	s := strings.ToLower(text)
	s = strings.ReplaceAll(s, "[.]", ".")
	s = escapedCh.ReplaceAllString(s, "$1")
	return escaped.ReplaceAllString(s, " ")
}

func bareHost(h string) string {
	return strings.Trim(strings.TrimPrefix(strings.ToLower(h), "*."), ".")
}

// hasName reports whether name, or one under it, stands in s.
func hasName(s, name string) bool {
	word := func(c byte) bool { return c == '-' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 0x80 }
	for at := 0; ; {
		i := strings.Index(s[at:], name)
		if i < 0 {
			return false
		}
		i += at
		end := i + len(name)
		if (i == 0 || !word(s[i-1])) && (end == len(s) || !word(s[end])) {
			return true
		}
		at = i + 1
	}
}

func letter(c byte) bool { return c >= 'a' && c <= 'z' || c == '_' }

func addresses(s string) []netip.Prefix {
	var out []netip.Prefix
	for _, at := range addrText.FindAllStringIndex(s, 1000) {
		t := s[at[0]:at[1]]
		if strings.Contains(t, ":") && (at[0] > 0 && letter(s[at[0]-1]) || at[1] < len(s) && letter(s[at[1]])) {
			continue // the e::e of Runtime::exec
		}
		p, err := netip.ParsePrefix(t)
		if err != nil {
			a, err := netip.ParseAddr(strings.TrimRight(strings.SplitN(t, "/", 2)[0], "."))
			if err != nil {
				continue
			}
			p = netip.PrefixFrom(a, a.BitLen())
		}
		if a := p.Addr().Unmap(); a.Is4() && p.Addr().Is4In6() && p.Bits() >= 96 {
			p = netip.PrefixFrom(a, p.Bits()-96)
		}
		if a := p.Addr(); !a.IsUnspecified() && !a.IsLoopback() {
			out = append(out, p.Masked())
		}
	}
	return out
}

func prefixText(p netip.Prefix) string {
	if p.IsSingleIP() {
		return p.Addr().String()
	}
	return p.String()
}
