// Package page renders the pages tempeh shows visitors itself: the browser
// challenge, the notice that a request was blocked, and the error pages. How they look and
// what they say is a Theme of settings, never markup: every text is
// escaped, colors are hex values, links go to http, https or mailto
// addresses, and the logo is an image file embedded in the page. A theme
// cannot put a script, a style or a request to another site on a page
// that every visitor of every host may see.
package page

import (
	"bytes"
	"crypto/rand"
	"embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"maps"
	"net"
	"net/http"
	"net/mail"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"gopkg.in/yaml.v3"
)

// Theme is how the pages look and what they say.
type Theme struct {
	// SiteName is shown above the heading, beside the logo.
	SiteName string `yaml:"site_name" json:"site_name"`
	// Logo is an image file (PNG, JPEG, GIF, WebP or SVG, up to 64 KB),
	// read on load and reload and embedded in the pages. Empty is tempeh's
	// own; NoLogo shows none.
	Logo string `yaml:"logo" json:"-"`
	// Lang is the language of the texts, for the html lang attribute.
	Lang string `yaml:"lang" json:"lang"`
	// Font: sans (default), serif or mono, each the system's own.
	Font  string `yaml:"font" json:"font"`
	Light Colors `yaml:"light" json:"light"`
	Dark  Colors `yaml:"dark" json:"dark"`
	Texts Texts  `yaml:"texts" json:"texts"`
	// Translate shows the texts in the visitor's language (Accept-Language)
	// when tempeh or Translations has them; otherwise in Lang.
	Translate bool `yaml:"translate" json:"translate"`
	// Translations are texts in further languages, by language tag ("de",
	// "pt-BR"). Fields left out come from tempeh's own translation if
	// the text above is still the default, else from the text above.
	Translations map[string]Texts `yaml:"translations" json:"translations"`
	// Links are shown at the foot of every page: contact, imprint,
	// privacy policy.
	Links []Link `yaml:"links" json:"links"`
	// Errors are the statuses (4xx and 5xx, but not 401 and 407) whose
	// responses from the upstream a browser loading a page gets as an
	// error page in this theme instead. tempeh's own error, the upstream
	// not answering, always gets one.
	Errors []int `yaml:"errors" json:"errors"`
	// Template is the layout every page has: minimal (default), split or
	// panel. Each is built in; none takes markup.
	Template string `yaml:"template" json:"template"`
	// Contact is the card with ways to reach the site, and Footer the line
	// at the foot (with {year}): both shown by split and panel.
	Contact Contact `yaml:"contact" json:"contact"`
	Footer  string  `yaml:"footer" json:"footer"`
	// FromSite takes what it names from the host's own start page, read
	// in the background (package sitestyle): colors, font, logo, name.
	// A value a host's override sets itself wins over the site's; the
	// site's win over the settings for all hosts.
	FromSite []string `yaml:"from_site" json:"from_site"`
	// Hosts override any of the above for a host ("shop.example.com") or
	// a domain's subdomains ("*.example.com"). An override starts from
	// the settings above, not from another override.
	Hosts map[string]yaml.Node `yaml:"hosts" json:"-"`

	logo template.URL // the logo as a data: URI
	// tel and mailto are the contact's phone and email as checked links.
	tel, mailto template.URL
	// preview is the logo as an image a chat app shows in a link preview,
	// and its type: a PNG of tempeh's, or a raster logo of yours. An SVG
	// logo has none: chat apps don't show SVG.
	preview     []byte
	previewType string
	hosts       map[string]*Theme
	langs       map[string]*Theme // by lowercased language tag, with Translate
	// explicit are the settings a host's override sets itself ("font",
	// "light.accent"): those the site's look doesn't replace. nil for the
	// settings for all hosts.
	explicit map[string]bool
}

// Colors are hex colors (#rgb or #rrggbb).
type Colors struct {
	Background string `yaml:"background" json:"background"`
	Text       string `yaml:"text" json:"text"`
	Muted      string `yaml:"muted" json:"muted"` // secondary text
	Line       string `yaml:"line" json:"line"`   // the progress bar's track
	Accent     string `yaml:"accent" json:"accent"`
	Error      string `yaml:"error" json:"error"`
}

// Texts are plain text. A blank line starts a new paragraph.
type Texts struct {
	Title       string `yaml:"title" json:"title"` // the challenge's heading and tab title
	Message     string `yaml:"message" json:"message"`
	NoScript    string `yaml:"noscript" json:"noscript"`       // JavaScript is off
	NoCookies   string `yaml:"no_cookies" json:"no_cookies"`   // the clearance cookie did not stick
	Failed      string `yaml:"failed" json:"failed"`           // the answer was refused
	Unreachable string `yaml:"unreachable" json:"unreachable"` // the answer could not be sent

	BlockedTitle   string `yaml:"blocked_title" json:"blocked_title"`
	BlockedMessage string `yaml:"blocked_message" json:"blocked_message"`

	Reference string `yaml:"reference" json:"reference"` // the label of the request id on every page

	// The contact card (templates split and panel): its heading, its
	// message, and the office hours, a line each ("Mon–Fri: 9:00–17:00",
	// the part before ": " as the label).
	ContactTitle   string `yaml:"contact_title" json:"contact_title"`
	ContactMessage string `yaml:"contact_message" json:"contact_message"`
	ContactHours   string `yaml:"contact_hours" json:"contact_hours"`

	// The error pages, by status: 404 and 410 (not found), 403 (denied),
	// 502, 503 and 504 (unavailable), other 5xx (server error) and other
	// 4xx (error). Home links to the start page on the 4xx ones.
	NotFoundTitle      string `yaml:"not_found_title" json:"not_found_title"`
	NotFoundMessage    string `yaml:"not_found_message" json:"not_found_message"`
	DeniedTitle        string `yaml:"denied_title" json:"denied_title"`
	DeniedMessage      string `yaml:"denied_message" json:"denied_message"`
	UnavailableTitle   string `yaml:"unavailable_title" json:"unavailable_title"`
	UnavailableMessage string `yaml:"unavailable_message" json:"unavailable_message"`
	ServerErrorTitle   string `yaml:"server_error_title" json:"server_error_title"`
	ServerErrorMessage string `yaml:"server_error_message" json:"server_error_message"`
	ErrorTitle         string `yaml:"error_title" json:"error_title"`
	ErrorMessage       string `yaml:"error_message" json:"error_message"`
	Home               string `yaml:"home" json:"home"`

	// The page at a shared link (docs "Sharing a decision"): before it
	// is opened, and once it no longer works. The report itself is
	// English.
	ShareTitle       string `yaml:"share_title" json:"share_title"`
	ShareMessage     string `yaml:"share_message" json:"share_message"`
	ShareButton      string `yaml:"share_button" json:"share_button"`
	ShareGoneTitle   string `yaml:"share_gone_title" json:"share_gone_title"`
	ShareGoneMessage string `yaml:"share_gone_message" json:"share_gone_message"`

	// The waiting room (docs "Waiting room"): its heading and message, how
	// many wait ahead ({n}), that the visitor is next, and about how long
	// it waits yet ({minutes}).
	RoomTitle   string `yaml:"room_title" json:"room_title"`
	RoomMessage string `yaml:"room_message" json:"room_message"`
	RoomAhead   string `yaml:"room_ahead" json:"room_ahead"`
	RoomNext    string `yaml:"room_next" json:"room_next"`
	RoomWait    string `yaml:"room_wait" json:"room_wait"`
	// By lot (waiting_room.queue: random): that places go by lot, and how
	// many draw with the visitor ({n}). Full (queue: reject): the page that
	// says to come back later.
	RoomLot     string `yaml:"room_lot" json:"room_lot"`
	RoomDrawing string `yaml:"room_drawing" json:"room_drawing"`
	// An event's pre-queue (waiting_room.events): that the site opens at a
	// set time and the visitor waits for it, in turn or (shuffle) for the
	// order drawn when it opens, and about when ({minutes}).
	RoomPrequeue string `yaml:"room_prequeue" json:"room_prequeue"`
	RoomShuffle  string `yaml:"room_shuffle" json:"room_shuffle"`
	RoomOpens    string `yaml:"room_opens" json:"room_opens"`
	FullTitle    string `yaml:"full_title" json:"full_title"`
	FullMessage  string `yaml:"full_message" json:"full_message"`
}

// errorText is the heading and message of the error page for status, and
// whether it links to the start page.
func (x Texts) errorText(status int) (title, message string, home bool) {
	switch {
	case status == http.StatusNotFound || status == http.StatusGone:
		return x.NotFoundTitle, x.NotFoundMessage, true
	case status == http.StatusMisdirectedRequest:
		// A name this server doesn't serve: there is no page, and its start
		// page is under the same name.
		return x.NotFoundTitle, x.NotFoundMessage, false
	case status == http.StatusForbidden:
		return x.DeniedTitle, x.DeniedMessage, true
	case status == http.StatusBadGateway || status == http.StatusServiceUnavailable || status == http.StatusGatewayTimeout:
		return x.UnavailableTitle, x.UnavailableMessage, false
	case status >= 500:
		return x.ServerErrorTitle, x.ServerErrorMessage, false
	}
	return x.ErrorTitle, x.ErrorMessage, true
}

// Link is a link at the foot of the pages.
type Link struct {
	Text string `yaml:"text" json:"text"`
	URL  string `yaml:"url" json:"url"`
}

// Contact is how visitors reach the site, on the contact card of the
// templates split and panel. The card shows when any of it, or the
// office hours (texts.contact_hours), is set.
type Contact struct {
	Phone string `yaml:"phone" json:"phone"` // "+43 1 234 56 78"
	Email string `yaml:"email" json:"email"` // a plain address
	Link  Link   `yaml:"link" json:"link"`   // more ways, such as a support page
}

// Templates are the layouts a theme can have.
var Templates = []string{"minimal", "split", "panel"}

var (
	phoneChars = regexp.MustCompile(`^\+?[0-9][0-9 ()./-]*$`)
	digits     = regexp.MustCompile(`[0-9]`)
)

// checkLink checks a link: a text, and an http, https or mailto address.
func checkLink(name string, l Link) error {
	if err := text(name+": text", l.Text, 100, true); err != nil {
		return err
	}
	u, err := url.Parse(l.URL)
	web := err == nil && (u.Scheme == "https" || u.Scheme == "http") && u.Host != ""
	mail := err == nil && u.Scheme == "mailto" && u.Opaque != ""
	if len(l.URL) > 2000 || !web && !mail {
		return fmt.Errorf("%s: %q: use an http, https or mailto address", name, l.URL)
	}
	return nil
}

// check checks the contact and makes its phone and email links: tel: with
// only the digits (and a leading +), mailto: with the address alone.
func (c Contact) check() (tel, mailto template.URL, err error) {
	if c.Phone != "" {
		n := len(digits.FindAllString(c.Phone, -1))
		if len(c.Phone) > 40 || !phoneChars.MatchString(c.Phone) || n < 3 || n > 20 {
			return "", "", fmt.Errorf("contact.phone: %q is not a phone number such as +43 1 234 56 78", c.Phone)
		}
		s := "tel:"
		if strings.HasPrefix(c.Phone, "+") {
			s += "+"
		}
		tel = template.URL(s + strings.Join(digits.FindAllString(c.Phone, -1), ""))
	}
	if c.Email != "" {
		a, err := mail.ParseAddress(c.Email)
		// Nothing a mail client reads as more than the address: no query
		// (?, &) and no percent-encoding (%0A would start a header).
		if err != nil || a.Name != "" || a.Address != c.Email || len(c.Email) > 254 || strings.ContainsAny(c.Email, " \t\r\n<>\"?&%") {
			return "", "", fmt.Errorf("contact.email: %q is not a plain address such as help@example.com", c.Email)
		}
		mailto = template.URL("mailto:" + c.Email)
	}
	if c.Link != (Link{}) {
		if err := checkLink("contact.link", c.Link); err != nil {
			return "", "", err
		}
	}
	return tel, mailto, nil
}

// HasContact reports whether the contact card has anything to show.
func (t *Theme) HasContact() bool {
	return t.Contact != (Contact{}) || strings.TrimSpace(t.Texts.ContactHours) != ""
}

// Hour is a line of the office hours.
type Hour struct{ Label, Time string }

// hours splits the office hours into lines, each at its first ": ".
func hours(s string) []Hour {
	var out []Hour
	for _, line := range strings.Split(strings.ReplaceAll(s, "\r\n", "\n"), "\n") {
		if line = strings.TrimSpace(line); line == "" {
			continue
		}
		label, rest, ok := strings.Cut(line, ": ")
		if !ok {
			out = append(out, Hour{Time: line})
			continue
		}
		out = append(out, Hour{strings.TrimSpace(label), strings.TrimSpace(rest)})
	}
	return out
}

// Defaults is the theme tempeh ships with.
func Defaults() Theme {
	return Theme{
		SiteName:  "Tempeh",
		Lang:      "en",
		Font:      "sans",
		Template:  "minimal",
		Translate: true,
		// tempeh's colors, as the dashboard's: amber on warm dark, and the
		// same warmth in light. Every text color has a contrast of 5:1 or
		// more on its background.
		Light: Colors{Background: "#f9f6f2", Text: "#181611", Muted: "#5c574f", Line: "#dbd7cf",
			Accent: "#925a1a", Error: "#af2c1f"},
		Dark: Colors{Background: "#0c0b08", Text: "#ebe7df", Muted: "#9d988c", Line: "#2b2823",
			Accent: "#c99a5b", Error: "#ef806f"},
		Texts: Texts{
			Title:          "Checking your browser",
			Message:        "This site makes sure a browser is visiting. It takes a moment, then the page loads by itself.",
			NoScript:       "This check needs JavaScript. Turn it on and reload the page.",
			NoCookies:      "Your browser did not keep the cookie this check sets. Allow cookies for this site, then reload the page.",
			Failed:         "This browser could not be verified. Reload the page to try again.",
			Unreachable:    "The check could not reach the site. Reload the page to try again.",
			BlockedTitle:   "Request blocked",
			BlockedMessage: "This site did not accept the request. If you think that is a mistake, contact the site and give the reference below.",
			Reference:      "Reference",

			ContactTitle:   "Need help?",
			ContactMessage: "Get in touch with us and give the reference on this page, so we can find your request.",

			NotFoundTitle:      "Page not found",
			NotFoundMessage:    "There is no page at this address. Check it for typos, or start again from the start page.",
			DeniedTitle:        "Access denied",
			DeniedMessage:      "You don't have access to this page. If you think you should, contact the site and give the reference below.",
			UnavailableTitle:   "Site not available",
			UnavailableMessage: "The site can't be reached right now. Try again in a few minutes.",
			ServerErrorTitle:   "Something went wrong",
			ServerErrorMessage: "The site ran into an error and couldn't show this page. Try again in a moment. If it keeps happening, contact the site and give the reference below.",
			ErrorTitle:         "Request not possible",
			ErrorMessage:       "The site couldn't handle this request. Go back and try again, or start again from the start page.",
			Home:               "Go to the start page",

			ShareTitle:       "A report was shared with you",
			ShareMessage:     "It explains what this site did with requests and why. Open it when you are ready to read it: the link may work only once.",
			ShareButton:      "Open the report",
			ShareGoneTitle:   "This link is no longer valid",
			ShareGoneMessage: "It has expired, was opened as often as it allows, or was withdrawn. Ask whoever sent it for a new one.",

			RoomTitle:    "You are in the queue",
			RoomMessage:  "Many people want to visit this site right now. To keep it working for everyone, visitors come in one after another. Keep this page open: it refreshes by itself and takes you on when it is your turn.",
			RoomAhead:    "{n} ahead of you.",
			RoomNext:     "You are next.",
			RoomWait:     "About {minutes} min to wait.",
			RoomLot:      "Many people want to visit this site right now, more than it can take at once. Places are given by lot: everyone waiting has the same chance at each place that comes free, whenever they came. Keep this page open: it refreshes by itself and takes you on when you are drawn.",
			RoomDrawing:  "{n} waiting with you.",
			RoomPrequeue: "This site opens at a set time, and you are in the queue for it. When it opens, visitors come in one after another, in the order they came. Keep this page open: it refreshes by itself and takes you on when it is your turn.",
			RoomShuffle:  "This site opens at a set time. Everyone who comes before then waits here, and when it opens, their order is drawn by lot: coming earlier is no head start. Keep this page open: it refreshes by itself and takes you on when it is your turn.",
			RoomOpens:    "Opens in about {minutes} min.",
			FullTitle:    "Full right now",
			FullMessage:  "Too many people are visiting this site at the same time, and it takes no more right now. Please come back in a few minutes.",
		},
	}
}

const (
	maxLogo         = 64 << 10
	maxLinks        = 8
	maxTranslations = 50
	maxErrors       = 200
)

var (
	hexColor = regexp.MustCompile(`^#(?:[0-9a-fA-F]{3}|[0-9a-fA-F]{6})$`)
	langTag  = regexp.MustCompile(`^[A-Za-z]{2,3}(?:-[A-Za-z0-9]{1,8})*$`)
	fonts    = map[string]template.CSS{
		"sans":  `system-ui, -apple-system, "Segoe UI", Roboto, sans-serif`,
		"serif": `ui-serif, Georgia, Cambria, "Times New Roman", serif`,
		"mono":  `ui-monospace, SFMono-Regular, Menlo, Consolas, monospace`,
	}
)

// Prepare checks the theme and its host overrides and reads the logos.
func (t *Theme) Prepare() error {
	if err := t.check(); err != nil {
		return err
	}
	if err := t.readLogo(); err != nil {
		return err
	}
	t.localize()
	t.hosts = map[string]*Theme{}
	for host, node := range t.Hosts {
		key := strings.ToLower(strings.TrimSpace(host))
		if key == "" || strings.Contains(key[1:], "*") || (strings.HasPrefix(key, "*") && !strings.HasPrefix(key, "*.")) {
			return fmt.Errorf("hosts: %q: use a host name or *.domain", host)
		}
		o := t.clone()
		// Re-encode the node so unknown keys are errors, like in the rest
		// of the configuration.
		data, err := yaml.Marshal(&node)
		if err != nil {
			return err
		}
		dec := yaml.NewDecoder(bytes.NewReader(data))
		dec.KnownFields(true)
		if err := dec.Decode(o); err != nil && !errors.Is(err, io.EOF) {
			return fmt.Errorf("hosts: %s: %w", host, err)
		}
		if len(o.Hosts) > 0 {
			return fmt.Errorf("hosts: %s: hosts cannot nest", host)
		}
		if err := o.check(); err != nil {
			return fmt.Errorf("hosts: %s: %w", host, err)
		}
		o.explicit = explicitKeys(&node)
		if o.Logo != t.Logo {
			if err := o.readLogo(); err != nil {
				return fmt.Errorf("hosts: %s: %w", host, err)
			}
		}
		o.localize()
		t.hosts[key] = o
	}
	return nil
}

// clone copies the theme without its host overrides.
func (t *Theme) clone() *Theme {
	c := *t
	c.Links = slices.Clone(t.Links)
	c.Errors = slices.Clone(t.Errors) // a draft decodes into these
	c.Translations = maps.Clone(t.Translations)
	c.FromSite = slices.Clone(t.FromSite)
	c.explicit = maps.Clone(t.explicit)
	c.Hosts, c.hosts, c.langs = nil, nil, nil
	return &c
}

// explicitKeys are the settings an override's YAML sets: its keys, and
// under light and dark each color ("light.accent"), through anchors
// (*name) and merge keys (<<) as the decoder reads them.
func explicitKeys(node *yaml.Node) map[string]bool {
	out := map[string]bool{}
	var walk func(n *yaml.Node, prefix string, depth int)
	walk = func(n *yaml.Node, prefix string, depth int) {
		for n != nil && n.Kind == yaml.AliasNode {
			n = n.Alias
		}
		if n == nil || n.Kind != yaml.MappingNode || depth > 8 {
			return
		}
		for i := 0; i+1 < len(n.Content); i += 2 {
			k, v := n.Content[i], n.Content[i+1]
			if k.Tag == "!!merge" || k.Value == "<<" && k.Tag == "" {
				for v != nil && v.Kind == yaml.AliasNode {
					v = v.Alias
				}
				if v != nil && v.Kind == yaml.SequenceNode {
					for _, m := range v.Content {
						walk(m, prefix, depth+1)
					}
				} else {
					walk(v, prefix, depth+1)
				}
				continue
			}
			out[prefix+k.Value] = true
			if prefix == "" && (k.Value == "light" || k.Value == "dark") {
				walk(v, k.Value+".", depth+1)
			}
		}
	}
	walk(node, "", 0)
	return out
}

func (t *Theme) check() error {
	if t.Lang == "" {
		t.Lang = "en"
	}
	if !langTag.MatchString(t.Lang) || len(t.Lang) > 35 {
		return fmt.Errorf("lang: %q is not a language tag such as en or de-AT", t.Lang)
	}
	if t.Font == "" {
		t.Font = "sans"
	}
	if fonts[t.Font] == "" {
		return fmt.Errorf("font must be sans, serif or mono, got %q", t.Font)
	}
	if err := text("site_name", t.SiteName, 100, false); err != nil {
		return err
	}
	if t.Template == "" {
		t.Template = "minimal"
	}
	if !slices.Contains(Templates, t.Template) {
		return fmt.Errorf("template must be %s, got %q", strings.Join(Templates, ", "), t.Template)
	}
	if err := text("footer", t.Footer, 200, false); err != nil {
		return err
	}
	var err error
	if t.tel, t.mailto, err = t.Contact.check(); err != nil {
		return err
	}
	for i, f := range t.FromSite {
		if !slices.Contains(SiteParts, f) {
			return fmt.Errorf("from_site: %q is not one of %s", f, strings.Join(SiteParts, ", "))
		}
		if slices.Contains(t.FromSite[:i], f) {
			return fmt.Errorf("from_site: %s twice", f)
		}
	}
	for scheme, c := range map[string]Colors{"light": t.Light, "dark": t.Dark} {
		for name, v := range map[string]string{"background": c.Background, "text": c.Text, "muted": c.Muted,
			"line": c.Line, "accent": c.Accent, "error": c.Error} {
			if !hexColor.MatchString(v) {
				return fmt.Errorf("%s.%s: %q is not a hex color like #2f6f3e", scheme, name, v)
			}
		}
	}
	if err := t.Texts.check("texts", true); err != nil {
		return err
	}
	if len(t.Translations) > maxTranslations {
		return fmt.Errorf("translations: at most %d languages", maxTranslations)
	}
	for tag, x := range t.Translations {
		if !langTag.MatchString(tag) || len(tag) > 35 {
			return fmt.Errorf("translations: %q is not a language tag such as de or pt-BR", tag)
		}
		if err := x.check("translations."+tag, false); err != nil {
			return err
		}
	}
	if len(t.Errors) > maxErrors {
		return fmt.Errorf("errors: at most %d statuses", maxErrors)
	}
	for _, code := range t.Errors {
		if code < 400 || code > 599 || code == http.StatusUnauthorized || code == http.StatusProxyAuthRequired {
			return fmt.Errorf("errors: %d is not a status to replace (4xx and 5xx, but not 401 and 407: those ask for a login)", code)
		}
	}
	if len(t.Links) > maxLinks {
		return fmt.Errorf("links: at most %d", maxLinks)
	}
	for _, l := range t.Links {
		if err := checkLink("links", l); err != nil {
			return err
		}
	}
	return nil
}

// check checks the texts; translations may leave any of them out.
func (x Texts) check(prefix string, required bool) error {
	for _, f := range []struct {
		name string
		v    string
		max  int
	}{{"title", x.Title, 200}, {"message", x.Message, 2000}, {"noscript", x.NoScript, 500},
		{"no_cookies", x.NoCookies, 500}, {"failed", x.Failed, 500}, {"unreachable", x.Unreachable, 500},
		{"blocked_title", x.BlockedTitle, 200}, {"blocked_message", x.BlockedMessage, 2000}, {"reference", x.Reference, 50},
		{"not_found_title", x.NotFoundTitle, 200}, {"not_found_message", x.NotFoundMessage, 2000},
		{"denied_title", x.DeniedTitle, 200}, {"denied_message", x.DeniedMessage, 2000},
		{"unavailable_title", x.UnavailableTitle, 200}, {"unavailable_message", x.UnavailableMessage, 2000},
		{"server_error_title", x.ServerErrorTitle, 200}, {"server_error_message", x.ServerErrorMessage, 2000},
		{"error_title", x.ErrorTitle, 200}, {"error_message", x.ErrorMessage, 2000}, {"home", x.Home, 100},
		{"share_title", x.ShareTitle, 200}, {"share_message", x.ShareMessage, 2000}, {"share_button", x.ShareButton, 50},
		{"share_gone_title", x.ShareGoneTitle, 200}, {"share_gone_message", x.ShareGoneMessage, 2000},
		{"contact_title", x.ContactTitle, 200}, {"contact_message", x.ContactMessage, 2000}} {
		if !required && f.v == "" {
			continue
		}
		if err := text(prefix+"."+f.name, f.v, f.max, true); err != nil {
			return err
		}
	}
	// The office hours may be empty, in every language.
	if err := text(prefix+".contact_hours", x.ContactHours, 500, false); err != nil {
		return err
	}
	if len(hours(x.ContactHours)) > 10 {
		return fmt.Errorf("%s.contact_hours: at most 10 lines", prefix)
	}
	return nil
}

func text(name, v string, max int, required bool) error {
	switch {
	case !utf8.ValidString(v):
		return fmt.Errorf("%s: not valid UTF-8", name)
	case required && strings.TrimSpace(v) == "":
		return fmt.Errorf("%s: empty", name)
	case utf8.RuneCountInString(v) > max:
		return fmt.Errorf("%s: longer than %d characters", name, max)
	}
	return nil
}

// NoLogo as the logo shows none.
const NoLogo = "none"

//go:embed tempeh.svg
var tempehLogo []byte

//go:embed tempeh.png
var tempehPNG []byte

// readLogo reads the logo file into a data: URI. SVG is shown as an image,
// so scripts in it never run.
func (t *Theme) readLogo() error {
	t.logo, t.preview, t.previewType = "", nil, ""
	switch t.Logo {
	case NoLogo:
		return nil
	case "":
		t.logo = template.URL("data:image/svg+xml;base64," + base64.StdEncoding.EncodeToString(tempehLogo))
		t.preview, t.previewType = tempehPNG, "image/png"
		return nil
	}
	f, err := os.Open(t.Logo)
	if err != nil {
		return fmt.Errorf("logo: %w", err)
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxLogo+1))
	if err != nil {
		return fmt.Errorf("logo: %w", err)
	}
	if len(data) > maxLogo {
		return fmt.Errorf("logo: %s is larger than 64 KB", t.Logo)
	}
	typ, ok := LogoType(data, strings.EqualFold(filepath.Ext(t.Logo), ".svg"))
	if !ok || typ == "image/x-icon" {
		return fmt.Errorf("logo: %s is not a PNG, JPEG, GIF, WebP or SVG image", t.Logo)
	}
	t.setLogo(data, typ)
	return nil
}

// setLogo embeds a checked logo; a raster one is the link preview too.
func (t *Theme) setLogo(data []byte, typ string) {
	t.preview, t.previewType = nil, ""
	switch typ {
	case "image/png", "image/jpeg", "image/gif", "image/webp":
		t.preview, t.previewType = data, typ
	}
	t.logo = template.URL("data:" + typ + ";base64," + base64.StdEncoding.EncodeToString(data))
}

// LogoType is the type of a logo image of up to 64 KB, by its content: PNG,
// JPEG, GIF, WebP, an icon file, or SVG when svg says the name or type
// is SVG's and it holds an <svg element. ok is false for anything else.
func LogoType(data []byte, svg bool) (typ string, ok bool) {
	if len(data) == 0 || len(data) > maxLogo {
		return "", false
	}
	switch typ = http.DetectContentType(data); typ {
	case "image/png", "image/jpeg", "image/gif", "image/webp", "image/x-icon":
		return typ, true
	}
	if svg && bytes.Contains(data, []byte("<svg")) {
		return "image/svg+xml", true
	}
	return "", false
}

// For returns the theme for a request's Host: an exact match, else the
// closest *.domain, else t itself.
func (t *Theme) For(host string) *Theme {
	if len(t.hosts) == 0 {
		return t
	}
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if o, ok := t.hosts[host]; ok {
		return o
	}
	for d := host; ; {
		_, rest, ok := strings.Cut(d, ".")
		if !ok {
			return t
		}
		if o, ok := t.hosts["*."+rest]; ok {
			return o
		}
		d = rest
	}
}

// HostNames lists the hosts with an override of their own.
func (t *Theme) HostNames() []string {
	names := make([]string, 0, len(t.hosts))
	for h := range t.hosts {
		names = append(names, h)
	}
	sort.Strings(names)
	return names
}

// HasLogo reports whether the theme shows a logo.
func (t *Theme) HasLogo() bool { return t.logo != "" }

// PreviewImage is the logo as an image for link previews and its type, or
// nil when the theme has none a chat app would show (no logo, or SVG).
func (t *Theme) PreviewImage() ([]byte, string) { return t.preview, t.previewType }

// Draft applies a theme edited elsewhere (the dashboard's editor), as
// JSON, on top of t and checks it. It cannot name a logo file: the draft
// keeps t's logo. For one host's override, base is the settings for all
// hosts (nil for those themselves): the draft's own settings, those
// the site's look doesn't replace, are what it sets differently from
// base, as saving it writes them.
func (t *Theme) Draft(data []byte, base *Theme) (*Theme, error) {
	d := t.clone()
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(d); err != nil {
		return nil, err
	}
	if err := d.check(); err != nil {
		return nil, err
	}
	if base != nil {
		d.markChanged(base)
	}
	d.localize()
	return d, nil
}

// markChanged makes what d sets differently from t its own settings, and
// only those.
func (d *Theme) markChanged(t *Theme) {
	d.explicit = map[string]bool{}
	mark := func(k string, changed bool) {
		if changed {
			d.explicit[k] = true
		}
	}
	mark("site_name", d.SiteName != t.SiteName)
	mark("font", d.Font != t.Font)
	for _, s := range []struct {
		name   string
		d, old Colors
	}{{"light", d.Light, t.Light}, {"dark", d.Dark, t.Dark}} {
		dv, ov := s.d.fields(), s.old.fields()
		for i, k := range colorKeys {
			mark(s.name+"."+k, !strings.EqualFold(*dv[i], *ov[i]))
		}
	}
}

// Nonce returns a fresh nonce for a page's Content-Security-Policy.
func Nonce() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return base64.RawStdEncoding.EncodeToString(b)
}

// CSP is the Content-Security-Policy of a page: its own inline style and,
// for the challenge, script; images only from data: URIs (the logo); no
// framing except by the dashboard's preview.
func CSP(nonce string, script, preview bool) string {
	s := "default-src 'none'; style-src 'nonce-" + nonce + "'; img-src data:; base-uri 'none'; form-action 'none'; "
	if script {
		s += "script-src 'nonce-" + nonce + "'; connect-src 'self'; "
	}
	if preview {
		return s + "frame-ancestors 'self'"
	}
	return s + "frame-ancestors 'none'"
}

//go:embed page.html share.html layout.html
var files embed.FS

var pages = template.Must(template.New("").Funcs(template.FuncMap{
	"paras": paragraphs,
	"fill":  fill,
}).ParseFS(files, "page.html", "layout.html"))

var blankLine = regexp.MustCompile(`\n\s*\n`)

// paragraphs splits a text at blank lines.
func paragraphs(s string) []string {
	var out []string
	for _, p := range blankLine.Split(strings.ReplaceAll(s, "\r\n", "\n"), -1) {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// palette turns checked colors into CSS custom properties.
func palette(c Colors) template.CSS {
	return template.CSS(fmt.Sprintf("--bg: %s; --ink: %s; --muted: %s; --rule: %s; --accent: %s; --error: %s;",
		c.Background, c.Text, c.Muted, c.Line, c.Accent, c.Error))
}

// Challenge is what the challenge page needs besides the theme: a proof
// of work (Token), a wait (Refresh) or both, the wait then only for
// browsers without JavaScript.
type Challenge struct {
	Token      string // the proof of work's; "" without one
	Difficulty int
	// Checks: the page measures what tells a browser under automation and
	// sends it with the answer (challenge.checks).
	Checks bool
	Path   string // where the answer goes
	// Again: the visitor solved one a moment ago that does not count here
	// (HTTP/3 taken up since). The page asks again, where it would say that
	// its cookie does not come back.
	Again bool
	// Refresh is where the page moves on to after Wait seconds, without
	// JavaScript; "" without the wait.
	Refresh string
	Wait    int
}

// Room is the waiting room's page: how many wait ahead, about how long
// yet (0: not known), and how often the page asks again.
type Room struct {
	Ahead   int64
	Minutes int
	Every   int // seconds
	// Lot: waiting by lot, Waiting how many draw. Full: no queue, no
	// place: the page that says to come back.
	Lot     bool
	Waiting int64
	Full    bool
	// Opens: in an event's pre-queue, the minutes until the site opens (at
	// least 1); Shuffle: the order is drawn then (Waiting: how many wait).
	Opens   int
	Shuffle bool
}

// Replaces reports whether a browser loading a page gets the error page
// instead of the upstream's response with status.
func (t *Theme) Replaces(status int) bool {
	return slices.Contains(t.Errors, status)
}

// Page is one page to render.
type Page struct {
	Nonce     string
	Reference string     // the request id
	Challenge *Challenge // nil: the blocked page or an error page
	Room      *Room      // the waiting room's page
	Error     int        // the status of an error page; 0: the blocked page
	// Notice is the blocked page's notice to AI agents (the agent canary):
	// in the page, hidden from a person and a screen reader.
	Notice string
	// Preview renders the page for the dashboard: without its script, as
	// it looks while the check runs, in one color scheme ("light", "dark")
	// or as the visitor's browser prefers ("").
	Preview bool
	Scheme  string
}

// frame is what every page's layout needs: the theme, its colors in the
// scheme asked for ("light", "dark", or "" as the browser prefers), and
// the template's parts.
func (t *Theme) frame(scheme string) map[string]any {
	cs := template.CSS("light dark")
	light, dark := palette(t.Light), palette(t.Dark)
	switch scheme {
	case "light":
		cs, dark = "light", ""
	case "dark":
		cs, light, dark = "dark", palette(t.Dark), ""
	}
	tpl := t.Template
	if !slices.Contains(Templates, tpl) {
		tpl = "minimal"
	}
	return map[string]any{
		"T": t, "Logo": t.logo, "Font": fonts[t.Font],
		"Scheme": cs, "Light": light, "Dark": dark,
		"Tpl": tpl, "Contact": t.HasContact(), "Tel": t.tel, "Mailto": t.mailto,
		"Hours": hours(t.Texts.ContactHours), "Footer": fill(t.Footer, "year", time.Now().Year()),
	}
}

// Render writes the page in the theme.
func (t *Theme) Render(w io.Writer, p Page) error {
	data := t.frame(p.Scheme)
	data["P"] = p
	if p.Error != 0 && p.Challenge == nil {
		title, message, home := t.Texts.errorText(p.Error)
		data["Err"] = map[string]any{"Title": title, "Message": message, "Home": home}
		data["Big"] = p.Error
	}
	return pages.ExecuteTemplate(w, "page", data)
}

// fill puts value in text where it says {name}.
func fill(text, name string, value any) string {
	return strings.ReplaceAll(text, "{"+name+"}", fmt.Sprint(value))
}
