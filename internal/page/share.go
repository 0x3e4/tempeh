package page

import (
	"fmt"
	"html/template"
	"io"
	"net/http"
	"strings"
	"time"
)

// Report is one decision as shared with someone without the dashboard:
// what tempeh saw and did, without what they need not see. Package share
// makes it from an event and keeps it as it was when the link was made.
type Report struct {
	Detail    string    `json:"detail"` // summary or technical
	Reference string    `json:"reference"`
	Time      time.Time `json:"time"`
	Host      string    `json:"host"`
	Request   string    `json:"request"` // method and path, without query values
	Status    int       `json:"status"`
	Action    string    `json:"action"` // allow, challenge, tarpit or block
	Note      string    `json:"note,omitempty"`
	Client    []Fact    `json:"client"`
	Rules     []Fact    `json:"rules,omitempty"`     // Label: what the rule did, Value: the rule
	Technical []Fact    `json:"technical,omitempty"` // only with the technical detail
	Advice    []string  `json:"advice,omitempty"`

	// A report about several decisions (a client's, a network's, a
	// path's): what picked them in Scope, each in Items, newest first.
	// The fields above then hold what they have in common, Time the
	// oldest and Until the newest.
	Scope string    `json:"scope,omitempty"`
	Until time.Time `json:"until,omitzero"`
	Items []Item    `json:"items,omitempty"`
}

// Item is one decision of a report about several.
type Item struct {
	Time      time.Time `json:"time"`
	Host      string    `json:"host,omitempty"` // when they went to several sites
	Request   string    `json:"request"`
	Status    int       `json:"status"`
	Action    string    `json:"action"`
	Why       string    `json:"why,omitempty"`
	Reference string    `json:"reference"`
}

// Fact is a line of a report.
type Fact struct {
	Label string `json:"label"`
	Value string `json:"value"`
}

// Share states of the page at a shared link.
const (
	ShareOpen   = "open"   // asks to open the report: link previews and mail scanners stop here
	ShareReport = "report" // the report
	ShareGone   = "gone"   // expired, used up, withdrawn or never there
)

// SharePage is the page at a shared link.
type SharePage struct {
	Nonce   string
	State   string
	Host    string // the site the report is about
	Report  *Report
	Expires time.Time
	// Left is how often the link can still be opened: before this view on
	// the open page, after it on the report; -1 for any number until it
	// expires.
	Left int
	// Image is the address of the image a chat app shows in its preview of
	// the link (the theme's logo); "" for none.
	Image string
	// Scheme renders the page in one color scheme ("light", "dark") for the
	// dashboard's preview, or as the visitor's browser prefers ("").
	Scheme string
}

// ShareCSP is the Content-Security-Policy of the page at a shared link: its
// own style, no script, and a form that posts back to itself.
func ShareCSP(nonce string) string {
	return "default-src 'none'; style-src 'nonce-" + nonce + "'; img-src data:; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
}

// RenderShare writes the page at a shared link in the theme's colors,
// font, logo and site name. Its texts are English.
func (t *Theme) RenderShare(w io.Writer, p SharePage) error {
	scheme := template.CSS("light dark")
	light, dark := palette(t.Light), palette(t.Dark)
	switch p.Scheme {
	case "light":
		scheme, dark = "light", ""
	case "dark":
		scheme, light, dark = "dark", palette(t.Dark), ""
	}
	data := map[string]any{
		"T": t, "P": p, "Logo": t.logo, "Font": fonts[t.Font],
		"Scheme": scheme, "Light": light, "Dark": dark,
	}
	if r := p.Report; r != nil && len(r.Items) > 0 {
		data["Title"] = groupTitle(r.Action)
		data["Status"] = groupStatus(r.Items)
		data["When"] = r.Time.UTC().Format("2006-01-02 15:04") + " to " + r.Until.UTC().Format("2006-01-02 15:04 UTC")
		data["Days"] = r.Time.UTC().YearDay() != r.Until.UTC().YearDay() || r.Time.Year() != r.Until.Year()
	} else if r != nil {
		data["Title"] = shareTitle(r.Action)
		data["Status"] = fmt.Sprintf("%d %s", r.Status, http.StatusText(r.Status))
		data["When"] = r.Time.UTC().Format("2006-01-02 15:04:05 UTC")
	}
	if !p.Expires.IsZero() {
		data["Until"] = p.Expires.UTC().Format("2006-01-02 15:04 UTC")
	}
	return shares.ExecuteTemplate(w, "share", data)
}

func shareTitle(action string) string {
	switch action {
	case "block":
		return "Why this request was refused"
	case "challenge":
		return "Why this request was asked for a check"
	case "tarpit":
		return "Why this request was slowed down"
	}
	return "What happened to this request"
}

// groupTitle is the heading of a report about several decisions: what they
// all got, if it is the same.
func groupTitle(action string) string {
	switch action {
	case "block":
		return "Why these requests were refused"
	case "challenge":
		return "Why these requests were asked for a check"
	case "tarpit":
		return "Why these requests were slowed down"
	}
	return "What happened to these requests"
}

// groupStatus counts the decisions by what they got.
func groupStatus(items []Item) string {
	n := map[string]int{}
	for _, it := range items {
		n[it.Action]++
	}
	s := fmt.Sprintf("%d requests", len(items))
	if len(items) == 1 {
		s = "1 request"
	}
	var parts []string
	for _, a := range []string{"block", "challenge", "tarpit", "allow"} {
		if n[a] > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", n[a], verbs[a]))
		}
	}
	if len(parts) > 0 {
		s += ": " + strings.Join(parts, ", ")
	}
	return s
}

var verbs = map[string]string{"block": "refused", "challenge": "checked", "tarpit": "slowed down", "allow": "let through"}

var shares = template.Must(template.New("").Funcs(template.FuncMap{
	"paras": paragraphs,
	"result": func(it Item) string {
		s := verbs[it.Action]
		if it.Status > 0 {
			s = fmt.Sprintf("%d, %s", it.Status, s)
		}
		return s
	},
	"stamp": func(t time.Time, days bool) string {
		if days {
			return t.UTC().Format("01-02 15:04:05")
		}
		return t.UTC().Format("15:04:05")
	},
	"left": func(n int) string {
		switch {
		case n < 0:
			return ""
		case n == 0:
			return "This was its last view."
		case n == 1:
			return "It can be opened once more."
		}
		return fmt.Sprintf("It can be opened %d more times.", n)
	},
	"times": func(n int) string {
		switch {
		case n < 0:
			return ""
		case n == 1:
			return "It can be opened once."
		}
		return fmt.Sprintf("It can be opened %d times.", n)
	},
}).ParseFS(files, "share.html"))
