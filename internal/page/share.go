package page

import (
	"fmt"
	"html/template"
	"io"
	"net/http"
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
}

// ShareCSP is the Content-Security-Policy of the page at a shared link: its
// own style, no script, and a form that posts back to itself.
func ShareCSP(nonce string) string {
	return "default-src 'none'; style-src 'nonce-" + nonce + "'; img-src data:; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
}

// RenderShare writes the page at a shared link in the theme's colors,
// font, logo and site name. Its texts are English.
func (t *Theme) RenderShare(w io.Writer, p SharePage) error {
	data := map[string]any{
		"T": t, "P": p, "Logo": t.logo, "Font": fonts[t.Font],
		"Light": palette(t.Light), "Dark": palette(t.Dark),
	}
	if r := p.Report; r != nil {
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

var shares = template.Must(template.New("").Funcs(template.FuncMap{
	"paras": paragraphs,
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
