package api

import (
	"maps"
	"net/http"
	"slices"
	"strconv"
	"time"

	"github.com/0x3e4/tempeh/internal/engine"
	"github.com/0x3e4/tempeh/internal/events"
	"github.com/0x3e4/tempeh/internal/page"
	"github.com/0x3e4/tempeh/internal/share"
)

// Pages is the response of GET /api/pages: the theme of the pages tempeh
// shows a host's visitors, for the dashboard's editor.
type Pages struct {
	Host     string      `json:"host"`               // "" for all hosts
	Override string      `json:"override,omitempty"` // the hosts: entry that applies to it
	Theme    *page.Theme `json:"theme"`
	// Base is what the YAML for this host starts from: the settings for all
	// hosts, or for those the defaults.
	Base  *page.Theme `json:"base"`
	Logo  string      `json:"logo,omitempty"` // the logo file
	Hosts []string    `json:"hosts"`          // the hosts with an override
	// Languages the preview can show: tempeh's own and the theme's
	// translations.
	Languages []string `json:"languages"`
}

func (a *API) pages(w http.ResponseWriter, r *http.Request) {
	all := &a.Config().Pages
	host := r.URL.Query().Get("host")
	th := all.For(host)
	rep := Pages{Host: host, Theme: th, Base: all, Logo: th.Logo, Hosts: all.HostNames()}
	if host == "" {
		d := page.Defaults()
		rep.Base = &d
	}
	for _, h := range rep.Hosts {
		if all.For(h) == th {
			rep.Override = h
		}
	}
	langs := map[string]bool{}
	for _, l := range page.Languages() {
		langs[l] = true
	}
	for l := range th.Translations {
		langs[l] = true
	}
	rep.Languages = slices.Sorted(maps.Keys(langs))
	writeJSON(w, http.StatusOK, rep)
}

// pagePreview renders a page for the dashboard's preview frame: as
// configured (GET), or with the editor's draft (POST, form field draft).
// The draft goes through the same checks as the configuration, and the
// page is rendered without its script, in the language lang asks for.
// page picks it: the challenge (default), blocked, error with status, or
// a shared link's pages: share (before it is opened), report (a sample),
// gone.
// previewShare is a shared link's page for the preview, with a sample report.
func previewShare(kind, nonce string) page.SharePage {
	until := time.Now().Add(24 * time.Hour)
	switch kind {
	case "share":
		return page.SharePage{Nonce: nonce, State: page.ShareOpen, Host: "shop.example.com", Expires: until, Left: 1}
	case "gone":
		return page.SharePage{Nonce: nonce, State: page.ShareGone}
	}
	ev := events.Event{
		Request: engine.Request{ID: "0123456789abcdef", Time: time.Now().Add(-time.Hour), ClientIP: "203.0.113.57", Method: "GET",
			Host: "shop.example.com", Path: "/.env", Status: http.StatusForbidden,
			Client: engine.ClientInfo{Category: "tool", Country: "AT", ASOrg: "Example Net"}},
		Decision: engine.Decision{Action: engine.ActionBlock, Matches: []engine.Match{
			{Rule: "sensitive-files", Title: "Probing for secrets, backups and VCS metadata", Mode: engine.ModeEnforce, Action: engine.ActionBlock},
			{Rule: "scripted-client", Title: "HTTP library or command-line tool", Mode: engine.ModeEnforce, Action: engine.ActionScore, Score: 15}}},
	}
	rep := share.Build(&ev, share.Summary, "A note from whoever shared the report goes here.")
	return page.SharePage{Nonce: nonce, State: page.ShareReport, Host: "shop.example.com", Report: &rep, Expires: until, Left: 0}
}

func (a *API) pagePreview(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	th := a.Config().Pages.For(q.Get("host"))
	nonce := page.Nonce()
	h := w.Header()
	h.Set("Content-Security-Policy", page.CSP(nonce, false, true))
	if r.Method == http.MethodPost {
		if !fromThisPage(r) {
			http.Error(w, "not from a page of this dashboard", http.StatusForbidden)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
		d, err := th.Draft([]byte(r.PostFormValue("draft")))
		if err != nil {
			h.Set("Content-Type", "text/plain; charset=utf-8")
			w.WriteHeader(http.StatusUnprocessableEntity)
			_, _ = w.Write([]byte("Not a valid theme: " + err.Error() + "\n"))
			return
		}
		th = d
	}
	if l := q.Get("lang"); l != "" {
		th = th.In(l) // as a visitor whose browser asks for it sees it
	}
	p := page.Page{Nonce: nonce, Reference: "0123456789abcdef", Preview: true}
	switch q.Get("scheme") {
	case "light", "dark":
		p.Scheme = q.Get("scheme")
	}
	switch q.Get("page") {
	case "share", "report", "gone":
		h.Set("Content-Type", "text/html; charset=utf-8")
		sp := previewShare(q.Get("page"), nonce)
		sp.Scheme = p.Scheme
		_ = th.RenderShare(w, sp)
		return
	case "blocked":
	case "error": // status: which error page; 404 by default
		p.Error = http.StatusNotFound
		if n, err := strconv.Atoi(q.Get("status")); err == nil && n >= 400 && n <= 599 {
			p.Error = n
		}
	default:
		p.Challenge = &page.Challenge{}
	}
	h.Set("Content-Type", "text/html; charset=utf-8")
	_ = th.Render(w, p)
}
