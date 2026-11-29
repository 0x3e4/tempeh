package api

import (
	"context"
	"errors"
	"maps"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/0x3e4/tempeh/internal/config"
	"github.com/0x3e4/tempeh/internal/engine"
	"github.com/0x3e4/tempeh/internal/events"
	"github.com/0x3e4/tempeh/internal/page"
	"github.com/0x3e4/tempeh/internal/share"
	"github.com/0x3e4/tempeh/internal/sitestyle"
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
	// Site is what was read off the host's own pages, when its theme
	// takes part of it (pages.from_site) and it is one host, not
	// *.domain.
	Site *SiteLook `json:"site,omitempty"`
}

// SiteLook is a host's read for pages.from_site: when, from where, what
// was found (the logo by its type: the preview shows it), and the theme
// its pages show with it.
type SiteLook struct {
	sitestyle.Status
	Shown *page.Theme `json:"shown,omitempty"`
}

// siteLook is host's read, nil for no host, *.domain or a theme that
// takes nothing from the site.
func (a *API) siteLook(th *page.Theme, host string) *SiteLook {
	if host == "" || strings.HasPrefix(host, "*") || len(th.FromSite) == 0 || a.Edge == nil || a.Edge.Sites == nil {
		return nil
	}
	st := a.Edge.Sites.Status(host)
	look := &SiteLook{Status: st}
	if st.Site != nil {
		cp := *st.Site
		cp.Logo = nil
		look.Site = &cp
		look.Shown = th.WithSite(st.Site)
	}
	return look
}

// siteOf is what was read for host, nil for nothing or *.domain.
func (a *API) siteOf(host string) *page.Site {
	if host == "" || strings.HasPrefix(host, "*") || a.Edge == nil {
		return nil
	}
	return a.Edge.Sites.Site(host)
}

// refreshSite reads a host's look now (POST /api/pages/site?host=): at most
// every half minute, and only for a host whose pages take part of it.
func (a *API) refreshSite(w http.ResponseWriter, r *http.Request) {
	host, ok := config.HostPattern(r.URL.Query().Get("host"))
	if !ok || strings.HasPrefix(host, "*") {
		writeErr(w, http.StatusBadRequest, "host: one host name")
		return
	}
	if a.Edge == nil || a.Edge.Sites == nil {
		writeErr(w, http.StatusConflict, "site looks are not kept here")
		return
	}
	note(r, "host", host)
	ctx, cancel := context.WithTimeout(r.Context(), 40*time.Second)
	defer cancel()
	switch _, err := a.Edge.Sites.Refresh(ctx, host); {
	case errors.Is(err, sitestyle.ErrNotTaken):
		writeErr(w, http.StatusConflict, err.Error())
		return
	case errors.Is(err, sitestyle.ErrBusy), errors.Is(err, sitestyle.ErrTooSoon):
		writeErr(w, http.StatusTooManyRequests, err.Error())
		return
	}
	// A failed read is in the look's error, beside the last good one.
	writeJSON(w, http.StatusOK, a.siteLook(a.Config().Pages.For(host), host))
}

func (a *API) pages(w http.ResponseWriter, r *http.Request) {
	all := &a.Config().Pages
	host := r.URL.Query().Get("host")
	th := all.For(host)
	rep := Pages{Host: host, Theme: th, Base: all, Logo: th.Logo, Hosts: all.HostNames(), Site: a.siteLook(th, host)}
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
		var base *page.Theme
		if q.Get("host") != "" {
			base = &a.Config().Pages // what saving it compares with
		}
		d, err := th.Draft([]byte(r.PostFormValue("draft")), base)
		if err != nil {
			h.Set("Content-Type", "text/plain; charset=utf-8")
			w.WriteHeader(http.StatusUnprocessableEntity)
			_, _ = w.Write([]byte("Not a valid theme: " + err.Error() + "\n"))
			return
		}
		th = d
	}
	// As the host's visitors see it: with the site's look, below what the
	// host's own settings (and the draft's changes) set.
	th = th.WithSite(a.siteOf(q.Get("host")))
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
