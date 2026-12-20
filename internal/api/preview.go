package api

import (
	"fmt"
	"html"
	"html/template"
	"io"
	"net/http"
	"strings"
)

// A link to the dashboard pasted into a chat shows a preview: chat apps
// fetch the page without a sign-in and read its Open Graph tags. The image
// in them needs an absolute address, so the page gets them as it is served.

// indexPage is the dashboard's page, with a <!--preview--> marker where the
// tags go.
var indexPage = func() string {
	b, err := dashboardFiles.ReadFile("dashboard/index.html")
	if err != nil {
		panic(err)
	}
	return assets.versioned(string(b))
}()

const (
	previewTitle       = "Tempeh dashboard"
	previewDescription = "What tempeh decided, for whom and why: traffic, blocks, top clients and rules, and active bans."
)

// dashboardBase is the dashboard's address, ending in "/": with a sign-in,
// the redirect URL's scheme, host and path; otherwise the request's host,
// over https when the request came over TLS or a proxy in front says so.
// Only a chat app's preview reads it.
func (a *API) dashboardBase(r *http.Request) string {
	if a.Auth != nil && a.Auth.origin != "" {
		return a.Auth.origin + a.Auth.base
	}
	scheme := "http"
	if r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https") {
		scheme = "https"
	}
	return scheme + "://" + r.Host + "/"
}

// previewTags are the Open Graph tags of the dashboard at base.
func previewTags(base string) string {
	e := html.EscapeString
	return `<meta property="og:type" content="website">
<meta property="og:site_name" content="Tempeh">
<meta property="og:title" content="` + previewTitle + `">
<meta property="og:description" content="` + e(previewDescription) + `">
<meta property="og:image" content="` + e(base+"icon-512.png") + `">
<meta property="og:image:width" content="512">
<meta property="og:image:height" content="512">
<meta name="twitter:card" content="summary">`
}

// serveIndex writes the dashboard's page with its preview tags, in r's
// language: for one besides English, its file (de.js, zh.js) before
// i18n.js, which hides the page until it is translated (so without scripts
// it shows, in English).
func (a *API) serveIndex(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Add("Vary", "Accept-Language, Cookie")
	page := strings.Replace(indexPage, "<!--preview-->", previewTags(a.dashboardBase(r)), 1)
	if l := langOf(r); l != "en" {
		page = strings.Replace(page, `<html lang="en">`, `<html lang="`+l.Tag()+`">`, 1)
		page = strings.Replace(page, "<!--lang-->", `<script src="`+assets.url(langs[l].file)+`"></script>`+"\n", 1)
	}
	_, _ = io.WriteString(w, page)
}

// iconLinks are the dashboard's icons for a page whose path is prefix away
// from the dashboard's own ("", "../").
func iconLinks(prefix string) string {
	return fmt.Sprintf(`<link rel="icon" href="%[1]sfavicon.ico" sizes="16x16 32x32 48x48">
<link rel="icon" href="%[1]slogo.svg" type="image/svg+xml">
<link rel="apple-touch-icon" href="%[1]sapple-touch-icon.png">`, prefix)
}

// signInPage answers the dashboard's page when nobody is signed in: it
// asks for an email or user name (dashboard.oidc.ask_name), or else sends
// the browser on to the sign-in at once (prefix + "auth/login"), and it is
// what a chat app shows for a link to the dashboard, which a redirect
// would turn into the provider's sign-in page.
func (a *API) signInPage(w http.ResponseWriter, r *http.Request, prefix string) {
	ask := a.askName()
	head := fmt.Sprintf(`<meta name="description" content="%s">
%s
%s`, html.EscapeString(previewDescription), previewTags(a.dashboardBase(r)), iconLinks(prefix))
	if !ask {
		head = fmt.Sprintf(`<meta http-equiv="refresh" content="0; url=%sauth/login">`, prefix) + "\n" + head
	}
	writeSignIn(w, r, http.StatusOK, signInView{Prefix: prefix, Title: en("Sign in"),
		Text: en("See what tempeh decided."), Provider: a.providerHost(), Ask: ask,
		Head: template.HTML(head)}) // #nosec G203 -- made here: prefix is "../" repeated, the rest escaped or ours
}
