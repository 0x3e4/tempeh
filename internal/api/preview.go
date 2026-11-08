package api

import (
	"fmt"
	"html"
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
	return string(b)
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

// serveIndex writes the dashboard's page with its preview tags.
func (a *API) serveIndex(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = io.WriteString(w, strings.Replace(indexPage, "<!--preview-->", previewTags(a.dashboardBase(r)), 1))
}

// iconLinks are the dashboard's icons for a page whose path is prefix away
// from the dashboard's own ("", "../").
func iconLinks(prefix string) string {
	return fmt.Sprintf(`<link rel="icon" href="%[1]sfavicon.ico" sizes="16x16 32x32 48x48">
<link rel="icon" href="%[1]slogo.svg" type="image/svg+xml">
<link rel="apple-touch-icon" href="%[1]sapple-touch-icon.png">`, prefix)
}

// signInPage answers the dashboard's page when nobody is signed in: it
// sends the browser on to the sign-in at once (prefix + "auth/login"), and
// it is what a chat app shows for a link to the dashboard, which a
// redirect would turn into the provider's sign-in page.
func (a *API) signInPage(w http.ResponseWriter, r *http.Request, prefix string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	fmt.Fprintf(w, `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex">
<meta http-equiv="refresh" content="0; url=%[1]sauth/login">
<title>Sign in - Tempeh</title>
<meta name="description" content="%[2]s">
%[3]s
%[4]s
<link rel="stylesheet" href="%[1]sapp.css">
</head>
<body>
<main class="container auth-page">
<h1>Tempeh dashboard</h1>
<p>Sign in to see what tempeh decided.</p>
<p><a class="btn" href="%[1]sauth/login">Sign in</a></p>
</main>
</body>
</html>
`, prefix, html.EscapeString(previewDescription), previewTags(a.dashboardBase(r)), iconLinks(prefix))
}
