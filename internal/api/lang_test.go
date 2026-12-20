package api

import (
	"html/template"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestLangOf(t *testing.T) {
	for _, c := range []struct {
		accept, cookie string
		want           lang
	}{
		{"", "", "en"},
		{"de-AT,de;q=0.9,en;q=0.8", "", "de"},
		{"en-US,en;q=0.9,de;q=0.8", "", "en"},
		{"fr-FR,fr;q=0.9,de;q=0.5", "", "fr"},
		{"pt-BR,pt;q=0.9,de;q=0.5", "", "de"}, // the first it speaks
		{"es-419,es;q=0.9", "", "es"},
		{"zh-CN,zh;q=0.9", "", "zh"},
		{"zh-Hans-CN", "", "zh"},
		{"zh-TW,zh-Hant;q=0.9,en;q=0.5", "", "en"}, // Chinese only in its simplified script
		{"zh-HK, de;q=0.8", "", "de"},
		{"zh-SG", "", "zh"},
		{"zh-Hans", "", "zh"},
		{"ZH-hans-cn", "", "zh"},
		{"zh-MO,fr;q=0.1", "", "fr"},
		{"zh-Hant-CN", "", "en"},
		{"de;q=0.2,en;q=0.9", "", "en"}, // by q, not by place
		{"de;q=0", "", "en"},
		{"ja", "", "en"},
		{"de-DE", "en", "en"}, // the choice made in the account menu wins
		{"en", "de", "de"},
		{"de", "fr", "fr"},
		{"de", "xx", "de"}, // a cookie it does not speak is not a choice
	} {
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		if c.accept != "" {
			r.Header.Set("Accept-Language", c.accept)
		}
		if c.cookie != "" {
			r.AddCookie(&http.Cookie{Name: langCookie, Value: c.cookie})
		}
		if got := langOf(r); got != c.want {
			t.Errorf("Accept-Language %q, cookie %q: %q, want %q", c.accept, c.cookie, got, c.want)
		}
	}
	if lang("zh").Tag() != "zh-Hans" || lang("en").Tag() != "en" || lang("fr").Tag() != "fr" {
		t.Error("tags")
	}
}

func TestLangTr(t *testing.T) {
	de := lang("de")
	if got := de.Tr("Sign in with {provider}", "provider", "id.example.com"); got != "Mit id.example.com anmelden" {
		t.Errorf("Tr: %q", got)
	}
	if got := lang("en").Tr("Sign in with {provider}", "provider", "id.example.com"); got != "Sign in with id.example.com" {
		t.Errorf("Tr in English: %q", got)
	}
	if got := de.Tr("a text no one translated"); got != "a text no one translated" {
		t.Errorf("Tr of a text without German: %q", got)
	}
	// A value is put in once: a {name} in it stays as it is.
	if got := de.Tr("On to {host}.", "host", "{host}"); got != "Weiter zu {host}." {
		t.Errorf("Tr with a {name} in a value: %q", got)
	}
	got := de.HTML("The name “{name}” is what it calls itself; only {host} vouches for it.",
		"name", `<b>x</b>`, "host", code(`a<b>.example.com`))
	want := template.HTML("Den Namen „&lt;b&gt;x&lt;/b&gt;“ gibt er sich selbst; nur <code>a&lt;b&gt;.example.com</code> bürgt für ihn.")
	if got != want {
		t.Errorf("HTML:\n%s\nwant\n%s", got, want)
	}
}

// A sign-in page is in the browser's language, a name in it escaped.
func TestSignInGerman(t *testing.T) {
	r := httptest.NewRequest(http.MethodGet, "/auth/callback", nil)
	r.Header.Set("Accept-Language", "de-DE,de;q=0.9")
	w := httptest.NewRecorder()
	(&API{}).authPage(w, r, http.StatusForbidden, en("No access"),
		en("You are signed in as {user}, but no role in dashboard.roles names you or one of your groups."), "user", `<img src=x>`)
	body := w.Body.String()
	for _, s := range []string{
		`<html lang="de">`,
		"<title>Kein Zugang - Tempeh</title>",
		"angemeldet, keine Rolle",
		"Du bist als &lt;img src=x&gt; angemeldet",
		`data-caption="Eine Illustration, kein Live-Traffic."`,
	} {
		if !strings.Contains(body, s) {
			t.Errorf("the page lacks %q:\n%s", s, body)
		}
	}
	if strings.Contains(body, "<img src=x>") {
		t.Error("the name went in unescaped")
	}
	if v := w.Header().Values("Vary"); !strings.Contains(strings.Join(v, ","), "Accept-Language") {
		t.Errorf("Vary: %q", v)
	}
}

// The consent page in German, its client's host as code and its name
// escaped.
func TestConsentGerman(t *testing.T) {
	var b strings.Builder
	err := consentTemplate.Execute(&b, struct {
		consentView
		Icons template.HTML
	}{consentView: consentView{L: "de", Name: `Evil "app"`, ClientID: "https://app.example.com/meta", ClientHost: "app.example.com",
		RedirectHost: "other.example.net", User: "ana", Role: "viewer", OtherSite: true}})
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{
		"„Evil &#34;app&#34;“ erlauben, tempeh zu nutzen?",
		"nur <code>app.example.com</code> bürgt für ihn",
		"Erlauben</button>",
	} {
		if !strings.Contains(b.String(), s) {
			t.Errorf("the page lacks %q:\n%s", s, b.String())
		}
	}
}

// The dashboard's page: for German, de.js before i18n.js and lang="de"; for
// Chinese, zh.js and its script's tag; for English, neither. Never hidden
// by the server: without scripts it shows.
func TestIndexLanguage(t *testing.T) {
	get := func(accept string) string {
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		r.Header.Set("Accept-Language", accept)
		w := httptest.NewRecorder()
		(&API{}).serveIndex(w, r)
		return w.Body.String()
	}
	de := get("de")
	if !strings.Contains(de, `<html lang="de">`) || !strings.Contains(de, `<script src="`+assets.url("de.js")+`"></script>`+"\n"+`<script src="`+assets.url("i18n.js")+`">`) {
		t.Errorf("the German page lacks its language or de.js:\n%.600s", de)
	}
	zh := get("zh-CN, en;q=0.5")
	if !strings.Contains(zh, `<html lang="zh-Hans">`) || !strings.Contains(zh, `<script src="`+assets.url("zh.js")+`"></script>`+"\n"+`<script src="`+assets.url("i18n.js")+`">`) || strings.Contains(zh, `src="de.js`) {
		t.Errorf("the Chinese page lacks its language or zh.js:\n%.600s", zh)
	}
	en := get("en")
	if !strings.Contains(en, `<html lang="en">`) || strings.Contains(en, `src="de.js`) || strings.Contains(en, "i18n-pending") {
		t.Errorf("the English page has German in it:\n%.600s", en)
	}
}
