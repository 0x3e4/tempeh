package api

import (
	"bytes"
	"encoding/json"
	"html"
	"html/template"
	"net/http"
	"regexp"
	"strings"

	"github.com/0x3e4/tempeh/internal/page"
)

// The dashboard speaks English and German. English is the source: each
// text is its own key, and dashboard/de.js holds the German for it, for the
// dashboard's scripts and for the pages served here (sign-in, consent).
// Which one a browser gets: the choice made in the dashboard's sidebar,
// kept in the tempeh-lang cookie, or else the first of English and German
// in its Accept-Language, or else English.

// langCookie keeps the language chosen in the dashboard.
const langCookie = "tempeh-lang"

// lang is a language the dashboard speaks: "en" or "de".
type lang string

// germanText is de.js's dictionary: English text to German.
var germanText = func() map[string]string {
	raw, err := dashboardFiles.ReadFile("dashboard/de.js")
	if err != nil {
		panic(err)
	}
	start, end := bytes.IndexByte(raw, '{'), bytes.LastIndexByte(raw, '}')
	var dict map[string]string
	if start < 0 || end < start {
		panic("dashboard/de.js holds no object")
	}
	if err := json.Unmarshal(raw[start:end+1], &dict); err != nil {
		panic("dashboard/de.js: " + err.Error())
	}
	return dict
}()

// langOf is the language for r.
func langOf(r *http.Request) lang {
	if c, err := r.Cookie(langCookie); err == nil && (c.Value == "en" || c.Value == "de") {
		return lang(c.Value)
	}
	for _, tag := range page.Preferred(r.Header.Get("Accept-Language")) {
		switch base, _, _ := strings.Cut(tag, "-"); base {
		case "de":
			return "de"
		case "en":
			return "en"
		}
	}
	return "en"
}

// en marks an English text the pages here show: Tr finds its German by
// it, and a test that de.js has it.
func en(s string) string { return s }

var varName = regexp.MustCompile(`\{(\w+)\}`)

// fill puts each {name} of s from kv, name and value in turn; each value
// through esc.
func fill(s string, esc func(any) string, kv ...any) string {
	if len(kv) < 2 {
		return s
	}
	return varName.ReplaceAllStringFunc(s, func(m string) string {
		for i := 0; i+1 < len(kv); i += 2 {
			if k, _ := kv[i].(string); k == m[1:len(m)-1] {
				return esc(kv[i+1])
			}
		}
		return m
	})
}

// text is key in l, the English itself where German has none.
func (l lang) text(key string) string {
	if l == "de" {
		if s := germanText[key]; s != "" {
			return s
		}
	}
	return key
}

// Tr is key in l with its {name}s filled from kv (name, value, ...), as
// text: the template escapes it where it goes.
func (l lang) Tr(key string, kv ...string) string {
	args := make([]any, len(kv))
	for i, s := range kv {
		args[i] = s
	}
	return fill(l.text(key), func(v any) string { s, _ := v.(string); return s }, args...)
}

// HTML is key in l as HTML, its text escaped and its {name}s filled from
// kv: a string escaped, template.HTML (as code makes) as it is.
func (l lang) HTML(key string, kv ...any) template.HTML {
	return template.HTML(fill(html.EscapeString(l.text(key)), func(v any) string { // #nosec G203 -- the text escaped here, each value escaped or HTML made by code
		switch v := v.(type) {
		case template.HTML:
			return string(v)
		case string:
			return html.EscapeString(v)
		}
		return ""
	}, kv...))
}

// code is s as code, escaped.
func code(s string) template.HTML {
	return template.HTML("<code>" + html.EscapeString(s) + "</code>") // #nosec G203 -- escaped
}

// pageFuncs are the functions the pages here use.
var pageFuncs = template.FuncMap{"code": code}
