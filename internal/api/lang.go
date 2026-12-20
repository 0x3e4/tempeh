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

// The dashboard speaks English, German, Spanish, French and Simplified
// Chinese. English is the source: each text is its own key, and
// dashboard/<code>.js holds the text in another language for it (de.js,
// es.js, fr.js, zh.js), for the dashboard's scripts and for the pages
// served here (sign-in, consent). Which one a browser gets: the choice
// made in the dashboard's account menu, kept in the tempeh-lang cookie,
// or else the first one it speaks in its Accept-Language, or else English.

// langCookie keeps the language chosen in the dashboard.
const langCookie = "tempeh-lang"

// lang is a language the dashboard speaks, by its code in langs.
type lang string

// langs are the languages besides English, each with its file and its
// tag for <html lang>.
var langs = map[lang]struct{ file, tag string }{
	"de": {"de.js", "de"},
	"es": {"es.js", "es"},
	"fr": {"fr.js", "fr"},
	"zh": {"zh.js", "zh-Hans"},
}

// texts are each language's dictionary: English text to its own.
var texts = func() map[lang]map[string]string {
	out := map[lang]map[string]string{}
	for l, d := range langs {
		raw, err := dashboardFiles.ReadFile("dashboard/" + d.file)
		if err != nil {
			panic(err)
		}
		start, end := bytes.IndexByte(raw, '{'), bytes.LastIndexByte(raw, '}')
		if start < 0 || end < start {
			panic("dashboard/" + d.file + " holds no object")
		}
		var dict map[string]string
		if err := json.Unmarshal(raw[start:end+1], &dict); err != nil {
			panic("dashboard/" + d.file + ": " + err.Error())
		}
		out[l] = dict
	}
	return out
}()

// known reports whether the dashboard speaks l.
func known(l lang) bool {
	_, ok := langs[l]
	return ok || l == "en"
}

// Tag is l for <html lang>: "zh-Hans" for Chinese.
func (l lang) Tag() string {
	if d, ok := langs[l]; ok {
		return d.tag
	}
	return "en"
}

// fromTag is the language an Accept-Language tag asks for, "" for none:
// Chinese only in its simplified script (zh, zh-cn, zh-sg, zh-hans*);
// zh-tw, zh-hk, zh-mo and zh-hant* look further down the list.
func fromTag(tag string) lang {
	base, rest, _ := strings.Cut(tag, "-")
	if base == "zh" {
		switch {
		case rest == "", rest == "cn", rest == "sg", rest == "hans", strings.HasPrefix(rest, "hans-"):
			return "zh"
		}
		return ""
	}
	if l := lang(base); l != "zh" && known(l) {
		return l
	}
	return ""
}

// langOf is the language for r.
func langOf(r *http.Request) lang {
	if c, err := r.Cookie(langCookie); err == nil && known(lang(c.Value)) {
		return lang(c.Value)
	}
	for _, tag := range page.Preferred(r.Header.Get("Accept-Language")) {
		if l := fromTag(tag); l != "" {
			return l
		}
	}
	return "en"
}

// en marks an English text the pages here show: Tr finds it in each
// language by it, and a test that every language file has it.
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

// text is key in l, the English itself where l has none.
func (l lang) text(key string) string {
	if s := texts[l][key]; s != "" {
		return s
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
