// The dashboard's languages: English, its source and its keys, and German,
// Spanish, French and Simplified Chinese (de.js, es.js, fr.js, zh.js, each
// self.tempehText). The server picks one for the page (lang.go: the choice
// made in the account menu, kept in the tempeh-lang cookie, or else the
// browser's Accept-Language), says it in <html lang>, and for one besides
// English adds its file before this script, which then hides the page
// (i18n-pending) until its static text is translated: by app.js, first
// thing, or at DOMContentLoaded, or after a second at most, so a page never
// shows its English first.
//
// t(text, vars) is a text in the language shown, the English itself where
// the language has none. The static text of a page is translated by its
// exact words (whitespace collapsed); an element with translate="no" keeps
// its own, as do code, kbd and samp.
(() => {
  "use strict";
  const COOKIE = "tempeh-lang";
  const LANGS = { en: "English", de: "Deutsch", es: "Español", fr: "Français", zh: "中文" }; // each in its own words
  const root = document.documentElement;
  const asked = (root.lang || "en").split("-")[0]; // "zh-Hans": zh
  const lang = Object.hasOwn(LANGS, asked) ? asked : "en";
  const dict = lang !== "en" ? self.tempehText || {} : {};
  // locale formats numbers and dates in the language shown: the browser's
  // own variant of it where it has one (en-GB, de-AT), Chinese always in its
  // simplified script, which is the one shown.
  // A tag Intl does not take (a hand-edited browser setting) counts for
  // nothing: one would stop every number on the page.
  const valid = (l) => { try { return Intl.getCanonicalLocales(l).length === 1; } catch { return false; } };
  const locale = lang === "zh" ? "zh-Hans"
    : (navigator.languages || []).find((l) => typeof l === "string" && l.split("-")[0].toLowerCase() === lang && valid(l)) || lang;
  let done = false;

  const squash = (s) => s.replace(/\s+/g, " ").trim();

  // t is text in the language shown, its {name}s filled from vars.
  function t(text, vars) {
    let s = dict[text];
    if (typeof s !== "string" || s === "") s = text;
    if (vars) s = s.replace(/\{(\w+)\}/g, (m, k) => (k in vars ? String(vars[k]) : m));
    return s;
  }

  const SKIP = new Set(["SCRIPT", "STYLE", "CODE", "KBD", "SAMP", "svg", "TEXTAREA", "NOSCRIPT"]);
  const ATTRS = ["title", "aria-label", "placeholder", "alt"];

  // translateDOM translates the static text under node: each text node and
  // each title, aria-label, placeholder and alt whose words are a key.
  function translateDOM(node) {
    if (node === document.body) done = true;
    if (lang !== "en") {
      const one = (s) => {
        const k = squash(s);
        if (!k || typeof dict[k] !== "string" || !dict[k]) return null;
        return s.match(/^\s*/)[0] + dict[k] + s.match(/\s*$/)[0];
      };
      const walk = (n) => {
        if (n.nodeType === 3) {
          const v = one(n.nodeValue);
          if (v !== null) n.nodeValue = v;
          return;
        }
        if (n.nodeType !== 1 || SKIP.has(n.nodeName) || n.getAttribute("translate") === "no") return;
        for (const a of ATTRS) {
          const was = n.getAttribute(a);
          if (was) {
            const v = one(was);
            if (v !== null) n.setAttribute(a, v);
          }
        }
        for (let c = n.firstChild; c; c = c.nextSibling) walk(c);
      };
      walk(node);
      if (node === document.body) {
        const title = one(document.title);
        if (title !== null) document.title = title;
      }
    }
    root.classList.remove("i18n-pending");
  }

  // Hidden from here, in the head before the body is drawn, until it is
  // translated; the server never hides it, so without scripts it shows.
  // Never hidden for long, and never left in English: a page whose script
  // failed is translated and shown all the same.
  if (lang !== "en" && !done) {
    root.classList.add("i18n-pending");
    setTimeout(() => root.classList.remove("i18n-pending"), 1000);
  }
  addEventListener("DOMContentLoaded", () => { if (!done && document.body) translateDOM(document.body); });

  // setLang keeps the choice for a year, for the dashboard's path and what
  // is under it (the sign-in), and draws the page again in it.
  function setLang(l) {
    if (!Object.hasOwn(LANGS, l)) return;
    const path = location.pathname.replace(/[^/]*$/, "") || "/";
    document.cookie = COOKIE + "=" + l + "; path=" + path + "; max-age=31536000; samesite=lax" + (location.protocol === "https:" ? "; secure" : "");
    location.reload();
  }

  self.tempehI18n = { lang, locale, langs: LANGS, t, translateDOM, setLang };
})();
