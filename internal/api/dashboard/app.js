// tempeh dashboard: reads the read-only endpoints under api/ and renders
// them. Every value that came from a request (paths, hosts, user agents,
// reasons) is attacker-controlled, so text only ever goes in through
// textContent, after clean() has made control and bidi characters visible.
"use strict";

(() => {
  // The page's language (i18n.js). Its static text is translated first,
  // before anything here reads it; tr(text, vars) is a text in
  // that language.
  const I18N = self.tempehI18n || { lang: "en", locale: "en", translateDOM() {}, setLang() {},
    t: (s, vars) => (vars ? s.replace(/\{(\w+)\}/g, (m, k) => (k in vars ? String(vars[k]) : m)) : s) };
  const tr = I18N.t;
  const LOC = I18N.locale || "en"; // numbers and dates in the language shown
  // trn is tr for el's kids: each {name} is the node (or text) vars has for
  // it, where the language puts it ("Could not load {what}: {error}").
  const trn = (text, vars) => tr(text).split(/(\{\w+\})/)
    .map((p) => { const m = /^\{(\w+)\}$/.exec(p); return m && m[1] in vars ? vars[m[1]] : p; })
    .filter((p) => p !== "");
  // shown is a value from the data as the page shows it: did (what tempeh
  // did to a request), does (what a rule does), mode, category, actor and
  // outcome have their translation under "did:block" and so on in each
  // language's file (de.js, es.js, ...); English shows the value itself.
  // Filters, the search, links and the API keep the value: action:block finds
  // blocked requests in every language.
  const trv = (kind, v) => { const k = kind + ":" + v, s = tr(k); return s === k ? v : s; };
  // midSentence is a name as it reads inside a sentence: its first letter
  // small, but for German nouns and an acronym ("AI crawlers", "IA").
  const midSentence = (s) => I18N.lang === "de" || /^.\p{Lu}/u.test(s) ? s : s.charAt(0).toLowerCase() + s.slice(1);
  const SHOWN = {
    did: { allow: trv("did", "allow"), block: trv("did", "block"), tarpit: trv("did", "tarpit"), challenge: trv("did", "challenge"),
      labyrinth: trv("did", "labyrinth") },
    does: { allow: trv("does", "allow"), block: trv("does", "block"), tarpit: trv("does", "tarpit"), challenge: trv("does", "challenge"),
      labyrinth: trv("does", "labyrinth") },
    mode: { enforce: trv("mode", "enforce"), shadow: trv("mode", "shadow"), off: trv("mode", "off") },
    category: { browser: trv("category", "browser"), search_engine: trv("category", "search_engine"), ai_crawler: trv("category", "ai_crawler"),
      ai_assistant: trv("category", "ai_assistant"), ai_agent: trv("category", "ai_agent"), seo: trv("category", "seo"),
      monitoring: trv("category", "monitoring"), scanner: trv("category", "scanner"), tool: trv("category", "tool"), unknown: trv("category", "unknown") },
    actor: { user: trv("actor", "user"), token: trv("actor", "token"), system: trv("actor", "system"), anonymous: trv("actor", "anonymous") },
    outcome: { success: trv("outcome", "success"), denied: trv("outcome", "denied"), failure: trv("outcome", "failure") },
  };
  const shown = (kind, v) => (v != null && Object.hasOwn(SHOWN[kind], v) ? SHOWN[kind][v] : v);
  I18N.translateDOM(document.body);
  const WINDOWS = ["1h", "6h", "24h", "all"];
  const ACTIONS = ["block", "tarpit", "challenge", "labyrinth", "shadow", "all"];
  const PAGES = ["overview", "statistics", "attacks", "decisions", "anomalies", "bots", "rules", "bans", "apis", "settings", "audit", "backups", "cache", "rooms"];
  const STAT_TABS = ["requests", "visitors", "performance", "security", "cache", "upstream"]; // the statistics page's tabs
  const SECTIONS = ["hosts", "upstreams", "network", "access", "mcp", "integrations", "pages", "status"]; // the settings page's parts, hosts first
  const REFRESH_MS = 15000;
  const PAGE = 25; // decisions a page, until one is picked (sizePick)
  const TWEEN_MS = 220; // --dur-short
  const LINES = ["block", "tarpit", "challenge", "shadow_block"]; // can be switched off
  const SVG_NS = "http://www.w3.org/2000/svg";
  const VERIFIED = ["yes", "no", "unverifiable"];
  // The filters the decisions list takes besides action and host. PICKS
  // pick decisions on their own; the rest only narrow, as a shared link
  // needs one of PICKS.
  const PICKS = ["ip", "rule", "country", "asn", "path", "q", "mcp", "bot", "api", "op", "backend"];
  const FILTERS = [...PICKS, "verified", "category", "status", "time"];
  // The browser's zone: a time filter's dates without an offset are in it
  // (?tz=, which the URL leaves out: another browser has its own).
  const TZ = (() => { try { return Intl.DateTimeFormat().resolvedOptions().timeZone || ""; } catch { return ""; } })();

  const q = new URLSearchParams(location.search);
  const state = {
    // A link from before the decisions had a page of their own (?ip=..., ?event=...) opens them.
    page: PAGES.includes(q.get("page")) ? q.get("page")
      : FILTERS.some((k) => q.get(k)) || q.get("event") || q.get("before") || ACTIONS.includes(q.get("action")) && q.get("action") !== "block" ? "decisions" : "overview",
    sec: SECTIONS.includes(q.get("sec")) ? q.get("sec") : "hosts", // which part of settings shows
    stab: STAT_TABS.includes(q.get("tab")) ? q.get("tab") : "requests", // which tab of the statistics shows
    int: q.get("int") || "", // which integration is open (alerts, lookup:<id>, reports, keys, feeds)
    window: WINDOWS.includes(q.get("window")) ? q.get("window") : "1h",
    action: ACTIONS.includes(q.get("action")) ? q.get("action") : "block",
    ip: q.get("ip") || "",
    rule: q.get("rule") || "",
    country: /^[A-Z0-9]{2}$/.test(q.get("country") || "") ? q.get("country") : "",
    asn: /^\d+$/.test(q.get("asn") || "") ? q.get("asn") : "",
    path: q.get("path") || "",
    host: q.get("host") || "", // one host: stats, charts and decisions for it only
    q: (q.get("q") || "").slice(0, 1000), // the query, in Lucene's syntax (internal/search)
    mcp: q.get("mcp") || "", // an MCP endpoint, or a call as the MCP calls list names it
    bot: q.get("bot") || "", // the bot a client claims to be
    api: q.get("api") || "", // an API, as openapi.apis names it
    op: q.get("op") || "", // one of its operations, or unknown for what its document lacks
    backend: q.get("backend") || "", // the route that took the request (req.backend), - for the main upstream
    verified: VERIFIED.includes(q.get("verified")) ? q.get("verified") : "", // and whether that held
    category: q.get("category") || "", // a client category, unknown for none
    status: /^[1-5](xx|\d\d)$/.test(q.get("status") || "") ? q.get("status") : "", // a response status or class
    time: (q.get("time") || "").slice(0, 200), // the time the list shows, as timestamp: takes it (>=now-1h)
    off: new Set((q.get("off") || "").split(",").filter((k) => LINES.includes(k))), // lines hidden on the chart
    event: q.get("event") || "",
    before: q.get("before") || "", // cursor: the page starts after this request id
    cursors: [], // the cursors of the newer pages, to go back
    offset: 0,
    total: 0,
    bans: [],
    live: true,
    timer: 0,
    gen: 0, // the newest refresh; an older one still in flight is dropped
    ledgerGen: 0, // the same for the decisions, which also load on their own
    focusGen: 0, // and for what they add up to
    statsSeq: 0, // the newest stats fetch started, by either refresh
    statsShown: 0, // the one on screen: an older one that comes later is not drawn
    stale: "", // what failed in this refresh
    fresh: 0, // when a refresh last worked
    held: null, // decisions waiting for the pointer to leave the list
    events: [],
    traced: null, // the decision in the why panel
    rules: new Map(), // id -> title
  };

  // ---- helpers -------------------------------------------------------------

  const $ = (id) => document.getElementById(id);

  function el(tag, attrs, ...kids) {
    const n = document.createElement(tag);
    for (const [k, v] of Object.entries(attrs || {})) {
      if (v == null || v === false) continue;
      if (k === "class") n.className = v;
      else if (k === "key") n.dataset.key = v;
      else if (k.startsWith("on")) n[k] = v;
      else if (k === "list" && tag === "input") asFieldList(n, v); // the page's own listbox, not the browser's
      else n.setAttribute(k, v === true ? "" : v);
    }
    for (const kid of kids.flat(Infinity)) {
      if (kid == null || kid === false) continue;
      n.append(kid instanceof Node ? kid : String(kid));
    }
    return n;
  }

  // A link out of the dashboard: a new tab, no referrer, the arrow that says
  // so, and the words for screen readers. Only http and https; anything else
  // is text.
  // label is text; with url, an address that breaks only after / . and :.
  // The arrow keeps to the last word, never alone on a line.
  function outLink(href, label, url) {
    const text = clean(label);
    if (!/^https?:\/\//i.test(href || "")) return el("span", {}, text);
    const parts = url ? urlParts(text) : (() => { const i = text.lastIndexOf(" "); return i < 0 ? [text] : [text.slice(0, i + 1), text.slice(i + 1)]; })();
    const last = parts.pop();
    return el("a", { class: "link link--out", href, target: "_blank", rel: "noopener noreferrer", title: url ? text : null }, parts,
      el("span", { class: "nowrap" }, last,
        svg("svg", { class: "icon icon--out", viewBox: "0 0 16 16", width: "12", height: "12", "aria-hidden": "true", focusable: "false" },
          svg("path", { d: "M9 2h5v5h-1.5V4.6L7.6 9.5 6.5 8.4l4.9-4.9H9zM2 4h5v1.5H3.5v7h7V9H12v5H2z" }))),
      el("span", { class: "visually-hidden" }, " " + tr("(opens in a new tab)")));
  }

  function svg(tag, attrs, ...kids) {
    const n = document.createElementNS(SVG_NS, tag);
    for (const [k, v] of Object.entries(attrs || {})) n.setAttribute(k, v);
    for (const kid of kids.flat(Infinity)) if (kid != null) n.append(kid instanceof Node ? kid : String(kid));
    return n;
  }

  // ---- field lists -----------------------------------------------------------

  // A field that offers values (data-list: the id of a datalist holding
  // them) opens the listbox the search has, not the browser's own: under
  // the field, in the page's look, over whatever card it is in. Typing
  // narrows it to the values that hold what was typed, those starting with
  // it first; a click on the field or Alt+Down shows them all. The arrows
  // walk it, Enter or a click takes one, Escape or Tab closes it. The
  // datalist stays the store, so what fills it keeps doing so.
  const fieldList = { input: null, items: [], active: -1, box: null };
  function asFieldList(n, list) {
    n.dataset.list = list;
    n.setAttribute("role", "combobox");
    n.setAttribute("aria-autocomplete", "list");
    n.setAttribute("aria-expanded", "false");
    n.setAttribute("aria-controls", "field-list");
  }
  function fieldListBox() {
    if (!fieldList.box) {
      const box = fieldList.box = el("ul", { class: "suggest field-list", id: "field-list", role: "listbox", hidden: true });
      box.addEventListener("mousedown", (ev) => ev.preventDefault()); // the field keeps the focus, as the search's list does
      box.addEventListener("click", (ev) => {
        const li = ev.target.closest("[data-i]");
        if (li) takeFieldValue(+li.dataset.i);
      });
    }
    return fieldList.box;
  }
  function openFieldList(input, all) {
    const store = document.getElementById(input.dataset.list);
    const typed = all ? "" : input.value.trim().toLowerCase();
    const starts = (o) => +!o.value.toLowerCase().startsWith(typed);
    const items = (store ? [...store.querySelectorAll("option")] : [])
      .filter((o) => !o.disabled && o.value)
      .map((o) => ({ value: o.value, note: o.textContent.trim() === o.value ? "" : o.textContent.trim() }))
      .filter((o) => !typed || o.value.toLowerCase().includes(typed) || o.note.toLowerCase().includes(typed))
      .sort((a, b) => typed ? starts(a) - starts(b) : 0)
      .slice(0, 200);
    if (!items.length || items.length === 1 && items[0].value === input.value) {
      closeFieldList();
      return;
    }
    const box = fieldListBox(), home = input.closest("dialog") || document.body;
    if (box.parentNode !== home) home.append(box);
    if (fieldList.input && fieldList.input !== input) closeFieldList();
    Object.assign(fieldList, { input, items, active: -1 });
    input.removeAttribute("aria-activedescendant"); // the items are new
    const label = input.getAttribute("aria-label") || (input.labels && input.labels[0] ? input.labels[0].textContent.trim() : "");
    box.setAttribute("aria-label", label);
    box.replaceChildren(...items.map((it, i) => el("li", { class: "suggest__item" + (it.value === input.value ? " is-current" : ""), id: "field-list-" + i, role: "option", "aria-selected": "false", "data-i": i },
      el("span", { class: "suggest__label" }, clean(it.value)), it.note ? el("span", { class: "suggest__note" }, clean(it.note)) : null)));
    box.hidden = false;
    box.scrollTop = 0;
    input.setAttribute("aria-expanded", "true");
    placeFieldList();
  }
  // Fixed under the field (or over it, short of room below), as wide as it
  // and never narrower than a host name needs.
  function placeFieldList() {
    const { input, box } = fieldList;
    if (!input || !box || box.hidden) return;
    const r = input.getBoundingClientRect();
    if (!input.isConnected || !r.width || r.bottom < 0 || r.top > innerHeight) {
      closeFieldList();
      return;
    }
    const below = innerHeight - r.bottom, up = below < 180 && r.top > below;
    box.classList.toggle("field-list--up", up);
    input.classList.toggle("is-listing", !up);
    input.classList.toggle("is-listing-up", up);
    Object.assign(box.style, {
      left: Math.min(r.left, innerWidth - Math.max(r.width, 192) - 8) + "px", width: Math.max(r.width, 192) + "px",
      top: up ? "" : r.bottom + "px", bottom: up ? innerHeight - r.top + "px" : "",
      maxHeight: Math.max(120, Math.min(288, (up ? r.top : below) - 12)) + "px",
    });
  }
  function closeFieldList() {
    const { input, box } = fieldList;
    if (box) box.hidden = true;
    if (input) {
      input.setAttribute("aria-expanded", "false");
      input.removeAttribute("aria-activedescendant");
      input.classList.remove("is-listing", "is-listing-up");
    }
    Object.assign(fieldList, { input: null, items: [], active: -1 });
  }
  function moveFieldList(step) {
    const n = fieldList.items.length;
    if (!n) return;
    fieldList.active = fieldList.active < 0 ? (step > 0 ? 0 : n - 1) : (fieldList.active + step + n) % n;
    for (const li of fieldList.box.children) li.setAttribute("aria-selected", String(+li.dataset.i === fieldList.active));
    const li = fieldList.box.children[fieldList.active];
    fieldList.input.setAttribute("aria-activedescendant", li.id);
    li.scrollIntoView({ block: "nearest" });
  }
  // The value taken goes in as if typed: what listens to the field hears it.
  function takeFieldValue(i) {
    const input = fieldList.input, it = fieldList.items[i];
    if (!input || !it) return;
    closeFieldList();
    input.value = it.value;
    input.dispatchEvent(new Event("input", { bubbles: true }));
    input.dispatchEvent(new Event("change", { bubbles: true }));
  }
  const listed = (t) => t instanceof HTMLInputElement && !!t.dataset.list;
  // A typed value narrows; the events takeFieldValue sends are not typed.
  document.addEventListener("input", (ev) => { if (ev.isTrusted && listed(ev.target)) openFieldList(ev.target, false); });
  document.addEventListener("click", (ev) => {
    if (!listed(ev.target)) return;
    if (fieldList.input === ev.target) closeFieldList();
    else openFieldList(ev.target, true);
  });
  document.addEventListener("keydown", (ev) => {
    const t = ev.target;
    if (!listed(t)) return;
    const open = fieldList.input === t;
    if (ev.key === "ArrowDown" || ev.key === "ArrowUp") {
      ev.preventDefault();
      if (!open) openFieldList(t, ev.altKey || !t.value);
      if (fieldList.input === t && !ev.altKey) moveFieldList(ev.key === "ArrowDown" ? 1 : -1);
    } else if (ev.key === "Enter" && open && fieldList.active >= 0) {
      ev.preventDefault(); // takes the value; the form is sent by the next Enter
      takeFieldValue(fieldList.active);
    } else if (ev.key === "Escape" && open) {
      ev.preventDefault();
      ev.stopPropagation(); // the list shuts, not a dialog or menu around the field
      closeFieldList();
    } else if (ev.key === "Tab" && open) {
      closeFieldList();
    }
  });
  document.addEventListener("focusout", (ev) => { if (ev.target === fieldList.input) closeFieldList(); });
  // a press elsewhere shuts it too, also when its field left the page with the focus in it
  document.addEventListener("pointerdown", (ev) => { if (fieldList.input && ev.target !== fieldList.input && !fieldList.box.contains(ev.target)) closeFieldList(); });
  addEventListener("scroll", (ev) => { if (fieldList.input && ev.target !== fieldList.box) placeFieldList(); }, { capture: true, passive: true });
  addEventListener("resize", () => placeFieldList());
  // The fields index.html writes with list=: the same listbox.
  for (const n of document.querySelectorAll("input[list]")) {
    const list = n.getAttribute("list");
    n.removeAttribute("list");
    asFieldList(n, list);
  }
  document.body.append(fieldListBox()); // there for aria-controls from the start

  // Shows control, zero-width and bidi characters as escapes instead of
  // letting them reorder or hide text (like clean() in tempeh ctl). The
  // class is built from code points so no raw control character can end up
  // in this file.
  const BS = String.fromCharCode(92);
  const hex4 = (n) => BS + "u" + n.toString(16).padStart(4, "0");
  const unsafe = new RegExp("[" + [[0x0, 0x1f], [0x7f, 0x9f], [0xad], [0x61c], [0x200b, 0x200f], [0x2028, 0x202e],
    [0x2060, 0x2064], [0x2066, 0x2069], [0xfeff]].map(([a, b]) => hex4(a) + (b ? "-" + hex4(b) : "")).join("") + "]", "g");
  function clean(s) {
    return String(s ?? "").replace(unsafe, (c) => {
      const n = c.charCodeAt(0);
      return n < 0x100 ? BS + "x" + n.toString(16).padStart(2, "0") : hex4(n);
    });
  }

  const nf = new Intl.NumberFormat(LOC);
  const pctFmt = [0, 1].map((d) => new Intl.NumberFormat(LOC, { minimumFractionDigits: d, maximumFractionDigits: d }));
  const fmt = (n) => nf.format(n || 0);
  function pct(part, whole) {
    if (!whole || !part) return "0%";
    const p = (part / whole) * 100;
    if (p > 0 && p < 0.1) return tr("under {p}", { p: pctFmt[1].format(0.1) + "%" });
    return pctFmt[p < 10 ? 1 : 0].format(p) + "%";
  }
  // clock is a time of day to the second, hm to the minute, both on a 24-hour
  // clock as the language writes it ("09:41", "09 h 41" in fr-CA): never cut
  // one from the other, the parts are not where "09:41:07" has them.
  const clock = (t) => new Date(t).toLocaleTimeString(LOC, { hour: "2-digit", minute: "2-digit", second: "2-digit", hourCycle: "h23" });
  const hm = (t) => new Date(t).toLocaleTimeString(LOC, { hour: "2-digit", minute: "2-digit", hourCycle: "h23" });
  // HTTP statuses by name (RFC 9110 and the registry; 499 as nginx logs a
  // client that went away), and what each class means.
  const STATUS = {
    100: "Continue", 101: "Switching Protocols", 102: "Processing", 103: "Early Hints",
    200: "OK", 201: "Created", 202: "Accepted", 203: "Non-Authoritative Information", 204: "No Content",
    205: "Reset Content", 206: "Partial Content", 207: "Multi-Status", 208: "Already Reported", 226: "IM Used",
    300: "Multiple Choices", 301: "Moved Permanently", 302: "Found", 303: "See Other", 304: "Not Modified",
    305: "Use Proxy", 307: "Temporary Redirect", 308: "Permanent Redirect",
    400: "Bad Request", 401: "Unauthorized", 402: "Payment Required", 403: "Forbidden", 404: "Not Found",
    405: "Method Not Allowed", 406: "Not Acceptable", 407: "Proxy Authentication Required", 408: "Request Timeout",
    409: "Conflict", 410: "Gone", 411: "Length Required", 412: "Precondition Failed", 413: "Content Too Large",
    414: "URI Too Long", 415: "Unsupported Media Type", 416: "Range Not Satisfiable", 417: "Expectation Failed",
    418: "I’m a Teapot", 421: "Misdirected Request", 422: "Unprocessable Content", 423: "Locked",
    424: "Failed Dependency", 425: "Too Early", 426: "Upgrade Required", 428: "Precondition Required",
    429: "Too Many Requests", 431: "Request Header Fields Too Large", 451: "Unavailable For Legal Reasons",
    499: "Client Closed Request",
    500: "Internal Server Error", 501: "Not Implemented", 502: "Bad Gateway", 503: "Service Unavailable",
    504: "Gateway Timeout", 505: "HTTP Version Not Supported", 506: "Variant Also Negotiates",
    507: "Insufficient Storage", 508: "Loop Detected", 510: "Not Extended", 511: "Network Authentication Required",
  };
  const STATUS_CLASS = { "1xx": "informational", "2xx": "success", "3xx": "redirection", "4xx": "client error", "5xx": "server error" };
  // "403 Forbidden", "4xx client error"; anything else as it is.
  const statusName = (k) => {
    const s = String(k);
    return STATUS[s] ? s + " " + STATUS[s] : STATUS_CLASS[s] ? s + " " + STATUS_CLASS[s] : s;
  };

  const stamp = (t) => new Date(t).toLocaleString(LOC, { dateStyle: "medium", timeStyle: "medium", hourCycle: "h23" });

  // A moment ahead, short: "Mon 23 Nov, 14:00", and how far off.
  const whenShort = (t) => new Date(t).toLocaleString(LOC, { weekday: "short", day: "numeric", month: "short", hour: "2-digit", minute: "2-digit", hourCycle: "h23" }) + " (" + relative(t) + ")";

  // A moment in the past; one a clock a little ahead makes future is now.
  const since = (t) => Date.now() - new Date(t).getTime() < 60000 ? tr("just now") : relative(t);

  function relative(t) {
    const s = Math.round((new Date(t).getTime() - Date.now()) / 1000);
    const a = Math.abs(s);
    const v = a < 90 ? a + "s" : a < 5400 ? Math.round(a / 60) + "m" : a < 172800 ? Math.round(a / 3600) + "h" : Math.round(a / 86400) + "d";
    return s >= 0 ? tr("in {time}", { time: v }) : tr("{time} ago", { time: v });
  }

  // Go duration ("1m0s", "6m0s", "1h30m0s") to minutes.
  function minutes(d) {
    const h = /(\d+)h/.exec(d || ""), m = /(\d+)m/.exec(d || "");
    return (h ? +h[1] * 60 : 0) + (m ? +m[1] : 0) || 1;
  }

  const uri = (r) => (r.path || "/") + (r.query ? "?" + r.query : "");

  // What a rule does: an action, or the points it adds or takes away.
  const effect = (m) => (m.action === "score" ? (m.score < 0 ? "" : "+") + m.score : shown("does", m.action)) + (m.rate ? ", " + tr("over {window}", { window: m.rate.replace("m0s", "m").replace("h0m", "h") }) : "");

  // ---- countries -------------------------------------------------------------

  let regions = null;
  try { regions = new Intl.DisplayNames([I18N.lang], { type: "region" }); } catch { /* old browser */ }
  function countryName(code) {
    if (code === "T1") return "Tor";
    try { return (regions && regions.of(code)) || code; } catch { return code; }
  }

  // A flag image for an ISO code; codes without a flag file (T1, new codes)
  // remove the image instead of showing a broken one.
  function flag(code) {
    if (!/^[A-Z]{2}$/.test(code || "")) return null;
    const img = el("img", { class: "flag", src: "flags/" + code + ".svg", width: "18", height: "12", alt: "", loading: "lazy", decoding: "async" });
    img.addEventListener("error", () => img.remove());
    return img;
  }

  function country(code, withName) {
    if (!code) return null;
    return el("span", { class: "country", title: countryName(code) }, flag(code), withName ? countryName(code) + " " : null,
      el("span", { class: withName ? "meta" : "" }, code));
  }

  // ---- what a JA4 says ------------------------------------------------------

  // ja4Parts takes a JA4 apart (t13d1516h2_8daaf6152771_e5627efa2ab1, as
  // internal/fingerprint/ja4.go writes it); null for anything else, such as
  // a proxy's own format in ja4_header.
  function ja4Parts(ja4) {
    const m = /^([tqd])(13|12|11|10|s3|s2|d1|d2|d3|00)([di])(\d\d)(\d\d)([0-9A-Za-z]{2})_([0-9a-f]{12})_([0-9a-f]{12})$/.exec(ja4 || "");
    if (!m) return null;
    const [, proto, version, sni, ciphers, exts, alpn, b, c] = m;
    return { a: m[1] + m[2] + m[3] + m[4] + m[5] + m[6], proto, version, sni, ciphers: +ciphers, exts: +exts, alpn, b, c };
  }
  const JA4_PROTO = { t: "TCP", q: tr("QUIC (HTTP/3)"), d: "DTLS" };
  const JA4_VERSION = { 13: "TLS 1.3", 12: "TLS 1.2", 11: "TLS 1.1", 10: "TLS 1.0", s3: "SSL 3.0", s2: "SSL 2.0", d1: "DTLS 1.0", d2: "DTLS 1.2", d3: "DTLS 1.3" };
  const JA4_ALPN = { h2: "HTTP/2", h1: "HTTP/1.1", h3: "HTTP/3" };

  // ja4Help is a ? that opens what a JA4 says: ja4 taken apart when there is
  // one, and with the request's client (c) whether it fits the browser the
  // User-Agent names. Without ja4, what a JA4 is.
  // small: the one in a list's row, a size that keeps the row as it is.
  function ja4Help(ja4, c, small) {
    return el("button", { type: "button", class: "btn btn--icon btn--help" + (small ? " btn--help-row" : ""), "aria-label": ja4 ? tr("What this JA4 says") : tr("What a JA4 is"),
      title: ja4 ? tr("What this JA4 says") : tr("What a JA4 is"), onclick: () => showJA4(ja4, c) },
    svg("svg", { class: "icon", viewBox: "0 0 16 16", width: "16", height: "16", "aria-hidden": "true", focusable: "false" },
      svg("path", { d: "M8 1.5a6.5 6.5 0 1 0 0 13 6.5 6.5 0 0 0 0-13zM8 3a5 5 0 1 1 0 10A5 5 0 0 1 8 3zm-.75 7v1.5h1.5V10zM8 4.5c-1.24 0-2.25.9-2.25 2.13h1.5c0-.36.32-.63.75-.63s.75.27.75.63c0 .3-.13.44-.5.67-.53.33-1 .74-1 1.7v.25h1.5V9c0-.3.13-.44.5-.67.53-.33 1-.74 1-1.7C10.25 5.4 9.24 4.5 8 4.5z" })));
  }

  function showJA4(ja4, c) {
    const dialog = $("ja4-dialog"), p = ja4Parts(ja4);
    $("ja4-title").textContent = tr("JA4: how a client says hello"); // the dialog also explains cipher suites
    const fact = (k, v) => [el("dt", {}, k), el("dd", {}, v)];
    const code = p
      ? el("p", { class: "explain__code" }, el("code", { translate: "no" }, el("span", { class: "ja4-a" }, p.a), "_", el("span", { class: "ja4-b" }, p.b), "_", el("span", { class: "ja4-c" }, p.c)))
      : ja4 ? el("p", { class: "explain__code" }, el("code", { translate: "no" }, clean(ja4))) : null;
    const parts = p ? el("dl", { class: "explain__facts" },
      fact(tr("transport"), JA4_PROTO[p.proto]),
      fact(tr("TLS version"), JA4_VERSION[p.version] || tr("not known")),
      fact(tr("server name (SNI)"), p.sni === "d" ? tr("sent: it asked for a site by name") : tr("not sent: it connected to an address")),
      fact(tr("cipher suites offered"), String(p.ciphers)),
      fact(tr("extensions"), String(p.exts)),
      fact(tr("first protocol (ALPN)"), p.alpn === "00" ? tr("none offered") : JA4_ALPN[p.alpn] || clean(p.alpn)),
      fact(el("span", { class: "ja4-b" }, p.b), tr("the cipher suites it offered, sorted and hashed: one list, one code")),
      fact(el("span", { class: "ja4-c" }, p.c), tr("its extensions and signature algorithms, hashed the same way"))) : null;
    // In this request: a handshake that is not the browser the User-Agent names.
    const fits = c && c.ua_tls_mismatch
      ? el("p", { class: "explain__flag" }, tr("In this request it does not fit: the User-Agent names {family}, but that browser does not say hello like this, so a script is likely posing as one.", { family: clean(c.ua_family || tr("a browser")) }))
      : null;
    // One JA4: only what this one says, and the way to its decisions. What
    // a JA4 is, the ? of a list says, and the docs at length.
    const docs = docsLink("client-signals/", "the-tls-hello", tr("What a JA4 is, in the docs"));
    if (ja4) {
      $("ja4-title").textContent = tr("This JA4");
      $("ja4-body").replaceChildren(...[code, fits,
        p ? ja4Reading(p) : el("p", {}, tr("tempeh cannot take this one apart: a proxy sent it in a form of its own.")), parts,
        el("p", { class: "explain__acts" }, el("button", { type: "button", class: "btn", onclick: () => { dialog.close(); filterBy("q", ja4); } }, tr("Show the decisions with it")), docs),
      ].filter(Boolean));
    } else {
      $("ja4-body").replaceChildren(...[
        el("p", {}, tr("Before a browser or a script talks HTTPS, it says hello: which TLS versions, ciphers and extensions it can use. How it says that depends on its TLS library and settings, not on what it claims to be. JA4 writes that hello down as a short code, so every Chrome of one version writes the same and curl writes another.")),
        el("p", {}, tr("The same JA4 means the same TLS software and settings, not the same person: thousands of visitors share a browser's. So it tells a script from a browser, and a client from the one it claims to be, but it names no one. A ban of a JA4 bans everyone who shares it.")),
        el("p", { class: "meta" }, tr("Behind a CDN or another proxy that ends TLS, the handshake is the proxy's: tempeh takes the client's JA4 then only from the proxy's header (ja4_header).")),
        docs ? el("p", { class: "explain__acts" }, docs) : null,
      ].filter(Boolean));
    }
    dialog.showModal();
  }

  // A link to a page of the documentation, where the dashboard knows it
  // (dashboard.docs, or the site tempeh serves); null where it does not.
  // page as MkDocs writes it ("client-signals/"), anchor without the #.
  function docsLink(page, anchor, label) {
    const base = String(allowed.docs || "");
    if (base !== "docs/" && !/^https?:\/\//.test(base)) return null;
    const url = new URL(base.replace(/\/?$/, "/") + page + (anchor ? "#" + anchor : ""), location.href).href;
    return outLink(url, label);
  }

  // What the parts of one JA4 suggest about the software behind it, as
  // likely, never as a name: a tool can copy a browser's hello.
  function ja4Reading(p) {
    const says = [];
    if (["10", "11", "s3", "s2"].includes(p.version)) says.push(tr("An old TLS version: old software, or a tool that still offers it."));
    if (p.sni === "i") says.push(tr("It connected to an address, not a name: browsers seldom do, scanners and scripts often."));
    if (p.alpn === "00") says.push(tr("It offered no protocol for after the handshake (ALPN), which every browser offers; libraries and tools often leave it out."));
    if (p.proto === "q") says.push(tr("QUIC: HTTP/3, as current browsers speak it."));
    if (!says.length && p.version === "13" && p.sni === "d" && (p.alpn === "h2" || p.alpn === "h3") && p.ciphers >= 10 && p.exts >= 12)
      says.push(tr("TLS 1.3, a name, HTTP/2 or 3 and many ciphers and extensions: how current browsers say hello, and the tools that copy them."));
    if (!says.length) says.push(tr("Nothing in its parts stands out: whose it is shows in who sends it."));
    return el("p", { class: "explain__reading" }, says.join(" "));
  }

  async function fetchJSON(path) {
    const r = await fetch(path, { headers: { Accept: "application/json" }, cache: "no-store" });
    signedOut(r);
    let body = null;
    try { body = await r.json(); } catch { /* not JSON */ }
    if (!r.ok) throw new Error((body && body.error) || r.status + " " + r.statusText);
    return { body, headers: r.headers };
  }
  const api = async (path) => (await fetchJSON(path)).body;

  // ---- what a TLS hello offered ----------------------------------------------

  // The names of cipher suites, extensions and signature algorithms by hex
  // code (internal/fingerprint), read once; until they are here, the hex.
  const tlsNames = { ciphers: {}, extensions: {}, sig_algs: {}, weak: new Set() };
  api("api/tls/names").then((n) => Object.assign(tlsNames, n, { weak: new Set(n.weak || []) })).catch(() => {});

  // A JA4's raw form (ja4_r) taken apart, null for anything else: what it
  // says comes from a client, so only 4-digit hex is taken.
  function rawJA4(s) {
    const parts = String(s || "").split("_");
    if (parts.length < 3 || parts.length > 4 || !/^[tqd][0-9a-z]{9}$/.test(parts[0])) return null;
    const list = (p) => (p ? p.split(",") : []);
    const [ciphers, extensions, sigs] = [list(parts[1]), list(parts[2]), list(parts[3])];
    return [...ciphers, ...extensions, ...sigs].every((v) => /^[0-9a-f]{4}$/.test(v)) ? { ciphers, extensions, sigs } : null;
  }

  // The weak cipher suites a raw hello offers.
  const weakOf = (raw) => (raw ? raw.ciphers.filter((c) => tlsNames.weak.has(c)) : []);

  // A version as the stats count it, a JA4's first three characters
  // (t13, q13): TLS 1.3, QUIC with TLS 1.3.
  const tlsVersionLabel = (k) => (k === "other" ? tr("other") : (k[0] === "q" ? "QUIC, " : "") + (JA4_VERSION[k.slice(1)] || clean(k)));

  // A cipher suite's hex code by its name, "" if not known.
  const cipherHex = (name) => Object.keys(tlsNames.ciphers).find((h) => tlsNames.ciphers[h] === name) || "";

  // What an IANA cipher suite name says, read part by part: how the key is
  // agreed, how the server proves itself, what encrypts and what checks.
  // null for a name it does not read.
  function cipherParts(name) {
    if (name === "TLS_EMPTY_RENEGOTIATION_INFO_SCSV") return { signal: tr("A signal, not a cipher suite: the client can renegotiate safely (RFC 5746). Older clients send it in place of the extension.") };
    if (name === "TLS_FALLBACK_SCSV") return { signal: tr("A signal, not a cipher suite: the client is retrying with a lower TLS version after a failed try, and the server should refuse if it could have done better (RFC 7507).") };
    let m = /^TLS_(AES_128_GCM|AES_256_GCM|CHACHA20_POLY1305|AES_128_CCM_8|AES_128_CCM)_(SHA256|SHA384)$/.exec(name);
    if (m) return { tls13: true, cipher: m[1], hash: m[2] };
    m = /^TLS_(.+)_WITH_(.+)_(MD5|SHA|SHA256|SHA384)$/.exec(name) || /^TLS_(.+)_WITH_(.+_CCM(?:_8)?)$/.exec(name);
    if (!m) return null;
    const kxs = m[1].replace(/_EXPORT$/, "");
    const [kx, auth] = kxs.includes("_") ? [kxs.split("_")[0], kxs.split("_").slice(1).join("_")] : [kxs, kxs === "PSK" ? "PSK" : "RSA"];
    return { kx, auth, cipher: m[2], hash: m[3] || "" };
  }

  // Why a weak cipher suite is weak, in a sentence.
  function cipherWeakWhy(name) {
    if (/_NULL_/.test(name)) return tr("It encrypts nothing: anyone on the way reads the connection.");
    if (/_anon_/.test(name)) return tr("The server does not prove who it is: anyone in the middle can pose as it.");
    if (/_EXPORT_|_DES40_/.test(name)) return tr("Export grade from the 1990s: keys of 40 bits, broken in minutes (FREAK, Logjam).");
    if (/_RC4_/.test(name)) return tr("RC4 leaks what it encrypts; browsers dropped it in 2016 (RFC 7465).");
    if (/_3DES_/.test(name)) return tr("3DES has 64-bit blocks: a long connection gives its content away (Sweet32).");
    if (/_DES_|_RC2_/.test(name)) return tr("DES and RC2 are broken: their keys are found by trying them all.");
    if (/_IDEA_/.test(name)) return tr("IDEA has 64-bit blocks and was dropped from TLS 1.2.");
    return "";
  }

  // A ? that opens what a cipher suite says: one by its name or hex code,
  // or without one, what a cipher suite is.
  function cipherHelp(name, small) {
    const label = name ? tr("What this cipher suite says") : tr("What a cipher suite is");
    return el("button", { type: "button", class: "btn btn--icon btn--help" + (small ? " btn--help-row" : ""), "aria-label": label, title: label, onclick: () => showCipher(name) },
      svg("svg", { class: "icon", viewBox: "0 0 16 16", width: "16", height: "16", "aria-hidden": "true", focusable: "false" },
        svg("path", { d: "M8 1.5a6.5 6.5 0 1 0 0 13 6.5 6.5 0 0 0 0-13zM8 3a5 5 0 1 1 0 10A5 5 0 0 1 8 3zm-.75 7v1.5h1.5V10zM8 4.5c-1.24 0-2.25.9-2.25 2.13h1.5c0-.36.32-.63.75-.63s.75.27.75.63c0 .3-.13.44-.5.67-.53.33-1 .74-1 1.7v.25h1.5V9c0-.3.13-.44.5-.67.53-.33 1-.74 1-1.7C10.25 5.4 9.24 4.5 8 4.5z" })));
  }

  // The explain dialog for a cipher suite (the JA4's dialog, with its own
  // title): its name and code, its parts, why it is weak, and what offering
  // it says of a client.
  function showCipher(name) {
    const dialog = $("ja4-dialog");
    const hex = name ? (/^[0-9a-f]{4}$/.test(name) ? name : cipherHex(name)) : "";
    const full = hex ? tlsNames.ciphers[hex] || "" : name || "";
    const p = full ? cipherParts(full) : null;
    const fact = (k, v) => [el("dt", {}, k), el("dd", {}, v)];
    const KX = { ECDHE: tr("elliptic-curve Diffie-Hellman, a new key each connection"), DHE: tr("Diffie-Hellman, a new key each connection"),
      RSA: tr("the client encrypts the key to the server's RSA key"), ECDH: tr("elliptic-curve Diffie-Hellman with the server's fixed key"),
      DH: tr("Diffie-Hellman with a fixed key"), PSK: tr("a key both sides know beforehand") };
    // The anonymous ones agree a new key each time too: their weakness is
    // that nothing proves the server, which the warning says.
    const kx = p && p.auth === "anon" ? p.kx + "E" : p && p.kx;
    const fs = p && !p.signal && (p.tls13 || kx === "ECDHE" || kx === "DHE");
    const cipherWords = (c) => c.replace(/_/g, " ") + (/GCM|POLY1305|CCM/.test(c) ? " " + tr("(authenticated encryption)") : /_CBC/.test(c) ? " " + tr("(CBC, checked by an HMAC)") : "");
    const why = full ? cipherWeakWhy(full) : "";
    // One cipher suite: only what this one says, and the way to its
    // decisions; what a cipher suite is, the ? of the list says, and the docs.
    const docs = docsLink("client-signals/", "cipher-suites", tr("What a cipher suite is, in the docs"));
    if (!name) {
      $("ja4-title").textContent = tr("Cipher suites: what secures a connection");
      $("ja4-body").replaceChildren(...[
        el("p", {}, tr("A cipher suite is one way to secure a connection: how both sides agree on a key, how the server proves who it is, what encrypts and what checks. The client lists every one it can, best first, and the server picks one.")),
        el("p", {}, tr("What a client offers says what it is: a current browser offers about fifteen, all modern. Old ones like RC4 or 3DES in the list are old software, or a tool that offers everything to see what the server takes.")),
        docs ? el("p", { class: "explain__acts" }, docs) : null,
      ].filter(Boolean));
      dialog.showModal();
      return;
    }
    $("ja4-title").textContent = tr("This cipher suite");
    $("ja4-body").replaceChildren(...[
      full ? el("p", { class: "explain__code" }, el("code", { translate: "no" }, clean(full)), hex ? el("span", { class: "meta" }, " 0x" + hex) : null) : hex ? el("p", { class: "explain__code" }, el("code", {}, "0x" + hex)) : null,
      why ? el("p", { class: "explain__flag" }, why) : null,
      p && p.signal ? el("p", { class: "explain__reading" }, p.signal) : null,
      p && !p.signal ? el("dl", { class: "explain__facts" },
        p.tls13 ? fact(tr("for"), tr("TLS 1.3 only: the key is agreed and the server proven apart from it (key_share, signature algorithms)")) : [
          fact(tr("key exchange"), KX[kx] || clean(p.kx)),
          fact(tr("server proves itself with"), p.auth === "anon" ? tr("nothing") : p.auth === "PSK" ? tr("the shared key") : clean(p.auth) + " " + tr("certificate")),
        ],
        fact(tr("encryption"), clean(cipherWords(p.cipher))),
        p.hash ? fact(tr("hash"), p.hash === "SHA" ? "SHA-1" : clean(p.hash.replace("SHA", "SHA-"))) : null,
        fact(tr("forward secrecy"), fs ? tr("yes: a key stolen later opens no recorded connection") : tr("no: whoever gets the server's key later opens recorded connections"))) : null,
      !full && hex ? el("p", {}, tr("tempeh does not know this code: a new or private cipher suite, or a value a scanner made up.")) : null,
      el("p", { class: "explain__acts" }, hex ? el("button", { type: "button", class: "btn", onclick: () => { dialog.close(); filterQuery("cipher:" + hex); } }, tr("Show the decisions that offered it")) : null, docs),
    ].filter(Boolean));
    dialog.showModal();
  }

  // What tempeh knew of a request's TLS, as facts for a trace or a request
  // opened in the tester: the hello, the JA4 in its parts (each a search
  // for the decisions that share it, with link), and with the raw form
  // each cipher suite by name, the weak marked, the rest folded away.
  function tlsFacts(t, c, link) {
    if (!t || !t.present) return [];
    const go = (q, title, text) => link ? el("button", { type: "button", class: "link", title, onclick: () => filterQuery(q) }, text) : text;
    const kex = t.group ? clean(t.group) + (t.pq ? " (" + tr("post-quantum") + ")" : t.pq_offered ? " (" + tr("classical, though post-quantum was offered") + ")" : " (" + tr("classical") + ")") : null;
    const said = [t.version ? JA4_VERSION[t.version] || clean(t.version) : null, kex, t.alpn ? "alpn " + clean(t.alpn) : tr("no alpn"), t.sni ? clean("sni " + t.sni) : tr("no sni"),
      t.cipher_count ? tr("{n} ciphers", { n: fmt(t.cipher_count) }) : null, t.source === "header" ? null : t.grease ? "GREASE" : tr("no GREASE"),
      t.rtt_ms ? tr("round trip {ms} ms", { ms: clean(t.rtt_ms) }) : null, t.source === "header" ? tr("from the proxy's header") : null].filter(Boolean);
    const facts = [["tls", said.join(", ")]];
    const p = ja4Parts(t.ja4);
    if (t.ja4) {
      facts.push(["ja4", el("span", { class: "ja4-ref" }, p
        ? el("code", { translate: "no", class: "ja4-split" }, go("ja4:" + quoteQ(t.ja4), tr("Show the decisions with this handshake"), p.a), "_",
          el("span", { class: "ja4-b" }, go("ja4:*_" + p.b + "_*", tr("Show the decisions with the same cipher suites"), p.b)), "_",
          el("span", { class: "ja4-c" }, go("ja4:*_" + p.c, tr("Show the decisions with the same extensions"), p.c)))
        : go("ja4:" + quoteQ(t.ja4), tr("Show the decisions with this handshake"), clean(t.ja4)), ja4Help(t.ja4, c))]);
    }
    const raw = rawJA4(t.ja4_r);
    if (raw) {
      const name = (m, v) => tlsNames[m][v] || "0x" + v;
      // Each one opens what it says; the weak stay in view, the whole list
      // folds away (a browser's is about fifteen, a scanner's a hundred).
      const item = (v) => el("span", { class: "tls-item" + (tlsNames.weak.has(v) ? " tls-item--weak" : "") },
        el("button", { type: "button", class: "link", title: tr("What this cipher suite says"), onclick: () => showCipher(v) }, el("code", { translate: "no" }, clean(name("ciphers", v)))),
        tlsNames.weak.has(v) ? el("span", { class: "badge badge--weak" }, tr("weak")) : null);
      const weak = weakOf(raw);
      facts.push([tr("ciphers"), el("div", { class: "tls-ciphers" },
        weak.length ? el("span", { class: "tls-list" }, weak.map(item)) : null,
        el("details", { class: "tls-more" }, el("summary", { class: "link" },
          weak.length ? tr("all {n} offered, {w} of them weak", { n: raw.ciphers.length, w: weak.length }) : tr("{n} offered, none weak", { n: raw.ciphers.length })),
        el("span", { class: "tls-list" }, raw.ciphers.map(item))))]);
      facts.push([tr("hello"), el("details", { class: "tls-more" }, el("summary", { class: "link" }, tr("{n} extensions besides SNI and ALPN, {s} signature algorithms", { n: raw.extensions.length, s: raw.sigs.length })),
        el("p", {}, el("span", { class: "meta" }, tr("extensions") + ": "), el("code", { translate: "no" }, clean(raw.extensions.map((v) => name("extensions", v)).join(", ")))),
        raw.sigs.length ? el("p", {}, el("span", { class: "meta" }, tr("signature algorithms") + ": "), el("code", { translate: "no" }, clean(raw.sigs.map((v) => name("sig_algs", v)).join(", ")))) : null)]);
    }
    return facts;
  }

  // A sign-in that ran out (dashboard.auth: oidc) answers 401: back to the
  // sign-in, which brings the page back here.
  function signedOut(r) {
    if (r.status === 401) location.assign("auth/login");
  }

  // ---- URL state -------------------------------------------------------------

  function filterParams(p) {
    for (const k of FILTERS) if (state[k]) p.set(k, state[k]);
  }

  // The zone goes along only with a time to read in it: a zone the server
  // does not know refuses the search, which needs it then only.
  const needsTz = () => !!TZ && (!!state.time || /(^|[\s(+!-])(timestamp|time):/i.test(state.q));

  // The filters as the API reads them: with the zone their dates are in.
  function apiFilterParams(p) {
    filterParams(p);
    if (needsTz()) p.set("tz", TZ);
  }

  function syncURL() {
    const p = new URLSearchParams();
    if (state.page !== "overview") p.set("page", state.page);
    if (state.page === "settings" && state.sec !== "hosts") p.set("sec", state.sec);
    if (state.page === "settings" && state.sec === "integrations" && state.int) p.set("int", state.int);
    if (state.page === "statistics" && state.stab !== "requests") p.set("tab", state.stab);
    if (state.window !== "1h") p.set("window", state.window);
    if (state.host) p.set("host", state.host);
    if (state.off.size) p.set("off", [...state.off].join(","));
    if (state.page === "decisions") { // the list's own: kept for when it is back, not written on the other pages
      if (state.action !== "block") p.set("action", state.action);
      filterParams(p);
      if (state.before) p.set("before", state.before);
      if (state.event) p.set("event", state.event);
    }
    if (state.page === "audit") auditParams(p);
    if (state.page === "backups" && backing.open) p.set("snap", backing.open);
    const s = p.toString();
    history.replaceState(null, "", s ? "?" + s : location.pathname);
  }

  // ---- region states ---------------------------------------------------------

  function skeleton(node, rows, kind) {
    node.replaceChildren(el("div", { class: "skeleton" + (kind ? " skeleton--" + kind : ""), "aria-hidden": "true" },
      Array.from({ length: rows }, () => el("span"))));
    node.setAttribute("aria-busy", "true");
  }

  // Makes node's children look like kids, changing only what differs, so an
  // update leaves hover, focus, selected text and scroll positions alone.
  // Children with a key are matched by it, the others by position.
  function morph(node, kids) {
    if (node.dataset.first) settled(node);
    const keyed = new Map();
    for (const c of node.children) if (c.dataset.key) keyed.set(c.dataset.key, c);
    let cur = node.firstChild;
    for (const kid of kids) {
      const old = kid.dataset && kid.dataset.key ? keyed.get(kid.dataset.key) : cur;
      if (old && old.nodeName === kid.nodeName && (old.dataset && old.dataset.key) === (kid.dataset && kid.dataset.key)) {
        if (old === cur) cur = cur.nextSibling;
        else node.insertBefore(old, cur);
        update(old, kid);
      } else {
        node.insertBefore(kid, cur);
      }
    }
    while (cur) {
      const next = cur.nextSibling;
      cur.remove();
      cur = next;
    }
  }

  function update(old, kid) {
    if (old.nodeType !== Node.ELEMENT_NODE) {
      if (old.nodeValue !== kid.nodeValue) old.nodeValue = kid.nodeValue;
      return;
    }
    // A details is as the viewer left it, open or closed: a refresh draws
    // it anew and would say only how it starts. Its first drawing does.
    const keep = (name) => name === "style" || (name === "open" && old.nodeName === "DETAILS");
    for (const a of [...old.attributes]) if (!keep(a.name) && !kid.hasAttribute(a.name)) old.removeAttribute(a.name);
    for (const a of kid.attributes) if (!keep(a.name) && old.getAttribute(a.name) !== a.value) old.setAttribute(a.name, a.value);
    old.onclick = kid.onclick;
    old.onchange = kid.onchange;
    old.onpointermove = kid.onpointermove;
    old.onpointerleave = kid.onpointerleave;
    if (old.style.cssText !== kid.style.cssText) old.style.cssText = kid.style.cssText;
    morph(old, [...kid.childNodes]);
    if (old.nodeName === "SELECT") old.value = kid.value;
  }

  const calm = matchMedia("(prefers-reduced-motion: reduce)");
  const still = () => calm.matches || document.hidden;
  const ease = (t) => 1 - Math.pow(1 - t, 3);

  // Runs render, then lets the rows that moved glide to their new place.
  function glide(node, render) {
    const was = new Map([...node.querySelectorAll("tr[data-key]")].map((r) => [r.dataset.key, r.getBoundingClientRect().top]));
    render();
    if (still()) return;
    for (const r of node.querySelectorAll("tr[data-key]")) {
      const moved = was.get(r.dataset.key) - r.getBoundingClientRect().top;
      if (moved) r.animate({ transform: ["translateY(" + moved + "px)", "none"] }, { duration: TWEEN_MS, easing: "cubic-bezier(0.16, 1, 0.3, 1)" });
    }
  }

  // A region about to change: what it shows stays, dimmed, until the new data
  // replaces it; one with nothing to show yet gets a skeleton.
  function pending(node, rows, kind) {
    delete node.dataset.shown;
    delete node.dataset.first;
    if (node.firstElementChild) node.setAttribute("aria-busy", "true");
    else skeleton(node, rows, kind);
  }

  // The first load: every region of the page on screen that has nothing yet
  // shows a skeleton, so a section is never a bare heading while data comes.
  // Its own render replaces it; firstSettled clears the ones nothing filled.
  function firstSkeletons() {
    for (const r of document.querySelectorAll(".region")) {
      if (r.firstChild || r.dataset.shown || r.offsetParent === null) continue;
      skeleton(r, 2);
      r.dataset.first = "1";
    }
  }

  function settled(node) {
    delete node.dataset.first;
    node.removeAttribute("aria-busy");
    if (node.childElementCount === 1 && node.firstElementChild.classList.contains("skeleton")) node.replaceChildren();
  }

  function firstSettled() {
    for (const r of document.querySelectorAll(".region[data-first]")) settled(r);
  }

  function failed(node, what, err) {
    full(node, el("div", { class: "state state--error" },
      el("p", { class: "state__title" }, trn("Could not load {what}: {error}", { what: el("code", {}, what), error: clean(err.message) })),
      el("p", { class: "meta" }, state.live ? tr("Trying again with the next refresh.") : tr("Resume live updates to try again."))));
    delete node.dataset.shown;
  }

  // A refresh that fails leaves what is on screen and says so in the bar.
  // Only a region with nothing to show takes the error in its place.
  function stale(node, what, err) {
    state.stale = what + ": " + err.message;
    if (node.dataset.shown) node.removeAttribute("aria-busy");
    else failed(node, what, err);
  }

  function empty(node, title, hint, action) {
    full(node, el("div", { class: "state state--empty" },
      el("p", { class: "state__title" }, title), hint ? el("p", { class: "meta" }, hint) : null, action || null));
  }

  function full(node, ...content) {
    node.removeAttribute("aria-busy");
    node.dataset.shown = "1";
    morph(node, content.flat(Infinity).filter(Boolean));
  }

  // A pager: where the page sits and buttons to the newer and older pages;
  // size, the rows-a-page select (sizePick), beside where it sits.
  function pager(label, from, to, total, newer, older, size) {
    // The next page starts at its top: the list's heading comes back into
    // view if it was above it, and the button pressed keeps the focus.
    const turn = (go, which) => go && (async (ev) => {
      const block = ev.currentTarget.closest("section");
      await go();
      if (!block) return;
      const head = block.querySelector("h2");
      if (head && head.getBoundingClientRect().top < 0) head.scrollIntoView({ block: "start" });
      const buttons = [...block.querySelectorAll(".pager button")].filter((b) => !b.disabled);
      const again = buttons.find((b) => b.dataset.turn === which) || buttons[0];
      if (again) again.focus({ preventScroll: true });
    });
    return el("nav", { class: "pager", "aria-label": label },
      el("div", { class: "pager__where" },
        el("p", { class: "meta num" }, total ? tr("{from} to {to} of {total}", { from: fmt(from), to: fmt(to), total: fmt(total) }) : ""), size || null),
      el("div", { class: "pager__buttons" },
        el("button", { type: "button", class: "btn", "data-turn": "newer", disabled: !newer, onclick: turn(newer, "newer") }, tr("newer")),
        el("button", { type: "button", class: "btn", "data-turn": "older", disabled: !older, onclick: turn(older, "older") }, tr("older"))));
  }

  // ---- tables ----------------------------------------------------------------

  // How many rows a page shows and what a table is sorted by, picked per
  // table and kept in this browser; the page each table is on, for this visit.
  const SIZES = [10, 25, 50, 100];
  const TABLES_KEY = "tempeh-tables";
  const tablePrefs = (() => {
    try {
      const v = JSON.parse(localStorage.getItem(TABLES_KEY) || "{}");
      return v && typeof v === "object" && !Array.isArray(v) ? v : {};
    } catch { return {}; }
  })();
  const tablePages = Object.create(null);
  function tablePref(name, size) {
    const p = (Object.hasOwn(tablePrefs, name) && tablePrefs[name]) || {};
    return { size: SIZES.includes(p.size) ? p.size : size, sort: typeof p.sort === "string" ? p.sort : "", dir: p.dir === -1 ? -1 : 1 };
  }
  function setTablePref(name, p) {
    tablePrefs[name] = p;
    try { localStorage.setItem(TABLES_KEY, JSON.stringify(tablePrefs)); } catch { /* private window: for this visit */ }
  }
  const pageSize = (name, size) => tablePref(name, size).size;

  // The rows-a-page select; change runs once the choice is kept, and the
  // select keeps the focus through the table drawn again.
  function sizePick(name, size, change) {
    const now = pageSize(name, size);
    return el("label", { class: "pager__size" }, el("span", { class: "visually-hidden" }, tr("Rows a page")),
      el("select", { class: "select select--row", "data-size": name, onchange: (ev) => {
        setTablePref(name, { ...tablePref(name, size), size: +ev.target.value });
        change();
        const pick = document.querySelector('[data-size="' + CSS.escape(name) + '"]');
        if (pick && document.activeElement !== pick) pick.focus({ preventScroll: true });
      } }, SIZES.map((n) => el("option", { value: String(n), selected: n === now }, tr("{n} a page", { n })))));
  }

  // Values compare as numbers, or as text the way people read it (2 before
  // 10, no case); an empty value goes last whichever way.
  const blank = (v) => v == null || v === "" || Number.isNaN(v);
  const collator = new Intl.Collator(LOC, { numeric: true, sensitivity: "base" });
  const compareValues = (a, b) => typeof a === "number" && typeof b === "number" ? a - b : collator.compare(String(a), String(b));
  const sortMark = (dir) => svg("svg", { class: "sort-mark", viewBox: "0 0 10 10", width: "10", height: "10", "aria-hidden": "true", focusable: "false" },
    svg("path", { d: dir > 0 ? "M5 2l3.5 5h-7z" : dir < 0 ? "M5 8 1.5 3h7z" : "M5 1l3 3.5H2zM5 9 2 5.5h6z" }));
  // The head of a column of actions: no words on the screen, its name to screen readers.
  const actionsCol = () => ({ key: "", label: el("span", { class: "visually-hidden" }, tr("Actions")) });

  // A table of rows held here. cols (null ones left out): key, label, cls
  // and title for the head; sort, a row's value to sort by; first, the way a
  // first click sorts (1 up, -1 the largest first, the default of a num
  // column). row(r) builds a row. A click on a head sorts by it, a second
  // the other way, a third back to the order the rows came in; a page is a
  // slice of that, and from more rows than the smallest page, a pager with
  // the page size sits under it. o: size (the default rows a page), cls (the
  // table's), label (the pager's).
  function grid(name, rows, cols, row, o = {}) {
    const all = cols.filter(Boolean), size = o.size || 25, pref = tablePref(name, size);
    const by = all.find((c) => c.sort && c.key === pref.sort);
    let list = rows;
    if (by) {
      const vals = rows.map((r, i) => ({ v: by.sort(r), i, r }));
      vals.sort((x, y) => (blank(x.v) - blank(y.v)) || (blank(x.v) ? 0 : pref.dir * compareValues(x.v, y.v)) || x.i - y.i);
      list = vals.map((x) => x.r);
    }
    const pages = Math.max(1, Math.ceil(list.length / pref.size));
    const page = Math.min(tablePages[name] || 0, pages - 1);
    tablePages[name] = page;
    const start = page * pref.size, shown = list.slice(start, start + pref.size);
    // Drawn again in place: the focus stays on the head, button or select that was used.
    const again = () => {
      const live = document.querySelector('[data-grid="' + CSS.escape(name) + '"]');
      if (live) update(live, grid(name, rows, cols, row, o));
    };
    const first = (c) => c.first || (/\bnum\b/.test(c.cls || "") ? -1 : 1);
    const sortBy = (c) => {
      const p = tablePref(name, size);
      if (p.sort !== c.key) Object.assign(p, { sort: c.key, dir: first(c) });
      else if (p.dir === first(c)) p.dir = -p.dir;
      else Object.assign(p, { sort: "", dir: 1 });
      setTablePref(name, p);
      tablePages[name] = 0;
      again();
    };
    // A label that is an element is copied: the table drawn again must not take it from the one on the screen.
    const copy = (x) => Array.isArray(x) ? x.map(copy) : x instanceof Node ? x.cloneNode(true) : x;
    const head = (c) => {
      const on = by === c, label = copy(c.label);
      const attrs = { scope: "col", class: c.cls || null, title: c.title || null, "aria-sort": on ? (pref.dir > 0 ? "ascending" : "descending") : null };
      if (!c.sort) return el("th", attrs, label);
      return el("th", attrs, el("button", { type: "button", class: "th-sort", onclick: () => sortBy(c) }, el("span", {}, label), sortMark(on ? pref.dir : 0)));
    };
    const turn = (n) => () => { tablePages[name] = n; again(); };
    // o.stack: on a phone each row is a block (app.css .stack), its cells
    // after the one that fills the row named by their column.
    const labelled = (tr) => {
      [...tr.children].forEach((td, i) => { if (all[i] && typeof all[i].label === "string") td.dataset.label = all[i].label; });
      return tr;
    };
    return el("div", { class: "grid", "data-grid": name },
      el("div", { class: "table-wrap" }, el("table", { class: [o.cls, o.stack ? "stack" : null].filter(Boolean).join(" ") || null },
        el("thead", {}, el("tr", {}, all.map(head))),
        el("tbody", {}, shown.map(o.stack ? (r) => labelled(row(r)) : row)))),
      list.length > SIZES[0] ? pager(o.label || tr("Pages"), start + 1, start + shown.length, list.length,
        page > 0 ? turn(page - 1) : null, page < pages - 1 ? turn(page + 1) : null,
        sizePick(name, size, () => { tablePages[name] = 0; again(); })) : null);
  }

  // ---- charts ----------------------------------------------------------------

  // A chart keeps its SVG between refreshes and eases from what it shows to
  // the new data; points are matched by their time, so a new step slides the
  // line to the left. Its options say what it plots: series, each on one of
  // the rows (their shares of the height) with a formatter in axes, values()
  // for the points of a report, shows() for the lines in use, open if the last
  // step is still filling up, and read() and spoken() for the figures beside
  // it and for a screen reader.
  function newChart(options) {
    return { ...options, report: null, box: null, parts: null, observer: null, frame: null, target: null, from: null, shown: null,
      scale: null, cursor: null, raf: 0 };
  }

  const point = (c) => c.cursor == null ? null : (c.report.series || []).find((p) => Date.parse(p.time) === c.cursor) || null;

  // Days are UTC, as the server counts them.
  const date = (t) => new Date(t).toLocaleDateString(LOC, { month: "short", day: "numeric", timeZone: "UTC" });
  const DAY = 1440;
  const tickLabel = (c, time) => minutes(c.report.step) >= DAY ? date(time) : hm(time);

  function stepLabel(c, time) {
    const per = minutes(c.report.step);
    if (per === DAY) return date(time);
    if (per > DAY) return tr("{from} to {to}", { from: date(time), to: date(time + (per - DAY) * 60000) });
    const from = hm(time);
    return per === 1 ? from : tr("{from} to {to}", { from, to: hm(time + per * 60000) });
  }

  // Where a step ends: its last day, or the minute it ends at.
  function stepEnd(c, time) {
    const per = minutes(c.report.step);
    if (per === DAY) return date(time);
    if (per > DAY) return date(time + (per - DAY) * 60000);
    return hm(time + (per === 1 ? 0 : per * 60000));
  }

  // The window in words.
  const inWindow = () => state.window === "all" ? tr("so far") : tr("in the last {window}", { window: state.window });

  function niceStep(max, lines) {
    const raw = max / lines;
    const mag = Math.pow(10, Math.floor(Math.log10(raw)));
    for (const m of [1, 2, 2.5, 5, 10]) if (m * mag >= raw) return m * mag;
    return 10 * mag;
  }

  const clamp = (v, lo, hi) => Math.min(Math.max(v, lo), hi);

  function buildChart(c) {
    const shape = (tag, cls) => svg(tag, { class: cls });
    const clipId = "clip-" + c.region;
    const parts = { clip: svg("rect", {}), grid: shape("g", "grid"), area: shape("path", "area"), lines: {}, cursor: shape("g", "cursor"),
      rule: shape("line", "cursor__rule"), tag: shape("rect", "cursor__tag"), time: shape("text", "cursor__time") };
    const plot = svg("g", { "clip-path": "url(#" + clipId + ")" }, parts.area);
    parts.cursor.append(parts.rule);
    for (const s of c.series) {
      const name = s.key.replace("_block", "");
      const line = { done: shape("path", "series s-" + name), open: svg("circle", { class: "open-dot s-" + name, r: "3" }), dot: svg("circle", { class: "dot d-" + name, r: "3.5" }) };
      parts.lines[s.key] = line;
      plot.append(line.done, line.open);
      parts.cursor.append(line.dot);
    }
    parts.cursor.append(parts.tag, parts.time);
    c.parts = parts;
    c.shown = null;
    const box = el("div", { class: "chart__plot", role: "slider", tabindex: "0", "aria-label": c.label, "aria-valuemin": "0" },
      svg("svg", { "aria-hidden": "true" }, svg("defs", {}, svg("clipPath", { id: clipId }, parts.clip)), parts.grid, plot, parts.cursor));
    const scrub = (ev) => {
      const { times } = c.target, L = c.frame;
      const f = (ev.clientX - box.getBoundingClientRect().left - L.x0) / (L.x1 - L.x0);
      moveCursor(c, clamp(Math.round(f * (times.length - 1)), 0, times.length - 1));
    };
    box.addEventListener("pointermove", scrub);
    box.addEventListener("pointerdown", scrub);
    box.addEventListener("pointerleave", (ev) => { if (ev.pointerType !== "touch") moveCursor(c, null); });
    box.addEventListener("blur", () => moveCursor(c, null));
    box.addEventListener("keydown", (ev) => {
      const { times } = c.target, last = times.length - 1;
      const at = c.cursor == null ? times.length : times.indexOf(c.cursor);
      const to = { ArrowLeft: at - 1, ArrowRight: at + 1, Home: 0, End: last, Escape: null }[ev.key];
      if (to === undefined) return;
      ev.preventDefault();
      moveCursor(c, to === null ? null : clamp(to, 0, last));
    });
    return box;
  }

  function moveCursor(c, i) {
    const time = i == null ? null : c.target.times[i];
    if (time === c.cursor) return;
    c.cursor = time;
    drawCursor(c);
    c.read();
    describe(c);
  }

  function describe(c) {
    const box = c.box, last = c.target.times.length - 1, i = c.cursor == null ? -1 : c.target.times.indexOf(c.cursor);
    box.setAttribute("aria-valuemax", String(last));
    box.setAttribute("aria-valuenow", String(i < 0 ? last : i));
    box.setAttribute("aria-valuetext", c.spoken());
  }

  function chartTarget(c) {
    const points = c.report.series || [];
    const times = points.map((p) => Date.parse(p.time));
    const values = c.values(points);
    const tops = c.rows.map((_, plot) => {
      const peak = Math.max(1, ...c.series.filter((s) => s.plot === plot && c.shows(s.key)).flatMap((s) => values[s.key]));
      // what is counted (requests, bytes) steps by 1 at least: no "1 B, 1 B, 0 B"
      const whole = c.axes[plot] === fmt || c.axes[plot] === size;
      const step = whole ? Math.max(1, Math.ceil(niceStep(peak, 3))) : niceStep(peak, 3); // 2.5 is no step for counts
      return { top: Math.max(step * Math.ceil(peak / step), step), step };
    });
    // The last step is still filling up: a line to it would look like a drop.
    const open = c.open && times.length > 1 && times[times.length - 1] + minutes(c.report.step) * 60000 > Date.parse(c.report.to);
    return { times, values, tops, open };
  }

  function chartFrame(c) {
    const box = c.box, w = Math.max(box.clientWidth, 240), h = box.clientHeight || 300;
    const top = 8, axis = 22, gap = 24, inner = h - top - axis - gap * (c.rows.length - 1);
    let y = top;
    const rows = c.rows.map((share) => {
      const row = { y0: y, h: Math.round(inner * share) };
      y += row.h + gap;
      return row;
    });
    return { w, h, x0: c.gutter, x1: w - 6, base: h - axis, rows };
  }

  function drawGrid(c) {
    const { tops, times } = c.target, L = c.frame, items = [];
    const span = (times[times.length - 1] - times[0]) || 1;
    tops.forEach(({ top, step }, i) => {
      const row = L.rows[i];
      for (let v = 0; v <= top + step / 2; v += step) {
        const y = row.y0 + (1 - v / top) * row.h;
        items.push(svg("line", { class: "grid-line", x1: L.x0, x2: L.x1, y1: y, y2: y }));
        items.push(svg("text", { class: "axis", x: L.x0 - 8, y: y + 4, "text-anchor": "end" }, c.axes[i](v)));
      }
      // a plot under another is named in the gap above it (c.titles)
      if (i > 0 && c.titles && c.titles[i]) items.push(svg("text", { class: "plot-title", x: L.x0, y: row.y0 - 8 }, c.titles[i]));
    });
    const ticks = Math.min(L.w > 720 ? 7 : 3, times.length);
    for (let n = 0; n < ticks; n++) {
      const time = times[ticks > 1 ? Math.round((n / (ticks - 1)) * (times.length - 1)) : 0];
      items.push(svg("text", { class: "axis axis--x", x: L.x0 + ((time - times[0]) / span) * (L.x1 - L.x0), y: L.h - 4,
        "text-anchor": n === 0 ? "start" : n === ticks - 1 ? "end" : "middle" }, tickLabel(c, time)));
    }
    c.parts.grid.replaceChildren(...items);
    const { clip } = c.parts;
    clip.setAttribute("x", L.x0 - 2);
    clip.setAttribute("y", 0);
    clip.setAttribute("width", L.x1 - L.x0 + 8);
    clip.setAttribute("height", L.h);
  }

  const pathOf = (pts) => pts.length ? "M" + (pts.length === 1 ? [pts[0], pts[0]] : pts).join("L") : "";

  // One frame of the move from c.from to the target; p runs from 0 to 1.
  function drawFrame(c, p) {
    const T = c.target, S = c.from, L = c.frame, { times } = T, n = times.length;
    const mix = (a, b) => (S ? a + (b - a) * p : b);
    const first = mix(S && S.first, times[0]), last = mix(S && S.last, times[n - 1]);
    const tops = T.tops.map((t, i) => mix(S && S.tops[i], t.top));
    const x = (time) => L.x0 + (last > first ? (time - first) / (last - first) : 0) * (L.x1 - L.x0);
    const y = (plot, v) => L.rows[plot].y0 + (1 - v / tops[plot]) * L.rows[plot].h;
    const shown = { first, last, tops, values: {} };
    c.series.forEach((s, index) => {
      const old = S && S.values[s.key];
      const vs = T.values[s.key].map((v, i) => (old && old.has(times[i]) ? mix(old.get(times[i]), v) : v));
      shown.values[s.key] = new Map(times.map((t, i) => [t, vs[i]]));
      const pts = vs.map((v, i) => x(times[i]).toFixed(1) + " " + y(s.plot, v).toFixed(1));
      const cut = T.open ? n - 1 : n, line = c.parts.lines[s.key], off = !c.shows(s.key);
      line.done.setAttribute("d", pathOf(pts.slice(0, cut)));
      line.done.classList.toggle("is-off", off);
      line.open.classList.toggle("is-off", off || !T.open);
      line.open.setAttribute("cx", x(times[n - 1]));
      line.open.setAttribute("cy", y(s.plot, vs[n - 1]));
      if (index === 0) {
        const base = (L.rows[0].y0 + L.rows[0].h).toFixed(1);
        c.parts.area.setAttribute("d", pathOf(pts.slice(0, cut)) + "L" + x(times[cut - 1]).toFixed(1) + " " + base + "L" + x(times[0]).toFixed(1) + " " + base + "Z");
      }
    });
    c.shown = shown;
    c.scale = { x, y };
    drawCursor(c);
  }

  function drawCursor(c) {
    const P = c.parts, L = c.frame, { x, y } = c.scale, S = c.shown;
    if (c.cursor != null && !c.target.times.includes(c.cursor)) c.cursor = null;
    const time = c.cursor;
    P.cursor.classList.toggle("is-on", time != null);
    if (time == null) {
      for (const t of P.grid.querySelectorAll(".axis--x")) t.removeAttribute("visibility");
      return;
    }
    const at = x(time);
    for (const [k, v] of [["x1", at], ["x2", at], ["y1", L.rows[0].y0], ["y2", L.base]]) P.rule.setAttribute(k, v);
    for (const s of c.series) {
      const { dot } = P.lines[s.key];
      dot.classList.toggle("is-off", !c.shows(s.key));
      dot.setAttribute("cx", at);
      dot.setAttribute("cy", y(s.plot, S.values[s.key].get(time)));
    }
    if (P.time.textContent !== stepLabel(c, time)) P.time.textContent = stepLabel(c, time);
    const width = P.time.getComputedTextLength() + 16, left = clamp(at - width / 2, L.x0, L.x1 - width);
    for (const [k, v] of [["x", left], ["y", L.base + 3], ["width", width], ["height", 18]]) P.tag.setAttribute(k, v);
    P.time.setAttribute("x", left + 8);
    P.time.setAttribute("y", L.h - 5);
    // The step's date under the cursor takes the place of the dates it
    // would cover: half a date sticking out beside it reads as another number.
    const ticks = [...P.grid.querySelectorAll(".axis--x")].map((t) => [t, t.getBBox()]); // all read, then all written
    for (const [t, b] of ticks) t.setAttribute("visibility", b.x < left + width + 4 && b.x + b.width > left - 4 ? "hidden" : "visible");
  }

  // Moves the chart to its report, easing from what it shows.
  function retarget(c) {
    c.target = chartTarget(c);
    c.frame = chartFrame(c);
    drawGrid(c);
    describe(c);
    cancelAnimationFrame(c.raf);
    c.from = still() ? null : c.shown;
    if (!c.from) {
      drawFrame(c, 1);
      return;
    }
    const start = performance.now();
    const run = (now) => {
      const t = Math.min((now - start) / TWEEN_MS, 1);
      drawFrame(c, ease(t));
      if (t < 1) c.raf = requestAnimationFrame(run);
    };
    c.raf = requestAnimationFrame(run);
  }

  function showChart(c) {
    const region = $(c.region);
    if (!c.box || !c.box.isConnected) {
      if (c.observer) c.observer.disconnect();
      c.box = buildChart(c);
      full(region, el("figure", { class: "chart" }, c.box));
      c.observer = new ResizeObserver(() => {
        if (!c.target) return;
        c.frame = chartFrame(c);
        drawGrid(c);
        c.from = null;
        drawFrame(c, 1);
      });
      c.observer.observe(c.box);
    }
    region.removeAttribute("aria-busy");
    region.dataset.shown = "1";
    retarget(c);
  }

  function hideChart(c) {
    c.target = null;
    c.cursor = null;
  }

  // ---- traffic ---------------------------------------------------------------

  // The figures are the chart's legend and its readout: they show the window's
  // totals, or the step under the cursor, and each one but requests switches
  // its line on and off.
  const traffic = newChart({
    region: "charts", label: tr("Traffic over time"), rows: [0.56, 0.44], gutter: 48, axes: [fmt, fmt], open: true,
    titles: [null, tr("what the rules did")],
    series: [
      { key: "requests", plot: 0 },
      { key: "block", plot: 1 },
      { key: "tarpit", plot: 1 },
      { key: "challenge", plot: 1 },
      { key: "shadow_block", plot: 1 },
    ],
    values: (points) => Object.fromEntries(traffic.series.map((s) => [s.key, points.map((p) => p[s.key] || 0)])),
    shows: (key) => key === "requests" || (!state.off.has(key) && (key !== "challenge" || inUse())),
    read: () => renderTotals(false),
    spoken: () => {
      const at = point(traffic), t = at || traffic.report.totals || {};
      const values = [[tr("requests"), t.requests], [tr("blocked"), t.block], [tr("tarpitted"), t.tarpit]];
      if (inUse()) values.push([tr("challenged"), t.challenge]);
      return (at ? stepLabel(traffic, traffic.cursor) : state.window === "all" ? tr("All days") : tr("Last {window}", { window: state.window })) + ": " + values.map(([k, v]) => fmt(v) + " " + k).join(", ");
    },
  });
  let counting = 0;

  const inUse = () => state.challenges || ((traffic.report || {}).totals || {}).challenge > 0;

  // The labyrinth's tab shows once it is in use: a rule may send requests
  // there, this worker served a page of it, or the window counts one.
  function showMazeTab() {
    $("tab-labyrinth").hidden = !state.maze && !state.mazeSeen && state.action !== "labyrinth";
  }

  function renderTotals(count) {
    const at = point(traffic), t = at || traffic.report.totals || {}, req = t.requests || 0;
    const cell = (key, value, note) => {
      const line = key !== "requests";
      return el(line ? "button" : "div", {
        key, class: "stat", type: line ? "button" : null, "aria-pressed": line ? String(!state.off.has(key)) : null,
        title: line ? (state.off.has(key) ? tr("Show this line") : tr("Hide this line")) : null, onclick: line ? () => toggleLine(key) : null,
      },
        el("span", { class: "figure num", "data-n": t === at ? null : String(value || 0) }, fmt(value)),
        el("span", { class: "swatch w-" + key.replace("_block", ""), "aria-hidden": "true" }),
        el("span", { class: "figure__note" }, note));
    };
    const was = new Map([...$("totals").querySelectorAll("[data-n]")].map((n) => [n.parentNode.dataset.key, +n.dataset.n]));
    cancelAnimationFrame(counting);
    // Challenges get a figure once they are in use, the labyrinth once it
    // served a page in the window.
    const maze = ((traffic.report || {}).totals || {}).labyrinth > 0;
    $("totals").dataset.n = String(4 + (inUse() ? 1 : 0) + (maze ? 1 : 0));
    state.mazeSeen = maze;
    showMazeTab();
    full($("totals"),
      cell("requests", req, (state.host ? tr("# requests to {host}", { host: state.host }) : tr("# requests")) + (at ? ", " + stepLabel(traffic, traffic.cursor) : " " + inWindow())),
      cell("block", t.block, tr("# blocked, {share}", { share: pct(t.block, req) })),
      cell("tarpit", t.tarpit, tr("# tarpitted, {share}", { share: pct(t.tarpit, req) })),
      inUse() ? cell("challenge", t.challenge, tr("# challenged, {share}", { share: pct(t.challenge, req) })) : null,
      maze ? cell("labyrinth", t.labyrinth || 0, tr("# pages of the labyrinth, {share}", { share: pct(t.labyrinth || 0, req) })) : null,
      cell("shadow_block", t.shadow_block, tr("# shadow rules would have blocked")));
    if (count && !still()) countFigures(was);
  }

  // Lets the figures run from their last values to the new ones.
  function countFigures(was) {
    const figures = [...$("totals").querySelectorAll("[data-n]")].map((n) => ({ n, to: +n.dataset.n, from: was.get(n.parentNode.dataset.key) }))
      .filter((f) => f.from != null && f.from !== f.to);
    const start = performance.now();
    const run = (now) => {
      const t = Math.min((now - start) / TWEEN_MS, 1);
      for (const f of figures) f.n.textContent = fmt(Math.round(f.from + (f.to - f.from) * ease(t)));
      if (t < 1) counting = requestAnimationFrame(run);
    };
    if (figures.length) counting = requestAnimationFrame(run);
  }

  function toggleLine(key) {
    if (!state.off.delete(key)) state.off.add(key);
    syncURL();
    renderTotals(false);
    if (traffic.target) retarget(traffic);
  }

  function renderCharts(stats) {
    traffic.report = stats;
    const points = stats.series || [];
    const per = minutes(stats.step);
    $("step").textContent = per === 1 ? tr("per minute") : per === DAY ? tr("per day") : per > DAY ? tr("per week") : tr("per {n} minutes", { n: per });
    if (!points.some((p) => p.requests)) {
      hideChart(traffic);
      empty($("charts"), tr("No requests {window}.", { window: inWindow() }),
        tr("Point a site at tempeh, or pick a longer window. Stats cover the last stats.retention (24h by default)."));
      return;
    }
    showChart(traffic);
  }

  // ---- saved -----------------------------------------------------------------

  // What tempeh kept from the upstream, adding up over the window. The
  // requests are counted; the bytes are an estimate, and the page says so.
  const running = (points, key) => {
    let sum = 0;
    return points.map((p) => (sum += p[key] || 0));
  };

  const size = (n) => {
    const units = ["B", "KB", "MB", "GB", "TB", "PB"];
    let v = n || 0, u = 0;
    for (; v >= 1000 && u < units.length - 1; u++) v /= 1000;
    return (v >= 100 || u === 0 ? Math.round(v) : Math.round(v * 10) / 10).toLocaleString(LOC) + " " + units[u];
  };
  const about = (n) => (n ? "~" : "") + size(n);

  const saved = newChart({
    region: "saved-chart", label: tr("Saved over time"), rows: [0.56, 0.44], gutter: 64, axes: [size, fmt], open: false,
    series: [{ key: "saved_bytes", plot: 0 }, { key: "saved_requests", plot: 1 }],
    values: (points) => ({ saved_bytes: running(points, "saved_bytes"), saved_requests: running(points, "saved_requests") }),
    shows: () => true,
    read: () => renderSavedFigures(),
    spoken: () => {
      const { bytes, kept, when } = savedNow();
      return tr("{size} estimated and {n} requests saved {when}", { size: size(bytes), n: fmt(kept), when });
    },
  });

  // The figures for the window, or up to the step under the cursor.
  function savedNow() {
    const r = saved.report, t = r.totals || {}, points = r.series || [];
    const i = saved.cursor == null ? points.length - 1 : saved.target.times.indexOf(saved.cursor);
    if (saved.cursor == null) return { bytes: t.saved_bytes || 0, kept: t.saved_requests || 0, sent: t.response_bytes || 0, when: inWindow() };
    const upTo = points.slice(0, i + 1), sum = (key) => upTo.reduce((a, p) => a + (p[key] || 0), 0);
    return { bytes: sum("saved_bytes"), kept: sum("saved_requests"), sent: sum("response_bytes"), when: tr("up to {time}", { time: stepEnd(saved, saved.cursor) }) };
  }

  function renderSavedFigures() {
    const { bytes, kept, sent, when } = savedNow(), life = saved.lifetime;
    const cell = (key, value, note) => el("div", { key, class: "stat" },
      el("span", { class: "figure num" }, value),
      key === "saved_bytes" || key === "saved_requests" ? el("span", { class: "swatch w-" + key, "aria-hidden": "true" }) : null,
      el("span", { class: "figure__note" }, note));
    const shown = [
      cell("saved_bytes", about(bytes), tr("# the upstream did not send {when}", { when })),
      cell("saved_requests", fmt(kept), tr("# requests it never saw")),
      cell("saved_share", pct(bytes, bytes + sent), tr("# of what it would have sent")),
      life && (state.window !== "all" || state.host) ? cell("saved_life", about(life.bytes), tr("# since {date}, {n} requests, every host", { date: new Date(life.since).toLocaleDateString(LOC, { dateStyle: "medium" }), n: fmt(life.requests) })) : null,
    ];
    $("saved-figures").dataset.n = shown.filter(Boolean).length === 4 ? "4" : "3";
    full($("saved-figures"), shown);
  }

  function renderSaved(stats, lifetime) {
    saved.report = stats;
    saved.lifetime = lifetime;
    $("saved-meta").textContent = tr("bytes estimated from what the upstream answers");
    if (!((stats.totals || {}).saved_requests)) {
      hideChart(saved);
      empty($("saved-chart"), tr("Nothing kept from the upstream {window}.", { window: inWindow() }),
        tr("Blocked and tarpitted requests that never reach the upstream add up here. Challenges don't: a visitor who solves one comes back."));
    } else {
      showChart(saved);
    }
    renderSavedFigures();
  }

  // ---- statistics ------------------------------------------------------------
  // The key exchanges that hold against a quantum computer: ML-KEM, alone
  // or hybrid (fingerprint.PostQuantum).
  const PQ_GROUPS = new Set(["MLKEM512", "MLKEM768", "MLKEM1024", "SecP256r1MLKEM768", "X25519MLKEM768", "SecP384r1MLKEM1024"]);
  const groupLabel = (k) => PQ_GROUPS.has(k) ? clean(k) + " · " + tr("post-quantum") : clean(k);

  // One report of the window, with the window before it (?compare), in
  // tabs: figures with a sparkline and what changed since, a chart, and the
  // tables of the tab. A tab is a link (?tab=), to be shared.
  const statsView = { rep: null, charts: {}, drawn: "" };

  // What a figure is read from: the totals, the status classes and what the
  // upstream did, of the window, of the window before, or of one step.
  const statusMap = (rows) => Object.fromEntries((rows || []).map((r) => [r.key, r.count]));
  const fromReport = (r) => ({ t: r.totals || {}, s: statusMap(r.statuses), u: r.upstream || null });
  const fromPrevious = (p) => ({ t: p.totals || {}, s: p.statuses || {}, u: p.upstream || null });
  const fromStep = (p) => ({ t: p, s: p.statuses || {}, u: p.upstream || null });
  const part = (a, b) => (b ? (a || 0) / b : null);
  const latency = (v) => !v ? "0 ms" : v >= 1000 ? tr("{n} s", { n: fmt(Math.round(v / 100) / 10) }) : (v < 10 ? pctFmt[1].format(v) : fmt(Math.round(v))) + " ms";
  const upOf = (key) => (s) => (s.u ? s.u[key] || 0 : null);

  // Why the upstream gave no answer, as the stats name it.
  const FAILED_WORDS = {
    connect: tr("could not connect"), timeout: tr("no answer in time"), tls: tr("TLS handshake failed"),
    closed: tr("closed the connection"), no_server: tr("every address in maintenance"), other: tr("other"),
  };

  // Each tab: its figures (good says which way is better, if any), its
  // chart's lines and rows, what a step plots for a line, and its tables.
  const STATS = {
    requests: {
      title: tr("Requests"),
      kpis: [
        { key: "requests", label: tr("requests"), kind: "count", v: (s) => s.t.requests || 0, swatch: "requests" },
        { key: "response_bytes", label: tr("sent to clients"), kind: "bytes", v: (s) => s.t.response_bytes || 0 },
        { key: "s4xx", label: tr("upstream answered 4xx"), kind: "share", good: "down", v: (s) => (s.u ? part(s.u.status_4xx, s.u.answers) : null), swatch: "s4xx" },
        { key: "s5xx", label: tr("upstream answered 5xx"), kind: "share", good: "down", v: (s) => (s.u ? part(s.u.status_5xx, s.u.answers) : null), swatch: "s5xx" },
      ],
      series: [{ key: "requests", plot: 0 }, { key: "s4xx", plot: 1 }, { key: "s5xx", plot: 1 }],
      rows: [0.56, 0.44], axes: [fmt, fmt],
      point: (p, key) => key === "requests" ? p.requests : (p.upstream || {})["status_" + key.slice(1)],
      any: (r) => (r.totals || {}).requests > 0,
      none: () => tr("No requests {window}.", { window: inWindow() }),
      hint: () => tr("Point a site at tempeh, or pick a longer window."),
      tops: [["status_codes", tr("Status codes"), "status"], ["paths", tr("Busiest paths"), "path"], ["path_bytes", tr("Paths by bytes sent"), "path", size],
        ["content_types", tr("Content types")], ["protocols", tr("HTTP versions")], ["hosts", tr("Hosts"), "host"], ["countries", tr("Countries"), "country"]],
    },
    visitors: {
      title: tr("Visitors"),
      kpis: [
        { key: "visits", label: tr("visits"), kind: "count", good: "up", v: (s) => s.t.visits || 0, swatch: "visits" },
        { key: "page_views", label: tr("page views"), kind: "count", good: "up", v: (s) => s.t.page_views || 0, swatch: "page_views" },
        { key: "per_visit", label: tr("page views a visit"), kind: "ratio", v: (s) => part(s.t.page_views, s.t.visits) },
        { key: "bot_page_views", label: tr("page views of bots"), kind: "count", v: (s) => s.t.bot_page_views || 0, swatch: "bot_page_views" },
      ],
      series: [{ key: "page_views", plot: 0 }, { key: "visits", plot: 0 }, { key: "bot_page_views", plot: 1 }],
      rows: [0.6, 0.4], axes: [fmt, fmt],
      point: (p, key) => p[key],
      any: (r) => (r.totals || {}).page_views > 0 || (r.totals || {}).bot_page_views > 0,
      none: () => tr("No page views {window}.", { window: inWindow() }),
      hint: () => tr("A page view is a page a browser loaded through tempeh: a GET answered with HTML. With auth requests tempeh never sees the answer."),
      tops: [["pages", tr("Pages people viewed"), "path"], ["referrers", tr("Where visits came from")], ["browsers", tr("Browsers")],
        ["os", tr("Operating systems")], ["devices", tr("Devices")], ["countries", tr("Countries"), "country"]],
    },
    performance: {
      title: tr("Performance"),
      kpis: [
        { key: "p50", label: tr("half the answers within"), kind: "ms", good: "down", v: upOf("p50_ms"), swatch: "p50" },
        { key: "p95", label: tr("95 in 100 within"), kind: "ms", good: "down", v: upOf("p95_ms"), swatch: "p95" },
        { key: "p99", label: tr("99 in 100 within"), kind: "ms", good: "down", v: upOf("p99_ms"), swatch: "p99" },
        { key: "mean", label: tr("on average"), kind: "ms", good: "down", v: upOf("mean_ms") },
      ],
      series: [{ key: "p50", plot: 0 }, { key: "p95", plot: 0 }, { key: "p99", plot: 0 }],
      rows: [1], axes: [latency], open: false, fill: true,
      point: (p, key) => (p.upstream ? p.upstream[key + "_ms"] : null),
      any: (r) => !!(r.upstream && r.upstream.answers),
      none: () => tr("No answers from the upstream {window}.", { window: inWindow() }),
      hint: () => tr("The times are those to the first byte of the upstream's answers; the cache's answers are not among them."),
      tops: [["upstream_status_codes", tr("Status codes the upstream sent"), "status"], ["hosts", tr("Hosts"), "host"]],
    },
    security: {
      title: tr("Security"),
      kpis: [
        { key: "block", label: tr("blocked"), kind: "count", v: (s) => s.t.block || 0, swatch: "block" },
        { key: "challenge", label: tr("challenged"), kind: "count", v: (s) => s.t.challenge || 0, swatch: "challenge" },
        { key: "tarpit", label: tr("tarpitted"), kind: "count", v: (s) => s.t.tarpit || 0, swatch: "tarpit" },
        { key: "shadow_block", label: tr("shadow rules would have blocked"), kind: "count", v: (s) => s.t.shadow_block || 0, swatch: "shadow" },
        { key: "tls_pq", label: tr("TLS key exchanges post-quantum"), kind: "share", good: "up", v: (s) => part(s.t.tls_pq, (s.t.tls_pq || 0) + (s.t.tls_pq_offered || 0) + (s.t.tls_classical || 0)) },
      ],
      series: [{ key: "block", plot: 0 }, { key: "tarpit", plot: 0 }, { key: "challenge", plot: 0 }, { key: "shadow_block", plot: 0 }],
      rows: [1], axes: [fmt],
      point: (p, key) => p[key],
      any: (r) => { const t = r.totals || {}; return t.block > 0 || t.challenge > 0 || t.tarpit > 0 || t.shadow_block > 0; },
      none: () => tr("Nothing stopped {window}.", { window: inWindow() }),
      hint: () => tr("Blocks, challenges and tarpits add up here, and what shadow rules would have blocked."),
      tops: [["blocked_clients", tr("Blocked clients"), "ip"], ["blocked_paths", tr("Blocked paths"), "path"], ["blocked_countries", tr("Blocked countries"), "country"],
        ["rules", tr("Rules that matched"), "rule"], ["bots", tr("Bots"), "bot"], ["networks", tr("Networks (ASN)"), "asn"], ["tls_groups", tr("Key exchange")]],
    },
    cache: {
      title: tr("Cache"),
      kpis: [
        { key: "hits", label: tr("answered from the cache"), kind: "share", good: "up", v: (s) => part(s.t.cached_requests, s.t.cache_requests) },
        { key: "cached_requests", label: tr("requests without the upstream"), kind: "count", good: "up", v: (s) => s.t.cached_requests || 0, swatch: "cached_requests" },
        { key: "cached_bytes", label: tr("sent from the cache"), kind: "bytes", good: "up", v: (s) => s.t.cached_bytes || 0 },
        { key: "cache_requests", label: tr("requests on its hosts"), kind: "count", v: (s) => s.t.cache_requests || 0, swatch: "cache_requests" },
      ],
      series: [{ key: "cache_requests", plot: 0 }, { key: "cached_requests", plot: 1 }],
      rows: [0.5, 0.5], axes: [fmt, fmt],
      point: (p, key) => p[key],
      any: (r) => (r.totals || {}).cache_requests > 0,
      none: () => tr("No requests on the hosts the cache keeps {window}.", { window: inWindow() }),
      hint: () => tr("cache.hosts in tempeh.yaml names the hosts whose public answers tempeh keeps, to answer from them."),
      tops: [["cache_statuses", tr("What the cache did")], ["cached_paths", tr("Paths answered from the cache"), "path"], ["cached_content_types", tr("Types answered from the cache")]],
    },
    upstream: {
      title: tr("Upstream"),
      kpis: [
        { key: "answers", label: tr("answers"), kind: "count", v: upOf("answers"), swatch: "answers" },
        { key: "failed", label: tr("no answer"), kind: "count", good: "down", v: upOf("failed"), swatch: "failed" },
        { key: "failed_share", label: tr("share without an answer"), kind: "share", good: "down", v: (s) => s.u ? part(s.u.failed, s.u.answers + s.u.failed) : null },
        { key: "opened", label: tr("answers on a new connection"), kind: "share", v: (s) => s.u ? part(s.u.opened, s.u.answers) : null },
      ],
      series: [{ key: "answers", plot: 0 }, { key: "failed", plot: 1 }],
      rows: [0.56, 0.44], axes: [fmt, fmt],
      point: (p, key) => (p.upstream ? p.upstream[key] : 0),
      any: (r) => !!r.upstream,
      none: () => tr("Nothing sent upstream {window}.", { window: inWindow() }),
      hint: () => tr("Requests the rules let through and the cache did not answer go to the upstream."),
      tops: [["upstream_status_codes", tr("Status codes the upstream sent"), "status"]],
    },
  };

  const showKind = (kind, v) => kind === "bytes" ? size(v) : kind === "share" ? pct(v * 1e6, 1e6) : kind === "ms" ? latency(v)
    : kind === "ratio" ? pctFmt[1].format(v) : fmt(Math.round(v));

  // What changed since the window before: a share in points, the rest in
  // percent; better or worse where one way is better.
  function changeOf(k, now, before) {
    if (now == null || before == null) return null;
    const sign = (d) => (d > 0 ? "+" : d < 0 ? "−" : "±");
    let d, text;
    if (k.kind === "share") {
      d = (now - before) * 100;
      text = sign(d) + pctFmt[1].format(Math.abs(d)) + " " + tr("points");
    } else if (!before) {
      if (!now) return { text: "±0%", trend: "" };
      d = 1;
      text = tr("new");
    } else {
      d = ((now - before) / before) * 100;
      text = sign(d) + pctFmt[Math.abs(d) < 10 ? 1 : 0].format(Math.abs(d)) + "%";
    }
    // Better or worse past a change worth a look: the window counts the
    // minute still running, the one before only whole minutes, so a
    // count reads up to a sixtieth low early in a minute of 1h.
    const dir = Math.abs(d) < (k.kind === "share" ? 0.1 : 2) ? 0 : Math.sign(d);
    return { text, trend: !dir || !k.good ? "" : (dir > 0) === (k.good === "up") ? "better" : "worse" };
  }

  // The figure's line over the window: steps without a value are gaps.
  function sparkOf(values) {
    const pts = values.map((v, i) => [i, v]).filter(([, v]) => v != null && Number.isFinite(v));
    if (pts.length < 2) return el("span", { class: "kpi__spark", "aria-hidden": "true" });
    const W = 96, H = 28, n = Math.max(values.length - 1, 1), top = Math.max(...pts.map(([, v]) => v)) || 1;
    const xy = ([i, v]) => [(i / n) * W, H - 1 - (v / top) * (H - 2)];
    const [lx, ly] = xy(pts[pts.length - 1]);
    return svg("svg", { class: "kpi__spark", viewBox: "0 0 " + W + " " + H, preserveAspectRatio: "none", "aria-hidden": "true", focusable: "false" },
      svg("polyline", { points: pts.map((p) => xy(p).map((c) => c.toFixed(1)).join(",")).join(" "), "vector-effect": "non-scaling-stroke" }),
      svg("circle", { cx: lx.toFixed(1), cy: ly.toFixed(1), r: "2" }));
  }

  function statChart(tab) {
    if (statsView.charts[tab]) return statsView.charts[tab];
    const d = STATS[tab];
    const c = newChart({
      region: "stats-chart", label: tr("{what} over time", { what: d.title }), rows: d.rows, gutter: 64, axes: d.axes, open: d.open !== false,
      series: d.series,
      values: (points) => Object.fromEntries(d.series.map((s) => {
        let last = 0; // a step without a value keeps the one before (the percentiles of a step without answers)
        return [s.key, points.map((p) => {
          const v = d.point(p, s.key);
          if (v == null) return d.fill ? last : 0;
          return (last = v);
        })];
      })),
      shows: () => true,
      read: () => renderStatKPIs(),
      spoken: () => {
        const at = point(c), src = at ? fromStep(at) : fromReport(c.report);
        const when = at ? stepLabel(c, c.cursor) : state.window === "all" ? tr("All days") : tr("Last {window}", { window: state.window });
        return when + ": " + d.kpis.map((k) => { const v = k.v(src); return k.label + " " + (v == null ? "–" : showKind(k.kind, v)); }).join(", ");
      },
    });
    return (statsView.charts[tab] = c);
  }

  // The figures of the tab: the window's, or the step's under the cursor.
  function renderStatKPIs() {
    const rep = statsView.rep;
    if (!rep) return;
    const d = STATS[state.stab], c = statChart(state.stab), at = c.target ? point(c) : null;
    const prev = rep.previous, points = rep.series || [];
    const tile = (k) => {
      const now = k.v(at ? fromStep(at) : fromReport(rep));
      let delta = null;
      if (at) {
        delta = el("p", { class: "kpi__delta" }, stepLabel(c, c.cursor));
      } else if (state.window !== "all") {
        const ch = prev && !prev.partial ? changeOf(k, now, k.v(fromPrevious(prev))) : null;
        delta = el("p", { class: "kpi__delta", "data-trend": ch && ch.trend ? ch.trend : null },
          ch ? [el("span", { class: "kpi__change" }, ch.text), " ", tr("against the {window} before", { window: state.window })]
            : prev ? tr("{window} before: not all counted yet", { window: state.window }) : tr("no window before kept to compare with"));
      }
      return el("div", { class: "kpi", key: k.key },
        el("p", { class: "kpi__label" }, k.swatch ? el("span", { class: "swatch w-" + k.swatch, "aria-hidden": "true" }) : null, k.label),
        el("p", { class: "kpi__value num" }, now == null ? "–" : showKind(k.kind, now)),
        sparkOf(points.map((p) => k.v(fromStep(p)))),
        delta);
    };
    full($("stats-kpis"), d.kpis.map(tile));
  }

  function renderStatistics(rep) {
    statsView.rep = rep;
    const tab = state.stab, d = STATS[tab], c = statChart(tab);
    c.report = rep;
    const q = new URLSearchParams(location.search);
    for (const a of document.querySelectorAll("[data-stab]")) {
      if (a.dataset.stab === "requests") q.delete("tab"); else q.set("tab", a.dataset.stab);
      a.href = "?" + q;
      if (a.dataset.stab === tab) a.setAttribute("aria-current", "page"); else a.removeAttribute("aria-current");
    }
    const per = minutes(rep.step);
    const step = per === 1 ? tr("per minute") : per === DAY ? tr("per day") : per > DAY ? tr("per week") : tr("per {n} minutes", { n: per });
    $("stats-meta").textContent = (state.host ? state.host + ", " : "") + step;
    if (statsView.drawn !== tab) { // another tab's chart: its own SVG, not that one patched
      $("stats-chart").replaceChildren();
      statsView.drawn = tab;
    }
    if (!d.any(rep)) {
      hideChart(c);
      empty($("stats-chart"), d.none(), d.hint());
    } else {
      showChart(c);
    }
    renderStatKPIs();
    // Performance: what the mean answer is made of.
    const u = rep.upstream, note = $("stats-note");
    note.hidden = !(tab === "performance" && u && u.answers);
    if (!note.hidden) {
      const v = { mean: latency(u.mean_ms), connect: latency(u.connect_ms), tls: latency(u.tls_ms), wait: latency(u.wait_ms), opened: fmt(u.opened), answers: fmt(u.answers) };
      note.textContent = tr("An answer took {mean} on average, {wait} of it waiting for the answer.", v) + " " +
        (!u.opened ? tr("All came on connections kept open.")
          : u.tls_ms ? tr("{opened} of {answers} came on a new connection, which took {connect} to connect and {tls} for TLS.", v)
            : tr("{opened} of {answers} came on a new connection, which took {connect} to connect.", v));
    }
    renderStatEndpoints(rep);
    renderStatTops(rep);
  }

  // The busiest endpoints (method, host, route) the upstream or the cache
  // answered, on the tabs about answers: how many, how fast, how well.
  const ENDPOINT_TABS = new Set(["requests", "performance", "upstream"]);
  function renderStatEndpoints(rep) {
    const block = $("stats-endpoints-block"), box = $("stats-endpoints");
    block.hidden = !ENDPOINT_TABS.has(state.stab);
    if (block.hidden) return;
    const rows = rep.endpoints || [];
    $("stats-endpoints-meta").textContent = rows.length ? tr("the {n} busiest, {window}", { n: rows.length, window: inWindow() }) : "";
    if (!rows.length) {
      empty(box, tr("No endpoints {window}.", { window: inWindow() }),
        tr("An endpoint is a method and a route the upstream or the cache answered: /api/items/:id stands for every item."));
      return;
    }
    const share = (r, n) => (r.counted ? n / r.counted : null);
    const failed = (r) => share(r, r.status_5xx + r.failed);
    const shown = (v) => (v == null ? "–" : pct(v * 1e6, 1e6));
    const name = (r) => r.method + " " + (state.host ? "" : r.host) + r.route;
    glide(box, () => full(box, grid("stats-endpoints", rows, [
      { key: "endpoint", label: tr("endpoint"), sort: name },
      { key: "requests", label: tr("requests"), cls: "num", sort: (r) => r.requests },
      { key: "trend", label: tr("over time"), cls: "opt" },
      { key: "p50", label: "p50", cls: "num opt", title: tr("half the upstream's answers came within"), sort: (r) => (r.answers ? r.p50_ms : null) },
      { key: "p95", label: "p95", cls: "num opt--tiny", title: tr("95 in 100 of the upstream's answers came within"), sort: (r) => (r.answers ? r.p95_ms : null) },
      { key: "s4xx", label: "4xx", cls: "num opt", title: tr("answered 4xx"), sort: (r) => share(r, r.status_4xx) },
      { key: "s5xx", label: tr("5xx or none"), cls: "num", title: tr("answered 5xx, or no answer from the upstream"), sort: failed },
      { key: "cached", label: tr("cache"), cls: "num opt", title: tr("answered from the cache"), sort: (r) => share(r, r.cached) },
    ], (r) => el("tr", { key: name(r) },
      el("td", { class: "endpoint" }, el("span", { class: "badge" }, clean(r.method)), " ", el("code", {}, clean(r.route)),
        state.host ? null : el("span", { class: "meta endpoint__host" }, clean(r.host))),
      el("td", { class: "num" }, fmt(r.requests)),
      el("td", { class: "opt" }, sparkOf(r.series || [])),
      el("td", { class: "num opt" }, r.answers ? latency(r.p50_ms) : "–"),
      el("td", { class: "num opt--tiny" }, r.answers ? latency(r.p95_ms) : "–"),
      el("td", { class: "num opt" }, shown(share(r, r.status_4xx))),
      el("td", { class: "num" }, shown(failed(r))),
      el("td", { class: "num opt" }, shown(share(r, r.cached)))), { cls: "compact", size: 10, label: tr("Endpoints") })));
  }

  function renderStatTops(rep) {
    const d = STATS[state.stab], top = rep.top || {};
    $("stats-tops-meta").textContent = state.window === "all" ? tr("all days") : tr("last {window}", { window: state.window });
    if (state.window === "all" && state.host) {
      empty($("stats-tops"), tr("One host's top lists cover the last 24 hours."), tr("Pick 24h for this host, or every host for all days."));
      return;
    }
    const lists = d.tops.filter(([dim]) => dim !== "hosts" || !state.host)
      .map(([dim, title, kind, show]) => topList(dim, title, kind || null, top[dim] || [], filterBy, show));
    if (state.stab === "upstream" && rep.upstream && rep.upstream.failed_by) {
      const rows = Object.entries(rep.upstream.failed_by).sort((a, b) => b[1] - a[1]).map(([k, n]) => ({ key: Object.hasOwn(FAILED_WORDS, k) ? FAILED_WORDS[k] : k, count: n }));
      lists.push(topList("failed_by", tr("Why it gave no answer"), null, rows));
    }
    glide($("stats-tops"), () => full($("stats-tops"), lists));
  }

  for (const a of document.querySelectorAll("[data-stab]")) {
    a.addEventListener("click", (ev) => {
      if (ev.metaKey || ev.ctrlKey || ev.shiftKey || ev.button === 1) return; // a new tab gets its own
      ev.preventDefault();
      if (state.stab === a.dataset.stab) return;
      state.stab = a.dataset.stab;
      syncURL();
      if (statsView.rep) renderStatistics(statsView.rep);
    });
  }

  // ---- waiting rooms over time (protect → waiting rooms) ------------------

  // How the rooms went over the window: the most waiting at once, those let
  // in, and how long those let in from the queue waited, on average.
  const seconds = (s) => s >= 60 ? tr("{n} min", { n: fmt(Math.round(s / 6) / 10) }) : tr("{n} s", { n: fmt(s || 0) });

  const roomsOverTime = newChart({
    region: "room-chart", label: tr("The waiting rooms over time"), rows: [0.4, 0.3, 0.3], gutter: 64, axes: [fmt, fmt, seconds], open: false,
    series: [{ key: "room_waiting", plot: 0 }, { key: "room_let_in", plot: 1 }, { key: "room_wait_seconds", plot: 2 }],
    values: (points) => ({
      room_waiting: points.map((p) => p.room_waiting || 0),
      room_let_in: points.map((p) => p.room_let_in || 0),
      room_wait_seconds: points.map((p) => p.room_wait_seconds || 0),
    }),
    // How many waited at once is kept with the minutes only: not for the
    // days of window "all".
    shows: (key) => key !== "room_waiting" || state.window !== "all",
    read: () => {},
    spoken: () => {
      const t = (roomsOverTime.report || {}).totals || {};
      const v = { n: fmt(t.room_waiting || 0), in: fmt(t.room_let_in || 0), away: fmt(t.room_turned_away || 0), when: inWindow(), wait: seconds(t.room_wait_seconds || 0) };
      const said = state.window === "all" ? tr("{in} were let in, and {away} requests turned away, {when}.", v)
        : tr("Up to {n} waited at once, {in} were let in, and {away} requests turned away, {when}.", v);
      return t.room_wait_seconds ? said + " " + tr("Those let in from the queue waited {wait} on average.", v) : said;
    },
  });

  function renderRoomsOverTime(stats) {
    const t = (stats && stats.totals) || {};
    const any = !!(t.room_let_in || t.room_waiting || t.room_turned_away);
    $("room-chart").hidden = !any;
    $("room-chart-note").hidden = $("room-chart-head").hidden = !any;
    roomsOverTime.report = stats;
    if (any) showChart(roomsOverTime);
    else hideChart(roomsOverTime);
  }

  // ---- cache -----------------------------------------------------------------

  // What the cache answered without asking the upstream, adding up over the
  // window, and what it keeps on the worker answering (api/cache).
  const caching = { view: null, purged: 0 };

  const cached = newChart({
    region: "cache-chart", label: tr("Answered from the cache over time"), rows: [0.56, 0.44], gutter: 64, axes: [size, fmt], open: false,
    series: [{ key: "cached_bytes", plot: 0 }, { key: "cached_requests", plot: 1 }],
    values: (points) => ({ cached_bytes: running(points, "cached_bytes"), cached_requests: running(points, "cached_requests") }),
    shows: () => true,
    read: () => renderCacheFigures(),
    spoken: () => {
      const { bytes, hits, when } = cacheNow();
      return tr("{size} and {n} requests answered from the cache {when}", { size: size(bytes), n: fmt(hits), when });
    },
  });

  // The figures for the window, or up to the step under the cursor.
  function cacheNow() {
    const r = cached.report || {}, t = r.totals || {}, points = r.series || [];
    if (cached.cursor == null) return { bytes: t.cached_bytes || 0, hits: t.cached_requests || 0, asked: t.cache_requests || 0, when: inWindow() };
    const i = cached.target.times.indexOf(cached.cursor);
    const upTo = points.slice(0, i + 1), sum = (key) => upTo.reduce((a, p) => a + (p[key] || 0), 0);
    return { bytes: sum("cached_bytes"), hits: sum("cached_requests"), asked: sum("cache_requests"), when: tr("up to {time}", { time: stepEnd(cached, cached.cursor) }) };
  }

  function renderCacheFigures() {
    const { bytes, hits, asked, when } = cacheNow();
    const cell = (key, value, note) => el("div", { key, class: "stat" },
      el("span", { class: "figure num" }, value),
      key === "cached_bytes" || key === "cached_requests" ? el("span", { class: "swatch w-" + key, "aria-hidden": "true" }) : null,
      el("span", { class: "figure__note" }, note));
    $("cache-figures").dataset.n = "3";
    full($("cache-figures"),
      cell("cache_share", pct(hits, asked), tr("# of the requests on its hosts {when}", { when })),
      cell("cached_requests", fmt(hits), tr("# requests answered without the upstream")),
      cell("cached_bytes", size(bytes), tr("# sent from the cache")));
  }

  function renderCache(stats) {
    const v = caching.view;
    if (!v) return;
    const on = (v.hosts || []).length > 0;
    $("cache-meta").textContent = on ? tr("on {hosts}", { hosts: v.hosts.join(", ") }) : "";
    cached.report = stats;
    // Off: no figures to show, so the empty column goes and the note takes the width.
    $("cache-figures").hidden = !on;
    if (!on) {
      hideChart(cached);
      full($("cache-figures"));
      empty($("cache-chart"), tr("The cache is off."),
        tr("cache.hosts in tempeh.yaml names the hosts whose public answers tempeh keeps, to answer from them."));
      return;
    }
    if (!stats || !((stats.totals || {}).cache_requests)) {
      hideChart(cached);
      empty($("cache-chart"), tr("No requests on the hosts the cache keeps {window}.", { window: inWindow() }),
        tr("Requests the rules let through on cache.hosts add up here, and those answered from the cache."));
    } else {
      showChart(cached);
    }
    renderCacheFigures();
  }

  // What the worker answering keeps, and the purges of the last hour.
  function renderCacheKept() {
    const v = caching.view;
    if (!v) return;
    const s = v.store || {}, on = (v.hosts || []).length > 0;
    $("cache-kept-meta").textContent = v.node ? tr("on worker {worker}", { worker: v.node }) : "";
    $("cache-purge").hidden = !allowed.enabled || !on;
    full($("cache-hosts"), ...(v.hosts || []).concat(["*"]).filter((h, i, all) => all.indexOf(h) === i).map((h) => el("option", { value: h })));
    if (!on) {
      empty($("cache-kept"), tr("Nothing kept."), tr("The cache keeps answers once cache.hosts names a host."));
      return;
    }
    const facts = el("p", { class: "meta" },
      tr("{n} answers kept, {used} of {max} ({share}); the largest kept is {object}. Each worker keeps its own.", {
        n: fmt(s.entries), used: size(s.bytes), max: size(s.max), share: pct(s.bytes, s.max), object: size(s.max_object),
      }));
    const purges = v.purges || [];
    full($("cache-kept"), facts, purges.length ? el("div", { class: "table-wrap" }, el("table", {},
      el("caption", { class: "visually-hidden" }, tr("Purges of the last hour")),
      el("thead", {}, el("tr", {}, el("th", { scope: "col" }, tr("purged")), el("th", { scope: "col" }, tr("host")),
        el("th", { scope: "col" }, tr("path")), el("th", { scope: "col" }, tr("by")))),
      el("tbody", {}, ...purges.map((p) => el("tr", { key: p.id },
        el("td", {}, hm(Date.parse(p.at))),
        el("td", {}, el("code", {}, clean(p.host))),
        el("td", {}, el("code", {}, clean(p.path || "/"))),
        el("td", {}, clean(p.by || "")))))))
      : el("p", { class: "meta" }, tr("No purge in the last hour.")));
  }

  // How many visitors a waiting room takes (protect → waiting rooms): for every
  // host, or a host's own, written into tempeh.yaml.
  function wireRoomSettings() {
    $("room-settings").onsubmit = (ev) => {
      ev.preventDefault();
      // An empty field stays as it is.
      const host = $("room-host").value.trim() || "all", idle = $("room-idle").value.trim();
      const activeText = $("room-active").value.trim(), perText = $("room-per-min").value.trim();
      const active = Number(activeText || 0), perMin = Number(perText || 0);
      if (activeText && !(Number.isInteger(active) && active >= 1 && active <= 10000000)) {
        say(tr("Visitors at once: a whole number from 1 to 10000000."), true);
        return;
      }
      if (perText && !(Number.isInteger(perMin) && perMin >= 0 && perMin <= 10000000)) {
        say(tr("Let in a minute: a whole number from 0 (no bound) to 10000000, or empty to leave it."), true);
        return;
      }
      const every = host === "*" || host.toLowerCase() === "all";
      if (idle && !every) {
        say(tr("idle is for every host only: save it with the host all."), true);
        return;
      }
      const queue = $("room-queue").value, jsonWait = $("room-json").value;
      if (!activeText && !perText && !idle && !queue && !jsonWait) {
        say(tr("Nothing to save: fill in what to change."), true);
        return;
      }
      const body = { host };
      if (activeText) body.active = active;
      if (perText) body.new_per_minute = perMin === 0 && !every ? -1 : perMin; // a host's own "no bound"
      if (idle) body.idle = idle;
      if (queue) body.queue = queue;
      if (jsonWait) body.json = jsonWait === "on";
      doing(async () => {
        await write("PUT", "api/rooms/settings", JSON.stringify(body));
        for (const id of ["room-active", "room-per-min", "room-idle"]) $(id).value = "";
        $("room-queue").value = "";
        $("room-json").value = "";
      }, every ? tr("Saved for every host.") : tr("Saved for {host}.", { host }));
    };
  }

  // A datetime-local value as a time with the browser's offset, as
  // waiting_room.events takes it: 2026-12-24T18:00:00+01:00.
  function withOffset(value) {
    const d = new Date(value);
    if (isNaN(d)) return "";
    const pad = (n) => String(Math.abs(n)).padStart(2, "0");
    const off = -d.getTimezoneOffset();
    return d.getFullYear() + "-" + pad(d.getMonth() + 1) + "-" + pad(d.getDate()) + "T" + pad(d.getHours()) + ":" + pad(d.getMinutes()) + ":00" +
      (off < 0 ? "-" : "+") + pad(Math.trunc(off / 60)) + ":" + pad(off % 60);
  }

  // An RFC 3339 time as a datetime-local value, in the browser's time.
  function localInput(s) {
    const d = new Date(s);
    if (isNaN(d)) return "";
    const pad = (n) => String(n).padStart(2, "0");
    return d.getFullYear() + "-" + pad(d.getMonth() + 1) + "-" + pad(d.getDate()) + "T" + pad(d.getHours()) + ":" + pad(d.getMinutes());
  }

  // The times of the event the form was filled with, as set and as shown:
  // one left as shown is sent as set, seconds and offset and all, so a
  // change to something else moves no start (a new draw of its order).
  let roomEventTimes = null;
  const keptTime = (id, key) => roomEventTimes && $(id).value === roomEventTimes[key + "In"] ? roomEventTimes[key] : withOffset($(id).value);

  // Waiting rooms set for a time (protect → waiting rooms): one set, or the one of
  // that name changed, written into tempeh.yaml.
  function wireRoomEvents() {
    $("room-event").onreset = () => { roomEventTimes = null; };
    $("room-event").onsubmit = (ev) => {
      ev.preventDefault();
      const name = $("room-event-name").value.trim();
      const start = keptTime("room-event-start", "start"), end = keptTime("room-event-end", "end");
      if (!start || !end) {
        say(tr("Starts and ends: a date and a time."), true);
        return;
      }
      if (Date.parse(end) <= Date.parse(start)) {
        say(tr("It ends before it starts."), true);
        return;
      }
      if ($("room-event-shuffle").checked && !$("room-event-prequeue").value) {
        say(tr("Drawing the order of those who came before needs the room open before the start."), true);
        return;
      }
      const activeText = $("room-event-active").value.trim(), perText = $("room-event-per-min").value.trim();
      const active = Number(activeText || 0), perMin = Number(perText || 0);
      if (activeText && !(Number.isInteger(active) && active >= 1 && active <= 10000000)) {
        say(tr("Visitors at once: a whole number from 1 to 10000000."), true);
        return;
      }
      if (perText && !(Number.isInteger(perMin) && perMin >= 0 && perMin <= 10000000)) {
        say(tr("Let in a minute: a whole number from 0 (no bound) to 10000000, or empty for the host's."), true);
        return;
      }
      const body = { host: $("room-event-host").value.trim(), start, end, prequeue: $("room-event-prequeue").value, shuffle: $("room-event-shuffle").checked };
      if (activeText) body.active = active;
      if (perText) body.new_per_minute = perMin === 0 ? -1 : perMin; // the event's own "no bound"
      if ($("room-event-queue").value) body.queue = $("room-event-queue").value;
      if ($("room-event-room").value.trim()) body.room = $("room-event-room").value.trim();
      doing(async () => {
        await write("PUT", "api/rooms/events/" + encodeURIComponent(name), JSON.stringify(body));
        $("room-event").reset();
        $("room-event-box").open = false;
      }, tr("{name} is set.", { name }));
    };
  }

  // The form filled with an event, to change it.
  function editRoomEvent(e) {
    $("room-event-name").value = e.name;
    $("room-event-host").value = e.host;
    $("room-event-start").value = localInput(e.start);
    $("room-event-end").value = localInput(e.end);
    roomEventTimes = { start: e.start, end: e.end, startIn: $("room-event-start").value, endIn: $("room-event-end").value };
    const pre = $("room-event-prequeue");
    pre.value = e.prequeue || "";
    if (pre.value !== (e.prequeue || "")) { // a length the list does not offer: offered for this one
      pre.append(el("option", { value: e.prequeue }, clean(e.prequeue)));
      pre.value = e.prequeue;
    }
    $("room-event-shuffle").checked = !!e.shuffle;
    $("room-event-active").value = e.active || "";
    $("room-event-per-min").value = e.new_per_minute < 0 ? "0" : e.new_per_minute || "";
    $("room-event-queue").value = e.queue || "";
    $("room-event-room").value = e.room || "";
    $("room-event-box").open = true;
    $("room-event-name").focus();
  }

  const eventState = (s) => s === "prequeue" ? mark("warn", tr("waiting for the start")) : s === "on" ? mark("ok", tr("on")) : s === "over" ? mark("off", tr("over")) : mark("off", tr("to come"));

  function renderRoomEvents(rep) {
    const events = (rep && rep.events) || [], edit = roomEditable();
    $("room-events-head").hidden = !events.length && !edit;
    $("room-event-box").hidden = !edit;
    if (!events.length) {
      $("room-events").replaceChildren();
      if (edit) full($("room-events"), el("p", { class: "meta" }, tr("None set. An event opens a host's room by itself for a launch or a sale: before it starts, those who come wait for it.")));
      return;
    }
    const at = (s) => new Date(s).toLocaleString(LOC, { weekday: "short", day: "numeric", month: "short", hour: "2-digit", minute: "2-digit", hourCycle: "h23" });
    const nums = (e) => [e.active ? tr("{n} at once", { n: fmt(e.active) }) : "", e.new_per_minute < 0 ? tr("no bound a minute") : e.new_per_minute ? tr("{n} a minute", { n: fmt(e.new_per_minute) }) : "",
      e.queue === "random" ? tr("by lot") : e.queue === "reject" ? tr("no queue") : e.queue === "fifo" ? tr("in turn") : ""].filter(Boolean).join(", ");
    full($("room-events"), grid("room-events", events, [
      { key: "name", label: tr("event"), sort: (e) => e.name },
      { key: "host", label: tr("host"), sort: (e) => e.host },
      { key: "when", label: tr("when"), sort: (e) => e.start },
      { key: "how", label: tr("how"), cls: "opt" },
      { key: "state", label: tr("now"), sort: (e) => e.state },
      { key: "act", label: tr("change") },
    ], (e) => el("tr", { key: e.name },
      el("td", {}, el("code", {}, clean(e.name))),
      el("td", { class: "nowrap" }, el("code", {}, clean(e.host)), e.room ? el("span", { class: "room-name" }, " · ", el("code", {}, clean(e.room))) : null),
      el("td", {}, at(e.start) + " – " + at(e.end), e.prequeue ? el("span", { class: "fact__sub" }, tr("opens {time}", { time: at(e.opens) })) : null),
      el("td", { class: "opt" }, [e.shuffle ? tr("order drawn at the start") : "", nums(e)].filter(Boolean).join("; ") || tr("as for the host")),
      el("td", {}, eventState(e.state)),
      el("td", { class: "nowrap" }, edit ? [
        el("button", { type: "button", class: "btn btn--link", "aria-label": tr("Change {name}", { name: e.name }), onclick: () => editRoomEvent(e) }, tr("change")),
        el("button", { type: "button", class: "btn btn--link", "aria-label": tr("Take {name} out", { name: e.name }),
          onclick: () => doing(() => write("DELETE", "api/rooms/events/" + encodeURIComponent(e.name)), tr("{name} is taken out.", { name: e.name })) }, "×"),
      ] : null)), { cls: "compact", label: tr("Event pages") }));
  }

  // Rooms for some paths (protect → waiting rooms): one set, or the one of that
  // name changed where it stands, and the paths that never wait; written
  // into tempeh.yaml.
  function wireRoomPaths() {
    $("room-path").onsubmit = (ev) => {
      ev.preventDefault();
      const name = $("room-path-name").value.trim();
      const paths = $("room-path-paths").value.split(/[\s,]+/).filter(Boolean);
      if (!paths.length || paths.some((p) => !p.startsWith("/"))) {
        say(tr("Paths: at least one, each from /."), true);
        return;
      }
      const activeText = $("room-path-active").value.trim(), perText = $("room-path-per-min").value.trim();
      const active = Number(activeText || 0), perMin = Number(perText || 0);
      if (activeText && !(Number.isInteger(active) && active >= 1 && active <= 10000000)) {
        say(tr("Visitors at once: a whole number from 1 to 10000000."), true);
        return;
      }
      if (perText && !(Number.isInteger(perMin) && perMin >= 0 && perMin <= 10000000)) {
        say(tr("Let in a minute: a whole number from 0 (no bound) to 10000000, or empty for every host's."), true);
        return;
      }
      const body = { host: $("room-path-host").value.trim(), paths, always: $("room-path-always").checked };
      if (activeText) body.active = active;
      if (perText) body.new_per_minute = perMin === 0 ? -1 : perMin; // the room's own "no bound"
      if ($("room-path-queue").value) body.queue = $("room-path-queue").value;
      if ($("room-path-json").value) body.json = $("room-path-json").value === "on";
      doing(async () => {
        await write("PUT", "api/rooms/paths/" + encodeURIComponent(name), JSON.stringify(body));
        $("room-path").reset();
        $("room-path-box").open = false;
      }, tr("{name} is set.", { name }));
    };
    $("room-except").onsubmit = (ev) => {
      ev.preventDefault();
      const paths = $("room-except-paths").value.split(/[\s,]+/).filter(Boolean);
      if (paths.some((p) => !p.startsWith("/"))) {
        say(tr("Paths: each from /."), true);
        return;
      }
      doing(() => write("PUT", "api/rooms/except", JSON.stringify({ paths })), tr("Saved."));
    };
  }

  // The form filled with a room, to change it.
  function editRoomPath(r) {
    $("room-path-name").value = r.name;
    $("room-path-host").value = r.host;
    $("room-path-paths").value = (r.paths || []).join(" ");
    $("room-path-always").checked = !!r.always;
    $("room-path-active").value = r.active || "";
    $("room-path-per-min").value = r.new_per_minute < 0 ? "0" : r.new_per_minute || "";
    $("room-path-queue").value = r.queue || "";
    $("room-path-json").value = r.json == null ? "" : r.json ? "on" : "off";
    $("room-path-box").open = true;
    $("room-path-name").focus();
  }

  function renderRoomPaths(rep) {
    const rooms = (rep && rep.paths) || [], except = (rep && rep.except) || [], edit = roomEditable();
    $("room-path-names").replaceChildren(...rooms.map((r) => el("option", { value: r.name })));
    $("room-paths-head").hidden = !rep || !rooms.length && !except.length && !edit;
    $("room-path-box").hidden = $("room-except").hidden = !rep || !edit;
    // The list as saved, unless someone is changing it.
    const inp = $("room-except-paths"), shown = except.join(" ");
    if (inp.value === (inp.dataset.shown || "")) inp.value = shown;
    inp.dataset.shown = shown;
    if (!rep) {
      $("room-paths").replaceChildren();
      return;
    }
    const never = !edit && except.length
      ? el("p", { class: "meta" }, tr("Never wait, every host's:"), " ", except.map((p, i) => [i ? " " : "", el("code", {}, clean(p))]))
      : null;
    if (!rooms.length) {
      $("room-paths").replaceChildren();
      if (edit) full($("room-paths"), el("p", { class: "meta" }, tr("None set. A checkout, a search or a login can have a room of its own, with its own queue: those who wait for it don't hold up the rest of the host.")));
      else if (never) full($("room-paths"), never);
      return;
    }
    const how = (r) => [r.always ? tr("open all the time") : tr("open with the host's room"),
      r.active ? tr("{n} at once", { n: fmt(r.active) }) : "",
      r.new_per_minute < 0 ? tr("no bound a minute") : r.new_per_minute ? tr("{n} a minute", { n: fmt(r.new_per_minute) }) : "",
      r.queue === "random" ? tr("by lot") : r.queue === "reject" ? tr("no queue") : r.queue === "fifo" ? tr("in turn") : "",
      r.json == null ? "" : r.json ? tr("apps asking JSON wait") : tr("apps asking JSON are turned away")].filter(Boolean).join(", ");
    full($("room-paths"), [grid("room-paths", rooms, [
      { key: "name", label: tr("room"), sort: (r) => r.name },
      { key: "host", label: tr("host"), sort: (r) => r.host },
      { key: "paths", label: tr("paths") },
      { key: "how", label: tr("how"), cls: "opt" },
      { key: "events", label: tr("events"), cls: "opt" },
      { key: "act", label: tr("change") },
    ], (r) => el("tr", { key: r.name },
      el("td", {}, el("code", {}, clean(r.name))),
      el("td", { class: "nowrap" }, el("code", {}, clean(r.host))),
      el("td", {}, (r.paths || []).map((p, i) => [i ? " " : "", el("code", {}, clean(p))])),
      el("td", { class: "opt" }, how(r)),
      el("td", { class: "opt" }, (r.events || []).map((e) => clean(e)).join(", ") || "–"),
      el("td", { class: "nowrap" }, edit ? [
        el("button", { type: "button", class: "btn btn--link", "aria-label": tr("Change {name}", { name: r.name }), onclick: () => editRoomPath(r) }, tr("change")),
        el("button", { type: "button", class: "btn btn--link", "aria-label": tr("Take {name} out", { name: r.name }),
          onclick: () => doing(() => write("DELETE", "api/rooms/paths/" + encodeURIComponent(r.name)), tr("{name} is taken out.", { name: r.name })) }, "×"),
      ] : null)), { cls: "compact", label: tr("Rooms for some paths") }), never]);
  }

  // Network (configure → network): what the upstream is told of the client
  // and whether gRPC passes, for every host and a host's own entry, and how
  // tempeh listens; an admin changes it where tempeh.yaml is written here.
  const networking = { gen: 0 };

  async function loadNetwork() {
    const gen = ++networking.gen;
    const regions = ["network-all", "network-hosts", "network-listen"].map($);
    for (const r of regions) if (!r.dataset.shown) pending(r, 2);
    try {
      const rep = await api("api/network");
      if (gen === networking.gen) renderNetwork(rep);
    } catch (err) {
      if (gen !== networking.gen) return;
      stale($("network-hosts"), "api/network", err);
      for (const r of regions) if (!r.dataset.shown) settled(r);
    }
  }

  const networkEditable = () => allowed.admin && writesConfig();

  // A host's value, or that it takes every host's.
  const netOnOff = (v) => v == null ? el("span", { class: "meta" }, tr("as for every host")) : v ? mark("ok", tr("on")) : mark("off", tr("off"));
  const netCountry = (v) => v == null ? el("span", { class: "meta" }, tr("as for every host")) : v ? el("code", {}, clean(v)) : mark("off", tr("not told"));
  const netPseudo = (v) => v == null ? el("span", { class: "meta" }, tr("as for every host"))
    : v === "add" ? trn("in {header}", { header: el("code", {}, "X-Tempeh-Pseudo-IPv4") }) : v === "overwrite" ? tr("in the client's place") : mark("off", tr("not told"));
  const netOverride = (v) => v == null ? el("span", { class: "meta" }, tr("as for every host"))
    : v === "keep" ? mark("warn", tr("passed on, the method they name judged")) : mark("ok", tr("taken away"));

  function renderNetwork(rep) {
    const edit = networkEditable(), item = (k, ...v) => el("div", {}, el("dt", {}, k), el("dd", {}, v));
    $("network-meta").textContent = edit ? tr("Written into tempeh.yaml, under network.")
      : allowed.admin ? tr("Set in tempeh.yaml, under network: tempeh.yaml is not written here ({why}).", { why: clean((allowed.config && allowed.config.why) || "") })
        : tr("Set in tempeh.yaml, under network.");
    $("network-box").hidden = !edit;
    const from = { header: tr("a trusted proxy's header (geoip.header)"), database: tr("the country database"), both: tr("a trusted proxy's header, else the country database") }[rep.country_from];
    full($("network-all"),
      item("gRPC", rep.grpc ? mark("ok", tr("passes as gRPC, judged on its first messages")) : mark("off", tr("goes on as any request"))),
      item(tr("the client's country"), rep.country_header ? trn("in {header}", { header: el("code", {}, clean(rep.country_header)) }) : mark("off", tr("not told")),
        rep.country_header ? el("span", { class: "fact__sub" }, from ? tr("from {where}", { where: from }) : tr("none known: XX for every client")) : null),
      item("True-Client-IP", rep.true_client_ip ? mark("ok", tr("the client's address")) : mark("off", tr("not sent"))),
      item(tr("an IPv6 client's pseudo IPv4"), netPseudo(rep.pseudo_ipv4 || "off")),
      item(tr("method override headers"), netOverride(rep.method_override || "drop")));
    const hosts = rep.hosts || [];
    if (!hosts.length) {
      full($("network-hosts"), el("p", { class: "meta" }, tr("No host has settings of its own.")));
    } else {
      full($("network-hosts"), grid("network-hosts", hosts, [
        { key: "host", label: tr("host"), sort: (h) => h.host },
        { key: "grpc", label: "gRPC" },
        { key: "country", label: tr("country header") },
        { key: "tcip", label: "True-Client-IP" },
        { key: "pseudo", label: tr("pseudo IPv4") },
        { key: "override", label: tr("method override") },
        edit ? actionsCol() : null, // named for a screen reader only: the buttons say what they do
      ], (h) => el("tr", { key: h.host },
        el("td", { class: "fill" }, el("code", {}, clean(h.host))),
        el("td", {}, netOnOff(h.grpc)),
        el("td", {}, netCountry(h.country_header)),
        el("td", {}, netOnOff(h.true_client_ip)),
        el("td", {}, netPseudo(h.pseudo_ipv4)),
        el("td", {}, netOverride(h.method_override)),
        edit ? el("td", { class: "nowrap" },
          el("button", { type: "button", class: "btn btn--link", "aria-label": tr("Change {name}", { name: h.host }), onclick: () => editNetworkHost(h) }, tr("change")),
          el("button", { type: "button", class: "btn btn--link", "aria-label": tr("Take {name} out", { name: h.host }),
            onclick: () => doing(() => write("DELETE", "api/network/hosts/" + encodeURIComponent(h.host)), tr("{name} is taken out.", { name: h.host })) }, "×")) : null),
      { cls: "compact", label: tr("Hosts with settings of their own"), stack: true }));
    }
    const yes = (b) => b ? mark("ok", tr("yes")) : mark("off", tr("no"));
    const mib = rep.max_size / (1 << 20);
    full($("network-listen"),
      item(tr("addresses"), (rep.listen || []).length ? (rep.listen || []).map((l, i) => [i ? " " : "", el("code", {}, clean(l))]) : "–"),
      item(tr("IPv4 and IPv6"), yes(rep.dual_stack), rep.dual_stack ? null : el("span", { class: "fact__sub" }, tr("as the address names it"))),
      item("HTTP/3", yes(rep.http3)),
      item(tr("largest request body"), rep.max_size > 0 ? (Number.isInteger(mib) ? fmt(mib) + " MiB" : tr("{n} bytes", { n: fmt(rep.max_size) })) : tr("no bound"),
        el("span", { class: "fact__sub" }, "limits.body.max_size")),
      item(tr("network error logging"), yes(rep.nel)),
      item(tr("onion service"), yes(rep.onion)));
  }

  // The form filled with a host's entry, to change it.
  function editNetworkHost(h) {
    $("network-host").value = h.host;
    syncNetworkForm();
    const how = (v) => v == null ? "inherit" : v ? "on" : "off";
    $("network-grpc").value = how(h.grpc);
    $("network-tcip").value = how(h.true_client_ip);
    $("network-pseudo").value = h.pseudo_ipv4 == null ? "inherit" : h.pseudo_ipv4;
    $("network-override").value = h.method_override == null ? "inherit" : h.method_override;
    $("network-country-how").value = h.country_header == null ? "inherit" : h.country_header ? "set" : "off";
    $("network-country").value = h.country_header || "";
    syncNetworkForm();
    $("network-box").open = true;
    $("network-host").focus();
  }

  // inherit is for a host's own entry; the name only with "in the header named".
  function syncNetworkForm() {
    const host = $("network-host").value.trim(), every = !host || host === "*" || host.toLowerCase() === "all";
    for (const id of ["network-grpc", "network-country-how", "network-tcip", "network-pseudo", "network-override"]) {
      const s = $(id), opt = s.querySelector("option[value=inherit]");
      opt.disabled = every;
      if (every && s.value === "inherit") s.value = "";
    }
    const named = $("network-country-how").value === "set";
    $("network-country").disabled = !named;
    $("network-country").required = named;
  }

  function wireNetwork() {
    $("network-host").addEventListener("input", syncNetworkForm);
    $("network-country-how").addEventListener("change", syncNetworkForm);
    $("network-form").addEventListener("reset", () => setTimeout(syncNetworkForm));
    $("network-form").onsubmit = (ev) => {
      ev.preventDefault();
      const host = $("network-host").value.trim(), body = {};
      if (host) body.host = host;
      for (const [id, key] of [["network-grpc", "grpc"], ["network-tcip", "true_client_ip"], ["network-pseudo", "pseudo_ipv4"], ["network-override", "method_override"]]) {
        if ($(id).value) body[key] = $(id).value;
      }
      const how = $("network-country-how").value;
      if (how === "set") body.country_header = $("network-country").value.trim();
      else if (how === "off") body.country_header = "";
      else if (how === "inherit") body.country_header = "inherit";
      if (Object.keys(body).length === (host ? 1 : 0)) {
        say(tr("Nothing to change: pick what to change."), true);
        return;
      }
      if (how === "set" && !body.country_header) {
        say(tr("Country header: the header's name, such as CF-IPCountry."), true);
        return;
      }
      doing(async () => {
        renderNetwork(await write("PUT", "api/network", JSON.stringify(body)));
        $("network-form").reset();
        $("network-box").open = false;
      }, tr("Saved."));
    };
  }

  // robots.txt (bots): a host's file as the upstream has it, and what tempeh
  // answers in its place (robots.hosts); an admin adds lines to it or
  // answers with lines of tempeh's where tempeh.yaml is written here.
  const robotsTxt = { gen: 0, rep: null, view: 0 };

  async function loadRobotsTxt() {
    const gen = ++robotsTxt.gen;
    if (!$("robotstxt-hosts").dataset.shown) pending($("robotstxt-hosts"), 2);
    try {
      const rep = await api("api/robots");
      if (gen === robotsTxt.gen) renderRobotsTxt(rep);
    } catch (err) {
      if (gen === robotsTxt.gen) stale($("robotstxt-hosts"), "api/robots", err);
    }
  }

  const robotsEditable = () => allowed.admin && writesConfig();
  const robotsMode = (m) => m === "replace" ? tr("in place of the upstream's file") : tr("added to the upstream's file");
  const robotsLines = (text) => { const t = String(text || "").replace(/\n+$/, ""); return t ? t.split("\n").length : 0; };

  // The entry that applies to host: its own, else the closest *.domain's.
  function robotsEntry(host) {
    const h = host.trim().toLowerCase().replace(/\.$/, "");
    let best = null;
    for (const e of (robotsTxt.rep && robotsTxt.rep.hosts) || []) {
      if (e.host === h) return e;
      if (e.host.startsWith("*.") && h.endsWith(e.host.slice(1)) && (!best || e.host.length > best.host.length)) best = e;
    }
    return best;
  }

  function renderRobotsTxt(rep) {
    robotsTxt.rep = rep;
    const edit = robotsEditable();
    $("robotstxt-meta").textContent = !rep.enabled ? tr("robots.enabled is off: tempeh answers the file, but holds no bot to it.")
      : edit ? tr("Written into tempeh.yaml, under robots.hosts.") : tr("Set in tempeh.yaml, under robots.hosts.");
    full($("robotstxt-served"), (rep.served || []).map((h) => el("option", { value: h })));
    for (const id of ["robotstxt-mode-field", "robotstxt-text-field", "robotstxt-save", "robotstxt-remove"]) $(id).hidden = !edit;
    const hosts = rep.hosts || [];
    if (!hosts.length) {
      full($("robotstxt-hosts"), el("p", { class: "meta" }, tr("No host has lines of tempeh's: each upstream's robots.txt goes out as it is.")));
      return;
    }
    full($("robotstxt-hosts"), grid("robotstxt-hosts", hosts, [
      { key: "host", label: tr("host"), sort: (h) => h.host },
      { key: "mode", label: tr("tempeh's lines") },
      { key: "lines", label: tr("lines"), sort: (h) => robotsLines(h.text) },
      actionsCol(), // named for a screen reader only: the buttons say what they do
    ], (h) => el("tr", { key: h.host },
      el("td", { class: "fill" }, el("code", {}, clean(h.host))),
      el("td", {}, robotsMode(h.mode)),
      el("td", { class: "num" }, fmt(robotsLines(h.text))),
      el("td", { class: "nowrap" },
        el("button", { type: "button", class: "btn btn--link", "aria-label": edit ? tr("Change {name}", { name: h.host }) : tr("Show {name}", { name: h.host }), onclick: () => pickRobots(h.host) }, edit ? tr("change") : tr("show")),
        edit ? el("button", { type: "button", class: "btn btn--link", "aria-label": tr("Take {name} out", { name: h.host }),
          onclick: () => removeRobots(h.host) }, "×") : null)),
    { cls: "compact", label: tr("Hosts with lines of tempeh's"), stack: true }));
  }

  // The form filled with what applies to host, and its file shown.
  function pickRobots(host) {
    $("robotstxt-host").value = host;
    fillRobots();
    if (!host.startsWith("*.")) showRobots();
    $("robotstxt-host").focus();
  }

  function fillRobots() {
    const e = robotsEntry($("robotstxt-host").value);
    $("robotstxt-mode").value = e ? e.mode : "off";
    $("robotstxt-text").value = e ? e.text : "";
    syncRobotsForm();
  }

  function syncRobotsForm() {
    $("robotstxt-text").disabled = $("robotstxt-mode").value === "off";
  }

  // A file as the page shows it: what it says, a line to a line.
  const robotsPre = (text) => el("pre", { class: "route-yaml" }, String(text || "").split("\n").map(clean).join("\n"));

  function renderRobotsView(v) {
    const up = v.upstream || {};
    const upHead = up.status === 0 ? tr("no answer: {why}", { why: clean(up.error || "") })
      : up.status >= 200 && up.status < 300 ? tr("{status}, {n} bytes", { status: up.status, n: fmt(new TextEncoder().encode(up.body || "").length) })
        : up.status >= 400 && up.status < 500 ? tr("{status}: no file, so no rules", { status: up.status })
          : tr("{status}: crawlers take nothing as allowed while it lasts", { status: up.status });
    const upBox = el("div", {}, el("h3", { class: "storage-head" }, tr("The upstream's file")), el("p", { class: "meta" }, upHead),
      up.status >= 200 && up.status < 300 ? robotsPre(up.body) : null, up.error && up.status ? el("p", { class: "meta" }, clean(up.error)) : null);
    const s = v.served;
    let outBox;
    if (!s) {
      outBox = el("div", {}, el("h3", { class: "storage-head" }, tr("What tempeh answers")), el("p", { class: "meta" }, tr("The upstream's file, as it is.")));
    } else if (s.status !== 200) {
      outBox = el("div", {}, el("h3", { class: "storage-head" }, tr("What tempeh answers")),
        el("p", { class: "meta" }, mark("warn", tr("503: the upstream's file could not be read, so lines added to it would allow what it may forbid; crawlers take nothing as allowed meanwhile."))));
    } else {
      outBox = el("div", {}, el("h3", { class: "storage-head" }, tr("What tempeh answers")),
        el("p", { class: "meta" }, robotsMode(v.entry && v.entry.mode)),
        s.cut ? el("p", { class: "meta" }, mark("warn", tr("The upstream's file is cut at the end of a line, so tempeh's lines fit within the 512 KiB crawlers read."))) : null,
        robotsPre(s.body));
    }
    full($("robotstxt-view"), el("div", { class: "robotstxt__files" }, upBox, outBox));
  }

  // Shows the host's file: for an admin with the form as it stands, so a
  // change is seen before it is saved.
  async function showRobots() {
    const host = $("robotstxt-host").value.trim();
    if (!host) {
      say(tr("Host: a name tempeh serves, such as shop.example.com."), true);
      return;
    }
    const n = ++robotsTxt.view;
    full($("robotstxt-view"), el("p", { class: "meta" }, tr("Reading {host}'s robots.txt...", { host })));
    try {
      const v = robotsEditable()
        ? await write("POST", "api/robots/preview", JSON.stringify({ host, mode: $("robotstxt-mode").value, text: $("robotstxt-text").value }))
        : await api("api/robots/" + encodeURIComponent(host));
      if (n === robotsTxt.view) renderRobotsView(v);
    } catch (err) {
      if (n === robotsTxt.view) full($("robotstxt-view"), el("p", { class: "meta" }, mark("warn", clean(err.message))));
    }
  }

  function removeRobots(host) {
    doing(async () => {
      renderRobotsTxt(await write("DELETE", "api/robots/hosts/" + encodeURIComponent(host)));
      if ($("robotstxt-host").value.trim().toLowerCase() === host) {
        fillRobots();
        showRobots();
      }
    }, tr("{name} is taken out.", { name: host }));
  }

  function wireRobotsTxt() {
    $("robotstxt-host").addEventListener("change", fillRobots);
    $("robotstxt-mode").addEventListener("change", syncRobotsForm);
    $("robotstxt-show").onclick = showRobots;
    $("robotstxt-remove").onclick = () => {
      const host = $("robotstxt-host").value.trim().toLowerCase();
      const e = robotsEntry(host);
      if (!e || e.host !== host) {
        say(tr("{name} has no lines of tempeh's of its own.", { name: host || "–" }), true);
        return;
      }
      removeRobots(host);
    };
    $("robotstxt-form").onsubmit = (ev) => {
      ev.preventDefault();
      const host = $("robotstxt-host").value.trim(), mode = $("robotstxt-mode").value;
      if (!host) {
        say(tr("Host: a name tempeh serves, such as shop.example.com."), true);
        return;
      }
      if (mode === "off") {
        $("robotstxt-remove").onclick();
        return;
      }
      doing(async () => {
        renderRobotsTxt(await write("PUT", "api/robots", JSON.stringify({ host, mode, text: $("robotstxt-text").value })));
        if (!host.startsWith("*.")) showRobots();
      }, tr("Saved."));
    };
    syncRobotsForm();
  }

  function wireCache() {
    $("cache-purge").onsubmit = (ev) => {
      ev.preventDefault();
      const host = $("cache-host").value.trim(), path = $("cache-path").value.trim();
      if (!host) return;
      doing(async () => {
        const out = await write("POST", "api/cache/purge", JSON.stringify({ host, path }));
        caching.purged = (out && out.here) || 0;
        $("cache-path").value = "";
      }, () => tr("Purged: {n} addresses on this worker; the others follow within seconds.", { n: fmt(caching.purged) }));
    };
  }

  // ---- ledger ----------------------------------------------------------------

  const ACTION_EMPTY = {
    block: [tr("Nothing blocked recently."), tr("Blocked requests show up here with the rule that blocked them.")],
    tarpit: [tr("Nothing tarpitted recently."), tr("Requests scoring between the tarpit and block thresholds show up here.")],
    labyrinth: [tr("Nobody in the labyrinth recently."), tr("Requests a rule with action: labyrinth sends into it, and the links of its pages followed, show up here: crawlers that got generated pages instead of the site.")],
    challenge: [tr("Nobody challenged recently."), tr("Requests from clients without a solved challenge show up here, when they score at least thresholds.challenge or match a rule with action: challenge.")],
    shadow: [tr("No shadow decisions recently."), tr("Requests that shadow-mode rules would have handled differently show up here.")],
    all: [tr("No decisions recorded yet."), tr("Every request tempeh handles shows up here, newest first.")],
  };

  // stacked: the why pane sits under the list (the .work grid is one column, by the width it has)
  const stacked = { get matches() { const w = document.querySelector(".work"); return !!w && getComputedStyle(w).gridTemplateColumns.trim().split(/\s+/).length < 2; } };

  const filtered = () => FILTERS.some((k) => state[k]);

  function eventsPath() {
    const p = new URLSearchParams({ limit: String(pageSize("decisions", PAGE)) });
    if (state.action !== "all") p.set("action", state.action);
    apiFilterParams(p);
    if (state.host) p.set("host", state.host);
    if (state.before) p.set("before", state.before);
    return "api/events?" + p;
  }

  function resetPaging() {
    state.before = "";
    state.cursors = [];
    state.hist = null;
  }

  // Decisions older than the ring, read back from the log system
  // (events.history): cursor is the page shown ("" the first, right below
  // the ring), stack the ones before it, next the one after it.
  function historyPath() {
    const p = new URLSearchParams({ limit: String(pageSize("decisions", PAGE)) });
    if (state.action !== "all") p.set("action", state.action);
    apiFilterParams(p);
    if (state.host) p.set("host", state.host);
    if (state.hist.cursor) p.set("cursor", state.hist.cursor);
    return "api/events/history?" + p;
  }

  // The log system older decisions are read back from, by its own name.
  const SOURCES = { graylog: "Graylog", loki: "Loki", opensearch: "OpenSearch", elasticsearch: "Elasticsearch" };
  // The proxies trusted_proxies knows by name (req.proxy), by their own name.
  const PROXY_NAMES = { cloudflare: "Cloudflare", cloudfront: "CloudFront", fastly: "Fastly", bunny: "Bunny" };
  const sourceName = (s) => Object.hasOwn(SOURCES, s || "") ? SOURCES[s] : clean(s || "");
  const historyName = () => sourceName(state.history);
  const backToMemory = () => el("button", { type: "button", class: "btn", onclick: () => { state.hist = null; afterPage(); } }, tr("back to the decisions in memory"));

  // ---- the query -------------------------------------------------------------

  // The fields a query names, as internal/search reads them (a test keeps
  // the two the same): the name log shipping and Graylog give it, a shorter
  // one, what it holds, and the opt-in it needs: a field of one that is off
  // is neither listed nor suggested (shown()), though a query still reads it.
  const QUERY_FIELDS = [
    ["timestamp", "time", tr("when: 2026-11-30, 2026-11-30T14:00, >=now-1h or [now-1d TO now-6h], in this browser's clock")],
    ["request_id", "id", tr("the request's id")],
    ["client_ip", "ip", tr("an address, a network or a pattern")],
    ["method", "", tr("GET, POST and the like")],
    ["scheme", "", tr("http or https")],
    ["http_host", "host", tr("the host asked for")],
    ["path", "", tr("as sent, or as the top lists show it")],
    ["query", "", tr("what follows the ?")],
    ["proto", "", tr("HTTP/1.1, HTTP/2.0 or HTTP/3.0")],
    ["status", "", tr("the response: 404, 4xx, [400 TO 499]")],
    ["action", "", tr("allow, challenge, tarpit, labyrinth or block")],
    ["score", "", tr("a number, or a range: >=50")],
    ["reason", "", tr("why, as the list shows it")],
    ["shadow_action", "", tr("what shadow rules would have done instead")],
    ["rules", "rule", tr("a rule that matched and counted, by its id")],
    ["trusted", "", tr("the allow rule that decided, by its id")],
    ["overruled", "", tr("a rule that matched but an allow rule overruled, by its id")],
    ["ban", "", tr("the ban the decision made")],
    ["category", "", tr("browser, script, tool and the like")],
    ["ua_family", "", tr("chrome, curl, python-requests and the like")],
    ["bot", "", tr("the bot a client claims to be")],
    ["bot_verified", "", tr("true or false: whether the claim held")],
    ["country", "", tr("a two-letter code")],
    ["asn", "", tr("a network: 24940 or AS24940")],
    ["backend", "", tr("the route that took the request")],
    ["proxy", "", tr("the trusted proxy it came through: cloudflare, or trusted for another")],
    ["proxy_proof", "", tr("what the named proxy's proof (proxy_proof) said: ok, missing or wrong")],
    ["swarm", "", tr("a swarm, by its id: clients that look alike")],
    ["intent_family", "", tr("an AI agent attack framework by the word beside its step numbers: artex, pentest, antifox")],
    ["intent_step", "", tr("the step number such a framework put into the request: 8920, [8900 TO 9000]")],
    ["user_agent", "ua", tr("the whole User-Agent")],
    ["ja4", "", tr("the TLS fingerprint")],
    ["ja4_r", "", tr("the TLS fingerprint unhashed: its ciphers, extensions and signature algorithms as hex")],
    ["tls_version", "", tr("the TLS version agreed, as JA4 writes it: 13 for TLS 1.3, 12 for TLS 1.2")],
    ["alpn", "", tr("the first protocol the TLS hello offered, such as h2")],
    ["tls_group", "", tr("the TLS key exchange agreed: x25519, X25519MLKEM768")],
    ["tls_pq", "", tr("true where the key exchange was post-quantum, false where it was not")],
    ["tls_pq_offered", "", tr("true where the hello offered a post-quantum key exchange")],
    ["cipher", "", tr("a cipher suite the hello offered, by name or hex: TLS_RSA_WITH_RC4_128_SHA, 0005")],
    ["sni", "", tr("the name in the TLS hello")],
    ["api", "", tr("an API, as openapi.apis names it")],
    ["api_operation", "op", tr("one of its operations")],
    ["mcp_endpoint", "mcp", tr("an MCP endpoint, or a call")],
    ["login", "", tr("a login endpoint, as Logins names it")],
    ["login_failed", "", tr("true or false: the login failed")],
    ["login_account", "", tr("the account a login named")],
    ["login_unusual", "", tr("what was new about a login's place for its account: new_country, datacenter, tor or fast_travel")],
    ["session", "", tr("a session a good login started, by its id")],
    ["markdown", "", tr("what was done with a page an agent asked as Markdown: converted, native, not_html, too_large, unread or busy")],
    ["cache", "", tr("what the cache did for it: hit, miss, expired, revalidated, updating, stale, bypass or dynamic")],
    ["cache_reason", "", tr("why the cache kept nothing, or let it past: cookie, not_public, set_cookie and the like")],
    ["content_type", "", tr("the media type of the answer: text/html, application/json")],
    ["node", "worker", tr("the worker that decided")],
    ["duration_ms", "", tr("how long it took, in milliseconds")],
    ["upstream_ms", "", tr("how long the upstream took to answer, in milliseconds")],
    ["upstream_error", "", tr("why the upstream gave no answer: connect, timeout, tls, closed, no_server or other")],
  ];
  const optIn = {}; // set from api/status: "lookup:<id>" for each lookup turned on
  // The lookups' fields (lookup_<service>_<field>), as api/status names
  // them for the lookups turned on: rows as QUERY_FIELDS's, each needing
  // its service's opt-in ("lookup:<id>"), and the definitions by id.
  const looked = { rows: [], defs: new Map() };
  const allFields = () => QUERY_FIELDS.concat(looked.rows);
  const shownFields = () => allFields().filter(([, , , need]) => !need || optIn[need]);
  // A request header is a field by its name (search.headerName): headers.<name>, or header.<name>.
  const headerOf = (name) => (/^headers?\.([a-z0-9_.-]{1,64})$/i.exec(String(name)) || [])[1]?.toLowerCase() || "";
  const fieldOf = (name) => {
    const n = String(name).toLowerCase(), h = headerOf(n);
    return allFields().find(([f, a]) => f === n || a === n) || (h ? ["headers." + h, "", tr("the {name} header, whole", { name: h })] : undefined);
  };
  const KEYWORDS = ["AND", "OR", "NOT", "TO", "&&", "||"];

  // A value as one value of a query: as it is when it can stand alone,
  // else as a phrase (search.Quote).
  function quoteQ(v) {
    v = String(v ?? "");
    if (v !== "" && !/[\s()":\\*?]/.test(v) && !KEYWORDS.includes(v) && !/^[-+!<>=[{]/.test(v)) return v;
    return '"' + v.replace(/[\\"]/g, (c) => BS + c) + '"';
  }

  // What a field's values could be: what the top lists and the decisions
  // on the page hold, nothing fetched for it.
  const EVERY_ACTION = ["allow", "challenge", "tarpit", "labyrinth", "block"];
  function fieldValues(name) {
    const stats = state.lastStats || {}, top = stats.top || {}, evs = state.events;
    const keys = (...dims) => dims.flatMap((d) => (top[d] || []).map((r) => r.key));
    const of = (f) => evs.map(f);
    const pick = {
      request_id: () => of((e) => e.request.id),
      client_ip: () => keys("blocked_clients", "clients").concat(of((e) => e.request.client_ip)),
      method: () => of((e) => e.request.method),
      scheme: () => ["https", "http"],
      http_host: () => keys("hosts").concat(of((e) => e.request.host)),
      path: () => keys("blocked_paths", "paths").concat(of((e) => e.request.path)),
      proto: () => of((e) => e.request.proto),
      status: () => ["4xx", "5xx", "2xx", "3xx"].concat(of((e) => e.request.status ? String(e.request.status) : "")),
      action: () => EVERY_ACTION,
      shadow_action: () => EVERY_ACTION,
      reason: () => of((e) => e.decision.reason),
      rules: () => keys("rules"),
      category: () => (stats.categories || []).map((r) => r.key).concat(of((e) => (e.request.client || {}).category)),
      ua_family: () => of((e) => (e.request.client || {}).ua_family),
      bot: () => keys("ai_clients").map((v) => botOf(v).bot).concat(of((e) => (e.request.client || {}).bot)),
      bot_verified: () => ["true", "false"],
      login: () => keys("logins").concat(of((e) => ((e.request.login || {}).endpoint))),
      login_failed: () => ["true", "false"],
      markdown: () => ["converted", "native", "not_html", "too_large", "unread", "busy"],
      login_unusual: () => ["new_country", "datacenter", "tor", "fast_travel"],
      login_account: () => keys("login_accounts").concat(of((e) => ((e.request.login || {}).account))),
      country: () => keys("countries").concat(of((e) => (e.request.client || {}).country)),
      asn: () => keys("networks").map(asnOf),
      backend: () => of((e) => e.request.backend),
      proxy: () => ["bunny", "cloudflare", "cloudfront", "fastly", "trusted"],
      user_agent: () => of((e) => (e.request.headers || {})["user-agent"]),
      ja4: () => keys("ja4").concat(of((e) => (e.request.tls || {}).ja4)),
      mcp_endpoint: () => keys("mcp_calls"),
      node: () => of((e) => e.node),
    }[name] || (headerOf(name) ? () => of((e) => (e.request.headers || {})[headerOf(name)]).filter((v) => v !== "[redacted]") : null) || lookupValues(name, of);
    return pick ? [...new Set(pick().filter(Boolean).map(String))] : [];
  }

  // A lookup field's values: found or not_found for its service's marker,
  // true or false, the definition's words, else what the decisions on the
  // page say.
  function lookupValues(name, of) {
    for (const d of looked.defs.values()) {
      if (name === d.key) return () => ["found", "not_found"];
      const f = (d.fields || []).find((x) => x.key === name);
      if (!f) continue;
      if (f.type === "bool") return () => ["true", "false"];
      if (f.enum && f.enum.length) return () => f.enum;
      return () => of((e) => {
        const l = ((e.request.client || {}).lookups || {})[d.id];
        return l && l.found && l.values ? l.values[f.name] : null;
      }).flat();
    }
    return null;
  }

  // The searches that worked, newest first, in this browser only.
  const RECENT_KEY = "tempeh-recent-queries";
  function recentQueries() {
    try {
      const v = JSON.parse(localStorage.getItem(RECENT_KEY) || "[]");
      return Array.isArray(v) ? v.filter((s) => typeof s === "string").slice(0, 6) : [];
    } catch { return []; }
  }
  function rememberQuery(q) {
    if (!q) return;
    try { localStorage.setItem(RECENT_KEY, JSON.stringify([q, ...recentQueries().filter((s) => s !== q)].slice(0, 6))); } catch { /* private window */ }
  }

  // A query still being typed waits for Enter, and says why: one that ends
  // in a field's colon, in AND, OR or NOT, or in + - !, or leaves a quote,
  // a group or a range open would only fail. "" for one that can run.
  function unfinished(s) {
    s = s.trimEnd();
    const m = /(^|[\s(])(AND|OR|NOT|&&|\|\|)$/.exec(s);
    if (m) return tr("{word} needs a clause after it", { word: m[2] });
    if (/[A-Za-z_][\w.-]*:$/.test(s)) return tr("{field} needs a value", { field: s.slice(s.search(/[A-Za-z_][\w.-]*:$/)) });
    // headers.x-sc while it is typed: a header's name still waiting for its colon, not a word to find.
    if (/(^|[\s(])[-+!]?headers?\.[\w.-]*$/i.test(s)) return tr("{field} needs a header's name, then a colon", { field: s.slice(s.search(/headers?\.[\w.-]*$/i)) });
    if (/[+!<>=]$/.test(s) || /(^|[\s(])-$/.test(s)) return tr("{sign} needs what follows it", { sign: s.slice(-1) });
    let quote = false, group = 0, range = 0;
    for (let i = 0; i < s.length; i++) {
      const c = s[i];
      if (c === BS) i++;
      else if (c === '"') quote = !quote;
      else if (quote) continue;
      else if (c === "(") group++;
      else if (c === ")") group--;
      else if (c === "[" || c === "{") range++;
      else if (c === "]" || c === "}") range--;
    }
    return quote ? tr("a quote is open") : group > 0 ? tr("a ( is open") : range > 0 ? tr("a range is open") : "";
  }

  // The query takes effect: the list, its URL and what it adds up to.
  function setQuery(v) {
    v = String(v).trim().slice(0, 1000);
    state.draft = "";
    if ($("q").value.trim() !== v) $("q").value = v;
    if (v === state.q && !state.qError) {
      renderNote();
      return;
    }
    state.q = v;
    state.event = "";
    resetPaging();
    syncURL();
    pending($("ledger"), 8);
    loadEvents();
  }

  // The suggestions, a combobox's listbox under the field: the fields as
  // a word is typed, a field's values after its colon, the recent searches
  // in an empty field.
  const suggest = { items: [], active: -1 };
  function suggestions() {
    const input = $("q"), s = input.value, at = input.selectionStart ?? s.length;
    if (input.selectionEnd !== at) return [];
    if (!s.trim()) return recentQueries().map((q) => ({ label: q, note: tr("recent"), apply: () => { input.value = q; setQuery(q); } }));
    const before = s.slice(0, at);
    if ((before.match(/(^|[^\\])"/g) || []).length % 2) return []; // inside a phrase
    let start = at;
    while (start > 0 && !/[\s(]/.test(s[start - 1])) start--;
    const word = s.slice(start, at);
    const m = /^([-+!]?)([A-Za-z_][\w.-]*)(?::(.*))?$/.exec(word);
    if (!m) return [];
    const [, mod, name, value] = m;
    const put = (text, done) => () => {
      const after = s.slice(at).replace(/^[^\s()]*/, "");
      input.value = s.slice(0, start) + text + (done && !after.startsWith(" ") ? " " : "") + after;
      const caret = start + text.length + (done ? 1 : 0);
      input.setSelectionRange(caret, caret);
      if (done) setQuery(input.value);
      openSuggest();
    };
    if (value === undefined && /^headers?\./i.test(name)) {
      // A header's name: those the decisions on the page carried, without the ones never kept.
      const typed = name.slice(name.indexOf(".") + 1).toLowerCase();
      const seen = [...new Set(state.events.flatMap((e) => Object.keys(e.request.headers || {})))]
        .filter((k) => k !== OMITTED_HEADER && /^[a-z0-9_.-]{1,64}$/.test(k) && k.startsWith(typed) && k !== typed).sort().slice(0, 8);
      return seen.length ? seen.map((k) => ({ label: "headers." + k + ":", note: usualHeader(k) ? tr("usual") : "", apply: put(mod + "headers." + k + ":", false) }))
        : [{ label: "headers.<name>:", note: tr("a request header, by its name: headers.via"), hint: true }];
    }
    if (value === undefined) {
      if (KEYWORDS.includes(name)) return [];
      const n = name.toLowerCase();
      const hdr = "headers.".startsWith(n) || n.startsWith("header") ? [{ label: "headers.", note: tr("a request header, by its name: headers.via"), apply: put(mod + "headers.", false) }] : [];
      return shownFields().filter(([f, a]) => f.startsWith(n) || a.startsWith(n) || n.length > 2 && f.includes(n))
        .slice(0, 8 - hdr.length).map(([f, a, note]) => ({ label: f + ":", note: a ? tr("{note}; or {alias}", { note, alias: a + ":" }) : note, apply: put(mod + f + ":", false) })).concat(hdr);
    }
    const field = fieldOf(name);
    if (!field || field[3] && !optIn[field[3]] || /^[([{"<>]/.test(value)) return []; // an opt-in that is off offers nothing
    const v = value.toLowerCase();
    const values = fieldValues(field[0])
      .filter((x) => x.toLowerCase().includes(v) && x.toLowerCase() !== v)
      .sort((a, b) => Number(b.toLowerCase().startsWith(v)) - Number(a.toLowerCase().startsWith(v)))
      .slice(0, 8)
      .map((x) => ({ label: name + ":" + quoteQ(x), note: field[0] === "rules" ? state.rules.get(x) || "" : "", apply: put(mod + name + ":" + quoteQ(x), true) }));
    // None the page has seen: what the field holds, so the value can be typed.
    return values.length || value ? values : [{ label: field[0] + ":", note: field[2], hint: true }];
  }

  function openSuggest() {
    const input = $("q"), list = $("q-suggest");
    const all = document.activeElement === input ? suggestions() : [];
    suggest.items = all.filter((it) => !it.hint); // a hint is read, not picked
    suggest.active = -1;
    list.hidden = all.length === 0;
    input.setAttribute("aria-expanded", String(!list.hidden));
    input.removeAttribute("aria-activedescendant");
    const row = (it, attrs) => el("li", { ...attrs, onmousedown: (ev) => ev.preventDefault() }, // the field keeps the focus
      el("span", { class: "suggest__label" }, clean(it.label)), it.note ? el("span", { class: "suggest__note" }, clean(it.note)) : null);
    list.replaceChildren(...all.map((it) => it.hint
      ? row(it, { role: "option", class: "suggest__item suggest__item--hint", "aria-disabled": "true" })
      : row(it, { id: "q-opt-" + suggest.items.indexOf(it), role: "option", class: "suggest__item", "aria-selected": "false", onclick: () => it.apply() })));
  }

  function closeSuggest() {
    suggest.items = [];
    $("q-suggest").hidden = true;
    $("q").setAttribute("aria-expanded", "false");
    $("q").removeAttribute("aria-activedescendant");
  }

  function moveSuggest(by) {
    const n = suggest.items.length;
    if (!n) return;
    suggest.active = (suggest.active + 1 + by + n + 1) % (n + 1) - 1; // past either end: back in the field
    const items = $("q-suggest").children;
    for (let i = 0; i < n; i++) items[i].setAttribute("aria-selected", String(i === suggest.active));
    if (suggest.active < 0) $("q").removeAttribute("aria-activedescendant");
    else {
      $("q").setAttribute("aria-activedescendant", "q-opt-" + suggest.active);
      items[suggest.active].scrollIntoView({ block: "nearest" });
    }
  }

  // Under the field: how many match, why the query does not read, or how
  // to write one.
  function renderNote() {
    const note = $("q-note"), input = $("q");
    if (state.qError) input.setAttribute("aria-invalid", "true");
    else input.removeAttribute("aria-invalid");
    note.classList.toggle("is-error", !!state.qError && !state.draft);
    // A query being typed has not run: the list is the last one that did.
    $("ledger").classList.toggle("is-behind", !!state.draft);
    const older = state.history && !state.hist ? el("button", { type: "button", class: "link", onclick: searchOlder }, tr("search {source} for older ones", { source: historyName() })) : null;
    if (state.draft) {
      note.replaceChildren(tr("Not run yet: {why}. Enter runs it.", { why: clean(state.draft) }));
    } else if (state.qError) {
      // The reason alone; the fields are in the syntax list.
      const [why, rest] = state.qError.split("; the fields: ");
      note.replaceChildren(...(rest
        ? trn("The query does not read: {why}. {fields}", { why: clean(why), fields: el("button", { type: "button", class: "link", onclick: () => openHelp(true) }, tr("see the fields")) })
        : [tr("The query does not read: {why}", { why: clean(why) })]));
    } else if (state.hist) {
      note.replaceChildren(tr("Older than the decisions in memory, from {source}.", { source: historyName() }));
    } else if (filtered()) {
      const n = state.total || 0;
      // None: the list says so, with the ways out.
      note.replaceChildren(n ? (n === 1 ? tr("{n} decision in memory matches", { n: fmt(n) }) : tr("{n} decisions in memory match", { n: fmt(n) })) + (older ? "; " : ".") : "", n ? older || "" : "");
    } else {
      note.replaceChildren(tr("Words, field:value, AND, OR and NOT."));
    }
  }

  function openHelp(open) {
    $("q-help-toggle").setAttribute("aria-expanded", String(open));
    $("q-help").hidden = !open;
    if (open) $("q-fields").scrollIntoView({ block: "nearest" });
  }

  function searchOlder() {
    state.hist = { cursor: "", stack: [], next: "" };
    afterPage();
  }

  // The query failed to parse: the field says why, and the list waits for
  // a query that reads instead of trying the same one again.
  function queryFailed(msg) {
    state.qError = msg;
    state.events = [];
    state.total = 0;
    state.event = "";
    renderWhy();
    renderNote();
    renderGroupShare();
    empty($("ledger"), tr("No decisions until the query reads."), tr("Change it above, or clear it."),
      el("div", { class: "state__acts" }, el("button", { type: "button", class: "btn", onclick: () => { setQuery(""); $("q").focus(); } }, tr("clear the search"))));
    $("focus").hidden = true;
  }

  // What to mark in the rows: the query's words anywhere, a field's value
  // in the column that shows it. Only what the query looks for: nothing
  // after NOT or -, and of a pattern its longest literal part.
  const MARK_COLS = {
    client_ip: ["client"], http_host: ["request", "host"], path: ["request"], query: ["request"], method: ["request"],
    reason: ["reason"], rules: ["reason"], ja4: ["ja4"],
  };
  function queryMarks(q) {
    const any = [], cols = {};
    let not = false;
    for (let t of q.match(/[-+!]?(?:[A-Za-z_][\w.-]*:)?(?:"(?:[^"\\]|\\.)*"|[^\s()"]+)/g) || []) {
      if (["AND", "OR", "&&", "||"].includes(t)) continue;
      if (t === "NOT") { not = true; continue; }
      if (not || /^[-!]/.test(t)) { not = false; continue; }
      t = t.replace(/^\+/, "");
      let field = null;
      const m = /^([A-Za-z_][\w.-]*):(.*)$/.exec(t);
      if (m && fieldOf(m[1])) [field, t] = [fieldOf(m[1])[0], m[2]];
      if (/^[[{<>]/.test(t)) continue;
      if (t.startsWith('"')) t = t.slice(1, -1).replace(/\\(.)/g, "$1");
      const piece = t.split(/[*?]/).sort((a, b) => b.length - a.length)[0].toLowerCase();
      if (piece.length < 2) continue;
      if (!field) any.push(piece);
      else for (const c of MARK_COLS[field] || []) (cols[c] ||= []).push(piece);
    }
    return (col) => any.concat(cols[col] || []);
  }

  // text with the words marked, as text nodes and <mark>s: nothing the
  // decision holds is read as markup.
  function marked(text, words) {
    if (!text || !words.length) return text;
    const low = text.toLowerCase(), out = [];
    let i = 0;
    while (i < text.length) {
      let at = -1, len = 0;
      for (const w of words) {
        const j = low.indexOf(w, i);
        if (j >= 0 && (at < 0 || j < at || j === at && w.length > len)) [at, len] = [j, w.length];
      }
      if (at < 0) break;
      if (at > i) out.push(text.slice(i, at));
      out.push(el("mark", {}, text.slice(at, at + len)));
      i = at + len;
    }
    out.push(text.slice(i));
    return out;
  }

  function renderQueryHelp() {
    // A field and its short name, each a button that adds itself.
    full($("q-fields"), shownFields().map(([f, a, note]) => el("li", {},
      el("button", { type: "button", class: "link", title: note, onclick: () => insertField(f) }, f + ":"),
      a ? [" ", el("button", { type: "button", class: "link link--alias", title: tr("{note} (short for {field})", { note, field: f }), onclick: () => insertField(a) }, a + ":")] : null)),
      // A request header, by its name: the field's name ends in the header's.
      el("li", {}, el("button", { type: "button", class: "link", title: tr("a request header, by its name: headers.via"), onclick: () => insertField("headers.", "") }, "headers.<name>:")));
  }

  // A field from the list goes at the end of the query, ready for its value
  // (or, for headers., its header's name).
  function insertField(f, colon = ":") {
    const input = $("q"), s = input.value.trimEnd();
    input.value = (s ? s + " " : "") + f + colon;
    input.focus();
    input.setSelectionRange(input.value.length, input.value.length);
    openSuggest();
  }

  // ---- the time the list shows ------------------------------------------------

  // What the time menu offers: windows that move with the clock.
  const TIME_PRESETS = [[">=now-15m", tr("last 15 minutes")], [">=now-1h", tr("last hour")], [">=now-6h", tr("last 6 hours")],
    [">=now-24h", tr("last 24 hours")], [">=now-7d", tr("last 7 days")], [">=now-30d", tr("last 30 days")]];

  // A time of a filter as this browser's clock shows it: one the menu or a
  // trace wrote (2026-11-30T14:00, or 2026-11-30T13:00:00Z), else as typed.
  function timeShown(s) {
    if (!/^\d{4}-\d\d-\d\dT\d\d:\d\d(:\d\d)?Z?$/.test(s)) return clean(s);
    const d = new Date(s);
    return isNaN(d) ? clean(s) : d.toLocaleString(LOC, { dateStyle: "short", timeStyle: /:\d\d:\d\dZ?$/.test(s) ? "medium" : "short", hourCycle: "h23" });
  }

  // A time filter in words.
  function timeName(v) {
    const preset = TIME_PRESETS.find(([k]) => k === v);
    if (preset) return preset[1];
    let m = /^\[(\S+) TO (\S+)\]$/.exec(v);
    if (m) {
      // The same day twice says the end's clock only.
      const a = new Date(m[1]), b = new Date(m[2]), sec = /:\d\d:\d\dZ?$/.test(m[2]);
      const sameDay = !isNaN(a) && !isNaN(b) && a.toDateString() === b.toDateString() && /T/.test(m[2]);
      return timeShown(m[1]) + " – " + (sameDay ? b.toLocaleTimeString(LOC, { timeStyle: sec ? "medium" : "short", hourCycle: "h23" }) : timeShown(m[2]));
    }
    if ((m = /^>=(\S+)$/.exec(v))) return tr("from {time}", { time: timeShown(m[1]) });
    if ((m = /^<=(\S+)$/.exec(v))) return tr("until {time}", { time: timeShown(m[1]) });
    return clean(v);
  }

  // A time picked: the list starts over at its newest, in memory, or with
  // older, at the newest the log system holds of that time.
  function setTime(v, older = false) {
    if (state.time === v && !older) return;
    state.time = v;
    const menu = $("ledger-time");
    if (menu.open) { // closed, the focus goes back to its button, not to the page
      const inside = menu.contains(document.activeElement);
      menu.open = false;
      if (inside) menu.querySelector("summary").focus();
    }
    if (state.page !== "decisions") setPage("decisions", false);
    state.event = "";
    resetPaging();
    if (older && state.history) state.hist = { cursor: "", stack: [], next: "" };
    syncURL();
    renderScope();
    loadEvents();
  }

  // datetime-local's value (2026-11-30T14:00) is this browser's clock, as
  // ?tz= tells the API; seconds, when the field shows them, are cut.
  const localValue = (s) => (/^(\d{4}-\d\d-\d\dT\d\d:\d\d)/.exec(s) || [])[1] || "";

  function renderTimeMenu() {
    $("ledger-time").querySelector("summary").classList.toggle("is-set", !!state.time);
    morph($("ledger-time-presets"), [
      ...TIME_PRESETS.map(([v, label]) => el("button", { key: v, type: "button", class: "link", "aria-pressed": String(state.time === v), onclick: () => setTime(v) }, label)),
      el("button", { key: ":any", type: "button", class: "link", "aria-pressed": String(!state.time), onclick: () => setTime("") }, tr("any time")),
    ]);
    // The range the filter names, when the menu wrote it, fills the fields.
    const m = /^\[(\S+) TO (\S+)\]$/.exec(state.time) || [];
    const from = $("time-from"), to = $("time-to");
    if (document.activeElement !== from) from.value = /^\d{4}-\d\d-\d\dT\d\d:\d\d$/.test(m[1] || "") ? m[1] : (/^>=(\d{4}-\d\d-\d\dT\d\d:\d\d)$/.exec(state.time) || [])[1] || "";
    if (document.activeElement !== to) to.value = /^\d{4}-\d\d-\d\dT\d\d:\d\d$/.test(m[2] || "") ? m[2] : (/^<=(\d{4}-\d\d-\d\dT\d\d:\d\d)$/.exec(state.time) || [])[1] || "";
  }

  $("ledger-time-range").addEventListener("submit", (ev) => {
    ev.preventDefault();
    let from = localValue($("time-from").value), to = localValue($("time-to").value);
    if (from && to && from > to) [from, to] = [to, from]; // the same form: they compare as text
    setTime(from && to ? "[" + from + " TO " + to + "]" : from ? ">=" + from : to ? "<=" + to : "");
  });

  // The minutes around a decision, from its trace: what else happened then,
  // read where the decision came from (memory, or the log system).
  function timeAround(e) {
    const t = new Date(e.request.time);
    if (isNaN(t)) return;
    const iso = (d) => d.toISOString().replace(/\.\d+Z$/, "Z");
    setTime("[" + iso(new Date(t.getTime() - 5 * 60e3)) + " TO " + iso(new Date(t.getTime() + 5 * 60e3)) + "]", !!e.history);
  }

  function renderScope() {
    const scope = $("scope");
    const parts = [];
    if (state.ip) parts.push([tr("client"), clean(state.ip), () => { state.ip = ""; }]);
    if (state.rule) parts.push([tr("rule"), clean(state.rules.get(state.rule) || state.rule), () => { state.rule = ""; }]);
    if (state.country) parts.push([tr("country"), country(state.country, true), () => { state.country = ""; }]);
    if (state.asn) parts.push([tr("network"), "AS" + state.asn, () => { state.asn = ""; }]);
    if (state.path) parts.push([tr("path"), clean(state.path), () => { state.path = ""; }]);
    if (state.mcp) parts.push(["MCP", clean(state.mcp), () => { state.mcp = ""; }]);
    if (state.bot || state.verified) {
      parts.push([tr("bot"), (state.bot ? clean(state.bot) : tr("any")) + (state.verified ? " (" + VERIFIED_NAME[state.verified] + ")" : ""), () => { state.bot = ""; state.verified = ""; }]);
    }
    if (state.api || state.op) {
      parts.push(["API", (state.api ? clean(state.api) : tr("any")) + (state.op === "unknown" ? tr(", not in its document") : state.op ? ": " + clean(state.op) : ""), () => { state.api = ""; state.op = ""; }]);
    }
    if (state.backend) parts.push([tr("route"), state.backend === "-" ? tr("main upstream") : clean(state.backend), () => { state.backend = ""; }]);
    if (state.category) parts.push([tr("category"), clean(catName(state.category === "unknown" ? "" : state.category)), () => { state.category = ""; }]);
    if (state.status) parts.push([tr("response"), clean(statusName(state.status)), () => { state.status = ""; }]);
    if (state.time) parts.push([tr("time"), timeName(state.time), () => { state.time = ""; }]);
    renderTimeMenu();
    scope.hidden = parts.length === 0;
    // Beside the query, as Kibana sets its filters: each one a pill that
    // goes with its button.
    morph(scope, parts.map(([kind, value, clear]) => {
      const code = el("code", {}, value);
      return el("span", { class: "scope__item" },
        el("span", { class: "scope__kind" }, kind), " ", code,
        el("button", {
          type: "button", class: "scope__clear", "aria-label": tr("Remove the filter {kind} {value}", { kind, value: code.textContent }), title: tr("Remove this filter"),
          onclick: () => {
            clear(); resetPaging(); state.event = ""; syncURL(); renderScope(); loadEvents();
            const left = scope.querySelector(".scope__clear");
            (left || $("q")).focus({ preventScroll: true });
          },
        }, svg("svg", { class: "icon", viewBox: "0 0 16 16", width: "12", height: "12", "aria-hidden": "true", focusable: "false" },
          svg("path", { d: "M3.5 2.1 8 6.6l4.5-4.5 1.4 1.4L9.4 8l4.5 4.5-1.4 1.4L8 9.4l-4.5 4.5-1.4-1.4L6.6 8 2.1 3.5z" }))));
    }));
  }

  // The decisions' columns: action always shows (without the request it
  // is the button that picks a row), the others can be switched on and
  // off; the choice stays in this browser.
  const COLS_KEY = "tempeh-ledger-cols";
  const LEDGER_COLS = [
    ["time", tr("time"), true], ["score", tr("score"), true], ["client", tr("client"), true], ["request", tr("request"), true], ["reason", tr("reason"), true],
    ["status", tr("status"), false], ["host", tr("host"), false], ["category", tr("category"), false],
    ["bot_score", tr("bot score"), false], ["cost", tr("cost"), false], ["ja4", "JA4", false], ["worker", tr("worker"), false],
  ];
  const ledgerCols = (() => {
    let saved = {};
    try { saved = JSON.parse(localStorage.getItem(COLS_KEY) || "{}"); } catch { /* private window */ }
    return Object.fromEntries(LEDGER_COLS.map(([k, , on]) => [k, k in saved ? !!saved[k] : on]));
  })();
  // Columns that do not fit the table's width are left out, the least
  // useful first, so the table never scrolls sideways; the menu says which.
  const COLS_DROP = ["worker", "ja4", "cost", "bot_score", "category", "host", "status", "reason", "score", "time"];
  let colsDropped = [];
  function fitColumns() {
    const wrap = $("ledger").querySelector(".table-wrap");
    if (!wrap) return;
    for (const n of wrap.querySelectorAll(".col-off")) n.classList.remove("col-off");
    const dropped = [];
    for (const k of COLS_DROP) {
      if (wrap.scrollWidth <= wrap.clientWidth) break;
      const cells = wrap.querySelectorAll('[data-col="' + k + '"]');
      if (!cells.length) continue;
      for (const n of cells) n.classList.add("col-off");
      dropped.push(k);
    }
    if (dropped.join() !== colsDropped.join()) {
      colsDropped = dropped;
      renderColChooser();
    }
  }
  let fitFrame = 0;
  addEventListener("resize", () => {
    cancelAnimationFrame(fitFrame);
    fitFrame = requestAnimationFrame(fitColumns);
  });

  function renderColChooser() {
    full($("ledger-cols-list"), LEDGER_COLS.map(([k, label]) => el("label", { class: "check" },
      el("input", { type: "checkbox", checked: ledgerCols[k], onchange: (ev) => {
        ledgerCols[k] = ev.target.checked;
        try { localStorage.setItem(COLS_KEY, JSON.stringify(ledgerCols)); } catch { /* private window */ }
        renderLedger();
      } }), label, ledgerCols[k] && colsDropped.includes(k) ? el("span", { class: "meta", title: tr("Left out: the table has no room for it at this width") }, " " + tr("no room")) : null)));
  }

  function renderLedger() {
    const list = state.events;
    renderGroupShare();
    renderNote();
    if (!list.length && state.hist) {
      empty($("ledger"), filtered() || state.action !== "all" ? tr("Nothing older in {source} matches.", { source: historyName() }) : tr("Nothing older in {source}.", { source: historyName() }),
        tr("It reaches back events.history.max_age (30 days by default), and holds what log shipping sent."), backToMemory());
      return;
    }
    if (!list.length) {
      if (state.before) {
        empty($("ledger"), tr("This page is no longer in memory."), tr("Newer decisions pushed it out of the ring buffer."),
          el("button", { type: "button", class: "btn", onclick: () => { resetPaging(); syncURL(); loadEvents(); } }, tr("back to the newest")));
        return;
      }
      const [title, hint] = ACTION_EMPTY[state.action];
      if (!filtered()) {
        empty($("ledger"), title, hint);
        return;
      }
      const pills = FILTERS.some((k) => k !== "q" && state[k]);
      const btn = (label, onclick) => el("button", { type: "button", class: "btn", onclick }, label);
      empty($("ledger"), tr("No decision in memory matches."),
        state.history ? tr("Older decisions are in {source}.", { source: historyName() }) : tr("The search covers the decisions in memory, events.ring of them on each worker."),
        el("div", { class: "state__acts" },
          state.history ? btn(tr("search {source}", { source: historyName() }), searchOlder) : null,
          state.q ? btn(tr("clear the search"), () => { setQuery(""); $("q").focus(); }) : null,
          pills ? btn(tr("remove the filters"), () => {
            for (const k of FILTERS) if (k !== "q") state[k] = "";
            resetPaging(); state.event = ""; syncURL(); renderScope(); pending($("ledger"), 8); loadEvents();
          }) : null));
      return;
    }
    const hl = queryMarks(state.q);
    const rows = list.map((e) => {
      const r = e.request, d = e.decision;
      const select = () => {
        selectEvent(e.request.id);
        if (stacked.matches) $("why").scrollIntoView({ block: "start" });
      };
      const c = r.client || {}, on = ledgerCols;
      return el("tr", { key: r.id, "aria-current": r.id === state.event ? "true" : null, onclick: select },
        on.time ? el("td", { "data-col": "time", class: "nowrap num" }, clock(r.time)) : null,
        el("td", { class: "act-" + d.action }, on.request ? shown("did", d.action) : el("button", { type: "button", class: "link",
          title: clean(r.method + " " + r.host + uri(r)), onclick: (ev) => { ev.stopPropagation(); select(); } }, shown("did", d.action)),
        d.shadow_action !== d.action ? el("span", { class: "meta" }, " / " + shown("did", d.shadow_action)) : null),
        on.score ? el("td", { "data-col": "score", class: "num" }, String(d.score)) : null,
        on.status ? el("td", { "data-col": "status", class: "num nowrap", title: r.status ? statusName(r.status) : tr("no response") }, r.status ? String(r.status) : "–") : null,
        on.client ? el("td", { "data-col": "client" }, el("span", { class: "client" }, flag(c.country),
          el("span", { class: "clip clip--client", title: clean(r.client_ip) }, marked(clean(r.client_ip), hl("client"))))) : null,
        on.request ? el("td", { "data-col": "request", class: "req" }, el("button", { type: "button", class: "link clip", title: clean(r.method + " " + r.host + uri(r)),
          onclick: (ev) => { ev.stopPropagation(); select(); } }, marked(clean(r.method + " " + uri(r) + (state.host || on.host ? "" : "  " + r.host)), hl("request")))) : null,
        on.host ? el("td", { "data-col": "host", class: "host-cell" }, el("span", { class: "clip", title: clean(r.host) }, marked(clean(r.host), hl("host")))) : null,
        on.category ? el("td", { "data-col": "category", class: "nowrap meta" }, clean(shown("category", c.category || ""))) : null,
        on.bot_score ? el("td", { "data-col": "bot_score", class: "num" }, c.bot_score != null ? String(c.bot_score) : "") : null,
        on.cost ? el("td", { "data-col": "cost", class: "num" }, r.cost_spent || r.cost ? String(r.cost_spent || r.cost) : "") : null,
        on.ja4 ? el("td", { "data-col": "ja4" }, el("span", { class: "clip clip--short", title: clean((r.tls || {}).ja4 || "") }, marked(clean((r.tls || {}).ja4 || ""), hl("ja4")))) : null,
        on.worker ? el("td", { "data-col": "worker", class: "nowrap meta" }, clean(e.node || "")) : null,
        on.reason ? el("td", { "data-col": "reason" }, el("span", { class: "clip clip--short", title: clean(d.reason) }, marked(clean(d.reason), hl("reason")))) : null);
    });
    const on = ledgerCols;
    const from = state.offset + 1, to = state.offset + list.length;
    // Another page size starts at the newest again: the cursors are for pages of the old one.
    const size = () => sizePick("decisions", PAGE, () => { resetPaging(); afterPage(); });
    full($("ledger"),
      el("div", { class: "table-wrap" }, el("table", {},
        el("thead", {}, el("tr", {},
          on.time ? el("th", { "data-col": "time", scope: "col" }, tr("time")) : null, el("th", { scope: "col" }, tr("action")),
          on.score ? el("th", { "data-col": "score", scope: "col", class: "num" }, tr("score")) : null,
          on.status ? el("th", { "data-col": "status", scope: "col", class: "num" }, tr("status")) : null,
          on.client ? el("th", { "data-col": "client", scope: "col" }, tr("client")) : null,
          on.request ? el("th", { "data-col": "request", scope: "col" }, tr("request")) : null,
          on.host ? el("th", { "data-col": "host", scope: "col" }, tr("host")) : null,
          on.category ? el("th", { "data-col": "category", scope: "col" }, tr("category")) : null,
          on.bot_score ? el("th", { "data-col": "bot_score", scope: "col", class: "num", title: tr("How likely the client is automated, 0 to 100") }, tr("bot")) : null,
          on.cost ? el("th", { "data-col": "cost", scope: "col", class: "num" }, tr("cost")) : null,
          on.ja4 ? el("th", { "data-col": "ja4", scope: "col" }, "JA4") : null,
          on.worker ? el("th", { "data-col": "worker", scope: "col" }, tr("worker")) : null,
          on.reason ? el("th", { "data-col": "reason", scope: "col" }, tr("reason")) : null)),
        el("tbody", {}, rows))),
      state.hist ? [
        el("p", { class: "meta" }, tr("Older than the decisions in memory, read back from {source}.", { source: historyName() }) + " ", backToMemory()),
        pager(tr("Decision pages"), 0, 0, 0,
          () => { if (state.hist.stack.length) state.hist.cursor = state.hist.stack.pop(); else state.hist = null; afterPage(); },
          state.hist.next ? () => { state.hist.stack.push(state.hist.cursor); state.hist.cursor = state.hist.next; afterPage(); } : null, size()),
      ] : [
        pager(tr("Decision pages"), from, to, state.total,
          state.before ? () => { state.before = state.cursors.pop() || ""; afterPage(); } : null,
          to < state.total ? () => { state.cursors.push(state.before); state.before = list[list.length - 1].request.id; afterPage(); } : null, size()),
        to >= state.total && state.history ? el("p", { class: "meta" }, tr("That is the oldest in memory.") + " ",
          el("button", { type: "button", class: "btn", onclick: () => { state.hist = { cursor: "", stack: [], next: "" }; afterPage(); } },
            tr("older, from {source}", { source: historyName() }))) : null,
        to >= state.total && !state.history && state.historyOff ? el("p", { class: "flag-note" },
          tr("Older decisions are not read back: {why}. Fix events.history and restart tempeh.", { why: clean(state.historyOff) })) : null,
      ]);
    fitColumns();
  }

  function afterPage() {
    state.event = "";
    syncURL();
    pending($("ledger"), 8);
    loadEvents().then(() => $("h-decisions").scrollIntoView({ block: "start" }));
  }

  // While the pointer is on the list, new decisions wait instead of moving
  // the row under it.
  const hovering = matchMedia("(hover: hover)");
  const holding = () => hovering.matches && $("ledger").matches(":hover");

  async function loadEvents(live) {
    await Promise.all([loadLedger(live), loadFocus()]);
  }

  async function loadLedger(live) {
    if (state.hist) {
      if (live) return; // older decisions do not change: no search every refresh
      const gen = ++state.ledgerGen;
      try {
        const { body } = await fetchJSON(historyPath());
        if (gen !== state.ledgerGen || !state.hist) return;
        if (body && body.error) throw new Error(body.error);
        state.hist.next = (body && body.cursor) || "";
        const evs = (body && body.events) || [];
        showEvents({ events: evs, total: evs.length, offset: 0 }, false, new Set());
      } catch (err) {
        if (gen !== state.ledgerGen) return;
        if (/^(q|time|tz): /.test(err.message)) { queryFailed(err.message.replace(/^q: /, "")); return; }
        empty($("ledger"), tr("Could not read the older decisions: {error}", { error: clean(err.message) }),
          tr("events.history says where they are read from; the token needs search rights on the stream."), backToMemory());
      }
      return;
    }
    const gen = ++state.ledgerGen;
    try {
      const { body, headers } = await fetchJSON(eventsPath());
      if (gen !== state.ledgerGen) return;
      const next = { events: body || [], total: +headers.get("X-Total-Count") || (body || []).length, offset: +headers.get("X-Offset") || 0 };
      const known = new Set(state.events.map((e) => e.request.id));
      const added = next.events.filter((e) => !known.has(e.request.id)).length;
      if (live && added && state.events.length && holding()) {
        state.held = next;
        $("ledger-new").hidden = false;
        $("ledger-new").textContent = tr("{n} new", { n: fmt(added) });
        return;
      }
      showEvents(next, live, known);
    } catch (err) {
      if (gen !== state.ledgerGen) return;
      if (/^(q|time|tz): /.test(err.message)) { queryFailed(err.message.replace(/^q: /, "")); return; }
      if (live) stale($("ledger"), "api/events", err);
      else failed($("ledger"), "api/events", err);
      if ($("why").getAttribute("aria-busy")) empty($("why"), tr("No decision to explain yet."), tr("The trace appears once decisions load."));
    }
  }

  function showEvents(next, live, known) {
    state.held = null;
    state.qError = "";
    if (state.q && !live) rememberQuery(state.q);
    $("ledger-new").hidden = true;
    state.events = next.events;
    state.total = next.total;
    state.offset = next.offset;
    if (!state.event && state.events.length) state.event = state.events[0].request.id;
    if (live) {
      glide($("ledger"), renderLedger);
      if (known.size) for (const tr of $("ledger").querySelectorAll("tr[data-key]")) if (!known.has(tr.dataset.key)) tr.classList.add("fresh");
    } else {
      renderLedger();
    }
    renderWhy();
  }

  function selectEvent(id) {
    state.event = id;
    syncURL();
    for (const tr of $("ledger").querySelectorAll("tbody tr")) tr.removeAttribute("aria-current");
    const i = state.events.findIndex((e) => e.request.id === id);
    if (i >= 0) $("ledger").querySelectorAll("tbody tr")[i].setAttribute("aria-current", "true");
    renderWhy();
  }

  // ---- why -------------------------------------------------------------------

  async function renderWhy() {
    const node = $("why"), id = state.event;
    if (!id) {
      empty(node, tr("Pick a decision to see why."), tr("Every rule that matched, the points it added and what the client had been doing."));
      return;
    }
    let e = state.events.find((x) => x.request.id === id) || (state.traced && state.traced.request.id === id ? state.traced : null);
    if (!e) {
      try {
        e = await api("api/events/" + encodeURIComponent(id));
      } catch (err) {
        if (id === state.event) failed(node, "api/events/" + id, err);
        return;
      }
      if (id !== state.event) return;
    }
    state.traced = e;
    full(node, trace(e));
    traceText(id).catch(() => {}); // ready for the copy button
  }

  function matchTable(title, ms, e) {
    if (!ms || !ms.length) return null;
    return [
      el("h3", { class: "trace-head" }, title),
      el("div", { class: "table-wrap" }, el("table", {},
        el("thead", {}, el("tr", {}, el("th", { scope: "col" }, tr("effect")), el("th", { scope: "col", class: "opt" }, tr("mode")),
          el("th", { scope: "col", class: "opt" }, tr("source")), el("th", { scope: "col" }, tr("rule")))),
        el("tbody", {}, ms.map((m) => el("tr", { class: m.overruled ? "overruled" : null },
          el("td", { class: "effect" }, m.overruled ? [el("s", {}, effect(m)), " ", m.exception ? el("span", { class: "meta", title: clean(m.exception) }, tr("excepted")) : el("span", { class: "meta" }, tr("overruled"))] : effect(m)),
          el("td", { class: "nowrap opt" }, shown("mode", m.mode)),
          el("td", { class: "nowrap opt" }, m.source),
          el("td", { class: "rule-cell" }, el("button", { type: "button", class: "link clip", title: clean(m.title || m.rule), onclick: () => m.overruled ? filterQuery("overruled:" + quoteQ(m.rule)) : filterBy("rule", m.rule) }, clean(m.title || m.rule)),
            m.title ? el("span", { class: "meta clip" }, clean(m.rule)) : null,
            e && allowed.enabled && !m.overruled && (m.source === "policy" || m.source === "sigma")
              ? el("span", { class: "meta except-here" }, el("button", { type: "button", class: "link", "aria-expanded": String(excepting.id === e.request.id && excepting.rule === m.rule),
                title: tr("Except this rule where this request came: it keeps watching everywhere else"), onclick: () => exceptToggle(e, m) }, tr("except here"))) : null)))))),
    ];
  }

  function trace(e) {
    const r = e.request, d = e.decision, c = r.client || {};
    const facts = [
      [tr("request"), clean(r.method + " " + (r.scheme || "http") + "://" + r.host + uri(r) + "  " + r.proto)],
      [tr("time"), el("span", { class: "acts" }, stamp(r.time),
        el("button", { type: "button", class: "link", title: tr("Show the decisions of the ten minutes around this one"), onclick: () => timeAround(e) }, tr("±5 min")))],
      [tr("client"), el("span", { class: "acts" },
        el("button", { type: "button", class: "link clip", title: tr("Show this client's decisions"), onclick: () => filterBy("ip", r.client_ip) }, clean(r.client_ip)),
        allowed.enabled ? [
          sureButton(tr("ban 1h"), () => banValue("ip", r.client_ip, "1h", "from the decision " + r.id), "why-ban:" + r.id), // the reason is the ban's record: English
          sureButton(tr("forgive"), () => clientAction(r.client_ip, "forgive", tr("Forgave {client}: its reputation starts over.", { client: clean(r.client_ip) })), "why-forgive:" + r.id),
          sureButton(tr("always allow"), () => clientAction(r.client_ip, "allow", tr("Added a rule that lets {client} past every rule. Bans still apply.", { client: clean(r.client_ip) })), "why-allow:" + r.id),
        ] : null)],
    ];
    if (c.country) {
      // country_db: the GeoIP database places the client elsewhere than the proxy's header did.
      facts.push([tr("country"), el("span", { class: "acts" },
        el("button", { type: "button", class: "link", title: tr("Show decisions from this country"), onclick: () => filterBy("country", c.country) }, country(c.country, true)),
        c.country_db ? el("span", { class: "meta", title: tr("The proxy's country header and the GeoIP database disagree. A VPN often registers its addresses in one country and routes them from another.") },
          tr("the GeoIP database says"), " ", country(c.country_db, true)) : null)]);
    }
    if (c.onion) facts.push([tr("onion service"), tr("came through Tor: the address is the visitor's circuit, and a new circuit is a new client")]);
    if (c.asn) facts.push([tr("network"), el("button", { type: "button", class: "link", title: tr("Show decisions from this network"), onclick: () => filterBy("asn", c.asn) }, clean("AS" + c.asn + " " + (c.as_org || "")) + (c.hosting ? ", " + tr("rents out servers") : ""))]);
    // What the waiting room said, while one was open for the host.
    if (r.room && r.room.state) {
      const ROOM = { inside: tr("inside: it holds a place"), let_in: tr("let in now"), waiting: tr("waiting"), full: tr("full: no page to wait on, told to come back"), passed: tr("through, holding no place"), drawing: tr("waiting to be drawn by lot"), rejected: tr("full, and no queue: told to come back") };
      facts.push([tr("waiting room"), clean((ROOM[r.room.state] || r.room.state) +
        (r.room.ticket ? ", " + tr("ticket {n}", { n: fmt(r.room.ticket) }) : "") + (r.room.state === "waiting" ? ", " + tr("{n} ahead", { n: fmt(r.room.ahead || 0) }) : ""))]);
    }
    // What the named proxy's proof said (proxy_proof); the proof itself is a secret, never kept.
    const PROOF = { ok: ["ok", tr("its proof holds")], missing: ["warn", tr("no proof")], wrong: ["bad", tr("a wrong proof")] };
    const proof = r.proxy_proof && PROOF[r.proxy_proof] ? el("button", { type: "button", class: "link", title: tr("Show the decisions whose proof said the same"),
      onclick: () => filterQuery("proxy_proof:" + r.proxy_proof) }, mark(PROOF[r.proxy_proof][0], PROOF[r.proxy_proof][1])) : null;
    if (r.proxy || proof) {
      facts.push([tr("came through"), el("span", { class: "acts" },
        r.proxy ? el("button", { type: "button", class: "link", title: tr("Show the decisions that came through it"), onclick: () => filterQuery("proxy:" + r.proxy) }, Object.hasOwn(PROXY_NAMES, r.proxy) ? PROXY_NAMES[r.proxy] : tr("a trusted proxy"))
          : el("span", { class: "meta" }, tr("not taken as the named proxy's")),
        proof)]);
    }
    if (r.backend) facts.push([tr("route"), el("button", { type: "button", class: "link", title: tr("Show the decisions this route took"), onclick: () => filterBy("backend", r.backend) }, clean(r.backend))]);
    if (c.feeds && c.feeds.length) facts.push([tr("on the lists"), clean(c.feeds.join(", "))]);
    for (const id of Object.keys(c.lookups || {}).sort()) {
      facts.push([clean((looked.defs.get(id) || {}).title || id), lookupSays(id, c.lookups[id], r.client_ip)]);
    }
    if (r.login && r.login.attempt) {
      const l = r.login;
      const said = [];
      if (l.account) said.push(tr("account {account}", { account: clean(l.account) }));
      said.push(l.failed ? tr("failed") : tr("at {endpoint}", { endpoint: clean(l.endpoint) }));
      facts.push([tr("login"), said.join(", ") + "; " +
        tr("this client {tries} tries, {accounts} accounts, {failures} failures", { tries: clean(l.client_attempts), accounts: l.client_accounts || 0, failures: l.client_failures || 0 }) +
        (l.account ? "; " + tr("this account {clients} clients, {failures} failures", { clients: l.account_clients || 0, failures: l.account_failures || 0 }) : "")]);
      const place = loginPlace(l);
      if (place) facts.push([tr("for the account"), place]);
    }
    const sess = sessionFact(r.session);
    if (sess) facts.push([tr("session"), sess]);
    facts.push(
      [tr("category"), clean(shown("category", c.category) + (c.ua_family ? ", " + (c.ua_family === "other" ? tr("other") : c.ua_family) : "")) + (c.bot ? ", " + tr("bot {bot}", { bot: clean(c.bot) }) + " (" +
        (c.bot_verified ? tr("verified") : c.verifiable ? tr("not verified") : tr("unverifiable")) + ")" : "")],
      ["user-agent", clean(JSON.stringify((r.headers || {})["user-agent"] || ""))]);
    // A Cloudflare Worker that sent it names its zone (cloudflare-worker-relay).
    if ((r.headers || {})["cf-worker"]) facts.push([tr("sent by"), tr("a Cloudflare Worker of {zone}", { zone: clean(r.headers["cf-worker"]) })]);
    const hf = headersFact(r);
    if (hf) facts.push([tr("headers"), hf]);
    if (c.bot_score != null) { // older decisions have none
      facts.push([tr("bot score"), tr("{score} of 100", { score: c.bot_score }) + (c.bot_score >= 80 ? ", " + tr("automated") : c.bot_score < 20 ? ", " + tr("likely a person") : "")]);
    }
    if (c.operator) {
      const how = c.verified_by ? clean(c.verified_by.replace("_", " ")) : "";
      facts.push([tr("operator"), clean(c.operator + (c.ai_purpose ? ", " + c.ai_purpose : "")) +
        (how ? ", " + (c.signature_agent ? tr("verified by {how} from {agent}", { how, agent: clean(c.signature_agent) }) : tr("verified by {how}", { how })) : "") +
        (c.operator_rate_1m ? ", " + tr("{n} requests to this host in the last minute", { n: clean(c.operator_rate_1m) }) : "")]);
    }
    facts.push(...tlsFacts(r.tls, c, true));
    if (r.tcp && r.tcp.present) {
      facts.push(["tcp", clean(r.tcp.fingerprint) + ", " + (r.tcp.os ? clean(r.tcp.os) : tr("unknown stack")) + ", ttl " + clean(r.tcp.ttl) + " (" + tr("{n} hops", { n: clean(r.tcp.hops) }) + ")" +
        (r.tcp.rtt_ms ? ", " + tr("round trip {ms} ms", { ms: clean(r.tcp.rtt_ms) }) : "") + (c.rtt_gap_ms ? ", " + tr("{ms} ms more to the TLS end", { ms: clean(c.rtt_gap_ms) }) : "")]);
    }
    if (r.h2 && r.h2.present) {
      facts.push(["h2", clean(r.h2.fingerprint) + (r.h2.header_order && r.h2.header_order.length ? ", " + tr("headers {list}", { list: clean(r.h2.header_order.join(", ")) }) : "")]);
    }
    if (r.h1 && r.h1.present) {
      facts.push(["h1", clean(r.h1.fingerprint) + ", " + tr("headers {list}", { list: clean((r.h1.header_order || []).join(", ")) })]);
    }
    facts.push(...queryFact(r));
    if (r.body && r.body.type) {
      facts.push([tr("body"), clean(bodySummary(r.body))]);
    }
    if (r.robots) {
      facts.push(["robots.txt", r.robots === "disallow" ? tr("disallows this for {bot}", { bot: clean(c.bot) }) : tr("allows this for {bot}", { bot: clean(c.bot) })]);
    }
    if (r.mcp && r.mcp.endpoint) {
      const m = r.mcp;
      facts.push(["mcp", clean(m.endpoint + ", " + m.kind) +
        (m.tools && m.tools.length ? ", " + tr("tools {list}", { list: clean(m.tools.join(" ")) }) : m.methods && m.methods.length ? clean(", " + m.methods.join(" ")) : "") +
        (m.kind === "message" && !m.valid ? ", " + tr("not JSON-RPC") : "") + (m.session ? ", " + tr("in a session") : "") +
        (m.rate_1m ? ", " + tr("{n} messages in the last minute", { n: clean(m.rate_1m) }) : "")]);
    }
    if (r.api && r.api.name) {
      const a = r.api;
      facts.push(["api", el("span", {}, el("button", { type: "button", class: "link", title: a.unknown ? tr("Show the decisions its document lacks") : tr("Show this operation's decisions"),
        onclick: () => filterByAPI(a.name, a.unknown ? "unknown" : a.operation) }, clean(a.name) + ", " + (a.unknown === "path" ? tr("no such path in its OpenAPI document") :
        a.unknown === "method" ? tr("the path has no {method} in its OpenAPI document", { method: clean(r.method) }) : tr("operation {operation}", { operation: clean(a.operation) }))),
        (a.body_unchecked ? ", " + tr("body too large to check") : "") + (a.violations && a.violations.length ? clean(": " + a.violations.join("; ")) : ""))]);
    }
    // What the anomaly signal told the rules (anomalies.signal).
    const an = r.anomaly || {};
    if (an.host || an.route || (an.new || []).length) {
      const where = an.host && an.route ? tr("open on its host and route") : an.host ? tr("open on its host") : an.route ? tr("open on its route") : "";
      const NEW = { country: tr("country"), network: tr("network"), ja4: "JA4", ua_family: tr("user-agent family") };
      facts.push([tr("anomaly"), [
        where ? where + " (" + (an.metrics || []).map((m) => METRIC_WORDS[m] || clean(m)).join(", ") + ")" : "",
        (an.new || []).length ? (where ? "; " : "") + tr("new to the host: {kinds}", { kinds: an.new.map((k) => NEW[k] || clean(k)).join(", ") }) : "",
      ].join("")]);
    }
    if (r.swarm && r.swarm.id) {
      const s = r.swarm;
      facts.push([tr("swarm"), el("span", {}, el("button", { type: "button", class: "link", title: tr("Show this swarm's decisions"), onclick: () => filterBy("q", s.id) }, s.id),
        ", " + tr("{n} requests from {clients} clients in the last minute; spread {spread}, {cookieless} without cookie, {returning} returning, {refererless} without referer, {blocked} refused", {
          n: fmt(s.rate_1m), clients: fmt(s.ips_1m), spread: share(s.spread), cookieless: share(s.cookieless), returning: share(s.returning), refererless: share(s.refererless), blocked: share(s.blocked),
        }) + (s.cost_1m ? ", " + tr("cost {n}", { n: fmt(s.cost_1m) }) : ""))]);
    }
    if (c.net) {
      facts.push([tr("network"), clean(c.net) + ", " + tr("{n} requests from {clients} clients in the last minute; {alike} from {alikeClients} that look alike", {
        n: fmt(c.net_rate_1m), clients: fmt(c.net_clients_1m), alike: fmt(c.net_alike_rate_1m), alikeClients: fmt(c.net_alike_clients_1m),
      }) + (c.net_penalty ? ", " + tr("penalty {n}", { n: fmt(c.net_penalty) }) : "")]);
    }
    if (r.cost) {
      facts.push([tr("cost"), tr("{n} expected", { n: clean(r.cost) }) + (r.cost_spent ? ", " + tr("{n} spent", { n: clean(r.cost_spent) }) : "") +
        (r.route ? " (" + tr("route {route}", { route: clean(r.route) }) + ")" : "") + "; " + tr("{n} for this client in the last minute", { n: fmt(c.cost_1m) })]);
    }
    if (e.markdown) {
      const MARKDOWN = { converted: tr("the page went as Markdown"), native: tr("the upstream answered Markdown itself"),
        not_html: tr("not an HTML page: went as it was"), too_large: tr("larger than 2 MiB, or too costly to convert: went as HTML"), unread: tr("not readable as HTML: went as it was"),
        busy: tr("as many pages being converted as tempeh converts at once: went as HTML") };
      facts.push([tr("Markdown asked"), MARKDOWN[e.markdown] || clean(e.markdown)]);
    }
    if (!e.partial) {
      facts.push([tr("behaviour"), tr("{n} requests, {notFound} not found, {errors} errors, {paths} paths in the last minute; penalty {penalty}", {
        n: c.rate_1m, notFound: c.not_found_1m, errors: c.errors_1m, paths: c.distinct_paths_1m, penalty: (c.penalty || 0).toFixed(1),
      })]);
    } else if (c.penalty || c.rate_1m) {
      facts.push([tr("behaviour"), tr("{n} requests in the last minute; penalty {penalty}", { n: fmt(c.rate_1m || 0), penalty: (c.penalty || 0).toFixed(1) })]);
    }
    // Read back from the log system (events.history): this worker no
    // longer holds it, so what needs the decision in memory is left out.
    const hist = !!e.history;
    const from = hist ? el("p", { class: "meta" },
      (e.partial
        ? tr("Read back from {source}: only the fields log shipping sends. With include_event on the output that sends them, older decisions keep their whole trace.", { source: sourceName(e.history) })
        : tr("Read back from {source}.", { source: sourceName(e.history) })) + " ",
      e.link ? el("a", { href: e.link, target: "_blank", rel: "noopener noreferrer" }, tr("Open it there")) : null) : null;

    const verdict = el("p", { class: "verdict" }, el("span", { class: "act-" + d.action }, shown("did", d.action)), ", " + tr("score {score}", { score: d.score }),
      d.reason ? ", " + tr("reason {reason}", { reason: clean(d.reason) }) : "");
    // Only where the allow rule had the last word: a limit can still block what it trusts.
    const trusted = d.trusted && d.action === "allow" && [...(d.matches || []), ...(e.response_matches || [])].some((m) => m.overruled)
      ? el("p", { class: "meta" }, tr("Your allow rule “{rule}” decided: the other rules that matched did nothing, and count nowhere.", { rule: clean(((d.matches || []).find((m) => m.rule === d.trusted) || {}).title || d.trusted) }))
      : null;
    const shadow = d.shadow_action !== d.action || d.shadow_score !== d.score
      ? el("p", { class: "meta" }, tr("With shadow rules enforced: {action}, score {score}.", { action: shown("did", d.shadow_action), score: d.shadow_score }))
      : null;

    return el("div", { class: "well", key: r.id },
      hist ? null : el("div", { class: "prompt" },
        el("p", {}, el("span", { class: "prompt__sign", "aria-hidden": "true" }, "$ "), "tempeh ctl why ", el("span", { class: "prompt__arg" }, clean(r.id))),
        el("span", { class: "prompt__acts" },
          copyIcon(tr("Copy the command"), "copy", "tempeh ctl why " + r.id, tr("Copied the command.")),
          copyIcon(tr("Copy the whole trace, as tempeh ctl why prints it"), "trace", () => traceText(r.id), tr("Copied the trace of {id}.", { id: clean(r.id) })),
          el("button", { type: "button", class: "btn btn--icon btn--copy", "aria-pressed": String(quick.id === r.id), "aria-label": tr("Make a rule from this decision"),
            title: tr("Make a rule from this decision"), onclick: () => quickToggle(e) }, icon(ICONS.rule)),
          allowed.enabled && allowed.share ? el("button", { type: "button", class: "btn btn--icon btn--copy", "aria-pressed": String(sharing.id === r.id),
            "aria-label": tr("Share this decision with someone without the dashboard"), title: tr("Share this decision with someone without the dashboard"),
            onclick: () => shareToggle(e) }, icon(ICONS.share)) : null)),
      from,
      hist ? null : quickPanel(e),
      hist ? null : sharePanel(e),
      el("dl", { class: "trace" }, facts.map(([k, v]) => [el("dt", {}, k), el("dd", {}, v)])),
      c.ua_tls_mismatch ? el("p", { class: "flag-note" }, tr("The user-agent claims a browser the TLS handshake does not match.")) : null,
      c.browser_gaps && c.browser_gaps.length ? el("p", { class: "flag-note" }, tr("The user-agent claims a browser, but the request lacks what it always sends: {list}.", { list: clean(c.browser_gaps.join(", ")) })) : null,
      c.ua_os_mismatch ? el("p", { class: "flag-note" }, tr("The user-agent names another operating system than the TCP stack the connection came from.")) : null,
      c.ua_h2_mismatch ? el("p", { class: "flag-note" }, tr("The user-agent names a browser whose HTTP/2 stack sends its pseudo-headers in another order.")) : null,
      c.early_retries_1m ? el("p", { class: "flag-note" }, tr("{n} requests in the last minute came before Retry-After had passed.", { n: clean(c.early_retries_1m) })) : null,
      verdict, shadow, trusted,
      e.partial ? (d.matches && d.matches.length ? el("p", {}, tr("Matched rules: {list}.", { list: clean(d.matches.map((m) => m.overruled ? tr("{rule} (overruled)", { rule: m.rule }) : m.rule).join(", ")) })) : null)
        : matchTable(tr("Matched rules"), d.matches, hist ? null : e),
      matchTable(tr("Matched after the response, added to the client's reputation"), e.response_matches, hist ? null : e),
      hist ? null : exceptPanel(e),
      (d.errors || []).map((x) => el("p", { class: "meta" }, tr("Rule error: {error}", { error: clean(x) }))),
      el("dl", { class: "trace" },
        el("dt", {}, tr("response")), el("dd", {}, r.status ? statusName(r.status) : tr("none")),
        el("dt", {}, tr("handled in")), el("dd", {}, (e.duration_ms || 0).toFixed(2) + " ms"),
        upstreamFacts(e.upstream),
        e.node ? [el("dt", {}, tr("worker")), el("dd", {}, clean(e.node))] : null));
  }

  // What the upstream did for a decision: its answer's time, and the
  // connection opened for it; or why it gave none.
  function upstreamFacts(u) {
    if (!u) return null;
    if (u.error) return [el("dt", {}, tr("upstream")), el("dd", {}, tr("no answer: {why}", { why: clean(u.error) }))];
    if (!(u.ms > 0)) return null;
    const conn = u.opened ? tr("{ms} ms, of them {connect} ms to connect and {tls} ms for TLS, on a connection opened for it",
      { ms: u.ms.toFixed(1), connect: (u.connect_ms || 0).toFixed(1), tls: (u.tls_ms || 0).toFixed(1) }) : tr("{ms} ms", { ms: u.ms.toFixed(1) });
    return [el("dt", {}, tr("upstream answered in")), el("dd", {}, conn)];
  }

  // Copies a value; the label says what happened for a moment.
  function copyButton(value) {
    if (!navigator.clipboard) return null;
    const b = el("button", { type: "button", class: "link", "aria-live": "polite" }, tr("copy"));
    b.addEventListener("click", async () => {
      try {
        await navigator.clipboard.writeText(value);
        b.textContent = tr("copied");
      } catch {
        b.textContent = tr("copy failed");
      }
      setTimeout(() => { b.textContent = tr("copy"); }, 1400);
    });
    return b;
  }

  // Icon buttons that copy: the command, or a decision's whole trace as
  // tempeh ctl why prints it. text is a string, or a function that returns
  // one (or a promise of one) when the button is pressed.
  const ICONS = {
    copy: "M5 1h10v10h-3V4H5zM1 5h10v10H1z",
    trace: "M3 1h10v14H3zM5 4v1.5h6V4zm0 3v1.5h6V7zm0 3v1.5h4V10z",
    rule: "M1 1h14v14H1zm6 3v3H4v2h3v3h2V9h3V7H9V4z",
    share: "M12 1a3 3 0 1 1-2.8 4.1L6.9 6.4a3 3 0 0 1 0 3.2l2.3 1.3A3 3 0 1 1 8.8 13L6 11.4a3 3 0 1 1 0-6.8L8.8 3A3 3 0 0 1 12 1z",
    done: "M6.5 12 2.4 7.9l1.4-1.4 2.7 2.7 6.1-6.1 1.4 1.4z",
  };
  const icon = (d) => svg("svg", { class: "icon", viewBox: "0 0 16 16", width: "16", height: "16", "aria-hidden": "true", focusable: "false" },
    svg("path", { d, "fill-rule": "evenodd" }));
  function copyIcon(label, iconName, text, done) {
    if (!navigator.clipboard) return null;
    const b = el("button", { type: "button", class: "btn btn--icon btn--copy", "aria-label": label, title: label }, icon(ICONS[iconName]));
    b.addEventListener("click", async () => {
      try {
        const value = typeof text === "function" ? await text() : text;
        if (!value) throw new Error(tr("nothing to copy yet"));
        await navigator.clipboard.writeText(value);
        b.replaceChildren(icon(ICONS.done));
        say(done);
      } catch (err) {
        say(tr("Could not copy: {error}", { error: clean(err.message || String(err)) }), true);
      }
      setTimeout(() => b.replaceChildren(icon(ICONS[iconName])), 1400);
    });
    return b;
  }

  // A rule from a decision: click the values it should match, pick what to
  // do, then test it or add it in shadow. The conditions are CEL, as the
  // rule tester and the policy files take them.
  const quick = { id: "", picks: new Set(), action: "" };
  const QUICK_ACTIONS = ["block", "labyrinth", "challenge", "tarpit", "allow"];
  const hostOf = (h) => String(h || "").toLowerCase().replace(/:\d+$/, "").replace(/\.$/, "");

  // Picks of a request's TLS for a quick rule, as quickPicks writes them.
  function tlsPicks(t) {
    const p = t && t.present ? ja4Parts(t.ja4) : null;
    if (!p) return [];
    const s = JSON.stringify, out = [];
    out.push(["ja4_b", "cipher suites " + p.b, "tls.ja4_b == " + s(p.b), tr("cipher suites {value}", { value: p.b })]);
    if (["12", "11", "10", "s3", "s2"].includes(p.version)) {
      out.push(["tls_old", "TLS 1.2 or older", 'tls.ja4_a.size() == 10 && tls.ja4_a.substring(1, 3) in ["12", "11", "10", "s3", "s2"]', tr("TLS 1.2 or older")]);
    }
    if (p.sni === "i") out.push(["no_sni", "no server name (SNI)", 'tls.ja4_a.size() == 10 && tls.ja4_a.substring(3, 4) == "i"', tr("no server name (SNI)")]);
    if (p.alpn === "00") out.push(["no_alpn", "no ALPN", 'tls.ja4_a.size() == 10 && tls.ja4_a.endsWith("00")', tr("no ALPN")]);
    if (weakOf(rawJA4(t.ja4_r)).length) {
      out.push(["weak", "offers weak cipher suites", "tls.ciphers.exists(c, c in " + s([...tlsNames.weak].sort()) + ")", tr("offers weak cipher suites")]);
    }
    return out;
  }

  function quickPicks(e) {
    const r = e.request, c = r.client || {}, s = JSON.stringify, ua = (r.headers || {})["user-agent"];
    const ja4 = (r.tls || {}).ja4, host = hostOf(r.host);
    // Each pick: its key, its label in English (the rule's title, as rule
    // titles are), its CEL, and its label as the page shows it.
    return [
      ["ip", "client " + r.client_ip, "client.ip == " + s(r.client_ip), tr("client {value}", { value: r.client_ip })],
      c.asn ? ["asn", "network AS" + c.asn + (c.as_org ? " " + c.as_org : ""), "client.asn == " + c.asn, tr("network {value}", { value: "AS" + c.asn + (c.as_org ? " " + c.as_org : "") })] : null,
      c.country ? ["country", "country " + c.country, "client.country == " + s(c.country), tr("country {value}", { value: c.country })] : null,
      c.onion ? ["onion", "every visitor of the onion service", "client.onion", tr("every visitor of the onion service")] : null,
      host ? ["host", "host " + host, "req.host_normalized == " + s(host), tr("host {value}", { value: host })] : null,
      r.backend ? ["backend", "route " + r.backend, "req.backend == " + s(r.backend), tr("route {value}", { value: r.backend })] : null,
      ["path", "path " + r.path, "req.path == " + s(r.path), tr("path {value}", { value: r.path })],
      ["method", "method " + r.method, "req.method == " + s(r.method), tr("method {value}", { value: r.method })],
      ua ? ["ua", "user-agent " + ua, "req.ua == " + s(ua), "user-agent " + ua] : null,
      ja4 ? ["ja4", "JA4 " + ja4, "tls.ja4 == " + s(ja4), "JA4 " + ja4] : null,
      // The handshake in its parts: who shares its cipher suites, and what
      // it lacks or offers that browsers do not.
      ...tlsPicks(r.tls),
      r.h1 && r.h1.fingerprint ? ["h1", "HTTP/1.1 headers " + r.h1.fingerprint, "h1.fingerprint == " + s(r.h1.fingerprint), tr("HTTP/1.1 headers {value}", { value: r.h1.fingerprint })] : null,
      c.category ? ["category", "category " + c.category, "client.category == " + s(c.category), tr("category {value}", { value: shown("category", c.category) })] : null,
      c.bot ? ["bot", "bot " + c.bot + (c.bot_verified ? " (verified)" : ""), "client.bot == " + s(c.bot) + (c.bot_verified ? " && client.bot_verified" : ""),
        c.bot_verified ? tr("bot {value} (verified)", { value: c.bot }) : tr("bot {value}", { value: c.bot })] : null,
      r.swarm && r.swarm.id ? ["swarm", "swarm " + r.swarm.id, "swarm.id == " + s(r.swarm.id), tr("swarm {value}", { value: r.swarm.id })] : null,
      r.mcp && r.mcp.endpoint ? ["mcp", "MCP endpoint " + r.mcp.endpoint, "mcp.name == " + s(r.mcp.endpoint), tr("MCP endpoint {value}", { value: r.mcp.endpoint })] : null,
      r.api && r.api.operation ? ["api", "API operation " + r.api.operation, "api.name == " + s(r.api.name) + " && api.operation == " + s(r.api.operation), tr("API operation {value}", { value: r.api.operation })] : null,
    ].filter(Boolean);
  }

  function quickYAML(e) {
    const picks = quickPicks(e).filter(([k]) => quick.picks.has(k));
    if (!picks.length) return "";
    const id = "quick-" + quick.action + "-" + e.request.id.slice(0, 8);
    const title = quick.action[0].toUpperCase() + quick.action.slice(1) + " " + picks.map(([, label]) => label).join(", ");
    return ["id: " + id, "title: " + JSON.stringify(title.length > 120 ? title.slice(0, 119) + "…" : title), "when: >",
      "  " + picks.map(([, , cel]) => cel).join("\n  && "), "action: " + quick.action].join("\n");
  }

  function quickPanel(e) {
    if (quick.id !== e.request.id) return null;
    const yaml = quickYAML(e);
    const again = () => renderWhy();
    return el("div", { class: "quick", role: "group", "aria-label": tr("A rule from this decision") },
      el("p", { class: "meta" }, tr("Click what the rule should match; all of it must.")),
      el("div", { class: "quick__picks" }, quickPicks(e).map(([k, , , shown]) =>
        el("button", { type: "button", class: "chip quick__pick", "aria-pressed": String(quick.picks.has(k)), title: clean(shown),
          onclick: () => { if (quick.picks.has(k)) quick.picks.delete(k); else quick.picks.add(k); again(); } }, clean(shown)))),
      el("div", { class: "field-row quick__do" },
        el("label", { for: "quick-action", class: "field__label" }, tr("then")),
        el("select", { id: "quick-action", class: "select", onchange: (ev) => { quick.action = ev.target.value; again(); } },
          QUICK_ACTIONS.map((a) => el("option", { value: a, selected: a === quick.action }, shown("does", a)))), // the value as the rule below writes it
        el("button", { type: "button", class: "btn", disabled: !yaml, onclick: () => quickTest(yaml) }, tr("test it")),
        allowed.admin ? el("button", { type: "button", class: "btn", disabled: !yaml, onclick: () => quickAdd(yaml) }, tr("add in shadow")) : null),
      yaml ? el("pre", { class: "quick__yaml" }, el("code", {}, yaml.split("\n").map(clean).join("\n"))) : null); // line by line: the breaks are its own
  }

  function quickToggle(e) {
    if (quick.id === e.request.id) {
      quick.id = "";
    } else {
      // Start from what fits most decisions: the client, on this host; the
      // opposite of what was decided.
      Object.assign(quick, { id: e.request.id, picks: new Set(["ip", "host"]), action: e.decision.action === "allow" ? "block" : "allow" });
      excepting.id = ""; // one panel at a time
    }
    renderWhy();
  }

  // An exception of one rule from a decision it matched: the pieces of the
  // request it should hold for (from the server, quoted for CEL), the
  // condition they make (editable), why, and what it would take of the
  // decisions in memory before it is added.
  const excepting = { id: "", rule: "", title: "", parts: [], picks: new Set(), when: "", note: "", test: null, error: "", seq: 0 };
  const EXCEPT_LABEL = {
    host: (v) => tr("host {value}", { value: v }), route: (v) => tr("route {value}", { value: v }), path: (v) => tr("path {value}", { value: v }),
    network: (v) => tr("network {value}", { value: v }), address: (v) => tr("client {value}", { value: v }),
  };
  const exceptWhen = () => excepting.parts.filter((p) => excepting.picks.has(p.key)).map((p) => p.when).join(" && ");

  async function exceptToggle(e, m) {
    if (excepting.id === e.request.id && excepting.rule === m.rule) {
      excepting.id = "";
      renderWhy();
      return;
    }
    excepting.seq++; // a test still on its way was of the other rule
    Object.assign(excepting, { id: e.request.id, rule: m.rule, title: m.title || m.rule, parts: [], picks: new Set(), when: "", note: "", test: null, error: "" });
    quick.id = ""; // one panel at a time
    try {
      const out = await api("api/events/" + encodeURIComponent(e.request.id) + "/exception");
      if (excepting.id !== e.request.id || excepting.rule !== m.rule) return;
      excepting.parts = out.parts || [];
      // Where it matched: this host and this route (or path) is the
      // narrowest that still takes the next such request.
      const keys = excepting.parts.map((p) => p.key);
      excepting.picks = new Set(["host", keys.includes("route") ? "route" : "path"].filter((k) => keys.includes(k)));
      excepting.when = exceptWhen();
    } catch (err) {
      excepting.error = err.message;
    }
    renderWhy();
    exceptFields();
    exceptTest();
  }

  // What the condition would take, asked a moment after the last change.
  let exceptTimer = 0;
  function exceptTest(wait) {
    clearTimeout(exceptTimer);
    exceptTimer = setTimeout(async () => {
      const seq = ++excepting.seq, rule = excepting.rule;
      if (!excepting.id || !excepting.when.trim()) {
        Object.assign(excepting, { test: null, error: "" });
        renderWhy();
        return;
      }
      try {
        const res = await write("POST", "api/rules/" + encodeURIComponent(rule) + "/exceptions/test", JSON.stringify({ when: excepting.when }));
        if (seq === excepting.seq) Object.assign(excepting, { test: res, error: "" });
      } catch (err) {
        if (seq === excepting.seq) Object.assign(excepting, { test: null, error: err.message });
      }
      if (seq === excepting.seq) renderWhy();
    }, wait || 0);
  }

  function exceptAdd() {
    const rule = excepting.rule, title = excepting.title;
    return doing(() => write("POST", "api/rules/" + encodeURIComponent(rule) + "/exceptions", JSON.stringify({ when: excepting.when, note: excepting.note })),
      tr("Exception added: {rule} keeps watching everywhere else.", { rule: clean(title) }))
      .then((ok) => { if (ok) { excepting.id = ""; renderWhy(); } });
  }

  function removeException(rule, when) {
    return doing(() => write("DELETE", "api/rules/" + encodeURIComponent(rule) + "/exceptions", JSON.stringify({ when })),
      tr("Exception removed: {rule} matches there again.", { rule: clean(rule) }));
  }

  function exceptSamples(label, list) {
    if (!list || !list.length) return null;
    return el("div", {}, el("p", { class: "meta" }, label),
      el("ul", { class: "rollout__examples" }, list.map((x) => el("li", { key: x.id },
        el("button", { type: "button", class: "link", title: tr("Open this decision"), onclick: () => selectEvent(x.id) },
          whenShort(x.time) + " " + clean(hostOf(x.host) + x.uri)), " ", el("span", { class: "meta" }, shown("did", x.recorded_action))))));
  }

  // A field typed in keeps what was typed whatever a redraw says: set
  // what is to be sent, so what shows is what goes.
  function exceptFields() {
    const when = $("except-when"), note = $("except-note");
    if (when) when.value = excepting.when;
    if (note) note.value = excepting.note;
  }

  function exceptPanel(e) {
    if (excepting.id !== e.request.id) return null;
    const t = excepting.test;
    return el("div", { class: "quick", "data-key": "except:" + excepting.id + ":" + excepting.rule, role: "group", "aria-label": tr("An exception of {rule}", { rule: clean(excepting.title) }) },
      el("p", { class: "meta" }, tr("Except {rule} where all you pick holds; it keeps watching everywhere else.", { rule: clean(excepting.title) }),
        " ", tr("Anyone can send a host and a path: where you can, add what a client cannot choose, such as its network.")),
      excepting.parts.length ? el("div", { class: "quick__picks" }, excepting.parts.map((p) =>
        el("button", { type: "button", class: "chip quick__pick", "aria-pressed": String(excepting.picks.has(p.key)), title: clean(p.when),
          onclick: () => {
            if (excepting.picks.has(p.key)) excepting.picks.delete(p.key); else excepting.picks.add(p.key);
            excepting.when = exceptWhen();
            renderWhy();
            exceptFields();
            exceptTest();
          } }, clean(EXCEPT_LABEL[p.key] ? EXCEPT_LABEL[p.key](p.value) : p.value)))) : null,
      el("label", { for: "except-when", class: "field__label" }, tr("where (CEL, as a rule's when)")),
      el("textarea", { id: "except-when", class: "textarea except__when", rows: 3, spellcheck: "false",
        oninput: (ev) => { excepting.when = ev.target.value; exceptTest(400); } }, excepting.when),
      el("label", { for: "except-note", class: "field__label" }, tr("why")),
      el("input", { id: "except-note", class: "input", maxlength: 200, value: excepting.note, placeholder: tr("such as: our git server"),
        oninput: (ev) => { excepting.note = ev.target.value; } }),
      excepting.error ? el("p", { class: "flag-note" }, clean(excepting.error)) : null,
      t ? el("p", {}, tr("Of the {matched} decisions in memory where it matched, this takes {taken}.", { matched: fmt(t.matched), taken: fmt(t.taken) }),
        t.partial ? " " + tr("Only part of memory was looked at.") : "") : null,
      t ? exceptSamples(tr("It would take:"), t.taken_samples) : null,
      t ? exceptSamples(tr("It would leave:"), t.left_samples) : null,
      allowed.enabled ? el("div", { class: "field-row" },
        el("button", { type: "button", class: "btn", disabled: !excepting.when.trim() || !!excepting.error, onclick: exceptAdd }, tr("add the exception"))) : null);
  }

  function quickTest(yaml) {
    tester.kind = "policy";
    tester.drafts.policy = yaml;
    renderTester();
    setPage("rules", false);
    showTester();
    $("test-rule").focus({ preventScroll: true });
    say(tr("The rule is in Test a rule: test it against recorded traffic, then add it."));
  }

  function quickAdd(yaml) {
    return doing(() => write("POST", "api/policies", yaml, "text/plain"),
      tr("Added in shadow: it records what it would do. Switch it to enforce under Rules."))
      .then((ok) => { if (ok) { reloadAnomalyDetails(); reloadAttackDetails(); } });
  }

  // A link that shows a decision to someone without the dashboard, such as
  // the visitor it refused: a report made now, with as much as the chosen
  // detail shows, that opens as often as chosen until it expires. The link
  // is shown once; tempeh keeps only the hash of its token.
  const sharing = { id: "", detail: "summary", ttl: "24h", views: "1", note: "", url: "" };
  const SHARE_TTLS = [["1h", tr("1 hour")], ["24h", tr("1 day")], ["72h", tr("3 days")], ["168h", tr("7 days")]];
  const SHARE_VIEWS = [["1", tr("once")], ["3", tr("3 times")], ["0", tr("until it expires")]];
  const SHARE_ABOUT = tr("The summary says what happened and why, with the address masked; technical adds the full address, the user-agent, the JA4, the score and the signals. Headers, cookies and query values are never in it.");

  // The form for a link: key says what it is for (a request id, or the
  // decisions the list shows), create makes it with the form's settings.
  function shareForm(key, label, intro, create) {
    if (sharing.id !== key) return null;
    if (sharing.url) {
      return el("div", { class: "quick", role: "group", "aria-label": tr("The shared link") },
        el("p", { class: "meta" }, tr("Send this link. It is shown only now: tempeh keeps no more than its hash. Withdraw it under Settings, Shared links.")),
        el("div", { class: "share__link" }, el("code", { class: "share__url" }, sharing.url),
          copyIcon(tr("Copy the link"), "copy", sharing.url, tr("Copied the link."))));
    }
    const pick = (id, name, opts, k) => el("span", { class: "field" },
      el("label", { for: id, class: "field__label" }, name),
      el("select", { id, class: "select", onchange: (ev) => { sharing[k] = ev.target.value; } },
        opts.map(([v, text]) => el("option", { value: v, selected: v === sharing[k] }, text))));
    return el("div", { class: "quick", role: "group", "aria-label": label },
      el("p", { class: "meta" }, intro + " " + SHARE_ABOUT),
      el("div", { class: "field-row" },
        pick("share-detail", tr("detail"), [["summary", tr("summary")], ["technical", tr("technical")]], "detail"),
        pick("share-ttl", tr("works for"), SHARE_TTLS, "ttl"),
        pick("share-views", tr("opens"), SHARE_VIEWS, "views")),
      el("label", { for: "share-note", class: "field__label" }, tr("note at the top (optional)")),
      el("textarea", { id: "share-note", class: "textarea textarea--prose", rows: "3", maxlength: "2000", placeholder: tr("What you want them to know, or do"),
        oninput: (ev) => { sharing.note = ev.target.value; } }, sharing.note),
      el("div", { class: "field-row" }, el("button", { type: "button", class: "btn", onclick: () => shareCreate(create) }, tr("create link"))));
  }

  const sharePanel = (e) => shareForm(e.request.id, tr("Share this decision"), tr("A link for someone without the dashboard."),
    (body) => write("POST", "api/events/" + encodeURIComponent(e.request.id) + "/share", body));

  function shareToggle(e) {
    if (sharing.id === e.request.id) sharing.id = "";
    else Object.assign(sharing, { id: e.request.id, url: "", note: "" });
    renderWhy();
    renderGroupShare();
  }

  async function shareCreate(create) {
    const body = { detail: sharing.detail, ttl: sharing.ttl, views: +sharing.views, note: sharing.note };
    let link = null;
    const ok = await doing(async () => { link = await create(body); },
      () => {
        const opens = link.views === 1 ? tr("it opens once") : link.views ? tr("it opens {n} times", { n: link.views }) : tr("it opens");
        if (!link.count) return tr("Link made: {opens} until {until}.", { opens, until: stamp(link.expires) });
        const what = (link.count === 1 ? tr("for 1 decision") : tr("for {n} decisions", { n: fmt(link.count) })) +
          (link.lines && link.lines < link.count ? " " + (link.lines === 1 ? tr("in 1 line") : tr("in {n} lines", { n: fmt(link.lines) })) : "");
        return tr("Link made {what}: {opens} until {until}.", { what, opens, until: stamp(link.expires) });
      });
    if (ok && link) {
      sharing.url = link.url;
      renderWhy();
      renderGroupShare();
    }
  }

  // The decisions the list shows, as one report: picked by the filter, as
  // the list is; the newest 10 000 at most, the same requests on one line.
  function groupFilter() {
    const f = {};
    for (const k of [...FILTERS, "host"]) if (state[k]) f[k] = state[k];
    if (state.action !== "all") f.action = state.action;
    if (needsTz()) f.tz = TZ;
    return f;
  }
  const groupKey = () => "group:" + JSON.stringify(groupFilter());

  function renderGroupShare() {
    // A link needs something that picks: every 4xx alone would be anyone's.
    const can = allowed.enabled && allowed.share && (PICKS.some((k) => state[k]) || state.host) && state.events.length > 0;
    $("ledger-share").hidden = !can;
    if (!can && sharing.id.startsWith("group:")) sharing.id = "";
    $("ledger-share").setAttribute("aria-pressed", String(sharing.id === groupKey()));
    const n = Math.min(state.total || state.events.length, 10000);
    const panel = can ? shareForm(groupKey(), tr("Share these decisions"),
      n === 1 ? tr("One link to the decision the list shows, as one report: what they have in common once, the same requests on one line with how often they came.")
        : (state.total || 0) > 10000 ? tr("One link to the newest {n} decisions the list shows, as one report: what they have in common once, the same requests on one line with how often they came.", { n: fmt(n) })
          : tr("One link to all {n} decisions the list shows, as one report: what they have in common once, the same requests on one line with how often they came.", { n: fmt(n) }),
      (body) => write("POST", "api/shares", JSON.stringify({ ...body, filter: groupFilter() }))) : null;
    $("share-group").hidden = !panel;
    if (panel) full($("share-group"), panel);
    else $("share-group").replaceChildren();
  }

  function groupShareToggle() {
    if (sharing.id === groupKey()) sharing.id = "";
    else Object.assign(sharing, { id: groupKey(), url: "", note: "" });
    renderGroupShare();
    renderWhy();
  }

  // The links that still work, under Settings: withdraw one, and it stops
  // working at once.
  function renderShares(list) {
    $("shares-meta").textContent = list.length ? (list.length === 1 ? tr("{n} link", { n: 1 }) : tr("{n} links", { n: fmt(list.length) })) : "";
    if (!list.length) {
      empty($("shares"), tr("No shared links."), tr("Share a decision from its trace (the share button beside the copy buttons), or the decisions a filter shows (the share button beside the search)."));
      return;
    }
    const opened = (s) => s.views ? tr("{viewed} of {views}", { viewed: s.viewed, views: s.views }) : String(s.viewed);
    full($("shares"), grid("shares", list, [
      { key: "request", label: tr("request"), sort: (s) => s.event || s.scope || "" },
      { key: "site", label: tr("site"), cls: "opt--narrow", sort: (s) => s.host },
      { key: "detail", label: tr("detail"), cls: "opt--mid", sort: (s) => s.detail },
      { key: "opened", label: tr("opened"), cls: "num", sort: (s) => s.viewed },
      { key: "until", label: tr("until"), cls: "opt", sort: (s) => Date.parse(s.expires) },
      { key: "by", label: tr("by"), cls: "opt--mid", sort: (s) => s.by },
      actionsCol(),
    ], (s) => el("tr", { key: s.id },
        el("td", { class: "fill-wide" }, s.event
          ? el("button", { type: "button", class: "link mono clip", title: tr("Show the decision"), onclick: () => filterBy("q", s.event) }, clean(s.event))
          : el("span", { class: "clip", title: clean(s.scope || "") }, (s.count === 1 ? tr("{n} decision", { n: 1 }) : tr("{n} decisions", { n: fmt(s.count) })) + (s.scope ? ", " + clean(s.scope) : ""))),
        el("td", { class: "opt--narrow nowrap" }, clean(s.host)),
        el("td", { class: "meta opt--mid nowrap" }, clean(s.detail)),
        el("td", { class: "num nowrap" }, opened(s)),
        el("td", { class: "meta opt nowrap" }, stamp(s.expires)),
        el("td", { class: "meta opt--mid nowrap" }, el("span", { class: "clip clip--short", title: clean(s.by || "") }, clean(s.by || ""))),
        el("td", { class: "nowrap" }, sureButton(tr("withdraw"), () => doing(removal("share:" + s.id, "api/shares/" + encodeURIComponent(s.id)),
          tr("Link to {event} withdrawn: it no longer opens.", { event: clean(s.event) })), "share:" + s.id))), { label: tr("Shared link pages") }));
  }

  // The API tokens made with a role (admins only). A token is shown once,
  // when it is made, above the list.
  function renderTokens(list) {
    if (!list.length) {
      empty($("tokens"), tr("No tokens made with a role."), tr("The admin and read tokens in the data directory work as before; make one here for each script, with the role it needs."));
      return;
    }
    full($("tokens"), grid("tokens", list, [
      { key: "name", label: tr("name"), sort: (t) => t.name },
      { key: "role", label: tr("role"), sort: (t) => t.role },
      { key: "until", label: tr("until"), cls: "opt", sort: (t) => t.expires ? Date.parse(t.expires) : Infinity },
      { key: "by", label: tr("by"), cls: "opt--mid", sort: (t) => t.by },
      actionsCol(),
    ], (t) => el("tr", { key: t.id },
        el("td", { class: "fill-wide" }, el("span", { class: "clip", title: clean(t.id) }, clean(t.name))),
        el("td", { class: "nowrap" }, clean(t.role)),
        el("td", { class: "meta opt nowrap" }, t.expires ? stamp(t.expires) + (t.expired ? " (" + tr("expired") + ")" : "") : tr("until taken back")),
        el("td", { class: "meta opt--mid nowrap" }, el("span", { class: "clip clip--short", title: clean(t.by || "") }, clean(t.by || ""))),
        el("td", { class: "nowrap" }, sureButton(tr("take back"), () => doing(removal("token:" + t.id, "api/tokens/" + encodeURIComponent(t.id)),
          tr("Token {name} taken back: it no longer works.", { name: clean(t.name) })), "token:" + t.id))), { label: tr("Token pages") }));
  }

  const urlHost = (u) => { try { return new URL(u).host; } catch { return String(u || ""); } };

  // The MCP clients people allowed (dashboard.mcp): an admin sees all of
  // them, everyone else their own, and takes them back here.
  function renderMCP(rep) {
    $("mcp-block").hidden = !rep.enabled;
    if (!rep.enabled) return;
    $("mcp-meta").textContent = rep.write
      ? tr("Apps allowed to use tempeh at {url}: they read, and act where the person ticked it. Taken back, a client stops at once.", { url: clean(rep.url) })
      : tr("Apps allowed to use tempeh at {url}: they read. Taken back, a client stops at once.", { url: clean(rep.url) });
    const list = (rep.grants || []).filter((g) => !isGone("mcp:" + g.id));
    if (!list.length) {
      empty($("mcp-grants"), tr("No MCP client allowed."), tr("Add {url} as a connector in Claude or another MCP client; you allow it on a page of this dashboard.", { url: clean(rep.url) }));
      return;
    }
    const others = list.some((g) => g.user !== list[0].user);
    full($("mcp-grants"), grid("mcp-grants", list, [
      { key: "client", label: tr("client"), sort: (g) => g.client },
      others ? { key: "for", label: tr("for"), sort: (g) => g.user } : null,
      { key: "may", label: tr("may"), sort: (g) => g.role },
      { key: "renewed", label: tr("last renewed"), cls: "opt", sort: (g) => Date.parse(g.refreshed) },
      { key: "until", label: tr("until"), cls: "opt--mid", sort: (g) => Date.parse(g.expires) },
      actionsCol(),
    ], (g) => el("tr", { key: g.id },
        el("td", { class: "fill-wide" }, el("span", { class: "clip", title: clean(g.client_id) + (g.redirect_host ? ", " + tr("back to {host}", { host: clean(g.redirect_host) }) : "") },
          clean(g.client)), el("span", { class: "meta" }, " " + (g.registered ? tr("registered") : clean(urlHost(g.client_id))))),
        others ? el("td", { class: "nowrap" }, el("span", { class: "clip clip--short", title: clean(g.user) }, clean(g.user))) : null,
        el("td", { class: "nowrap" }, g.role === "none" ? tr("nothing (no role)") : g.role === "operator" ? (g.propose ? tr("read, act, propose") : tr("read, act")) : g.propose ? tr("read, propose") : tr("read")),
        el("td", { class: "meta opt nowrap" }, stamp(g.refreshed)),
        el("td", { class: "meta opt--mid nowrap" }, stamp(g.expires)),
        el("td", { class: "nowrap" }, sureButton(tr("take back"), () => doing(removal("mcp:" + g.id, "api/mcp/grants/" + encodeURIComponent(g.id)),
          tr("{client} taken back: it can no longer use tempeh.", { client: clean(g.client) })), "mcp:" + g.id))), { label: tr("MCP client pages") }));
  }

  // What MCP clients proposed (dashboard.mcp.propose): tempeh makes a change
  // only when a person confirms it here, as that person. The reason is the
  // client's own text, and a rule's title may come from a shared rule set:
  // both are shown as text, for what they are.
  const PROPOSAL_STATES = {
    open: () => tr("waiting"), applying: () => tr("being made"), confirmed: () => tr("confirmed"),
    rejected: () => tr("rejected"), expired: () => tr("expired"), failed: () => tr("failed"),
  };
  const modeName = (m) => m === "enforce" ? tr("enforce") : m === "shadow" ? tr("shadow") : m === "off" ? tr("off") : clean(m);
  // Whose thresholds a proposal changes: every host's, or an entry of
  // thresholds.hosts.
  const thresholdsWhom = (target) => target === "thresholds" ? tr("thresholds for every host")
    : tr("thresholds for {host}", { host: clean(String(target || "").replace(/^thresholds\.hosts\./, "")) });
  // A proposal of thresholds, with what they would have changed over the
  // last day, asked when opened (an admin's: who else may confirm one).
  function thresholdsProposal(p) {
    const m = /^challenge (\d+), tarpit (\d+), block (\d+)$/.exec(p.value || "");
    const line = el("span", { class: "clip", title: clean(p.target) }, tr("{what}: {from} to {to}", {
      what: thresholdsWhom(p.target), to: clean(p.value),
      from: p.base !== "none of its own" ? clean(p.base) : p.deciding ? tr("none of its own ({deciding} now)", { deciding: clean(p.deciding) }) : tr("none of its own") }));
    if (!m || p.state !== "open" || !p.can_confirm) return [line];
    const box = el("div", {});
    const host = p.target === "thresholds" ? "" : String(p.target).replace(/^thresholds\.hosts\./, "");
    let asked = false;
    return [line, el("details", { class: "route-more", ontoggle: (ev) => {
      if (!ev.target.open || asked) return;
      asked = true;
      full(box, el("p", { class: "meta" }, tr("Trying them on the last day's decisions…")));
      write("POST", "api/thresholds/preview", JSON.stringify({ host, challenge: +m[1], tarpit: +m[2], block: +m[3] }))
        .then((r) => full(box, ...thresholdsPreviewNodes(r)), (err) => { asked = false; full(box, el("p", { class: "meta" }, mark("warn", clean(err.message)))); });
    } }, el("summary", {}, tr("what they would have changed")), box)];
  }
  // A proposed waiting-room event: its host and times, then what it sets
  // of its own.
  // A duration as tempeh writes it (1h30m, 45s), in milliseconds.
  const durationMS = (d) => [["h", 3600e3], ["m", 60e3], ["s", 1e3]]
    .reduce((ms, [u, f]) => ms + Number((new RegExp("([0-9]+)" + u).exec(d || "") || [0, 0])[1]) * f, 0);
  function roomEventProposal(p) {
    let e = {};
    try { e = JSON.parse(p.value || "{}") || {}; } catch { e = {}; }
    // The times in the line that wraps: never cut off, on a phone either.
    const own = [
      tr("{from} to {to}", { from: stamp(e.start), to: stamp(e.end) }),
      e.room ? tr("room {name}", { name: clean(e.room) }) : null,
      e.prequeue ? tr("opens {time}, nobody new in before the start", { time: stamp(Date.parse(e.start) - durationMS(e.prequeue)) }) : null,
      e.shuffle ? tr("order drawn at start") : null,
      e.active ? tr("{n} inside at once", { n: fmt(e.active) }) : null,
      e.new_per_minute ? tr("{n} in a minute", { n: fmt(e.new_per_minute) }) : null,
      e.queue ? tr("queue {queue}", { queue: clean(e.queue) }) : null,
    ].filter(Boolean);
    return [el("span", { class: "clip", title: tr("waiting-room event {name} for {host}", { name: clean(p.target), host: clean(e.host || "") }) },
      tr("waiting-room event {name} for {host}", { name: clean(p.target), host: clean(e.host || "") })),
      el("span", { class: "meta" }, " " + own.join(", "))];
  }
  // A proposed ban: what, how long, how many addresses a network holds,
  // and the decisions of what it would ban, on every host as the ban is.
  function banProposal(p) {
    const [kind, ...rest] = String(p.target || "").split(":");
    const value = rest.join(":");
    const bits = kind === "cidr" && !value.includes(":") ? Number(value.split("/")[1]) : NaN;
    const what = kind === "ja4" ? tr("ban fingerprint {ja4} on every host", { ja4: clean(value) })
      : tr("ban network {cidr}", { cidr: clean(value) });
    const meta = [tr("for {duration}", { duration: clean(p.value) }),
      bits >= 0 && bits <= 32 ? tr("{n} addresses", { n: fmt(2 ** (32 - bits)) }) : null].filter(Boolean);
    const show = () => {
      state.host = "";
      // A fielded query: the value quoted once, the field left a field
      // (filterBy("q") would quote it all again, as one value).
      filterQuery((kind === "ja4" ? "ja4:" : "ip:") + quoteQ(value));
    };
    return [el("span", { class: "clip", title: what }, what), el("span", { class: "meta" }, " " + meta.join(", ") + " "),
      el("button", { type: "button", class: "btn btn--link", onclick: show }, tr("show its decisions"))];
  }
  function renderMCPProposals(rep) {
    const list = (rep.proposals || []).filter((p) => !isGone("proposal:" + p.id));
    const block = $("mcp-proposals-block");
    block.hidden = !rep.enabled || !rep.propose && !list.length;
    if (block.hidden) return;
    $("mcp-proposals-meta").textContent = rep.four_eyes
      ? tr("Changes MCP clients proposed. tempeh makes one only when an admin other than whoever allowed the client confirms it, within 30 minutes.")
      : tr("Changes MCP clients proposed. tempeh makes one only when whoever allowed the client confirms it, within 30 minutes.");
    if (!list.length) {
      empty($("mcp-proposals"), tr("No proposals."), tr("A client allowed to propose asks here before anything changes."));
      return;
    }
    const others = list.some((p) => p.user !== list[0].user);
    const what = (p) => p.kind === "rule_mode"
      ? [el("span", { class: "clip", title: clean(p.target) }, tr("rule {rule}: {from} to {to}", { rule: clean(p.target), from: modeName(p.base), to: modeName(p.value) })),
        p.rule ? el("span", { class: "meta" }, " " + [clean(p.rule.title || ""), tr("action {action}", { action: clean(p.rule.action) }),
          tr("{n} hits since loaded", { n: fmt(p.rule.hits) })].filter(Boolean).join(", ")) : el("span", { class: "meta" }, " " + tr("not loaded now"))]
      : p.kind === "new_rule"
        // The rule as tempeh would store it, line by line: the breaks are its own.
        ? [el("span", { class: "clip", title: clean(p.target) }, tr("new rule {rule}, in shadow", { rule: clean(p.target) })),
          el("details", { class: "route-more" }, el("summary", {}, tr("the rule")),
            el("pre", { class: "route-yaml route-yaml--wrap" }, String(p.value || "").split("\n").map(clean).join("\n")))]
        : p.kind === "thresholds" ? thresholdsProposal(p)
        : p.kind === "room_event" ? roomEventProposal(p)
        : p.kind === "ban" ? banProposal(p)
        : p.kind === "bot_action"
          ? [el("span", {}, tr("{category}: {from} to {to}", { category: catName(p.target), from: botActionName(p.base), to: botActionName(p.value) }))]
          : [clean(p.kind) + " " + clean(p.target) + ": " + clean(p.value)];
    const made = (p) => p.kind === "room_event" ? tr("Confirmed: event {name} set.", { name: clean(p.target) })
      : p.kind === "ban" ? tr("Confirmed: banned for {duration}.", { duration: clean(p.value) })
      : p.kind === "thresholds" ? tr("Confirmed and made: {change}.", { change: thresholdsWhom(p.target) + ": " + clean(p.value) })
      : p.kind === "new_rule" ? tr("Confirmed: rule {rule} added in shadow.", { rule: clean(p.target) })
      : p.kind === "bot_action" ? tr("Confirmed and made: {change}.", { change: catName(p.target) + " " + botActionName(p.value) })
      : tr("Confirmed and made: {change}.", { change: clean(p.target) + " " + modeName(p.value) });
    const when = (p) => p.state === "open" ? tr("until {time}", { time: stamp(p.expires) })
      : p.decided_by ? tr("by {user}, {time}", { user: clean(p.decided_by), time: stamp(p.decided) }) : stamp(p.expires);
    full($("mcp-proposals"), grid("mcp-proposals", list, [
      { key: "change", label: tr("proposed change"), sort: (p) => p.target },
      { key: "client", label: tr("client"), sort: (p) => p.client },
      others ? { key: "for", label: tr("for"), sort: (p) => p.user } : null,
      { key: "reason", label: tr("the client's reason"), cls: "opt" },
      { key: "state", label: tr("state"), sort: (p) => p.state },
      { key: "when", label: tr("when"), cls: "opt--mid", sort: (p) => Date.parse(p.created) },
      actionsCol(),
    ], (p) => el("tr", { key: p.id },
        el("td", { class: "fill-wide fill" }, what(p)),
        el("td", { class: "nowrap" }, el("span", { class: "clip clip--short", title: clean(p.client) }, clean(p.client))),
        others ? el("td", { class: "nowrap" }, el("span", { class: "clip clip--short", title: clean(p.user) }, clean(p.user))) : null,
        el("td", { class: "meta opt" }, p.reason ? el("span", { class: "clip", title: clean(p.reason) }, clean(p.reason)) : ""),
        el("td", { class: "nowrap" }, (PROPOSAL_STATES[p.state] || (() => clean(p.state)))(),
          p.note ? el("span", { class: "meta clip clip--short", title: clean(p.note) }, " " + clean(p.note)) : null),
        el("td", { class: "meta opt--mid nowrap" }, when(p)),
        el("td", { class: "nowrap" },
          p.can_confirm ? sureButton(tr("confirm"), () => doing(() => write("POST", "api/mcp/proposals/" + encodeURIComponent(p.id) + "/confirm"),
            made(p)), "proposal-ok:" + p.id) : null,
          p.can_confirm && p.can_reject ? " " : null,
          p.can_reject ? sureButton(tr("reject"), () => doing(() => write("POST", "api/mcp/proposals/" + encodeURIComponent(p.id) + "/reject"),
            tr("Rejected: nothing changed.")), "proposal-no:" + p.id) : null,
          p.state === "open" && !p.can_confirm && p.why ? el("span", { class: "meta clip clip--short", title: clean(p.why) }, " " + clean(p.why)) : null)),
    // On a phone each proposal a block: the change, its rule whole, over the width.
    { label: tr("Proposal pages"), stack: true }));
  }

  // ---- MCP servers -----------------------------------------------------------

  // The MCP servers behind tempeh (mcp.endpoints): each with its checks, its
  // calls and what it refused lately. Admins add, change and take them out;
  // tempeh writes them into tempeh.yaml. open is the form shown: "" none,
  // "+" a new endpoint, or the name of the one being changed. The form is
  // drawn once when it opens and left alone by the refreshes, which would
  // keep its fields but not its handlers.
  const mcpUI = { rep: null, open: "" };
  // The refusals of an MCP endpoint's own checks (edge/mcp.go), not the note
  // that a challenge was skipped.
  const MCP_REFUSALS = "rule:(mcp.auth OR mcp.client OR mcp.origin OR mcp.method OR mcp.tool OR mcp.protocol OR mcp.size OR mcp.rate OR mcp.busy)";
  // A glob of tools or methods (Go's path.Match: * and ? within a segment).
  const globRe = (g) => new RegExp("^" + g.replace(/[.+^${}()|[\]\\]/g, "\\$&").replace(/\*/g, "[^/]*").replace(/\?/g, "[^/]") + "$");
  const globHit = (globs, s) => (globs || []).find((g) => globRe(g).test(s));
  // A name a refused request gave, taken as it is: never a glob (the server checks this too).
  const literal = (s) => /^[A-Za-z0-9_.:/-]{1,128}$/.test(s || "");
  // What one click may allow of what a decision was refused for, as the
  // endpoint is now: [{kind, value}] to offer, and notes for what it may not
  // (a pattern of the deny list is changed in the form, never widened here).
  function mcpOffers(e, ev, rule) {
    const offers = [], notes = [];
    const req = ev.request || {}, m = req.mcp || {};
    if (rule === "mcp.tool") {
      for (const t of new Set(m.tools || [])) {
        if (!literal(t)) continue;
        const denied = globHit(e.tools_deny, t);
        if (denied && denied !== t) notes.push(tr("{tool} is refused by {pattern} in its deny list: change that in the form.", { tool: t, pattern: denied }));
        else if (denied || ((e.tools_allow || []).length && !globHit(e.tools_allow, t))) offers.push({ kind: "tool", value: t, label: tr("allow tool {name}", { name: t }) });
      }
    } else if (rule === "mcp.method") {
      for (const meth of new Set(m.methods || [])) {
        if (literal(meth) && (e.methods || []).length && !globHit(e.methods, meth)) offers.push({ kind: "method", value: meth, label: tr("allow method {name}", { name: meth }) });
      }
    } else if (rule === "mcp.origin") {
      const o = ((req.headers || {}).origin || "").trim();
      if (/^https?:\/\/[^/\s]+\/?$/i.test(o) && !(e.origins || []).includes(o.toLowerCase().replace(/\/$/, ""))) offers.push({ kind: "origin", value: o, label: tr("allow origin {name}", { name: o }) });
    } else if (rule === "mcp.client") {
      const ip = req.client_ip || "";
      if (ip && (e.clients || []).length && !(e.clients || []).includes(ip)) offers.push({ kind: "client", value: ip, label: tr("allow client {name}", { name: ip }) });
    }
    return { offers, notes };
  }
  // A size as tempeh.yaml writes it: 256K, 1M.
  const sizeK = (n) => n % 1048576 === 0 ? n / 1048576 + "M" : n % 1024 === 0 ? n / 1024 + "K" : fmt(n) + " B";
  const lines = (s) => s.split(/[\n,]/).map((x) => x.trim()).filter(Boolean);
  // The endpoint of the file a name stands for: its name, or for one without, its host and path.
  const fileDoc = (rep, name) => ((rep.file || {}).endpoints || []).find((d) => d.name ? d.name === name : (d.host || "").toLowerCase().replace(/\.$/, "") + d.path === name);

  async function renderMCPServers(rep, statsRep, gen) {
    mcpUI.rep = rep;
    const eps = rep.endpoints || [];
    const shadow = eps.filter((e) => e.mode === "shadow").length;
    $("mcp-servers-meta").textContent = !eps.length ? "" : (eps.length === 1 ? tr("{n} endpoint", { n: fmt(eps.length) }) : tr("{n} endpoints", { n: fmt(eps.length) })) +
      (shadow ? ", " + tr("{n} in shadow", { n: fmt(shadow) }) : "");
    const canEdit = allowed.admin && rep.config && rep.config.writes;
    const file = rep.file || {};
    full($("mcp-servers-note"),
      file.pending ? el("p", { class: "flag-note", key: "pending" }, tr("tempeh.yaml holds other MCP endpoints than those in effect: they were changed there by hand. Reload to take them up."),
        allowed.admin ? [" ", el("button", { type: "button", class: "link", onclick: reloadRules }, tr("reload"))] : null) : null,
      allowed.admin && !(rep.config || {}).writes ? el("p", { class: "meta", key: "ro" }, tr("tempeh.yaml is not written here ({why}): change {key} there.", { why: clean((rep.config || {}).why || ""), key: "mcp.endpoints" })) : null,
      canEdit && !mcpUI.open ? el("div", { class: "field-row", key: "add" }, el("button", { type: "button", class: "btn", onclick: () => openMCPForm("+") }, tr("add an MCP server"))) : null);
    if (!canEdit && mcpUI.open) closeMCPForm();
    // What each endpoint refused lately: the newest decisions in memory.
    const shown = eps.slice(0, 30);
    const refused = await Promise.allSettled(shown.map((e) => api("api/events?limit=5&mcp=" + encodeURIComponent(e.name) + "&q=" + encodeURIComponent(MCP_REFUSALS))));
    if (gen !== state.gen) return;
    if (!eps.length) {
      empty($("mcp-servers"), tr("No MCP server."), canEdit ? tr("Add one with the button above; it starts in shadow.") : tr("mcp.endpoints in tempeh.yaml lists them."));
      return;
    }
    const calls = ((statsRep && statsRep.top) || {}).mcp_calls || [];
    full($("mcp-servers"), shown.map((e, i) => mcpCard(e, calls.filter((c) => c.key.startsWith(e.name + ": ")),
      refused[i].status === "fulfilled" ? refused[i].value || [] : null, canEdit, file.version)),
    eps.length > shown.length ? el("p", { class: "meta" }, tr("{n} more in tempeh.yaml.", { n: fmt(eps.length - shown.length) })) : null);
  }

  function mcpCard(e, calls, refused, canEdit, version) {
    const total = calls.reduce((n, c) => n + c.count, 0);
    const doc = fileDoc(mcpUI.rep, e.name);
    const setMode = (mode) => doing(() => write("PUT", "api/mcp/endpoints/" + encodeURIComponent(e.name), JSON.stringify({ endpoint: { ...doc, mode }, version })),
      mode === "shadow" ? tr("{name} is in shadow: it records what it would refuse.", { name: clean(e.name) }) : tr("{name} enforces its checks.", { name: clean(e.name) }));
    const tools = [];
    if ((e.tools_allow || []).length) tools.push(tr("only {list}", { list: e.tools_allow.join(", ") }));
    if ((e.tools_deny || []).length) tools.push(tr("not {list}", { list: e.tools_deny.join(", ") }));
    return el("div", { class: "api mcp-ep", key: "ep:" + e.name },
      el("h3", {}, clean(e.name), " ", e.mode === "shadow" ? mark("warn", tr("shadow")) : mark("ok", tr("enforce"))),
      el("p", { class: "meta" }, el("code", { translate: "no" }, clean(e.host + e.path)), ", ",
        e.auth === "upstream" ? tr("the server checks who calls") : tr("a bearer token, or 401 to start OAuth")),
      el("dl", { class: "facts facts--grid" },
        el("div", {}, el("dt", {}, tr("who may call")), el("dd", {}, (e.clients || []).length ? clean(e.clients.join(", ")) : tr("anyone"))),
        el("div", {}, el("dt", {}, tr("browser origins")), el("dd", {}, tr("its own") + ((e.origins || []).length ? ", " + clean(e.origins.join(", ")) : ""))),
        el("div", {}, el("dt", {}, tr("methods")), el("dd", {}, (e.methods || []).length ? clean(e.methods.join(", ")) : tr("all"))),
        el("div", {}, el("dt", {}, tr("tools")), el("dd", {}, tools.length ? clean(tools.join("; ")) : tr("all"))),
        el("div", {}, el("dt", {}, tr("rate")), el("dd", {}, e.rate ? tr("{n} messages a minute per session", { n: fmt(e.rate) }) : tr("no limit"))),
        el("div", {}, el("dt", {}, tr("largest message")), el("dd", {}, sizeK(e.max_body))),
        el("div", {}, el("dt", {}, tr("calls, 24 hours")), el("dd", {}, el("button", { type: "button", class: "link", title: tr("Show this endpoint's decisions"),
          onclick: () => filterBy("mcp", e.name) }, fmt(total))))),
      calls.length ? el("p", { class: "meta" }, tr("Most called: {calls}", { calls: clean(calls.slice(0, 4).map((c) => c.key.slice(e.name.length + 2) + " (" + fmt(c.count) + ")").join(", ")) })) : null,
      refused === null ? el("p", { class: "meta" }, tr("Could not read what it refused.")) :
        refused.length ? el("div", {}, el("p", { class: "meta" }, e.mode === "shadow" ? tr("Would have refused lately:") : tr("Refused lately:")),
          el("ul", { class: "mcp-refused" }, refused.map((ev) => {
            const m = ((ev.decision || {}).matches || []).find((x) => /^mcp\./.test(x.rule) && x.rule !== "mcp.no_challenge") || {};
            const { offers, notes } = canEdit && doc ? mcpOffers(e, ev, m.rule) : { offers: [], notes: [] };
            return el("li", { key: (ev.request || {}).id || "" }, el("span", { class: "meta nowrap" }, relative((ev.request || {}).time)), " ",
              el("code", { translate: "no" }, clean(m.rule || "")), " ", clean(m.title || ""),
              offers.map((o) => [" ", sureButton(clean(o.label), () => doing(() => write("POST", "api/mcp/allow", JSON.stringify({ endpoint: e.name, kind: o.kind, value: o.value, version })),
                tr("{name} allows {what} from now on.", { name: clean(e.name), what: clean(o.value) })), "mcp-allow:" + e.name + "\n" + o.kind + "\n" + o.value)]),
              notes.map((n) => el("span", { class: "fact__sub" }, clean(n))));
          })))
          : el("p", { class: "meta" }, tr("Nothing refused among the decisions in memory.")),
      canEdit && doc ? el("div", { class: "field-row" },
        el("button", { type: "button", class: "link", onclick: () => openMCPForm(e.name) }, tr("change")),
        el("button", { type: "button", class: "link", title: tr("A new endpoint with these settings, to change its name and path"), onclick: () => openMCPForm("+", e.name) }, tr("copy")),
        e.mode === "shadow" ? sureButton(tr("enforce"), () => setMode("enforce"), "mcp-mode:" + e.name)
          : el("button", { type: "button", class: "link", onclick: () => setMode("shadow") }, tr("to shadow")),
        sureButton(tr("take out"), () => doing(removal("mcp-ep:" + e.name, "api/mcp/endpoints/" + encodeURIComponent(e.name) + "?version=" + encodeURIComponent(version)),
          tr("{name} taken out: its path gets the browser checks again.", { name: clean(e.name) })), "mcp-ep:" + e.name)) : null);
  }

  function closeMCPForm() {
    mcpUI.open = "";
    $("mcp-edit").replaceChildren();
  }

  // The form for a new endpoint ("+") or for the one named: what the file
  // holds of it, so a save writes no defaults into tempeh.yaml. A new one
  // can start as a copy of another (from): its settings, under another name,
  // and in shadow like every new one.
  function openMCPForm(name, from) {
    const rep = mcpUI.rep;
    if (!rep) return;
    const adding = name === "+";
    const source = from ? fileDoc(rep, from) : null;
    const d = !adding ? fileDoc(rep, name) : source ? { ...source, name: from + "-copy", mode: "" } : { host: "", path: "/mcp" };
    if (!d) return;
    const version = (rep.file || {}).version || "";
    mcpUI.open = name;
    const id = (k) => "mcp-f-" + k;
    const field = (k, label, input, hint) => el("span", { class: "field" }, el("label", { class: "field__label", for: id(k) }, label), input,
      hint ? el("span", { class: "meta" }, hint) : null);
    const text = (k, value, attrs) => el("input", { id: id(k), class: "input input--wide", type: "text", value: value || "", autocomplete: "off", spellcheck: "false", translate: "no", ...attrs });
    const list = (k, value, placeholder) => el("textarea", { id: id(k), class: "textarea textarea--short", rows: "3", spellcheck: "false", translate: "no", placeholder }, (value || []).join("\n"));
    const hosts = serving.rep ? [...(serving.rep.config || []), ...(serving.rep.added || []).map((h) => h.name)] : [];
    const f = {
      name: text("name", d.name, { maxlength: "64", placeholder: tr("host and path") }),
      host: text("host", d.host, { required: true, list: id("hosts"), maxlength: "253", placeholder: "mcp.example.com" }),
      path: text("path", d.path, { required: true, maxlength: "200", placeholder: "/mcp" }),
      mode: el("select", { id: id("mode"), class: "select" },
        el("option", { value: "enforce", selected: d.mode !== "shadow" }, tr("enforce: refuses")),
        el("option", { value: "shadow", selected: d.mode === "shadow" }, tr("shadow: records what it would refuse"))),
      auth: el("select", { id: id("auth"), class: "select" },
        el("option", { value: "bearer", selected: d.auth !== "upstream" }, tr("bearer: 401 without a token")),
        el("option", { value: "upstream", selected: d.auth === "upstream" }, tr("upstream: the server checks"))),
      origins: list("origins", d.origins, "https://claude.ai"),
      clients: list("clients", d.clients, "10.0.0.0/8"),
      methods: list("methods", d.methods, "initialize\ntools/*"),
      allow: list("allow", (d.tools || {}).allow, "search\nread_*"),
      deny: list("deny", (d.tools || {}).deny, "delete_*\nadmin_*"),
      rate: el("input", { id: id("rate"), class: "input input--short", type: "number", min: "0", max: "100000", step: "1", inputmode: "numeric", value: d.rate ? String(d.rate) : "" }),
      maxBody: text("max-body", d.max_body, { maxlength: "12", placeholder: tr("default: {value}", { value: "256K" }), class: "input input--short" }),
      meta: text("meta", d.resource_metadata, { maxlength: "512", placeholder: "https://mcp.example.com/.well-known/oauth-protected-resource/mcp" }),
      oauth: list("oauth", d.oauth_paths, "/.well-known/oauth-protected-resource\n/.well-known/oauth-authorization-server\n/token"),
    };
    const save = async (ev) => {
      ev.preventDefault();
      if (!f.host.value.trim() || !f.path.value.trim()) {
        (f.host.value.trim() ? f.path : f.host).focus();
        return;
      }
      const oauth = lines(f.oauth.value);
      const endpoint = {
        name: f.name.value.trim(), host: f.host.value.trim(), path: f.path.value.trim(),
        mode: adding ? "" : f.mode.value, auth: f.auth.value === "upstream" ? "upstream" : "",
        resource_metadata: f.meta.value.trim(), clients: lines(f.clients.value), origins: lines(f.origins.value), methods: lines(f.methods.value),
        tools: { allow: lines(f.allow.value), deny: lines(f.deny.value) },
        max_body: f.maxBody.value.trim(), rate: +f.rate.value || 0,
        // Empty: the metadata documents; an empty list the file had (no OAuth paths) stays one.
        oauth_paths: oauth.length ? oauth : Array.isArray(d.oauth_paths) && !d.oauth_paths.length ? [] : null,
      };
      const button = ev.submitter;
      if (button) button.disabled = true;
      const shown = endpoint.name || endpoint.host.toLowerCase() + endpoint.path;
      const ok = await doing(async () => {
        await write(adding ? "POST" : "PUT", "api/mcp/endpoints" + (adding ? "" : "/" + encodeURIComponent(name)), JSON.stringify({ endpoint, version: adding ? "" : version }));
        closeMCPForm();
      }, adding ? tr("{name} added, in shadow: it records what it would refuse until you turn it to enforce.", { name: clean(shown) }) : tr("{name} saved.", { name: clean(shown) }));
      if (!ok && button) button.disabled = false;
    };
    const cancel = () => {
      closeMCPForm();
      refresh();
    };
    full($("mcp-edit"), el("form", { class: "mcp-form", novalidate: true, onsubmit: save, "aria-labelledby": id("title") },
      el("h3", { id: id("title") }, !adding ? tr("Change {name}", { name: clean(name) }) : source ? tr("Add a copy of {name}", { name: clean(from) }) : tr("Add an MCP server")),
      el("p", { class: "meta" }, adding ? tr("It starts in shadow: it records what it would refuse, and you turn it to enforce once that looks right. Its path gets no browser checks or challenges from now on.")
        : tr("Written where it stands in mcp.endpoints: the first endpoint that matches a request wins. Comments inside it go; the one above it stays.")),
      el("div", { class: "mcp-form__grid" },
        field("host", tr("host"), f.host, tr("one tempeh serves, or *.example.com for its subdomains")),
        field("path", tr("path"), f.path, tr("and everything below it; a * stands for one segment")),
        field("name", tr("name"), f.name, tr("in decisions and stats; empty: host and path")),
        adding ? null : field("mode", tr("mode"), f.mode),
        field("auth", tr("who checks the token"), f.auth),
        field("origins", tr("browser origins allowed"), f.origins, tr("besides its own, one a line; against DNS rebinding")),
        field("clients", tr("only these clients"), f.clients, tr("addresses or networks, one a line; empty: anyone")),
        field("methods", tr("only these methods"), f.methods, tr("JSON-RPC methods, tools/* for a group; empty: all")),
        field("allow", tr("only these tools"), f.allow, tr("tool names or globs; empty: all")),
        field("deny", tr("never these tools"), f.deny, tr("deny wins over allow")),
        field("rate", tr("messages a minute per session"), f.rate, tr("empty: no limit")),
        field("max-body", tr("largest message"), f.maxBody, tr("read whole before the rules run; empty: 256K"))),
      el("details", { class: "mcp-form__more" }, el("summary", {}, tr("OAuth paths and metadata")),
        el("div", { class: "mcp-form__grid" },
          field("meta", tr("resource metadata address"), f.meta, tr("the address the 401 names; empty: the well-known one of the path")),
          field("oauth", tr("OAuth paths on the host"), f.oauth, tr("they belong to the endpoint, without a token; empty: the metadata documents")))),
      el("datalist", { id: id("hosts") }, hosts.map((h) => el("option", { value: h }))),
      el("div", { class: "field-row" },
        el("button", { type: "submit", class: "btn" }, adding ? tr("add, in shadow") : tr("save")),
        el("button", { type: "button", class: "link", onclick: cancel }, tr("cancel")))));
    $("mcp-servers-note").querySelector("[data-key='add']")?.remove();
    $("mcp-edit").scrollIntoView({ block: "start", behavior: still() ? "auto" : "smooth" });
    (source ? f.name : f.host).focus({ preventScroll: true });
  }

  // tempeh's own MCP server (dashboard.mcp), as it runs: its settings are
  // tempeh.yaml's, its address and listener need a restart.
  function renderMCPOwn(s) {
    if (!s || !s.enabled) {
      full($("mcp-own"), el("p", { class: "meta" }, tr("Off. dashboard.mcp in tempeh.yaml turns it on: Claude and other MCP clients then read tempeh as the people who allow them, and act on it where they tick that.")));
      return;
    }
    const fact = (label, value) => el("div", {}, el("dt", {}, label), el("dd", {}, value));
    // A lifetime as tempeh.yaml sets it: whole days, hours or minutes.
    const lasts = (s) => s % 86400 === 0 ? (s === 86400 ? tr("a day") : tr("{n} days", { n: fmt(s / 86400) }))
      : s % 3600 === 0 ? (s === 3600 ? tr("an hour") : tr("{n} hours", { n: fmt(s / 3600) }))
        : tr("{minutes} min", { minutes: fmt(Math.round(s / 60)) });
    full($("mcp-own"),
      el("dl", { class: "facts facts--grid" },
        fact(tr("address"), el("code", { translate: "no" }, clean(s.url))),
        fact(tr("tools"), s.write ? tr("read, and act where the person ticks it") : tr("read")),
        fact(tr("clients people may allow"), (s.clients || []).length ? clean(s.clients.join(", ")) : tr("any")),
        fact(tr("registration"), s.registration ? tr("on, for older clients") : tr("off: clients name themselves by their metadata document")),
        fact(tr("it answers"), (s.allow_from || []).length ? clean(s.allow_from.join(", ")) : tr("from anywhere")),
        fact(tr("an access token lasts"), lasts(s.access_ttl)),
        fact(tr("a grant lasts"), lasts(s.grant_ttl)),
        fact(tr("an unused grant ends after"), s.idle_ttl ? lasts(s.idle_ttl) : tr("never"))),
      el("p", { class: "meta" }, tr("Set under dashboard.mcp in tempeh.yaml; the address and the listener take a restart.")));
  }

  // The trace of a decision as text, fetched once it is shown so that a
  // click can copy it at once.
  const traces = new Map();
  function traceText(id) {
    if (!traces.has(id)) {
      traces.set(id, fetch("api/events/" + encodeURIComponent(id) + "/trace", { cache: "no-store" })
        .then((r) => (r.ok ? r.text() : Promise.reject(new Error(r.status === 404 ? tr("the decision is no longer in memory") : r.status + " " + r.statusText))))
        .catch((err) => { traces.delete(id); throw err; }));
      if (traces.size > 50) traces.delete(traces.keys().next().value);
    }
    return traces.get(id);
  }

  // ---- tops ------------------------------------------------------------------

  const TOPS = [
    ["blocked_clients", tr("Blocked clients"), "ip"],
    ["blocked_paths", tr("Blocked paths"), "path"],
    ["rules", tr("Rules that matched"), "rule"],
    ["networks", tr("Networks (ASN)"), "asn"],
    ["hosts", tr("Hosts"), "host"],
    ["clients", tr("Busiest clients"), "ip"],
    ["paths", tr("Busiest paths"), "path"],
    ["ja4", tr("JA4 fingerprints"), "q"],
    ["ai_clients", tr("AI bots and agents"), "bot"],
    ["mcp_calls", tr("MCP calls"), "mcp"],
  ];

  // A network comes as 24940 or as its name, "AS24940 Hetzner Online GmbH".
  const asnOf = (v) => String(v).replace(/^AS/, "").split(" ")[0];

  // A bot as the lists name it: "GPTBot (verified)", "(not verified)",
  // "(unverifiable)"; "(unverified)" is how older stats named both of the
  // last two. A name without one is the bot alone.
  const VERIFIED_NAME = { yes: tr("verified"), no: tr("not verified"), unverifiable: tr("unverifiable") }; // as shown; VERIFIED_OF reads the lists' own
  const VERIFIED_OF = { verified: "yes", "not verified": "no", unverifiable: "unverifiable", unverified: "" };
  function botOf(v) {
    const m = /^(.*) \((verified|not verified|unverifiable|unverified)\)$/.exec(v);
    return m ? { bot: m[1], verified: VERIFIED_OF[m[2]], labelled: true } : { bot: v, verified: "", labelled: false };
  }

  function setFilter(kind, value) {
    if (kind === "asn") state.asn = asnOf(value);
    else if (kind === "bot") ({ bot: state.bot, verified: state.verified } = botOf(value));
    else if (kind === "category") state.category = value || "unknown"; // as the list names clients without one
    else if (kind === "q") state.q = quoteQ(value); // a JA4, a swarm, a route: one value, whatever it holds
    else state[kind] = value;
  }

  function filterBy(kind, value) {
    if (kind === "host") {
      pickHost(value);
      return;
    }
    for (const k of FILTERS) if (k !== "time") state[k] = ""; // the time stays, as the host does: the frame, not the pick
    setFilter(kind, value);
    $("q").value = state.q;
    showFiltered();
  }

  // The session a good login started that a request carried, or the ones
  // its answer started: how old, whether it came from elsewhere, and a link
  // to the session's requests (docs "Logins").
  function sessionFact(s) {
    if (!s) return null;
    const started = (s.started || []).map((st) => st.slice(st.indexOf("=") + 1));
    const id = s.id || started[0];
    if (!id) return null;
    const said = [];
    if (s.id) {
      const age = s.age || 0;
      const ago = age < 60 ? tr("{seconds} s", { seconds: age }) : tr("{minutes} min", { minutes: fmt(Math.round(age / 60)) });
      said.push(s.via === "callback" ? tr("started {age} ago by a callback", { age: ago }) : tr("started {age} ago by a login", { age: ago }));
      if (s.login_unusual && s.login_unusual.length) said.push(tr("its login was unusual: {what}", { what: unusualWords(s.login_unusual) }));
      if (s.device_changed) said.push(tr("another device than its login"));
      if (s.client_changed) said.push(tr("another address than its login"));
      said.push(tr("this client {accounts} accounts' sessions, this swarm {swarm}", { accounts: s.client_accounts || 0, swarm: s.swarm_accounts || 0 }));
      if (s.login_failure_percent) said.push(tr("{percent}% of the logins failed in the swarm that logged in", { percent: s.login_failure_percent }));
    } else {
      said.push(tr("this answer started it"));
    }
    return el("span", {}, el("button", { type: "button", class: "link", title: tr("Show the requests of this session"), onclick: () => filterQuery("session:" + id) }, clean(id)),
      ", " + said.join("; "));
  }

  // What a login's place is for its account (login.unusual): new on a
  // coarse scale (marked), new only in its network or device (said), or
  // the account still being learned.
  const UNUSUAL = { new_country: tr("a country it never logged in from"), datacenter: tr("a data centre, which it never logged in from"), tor: tr("Tor, which it never logged in through"),
    fast_travel: tr("farther from its last login than anyone travels in the time between") };
  // Where its last good login was, how far and how long before: the sum fast_travel is made of.
  const travelWords = (l) => l.travel_km ? tr("its last good login from {country}, at least {km} km away, {minutes} min before", {
    country: clean(l.travel_from), km: fmt(l.travel_km), minutes: fmt(l.travel_minutes) }) : "";
  const unusualWords = (list) => (list || []).map((u) => UNUSUAL[u] || clean(u)).join("; ");
  function loginPlace(l) {
    if (!l.account || l.accounts && l.accounts.length > 1) return null;
    const known = l.known_logins || 0;
    if (l.unusual && l.unusual.length) {
      return el("span", {}, mark("warn", tr("unusual: {what}", { what: unusualWords(l.unusual) })), " ",
        el("button", { type: "button", class: "link", title: tr("Show the unusual logins"), onclick: () => filterQuery("_exists_:login_unusual") }, tr("all unusual logins")),
        l.travel_km ? el("span", { class: "fact__sub" }, travelWords(l)) : null,
        el("span", { class: "fact__sub" }, tr("after {n} good logins learned", { n: fmt(known) })));
    }
    const said = [];
    if (l.travel_km) said.push(travelWords(l));
    if (l.new_network) said.push(tr("a network new to it"));
    if (l.new_device) said.push(tr("a device new to it"));
    const learning = tr("{n} good logins learned", { n: fmt(known) });
    if (!known && !said.length) return null;
    return clean((said.length ? said.join(", ") + "; " : "") + learning);
  }

  // The headers everyday browsers send, which say little about one request:
  // behind "show all". Host and user-agent have rows of their own.
  const USUAL_HEADERS = new Set(["accept", "accept-encoding", "accept-language", "cache-control", "connection", "content-length", "dnt",
    "host", "if-modified-since", "if-none-match", "keep-alive", "pragma", "priority", "sec-gpc", "te", "upgrade-insecure-requests", "user-agent"]);
  const usualHeader = (k) => USUAL_HEADERS.has(k) || k.startsWith("sec-fetch-") || k.startsWith("sec-ch-ua");
  const OMITTED_HEADER = "…omitted"; // events.omittedHeader: how many past what a decision keeps
  const headersOpen = new Set(); // the decisions whose headers show all, by request id

  // A decision's headers: the ones worth a look, in the order the client sent
  // them, and the usual ones on a click. A header's value filters the
  // decisions by it (headers.<name>:); a hidden one (redact_headers) shows so.
  function headersFact(r) {
    const hs = r.headers || {};
    const sent = [...((r.h2 && r.h2.header_order) || []), ...((r.h1 && r.h1.header_order) || [])].map((k) => String(k).toLowerCase());
    const names = Object.keys(hs).filter((k) => k !== OMITTED_HEADER);
    if (!names.length) return null;
    const rank = (k) => (sent.includes(k) ? sent.indexOf(k) : sent.length);
    names.sort((a, b) => rank(a) - rank(b) || a.localeCompare(b));
    const notable = names.filter((k) => !usualHeader(k));
    const omitted = +hs[OMITTED_HEADER] || 0;
    const value = (k) => {
      const v = String(hs[k]);
      if (v === "[redacted]") return el("span", { class: "meta", title: tr("Never kept: redact_headers, or a name that holds a secret") }, tr("hidden"));
      const q = "headers." + k + ":" + quoteQ(v);
      const text = el("span", { class: "header__value" }, clean(v));
      return /^[a-z0-9_.-]{1,64}$/.test(k) && q.length <= 900
        ? el("button", { type: "button", class: "link header__find", title: tr("Show the decisions with this {name}", { name: clean(k) }), onclick: () => filterQuery(q) }, text)
        : text;
    };
    const row = (k) => el("span", { class: "header" + (usualHeader(k) ? " header--usual" : "") }, el("span", { class: "read__name" }, clean(k) + ":"), " ", value(k));
    const box = el("span", { class: "headers" + (headersOpen.has(r.id) ? " headers--all" : "") }, names.map(row));
    const usual = names.length - notable.length;
    // Shut, a long value shows its first lines: the same click shows it whole.
    const long = names.some((k) => String(hs[k]).length > 160);
    const label = (open) => open ? tr("show fewer") : usual ? tr("show all {n}", { n: names.length }) : tr("show whole values");
    const more = usual > 0 || long ? el("button", { type: "button", class: "link", "aria-expanded": String(headersOpen.has(r.id)), onclick: (ev) => {
      const open = !headersOpen.has(r.id);
      if (open) headersOpen.add(r.id);
      else headersOpen.delete(r.id);
      if (headersOpen.size > 100) headersOpen.delete(headersOpen.values().next().value);
      // The list in the page: a live update morphs the trace and keeps its nodes, not this render's.
      const shown = ev.currentTarget.closest(".headers-fact");
      if (shown) shown.querySelector(".headers").classList.toggle("headers--all", open);
      ev.currentTarget.setAttribute("aria-expanded", String(open));
      ev.currentTarget.textContent = label(open);
    } }, label(headersOpen.has(r.id))) : null;
    const note = [
      notable.length ? (usual ? (usual === 1 ? tr("and 1 usual one") : tr("and {n} usual ones", { n: usual })) : "")
        : tr("only the headers browsers send"),
      omitted ? (omitted === 1 ? tr("1 more not kept") : tr("{n} more not kept", { n: omitted })) : "",
    ].filter(Boolean).join(", ");
    return el("span", { class: "headers-fact" }, box, note || more ? el("span", { class: "meta headers__more" }, note, note && more ? " · " : "", more) : null);
  }

  // The decisions a query finds, and no other filter.
  function filterQuery(q) {
    for (const k of FILTERS) if (k !== "time") state[k] = "";
    state.q = q;
    $("q").value = state.q;
    showFiltered();
  }

  // An API's decisions: one operation, or what its document lacks.
  function filterByAPI(name, op) {
    for (const k of FILTERS) if (k !== "time") state[k] = "";
    state.api = name;
    state.op = op || "";
    $("q").value = state.q;
    showFiltered();
  }

  // Inside a filter a click adds to it: this client, on that path.
  function narrow(kind, value) {
    if (kind === "host") {
      pickHost(value);
      return;
    }
    setFilter(kind, value);
    showFiltered();
  }

  function showFiltered() {
    if (state.page !== "decisions") setPage("decisions", false);
    state.action = "all";
    state.event = "";
    resetPaging();
    syncURL();
    renderTabs();
    renderScope();
    loadEvents();
    $("h-decisions").scrollIntoView({ block: "start" });
  }

  function topLabel(dim, key) {
    if (dim === "rules") return clean(state.rules.get(key) || key);
    if (dim === "countries") return country(key, true);
    if (dim === "tls_groups") return groupLabel(key);
    if (dim === "ciphers") {
      if (key === "other") return tr("others, not known to tempeh");
      const weak = [...tlsNames.weak].some((c) => tlsNames.ciphers[c] === key);
      return weak ? el("span", { class: "tls-item tls-item--weak" }, el("code", { translate: "no" }, clean(key)), el("span", { class: "badge badge--weak" }, tr("weak"))) : clean(key);
    }
    return clean(key);
  }

  function topList(dim, title, kind, rows, pick = filterBy, show = fmt) {
    const max = Math.max(1, ...rows.map((r) => r.count));
    let body;
    if (rows.length) {
      body = el("table", {}, el("tbody", {}, rows.map((r) => {
        const meter = el("span", { class: dim.startsWith("blocked") ? "meter meter--block" : "meter", "aria-hidden": "true" });
        meter.style.transform = "scaleX(" + (r.count / max).toFixed(3) + ")";
        const label = topLabel(dim, r.key);
        // A host without stats of its own cannot be picked.
        const linked = kind && (dim !== "hosts" || (state.knownHosts || []).includes(r.key)) && !(dim === "ciphers" && r.key === "other");
        const name = linked
          ? el("button", { type: "button", class: "link clip", title: clean(r.key), onclick: () => pick(kind, r.key) }, label)
          : el("span", { class: "clip", title: clean(r.key) }, label);
        // Each JA4 with its own ?, which takes that one apart.
        return el("tr", { key: dim + ":" + r.key },
          el("td", {}, dim === "ja4" ? el("span", { class: "top__line" }, name, ja4Help(r.key, null, true))
            : dim === "ciphers" && r.key !== "other" ? el("span", { class: "top__line" }, name, cipherHelp(r.key, true)) : name, meter),
          el("td", { class: "num" }, show(r.count)));
      })));
    } else if (dim === "countries") {
      body = el("p", { class: "meta" }, tr("No countries yet. Set geoip.header (CF-IPCountry behind Cloudflare) or geoip.database in tempeh.yaml."));
    } else if (dim === "networks") {
      body = el("p", { class: "meta" }, tr("No networks yet. Set geoip.asn_database in tempeh.yaml; tempeh geoip sync downloads it."));
    } else {
      body = el("p", { class: "meta" }, tr("Nothing in this window."));
    }
    return el("div", { class: "top", key: dim }, el("h3", { class: dim === "ja4" || dim === "ciphers" ? "top__head" : null }, title,
      dim === "ja4" ? ja4Help() : dim === "ciphers" ? cipherHelp() : null), body);
  }

  // With a kind a row picks its decisions on a click; "other" cannot.
  function mix(title, rows, total, name, kind = null, pick = filterBy) {
    const shown = rows.slice(0, 5);
    const rest = total - shown.reduce((a, r) => a + r.count, 0);
    if (rest > 0) shown.push({ key: "other", count: rest, other: true });
    const tone = (r, i) => "w-" + (r.key === "block" ? "4xx" : /^[45](xx|\d\d)$/.test(r.key) ? r.key[0] + "xx" : i); // errors keep their colour wherever they rank
    const nameOf = (r) => (r.other ? tr("other") : clean(name(r.key)));
    const bar = el("div", { class: "mix", role: "img", "aria-label": title + ": " + shown.map((r) => nameOf(r) + " " + pct(r.count, total)).join(", ") },
      shown.map((r, i) => {
        const seg = el("span", { class: tone(r, i) });
        seg.style.flexGrow = String(r.count);
        return seg;
      }));
    return el("div", { class: "top", key: title },
      el("h3", {}, title),
      total ? [bar, el("table", {}, el("tbody", {}, shown.map((r, i) => el("tr", {},
        el("td", {}, el("span", { class: "key" }, el("span", { class: "swatch swatch--block " + tone(r, i), "aria-hidden": "true" }),
          kind && !r.other
            ? el("button", { type: "button", class: "link clip", title: tr("Show these decisions"), onclick: () => pick(kind, r.key) }, nameOf(r))
            : nameOf(r))),
        el("td", { class: "num" }, fmt(r.count)),
        el("td", { class: "num meta" }, pct(r.count, total))))))]
        : el("p", { class: "meta" }, tr("Nothing in this window.")));
  }

  // Hosts clients asked for that tempeh refuses (421): one of yours missing
  // from hosts, or a scanner's guess. The line to paste lists both kinds of
  // name, the served and the asked for, as they stand.
  // Long lists show a few rows and open on a click; what is open is
  // remembered in this browser.
  const FOLD_KEY = "tempeh-folds";
  const folds = (() => {
    try { return JSON.parse(localStorage.getItem(FOLD_KEY) || "{}"); } catch { return {}; }
  })();
  function toggleFold(name, rerender) {
    folds[name] = !folds[name];
    try { localStorage.setItem(FOLD_KEY, JSON.stringify(folds)); } catch { /* private window */ }
    rerender();
  }

  // A chevron that points down when open.
  const chevron = (open) => svg("svg", { class: "icon chevron" + (open ? " chevron--open" : ""), viewBox: "0 0 16 16", width: "12", height: "12", "aria-hidden": "true", focusable: "false" },
    svg("path", { d: "M5 3l6 5-6 5z" }));

  // Names tempeh refused (421) in the last day, on the settings page next
  // to the hosts served. A name served since drops out at once; names that
  // are only guesses can be hidden, in this browser.
  const HIDE_KEY = "tempeh-hidden-hosts";
  const hiddenHosts = new Set((() => {
    try { return JSON.parse(localStorage.getItem(HIDE_KEY) || "[]"); } catch { return []; }
  })());
  const refusing = { rows: null };

  function setHidden(name, hide) {
    if (hide) hiddenHosts.add(name); else hiddenHosts.delete(name);
    try { localStorage.setItem(HIDE_KEY, JSON.stringify([...hiddenHosts])); } catch { /* private window */ }
    renderRefused();
    say(hide ? tr("{name} hidden in this browser. “show hidden” brings it back.", { name: clean(name) }) : tr("{name} shown again.", { name: clean(name) }));
  }

  const servedList = () => serving.rep ? [...(serving.rep.config || []), ...(serving.rep.added || []).map((e) => e.name)] : [];
  // Whether a name is served now: listed, or under a *.domain listed.
  const servedNow = (name) => servedList().some((h) => h === name || (h.startsWith("*.") && name.endsWith(h.slice(1))));

  function renderRefused() {
    const rep = serving.rep;
    $("refused-block").hidden = !rep || rep.any; // nothing is refused while any name is served
    if (!rep || rep.any || !refusing.rows) return;
    const all = refusing.rows.filter((r) => !servedNow(r.key));
    const hidden = all.filter((r) => hiddenHosts.has(r.key)).length;
    const rows = folds.showHidden ? all : all.filter((r) => !hiddenHosts.has(r.key));
    const again = renderRefused;
    const toggleHidden = hidden ? el("button", { type: "button", class: "link fold", "aria-expanded": String(!!folds.showHidden), onclick: () => toggleFold("showHidden", again) },
      chevron(folds.showHidden), folds.showHidden ? tr("hide the hidden again") : tr("show hidden ({n})", { n: fmt(hidden) })) : null;
    if (!rows.length) {
      empty($("refused"), hidden ? tr("Only hidden names were refused.") : tr("No name refused in the last 24 hours."),
        tr("A name not in hosts gets 421; if one of yours does, it shows up here."), toggleHidden);
      return;
    }
    const names = rows.filter((r) => !hiddenHosts.has(r.key)).map((r) => r.key);
    const line = "hosts: [" + [...servedList(), ...names].map((h) => /^[a-z0-9.-]+$/.test(h) ? h : JSON.stringify(h)).join(", ") + "]";
    full($("refused"),
      grid("refused", rows, [
        { key: "name", label: tr("name"), sort: (r) => r.key },
        { key: "requests", label: tr("requests"), cls: "num", sort: (r) => r.count },
        actionsCol(),
      ], (r) => {
        const off = hiddenHosts.has(r.key);
        return el("tr", { key: "m:" + r.key, class: off ? "is-hidden" : null },
          el("td", {}, hostCell(r.key)),
          el("td", { class: "num" }, fmt(r.count)),
          el("td", { class: "nowrap wrap-narrow" }, el("span", { class: "acts" },
            allowed.admin && !off ? el("button", { type: "button", class: "link", onclick: () => serveNames([r.key]) }, tr("serve")) : null,
            el("button", { type: "button", class: "link", onclick: () => setHidden(r.key, !off) }, off ? tr("show") : tr("hide")))));
      }, { cls: "compact", size: 10, label: tr("Refused name pages") }),
      el("p", { class: "meta refused-help" }, allowed.admin
        ? trn("If one is yours, serve it here or add it to {hosts} in tempeh.yaml; the rest are guesses, which you can hide.", { hosts: el("code", {}, "hosts") })
        : trn("If one is yours, serve it by adding it to {hosts} in tempeh.yaml; the rest are guesses, which you can hide.", { hosts: el("code", {}, "hosts") })),
      toggleHidden,
      el("button", { type: "button", class: "link fold", "aria-expanded": String(!!folds.hostsLine), onclick: () => toggleFold("hostsLine", again) },
        chevron(folds.hostsLine), tr("hosts: line for tempeh.yaml"), el("span", { class: "wide-only" }, tr(", with the names not hidden"))),
      folds.hostsLine ? el("p", { class: "hosts-line" }, el("code", {}, clean(line)), " ", copyButton(line)) : null);
  }

  // ---- hosts served ------------------------------------------------------------

  // The names tempeh serves: those in tempeh.yaml stay, those added here can
  // go again. Nothing listed means any name: the first name added makes
  // every other one get 421, so that one asks first, and takes along the
  // names served in the window shown.
  const serving = { rep: null, pending: null };

  function renderHostList(rep) {
    serving.rep = rep;
    renderRefused();
    const n = (rep.config || []).length + (rep.added || []).length;
    $("hosts-meta").textContent = rep.any ? tr("any name is served: hosts is empty")
      : n === 1 ? tr("{n} name served, others get 421", { n: fmt(n) }) : tr("{n} names served, others get 421", { n: fmt(n) });
    // With nothing listed there is nothing to find: the field is only for serving.
    $("hosts-form").hidden = rep.any && !allowed.admin;
    const q = rep.any ? "" : $("hosts-name").value.trim().toLowerCase();
    if (rep.any) {
      $("hosts-found").textContent = "";
      empty($("hosts-list"), tr("Every name is served."), allowed.admin
        ? tr("Add the first, and only the names listed are served from then on. The names served lately are added with it.")
        : tr("Set hosts in tempeh.yaml, or turn on dashboard.actions to add them here."));
      return;
    }
    const via = rep.via || {};
    const rows = [
      ...(rep.config || []).map((name) => ({ name, from: "tempeh.yaml" })),
      ...(rep.added || []).map((e) => ({ name: e.name, from: addedBy(e), added: true })),
    ];
    // A name typed finds the names that hold it, and the *.domain that serves it.
    const found = q ? rows.filter((r) => {
      const h = r.name.toLowerCase();
      return h.includes(q) || h.startsWith("*.") && q.endsWith(h.slice(1));
    }) : rows;
    $("hosts-found").textContent = q && found.length ? tr("{found} of {total} match", { found: fmt(found.length), total: fmt(rows.length) }) : ""; // none: the list says so
    if (!found.length) {
      empty($("hosts-list"), tr("No name served matches “{q}”.", { q: clean(q) }), allowed.admin ? tr("serve adds it, if it is yours.") : "");
      return;
    }
    full($("hosts-list"), grid("hosts", found, [
      { key: "name", label: tr("name"), sort: (r) => r.name },
      { key: "goes", label: tr("goes to"), sort: (r) => via[r.name] || "" },
      { key: "from", label: tr("from"), cls: "opt", sort: (r) => r.from },
      allowed.admin ? actionsCol() : null,
    ], (r) => el("tr", { key: r.name },
        el("td", {}, hostCell(r.name)),
        el("td", {}, via[r.name]
          ? el("span", { class: "clip wrap-url goes goes--ext", title: tr("A route of its own: {upstream}", { upstream: clean(via[r.name]) }) }, "→ " + clean(via[r.name]))
          : el("span", { class: "goes", title: clean(rep.main || "") }, tr("local proxy"))),
        el("td", { class: "meta opt" }, clean(r.from)),
        allowed.admin ? el("td", { class: "nowrap" }, r.added || writesConfig()
          ? sureButton(tr("stop serving"), () => doing(removal("host:" + r.name, "api/hosts/" + encodeURIComponent(r.name)), tr("No longer serving {name}.", { name: clean(r.name) })), "host:" + r.name)
          : el("span", { class: "meta", title: tr("Change it in tempeh.yaml") }, tr("fixed"))) : null), { size: 10, label: tr("Host pages") }));
  }

  // Who added a host or a route here, and when, as the lists show it.
  function addedBy(e) {
    return (e.by ? tr("added by {who}", { who: e.by }) : tr("added")) + (e.added ? ", " + since(e.added) : "");
  }

  // Where hosts go: routes of their own, from tempeh.yaml (fixed) or added
  // here, and the main upstream, the local reverse proxy, for the rest.
  // A host name that breaks only after its dots, never inside a label.
  const hostCell = (name) => el("code", { class: "host-name" },
    clean(name).split(".").flatMap((part, i, all) => (i < all.length - 1 ? [part + ".", el("wbr")] : [part])));

  const VERIFY = { "": tr("must be valid"), full: tr("must be valid"), ignore_expiry: tr("may have expired"), off: tr("not checked") };

  // What the route form would add. A server is an address or a URL; without
  // a scheme it is https. An address has no name of its own to be asked
  // for, so it is asked for the site by default, and its certificate is
  // checked for the site too: what a CDN does with an origin.
  function routeDraft() {
    const site = $("route-host").value.trim().toLowerCase(), raw = $("route-upstream").value.trim();
    let url = null;
    try { url = raw ? new URL(/^[a-z][a-z0-9+.-]*:\/\//i.test(raw) ? raw : "https://" + raw) : null; } catch { /* not yet a URL */ }
    const name = url ? url.hostname.replace(/^\[|\]$/g, "") : "";
    const ip = /^[\d.]+$/.test(name) || name.includes(":");
    const https = !!url && url.protocol === "https:";
    const send = $("route-send").value;
    return { site, raw, url, name, ip, https, send, sni: https && ip && send === "" };
  }

  function sayRoute() {
    const d = routeDraft();
    $("route-send-field").hidden = !d.url;
    $("route-verify-field").hidden = !!d.url && !d.https;
    const siteName = d.site.startsWith("*.") ? tr("the name the visitor asked for") : d.site || tr("the site");
    const opts = $("route-send").options;
    opts[0].textContent = d.site && !d.site.startsWith("*.") ? d.site : tr("the site’s name");
    opts[1].textContent = d.name || tr("its own name");
    const says = $("route-says");
    says.classList.remove("flag-note");
    if (!d.site || !d.url) {
      says.textContent = tr("A route sends one site to a server elsewhere. Its visitors only ever see tempeh: the server’s address stays out of their browser.");
      return;
    }
    if (d.name === d.site || (d.site.startsWith("*.") && d.name.endsWith(d.site.slice(1)))) {
      says.classList.add("flag-note");
      says.textContent = tr("That is the site itself: once its DNS points here, tempeh would call itself. Give the server’s address, or another of its names.");
      return;
    }
    const v = {
      site: d.site.startsWith("*.") ? tr("any name under {domain}", { domain: d.site.slice(2) }) : d.site,
      server: d.name + (d.url.port ? ":" + d.url.port : ""),
      asked: d.send === "upstream" ? d.name : siteName,
      cert: d.sni ? siteName : d.name,
    };
    const check = $("route-verify").value;
    says.textContent = !d.https ? tr("Visitors to {site} reach {server} over plain HTTP, unencrypted: keep that to a private network. It is asked for {asked}.", v)
      : check === "off" ? tr("Visitors to {site} reach {server} over HTTPS. It is asked for {asked} and has to show any certificate.", v)
        : check === "ignore_expiry" ? tr("Visitors to {site} reach {server} over HTTPS. It is asked for {asked} and has to show a certificate, expired or not, for {cert}.", v)
          : tr("Visitors to {site} reach {server} over HTTPS. It is asked for {asked} and has to show a valid certificate for {cert}.", v);
  }
  // What a route of a host's list takes, under the host: its order, name
  // and conditions. A host with one route and no conditions shows none.
  function routePicks(r) {
    const parts = [];
    if (r.path) parts.push(tr("path {path}", { path: r.path }) + (r.strip_prefix ? ", " + tr("taken off") : ""));
    if (r.methods && r.methods.length) parts.push(r.methods.join(", "));
    if (r.when) parts.push(tr("when {condition}", { condition: r.when }));
    if (r.timeouts) parts.push(tr("timeouts: {timeouts}", { timeouts: r.timeouts }));
    if (r.balance) parts.push(r.balance);
    if (!parts.length && !(r.order > 1) && !r.name) return null;
    const head = (r.order ? r.order + ". " : "") + (r.name ? r.name + ": " : "");
    return el("div", { class: "meta" }, el("span", { class: "clip", title: clean(head + parts.join(" · ")) },
      clean(head + (parts.length ? parts.join(" · ") : tr("everything else")))));
  }

  // Whether changes to what tempeh.yaml holds go into it (write_config).
  const writesConfig = () => !!(allowed.config && allowed.config.writes);
  // How many routes the file gives a host, when more than one.
  const several = (list, host) => { const n = (list || []).filter((r) => r.host === host).length; return n > 1 ? n : 0; };

  // Says once, at the foot of status, where the changes made here go.
  function renderConfigNote() {
    const c = allowed.config, note = $("config-note");
    $("pages-save").hidden = !allowed.admin || !writesConfig();
    note.hidden = !allowed.admin || !c;
    if (note.hidden) return;
    note.textContent = c.writes
      ? tr("Hosts, routes, backends, bot rules, rule modes, thresholds and pages changed here are written into {path}, the version before kept in the data directory.", { path: clean(c.path) })
      : tr("Changes made here stay in the data directory: {why}. What tempeh.yaml sets is changed there.", { why: c.why ? clean(c.why) : tr("tempeh.yaml is not written") });
  }

  function renderUpstreams(rep) {
    $("upstreams-meta").textContent = tr("hosts without a route go to {upstream}", { upstream: rep.main ? clean(rep.main) : tr("the main upstream") });
    renderBackends(rep);
    $("route-edit-start").hidden = !allowed.admin;
    const rows = [
      ...(rep.config || []).map((r) => ({ ...r, from: "tempeh.yaml" })),
      ...(rep.added || []).map((r) => ({ ...r, from: addedBy(r), added: true })),
    ];
    if (!rows.length) {
      empty($("upstreams"), tr("No routes: every host goes to the local proxy."), allowed.admin
        ? "" : tr("Add routes in tempeh.yaml, or turn on dashboard.actions to add them here."));
      return;
    }
    full($("upstreams"), grid("upstreams", rows, [
      { key: "site", label: tr("site"), sort: (r) => r.host },
      { key: "server", label: tr("server"), sort: (r) => (r.backend ? r.backend + " " : "") + r.upstream },
      { key: "asked", label: tr("asked for"), cls: "opt", sort: (r) => r.send_host || "" },
      { key: "certificate", label: tr("certificate"), cls: "opt" },
      { key: "from", label: tr("from"), cls: "opt", sort: (r) => r.from },
      allowed.admin ? actionsCol() : null,
    ], (r) => el("tr", { key: r.host + " " + (r.order || 0) },
        el("td", {}, hostCell(r.host), routePicks(r)),
        el("td", {}, r.backend ? el("span", { class: "meta" }, tr("backend {name}:", { name: clean(r.backend) }) + " ") : null,
          el("span", { class: "clip wrap-url", title: clean(r.upstream) }, clean(r.upstream))),
        el("td", { class: "meta opt" }, r.send_host === "upstream" ? tr("its own name") : r.send_host ? clean(r.send_host) : tr("the site’s name")),
        el("td", { class: "meta opt" }, (r.upstream || "").startsWith("https:")
          ? (VERIFY[r.tls_verify || ""] || clean(r.tls_verify)) + (r.tls_verify === "off" ? "" : r.sni_from_host ? ", " + tr("for the site") : ", " + tr("for the server"))
          : tr("plain http")),
        el("td", { class: "meta opt" }, clean(r.from)),
        allowed.admin ? el("td", { class: "nowrap" }, !r.added && (r.order || 1) === 1 ? el("button", { type: "button", class: "link", onclick: () => openRoutes(r.host) }, tr("edit")) : null, " ", r.added || writesConfig() && (r.order || 1) === 1
          ? sureButton(r.added || !several(rep.config, r.host) ? tr("remove") : tr("remove all {n}", { n: several(rep.config, r.host) }),
            () => doing(removal("route:" + r.host, "api/routes/" + encodeURIComponent(r.host)), tr("Routes for {host} removed.", { host: clean(r.host) })), "route:" + r.host)
          : writesConfig() ? null : el("span", { class: "meta", title: tr("Change it in tempeh.yaml") }, tr("fixed"))) : null), { label: tr("Route pages") }));
  }

  // ---- routes and backends, edited ------------------------------------------

  // The editor of one site's routes or one backend: a draft of what
  // tempeh.yaml has (api/routes/{host}/source), checked (plan) and saved
  // as a whole on the version it was read at. A change to the host the
  // dashboard is opened under needs the host typed, and the page confirms
  // it through the new route; without that it is undone within a minute.
  const routing = { backends: [], host: null, routes: null, version: "", protectedHost: false, confirm: "",
    backend: null, backendDoc: null, backendVersion: "", usedBy: [] };

  // send is write, keeping what the server answered on a refusal: the YAML
  // to paste, the host to confirm.
  async function send(method, path, body) {
    const headers = { "Tempeh-Action": "1", Accept: "application/json" };
    if (body != null) headers["Content-Type"] = "application/json";
    const r = await fetch(path, { method, headers, cache: "no-store", body });
    signedOut(r);
    let out = null;
    try { out = await r.json(); } catch { /* 204 */ }
    return { ok: r.ok, status: r.status, out: out || {} };
  }

  // Addresses, one a line: the URL, then weight=3 and backup where set. A
  // URL shown without what it carries (secret) comes back so when its line
  // is left as it was.
  const addrLines = (up) => (up || []).map((a) => a.url + (a.weight > 1 ? " weight=" + a.weight : "") + (a.backup ? " backup" : "")).join("\n");
  function parseAddrs(text, shown) {
    return text.split("\n").map((l) => l.trim()).filter(Boolean).map((l) => {
      const [url, ...rest] = l.split(/\s+/);
      const a = { url };
      for (const t of rest) {
        if (t === "backup") a.backup = true;
        else if (/^weight=\d+$/.test(t)) a.weight = +t.slice(7);
      }
      const kept = (shown || []).find((s) => s.secret && s.url === url);
      if (kept) a.secret = kept.secret; // the token that stands for its URL in tempeh.yaml
      return a;
    });
  }

  const field = (label, input, note) => el("label", { class: "field" }, el("span", { class: "field__label" }, label), input, note ? el("span", { class: "meta" }, note) : null);
  function textIn(value, set, attrs) {
    return el("input", { class: "input", type: "text", autocomplete: "off", spellcheck: "false", value: value || "", oninput: (ev) => set(ev.target.value.trim()), ...(attrs || {}) });
  }
  function choose(value, options, set, label) {
    return el("select", { class: "select", "aria-label": label, onchange: (ev) => set(ev.target.value) },
      options.map(([v, t]) => el("option", { value: v, selected: (value || "") === v }, t)));
  }

  // The fields of an upstream of its own (a route's or a backend's).
  function upstreamFields(doc, connect) {
    const shown = doc.upstream ? doc.upstream.slice() : [];
    doc.health ||= {};
    doc.timeout ||= {};
    doc.balance ||= {};
    return [
      field(tr("servers, one a line"), el("textarea", { class: "input input--area", rows: "3", spellcheck: "false", placeholder: "http://10.0.0.11:8080\nhttp://10.0.0.12:8080 weight=3\nhttp://10.0.0.13:8080 backup",
        oninput: (ev) => { doc.upstream = parseAddrs(ev.target.value, shown); } }, addrLines(shown)),
      shown.some((a) => a.secret) ? tr("a URL shown without its password or query keeps them while its line stays as it is") : null),
      el("div", { class: "field-row" },
        field(tr("ask the servers for"), choose(doc.host === "upstream" ? "upstream" : doc.host ? "other" : "", [["", tr("the site’s name")], ["upstream", tr("their own name")], ["other", tr("another name…")]],
          (v) => { doc._otherHost = v === "other"; doc.host = v === "other" ? (doc.host && doc.host !== "upstream" ? doc.host : "") : v; renderEditors(); }, "host")),
        doc.host && doc.host !== "upstream" || doc._otherHost ? field(tr("name"), textIn(doc.host, (v) => { doc.host = v; })) : null,
        field(tr("certificate"), choose(doc.tls_verify, [["", tr("as upstream_tls_verify")], ["full", tr("must be valid")], ["ignore_expiry", tr("may have expired")], ["off", tr("is not checked")]], (v) => { doc.tls_verify = v; }, "tls_verify")),
        field(tr("key exchange"), choose(doc.post_quantum, [["", tr("as upstream_post_quantum")], ["prefer", tr("post-quantum where it can")], ["require", tr("post-quantum only")]], (v) => { doc.post_quantum = v; }, "post_quantum"))),
      el("details", { class: "route-more" }, el("summary", {}, tr("health check, timeouts, balancing")),
        el("div", { class: "field-row" },
          field(tr("health check path"), textIn(doc.health.path, (v) => { doc.health.path = v; }, { placeholder: "/healthz" })),
          field(tr("every"), textIn(doc.health.interval, (v) => { doc.health.interval = v; }, { placeholder: "5s", class: "input input--short" }))),
        el("div", { class: "field-row" },
          connect ? field(tr("connect within"), textIn(doc.timeout.connect, (v) => { doc.timeout.connect = v; }, { placeholder: "30s", class: "input input--short" })) : null,
          field(tr("answer within"), textIn(doc.timeout.response, (v) => { doc.timeout.response = v; }, { placeholder: "60s", class: "input input--short" }))),
        el("div", { class: "field-row" },
          field(tr("spread by"), choose(doc.balance.method, [["", tr("turns, by weight")], ["least_conn", tr("fewest in flight")]], (v) => { doc.balance.method = v; }, "balance")),
          field(tr("keep a visitor on one server"), choose(doc.balance.sticky, [["", tr("no")], ["cookie", tr("by a cookie")], ["client", tr("by the client’s address")]], (v) => { doc.balance.sticky = v; }, "sticky")),
          field(tr("slow start"), textIn(doc.balance.slow_start, (v) => { doc.balance.slow_start = v; }, { placeholder: "30s", class: "input input--short" })))),
    ];
  }

  // A draft as it is sent: no empty maps or strings, durations as typed.
  function tidy(o) {
    if (Array.isArray(o)) return o.map(tidy);
    if (!o || typeof o !== "object") return o;
    const out = {};
    for (const [k, v] of Object.entries(o)) {
      if (k.startsWith("_")) continue;
      const t = tidy(v);
      if (t === "" || t === false || t == null || Array.isArray(t) && !t.length || typeof t === "object" && !Array.isArray(t) && !Object.keys(t).length) continue;
      out[k] = t;
    }
    return out;
  }

  function routeCard(rt, i, list) {
    const own = !rt.backend;
    const move = (d) => { const j = i + d; [list[i], list[j]] = [list[j], list[i]]; renderEditors(); };
    return el("fieldset", { class: "route-card", key: "r" + i },
      el("legend", {}, tr("route {n}", { n: i + 1 }), rt.name ? " · " + clean(rt.name) : ""),
      el("div", { class: "field-row" },
        field(tr("name (req.backend)"), textIn(rt.name, (v) => { rt.name = v; }, { placeholder: "api", class: "input input--short" })),
        field(tr("path"), textIn(rt.path, (v) => { rt.path = v; }, { placeholder: tr("/api (empty: all)") })),
        field(tr("methods"), textIn((rt.methods || []).join(", "), (v) => { rt.methods = v.split(/[\s,]+/).filter(Boolean); }, { placeholder: tr("GET, POST (empty: all)") }))),
      field(tr("when (a condition in CEL, optional)"), el("textarea", { class: "input input--area", rows: "2", spellcheck: "false", placeholder: "\"x-beta\" in req.headers",
        oninput: (ev) => { rt.when = ev.target.value; } }, rt.when || "")),
      el("label", { class: "check" }, el("input", { type: "checkbox", checked: !!rt.strip_prefix, onchange: (ev) => { rt.strip_prefix = ev.target.checked; } }),
        " " + tr("take the path off before it goes on (/api/orders reaches it as /orders)")),
      field(tr("goes to"), choose(own ? "" : rt.backend, [["", tr("servers of its own")], ...routing.backends.map((b) => [b, tr("backend {name}", { name: b })])], (v) => {
        rt.backend = v;
        if (v) {
          // What belongs to the backend goes from the route.
          delete rt.upstream; delete rt.host; delete rt.tls_verify; delete rt.post_quantum; delete rt.sni_from_host; delete rt.health; delete rt.balance;
          if (rt.timeout) delete rt.timeout.connect;
        }
        renderEditors();
      }, tr("goes to"))),
      own ? upstreamFields(rt, true) : el("div", { class: "field-row" },
        field(tr("answer within"), textIn((rt.timeout || {}).response, (v) => { (rt.timeout ||= {}).response = v; }, { placeholder: tr("the backend’s"), class: "input input--short" }))),
      el("div", { class: "field-row route-card__acts" },
        el("button", { type: "button", class: "link", disabled: i === 0, onclick: () => move(-1) }, tr("move up")),
        el("button", { type: "button", class: "link", disabled: i === list.length - 1, onclick: () => move(1) }, tr("move down")),
        el("button", { type: "button", class: "link", disabled: list.length === 1, onclick: () => { list.splice(i, 1); renderEditors(); } }, tr("remove this route"))));
  }

  // Which of the recent requests for the site the draft sends elsewhere.
  function movesView(m) {
    if (!m || !m.seen) return el("p", { class: "meta" }, tr("No recent request for this site in memory to try the draft on."));
    if (!m.moved) return el("p", { class: "meta" }, tr("Of the last {n} requests for this site, none would go elsewhere.", { n: fmt(m.seen) }));
    return el("details", { open: true }, el("summary", {}, tr("{moved} of the last {n} requests would go elsewhere", { moved: fmt(m.moved), n: fmt(m.seen) }) +
        (m.to_none ? ", " + tr("{n} to no route (404)", { n: fmt(m.to_none) }) : "") + (m.ambiguous ? ", " + tr("{n} refused", { n: fmt(m.ambiguous) }) : "")),
      el("div", { class: "table-wrap" }, el("table", { class: "compact" },
        el("thead", {}, el("tr", {}, el("th", { scope: "col" }, tr("request")), el("th", { scope: "col" }, tr("now")), el("th", { scope: "col" }, tr("with the draft")))),
        el("tbody", {}, (m.samples || []).map((s, i) => el("tr", { key: "m" + i },
          el("td", {}, el("span", { class: "clip wrap-url" }, clean(s.method + " " + s.path))),
          el("td", { class: "meta" }, clean(s.from)), el("td", {}, mark(/404|refused/.test(s.to) ? "warn" : "off", clean(s.to)))))))),
      m.errors ? el("p", { class: "meta" }, tr("{n} of them made a condition fail to evaluate.", { n: fmt(m.errors) })) : null);
  }

  // Earlier versions of what the editor holds, from tempeh.yaml's config
  // history, loaded when the fold is opened: one taken becomes the draft,
  // checked and saved as any other.
  function versionsView(path, take, summary) {
    const list = el("div", { class: "route-versions" }, el("p", { class: "meta" }, "…"));
    return el("details", { class: "route-more", ontoggle: (ev) => {
      if (!ev.target.open) return;
      api(path).then((vs) => {
        if (!vs.length) { list.replaceChildren(el("p", { class: "meta" }, tr("No earlier version kept."))); return; }
        list.replaceChildren(el("ul", { class: "route-warnings" }, vs.map((v) => el("li", {},
          el("span", { class: "meta" }, tr("before {when}:", { when: whenShort(v.at) }) + " "), clean(summary(v)), " ",
          el("button", { type: "button", class: "link", onclick: () => { take(v); renderEditors(); say(tr("Taken as the draft: check it, then save.")); } }, tr("take as draft"))))));
      }).catch((err) => list.replaceChildren(mark("bad", clean(err.message))));
    } }, el("summary", {}, tr("earlier versions")), list);
  }

  // The route tester: a request, as pasted, tried now and on the draft.
  function testerView(list) {
    const req = routing.tryReq ||= { method: "GET", path: "/", headers: "", client_ip: "", country: "" };
    const out = el("p", { class: "meta", role: "status", "aria-live": "polite" });
    const tried = (t) => !t ? tr("the main upstream") : t.ambiguous ? tr("refused ({what} as sent or decoded)", { what: clean(t.ambiguous) })
      : t.too_large ? tr("refused (too large for the condition of route {n})", { n: clean(t.too_large) })
      : t.index < 0 ? tr("no route (404)") : tr("route {n}", { n: t.index + 1 }) + (t.name ? " (" + clean(t.name) + ")" : "");
    const run = (ev) => {
      ev.preventDefault();
      const headers = {};
      for (const l of req.headers.split("\n")) {
        const i = l.indexOf(":");
        if (i > 0) headers[l.slice(0, i).trim()] = l.slice(i + 1).trim();
      }
      send("POST", "api/routes/" + encodeURIComponent(routing.host) + "/try", JSON.stringify({ routes: tidy(list),
        request: { method: req.method, path: req.path, headers, client_ip: req.client_ip, country: req.country } })).then((r) => {
        if (!r.ok) { out.replaceChildren(mark("bad", clean(r.out.error || r.status + ""))); return; }
        out.replaceChildren(...trn("Now: {now} · with the draft: {draft}", { now: tried(r.out.now), draft: el("strong", {}, tried(r.out.draft)) }),
          (r.out.draft.errors || []).length ? el("span", { class: "meta" }, " (" + clean(r.out.draft.errors.join("; ")) + ")") : "");
      });
    };
    return el("details", { class: "route-more" }, el("summary", {}, tr("try a request")),
      el("form", { class: "field-row", novalidate: true, onsubmit: run },
        field(tr("method"), choose(req.method, ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"].map((m) => [m, m]), (v) => { req.method = v; }, tr("method"))),
        field(tr("path"), textIn(req.path, (v) => { req.path = v; }, { placeholder: "/api/orders?x=1" })),
        field(tr("client"), textIn(req.client_ip, (v) => { req.client_ip = v; }, { placeholder: "203.0.113.7", class: "input input--short" })),
        field(tr("country"), textIn(req.country, (v) => { req.country = v; }, { placeholder: "AT", class: "input input--short" })),
        el("button", { type: "submit", class: "btn" }, tr("try"))),
      field(tr("headers, one a line"), el("textarea", { class: "input input--area", rows: "2", spellcheck: "false", placeholder: "X-Beta: 1",
        oninput: (ev) => { req.headers = ev.target.value; } }, req.headers)),
      out);
  }

  // What a check or a save said: warnings, the error, the diff, the YAML.
  function planView(p, box) {
    const pre = (s) => el("pre", { class: "route-yaml" }, s);
    box.replaceChildren(
      p.error ? el("p", { class: "route-said" }, mark("bad", clean(p.error))) : null,
      (p.warnings || []).length ? el("ul", { class: "route-warnings" }, p.warnings.map((w) => el("li", {}, mark("warn", clean(w))))) : null,
      p.moves ? movesView(p.moves) : null,
      p.diff ? el("details", { open: true }, el("summary", {}, tr("what changes in tempeh.yaml")), pre(p.diff)) : p.changed === false && !p.error ? el("p", { class: "meta" }, tr("Nothing changes.")) : null,
      p.yaml ? el("details", { open: p.writes === false }, el("summary", {}, p.writes === false ? tr("paste this into tempeh.yaml, then reload") : tr("the YAML")),
        pre(p.yaml), el("button", { type: "button", class: "link", onclick: () => navigator.clipboard && navigator.clipboard.writeText(p.yaml).then(() => say(tr("Copied."))) }, tr("copy"))) : null);
  }

  async function openRoutes(host) {
    host = String(host || "").trim().toLowerCase();
    if (!host) return;
    const src = await api("api/routes/" + encodeURIComponent(host) + "/source").catch((err) => { say(clean(err.message), true); return null; });
    if (!src) return;
    Object.assign(routing, { host: src.host, routes: src.routes.length ? src.routes : [{ upstream: [] }], version: src.version, protectedHost: !!src.protected, confirm: "", from: "", writes: src.writes, why: src.why });
    renderEditors();
    $("route-editor").scrollIntoView({ block: "start", behavior: still() ? "auto" : "smooth" });
  }

  async function openBackend(name) {
    name = String(name || "").trim().toLowerCase();
    if (!name) return;
    const src = await api("api/backends/" + encodeURIComponent(name) + "/source").catch((err) => { say(clean(err.message), true); return null; });
    if (!src) return;
    Object.assign(routing, { backend: src.name, backendDoc: src.exists ? src.backend : { upstream: [] }, backendVersion: src.version, usedBy: src.used_by || [], backendExists: src.exists, backendWrites: src.writes, backendFrom: "" });
    renderEditors();
    $("backend-editor").scrollIntoView({ block: "start", behavior: still() ? "auto" : "smooth" });
  }

  async function saveRoutes(said) {
    const body = JSON.stringify({ routes: tidy(routing.routes), version: routing.version, confirm: routing.confirm, from: routing.from || "" });
    const r = await send("PUT", "api/routes/" + encodeURIComponent(routing.host), body);
    if (r.status === 428) {
      routing.askConfirm = true;
      routing.said = { error: r.out.error };
      renderEditors(); // draws the field to type the host in, and the message
      return;
    }
    if (!r.ok) {
      planView({ error: r.out.error || r.status + "", yaml: r.out.yaml, writes: r.out.yaml ? false : undefined }, said);
      return;
    }
    if (r.out.revert) {
      // Through the new route: if it does not lead back here, the change is undone.
      const c = await send("POST", "api/routing/confirm/" + encodeURIComponent(r.out.revert)).catch(() => ({ ok: false }));
      say(c.ok ? tr("Saved, and confirmed through the new route.") : tr("Saved, but the page could not confirm it through the new route: it is undone within a minute."), !c.ok);
    } else {
      say(tr("The routes of {host} are saved.", { host: clean(routing.host) }));
    }
    routing.host = null;
    renderEditors();
    await refresh();
    watchWorkers();
  }

  // After a save: on how many workers the change is in force, from their
  // heartbeats (cluster.redis), asked a few times while they take it up.
  function watchWorkers(tries = 3) {
    setTimeout(async () => {
      // Workers that are not running take nothing up: they are left out.
      const ws = ((await api("api/routing/workers").catch(() => null)) || []).filter((w) => w.up || w.self);
      if (ws.length < 2) return; // one worker: nothing to tell
      const known = ws.filter((w) => w.same != null);
      const behind = ws.filter((w) => w.same === false).map((w) => w.name || tr("unnamed"));
      if (behind.length && tries > 1) { watchWorkers(tries - 1); return; }
      if (known.length < ws.length) {
        say(tr("In force here; {n} of {total} workers do not say which routes they run with (without cluster.redis, or an older tempeh).", { n: fmt(ws.length - known.length), total: fmt(ws.length) }));
      } else if (behind.length) {
        say(tr("In force on {n} of {total} workers; not yet on {behind}: see the audit log for why.", { n: fmt(ws.length - behind.length), total: fmt(ws.length), behind: clean(behind.join(", ")) }), true);
      } else {
        say(tr("In force on all {n} workers.", { n: fmt(ws.length) }));
      }
    }, 4000);
  }

  function renderEditors() {
    const box = $("route-editor");
    box.hidden = !routing.host;
    if (routing.host) {
      const said = el("div", { class: "route-plan", "aria-live": "polite" });
      const list = routing.routes;
      box.replaceChildren(
        el("div", { class: "head" }, el("h3", {}, tr("Routes of {host}", { host: clean(routing.host) })),
          el("p", { class: "meta" }, routing.writes ? tr("the first route whose path, methods and condition hold takes a request") : tr("tempeh.yaml is not written here ({why}): a check gives the YAML to paste", { why: clean(routing.why || "") }))),
        list.map((rt, i) => routeCard(rt, i, list)),
        testerView(list),
        versionsView("api/routes/" + encodeURIComponent(routing.host) + "/versions", (v) => {
          routing.routes = v.routes.length ? structuredClone(v.routes) : [{ upstream: [] }];
          routing.from = v.name;
        }, (v) => !v.exists ? tr("no routes") : (v.routes.length === 1 ? tr("{n} route", { n: v.routes.length }) : tr("{n} routes", { n: v.routes.length })) + ": " +
          v.routes.map((r) => (r.path || "/") + " → " + (r.backend || (r.upstream || []).map((a) => a.url).join(", "))).join("; ")),
        routing.askConfirm || routing.protectedHost ? field(tr("the dashboard is opened under this site: type {host} to confirm", { host: routing.host }),
          textIn(routing.confirm, (v) => { routing.confirm = v; }, { class: "input input--short" }), tr("the page then confirms the change through the new route; if it cannot, the change is undone within a minute")) : null,
        el("div", { class: "field-row" },
          el("button", { type: "button", class: "link", disabled: list.length >= 100, onclick: () => { list.push({ upstream: [] }); renderEditors(); } }, tr("add a route")),
          el("button", { type: "button", class: "btn", onclick: () => doing(async () => {
            const r = await send("POST", "api/routes/" + encodeURIComponent(routing.host) + "/plan", JSON.stringify({ routes: tidy(list), version: routing.version, from: routing.from || "" }));
            planView(r.ok ? r.out : { error: r.out.error || r.status + "" }, said);
          }) }, tr("check")),
          routing.writes ? el("button", { type: "button", class: "btn", onclick: () => doing(() => saveRoutes(said)) }, tr("save")) : null,
          el("button", { type: "button", class: "link", onclick: () => { routing.host = null; renderEditors(); } }, tr("close"))),
        said);
      if (routing.said) {
        planView(routing.said, said);
        routing.said = null;
      }
    }
    const bbox = $("backend-editor");
    bbox.hidden = !routing.backend;
    if (routing.backend) {
      const said = el("div", { class: "route-plan", "aria-live": "polite" });
      const doc = routing.backendDoc;
      const path = "api/backends/" + encodeURIComponent(routing.backend);
      bbox.replaceChildren(
        el("div", { class: "head" }, el("h3", {}, tr("Backend {name}", { name: clean(routing.backend) })),
          el("p", { class: "meta" }, routing.usedBy.length ? tr("routes of {hosts} name it", { hosts: clean(routing.usedBy.join(", ")) }) : tr("no route names it yet"))),
        el("fieldset", { class: "route-card" }, upstreamFields(doc, true)),
        versionsView(path + "/versions", (v) => {
          routing.backendDoc = v.exists ? structuredClone(v.backend) : { upstream: [] };
          routing.backendFrom = v.name;
        }, (v) => !v.exists ? tr("not there") : (v.backend.upstream || []).map((a) => a.url).join(", ")),
        routing.backendConfirm ? field(tr("the dashboard’s own site goes to this backend: type {name} to confirm", { name: routing.backend }),
          textIn(routing.backendTyped, (v) => { routing.backendTyped = v; }, { class: "input input--short" }), tr("the page then confirms the change through the new servers; if it cannot, the change is undone within a minute")) : null,
        el("div", { class: "field-row" },
          el("button", { type: "button", class: "btn", onclick: () => doing(async () => {
            const r = await send("POST", path + "/plan", JSON.stringify({ backend: tidy(doc), version: routing.backendVersion, from: routing.backendFrom || "" }));
            planView(r.ok ? r.out : { error: r.out.error || r.status + "" }, said);
          }) }, tr("check")),
          routing.backendWrites ? el("button", { type: "button", class: "btn", onclick: () => doing(async () => {
            const r = await send("PUT", path, JSON.stringify({ backend: tidy(doc), version: routing.backendVersion, confirm: routing.backendTyped || "", from: routing.backendFrom || "" }));
            if (r.status === 428) {
              routing.backendConfirm = true;
              renderEditors();
              planView({ error: r.out.error }, bbox.querySelector(".route-plan"));
              return;
            }
            if (!r.ok) { planView({ error: r.out.error || r.status + "", yaml: r.out.yaml, writes: r.out.yaml ? false : undefined }, said); return; }
            if (r.out.revert) {
              const c = await send("POST", "api/routing/confirm/" + encodeURIComponent(r.out.revert)).catch(() => ({ ok: false }));
              if (!c.ok) say(tr("Saved, but the page could not confirm it through the new servers: it is undone within a minute."), true);
            }
            routing.backendConfirm = false;
            routing.backendTyped = "";
            say(tr("Backend {name} is saved.", { name: clean(routing.backend) }));
            routing.backend = null;
            renderEditors();
            await refresh();
            watchWorkers();
          }) }, tr("save")) : null,
          routing.backendWrites && routing.backendExists && !routing.usedBy.length ? sureButton(tr("remove the backend"), () => doing(async () => {
            const r = await send("DELETE", path + "?version=" + encodeURIComponent(routing.backendVersion));
            if (!r.ok) { planView({ error: r.out.error || r.status + "" }, said); return; }
            say(tr("Backend {name} removed.", { name: clean(routing.backend) }));
            routing.backend = null;
            renderEditors();
            await refresh();
          }), "backend:" + routing.backend) : null,
          el("button", { type: "button", class: "link", onclick: () => { routing.backend = null; renderEditors(); } }, tr("close"))),
        said);
    }
  }

  function renderBackends(rep) {
    const list = rep.backends || [];
    routing.backends = list.map((b) => b.name);
    $("backends-block").hidden = !allowed.admin && !list.length;
    $("backend-new").hidden = !allowed.admin;
    $("backends-meta").textContent = list.length ? (list.length === 1 ? tr("{n} backend", { n: fmt(list.length) }) : tr("{n} backends", { n: fmt(list.length) })) : "";
    if (!list.length) {
      empty($("backends"), tr("No backends."), allowed.admin ? tr("Set one up below, then let routes name it.") : "");
      return;
    }
    full($("backends"), el("div", { class: "table-wrap" }, el("table", { class: "compact" },
      el("thead", {}, el("tr", {}, el("th", { scope: "col" }, tr("backend")), el("th", { scope: "col" }, tr("servers")), el("th", { scope: "col", class: "opt" }, tr("health check")),
        allowed.admin ? el("th", { scope: "col" }, el("span", { class: "visually-hidden" }, tr("Edit"))) : null)),
      el("tbody", {}, list.map((b) => el("tr", { key: b.name },
        el("td", {}, clean(b.name)),
        el("td", {}, el("span", { class: "clip wrap-url", title: clean(b.upstream) }, clean(b.upstream))),
        el("td", { class: "meta opt" }, b.health ? clean(b.health) : tr("none")),
        allowed.admin ? el("td", { class: "nowrap" }, el("button", { type: "button", class: "link", onclick: () => openBackend(b.name) }, tr("edit"))) : null))))));
  }

  // Adds names. From an empty list, the first press only says what will
  // happen; the second, within ten seconds, does it.
  function serveNames(names) {
    names = [...new Set(names.map((n) => n.trim().toLowerCase()).filter(Boolean))];
    if (!names.length) return Promise.resolve();
    if (serving.rep && serving.rep.any) {
      const all = [...new Set([...names, ...(state.seenHosts || [])])];
      if (!serving.pending || serving.pending.join() !== all.join()) {
        serving.pending = all;
        clearTimeout(serving.timer);
        serving.timer = setTimeout(() => { serving.pending = null; $("hosts-warning").hidden = true; }, 10000);
        $("hosts-warning").hidden = false;
        $("hosts-warning").textContent = tr("From then on only these are served, every other name gets 421: {names}. Press serve again to do it.", { names: all.join(", ") });
        return Promise.resolve();
      }
      names = all;
    }
    serving.pending = null;
    $("hosts-warning").hidden = true;
    for (const n of names) gone.delete("host:" + n);
    return doing(() => write("POST", "api/hosts", JSON.stringify({ names })), tr("Serving {names}.", { names: clean(names.join(", ")) }));
  }

  // The world map (worldmap.js, loaded once it is needed): each country's
  // requests in the window, a click shows its decisions.
  let mapUpdate = null, mapLoading = null;
  let mapList = [];
  function renderMap(stats) {
    const list = mapList = stats.countries || [];
    $("map-meta").textContent = list.length
      ? (list.length === 1 ? tr("{n} country, {window}", { n: fmt(list.length), window: state.window === "all" ? tr("all days") : tr("last {window}", { window: state.window }) })
        : tr("{n} countries, {window}", { n: fmt(list.length), window: state.window === "all" ? tr("all days") : tr("last {window}", { window: state.window }) }))
      : "";
    // One host over every day has no countries: the days keep them only for the hosts together.
    const hostAll = !!state.host && state.window === "all";
    $("map-host-all").hidden = !hostAll;
    $("map-empty").hidden = hostAll || list.length > 0 || !((stats.totals || {}).requests);
    $("map-all").hidden = !list.length;
    renderMapSide(list, hostAll);
    if ($("map-all").open) renderMapTable();
    const show = () => {
      const { unplaced } = mapUpdate(list, state.window + " " + state.host);
      $("map-unplaced").hidden = !unplaced.length;
      $("map-unplaced").replaceChildren(...(unplaced.length ? trn("Not on the map: {countries}.", {
        countries: unplaced.flatMap((u, i) => [i ? ", " : "", countryName(u.key) + " " + fmt(u.count)]).join("") }) : []));
      $("worldmap").dataset.shown = "1"; // shown: a failed refresh keeps it
    };
    if (mapUpdate) return show();
    mapLoading = mapLoading || import("./worldmap.js").then((m) => {
      mapUpdate = m.worldMap($("worldmap"), { name: countryName, flag, pick: (code) => filterBy("country", code) });
    }).catch((err) => { mapLoading = null; failed($("worldmap"), "worldmap.js", err); });
    mapLoading.then(() => mapUpdate && show());
  }

  // Beside the map, its busiest countries as a list: flag, name, count and
  // share, a click their decisions; pointing at one (or its focus) inks it
  // on the map.
  function renderMapSide(list, hostAll) {
    const rows = list.slice(0, 8), all = list.reduce((a, c) => a + c.count, 0); // about the map's height
    if (!rows.length) {
      full($("map-side"), el("p", { class: "meta" }, hostAll ? tr("One host keeps its countries for the minutes it keeps.") : tr("No country {window}.", { window: inWindow() })));
      return;
    }
    const max = rows[0].count;
    full($("map-side"), el("table", {}, el("tbody", {}, rows.map((c) => {
      const meter = el("span", { class: "meter", "aria-hidden": "true" });
      meter.style.transform = "scaleX(" + (c.count / max).toFixed(3) + ")";
      return el("tr", { key: c.key },
        el("td", {}, el("button", { type: "button", class: "link clip", title: tr("Show its decisions"), onclick: () => filterBy("country", c.key) }, country(c.key, true)), meter),
        el("td", { class: "num" }, fmt(c.count)),
        el("td", { class: "num meta" }, all ? (Math.round((100 * c.count) / all) || "<1") + "%" : ""));
    }))));
  }
  {
    const side = $("map-side");
    const ink = (ev) => { const row = ev.target.closest && ev.target.closest("tr[data-key]"); if (mapUpdate) mapUpdate.highlight(row ? row.dataset.key : ""); };
    side.addEventListener("pointerover", ink);
    side.addEventListener("focusin", ink);
    side.addEventListener("pointerleave", () => mapUpdate && mapUpdate.highlight(""));
    side.addEventListener("focusout", (ev) => { if (!side.contains(ev.relatedTarget)) mapUpdate && mapUpdate.highlight(""); });
  }

  // The map's counts as a table, for keyboards and screen readers, and for
  // the countries too small to point at: every country, a click its decisions.
  function renderMapTable() {
    const all = mapList.reduce((a, c) => a + c.count, 0);
    full($("map-table"), grid("countries", mapList, [
      { key: "country", label: tr("country"), sort: (c) => countryName(c.key) },
      { key: "requests", label: tr("requests"), cls: "num", sort: (c) => c.count },
      { key: "share", label: tr("share"), cls: "num", sort: (c) => c.count },
    ], (c) => el("tr", { key: c.key },
      el("td", {}, el("button", { type: "button", class: "link", title: tr("Show its decisions"), onclick: () => filterBy("country", c.key) }, country(c.key, true))),
      el("td", { class: "num" }, fmt(c.count)),
      el("td", { class: "num meta" }, all ? (Math.round((100 * c.count) / all) || "<1") + "%" : "")), { cls: "worldmap__table", label: tr("Country pages") }));
  }
  $("map-all").addEventListener("toggle", () => { if ($("map-all").open) renderMapTable(); });

  function renderTops(stats) {
    state.lastStats = stats;
    $("top-window").textContent = state.window === "all" ? tr("all days") : tr("last {window}", { window: state.window });
    $("tls-window").textContent = $("top-window").textContent;
    const top = stats.top || {};
    const total = (stats.totals || {}).requests || 0;
    if (!total) {
      empty($("tops"), tr("No requests {window}.", { window: inWindow() }), tr("Top clients, paths and rules fill in as traffic arrives."));
      empty($("tls-tops"), tr("No requests {window}.", { window: inWindow() }));
      return;
    }
    if (state.window === "all" && state.host) {
      empty($("tops"), tr("One host's top lists cover the last 24 hours."), tr("Pick 24h for this host, or every host for all days."));
      empty($("tls-tops"), tr("One host's top lists cover the last 24 hours."), tr("Pick 24h for this host, or every host for all days."));
      return;
    }
    const lists = TOPS.filter(([dim]) => (dim !== "ja4" || (top.ja4 || []).length) && (dim !== "hosts" || (!state.host && (top.hosts || []).length)) &&
      (dim !== "ai_clients" || (top.ai_clients || []).length) && (dim !== "mcp_calls" || (top.mcp_calls || []).length))
      .map(([dim, title, kind]) => topList(dim, title, kind, top[dim] || []));
    const sum = (rows) => (rows || []).reduce((a, r) => a + r.count, 0);
    if (!state.host) state.seenHosts = (top.hosts || []).map((r) => r.key);
    glide($("tops"), () => full($("tops"), lists,
      mix(tr("Clients by category"), stats.categories || [], sum(stats.categories), (k) => shown("category", k || "unknown"), "category"),
      mix(tr("Responses"), stats.statuses || [], sum(stats.statuses), statusName, "status")));
    renderTLS(stats);
  }

  // How the clients said hello (stats' TLS lists): versions and first
  // protocols as shares, the cipher suites offered and the JA4's hashes as
  // top lists. Each picks its decisions with a search.
  function renderTLS(stats) {
    const top = stats.top || {};
    const versions = top.tls_versions || [];
    const sum = (rows) => rows.reduce((a, r) => a + r.count, 0);
    if (!sum(versions)) {
      empty($("tls-tops"), tr("No TLS hellos {window}.", { window: inWindow() }),
        tr("tempeh sees a hello where it ends TLS itself, or takes the JA4 from a proxy in front (ja4_header)."));
      return;
    }
    const search = (q) => () => filterQuery(q);
    const hashes = (dim, title, q) => topList(dim, title, "tls", top[dim] || [], (kind, key) => search(q(key))());
    full($("tls-tops"),
      mix(tr("TLS versions"), versions, sum(versions), tlsVersionLabel, "tls_version", (kind, key) => filterQuery(key === "other" ? "_exists_:ja4" : "ja4:" + key + "*")),
      mix(tr("First protocol (ALPN)"), top.alpn || [], sum(top.alpn || []), (k) => k === "none" ? tr("none offered") : k === "other" ? tr("other") : k, "alpn",
        (kind, key) => filterQuery(key === "none" ? "ja4:????????00_*" : key === "other" ? "_exists_:ja4 AND NOT _exists_:alpn AND NOT ja4:????????00_*" : "alpn:" + quoteQ(key))),
      topList("ciphers", tr("Cipher suites offered"), "tls", top.ciphers || [], (kind, key) => filterQuery("cipher:" + key)),
      hashes("ja4_b", tr("Cipher suite hashes"), (h) => "ja4:*_" + h + "_*"),
      hashes("ja4_c", tr("Extension hashes"), (h) => "ja4:*_" + h),
      (top.tls_groups || []).length ? mix(tr("Key exchange"), top.tls_groups, sum(top.tls_groups), groupLabel, "tls_group", (kind, key) => filterQuery("tls_group:" + quoteQ(key))) : null);
  }


  // ---- bots ------------------------------------------------------------------

  const BOT_CATEGORIES = {
    search_engine: [tr("Search engines"), tr("Googlebot, Bingbot and the like: they bring visitors.")],
    ai_crawler: [tr("AI crawlers"), tr("Collect pages to train AI models.")],
    ai_assistant: [tr("AI assistants"), tr("Fetch a page a person asked an AI about, or for AI search.")],
    ai_agent: [tr("AI agents"), tr("Browsers an AI drives for a person, known by their signature.")],
    seo: [tr("SEO crawlers"), tr("Map links and rankings for marketing tools.")],
    monitoring: [tr("Monitoring"), tr("Uptime checks.")],
    tool: [tr("Tools"), tr("HTTP libraries, command-line clients and headless browsers.")],
    scanner: [tr("Scanners"), tr("Look for vulnerabilities to exploit.")],
  };
  const BOT_ACTIONS = [["", tr("rules decide")], ["allow", tr("allow verified")], ["verified", tr("verified only")], ["challenge", tr("challenge")], ["block", tr("block")]];
  const BOT_DOES = {
    "": tr("the rules decide"), allow: tr("verified ones are allowed, the rules judge the others"),
    verified: tr("verified ones are allowed, the others blocked"), challenge: tr("all are challenged"), block: tr("all are blocked"),
  };
  const BANDS = { "0-19": tr("0–19, people"), "20-39": "20–39", "40-59": tr("40–59, unsure"), "60-79": "60–79", "80-100": tr("80–100, bots") };
  const bots = { rep: null, stats: null };
  const catName = (cat) => ((Object.hasOwn(BOT_CATEGORIES, cat || "") && BOT_CATEGORIES[cat]) || [clean(cat) || tr("unknown")])[0];
  const botActionName = (a) => (BOT_ACTIONS.find(([k]) => k === (a || "")) || [a, clean(a)])[1];

  // What happens to each category, the bots that came and how the clients
  // score. The rules come with every refresh; the lists only while the page
  // is shown.
  function renderBots() {
    const rep = bots.rep, st = bots.stats || {};
    const rules = new Map((rep.rules || []).map((r) => [r.category, r]));
    const counts = new Map((st.categories || []).map((r) => [r.key, r.count]));
    const total = (st.totals || {}).requests || 0;
    const named = rep.categories.reduce((a, c) => a + (counts.get(c) || 0), 0);
    $("bots-meta").textContent = bots.stats ? tr("{n} of {total} requests {window} named a bot", { n: fmt(named), total: fmt(total), window: inWindow() }) : "";
    const pick = (cat) => {
      const now = (rules.get(cat) || {}).action || "";
      if (!allowed.admin) return BOT_ACTIONS.find(([v]) => v === now)[1];
      return el("select", { class: "select select--row", "aria-label": tr("What happens to {category}", { category: midSentence(catName(cat)) }),
        onchange: (ev) => {
          const to = ev.target.value, path = "api/bots/" + encodeURIComponent(cat);
          doing(() => (to ? write("PUT", path, JSON.stringify({ action: to })) : write("DELETE", path)), catName(cat) + ": " + BOT_DOES[to] + ".");
        } },
      BOT_ACTIONS.map(([v, label]) => el("option", { value: v, selected: v === now }, label)));
    };
    const actionLabel = (cat) => BOT_ACTIONS.find(([v]) => v === ((rules.get(cat) || {}).action || ""))[1];
    const anySet = rep.categories.some((cat) => rules.get(cat)); // who set a rule, and when: a column only once one has
    full($("bot-rules"), grid("bot-rules", rep.categories, [
      { key: "category", label: tr("category"), sort: catName },
      { key: "requests", label: tr("requests"), cls: "num opt--tiny", sort: (cat) => bots.stats ? counts.get(cat) || 0 : null },
      { key: "happens", label: tr("what happens"), sort: actionLabel },
      anySet ? { key: "set", label: tr("set"), cls: "opt", sort: (cat) => (rules.get(cat) || {}).added ? Date.parse(rules.get(cat).added) : null } : null,
    ].filter(Boolean), (cat) => {
      const r = rules.get(cat), desc = (BOT_CATEGORIES[cat] || [])[1] || "";
      return el("tr", { key: cat },
        el("td", { class: "bot-cat" }, el("span", {}, catName(cat)), el("span", { class: "meta" }, desc)),
        el("td", { class: "num opt--tiny" }, bots.stats ? fmt(counts.get(cat) || 0) : ""),
        el("td", {}, pick(cat)),
        anySet ? el("td", { class: "meta opt nowrap" }, r ? clean([r.by, r.added && since(r.added)].filter(Boolean).join(", ")) : "") : null);
    }, { cls: "compact bots-table", label: tr("Category pages") }));
    renderBotDirectory();
    renderBotScore();
  }

  // The bots that named themselves, with how many of their requests were
  // confirmed. Many unconfirmed ones under a name that can be checked are
  // others borrowing it.
  function renderBotDirectory() {
    const known = new Map((bots.rep.catalog || []).map((b) => [b.name, b]));
    $("bot-dir-meta").textContent = tr("tempeh knows {n} bots by name", { n: fmt(known.size) });
    if (!bots.stats) return;
    if (state.window === "all" && state.host) {
      empty($("bot-dir"), tr("One host’s lists cover the last 24 hours."), tr("Pick 24h for this host, or every host for all days."));
      return;
    }
    const seen = new Map();
    for (const r of (bots.stats.top || {}).bots || []) {
      const b = botOf(r.key);
      if (!b.labelled) continue;
      const row = seen.get(b.bot) || { name: b.bot, verified: 0, unverified: 0, checkable: false };
      row[b.verified === "yes" ? "verified" : "unverified"] += r.count;
      if (b.verified !== "unverifiable") row.checkable = true; // older stats did not tell
      seen.set(b.bot, row);
    }
    const rows = [...seen.values()].sort((a, b) => b.verified + b.unverified - (a.verified + a.unverified) || a.name.localeCompare(b.name));
    if (!rows.length) {
      empty($("bot-dir"), tr("No bot {window}.", { window: inWindow() }), tr("Bots that name themselves in the user-agent show here, with whether the claim was confirmed."));
      return;
    }
    const op = (r) => (known.get(r.name) || {}).operator || "", cat = (r) => (known.get(r.name) || {}).category;
    full($("bot-dir"), grid("bots", rows, [
      { key: "bot", label: tr("bot"), sort: (r) => r.name },
      { key: "operator", label: tr("operator"), cls: "opt", sort: op },
      { key: "category", label: tr("category"), cls: "opt", sort: (r) => cat(r) ? catName(cat(r)) : "" },
      { key: "verified", label: tr("verified"), cls: "num", title: tr("Requests whose claim was confirmed"), sort: (r) => r.checkable ? r.verified : null },
      { key: "unverified", label: tr("not verified"), cls: "num", sort: (r) => r.unverified,
        title: tr("Requests whose claim was not confirmed: an impostor where the operator documents a check; where it documents none, tempeh cannot tell") },
    ], (r) => {
      const b = known.get(r.name) || {};
      return el("tr", { key: r.name },
        el("td", { class: "fill-wide" }, el("button", { type: "button", class: "link clip", title: tr("Show this bot’s decisions"), onclick: () => filterBy("bot", r.name) }, clean(r.name))),
        el("td", { class: "meta opt" }, clean(b.operator || "–")),
        el("td", { class: "meta opt nowrap" }, b.category ? catName(b.category) : "–"),
        r.checkable
          ? el("td", { class: "num" }, fmt(r.verified))
          : el("td", { class: "num num--word meta", title: tr("The operator documents no way to check this bot") }, tr("no check")),
        el("td", { class: "num" }, fmt(r.unverified)));
    }, { cls: "compact", label: tr("Bot pages") }));
  }

  function renderBotScore() {
    const st = bots.stats;
    if (!st) return;
    const order = Object.keys(BANDS);
    const bands = ((st.top || {}).bot_scores || []).slice().sort((a, b) => order.indexOf(a.key) - order.indexOf(b.key));
    const sum = (rows) => (rows || []).reduce((a, r) => a + r.count, 0);
    if (!sum(bands)) {
      empty($("bot-score"), tr("No requests {window}.", { window: inWindow() }), tr("Each request gets a score as it arrives."));
      return;
    }
    full($("bot-score"),
      mix(tr("Requests by bot score"), bands, sum(bands), (k) => BANDS[k] || k),
      mix(tr("Requests by category"), st.categories || [], sum(st.categories), catName, "category"));
  }

  // ---- what a filter adds up to -----------------------------------------------

  const FOCUS = [
    ["paths", tr("Busiest paths"), "path"],
    ["blocked_paths", tr("Blocked paths"), "path"],
    ["rules", tr("Rules that matched"), "rule"],
    ["hosts", tr("Hosts"), "host"],
    ["clients", tr("Clients"), "ip"],
    ["networks", tr("Networks"), "asn"],
    ["countries", tr("Countries"), "country"],
    ["user_agents", tr("User agents"), null],
    ["ja4", tr("JA4 fingerprints"), "q"],
  ];
  // With a single value these say who it is, not what it did: they go in a
  // line above the lists, and a click there leaves the filter for that value,
  // from one client to its whole network.
  const WHO = new Set(["hosts", "clients", "networks", "countries", "user_agents", "ja4"]);

  const backTo = (t) => {
    const d = new Date(t);
    return d.toDateString() === new Date().toDateString() ? clock(t) : d.toLocaleDateString(LOC, { day: "numeric", month: "short" }) + " " + clock(t);
  };

  function whoLink(dim, kind, key) {
    const label = topLabel(dim, key);
    return kind && (dim !== "hosts" || (state.knownHosts || []).includes(key))
      ? el("button", { type: "button", class: "link clip", title: clean(key), onclick: () => filterBy(kind, key) }, label)
      : el("span", { class: "clip", title: clean(key) }, label);
  }

  function renderFocus(rep) {
    $("focus").hidden = !rep.events;
    if (!rep.events) return;
    const distinct = rep.distinct || {}, top = rep.top || {};
    $("focus-meta").textContent = [
      rep.events === 1 ? tr("{n} decision in memory, back to {when}", { n: fmt(rep.events), when: backTo(rep.from) })
        : tr("{n} decisions in memory, back to {when}", { n: fmt(rep.events), when: backTo(rep.from) }),
      distinct.paths > 1 ? tr("{n} paths", { n: fmt(distinct.paths) }) : "",
      distinct.clients > 1 ? tr("{n} clients", { n: fmt(distinct.clients) }) : "",
      rep.response_bytes ? tr("{size} sent", { size: size(rep.response_bytes) }) : "",
    ].filter(Boolean).join(" · ");
    const pinned = { clients: state.ip, countries: state.country, paths: state.path, blocked_paths: state.path };
    const dims = FOCUS.filter(([dim]) => !pinned[dim] && (top[dim] || []).length);
    const single = ([dim]) => WHO.has(dim) && top[dim].length === 1;
    morph($("focus-who"), dims.filter(single).map(([dim, , kind]) => el("span", { key: dim }, whoLink(dim, kind, top[dim][0].key))));
    $("focus-who").hidden = !dims.some(single);
    const total = (rows) => (rows || []).reduce((a, r) => a + r.count, 0);
    glide($("focus-lists"), () => full($("focus-lists"),
      dims.filter((f) => !single(f)).map(([dim, title, kind]) => topList(dim, title, kind, top[dim], narrow)),
      mix(tr("Decisions"), rep.actions || [], total(rep.actions), (k) => shown("did", k)),
      total(rep.statuses) ? mix(tr("Responses"), rep.statuses, total(rep.statuses), statusName, state.status ? null : "status", narrow) : null));
  }

  async function loadFocus() {
    const gen = ++state.focusGen;
    if (!filtered()) {
      $("focus").hidden = true;
      return;
    }
    const p = new URLSearchParams();
    apiFilterParams(p);
    if (state.host) p.set("host", state.host);
    try {
      const { body } = await fetchJSON("api/events/summary?" + p);
      if (gen === state.focusGen) renderFocus(body);
    } catch (err) {
      if (gen !== state.focusGen) return;
      if (/^(q|time|tz): /.test(err.message)) { $("focus").hidden = true; return; }
      $("focus").hidden = false;
      stale($("focus-lists"), "api/events/summary", err);
    }
  }

  // ---- hosts -----------------------------------------------------------------

  // The picker is a field and a list: the hosts that have stats of their
  // own, busiest first, and what went to hosts without. Typing narrows the
  // list to the hosts with those letters; the arrow opens the whole list.
  // While the field has focus the rows keep their order and the field what
  // was typed.
  const hostCombo = { counts: new Map(), other: 0, items: [], active: -1, typed: false };
  function renderHosts(rep) {
    const counts = new Map(Object.entries(rep.host_requests || {}));
    const hosts = [...new Set([...(rep.hosts || []), ...(state.host ? [state.host] : [])])]
      .sort((a, b) => (counts.get(b) || 0) - (counts.get(a) || 0) || a.localeCompare(b));
    const pick = $("host");
    const focused = document.activeElement === pick;
    if (focused) {
      const was = state.knownHosts || [], rank = (h) => was.includes(h) ? was.indexOf(h) : was.length;
      hosts.sort((a, b) => rank(a) - rank(b));
    }
    state.knownHosts = hosts;
    morph($("known-hosts"), hosts.map((h) => el("option", { key: h, value: h })));
    hostCombo.counts = counts;
    hostCombo.other = ((rep.totals || {}).requests || 0) - [...counts.values()].reduce((a, n) => a + n, 0);
    renderPageHosts();
    $("host-pick").hidden = hosts.length === 0;
    if (!focused) pick.value = state.host;
    if (!$("host-list").hidden) openHostPick(true);
  }

  // The rows the field's text leaves: all of them before a letter is typed,
  // else the hosts that hold it, those that start with it first.
  function hostRows() {
    const q = hostCombo.typed ? $("host").value.trim().toLowerCase() : "";
    const hosts = state.knownHosts || [];
    if (!q) {
      return [{ host: "", label: tr("every host") }, ...hosts.map((h) => ({ host: h, label: h, n: hostCombo.counts.get(h) })),
        ...(hostCombo.other > 0 ? [{ hint: true, label: tr("other hosts ({n})", { n: fmt(hostCombo.other) }), title: tr("Hosts without stats of their own: see stats.hosts and stats.max_hosts") }] : [])];
    }
    const found = hosts.filter((h) => h.toLowerCase().includes(q))
      .sort((a, b) => Number(b.toLowerCase().startsWith(q)) - Number(a.toLowerCase().startsWith(q)));
    return found.length ? found.map((h) => ({ host: h, label: h, n: hostCombo.counts.get(h) }))
      : [{ hint: true, label: tr("No host with “{q}”", { q: clean($("host").value.trim()) }) }];
  }

  // keep: the list was open and is drawn again (new counts, more typed): the
  // row that was active stays so, by its host.
  function openHostPick(keep) {
    const input = $("host"), list = $("host-list");
    const was = keep && hostCombo.active >= 0 ? hostCombo.items[hostCombo.active].host : null;
    const rows = hostRows();
    hostCombo.items = rows.filter((r) => !r.hint);
    hostCombo.active = was !== null ? hostCombo.items.findIndex((r) => r.host === was)
      : hostCombo.typed ? (hostCombo.items.length ? 0 : -1) : hostCombo.items.findIndex((r) => r.host === state.host);
    const row = (r, attrs) => el("li", { ...attrs, onmousedown: (ev) => ev.preventDefault() }, // the field keeps the focus
      el("span", { class: "suggest__label", translate: r.host ? "no" : null }, clean(r.label)),
      r.n !== undefined ? el("span", { class: "suggest__note" }, fmt(r.n)) : null);
    list.replaceChildren(...rows.map((r) => r.hint
      ? row(r, { role: "option", class: "suggest__item suggest__item--hint", "aria-disabled": "true", title: r.title || null })
      : row(r, { id: "host-opt-" + hostCombo.items.indexOf(r), role: "option", class: "suggest__item" + (r.host === state.host ? " is-current" : ""),
        "aria-selected": "false", onclick: () => chooseHost(r.host) })));
    list.hidden = false;
    input.setAttribute("aria-expanded", "true");
    $("host-toggle").setAttribute("aria-expanded", "true");
    moveHostPick(0);
  }

  function closeHostPick() {
    hostCombo.items = [];
    hostCombo.active = -1;
    hostCombo.typed = false;
    $("host-list").hidden = true;
    $("host").setAttribute("aria-expanded", "false");
    $("host").removeAttribute("aria-activedescendant");
    $("host-toggle").setAttribute("aria-expanded", "false");
  }

  function moveHostPick(by) {
    const n = hostCombo.items.length;
    if (n && by) hostCombo.active = hostCombo.active < 0 ? (by > 0 ? 0 : n - 1) : Math.min(n - 1, Math.max(0, hostCombo.active + by));
    const opts = $("host-list").querySelectorAll("[id^='host-opt-']");
    opts.forEach((o, i) => o.setAttribute("aria-selected", String(i === hostCombo.active)));
    if (hostCombo.active < 0) $("host").removeAttribute("aria-activedescendant");
    else {
      $("host").setAttribute("aria-activedescendant", "host-opt-" + hostCombo.active);
      opts[hostCombo.active].scrollIntoView({ block: "nearest" });
    }
  }

  function chooseHost(host) {
    closeHostPick();
    $("host").value = host;
    pickHost(host);
  }

  // Enter: the active row; else the host typed out whole; else, with the
  // field emptied, every host.
  function commitHost() {
    const input = $("host"), v = input.value.trim();
    if (!$("host-list").hidden && hostCombo.active >= 0) return chooseHost(hostCombo.items[hostCombo.active].host);
    if (!v) return chooseHost("");
    const exact = (state.knownHosts || []).find((h) => h.toLowerCase() === v.toLowerCase());
    if (exact !== undefined) return chooseHost(exact);
    openHostPick(false);
  }

  function pickHost(host) {
    if (state.host === host) return;
    state.host = host;
    state.event = "";
    resetPaging();
    syncURL();
    loadingAll();
    refresh();
    window.scrollTo({ top: 0 });
  }

  // What each kind of alert means (internal/notify), in the page's language; the
  // server's own words in English.
  const ALERT_MEANS = {
    attack: tr("blocked requests per minute crossed attack_blocks_per_min, and when it ended"),
    escalation: tr("a client went to the kernel blocklist, or a repeat offender was banned"),
    bypass: tr("protection was turned off or on, or everyone is challenged"),
    ban: tr("a ban was added on the dashboard or through the admin API"),
    reload_error: tr("rules or tempeh.yaml failed to load"),
    sigma_sync: tr("the Sigma sync brought new or changed rules"),
    rule_source: tr("a source of subscribed rules brought new or changed ones, or a change, or a rule another of your tempehs sent, waits for you"),
    mcp: tr("an MCP client banned, unbanned, forgave or challenged everyone, or showed a token that was used before"),
    anomaly: tr("traffic left what is normal for the hour: a rise, a drop or many new visitors, and when it ended"),
    login_unusual: tr("a good login came from a country, a data centre or Tor its account never logged in from, or farther from its last one than anyone travels"),
    edge_push: tr("the list of bans at the CDN cannot be kept: people whose ban is over are still refused there, or new bans do not reach it; and when it is kept again"),
  };

  // ---- attacks -----------------------------------------------------------------

  // The kinds of attack (internal/campaign), the strongest first.
  const ATTACK_KINDS = ["exploit", "credentials", "recon", "relay", "scraping", "flood", "automation"];
  const KIND_NAME = {
    exploit: tr("break-in attempt"), credentials: tr("logins tried"), recon: tr("probing"), relay: tr("proxy attempts"),
    scraping: tr("scraping"), flood: tr("flood"), automation: tr("scripts and bots"),
  };
  // What each kind did, in a sentence: {who} came before it, {host} is where.
  const KIND_DID = {
    exploit: tr("{who} tried to break into {host}"),
    credentials: tr("{who} tried logins on {host}"),
    recon: tr("{who} probed {host} for what is there"),
    relay: tr("{who} tried to reach other sites through tempeh"),
    scraping: tr("{who} scraped {host}"),
    flood: tr("{who} flooded {host}"),
    automation: tr("{who} came to {host} as scripts and bots"),
  };
  // Why a request let through got past (internal/campaign).
  const THROUGH_WHY = {
    shadow: tr("a rule in shadow would have stopped it"),
    response: tr("a rule matched the response"),
    answered: tr("a rule saw an attack in it, and the site answered"),
  };
  const NOVEL_WHAT = { path: tr("a path no attack used before, and visitors do not use"), ja4: tr("a TLS fingerprint the host never saw"), rule: tr("its first hit in an attack") };

  const attacking = { kind: "", open: new Set(), details: new Map() };

  // Whom an attack's requests came from, as a sentence's subject.
  function attackWho(a) {
    const n = fmt(a.clients), net = ((a.networks || [])[0] || {}).key;
    let who;
    if (a.actor.kind === "agent") { // an attack framework's run, by its step numbers, from however many addresses
      const family = clean(a.actor.value.split(" ")[0]), s = a.steps;
      const one = a.clients === 1;
      who = s ? (one ? tr("an agent run of {family} (steps i{first} to i{last}) from 1 client", { family, first: s.first, last: s.last })
        : tr("an agent run of {family} (steps i{first} to i{last}) from {n} clients", { family, first: s.first, last: s.last, n }))
        : (one ? tr("an agent run of {family} from 1 client", { family }) : tr("an agent run of {family} from {n} clients", { family, n }));
    } else if (a.clients === 1 && a.actor.kind !== "network" && (a.client_ips || []).length) who = clean(a.client_ips[0].key);
    else if (a.actor.kind === "swarm") who = a.clients === 1 ? tr("1 client of one swarm") : tr("{n} clients of one swarm", { n });
    else if (a.actor.kind === "ja4") who = a.clients === 1 ? tr("1 client with one TLS fingerprint") : tr("{n} clients with one TLS fingerprint", { n });
    else if (a.actor.kind === "network") who = a.clients === 1 ? tr("1 client from {network}", { network: clean(net || a.actor.value) }) : tr("{n} clients from {network}", { n, network: clean(net || a.actor.value) });
    else who = a.clients === 1 ? tr("1 client") : tr("{n} clients", { n });
    const nets = (a.networks || []).length;
    return nets > 1 && a.actor.kind !== "network" ? tr("{who} in {n} networks", { who, n: fmt(nets) }) : who;
  }

  const attackSays = (a) => upFirst(tr(KIND_DID[a.kind] || "{who} on {host}", { who: attackWho(a), host: clean(a.host) }));

  // What tempeh did with its requests, in a sentence.
  function attackDid(a) {
    const o = a.outcome || {}, n = a.requests, through = o.allowed || 0;
    const reqs = n === 1 ? tr("1 request") : tr("{n} requests", { n: fmt(n) });
    if (through === n) return tr("{requests}, all let through", { requests: reqs });
    if (through) return tr("{requests}, {through} of them let through", { requests: reqs, through: fmt(through) });
    if ((o.challenge || 0) === n) return tr("{requests}, all challenged", { requests: reqs });
    return tr("{requests}, all stopped", { requests: reqs });
  }

  // A route of internal/cost as a search for its paths: each id (:id) and a
  // clipped end (…) a wildcard, the rest literal, every other character
  // escaped (a literal * or ? too).
  const escTerm = (s) => s.replace(/[^A-Za-z0-9/._~%-]/g, (c) => "\\" + c);
  const pathQuery = (route) => "path:" + route.split(/:id|…/).map(escTerm).join("*");

  // Where an attack's decisions are: its host; a relay's, the requests
  // that asked tempeh to pass them on, whichever site they wanted.
  const attackScope = (a) => a.kind === "relay" ? "rule:relay" : "host:" + quoteQ(a.host);

  // The decisions of an attack: its host, and whom they came from.
  function attackQuery(a) {
    const host = attackScope(a);
    switch (a.actor.kind) {
      case "agent": {
        const family = a.actor.value.split(" ")[0], s = a.steps;
        return host + " AND intent_family:" + quoteQ(family) + (s ? " AND intent_step:[" + s.first + " TO " + s.last + "]" : "");
      }
      case "swarm": return host + " AND swarm:" + quoteQ(a.actor.value);
      case "ja4": {
        const [ja4, ua] = a.actor.value.split(" ");
        return host + " AND ja4:" + quoteQ(ja4) + (ua && ua !== "-" ? " AND ua_family:" + quoteQ(ua) : "");
      }
      case "network": return host + " AND asn:" + quoteQ(a.actor.value.replace(/^AS/, ""));
    }
    return host + " AND ip:" + quoteQ(a.actor.value);
  }

  // Each bucket of the attack's time as a bar: stopped, challenged and let
  // through stacked; the bucket under the pointer said in the caption.
  function attackTimeline(a) {
    const s = a.series || {}, bs = s.buckets || [];
    if (!bs.length) return null;
    const W = 300, H = 64, n = Math.max(bs.length, 12), gap = n > 60 ? 0 : 1;
    const top = Math.max(1, ...bs.map((b) => b[0] + b[1] + b[2]));
    const bw = W / n;
    const step = s.step || 60, from = Date.parse(s.from);
    const at = (i) => new Date(from + i * step * 1000);
    const per = step === 60 ? tr("per minute") : tr("per {n} minutes", { n: fmt(step / 60) });
    const said = tr("Its requests over time, {per}", { per });
    const bars = [];
    bs.forEach((b, i) => {
      let y = H;
      [["attack__bar--stopped", b[0]], ["attack__bar--challenged", b[1]], ["attack__bar--through", b[2]]].forEach(([cls, v]) => {
        if (!v) return;
        const h = Math.max(1, (v / top) * (H - 2));
        y -= h;
        bars.push(svg("rect", { class: "attack__bar " + cls, x: (i * bw).toFixed(2), y: y.toFixed(2), width: Math.max(0.5, bw - gap).toFixed(2), height: h.toFixed(2) }));
      });
    });
    const box = svg("svg", { viewBox: "0 0 " + W + " " + H, preserveAspectRatio: "none", role: "img",
      "aria-label": tr("{said}: at most {max} in one", { said, max: fmt(top) }) },
      svg("line", { x1: "0", x2: String(W), y1: String(H - 0.5), y2: String(H - 0.5), class: "attack__base" }), ...bars,
      svg("rect", { class: "attack__cursor", x: "0", y: "0", width: bw.toFixed(2), height: String(H), visibility: "hidden" }));
    const cap = el("figcaption", { class: "meta" }, said);
    const legend = el("p", { class: "attack__legend meta" },
      el("span", {}, el("span", { class: "attack__key attack__key--stopped", "aria-hidden": "true" }), tr("stopped")),
      el("span", {}, el("span", { class: "attack__key attack__key--challenged", "aria-hidden": "true" }), tr("challenged")),
      el("span", {}, el("span", { class: "attack__key attack__key--through", "aria-hidden": "true" }), tr("let through")));
    // As the anomalies' line: the handlers find their nodes from the event,
    // so a refresh that keeps the nodes (morph) keeps them working.
    box.onpointermove = (ev) => {
      const svgEl = ev.currentTarget, c = svgEl.parentNode.querySelector("figcaption"), cur = svgEl.querySelector(".attack__cursor");
      const r = svgEl.getBoundingClientRect();
      const i = Math.floor(((ev.clientX - r.left) / r.width) * n);
      if (i < 0 || i >= bs.length) {
        cur.setAttribute("visibility", "hidden");
        c.textContent = said;
        return;
      }
      cur.setAttribute("x", (i * bw).toFixed(2));
      cur.setAttribute("visibility", "visible");
      const b = bs[i];
      c.textContent = tr("{time}: {stopped} stopped, {challenged} challenged, {through} let through", { time: hhmm(at(i)), stopped: fmt(b[0]), challenged: fmt(b[1]), through: fmt(b[2]) });
    };
    box.onpointerleave = (ev) => {
      const svgEl = ev.currentTarget;
      svgEl.querySelector(".attack__cursor").setAttribute("visibility", "hidden");
      svgEl.parentNode.querySelector("figcaption").textContent = said;
    };
    return el("figure", { class: "attack__time" }, box, legend, cap);
  }

  // Who and where, in a line each: the clients' countries, networks,
  // fingerprints, the paths.
  function attackFacts(a) {
    const rows = [];
    const list = (rows2, label) => rows2.length ? el("li", { key: label }, el("span", { class: "meta" }, label + " "), rows2) : null;
    const joined = (items) => items.flatMap((x, i) => (i ? [", ", x] : [x]));
    const top3 = (kvs) => (kvs || []).slice(0, 3);
    rows.push(list(joined(top3(a.paths).map((p) => el("code", { key: p.key, class: "clip", title: clean(p.key) }, clean(p.key)))), a.kind === "relay" ? tr("sites") : tr("paths")));
    rows.push(list(joined(top3(a.countries).map((c) => el("span", { key: c.key }, country(c.key, true)))), tr("from")));
    rows.push(list(joined(top3(a.networks).map((x) => el("span", { key: x.key, class: "clip", title: clean(x.key) }, clean(x.key)))), tr("networks")));
    if (a.actor.kind !== "ja4") rows.push(list(joined(top3(a.uas).map((u) => el("span", { key: u.key }, clean(u.key)))), tr("clients")));
    else rows.push(list([el("code", { key: "ja4", class: "clip", title: clean(a.actor.value) }, clean(a.actor.value.split(" ")[0])), " ", el("span", { class: "meta" }, clean(a.actor.value.split(" ")[1] || ""))], tr("TLS fingerprint")));
    return el("ul", { class: "attack__facts" }, rows.filter(Boolean));
  }

  function attackNovel(a) {
    const ns = a.novel || [];
    if (!ns.length) return null;
    return el("ul", { class: "attack__novel" }, ns.slice(0, 3).map((x) => el("li", { key: x.kind + x.value },
      el("span", { class: "badge badge--new" }, tr("new")), " ",
      x.kind === "rule" ? el("span", {}, clean((state.rules && state.rules.get(x.value)) || x.value)) : el("code", { class: "clip", title: clean(x.value) }, clean(x.value)),
      " ", el("span", { class: "meta" }, NOVEL_WHAT[x.kind] || ""))));
  }

  // The ban that stops the actor, for an hour: a swarm on its host, one
  // address; a TLS fingerprint on every host, and only one the server found
  // no host's visitors to have (ban_ja4: by the fingerprint, never by the
  // User-Agent a client claims). A network is no ban.
  function attackBan(a) {
    const why = "from the attack " + a.id; // the ban's record: English
    switch (a.actor.kind) {
      case "agent": { // its addresses change from one request to the next: one only if there was one
        const ip = a.clients === 1 && (a.client_ips || [])[0];
        return ip ? sureButton(tr("ban the client 1h"), () => banValue("ip", ip.key, "1h", why), "attack-ban:" + a.id) : null;
      }
      case "swarm": {
        if (a.host) return sureButton(tr("ban the swarm 1h"), () => banValue("swarm", a.actor.value + "@" + a.host, "1h", why), "attack-ban:" + a.id);
        // No host (proxy attempts): a swarm on every host would take in
        // everyone with the same tool. One client, its address.
        const ip = a.clients === 1 && (a.client_ips || [])[0];
        return ip ? sureButton(tr("ban the client 1h"), () => banValue("ip", ip.key, "1h", why), "attack-ban:" + a.id) : null;
      }
      case "client": return sureButton(tr("ban the client 1h"), () => banValue("ip", a.actor.value, "1h", why), "attack-ban:" + a.id);
      case "ja4": {
        if (!a.ban_ja4) return null;
        const ja4 = a.actor.value.split(" ")[0];
        return sureButton(tr("ban the TLS fingerprint 1h, on every host"), () => banValue("ja4", ja4, "1h", why), "attack-ban:" + a.id);
      }
    }
    return null;
  }

  function attackCard(a) {
    const through = a.got_through || 0;
    const live = !a.end, start = Date.parse(a.start), last = Date.parse(a.last);
    const opened = attacking.open.has(a.id);
    const why = Object.entries(a.through || {}).sort((x, y) => y[1] - x[1]);
    return el("li", { key: a.id, class: "attack" + (through ? " attack--through" : "") + (live ? "" : " attack--ended") },
      el("p", { class: "attack__head" },
        el("span", { class: "attack__title" },
          mark(through ? "bad" : (a.novel || []).length ? "warn" : "off", KIND_NAME[a.kind] || clean(a.kind)),
          el("span", { class: "attack__host" }, clean(a.host)),
          through ? el("span", { class: "badge badge--weak" }, tr("got past")) : null),
        el("span", { class: "meta" }, live
          ? tr("since {time}, {minutes} min", { time: hhmm(start), minutes: fmt(Math.max(1, Math.round((last - start) / 60000))) }) + (Date.now() - last > 120000 ? ", " + tr("last {when}", { when: since(a.last) }) : "")
          : tr("{from} to {to}, ended", { from: hhmm(start), to: hhmm(last) }))),
      el("div", { class: "attack__body" },
        el("div", { class: "attack__says" },
          el("p", { class: "attack__what" }, attackSays(a)),
          el("p", { class: "attack__did" }, attackDid(a)),
          why.length ? el("p", { class: "meta" }, tr("Got past, and why: {why}", { why: why.map(([k, v]) => (THROUGH_WHY[k] || k) + " (" + fmt(v) + ")").join("; ") })) : null,
          attackFacts(a),
          attackNovel(a)),
        attackTimeline(a)),
      el("p", { class: "acts attack__acts" },
        el("button", { type: "button", class: "link", onclick: () => filterQuery(attackQuery(a)) }, tr("show its decisions")),
        allowed.enabled ? attackBan(a) : null,
        el("button", { type: "button", class: "link", "aria-expanded": String(opened), onclick: () => toggleAttack(a.id) }, opened ? tr("less") : tr("more"))),
      opened ? attackDetail(a.id) : null);
  }

  // The opened details, read again: after a change (a rule added from a
  // suggestion) and every half minute.
  async function reloadAttackDetails() {
    attacking.read = Date.now();
    const ids = [...attacking.open];
    if (!ids.length) return;
    await Promise.all(ids.map(async (id) => {
      try { attacking.details.set(id, await api("api/attacks/" + encodeURIComponent(id))); } catch { /* the last read stays */ }
    }));
    if (attacking.rep) renderAttacks(attacking.rep);
  }

  async function toggleAttack(id) {
    if (attacking.open.has(id)) attacking.open.delete(id);
    else {
      attacking.open.add(id);
      try {
        attacking.details.set(id, await api("api/attacks/" + encodeURIComponent(id)));
      } catch (err) {
        attacking.details.set(id, { error: err.message });
      }
    }
    if (attacking.rep) renderAttacks(attacking.rep);
  }

  // One attack at length: every list, the decisions kept, and what the same
  // actor did on the host before or after.
  function attackDetail(id) {
    const d = attacking.details.get(id);
    if (!d) return el("div", { class: "attack__detail" }, el("p", { class: "meta" }, tr("Loading…")));
    if (d.error) return el("div", { class: "attack__detail" }, el("p", { class: "meta" }, tr("Could not load it: {err}", { err: clean(d.error) })));
    const table = (title, kvs, render, kind) => (kvs || []).length ? el("div", { class: "attack__list" }, el("h4", {}, title),
      el("ul", {}, kvs.map((kv) => el("li", { key: kv.key }, kind
        ? el("button", { type: "button", class: "link clip", title: clean(kv.key), onclick: () => filterQuery(kind(kv.key)) }, render(kv.key))
        : el("span", { class: "clip", title: clean(kv.key) }, render(kv.key)), " ", el("span", { class: "meta num" }, fmt(kv.count)))))) : null;
    const host = attackScope(d) + " AND ";
    const related = d.related || [];
    return el("div", { class: "attack__detail" },
      related.length ? el("div", { class: "attack__chain" }, el("h4", {}, d.host ? tr("The same actor on {host}", { host: clean(d.host) }) : tr("The same actor")),
        el("ol", { class: "attack__steps" }, [...related, d].sort((x, y) => Date.parse(x.start) - Date.parse(y.start)).map((r) =>
          el("li", { key: r.id, class: r.id === d.id ? "attack__step attack__step--this" : "attack__step" },
            el("span", {}, KIND_NAME[r.kind] || clean(r.kind)), " ", el("span", { class: "meta" }, whenShort(r.start)))))) : null,
      el("div", { class: "attack__lists" },
        d.kind === "relay" ? table(tr("Sites it wanted to reach"), d.paths, clean, (k) => host + "host:" + quoteQ(k))
          : table(tr("Paths"), d.paths, clean, (k) => host + pathQuery(k)),
        table(tr("Rules"), d.rules, (k) => clean((state.rules && state.rules.get(k)) || k), (k) => host + "rule:" + quoteQ(k)),
        table(tr("Clients"), d.client_ips, clean, (k) => host + "ip:" + quoteQ(k)),
        table(tr("Networks"), d.networks, clean, (k) => host + "asn:" + quoteQ(k.split(" ")[0].replace(/^AS/, ""))),
        table(tr("Countries"), d.countries, (k) => country(k, true), (k) => host + "country:" + quoteQ(k)),
        table(tr("TLS fingerprints"), d.ja4s, clean, (k) => host + "ja4:" + quoteQ(k)),
        table(tr("User-Agents"), d.uas, clean, (k) => host + "ua_family:" + quoteQ(k))),
      attackShadowRules(d),
      (d.suggestions || []).length ? el("div", { class: "attack__suggest" }, el("h4", {}, tr("Rules that would stop it")),
        el("ul", { class: "suggestion-list" }, bySuggested(d.suggestions).map((s) => suggestionItem(s, tr("in its time"))))) : null,
      (d.examples || []).length ? el("div", { class: "attack__list" }, el("h4", {}, tr("The newest decisions")),
        el("ul", {}, d.examples.map((x) => el("li", { key: x.id },
          el("button", { type: "button", class: "link", title: tr("Open this decision"), onclick: () => { setPage("decisions", false); selectEvent(x.id); } },
            hhmm(x.time) + " " + clean(x.path)), " ", el("span", { class: "meta" },
            (x.action === "allowed" ? tr("let through") : shown("did", x.action)) + (x.status ? ", " + x.status : "") + (x.through ? ", " + (THROUGH_WHY[x.through] || x.through) : "")))))) : null);
  }

  // The rules in shadow among an attack's: what each would have done enforced
  // this week, and the way to enforcing it.
  function attackShadowRules(d) {
    const byID = new Map((ruling.all || []).map((r) => [r.id, r]));
    const shadowed = (d.rules || []).map((kv) => byID.get(kv.key)).filter((r) => r && r.mode === "shadow");
    if (!shadowed.length) return null;
    return el("div", { class: "attack__list" }, el("h4", {}, tr("Its rules in shadow, if enforced")),
      el("ul", {}, shadowed.map((r) => el("li", { key: r.id },
        el("span", { class: "clip", title: clean(r.id) }, clean(r.title || r.id)), " ",
        el("span", { class: "nowrap" }, verdictMark(r.if_enforced ? r.if_enforced.verdict : ""),
          allowed.enabled ? [" ", sureButton(tr("enforce"), () => doing(() => write("PATCH", "api/rules/" + encodeURIComponent(r.id), JSON.stringify({ mode: "enforce" })),
            tr("{rule} is now in {mode}.", { rule: clean(r.id), mode: shown("mode", "enforce") })), "attack-enforce:" + d.id + ":" + r.id)] : null)))));
  }

  function renderAttacks(rep) {
    attacking.rep = rep;
    // An attack whose earlier start another worker saw has a new id, with
    // the same key before the dash: its opened details go with it; those
    // of attacks gone are let go. Opened details are read again every
    // half minute, so their counts and suggestions follow the card.
    const ids = [...(rep.open || []), ...(rep.ended || [])].map((a) => a.id);
    const keyOf = (id) => id.split("-")[0];
    for (const id of [...attacking.open]) {
      if (ids.includes(id)) continue;
      const moved = ids.find((x) => keyOf(x) === keyOf(id));
      const d = attacking.details.get(id);
      attacking.open.delete(id);
      if (moved) {
        attacking.open.add(moved);
        if (d) attacking.details.set(moved, d);
      }
    }
    for (const id of [...attacking.details.keys()]) if (!attacking.open.has(id)) attacking.details.delete(id);
    if (attacking.open.size && Date.now() - (attacking.read || 0) > 30000) reloadAttackDetails();
    const kind = attacking.kind;
    const pick = (list) => (list || []).filter((a) => !kind || a.kind === kind);
    const open = pick(rep.open), ended = pick(rep.ended);
    const counts = new Map(ATTACK_KINDS.map((k) => [k, 0]));
    for (const a of rep.open || []) counts.set(a.kind, (counts.get(a.kind) || 0) + 1);
    const through = (rep.open || []).filter((a) => a.got_through).length;
    $("attacks-meta").textContent = [
      (rep.open || []).length === 1 ? tr("1 attack under way") : tr("{n} attacks under way", { n: fmt((rep.open || []).length) }),
      through ? tr("{n} with requests that got past", { n: fmt(through) }) : "",
      rep.since ? tr("watched since {when}", { when: whenShort(rep.since) }) : "",
    ].filter(Boolean).join(" · ");
    morph($("attacks-kinds"), [
      el("button", { key: "", type: "button", class: "tab", "aria-pressed": String(!kind), onclick: () => { attacking.kind = ""; renderAttacks(attacking.rep); } }, tr("all")),
      ...ATTACK_KINDS.map((k) => el("button", { key: k, type: "button", class: "tab", "aria-pressed": String(kind === k),
        onclick: () => { attacking.kind = kind === k ? "" : k; renderAttacks(attacking.rep); } },
        KIND_NAME[k] + (counts.get(k) ? " (" + fmt(counts.get(k)) + ")" : ""))),
    ]);
    if (!open.length) {
      empty($("attacks-open"), kind ? tr("No attack of this kind under way.") : tr("No attack under way."),
        tr("tempeh gathers what it refused, and what got past that a rule saw, into attacks: one actor, one kind, one host. Small ones, a few requests from one client, are left out."));
    } else {
      full($("attacks-open"), el("ul", { class: "attack-list" }, open.map(attackCard)));
    }
    $("attacks-week-meta").textContent = ended.length ? tr("{n} attacks ended in the last week", { n: fmt(ended.length) }) : "";
    if (!ended.length) {
      full($("attacks-ended"), el("p", { class: "meta" }, tr("No attack ended in the last week.")));
      return;
    }
    full($("attacks-ended"), grid("attacks", ended, [
      { key: "kind", label: tr("kind"), sort: (a) => ATTACK_KINDS.indexOf(a.kind) },
      { key: "host", label: tr("host"), sort: (a) => a.host },
      { key: "what", label: tr("what"), cls: "fill", sort: (a) => a.interest, first: -1 },
      { key: "start", label: tr("started"), first: -1, sort: (a) => Date.parse(a.start) },
      { key: "lasted", label: tr("lasted"), cls: "num", first: -1, sort: (a) => Date.parse(a.last) - Date.parse(a.start) },
      { key: "requests", label: tr("requests"), cls: "num", first: -1, sort: (a) => a.requests },
    ], (a) => el("tr", { key: a.id },
      el("td", {}, mark(a.got_through ? "bad" : (a.novel || []).length ? "warn" : "off", KIND_NAME[a.kind] || clean(a.kind))),
      el("td", {}, el("span", { class: "clip", title: clean(a.host) }, clean(a.host))),
      el("td", { class: "fill" }, el("button", { type: "button", class: "link", onclick: () => filterQuery(attackQuery(a)), title: tr("show its decisions") }, attackSays(a)),
        a.got_through ? [" ", el("span", { class: "badge badge--weak" }, tr("got past"))] : null),
      el("td", { class: "nowrap" }, el("time", { datetime: a.start, title: stamp(a.start) }, since(a.start))),
      el("td", { class: "num" }, tr("{minutes} min", { minutes: fmt(Math.max(1, Math.round((Date.parse(a.last) - Date.parse(a.start)) / 60000))) })),
      el("td", { class: "num" }, fmt(a.requests))), { stack: true }));
  }

  // ---- anomalies ---------------------------------------------------------------

  // What a metric counts (internal/learn), as a sentence's subject.
  const METRIC_WORDS = {
    requests: tr("requests"), status_4xx: tr("client errors (4xx)"), status_5xx: tr("server errors (5xx)"),
    blocked: tr("blocked requests"), clients: tr("clients"),
    novel_country: tr("requests from countries its visitors never came from"),
    novel_network: tr("requests from networks its visitors never came from"),
    novel_ja4: tr("requests with TLS fingerprints its visitors never had"),
    novel_ua_family: tr("requests with User-Agents its visitors never had"),
  };
  // A per-minute figure: whole from 10 on, else one decimal.
  const perMin = (v) => (v >= 10 ? fmt(Math.round(v)) : pctFmt[1].format(v));
  // Where an anomaly is: its host and route, or every host.
  const anomalyWhere = (a) => el("span", { class: "anomaly__where" }, a.host ? clean(a.host) : tr("every host"),
    a.route ? [" ", el("code", {}, clean(a.route))] : null);
  // What it is, in a sentence.
  const anomalyWhat = (a) => upFirst(a.kind === "drop"
    ? tr("{what} fell to {value} a minute, normally {normal} at this hour", { what: METRIC_WORDS[a.metric] || clean(a.metric), value: perMin(a.value), normal: perMin(a.normal) })
    : tr("{value} {what} a minute, normally {normal} at this hour", { what: METRIC_WORDS[a.metric] || clean(a.metric), value: perMin(a.value), normal: perMin(a.normal) }));
  // A sentence's first letter up: the metric's words start it in German.
  const upFirst = (s) => s.charAt(0).toUpperCase() + s.slice(1);
  // A route as the search finds its paths: path:/orders/*/items.
  const routeQuery = (a) => [a.host ? "host:" + a.host : "", a.route ? "path:" + a.route.replace(/:id/g, "*").replace(/\/…$/, "/*") : ""]
    .filter(Boolean).join(" AND ");

  const anomalies = { rep: null, open: new Set(), details: new Map() };

  function renderAnomalies(rep) {
    anomalies.rep = rep;
    // The details opened hold their suggestions against the rules as they
    // stand now: one enforced, or deleted, under Rules says so here too.
    const added = rep.added || {};
    for (const d of anomalies.details.values()) for (const s of d.suggestions || []) s.rule = added[s.id];
    const learned = rep.learning[""] || { days: 0, of: 7, ready: false };
    $("anomalies-meta").textContent = learned.ready
      ? tr("the normal of this hour learned from {days} days", { days: learned.days })
      : tr("learning what is normal: {days} of {of} days of this hour", { days: learned.days, of: learned.of });
    // What a route accounts for is said with the route (learn's covered).
    const open = rep.open.filter((a) => !a.covered), ended = rep.ended.filter((a) => !a.covered);
    if (!open.length) {
      empty($("anomalies-open"), learned.ready ? tr("Nothing out of the ordinary.") : tr("Nothing to say yet."),
        learned.ready ? tr("Traffic is within what is normal for this hour on every host watched.")
          : tr("tempeh speaks once it knows a week of each hour of the day: {days} of {of} days so far for this one.", { days: learned.days, of: learned.of }));
    } else {
      // One card a host and route: a flood is often several metrics at once.
      // Those with a rule made from them come after the ones nobody took up.
      const groups = new Map();
      for (const a of open) {
        const k = (a.host || "") + " " + (a.route || "");
        if (!groups.has(k)) groups.set(k, []);
        groups.get(k).push(a);
      }
      const cards = [...groups].map(([k, as]) => ({ k, as, rules: rulesOf(as) }));
      const fresh = cards.filter((c) => !c.rules.length), taken = cards.filter((c) => c.rules.length);
      full($("anomalies-open"),
        fresh.length ? el("ul", { class: "anomaly-list" }, fresh.map((c) => anomalyCard(c.k, c.as, c.rules))) : null,
        taken.length ? [el("h3", { class: "anomaly-list__head" }, tr("With a rule made from them")),
          el("ul", { class: "anomaly-list" }, taken.map((c) => anomalyCard(c.k, c.as, c.rules)))] : null);
    }
    // Kept a week to the hour, so some ended before the strip's first day.
    const from = weekBounds()[0].getTime();
    const week = rep.open.concat(rep.ended).filter((a) => !a.covered && (!a.end || Date.parse(a.end) >= from));
    $("anomalies-week-meta").textContent = week.length ? tr("{n} anomalies on {hosts} hosts and routes", { n: fmt(week.length), hosts: fmt(new Set(week.map((a) => (a.host || "") + " " + (a.route || ""))).size) }) : "";
    if (!ended.length) {
      full($("anomalies-ended"), week.length ? weekStrip(week) : null, el("p", { class: "meta" }, tr("No anomaly ended in the last week.")));
      return;
    }
    full($("anomalies-ended"), weekStrip(week), grid("anomalies", ended, [
      { key: "where", label: tr("where"), sort: (a) => (a.host || "") + " " + (a.route || "") },
      { key: "what", label: tr("what"), cls: "fill", sort: (a) => a.metric },
      { key: "start", label: tr("started"), first: -1, sort: (a) => Date.parse(a.start) },
      { key: "lasted", label: tr("lasted"), cls: "num", first: -1, sort: (a) => Date.parse(a.end) - Date.parse(a.start) },
      { key: "peak", label: tr("peak a minute"), cls: "num opt", first: -1, sort: (a) => a.peak },
    ], (a) => el("tr", { key: a.id },
      el("td", {}, anomalyWhere(a)),
      el("td", { class: "fill" }, upFirst(a.kind === "drop" ? tr("{what} fell away", { what: METRIC_WORDS[a.metric] || clean(a.metric) })
        : tr("{what} far above normal", { what: METRIC_WORDS[a.metric] || clean(a.metric) }))),
      el("td", { class: "nowrap" }, el("time", { datetime: a.start, title: stamp(a.start) }, since(a.start))),
      el("td", { class: "num" }, tr("{minutes} min", { minutes: fmt(Math.max(1, Math.round((Date.parse(a.end) - Date.parse(a.start)) / 60000))) })),
      el("td", { class: "num opt" }, tr("{peak}, normally {normal}", { peak: perMin(a.peak), normal: perMin(a.normal) }))), { stack: true }));
  }

  // The open anomalies of one host and route: where, since when, each
  // metric in a sentence; its details (those of its first: requests, if
  // they are among them) open in place.
  const hhmm = (t) => new Date(t).toLocaleTimeString(LOC, { hour: "2-digit", minute: "2-digit", hourCycle: "h23" });
  // The rules made from a card's anomalies, each once.
  const rulesOf = (as) => [...new Map(as.flatMap((a) => a.rules || []).map((r) => [r.id, r])).values()];
  // How far from its normal: 15× for a rise, −80% for a drop; nothing when
  // the normal is too small to say it by.
  function factor(a) {
    if (a.kind === "drop") return a.normal > 0 ? "−" + Math.round((1 - a.value / a.normal) * 100) + "%" : "";
    if (a.normal < 1) return "";
    const f = a.value / a.normal;
    return (f >= 10 ? fmt(Math.round(f)) : pctFmt[1].format(f)) + "×";
  }

  function anomalyCard(key, as, rules) {
    as.sort((x, y) => (x.metric === "requests" ? -1 : y.metric === "requests" ? 1 : Date.parse(x.start) - Date.parse(y.start)));
    const a = as[0], start = Math.min(...as.map((x) => Date.parse(x.start)));
    const opened = anomalies.open.has(a.id);
    const detail = anomalies.details.get(a.id);
    const drop = as.some((x) => x.kind === "drop"), f = factor(a);
    return el("li", { key, class: "anomaly" + (drop ? " anomaly--drop" : "") + (rules.length ? " anomaly--taken" : "") },
      el("p", { class: "anomaly__head" }, mark(drop ? "bad" : "warn", anomalyWhere(a)),
        el("span", { class: "meta" }, tr("since {time}", { time: hhmm(start) }) + ", " +
          tr("{minutes} min", { minutes: fmt(Math.max(1, Math.round((Date.now() - start) / 60000))) }))),
      el("div", { class: "anomaly__body" },
        el("div", { class: "anomaly__says" },
          f ? el("p", { class: "anomaly__factor" }, el("span", { class: "anomaly__x" }, f),
            el("span", { class: "meta" }, a.kind === "drop" ? tr("below normal") : tr("of normal"))) : null,
          el("ul", { class: "anomaly__whats" }, as.map((x) => el("li", { key: x.id, class: "anomaly__what" }, anomalyWhat(x),
            x.kind === "rise" && x.peak > x.value ? el("span", { class: "meta" }, " " + tr("(peak {peak})", { peak: perMin(x.peak) })) : null))),
          a.stopped != null && a.kind === "rise" ? stoppedLine(a.stopped) : null),
        spark(a, start)),
      rules.length ? el("ul", { class: "anomaly__rules" }, rules.map((r) => el("li", { key: r.id }, ruleState(r)))) : null,
      el("p", { class: "acts" },
        el("button", { type: "button", class: "link", "aria-expanded": String(opened), onclick: () => toggleAnomaly(a.id) }, opened ? tr("close") : tr("details")),
        el("button", { type: "button", class: "link", onclick: () => { filterQuery(routeQuery(a)); } }, tr("show the decisions of its time"))),
      opened ? el("div", { class: "anomaly__detail" }, detail ? anomalyDetail(detail) : el("p", { class: "meta" }, tr("Loading…"))) : null);
  }

  // How much of the card's requests tempeh stops now: a bar and the share.
  function stoppedLine(share) {
    const W = 100;
    return el("p", { class: "anomaly__stopped" },
      svg("svg", { class: "anomaly__meter", viewBox: "0 0 " + W + " 4", preserveAspectRatio: "none", "aria-hidden": "true", focusable: "false" },
        svg("rect", { x: "0", y: "0", width: String(W), height: "4", class: "anomaly__meter-track" }),
        svg("rect", { x: "0", y: "0", width: String(Math.max(0, Math.min(1, share)) * W), height: "4", class: "anomaly__meter-fill" })),
      el("span", { class: "meta" }, tr("tempeh stops {share} of its requests now", { share: Math.round(share * 100) + "%" })));
  }

  // The last hour of the card's first metric against its normal (dashed),
  // where the anomaly began marked. Pointing at it says the minute.
  function spark(a, start) {
    const pts = a.spark || [];
    if (pts.length < 2) return null;
    const W = 300, H = 64, n = pts.length, top = Math.max(a.normal * 1.5, ...pts, 1);
    const x = (i) => (i / (n - 1)) * W, y = (v) => H - 2 - (v / top) * (H - 4);
    // The minute each point is, by the server's clock when it was read.
    const first = Math.floor(Date.parse(a.spark_from) / 60000);
    const at = (i) => new Date((first + i) * 60000);
    const begin = (Math.floor(start / 60000) - first);
    const what = METRIC_WORDS[a.metric] || clean(a.metric);
    const said = tr("{what} each minute of the last hour; the dashed line is the normal", { what });
    const cap = el("figcaption", { class: "meta" }, said);
    const line = pts.map((v, i) => x(i).toFixed(1) + "," + y(v).toFixed(1)).join(" ");
    const box = svg("svg", { viewBox: "0 0 " + W + " " + H, preserveAspectRatio: "none", role: "img",
      "aria-label": tr("{what} each minute of the last hour, now {value}, normally {normal}", { what, value: perMin(pts[n - 1]), normal: perMin(a.normal) }) },
      svg("polygon", { points: "0," + H + " " + line + " " + W + "," + H, class: "anomaly__area" }),
      begin > 0 && begin < n ? svg("line", { x1: x(begin).toFixed(1), x2: x(begin).toFixed(1), y1: "0", y2: String(H), class: "anomaly__began" }) : null,
      svg("line", { x1: "0", x2: String(W), y1: y(a.normal).toFixed(1), y2: y(a.normal).toFixed(1), class: "anomaly__normal" }),
      svg("polyline", { points: line, class: "anomaly__line" }),
      svg("line", { x1: "0", x2: "0", y1: "0", y2: String(H), class: "anomaly__cross", visibility: "hidden" }));
    const fig = el("figure", { class: "anomaly__spark" }, box, cap);
    // The minute under the pointer, said in the caption. A refresh keeps the
    // nodes on the page (morph) and hands them these handlers, with this
    // render's points: so they find the nodes from the event, never by
    // what was made here.
    const parts = (ev) => ({ svgEl: ev.currentTarget, cross: ev.currentTarget.querySelector(".anomaly__cross"), cap: ev.currentTarget.parentNode.querySelector("figcaption") });
    box.onpointermove = (ev) => {
      const { svgEl, cross, cap: c } = parts(ev);
      const r = svgEl.getBoundingClientRect();
      const i = Math.max(0, Math.min(n - 1, Math.round(((ev.clientX - r.left) / r.width) * (n - 1))));
      cross.setAttribute("x1", x(i).toFixed(1));
      cross.setAttribute("x2", x(i).toFixed(1));
      cross.setAttribute("visibility", "visible");
      c.textContent = tr("{time}: {value} {what}, normally {normal}", { time: hhmm(at(i)), value: perMin(pts[i]), what, normal: perMin(a.normal) });
    };
    box.onpointerleave = (ev) => {
      const { cross, cap: c } = parts(ev);
      cross.setAttribute("visibility", "hidden");
      c.textContent = said;
    };
    return fig;
  }

  // A rule made from an anomaly or a suggestion, as it stands: its mode and
  // hits, the way to it, and to enforcing it while it is in shadow.
  function ruleState(r) {
    const enforcing = r.mode === "enforce";
    return el("div", { class: "rule-state" },
      mark(enforcing ? "ok" : r.mode === "off" ? "off" : "warn", enforcing ? tr("enforced") : r.mode === "off" ? tr("off") : tr("in shadow")),
      el("span", { class: "rule-state__what" }, el("code", { translate: "no" }, clean(r.id)), " ",
        el("span", { class: "meta" }, enforcing
          ? tr("{hits} requests stopped since it was added", { hits: fmt(r.hits) })
          : tr("{hits} requests it would have stopped since it was added", { hits: fmt(r.hits) }))),
      el("span", { class: "acts" },
        el("button", { type: "button", class: "link", onclick: () => showRule(r.id) }, tr("show the rule")),
        !enforcing && allowed.enabled ? sureButton(tr("enforce"), () => doing(() => write("PATCH", "api/rules/" + encodeURIComponent(r.id), JSON.stringify({ mode: "enforce" })),
          tr("{rule} is now in {mode}.", { rule: clean(r.id), mode: shown("mode", "enforce") })).then((ok) => ok && reloadAnomalyDetails()), "enforce:" + r.id) : null));
  }

  // The open details read again, after a rule was added or enforced: their
  // suggestions say how the rules stand. Only then: reading them costs.
  async function reloadAnomalyDetails() {
    for (const id of anomalies.open) {
      try {
        anomalies.details.set(id, await api("api/anomalies/" + encodeURIComponent(id)));
      } catch (err) {
        anomalies.details.set(id, { error: err.message });
      }
    }
    if (anomalies.rep && anomalies.open.size) renderAnomalies(anomalies.rep);
  }

  // The rules page, filtered to one rule.
  function showRule(id) {
    ruling.q = id;
    $("rules-q").value = id;
    tablePages.rules = 0;
    renderRules();
    setPage("rules");
  }

  // The week of anomalies at a glance: a row for each host and route, a
  // mark for each anomaly from its start to its end (or now), a rise in the
  // warning colour and a drop in the error colour. The table below says it
  // in words.
  // The local midnights from six days ago to the end of today: eight, as
  // the calendar has them (a day of a clock change is 23 or 25 hours).
  function weekBounds() {
    return Array.from({ length: 8 }, (_, i) => {
      const d = new Date();
      d.setHours(0, 0, 0, 0);
      d.setDate(d.getDate() - 6 + i);
      return d;
    });
  }

  function weekStrip(list) {
    const bounds = weekBounds(), from = bounds[0].getTime(), to = bounds[7].getTime(), span = to - from;
    const W = 7 * 24 * 60, x = (t) => ((Math.max(from, Math.min(to, t)) - from) / span) * W;
    const rows = new Map();
    for (const a of list) {
      const k = (a.host || "") + " " + (a.route || "");
      if (!rows.has(k)) rows.set(k, []);
      rows.get(k).push(a);
    }
    const latest = (as) => Math.max(...as.map((a) => Date.parse(a.end || a.last || a.start)));
    const shown8 = [...rows].sort((p, q) => latest(q[1]) - latest(p[1])).slice(0, 8);
    const days = bounds.slice(0, 7);
    // The weekday and the date apart, so a phone can put one over the other.
    const dayName = (d) => [el("span", { class: "week__wd" }, d.toLocaleDateString(LOC, { weekday: "short" })), " ", d.toLocaleDateString(LOC, { day: "numeric" })];
    const nowX = x(Date.now());
    const track = (as) => svg("svg", { class: "week__track", viewBox: "0 0 " + W + " 10", preserveAspectRatio: "none", "aria-hidden": "true", focusable: "false" },
      days.slice(1).map((d) => svg("line", { x1: x(d.getTime()).toFixed(0), x2: x(d.getTime()).toFixed(0), y1: "0", y2: "10", class: "week__day" })),
      svg("line", { x1: nowX.toFixed(0), x2: nowX.toFixed(0), y1: "0", y2: "10", class: "week__now" }),
      as.map((a) => {
        const s = Date.parse(a.start), e = a.end ? Date.parse(a.end) : Date.now();
        const w = Math.max(x(e) - x(s), 40); // under an hour still shows
        return svg("rect", { x: x(s).toFixed(0), y: "1", width: w.toFixed(0), height: "8",
          class: "week__mark week__mark--" + (a.kind === "drop" ? "drop" : "rise") + (a.end ? "" : " week__mark--open") },
        svg("title", {}, (a.kind === "drop" ? tr("{what} fell away", { what: METRIC_WORDS[a.metric] || clean(a.metric) })
          : tr("{what} far above normal", { what: METRIC_WORDS[a.metric] || clean(a.metric) })) + ", " + stamp(a.start) +
          (a.end ? " – " + hhmm(a.end) : " " + tr("(open)"))));
      }));
    return el("figure", { class: "week", "aria-label": tr("Anomalies of the last seven days, by host and route") },
      el("div", { class: "week__grid" },
        el("span", {}), el("div", { class: "week__days" }, days.map((d) => el("span", { class: "meta" }, dayName(d)))),
        shown8.map(([k, as]) => [el("span", { class: "week__where" }, anomalyWhere(as[0])), track(as)])),
      el("figcaption", { class: "meta week__key" },
        el("span", { class: "week__swatch week__swatch--rise", "aria-hidden": "true" }), tr("a rise"),
        el("span", { class: "week__swatch week__swatch--drop", "aria-hidden": "true" }), tr("a drop"),
        rows.size > shown8.length ? " " + tr("The {n} with the latest anomalies, of {all}.", { n: shown8.length, all: rows.size }) : ""));
  }

  async function toggleAnomaly(id) {
    if (anomalies.open.has(id)) anomalies.open.delete(id);
    else anomalies.open.add(id);
    if (anomalies.rep) renderAnomalies(anomalies.rep);
    if (!anomalies.open.has(id)) return;
    try {
      anomalies.details.set(id, await api("api/anomalies/" + encodeURIComponent(id)));
    } catch (err) {
      anomalies.details.set(id, { error: err.message });
    }
    if (anomalies.rep) renderAnomalies(anomalies.rep);
  }

  // The metric minute by minute against its normal, and what the decisions
  // of its time say: who and what it was, the values never seen marked.
  function anomalyDetail(d) {
    if (d.error) return el("p", { class: "meta" }, tr("Could not load the details: {error}", { error: clean(d.error) }));
    const EVIDENCE = [["country", tr("Countries"), "country"], ["network", tr("Networks (ASN)"), "asn"], ["ja4", tr("JA4 fingerprints"), "q"],
      ["ua_family", tr("User-Agent families"), "q"], ["path", tr("Paths"), "path"], ["client", tr("Clients"), "ip"], ["action", tr("What tempeh did"), null]];
    const top = d.evidence.top || {};
    return [
      anomalyChart(d),
      el("p", { class: "meta" }, tr("{n} decisions in memory from its time, {blocked} of them blocked.", { n: fmt(d.evidence.decisions), blocked: fmt(d.evidence.blocked) })),
      el("div", { class: "tops" }, EVIDENCE.filter(([k]) => (top[k] || []).length).map(([k, title, kind]) => el("div", { class: "top" },
        el("h3", {}, title, k === "ja4" ? ja4Help() : null),
        el("table", {}, el("tbody", {}, top[k].map((it) => {
          const name = kind ? el("button", { type: "button", class: "link clip", title: clean(it.value),
            onclick: () => filterBy(kind, kind === "asn" ? asnOf(it.value) : it.value) }, k === "country" ? country(it.value, true) : k === "action" ? shown("did", it.value) : clean(it.value))
            : el("span", {}, k === "action" ? shown("did", it.value) : clean(it.value));
          return el("tr", {},
          el("td", {}, k === "ja4" ? el("span", { class: "top__line" }, name, ja4Help(it.value, null, true)) : name,
          it.new ? el("span", { class: "badge badge--new" }, tr("new")) : null),
          el("td", { class: "num" }, fmt(it.count)));
        })))))),
      (d.suggestions || []).length
        ? [el("h3", { class: "suggestion-head" }, tr("Rules that would stop it")),
          el("ul", { class: "suggestion-list" }, bySuggested(d.suggestions).map((s) => suggestionItem(s, tr("in its time"))))]
        : d.evidence.decisions ? el("p", { class: "meta" }, tr("Nothing its requests had in common that good requests lacked.")) : null,
    ];
  }

  // A feature of a suggested rule (internal/pattern), as the page says it.
  function featureLabel(f) {
    const v = clean(f.value);
    switch (f.kind) {
      case "host": return tr("host {value}", { value: v });
      case "route": return tr("route {value}", { value: v });
      case "path": return tr("path {value}", { value: v });
      case "method": return tr("method {value}", { value: v });
      case "ua": return tr("user-agent {value}", { value: v });
      case "ua_family": return tr("user-agent family {value}", { value: v });
      case "ja4": return tr("JA4 {value}", { value: v });
      case "h1": return tr("HTTP/1.1 headers {value}", { value: v });
      case "country": return tr("country {value}", { value: countryName(f.value) });
      case "asn": return tr("network {value}", { value: "AS" + v });
      case "category": return tr("category {value}", { value: shown("category", f.value) });
    }
    return clean(f.kind + " " + f.value);
  }

  // A rule tempeh suggests: what it says, what it would have hit, and the
  // way to the tester or to shadow mode.
  // One that was added already says how its rule stands instead, and comes
  // after the others (bySuggested).
  function suggestionItem(s, when) {
    return el("li", { key: s.id, class: "suggestion" + (s.rule ? " suggestion--added" : "") },
      el("p", { class: "suggestion__what" }, s.features.map(featureLabel).join(", ")),
      el("p", { class: "meta" }, tr("{hits} requests {when}, {stopped} of them stopped already; none of {good} good requests in memory.",
        { hits: fmt(s.hits), when, stopped: fmt(s.stopped), good: fmt(s.good_of) })),
      s.rule ? ruleState(s.rule) : el("p", { class: "acts" },
        el("button", { type: "button", class: "link", onclick: () => quickTest(s.yaml) }, tr("test it")),
        allowed.admin ? el("button", { type: "button", class: "link", onclick: () => quickAdd(s.yaml) }, tr("add in shadow")) : null),
      el("details", { class: "suggestion__rule" }, el("summary", { class: "link" }, tr("the rule")),
        el("pre", { class: "quick__yaml" }, el("code", { translate: "no" }, s.yaml.split("\n").map(clean).join("\n")))));
  }

  function renderPatterns(rep) {
    $("patterns-meta").textContent = rep.targets
      ? tr("from {n} requests, held against {good} good ones", { n: fmt(rep.targets), good: fmt(rep.good_of) }) : "";
    if (!rep.targets) {
      empty($("patterns"), tr("Nothing to read patterns from."), tr("Every request of the last hour was one tempeh took for good."));
      return;
    }
    if (!rep.suggestions.length) {
      empty($("patterns"), tr("Nothing in common that good requests lacked."),
        tr("No combination of at most three features was shared by 20 of them and by no good request."));
      return;
    }
    full($("patterns"), el("ul", { class: "suggestion-list" }, bySuggested(rep.suggestions).map((s) => suggestionItem(s, tr("in the last hour")))));
  }

  // Suggestions not yet added first, each part in the server's order.
  const bySuggested = (ss) => ss.filter((s) => !s.rule).concat(ss.filter((s) => s.rule));

  // The metric's minutes as a line over its normal (dashed).
  function anomalyChart(d) {
    const pts = d.points || [];
    if (pts.length < 2) return null;
    const W = 300, H = 60, top = Math.max(d.normal * 1.5, ...pts.map((p) => p.value), 1);
    const x = (i) => (i / (pts.length - 1)) * W, y = (v) => H - (v / top) * H;
    return el("figure", { class: "anomaly__chart" },
      svg("svg", { viewBox: "0 0 " + W + " " + H, preserveAspectRatio: "none", role: "img",
        "aria-label": tr("{what} each minute, against the normal of {normal}", { what: METRIC_WORDS[d.metric] || d.metric, normal: perMin(d.normal) }) },
      svg("line", { x1: "0", x2: String(W), y1: String(y(d.normal)), y2: String(y(d.normal)), class: "anomaly__normal" }),
      svg("polyline", { points: pts.map((p, i) => x(i).toFixed(1) + "," + y(p.value).toFixed(1)).join(" "), class: "anomaly__line" })),
      el("figcaption", { class: "meta" }, tr("{what} each minute; the dashed line is the normal", { what: METRIC_WORDS[d.metric] || clean(d.metric) })));
  }

  // ---- swarms ----------------------------------------------------------------

  const share = (x) => Math.round((x || 0) * 100) + "%";

  // Live counters of the worker serving this page: the swarms of the last
  // minute with the most clients. A single client is not a swarm.
  function renderSwarms(rep) {
    $("swarms-meta").textContent = tr("last minute on {worker}, {n} tracked", {
      worker: rep.node ? tr("worker {name}", { name: clean(rep.node) }) : tr("this worker"), n: fmt(rep.tracked) });
    const rows = (rep.swarms || []).filter((s) => s.ips_1m > 1);
    if (!rows.length) {
      empty($("swarms"), tr("No swarm with more than one client in the last minute."),
        tr("Requests whose clients look alike (same handshake, headers and browser) are grouped per host. Rules see swarm.ips_1m, swarm.spread, swarm.cookieless, swarm.returning and swarm.refererless."));
      return;
    }
    full($("swarms"), grid("swarms", rows, [
      { key: "swarm", label: tr("swarm"), sort: (s) => s.family || "" },
      state.host ? null : { key: "host", label: tr("host"), cls: "opt", sort: (s) => s.host },
      { key: "clients", label: tr("clients"), cls: "num", sort: (s) => s.ips_1m },
      { key: "requests", label: tr("requests"), cls: "num opt opt--narrow", sort: (s) => s.rate_1m },
      { key: "per", label: tr("per client"), cls: "num opt opt--mid", sort: (s) => s.per_ip || 0 },
      { key: "spread", label: tr("spread"), cls: "num opt", title: tr("Distinct paths per request: near 100% for a crawl"), sort: (s) => s.spread || 0 },
      { key: "cookieless", label: tr("no cookie"), cls: "num opt", sort: (s) => s.cookieless || 0 },
      { key: "returning", label: tr("returning"), cls: "num opt opt--mid", title: tr("Requests with the visitor cookie tempeh gave that client"), sort: (s) => s.returning || 0 },
      { key: "refererless", label: tr("no referer"), cls: "num opt opt--mid", sort: (s) => s.refererless || 0 },
      { key: "cleared", label: tr("cleared"), cls: "num opt opt--mid", sort: (s) => s.cleared || 0 },
      { key: "refused", label: tr("refused"), cls: "num opt", title: tr("Requests tempeh blocked or challenged in the last minute"), sort: (s) => s.blocked || 0 },
      { key: "penalty", label: tr("penalty"), cls: "num opt opt--narrow", title: tr("What its clients earned, decaying like a client's penalty"), sort: (s) => s.penalty || 0 },
      allowed.enabled ? actionsCol() : null,
    ], (s) => el("tr", { key: s.id + "@" + s.host },
        el("td", { class: "nowrap" }, el("button", { type: "button", class: "link", title: clean(s.ua || ""), onclick: () => filterBy("q", s.id) }, s.id),
          el("span", { class: "meta clip" }, clean(s.family || tr("unknown"))),
          s.ban ? el("span", { class: "meta act-block", title: tr("ban {ban}", { ban: s.ban }) }, tr("banned")) : null),
        state.host ? null : el("td", { class: "opt" }, el("span", { class: "clip" }, clean(s.host))),
        el("td", { class: "num" }, fmt(s.ips_1m)),
        el("td", { class: "num opt opt--narrow" }, fmt(s.rate_1m)),
        el("td", { class: "num opt opt--mid" }, (s.per_ip || 0).toFixed(1)),
        el("td", { class: "num opt" }, share(s.spread)),
        el("td", { class: "num opt" }, share(s.cookieless)),
        el("td", { class: "num opt opt--mid" }, share(s.returning)),
        el("td", { class: "num opt opt--mid" }, share(s.refererless)),
        el("td", { class: "num opt opt--mid" }, share(s.cleared)),
        el("td", { class: "num opt" }, share(s.blocked)),
        el("td", { class: "num opt opt--narrow" }, fmt(Math.round(s.penalty || 0))),
        allowed.enabled ? el("td", { class: "nowrap" }, s.ban ? null : sureButton(tr("ban 1h"), () => banValue("swarm", s.id + "@" + s.host, "1h", "from the swarms table"), "swarm:" + s.id + "@" + s.host)) : null), { size: 10, label: tr("Swarm pages") }),
      el("p", { class: "meta" }, trn("{command} blocks a swarm on its host, without {host} on every host. People who share its fingerprint are blocked too.",
        { command: el("code", {}, "tempeh ctl ban <swarm>@<host> -ttl 1h"), host: el("code", {}, "@<host>") })));
  }

  // What the worker serving this page learned about its upstream: the routes
  // that take it longest compared with the host's typical request.
  const ms = (v) => (v < 10 ? v.toFixed(1) : Math.round(v)) + " ms";
  function renderRoutes(rep) {
    $("routes-meta").textContent = tr("learned on {worker}, cost 1 is a typical request", { worker: rep.node ? tr("worker {name}", { name: clean(rep.node) }) : tr("this worker") });
    const learned = rep.routes || [];
    const rows = learned.filter((r) => r.cost >= 2);
    if (!rows.length) {
      empty($("routes"), learned.length ? tr("No route costs twice a typical request or more.") : tr("Nothing learned yet."),
        tr("A host needs 50 answers and a route 20 before tempeh says what they cost. costs.routes in tempeh.yaml sets fixed costs."));
      return;
    }
    full($("routes"), grid("costs", rows, [
      { key: "route", label: tr("route"), sort: (r) => r.route },
      state.host ? null : { key: "host", label: tr("host"), cls: "opt", sort: (r) => r.host },
      { key: "cost", label: tr("cost"), cls: "num", sort: (r) => r.cost },
      { key: "typical", label: tr("typical"), cls: "num", sort: (r) => r.ms },
      { key: "host-typical", label: tr("host typical"), cls: "num opt", sort: (r) => r.host_ms },
      { key: "answers", label: tr("answers"), cls: "num opt", sort: (r) => r.requests },
    ], (r) => el("tr", { key: r.host + r.route },
        el("td", {}, el("button", { type: "button", class: "link clip", title: tr("Show this route's decisions"), onclick: () => filterBy("q", r.route) }, clean(r.route))),
        state.host ? null : el("td", { class: "opt" }, el("span", { class: "clip" }, clean(r.host))),
        el("td", { class: "num" }, fmt(r.cost)),
        el("td", { class: "num nowrap" }, ms(r.ms)),
        el("td", { class: "num nowrap opt" }, ms(r.host_ms)),
        el("td", { class: "num opt" }, fmt(r.requests))), { size: 10, label: tr("Route cost pages") }));
  }

  // ---- APIs ------------------------------------------------------------------

  // The APIs of openapi.apis: their documents, and the endpoints learned
  // from their traffic, the ones a document lacks first.
  async function renderAPIs(list, gen, conf) {
    const learned = await Promise.allSettled(list.map((a) => api("api/openapi/endpoints?api=" + encodeURIComponent(a.name))));
    if (gen !== state.gen) return;
    apiUI.conf = conf;
    const canEdit = allowed.admin && conf && conf.config && conf.config.writes;
    const version = ((conf || {}).file || {}).version || "";
    const missing = list.reduce((n, a) => n + (a.undocumented || 0), 0);
    $("apis-meta").textContent = list.length ? (list.length === 1 ? tr("{n} API", { n: fmt(list.length) }) : tr("{n} APIs", { n: fmt(list.length) })) +
      (missing ? ", " + tr("{n} endpoints in use that a document lacks", { n: fmt(missing) }) : "") : "";
    full($("apis-note"),
      conf && conf.file && conf.file.pending ? el("p", { class: "flag-note", key: "pending" }, tr("tempeh.yaml holds other APIs than those in effect: they were changed there by hand. Reload to take them up."),
        allowed.admin ? [" ", el("button", { type: "button", class: "link", onclick: reloadRules }, tr("reload"))] : null) : null,
      allowed.admin && conf && !(conf.config || {}).writes ? el("p", { class: "meta", key: "ro" }, tr("tempeh.yaml is not written here ({why}): change {key} there.", { why: clean((conf.config || {}).why || ""), key: "openapi.apis" })) : null,
      canEdit && !apiUI.open ? el("div", { class: "field-row", key: "add" }, el("button", { type: "button", class: "btn", onclick: () => openAPIForm("+") }, tr("add an API"))) : null);
    if (!canEdit && apiUI.open) closeAPIForm();
    if (!list.length) {
      empty($("apis"), tr("No APIs."), canEdit ? tr("Add one with the button above: tempeh finds its OpenAPI document on the upstream.")
        : tr("openapi.apis in tempeh.yaml names them; tempeh finds each one's OpenAPI document on the upstream."));
      return;
    }
    full($("apis"), ...list.map((a, i) => {
      const res = learned[i], eps = res.status === "fulfilled" ? res.value || [] : null;
      const doc = a.source === "none" ? tr("No document: tempeh only learns its endpoints.") :
        a.loaded ? tr("Document from {from}{title}, OpenAPI {openapi}, {n} operations, loaded {when}.", {
          from: a.from, title: a.title ? ": " + a.title + (a.version ? " " + a.version : "") : "",
          openapi: a.openapi, n: fmt(a.operations), when: since(a.loaded_at) }) :
        tr("Document not loaded yet; the first request to the API asks for it.");
      const checks = (a.host + (a.path || a.base || "")) + (a.path || a.base ? "" : "/");
      const learnedLine = tr("{n} endpoints learned", { n: fmt(a.learned) }) + (a.source !== "none" && a.undocumented ? ", " + tr("{n} not in the document", { n: fmt(a.undocumented) }) : "") +
        (a.dropped ? ", " + tr("{n} requests beyond the 1000 endpoints one API learns", { n: fmt(a.dropped) }) : "");
      let body;
      if (eps === null) {
        body = el("p", { class: "meta" }, tr("Could not read the endpoints: {error}", { error: clean(res.reason.message) }));
      } else if (!eps.length) {
        body = el("p", { class: "meta" }, tr("Nothing learned yet: only requests the upstream answered with 2xx or 3xx count."));
      } else {
        const rows = eps.slice().sort((x, y) => Number(x.in_document) - Number(y.in_document));
        body = grid("api:" + a.name, rows, [
          { key: "endpoint", label: tr("endpoint"), sort: (e) => e.path + " " + e.method },
          a.source === "none" ? null : { key: "document", label: tr("document"), sort: (e) => Number(e.in_document) },
          { key: "calls", label: tr("calls"), cls: "num", sort: (e) => e.calls },
          { key: "answers", label: tr("answers"), cls: "opt" },
          { key: "sends", label: tr("sends"), cls: "opt" },
          { key: "last", label: tr("last"), cls: "opt nowrap", first: -1, sort: (e) => Date.parse(e.last) },
        ], (e) => el("tr", { key: e.method + " " + e.path },
            el("td", { class: "fill-wide" }, el("button", { type: "button", class: "link clip",
              title: clean(e.method + " " + e.path) + (e.operation ? " (" + clean(e.operation) + ")" : "") + ": " + (e.in_document ? tr("show its decisions") : tr("show the decisions its document lacks")),
              onclick: () => filterByAPI(a.name, a.source === "none" ? "" : e.in_document && e.operation ? e.operation : "unknown") }, clean(e.method + " " + e.path))),
            a.source === "none" ? null : el("td", { class: e.in_document ? "meta" : "flag-note" }, e.in_document ? tr("in it") : tr("not in it")),
            el("td", { class: "num" }, fmt(e.calls)),
            el("td", { class: "opt meta nowrap" }, Object.entries(e.statuses || {}).map(([k, n]) => k + " " + fmt(n)).join(", ")),
            el("td", { class: "opt meta" }, el("span", { class: "clip" }, clean([
              e.query && e.query.length ? "?" + e.query.join(", ") : "",
              e.fields && e.fields.length ? "{" + e.fields.join(", ") + "}" : e.types && e.types.length ? e.types.join(", ") : "",
            ].filter(Boolean).join(" ")))),
            el("td", { class: "opt meta nowrap" }, since(e.last))), { cls: "compact", label: tr("Endpoint pages") });
      }
      return el("div", { class: "api", key: a.name },
        el("h3", {}, clean(a.name)),
        el("p", { class: "meta" }, clean(tr("Checks {where}.", { where: checks }) + " " + doc)),
        a.error ? el("p", { class: "flag-note" }, clean(tr("The last fetch failed: {error}", { error: a.error }))) : null,
        el("p", { class: "meta" }, learnedLine + ". ",
          a.learned ? el("a", { href: "api/openapi/draft?api=" + encodeURIComponent(a.name), download: "" }, tr("Download the draft")) : null),
        a.source !== "none" && a.undocumented ? el("p", { class: "meta" },
          tr("Paths the document is not about, such as the API's own documentation pages, can be left unchecked: unchecked in its entry of openapi.apis.")) : null,
        body,
        canEdit && apiDoc(conf, a.name) ? el("div", { class: "field-row api__actions" },
          el("button", { type: "button", class: "link", onclick: () => openAPIForm(a.name) }, tr("change")),
          el("button", { type: "button", class: "link", title: tr("A new API with these settings, to change its name and path"), onclick: () => openAPIForm("+", a.name) }, tr("copy")),
          sureButton(tr("take out"), () => doing(removal("api:" + a.name, "api/openapi/apis/" + encodeURIComponent(a.name) + "?version=" + encodeURIComponent(version)),
            tr("{name} taken out: its requests are no longer checked against a document.", { name: clean(a.name) })), "api:" + a.name)) : null);
    }));
  }

  // ---- adding and changing APIs -----------------------------------------------

  // As for the MCP servers: the form is drawn when it opens and left alone
  // by the refreshes. conf is GET api/openapi/apis.
  const apiUI = { conf: null, open: "" };
  const apiDoc = (conf, name) => (((conf || {}).file || {}).apis || []).find((d) => d.name ? d.name === name
    : (d.host || "").toLowerCase().replace(/\.$/, "") + (d.path || "").replace(/\/$/, "") === name);
  // A document the file takes from elsewhere than the upstream: the file's to set.
  const elsewhere = (d) => !!d.file || /^https?:\/\//i.test(d.spec || "");

  function closeAPIForm() {
    apiUI.open = "";
    $("apis-edit").replaceChildren();
  }

  function openAPIForm(name, from) {
    const conf = apiUI.conf;
    if (!conf) return;
    const adding = name === "+";
    const source = from ? apiDoc(conf, from) : null;
    let d = !adding ? apiDoc(conf, name) : source ? { ...source, name: from + "-copy" } : { host: "", path: "/api" };
    if (!d) return;
    // A copy takes its document from the upstream: a URL or a file is set in tempeh.yaml.
    const dropped = adding && source && elsewhere(source);
    if (dropped) d = { ...d, spec: "", file: "" };
    const kept = !adding && elsewhere(d);
    const version = (conf.file || {}).version || "";
    apiUI.open = name;
    const id = (k) => "api-f-" + k;
    const field = (k, label, input, hint) => el("span", { class: "field" }, el("label", { class: "field__label", for: id(k) }, label), input,
      hint ? el("span", { class: "meta" }, hint) : null);
    const text = (k, value, attrs) => el("input", { id: id(k), class: "input input--wide", type: "text", value: value || "", autocomplete: "off", spellcheck: "false", translate: "no", ...attrs });
    const hosts = serving.rep ? [...(serving.rep.config || []), ...(serving.rep.added || []).map((h) => h.name)] : [];
    const f = {
      host: text("host", d.host, { required: true, list: id("hosts"), maxlength: "253", placeholder: "api.example.com" }),
      path: text("path", d.path, { maxlength: "200", placeholder: tr("e.g. {value}", { value: "/api" }) }),
      name: text("name", d.name, { maxlength: "64", placeholder: tr("host and path") }),
      spec: text("spec", kept ? d.file || d.spec : d.spec, { maxlength: "200", placeholder: tr("default: {value}", { value: "auto" }), disabled: kept }),
      base: text("base", d.base, { maxlength: "200", placeholder: tr("from the document") }),
      docHost: text("doc-host", d.document_host, { maxlength: "253", list: id("hosts"), placeholder: "api.example.com" }),
      refresh: text("refresh", d.refresh, { maxlength: "12", placeholder: tr("default: {value}", { value: "10m" }), class: "input input--short" }),
      maxBody: text("max-body", d.max_body, { maxlength: "12", placeholder: tr("default: {value}", { value: "1M" }), class: "input input--short" }),
      unchecked: el("textarea", { id: id("unchecked"), class: "textarea textarea--short", rows: "3", spellcheck: "false", translate: "no", placeholder: "/api/docs\n/api/redoc" }, (d.unchecked || []).join("\n")),
    };
    const save = async (ev) => {
      ev.preventDefault();
      if (!f.host.value.trim()) {
        f.host.focus();
        return;
      }
      const doc = {
        name: f.name.value.trim(), host: f.host.value.trim(), path: f.path.value.trim(), base: f.base.value.trim(),
        // What the file takes from elsewhere goes back as it was.
        spec: kept ? d.spec || "" : f.spec.value.trim(), file: kept ? d.file || "" : "",
        document_host: f.docHost.value.trim(), refresh: f.refresh.value.trim(), max_body: f.maxBody.value.trim(), unchecked: lines(f.unchecked.value),
      };
      const button = ev.submitter;
      if (button) button.disabled = true;
      const shown = doc.name || doc.host.toLowerCase() + doc.path.replace(/\/$/, "");
      const ok = await doing(async () => {
        await write(adding ? "POST" : "PUT", "api/openapi/apis" + (adding ? "" : "/" + encodeURIComponent(name)), JSON.stringify({ api: doc, version: adding ? "" : version }));
        closeAPIForm();
      }, adding ? tr("{name} added: tempeh looks for its document and checks its requests against it.", { name: clean(shown) }) : tr("{name} saved.", { name: clean(shown) }));
      if (!ok && button) button.disabled = false;
    };
    const cancel = () => {
      closeAPIForm();
      refresh();
    };
    full($("apis-edit"), el("form", { class: "mcp-form", novalidate: true, onsubmit: save, "aria-labelledby": id("title") },
      el("h3", { id: id("title") }, !adding ? tr("Change {name}", { name: clean(name) }) : source ? tr("Add a copy of {name}", { name: clean(from) }) : tr("Add an API")),
      el("p", { class: "meta" }, !adding ? tr("Written where it stands in openapi.apis. Comments inside it go; the one above it stays.")
        : tr("tempeh fetches its OpenAPI document from the upstream and checks the requests under its path against it; the rules see what does not fit.")),
      dropped ? el("p", { class: "flag-note" }, tr("{name} takes its document from a URL or a file, which is set in tempeh.yaml: the copy looks on the upstream.", { name: clean(from) })) : null,
      el("div", { class: "mcp-form__grid" },
        field("host", tr("host"), f.host, tr("one tempeh serves, or *.example.com for its subdomains")),
        field("path", tr("path"), f.path, tr("its requests and what is below; empty: the document's base, or the whole host")),
        field("name", tr("name"), f.name, tr("in decisions and stats; empty: host and path")),
        field("spec", tr("document"), f.spec, kept ? tr("set in tempeh.yaml, and kept") : tr("auto: tempeh looks on the upstream; a path there; or none, to only learn")),
        field("unchecked", tr("unchecked paths"), f.unchecked, tr("paths the document is not about, such as its own docs pages; one a line")),
        field("base", tr("base path"), f.base, tr("what the document's paths are relative to; empty: from its first server")),
        field("doc-host", tr("document host"), f.docHost, tr("for a *.example.com host: the name its document is fetched under")),
        field("refresh", tr("fetched again every"), f.refresh, tr("empty: 10m")),
        field("max-body", tr("largest body checked"), f.maxBody, tr("a larger one is not checked; empty: 1M"))),
      el("datalist", { id: id("hosts") }, hosts.map((h) => el("option", { value: h }))),
      el("div", { class: "field-row" },
        el("button", { type: "submit", class: "btn" }, adding ? tr("add") : tr("save")),
        el("button", { type: "button", class: "link", onclick: cancel }, tr("cancel")))));
    $("apis-note").querySelector("[data-key='add']")?.remove();
    $("apis-edit").scrollIntoView({ block: "start", behavior: still() ? "auto" : "smooth" });
    (source ? f.name : f.host).focus({ preventScroll: true });
  }

  // ---- changes ---------------------------------------------------------------

  // What the signed-in user may change; the server decides, this only says
  // what to offer. A change carries the header the server asks for.
  // enabled: changes an operator may make; admin: those only an admin may.
  const allowed = { enabled: false, admin: false, user: "", role: "", auth: "", share: false, off: [] };
  // featureOn: features.<name> in tempeh.yaml is not false; off, the page
  // shows nothing of it and asks the server nothing of it.
  const featureOn = (name) => !(allowed.off || []).includes(name);

  async function write(method, path, body, type) {
    const headers = { "Tempeh-Action": "1", Accept: "application/json" };
    if (body != null) headers["Content-Type"] = type || "application/json";
    const r = await fetch(path, { method, headers, cache: "no-store", body });
    signedOut(r);
    let out = null;
    try { out = await r.json(); } catch { /* 204, or not JSON */ }
    if (!r.ok) throw Object.assign(new Error((out && out.error) || r.status + " " + r.statusText), { status: r.status, body: out });
    return out;
  }

  // Says how a change went, in a toast at the foot of the window: it goes
  // after a few seconds, a failure later, and a click on × closes it. While
  // the pointer is on one, it stays.
  function say(text, failed) {
    if (!text) return;
    const box = $("note");
    let timer = 0;
    const drop = () => {
      clearTimeout(timer);
      t.classList.add("toast--out");
      setTimeout(() => t.remove(), still() ? 0 : 140);
    };
    const wait = () => { clearTimeout(timer); timer = setTimeout(drop, failed || text.length > 100 ? 9000 : 5000); };
    const t = el("div", { class: "toast" + (failed ? " toast--failed" : ""), role: failed ? "alert" : null,
      onmouseenter: () => clearTimeout(timer), onmouseleave: wait },
    el("p", {}, text),
    el("button", { type: "button", class: "toast__close", "aria-label": tr("Close"), onclick: drop }, "×"));
    box.append(t);
    while (box.children.length > 3) box.firstElementChild.remove();
    wait();
  }

  // Runs a change, says how it went and shows its effect. It reports
  // whether the change went through.
  async function doing(run, done) {
    try {
      await run();
    } catch (err) {
      say(clean(err.message), true);
      return false;
    }
    say(typeof done === "function" ? done() : done);
    await refresh();
    return true;
  }

  // A button that asks once more before it does something hard to undo.
  // With a key, the question outlives a refresh that draws the row anew.
  const asking = { key: "", until: 0, timer: 0 };
  // sureButton asks once more before it acts: a first click says sure?, a
  // second within 4 s acts. Its state is the key's (asking), not the
  // button's: a refresh renders the lists again and morph() keeps the
  // button on the screen but gives it the new one's handler, so the state
  // must be found by key and the text changed on the button clicked.
  function sureButton(label, run, key) {
    const live = () => asking.key === key && asking.until > Date.now();
    const b = el("button", { type: "button", class: "link", "data-sure": key, "data-label": label }, live() ? tr("sure?") : label);
    b.onclick = (ev) => {
      const t = ev.currentTarget;
      if (live()) {
        asking.key = "";
        t.textContent = label;
        run();
        return;
      }
      settle(); // another one asking stops asking
      Object.assign(asking, { key, until: Date.now() + 4000 });
      t.textContent = tr("sure?");
      clearTimeout(asking.timer);
      asking.timer = setTimeout(settle, 4000);
    };
    return b;
  }
  // settle puts back the label of a button that asked and is no longer asked.
  function settle() {
    for (const b of document.querySelectorAll("[data-sure]")) {
      if (b.textContent === tr("sure?") && !(asking.key === b.dataset.sure && asking.until > Date.now())) b.textContent = b.dataset.label;
    }
    if (asking.until <= Date.now()) asking.key = "";
  }

  // What was just removed stays off the lists for a minute: another worker
  // may still list it until its next sync, and a second click would only
  // say it is gone.
  const gone = new Map();
  const isGone = (key) => (gone.get(key) || 0) > Date.now();
  const trimGone = (rep, list, key) => rep && rep[list] ? { ...rep, [list]: rep[list].filter((e) => !isGone(key(e))) } : rep;
  const removal = (key, path) => async () => {
    await write("DELETE", path);
    gone.set(key, Date.now() + 60000);
  };

  function banValue(kind, value, ttl, reason) {
    return doing(() => write("POST", "api/bans", JSON.stringify({ kind, value, ttl, reason: reason + (allowed.user ? ", " + allowed.user : "") })), tr("Banned {value}.", { value: clean(value) }));
  }

  function clientAction(ip, what, done) {
    return doing(() => write("POST", "api/clients/" + encodeURIComponent(ip) + "/" + what), done);
  }

  async function reloadRules() {
    await doing(async () => {
      const r = await write("POST", "api/reload");
      const bad = (r.errors || []).length + (r.sigma_failed || []).length;
      reloaded = bad ? tr("Reloaded {policies} policy rules and {sigma} Sigma rules, {n} failed; see the log.", { policies: fmt(r.policies), sigma: fmt(r.sigma), n: fmt(bad) })
        : tr("Reloaded {policies} policy rules and {sigma} Sigma rules.", { policies: fmt(r.policies), sigma: fmt(r.sigma) });
      if ((r.restart || []).length) reloaded += " " + tr("Changed, but only a restart takes it up: {what}.", { what: clean(r.restart.join(", ")) });
      if ((r.warnings || []).length) reloaded += " " + tr("Check: {warnings}", { warnings: clean(r.warnings.join("; ")) });
    }, () => reloaded);
  }
  let reloaded = "";

  async function syncSigma() {
    const b = $("do-sync");
    b.disabled = true;
    await doing(async () => {
      const r = await write("POST", "api/sigma/sync");
      reloaded = r.changed ? tr("Fetched Sigma rules: {new} new, in {mode}, {removed} removed.", { new: fmt((r.new || []).length), mode: r.new_mode || tr("their own mode"), removed: fmt((r.removed || []).length) }) : tr("The Sigma rules are current.");
      if ((r.refused || []).length) reloaded += " " + tr("{n} left out: their id is a local rule's ({ids}).", { n: fmt(r.refused.length), ids: clean(r.refused.slice(0, 5).join(", ")) + (r.refused.length > 5 ? ", …" : "") });
    }, () => reloaded);
    b.disabled = false;
  }

  function banKind(v) {
    if (/\/\d+$/.test(v)) return "cidr";
    if (/^[\d.]+$/.test(v) || v.includes(":")) return "ip";
    return "ja4";
  }

  const hostName = (h) => h === "*" ? tr("every host") : clean(h);

  // A bypass in effect is the loudest thing on the page.
  // The protection button's outline and its menu say what is in effect: a
  // challenge for everyone anywhere outranks a bypass.
  // What a bypass does, in a line: not enforcing, challenging everyone, or
  // the waiting room open.
  function bypassLine(b) {
    const v = { host: hostName(b.host), time: hm(b.until) };
    return b.mode === "attack" ? tr("Challenging everyone on {host} until {time}", v)
      : b.mode === "wait" && !featureOn("waiting_room") ? tr("Waiting room left open on {host} until {time}: it holds no one, the waiting room is off", v)
        : b.mode === "wait" ? tr("Waiting room open on {host} until {time}", v)
          : tr("Not enforcing on {host} until {time}", v);
  }
  // The events that hold a room open now (waiting_room.events); none while
  // the waiting room is off (features.waiting_room).
  const eventsOn = () => featureOn("waiting_room") ? ((state.rooms && state.rooms.events) || []).filter((e) => e.state === "prequeue" || e.state === "on") : [];
  function eventLine(e) {
    const v = { host: hostName(e.host), name: e.name, time: hm(Date.parse(e.state === "prequeue" ? e.start : e.end)) };
    return e.state === "prequeue" ? tr("Waiting room open on {host} for {name}: nobody new before {time}", v)
      : tr("Waiting room open on {host} for {name} until {time}", v);
  }
  function renderGuardState(list) {
    const attack = list.find((b) => b.mode === "attack"), wait = featureOn("waiting_room") && list.find((b) => b.mode === "wait"), bypass = list.find((b) => !b.mode);
    const events = eventsOn();
    const st = attack ? "attack" : bypass ? "bypass" : wait || events.length ? "wait" : "enforcing";
    const b = attack || bypass || wait, n = list.length + events.length;
    const text = !b && !events.length ? tr("Enforcing on every host.")
      : (b ? bypassLine(b) : eventLine(events[0])) + (n > 1 ? ", " + tr("and {n} more", { n: n - 1 }) : "") + ".";
    $("guard").dataset.state = st;
    const label = st === "attack" ? tr("Protection: challenging everyone") : st === "bypass" ? tr("Protection: not enforcing")
      : st === "wait" ? tr("Protection: enforcing, waiting room open") : tr("Protection: enforcing");
    $("guard-button").setAttribute("aria-label", label);
    $("guard-button").title = label;
    $("guard-state").textContent = text;
  }

  function renderBypass(list) {
    renderGuardState(list);
    const alarm = $("alarm"), events = eventsOn();
    alarm.hidden = !list.length && !events.length;
    morph(alarm, list.map((b) => {
      const attack = b.mode === "attack", wait = b.mode === "wait", name = b.host === "*" ? "all" : b.host;
      const holds = wait && featureOn("waiting_room"); // off: a room left open holds no one
      return el("div", { key: b.host, class: "alarm__row" + (attack || holds ? " alarm__row--attack" : "") },
        el("p", {}, bypassLine(b) +
          (b.by ? ", " + tr("set by {who}", { who: clean(b.by) }) : "") + (b.reason ? ": " + clean(b.reason) : "") + ".",
          holds ? roomLines(b.host) : null,
          // refused before they get here, whatever tempeh lets pass
          attack || wait || b.host !== "*" ? null : edgeLists(state.edge).map((l) => el("span", { class: "alarm__sub" },
            tr("The CDN goes on refusing whoever is on its list {list} ({n}).", { n: fmt(l.entries), list: clean(l.list || l.id) }) + " " + edgeRuleOff([l])))),
        allowed.enabled ? el("button", { type: "button", class: "btn", onclick: () => doing(() => write("DELETE", "api/bypass/" + encodeURIComponent(name)), tr("Back to normal on {host}.", { host: hostName(b.host) })) },
          attack ? tr("stop challenging") : wait ? tr("close the waiting room") : tr("enforce again"))
          : el("code", {}, "tempeh ctl " + (attack ? "attack" : wait ? "wait" : "bypass") + " off " + clean(name)));
    }).concat(events.map((e) => el("div", { key: "event:" + e.name, class: "alarm__row alarm__row--attack" },
      el("p", {}, eventLine(e) + ".", roomLines(e.host)),
      roomEditable() ? el("button", { type: "button", class: "btn", onclick: () => doing(() => write("DELETE", "api/rooms/events/" + encodeURIComponent(e.name)), tr("{name} is taken out.", { name: e.name })) },
        tr("take the event out"))
        : el("code", {}, "tempeh ctl room-events off " + clean(e.name))))));
  }

  // The rooms an open waiting room covers (a host, *.domain or all), as the
  // last refresh read them: who is inside, who waits, how fast it moves.
  function roomsFor(host) {
    const rooms = (state.rooms && state.rooms.rooms) || [];
    if (host === "*") return rooms;
    if (host.startsWith("*.")) return rooms.filter((r) => r.host.endsWith(host.slice(1)));
    return rooms.filter((r) => r.host === host);
  }
  const roomSays = (r) => tr("{inside} of {capacity} inside, {waiting} waiting", { inside: fmt(r.active), capacity: fmt(r.capacity), waiting: fmt(r.waiting) }) +
    (r.per_min >= 0.1 ? ", " + tr("about {n} let in a minute", { n: fmt(Math.round(r.per_min)) }) : "");
  function roomLines(host) {
    const rooms = roomsFor(host);
    if (!rooms.length) return el("span", { class: "alarm__sub" }, tr("Nobody came yet since it opened on this worker."));
    return rooms.slice(0, 5).map((r) => el("span", { class: "alarm__sub" }, (host === r.host ? "" : clean(r.host) + ": ") + roomSays(r) + "."))
      .concat(rooms.length > 5 ? [el("span", { class: "alarm__sub" }, tr("and {n} more hosts: see status", { n: rooms.length - 5 }))] : []);
  }

  // A Go duration as JSON has it (nanoseconds), in words.
  function dur(ns) {
    const ms = (ns || 0) / 1e6;
    if (ms < 1000) return tr("{n} ms", { n: fmt(Math.round(ms)) });
    if (ms < 60000) return tr("{n} s", { n: fmt(Math.round(ms / 100) / 10) });
    if (ms < 3600000) return tr("{n} min", { n: fmt(Math.round(ms / 6000) / 10) });
    return tr("{n} h", { n: fmt(Math.round(ms / 360000) / 10) });
  }

  // The waiting rooms and how each host's upstream copes (protect →
  // waiting rooms): what waiting_room.auto judges by, to pick its
  // thresholds from.
  function renderRooms(rep) {
    const box = $("rooms");
    const rooms = rep.rooms || [], load = rep.load || [], own = rep.hosts || [];
    $("rooms-meta").textContent = rooms.length ? tr("{n} open", { n: rooms.length }) : tr("none open");
    $("room-settings").hidden = !roomEditable();
    renderRoomEvents(rep);
    renderRoomPaths(rep);
    const queueText = (q) => q === "random" ? tr("those who wait get in by lot") : q === "reject" ? tr("no queue: those who come when it is full are told to come back") : tr("those who wait get in in turn");
    const perMinText = (n) => n ? tr("{n} a minute", { n: fmt(n) }) : tr("no bound a minute");
    const takes = el("p", { class: "meta" },
      tr("A room takes {n} visitors at once; one without a request for {idle} has left.", { n: fmt(rep.active), idle: clean(String(rep.idle || "").replace(/(\D)0s$/, "$1").replace(/h0m$/, "h")) }),
      " " + (rep.new_per_minute ? tr("It lets in {n} a minute at most, and {queue}.", { n: fmt(rep.new_per_minute), queue: queueText(rep.queue) })
        : tr("It lets in as many a minute as there are places, and {queue}.", { queue: queueText(rep.queue) })),
      rep.json ? " " + tr("Apps asking for JSON wait too, told where they stand.") : null,
      own.length ? " " + tr("Hosts with a number of their own:") : null,
      ...own.map((h, i) => el("span", { key: h.host, class: "room-own" }, i ? ", " : " ", el("code", {}, clean(h.host)),
        " " + [h.active ? fmt(h.active) : "", h.new_per_minute ? perMinText(Math.max(h.new_per_minute, 0)) : "", h.queue ? queueText(h.queue) : "", h.json === true ? tr("apps asking JSON wait") : h.json === false ? tr("apps asking JSON are turned away") : ""].filter(Boolean).join(", "),
        roomEditable() ? el("button", { type: "button", class: "btn btn--link", "aria-label": tr("Take {host}'s own number out", { host: h.host }),
          onclick: () => doing(() => write("DELETE", "api/rooms/settings/hosts/" + encodeURIComponent(h.host)), tr("{host} takes every host's numbers again.", { host: h.host })) }, "×") : null)));
    const a = rep.auto || {};
    const thresholds = [a.in_flight ? tr("{n} at once", { n: fmt(a.in_flight) }) : "", a.latency ? tr("a median of {d}", { d: dur(a.latency) }) : "",
      a.errors ? tr("{n}% failed", { n: a.errors }) : ""].filter(Boolean);
    full(box, takes,
      el("p", { class: "meta" }, rep.auto_on
        ? tr("waiting_room.auto opens a host's room when its upstream reaches {what}, and keeps it open {for} after.", { what: thresholds.join(", " + tr("or") + " "), for: dur(a.for) })
        : tr("waiting_room.auto is off: a room opens by hand only (tempeh ctl wait, the protection menu).")),
      rooms.length ? grid("rooms", rooms, [
        { key: "host", label: tr("host"), sort: (r) => r.host + "/" + (r.room || "") },
        { key: "inside", label: tr("inside"), cls: "num", sort: (r) => r.active },
        { key: "waiting", label: tr("waiting"), cls: "num", sort: (r) => r.waiting },
        { key: "rate", label: tr("let in a minute"), cls: "num opt", sort: (r) => r.per_min },
      ], (r) => el("tr", { key: r.host + "/" + (r.room || "") },
        el("td", { class: "nowrap" }, hostCell(r.host), r.room ? el("span", { class: "room-name" }, " · ", el("code", {}, clean(r.room))) : null,
          r.event ? el("span", { class: "fact__sub" }, r.prequeue
          ? tr("{name}: nobody new before {time}", { name: r.event.name, time: hm(Date.parse(r.event.start)) })
          : tr("{name}, until {time}", { name: r.event.name, time: hm(Date.parse(r.event.end)) })) : null),
        el("td", { class: "num" }, fmt(r.active) + " / " + fmt(r.capacity)),
        el("td", { class: "num" }, fmt(r.waiting), r.queue === "random" ? el("span", { class: "fact__sub" }, tr("by lot")) : r.queue === "reject" ? el("span", { class: "fact__sub" }, tr("no queue")) : null),
        el("td", { class: "num opt" }, r.new_per_min ? fmt(r.new_last_min) + " / " + fmt(r.new_per_min) : r.per_min >= 0.1 ? fmt(Math.round(r.per_min)) : "")), { cls: "compact", label: tr("Room pages") }) : null,
      load.length ? el("h3", { class: "storage-head" }, tr("The upstream, the last {window}, on this worker", { window: rep.measured })) : null,
      load.length ? grid("room-load", load, [
        { key: "host", label: tr("host"), sort: (l) => l.host },
        { key: "flight", label: tr("at it now"), cls: "num", sort: (l) => l.in_flight },
        { key: "median", label: tr("median to the first byte"), cls: "num", sort: (l) => l.median_ms },
        { key: "failed", label: tr("failed"), cls: "num", sort: (l) => l.failed_pct },
        { key: "answers", label: tr("answers"), cls: "num opt", sort: (l) => l.answers },
      ], (l) => el("tr", { key: l.host },
        el("td", { class: "nowrap" }, hostCell(l.host), l.over ? el("span", { class: "fact__sub" }, mark("warn", tr("overloaded: {why}", { why: clean(l.over) }))) : null),
        el("td", { class: "num" }, fmt(l.in_flight)),
        el("td", { class: "num" }, l.median_ms ? "≤ " + fmt(l.median_ms) + " ms" : ""),
        el("td", { class: "num" }, l.answers ? fmt(l.failed_pct) + "%" : ""),
        el("td", { class: "num opt" }, fmt(l.answers))), { cls: "compact", label: tr("Load pages") }) : null);
  }

  function renderGuard() {
    const pick = $("guard-host");
    const was = pick.value;
    morph(pick, [el("option", { key: ":all", value: "all" }, tr("every host")),
      ...(state.knownHosts || []).map((h) => el("option", { key: h, value: h }, clean(h)))]);
    if (state.host && !pick.dataset.touched) pick.value = state.host;
    if (pick.value !== was) syncGuardRoom(); // the number shown is the host's picked
  }

  let guardMode = "";

  function pickGuard(mode) {
    guardMode = mode;
    for (const b of document.querySelectorAll("[data-guard]")) b.setAttribute("aria-pressed", String(b.dataset.guard === mode));
    syncGuardRoom();
  }

  // How many visitors a host's room takes (api/rooms): its own entry of
  // waiting_room.hosts, the closest first, else waiting_room.active.
  function roomFor(host) {
    const rep = state.rooms;
    if (!rep) return null;
    const every = { active: rep.active, perMin: rep.new_per_minute || 0, queue: rep.queue || "fifo" };
    if (host === "all") return every;
    const own = (rep.hosts || []).filter((h) => h.host === host || h.host.startsWith("*.") && host.endsWith(h.host.slice(1)))
      .sort((a, b) => (a.host.startsWith("*.") - b.host.startsWith("*.")) || b.host.length - a.host.length);
    return own.length ? { active: own[0].active || every.active, perMin: own[0].new_per_minute < 0 ? 0 : own[0].new_per_minute || every.perMin,
      queue: own[0].queue || every.queue } : every;
  }

  const roomEditable = () => allowed.admin && writesConfig();

  // With the waiting room picked: how many the host takes, and lets in a
  // minute, which an admin changes before it opens.
  function syncGuardRoom() {
    const box = $("guard-room"), input = $("guard-active"), per = $("guard-per-min");
    box.hidden = guardMode !== "wait";
    if (box.hidden) return;
    const host = $("guard-host").value, o = roomFor(host);
    input.value = o ? String(o.active) : "";
    per.value = o && o.perMin ? String(o.perMin) : "";
    input.dataset.was = input.value;
    per.dataset.was = per.value;
    const queue = $("guard-queue");
    queue.value = o ? o.queue : "fifo";
    queue.dataset.was = queue.value;
    input.disabled = per.disabled = queue.disabled = !roomEditable();
    $("guard-room-note").textContent = roomEditable()
      ? (host === "all" ? tr("For every host without a number of its own; written into tempeh.yaml when it opens.") : tr("For {host}; written into tempeh.yaml when it opens.", { host }))
      : allowed.admin
        ? tr("Set in tempeh.yaml, under waiting_room: tempeh.yaml is not written here ({why}).", { why: clean((allowed.config && allowed.config.why) || "") })
        : tr("Set in tempeh.yaml, under waiting_room; an admin changes it here.");
  }

  // The login endpoints over the window shown, from the stats; the accounts
  // column is the login tracker's own window (login.window), which the
  // rules judge by.
  function renderLogins(list, rep) {
    $("logins-block").hidden = !list.length;
    if (!list.length) return;
    const top = (rep && rep.top) || {};
    const counts = (dim) => new Map((top[dim] || []).map((kv) => [kv.key, kv.count]));
    const tries = counts("logins"), failed = counts("login_failures");
    const live = list[0].window.replace("m0s", "m").replace("h0m", "h");
    $("logins-meta").textContent = rep ? (state.window === "all" ? tr("all days") : tr("last {window}", { window: state.window })) : tr("last {window}", { window: live });
    const accounts = (top.login_accounts || []).slice(0, 3);
    const n = (l) => rep ? tries.get(l.endpoint) || 0 : l.attempts, f = (l) => rep ? failed.get(l.endpoint) || 0 : l.failures;
    // Each figure a filter: the endpoint's attempts, its failed ones, an
    // account's (the decisions page, every action).
    const only = (q, label, title) => el("button", { type: "button", class: "link", title, onclick: () => filterQuery(q) }, label);
    const at = (l) => "login:" + quoteQ(l.endpoint);
    full($("logins"), grid("logins", list, [
      { key: "endpoint", label: tr("endpoint"), sort: (l) => l.endpoint },
      { key: "tries", label: tr("tries"), cls: "num", sort: n },
      { key: "failed", label: tr("failed"), cls: "num", sort: f },
      { key: "share", label: tr("share"), cls: "num opt", sort: (l) => n(l) ? f(l) / n(l) : 0 },
      { key: "accounts", label: tr("accounts {window}", { window: live }), cls: "num opt", sort: (l) => l.accounts,
        title: tr("Different accounts in the last {window} (login.window, what the rules judge by), counted up to 256", { window: live }) },
    ], (l) => [el("tr", { key: l.endpoint, class: "has-sub" },
      el("td", {}, only(at(l), el("span", { class: "clip" }, clean(l.endpoint)), tr("Show the logins at {endpoint}", { endpoint: l.endpoint }))),
      el("td", { class: "num" }, n(l) ? only(at(l), fmt(n(l)), tr("Show these logins")) : "0"),
      el("td", { class: "num" }, f(l) ? only(at(l) + " AND login_failed:true", fmt(f(l)), tr("Show the failed ones")) : "0"),
      el("td", { class: "num opt" }, pct(f(l), n(l))), el("td", { class: "num opt" }, fmt(l.accounts))),
      // How it is set up, across the row: what the counts rest on.
      // Said as its setup, so a quiet endpoint's line is not taken for logins.
      el("tr", { key: l.endpoint + ":how", class: "sub-row" }, el("td", { colspan: 5, class: "meta" },
        n(l) ? "" : (rep && state.window === "all" ? tr("No logins here in all the days kept.")
          : tr("No logins here in the last {window}.", { window: rep ? state.window : live })) + " ",
        tr("Set up as: {setup}", { setup: loginSetup(l) })))],
    { size: 10, label: tr("Login pages") }),
      accounts.length ? el("p", { class: "meta acts" }, tr("Most failed accounts:"),
        accounts.map((kv) => only("login_account:" + quoteQ(kv.key) + " AND login_failed:true", clean(kv.key) + " (" + fmt(kv.count) + ")",
          tr("Show this account's failed logins")))) : null,
      el("p", { class: "meta acts" }, tr("From a place new to the account:"),
        only("_exists_:login_unusual", tr("all unusual logins"), tr("Logins from a country, a data centre or Tor their account never logged in from, once it had a few good logins")),
        only("_exists_:login_unusual AND NOT login_failed:true AND status:[200 TO 399]", tr("the ones that got in"), tr("Unusual logins the upstream let in"))));
  }

  // An endpoint's setup in a sentence: its method and identity provider,
  // the field that names the account, what tells a failed login, and the
  // places at the upstream.
  function loginSetup(l) {
    const parts = [l.idp ? tr("{method} to {idp}", { method: clean(l.method || "POST"), idp: clean(l.idp) }) : clean(l.method || "POST")];
    parts.push(l.account ? tr("the account in {field}", { field: clean(l.account) }) : tr("no account field: it counts tries and failures only"));
    if (l.failure) parts.push(tr("failed: {how}", { how: clean(l.failure) }));
    if (l.concurrency) parts.push(tr("{n} of {total} at the upstream now", { n: fmt(l.busy || 0), total: fmt(l.concurrency) }));
    return parts.join("; ") + ".";
  }

  function startBypass(choice) {
    let ttl = choice;
    if (choice === "tomorrow") {
      const end = new Date();
      end.setHours(24, 0, 0, 0);
      ttl = Math.max(Math.round((end - Date.now()) / 60000), 1) + "m0s";
    }
    const host = $("guard-host").value, input = $("guard-active"), per = $("guard-per-min");
    const queueBox = $("guard-queue");
    const queue = guardMode === "wait" && roomEditable() && queueBox.value !== queueBox.dataset.was ? queueBox.value : "";
    const edit = guardMode === "wait" && roomEditable();
    const active = edit && input.value !== input.dataset.was ? Number(input.value) : 0;
    if (active && !(Number.isInteger(active) && active >= 1 && active <= 10000000)) {
      say(tr("Visitors at once: a whole number from 1 to 10000000."), true);
      return;
    }
    // Emptied: no bound.
    let perMin = edit && per.value !== per.dataset.was ? Number(per.value || 0) : null;
    if (perMin != null && !(Number.isInteger(perMin) && perMin >= 0 && perMin <= 10000000)) {
      say(tr("Let in a minute: a whole number from 1 to 10000000, or empty for no bound."), true);
      return;
    }
    if (perMin === 0 && host !== "all") perMin = -1; // the host's own "no bound", not every host's pace
    $("guard").open = false;
    return doing(async () => {
      if (active || perMin != null || queue) {
        const body = { host };
        if (active) body.active = active;
        if (perMin != null) body.new_per_minute = perMin;
        if (queue) body.queue = queue;
        await write("PUT", "api/rooms/settings", JSON.stringify(body));
      }
      await write("POST", "api/bypass", JSON.stringify({ host, mode: guardMode, ttl }));
    }, "");
  }

  function renderBlocklist(rep) {
    const rows = (rep && rep.entries || []).filter((e) => e.source === "reputation");
    if (!rows.length) {
      full($("blocklist"));
      return;
    }
    full($("blocklist"),
      el("h3", { class: "trace-head" }, tr("Dropped in the kernel, for their reputation")),
      grid("blocklist", rows, [
        { key: "prefix", label: tr("prefix"), sort: (e) => e.prefix },
        { key: "reason", label: tr("reason"), cls: "opt", sort: (e) => e.reason || "" },
        { key: "expires", label: tr("expires"), sort: (e) => e.expires ? Date.parse(e.expires) : Infinity },
        actionsCol(),
      ], (e) => el("tr", { key: e.prefix },
        el("td", {}, clean(e.prefix)),
        el("td", { class: "opt" }, clean(e.reason || "")),
        el("td", { class: "nowrap" }, e.expires ? relative(e.expires) : tr("never")),
        el("td", {}, sureButton(tr("unblock"), () => doing(removal("block:" + e.prefix, "api/blocklist?prefix=" + encodeURIComponent(e.prefix)), tr("Unblocked {prefix}.", { prefix: clean(e.prefix) })), "block:" + e.prefix))),
      { label: tr("Kernel block pages") }));
  }

  // ---- the account -----------------------------------------------------------

  // Up to two letters of a name for its avatar: "anna.berg@example.com" AB;
  // letters and digits only, never a control or bidi character.
  function initials(name) {
    const parts = String(name).split("@")[0].split(/[\s._-]+/).map((p) => (p.match(/[\p{L}\p{N}]/u) || [""])[0]).filter(Boolean);
    return parts.slice(0, 2).join("").toUpperCase();
  }

  // The account at the sidebar's foot: who is signed in and how, their role
  // and which of their names gave it (dashboard.roles), and signing out
  // with OIDC.
  function renderMe() {
    const user = allowed.user || "", role = allowed.role || "";
    // A name the login proxy did not give is dashboard.default_user, a label
    // for nobody in particular ("dashboard"): a plain word is capitalised, an
    // address or a name with more in it stays as written.
    const unnamed = !!allowed.unnamed && !!user;
    const shown = unnamed && /^[a-z]+$/.test(user) ? user.charAt(0).toUpperCase() + user.slice(1) : user;
    const letters = initials(shown);
    if (letters) $("me-initials").textContent = letters;
    $("me-name").textContent = shown ? clean(shown) : tr("Account");
    if (shown) $("me-name").setAttribute("translate", "no");
    $("me-role").textContent = role && role !== "none" ? tr(role) : "";
    // folded, the avatar alone: its tooltip names who and the role
    $("me").querySelector("summary").title = (shown ? clean(shown) + (role && role !== "none" ? " (" + tr(role) + ")" : "") + ": " : "") + tr("Your account and language");
    $("me-fullname").textContent = shown ? clean(shown) : tr("No name given");
    $("me-how").textContent = allowed.auth === "oidc" ? tr("Signed in with single sign-on")
      : unnamed ? tr("The login proxy gives no name: changes are recorded under dashboard.default_user")
      : user ? tr("Named by the login proxy") : tr("The login proxy gives no name");
    const granted = String(allowed.granted || "").replace(/^any:/, ""); // a session from before names had kinds
    // replaceChildren takes nodes and strings, never an array: spread
    const how = granted === "default" ? [tr("for everyone who signs in: dashboard.roles lists no one for it")]
      : granted ? [tr("through"), " ", el("code", { translate: "no" }, clean(granted))] : [];
    $("me-grant").replaceChildren(el("span", { class: "badge" }, tr(role || "none")), ...(how.length ? [" ", ...how] : []));
    const out = $("me-out");
    out.hidden = allowed.auth !== "oidc";
    out.onclick = () => write("POST", "auth/logout").then(() => location.assign("auth/signed-out"), (e) => say(e.message, true));
  }

  // ---- subscribed rules (rule_sources) ------------------------------------------

  // A rule id that ends so is the new version of an enforced rule, which
  // runs in shadow beside it until someone takes it (internal/rulesource).
  const NEXT = "@next";
  let joined = new Set(); // the names of the sources there are
  // The hubs among them, and the rules of this tempeh's own that can go to
  // one, or to the community.
  const sending = { hubs: [], ids: new Set(), rule: "", hash: "", asked: 0 };
  function noteHubs(rep) {
    sending.hubs = (rep.sources || []).filter((s) => s.hub && s.release).map((s) => s.name);
    sending.ids = new Set(rep.sendable || []);
  }

  // A rule as written, wrapped: nothing of it hides past the right edge.
  const rulePre = (yaml) => el("pre", { class: "route-yaml route-yaml--wrap", translate: "no" }, yaml.trimEnd().split("\n").map((l) => clean(l) + "\n"));

  // What would go to the hub, as the server reads it now. Sent is only the
  // text that was on the screen: its hash goes along. The community is the
  // choice without a value: no hub is named so.
  function sendRule(r) {
    sending.rule = r.id;
    $("send-hub").replaceChildren(...sending.hubs.map((h) => el("option", { value: h }, clean(h))), el("option", { value: "" }, tr("everyone, through GitHub")));
    $("send-hub-field").hidden = !sending.hubs.length;
    $("send-note").value = "";
    $("send-what").replaceChildren();
    showSending(); // which fields there are, before the first one takes the focus
    $("send-dialog").showModal();
  }

  async function showSending() {
    const hub = $("send-hub").value, id = sending.rule, asked = ++sending.asked;
    sending.hash = "";
    $("send-go").disabled = true;
    $("send-go").hidden = $("send-note-field").hidden = !hub;
    $("send-open").hidden = true;
    $("send-error").textContent = "";
    if (!hub) return showContribution(id, asked);
    let p;
    try {
      p = await api("api/rule-sources/" + encodeURIComponent(hub) + "/send/" + encodeURIComponent(id));
    } catch (err) {
      if (asked === sending.asked) $("send-error").textContent = clean(err.message);
      return;
    }
    if (asked !== sending.asked) return; // another hub, or rule, since
    const code = (s) => el("code", { translate: "no" }, clean(s));
    const list = (names) => names.flatMap((n, i) => i ? [", ", code(n)] : [code(n)]);
    $("send-what").replaceChildren(...[
      el("p", {}, trn("This goes to {url}, with your note and the token of this tempeh. Nothing else does. It runs nowhere else until someone takes it there.", { url: el("span", { class: "url-breaks", translate: "no" }, clean(p.url)) })),
      rulePre(p.yaml),
      p.own.length ? el("p", { class: "explain__flag" }, tr("It is not sent: it names what is this tempeh's own."), " ", list(p.own)) : null,
      p.named.length ? el("p", { class: "meta" }, tr("It names:"), " ", list(p.named)) : null,
      p.why ? el("p", { class: "explain__flag" }, clean(p.why)) : null,
    ].filter(Boolean));
    if (p.own.length || p.why) return;
    sending.hash = p.hash;
    $("send-go").disabled = false;
  }

  // The rule as a file for the community. This page sends nothing: the link
  // takes the file along to GitHub, where it becomes a pull request.
  async function showContribution(id, asked) {
    let p;
    try {
      p = await api("api/rules/" + encodeURIComponent(id) + "/contribution");
    } catch (err) {
      if (asked === sending.asked) $("send-error").textContent = clean(err.message);
      return;
    }
    if (asked !== sending.asked) return;
    const code = (s) => el("code", { translate: "no" }, clean(s));
    const list = (names) => names.flatMap((n, i) => i ? [", ", code(n)] : [code(n)]);
    const good = !p.own.length && !p.why;
    $("send-what").replaceChildren(...[
      el("p", {}, tr("The community's rules come by pull request: someone reads each before it is published. GitHub opens with this file, and you propose it there with your account. tempeh sends nothing. Everyone can read it, and that you wrote it.")),
      el("p", { class: "meta" }, code(p.file), " ", copyButton(p.yaml)),
      rulePre(p.yaml),
      p.own.length ? el("p", { class: "explain__flag" }, tr("It is not for everyone: it names what is this tempeh's own."), " ", list(p.own)) : null,
      p.named.length ? el("p", { class: "meta" }, tr("It names:"), " ", list(p.named)) : null,
      p.why ? el("p", { class: "explain__flag" }, tr("It would not be taken:"), " ", clean(p.why)) : null,
      good && !p.filled ? el("p", { class: "explain__flag" }, tr("It is too long to take along: copy it, and paste it at GitHub.")) : null,
    ].filter(Boolean));
    if (!good || !/^https:\/\/github\.com\//.test(p.url)) return;
    const a = outLink(p.url, tr("open GitHub"));
    a.className = "btn link--out";
    a.replaceChildren(el("span", {}, [...a.childNodes])); // a button's own parts lose the space between them
    $("send-open").replaceChildren(a);
    $("send-open").hidden = false;
  }

  $("send-hub").addEventListener("change", showSending);
  $("send-form").addEventListener("submit", async (ev) => {
    ev.preventDefault();
    if (!sending.hash) return;
    const hub = $("send-hub").value, rule = sending.rule;
    $("send-go").disabled = true;
    $("send-error").textContent = "";
    try {
      await write("POST", "api/rule-sources/" + encodeURIComponent(hub) + "/send/" + encodeURIComponent(rule), JSON.stringify({ hash: sending.hash, note: $("send-note").value.trim() }));
    } catch (err) {
      $("send-error").textContent = clean(err.message); // a toast would be behind the dialog
      $("send-go").disabled = false;
      return;
    }
    $("send-dialog").close();
    say(tr("Sent {rule} to {source}.", { rule: clean(rule), source: clean(hub) }));
    refresh();
  });

  function renderRuleSources(rep) {
    const may = allowed.admin && rep.writes;
    const list = (rep.sources || []).filter((s) => !isGone("source:" + s.name));
    joined = new Set(list.map((s) => s.name));
    const offered = (rep.presets || []).concat((rep.sources || []).filter((s) => s.preset && isGone("source:" + s.name)));
    $("source-box").hidden = !may;
    $("sources-note").hidden = !allowed.admin || rep.writes;
    $("sources-note").textContent = rep.writes ? "" : tr("tempeh.yaml is not written here ({why}): change rule_sources.sources there and reload.", { why: clean(rep.why || "") });
    $("sources-meta").textContent = !list.length ? "" : rep.every ? tr("looked at every {time}", { time: shortDuration(rep.every) }) : tr("looked at only when asked");
    const at = (s) => "api/rule-sources/" + encodeURIComponent(s.name);
    const community = (s) => (s.preset || (s.title ? s.name : "")) === "community";
    const title = (s) => community(s) ? tr("rules from the community") : s.preset || s.title ? tr("tempeh's own rules") : clean(s.name);
    const set = (s, change, done) => doing(() => write("PUT", at(s), JSON.stringify({ packs: s.packs || [], trust: s.trust, ...change })), done);
    const state = (s) => s.error ? mark(s.release ? "warn" : "bad", s.release ? tr("stale") : tr("failed")) : s.release ? mark("ok", tr("on")) : mark("off", tr("not fetched yet"));

    // A pack ticked or cleared goes at once. All of them: those to come too.
    const packs = (s) => el("fieldset", { class: "source-packs" }, el("legend", { class: "field__label" }, tr("packs")),
      s.offers.map((p) => el("label", { class: "check" },
        el("input", { type: "checkbox", checked: p.taken, disabled: !may, onchange: (ev) => {
          const names = s.offers.filter((o) => o.name === p.name ? ev.target.checked : o.taken).map((o) => o.name);
          if (!names.length) {
            ev.target.checked = true;
            say(tr("Keep at least one pack, or end the subscription."), true);
            return;
          }
          set(s, { packs: names.length === s.offers.length ? [] : names }, ev.target.checked ? tr("Took the pack {pack}.", { pack: clean(p.name) }) : tr("Left out the pack {pack}.", { pack: clean(p.name) }));
        } }), el("span", {}, el("span", { translate: "no" }, clean(p.name)), " ", el("span", { class: "meta" }, fmt(p.rules)),
          // What the publisher says it is for; tempeh's own are in its docs.
          p.about && (!s.preset || community(s)) ? el("span", { class: "meta pack-about", translate: "no" }, clean(p.about)) : null))));
    const trust = (s) => community(s) ? null : el("label", { class: "field source-trust" }, el("span", { class: "field__label" }, tr("its rules")),
      el("select", { class: "select", disabled: !may, onchange: (ev) => set(s, { trust: ev.target.value }, tr("Saved.")) },
        el("option", { value: "review", selected: s.trust !== "full" }, tr("start in shadow, changes wait for you")),
        el("option", { value: "full", selected: s.trust === "full" }, tr("run as published, at once"))));
    const more = (s) => community(s) && !s.offers.length ? null : el("details", { class: "route-more" }, el("summary", {}, community(s) ? tr("packs") : tr("packs and trust")),
      el("div", { class: "source-set" }, s.offers.length ? packs(s) : null, trust(s)));
    const refused = (s) => (s.refused || []).length ? el("details", { class: "route-more" },
      el("summary", {}, s.refused.length === 1 ? tr("{n} rule not taken", { n: fmt(1) }) : tr("{n} rules not taken", { n: fmt(s.refused.length) })),
      el("ul", { class: "source-list" }, s.refused.map((r) => el("li", {}, el("code", { translate: "no" }, clean(r.id || r.pack)), " ", clean(r.why))))) : null;
    const own = (s) => (s.own || []).length ? el("details", { class: "route-more" },
      el("summary", {}, s.own.length === 1 ? tr("{n} rule of your own files runs instead", { n: fmt(1) }) : tr("{n} rules of your own files run instead", { n: fmt(s.own.length) })),
      el("ul", { class: "source-list" }, s.own.map((id) => el("li", {}, el("code", { translate: "no" }, clean(id)))))) : null;

    // Rules sent to a hub, and what became of them there.
    const fate = { waiting: () => mark("off", tr("waits there")), taken: () => mark("ok", tr("taken")), rejected: () => mark("warn", tr("rejected")), gone: () => mark("off", tr("not there")) };
    const sent = (s) => (s.sent || []).length ? el("details", { class: "route-more" },
      el("summary", {}, s.sent.length === 1 ? tr("{n} rule sent there", { n: fmt(1) }) : tr("{n} rules sent there", { n: fmt(s.sent.length) })),
      el("ul", { class: "source-list" }, s.sent.map((r) => el("li", {}, el("code", { translate: "no" }, clean(r.rule)), " ", fate[r.state] ? fate[r.state]() : clean(r.state),
        r.note ? [": ", clean(r.note)] : null,
        r.runs ? [" ", tr("Yours still runs here, and the hub's does not count beside it. Delete yours to follow the hub's.")] : null)))) : null;

    const cols = 6;
    const rows = list.flatMap((s) => [
      el("tr", { key: s.name, class: "has-sub" },
        el("td", {}, title(s), el("span", { class: "fact__sub" }, el("span", { class: "url-breaks", translate: "no" }, clean(s.url)))),
        el("td", { class: "nowrap" }, state(s)),
        el("td", { class: "num opt" }, s.release ? fmt(s.rules) : ""),
        el("td", { class: "opt nowrap meta" }, s.release ? [s.release < 1e9 ? tr("no. {n}", { n: fmt(s.release) }) : null, s.created ? [s.release < 1e9 ? ", " : null, el("time", { datetime: s.created, title: stamp(s.created) }, relative(s.created))] : null] : ""),
        el("td", { class: "opt nowrap meta" }, s.checked ? el("time", { datetime: s.checked, title: stamp(s.checked) }, relative(s.checked)) : ""),
        el("td", { class: "nowrap wrap-narrow" }, allowed.admin ? el("span", { class: "acts" },
          el("button", { type: "button", class: "link", onclick: () => doing(() => write("POST", at(s) + "/sync"), tr("Looked at {source}.", { source: title(s) })) }, tr("look now")),
          may ? sureButton(s.preset ? tr("turn off") : tr("remove"), () => doing(removal("source:" + s.name, at(s)), tr("The rules of {source} are out.", { source: title(s) })), "source:" + s.name) : null) : null)),
      el("tr", { key: s.name + ":more", class: "sub-row" }, el("td", { colspan: cols, class: "meta" },
        s.error ? el("p", { class: "source-error" }, clean(s.error)) : null, more(s), refused(s), own(s), sent(s)))])
      .concat(offered.map((p) => el("tr", { key: p.name },
        el("td", {}, title({ preset: p.name }), el("span", { class: "fact__sub" }, el("span", { class: "url-breaks", translate: "no" }, clean(p.url)))),
        el("td", { class: "nowrap" }, mark("off", tr("off"))),
        el("td", { class: "opt" }), el("td", { class: "opt" }), el("td", { class: "opt" }),
        el("td", { class: "nowrap wrap-narrow" }, may ? el("button", { type: "button", class: "btn", onclick: () => {
          gone.delete("source:" + p.name);
          doing(() => write("POST", "api/rule-sources", JSON.stringify({ preset: p.name })), tr("Subscribed to {source}.", { source: title({ preset: p.name }) }));
        } }, tr("turn on")) : null))));
    full($("sources"), el("div", { class: "table-wrap" }, el("table", { class: "compact" },
      el("thead", {}, el("tr", {}, el("th", { scope: "col" }, tr("source")), el("th", { scope: "col" }, tr("state")), el("th", { scope: "col", class: "num opt" }, tr("rules")),
        el("th", { scope: "col", class: "opt" }, tr("release")), el("th", { scope: "col", class: "opt" }, tr("looked at")),
        el("th", { scope: "col" }, el("span", { class: "visually-hidden" }, tr("Actions"))))),
      el("tbody", {}, rows))));

    // What waits: the change line by line, how its new version did in
    // shadow so far, and the two answers.
    const waiting = list.flatMap((s) => (s.changes || []).map((c) => ({ s, c })));
    if (!waiting.length) {
      $("source-changes").replaceChildren();
      return;
    }
    const decide = (s, c, take) => doing(() => write("POST", at(s) + "/changes/" + encodeURIComponent(c.id), JSON.stringify({ hash: c.hash, take })),
      take ? (c.kind === "removed" ? tr("{rule} is out.", { rule: clean(c.id) }) : tr("The new {rule} is in force.", { rule: clean(c.id) })) : tr("{rule} stays as it is.", { rule: clean(c.id) }));
    const tried = (c) => ruling.all.find((r) => r.id === c.id + NEXT);
    full($("source-changes"), el("h3", { class: "source-head" }, waiting.length === 1 ? tr("{n} change waits for you", { n: fmt(1) }) : tr("{n} changes wait for you", { n: fmt(waiting.length) })),
      el("ul", { class: "source-changes" }, waiting.map(({ s, c }) => {
        const t = tried(c), v = t && t.if_enforced;
        return el("li", { key: s.name + ":" + c.id },
          el("p", {}, clean(c.title || c.id), " ", el("code", { class: "meta", translate: "no" }, clean(c.id))),
          el("p", { class: "meta" }, c.kind === "removed" ? tr("{source} does not publish it any more; it still runs here.", { source: title(s) }) : tr("{source} changed it; the version you enforce still runs.", { source: title(s) }),
            v ? [" ", tr("The new one, enforced this week:"), " ", verdictMark(v.verdict), " ",
              t.hits ? el("button", { type: "button", class: "link", onclick: () => filterQuery("rule:" + quoteQ(t.id)) }, tr("show its decisions")) : null] : null),
          el("details", { class: "route-more" }, el("summary", {}, c.kind === "removed" ? tr("the rule") : tr("what changes")), diffPre((c.kind === "removed" ? c.old : c.diff).trimEnd())),
          allowed.admin ? el("p", { class: "acts" },
            el("button", { type: "button", class: "btn", onclick: () => decide(s, c, true) }, c.kind === "removed" ? tr("take it out") : tr("take the new version")),
            el("button", { type: "button", class: "link", onclick: () => decide(s, c, false) }, tr("keep mine"))) : null);
      })));
  }

  $("source-form").addEventListener("submit", (ev) => {
    ev.preventDefault();
    const name = $("source-name").value.trim(), url = $("source-url").value.trim(), key = $("source-key").value.trim();
    if (!name || !url || !key) {
      say(!name ? tr("Name the source: lowercase letters, digits and -. Its rules' ids start with it.") : !url ? tr("Give the address of the published file: https:// only.") : tr("Give the publisher's public key: it starts with ed25519:."), true);
      $(!name ? "source-name" : !url ? "source-url" : "source-key").focus();
      return;
    }
    gone.delete("source:" + name);
    doing(() => write("POST", "api/rule-sources", JSON.stringify({ name, url, key })), tr("Subscribed to {source}.", { source: clean(name) })).then((ok) => {
      if (!ok) return;
      ev.target.reset();
      $("source-box").open = false;
    });
  });

  // A connection code brings the address, the key and a token. For a source
  // that is here already it is a new token.
  $("join-form").addEventListener("submit", (ev) => {
    ev.preventDefault();
    const join = $("join-code").value.replace(/\s+/g, "");
    let name = "";
    try {
      name = JSON.parse(atob(join.replace(/^tempeh-join-1\./, "").replace(/-/g, "+").replace(/_/g, "/"))).n || "";
    } catch { /* said below */ }
    if (!name) {
      say(tr("Paste the whole connection code: it starts with tempeh-join-1."), true);
      $("join-code").focus();
      return;
    }
    gone.delete("source:" + name);
    const here = joined.has(name);
    const trust = $("join-full").checked ? "full" : "review";
    doing(() => here ? write("PUT", "api/rule-sources/" + encodeURIComponent(name), JSON.stringify({ join })) : write("POST", "api/rule-sources", JSON.stringify({ join, trust })),
      here ? tr("{source} has the new connection code.", { source: clean(name) }) : tr("Subscribed to {source}.", { source: clean(name) })).then((ok) => {
      if (!ok) return;
      ev.target.reset();
      $("source-box").open = false;
    });
  });

  // ---- rules shared with others (rule_hub) -----------------------------------

  let hubNow = {};

  function renderRuleHub(rep) {
    hubNow = rep;
    const may = allowed.admin && rep.writes;
    $("hub-block").hidden = !rep.on && !allowed.admin;
    $("hub-note").hidden = !allowed.admin || rep.writes;
    $("hub-note").textContent = rep.writes ? "" : tr("tempeh.yaml is not written here ({why}): change rule_hub there and reload.", { why: clean(rep.why || "") });
    $("hub-form").hidden = !may;
    $("hub-node-form").hidden = !allowed.admin || !rep.on;
    if (!rep.on) $("hub-code").hidden = true;
    $("hub-save").textContent = rep.on ? tr("save") : tr("turn on");
    if (document.activeElement !== $("hub-host") && $("hub-host").value === ($("hub-host").dataset.was || "")) $("hub-host").value = rep.host || "";
    $("hub-host").dataset.was = rep.host || "";
    const nodes = (rep.nodes || []).filter((n) => !isGone("node:" + n.id));
    $("hub-meta").textContent = !rep.on ? "" : nodes.length === 1 ? tr("{n} node", { n: fmt(1) }) : tr("{n} nodes", { n: fmt(nodes.length) });
    if (!rep.on) {
      $("hub").replaceChildren();
      $("hub-waiting").replaceChildren();
      return;
    }
    renderHubWaiting(rep.waiting || []);
    const put = (change, done) => doing(() => write("PUT", "api/rule-hub", JSON.stringify({ host: rep.host, name: rep.name, inbox: rep.inbox, packs: rep.offers.every((o) => o.shared) ? [] : rep.offers.filter((o) => o.shared).map((o) => o.name), ...change })), done);
    const packs = rep.offers.length ? el("fieldset", { class: "source-packs" }, el("legend", { class: "field__label" }, tr("packs")),
      rep.offers.map((p) => el("label", { class: "check" },
        el("input", { type: "checkbox", checked: p.shared, disabled: !may, onchange: (ev) => {
          const names = rep.offers.filter((o) => o.name === p.name ? ev.target.checked : o.shared).map((o) => o.name);
          if (!names.length) {
            ev.target.checked = true;
            say(tr("Share at least one pack, or turn sharing off."), true);
            return;
          }
          put({ packs: names.length === rep.offers.length ? [] : names }, ev.target.checked ? tr("The pack {pack} is shared.", { pack: clean(p.name) }) : tr("The pack {pack} is shared no more.", { pack: clean(p.name) }));
        } }), el("span", {}, el("span", { translate: "no" }, clean(p.name)), " ", el("span", { class: "meta" }, fmt(p.rules))))))
      : el("p", { class: "meta" }, tr("There is nothing of your own to share yet: add a rule on this page, or a policy file. The rules every tempeh has are not shared."));
    const state = (n) => !n.seen ? mark("off", tr("not connected yet")) : n.current ? mark("ok", tr("current")) : mark("warn", tr("behind"));
    full($("hub"),
      rep.error ? el("p", { class: "source-error" }, clean(rep.error)) : null,
      el("p", { class: "meta" }, el("span", { class: "url-breaks", translate: "no" }, clean(rep.url)),
        rep.created ? [" ", tr("published"), " ", el("time", { datetime: rep.created, title: stamp(rep.created) }, relative(rep.created))] : null,
        may ? [" ", sureButton(tr("turn off"), () => doing(() => write("DELETE", "api/rule-hub"), tr("Rules are shared no more.")), "hub:off")] : null),
      el("div", { class: "source-set" }, packs,
        el("fieldset", { class: "source-packs" }, el("legend", { class: "field__label" }, tr("from your other tempehs")),
          el("label", { class: "check" }, el("input", { type: "checkbox", checked: rep.inbox, disabled: !may,
            onchange: (ev) => put({ inbox: ev.target.checked }, ev.target.checked ? tr("Your other tempehs can send rules. They wait here until you take them.") : tr("No more rules are taken from your other tempehs.")) }),
          el("span", {}, tr("take rules they send; each waits for you"))))),
      nodes.length ? el("div", { class: "table-wrap" }, el("table", { class: "compact" },
        el("thead", {}, el("tr", {}, el("th", { scope: "col" }, tr("node")), el("th", { scope: "col" }, tr("state")), el("th", { scope: "col", class: "opt" }, tr("asked")),
          el("th", { scope: "col", class: "opt" }, tr("added")), el("th", { scope: "col" }, el("span", { class: "visually-hidden" }, tr("Actions"))))),
        el("tbody", {}, nodes.map((n) => el("tr", { key: n.id },
          el("td", { translate: "no" }, clean(n.name)),
          el("td", { class: "nowrap" }, state(n)),
          el("td", { class: "opt nowrap meta" }, n.seen ? el("time", { datetime: n.seen, title: stamp(n.seen) }, relative(n.seen)) : ""),
          el("td", { class: "opt nowrap meta" }, el("time", { datetime: n.added, title: stamp(n.added) }, relative(n.added)), n.by ? [", ", clean(n.by)] : null),
          el("td", { class: "nowrap wrap-narrow" }, allowed.admin ? sureButton(tr("take back"), () => doing(removal("node:" + n.id, "api/rule-hub/nodes/" + encodeURIComponent(n.id)),
            tr("{node} gets no more rules. It keeps those it has.", { node: clean(n.name) })), "node:" + n.id) : null)))))) : null);
  }

  // The rules the nodes sent: each as its node wrote it, or how it differs
  // from the one here, and what whoever takes it should not miss.
  function renderHubWaiting(all) {
    const list = all.filter((v) => !isGone("sent:" + v.id));
    if (!list.length) {
      $("hub-waiting").replaceChildren();
      return;
    }
    const asks = {
      allow: tr("It lets requests through that other rules would stop."),
      lowers: tr("It lowers the score, so other rules stop less."),
      reports: tr("It reports clients to AbuseIPDB in your name."),
    };
    const decide = (v, take) => doing(() => write("POST", "api/rule-hub/inbox/" + encodeURIComponent(v.id), JSON.stringify({ hash: v.hash, take })).then(() => gone.set("sent:" + v.id, Date.now() + 60000)),
      take ? tr("Took {rule}.", { rule: clean(v.rule) }) : tr("Rejected {rule}.", { rule: clean(v.rule) }));
    const takes = (v) => !v.replaces ? tr("take it, in shadow") : v.mode ? tr("take it, in {mode}", { mode: shown("mode", v.mode) }) : tr("take it");
    full($("hub-waiting"), el("h3", { class: "source-head" }, list.length === 1 ? tr("{n} rule from your other tempehs waits for you", { n: fmt(1) }) : tr("{n} rules from your other tempehs wait for you", { n: fmt(list.length) })),
      el("ul", { class: "source-changes" }, list.map((v) => el("li", { key: v.id },
        el("p", {}, clean(v.title || v.rule), " ", el("code", { class: "meta", translate: "no" }, clean(v.rule))),
        el("p", { class: "meta" }, trn("From {node}, {time}.", { node: el("span", { translate: "no" }, clean(v.node)), time: el("time", { datetime: v.at, title: stamp(v.at) }, relative(v.at)) }),
          v.replaces ? [" ", v.mode ? tr("It takes the place of the one here, which is in {mode}.", { mode: shown("mode", v.mode) }) : tr("It takes the place of the one here, which does not load.")] : null,
          v.local ? [" ", tr("Taken, it runs here only: the pack added is not shared.")] : null),
        v.note ? el("p", {}, tr("Its note: {note}", { note: clean(v.note) })) : null,
        (v.asks || []).map((a) => asks[a] ? el("p", { class: "flag-note" }, asks[a]) : null),
        v.why ? el("p", { class: "source-error" }, clean(v.why)) : null,
        v.diff ? el("details", { class: "route-more" }, el("summary", {}, tr("what changes")), diffPre(v.diff.trimEnd(), true)) : null,
        el("details", { class: "route-more" }, el("summary", {}, tr("the rule")), rulePre(v.yaml)),
        allowed.admin ? el("p", { class: "acts" },
          v.why ? null : (v.asks || []).length ? sureButton(takes(v), () => decide(v, true), "take:" + v.id)
            : el("button", { type: "button", class: "btn", onclick: () => decide(v, true) }, takes(v)),
          sureButton(tr("reject"), () => decide(v, false), "reject:" + v.id)) : null))));
  }

  $("hub-form").addEventListener("submit", (ev) => {
    ev.preventDefault();
    const host = $("hub-host").value.trim();
    if (!host) {
      say(tr("Name the host your other tempehs reach this one at, such as rules.example.com."), true);
      $("hub-host").focus();
      return;
    }
    const offers = hubNow.offers || [];
    const packs = !hubNow.on || offers.every((o) => o.shared) ? [] : offers.filter((o) => o.shared).map((o) => o.name);
    doing(() => write("PUT", "api/rule-hub", JSON.stringify({ host, name: hubNow.name || "", inbox: !!hubNow.inbox, packs })), hubNow.on ? tr("Saved.") : tr("Rules are shared. Make a connection code for each of your other tempehs."));
  });

  $("hub-node-form").addEventListener("submit", (ev) => {
    ev.preventDefault();
    const name = $("hub-node").value.trim();
    if (!name) {
      say(tr("Name the other tempeh, as you want to find it here."), true);
      $("hub-node").focus();
      return;
    }
    doing(async () => {
      const made = await write("POST", "api/rule-hub/nodes", JSON.stringify({ name }));
      $("hub-code").replaceChildren(el("p", { class: "meta" }, tr("Paste this on {node}, under Rules, subscribe to another source. It is not shown again, and whoever has it reads the rules.", { node: clean(name) }), " ", copyButton(made.code)),
        el("pre", { class: "quick__yaml" }, el("code", { translate: "no" }, clean(made.code))));
      $("hub-code").hidden = false;
      $("hub-node").value = "";
    }, tr("Made a connection code for {node}.", { node: clean(name) }));
  });

  // ---- rules -----------------------------------------------------------------

  const ruling = { all: [], added: new Map(), uploaded: new Set(), q: "", open: new Set(), verdict: "" };
  const MODES = ["enforce", "shadow", "off"];

  function renderRules() {
    const q = ruling.q.toLowerCase();
    const mine = (r) => +(ruling.added.has(r.id) || ruling.uploaded.has(r.id)); // what was added comes first, or it is lost on a later page
    // An added rule that does not load is in no list of loaded rules: shown
    // here, first, with why, so it can be fixed or deleted.
    const failed = [...ruling.added.values()].filter((p) => !p.loaded && !isGone("rule:" + p.id))
      .map((p) => ({ id: p.id, title: p.title, source: "policy", mode: "not loaded", hits: 0, failed: p.error || tr("not loaded yet") }));
    const list = ruling.all.concat(failed).filter((r) => !q || (r.id + " " + (r.title || "") + " " + r.mode + " " + shown("mode", r.mode) + " " + r.source + " " + (r.origin || "")).toLowerCase().includes(q))
      .sort((a, b) => (!!b.failed - !!a.failed) || (mine(b) - mine(a)) || (b.hits - a.hits) || a.id.localeCompare(b.id));
    const loaded = { loaded: fmt(ruling.all.length), shadow: fmt(ruling.all.filter((r) => r.mode === "shadow").length), failed: fmt(failed.length) };
    $("rules-meta").textContent = (failed.length ? tr("{loaded} loaded, {shadow} in shadow, {failed} not loaded.", loaded) : tr("{loaded} loaded, {shadow} in shadow.", loaded)) +
      " " + tr("Hits count every worker's, since the rule was added.");
    if (!list.length) {
      empty($("rules"), tr("No rule matches."), tr("Rules come from the policy files, the Sigma sources and what was added below."));
      return;
    }
    // A rule's hits open its decisions in one click (rule:, matched and
    // counted; overruled matches are under its exceptions).
    // Its name starts with what it shows, as voice control says it.
    const hitsLink = (r, text) => {
      if (!r.hits || r.failed) return text;
      const says = tr("Show the decisions of {rule}", { rule: clean(r.title || r.id) });
      return el("button", { type: "button", class: "link rule-hits", title: says, "aria-label": text + ": " + says, onclick: () => filterQuery("rule:" + quoteQ(r.id)) }, text);
    };
    const mode = (r) => r.failed ? el("span", { class: "rule-failed" }, tr("not loaded"))
      : r.id.endsWith(NEXT) ? el("span", { class: "meta", title: tr("The new version of a rule you enforce: it watches until you take it, under subscribed rules") }, tr("waits"))
      : allowed.enabled
      ? el("select", { class: "select select--row", "aria-label": tr("Mode of {rule}", { rule: clean(r.id) }),
        onchange: (ev) => doing(() => write("PATCH", "api/rules/" + encodeURIComponent(r.id), JSON.stringify({ mode: ev.target.value })), tr("{rule} is now in {mode}.", { rule: clean(r.id), mode: ev.target.value })) },
      MODES.map((m) => el("option", { value: m, selected: m === r.mode }, shown("mode", m))))
      : shown("mode", r.mode);
    const remove = (r) => {
      if (!allowed.admin) return null;
      const kind = ruling.added.has(r.id) ? "policies" : ruling.uploaded.has(r.id) ? "sigma" : "";
      const send = sending.ids.has(r.id) ? el("button", { type: "button", class: "link", title: tr("Pass this rule on"), onclick: () => sendRule(r) }, tr("pass on")) : null;
      if (!kind) return send ? el("span", { class: "acts" }, send) : null;
      const path = "api/" + kind + "/" + encodeURIComponent(r.id);
      return el("span", { class: "acts" },
        el("button", { type: "button", class: "link", onclick: () => editRule(r) }, tr("edit")), send,
        sureButton(tr("delete"), () => doing(removal("rule:" + r.id, path), tr("Deleted {rule}.", { rule: clean(r.id) })), "rule:" + r.id));
    };
    // What each rule in shadow would have done enforced this week
    // (internal/rollout): its verdict opens the figures under it.
    const shadowed = ruling.all.filter((r) => r.if_enforced);
    const safe = shadowed.filter((r) => r.if_enforced.verdict === "safe");
    const rows = ruling.verdict ? list.filter((r) => r.if_enforced && r.if_enforced.verdict === ruling.verdict) : list;
    const summary = shadowed.length ? el("p", { class: "meta rollout-sum" },
      safe.length ? tr("Rules in shadow that would have stopped only what did not look like visitors this week: {n} of {shadow}.", { n: fmt(safe.length), shadow: fmt(shadowed.length) })
        : tr("None of the {shadow} rules in shadow is plainly safe to enforce yet.", { shadow: fmt(shadowed.length) }),
      " ", safe.length || ruling.verdict ? el("button", { type: "button", class: "link", onclick: () => { ruling.verdict = ruling.verdict ? "" : "safe"; tablePages.rules = 0; renderRules(); } },
        ruling.verdict ? tr("show all rules") : tr("show those")) : null) : null;
    const cols = [
      { key: "rule", label: tr("rule"), sort: (r) => r.title || r.id },
      { key: "source", label: tr("source"), cls: "opt", sort: (r) => r.source },
      { key: "does", label: tr("does"), cls: "opt", sort: (r) => r.failed ? "" : effect(r) },
      { key: "mode", label: tr("mode"), sort: (r) => r.mode },
      { key: "enforced", label: tr("if enforced"), cls: "opt", title: tr("What a rule in shadow would have done enforced this week"),
        sort: (r) => r.if_enforced ? (VERDICT_ORDER.indexOf(r.if_enforced.verdict) + 1 || VERDICT_ORDER.length + 1) : null },
      { key: "hits", label: tr("hits"), cls: "num opt", title: tr("Every worker's since the rule was added, kept across restarts and rollouts (in Redis with a cluster, else next to the bans); a deleted rule starts over"), sort: (r) => r.hits },
      actionsCol(),
    ];
    full($("rules"), summary, grid("rules", rows, cols, (r) => {
      const isOpen = ruling.open.has(r.id) && r.if_enforced;
      return [el("tr", { key: r.id, class: isOpen ? "has-sub is-open" : null },
          el("td", { class: "fill-wide" }, el("button", { type: "button", class: "link clip rule-title", title: tr("Load into Test a rule: {rule}", { rule: clean(r.title || r.id) }), onclick: () => loadRule(r) }, clean(r.title || r.id)),
            r.title ? el("span", { class: "meta clip wide-only mono", translate: "no" }, clean(r.id)) : null,
            (r.exceptions || []).length ? el("div", { class: "rule-except" },
              r.exceptions.map((x) => el("span", { class: "meta rule-except__one", title: clean(x.when) },
                tr("except: {what}", { what: clean(x.note || x.when) }),
                allowed.enabled ? [" ", sureButton(tr("remove"), () => removeException(r.id, x.when), "unexcept:" + r.id + ":" + x.when)] : null)),
              el("span", { class: "meta" }, el("button", { type: "button", class: "link", onclick: () => filterQuery("overruled:" + quoteQ(r.id)) },
                tr("{n} matches taken on this worker", { n: fmt(r.excepted || 0) })))) : null,
            r.failed ? el("span", { class: "meta rule-failed" }, clean(r.failed))
              : el("span", { class: "meta clip narrow-only" }, effect(r) + " · ", hitsLink(r, r.hits === 1 ? tr("{n} hit", { n: fmt(r.hits) }) : tr("{n} hits", { n: fmt(r.hits) })))),
          el("td", { class: "opt nowrap" }, clean(r.source), r.origin ? el("span", { class: "fact__sub" }, tr("from {preset}", { preset: clean(r.origin) })) : null),
          el("td", { class: "opt nowrap" }, r.failed ? "" : effect(r)),
          el("td", {}, mode(r)),
          el("td", { class: "opt nowrap" }, r.if_enforced ? el("button", { type: "button", class: "link rollout-verdict", "aria-expanded": String(!!isOpen),
            title: tr("What it would have done enforced this week"), onclick: () => { if (ruling.open.has(r.id)) ruling.open.delete(r.id); else ruling.open.add(r.id); renderRules(); } },
            verdictMark(r.if_enforced.verdict)) : ""),
          el("td", { class: "num opt" }, hitsLink(r, fmt(r.hits))),
          el("td", { class: "nowrap wrap-narrow" }, remove(r))),
        isOpen ? el("tr", { key: r.id + ":enforced", class: "sub-row" }, el("td", { colspan: cols.length }, rolloutDetail(r))) : null];
    }, { cls: "compact", label: tr("Rule pages") }));
  }

  // The verdicts of internal/rollout, from what to enforce first.
  const VERDICT_ORDER = ["safe", "no_effect", "careful", "lets_through", "visitors", "verified_bots", "no_data"];
  function verdictMark(v) {
    switch (v) {
      case "safe": return mark("ok", tr("safe"));
      case "no_effect": return mark("off", tr("changes nothing"));
      case "careful": return mark("warn", tr("a few visitors"));
      case "lets_through": return mark("warn", tr("lets through"));
      case "visitors": return mark("bad", tr("visitors"));
      case "verified_bots": return mark("bad", tr("verified bots"));
    }
    return mark("off", tr("no hits"));
  }

  // A rule in shadow, worked out as if enforced this week: what it would
  // have done, whom it would have hit, where, and the way to those
  // decisions and to enforcing it.
  function rolloutDetail(r) {
    const c = r.if_enforced, id = r.id;
    const n = (v) => fmt(v || 0);
    const said = {
      safe: tr("Enforced, it would have stopped {n} requests no other rule stopped, none of them looking like a visitor's.", { n: n((c.stopped || 0) + (c.later || 0)) }),
      no_effect: tr("Enforced, it would have changed nothing: all it matched was stopped anyway, or its points reached no threshold."),
      careful: tr("Enforced, it would have stopped {n} requests, {v} of them looking like a visitor's. Look at those before you enforce it.", { n: n((c.stopped || 0) + (c.later || 0)), v: n(c.visitors) }),
      lets_through: tr("Enforced, it would have let through {n} requests tempeh stopped.", { n: n(c.allowed) }),
      visitors: tr("Enforced, it would have stopped {v} requests that looked like visitors', from {clients} clients.", { v: n(c.visitors), clients: n(c.visitor_clients) }),
      verified_bots: tr("Enforced, it would have stopped {b} requests of verified bots, such as search engines.", { b: n(c.verified_bots) }),
      no_data: tr("It matched nothing this week."),
    }[c.verdict] || "";
    const fact = (k, v) => [el("dt", {}, k), el("dd", {}, v)];
    const actions = Object.entries(c.actions || {}).map(([a, k]) => shown("did", a) + " " + n(k)).join(", ");
    const watched = c.watched_days < 1 ? tr("{h} hours", { h: n(Math.max(1, Math.round(c.watched_days * 24))) }) : tr("{d} days", { d: pctFmt[c.watched_days < 10 ? 1 : 0].format(c.watched_days) });
    if (c.verdict === "no_data") {
      return el("div", { class: "rollout" }, el("p", { class: "rollout__said" }, said, " ", el("span", { class: "meta" }, tr("Watched for {time}.", { time: watched }))));
    }
    return el("div", { class: "rollout" },
      el("p", { class: "rollout__said" }, said),
      c.watched_days < 2 ? el("p", { class: "flag-note" }, tr("Watched for {time} only: a few days more tell more.", { time: watched })) : null,
      el("dl", { class: "trace rollout__facts" },
        fact(tr("matched"), tr("{n} requests in {time}", { n: n(c.hits), time: watched })),
        fact(tr("it would have stopped"), n(c.stopped) + (actions ? " (" + actions + ")" : "")),
        c.later ? fact(tr("on the response"), tr("{n}: their clients' next requests would have scored more", { n: n(c.later) })) : null,
        fact(tr("stopped anyway"), n(c.already)),
        c.allowed ? fact(tr("it would have let through"), n(c.allowed)) : null,
        fact(tr("looked like visitors"), c.visitors ? tr("{n} requests from {clients} clients", { n: n(c.visitors), clients: n(c.visitor_clients) }) : "0"),
        fact(tr("verified bots"), n(c.verified_bots)),
        (c.hosts || []).length ? fact(tr("hosts"), c.hosts.map((h) => clean(h.key) + " " + n(h.count)).join(", ")) : null),
      (c.examples || []).length ? el("div", {}, el("p", { class: "meta" }, tr("The newest it would have stopped for a visitor or a verified bot:")),
        el("ul", { class: "rollout__examples" }, c.examples.map((x) => el("li", { key: x.id },
          el("button", { type: "button", class: "link", title: tr("Open this decision"), onclick: () => { setPage("decisions", false); selectEvent(x.id); } },
            whenShort(x.time) + " " + clean(x.host + x.path)), " ", el("span", { class: "meta" }, x.kind === "verified_bot" ? tr("verified bot") : tr("visitor")))))) : null,
      el("p", { class: "acts" },
        el("button", { type: "button", class: "link", onclick: () => filterQuery("rule:" + quoteQ(id)) }, tr("show its decisions")),
        c.visitors ? el("button", { type: "button", class: "link", onclick: () => filterQuery("rule:" + quoteQ(id) + " AND action:allow AND status:[200 TO 399]") }, tr("show those that looked like visitors")) : null,
        allowed.enabled && r.mode === "shadow" && !id.endsWith(NEXT) ? sureButton(tr("enforce"), () => doing(() => write("PATCH", "api/rules/" + encodeURIComponent(id), JSON.stringify({ mode: "enforce" })),
          tr("{rule} is now in {mode}.", { rule: clean(id), mode: shown("mode", "enforce") })), "enforce-rule:" + id) : null));
  }

  // A rule as written, into the tester: change it there and see what it
  // would match, or add it as a rule of your own. One of your own is edited
  // in its place.
  async function loadRule(r) {
    if (ruling.added.has(r.id) || ruling.uploaded.has(r.id)) return editRule(r);
    try {
      const src = await api("api/rules/" + encodeURIComponent(r.id) + "/source");
      tester.kind = src.kind === "policy" ? "policy" : "sigma";
      tester.drafts[tester.kind] = src.source;
      tester.editing = null; // a rule of the files: saved, it is a new one with an id of its own
      renderTester();
      say(tr("Loaded {rule} from {file}. Changes here change nothing until you add the rule.", { rule: clean(r.id), file: clean(src.file) }));
      showTester();
      $("test-rule").focus({ preventScroll: true });
    } catch (err) {
      say(tr("Could not load {what}: {error}", { what: clean(r.id), error: clean(err.message) }), true);
    }
  }

  // One of your own rules (an added CEL rule, an uploaded Sigma rule) into
  // the tester to edit: save puts it in its place and keeps its mode.
  async function editRule(r) {
    const id = r.id, kind = ruling.added.has(id) ? "policy" : "sigma";
    let source = kind === "policy" ? ruling.added.get(id).source : null;
    if (source == null) {
      try {
        source = (await api("api/rules/" + encodeURIComponent(id) + "/source")).source;
      } catch (err) {
        say(tr("Could not load {what}: {error}", { what: clean(id), error: clean(err.message) }), true);
        return;
      }
    }
    tester.kind = kind;
    tester.drafts[kind] = source;
    tester.editing = { id, kind, mode: r.mode };
    renderTester();
    saveDrafts();
    showTester();
    $("test-rule").focus({ preventScroll: true });
  }

  // The id a draft gives itself: a Sigma rule's top-level id, a CEL rule's
  // also as the item of a rules: list; "" when there is none to read.
  function draftID(src, kind) {
    const re = kind === "sigma" ? /^id:[ \t]*["']?([^\s"'#]+)/m : /^(?:[ \t]*-[ \t]*)?id:[ \t]*["']?([^\s"'#]+)/m;
    const m = re.exec(src || "");
    return m ? m[1] : "";
  }

  // While a rule of your own is edited: which, its mode, and save while the
  // draft keeps its id. With another id, the draft is a new rule and the
  // one edited stays.
  function renderEditing() {
    const ed = tester.editing, note = $("test-editing");
    const id = ed ? draftID($("test-rule").value, ed.kind) : "";
    const same = !!ed && (!id || id === ed.id);
    note.hidden = !ed;
    $("test-save").hidden = !allowed.admin || !same;
    $("test-add").textContent = same ? tr("save in shadow") : tr("add in shadow");
    if (!ed) return;
    const id0 = el("code", {}, clean(ed.id));
    note.replaceChildren(...(same
      ? (MODES.includes(ed.mode)
        ? trn("Editing {rule}, in {mode}. save puts it in its place and keeps its mode; save in shadow sets it to shadow.", { rule: id0, mode: shown("mode", ed.mode) })
        : trn("Editing {rule}, which does not load. save puts it in its place and keeps its mode; save in shadow sets it to shadow.", { rule: id0 }))
      : trn("The id is no longer {rule}: add makes a new rule, and the one edited stays.", { rule: id0 })),
    " ", el("button", { type: "button", class: "link", onclick: () => { tester.editing = null; renderEditing(); } }, tr("stop editing")));
  }

  // The rules came again: the mode of the one edited follows them, and a
  // rule deleted is no longer edited.
  function syncEditing() {
    const ed = tester.editing;
    if (!ed) return;
    if (!ruling.added.has(ed.id) && !ruling.uploaded.has(ed.id)) tester.editing = null;
    else {
      const r = ruling.all.find((x) => x.id === ed.id);
      if (r) ed.mode = r.mode;
    }
    renderEditing();
  }

  async function saveRule() {
    const ed = tester.editing;
    if (!ed) return;
    saveDrafts();
    let st = null;
    await doing(async () => {
      st = await write("POST", "api/" + (ed.kind === "policy" ? "policies" : "sigma") + "?mode=keep", $("test-rule").value, "text/plain");
    }, () => st && st.id !== ed.id
      ? tr("Added {rule} as a new rule, in {mode}; {old} stays as it was.", { rule: clean(st.id), mode: clean(shown("mode", st.mode)), old: clean(ed.id) })
      : st && st.mode ? tr("Saved {rule} in its place, in {mode}.", { rule: clean(ed.id), mode: clean(shown("mode", st.mode)) })
      : tr("Saved {rule} in its place.", { rule: clean(ed.id) }));
  }

  const TEMPLATES = {
    geo: ["id: only-dach-example", "title: example.com only from Germany, Switzerland and Austria", "when: >",
      "  (req.host_normalized == \"example.com\" || req.host_normalized.endsWith(\".example.com\"))",
      "  && !(client.country in [\"DE\", \"CH\", \"AT\"])",
      "  && !req.path_normalized.startsWith(\"/.well-known/acme-challenge/\")", "action: block"],
    rate: ["id: limit-login", "title: At most 10 logins a minute per client", "when: req.method == \"POST\" && req.path_normalized == \"/login\"",
      "rate:", "  limit: 10", "  window: 1m", "action: block"],
    hosting: ["id: bonus-dach-people", "title: Visitors from Germany, Austria and Switzerland, not from rented servers", "when: client.country in [\"DE\", \"AT\", \"CH\"] && !client.hosting", "score: -20"],
    bonus: ["id: bonus-dach", "title: Visitors from Germany, Austria and Switzerland", "when: client.country in [\"DE\", \"AT\", \"CH\"]", "score: -20"],
    allow: ["id: allow-my-host", "title: This server's own address", "when: cidr(\"203.0.113.7/32\").containsIP(req.ip)", "action: allow"],
    path: ["id: block-admin-example", "title: No /admin on example.com", "when: >", "  req.host_normalized == \"example.com\"",
      "  && req.path_normalized.startsWith(\"/admin\")", "action: block"],
  };

  function useTemplate(ev) {
    const t = TEMPLATES[ev.target.value];
    ev.target.value = "";
    if (!t) return;
    tester.kind = "policy";
    tester.drafts.policy = t.join("\n") + "\n";
    tester.editing = null;
    renderTester();
    saveDrafts();
    $("test-rule").focus();
  }

  // Adds the draft in shadow; while a rule of your own is edited under the
  // same id, it puts it in its place in shadow.
  async function addRule() {
    saveDrafts();
    const kind = tester.kind === "policy" ? "policies" : "sigma", ed = tester.editing;
    const over = !!ed && $("test-save").hidden === false;
    await doing(() => write("POST", "api/" + kind, $("test-rule").value, "text/plain"),
      over ? tr("Saved {rule} in its place, in shadow.", { rule: clean(ed.id) }) : tr("Added in shadow. It shows what it would do; switch it to enforce under Rules."));
  }

  // ---- bans and status -------------------------------------------------------

  // The bans handed on to a CDN (edge_push): state.edge is how its list is
  // (api/status), state.edgeBans, on this page, each ban's place by its id
  // (api/edge-push): { why } held back, or { on } whether the list has it.

  // Why a ban is held back from the list, as its row says it.
  const HELD_WHY = {
    no_address: tr("not an address"),
    source: tr("left out by edge_push.sources"),
    short: tr("shorter than edge_push.min_ttl"),
    wide: tr("too wide a network"),
    not_public: tr("not on the internet"),
    protected: tr("a proxy, or never to be refused"),
    signed_in: tr("the dashboard was used from there"),
    no_ipv6: tr("IPv6, which no set is named for (ipv6_set)"),
    unproven: tr("the CDN does not prove its clients (proxy_proof)"),
    covered: tr("inside another ban"),
    crowded: tr("one of many in the same IPv6 /48"),
    full: tr("the list is full"),
  };

  // rep: null on the other pages, which do not ask; what was known stays.
  function noteEdgeBans(rep, failed) {
    if (failed) state.edgeBans = new Map();
    else if (rep) state.edgeBans = new Map((rep.entries || []).map((e) => [e.ban, { on: e.on_list }])
      .concat((rep.held_bans || []).map((h) => [h.ban, { why: HELD_WHY[h.why] || clean(h.why) }])));
  }

  // edgePlace is a ban's place: the dot's kind, its word, and why.
  function edgePlace(id) {
    if (!state.edgeBans) return { word: "" }; // asked for just now
    const at = state.edgeBans.get(id);
    if (!at) return { kind: "off", word: tr("not known") };
    if (at.why) return { kind: "off", word: tr("held back"), why: at.why };
    if (state.edge.mode !== "on") return { kind: "off", word: tr("would be listed") };
    return at.on ? { kind: "ok", word: tr("on the list") } : { kind: "off", word: at.on === false ? tr("waiting") : tr("not known") };
  }

  // The lists that hold tempeh's bans just now, as far as is known.
  const edgeLists = (rep) => !rep ? [] : (rep.mode === "on" && rep.look ? [rep.look] : []).concat(rep.old || []).filter((l) => l.entries);
  const EDGE_NAMES = { cloudflare: "Cloudflare", fastly: "Fastly", aws_waf: "AWS WAF" };
  const edgeRuleOff = (lists) => tr("To let them in now, switch off the rule that uses the list at {cdn}.",
    { cdn: [...new Set(lists.map((l) => Object.hasOwn(EDGE_NAMES, l.cdn) ? EDGE_NAMES[l.cdn] : clean(l.cdn)))].join(", ") });

  // edgeLines is how the list is: its numbers, then what does not go as it
  // should and what helps. kind is a mark's; the numbers have none. short is
  // for the status, where the row has little room.
  function edgeLines(rep) {
    const out = [], line = (kind, text, short) => out.push({ kind, text, short: short || text });
    const l = rep.look, held = Object.values(rep.held || {}).reduce((a, n) => a + n, 0);
    const n = { total: fmt(rep.total), held: fmt(held) };
    if (rep.mode === "dry_run") line("", tr("Bans for the CDN's list: {total}, held back: {held}. This is a dry run: nothing is written there.", n));
    else if (rep.mode === "on" && (!l || l.error)) line("", tr("Bans for the CDN's list: {total}, held back: {held}.", n));
    else if (rep.mode === "on") {
      line("", tr("Bans on the CDN's list {list}: {n}; to add: {add}, to take off: {remove}, held back: {held}.",
        { ...n, list: clean(l.list), n: fmt(l.entries), add: fmt(l.add), remove: fmt(l.remove) }));
    }
    const overdue = (c) => c.overdue && line("bad", tr("Still refused though the ban is over: {n} on the list {list}, the first since {when}.",
      { n: fmt(c.overdue), list: clean(c.list), when: stamp(c.oldest) }) + " " + edgeRuleOff([c]));
    if (l) {
      if (l.error) line("bad", tr("The list cannot be used: {error}", { error: clean(l.error) }));
      overdue(l);
    }
    for (const c of rep.old || []) {
      const v = { list: clean(c.list || c.id), n: fmt(c.entries), error: clean(c.error || "") };
      const later = rep.mode !== "on" && (!rep.empty_from || Date.parse(rep.empty_from) > Date.now());
      if (c.error) line("bad", tr("The list {list} may still hold bans ({n}), which stay there: {error}", v));
      else if (!c.entries && c.checked) line("off", tr("The list {list} holds no bans any more.", v));
      else if (!later) line("off", tr("The list {list} may still hold bans ({n}), which are being taken off.", v));
      else if (rep.empty_from) line("off", tr("The list {list} may still hold bans ({n}), which are taken off from {when} on.", { ...v, when: stamp(rep.empty_from) }));
      else line("off", tr("The list {list} may still hold bans ({n}); another worker keeps it, or takes them off.", v));
      overdue(c);
    }
    const w = (c) => ({ when: stamp(c.since), error: clean(c.error) });
    if (rep.removals && rep.removals.error) line("bad", tr("Nothing is taken off the list since {when}: {error}", w(rep.removals)));
    if (rep.adds && rep.adds.error) line("warn", tr("No ban is added to the list since {when}: {error}", w(rep.adds)));
    if ((rep.unproven || []).length) {
      line("warn", tr("Only bans a person made are for the list: anyone with an account at {cdns} can send requests that seem to come from someone else, and get that person banned. Name {cdns} in trusted_proxies, with proxy_proof and require: true.",
        { cdns: clean(rep.unproven.join(", ")) }), tr("Only bans a person made are for the list, as {cdns} does not prove its clients.", { cdns: clean(rep.unproven.join(", ")) }));
    }
    if (rep.differs && l) line("warn", tr("{worker} keeps the list with other settings than this worker has: reload it.", { worker: clean(l.node) }));
    return out;
  }

  // edgeStill is what to add once a ban is lifted: the CDN goes on refusing
  // one on its list until it is off it. "" for one that is not there.
  function edgeStill(id) {
    const rep = state.edge, lists = edgeLists(rep), at = state.edgeBans && state.edgeBans.get(id);
    if (!lists.length) return "";
    // Not on this list, or held back while nothing is to go from it, and no other list.
    if (at && !(rep.old || []).length && (at.on === false || (at.why && !rep.look.remove && !rep.look.error && !rep.open))) return "";
    const why = rep.removals && rep.removals.error || (lists.find((l) => l.blind) || {}).error;
    if (why) return " " + tr("The CDN may go on refusing it: nothing is taken off its list just now ({error}).", { error: clean(why) }) + " " + edgeRuleOff(lists);
    if (rep.mode !== "on" && (!rep.empty_from || Date.parse(rep.empty_from) > Date.now())) return " " + tr("The CDN may go on refusing it until its list is emptied.") + " " + edgeRuleOff(lists);
    return " " + tr("The CDN may go on refusing it for a few minutes.");
  }

  function renderBans() {
    const edge = state.edge && state.edge.mode !== "off";
    const created = edge ? "opt opt--mid" : "opt"; // makes room for the CDN's column
    full($("bans-edge"), state.edge ? edgeLines(state.edge).map((l) => el("p", { class: l.kind ? null : "meta" }, l.kind ? mark(l.kind, l.text) : l.text)) : null);
    const bans = state.bans.filter((b) => !isGone("ban:" + b.id));
    if (!bans.length) {
      empty($("bans"), tr("No active bans."), tr("{command} adds one.", { command: "tempeh ctl ban <ip|cidr|ja4|swarm> -ttl 1h -reason \"...\"" }));
      return;
    }
    full($("bans"), grid("bans", bans, [
      { key: "kind", label: tr("kind"), sort: (b) => b.kind },
      { key: "value", label: tr("value"), sort: (b) => b.value },
      { key: "reason", label: tr("reason"), cls: "opt", sort: (b) => b.reason || "" },
      { key: "hits", label: tr("hits"), cls: "num", sort: (b) => b.hits },
      { key: "created", label: tr("created"), cls: created, first: -1, sort: (b) => Date.parse(b.created) },
      { key: "expires", label: tr("expires"), sort: (b) => b.expires ? Date.parse(b.expires) : Infinity },
      edge ? { key: "edge", label: tr("at the CDN"), sort: (b) => { const p = edgePlace(b.id); return p.word + " " + (p.why || ""); } } : null,
      allowed.enabled ? actionsCol() : null,
    ], (b) => {
      const at = edge ? edgePlace(b.id) : null;
      return el("tr", { key: b.kind + ":" + b.value },
          el("td", { class: "nowrap" }, b.kind),
          el("td", { class: "fill" }, el("span", { class: "country" },
            // where the address was banned from: its flag, the country's name to hover and to screen readers
            b.country ? el("span", { class: "ban__flag", title: countryName(b.country) }, flag(b.country), el("span", { class: "visually-hidden" }, countryName(b.country))) : null,
            b.kind === "ip" ? el("button", { type: "button", class: "link clip", title: clean(b.value), onclick: () => filterBy("ip", b.value) }, clean(b.value))
            : b.kind === "swarm" ? el("button", { type: "button", class: "link clip", title: tr("Show the decisions of {swarm}", { swarm: clean(b.value) }), onclick: () => filterBy("q", b.value.split("@")[0]) }, clean(b.value))
            : el("span", { class: "clip", title: clean(b.value) }, clean(b.value)),
            b.kind === "ja4" ? ja4Help(b.value) : null)),
          el("td", { class: "opt" }, clean(b.reason || "")),
          el("td", { class: "num" }, fmt(b.hits)),
          el("td", { class: "nowrap " + created }, el("time", { datetime: b.created }, relative(b.created))),
          el("td", { class: "nowrap" }, b.expires ? el("time", { datetime: b.expires, title: stamp(b.expires) }, relative(b.expires)) : tr("never")),
          at ? el("td", { class: "edge-at" }, at.word ? mark(at.kind, at.word) : null, at.why ? el("span", { class: "fact__sub" }, at.why) : null) : null,
          allowed.enabled ? el("td", {}, sureButton(tr("unban"), () => doing(removal("ban:" + b.id, "api/bans/" + encodeURIComponent(b.id)),
            () => tr("Unbanned {value}.", { value: clean(b.value) }) + edgeStill(b.id)), "ban:" + b.id)) : null);
    }, { label: tr("Ban pages"), stack: !!edge })); // one column more than fits a phone
  }

  // A state as a dot and its word: ok, warn, bad or off. The dot repeats
  // the word in colour; the word is always there.
  const mark = (kind, ...word) => el("span", { class: "mark mark--" + kind }, el("span", { class: "dot", "aria-hidden": "true" }), el("span", {}, word));
  const versionName = (v) => /^\d/.test(v || "") ? "v" + v : clean(v || "");

  function renderStatus(s) {
    const nodes = s.nodes || [];
    // With workers, each says its version and uptime in the workers table.
    $("version").textContent = nodes.length ? "" : versionName(s.version);
    $("uptime").textContent = nodes.length ? "" : tr("up {uptime}", { uptime: s.uptime });
    state.servedHosts = s.hosts || [];
    state.history = s.history || "";
    state.historyOff = s.history_off || "";
    state.challenges = s.thresholds.challenge > 0 || (s.counters && s.counters.challenged > 0);
    state.maze = !!s.labyrinth;
    showMazeTab();
    const rules = Object.entries(s.rules || {}).sort();
    const total = rules.reduce((a, [, n]) => a + n, 0);
    const item = (k, ...v) => el("div", {}, el("dt", {}, k), el("dd", {}, v));
    const hosts = s.hosts || [];
    full($("status"),
      item(tr("rules loaded"), fmt(total), rules.length ? el("span", { class: "fact__sub" }, rules.map(([k, n]) => k + " " + n).join(", ")) : null),
      item(tr("thresholds"), s.thresholds.challenge
        ? tr("challenge at {challenge}, tarpit at {tarpit}, block at {block}", s.thresholds)
        : tr("tarpit at {tarpit}, block at {block}", s.thresholds)),
      item(s.node ? tr("tracked clients on {worker}", { worker: clean(s.node) }) : tr("tracked clients"), fmt(s.tracked_clients)),
      item(tr("active bans"), fmt(s.bans)),
      s.events_dropped ? item(tr("events dropped"), mark("warn", fmt(s.events_dropped))) : null,
      item(tr("client addresses"), s.privacy ? clean(s.privacy) : tr("kept as they are"), s.privacy ? null : el("span", { class: "fact__sub" }, "privacy.addresses: keep")),
      item(tr("hosts served"), hosts.length
        ? el("button", { type: "button", class: "link", title: tr("The names, under hosts"), onclick: () => setSec("hosts") }, hosts.length === 1 ? tr("{n} name", { n: fmt(hosts.length) }) : tr("{n} names", { n: fmt(hosts.length) }))
        : tr("any name (hosts is empty)")));
    $("do-sync").hidden = !s.sigma_sync;
    renderWorkers(nodes, s.cluster, s.version);
    renderChecks(s);
    renderAddresses(s.upstreams || [], s.node);
    renderLinks(s.tls_links || [], s.node);
    renderStorage(s.storage || []);
  }

  // A Go duration ("2s", "1m30s", "500ms") in milliseconds.
  function goDuration(s) {
    const unit = { h: 3600000, m: 60000, s: 1000, ms: 1, us: 0.001, "µs": 0.001, ns: 0.000001 };
    let ms = 0;
    for (const [, n, u] of String(s).matchAll(/([\d.]+)(ms|us|µs|ns|h|m|s)/g)) ms += parseFloat(n) * unit[u];
    return ms;
  }

  // The workers: whether each runs, the version it runs, since when, and
  // when the others last heard of it; above them how they share their state.
  function renderWorkers(nodes, cl, mine) {
    $("workers").hidden = !nodes.length;
    if (!nodes.length) {
      $("sync").replaceChildren();
      return;
    }
    const redis = cl && cl.via === "redis";
    // Connected, but the last round that went through is several rounds old.
    const behind = redis && cl.up && cl.synced && cl.every && Date.now() - Date.parse(cl.synced) > 3 * goDuration(cl.every) + 5000;
    $("sync").replaceChildren(...(!cl ? [] : redis
      ? [!cl.up ? mark("bad", tr("Redis unreachable")) : behind ? mark("warn", tr("sync behind")) : mark("ok", tr("Redis connected")),
        el("span", { class: "meta" }, [cl.every ? tr("sync every {every}", { every: cl.every }) : "", cl.synced ? tr("synced {when}", { when: relative(cl.synced) }) : tr("not synced yet")].filter(Boolean).join(", ") +
          (cl.up ? "" : "; " + tr("this worker goes on with its own state")))]
      : [mark("ok", tr("shared through the data directory")), cl.every ? el("span", { class: "meta" }, tr("sync every {every}", { every: cl.every })) : null]).filter(Boolean));
    full($("workers"), grid("workers", nodes, [
      { key: "worker", label: tr("worker"), sort: (n) => n.name || "" },
      { key: "state", label: tr("state"), sort: (n) => n.up === true ? 0 : n.up === false ? 2 : 1 },
      { key: "version", label: tr("version"), sort: (n) => n.version || "" },
      { key: "started", label: tr("started"), cls: "opt", first: -1, sort: (n) => n.started ? Date.parse(n.started) : null },
      { key: "last", label: redis ? [el("span", { class: "wide-only" }, tr("last heartbeat")), el("span", { class: "narrow-only" }, tr("heartbeat"))]
        : [el("span", { class: "wide-only" }, tr("last decision")), el("span", { class: "narrow-only" }, tr("decision"))], first: -1,
        sort: (n) => n.self ? Infinity : n.last_event ? Date.parse(n.last_event) : null },
    ], (n) => {
        const differs = n.version && mine && n.version !== mine;
        return el("tr", { key: n.name || "-" },
          el("td", { class: "nowrap" }, n.self ? el("strong", {}, clean(n.name || tr("unnamed"))) : clean(n.name || tr("unnamed")),
            n.self ? el("span", { class: "meta wide-only" }, " " + tr("this page")) : null),
          el("td", { class: "nowrap" }, n.up === true ? mark("ok", tr("running")) : n.up === false ? mark("bad", tr("stopped")) : mark("off", tr("unknown"))),
          el("td", { class: "nowrap" + (differs ? " ver--differs" : ""), title: differs ? tr("This page's worker runs {version}", { version: versionName(mine) }) : null },
            n.version ? [versionName(n.version), differs ? el("span", { class: "meta" }, " " + tr("differs")) : null] : el("span", { class: "meta" }, tr("unknown"))),
          el("td", { class: "opt nowrap meta" }, n.started ? el("time", { datetime: n.started, title: stamp(n.started) }, relative(n.started)) : ""),
          // A clock a little ahead of this one's would say "in 0s".
          el("td", { class: "nowrap meta" }, n.self ? tr("now") : n.last_event ? el("time", { datetime: n.last_event, title: stamp(n.last_event) },
            Date.parse(n.last_event) > Date.now() ? tr("now") : relative(n.last_event)) : tr("never")));
    }, { cls: "compact", label: tr("Worker pages") }));
  }

  // Rules and lists tempeh fetches or ships to: whether each is fine, what
  // it holds, and how fresh.
  function renderChecks(s) {
    const rows = [];
    const row = (what, state, detail, when) => rows.push({ what, state, detail, when });
    const age = (t, word) => t ? el("time", { datetime: t, title: stamp(t) }, word ? word(relative(t)) : relative(t)) : "";
    const why = (err) => (err ? ": " + clean(err) : "");
    if (s.sigma_sync) {
      const g = s.sigma_sync;
      row(tr("Sigma rules (SigmaHQ)"), g.error ? mark("bad", tr("failed")) : mark("ok", tr("current")), tr("{n} rules", { n: fmt(g.rules) }) + why(g.error),
        age(g.checked, (when) => tr("checked {when}", { when })));
    }
    for (const f of s.feeds || []) {
      row(tr("list {name}", { name: clean(f.name) }), f.error ? mark(f.entries ? "warn" : "bad", f.entries ? tr("stale") : tr("failed")) : mark("ok", tr("loaded")),
        tr("{n} entries", { n: fmt(f.entries) }) + why(f.error), age(f.updated));
    }
    if (s.bot_lists) {
      const b = s.bot_lists, failed = b.failed || [];
      row(tr("bot address lists"), failed.length ? mark(b.loaded ? "warn" : "bad", b.loaded ? tr("partly") : tr("failed")) : mark("ok", tr("loaded")),
        tr("{loaded} of {sources} lists", { loaded: fmt(b.loaded), sources: fmt(b.sources) }) + (failed.length ? ": " + clean(failed.join("; ")) : ""), age(b.updated));
    }
    // A named proxy's ranges (cloudflare) are every customer's: whether its
    // requests prove they came through yours.
    for (const p of s.proxy_proof || []) {
      const name = tr("proxy {name}", { name: clean(p.proxy) });
      if (!p.header) {
        row(name, mark("warn", tr("no proof")), tr("its ranges alone are trusted: any of its customers can name the client (proxy_proof)"), "");
        continue;
      }
      const counts = tr("{ok} proven, {missing} without the proof, {wrong} with a wrong one", { ok: fmt(p.ok), missing: fmt(p.missing), wrong: fmt(p.wrong) });
      const state = p.missing + p.wrong > 0 && !p.ok ? mark("bad", tr("not proven")) : p.missing + p.wrong > 0 ? mark("warn", tr("partly proven"))
        : p.ok ? mark("ok", tr("proven")) : mark("off", tr("waiting"));
      let mode = p.require ? (p.armed ? tr("required") : tr("required once seen")) : tr("counted, not required");
      // Seen once and kept: required from the start, on every worker.
      if (p.seen_since) mode += "; " + tr("seen since {when}, on every worker", { when: stamp(p.seen_since) });
      row(name, state, clean(p.header) + ": " + counts + "; " + mode, age(p.last_ok, (when) => tr("last proof {when}", { when })));
    }
    // The ranges of a CDN whose proof is required, refreshed while tempeh
    // runs (proxy_lists): the last good download adds to those built in.
    for (const l of s.proxy_lists || []) {
      const st = l.failed ? mark(l.fetched ? "warn" : "bad", l.fetched ? tr("stale") : tr("failed")) : l.fetched ? mark("ok", tr("loaded")) : mark("off", tr("waiting"));
      row(tr("proxy {name} address list", { name: clean(l.proxy) }), st,
        tr("{builtin} ranges built in, {fetched} fetched", { builtin: fmt(l.built_in), fetched: fmt(l.fetched) }) + why(l.failed), age(l.updated));
    }
    if (s.edge_push) {
      const e = s.edge_push, l = e.look, lines = edgeLines(e), has = (kind) => lines.some((x) => x.kind === kind);
      row(tr("bans at the CDN"), has("bad") ? mark("bad", tr("failed")) : has("warn") ? mark("warn", tr("partly"))
        : e.mode === "off" ? mark("off", tr("being emptied")) : e.mode === "dry_run" ? mark("off", tr("dry run")) : !l ? mark("off", tr("waiting")) : mark("ok", tr("current")),
        lines.map((x) => /[.。]$/.test(x.short) ? x.short : x.short + ".").join(" "), age(l && l.checked, (when) => tr("checked {when}", { when })));
    }
    if (s.networks) row(tr("networks (ASN)"), mark("ok", tr("loaded")), clean(s.networks), "");
    for (const o of s.log_outputs || []) {
      const st = o.state === "up" ? mark("ok", tr("up")) : o.state === "down" ? mark("bad", tr("down")) : mark("off", tr("waiting"));
      row(tr("log output {name}", { name: clean(o.name) }), st, clean(o.type) + (o.spooled ? ", " + tr("{n} waiting in the spool", { n: fmt(o.spooled) }) : "") +
        (o.state === "down" && o.last_error ? ": " + clean(o.last_error) : ""), "");
    }
    // The lookups turned on: their fields join the query's list while each
    // looks addresses up, and leave it when it does not (off, or off for
    // pseudonymized addresses).
    looked.defs = new Map((s.lookups || []).map((l) => [l.id, l]));
    looked.rows = (s.lookups || []).flatMap((l) => [[l.key, "", tr("found or not_found: whether {service} knew the address", { service: l.title }), "lookup:" + l.id]]
      .concat((l.fields || []).map((f) => [f.key, "", (f.note || f.type) + " (" + l.title + ")", "lookup:" + l.id])));
    for (const l of s.lookups || []) optIn["lookup:" + l.id] = !!l.on;
    const sig = JSON.stringify([looked.rows, (s.lookups || []).map((l) => !!l.on)]);
    if (sig !== looked.sig) {
      looked.sig = sig;
      renderQueryHelp();
    }
    // A pause is the service's word (its allowance for the key), the limit
    // tempeh's own: each says which it is.
    for (const l of s.lookups || []) {
      const today = tr("{n} of {limit} lookups today", { n: fmt(l.lookups_today), limit: fmt(l.daily_limit) });
      row(l.title,
        l.off_why ? mark("warn", tr("off")) : !l.on ? mark("off", tr("off")) : l.paused_until ? mark("warn", tr("used up at {service}", { service: l.title }))
          : l.full ? mark("warn", tr("limit reached")) : mark("ok", tr("on")),
        l.off_why ? clean(l.off_why) : l.on && l.paused_until ? tr("{today}; {service}'s allowance is used up until {when}",{ today, service: l.title, when: whenShort(l.paused_until) }) : today,
        age(l.last_lookup, (when) => tr("last {when}", { when })));
    }
    if (s.history || s.history_off) {
      row(tr("older decisions"), s.history ? mark("ok", tr("on")) : mark("warn", tr("off")), s.history ? tr("read back from {source}", { source: clean(s.history) }) : clean(s.history_off), "");
    }
    $("checks-head").hidden = !rows.length;
    if (!rows.length) {
      $("checks").replaceChildren();
      return;
    }
    // The state and the age are elements: they sort by their words and their time.
    const words = (n) => n && n.textContent ? n.textContent : String(n || "");
    full($("checks"), grid("checks", rows, [
      { key: "what", label: tr("what"), sort: (r) => r.what },
      { key: "state", label: tr("state"), sort: (r) => words(r.state) },
      { key: "holds", label: tr("holds"), cls: "opt", sort: (r) => r.detail },
      { key: "when", label: tr("when"), first: -1, sort: (r) => r.when && r.when.getAttribute ? Date.parse(r.when.getAttribute("datetime")) : null },
    ], (r) => {
      const copy = (n) => n instanceof Node ? n.cloneNode(true) : n; // a row drawn again (a sort, a page) takes its own copy
      return el("tr", { key: r.what },
        el("td", { class: "nowrap wrap-narrow" }, r.what), el("td", { class: "nowrap" }, copy(r.state)),
        el("td", { class: "opt meta checks__detail" }, r.detail), el("td", { class: "nowrap meta" }, copy(r.when)));
    }, { cls: "compact", label: tr("Check pages") }));
  }

  // Where requests go: each address of the main upstream and of the routes,
  // and whether this worker sends it requests.
  function renderAddresses(list, node) {
    $("addresses-head").hidden = !list.length;
    $("addresses-head").textContent = node ? tr("Upstream addresses as worker {worker} sees them", { worker: clean(node) }) : tr("Upstream addresses");
    if (!list.length) {
      $("addresses").replaceChildren();
      return;
    }
    const group = (u) => (u.backend ? "b:" + u.backend : (u.host || "") + " " + (u.route || ""));
    const pool = (u) => list.filter((x) => group(x) === group(u)).length > 1;
    const forCell = (u) => u.backend ? tr("backend {name}", { name: clean(u.backend) })
      : u.host ? [hostCell(u.host), u.route ? " (" + clean(u.route) + ")" : ""] : el("span", { class: "meta" }, tr("every other host"));
    full($("addresses"), grid("addresses", list, [
      { key: "for", label: tr("for"), cls: "opt", sort: (u) => u.backend ? "backend " + u.backend : u.host ? u.host + " " + (u.route || "") : "" },
      { key: "address", label: tr("address"), sort: (u) => u.url },
      { key: "weight", label: tr("weight"), cls: "opt", sort: (u) => u.backup ? -1 : u.weight },
      { key: "health", label: tr("health check"), cls: "opt", sort: (u) => !u.checked ? null : u.healthy ? 0 : 1 },
      { key: "state", label: tr("state"), sort: (u) => u.held ? 1 : u.up ? 0 : 2 },
      allowed.enabled ? actionsCol() : null,
    ], (u) => el("tr", { key: group(u) + " " + u.url },
        el("td", { class: "opt nowrap" }, forCell(u)),
        // On a phone the "for" column goes, and says itself under the address.
        el("td", { class: "fill-wide" }, el("span", { class: "clip mono url-breaks", title: clean(u.url) }, urlParts(u.url)),
          el("span", { class: "narrow-only meta" }, forCell(u))),
        el("td", { class: "opt meta nowrap" }, u.backup ? tr("backup") : pool(u) ? String(u.weight) : ""),
        el("td", { class: "opt nowrap" }, !u.checked ? el("span", { class: "meta" }, tr("none")) : u.healthy ? mark("ok", tr("passes")) : mark("bad", tr("fails"))),
        el("td", { class: "addr-state" }, mark(u.held ? "warn" : u.up ? "ok" : "bad", addressState(u))),
        allowed.enabled ? el("td", { class: "nowrap wrap-narrow" }, addressActions(u)) : null), { cls: "compact", label: tr("Address pages") }));
  }

  // The TLS connections tempeh opens itself, by kind and target: the
  // latest handshake's version and key exchange, classical marked.
  const LINK_KINDS = {
    upstream: tr("upstream"), redis: "Redis", oidc: tr("sign-in (OIDC)"), logs: tr("log shipping"),
    history: tr("older decisions"), lookup: tr("lookup"), report: tr("AbuseIPDB reports"), alert: tr("alerts"),
    edge_push: tr("bans at the CDN"),
  };
  function renderLinks(list, node) {
    $("links-head").hidden = $("links-note").hidden = !list.length;
    $("links-head").textContent = node ? tr("Connections worker {worker} makes", { worker: clean(node) }) : tr("Connections tempeh makes");
    if (!list.length) {
      $("links").replaceChildren();
      return;
    }
    const kind = (l) => Object.hasOwn(LINK_KINDS, l.kind) ? LINK_KINDS[l.kind] : clean(l.kind);
    const kex = (l) => l.pq ? mark("ok", tr("post-quantum")) : mark("warn", tr("classical"));
    full($("links"), grid("links", list, [
      { key: "what", label: tr("what"), sort: kind },
      { key: "to", label: tr("to"), sort: (l) => l.target },
      { key: "tls", label: "TLS", cls: "opt", sort: (l) => l.version + " " + (l.group || "") },
      { key: "kex", label: tr("key exchange"), sort: (l) => (l.pq ? 0 : 1) },
      { key: "at", label: tr("latest"), cls: "opt", sort: (l) => -new Date(l.at).getTime() },
    ], (l) => el("tr", { key: l.kind + " " + l.target },
        el("td", { class: "nowrap" }, kind(l)),
        el("td", { class: "fill-wide" }, el("span", { class: "clip mono", title: clean(l.target) }, l.target ? clean(l.target) : "–")),
        el("td", { class: "opt nowrap meta" }, [l.version ? "TLS " + clean(l.version) : "", l.group ? clean(l.group) : ""].filter(Boolean).join(", ")),
        el("td", { class: "link-kex" }, kex(l)),
        el("td", { class: "opt nowrap meta" }, since(l.at))), { cls: "compact", label: tr("Connection pages") }));
  }

  // What browsers reported failing on the way to the sites (nel), the last
  // 24 hours: how often by host and kind, then the latest. Their word only:
  // anyone can send one.
  const NEL_TYPES = {
    "dns.name_not_resolved": tr("the name did not resolve"), "dns.failed": tr("name resolution failed"),
    "tcp.timed_out": tr("the connection timed out"), "tcp.refused": tr("the connection was refused"), "tcp.reset": tr("the connection was reset"),
    "tcp.closed": tr("the connection was closed"), "tcp.aborted": tr("the connection was aborted"), "tcp.address_unreachable": tr("the address was unreachable"),
    "tls.cert.name_invalid": tr("the certificate is for another name"), "tls.cert.date_invalid": tr("the certificate has expired or is not valid yet"),
    "tls.cert.authority_invalid": tr("the certificate's issuer is not trusted"), "tls.cert.invalid": tr("the certificate is invalid"),
    "tls.protocol.error": tr("the TLS handshake failed"), "tls.version_or_cipher_mismatch": tr("no TLS version or cipher in common"),
    "http.error": tr("an HTTP error status"), "http.protocol.error": tr("the answer broke HTTP"), "http.response.invalid": tr("the answer was invalid"),
    "http.response.redirect_loop": tr("redirects went round in a loop"), "abandoned": tr("the visitor left before the answer"),
  };
  function renderNEL(rep) {
    const head = $("nel-head"), box = $("nel");
    const sum = (rep && rep.summary) || { counts: [], latest: [] };
    head.hidden = !rep || (!rep.enabled && !sum.reports);
    if (head.hidden) {
      box.replaceChildren();
      return;
    }
    const what = (t) => NEL_TYPES[t] ? [el("span", {}, NEL_TYPES[t]), el("span", { class: "fact__sub", translate: "no" }, clean(t))] : el("span", { translate: "no" }, clean(t));
    const note = el("p", { class: "meta" }, rep.enabled
      ? tr("Browsers that have the policy report what failed on the way to the site, also what never reached tempeh. Chrome and Edge do; Firefox and Safari do not. Anyone can send a report: these are counted and shown, never acted on.")
      : tr("nel is off: these came from browsers that still have the policy."));
    if (!sum.counts.length) {
      full(box, note, el("p", { class: "meta" }, tr("No failure reported in the last 24 hours.")));
      return;
    }
    full(box, note,
      grid("nel-counts", sum.counts, [
        { key: "host", label: tr("host"), sort: (c) => c.host },
        { key: "what", label: tr("what failed"), sort: (c) => c.type },
        { key: "count", label: tr("reports"), cls: "num", sort: (c) => c.count },
        { key: "last", label: tr("last"), cls: "opt", sort: (c) => c.last },
      ], (c) => el("tr", { key: c.host + " " + c.type },
        el("td", { class: "nowrap" }, hostCell(c.host)), el("td", {}, what(c.type)),
        el("td", { class: "num" }, fmt(c.count)), el("td", { class: "opt nowrap meta" }, relative(c.last))), { cls: "compact", label: tr("Report pages") }),
      el("h4", { class: "storage-head" }, tr("Latest")),
      grid("nel-latest", sum.latest, [
        { key: "when", label: tr("when"), sort: (e) => e.at },
        { key: "page", label: tr("page"), sort: (e) => e.host + e.url },
        { key: "what", label: tr("what failed"), sort: (e) => e.type },
        { key: "client", label: tr("reported by"), cls: "opt", sort: (e) => e.client },
      ], (e) => el("tr", { key: e.at + e.client + e.url },
        el("td", { class: "nowrap meta" }, relative(e.at)),
        el("td", {}, el("span", { class: "clip mono", title: clean(e.host + e.url), translate: "no" }, clean(e.host + e.url))),
        el("td", {}, what(e.type), e.status ? el("span", { class: "fact__sub" }, tr("status {status}", { status: e.status })) : null,
          e.server_ip ? el("span", { class: "fact__sub", translate: "no" }, tr("at {address}", { address: clean(e.server_ip) })) : null),
        el("td", { class: "opt nowrap" }, el("button", { type: "button", class: "link clip", title: tr("Show this client's decisions"), onclick: () => filterBy("ip", e.client) }, clean(e.client)),
          e.node ? el("span", { class: "fact__sub", translate: "no" }, clean(e.node)) : null)), { cls: "compact", label: tr("Report pages") }),
      sum.capped ? el("p", { class: "meta" }, tr("Counted over the latest {n} reports.", { n: fmt(1000) })) : null);
  }

  // The score thresholds (rules page): what runs for everyone, every host's
  // and the hosts' own (thresholds.hosts); for an admin whose tempeh.yaml
  // tempeh writes, a form for every host or one host that shows, as it is
  // typed, what the rules would have decided over the last day with other
  // thresholds, and saves them into the file.
  const thresholding = { rep: null, editing: false, seq: 0, timer: 0 };
  const TH_KEYS = ["challenge", "tarpit", "block"];
  const thresholdsText = (th) => [th.challenge ? tr("challenge at {n}", { n: fmt(th.challenge) }) : tr("no challenge by score"),
    th.tarpit ? tr("tarpit at {n}", { n: fmt(th.tarpit) }) : tr("no tarpit by score"), tr("block at {n}", { n: fmt(th.block) })].join(", ");
  // A host as the server writes it: lower case, no trailing dot or port.
  const thHost = (s) => s.trim().toLowerCase().replace(/:\d+$/, "").replace(/\.$/, "");
  const thHostOK = (h) => h === "" || /^(\*\.)?[a-z0-9_-]+(\.[a-z0-9_-]+)*$/.test(h) || /^[0-9a-f:.[\]]+$/.test(h);
  // What the form starts from for host: its own entry, else every host's.
  function thTarget(host) {
    const rep = thresholding.rep || { hosts: [] };
    return (host && rep.hosts.find((e) => e.host === host)) || rep;
  }
  function fillThresholds(host) {
    $("th-host").value = host;
    const t = thTarget(host);
    for (const k of TH_KEYS) $("th-" + k).value = String(t[k] || 0);
  }
  const canEdit = () => allowed.admin && writesConfig();
  function renderThresholds(rep) {
    if (!rep) return;
    thresholding.rep = rep;
    const hosts = rep.hosts || [];
    $("thresholds-meta").textContent = thresholdsText(rep) + (hosts.length ? " · " + (hosts.length === 1 ? tr("1 host of its own") : tr("{n} hosts of their own", { n: fmt(hosts.length) })) : "");
    const form = $("thresholds-form"), note = $("thresholds-note");
    form.hidden = !canEdit();
    note.hidden = !allowed.admin || writesConfig();
    if (!note.hidden) note.textContent = tr("tempeh.yaml is not written here ({why}): the thresholds are set there, under thresholds.", { why: clean((allowed.config && allowed.config.why) || "") });
    const own = (e) => e.sets.length === 3 ? tr("all three") : e.sets.map((k) => ({ challenge: tr("challenge"), tarpit: tr("tarpit"), block: tr("block") }[k] || k)).join(", ");
    const box = $("thresholds-hosts");
    if (!hosts.length) {
      box.replaceChildren();
    } else {
      full(box, el("h4", { class: "storage-head" }, tr("Hosts of their own")),
        grid("threshold-hosts", hosts, [
          { key: "host", label: tr("host"), sort: (e) => e.host },
          { key: "th", label: tr("decided by") },
          { key: "own", label: tr("its own"), cls: "opt" },
          canEdit() ? { key: "act", label: "" } : null,
        ], (e) => el("tr", { key: e.host },
          el("td", { class: "nowrap", translate: "no" }, clean(e.host)),
          el("td", {}, thresholdsText(e)),
          el("td", { class: "opt meta" }, own(e)),
          canEdit() ? el("td", { class: "nowrap" }, el("span", { class: "acts" },
            el("button", { type: "button", class: "link", onclick: () => { thresholding.editing = true; fillThresholds(e.host); thresholdsTyped(); $("th-challenge").focus(); } }, tr("change")),
            sureButton(tr("remove"), () => removeHostThresholds(e.host), "th:rm:" + e.host))) : null),
        { cls: "compact", label: tr("Host pages") }));
    }
    const list = $("th-hosts-list");
    if (list) morph(list, [...new Set([...hosts.map((e) => e.host), ...(state.knownHosts || [])])].map((h) => el("option", { key: h, value: h })));
    if (form.hidden || thresholding.editing) return;
    fillThresholds("");
    $("thresholds-preview").replaceChildren();
    $("th-save").disabled = $("th-reset").disabled = true;
  }
  const typedThresholds = () => ({ host: thHost($("th-host").value), ...Object.fromEntries(TH_KEYS.map((k) => [k, Math.trunc(Number($("th-" + k).value) || 0)])) });
  // What is wrong with th, as the server checks it; "" for nothing.
  function thresholdsWrong(th) {
    if (!thHostOK(th.host)) return tr("For: a host name, an address or *.domain, or nothing for every host.");
    if (th.block < 1 || th.block > 10000) return tr("Block is from 1 to 10000.");
    if (th.tarpit < 0 || th.tarpit && th.tarpit >= th.block) return tr("Tarpit is 0 (off) or below block.");
    if (th.challenge < 0 || th.challenge && (th.challenge >= th.block || th.tarpit && th.challenge >= th.tarpit)) return tr("Challenge is 0 (off) or below tarpit and block.");
    return "";
  }
  const ACTION_WORD = { allow: () => tr("let through"), challenge: () => tr("challenged"), tarpit: () => tr("tarpitted"), block: () => tr("blocked"), labyrinth: () => tr("sent into the labyrinth") };
  function renderThresholdsPreview(p) {
    full($("thresholds-preview"), ...thresholdsPreviewNodes(p));
  }
  // What other thresholds would have changed, as POST thresholds/preview
  // answers it: on the thresholds page, and under a proposal of them.
  function thresholdsPreviewNodes(p) {
    if (!p.checked) {
      return [el("p", { class: "meta" }, p.host
        ? tr("No decision of the rules for {host} in the last 24 hours in memory to try them on.", { host: clean(p.host) })
        : tr("No decision of the rules in the last 24 hours in memory to try them on."))];
    }
    const vars = { n: fmt(p.checked), when: relative(p.since), changed: fmt(p.changed), host: clean(p.host || "") };
    const head = p.host
      ? (p.changed ? tr("Of the {n} decisions the rules made for {host} since {when}, {changed} would have ended differently:", vars)
        : tr("Of the {n} decisions the rules made for {host} since {when}, none would have ended differently.", vars))
      : (p.changed ? tr("Of the {n} decisions the rules made since {when}, {changed} would have ended differently:", vars)
        : tr("Of the {n} decisions the rules made since {when}, none would have ended differently.", vars));
    const word = (a) => (ACTION_WORD[a] ? ACTION_WORD[a]() : clean(a));
    const hosts = (thresholding.rep && thresholding.rep.hosts) || [];
    return [el("p", {}, head),
      p.shifts.length ? el("ul", {}, ...p.shifts.map((s) => el("li", {},
        tr("{n} {from}, now {to}", { n: fmt(s.count), from: word(s.from), to: word(s.to) }), " ",
        el("button", { type: "button", class: "link", title: tr("Show some of them"),
          onclick: () => { filterQuery(s.samples.map((id) => "id:" + quoteQ(id)).join(" OR ")); } }, tr("some of them"))))) : null,
      p.partial ? el("p", { class: "meta" }, tr("Stopped early: more decisions than it could go through in time.")) : null,
      el("p", { class: "meta" }, tr("Worked out from the rules that matched each request. A client with a solved challenge is not challenged again; a client's reputation counts up to block."),
        !p.host && hosts.length ? " " + tr("Hosts of their own keep their thresholds.") : "")];
  }
  function thresholdsTyped() {
    thresholding.editing = true;
    const th = typedThresholds(), now = thTarget(th.host);
    const wrong = thresholdsWrong(th), same = TH_KEYS.every((k) => th[k] === (now[k] || 0));
    $("th-reset").disabled = false;
    $("th-save").disabled = !!wrong || same;
    clearTimeout(thresholding.timer);
    if (wrong) {
      full($("thresholds-preview"), el("p", { class: "meta" }, mark("warn", wrong)));
      return;
    }
    if (same) {
      $("thresholds-preview").replaceChildren();
      return;
    }
    const seq = ++thresholding.seq;
    thresholding.timer = setTimeout(async () => {
      try {
        const p = await write("POST", "api/thresholds/preview", JSON.stringify(th));
        if (seq === thresholding.seq) renderThresholdsPreview(p);
      } catch (err) {
        if (seq === thresholding.seq) full($("thresholds-preview"), el("p", { class: "meta" }, mark("warn", clean(err.message))));
      }
    }, 400);
  }
  $("thresholds-form").addEventListener("input", thresholdsTyped);
  // Another host chosen: the form starts from what decides it now.
  $("th-host").addEventListener("change", () => { fillThresholds(thHost($("th-host").value)); thresholdsTyped(); });
  $("th-reset").addEventListener("click", () => {
    thresholding.editing = false;
    thresholding.seq++;
    clearTimeout(thresholding.timer);
    renderThresholds(thresholding.rep);
  });
  $("thresholds-form").addEventListener("submit", (ev) => {
    ev.preventDefault();
    const th = typedThresholds();
    if (thresholdsWrong(th)) return;
    doing(async () => {
      const saved = await write("PUT", "api/thresholds", JSON.stringify(th));
      thresholding.editing = false;
      thresholding.seq++;
      renderThresholds(saved);
    }, () => th.host ? tr("Thresholds for {host} saved: {what}.", { host: clean(th.host), what: thresholdsText(th) }) : tr("Thresholds saved: {what}.", { what: thresholdsText(th) }));
  });
  function removeHostThresholds(host) {
    doing(async () => {
      const saved = await write("DELETE", "api/thresholds/hosts/" + encodeURIComponent(host));
      if (thHost($("th-host").value) === host) thresholding.editing = false;
      renderThresholds(saved);
    }, () => tr("{host} is decided by every host's thresholds again.", { host: clean(host) }));
  }

  // What the sites' pages load, as browsers report it (page_scripts): the
  // new origins first, each a reader can mark the site's.
  const SCRIPT_STATES = {
    new: () => el("span", { class: "badge badge--weak" }, tr("new")),
    pending: () => el("span", { class: "badge" }, tr("too few reports")),
    learned: () => el("span", { class: "badge" }, tr("learned")),
    known: () => el("span", { class: "badge" }, tr("known")),
  };
  function renderPageScripts(rep) {
    const head = $("scripts-head"), box = $("scripts");
    const sites = (rep && rep.sites) || [];
    head.hidden = !rep || (!rep.enabled && !sites.length);
    if (head.hidden) {
      box.replaceChildren();
      return;
    }
    const rows = sites.flatMap((s) => s.entries.map((e) => ({ ...e, site: s })));
    const learning = sites.filter((s) => s.learning);
    const note = el("p", { class: "meta" }, rep.enabled
      ? (rep.sample > 1 ? tr("One HTML page in {n} asks the browser to report every script it runs and every address it sends data to; nothing is blocked.", { n: fmt(rep.sample) })
        : tr("Every HTML page asks the browser to report every script it runs and every address it sends data to; nothing is blocked.")) + " " +
        tr("An origin counts once {confirm} networks reported it: what came while a host was learned is how it is, what comes after is new and alerts (page_script). Anyone can send a report: these are listed, never acted on.", { confirm: fmt(rep.confirm) })
      : tr("page_scripts is off: this is what was reported while it was on."));
    const still = learning.length ? el("p", { class: "meta" }, tr("Still learning:") + " ",
      ...learning.flatMap((s, i) => [i ? ", " : "", el("span", { translate: "no" }, clean(s.host)), " (" + tr("until {when}", { when: relative(s.learned) }) + ")"])) : null;
    // A full inventory: a new origin pushes out an old one. Forged reports
    // may be filling it; an operator can forget what no one marked known.
    const crowded = sites.filter((s) => s.full).map((s) => el("p", { class: "meta" },
      tr("The inventory of {host} is full: each new origin pushes out an old one, the oldest with too few reports first. Forged reports may be filling it.", { host: clean(s.host) }),
      allowed.enabled ? [" ", sureButton(tr("forget its origins not marked known"), () => forgetOrigins({ host: s.host }), "psh:" + s.host)] : null));
    if (!rows.length) {
      full(box, note, still, ...crowded, el("p", { class: "meta" }, tr("No report yet.")));
      return;
    }
    const what = (e) => e.kind === "connect" ? tr("sends to") : tr("runs a script from");
    const origin = (e) => /^[a-z]+:\/\//.test(e.origin)
      ? el("span", { class: "mono", translate: "no" }, ...urlParts(e.origin))
      : el("span", {}, { inline: tr("inline scripts"), eval: tr("eval"), "wasm-eval": tr("WebAssembly compiled at run time"), data: tr("data: addresses"), blob: tr("blob: addresses"), "trusted-types-sink": tr("a Trusted Types sink") }[e.origin] || clean(e.origin));
    const act = (e) => allowed.enabled ? [
      e.state === "new" || e.state === "pending" ? [sureButton(tr("known"), () => knownOrigin(e), "ps:" + e.host + " " + e.kind + " " + e.origin), " "] : null,
      sureButton(tr("forget"), () => forgetOrigins({ host: e.host, kind: e.kind, origin: e.origin }), "psf:" + e.host + " " + e.kind + " " + e.origin)] : null;
    full(box, note, still, ...crowded,
      grid("page-scripts", rows, [
        { key: "host", label: tr("host"), sort: (e) => e.host },
        { key: "origin", label: tr("origin"), sort: (e) => e.kind + " " + e.origin },
        { key: "pages", label: tr("on the pages"), cls: "opt" },
        { key: "reports", label: tr("reports"), cls: "num", sort: (e) => e.count },
        { key: "last", label: tr("last"), cls: "opt", sort: (e) => e.last },
        allowed.enabled ? { key: "act", label: "" } : null,
      ], (e) => el("tr", { key: e.host + " " + e.kind + " " + e.origin },
        el("td", { class: "nowrap" }, hostCell(e.host)),
        el("td", {}, el("span", { class: "fact__sub" }, what(e), " ", SCRIPT_STATES[e.state] ? SCRIPT_STATES[e.state]() : null), origin(e),
          (e.urls || []).length ? el("details", { class: "meta" }, el("summary", {}, e.urls.length === 1 ? tr("1 address") : tr("{n} addresses", { n: fmt(e.urls.length) })),
            ...e.urls.map((u) => el("div", { class: "mono clip", title: clean(u), translate: "no" }, clean(u)))) : null,
          e.by ? el("span", { class: "fact__sub" }, tr("marked known by {who}", { who: clean(e.by) })) : null),
        el("td", { class: "opt" }, ...(e.pages || []).map((p) => el("div", { class: "mono clip", title: clean(p), translate: "no" }, clean(p)))),
        el("td", { class: "num" }, fmt(e.count), el("span", { class: "fact__sub" }, (e.reported_by || 0) === 1 ? tr("1 network") : tr("{n} networks", { n: fmt(e.reported_by || 0) }))),
        el("td", { class: "opt nowrap meta" }, relative(e.last), el("span", { class: "fact__sub" }, tr("first {when}", { when: relative(e.first) }))),
        allowed.enabled ? el("td", { class: "nowrap" }, act(e)) : null), { cls: "compact", label: tr("Script pages") }));
  }

  async function knownOrigin(e) {
    try {
      await write("POST", "api/pagescripts/known", JSON.stringify({ host: e.host, kind: e.kind, origin: e.origin }));
    } catch (err) {
      say(clean(err.message), true);
      return;
    }
    say(tr("{origin} is {host}'s now: no longer new.", { origin: clean(e.origin), host: clean(e.host) }));
    await refresh();
  }

  // Forgets an origin, or a host's origins no one marked known, on every
  // worker: reported again, an origin is new.
  async function forgetOrigins(what) {
    let got;
    try {
      got = await write("POST", "api/pagescripts/forget", JSON.stringify(what));
    } catch (err) {
      say(clean(err.message), true);
      return;
    }
    say(what.origin
      ? tr("{origin} is forgotten on {host}: reported again, it is new.", { origin: clean(what.origin), host: clean(what.host) })
      : tr("{n} origins of {host} forgotten; those marked known stay.", { n: fmt((got && got.forgotten) || 0), host: clean(what.host) }));
    await refresh();
  }

  // An address that may break after its / . and :, never inside a name.
  const urlParts = (s) => clean(s).replace(/(:\/\/|[/.]|:(?!\/))/g, "$1\u0000").split("\u0000").filter(Boolean)
    .flatMap((p, i, all) => (i < all.length - 1 ? [p, el("wbr")] : [p]));

  // What an address does now: in use (warming up, with requests in flight),
  // drained or draining, in maintenance, or left out and why.
  function addressState(u) {
    const flight = u.in_flight ? ", " + tr("{n} in flight", { n: fmt(u.in_flight) }) : "";
    if (u.held) {
      const h = u.held;
      const what = h.state === "drain" ? (u.in_flight ? tr("draining") + flight : tr("drained")) : tr("in maintenance") + flight;
      const meta = [h.by ? tr("by {who}", { who: h.by }) : "", since(h.since), h.until ? tr("until {when}", { when: relative(h.until) }) : "", h.reason].filter(Boolean).join(", ");
      return [what, meta ? el("span", { class: "meta" }, " (" + clean(meta) + ")") : null];
    }
    if (!u.up) {
      return [tr("left out"), u.why || u.until ? el("span", { class: "meta" }, " (" + clean([u.why, u.until ? tr("tried again {when}", { when: relative(u.until) }) : ""].filter(Boolean).join(", ")) + ")") : null];
    }
    const conns = (u.conns_new || 0) + (u.conns_reused || 0);
    const reuse = conns ? el("span", { class: "meta" }, " (" + tr("{p} of {n} connections kept open", { p: pct(u.conns_reused, conns), n: fmt(conns) }) + ")") : null;
    return [tr("in use") + (u.warming ? ", " + tr("warming up ({p}%)", { p: u.warming }) : "") + flight, reuse];
  }

  // Drain, maintenance and ready for an address, on every worker and in
  // every upstream that has it.
  function addressActions(u) {
    const a = u.address;
    if (!a) return null;
    if (u.held) {
      return el("span", { class: "acts acts--roomy" }, u.held.state === "drain" ? sureButton(tr("maintenance"), () => holdServer(a, "maintenance"), "srv:m:" + a) : null,
        sureButton(tr("ready"), () => holdServer(a, "ready"), "srv:r:" + a));
    }
    // Wrapped onto two lines on a phone: far enough apart that one's hit
    // area does not lie over the other's.
    return el("span", { class: "acts acts--roomy" }, sureButton(tr("drain"), () => holdServer(a, "drain"), "srv:d:" + a),
      sureButton(tr("maintenance"), () => holdServer(a, "maintenance"), "srv:m:" + a));
  }

  // The last address of an upstream that takes new requests is held only
  // when asked again: the answer says what it would leave, a second press
  // within 15 seconds does it.
  const forcing = new Map();
  async function holdServer(address, state) {
    const key = address + " " + state, force = (forcing.get(key) || 0) > Date.now();
    forcing.delete(key);
    const done = {
      drain: () => tr("{address} drained: it takes no new requests but those of visitors stuck to it.", { address: clean(address) }),
      maintenance: () => tr("{address} is in maintenance: it takes no requests.", { address: clean(address) }),
      ready: () => tr("{address} takes requests again.", { address: clean(address) }),
    }[state];
    try {
      await write("POST", "api/servers", JSON.stringify({ address, state, force,
        reason: "from the dashboard" + (allowed.user ? ", " + allowed.user : "") }));
    } catch (err) {
      if (/send force/i.test(err.message)) {
        forcing.set(key, Date.now() + 15000);
        say(clean(err.message.replace(/Send force to hold it anyway\.?$/i, tr("Press it again within 15 seconds to do it anyway."))), true);
        return false;
      }
      say(clean(err.message), true);
      return false;
    }
    say(done());
    await refresh();
    return true;
  }

  // ---- integrations: alerts ---------------------------------------------------

  // Where alerts go and which. The server, the destinations and the key are
  // secrets: the page never gets them back, only whether they are set and
  // where from. An empty field keeps what is set; "take out" removes what
  // the dashboard set.
  const alerting = { rep: null, take: new Set(), editing: false };
  const FROM = { env: tr("set by the environment"), dashboard: tr("set here"), "tempeh.yaml": tr("set in tempeh.yaml") };
  const ENV = { server: "TEMPEH_APPRISE_URL", dests: "TEMPEH_APPRISE_URLS" };

  function renderAlerts(rep) {
    alerting.rep = rep;
    const failing = rep.last_failure && (!rep.last_sent || Date.parse(rep.last_failure.at) > Date.parse(rep.last_sent));
    // The state alone: the server is in the form below.
    $("alerts-state").replaceChildren(!rep.on ? mark("off", tr("off: no Apprise server"))
      : failing ? mark("bad", tr("the last delivery failed")) : mark("ok", tr("on")));
    const item = (k, ...v) => el("div", {}, el("dt", {}, k), el("dd", {}, v));
    const dests = (n) => (n === 1 ? tr("{n} destination", { n: fmt(n) }) : tr("{n} destinations", { n: fmt(n) }));
    full($("alerts-facts"),
      item(tr("sent"), fmt(rep.sent), rep.last_sent ? el("span", { class: "fact__sub" }, tr("last {when}", { when: relative(rep.last_sent) })) : null),
      item(tr("failed"), fmt(rep.failed), rep.last_failure ? el("span", { class: "fact__sub" }, clean(rep.last_failure.err)) : null),
      rep.dropped ? item(tr("dropped"), mark("warn", fmt(rep.dropped))) : null,
      item(tr("to"), rep.key_set ? (rep.tag ? tr("the server's configuration, tag {tag}", { tag: clean(rep.tag) }) : tr("the server's configuration"))
        : rep.destinations ? dests(rep.destinations) : tr("the server's own destinations")));
    // The form shows what is set, unless someone is typing in it.
    if (alerting.editing) return;
    const secret = (id, set, from, what, envName) => {
      const input = $("alerts-" + id), clear = $("alerts-" + id + "-clear"), note = $("alerts-" + id + "-note");
      const byEnv = from === "env";
      input.disabled = byEnv;
      input.value = "";
      if (id === "server") input.placeholder = set ? clean(rep.server) : "http://apprise:8000";
      if (id === "dests") input.placeholder = set ? tr("{what}, kept secret: type to replace", { what }) : "ntfy://ntfy.sh/my-topic\ndiscord://webhook_id/webhook_token";
      if (id === "key") input.placeholder = set ? tr("set, kept secret: type to replace") : tr("none");
      clear.hidden = from !== "dashboard";
      if (note) note.textContent = byEnv ? tr("Set by {variable}: change it there.", { variable: envName }) : set ? FROM[from] || "" : "";
    };
    secret("server", rep.on, rep.server_from, "", ENV.server);
    secret("dests", rep.destinations > 0, rep.destinations_from, dests(rep.destinations), ENV.dests);
    secret("key", rep.key_set, rep.key_from, "", "");
    $("alerts-tag").value = rep.tag || "";
    $("alerts-events").replaceChildren(...rep.kinds.map((k) => el("label", { class: "alerts-event" },
      el("input", { type: "checkbox", value: k.kind, checked: rep.events.includes(k.kind) }),
      el("span", {}, k.kind.replace("_", " ")), el("span", { class: "meta" }, clean(I18N.lang === "en" ? k.means : ALERT_MEANS[k.kind] || k.means)))));
    const batch = $("alerts-batch");
    if (![...batch.options].some((o) => o.value === rep.batch)) batch.append(el("option", { value: rep.batch }, rep.batch));
    batch.value = rep.batch;
    $("alerts-attack").value = rep.attack_blocks_per_min;
    // Events, tag, batch and threshold live in tempeh.yaml.
    for (const n of [$("alerts-tag"), batch, $("alerts-attack"), ...$("alerts-events").querySelectorAll("input")]) n.disabled = !rep.writes;
    $("alerts-file-note").hidden = rep.writes;
    $("alerts-file-note").textContent = rep.writes ? "" : tr("tempeh.yaml is not written here ({why}): which events, the tag, the gathering and the threshold are set there, under notify.", { why: clean(rep.why || "") });
    $("alerts-test").disabled = !rep.on;
    alerting.take.clear();
  }

  // Typing in the form keeps a refresh from writing over it.
  $("alerts-form").addEventListener("input", () => { alerting.editing = true; });
  for (const id of ["server", "dests", "key"]) {
    $("alerts-" + id + "-clear").addEventListener("click", () => {
      alerting.take.add(id);
      $("alerts-" + id).value = "";
      $("alerts-" + id).placeholder = tr("taken out when you save");
      $("alerts-" + id + "-clear").hidden = true;
      alerting.editing = true;
    });
  }
  $("alerts-form").addEventListener("submit", (ev) => {
    ev.preventDefault();
    const rep = alerting.rep;
    if (!rep) return;
    const body = {};
    const server = $("alerts-server").value.trim(), dests = $("alerts-dests").value.trim(), key = $("alerts-key").value.trim();
    if (server || alerting.take.has("server")) body.server = server;
    if (dests || alerting.take.has("dests")) body.destinations = dests.split("\n").map((s) => s.trim()).filter(Boolean);
    if (key || alerting.take.has("key")) body.key = key;
    if (rep.writes) {
      body.tag = $("alerts-tag").value.trim();
      body.events = [...$("alerts-events").querySelectorAll("input:checked")].map((i) => i.value);
      body.batch = $("alerts-batch").value;
      body.attack_blocks_per_min = Number($("alerts-attack").value) || 0;
    }
    doing(async () => {
      const saved = await write("PUT", "api/notify", JSON.stringify(body));
      alerting.editing = false; // saved: the form shows what is set now
      renderAlerts(saved);
    }, tr("Alerts saved."));
  });
  $("alerts-test").addEventListener("click", async () => {
    const b = $("alerts-test");
    b.disabled = true;
    try {
      renderAlerts(await write("POST", "api/notify/test"));
      say(tr("Test sent: Apprise took it. Check the destinations."));
    } catch (err) {
      say(tr("The test did not go through: {error}", { error: clean(err.message) }), true);
    } finally {
      b.disabled = !(alerting.rep && alerting.rep.on);
    }
  });

  // What a lookup said of an address, in words: not found, or its fields
  // that hold something (a list's first 8), each a filter where the log
  // system holds the field whole; with a link to the address's page at the
  // service (only for a real address: a pseudonym is nobody's).
  function lookupSays(id, l, ip) {
    const d = looked.defs.get(id);
    const link = d && d.page && /^[0-9a-f.:]+$/i.test(ip || "") ? [" ", outLink(d.page.replace("{ip}", encodeURIComponent(ip)), tr("at {service}", { service: d.title }))] : null;
    if (!l.found) return el("span", { class: "acts" }, mark("off", tr("knows nothing of the address")), link);
    const parts = [];
    for (const f of (d && d.fields) || Object.keys(l.values || {}).map((name) => ({ name }))) {
      let v = (l.values || {})[f.name];
      if (v == null || v === "" || (Array.isArray(v) && !v.length)) continue;
      if (Array.isArray(v)) v = v.slice(0, 8).join(", ") + (v.length > 8 ? " " + tr("+{n} more", { n: v.length - 8 }) : "");
      const text = clean(f.name + " " + (v === true ? tr("yes") : v === false ? tr("no") : String(v)));
      const filterable = f.key && (f.type === "bool" || f.type === "int" || f.type === "count" || f.type === "float" || (f.type === "string" && f.enum && f.enum.length));
      parts.push(parts.length ? ", " : null, filterable
        ? el("button", { type: "button", class: "link", title: tr("Show decisions with this answer"), onclick: () => filterQuery(f.key + ":" + quoteQ(String(l.values[f.name]))) }, text)
        : text);
    }
    return el("span", { class: "acts" }, parts.length ? parts : tr("found, nothing more to say"), link);
  }

  // ---- integrations: address lists ------------------------------------------

  // The lists the services' definitions offer (api/services), as the form
  // offers them: <service>/<list> to its list and its service. The list's
  // name is what rules ask about ("tor" in client.feeds).
  const feeding = { names: [], presets: new Map(), services: new Map() };

  // ---- integrations: lookups ----------------------------------------------------

  // A card for each service whose definition has a lookup: how it stands,
  // turning it on, its limits, what rules read, and checking one address.
  // While someone is in a card, a refresh renews only its figures.
  // A mark with the word or two it has in the integrations list (intEntries).
  const briefly = (m, brief) => { m.dataset.brief = brief; return m; };
  // Off for a reason the server gives; one that wants a key says so in the list.
  const offWhy = (why) => { const m = mark("warn", tr("off: {why}", { why })); return /needs .*key/i.test(why) ? briefly(m, tr("needs a key")) : m; };

  function lookupState(l) {
    if (l.off_why) return offWhy(l.off_why);
    if (!l.enabled) return mark("off", tr("off"));
    if (l.paused_until) return briefly(mark("warn", tr("on, {service}'s allowance used up until {when}", { service: l.title, when: whenShort(l.paused_until) })), tr("used up"));
    if (l.full) return briefly(mark("warn", tr("on, today's lookups used up")), tr("used up"));
    if (l.last_failure && (!l.last_lookup || Date.parse(l.last_failure.at) > Date.parse(l.last_lookup))) return mark("bad", tr("the last lookup failed"));
    return mark("ok", tr("on"));
  }

  function lookupFacts(l) {
    const item = (k, ...v) => el("div", {}, el("dt", {}, k), el("dd", {}, v));
    return [
      item(tr("today"), tr("{n} of {limit}", { n: fmt(l.lookups_today || 0), limit: fmt(l.daily_limit) }), el("span", { class: "fact__sub" }, tr("lookups, all workers together with Redis"))),
      l.allowance ? item(tr("left at {service}", { service: l.title }), tr("{n} of {limit}", { n: fmt(l.allowance.remaining), limit: fmt(l.allowance.limit) }), el("span", { class: "fact__sub" }, tr("until {when}", { when: whenShort(l.allowance.reset) }))) : null,
      item(tr("known"), fmt(l.cached || 0), el("span", { class: "fact__sub" }, tr("addresses, for {time}", { time: shortDuration(l.cache) }))),
      l.waiting ? item(tr("waiting"), fmt(l.waiting)) : null,
      l.skipped ? item(tr("spared"), fmt(l.skipped), el("span", { class: "fact__sub" }, tr("suspicious clients not looked up: the answer would change nothing"))) : null,
      item(tr("last"), l.last_lookup ? relative(l.last_lookup) : tr("none yet"), l.last_failure ? el("span", { class: "fact__sub" }, clean(l.last_failure.err)) : null),
    ];
  }

  // Cards someone changed and has not saved, what each card's last check
  // found (a function, so a new rendering builds its own nodes), and the
  // latest report per service. A card's handlers are its first rendering's
  // (morph() keeps the form and its onsubmit), so they read the settings
  // from now, never from the report they were made with.
  const lookingUp = { editing: new Set(), said: new Map(), now: new Map() };

  function renderLookups(rep) {
    const list = rep.lookups || [];
    lookingUp.now = new Map(list.map((l) => [l.id, l]));
    if (!rep.writes) lookingUp.editing.clear(); // nothing to save: the cards say where to set it
    $("lookups-meta").textContent = list.length ? tr("{n} of {total} on", { n: fmt(list.filter((l) => l.on).length), total: fmt(list.length) }) : "";
    const box = $("lookups");
    if (box.contains(document.activeElement) || list.some((l) => lookingUp.editing.has(l.id))) {
      for (const l of list) {
        const s = $("lk-state-" + l.id), f = $("lk-facts-" + l.id);
        if (s) s.replaceChildren(lookupState(l));
        if (f) f.replaceChildren(...lookupFacts(l).filter(Boolean));
      }
      return;
    }
    if (!list.length) {
      empty(box, tr("No service has a lookup."), tr("A definition in integrations.dir may add one."));
      return;
    }
    full(box, ...list.map((l) => {
      const enabled = el("input", { type: "checkbox", checked: l.enabled, disabled: !rep.writes });
      const limit = el("input", { class: "input input--short", type: "number", min: "0", max: "1000000", step: "1", inputmode: "numeric", value: String(l.daily_limit), disabled: !rep.writes, "aria-label": tr("lookups a day") });
      const score = el("input", { class: "input input--short", type: "number", min: "0", max: "1000", step: "1", inputmode: "numeric", value: String(l.min_score), disabled: !rep.writes, "aria-label": tr("or from a score of") });
      const cache = el("select", { class: "select", disabled: !rep.writes, "aria-label": tr("keep an answer") },
        [["6h0m0s", tr("6 hours")], ["24h0m0s", tr("1 day")], ["168h0m0s", tr("1 week")]].concat([["6h0m0s", "24h0m0s", "168h0m0s"].includes(l.cache) ? [] : [[l.cache, shortDuration(l.cache)]]])
          .map(([v, t]) => el("option", { value: v, selected: v === l.cache }, t)));
      // Only what was changed goes, so a default left alone stays out of
      // tempeh.yaml; an emptied number field is left as it was.
      const changes = () => {
        const cur = lookingUp.now.get(l.id) || l, body = {};
        if (enabled.checked !== cur.enabled) body.enabled = enabled.checked;
        if (limit.value !== "" && +limit.value !== cur.daily_limit) body.daily_limit = +limit.value;
        if (score.value !== "" && +score.value !== cur.min_score) body.min_score = +score.value;
        if (cache.value !== cur.cache) body.cache = cache.value;
        return body;
      };
      // Editing ends with a save, or when the form says what tempeh has again.
      const edited = () => {
        if (Object.keys(changes()).length) lookingUp.editing.add(l.id);
        else lookingUp.editing.delete(l.id);
      };
      const save = (ev) => {
        ev.preventDefault();
        const body = changes();
        doing(async () => {
          await write("PUT", "api/lookups/" + encodeURIComponent(l.id), JSON.stringify(body));
          lookingUp.editing.delete(l.id);
        }, tr("{service}'s lookups are saved.", { service: l.title }));
      };
      const ip = el("input", { class: "input input--short", type: "text", autocomplete: "off", spellcheck: "false", placeholder: "203.0.113.7", "aria-label": tr("an address to check") });
      const said = lookingUp.said.get(l.id);
      const out = el("span", { class: "meta", role: "status", "aria-live": "polite" }, said ? said() : null);
      const tell = (build) => {
        lookingUp.said.set(l.id, build);
        out.replaceChildren(...[build()].flat(Infinity).filter(Boolean));
      };
      const check = async (ev) => {
        ev.preventDefault();
        out.textContent = tr("asking…");
        try {
          const r = await write("POST", "api/lookups/" + encodeURIComponent(l.id) + "/check", JSON.stringify({ ip: ip.value.trim() }));
          const vals = Object.entries(r.values || {}).map(([k, v]) => k + " " + (Array.isArray(v) ? "[" + v.join(", ") + "]" : String(v)));
          tell(() => [r.found ? clean(vals.join(", ")) : tr("nothing known of {address}", { address: clean(r.ip) }),
            l.page ? [" ", outLink(l.page.replace("{ip}", encodeURIComponent(r.ip)), tr("at {service}", { service: l.title }))] : null]);
        } catch (err) {
          const msg = clean(err.message);
          tell(() => msg);
        }
      };
      return el("article", { class: "lookup", key: l.id, "data-service": l.id },
        el("div", { class: "head" }, el("h3", {}, l.site ? outLink(l.site, l.title) : clean(l.title)), el("p", { class: "sync", id: "lk-state-" + l.id }, lookupState(l))),
        l.note ? el("p", { class: "meta" }, clean(l.note)) : null,
        l.license ? el("p", { class: "meta" }, clean(l.license)) : null,
        el("div", { class: "int-cols" },
        el("aside", { class: "int-side", "aria-label": tr("What {service} said", { service: l.title }) }, el("dl", { class: "facts facts--grid", id: "lk-facts-" + l.id }, lookupFacts(l))),
        el("div", { class: "int-main" },
        el("form", { class: "alerts-form", novalidate: true, onsubmit: save, oninput: edited },
          el("label", { class: "alerts-event" }, enabled, el("span", {}, tr("look suspicious clients up")),
            el("span", { class: "meta" }, l.needs_key && !l.key_set ? [trn("needs {service}'s key: set it under {keys}.", { service: l.title, keys: keysLink() }), " "] : null,
              l.ipv4_only ? tr("Their addresses go to {service} (IPv4 ones only).", { service: l.title }) : tr("Their addresses go to {service}.", { service: l.title }))),
          el("div", { class: "field-row alerts-pair" },
            el("span", { class: "field" }, el("span", { class: "field__label" }, tr("lookups a day")), limit),
            el("span", { class: "field" }, el("span", { class: "field__label" }, tr("or from a score of")), score),
            el("span", { class: "field" }, el("span", { class: "field__label" }, tr("keep an answer")), cache)),
          rep.writes ? el("div", { class: "field-row" }, el("button", { type: "submit", class: "btn" }, tr("save")))
            : el("p", { class: "meta" }, tr("tempeh.yaml is not written here ({why}): set {key} there.", { why: clean(rep.why || ""), key: "lookups." + clean(l.id) }))),
        el("p", { class: "meta" }, trn("Rules read {known}, {fields}", { known: el("code", {}, "client.lookups." + l.id + ".known"),
          fields: l.fields.flatMap((f, i) => [i ? ", " : "", el("code", { title: f.type + (f.note ? ": " + f.note : "") }, f.name)]) })),
        el("form", { class: "field-row gn-check", novalidate: true, onsubmit: check },
          el("span", { class: "field__label" }, tr("check an address now")), ip, el("button", { type: "submit", class: "btn" }, tr("check")), out))));
    }));
    showInt();
  }

  // ---- integrations: the list beside the one open ----------------------------

  // Each integration once, with its state as its own block says it, and
  // only those this person sees (the admins' are hidden from the others).
  // The lookup whose service the reports go to, and whether both are shown.
  const REPORTS_LOOKUP = "lookup:abuseipdb";
  function reportsWithLookup() {
    return !$("reports-block").hidden && !$("lookups-block").hidden && lookingUp.now.has("abuseipdb");
  }

  function intEntries() {
    const out = [];
    const add = (id, name, block, state) => { if (!$(block).hidden) out.push({ id, name, state }); };
    // A list line holds a word or two: the block's head says the rest. A
    // mark says its own (data-brief, in the page's language), else the
    // words before the first colon or comma.
    const short = (n) => {
      if (n.nodeType !== 1 || !n.classList.contains("mark")) return n;
      const words = n.lastElementChild;
      if (words) words.textContent = n.dataset.brief || words.textContent.split(/[:,]/)[0];
      return n;
    };
    const said = (id) => [...$(id).childNodes].map((n) => short(n.cloneNode(true)));
    add("alerts", tr("Alerts"), "alerts-block", said("alerts-state"));
    for (const l of lookingUp.now.values()) add("lookup:" + l.id, l.title, "lookups-block", [short(lookupState(l))]);
    // Reports go to AbuseIPDB: with its lookup they share its page.
    if (!reportsWithLookup()) add("reports", tr("Reports to AbuseIPDB"), "reports-block", said("reports-state"));
    add("keys", tr("Service keys"), "keys-block", [$("keys-meta").textContent]);
    add("feeds", tr("Address lists"), "feeds-block", [$("feeds-meta").textContent.split(",")[0]]);
    return out;
  }

  // The list: a link each, the open one marked; the first opens when none
  // is picked or the one picked is gone.
  function renderIntList() {
    const list = intEntries();
    if (state.int === "reports" && reportsWithLookup()) state.int = REPORTS_LOOKUP; // a link from before they shared it
    if (list.length && !list.some((e) => e.id === state.int)) state.int = list[0].id;
    // The lookups under one name, as their pane heads them.
    const label = (e, i) => e.id.startsWith("lookup:") && !(list[i - 1] && list[i - 1].id.startsWith("lookup:"))
      ? el("li", { key: "label:lookups", class: "int-list__label" }, tr("lookups")) : null;
    full($("int-list"), el("ul", { class: "int-list__items" }, list.flatMap((e, i) => [label(e, i), el("li", { key: e.id, "data-group": e.id.startsWith("lookup:") ? "lookup" : null },
      el("a", {
        class: "int-item", href: "?page=settings&sec=integrations&int=" + encodeURIComponent(e.id),
        "aria-current": e.id === state.int ? "true" : null,
        onclick: (ev) => {
          if (ev.metaKey || ev.ctrlKey || ev.shiftKey || ev.button === 1) return; // a new tab gets its own
          ev.preventDefault();
          pickInt(e.id);
        },
      }, el("span", { class: "int-item__name" }, clean(e.name)), el("span", { class: "int-item__state" }, ...e.state)))]).filter(Boolean)));
    showInt();
  }

  // "service keys" in a sentence opens them, as their line in the list does.
  function keysLink() {
    return el("a", {
      href: "?page=settings&sec=integrations&int=keys",
      onclick: (ev) => {
        if (ev.metaKey || ev.ctrlKey || ev.shiftKey || ev.button === 1) return;
        ev.preventDefault();
        pickInt("keys");
      },
    }, tr("service keys"));
  }

  function pickInt(id) {
    if (id === state.int) return;
    state.int = id;
    syncURL();
    renderIntList();
    const open = document.querySelector(".int-block[data-open]");
    if (open && open.getBoundingClientRect().top < 0) open.scrollIntoView({ block: "start" }); // its head, not the middle of the last one
  }

  // Only the integration picked is shown; of the lookups, its service alone.
  function showInt() {
    const [kind, svc] = state.int.split(":");
    const reports = kind === "reports" || (state.int === REPORTS_LOOKUP && reportsWithLookup());
    for (const b of document.querySelectorAll(".int-block")) {
      b.toggleAttribute("data-open", b.dataset.int === (kind === "lookup" ? "lookups" : kind) || (b.dataset.int === "reports" && reports));
    }
    for (const a of document.querySelectorAll("#lookups .lookup")) a.hidden = kind !== "lookup" || a.dataset.service !== svc;
  }

  // ---- integrations: reports to AbuseIPDB ------------------------------------

  // How reporting stands, its settings, the rules it reports and the latest
  // outcomes. Saving sends only what changed; while someone is in a form
  // (or filled it in and did not send it), a refresh renews only the figures.
  const reporting = { editing: false, rep: null, held: new Set(), drawn: false };

  // What a report says, as the server writes it (report.Comment and
  // report.ByHandComment): in English, as AbuseIPDB shows it to everyone.
  const oneLine = (s) => s.trim().split(/\s+/).filter(Boolean).join(" ");
  const ruleComment = (text) => "Rule title: request blocked by a self-hosted web application gateway (tempeh)" + (oneLine(text) ? ". " + oneLine(text) : "");
  const handComment = (own, text) => (oneLine(own) ? oneLine(own) + ": reported" : "Reported") + " by hand from a self-hosted web application gateway (tempeh)" + (oneLine(text) ? ". " + oneLine(text) : "");

  // AbuseIPDB's categories as checkboxes, by the names tempeh.yaml takes.
  function categoryPicker(all, label) {
    const boxes = all.map((c) => el("input", { type: "checkbox", value: c }));
    return {
      node: el("fieldset", { class: "alerts-events" }, el("legend", { class: "field__label" }, label),
        el("div", { class: "rp-cats" }, all.map((c, i) => el("label", { class: "rp-cat" }, boxes[i], el("span", {}, c))))),
      values: () => boxes.filter((b) => b.checked).map((b) => b.value),
      clear: () => boxes.forEach((b) => { b.checked = false; }),
    };
  }

  // A form that holds the page still while it has something in it.
  const holdWhile = (name, filled) => () => {
    if (filled()) reporting.held.add(name); else reporting.held.delete(name);
  };

  const setReportRules = (rules, done) => doing(async () => {
    await write("PUT", "api/reports/abuseipdb", JSON.stringify({ rules }));
    reporting.held.delete("map");
    reporting.drawn = true; // its own change: drawn anew, though a button of it has the focus
  }, done);

  function reportState(r) {
    if (r.off_why) return offWhy(r.off_why);
    if (!r.enabled) return mark("off", tr("off"));
    const st = r.status || {};
    if (st.paused_until) return briefly(mark("warn", tr("paused until {when}", { when: whenShort(st.paused_until) })), tr("paused"));
    if (st.full) return briefly(mark("warn", tr("today's reports used up")), tr("used up"));
    return r.dry_run ? mark("warn", tr("dry run: nothing sent")) : mark("ok", tr("reporting"));
  }

  function reportFacts(r) {
    const st = r.status || {}, item = (k, ...v) => el("div", {}, el("dt", {}, k), el("dd", {}, v));
    return [
      item(r.dry_run ? tr("would have reported today") : tr("reported today"), tr("{n} of {limit}", { n: fmt(st.today || 0), limit: fmt(r.daily_limit) })),
      item(tr("since this worker started"), tr("{reported} reported, {skipped} left out, {failed} failed", { reported: fmt(st.reported || 0), skipped: fmt(st.skipped || 0), failed: fmt(st.failed || 0) })),
      st.by_hand ? item(tr("reported by hand since it started"), fmt(st.by_hand)) : null,
      item(tr("per address"), tr("once in {time}", { time: shortDuration(r.cooldown) })),
    ].filter(Boolean);
  }

  const RESULT_MARK = { reported: "ok", dry_run: "warn", skipped: "off", failed: "bad" };

  function renderReports(r) {
    reporting.rep = r;
    $("reports-state").replaceChildren(reportState(r));
    const box = $("reports");
    const drawn = reporting.drawn;
    reporting.drawn = false;
    // A form someone filled in holds the page, also after a change of its own:
    // only a button that has the focus is drawn over (drawn).
    if (reporting.editing || reporting.held.size || (!drawn && box.contains(document.activeElement))) {
      const f = $("rp-facts");
      if (f) f.replaceChildren(...reportFacts(r));
      return;
    }
    const cats = r.categories || [];
    const enabled = el("input", { type: "checkbox", checked: r.enabled, disabled: !r.writes });
    const dry = el("input", { type: "checkbox", checked: r.dry_run, disabled: !r.writes });
    const limit = el("input", { class: "input input--short", type: "number", min: "0", max: "50000", step: "1", inputmode: "numeric", value: String(r.daily_limit), disabled: !r.writes, "aria-label": tr("reports a day") });
    const said = el("q", {}, ruleComment(r.text || ""));
    const comment = el("input", { class: "input input--wide", type: "text", maxlength: "300", value: r.text || "", disabled: !r.writes, placeholder: tr("such as: contact abuse@example.com"), "aria-label": tr("text after the rule's title") });
    const changes = () => {
      const cur = reporting.rep || r, body = {};
      if (enabled.checked !== cur.enabled) body.enabled = enabled.checked;
      if (dry.checked !== cur.dry_run) body.dry_run = dry.checked;
      if (limit.value !== "" && +limit.value !== cur.daily_limit) body.daily_limit = +limit.value;
      if (comment.value.trim() !== (cur.text || "")) body.comment = comment.value.trim();
      return body;
    };
    const save = (ev) => {
      ev.preventDefault();
      const body = changes();
      doing(async () => {
        await write("PUT", "api/reports/abuseipdb", JSON.stringify(body));
        reporting.editing = false;
        reporting.drawn = true;
      }, body.dry_run === false ? tr("Reports to AbuseIPDB are sent from now on.") : tr("Reporting saved."));
    };
    const rules = r.rules || [];
    const maps = r.mappings || [];
    const recent = (r.status || {}).recent || [];
    // With Redis the list holds every worker's outcomes: which one, once there are two.
    const nodes = new Set(recent.map((o) => o.node || "")).size > 1;
    // The outcomes as words: reported, dry run, skipped and failed come from the server.
    const RESULT = { reported: tr("reported"), dry_run: tr("dry run"), skipped: tr("skipped"), failed: tr("failed") };
    full(box,
      el("div", { class: "int-cols" },
      el("aside", { class: "int-side", "aria-label": tr("What reporting did") }, el("dl", { class: "facts facts--grid", id: "rp-facts" }, reportFacts(r))),
      el("div", { class: "int-main" },
      el("form", { class: "alerts-form", novalidate: true, onsubmit: save, oninput: () => { reporting.editing = Object.keys(changes()).length > 0; said.textContent = ruleComment(comment.value); } },
        el("label", { class: "alerts-event" }, enabled, el("span", {}, tr("report enforced blocks for an attack")),
          el("span", { class: "meta" }, tr("Needs AbuseIPDB's key under service keys: the same one its lookups take."))),
        el("label", { class: "alerts-event" }, dry, el("span", {}, tr("dry run")),
          el("span", { class: "meta" }, tr("Decide as for a report, check the address, count it, and send nothing: watch what it would report first."))),
        el("div", { class: "field-row alerts-pair" },
          el("span", { class: "field" }, el("span", { class: "field__label" }, tr("reports a day")), limit)),
        el("div", { class: "field-row" },
          el("span", { class: "field rp-wide" }, el("span", { class: "field__label" }, tr("text after the rule's title")), comment)),
        el("p", { class: "meta" }, trn("A report says: {comment}", { comment: said })),
        r.writes ? el("div", { class: "field-row" }, el("button", { type: "submit", class: "btn" }, tr("save")))
          : el("p", { class: "meta" }, tr("tempeh.yaml is not written here ({why}): set {key} there.", { why: clean(r.why || ""), key: "reports.abuseipdb" }))))),
      el("h3", {}, tr("Rules it reports")),
      rules.length ? el("div", { class: "table-wrap" }, el("table", { class: "compact" },
        el("thead", {}, el("tr", {}, el("th", { scope: "col" }, tr("rule")), el("th", { scope: "col" }, tr("as")), el("th", { scope: "col", class: "opt" }, tr("from")),
          r.writes ? el("th", { scope: "col" }, el("span", { class: "visually-hidden" }, tr("change"))) : null)),
        el("tbody", {}, rules.map((x) => el("tr", { key: x.id },
          el("td", {}, clean(x.id), x.title ? el("span", { class: "fact__sub" }, clean(x.title)) : null,
            x.mode !== "enforce" || x.action !== "block" ? el("span", { class: "fact__sub" }, mark("off", x.mode !== "enforce" ? tr("in {mode}: reported once enforced", { mode: x.mode }) : tr("does not block: not reported"))) : null),
          el("td", {}, clean((x.categories || []).join(", "))),
          el("td", { class: "opt meta" }, clean(x.from)),
          r.writes ? el("td", { class: "nowrap" }, el("button", { type: "button", class: "link", title: tr("Write {key}: [] into reports.abuseipdb.rules", { key: x.id }),
            onclick: () => setReportRules({ [x.id]: [] }, tr("{key} is no longer reported.", { key: clean(x.id) })) }, tr("leave out"))) : null)))))
        : el("div", {}, el("p", { class: "meta" }, tr("No rule says what to report its block as: give a rule report: [web_app_attack], or add one below."))),
      el("h3", {}, tr("Set here")),
      el("p", { class: "meta" }, tr("reports.abuseipdb.rules in tempeh.yaml: over what a rule's own report: says. An id fits one rule, a pattern such as sigma-* or tag:<tag> fits many; no category leaves their blocks out.")),
      maps.length ? el("div", { class: "table-wrap" }, el("table", { class: "compact" },
        el("thead", {}, el("tr", {}, el("th", { scope: "col" }, tr("rule, pattern or tag")), el("th", { scope: "col" }, tr("as")), el("th", { scope: "col", class: "opt" }, tr("fits")),
          r.writes ? el("th", { scope: "col" }, el("span", { class: "visually-hidden" }, tr("change"))) : null)),
        el("tbody", {}, maps.map((m) => el("tr", { key: "map:" + m.key },
          el("td", {}, el("code", {}, clean(m.key)), state.rules && state.rules.has(m.key) ? el("span", { class: "fact__sub" }, clean(state.rules.get(m.key))) : null),
          el("td", {}, (m.categories || []).length ? clean(m.categories.join(", ")) : mark("off", tr("not reported"))),
          el("td", { class: "opt meta nowrap" }, m.fits ? (m.fits === 1 ? tr("{n} rule", { n: fmt(m.fits) }) : tr("{n} rules", { n: fmt(m.fits) })) : mark("warn", tr("no rule loaded"))),
          r.writes ? el("td", { class: "nowrap" }, el("button", { type: "button", class: "link", title: tr("Take {key} out of reports.abuseipdb.rules", { key: m.key }),
            onclick: () => setReportRules({ [m.key]: null }, tr("{key} taken out: the rules' own report: holds again.", { key: clean(m.key) })) }, tr("take out"))) : null)))))
        : el("div", {}), // the same nodes in the same places whatever is shown: morph keeps the forms below, with what is typed in them
      el("div", {}, r.writes ? reportRuleForm(cats) : null),
      el("h3", {}, tr("Report an address by hand")),
      el("div", {}, r.by_hand ? reportByHandForm(r, cats)
        : el("p", { class: "meta" }, tr("Not now: {why}", { why: clean(r.by_hand_why || "") }))),
      el("h3", {}, tr("Latest")),
      recent.length ? el("div", { class: "table-wrap" }, el("table", { class: "compact" },
        el("thead", {}, el("tr", {}, el("th", { scope: "col" }, tr("when")), el("th", { scope: "col" }, tr("address")), el("th", { scope: "col" }, tr("rule")),
          el("th", { scope: "col" }, tr("result")), el("th", { scope: "col", class: "opt" }, tr("detail")))),
        el("tbody", {}, recent.slice(0, 25).map((o) => el("tr", { key: o.at + o.ip + (o.node || "") },
          el("td", { class: "nowrap" }, relative(o.at), nodes && o.node ? el("span", { class: "fact__sub", translate: "no" }, clean(o.node)) : null),
          el("td", {}, el("button", { type: "button", class: "link clip", title: tr("Show this client's decisions"), onclick: () => filterBy("ip", o.ip) }, clean(o.ip))),
          el("td", {}, o.by_hand ? tr("by hand") : clean(o.rule), el("span", { class: "fact__sub" }, clean((o.categories || []).join(", ")))),
          el("td", { class: "nowrap" }, mark(RESULT_MARK[o.result] || "off", (RESULT[o.result] || clean(o.result.replace("_", " "))) + (o.score ? ", " + tr("score {score}", { score: o.score }) : ""))),
          el("td", { class: "opt meta" }, clean(o.detail || "")))))))
        : el("div", {}, el("p", { class: "meta" }, tr("Nothing yet."))));
  }

  // Adds an entry to reports.abuseipdb.rules: a rule (the ones loaded to
  // pick from), a pattern or a tag, and what to report its blocks as.
  function reportRuleForm(cats) {
    const key = el("input", { class: "input input--wide", type: "text", list: "rp-rule-ids", maxlength: "200", required: true, autocomplete: "off", spellcheck: "false", placeholder: "sensitive-files, sigma-*, tag:attack.t1190", "aria-label": tr("rule, pattern or tag") });
    const pick = categoryPicker(cats, tr("report its blocks as"));
    const ids = state.rules ? [...state.rules.keys()].sort() : [];
    const add = (ev) => {
      ev.preventDefault();
      const k = key.value.trim();
      if (!k) {
        key.focus();
        return;
      }
      const c = pick.values();
      setReportRules({ [k]: c }, c.length ? tr("{key} is reported as {as}.", { key: clean(k), as: c.join(", ") }) : tr("{key} is no longer reported.", { key: clean(k) })).then((done) => {
        if (!done) return;
        key.value = ""; // the page keeps what was typed in a field it draws anew
        pick.clear();
      });
    };
    return el("form", { class: "alerts-form rp-form", novalidate: true, onsubmit: add, oninput: holdWhile("map", () => key.value.trim() !== "" || pick.values().length > 0) },
      el("div", { class: "field-row" },
        el("span", { class: "field rp-wide" }, el("span", { class: "field__label" }, tr("rule, pattern or tag")), key),
        el("datalist", { id: "rp-rule-ids" }, ids.map((id) => el("option", { value: id }, clean(state.rules.get(id) || ""))))),
      pick.node,
      el("div", { class: "field-row" }, el("button", { type: "submit", class: "btn" }, tr("add")),
        el("span", { class: "meta" }, tr("No category: its blocks are not reported."))));
  }

  // Reports one address now, as the operator decided: for what a rule did
  // not catch. The check before a report runs first; what it says against
  // the address is shown, with a button that sends it anyway.
  function reportByHandForm(r, cats) {
    const ip = el("input", { class: "input", type: "text", inputmode: "text", maxlength: "45", required: true, autocomplete: "off", spellcheck: "false", placeholder: "198.51.100.7", "aria-label": tr("address") });
    const own = el("input", { class: "input input--wide", type: "text", maxlength: "300", placeholder: tr("such as: scanned for /wp-admin and .env"), "aria-label": tr("what it did, in a line") });
    const pick = categoryPicker(cats, tr("what it did"));
    const said = el("q", {}, handComment("", r.text || ""));
    const why = el("p", { class: "meta", role: "status", hidden: true });
    const send = async (anyway) => {
      const body = { ip: ip.value.trim(), categories: pick.values(), comment: own.value.trim(), anyway };
      if (!body.ip) return ip.focus();
      why.hidden = true;
      try {
        const out = await write("POST", "api/reports/abuseipdb/send", JSON.stringify(body));
        reporting.held.delete("hand");
        reporting.drawn = true;
        say(tr("Reported {ip} to AbuseIPDB.", { ip: clean(out.ip) }) + (out.score ? " " + tr("score {score}", { score: out.score }) : ""));
        await refresh();
        ip.value = own.value = ""; // the page keeps what was typed in a field it draws anew
        pick.clear();
        said.textContent = handComment("", (reporting.rep || r).text || "");
      } catch (err) {
        if (err.body && err.body.check) {
          why.replaceChildren(mark("warn", clean(err.body.check)), " ",
            el("button", { type: "button", class: "link", onclick: () => send(true) }, tr("report anyway")));
          why.hidden = false;
          return;
        }
        say(clean(err.message), true);
      }
    };
    return el("form", { class: "alerts-form rp-form", novalidate: true, onsubmit: (ev) => { ev.preventDefault(); send(false); },
      oninput: () => { said.textContent = handComment(own.value, (reporting.rep || r).text || ""); why.hidden = true; holdWhile("hand", () => ip.value.trim() !== "" || own.value.trim() !== "" || pick.values().length > 0)(); } },
      el("p", { class: "meta" }, tr("For an address that does harm no reported rule caught. It goes now, even in a dry run or with reports off; AbuseIPDB's check comes first, and no automatic report of the address follows for {time}.", { time: shortDuration(r.cooldown) })),
      el("div", { class: "field-row alerts-pair" },
        el("span", { class: "field" }, el("span", { class: "field__label" }, tr("address")), ip)),
      pick.node,
      el("div", { class: "field-row" },
        el("span", { class: "field rp-wide" }, el("span", { class: "field__label" }, tr("what it did, in a line")), own)),
      el("p", { class: "meta" }, trn("A report says: {comment}", { comment: said })),
      why,
      el("div", { class: "field-row" }, el("button", { type: "submit", class: "btn" }, tr("report"))));
  }

  // ---- integrations: services and their keys ---------------------------------

  function renderServices(rep) {
    feeding.services = new Map((rep.services || []).map((s) => [s.id, s]));
    feeding.presets = new Map();
    for (const s of rep.services || []) for (const l of s.lists || []) feeding.presets.set(l.ref, { list: l, service: s });
    // The form's choices: each service's lists, then a list of your own.
    const pick = $("feed-preset"), was = pick.value;
    const groups = (rep.services || []).filter((s) => (s.lists || []).length).map((s) =>
      el("optgroup", { label: s.title }, s.lists.map((l) => el("option", { value: l.ref, disabled: feeding.names.includes(l.name) }, l.title))));
    pick.replaceChildren(...groups, el("option", { value: "" }, tr("your own")));
    pick.value = [...pick.options].some((o) => o.value === was && !o.disabled) ? was : ([...pick.options].find((o) => !o.disabled) || {}).value || "";
    // The form is filled in anew only when the choice changed, or on the
    // first load: a refresh keeps what someone is typing.
    if (!feeding.loaded || pick.value !== was) feedPreset();
    feeding.loaded = true;
    renderKeys(rep);
  }

  function keyState(k) {
    if (!k.set) return mark("off", tr("none"));
    return k.from === "env" ? mark("ok", tr("set by {variable}", { variable: k.env })) : mark("ok", tr("set here"));
  }

  function renderKeys(rep) {
    const keyed = (rep.services || []).filter((s) => s.key);
    $("keys-meta").textContent = keyed.length ? tr("{n} of {total} set", { n: fmt(keyed.filter((s) => s.key.set).length), total: fmt(keyed.length) }) : "";
    if (!keyed.length) {
      empty($("keys"), tr("No service takes a key."), tr("A definition in integrations.dir may add one."));
      return;
    }
    const row = (s) => {
      const input = el("input", { class: "input input--wide", type: "password", autocomplete: "off", spellcheck: "false", maxlength: "512",
        placeholder: s.key.set ? tr("set, kept secret: type to replace") : tr("the key"), "aria-label": tr("{service}'s key", { service: s.title }), disabled: s.key.from === "env" || !rep.secrets });
      const save = (value) => doing(() => write("PUT", "api/services/" + encodeURIComponent(s.id) + "/key", JSON.stringify({ key: value })),
        value ? tr("{service}'s key is set; its lists are fetched again.", { service: s.title }) : tr("{service}'s key is taken out.", { service: s.title }));
      const form = el("form", { class: "field-row key-form", novalidate: true, onsubmit: (ev) => { ev.preventDefault(); if (input.value.trim()) save(input.value.trim()); } },
        input, el("button", { type: "submit", class: "btn", disabled: input.disabled }, tr("save")),
        s.key.from === "dashboard" ? sureButton(tr("take out"), () => save(""), "key:" + s.id) : null);
      return el("tr", { key: s.id },
        el("td", {}, s.site ? outLink(s.site, s.title) : clean(s.title), s.license ? el("span", { class: "fact__sub" }, clean(s.license)) : null),
        el("td", { class: "nowrap" }, keyState(s.key)),
        el("td", { class: "opt meta" }, (s.key.hosts || []).map(clean).join(", ")),
        el("td", {}, form, s.key.get ? el("span", { class: "fact__sub" }, outLink(s.key.get, tr("get a key"))) : null));
    };
    full($("keys"), el("div", { class: "table-wrap" }, el("table", { class: "compact" },
      el("thead", {}, el("tr", {}, el("th", { scope: "col" }, tr("service")), el("th", { scope: "col" }, tr("key")),
        el("th", { scope: "col", class: "opt" }, tr("goes to")), el("th", { scope: "col" }, el("span", { class: "visually-hidden" }, tr("Set it"))))),
      el("tbody", {}, keyed.map(row)))));
  }

  function renderFeeds(rep) {
    const lists = (rep.lists || []).filter((f) => !isGone("feed:" + f.name));
    feeding.names = lists.map((f) => f.name);
    const may = allowed.admin && rep.writes;
    $("feed-form").hidden = !may;
    $("feeds-note").hidden = !allowed.admin || rep.writes;
    $("feeds-note").textContent = rep.writes ? "" : tr("tempeh.yaml is not written here ({why}): change feeds.lists there and reload.", { why: clean(rep.why || "") });
    $("feeds-meta").textContent = lists.length ? (lists.length === 1 ? tr("{n} list", { n: fmt(lists.length) }) : tr("{n} lists", { n: fmt(lists.length) })) +
      (rep.every ? ", " + tr("fetched every {time}", { time: shortDuration(rep.every) }) : "") : "";
    // A preset taken already is not offered again; the form moves on to the
    // next one, or a list of your own.
    const pick = $("feed-preset");
    for (const o of pick.options) {
      const p = feeding.presets.get(o.value);
      if (p) o.disabled = feeding.names.includes(p.list.name);
    }
    if (pick.selectedOptions[0] && pick.selectedOptions[0].disabled) {
      pick.value = [...pick.options].find((o) => !o.disabled).value;
      feedPreset();
    }
    if (!lists.length) {
      empty($("feeds"), tr("No address lists."), may ? tr("Add the Tor exits or Spamhaus DROP above, or a list of your own.") : tr("feeds.lists in tempeh.yaml names them."));
      return;
    }
    const listState = (f) => f.error ? mark(f.entries ? "warn" : "bad", f.entries ? tr("stale") : tr("failed")) : f.entries ? mark("ok", tr("loaded")) : mark("off", tr("not fetched yet"));
    full($("feeds"), grid("feeds", lists, [
      { key: "name", label: tr("name"), sort: (f) => f.name },
      { key: "state", label: tr("state"), sort: (f) => f.error ? (f.entries ? 1 : 2) : f.entries ? 0 : 3 },
      { key: "entries", label: tr("entries"), cls: "num opt", sort: (f) => f.entries || 0 },
      { key: "updated", label: tr("updated"), cls: "opt", first: -1, sort: (f) => f.updated ? Date.parse(f.updated) : null },
      { key: "from", label: tr("from"), cls: "opt", sort: (f) => f.url || f.file || "" },
      may ? actionsCol() : null,
    ], (f) => [el("tr", { key: f.name, class: f.error ? "has-sub" : null },
        el("td", { class: "nowrap" }, el("code", {}, clean(f.name))),
        el("td", { class: "nowrap" }, listState(f)),
        el("td", { class: "num opt" }, f.entries ? fmt(f.entries) : ""),
        el("td", { class: "opt nowrap meta" }, f.updated ? el("time", { datetime: f.updated, title: stamp(f.updated) }, relative(f.updated)) : ""),
        el("td", { class: "opt meta" }, f.url ? (f.secret || f.url.includes("{key}") ? el("span", { class: "url-breaks" }, clean(f.url)) : outLink(f.url, f.url, true)) : clean(f.file || ""),
          f.key ? el("span", { class: "fact__sub" }, tr("with the {service} key", { service: clean((feeding.services.get(f.key) || { title: f.key }).title) })) : null,
          f.preset ? el("span", { class: "fact__sub" }, tr("from {preset}", { preset: clean(f.preset) })) : null,
          f.secret ? el("span", { class: "fact__sub" }, tr("its token kept secret")) : null),
        may ? el("td", { class: "nowrap" }, sureButton(tr("remove"), () => doing(removal("feed:" + f.name, "api/feeds/" + encodeURIComponent(f.name)),
          tr("Removed the list {name}.", { name: clean(f.name) })), "feed:" + f.name)) : null),
      // Why it failed, across the row: an error is longer than any column.
      f.error ? el("tr", { key: f.name + ":why", class: "sub-row" }, el("td", { colspan: may ? 6 : 5, class: "meta" }, clean(f.error))) : null], { cls: "compact", label: tr("List pages") }));
  }

  // A Go duration as people write it: 6h, 90m, 30s.
  const shortDuration = (s) => String(s).replace(/(\d)h0m0s$/, "$1h").replace(/(\d)m0s$/, "$1m");

  // The form for the list chosen: a preset's name and URL as its definition
  // has them ({key} is the service's key, filled in when fetched), a field
  // for a link of the account's own, and what to know before taking it.
  function feedPreset() {
    const ref = $("feed-preset").value, p = feeding.presets.get(ref);
    const l = p && p.list, s = p && p.service;
    $("feed-name").value = l ? l.name : "";
    $("feed-name").readOnly = !!l;
    $("feed-url").value = l && !l.own ? l.url : "";
    $("feed-url").readOnly = !!l && !l.own;
    $("feed-url").placeholder = l && l.own ? tr("your list's link from {service}", { service: s.title }) : "https://lists.example.com/drop.txt";
    const about = [];
    if (l && l.note) about.push(l.note);
    if (s && s.license) about.push(s.license);
    if (l && l.keyed && s.key && !s.key.set) about.push(l.own ? tr("a link that does not sign itself in needs {service}'s key, under service keys", { service: s.title }) : tr("needs {service}'s key: set it under service keys first", { service: s.title }));
    $("feed-about").hidden = !about.length;
    $("feed-about").textContent = about.map((x) => x.charAt(0).toUpperCase() + x.slice(1)).join(". ") + (about.length ? "." : "");
  }
  $("feed-preset").addEventListener("change", feedPreset);
  feedPreset();
  // A preset goes as itself: tempeh.yaml names it, and its URL, key and
  // format come from the definition. tempeh tells a link of the account's
  // own that signs itself in (kept as a secret) from one that needs the
  // service's key.
  $("feed-form").addEventListener("submit", (ev) => {
    ev.preventDefault();
    const ref = $("feed-preset").value, p = feeding.presets.get(ref);
    const name = $("feed-name").value.trim(), url = $("feed-url").value.trim();
    if (p) {
      if (p.list.own && !url) {
        say(tr("Give your list's link from {service}.", { service: clean(p.service.title) }), true);
        return;
      }
      gone.delete("feed:" + p.list.name);
      const body = p.list.own ? { preset: ref, url } : { preset: ref };
      doing(() => write("POST", "api/feeds", JSON.stringify(body)), tr("Added the list {name}; it is fetched now.", { name: clean(p.list.name) })).then((ok) => {
        if (ok) feedPreset();
      });
      return;
    }
    if (!name || !url) {
      say(name ? tr("Give the address the list comes from: https:// only.") : tr("Name the list: lowercase letters, digits, - and _."), true);
      return;
    }
    gone.delete("feed:" + name);
    doing(() => write("POST", "api/feeds", JSON.stringify({ name, url })), tr("Added the list {name}; it is fetched now.", { name: clean(name) })).then((ok) => {
      if (ok) feedPreset();
    });
  });

  // Where this worker keeps each kind of state: files, Redis, memory.
  const WHERE = { file: tr("files"), redis: "Redis", memory: tr("memory only"), "memory+redis": tr("memory, shared through Redis"),
    "file+redis": tr("files and Redis"), "none+redis": "Redis", none: tr("nowhere") };
  function renderStorage(list) {
    $("storage-head").hidden = !list.length; // the fold around it
    if (!list.length) {
      $("storage").replaceChildren();
      return;
    }
    full($("storage"), grid("storage", list, [
      { key: "what", label: tr("what"), sort: (x) => x.what },
      { key: "where", label: tr("where"), sort: (x) => WHERE[x.where] || x.where },
      { key: "path", label: tr("path or key"), cls: "opt", sort: (x) => x.detail || "" },
    ], (x) => el("tr", { key: x.what },
        el("td", {}, clean(x.what)),
        el("td", { class: "nowrap wrap-narrow" + (x.where === "memory" ? " flag-note" : "") }, WHERE[x.where] || clean(x.where),
          x.note ? el("span", { class: "meta" }, " (" + clean(x.note) + ")") : null),
        // whole, wrapping between the paths: they are what an admin looks for here
        el("td", { class: "opt meta paths" }, clean(x.detail || ""))), { cls: "compact", label: tr("Storage pages") }));
  }

  // n with one or many, each a tr() text with {n}: plural(3, tr("{n} file"), tr("{n} files")).
  const plural = (n, one, many) => (n === 1 ? one : many).replace("{n}", fmt(n));

  // Where values read as an injection: names only, the values are not kept.
  function injections(sqli, xss) {
    const parts = [];
    if (sqli) parts.push(tr("SQL in {names}", { names: sqli.join(", ") }));
    if (xss) parts.push(tr("active HTML in {names}", { names: xss.join(", ") }));
    return parts;
  }
  const queryFact = (r) => (r.query_sqli || r.query_xss ? [[tr("query parameters"), clean(injections(r.query_sqli, r.query_xss).join(", "))]] : []);

  // The request body as tempeh inspected it, in one line.
  function bodySummary(b) {
    const parts = [b.type, b.length === -1 ? tr("no Content-Length") : plural(b.length || 0, tr("{n} byte"), tr("{n} bytes"))];
    if (b.field_count) {
      const names = (b.fields || []).slice(0, 8);
      parts.push(plural(b.field_count, tr("{n} field"), tr("{n} fields")) + (names.length ? " (" + names.join(", ") + (b.field_count > names.length ? ", ..." : "") + ")" : ""));
    }
    if (b.files) parts.push(plural(b.files, tr("{n} file"), tr("{n} files")));
    if (b.depth) parts.push(tr("nesting {depth}", { depth: b.depth }));
    if (b.part_headers) parts.push(plural(b.part_headers, tr("{n} header line in a part"), tr("{n} header lines in a part")));
    parts.push(...injections(b.sqli, b.xss));
    if (!b.complete) parts.push(tr("not inspected to the end"));
    return parts.join(", ");
  }

  // One worker for the status list: its name and whether it runs.
  // ---- rule tester -----------------------------------------------------------

  // Evaluates a rule that is not loaded, or a pasted request, through the
  // one POST endpoint; nothing changes on the server. The texts stay in
  // this browser (localStorage) so a reload does not lose a draft.
  const STORE = "tempeh.tester";
  const RULE_HINT = {
    sigma: ["title: Probing for a backup of the config", "id: my-config-backup", "status: test", "level: high",
      "logsource:", "  category: webserver", "detection:", "  selection:", "    cs-uri-stem|endswith:",
      "      - /config.php.bak", "      - /config.php~", "  condition: selection"].join("\n"),
    policy: ["id: signup-admin-flag", "title: Sign-up that sets the admin flag", "when: >",
      "  req.method == \"POST\" && req.path_normalized == \"/api/register\"",
      "  && body.fields.exists(f, f in [\"is_admin\", \"role\"])", "action: block"].join("\n"),
  };
  const REQUEST_HINT = ["POST /upload.php HTTP/1.1", "Host: shop.example.com", "User-Agent: python-requests/2.32",
    "Content-Type: multipart/form-data; boundary=x", "", "--x", "Content-Disposition: form-data; name=\"PHP_SESSION_UPLOAD_PROGRESS\"",
    "", "1", "--x--"].join("\n");
  // editing: the rule of your own the draft came from ({ id, kind, mode }), for this visit only
  const tester = { kind: "sigma", against: "traffic", busy: false, drafts: { sigma: "", policy: "" }, request: "", editing: null };

  function loadDrafts() {
    try {
      const d = JSON.parse(localStorage.getItem(STORE) || "{}");
      if (d.kind === "policy") tester.kind = "policy";
      for (const k of ["sigma", "policy"]) if (typeof (d.drafts || {})[k] === "string") tester.drafts[k] = d.drafts[k];
      if (typeof d.request === "string") tester.request = d.request;
    } catch { /* no storage: start empty */ }
  }

  function saveDrafts() {
    tester.drafts[tester.kind] = $("test-rule").value;
    tester.request = $("test-request").value;
    try {
      localStorage.setItem(STORE, JSON.stringify({ kind: tester.kind, drafts: tester.drafts, request: tester.request }));
    } catch { /* private window or full: drafts just don't survive a reload */ }
  }

  function renderTester() {
    for (const b of document.querySelectorAll("[data-kind]")) b.setAttribute("aria-pressed", String(b.dataset.kind === tester.kind));
    for (const b of document.querySelectorAll("[data-against]")) b.setAttribute("aria-pressed", String(b.dataset.against === tester.against));
    $("test-rule").value = tester.drafts[tester.kind];
    $("test-rule").placeholder = RULE_HINT[tester.kind];
    $("against-traffic").hidden = tester.against !== "traffic";
    $("against-request").hidden = tester.against !== "request";
    $("test-hint").textContent = tester.against === "request" ? tr("the rule is optional: without one, see what the loaded rules do") : "";
    renderEditing();
  }

  async function runTest(ev) {
    ev.preventDefault();
    if (tester.busy) return;
    saveDrafts();
    const payload = { kind: tester.kind, rule: $("test-rule").value };
    if (tester.against === "request") {
      payload.request = $("test-request").value;
      const status = parseInt($("test-status").value, 10);
      if (status >= 100 && status <= 599) payload.status = status;
      if (!payload.request.trim()) {
        empty($("test-result"), tr("Paste a request to test."), tr("Request line, headers, a blank line, then the body, for example from an advisory's proof of concept."));
        return;
      }
    } else {
      payload.since = $("test-since").value;
      if (!payload.rule.trim()) {
        empty($("test-result"), tr("Paste a rule to test."), tr("A Sigma rule or a CEL policy rule, the way you would upload or add it."));
        return;
      }
    }
    tester.busy = true;
    $("test-run").disabled = true;
    skeleton($("test-result"), 6);
    try {
      const r = await fetch("api/rules/test", {
        method: "POST", cache: "no-store",
        headers: { "Content-Type": "application/json", Accept: "application/json" },
        body: JSON.stringify(payload),
      });
      let body = null;
      try { body = await r.json(); } catch { /* not JSON */ }
      if (!r.ok) throw new Error((body && body.error) || r.status + " " + r.statusText);
      tablePages.matches = 0; // a new test starts at its first matches
      tester.open = new Set(); // a new test: every match closed
      full($("test-result"), body.probe ? probeResult(body.probe, !!payload.rule.trim(), body.warnings) : trafficResult(body));
    } catch (err) {
      $("test-result").removeAttribute("aria-busy");
      $("test-result").replaceChildren(el("div", { class: "state state--error" },
        el("p", { class: "state__title" }, clean(err.message))));
    } finally {
      tester.busy = false;
      $("test-run").disabled = false;
    }
  }

  function ruleLine(m) {
    return el("p", { class: "meta" }, clean([m.id, m.title, m.level, effect(m),
      m.phase === "response" ? tr("after the response") : null].filter(Boolean).join(" · ")));
  }

  function trafficResult(res) {
    const inMemory = res.source === "memory";
    const workers = new Set((res.samples || []).map((m) => m.node || "")).size > 1; // as the decisions: a column only for more than one
    const when = (t) => inMemory ? clock(t) : new Date(t).toLocaleString(LOC, { month: "2-digit", day: "2-digit", hour: "2-digit", minute: "2-digit", hourCycle: "h23" });
    const samples = res.samples || [];
    const open = tester.open || (tester.open = new Set());
    const cols = 5 + (workers ? 1 : 0);
    // A match opens in place: its request, with what the rule read of it
    // marked; from there to its trace beside the decisions (in memory).
    const toggle = (m) => {
      if (open.has(m.id)) open.delete(m.id); else open.add(m.id);
      full($("test-result"), trafficResult(res));
      const b = $("test-result").querySelector(`[data-match="${CSS.escape(m.id)}"]`);
      if (b) b.focus({ preventScroll: true });
    };
    const row = (m) => {
      const isOpen = open.has(m.id);
      const why = m.reads && m.reads.length;
      return [el("tr", { key: m.id, class: "pick" + (why || isOpen ? " has-sub" : "") + (isOpen ? " is-open" : ""), onclick: (ev) => { if (!ev.target.closest("button, a")) toggle(m); } },
        el("td", { class: "nowrap num", title: stamp(m.time) },
          el("button", { type: "button", class: "link tester__open", "data-match": m.id, "aria-expanded": String(isOpen),
            "aria-label": isOpen ? tr("Close the request of {time}", { time: clock(m.time) }) : tr("Open the request of {time}", { time: clock(m.time) }), onclick: () => toggle(m) }, when(m.time))),
        workers ? el("td", { class: "opt" }, clean(m.node || "")) : null,
        el("td", { class: "opt" }, el("span", { class: "client" }, flag(m.request?.client?.country),
          el("span", { class: "clip clip--client", title: clean(m.client_ip) }, clean(m.client_ip)))),
        el("td", { class: "req" }, el("span", { class: "clip", title: clean(m.method + " " + m.host + m.uri) }, clean(m.method + " " + m.uri))),
        el("td", { class: "opt nowrap num tester__status", title: m.status ? statusName(m.status) : null }, m.status ? String(m.status) : ""), // the code: the name would push "was" out of a half-width box
        el("td", { class: "nowrap act-" + m.recorded_action }, shown("did", m.recorded_action))),
      // Why it matched, across the row: the values are longer than a column.
      why ? el("tr", { key: m.id + ":why", class: "sub-row tester__why" + (isOpen ? " has-sub is-open" : ""), onclick: (ev) => { if (!ev.target.closest("button, a")) toggle(m); } },
        el("td", { colspan: cols }, readsLine(m.reads))) : null,
      isOpen ? el("tr", { key: m.id + ":request", class: "sub-row tester__request-row" }, el("td", { colspan: cols },
        requestView(m.request, m.reads, false),
        inMemory ? el("p", { class: "meta" }, el("button", { type: "button", class: "link", onclick: () => { setPage("decisions", false); selectEvent(m.id); $("h-decisions").scrollIntoView({ block: "start" }); } },
          tr("Its trace beside the decisions"))) : null)) : null];
    };
    return el("div", { class: "well" },
      el("p", { class: "verdict" }, tr("{matched} of {checked} requests match", { matched: fmt(res.matched), checked: fmt(res.checked) })),
      ruleLine(res.rule),
      warningsOf(res.warnings),
      el("p", { class: "meta" }, inMemory ? tr("From the requests in memory.")
        : tr("From the event logs of every worker, {window}.", { window: $("test-since").selectedOptions[0].textContent.replace(/^[^:]*:\s*/, "") })),
      res.partial ? el("p", { class: "flag-note" }, tr("Only part of the logs could be read; the counts are a lower bound.")) : null,
      samples.length ? [
        el("h3", { class: "trace-head" }, samples.length < res.matched ? tr("The newest {n}", { n: samples.length }) : tr("Matching requests")),
        el("div", { class: "tester__matches" }, grid("matches", samples, [
          { key: "time", label: tr("time"), first: -1, sort: (m) => Date.parse(m.time) },
          workers ? { key: "worker", label: tr("worker"), cls: "opt", sort: (m) => m.node || "" } : null,
          { key: "client", label: tr("client"), cls: "opt", sort: (m) => m.client_ip },
          { key: "request", label: tr("request"), sort: (m) => m.method + " " + m.uri },
          { key: "status", label: tr("status"), cls: "opt tester__status", sort: (m) => m.status || null },
          { key: "was", label: tr("was"), sort: (m) => m.recorded_action },
        ], row, { label: tr("Match pages") })),
        el("p", { class: "meta" }, inMemory ? tr("Marked in each: what the rule read of it. Open one for the whole request, and from there its trace.")
          : tr("Marked in each: what the rule read of it. Open one for the whole request.")),
      ] : null,
      el("p", { class: "meta tester__note" }, clean(res.note)));
  }

  // The tester into view, unless it already stands beside the rules (a wide
  // screen), where scrolling to it would lose one's place in the list.
  function showTester() {
    if (matchMedia("(min-width: 150rem)").matches) return;
    $("h-test").scrollIntoView({ block: "start" });
  }

  // What the rule read of a request, in one line under it: each name with
  // its value, the value marked.
  function readsLine(reads) {
    if (!reads || !reads.length) return null;
    return el("span", { class: "reads" }, reads.map((r) => el("span", { class: "read" },
      el("span", { class: "read__name" }, clean(r.name)), " ", el("mark", { class: "read__value" }, clean(r.value)))));
  }

  // What the rule says that is likely a mistake (policy.TypeWarnings).
  function warningsOf(ws) {
    if (!ws || !ws.length) return null;
    return ws.map((w) => el("p", { class: "flag-note" }, tr("The condition {warning}.", { warning: clean(w) })));
  }

  // A recorded request, opened in place: the line, what the rule read
  // (marked), then the headers, a header the rule read marked too, and
  // what tempeh knew of the client.
  function requestView(r, reads, listReads = true) {
    if (!r) return el("p", { class: "meta" }, tr("The request was not kept."));
    const c = r.client || {};
    const readHeaders = new Set((reads || []).map((x) => (x.name.match(/^req\.headers\["(.+)"\]$/) || [])[1]).filter(Boolean));
    const facts = [[tr("request"), clean(r.method + " " + (r.scheme || "http") + "://" + (r.host || "") + uri(r) + "  " + (r.proto || ""))]];
    if (listReads && reads && reads.length) facts.push([tr("the rule read"), readsLine(reads)]); // a match lists them in its row above already
    const hs = Object.keys(r.headers || {}).sort();
    if (hs.length) {
      facts.push([tr("headers"), el("span", { class: "headers" }, hs.map((k) => el("span", { class: "header" + (readHeaders.has(k) ? " is-read" : "") },
        el("span", { class: "read__name" }, clean(k) + ":"), " ", readHeaders.has(k) ? el("mark", { class: "read__value" }, clean(r.headers[k])) : clean(r.headers[k]))))]);
    }
    facts.push(...queryFact(r));
    if (r.body && r.body.type) facts.push([tr("body"), clean(bodySummary(r.body))]);
    // As the trace says them: the country with its flag, then the network.
    if (c.country) facts.push([tr("country"), country(c.country, true)]);
    if (c.asn) facts.push([tr("network"), clean("AS" + c.asn + (c.as_org ? " " + c.as_org : ""))]);
    facts.push([tr("client"), clean(r.client_ip + ", " + (c.category || tr("unknown")) + (c.bot ? ", " + (c.bot_verified ? tr("bot {name} (verified)", { name: c.bot }) : tr("bot {name}", { name: c.bot })) : ""))]);
    facts.push(...tlsFacts(r.tls, c, true));
    if (r.mcp && r.mcp.endpoint) facts.push(["mcp", clean(r.mcp.endpoint + ", " + r.mcp.kind + (r.mcp.methods && r.mcp.methods.length ? ", " + r.mcp.methods.join(" ") : ""))]);
    if (r.login && r.login.attempt) facts.push([tr("login"), clean(r.login.endpoint + (r.login.failed ? ", " + tr("failed") : ""))]);
    return el("dl", { class: "trace tester__request" }, facts.map(([k, v]) => [el("dt", {}, k), el("dd", {}, v)]));
  }

  function probeResult(p, withRule, warnings) {
    const r = p.request, d = p.decision;
    let verdict = null;
    if (withRule) {
      verdict = p.needs_status
        ? el("p", { class: "verdict" }, tr("The rule depends on the response status; enter one."))
        : el("p", { class: "verdict" }, p.matched
          ? trn("The rule {matches}.", { matches: el("span", { class: "act-block" }, tr("matches")) })
          : trn("The rule {matches}.", { matches: el("span", { class: "act-allow" }, tr("does not match")) }));
    }
    const facts = [
      [tr("request"), clean(r.method + " " + (r.scheme || "http") + "://" + (r.host || "") + uri(r) + "  " + r.proto)],
      [tr("client"), clean(shown("category", (r.client || {}).category) + ((r.client || {}).ua_family ? ", " + r.client.ua_family : ""))],
    ];
    if (withRule && p.reads && p.reads.length) facts.splice(1, 0, [tr("the rule read"), readsLine(p.reads)]);
    facts.push(...queryFact(r));
    if (r.body && r.body.type) facts.push([tr("body"), clean(bodySummary(r.body))]);
    const would = trn("With the loaded rules, tempeh would {action} it, score {score}.", { action: el("span", { class: "act-" + d.action }, shown("does", d.action)), score: String(d.score) });
    return el("div", { class: "well" },
      verdict,
      // The whole message: it quotes this pasted request, which only you see.
      p.error ? el("p", { class: "flag-note" }, tr("The rule failed on this request: {error}", { error: clean(p.error) })) : null,
      warningsOf(warnings),
      el("p", { class: withRule ? "" : "verdict" }, would),
      d.reason ? el("p", { class: "meta" }, tr("Reason: {reason}", { reason: clean(d.reason) })) : null,
      el("dl", { class: "trace" }, facts.map(([k, v]) => [el("dt", {}, k), el("dd", {}, v)])),
      matchTable(tr("Loaded rules and limits that match"), d.matches),
      el("p", { class: "meta tester__note" }, clean(p.note)));
  }

  function initTester() {
    loadDrafts();
    $("test-request").value = tester.request;
    $("test-request").placeholder = REQUEST_HINT;
    for (const b of document.querySelectorAll("[data-kind]")) {
      b.addEventListener("click", () => {
        if (tester.kind === b.dataset.kind) return;
        saveDrafts();
        tester.kind = b.dataset.kind;
        tester.editing = null; // the other kind's draft is not the rule edited
        renderTester();
        saveDrafts();
      });
    }
    for (const b of document.querySelectorAll("[data-against]")) {
      b.addEventListener("click", () => {
        tester.against = b.dataset.against;
        renderTester();
      });
    }
    let typing = 0;
    for (const id of ["test-rule", "test-request"]) {
      $(id).addEventListener("input", () => { clearTimeout(typing); typing = setTimeout(saveDrafts, 500); });
    }
    $("test-rule").addEventListener("input", renderEditing); // a new id makes it a new rule
    $("test-form").addEventListener("submit", runTest);
    $("test-template").addEventListener("change", useTemplate);
    $("test-add").addEventListener("click", addRule);
    $("test-save").addEventListener("click", saveRule);
    renderTester();
    empty($("test-result"), tr("Test a rule before you load it."),
      tr("Against the requests in memory, the event logs of up to a week, or one request you paste, such as an advisory's proof of concept. Ctrl+Enter runs it."));
    $("test-form").addEventListener("keydown", (ev) => {
      if (ev.key === "Enter" && (ev.ctrlKey || ev.metaKey)) runTest(ev);
    });
  }

  // ---- pages -----------------------------------------------------------------

  // The editor changes nothing: it renders drafts in the preview frame
  // (tempeh checks them like the configuration) and writes the YAML for
  // tempeh.yaml.
  const PAGE_COLORS = [["background", tr("background")], ["text", tr("text")], ["muted", tr("secondary text")],
    ["line", tr("progress track")], ["accent", tr("accent and links")], ["error", tr("error")]];
  // Each text with the pages it is on, as the preview's tabs name them (an
  // error page by its status), so the editor shows the texts of the page in
  // the preview.
  const ERRORS = ["error:404", "error:403", "error:400", "error:500", "error:503"];
  const PAGE_TEXTS = [
    ["title", tr("challenge: heading"), 1, 200, ["challenge"]],
    ["message", tr("challenge: message (a blank line starts a paragraph)"), 3, 2000, ["challenge"]],
    ["blocked_title", tr("blocked: heading"), 1, 200, ["blocked"]],
    ["blocked_message", tr("blocked: message"), 3, 2000, ["blocked"]],
    ["reference", tr("label of the request id"), 1, 50, ["challenge", "blocked", ...ERRORS]],
    ["noscript", tr("challenge: JavaScript is off"), 2, 500, ["challenge"]],
    ["no_cookies", tr("challenge: the cookie did not stick"), 2, 500, ["challenge"]],
    ["failed", tr("challenge: the browser could not be verified"), 2, 500, ["challenge"]],
    ["unreachable", tr("challenge: the answer could not be sent"), 2, 500, ["challenge"]],
    ["not_found_title", tr("error 404, 410: heading"), 1, 200, ["error:404"]],
    ["not_found_message", tr("error 404, 410: message"), 3, 2000, ["error:404"]],
    ["denied_title", tr("error 403: heading"), 1, 200, ["error:403"]],
    ["denied_message", tr("error 403: message"), 3, 2000, ["error:403"]],
    ["unavailable_title", tr("error 502, 503, 504: heading"), 1, 200, ["error:503"]],
    ["unavailable_message", tr("error 502, 503, 504: message"), 3, 2000, ["error:503"]],
    ["server_error_title", tr("other 5xx errors: heading"), 1, 200, ["error:500"]],
    ["server_error_message", tr("other 5xx errors: message"), 3, 2000, ["error:500"]],
    ["error_title", tr("other 4xx errors: heading"), 1, 200, ["error:400"]],
    ["error_message", tr("other 4xx errors: message"), 3, 2000, ["error:400"]],
    ["home", tr("4xx errors: link to the start page"), 1, 100, ["error:404", "error:403", "error:400"]],
    ["share_title", tr("shared link: heading"), 1, 200, ["share"]],
    ["share_message", tr("shared link: message"), 3, 2000, ["share"]],
    ["share_button", tr("shared link: the button that opens the report"), 1, 50, ["share"]],
    ["share_gone_title", tr("shared link no longer valid: heading"), 1, 200, ["gone"]],
    ["share_gone_message", tr("shared link no longer valid: message"), 3, 2000, ["gone"]],
  ];
  // The contact card's texts: on every page of the templates split and
  // panel, so beside the template, not with one page's texts.
  const CONTACT_TEXTS = [
    ["contact_title", tr("heading"), 1, 200],
    ["contact_message", tr("message"), 2, 2000],
    ["contact_hours", tr("office hours, a line each (Mon–Fri: 9:00–17:00)"), 3, 500],
  ];
  const ALL_TEXTS = [...PAGE_TEXTS, ...CONTACT_TEXTS];
  const PAGE_TEMPLATES = [["minimal", tr("minimal: the page alone")], ["split", tr("split: the page beside a contact card, a footer below")],
    ["panel", tr("panel: a panel in the accent color, the page beside it")]];
  const CONTACT_KEYS = ["phone", "email"];
  const MAX_LINKS = 8;
  const pages = { host: "", rep: null, draft: null, page: "challenge", status: "404", scheme: "light", lang: "", timer: 0 };

  // #abc and #AABBCC are #aabbcc, the only form a color input takes.
  const hex6 = (c) => /^#[0-9a-f]{3}$/i.test(c) ? ("#" + c.slice(1).split("").map((x) => x + x).join("")).toLowerCase() : String(c || "").toLowerCase();

  // What pages.from_site can take from a host's own start page.
  const SITE_PARTS = [["colors", tr("colors")], ["font", tr("font")], ["logo", tr("logo")], ["name", tr("name")]];
  const siteParts = (list) => SITE_PARTS.map(([k]) => k).filter((k) => (list || []).includes(k));

  function draftOf(theme) {
    return {
      site_name: theme.site_name || "", lang: theme.lang, font: theme.font, translate: theme.translate !== false,
      from_site: siteParts(theme.from_site),
      light: Object.fromEntries(PAGE_COLORS.map(([k]) => [k, hex6(theme.light[k])])),
      dark: Object.fromEntries(PAGE_COLORS.map(([k]) => [k, hex6(theme.dark[k])])),
      texts: { ...theme.texts },
      links: (theme.links || []).map((l) => ({ text: l.text, url: l.url })),
      template: theme.template || "minimal", footer: theme.footer || "",
      contact: contactOf(theme.contact),
    };
  }

  const contactOf = (c) => ({ phone: (c && c.phone) || "", email: (c && c.email) || "",
    link: { text: (c && c.link && c.link.text) || "", url: (c && c.link && c.link.url) || "" } });

  // What the draft's contact changes against base's, key by key.
  function contactChanges(d, base) {
    const out = {};
    for (const k of CONTACT_KEYS) if (d.contact[k] !== base.contact[k]) out[k] = d.contact[k];
    if (JSON.stringify(d.contact.link) !== JSON.stringify(base.contact.link)) out.link = { ...d.contact.link };
    return out;
  }

  // Links left empty are not links yet.
  const sent = () => ({ ...pages.draft, links: pages.draft.links.filter((l) => l.text.trim() || l.url.trim()) });

  // The YAML for what the draft changes against what it starts from: the
  // defaults for every host, those shared settings for one host.
  function pagesYAML() {
    const d = sent(), base = draftOf(pages.rep.base), q = JSON.stringify, out = [];
    for (const k of ["site_name", "lang", "font", "translate"]) if (d[k] !== base[k]) out.push(k + ": " + q(d[k]));
    if (q(d.from_site) !== q(base.from_site)) out.push("from_site: " + q(d.from_site));
    for (const k of ["template", "footer"]) if (d[k] !== base[k]) out.push(k + ": " + q(d[k]));
    const contact = contactChanges(d, base);
    if (Object.keys(contact).length) {
      out.push("contact:", ...Object.entries(contact).map(([k, v]) => k === "link" ? "  link: {text: " + q(v.text) + ", url: " + q(v.url) + "}" : "  " + k + ": " + q(v)));
    }
    for (const scheme of ["light", "dark"]) {
      const changed = PAGE_COLORS.filter(([k]) => d[scheme][k] !== base[scheme][k]);
      if (changed.length) out.push(scheme + ":", ...changed.map(([k]) => "  " + k + ": " + q(d[scheme][k])));
    }
    const texts = ALL_TEXTS.filter(([k]) => d.texts[k] !== base.texts[k]);
    if (texts.length) out.push("texts:", ...texts.map(([k]) => "  " + k + ": " + q(d.texts[k])));
    if (q(d.links) !== q(base.links)) {
      if (!d.links.length) out.push("links: []");
      else out.push("links:", ...d.links.flatMap((l) => ["  - text: " + q(l.text), "    url: " + q(l.url)]));
    }
    if (!pages.host) return out.length ? "pages:\n" + out.map((l) => "  " + l).join("\n") : "# " + tr("Nothing differs from the defaults.");
    return "pages:\n  hosts:\n    " + q(pages.host) + ":" + (out.length ? "\n" + out.map((l) => "      " + l).join("\n") : " {}");
  }

  function pagesHint() {
    const r = pages.rep;
    if (!pages.host) return r.hosts.length ? tr("Hosts with an entry of their own keep it.") : "";
    if (r.override === pages.host) return tr("Replaces the entry for {host} in pages.hosts.", { host: clean(pages.host) });
    if (r.override) return tr("{entry} applies to this host now; an entry of its own takes its place here.", { entry: clean(r.override) });
    return tr("Starts from the settings shared by every host.");
  }

  function previewPages() {
    clearTimeout(pages.timer);
    pages.timer = setTimeout(() => {
      const p = new URLSearchParams({ page: pages.page, scheme: pages.scheme });
      if (pages.page === "error") p.set("status", pages.status);
      if (pages.host) p.set("host", pages.host);
      if (pages.lang) p.set("lang", pages.lang);
      $("pages-preview").action = "api/pages/preview?" + p;
      $("pages-draft").value = JSON.stringify(sent());
      $("pages-preview").submit();
    }, 250);
    $("pages-yaml").value = pagesYAML();
    $("pages-hint").textContent = pagesHint();
  }

  function pageField(label, input) {
    return el("div", { class: "field" }, el("label", { class: "field__label", for: input.id }, label), input);
  }

  function renderPageFields() {
    const d = pages.draft, r = pages.rep;
    const bind = (n, get, set) => {
      n.value = get();
      n.addEventListener("input", () => { set(n.value); previewPages(); });
      return n;
    };
    const text = (id, get, set, max, rows) => bind(rows > 1
      ? el("textarea", { id, class: "textarea textarea--prose", rows, maxlength: max, spellcheck: "true" })
      : el("input", { id, class: "input", type: "text", maxlength: max, autocomplete: "off" }), get, set);
    // the page's language: any tag, as tempeh.yaml takes it; those tempeh has
    // texts for are offered, each named in the dashboard's language
    const langName = (() => {
      try {
        const names = new Intl.DisplayNames([LOC], { type: "language" });
        return (l) => { try { return names.of(l) || l; } catch { return l; } };
      } catch { return (l) => l; }
    })();
    const langs = el("datalist", { id: "pf-langs" }, (r.languages || []).map((l) => el("option", { value: l }, clean(langName(l)))));
    const lang = bind(el("input", { id: "pf-lang", class: "input", type: "text", maxlength: 35, autocomplete: "off", spellcheck: "false", list: "pf-langs" }),
      () => d.lang, (v) => { d.lang = v; });
    const font = bind(el("select", { id: "pf-font", class: "select" }, ["sans", "serif", "mono"].map((f) => el("option", { value: f }, f))),
      () => d.font, (v) => { d.font = v; });
    const translate = bind(el("select", { id: "pf-translate", class: "select" },
      el("option", { value: "true" }, tr("to the visitor's language")), el("option", { value: "false" }, tr("no, always the language above"))),
      () => String(d.translate), (v) => { d.translate = v === "true"; });
    const colors = el("table", { class: "pages__colors" },
      el("thead", {}, el("tr", {}, el("th", { scope: "col" }, tr("color")), el("th", { scope: "col" }, tr("light")), el("th", { scope: "col" }, tr("dark")))),
      el("tbody", {}, PAGE_COLORS.map(([k, label]) => el("tr", {}, el("th", { scope: "row" }, label),
        ["light", "dark"].map((s) => el("td", {}, bind(el("input", { type: "color", class: "pages__color", "aria-label": s === "light" ? tr("{color}, light", { color: label }) : tr("{color}, dark", { color: label }) }),
          () => d[s][k], (v) => { d[s][k] = v; })))))));
    const links = el("div", { class: "pages__links" });
    const renderLinks = () => {
      links.replaceChildren(...d.links.map((l, i) => el("div", { class: "field-row" },
        bind(el("input", { class: "input", type: "text", maxlength: 100, placeholder: tr("Contact"), "aria-label": tr("link {n} text", { n: i + 1 }) }),
          () => l.text, (v) => { l.text = v; }),
        bind(el("input", { class: "input", type: "url", maxlength: 2000, placeholder: "mailto:help@example.com", "aria-label": tr("link {n} address", { n: i + 1 }) }),
          () => l.url, (v) => { l.url = v; }),
        el("button", { type: "button", class: "link", onclick: () => { d.links.splice(i, 1); renderLinks(); previewPages(); } }, tr("remove")))),
      d.links.length < MAX_LINKS ? el("button", { type: "button", class: "btn", onclick: () => { d.links.push({ text: "", url: "" }); renderLinks(); } }, tr("add a link")) : null);
    };
    renderLinks();
    // The template, and what split and panel show beside the page: the
    // contact card and the footer. minimal shows neither, so it hides them.
    const framed = el("div", { class: "pages__framed" },
      pageField(tr("footer ({year} is the current year)"), text("pf-footer", () => d.footer, (v) => { d.footer = v; }, 200, 1)),
      el("div", { class: "field-row" },
        pageField(tr("phone"), bind(el("input", { id: "pf-phone", class: "input", type: "tel", maxlength: 40, autocomplete: "off", placeholder: "+43 1 234 56 78" }),
          () => d.contact.phone, (v) => { d.contact.phone = v; })),
        pageField(tr("email"), bind(el("input", { id: "pf-email", class: "input", type: "email", maxlength: 254, autocomplete: "off", placeholder: "help@example.com" }),
          () => d.contact.email, (v) => { d.contact.email = v; }))),
      el("div", { class: "field-row" },
        pageField(tr("link text"), text("pf-contact-link-text", () => d.contact.link.text, (v) => { d.contact.link.text = v; }, 100, 1)),
        pageField(tr("link address (http, https or mailto)"), bind(el("input", { id: "pf-contact-link-url", class: "input", type: "url", maxlength: 2000, autocomplete: "off", placeholder: "https://example.com/support" }),
          () => d.contact.link.url, (v) => { d.contact.link.url = v; }))),
      ...CONTACT_TEXTS.map(([k, label, rows, max]) => pageField(tr("contact card: {field}", { field: label }), text("pf-" + k, () => d.texts[k], (v) => { d.texts[k] = v; }, max, rows))),
      el("p", { class: "meta" }, tr("The card shows once it has a phone, an email, a link or office hours. Office hours stay as written in every language, unless pages.translations has them.")));
    const template = el("select", { id: "pf-template", class: "select" }, PAGE_TEMPLATES.map(([k, label]) => el("option", { value: k }, label)));
    framed.hidden = d.template === "minimal";
    bind(template, () => d.template, (v) => { d.template = v; framed.hidden = v === "minimal"; });
    const layout = el("fieldset", { class: "pages__group" },
      el("legend", { class: "pages__legend" }, tr("layout")),
      pageField(tr("template"), template),
      framed);
    // The texts of the page in the preview first, then what all pages share.
    const texts = PAGE_TEXTS.map(([k, label, rows, max, on]) => {
      const f = pageField(label, text("pf-" + k, () => d.texts[k], (v) => { d.texts[k] = v; }, max, rows));
      f.dataset.on = on.join(" ");
      return f;
    });
    $("pages-fields").replaceChildren(
      el("fieldset", { class: "pages__group" },
        el("legend", { class: "pages__legend", id: "pages-texts-head" }, tr("texts")),
        ...texts,
        el("p", { class: "meta", id: "pages-no-texts", hidden: "" }, tr("The report has no texts to change: it shows the shared decision, in English."))),
      layout,
      el("fieldset", { class: "pages__group" },
        el("legend", { class: "pages__legend" }, tr("on every page")),
        el("div", { class: "field-row" },
          pageField(tr("site name"), text("pf-site", () => d.site_name, (v) => { d.site_name = v; }, 100, 1)),
          pageField(tr("language"), lang), langs,
          pageField(tr("font"), font)),
        pageField(tr("translate"), translate),
        el("p", { class: "meta" }, tr("Texts left as they are come in tempeh's translations; texts you change stay as written. Your own translations: pages.translations in tempeh.yaml.")),
        el("p", { class: "meta" }, r.logo === "none" ? tr("No logo (pages.logo: none). Logos are files: set pages.logo in tempeh.yaml (PNG, JPEG, GIF, WebP or SVG, up to 64 KB).")
          : r.logo ? trn("Logo: {file}. Logos are files: set pages.logo in tempeh.yaml; none shows no logo.", { file: el("code", {}, clean(r.logo)) })
          : tr("tempeh's logo. Your own is a file: set pages.logo in tempeh.yaml (PNG, JPEG, GIF, WebP or SVG, up to 64 KB); none shows no logo.")),
        colors,
        el("div", { class: "field" }, el("span", { class: "field__label" }, tr("links at the foot (http, https or mailto)")), links)),
      el("fieldset", { class: "pages__group" },
        el("legend", { class: "pages__legend" }, tr("from the site")),
        el("div", { class: "pages__parts", role: "group", "aria-label": tr("what the pages take from the host's own start page") },
          SITE_PARTS.map(([k, label]) => el("label", { class: "check" },
            el("input", { type: "checkbox", checked: d.from_site.includes(k), onchange: (ev) => {
              d.from_site = siteParts(ev.target.checked ? [...d.from_site, k] : d.from_site.filter((x) => x !== k));
              renderSiteLook();
              previewPages();
            } }), " ", label))),
        el("p", { class: "meta" }, tr("tempeh reads the host's own start page in the background, through its upstream, about once a day. A setting a host's own entry sets wins over the site's; the site's win over the settings shared by every host.")),
        el("div", { id: "pages-site" })));
    renderSiteLook();
    showPageTexts();
  }

  // What was read off the host's own start page, and what to do with it.
  function renderSiteLook() {
    const box = $("pages-site");
    if (!box) return;
    const d = pages.draft, r = pages.rep, s = r.site, host = pages.host;
    const meta = (text) => el("p", { class: "meta" }, text);
    if (!host || host.startsWith("*.")) {
      box.replaceChildren(meta(tr("Each host's look is read from its own start page: pick a host to see what was found.")));
      return;
    }
    if (!d.from_site.length) {
      box.replaceChildren();
      return;
    }
    if (!s) {
      box.replaceChildren(meta(tr("Saved into tempeh.yaml, tempeh reads this host's start page.")));
      return;
    }
    const found = s.site || {};
    const wants = s.wants || [];
    if (!wants.length) { // a host tempeh.yaml doesn't name, not learned yet
      box.replaceChildren(meta(tr("Not read yet: tempeh reads it once the host serves a page, or once tempeh.yaml names it.")));
      return;
    }
    const src = (k) => s.sources && s.sources[k] ? " (" + clean(s.sources[k]) + ")" : "";
    const swatch = (c) => {
      if (!c) return el("span", { class: "meta" }, "–");
      const sw = el("span", { class: "pages__swatch", "aria-hidden": "true" });
      sw.style.background = c;
      return el("span", {}, sw, " ", el("code", {}, c));
    };
    const rows = [];
    if (wants.includes("name")) rows.push([tr("name"), found.name ? clean(found.name) + src("name") : tr("none found")]);
    if (wants.includes("font")) rows.push([tr("font"), found.font ? found.font + src("font") : tr("none found")]);
    if (wants.includes("logo")) rows.push([tr("logo"), found.logo_type ? tr("found, shown in the preview") + src("logo") : tr("none found")]);
    const colors = wants.includes("colors") && s.site ? el("table", { class: "pages__colors" },
      el("thead", {}, el("tr", {}, el("th", { scope: "col" }, tr("color")), el("th", { scope: "col" }, tr("light")), el("th", { scope: "col" }, tr("dark")))),
      el("tbody", {}, [["background", tr("background")], ["text", tr("text")], ["accent", tr("accent and links")]].map(([k, label]) =>
        el("tr", {}, el("th", { scope: "row" }, label), ["light", "dark"].map((sc) => el("td", { title: s.sources && s.sources[sc + "." + k] || "" }, swatch((found[sc] || {})[k]))))))) : null;
    const read = el("button", { type: "button", class: "btn", hidden: !allowed.admin }, s.busy ? tr("reading…") : tr("read again"));
    read.disabled = !!s.busy;
    read.addEventListener("click", async () => {
      read.disabled = true;
      read.textContent = tr("reading…");
      try {
        r.site = await write("POST", "api/pages/site?host=" + encodeURIComponent(host));
        renderSiteLook();
        previewPages();
      } catch (err) {
        read.disabled = false;
        read.textContent = tr("read again");
        $("pages-hint").textContent = tr("Not read: {error}", { error: clean(err.message) });
      }
    });
    // The look as values of the host's own: the fields take them, and
    // from_site keeps only the logo, which the editor can't set. A field
    // changed in the draft and not saved yet keeps what was typed.
    const keep = s.shown ? el("button", { type: "button", class: "btn", onclick: () => {
      const shown = s.shown, saved = draftOf(r.theme);
      if (d.from_site.includes("name") && d.site_name === saved.site_name) d.site_name = shown.site_name || "";
      if (d.from_site.includes("font") && d.font === saved.font) d.font = shown.font;
      if (d.from_site.includes("colors")) {
        for (const sc of ["light", "dark"]) {
          for (const [k] of PAGE_COLORS) if (d[sc][k] === saved[sc][k]) d[sc][k] = hex6(shown[sc][k]);
        }
      }
      d.from_site = d.from_site.filter((x) => x === "logo");
      renderPageFields();
      previewPages();
      $("pages-hint").textContent = tr("The site's look is in the fields now: save to keep it.");
    } }, tr("keep as fixed values")) : null;
    box.replaceChildren(
      meta(s.fetched ? tr("Read {time}.", { time: since(s.fetched) }) : s.busy ? tr("Reading now.") : tr("Not read yet: tempeh reads it in the background, or now.")),
      s.error ? el("p", { class: "meta pages__site-error" }, s.site ? tr("The last read failed, the pages keep the look read before: {error}", { error: clean(s.error) })
        : tr("The read failed: {error}", { error: clean(s.error) })) : null,
      rows.length ? el("dl", { class: "pages__found" }, rows.flatMap(([k, v]) => [el("dt", {}, k), el("dd", {}, v)])) : null,
      colors,
      wants.includes("colors") && s.site ? meta(tr("As the site sets them. The pages fit them to stay readable: text, accent and error each at 4.5:1 or more on the background.")) : null,
      el("div", { class: "field-row" }, read, keep));
  }

  // Shows the texts of the page in the preview; the others keep their drafts.
  function showPageTexts() {
    const on = pages.page === "error" ? "error:" + pages.status : pages.page;
    let shown = 0;
    for (const f of $("pages-fields").querySelectorAll("[data-on]")) {
      f.hidden = !f.dataset.on.split(" ").includes(on);
      if (!f.hidden) shown++;
    }
    const none = $("pages-no-texts");
    if (none) none.hidden = shown > 0;
    const tab = document.querySelector("#pages-tabs [aria-pressed=true]");
    const head = $("pages-texts-head");
    if (head && tab) head.textContent = tr("texts: {page}", { page: pages.page === "error" ? $("pages-status").selectedOptions[0].textContent : tab.textContent });
  }

  function renderPageHosts() {
    if (!pages.rep) return;
    const hosts = [...new Set([...pages.rep.hosts, ...(state.knownHosts || []), ...(pages.host ? [pages.host] : [])])];
    morph($("pages-host"), [el("option", { key: ":all", value: "" }, tr("every host")),
      ...hosts.map((h) => el("option", { key: h, value: h }, pages.rep.hosts.includes(h) ? tr("{host} (own entry)", { host: clean(h) }) : clean(h)))]);
    $("pages-host").value = pages.host;
  }

  async function loadPages(host) {
    try {
      const rep = await api("api/pages" + (host ? "?host=" + encodeURIComponent(host) : ""));
      pages.host = host;
      pages.rep = rep;
      pages.draft = draftOf(rep.theme);
      if (!rep.languages.includes(pages.lang)) pages.lang = "";
      $("pages-lang").replaceChildren(el("option", { value: "" }, tr("in the language above")),
        ...rep.languages.map((l) => el("option", { value: l, selected: l === pages.lang }, tr("a visitor asking for {lang}", { lang: clean(l) }))));
      renderPageHosts();
      renderPageFields();
      previewPages();
    } catch (err) {
      failed($("pages-fields"), "api/pages", err);
    }
  }

  function initPages() {
    $("pages-host").addEventListener("change", (ev) => loadPages(ev.target.value));
    $("pages-lang").addEventListener("change", (ev) => { pages.lang = ev.target.value; previewPages(); });
    $("pages-status").addEventListener("change", (ev) => { pages.status = ev.target.value; showPageTexts(); previewPages(); });
    // The editor's page tabs only: <body> carries a data-page too, the dashboard's.
    const tabs = document.querySelectorAll("#pages-tabs [data-page]");
    for (const b of tabs) {
      b.addEventListener("click", () => {
        pages.page = b.dataset.page;
        for (const x of tabs) x.setAttribute("aria-pressed", String(x === b));
        $("pages-status").hidden = pages.page !== "error";
        showPageTexts();
        previewPages();
      });
    }
    for (const b of document.querySelectorAll("[data-scheme]")) {
      b.addEventListener("click", () => {
        pages.scheme = b.dataset.scheme;
        for (const x of document.querySelectorAll("[data-scheme]")) x.setAttribute("aria-pressed", String(x === b));
        previewPages();
      });
    }
    $("pages-reset").addEventListener("click", () => loadPages(pages.host));
    const copy = $("pages-copy");
    copy.hidden = !navigator.clipboard;
    copy.addEventListener("click", async () => {
      try {
        await navigator.clipboard.writeText($("pages-yaml").value);
        copy.textContent = tr("copied");
      } catch {
        copy.textContent = tr("copy failed");
      }
      setTimeout(() => { copy.textContent = tr("copy"); }, 1400);
    });
    // Straight into tempeh.yaml, where tempeh writes it: what the YAML
    // above shows, as data.
    const save = $("pages-save");
    save.hidden = !allowed.admin || !writesConfig();
    save.addEventListener("click", async () => {
      save.disabled = true;
      try {
        await write("POST", "api/pages", JSON.stringify({ host: pages.host || "", settings: pagesChanges() }));
        await loadPages(pages.host || "");
        $("pages-hint").textContent = tr("Written into tempeh.yaml, the version before kept.");
      } catch (err) {
        $("pages-hint").textContent = tr("Not saved: {error}", { error: clean(err.message) });
      } finally {
        save.disabled = false;
      }
    });
    skeleton($("pages-fields"), 6);
    loadPages("");
  }

  // What the draft changes, as pagesYAML writes it, as data for the save.
  function pagesChanges() {
    const d = sent(), base = draftOf(pages.rep.base), q = JSON.stringify, out = {};
    for (const k of ["site_name", "lang", "font", "translate"]) if (d[k] !== base[k]) out[k] = d[k];
    if (q(d.from_site) !== q(base.from_site)) out.from_site = d.from_site;
    for (const k of ["template", "footer"]) if (d[k] !== base[k]) out[k] = d[k];
    const contact = contactChanges(d, base);
    if (Object.keys(contact).length) out.contact = contact;
    for (const scheme of ["light", "dark"]) {
      const changed = PAGE_COLORS.filter(([k]) => d[scheme][k] !== base[scheme][k]);
      if (changed.length) out[scheme] = Object.fromEntries(changed.map(([k]) => [k, d[scheme][k]]));
    }
    const texts = ALL_TEXTS.filter(([k]) => d.texts[k] !== base.texts[k]);
    if (texts.length) out.texts = Object.fromEntries(texts.map(([k]) => [k, d.texts[k]]));
    if (q(d.links) !== q(base.links)) out.links = d.links.map((l) => ({ text: l.text, url: l.url }));
    return out;
  }

  // ---- refresh loop ----------------------------------------------------------

  // ---- audit -------------------------------------------------------------------

  // The audit page: what it shows lives in the URL (aw, ak, aa, ac, aq), as
  // the decisions' filters do; it is read for admins only.
  const AUDIT_WINDOWS = ["1h", "24h", "7d", "30d", "90d"];
  const AUDIT_KINDS = ["", "change", "sign-in", "refused", "automatic", "view"];
  const AUDIT_PAGE = 50; // records a page, until one is picked (sizePick)
  const auditSize = () => pageSize("audit", AUDIT_PAGE);
  const auditing = (() => {
    const p = new URLSearchParams(location.search);
    return {
      window: AUDIT_WINDOWS.includes(p.get("aw")) ? p.get("aw") : "24h",
      kind: AUDIT_KINDS.includes(p.get("ak")) ? p.get("ak") : "",
      actor: (p.get("aa") || "").slice(0, 256),
      action: (p.get("ac") || "").slice(0, 256),
      q: (p.get("aq") || "").slice(0, 256),
      offset: 0,
      until: "", // while paging, the newest stays where it was
      open: new Set(), // records whose details are open, by id
      gen: 0,
      last: null,
    };
  })();

  function auditParams(p) {
    const a = auditing;
    if (a.window !== "24h") p.set("aw", a.window);
    if (a.kind) p.set("ak", a.kind);
    if (a.actor) p.set("aa", a.actor);
    if (a.action) p.set("ac", a.action);
    if (a.q) p.set("aq", a.q);
  }

  function auditPath() {
    const a = auditing, p = new URLSearchParams({ since: a.window, limit: String(auditSize()) });
    if (a.kind) p.set("kind", a.kind);
    if (a.actor) p.set("actor", a.actor);
    if (a.action) p.set("action", a.action);
    if (a.q) p.set("q", a.q);
    if (a.offset) p.set("offset", String(a.offset));
    if (a.until) p.set("until", a.until);
    return "api/audit?" + p;
  }

  // A change of filter starts at the newest again.
  function auditFilter(change) {
    change(auditing);
    auditing.offset = 0;
    auditing.until = "";
    syncURL();
    pending($("audit"), 8);
    loadAudit();
  }

  async function loadAudit(live) {
    if (!allowed.audit) return;
    if (live && auditing.offset) return; // a page further back stays as it is
    const gen = ++auditing.gen;
    renderAuditTabs();
    try {
      const page = await api(auditPath());
      if (gen !== auditing.gen) return;
      auditing.last = page;
      renderAudit(page);
    } catch (err) {
      if (gen !== auditing.gen) return;
      if (live) stale($("audit"), "api/audit", err);
      else failed($("audit"), "api/audit", err);
    }
  }

  function renderAuditTabs() {
    const a = auditing, kinds = (a.last && a.last.kinds) || {};
    for (const b of document.querySelectorAll("[data-audit-window]")) b.setAttribute("aria-pressed", String(b.dataset.auditWindow === a.window));
    for (const b of document.querySelectorAll("[data-audit-kind]")) {
      const k = b.dataset.auditKind;
      b.setAttribute("aria-pressed", String(k === a.kind));
      const n = k ? kinds[k] || 0 : Object.values(kinds).reduce((s, x) => s + x, 0);
      b.dataset.count = a.last ? fmt(n) : "";
      // Link views only where there are some, or picked.
      if (k === "view") b.hidden = !n && a.kind !== "view";
    }
  }

  // A picker of the values the window holds, with the one picked kept
  // even when the window no longer has it.
  function auditPicker(node, all, picked, label) {
    const values = picked && !all.includes(picked) ? [picked, ...all] : all;
    node.replaceChildren(el("option", { value: "" }, label), ...values.map((v) => el("option", { value: v }, clean(v))));
    node.value = picked;
  }

  const AUDIT_QUIET = new Set(["user", "role", "token", "had_token", "refused_since_last"]);
  // What a record changed, in a line: its fields as they came, those that
  // say who it was left out (the who column has them).
  function auditWhat(e) {
    const f = e.fields || {};
    return Object.entries(f).filter(([k, v]) => !AUDIT_QUIET.has(k) && v !== "" && v != null).map(([k, v]) =>
      k.replace(/_/g, " ") + " " + (Array.isArray(v) ? v.join(", ") : v && typeof v === "object" ? JSON.stringify(v) : String(v))).join(", ");
  }

  const AUDIT_EMPTY_WINDOW = { "1h": tr("Nothing in the last hour."), "24h": tr("Nothing in the last 24 hours."), "7d": tr("Nothing in the last 7 days."),
    "30d": tr("Nothing in the last 30 days."), "90d": tr("Nothing in the last 90 days.") };

  function renderAudit(page) {
    const a = auditing, entries = page.entries || [];
    renderAuditTabs();
    auditPicker($("audit-actor"), page.actors || [], a.actor, tr("everyone"));
    auditPicker($("audit-action"), page.actions || [], a.action, tr("every action"));
    $("audit-meta").textContent = page.source === "cluster" ? tr("from every worker") : tr("from the workers on this host");
    const filteredAudit = a.kind || a.actor || a.action || a.q;
    // The note speaks only when it has more to say than the tabs: what a
    // filter found, or why the shared stream was not read.
    $("audit-note").classList.toggle("is-error", !!page.error);
    $("audit-note").textContent = page.error
      ? tr("The shared stream did not answer ({error}): these are this host's records only.", { error: clean(page.error) })
      : filteredAudit && entries.length ? (page.total === 1 ? tr("{n} record matches.", { n: fmt(page.total) }) : tr("{n} records match.", { n: fmt(page.total) })) : "";
    if (!entries.length) {
      if (filteredAudit) {
        empty($("audit"), tr("No record matches."), tr("Other filters, or a longer window, may find it."),
          el("div", { class: "state__acts" }, el("button", { type: "button", class: "btn", onclick: () => {
            auditFilter((x) => { x.kind = ""; x.actor = ""; x.action = ""; x.q = ""; });
            $("audit-q").value = "";
          } }, tr("clear the filters"))));
      } else {
        empty($("audit"), AUDIT_EMPTY_WINDOW[a.window], tr("Changes, sign-ins and refused requests show up here as they happen."));
      }
      return;
    }
    // The worker column, where there is more than one.
    const workers = new Set(entries.map((e) => e.node || "")).size > 1;
    const rows = entries.flatMap((e) => {
      const open = a.open.has(e.id), more = "audit-more-" + e.id;
      const what = e.action || e.msg;
      const detail = auditWhat(e);
      const status = e.status ? String(e.status) : e.outcome;
      const when = new Date(e.time);
      // How it ended sits beside who acted: "alice 403", then what.
      const row = el("tr", { key: e.id },
        el("td", { class: "nowrap audit__time" }, el("time", { datetime: e.time, title: when.toString() },
          when.toLocaleDateString(LOC, { month: "short", day: "numeric" }) + " " + clock(when))),
        el("td", { class: "audit__who" }, el("span", { class: "badge badge--" + e.actor_type }, shown("actor", e.actor_type)),
          e.actor !== e.actor_type ? [" ", el("span", { class: "audit__actor" }, clean(e.actor))] : null),
        el("td", { class: "nowrap audit__status" }, el("span", { class: "pill pill--" + e.outcome, title: shown("outcome", e.outcome) }, clean(e.status ? status : shown("outcome", status)))),
        el("td", { class: "audit__what" }, el("code", {}, clean(what)), detail ? el("span", { class: "audit__detail meta" }, clean(detail)) : null),
        workers ? el("td", { class: "nowrap opt" }, clean(e.node || "")) : null,
        el("td", { class: "nowrap audit__toggle" }, el("button", {
          type: "button", class: "link", "aria-expanded": String(open), "aria-controls": more,
          onclick: (ev) => {
            if (a.open.has(e.id)) a.open.delete(e.id); else a.open.add(e.id);
            const on = a.open.has(e.id);
            ev.currentTarget.setAttribute("aria-expanded", String(on));
            ev.currentTarget.textContent = on ? tr("hide") : tr("details");
            $(more).hidden = !on;
          },
        }, open ? tr("hide") : tr("details"))));
      // Line by line: clean() would show the line breaks as escapes.
      const json = JSON.stringify(e, null, 2).split("\n").map(clean).join("\n");
      const extra = el("tr", { id: more, class: "audit__more", hidden: !open },
        el("td", { colspan: workers ? "6" : "5" }, el("pre", { class: "audit__json" }, json)));
      return [row, extra];
    });
    const from = a.offset + 1, to = a.offset + entries.length;
    const newer = a.offset ? () => { a.offset = Math.max(0, a.offset - auditSize()); if (!a.offset) a.until = ""; return loadAudit(); } : null;
    const older = to < page.total && to < 10000 ? () => { if (!a.offset) a.until = new Date().toISOString().replace(/\.\d+Z$/, "Z"); a.offset += auditSize(); return loadAudit(); } : null;
    full($("audit"),
      el("div", { class: "table-wrap" }, el("table", { class: "audit__table" },
        el("caption", { class: "visually-hidden" }, tr("Audit records, newest first")),
        el("thead", {}, el("tr", {},
          el("th", { scope: "col" }, tr("time")), el("th", { scope: "col" }, tr("who")), el("th", { scope: "col" }, tr("status")),
          el("th", { scope: "col" }, tr("what")), workers ? el("th", { scope: "col", class: "opt" }, tr("worker")) : null,
          el("th", { scope: "col" }, el("span", { class: "visually-hidden" }, tr("details"))))),
        el("tbody", {}, rows))),
      // Fewer than the smallest page needs no pager; another page size starts at the newest again.
      newer || older || page.total > SIZES[0] ? pager(tr("Audit pages"), from, to, page.total, newer, older,
        sizePick("audit", AUDIT_PAGE, () => { a.offset = 0; a.until = ""; loadAudit(); })) : null);
  }

  // ---- AI agents ------------------------------------------------------------------

  // The hosts' Markdown for agents and search (api/agents): a switch each,
  // written into tempeh.yaml, and the search's index with its last crawl.
  const agenting = { gen: 0 };

  async function loadAgents() {
    const gen = ++agenting.gen;
    if (!$("agents").dataset.shown) pending($("agents"), 2);
    try {
      const rep = await api("api/agents");
      if (gen === agenting.gen) renderAgents(rep);
    } catch (err) {
      if (gen === agenting.gen) stale($("agents"), "api/agents", err);
    }
  }

  function agentSwitch(h, what, on, why) {
    const id = "ag-" + what + "-" + h.host;
    const can = allowed.admin && !why;
    return el("label", { class: "agents__switch", for: id, title: why || null },
      el("input", { type: "checkbox", id, checked: on, disabled: !can, onchange: (ev) => {
        const body = {};
        body[what] = ev.target.checked;
        doing(() => write("POST", "api/agents/" + encodeURIComponent(h.host), JSON.stringify(body)),
          ev.target.checked ? tr("Turned on for {host}.", { host: clean(h.host) }) : tr("Turned off for {host}.", { host: clean(h.host) }))
          .then(loadAgents);
      } }),
      el("span", { class: "visually-hidden" }, (what === "markdown" ? tr("Markdown for agents") : tr("search")) + " " + clean(h.host)));
  }

  function indexCell(h) {
    const x = h.index;
    if (!h.search) return el("span", { class: "meta" }, "");
    if (!x) return el("span", { class: "meta" }, tr("on at the next reload"));
    const parts = [];
    if (x.running) parts.push(tr("crawling now"));
    if (x.pages) parts.push(tr("{pages} pages, {chunks} pieces", { pages: fmt(x.pages), chunks: fmt(x.chunks) }));
    if (x.built) parts.push(tr("built {time}", { time: since(x.built) }));
    if (!x.pages && !x.running) parts.push(tr("not built yet"));
    const r = x.report || {};
    const err = x.load_error || r.error;
    return el("span", { class: "meta" }, parts.join(" · "),
      r.full ? [" · ", tr("full: the pages read until its bound")] : null,
      err ? [" · ", el("span", { class: "is-error" }, clean(err))] : null);
  }

  function renderAgents(rep) {
    const hosts = rep.hosts || [];
    const mdOn = featureOn("markdown"), seOn = featureOn("agent_search"); // a feature off: no column of it (features)
    const md = hosts.filter((h) => h.markdown).length, se = hosts.filter((h) => h.search).length;
    $("agents-meta").textContent = mdOn && seOn ? tr("Markdown on {md}, search on {se}", { md: fmt(md), se: fmt(se) })
      : mdOn ? tr("Markdown on {md}", { md: fmt(md) }) : tr("search on {se}", { se: fmt(se) });
    if (!hosts.length) {
      empty($("agents"), tr("No host named yet."), tr("Hosts served are listed here, each with its switches."));
      return;
    }
    const writes = rep.config && rep.config.writes;
    full($("agents"),
      allowed.admin && !writes ? el("p", { class: "meta is-error" }, tr("tempeh.yaml is not written here: set markdown.hosts and agent_search.hosts there.")) : null,
      el("div", { class: "table-wrap" }, el("table", {},
        el("caption", { class: "visually-hidden" }, tr("Hosts, with Markdown for agents and search")),
        el("thead", {}, el("tr", {},
          el("th", { scope: "col" }, tr("host")), mdOn ? el("th", { scope: "col" }, tr("Markdown")) : null, seOn ? el("th", { scope: "col" }, tr("search")) : null,
          seOn ? el("th", { scope: "col" }, tr("index")) : null, seOn ? el("th", { scope: "col" }, el("span", { class: "visually-hidden" }, tr("actions"))) : null)),
        el("tbody", {}, hosts.map((h) => el("tr", { key: h.host },
          el("td", {}, el("code", {}, clean(h.host))),
          mdOn ? el("td", { class: "nowrap" }, agentSwitch(h, "markdown", h.markdown,
            h.markdown_by ? tr("by markdown.hosts {entry}: change it in tempeh.yaml", { entry: clean(h.markdown_by) }) : !writes ? tr("tempeh.yaml is not written") : ""),
            h.markdown_by ? el("span", { class: "meta" }, " " + tr("by {entry}", { entry: clean(h.markdown_by) })) : null) : null,
          seOn ? el("td", { class: "nowrap" }, h.can_search ? agentSwitch(h, "search", h.search, !writes ? tr("tempeh.yaml is not written") : "")
            : el("span", { class: "meta", title: tr("a search crawls a host by its name") }, "—")) : null,
          seOn ? el("td", {}, indexCell(h)) : null,
          seOn ? el("td", { class: "nowrap" }, allowed.admin && h.search && h.index ? el("button", { type: "button", class: "link", onclick: () =>
            doing(() => write("POST", "api/agent-search/" + encodeURIComponent(h.host) + "/crawl"), tr("{host} is crawled again within a minute.", { host: clean(h.host) }))
              .then(loadAgents) }, tr("crawl now")) : null) : null))))));
  }

  // ---- backups -------------------------------------------------------------------

  // The snapshots of the setup (api/backups): the list, and one opened
  // against what runs now (?snap=), its sections picked and put back. A
  // restore of what decides where this page's own host goes asks for the
  // host and is confirmed through the new route, as the route editor's.
  const backing = (() => {
    const p = new URLSearchParams(location.search);
    const snap = p.get("snap") || "";
    return {
      open: /^[0-9]{8}T[0-9]{6}Z-[a-z-]+(-[0-9]{1,4})?$/.test(snap) ? snap : "",
      view: null,
      picked: new Set(),
      confirm: null, // the host to type, once the server asked
      typed: "",
      gen: 0,
      vgen: 0, // for the snapshot opened
    };
  })();
  const BACKUP_KIND = { manual: tr("by hand"), daily: tr("daily"), "before-restore": tr("before a restore"), imported: tr("imported") };
  const BACKUP_STATE = { same: tr("same"), changed: tr("changed"), added: tr("added"), removed: tr("removed"), sealed: tr("sealed") };

  async function loadBackups() {
    if (!allowed.backups) return;
    const gen = ++backing.gen;
    try {
      const list = await api("api/backups");
      if (gen !== backing.gen) return;
      renderBackups(list || []);
    } catch (err) {
      if (gen === backing.gen) failed($("backups"), "api/backups", err);
    }
    if (backing.open) await openSnapshot(backing.open, false);
  }

  const backupWhen = (t) => {
    const d = new Date(t);
    return el("time", { datetime: t, title: d.toString() }, d.toLocaleDateString(LOC, { year: "numeric", month: "short", day: "numeric" }) + " ",
      el("span", { class: "when-time" }, clock(d)));
  };
  const kib = (n) => n >= 1048576 ? fmt(Math.round(n / 104857.6) / 10) + " MB" : fmt(Math.max(1, Math.round(n / 1024))) + " KB";

  function renderBackups(list) {
    $("backups-meta").textContent = list.length === 1 ? tr("1 snapshot kept") : tr("{n} snapshots kept", { n: fmt(list.length) });
    if (!list.length) {
      empty($("backups"), tr("No snapshot yet."), tr("Make one before a big change; tempeh makes one each day the setup changed."));
      return;
    }
    full($("backups"), el("div", { class: "table-wrap" }, el("table", {},
      el("caption", { class: "visually-hidden" }, tr("Snapshots, newest first")),
      el("thead", {}, el("tr", {},
        el("th", { scope: "col" }, tr("made")), el("th", { scope: "col" }, tr("kind")), el("th", { scope: "col" }, tr("name")),
        el("th", { scope: "col", class: "opt" }, tr("by")), el("th", { scope: "col", class: "opt num" }, tr("size")),
        el("th", { scope: "col" }, el("span", { class: "visually-hidden" }, tr("actions"))))),
      el("tbody", {}, list.map((s) => el("tr", { key: s.id, "aria-current": s.id === backing.open ? "true" : null },
        el("td", { class: "nowrap wrap-narrow" }, s.error ? el("code", {}, clean(s.id)) : backupWhen(s.created)),
        el("td", { class: "nowrap wrap-narrow" }, el("span", { class: "badge" }, BACKUP_KIND[s.kind] || clean(s.kind))),
        el("td", {}, s.error ? el("span", { class: "is-error" }, tr("cannot be read: {error}", { error: clean(s.error) }))
          : [clean(s.name || ""), s.from ? el("span", { class: "meta" }, " " + tr("from {where}", { where: clean(s.from) })) : null]),
        el("td", { class: "meta opt" }, clean(s.by || "")),
        el("td", { class: "meta opt num nowrap" }, s.bytes ? kib(s.bytes) : ""),
        el("td", { class: "nowrap acts-stack" },
          s.error ? null : el("button", { type: "button", class: "link", onclick: () => openSnapshot(s.id, true) }, tr("look")), " ",
          s.error ? null : el("button", { type: "button", class: "link", onclick: () => downloadBackup(s.id) }, tr("export")), " ",
          sureButton(tr("remove"), () => doing(async () => {
            await write("DELETE", "api/backups/" + encodeURIComponent(s.id));
            if (backing.open === s.id) closeSnapshot();
            await loadBackups();
          }, tr("Snapshot {id} removed.", { id: clean(s.id) })), "backup:" + s.id))))))));
  }

  async function openSnapshot(id, scroll) {
    const gen = ++backing.vgen;
    if (backing.open !== id) {
      backing.picked.clear();
      backing.confirm = null;
      backing.typed = "";
    }
    backing.open = id;
    syncURL();
    pending($("backup-view"), 6);
    try {
      const v = await api("api/backups/" + encodeURIComponent(id));
      if (gen !== backing.vgen) return;
      backing.view = v;
      renderSnapshot();
      if (scroll) $("backup-view").scrollIntoView({ block: "start", behavior: still() ? "auto" : "smooth" });
    } catch (err) {
      if (gen !== backing.vgen) return;
      if (/^no snapshot /.test(err.message)) { closeSnapshot(); return; } // removed meanwhile
      failed($("backup-view"), "api/backups/" + id, err);
    }
  }

  function closeSnapshot() {
    backing.vgen++; // one still loading stays closed
    Object.assign(backing, { open: "", view: null, confirm: null, typed: "" });
    backing.picked.clear();
    syncURL();
    $("backup-view").replaceChildren();
  }

  // A diff, line by line: what goes marked -, what comes +.
  function diffPre(text, wrap) {
    return el("pre", { class: "route-yaml backup__diff" + (wrap ? " route-yaml--wrap" : "") }, String(text || "").split("\n").map((l) =>
      el("span", { class: l[0] === "+" ? "backup__add" : l[0] === "-" ? "backup__del" : l.startsWith("@@") ? "meta" : null }, clean(l) + "\n")));
  }

  function renderSnapshot() {
    const v = backing.view;
    if (!v) return;
    const secs = v.sections || [];
    const can = (s) => s.state !== "same" && !s.refused && !s.local;
    for (const k of [...backing.picked]) if (!secs.some((s) => s.key === k && can(s))) backing.picked.delete(k);
    const differ = secs.filter(can);
    const pick = (s) => el("input", { type: "checkbox", id: "bk-" + s.key, "aria-describedby": "bk-why-" + s.key,
      checked: backing.picked.has(s.key), disabled: !can(s), onchange: (ev) => {
        if (ev.target.checked) backing.picked.add(s.key); else backing.picked.delete(s.key);
        renderSnapshot();
      } });
    // A row for each section that differs; those the same as now in a line.
    const same = secs.filter((s) => s.state === "same");
    const rows = secs.filter((s) => s.state !== "same").map((s) => el("tr", { key: s.key },
      el("td", {}, pick(s)),
      el("td", {}, el("label", { for: "bk-" + s.key }, el("code", {}, clean(s.key)))),
      el("td", { class: "nowrap" }, el("span", { class: "pill" + (s.state === "same" ? "" : s.state === "sealed" ? " pill--denied" : " pill--changed") }, BACKUP_STATE[s.state] || clean(s.state))),
      el("td", { class: "meta", id: "bk-why-" + s.key }, s.local ? tr("a setting of this machine: change it in tempeh.yaml") : s.refused ? clean(s.refused)
        : s.files ? s.files.map((f) => clean(f.name) + " " + (BACKUP_STATE[f.state] || clean(f.state))).join(", ") : "")));
    const secrets = backing.picked.has("secrets");
    const passphrase = el("input", { id: "bk-pass", class: "input", type: "password", autocomplete: "current-password", minlength: "12", required: true });
    const host = backing.confirm ? el("input", { id: "bk-host", class: "input", type: "text", autocomplete: "off", spellcheck: "false", autocapitalize: "none",
      value: backing.typed, oninput: (ev) => { backing.typed = ev.target.value; } }) : null;
    // The forms' handlers read what they send when sent: morph() keeps a
    // form drawn before, and its first handler with it.
    const restore = el("form", { class: "backup__restore", onsubmit: (ev) => {
      ev.preventDefault();
      restoreSnapshot(backing.picked.has("secrets") && $("bk-pass") ? $("bk-pass").value : "");
    } },
      secrets ? el("div", { class: "field-row" }, el("label", { class: "field", for: "bk-pass" },
        el("span", { class: "field__label" }, tr("the passphrase the secrets were sealed with")), passphrase)) : null,
      host ? el("div", { class: "field-row" }, el("label", { class: "field", for: "bk-host" },
        el("span", { class: "field__label" }, tr("type {host} to confirm", { host: clean(backing.confirm) })), host),
      el("p", { class: "meta" }, tr("This page is opened under {host}, and the restore puts back what decides where it goes. Unless the page confirms it through the new route within a minute, those settings go back.", { host: clean(backing.confirm) }))) : null,
      el("div", { class: "field-row" },
        el("button", { type: "submit", class: "btn btn--primary", disabled: !backing.picked.size }, backing.picked.size
          ? tr("restore {n} picked", { n: fmt(backing.picked.size) }) : tr("pick what to restore")),
        differ.length ? el("button", { type: "button", class: "link", onclick: () => {
          for (const s of differ) if (s.key !== "secrets") backing.picked.add(s.key);
          renderSnapshot();
        } }, tr("pick all that differ")) : null,
        el("span", { class: "meta" }, tr("What runs now is kept as a snapshot first."))));
    const exp = el("form", { class: "field-row backup__export", onsubmit: (ev) => {
      ev.preventDefault();
      const pass = ev.currentTarget.elements.namedItem("pass");
      if (backing.view) downloadBackup(backing.view.id, pass.value).then(() => { pass.value = ""; });
    } },
    el("label", { class: "field", for: "bk-seal" }, el("span", { class: "field__label" }, tr("a passphrase, 12 characters at least")),
      el("input", { id: "bk-seal", name: "pass", class: "input", type: "password", autocomplete: "new-password", minlength: "12", required: true })),
    el("button", { type: "submit", class: "btn" }, tr("export with the secrets sealed")));
    const about = [BACKUP_KIND[v.kind] || clean(v.kind), v.name ? "“" + clean(v.name) + "”" : null,
      v.by ? tr("by {who}", { who: clean(v.by) }) : null, v.version ? "tempeh " + clean(v.version) : null,
      v.from ? tr("from {where}", { where: clean(v.from) }) : null].filter(Boolean).join(" · ");
    full($("backup-view"), el("div", { class: "backup" },
      el("div", { class: "head" },
        el("h3", {}, tr("Snapshot {id}", { id: clean(v.id) })),
        el("button", { type: "button", class: "link", onclick: closeSnapshot }, tr("close"))),
      el("p", { class: "meta" }, about),
      !v.writes && v.why ? el("p", { class: "meta is-error" }, tr("tempeh.yaml cannot be written here: {why}", { why: clean(v.why) })) : null,
      v.config_error ? el("p", { class: "meta is-error" }, tr("tempeh.yaml's settings cannot be set against the snapshot's: {error}", { error: clean(v.config_error) })) : null,
      differ.length ? null : el("p", { class: "state__title" }, tr("The setup now is what the snapshot holds.")),
      rows.length ? el("div", { class: "table-wrap" }, el("table", {},
        el("caption", { class: "visually-hidden" }, tr("Its sections against the setup now")),
        el("thead", {}, el("tr", {},
          el("th", { scope: "col" }, el("span", { class: "visually-hidden" }, tr("pick"))), el("th", { scope: "col" }, tr("section")),
          el("th", { scope: "col" }, tr("against now")), el("th", { scope: "col" }, tr("note")))),
        el("tbody", {}, rows))) : null,
      same.length ? el("p", { class: "meta backup__same" }, tr("The same as now: {sections}", { sections: same.map((s) => clean(s.key)).join(", ") })) : null,
      secs.filter((s) => s.diff).map((s) => el("details", { class: "backup__part", key: "d-" + s.key },
        el("summary", {}, el("code", {}, clean(s.key)), " ", el("span", { class: "meta" }, BACKUP_STATE[s.state] || clean(s.state))), diffPre(s.diff))),
      restore,
      el("h4", {}, tr("Export")),
      el("p", { class: "meta" }, tr("The archive as kept, to keep off this host or to set up another tempeh. With a passphrase, the secrets set here and the API tokens go in, sealed.")),
      el("div", { class: "backup__exports" },
        el("button", { type: "button", class: "btn", onclick: () => downloadBackup(v.id) }, tr("export as kept")), exp)));
    // morph() keeps a checkbox the viewer ticked, and its ticked state with
    // it: what is picked is what backing says.
    for (const box of $("backup-view").querySelectorAll('input[type="checkbox"][id^="bk-"]')) box.checked = backing.picked.has(box.id.slice(3));
  }

  // One restore at a time: the button waits while it runs, and a request
  // that fails on the way (the connection gone with the routes) says so.
  async function restoreSnapshot(passphrase) {
    if (backing.busy) return;
    backing.busy = true;
    const button = document.querySelector(".backup__restore button[type=submit]");
    if (button) button.disabled = true;
    try {
      await restoreNow(passphrase);
    } catch (err) {
      say(clean(err.message), true);
    } finally {
      backing.busy = false;
      renderSnapshot();
    }
  }

  async function restoreNow(passphrase) {
    const v = backing.view;
    if (!v || !backing.picked.size) return;
    const expect = {};
    for (const s of v.sections || []) expect[s.key] = s.version;
    const body = { sections: [...backing.picked], expect, at: v.at };
    if (passphrase) body.passphrase = passphrase;
    if (backing.confirm) body.confirm = backing.typed.trim();
    const r = await send("POST", "api/backups/" + encodeURIComponent(v.id) + "/restore", JSON.stringify(body));
    if (r.status === 428) {
      // Not a failure: the field to type the host in says why it is asked.
      backing.confirm = r.out.confirm || "";
      renderSnapshot();
      if ($("bk-host")) $("bk-host").focus();
      return;
    }
    if (!r.ok) {
      say(clean(r.out.error || String(r.status)), true);
      if (r.status === 409) await openSnapshot(v.id, false); // changed since: look again
      return;
    }
    const out = r.out;
    let note = (out.restored || []).length
      ? tr("Restored {what}; what ran before is snapshot {id}.", { what: clean((out.restored || []).join(", ")), id: clean(out.before || "") })
      : tr("Nothing to restore: those sections are as the snapshot holds them.");
    let bad = false;
    if (out.revert) {
      const c = await send("POST", "api/routing/confirm/" + encodeURIComponent(out.revert)).catch(() => ({ ok: false }));
      if (!c.ok) {
        note += " " + tr("The page could not confirm it through the new route: the settings go back within a minute.");
        bad = true;
      }
    }
    say(note, bad);
    backing.picked.clear();
    backing.confirm = null;
    backing.typed = "";
    await refresh();
    await loadBackups();
  }

  // An archive, fetched with the header changes carry, handed to the
  // browser as a file to save.
  async function downloadBackup(id, passphrase) {
    // A POST: a browser's GET of its own page carries no Origin, which a
    // change of the dashboard's needs. Without a passphrase, as kept.
    const opts = { method: "POST", headers: { "Tempeh-Action": "1", "Content-Type": "application/json" }, cache: "no-store",
      body: JSON.stringify({ passphrase: passphrase || "" }) };
    try {
      const r = await fetch("api/backups/" + encodeURIComponent(id) + "/export", opts);
      signedOut(r);
      if (!r.ok) {
        let msg = r.status + " " + r.statusText;
        try { msg = (await r.json()).error || msg; } catch { /* not JSON */ }
        throw new Error(msg);
      }
      const url = URL.createObjectURL(await r.blob());
      const a = el("a", { href: url, download: "tempeh-" + id + (passphrase ? "-sealed" : "") + ".tar.gz", hidden: true });
      document.body.append(a);
      a.click();
      a.remove();
      setTimeout(() => URL.revokeObjectURL(url), 60000);
      say(passphrase ? tr("Exported, with the secrets sealed.") : tr("Exported."));
    } catch (err) {
      say(clean(err.message), true);
    }
  }

  function wireBackups() {
    $("backups-make").onsubmit = (ev) => {
      ev.preventDefault();
      const name = $("backups-name").value.trim();
      doing(async () => {
        await write("POST", "api/backups", JSON.stringify({ name }));
        $("backups-name").value = "";
        await loadBackups();
      }, tr("Snapshot made."));
    };
    // the file picked, by its name in the page's language: the browser's own
    // field speaks the browser's language and cuts the name short
    // While one is sent, none other: a second press, or another file picked
    // meanwhile, waits until it is in.
    let importing = false;
    const picked = () => {
      const file = $("backups-file").files[0];
      $("backups-file-name").textContent = file ? clean(file.name) : tr("none chosen");
      $("backups-take").disabled = !file || importing;
    };
    $("backups-file").onchange = picked;
    picked(); // a file the browser kept over a reload
    $("backups-import").onsubmit = (ev) => {
      ev.preventDefault();
      const file = $("backups-file").files[0];
      if (!file || importing) return;
      importing = true;
      picked();
      doing(async () => {
        let m;
        try {
          m = await write("POST", "api/backups/import", file, "application/gzip");
          if ($("backups-file").files[0] === file) $("backups-file").value = ""; // not one picked meanwhile
        } finally {
          importing = false;
          picked(); // the file, or none once it is in; a failure can be sent again
        }
        await loadBackups();
        if (m && m.id) await openSnapshot(m.id, true);
      }, tr("Taken in as a snapshot of its own."));
    };
  }

  async function refresh() {
    clearTimeout(state.timer);
    const gen = ++state.gen;
    state.ledgerGen++; state.focusGen++; // a quick refresh in flight is for what was shown before
    const statsSeq = ++state.statsSeq;
    state.stale = "";
    // The statistics compare with the window before; the rest need not.
    const statsPath = "api/stats?window=" + state.window + "&top=10";
    const compare = state.page === "statistics" ? "&compare=1" : "";
    const [status, stats, rules, bans, overall, swarms, costs, bypassing, added, uploaded, blocked, logins, served, upstreams, botRules, botStats, refusedStats, shared, tokenList, apiList, feedList, alertRep, mcpRep, serviceRep, lookupRep, reportRep, anomalyRep, patternRep, attackRep, mcpEndpoints, mcpStats, apisConf, nelRep, roomsRep, scriptsRep, thRep, cacheRep, proposalRep, sourceRep, hubRep, edgeRep] = await Promise.allSettled([
      api("api/status"),
      api(statsPath + compare + (state.host ? "&host=" + encodeURIComponent(state.host) : "")),
      api("api/rules"),
      api("api/bans"),
      state.host ? api(statsPath) : null, // for the host picker
      api("api/swarms?top=50" + (state.host ? "&host=" + encodeURIComponent(state.host) : "")),
      api("api/costs?top=15" + (state.host ? "&host=" + encodeURIComponent(state.host) : "")),
      api("api/bypass"),
      api("api/policies"),
      allowed.admin ? api("api/sigma") : [],
      allowed.enabled ? api("api/blocklist") : null,
      api("api/logins"),
      api("api/hosts"),
      api("api/routes"),
      api("api/bots"),
      state.page === "bots" ? api("api/stats?window=" + state.window + "&top=50" + (state.host ? "&host=" + encodeURIComponent(state.host) : "")) : null,
      state.page === "settings" && state.sec === "hosts" ? api("api/stats?window=24h&top=50") : null,
      allowed.enabled && allowed.share && state.page === "settings" && state.sec === "access" ? api("api/shares") : null,
      allowed.admin && state.page === "settings" && state.sec === "access" ? api("api/tokens") : null,
      api("api/openapi"),
      state.page === "settings" && state.sec === "integrations" ? api("api/feeds") : null,
      allowed.admin && state.page === "settings" && state.sec === "integrations" ? api("api/notify") : null,
      state.page === "settings" && state.sec === "mcp" ? api("api/mcp/grants") : null,
      allowed.admin && state.page === "settings" && state.sec === "integrations" ? api("api/services") : null,
      allowed.admin && state.page === "settings" && state.sec === "integrations" ? api("api/lookups") : null,
      allowed.admin && state.page === "settings" && state.sec === "integrations" ? api("api/reports") : null,
      state.page === "anomalies" ? api("api/anomalies") : null,
      state.page === "anomalies" ? api("api/patterns") : null,
      state.page === "attacks" ? api("api/attacks" + (state.host ? "?host=" + encodeURIComponent(state.host) : "")) : null,
      state.page === "settings" && state.sec === "mcp" ? api("api/mcp/endpoints") : null,
      state.page === "settings" && state.sec === "mcp" ? api("api/stats?window=24h&top=50") : null,
      state.page === "apis" ? api("api/openapi/apis") : null,
      state.page === "settings" && state.sec === "status" ? api("api/nel") : null,
      featureOn("waiting_room") ? api("api/rooms") : null,
      state.page === "settings" && state.sec === "status" && featureOn("page_scripts") ? api("api/pagescripts") : null,
      state.page === "rules" ? api("api/thresholds") : null,
      featureOn("cache") ? api("api/cache") : null,
      state.page === "settings" && state.sec === "mcp" ? api("api/mcp/proposals") : null,
      state.page === "rules" ? api("api/rule-sources") : null,
      state.page === "rules" ? api("api/rule-hub") : null,
      state.page === "bans" ? api("api/edge-push") : null,
    ]);
    if (gen !== state.gen) return; // another host or window took over
    const all = state.host ? overall : stats;
    if (all.status === "fulfilled" && all.value) renderHosts(all.value);
    if (rules.status === "fulfilled") {
      state.rules = new Map((rules.value || []).map((r) => [r.id, r.title || r.id]));
      ruling.all = (rules.value || []).filter((r) => !isGone("rule:" + r.id));
      ruling.added = new Map((added.status === "fulfilled" && added.value || []).map((p) => [p.id, p]));
      ruling.uploaded = new Set((uploaded.status === "fulfilled" && uploaded.value || []).map((s) => s.id));
      if (sourceRep.status === "fulfilled" && sourceRep.value) noteHubs(sourceRep.value); // a rule's row has its way there
      renderRules();
      if (sourceRep.status === "fulfilled" && sourceRep.value) renderRuleSources(sourceRep.value);
      else if (sourceRep.status === "rejected") stale($("sources"), "api/rule-sources", sourceRep.reason);
      if (hubRep.status === "fulfilled" && hubRep.value) renderRuleHub(hubRep.value);
      else if (hubRep.status === "rejected") stale($("hub"), "api/rule-hub", hubRep.reason);
      if (added.status === "fulfilled" && uploaded.status === "fulfilled") syncEditing(); // a list that failed to come says nothing of what was deleted
    }
    if (roomsRep.status === "fulfilled" && roomsRep.value) {
      state.rooms = roomsRep.value;
      // Numbers and a way nobody changed follow what the file says.
      if (["guard-active", "guard-per-min", "guard-queue"].every((id) => $(id).value === ($(id).dataset.was || ""))) syncGuardRoom();
    }
    if (status.status === "fulfilled") state.edge = status.value.edge_push || null;
    noteEdgeBans(edgeRep.value, edgeRep.status === "rejected");
    if (bypassing.status === "fulfilled") renderBypass(bypassing.value || []);
    if (logins.status === "fulfilled") renderLogins(logins.value || [], stats.status === "fulfilled" ? stats.value : null);
    if (refusedStats.status === "fulfilled" && refusedStats.value) refusing.rows = (refusedStats.value.top || {}).misdirected_hosts || [];
    if (served.status === "fulfilled" && served.value) renderHostList(trimGone(served.value, "added", (e) => "host:" + e.name));
    if (upstreams.status === "fulfilled" && upstreams.value) renderUpstreams(trimGone(upstreams.value, "added", (e) => "route:" + e.host));
    $("shares-block").hidden = !(allowed.enabled && allowed.share);
    if (shared.status === "fulfilled" && shared.value) renderShares(shared.value.filter((s) => !isGone("share:" + s.id)));
    $("tokens-block").hidden = !allowed.admin;
    renderSections();
    if (state.page === "settings" && state.sec === "hosts" && (featureOn("markdown") || featureOn("agent_search"))) loadAgents();
    if (state.page === "settings" && state.sec === "network") loadNetwork();
    if (state.page === "bots") loadRobotsTxt();
    $("alerts-block").hidden = !allowed.admin;
    if (alertRep.status === "fulfilled" && alertRep.value) renderAlerts(alertRep.value);
    $("keys-block").hidden = !allowed.admin;
    $("lookups-block").hidden = !allowed.admin;
    if (lookupRep.status === "fulfilled" && lookupRep.value) renderLookups(lookupRep.value);
    else if (lookupRep.status === "rejected") stale($("lookups"), "api/lookups", lookupRep.reason);
    $("reports-block").hidden = !allowed.admin;
    if (reportRep.status === "fulfilled" && reportRep.value) renderReports(reportRep.value);
    else if (reportRep.status === "rejected") stale($("reports"), "api/reports", reportRep.reason);
    if (serviceRep.status === "fulfilled" && serviceRep.value) renderServices(serviceRep.value);
    else if (serviceRep.status === "rejected") stale($("keys"), "api/services", serviceRep.reason);
    if (feedList.status === "fulfilled" && feedList.value) renderFeeds(feedList.value);
    else if (feedList.status === "rejected") stale($("feeds"), "api/feeds", feedList.reason);
    renderIntList();
    if (tokenList.status === "fulfilled" && tokenList.value) renderTokens(tokenList.value.filter((t) => !isGone("token:" + t.id)));
    if (mcpRep.status === "fulfilled" && mcpRep.value) renderMCP(mcpRep.value);
    else if (state.page === "settings" && state.sec === "mcp") $("mcp-block").hidden = true;
    if (proposalRep.status === "fulfilled" && proposalRep.value) renderMCPProposals(proposalRep.value);
    else if (proposalRep.status === "rejected") stale($("mcp-proposals"), "api/mcp/proposals", proposalRep.reason);
    if (mcpEndpoints.status === "fulfilled" && mcpEndpoints.value) {
      renderMCPOwn(mcpEndpoints.value.server);
      await renderMCPServers(mcpEndpoints.value, mcpStats.status === "fulfilled" ? mcpStats.value : null, gen);
      if (gen !== state.gen) return;
    } else if (mcpEndpoints.status === "rejected") stale($("mcp-servers"), "api/mcp/endpoints", mcpEndpoints.reason);
    if (apiList.status === "fulfilled" && apiList.value) {
      // Admins find the page to add the first API on.
      $("apis-tab").hidden = !apiList.value.length && state.page !== "apis" && !allowed.admin;
      if (state.page === "apis") await renderAPIs(apiList.value, gen, apisConf.status === "fulfilled" ? apisConf.value : null);
    }
    if (anomalyRep.status === "fulfilled" && anomalyRep.value) renderAnomalies(anomalyRep.value);
    else if (anomalyRep.status === "rejected") stale($("anomalies-open"), "api/anomalies", anomalyRep.reason);
    if (patternRep.status === "fulfilled" && patternRep.value) renderPatterns(patternRep.value);
    else if (patternRep.status === "rejected") stale($("patterns"), "api/patterns", patternRep.reason);
    if (attackRep.status === "fulfilled" && attackRep.value) renderAttacks(attackRep.value);
    else if (attackRep.status === "rejected") stale($("attacks-open"), "api/attacks", attackRep.reason);
    if (botRules.status === "fulfilled" && botRules.value) {
      bots.rep = botRules.value;
      if (botStats.status === "fulfilled" && botStats.value) bots.stats = botStats.value;
      renderBots();
    }
    if (allowed.enabled) {
      renderGuard();
      renderBlocklist(blocked.status === "fulfilled" ? trimGone(blocked.value, "entries", (e) => "block:" + e.prefix) : null);
    }
    if (status.status === "fulfilled") renderStatus(status.value);
    if (thRep.status === "fulfilled" && thRep.value) renderThresholds(thRep.value);
    if (nelRep.status === "fulfilled" && nelRep.value) renderNEL(nelRep.value);
    if (scriptsRep.status === "fulfilled" && scriptsRep.value) renderPageScripts(scriptsRep.value);
    if (state.page === "rooms") {
      if (roomsRep.status === "fulfilled" && roomsRep.value) renderRooms(roomsRep.value);
      else if (roomsRep.status === "rejected") stale($("rooms"), "api/rooms", roomsRep.reason); // a page in its place (a proxy's sign-in) is no list
    }
    if (stats.status === "fulfilled") {
      if (statsSeq > state.statsShown) { // not over newer figures a quick refresh drew
        state.statsShown = statsSeq;
        renderCharts(stats.value);
        renderTotals(true);
        renderTops(stats.value);
        renderMap(stats.value);
      }
      renderSaved(stats.value, all.status === "fulfilled" && all.value ? all.value.lifetime : null);
      if (state.page === "rooms") renderRoomsOverTime(stats.value);
      if (state.page === "statistics") renderStatistics(stats.value);
    } else {
      for (const id of ["totals", "charts", "tops", "saved-figures", "saved-chart", "worldmap", "room-chart", "stats-kpis", "stats-chart", "stats-endpoints", "stats-tops"]) stale($(id), "api/stats", stats.reason);
    }
    if (cacheRep.status === "fulfilled" && cacheRep.value) {
      caching.view = cacheRep.value;
      $("cache-tab").hidden = !(caching.view.hosts || []).length && state.page !== "cache";
      if (state.page === "cache") {
        renderCache(stats.status === "fulfilled" ? stats.value : null);
        renderCacheKept();
      }
    } else if (cacheRep.status === "rejected" && state.page === "cache") {
      stale($("cache-kept"), "api/cache", cacheRep.reason);
    }
    if (swarms.status === "fulfilled") {
      renderSwarms(swarms.value);
    } else if (/disabled/.test(swarms.reason.message)) {
      $("swarms-meta").textContent = "";
      empty($("swarms"), tr("Swarms are off."), tr("swarms.enabled in tempeh.yaml groups clients that look alike."));
    } else {
      stale($("swarms"), "api/swarms", swarms.reason);
    }
    if (costs.status === "fulfilled") {
      renderRoutes(costs.value);
    } else if (/off/.test(costs.reason.message)) {
      $("routes-meta").textContent = "";
      empty($("routes"), tr("Cost learning is off."), tr("costs.learn in tempeh.yaml measures what each route costs the upstream."));
    } else {
      stale($("routes"), "api/costs", costs.reason);
    }
    if (bans.status === "fulfilled") {
      state.bans = bans.value || [];
      renderBans();
    } else {
      stale($("bans"), "api/bans", bans.reason);
    }
    firstSettled();
    if (state.page === "audit") await loadAudit(true);
    renderScope();
    await loadEvents(true);
    if (gen !== state.gen) return;
    markUpdated();
    schedule();
  }

  function schedule() {
    clearTimeout(state.timer);
    if (state.live && !document.hidden) state.timer = setTimeout(refresh, REFRESH_MS);
  }

  // New decisions (the stream says so, once a second at most): the list
  // and the figures they move, not the rest of the page, which the 15 s
  // refresh keeps. One at a time; one that comes meanwhile runs after it.
  let quickBusy = false, quickAgain = false;
  async function quickRefresh() {
    if (!state.live || document.hidden) return;
    if (quickBusy) { quickAgain = true; return; }
    quickBusy = true;
    try {
      const gen = state.gen, statsSeq = ++state.statsSeq;
      const statsPath = "api/stats?window=" + state.window + "&top=10" + (state.host ? "&host=" + encodeURIComponent(state.host) : "");
      const [stats] = await Promise.allSettled([api(statsPath), loadEvents(true)]);
      if (gen !== state.gen) return; // a full refresh started meanwhile: it draws everything
      if (stats.status === "fulfilled") {
        if (statsSeq > state.statsShown) {
          state.statsShown = statsSeq;
          renderCharts(stats.value);
          renderTotals(true);
          renderTops(stats.value);
          renderMap(stats.value);
        }
      } else {
        for (const id of ["totals", "charts", "tops", "worldmap"]) stale($(id), "api/stats", stats.reason);
      }
      markUpdated();
    } finally {
      quickBusy = false;
      if (quickAgain) { quickAgain = false; quickRefresh(); }
    }
  }

  // markUpdated says in the bar when the page last got what it shows, or
  // what failed since the last full refresh.
  function markUpdated() {
    if (!state.stale) state.fresh = Date.now();
    $("updated").textContent = state.stale ? (state.fresh ? tr("not updated since {time}", { time: clock(state.fresh) }) : tr("could not update"))
      : streaming ? tr("live, updated {time}", { time: clock(state.fresh) }) : tr("updated {time}", { time: clock(state.fresh) });
    $("updated").dataset.live = !state.stale && streaming ? "1" : "";
    $("updated").title = state.stale ? clean(state.stale) : streaming ? tr("Decisions, their figures and changes show as they come; the rest of the page every 15 seconds") : "";
    $("updated").classList.toggle("is-stale", !!state.stale);
  }

  function renderTabs() {
    document.body.dataset.page = state.page;
    document.body.dataset.sec = state.sec;
    // A settings part is its own item in the sidebar: it is current with
    // its page and its part.
    let here = null;
    for (const a of document.querySelectorAll("[data-nav]")) {
      const on = a.dataset.nav === state.page && (!a.dataset.navSec || a.dataset.navSec === state.sec);
      if (on) { a.setAttribute("aria-current", "page"); here = here || a; } else a.removeAttribute("aria-current");
    }
    // The top bar says where this is: the group, then the page.
    const group = here && here.closest("[data-group]");
    $("where").replaceChildren(...[
      group ? el("span", { class: "where__group" }, (group.querySelector(".side__label") || { textContent: group.dataset.group }).textContent.trim()) : null,
      group ? el("span", { class: "where__sep", "aria-hidden": "true" }, "/") : null,
      el("span", { class: "where__page" }, here ? here.textContent.trim() : state.page),
    ].filter(Boolean));
    for (const a of document.querySelectorAll("[data-window]")) {
      const p = new URLSearchParams(location.search);
      p.set("window", a.dataset.window);
      a.href = "?" + p;
      if (a.dataset.window === state.window) a.setAttribute("aria-current", "page");
      else a.removeAttribute("aria-current");
    }
    for (const b of document.querySelectorAll("[data-action]")) b.setAttribute("aria-pressed", String(b.dataset.action === state.action));
  }

  function loadingAll() {
    if ($("totals").firstElementChild) pending($("totals"));
    else {
      $("totals").replaceChildren(...Array.from({ length: 4 }, () => {
        const c = el("div", { class: "stat" });
        skeleton(c, 1, "figure");
        return c;
      }));
    }
    pending($("charts"), 1, "plot");
    pending($("saved-figures"), 3);
    pending($("saved-chart"), 1, "plot");
    pending($("ledger"), 8);
    pending($("why"), 6);
    pending($("tops"), 6);
    pending($("swarms"), 3);
    pending($("routes"), 3);
    pending($("bans"), 2);
  }

  // ---- wiring ----------------------------------------------------------------

  // A row of tabs that scrolls sideways (a phone) keeps the chosen one in
  // view: when it is chosen, when its page shows and when the width changes.
  function keepPressed(strip) {
    const t = strip.querySelector('.tab[aria-pressed="true"]');
    if (!t || strip.scrollWidth <= strip.clientWidth) return;
    const s = strip.getBoundingClientRect(), r = t.getBoundingClientRect();
    if (r.left < s.left) strip.scrollLeft -= s.left - r.left + 8;
    else if (r.right > s.right) strip.scrollLeft += r.right - s.right + 8;
  }
  const keepAllPressed = () => { for (const f of document.querySelectorAll(".filters")) keepPressed(f); };
  // only a tab newly chosen: a refresh sets every tab's aria-pressed again,
  // which must not pull back a row someone scrolled
  new MutationObserver((changes) => {
    const rows = new Set();
    for (const c of changes) {
      if (c.oldValue === "true" || c.target.getAttribute("aria-pressed") !== "true") continue;
      const f = c.target.closest && c.target.closest(".filters");
      if (f) rows.add(f);
    }
    for (const f of rows) keepPressed(f);
  }).observe(document.body, { subtree: true, attributes: true, attributeOldValue: true, attributeFilter: ["aria-pressed"] });
  // the width only: a phone's bar folding away as the page scrolls changes
  // the height, and must not pull back a row someone scrolled
  let tabsWidth = innerWidth;
  addEventListener("resize", () => {
    if (innerWidth === tabsWidth) return;
    tabsWidth = innerWidth;
    requestAnimationFrame(keepAllPressed);
  });

  // Pages are parts of this one: everything keeps loading, the tabs pick
  // what shows.
  function setPage(page, top = true) {
    if (!PAGES.includes(page)) return;
    state.page = page;
    syncURL();
    renderTabs();
    requestAnimationFrame(fitColumns); // the table was laid out hidden
    requestAnimationFrame(keepAllPressed);
    if (top) window.scrollTo({ top: 0 });
    if (page === "bots" || page === "settings" || page === "apis" || page === "anomalies" || page === "attacks" || page === "cache" || page === "statistics" || page === "rooms" || page === "rules" || page === "bans") refresh(); // their lists are only fetched while shown
    if (page === "audit") {
      pending($("audit"), 8);
      loadAudit();
    }
    if (page === "backups") {
      pending($("backups"), 4);
      loadBackups();
    }
  }
  // The parts of settings, as the pages are: only the one shown is in view,
  // and what only it lists is fetched when it opens.
  function setSec(sec, top = true) {
    if (!SECTIONS.includes(sec)) return;
    state.sec = sec;
    syncURL();
    renderTabs();
    requestAnimationFrame(fitColumns);
    requestAnimationFrame(keepAllPressed);
    if (top) window.scrollTo({ top: 0 });
    if (sec === "hosts" || sec === "network" || sec === "access" || sec === "mcp" || sec === "integrations" || sec === "status") refresh();
  }
  // Access holds shared links and tokens; with neither allowed it goes.
  function renderSections() {
    const none = $("shares-block").hidden && $("tokens-block").hidden;
    $("access-nav").hidden = none;
    if (none && state.sec === "access") setSec("hosts", false);
  }
  // Back to the top, on a phone, once the page is a screen or more down.
  const toTop = $("to-top");
  let topFrame = 0;
  addEventListener("scroll", () => {
    if (topFrame) return;
    topFrame = requestAnimationFrame(() => {
      topFrame = 0;
      toTop.hidden = scrollY < innerHeight;
    });
  }, { passive: true });
  toTop.addEventListener("click", () => {
    window.scrollTo({ top: 0, behavior: calm.matches ? "auto" : "smooth" });
    // The current page's item, or where it sits in the closed menu (a phone)
    // or the folded rail (a desktop), the button that shows it.
    const here = document.querySelector("[data-nav][aria-current=page]");
    const to = [here, $("side-menu"), $("side-fold")].find((n) => n && n.getClientRects().length);
    if (to) to.focus({ preventScroll: true });
  });

  for (const a of document.querySelectorAll("[data-nav]")) {
    a.addEventListener("click", (ev) => {
      if (ev.metaKey || ev.ctrlKey || ev.shiftKey || ev.button === 1) return; // a new tab gets its own
      ev.preventDefault();
      if (side.hasAttribute("data-open")) { openMenu(false); menuButton.focus(); } // the item picked goes with the menu
      const sec = a.dataset.navSec;
      if (state.page === a.dataset.nav && (!sec || state.sec === sec)) return;
      if (sec && SECTIONS.includes(sec)) state.sec = sec;
      setPage(a.dataset.nav);
    });
  }
  // On a phone the sidebar is a bar, and its pages a menu that opens
  // under it; a page picked, Escape, a click or the focus outside it, or a
  // wide window closes it.
  const side = $("side"), menuButton = $("side-menu");
  function openMenu(open) {
    if (!side.hasAttribute("data-open") === !open) return;
    side.toggleAttribute("data-open", open);
    menuButton.setAttribute("aria-expanded", String(open));
    menuButton.title = open ? tr("Close the menu") : tr("Open the menu");
    menuButton.setAttribute("aria-label", menuButton.title); // its name, not "Pages" like the page of that name
    if (open) footShade(); // the drawer, as it lays out now: is there more below its foot?
  }
  menuButton.addEventListener("click", () => openMenu(!side.hasAttribute("data-open")));
  document.addEventListener("keydown", (ev) => {
    if (ev.key === "Escape" && side.hasAttribute("data-open")) { openMenu(false); menuButton.focus(); }
  });
  side.addEventListener("focusout", (ev) => {
    // Tab out of it; a click on its own text (focus going nowhere) keeps it open
    if (side.hasAttribute("data-open") && ev.relatedTarget instanceof Node && !side.contains(ev.relatedTarget)) openMenu(false);
  });
  // A click, not a press: closed on the press, the click after it would land
  // on what lay under the dimmed page (Safari on a phone).
  document.addEventListener("click", (ev) => {
    // outside it, or on the dimmed page behind the drawer (the bar's own ::after, so the bar is the target)
    if (side.hasAttribute("data-open") && (!side.contains(ev.target) || ev.target === side)) openMenu(false);
  });
  matchMedia("(min-width: 60.01rem)").addEventListener("change", (m) => { if (m.matches) openMenu(false); });
  // On a desktop the sidebar folds to a rail with the logo and this button,
  // as this browser last left it; side.js folds it before the page is drawn.
  const fold = $("side-fold"), root = document.documentElement;
  function showFold() {
    const folded = root.dataset.side === "folded";
    fold.setAttribute("aria-expanded", String(!folded));
    fold.title = folded ? tr("Unfold the sidebar") : tr("Fold the sidebar");
    // Folded, an item shows its icon alone: its tooltip names it, before what it holds.
    for (const a of side.querySelectorAll(".side__item:not(.me__button)")) { // the account names itself (renderMe)
      const name = a.querySelector(".side__text").textContent.trim();
      if (!("desc" in a.dataset)) a.dataset.desc = a.title === name ? "" : a.title; // docs' title is its name
      const desc = a.dataset.desc;
      const title = folded ? name + (desc ? ": " + desc : "") : desc;
      if (title) a.title = title; else a.removeAttribute("title");
    }
  }
  // Where dialogs do not know closedby (Safari), a press and a release outside
  // the JA4 dialog close it too, as closedby="any" does elsewhere. The point,
  // not the target: the dialog is the target of its own padding as well.
  if (!("closedBy" in HTMLDialogElement.prototype)) {
    const dialog = $("ja4-dialog");
    const outside = (e) => {
      const r = dialog.getBoundingClientRect();
      return e.clientX < r.left || e.clientX > r.right || e.clientY < r.top || e.clientY > r.bottom;
    };
    let pressedOutside = false;
    dialog.addEventListener("pointerdown", (e) => { pressedOutside = outside(e); });
    dialog.addEventListener("pointerup", (e) => { if (pressedOutside && outside(e)) dialog.close(); });
  }
  // The account at the sidebar's foot opens over the page: who, what they
  // may do, the language. Beside a floating sidebar its panel is fixed by
  // the button (the sidebar scrolls and would cut it off), over it while
  // open, beside the rail while folded; in the phone's drawer it opens in
  // place. A language another draws the page again in it.
  const me = $("me"), mePanel = $("me-panel");
  const wide = matchMedia("(min-width: 60.01rem)");
  const placeMe = (force) => {
    if (!(me.open || force === true) || !wide.matches) return;
    const b = me.querySelector("summary").getBoundingClientRect(), s = side.getBoundingClientRect();
    const rail = root.dataset.side === "folded" && !side.classList.contains("is-peek");
    mePanel.style.left = (rail ? s.right + 8 : b.left) + "px";
    const bottom = Math.max(8, innerHeight - (rail ? b.bottom : b.top - 6));
    mePanel.style.bottom = bottom + "px";
    // a short window scrolls it, its top on the screen down to a window of
    // about 200px; a property only the wide layout reads, so the drawer
    // keeps no height of a wide window's
    mePanel.style.setProperty("--me-max", Math.max(160, innerHeight - bottom - 8) + "px");
  };
  me.querySelector("summary").addEventListener("click", () => { if (!me.open) placeMe(true); }); // placed before it shows, not a frame after
  me.addEventListener("toggle", () => {
    placeMe();
    if (me.open && !wide.matches) mePanel.scrollIntoView({ block: "nearest" });
  });
  new ResizeObserver(placeMe).observe(side);
  side.addEventListener("scroll", placeMe, { passive: true });
  // Pages under the sidebar's foot, out of sight: a shade over the foot
  // says there is more to scroll to. The sidebar scrolls on a wide screen,
  // the drawer (#side-nav) on a phone: whichever of them has more below.
  const foot = side.querySelector(".side__foot"), sideNav = $("side-nav");
  const below = (n) => getComputedStyle(n).overflowY !== "visible" && n.scrollHeight - n.scrollTop - n.clientHeight > 1;
  const footShade = () => foot.classList.toggle("is-over", below(side) || below(sideNav));
  for (const n of [side, sideNav]) {
    n.addEventListener("scroll", footShade, { passive: true });
    new ResizeObserver(footShade).observe(n); // the width, and pages shown or hidden as the role loads
  }
  addEventListener("resize", placeMe);
  document.addEventListener("pointerdown", (ev) => { if (me.open && !me.contains(ev.target)) me.open = false; });
  me.addEventListener("keydown", (ev) => {
    if (ev.key !== "Escape" || !me.open) return;
    ev.stopPropagation(); // the menu shuts, not the drawer around it
    if (!langList.hidden && (langList.contains(document.activeElement) || document.activeElement === langNow)) {
      showLangs(false); // the languages first, then the menu
      langNow.focus();
      return;
    }
    me.open = false;
    me.querySelector("summary").focus();
  });
  // The language shown, and under it, opened, the others: each by its flag
  // and its own name.
  const langNow = $("me-lang-now"), langList = $("me-langs");
  for (const b of langList.querySelectorAll(".me__lang")) {
    const now = b.dataset.lang === I18N.lang;
    b.hidden = now;
    if (now) $("me-lang-shown").replaceChildren(...[...b.childNodes].map((n) => n.cloneNode(true)));
    if (now) $("me-lang-shown").lang = b.lang;
    b.addEventListener("click", () => I18N.setLang(b.dataset.lang));
  }
  const showLangs = (open) => {
    langList.hidden = !open;
    langNow.setAttribute("aria-expanded", String(open));
    if (open) langList.scrollIntoView({ block: "nearest" }); // a short window: the panel, or the drawer, scrolls to them
  };
  langNow.addEventListener("click", () => showLangs(langList.hidden));
  me.addEventListener("toggle", () => { if (!me.open) showLangs(false); });
  // Folded, the rail opens over the page while a mouse rests on it or a
  // key's focus is in it (peek). The pointer waits a moment either way, so
  // passing over the rail opens nothing; the class and the width change
  // together, the open layout never squeezed into the rail. Folded by a
  // click, a page picked or Escape, it stays a rail until the pointer or the
  // focus has left it, or a key moves the focus on. A touch opens nothing.
  let noPeek = false, peekTimer = 0;
  const peek = (on) => {
    clearTimeout(peekTimer);
    side.classList.toggle("is-peek", on && root.dataset.side === "folded" && !noPeek && !me.open); // the account open beside the rail stays put
  };
  const peekSoon = (on) => { clearTimeout(peekTimer); peekTimer = setTimeout(() => peek(on), on ? 120 : 150); };
  const unpeek = () => { noPeek = true; peek(false); };
  side.addEventListener("pointerenter", (ev) => { if (ev.pointerType !== "touch") peekSoon(true); });
  side.addEventListener("pointerleave", () => {
    noPeek = false;
    if (side.matches(":has(:focus-visible)")) clearTimeout(peekTimer); else peekSoon(false);
  });
  // a key moving the focus on in it opens it again, after Escape or a page picked as well
  side.addEventListener("focusin", () => { if (side.matches(":has(:focus-visible)")) { noPeek = false; peek(true); } });
  side.addEventListener("focusout", (ev) => {
    if (ev.relatedTarget instanceof Node && side.contains(ev.relatedTarget)) return;
    noPeek = false;
    if (!side.matches(":hover")) peek(false);
  });
  side.addEventListener("keydown", (ev) => { if (ev.key === "Escape" && root.dataset.side === "folded") unpeek(); });
  for (const a of side.querySelectorAll("[data-nav]")) a.addEventListener("click", () => { if (root.dataset.side === "folded") unpeek(); }); // a peek still waiting too
  showFold();
  fold.addEventListener("click", (ev) => {
    const folded = root.dataset.side !== "folded";
    // folded by a click, the rail stays a rail under the pointer; by a key, the next Tab peeks
    noPeek = folded && ev.detail > 0;
    peek(false);
    if (folded) root.dataset.side = "folded"; else delete root.dataset.side;
    try {
      if (folded) localStorage.setItem("tempeh-side", "folded"); else localStorage.removeItem("tempeh-side");
    } catch { /* private window: for this page only */ }
    showFold();
    requestAnimationFrame(fitColumns); // the ledger has another width; the chart and the map see it themselves
  });

  for (const a of document.querySelectorAll("[data-window]")) {
    a.addEventListener("click", (ev) => {
      ev.preventDefault();
      if (state.window === a.dataset.window) return;
      state.window = a.dataset.window;
      syncURL();
      renderTabs();
      pending($("totals"));
      pending($("charts"), 1, "plot");
      pending($("saved-figures"), 3);
      pending($("saved-chart"), 1, "plot");
      pending($("tops"), 6);
      refresh();
    });
  }
  for (const b of document.querySelectorAll("[data-action]")) {
    b.addEventListener("click", () => {
      if (state.action === b.dataset.action) return;
      state.action = b.dataset.action;
      state.event = "";
      resetPaging();
      syncURL();
      renderTabs();
      pending($("ledger"), 8);
      loadEvents();
    });
  }
  const hostField = $("host");
  hostField.addEventListener("input", () => { hostCombo.typed = true; openHostPick(false); });
  hostField.addEventListener("focus", () => hostField.select()); // typing replaces the host shown
  hostField.addEventListener("click", () => { // after the mouseup that undid the focus's selection
    if (!$("host-list").hidden) return;
    hostField.select();
    openHostPick(false);
  });
  hostField.addEventListener("keydown", (ev) => {
    const open = !$("host-list").hidden;
    if (ev.key === "ArrowDown" || ev.key === "ArrowUp") {
      ev.preventDefault();
      if (!open) openHostPick(false);
      else moveHostPick(ev.key === "ArrowDown" ? 1 : -1);
    } else if ((ev.key === "Home" || ev.key === "End") && open && !hostCombo.typed) {
      ev.preventDefault();
      hostCombo.active = ev.key === "Home" ? 0 : hostCombo.items.length - 1;
      moveHostPick(0);
    } else if (ev.key === "Enter") {
      ev.preventDefault();
      commitHost();
    } else if (ev.key === "Escape" && (open || hostField.value !== state.host)) {
      ev.preventDefault(); // the field shows the host picked again
      closeHostPick();
      hostField.value = state.host;
      hostField.select();
    }
  });
  hostField.addEventListener("blur", () => { closeHostPick(); hostField.value = state.host; });
  const hostToggle = $("host-toggle");
  hostToggle.addEventListener("mousedown", (ev) => ev.preventDefault()); // the field keeps (or takes) the focus
  hostToggle.addEventListener("click", () => {
    if (!$("host-list").hidden) { closeHostPick(); return; }
    if (document.activeElement !== hostField) hostField.focus();
    hostCombo.typed = false;
    openHostPick(false);
  });
  const search = $("q");
  search.value = state.q;
  let typing = 0;
  const commit = () => { clearTimeout(typing); setQuery(search.value); };
  search.addEventListener("input", () => {
    clearTimeout(typing);
    state.draft = unfinished(search.value);
    if (!state.draft) typing = setTimeout(commit, 400);
    renderNote();
    openSuggest();
  });
  search.addEventListener("keydown", (ev) => {
    const open = !$("q-suggest").hidden;
    if (ev.key === "ArrowDown" || ev.key === "ArrowUp") {
      if (!open) openSuggest();
      else moveSuggest(ev.key === "ArrowDown" ? 1 : -1);
      ev.preventDefault();
    } else if (ev.key === "Enter") {
      ev.preventDefault();
      if (open && suggest.active >= 0) suggest.items[suggest.active].apply();
      else { closeSuggest(); commit(); }
    } else if (ev.key === "Escape" && open) {
      ev.preventDefault(); // the field keeps its query: Escape again clears it
      closeSuggest();
    }
  });
  for (const ev of ["focus", "click"]) search.addEventListener(ev, openSuggest);
  search.addEventListener("blur", closeSuggest);
  search.addEventListener("search", commit); // the field's own clear button
  $("q-help-toggle").addEventListener("click", (ev) => openHelp(ev.currentTarget.getAttribute("aria-expanded") !== "true"));
  for (const b of $("q-help").querySelectorAll("button[data-q]")) {
    b.addEventListener("click", () => { setQuery(b.dataset.q); search.focus(); });
  }
  renderQueryHelp();
  for (const b of document.querySelectorAll("[data-audit-window]")) b.addEventListener("click", () => auditFilter((a) => { a.window = b.dataset.auditWindow; }));
  for (const b of document.querySelectorAll("[data-audit-kind]")) b.addEventListener("click", () => auditFilter((a) => { a.kind = b.dataset.auditKind; }));
  $("audit-actor").addEventListener("change", (ev) => auditFilter((a) => { a.actor = ev.target.value; }));
  $("audit-action").addEventListener("change", (ev) => auditFilter((a) => { a.action = ev.target.value; }));
  auditPicker($("audit-actor"), [], auditing.actor, tr("everyone"));
  auditPicker($("audit-action"), [], auditing.action, tr("every action"));
  wireBackups();
  wireCache();
  wireRoomSettings();
  wireRoomEvents();
  wireRoomPaths();
  wireNetwork();
  wireRobotsTxt();
  $("audit-q").value = auditing.q;
  let auditTyping = 0;
  $("audit-q").addEventListener("input", (ev) => {
    clearTimeout(auditTyping);
    auditTyping = setTimeout(() => {
      const v = ev.target.value.trim().slice(0, 256);
      if (v !== auditing.q) auditFilter((a) => { a.q = v; });
    }, 400);
  });
  // / goes to the search, as on most sites with one.
  document.addEventListener("keydown", (ev) => {
    if (ev.key !== "/" || ev.ctrlKey || ev.metaKey || ev.altKey || ev.defaultPrevented || state.page !== "decisions") return;
    if (ev.target instanceof Element && ev.target.closest("input, textarea, select, [contenteditable]")) return;
    ev.preventDefault();
    search.focus();
    search.select();
  });
  document.addEventListener("pointerdown", (ev) => {
    for (const c of [traffic, saved, cached]) if (c.target && !c.box.contains(ev.target)) moveCursor(c, null);
  });
  const release = () => { if (state.held) showEvents(state.held, true, new Set(state.events.map((e) => e.request.id))); };
  $("ledger-new").addEventListener("click", release);
  $("ledger-share").addEventListener("click", groupShareToggle);
  $("ledger").addEventListener("pointerleave", release);
  const live = $("live");
  live.hidden = false;
  live.addEventListener("click", () => {
    state.live = !state.live;
    live.setAttribute("aria-pressed", String(state.live));
    live.title = state.live ? tr("Pause live updates") : tr("Resume live updates");
    $("live-icon").setAttribute("d", state.live ? "M3 2h4v12H3zM9 2h4v12H9z" : "M4 2l10 6-10 6z");
    if (state.live) { refresh(); openStream(); } else { clearTimeout(state.timer); closeStream(); }
  });
  document.addEventListener("visibilitychange", () => {
    if (!document.hidden && state.live) { refresh(); openStream(); } else { clearTimeout(state.timer); closeStream(); }
  });

  // ---- live: a change made anywhere shows at once (api/stream) -------------
  // The stream says what changed, never what it is: the page fetches it
  // from the endpoints it reads anyway. It stays open while the page is
  // shown and live; when it is down (too many streams, a proxy that does
  // not pass it), the 15 s poll goes on as before and the stream is tried
  // again later.
  let stream = null, streaming = false, streamTries = 0, streamRetry = 0, streamSoon = 0;
  function openStream() {
    if (stream || !state.live || document.hidden || !window.EventSource) return;
    clearTimeout(streamRetry);
    stream = new EventSource("api/stream");
    stream.addEventListener("ready", () => { streamTries = 0; streaming = true; });
    stream.addEventListener("change", (ev) => { // a burst of changes is one fetch
      let kinds = [];
      try { kinds = JSON.parse(ev.data).kinds || []; } catch { /* a change all the same */ }
      if (kinds.length && kinds.every((k) => k === "decisions")) { quickRefresh(); return; } // new decisions only
      clearTimeout(streamSoon);
      streamSoon = setTimeout(() => { if (state.live) refresh(); }, 300);
    });
    stream.addEventListener("signed-out", () => { closeStream(); refresh(); }); // the fetch finds the sign-in gone
    stream.onerror = () => {
      streaming = false;
      if (stream && stream.readyState === EventSource.CLOSED) { // refused (503, 401): later, less often
        stream = null;
        streamRetry = setTimeout(openStream, Math.min(300000, 15000 * 2 ** streamTries++));
      }
    };
  }
  function closeStream() {
    clearTimeout(streamRetry);
    if (stream) stream.close();
    stream = null;
    streaming = false;
    const u = $("updated"); // no longer live: say so now, not at the next fetch
    if (u.dataset.live) { u.textContent = tr("updated {time}", { time: clock(state.fresh) }); u.dataset.live = ""; u.title = ""; }
  }

  for (const b of document.querySelectorAll("[data-bypass]")) b.addEventListener("click", () => startBypass(b.dataset.bypass));
  for (const b of document.querySelectorAll("[data-guard]")) b.addEventListener("click", () => pickGuard(b.dataset.guard));
  $("guard-host").addEventListener("change", (ev) => { ev.target.dataset.touched = "1"; syncGuardRoom(); });
  $("guard").addEventListener("toggle", () => { if ($("guard").open) syncGuardRoom(); });
  document.addEventListener("pointerdown", (ev) => { if (!$("guard").contains(ev.target)) $("guard").open = false; });
  document.addEventListener("keydown", (ev) => { if (ev.key === "Escape") $("guard").open = false; });
  $("do-reload").addEventListener("click", reloadRules);
  $("do-sync").addEventListener("click", syncSigma);
  $("rules-q").addEventListener("input", (ev) => { ruling.q = ev.target.value.trim(); tablePages.rules = 0; renderRules(); });
  for (const id of ["route-host", "route-upstream", "route-send", "route-verify"]) $(id).addEventListener("input", sayRoute);
  $("route-edit-start").addEventListener("submit", (ev) => { ev.preventDefault(); openRoutes($("route-edit-host").value); });
  $("backend-new").addEventListener("submit", (ev) => { ev.preventDefault(); openBackend($("backend-new-name").value); });
  $("route-form").addEventListener("submit", (ev) => {
    ev.preventDefault();
    const d = routeDraft();
    if (!d.site || !d.url) {
      say(d.site ? tr("The server is an address or a URL: 203.0.113.10, origin.example.net or https://origin.example.net:8443.") : tr("Name the site first."), true);
      return;
    }
    const upstream = d.url.origin + (d.url.pathname === "/" ? "" : d.url.pathname);
    gone.delete("route:" + d.site);
    doing(() => write("POST", "api/routes", JSON.stringify({ host: d.site, upstream, send_host: d.send, sni_from_host: d.sni,
      tls_verify: d.https ? $("route-verify").value : "" })),
    tr("Route for {site} to {upstream} added.", { site: clean(d.site), upstream: clean(upstream) })).then((ok) => {
      if (!ok) return;
      $("route-host").value = "";
      $("route-upstream").value = "";
      sayRoute();
    });
  });
  sayRoute();

  $("hosts-form").addEventListener("submit", (ev) => {
    ev.preventDefault();
    if (!allowed.admin) return; // the field only finds
    serveNames([$("hosts-name").value]).then((ok) => {
      if (ok !== true) return; // asked first, or it failed: the name stays to fix
      $("hosts-name").value = "";
      if (serving.rep) renderHostList(serving.rep);
    });
  });
  // What is typed finds the names served as it is typed.
  $("hosts-name").addEventListener("input", () => { tablePages.hosts = 0; if (serving.rep) renderHostList(serving.rep); });

  $("token-form").addEventListener("submit", (ev) => {
    ev.preventDefault();
    const name = $("token-name").value.trim();
    if (!name) return;
    const body = JSON.stringify({ name, role: $("token-role").value, ttl: $("token-ttl").value });
    doing(async () => {
      const made = await write("POST", "api/tokens", body);
      const box = $("token-made");
      box.replaceChildren(el("p", { class: "meta" }, tr("Token {name} ({role}). Keep it now: it is not shown again.", { name: clean(made.name), role: clean(made.role) }), " ", copyButton(made.token)),
        el("pre", { class: "quick__yaml" }, el("code", {}, clean(made.token))));
      box.hidden = false;
      $("token-name").value = "";
    }, tr("Made a token for {name}.", { name: clean(name) }));
  });

  $("ban-form").addEventListener("submit", (ev) => {
    ev.preventDefault();
    const value = $("ban-value").value.trim();
    if (!value) return;
    banValue(banKind(value), value, $("ban-ttl").value, "from the dashboard").then(() => { $("ban-value").value = ""; });
  });

  // The decisions' time and columns menus: one open at a time, closed by a
  // click elsewhere and by Escape, which gives the focus back to its button.
  const ledgerMenus = () => [$("ledger-time"), $("ledger-cols")];
  for (const m of ledgerMenus()) {
    m.addEventListener("toggle", () => {
      if (m.open) for (const o of ledgerMenus()) if (o !== m) o.open = false;
    });
  }
  document.addEventListener("click", (ev) => {
    for (const m of ledgerMenus()) if (m.open && !m.contains(ev.target)) m.open = false;
  });
  document.addEventListener("keydown", (ev) => {
    if (ev.key !== "Escape" || ev.defaultPrevented) return; // a list in a field took it
    for (const m of ledgerMenus()) {
      if (!m.open) continue;
      const inside = m.contains(document.activeElement);
      m.open = false;
      if (inside) m.querySelector("summary").focus();
    }
  });

  async function start() {
    renderColChooser();
    let known = false; // what the role may do came back: a failed request is no reason to give
    try {
      Object.assign(allowed, await api("api/actions"));
      known = true;
      // An address of its own, or docs/: the documentation tempeh serves.
      if (allowed.docs === "docs/" || ["https:", "http:"].some((s) => String(allowed.docs || "").startsWith(s + "//"))) {
        $("docs-link").href = allowed.docs;
        $("docs-link").hidden = false;
      }
    } catch { /* an older server: read only */ }
    $("guard").hidden = !allowed.enabled;
    $("ban-form").hidden = !allowed.enabled;
    // features.waiting_room off: no page, no choice to open one.
    $("rooms-tab").hidden = !featureOn("waiting_room");
    $("guard-wait-item").hidden = !featureOn("waiting_room");
    if (state.page === "rooms" && !featureOn("waiting_room")) setPage("overview", false);
    // features.cache off: no page, no tab of the statistics.
    if (!featureOn("cache")) {
      $("cache-tab").hidden = true;
      document.querySelector('[data-stab="cache"]').hidden = true;
      if (state.stab === "cache") state.stab = "requests";
      if (state.page === "cache") setPage("overview", false); else syncURL();
    }
    // features.markdown and features.agent_search both off: no agents block.
    $("agents-block").hidden = !featureOn("markdown") && !featureOn("agent_search");
    // One field finds a name served and, for admins, serves a new one.
    $("hosts-add").hidden = !allowed.admin;
    $("hosts-name").placeholder = allowed.admin ? tr("shop.example.com or *.example.com") : tr("a name served");
    $("route-form").hidden = !allowed.admin;
    $("test-add").hidden = !allowed.admin;
    $("admin").hidden = !allowed.admin;
    $("audit-tab").hidden = !allowed.audit;
    $("backups-tab").hidden = !allowed.backups;
    if (state.page === "backups" && !allowed.backups) {
      setPage("overview", false);
      if (known) say(tr("The Backups page needs the admin role, changes on the dashboard (dashboard.actions) and a folder for snapshots (backup.dir)."));
    }
    else if (state.page === "backups") {
      pending($("backups"), 4);
      loadBackups();
    }
    renderConfigNote();
    if (state.page === "audit" && !allowed.audit) {
      setPage("overview", false);
      if (known) say(tr("The Audit page needs the admin role and an audit log kept in a file (audit.path)."));
    }
    else if (state.page === "audit") {
      pending($("audit"), 8);
      loadAudit();
    }
    const who = allowed.user ? clean(allowed.user) + (allowed.role ? " (" + allowed.role + ")" : "") : "";
    const note = allowed.enabled ? (who ? tr("Every change made here goes to the audit log, as {who}.", { who }) : tr("Every change made here goes to the audit log.")) + " "
      : allowed.auth === "oidc" ? tr("Signed in as {who}: read-only.", { who }) + " " : null;
    if (note) $("foot-note").replaceChildren(note);
    renderMe();
    refresh();
    openStream();
  }

  renderTabs();
  initTester();
  initPages();
  loadingAll();
  firstSkeletons();
  start();
})();
