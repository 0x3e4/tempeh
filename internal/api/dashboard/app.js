// tempeh dashboard: reads the read-only endpoints under api/ and renders
// them. Every value that came from a request (paths, hosts, user agents,
// reasons) is attacker-controlled, so text only ever goes in through
// textContent, after clean() has made control and bidi characters visible.
"use strict";

(() => {
  // The page's language (i18n.js). Its static text is translated first,
  // before anything here reads it; tr(text, vars) is a text in
  // that language.
  const I18N = self.tempehI18n || { lang: "en", translateDOM() {}, setLang() {},
    t: (s, vars) => (vars ? s.replace(/\{(\w+)\}/g, (m, k) => (k in vars ? String(vars[k]) : m)) : s) };
  const tr = I18N.t;
  // trn is tr for el's kids: each {name} is the node (or text) vars has for
  // it, where the language puts it ("Could not load {what}: {error}").
  const trn = (text, vars) => tr(text).split(/(\{\w+\})/)
    .map((p) => { const m = /^\{(\w+)\}$/.exec(p); return m && m[1] in vars ? vars[m[1]] : p; })
    .filter((p) => p !== "");
  I18N.translateDOM(document.body);
  const WINDOWS = ["1h", "6h", "24h", "all"];
  const ACTIONS = ["block", "tarpit", "challenge", "labyrinth", "shadow", "all"];
  const PAGES = ["overview", "decisions", "bots", "rules", "bans", "apis", "settings", "audit"];
  const SECTIONS = ["hosts", "upstreams", "access", "integrations", "pages", "status"]; // the settings page's parts, hosts first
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
  const FILTERS = [...PICKS, "verified", "category", "status"];

  const q = new URLSearchParams(location.search);
  const state = {
    // A link from before the decisions had a page of their own (?ip=..., ?event=...) opens them.
    page: PAGES.includes(q.get("page")) ? q.get("page")
      : FILTERS.some((k) => q.get(k)) || q.get("event") || q.get("before") || ACTIONS.includes(q.get("action")) && q.get("action") !== "block" ? "decisions" : "overview",
    sec: SECTIONS.includes(q.get("sec")) ? q.get("sec") : "hosts", // which part of settings shows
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

  const nf = new Intl.NumberFormat();
  const pctFmt = [0, 1].map((d) => new Intl.NumberFormat(undefined, { minimumFractionDigits: d, maximumFractionDigits: d }));
  const fmt = (n) => nf.format(n || 0);
  function pct(part, whole) {
    if (!whole || !part) return "0%";
    const p = (part / whole) * 100;
    if (p > 0 && p < 0.1) return tr("under {p}", { p: pctFmt[1].format(0.1) + "%" });
    return pctFmt[p < 10 ? 1 : 0].format(p) + "%";
  }
  const clock = (t) => new Date(t).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit", hour12: false });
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

  const stamp = (t) => new Date(t).toLocaleString([], { dateStyle: "medium", timeStyle: "medium", hour12: false });

  // A moment ahead, short: "Mon 23 Nov, 14:00", and how far off.
  const whenShort = (t) => new Date(t).toLocaleString([], { weekday: "short", day: "numeric", month: "short", hour: "2-digit", minute: "2-digit", hour12: false }) + " (" + relative(t) + ")";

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
  const effect = (m) => (m.action === "score" ? (m.score < 0 ? "" : "+") + m.score : m.action) + (m.rate ? ", " + tr("over {window}", { window: m.rate.replace("m0s", "m").replace("h0m", "h") }) : "");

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

  async function fetchJSON(path) {
    const r = await fetch(path, { headers: { Accept: "application/json" }, cache: "no-store" });
    signedOut(r);
    let body = null;
    try { body = await r.json(); } catch { /* not JSON */ }
    if (!r.ok) throw new Error((body && body.error) || r.status + " " + r.statusText);
    return { body, headers: r.headers };
  }
  const api = async (path) => (await fetchJSON(path)).body;

  // A sign-in that ran out (dashboard.auth: oidc) answers 401: back to the
  // sign-in, which brings the page back here.
  function signedOut(r) {
    if (r.status === 401) location.assign("auth/login");
  }

  // ---- URL state -------------------------------------------------------------

  function filterParams(p) {
    for (const k of FILTERS) if (state[k]) p.set(k, state[k]);
  }

  function syncURL() {
    const p = new URLSearchParams();
    if (state.page !== "overview") p.set("page", state.page);
    if (state.page === "settings" && state.sec !== "hosts") p.set("sec", state.sec);
    if (state.page === "settings" && state.sec === "integrations" && state.int) p.set("int", state.int);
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
    for (const a of [...old.attributes]) if (a.name !== "style" && !kid.hasAttribute(a.name)) old.removeAttribute(a.name);
    for (const a of kid.attributes) if (a.name !== "style" && old.getAttribute(a.name) !== a.value) old.setAttribute(a.name, a.value);
    old.onclick = kid.onclick;
    old.onchange = kid.onchange;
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
    if (node.firstElementChild) node.setAttribute("aria-busy", "true");
    else skeleton(node, rows, kind);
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
    return el("label", { class: "pager__size" }, el("span", { class: "visually-hidden" }, "Rows a page"),
      el("select", { class: "select select--row", "data-size": name, onchange: (ev) => {
        setTablePref(name, { ...tablePref(name, size), size: +ev.target.value });
        change();
        const pick = document.querySelector('[data-size="' + CSS.escape(name) + '"]');
        if (pick && document.activeElement !== pick) pick.focus({ preventScroll: true });
      } }, SIZES.map((n) => el("option", { value: String(n), selected: n === now }, n + " a page"))));
  }

  // Values compare as numbers, or as text the way people read it (2 before
  // 10, no case); an empty value goes last whichever way.
  const blank = (v) => v == null || v === "" || Number.isNaN(v);
  const collator = new Intl.Collator(undefined, { numeric: true, sensitivity: "base" });
  const compareValues = (a, b) => typeof a === "number" && typeof b === "number" ? a - b : collator.compare(String(a), String(b));
  const sortMark = (dir) => svg("svg", { class: "sort-mark", viewBox: "0 0 10 10", width: "10", height: "10", "aria-hidden": "true", focusable: "false" },
    svg("path", { d: dir > 0 ? "M5 2l3.5 5h-7z" : dir < 0 ? "M5 8 1.5 3h7z" : "M5 1l3 3.5H2zM5 9 2 5.5h6z" }));
  // The head of a column of actions: no words on the screen, its name to screen readers.
  const actionsCol = () => ({ key: "", label: el("span", { class: "visually-hidden" }, "Actions") });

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
    return el("div", { class: "grid", "data-grid": name },
      el("div", { class: "table-wrap" }, el("table", { class: o.cls || null },
        el("thead", {}, el("tr", {}, all.map(head))),
        el("tbody", {}, shown.map(row)))),
      list.length > SIZES[0] ? pager(o.label || "Pages", start + 1, start + shown.length, list.length,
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
  const date = (t) => new Date(t).toLocaleDateString([], { month: "short", day: "numeric", timeZone: "UTC" });
  const DAY = 1440;
  const tickLabel = (c, time) => minutes(c.report.step) >= DAY ? date(time) : clock(time).slice(0, 5);

  function stepLabel(c, time) {
    const per = minutes(c.report.step);
    if (per === DAY) return date(time);
    if (per > DAY) return date(time) + " to " + date(time + (per - DAY) * 60000);
    const from = clock(time).slice(0, 5);
    return per === 1 ? from : from + " to " + clock(time + per * 60000).slice(0, 5);
  }

  // The window in words.
  const inWindow = () => state.window === "all" ? "so far" : "in the last " + state.window;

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
      const step = niceStep(peak, 3);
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
    });
    const ticks = Math.min(L.w > 720 ? 7 : 3, times.length);
    for (let n = 0; n < ticks; n++) {
      const time = times[ticks > 1 ? Math.round((n / (ticks - 1)) * (times.length - 1)) : 0];
      items.push(svg("text", { class: "axis", x: L.x0 + ((time - times[0]) / span) * (L.x1 - L.x0), y: L.h - 4,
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
    if (time == null) return;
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
    region: "charts", label: "Traffic over time", rows: [0.56, 0.44], gutter: 48, axes: [fmt, fmt], open: true,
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
      const values = [["requests", t.requests], ["blocked", t.block], ["tarpitted", t.tarpit]];
      if (inUse()) values.push(["challenged", t.challenge]);
      return (at ? stepLabel(traffic, traffic.cursor) : state.window === "all" ? "All days" : "Last " + state.window) + ": " + values.map(([k, v]) => fmt(v) + " " + k).join(", ");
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
        title: line ? (state.off.has(key) ? "Show this line" : "Hide this line") : null, onclick: line ? () => toggleLine(key) : null,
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
      cell("requests", req, "# requests" + (state.host ? " to " + state.host : "") + (at ? ", " + stepLabel(traffic, traffic.cursor) : " " + inWindow())),
      cell("block", t.block, "# blocked, " + pct(t.block, req)),
      cell("tarpit", t.tarpit, "# tarpitted, " + pct(t.tarpit, req)),
      inUse() ? cell("challenge", t.challenge, "# challenged, " + pct(t.challenge, req)) : null,
      maze ? cell("labyrinth", t.labyrinth || 0, "# pages of the labyrinth, " + pct(t.labyrinth || 0, req)) : null,
      cell("shadow_block", t.shadow_block, "# shadow rules would have blocked"));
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
    $("step").textContent = per === 1 ? "per minute" : per === DAY ? "per day" : per > DAY ? "per week" : "per " + per + " minutes";
    if (!points.some((p) => p.requests)) {
      hideChart(traffic);
      empty($("charts"), "No requests " + inWindow() + ".",
        "Point a site at tempeh, or pick a longer window. Stats cover the last stats.retention (24h by default).");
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
    return (v >= 100 || u === 0 ? Math.round(v) : Math.round(v * 10) / 10) + " " + units[u];
  };
  const about = (n) => (n ? "~" : "") + size(n);

  const saved = newChart({
    region: "saved-chart", label: "Saved over time", rows: [0.56, 0.44], gutter: 64, axes: [size, fmt], open: false,
    series: [{ key: "saved_bytes", plot: 0 }, { key: "saved_requests", plot: 1 }],
    values: (points) => ({ saved_bytes: running(points, "saved_bytes"), saved_requests: running(points, "saved_requests") }),
    shows: () => true,
    read: () => renderSavedFigures(),
    spoken: () => {
      const { bytes, kept, when } = savedNow();
      return size(bytes) + " estimated and " + fmt(kept) + " requests saved " + when;
    },
  });

  // The figures for the window, or up to the step under the cursor.
  function savedNow() {
    const r = saved.report, t = r.totals || {}, points = r.series || [];
    const i = saved.cursor == null ? points.length - 1 : saved.target.times.indexOf(saved.cursor);
    if (saved.cursor == null) return { bytes: t.saved_bytes || 0, kept: t.saved_requests || 0, sent: t.response_bytes || 0, when: inWindow() };
    const upTo = points.slice(0, i + 1), sum = (key) => upTo.reduce((a, p) => a + (p[key] || 0), 0);
    return { bytes: sum("saved_bytes"), kept: sum("saved_requests"), sent: sum("response_bytes"), when: "up to " + stepLabel(saved, saved.cursor).split(" to ").pop() };
  }

  function renderSavedFigures() {
    const { bytes, kept, sent, when } = savedNow(), life = saved.lifetime;
    const cell = (key, value, note) => el("div", { key, class: "stat" },
      el("span", { class: "figure num" }, value),
      key === "saved_bytes" || key === "saved_requests" ? el("span", { class: "swatch w-" + key, "aria-hidden": "true" }) : null,
      el("span", { class: "figure__note" }, note));
    const shown = [
      cell("saved_bytes", about(bytes), "# the upstream did not send " + when),
      cell("saved_requests", fmt(kept), "# requests it never saw"),
      cell("saved_share", pct(bytes, bytes + sent), "# of what it would have sent"),
      life && (state.window !== "all" || state.host) ? cell("saved_life", about(life.bytes), "# since " + new Date(life.since).toLocaleDateString([], { dateStyle: "medium" }) + ", " + fmt(life.requests) + " requests, all hosts") : null,
    ];
    $("saved-figures").dataset.n = shown.filter(Boolean).length === 4 ? "4" : "3";
    full($("saved-figures"), shown);
  }

  function renderSaved(stats, lifetime) {
    saved.report = stats;
    saved.lifetime = lifetime;
    $("saved-meta").textContent = "bytes estimated from what the upstream answers";
    if (!((stats.totals || {}).saved_requests)) {
      hideChart(saved);
      empty($("saved-chart"), "Nothing kept from the upstream " + inWindow() + ".",
        "Blocked and tarpitted requests that never reach the upstream add up here. Challenges don't: a visitor who solves one comes back.");
    } else {
      showChart(saved);
    }
    renderSavedFigures();
  }

  // ---- ledger ----------------------------------------------------------------

  const ACTION_EMPTY = {
    block: ["Nothing blocked recently.", "Blocked requests show up here with the rule that blocked them."],
    tarpit: ["Nothing tarpitted recently.", "Requests scoring between the tarpit and block thresholds show up here."],
    labyrinth: ["Nobody in the labyrinth recently.", "Requests a rule with action: labyrinth sends into it, and the links of its pages followed, show up here: crawlers that got generated pages instead of the site."],
    challenge: ["Nobody challenged recently.", "Requests from clients without a solved challenge show up here, when they score at least thresholds.challenge or match a rule with action: challenge."],
    shadow: ["No shadow decisions recently.", "Requests that shadow-mode rules would have handled differently show up here."],
    all: ["No decisions recorded yet.", "Every request tempeh handles shows up here, newest first."],
  };

  // stacked: the why pane sits under the list (the .work grid is one column, by the width it has)
  const stacked = { get matches() { const w = document.querySelector(".work"); return !!w && getComputedStyle(w).gridTemplateColumns.trim().split(/\s+/).length < 2; } };

  const filtered = () => FILTERS.some((k) => state[k]);

  function eventsPath() {
    const p = new URLSearchParams({ limit: String(pageSize("decisions", PAGE)) });
    if (state.action !== "all") p.set("action", state.action);
    filterParams(p);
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
    filterParams(p);
    if (state.host) p.set("host", state.host);
    if (state.hist.cursor) p.set("cursor", state.hist.cursor);
    return "api/events/history?" + p;
  }

  // The log system older decisions are read back from, by its own name.
  const SOURCES = { graylog: "Graylog", loki: "Loki", opensearch: "OpenSearch", elasticsearch: "Elasticsearch" };
  const sourceName = (s) => Object.hasOwn(SOURCES, s || "") ? SOURCES[s] : clean(s || "");
  const historyName = () => sourceName(state.history);
  const backToMemory = () => el("button", { type: "button", class: "btn", onclick: () => { state.hist = null; afterPage(); } }, "back to the decisions in memory");

  // ---- the query -------------------------------------------------------------

  // The fields a query names, as internal/search reads them (a test keeps
  // the two the same): the name log shipping and Graylog give it, a shorter
  // one, what it holds, and the opt-in it needs: a field of one that is off
  // is neither listed nor suggested (shown()), though a query still reads it.
  const QUERY_FIELDS = [
    ["request_id", "id", "the request's id"],
    ["client_ip", "ip", "an address, a network or a pattern"],
    ["method", "", "GET, POST and the like"],
    ["scheme", "", "http or https"],
    ["http_host", "host", "the host asked for"],
    ["path", "", "as sent, or as the top lists show it"],
    ["query", "", "what follows the ?"],
    ["proto", "", "HTTP/1.1, HTTP/2.0 or HTTP/3.0"],
    ["status", "", "the response: 404, 4xx, [400 TO 499]"],
    ["action", "", "allow, challenge, tarpit, labyrinth or block"],
    ["score", "", "a number, or a range: >=50"],
    ["reason", "", "why, as the list shows it"],
    ["shadow_action", "", "what shadow rules would have done instead"],
    ["rules", "rule", "a rule that matched, by its id"],
    ["ban", "", "the ban the decision made"],
    ["category", "", "browser, script, tool and the like"],
    ["ua_family", "", "chrome, curl, python-requests and the like"],
    ["bot", "", "the bot a client claims to be"],
    ["bot_verified", "", "true or false: whether the claim held"],
    ["country", "", "a two-letter code"],
    ["asn", "", "a network: 24940 or AS24940"],
    ["backend", "", "the route that took the request"],
    ["user_agent", "ua", "the whole User-Agent"],
    ["ja4", "", "the TLS fingerprint"],
    ["sni", "", "the name in the TLS hello"],
    ["api", "", "an API, as openapi.apis names it"],
    ["api_operation", "op", "one of its operations"],
    ["mcp_endpoint", "mcp", "an MCP endpoint, or a call"],
    ["login", "", "a login endpoint, as Logins names it"],
    ["login_failed", "", "true or false: the login failed"],
    ["login_account", "", "the account a login named"],
    ["node", "worker", "the worker that decided"],
    ["duration_ms", "", "how long it took, in milliseconds"],
  ];
  const optIn = {}; // set from api/status: "lookup:<id>" for each lookup turned on
  // The lookups' fields (lookup_<service>_<field>), as api/status names
  // them for the lookups turned on: rows as QUERY_FIELDS's, each needing
  // its service's opt-in ("lookup:<id>"), and the definitions by id.
  const looked = { rows: [], defs: new Map() };
  const allFields = () => QUERY_FIELDS.concat(looked.rows);
  const shownFields = () => allFields().filter(([, , , need]) => !need || optIn[need]);
  const fieldOf = (name) => {
    const n = String(name).toLowerCase();
    return allFields().find(([f, a]) => f === n || a === n);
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
      login_account: () => keys("login_accounts").concat(of((e) => ((e.request.login || {}).account))),
      country: () => keys("countries").concat(of((e) => (e.request.client || {}).country)),
      asn: () => keys("networks").map(asnOf),
      backend: () => of((e) => e.request.backend),
      user_agent: () => of((e) => (e.request.headers || {})["user-agent"]),
      ja4: () => keys("ja4").concat(of((e) => (e.request.tls || {}).ja4)),
      mcp_endpoint: () => keys("mcp_calls"),
      node: () => of((e) => e.node),
    }[name] || lookupValues(name, of);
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
    if (m) return m[2] + " needs a clause after it";
    if (/[A-Za-z_][\w.]*:$/.test(s)) return s.slice(s.search(/[A-Za-z_][\w.]*:$/)) + " needs a value";
    if (/[+!<>=]$/.test(s) || /(^|[\s(])-$/.test(s)) return s.slice(-1) + " needs what follows it";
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
    return quote ? "a quote is open" : group > 0 ? "a ( is open" : range > 0 ? "a range is open" : "";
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
    if (!s.trim()) return recentQueries().map((q) => ({ label: q, note: "recent", apply: () => { input.value = q; setQuery(q); } }));
    const before = s.slice(0, at);
    if ((before.match(/(^|[^\\])"/g) || []).length % 2) return []; // inside a phrase
    let start = at;
    while (start > 0 && !/[\s(]/.test(s[start - 1])) start--;
    const word = s.slice(start, at);
    const m = /^([-+!]?)([A-Za-z_][\w.]*)(?::(.*))?$/.exec(word);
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
    if (value === undefined) {
      if (KEYWORDS.includes(name)) return [];
      const n = name.toLowerCase();
      return shownFields().filter(([f, a]) => f.startsWith(n) || a.startsWith(n) || n.length > 2 && f.includes(n))
        .slice(0, 8).map(([f, a, note]) => ({ label: f + ":", note: a ? note + "; or " + a + ":" : note, apply: put(mod + f + ":", false) }));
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
    const older = state.history && !state.hist ? el("button", { type: "button", class: "link", onclick: searchOlder }, "search " + historyName() + " for older ones") : null;
    if (state.draft) {
      note.replaceChildren("Not run yet: " + clean(state.draft) + ". Enter runs it.");
    } else if (state.qError) {
      // The reason alone; the fields are in the syntax list.
      const [why, rest] = state.qError.split("; the fields: ");
      note.replaceChildren("The query does not read: " + clean(why) + (rest ? ". " : ""),
        rest ? el("button", { type: "button", class: "link", onclick: () => openHelp(true) }, "see the fields") : "");
    } else if (state.hist) {
      note.replaceChildren("Older than the decisions in memory, from " + historyName() + ".");
    } else if (filtered()) {
      const n = state.total || 0;
      // None: the list says so, with the ways out.
      note.replaceChildren(n ? fmt(n) + (n === 1 ? " decision" : " decisions") + " in memory " + (n === 1 ? "matches" : "match") + (older ? "; " : ".") : "", n ? older || "" : "");
    } else {
      note.replaceChildren("Words, field:value, AND, OR and NOT.");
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
    empty($("ledger"), "No decisions until the query reads.", "Change it above, or clear it.",
      el("div", { class: "state__acts" }, el("button", { type: "button", class: "btn", onclick: () => { setQuery(""); $("q").focus(); } }, "clear the search")));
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
    for (let t of q.match(/[-+!]?(?:[A-Za-z_][\w.]*:)?(?:"(?:[^"\\]|\\.)*"|[^\s()"]+)/g) || []) {
      if (["AND", "OR", "&&", "||"].includes(t)) continue;
      if (t === "NOT") { not = true; continue; }
      if (not || /^[-!]/.test(t)) { not = false; continue; }
      t = t.replace(/^\+/, "");
      let field = null;
      const m = /^([A-Za-z_][\w.]*):(.*)$/.exec(t);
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
      a ? [" ", el("button", { type: "button", class: "link link--alias", title: note + " (short for " + f + ")", onclick: () => insertField(a) }, a + ":")] : null)));
  }

  // A field from the list goes at the end of the query, ready for its value.
  function insertField(f) {
    const input = $("q"), s = input.value.trimEnd();
    input.value = (s ? s + " " : "") + f + ":";
    input.focus();
    input.setSelectionRange(input.value.length, input.value.length);
    openSuggest();
  }

  function renderScope() {
    const scope = $("scope");
    const parts = [];
    if (state.ip) parts.push(["client", clean(state.ip), () => { state.ip = ""; }]);
    if (state.rule) parts.push(["rule", clean(state.rules.get(state.rule) || state.rule), () => { state.rule = ""; }]);
    if (state.country) parts.push(["country", country(state.country, true), () => { state.country = ""; }]);
    if (state.asn) parts.push(["network", "AS" + state.asn, () => { state.asn = ""; }]);
    if (state.path) parts.push(["path", clean(state.path), () => { state.path = ""; }]);
    if (state.mcp) parts.push(["MCP", clean(state.mcp), () => { state.mcp = ""; }]);
    if (state.bot || state.verified) {
      parts.push(["bot", clean(state.bot || "any") + (state.verified ? " (" + VERIFIED_NAME[state.verified] + ")" : ""), () => { state.bot = ""; state.verified = ""; }]);
    }
    if (state.api || state.op) {
      parts.push(["API", clean((state.api || "any") + (state.op === "unknown" ? ", not in its document" : state.op ? ": " + state.op : "")), () => { state.api = ""; state.op = ""; }]);
    }
    if (state.backend) parts.push(["route", state.backend === "-" ? "main upstream" : clean(state.backend), () => { state.backend = ""; }]);
    if (state.category) parts.push(["category", clean(catName(state.category === "unknown" ? "" : state.category)), () => { state.category = ""; }]);
    if (state.status) parts.push(["response", clean(statusName(state.status)), () => { state.status = ""; }]);
    scope.hidden = parts.length === 0;
    // Beside the query, as Kibana sets its filters: each one a pill that
    // goes with its button.
    morph(scope, parts.map(([kind, value, clear]) => {
      const code = el("code", {}, value);
      return el("span", { class: "scope__item" },
        el("span", { class: "scope__kind" }, kind), " ", code,
        el("button", {
          type: "button", class: "scope__clear", "aria-label": "Remove the filter " + kind + " " + code.textContent, title: "Remove this filter",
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
    ["time", "time", true], ["score", "score", true], ["client", "client", true], ["request", "request", true], ["reason", "reason", true],
    ["status", "status", false], ["host", "host", false], ["category", "category", false],
    ["bot_score", "bot score", false], ["cost", "cost", false], ["ja4", "JA4", false], ["worker", "worker", false],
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
      } }), label, ledgerCols[k] && colsDropped.includes(k) ? el("span", { class: "meta", title: "Left out: the table has no room for it at this width" }, " no room") : null)));
  }

  function renderLedger() {
    const list = state.events;
    renderGroupShare();
    renderNote();
    if (!list.length && state.hist) {
      empty($("ledger"), "Nothing older in " + historyName() + (filtered() || state.action !== "all" ? " matches." : "."),
        "It reaches back events.history.max_age (30 days by default), and holds what log shipping sent.", backToMemory());
      return;
    }
    if (!list.length) {
      if (state.before) {
        empty($("ledger"), "This page is no longer in memory.", "Newer decisions pushed it out of the ring buffer.",
          el("button", { type: "button", class: "btn", onclick: () => { resetPaging(); syncURL(); loadEvents(); } }, "back to the newest"));
        return;
      }
      const [title, hint] = ACTION_EMPTY[state.action];
      if (!filtered()) {
        empty($("ledger"), title, hint);
        return;
      }
      const pills = FILTERS.some((k) => k !== "q" && state[k]);
      const btn = (label, onclick) => el("button", { type: "button", class: "btn", onclick }, label);
      empty($("ledger"), "No decision in memory matches.",
        state.history ? "Older decisions are in " + historyName() + "." : "The search covers the decisions in memory, events.ring of them on each worker.",
        el("div", { class: "state__acts" },
          state.history ? btn("search " + historyName(), searchOlder) : null,
          state.q ? btn("clear the search", () => { setQuery(""); $("q").focus(); }) : null,
          pills ? btn("remove the filters", () => {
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
        on.time ? el("td", { "data-col": "time", class: "nowrap num opt" }, clock(r.time)) : null,
        el("td", { class: "act-" + d.action }, on.request ? d.action : el("button", { type: "button", class: "link",
          title: clean(r.method + " " + r.host + uri(r)), onclick: (ev) => { ev.stopPropagation(); select(); } }, d.action),
        d.shadow_action !== d.action ? el("span", { class: "meta" }, " / " + d.shadow_action) : null),
        on.score ? el("td", { "data-col": "score", class: "num opt" }, String(d.score)) : null,
        on.status ? el("td", { "data-col": "status", class: "num nowrap", title: r.status ? statusName(r.status) : "no response" }, r.status ? String(r.status) : "–") : null,
        on.client ? el("td", { "data-col": "client" }, el("span", { class: "client" }, flag(c.country),
          el("span", { class: "clip clip--client", title: clean(r.client_ip) }, marked(clean(r.client_ip), hl("client"))))) : null,
        on.request ? el("td", { "data-col": "request", class: "req" }, el("button", { type: "button", class: "link clip", title: clean(r.method + " " + r.host + uri(r)),
          onclick: (ev) => { ev.stopPropagation(); select(); } }, marked(clean(r.method + " " + uri(r) + (state.host || on.host ? "" : "  " + r.host)), hl("request")))) : null,
        on.host ? el("td", { "data-col": "host", class: "opt host-cell" }, el("span", { class: "clip", title: clean(r.host) }, marked(clean(r.host), hl("host")))) : null,
        on.category ? el("td", { "data-col": "category", class: "opt nowrap meta" }, clean(c.category || "")) : null,
        on.bot_score ? el("td", { "data-col": "bot_score", class: "num opt" }, c.bot_score != null ? String(c.bot_score) : "") : null,
        on.cost ? el("td", { "data-col": "cost", class: "num opt" }, r.cost_spent || r.cost ? String(r.cost_spent || r.cost) : "") : null,
        on.ja4 ? el("td", { "data-col": "ja4", class: "opt" }, el("span", { class: "clip clip--short", title: clean((r.tls || {}).ja4 || "") }, marked(clean((r.tls || {}).ja4 || ""), hl("ja4")))) : null,
        on.worker ? el("td", { "data-col": "worker", class: "opt nowrap meta" }, clean(e.node || "")) : null,
        on.reason ? el("td", { "data-col": "reason", class: "opt opt--wide" }, el("span", { class: "clip clip--short", title: clean(d.reason) }, marked(clean(d.reason), hl("reason")))) : null);
    });
    const on = ledgerCols;
    const from = state.offset + 1, to = state.offset + list.length;
    // Another page size starts at the newest again: the cursors are for pages of the old one.
    const size = () => sizePick("decisions", PAGE, () => { resetPaging(); afterPage(); });
    full($("ledger"),
      el("div", { class: "table-wrap" }, el("table", {},
        el("thead", {}, el("tr", {},
          on.time ? el("th", { "data-col": "time", scope: "col", class: "opt" }, "time") : null, el("th", { scope: "col" }, "action"),
          on.score ? el("th", { "data-col": "score", scope: "col", class: "num opt" }, "score") : null,
          on.status ? el("th", { "data-col": "status", scope: "col", class: "num" }, "status") : null,
          on.client ? el("th", { "data-col": "client", scope: "col" }, "client") : null,
          on.request ? el("th", { "data-col": "request", scope: "col" }, "request") : null,
          on.host ? el("th", { "data-col": "host", scope: "col", class: "opt" }, "host") : null,
          on.category ? el("th", { "data-col": "category", scope: "col", class: "opt" }, "category") : null,
          on.bot_score ? el("th", { "data-col": "bot_score", scope: "col", class: "num opt", title: "How likely the client is automated, 0 to 100" }, "bot") : null,
          on.cost ? el("th", { "data-col": "cost", scope: "col", class: "num opt" }, "cost") : null,
          on.ja4 ? el("th", { "data-col": "ja4", scope: "col", class: "opt" }, "JA4") : null,
          on.worker ? el("th", { "data-col": "worker", scope: "col", class: "opt" }, "worker") : null,
          on.reason ? el("th", { "data-col": "reason", scope: "col", class: "opt opt--wide" }, "reason") : null)),
        el("tbody", {}, rows))),
      state.hist ? [
        el("p", { class: "meta" }, "Older than the decisions in memory, read back from " + historyName() + ". ", backToMemory()),
        pager("Decision pages", 0, 0, 0,
          () => { if (state.hist.stack.length) state.hist.cursor = state.hist.stack.pop(); else state.hist = null; afterPage(); },
          state.hist.next ? () => { state.hist.stack.push(state.hist.cursor); state.hist.cursor = state.hist.next; afterPage(); } : null, size()),
      ] : [
        pager("Decision pages", from, to, state.total,
          state.before ? () => { state.before = state.cursors.pop() || ""; afterPage(); } : null,
          to < state.total ? () => { state.cursors.push(state.before); state.before = list[list.length - 1].request.id; afterPage(); } : null, size()),
        to >= state.total && state.history ? el("p", { class: "meta" }, "That is the oldest in memory. ",
          el("button", { type: "button", class: "btn", onclick: () => { state.hist = { cursor: "", stack: [], next: "" }; afterPage(); } },
            "older, from " + historyName())) : null,
        to >= state.total && !state.history && state.historyOff ? el("p", { class: "flag-note" },
          "Older decisions are not read back: " + clean(state.historyOff) + ". Fix events.history and restart tempeh.") : null,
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
        if (/^q: /.test(err.message)) { queryFailed(err.message.slice(3)); return; }
        empty($("ledger"), "Could not read the older decisions: " + clean(err.message),
          "events.history says where they are read from; the token needs search rights on the stream.", backToMemory());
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
        $("ledger-new").textContent = fmt(added) + " new";
        return;
      }
      showEvents(next, live, known);
    } catch (err) {
      if (gen !== state.ledgerGen) return;
      if (/^q: /.test(err.message)) { queryFailed(err.message.slice(3)); return; }
      if (live) stale($("ledger"), "api/events", err);
      else failed($("ledger"), "api/events", err);
      if ($("why").getAttribute("aria-busy")) empty($("why"), "No decision to explain yet.", "The trace appears once decisions load.");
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
      empty(node, "Pick a decision to see why.", "Every rule that matched, the points it added and what the client had been doing.");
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

  function matchTable(title, ms) {
    if (!ms || !ms.length) return null;
    return [
      el("h3", { class: "trace-head" }, title),
      el("div", { class: "table-wrap" }, el("table", {},
        el("thead", {}, el("tr", {}, el("th", { scope: "col" }, "effect"), el("th", { scope: "col", class: "opt" }, "mode"),
          el("th", { scope: "col", class: "opt" }, "source"), el("th", { scope: "col" }, "rule"))),
        el("tbody", {}, ms.map((m) => el("tr", {},
          el("td", { class: "effect" }, effect(m)),
          el("td", { class: "nowrap opt" }, m.mode),
          el("td", { class: "nowrap opt" }, m.source),
          el("td", { class: "rule-cell" }, el("button", { type: "button", class: "link clip", title: clean(m.title || m.rule), onclick: () => filterBy("rule", m.rule) }, clean(m.title || m.rule)),
            m.title ? el("span", { class: "meta clip" }, clean(m.rule)) : null)))))),
    ];
  }

  function trace(e) {
    const r = e.request, d = e.decision, c = r.client || {};
    const facts = [
      ["request", clean(r.method + " " + (r.scheme || "http") + "://" + r.host + uri(r) + "  " + r.proto)],
      ["time", stamp(r.time)],
      ["client", el("span", { class: "acts" },
        el("button", { type: "button", class: "link clip", title: "Show this client's decisions", onclick: () => filterBy("ip", r.client_ip) }, clean(r.client_ip)),
        allowed.enabled ? [
          sureButton("ban 1h", () => banValue("ip", r.client_ip, "1h", "from the decision " + r.id), "why-ban:" + r.id),
          sureButton("forgive", () => clientAction(r.client_ip, "forgive", "Forgave " + clean(r.client_ip) + ": its reputation starts over."), "why-forgive:" + r.id),
          sureButton("always allow", () => clientAction(r.client_ip, "allow", "Added a rule that lets " + clean(r.client_ip) + " past every rule. Bans still apply."), "why-allow:" + r.id),
        ] : null)],
    ];
    if (c.country) {
      facts.push(["country", el("button", { type: "button", class: "link", title: "Show decisions from this country", onclick: () => filterBy("country", c.country) }, country(c.country, true))]);
    }
    if (c.onion) facts.push(["onion service", "came through Tor: the address is the visitor's circuit, and a new circuit is a new client"]);
    if (c.asn) facts.push(["network", el("button", { type: "button", class: "link", title: "Show decisions from this network", onclick: () => filterBy("asn", c.asn) }, clean("AS" + c.asn + " " + (c.as_org || "") + (c.hosting ? ", rents out servers" : "")))]);
    if (r.backend) facts.push(["route", el("button", { type: "button", class: "link", title: "Show the decisions this route took", onclick: () => filterBy("backend", r.backend) }, clean(r.backend))]);
    if (c.feeds && c.feeds.length) facts.push(["on the lists", clean(c.feeds.join(", "))]);
    for (const id of Object.keys(c.lookups || {}).sort()) {
      facts.push([clean((looked.defs.get(id) || {}).title || id), lookupSays(id, c.lookups[id], r.client_ip)]);
    }
    if (r.login && r.login.attempt) {
      const l = r.login;
      facts.push(["login", clean((l.account ? "account " + l.account + ", " : "") + (l.failed ? "failed" : "at " + l.endpoint) + "; this client " + l.client_attempts + " tries, " + (l.client_accounts || 0) + " accounts, " + (l.client_failures || 0) + " failures" +
        (l.account ? "; this account " + (l.account_clients || 0) + " clients, " + (l.account_failures || 0) + " failures" : ""))]);
    }
    facts.push(
      ["category", clean(c.category + (c.ua_family ? ", " + c.ua_family : "") + (c.bot ? ", bot " + c.bot + (c.bot_verified ? " (verified)" : c.verifiable ? " (not verified)" : " (unverifiable)") : ""))],
      ["user-agent", clean(JSON.stringify((r.headers || {})["user-agent"] || ""))]);
    if (c.bot_score != null) { // older decisions have none
      facts.push(["bot score", c.bot_score + " of 100" + (c.bot_score >= 80 ? ", automated" : c.bot_score < 20 ? ", likely a person" : "")]);
    }
    if (c.operator) {
      facts.push(["operator", clean(c.operator + (c.ai_purpose ? ", " + c.ai_purpose : "") +
        (c.verified_by ? ", verified by " + c.verified_by.replace("_", " ") + (c.signature_agent ? " from " + c.signature_agent : "") : "") +
        (c.operator_rate_1m ? ", " + c.operator_rate_1m + " requests to this host in the last minute" : ""))]);
    }
    if (r.tls && r.tls.present) {
      facts.push(["tls", el("span", {}, "ja4 ", r.tls.ja4
        ? el("button", { type: "button", class: "link", title: "Show the decisions with this handshake", onclick: () => filterBy("q", r.tls.ja4) }, clean(r.tls.ja4))
        : "none", clean(", alpn " + (r.tls.alpn || "none") + (r.tls.sni ? ", sni " + r.tls.sni : "") +
        (r.tls.rtt_ms ? ", round trip " + r.tls.rtt_ms + " ms" : "")))]);
    }
    if (r.tcp && r.tcp.present) {
      facts.push(["tcp", clean(r.tcp.fingerprint + ", " + (r.tcp.os || "unknown stack") + ", ttl " + r.tcp.ttl + " (" + r.tcp.hops + " hops)" +
        (r.tcp.rtt_ms ? ", round trip " + r.tcp.rtt_ms + " ms" : "") + (c.rtt_gap_ms ? ", " + c.rtt_gap_ms + " ms more to the TLS end" : ""))]);
    }
    if (r.h2 && r.h2.present) {
      facts.push(["h2", clean(r.h2.fingerprint + (r.h2.header_order && r.h2.header_order.length ? ", headers " + r.h2.header_order.join(", ") : ""))]);
    }
    if (r.h1 && r.h1.present) {
      facts.push(["h1", clean(r.h1.fingerprint + ", headers " + (r.h1.header_order || []).join(", "))]);
    }
    if (r.body && r.body.type) {
      facts.push(["body", clean(bodySummary(r.body))]);
    }
    if (r.robots) {
      facts.push(["robots.txt", r.robots === "disallow" ? "disallows this for " + clean(c.bot) : "allows this for " + clean(c.bot)]);
    }
    if (r.mcp && r.mcp.endpoint) {
      const m = r.mcp;
      facts.push(["mcp", clean(m.endpoint + ", " + m.kind +
        (m.tools && m.tools.length ? ", tools " + m.tools.join(" ") : m.methods && m.methods.length ? ", " + m.methods.join(" ") : "") +
        (m.kind === "message" && !m.valid ? ", not JSON-RPC" : "") + (m.session ? ", in a session" : "") +
        (m.rate_1m ? ", " + m.rate_1m + " messages in the last minute" : ""))]);
    }
    if (r.api && r.api.name) {
      const a = r.api;
      facts.push(["api", el("span", {}, el("button", { type: "button", class: "link", title: a.unknown ? "Show the decisions its document lacks" : "Show this operation's decisions",
        onclick: () => filterByAPI(a.name, a.unknown ? "unknown" : a.operation) }, clean(a.name + ", " + (a.unknown === "path" ? "no such path in its OpenAPI document" :
        a.unknown === "method" ? "the path has no " + r.method + " in its OpenAPI document" : "operation " + a.operation))),
        clean((a.body_unchecked ? ", body too large to check" : "") + (a.violations && a.violations.length ? ": " + a.violations.join("; ") : "")))]);
    }
    if (r.swarm && r.swarm.id) {
      const s = r.swarm;
      facts.push(["swarm", el("span", {}, el("button", { type: "button", class: "link", title: "Show this swarm's decisions", onclick: () => filterBy("q", s.id) }, s.id),
        ", " + fmt(s.rate_1m) + " requests from " + fmt(s.ips_1m) + " clients in the last minute; spread " + share(s.spread) +
        ", " + share(s.cookieless) + " without cookie, " + share(s.returning) + " returning, " + share(s.refererless) + " without referer, " + share(s.blocked) + " refused" +
        (s.cost_1m ? ", cost " + fmt(s.cost_1m) : ""))]);
    }
    if (c.net) {
      facts.push(["network", clean(c.net) + ", " + fmt(c.net_rate_1m) + " requests from " + fmt(c.net_clients_1m) + " clients in the last minute; " +
        fmt(c.net_alike_rate_1m) + " from " + fmt(c.net_alike_clients_1m) + " that look alike" + (c.net_penalty ? ", penalty " + fmt(c.net_penalty) : "")]);
    }
    if (r.cost) {
      facts.push(["cost", clean(r.cost + " expected" + (r.cost_spent ? ", " + r.cost_spent + " spent" : "") +
        (r.route ? " (route " + r.route + ")" : "") + "; " + fmt(c.cost_1m) + " for this client in the last minute")]);
    }
    if (!e.partial) {
      facts.push(["behaviour", c.rate_1m + " requests, " + c.not_found_1m + " not found, " + c.errors_1m + " errors, " +
        c.distinct_paths_1m + " paths in the last minute; penalty " + (c.penalty || 0).toFixed(1)]);
    } else if (c.penalty || c.rate_1m) {
      facts.push(["behaviour", fmt(c.rate_1m || 0) + " requests in the last minute; penalty " + (c.penalty || 0).toFixed(1)]);
    }
    // Read back from the log system (events.history): this worker no
    // longer holds it, so what needs the decision in memory is left out.
    const hist = !!e.history;
    const from = hist ? el("p", { class: "meta" },
      "Read back from " + sourceName(e.history) +
      (e.partial ? ": only the fields log shipping sends. With include_event on the output that sends them, older decisions keep their whole trace. " : ". "),
      e.link ? el("a", { href: e.link, target: "_blank", rel: "noopener noreferrer" }, "Open it there") : null) : null;

    const verdict = el("p", { class: "verdict" }, el("span", { class: "act-" + d.action }, d.action), ", score " + d.score,
      d.reason ? ", reason " + clean(d.reason) : "");
    const shadow = d.shadow_action !== d.action || d.shadow_score !== d.score
      ? el("p", { class: "meta" }, "With shadow rules enforced: " + d.shadow_action + ", score " + d.shadow_score + ".")
      : null;

    return el("div", { class: "well", key: r.id },
      hist ? null : el("div", { class: "prompt" },
        el("p", {}, el("span", { class: "prompt__sign", "aria-hidden": "true" }, "$ "), "tempeh ctl why ", el("span", { class: "prompt__arg" }, clean(r.id))),
        el("span", { class: "prompt__acts" },
          copyIcon("Copy the command", "copy", "tempeh ctl why " + r.id, "Copied the command."),
          copyIcon("Copy the whole trace, as tempeh ctl why prints it", "trace", () => traceText(r.id), "Copied the trace of " + clean(r.id) + "."),
          el("button", { type: "button", class: "btn btn--icon btn--copy", "aria-pressed": String(quick.id === r.id), "aria-label": "Make a rule from this decision",
            title: "Make a rule from this decision", onclick: () => quickToggle(e) }, icon(ICONS.rule)),
          allowed.enabled && allowed.share ? el("button", { type: "button", class: "btn btn--icon btn--copy", "aria-pressed": String(sharing.id === r.id),
            "aria-label": "Share this decision with someone without the dashboard", title: "Share this decision with someone without the dashboard",
            onclick: () => shareToggle(e) }, icon(ICONS.share)) : null)),
      from,
      hist ? null : quickPanel(e),
      hist ? null : sharePanel(e),
      el("dl", { class: "trace" }, facts.map(([k, v]) => [el("dt", {}, k), el("dd", {}, v)])),
      c.ua_tls_mismatch ? el("p", { class: "flag-note" }, "The user-agent claims a browser the TLS handshake does not match.") : null,
      c.browser_gaps && c.browser_gaps.length ? el("p", { class: "flag-note" }, "The user-agent claims a browser, but the request lacks what it always sends: " + clean(c.browser_gaps.join(", ")) + ".") : null,
      c.ua_os_mismatch ? el("p", { class: "flag-note" }, "The user-agent names another operating system than the TCP stack the connection came from.") : null,
      c.ua_h2_mismatch ? el("p", { class: "flag-note" }, "The user-agent names a browser whose HTTP/2 stack sends its pseudo-headers in another order.") : null,
      c.early_retries_1m ? el("p", { class: "flag-note" }, c.early_retries_1m + " requests in the last minute came before Retry-After had passed.") : null,
      verdict, shadow,
      e.partial ? (d.matches && d.matches.length ? el("p", {}, "Matched rules: " + clean(d.matches.map((m) => m.rule).join(", ")) + ".") : null)
        : matchTable("Matched rules", d.matches),
      matchTable("Matched after the response, added to the client's reputation", e.response_matches),
      (d.errors || []).map((x) => el("p", { class: "meta" }, "Rule error: " + clean(x))),
      el("dl", { class: "trace" },
        el("dt", {}, "response"), el("dd", {}, r.status ? statusName(r.status) : "none"),
        el("dt", {}, "handled in"), el("dd", {}, (e.duration_ms || 0).toFixed(2) + " ms"),
        e.node ? [el("dt", {}, "worker"), el("dd", {}, clean(e.node))] : null));
  }

  // Copies a value; the label says what happened for a moment.
  function copyButton(value) {
    if (!navigator.clipboard) return null;
    const b = el("button", { type: "button", class: "link", "aria-live": "polite" }, "copy");
    b.addEventListener("click", async () => {
      try {
        await navigator.clipboard.writeText(value);
        b.textContent = "copied";
      } catch {
        b.textContent = "copy failed";
      }
      setTimeout(() => { b.textContent = "copy"; }, 1400);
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
        if (!value) throw new Error("nothing to copy yet");
        await navigator.clipboard.writeText(value);
        b.replaceChildren(icon(ICONS.done));
        say(done);
      } catch (err) {
        say("Could not copy: " + clean(err.message || String(err)), true);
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

  function quickPicks(e) {
    const r = e.request, c = r.client || {}, s = JSON.stringify, ua = (r.headers || {})["user-agent"];
    const ja4 = (r.tls || {}).ja4, host = hostOf(r.host);
    return [
      ["ip", "client " + r.client_ip, "client.ip == " + s(r.client_ip)],
      c.asn ? ["asn", "network AS" + c.asn + (c.as_org ? " " + c.as_org : ""), "client.asn == " + c.asn] : null,
      c.country ? ["country", "country " + c.country, "client.country == " + s(c.country)] : null,
      c.onion ? ["onion", "every visitor of the onion service", "client.onion"] : null,
      host ? ["host", "host " + host, "req.host_normalized == " + s(host)] : null,
      r.backend ? ["backend", "route " + r.backend, "req.backend == " + s(r.backend)] : null,
      ["path", "path " + r.path, "req.path == " + s(r.path)],
      ["method", "method " + r.method, "req.method == " + s(r.method)],
      ua ? ["ua", "user-agent " + ua, "req.ua == " + s(ua)] : null,
      ja4 ? ["ja4", "JA4 " + ja4, "tls.ja4 == " + s(ja4)] : null,
      r.h1 && r.h1.fingerprint ? ["h1", "HTTP/1.1 headers " + r.h1.fingerprint, "h1.fingerprint == " + s(r.h1.fingerprint)] : null,
      c.category ? ["category", "category " + c.category, "client.category == " + s(c.category)] : null,
      c.bot ? ["bot", "bot " + c.bot + (c.bot_verified ? " (verified)" : ""), "client.bot == " + s(c.bot) + (c.bot_verified ? " && client.bot_verified" : "")] : null,
      r.swarm && r.swarm.id ? ["swarm", "swarm " + r.swarm.id, "swarm.id == " + s(r.swarm.id)] : null,
      r.mcp && r.mcp.endpoint ? ["mcp", "MCP endpoint " + r.mcp.endpoint, "mcp.name == " + s(r.mcp.endpoint)] : null,
      r.api && r.api.operation ? ["api", "API operation " + r.api.operation, "api.name == " + s(r.api.name) + " && api.operation == " + s(r.api.operation)] : null,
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
    return el("div", { class: "quick", role: "group", "aria-label": "A rule from this decision" },
      el("p", { class: "meta" }, "Click what the rule should match; all of it must."),
      el("div", { class: "quick__picks" }, quickPicks(e).map(([k, label]) =>
        el("button", { type: "button", class: "chip quick__pick", "aria-pressed": String(quick.picks.has(k)), title: clean(label),
          onclick: () => { if (quick.picks.has(k)) quick.picks.delete(k); else quick.picks.add(k); again(); } }, clean(label)))),
      el("div", { class: "field-row quick__do" },
        el("label", { for: "quick-action", class: "field__label" }, "then"),
        el("select", { id: "quick-action", class: "select", onchange: (ev) => { quick.action = ev.target.value; again(); } },
          QUICK_ACTIONS.map((a) => el("option", { value: a, selected: a === quick.action }, a))),
        el("button", { type: "button", class: "btn", disabled: !yaml, onclick: () => quickTest(yaml) }, "test it"),
        allowed.admin ? el("button", { type: "button", class: "btn", disabled: !yaml, onclick: () => quickAdd(yaml) }, "add in shadow") : null),
      yaml ? el("pre", { class: "quick__yaml" }, el("code", {}, yaml.split("\n").map(clean).join("\n"))) : null); // line by line: the breaks are its own
  }

  function quickToggle(e) {
    if (quick.id === e.request.id) {
      quick.id = "";
    } else {
      // Start from what fits most decisions: the client, on this host; the
      // opposite of what was decided.
      Object.assign(quick, { id: e.request.id, picks: new Set(["ip", "host"]), action: e.decision.action === "allow" ? "block" : "allow" });
    }
    renderWhy();
  }

  function quickTest(yaml) {
    tester.kind = "policy";
    tester.drafts.policy = yaml;
    renderTester();
    setPage("rules", false);
    showTester();
    $("test-rule").focus({ preventScroll: true });
    say("The rule is in Test a rule: test it against recorded traffic, then add it.");
  }

  function quickAdd(yaml) {
    return doing(() => write("POST", "api/policies", yaml, "text/plain"),
      "Added in shadow: it records what it would do. Switch it to enforce under Rules.");
  }

  // A link that shows a decision to someone without the dashboard, such as
  // the visitor it refused: a report made now, with as much as the chosen
  // detail shows, that opens as often as chosen until it expires. The link
  // is shown once; tempeh keeps only the hash of its token.
  const sharing = { id: "", detail: "summary", ttl: "24h", views: "1", note: "", url: "" };
  const SHARE_TTLS = [["1h", "1 hour"], ["24h", "1 day"], ["72h", "3 days"], ["168h", "7 days"]];
  const SHARE_VIEWS = [["1", "once"], ["3", "3 times"], ["0", "until it expires"]];
  const SHARE_ABOUT = "The summary says what happened and why, with the address masked; technical adds the full address, the user-agent, the JA4, the score and the signals. Headers, cookies and query values are never in it.";

  // The form for a link: key says what it is for (a request id, or the
  // decisions the list shows), create makes it with the form's settings.
  function shareForm(key, label, intro, create) {
    if (sharing.id !== key) return null;
    if (sharing.url) {
      return el("div", { class: "quick", role: "group", "aria-label": "The shared link" },
        el("p", { class: "meta" }, "Send this link. It is shown only now: tempeh keeps no more than its hash. Withdraw it under Settings, Shared links."),
        el("div", { class: "share__link" }, el("code", { class: "share__url" }, sharing.url),
          copyIcon("Copy the link", "copy", sharing.url, "Copied the link.")));
    }
    const pick = (id, name, opts, k) => el("span", { class: "field" },
      el("label", { for: id, class: "field__label" }, name),
      el("select", { id, class: "select", onchange: (ev) => { sharing[k] = ev.target.value; } },
        opts.map(([v, text]) => el("option", { value: v, selected: v === sharing[k] }, text))));
    return el("div", { class: "quick", role: "group", "aria-label": label },
      el("p", { class: "meta" }, intro + " " + SHARE_ABOUT),
      el("div", { class: "field-row" },
        pick("share-detail", "detail", [["summary", "summary"], ["technical", "technical"]], "detail"),
        pick("share-ttl", "works for", SHARE_TTLS, "ttl"),
        pick("share-views", "opens", SHARE_VIEWS, "views")),
      el("label", { for: "share-note", class: "field__label" }, "note at the top (optional)"),
      el("textarea", { id: "share-note", class: "textarea textarea--prose", rows: "3", maxlength: "2000", placeholder: "What you want them to know, or do",
        oninput: (ev) => { sharing.note = ev.target.value; } }, sharing.note),
      el("div", { class: "field-row" }, el("button", { type: "button", class: "btn", onclick: () => shareCreate(create) }, "create link")));
  }

  const sharePanel = (e) => shareForm(e.request.id, "Share this decision", "A link for someone without the dashboard.",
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
      () => "Link made" + (link.count ? " for " + link.count + (link.count === 1 ? " decision" : " decisions") +
        (link.lines && link.lines < link.count ? " in " + link.lines + (link.lines === 1 ? " line" : " lines") : "") : "") + ": " +
        (link.views === 1 ? "it opens once" : link.views ? "it opens " + link.views + " times" : "it opens") + " until " + stamp(link.expires) + ".");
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
    const panel = can ? shareForm(groupKey(), "Share these decisions",
      "One link to " + (n === 1 ? "the decision" : ((state.total || 0) > 10000 ? "the newest " : "all ") + n.toLocaleString("en") + " decisions") +
        " the list shows, as one report: what they have in common once, the same requests on one line with how often they came.",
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
    $("shares-meta").textContent = list.length ? list.length + (list.length === 1 ? " link" : " links") : "";
    if (!list.length) {
      empty($("shares"), "No shared links.", "Share a decision from its trace (the share button beside the copy buttons), or the decisions a filter shows (the share button beside the search).");
      return;
    }
    const opened = (s) => s.views ? s.viewed + " of " + s.views : String(s.viewed);
    full($("shares"), grid("shares", list, [
      { key: "request", label: "request", sort: (s) => s.event || s.scope || "" },
      { key: "site", label: "site", cls: "opt--narrow", sort: (s) => s.host },
      { key: "detail", label: "detail", cls: "opt--mid", sort: (s) => s.detail },
      { key: "opened", label: "opened", cls: "num", sort: (s) => s.viewed },
      { key: "until", label: "until", cls: "opt", sort: (s) => Date.parse(s.expires) },
      { key: "by", label: "by", cls: "opt--mid", sort: (s) => s.by },
      actionsCol(),
    ], (s) => el("tr", { key: s.id },
        el("td", { class: "fill-wide" }, s.event
          ? el("button", { type: "button", class: "link mono clip", title: "Show the decision", onclick: () => filterBy("q", s.event) }, clean(s.event))
          : el("span", { class: "clip", title: clean(s.scope || "") }, s.count + (s.count === 1 ? " decision" : " decisions") + (s.scope ? ", " + clean(s.scope) : ""))),
        el("td", { class: "opt--narrow nowrap" }, clean(s.host)),
        el("td", { class: "meta opt--mid nowrap" }, clean(s.detail)),
        el("td", { class: "num nowrap" }, opened(s)),
        el("td", { class: "meta opt nowrap" }, stamp(s.expires)),
        el("td", { class: "meta opt--mid nowrap" }, el("span", { class: "clip clip--short", title: clean(s.by || "") }, clean(s.by || ""))),
        el("td", { class: "nowrap" }, sureButton("withdraw", () => doing(removal("share:" + s.id, "api/shares/" + encodeURIComponent(s.id)),
          "Link to " + clean(s.event) + " withdrawn: it no longer opens."), "share:" + s.id))), { label: "Shared link pages" }));
  }

  // The API tokens made with a role (admins only). A token is shown once,
  // when it is made, above the list.
  function renderTokens(list) {
    if (!list.length) {
      empty($("tokens"), "No tokens made with a role.", "The admin and read tokens in the data directory work as before; make one here for each script, with the role it needs.");
      return;
    }
    full($("tokens"), grid("tokens", list, [
      { key: "name", label: "name", sort: (t) => t.name },
      { key: "role", label: "role", sort: (t) => t.role },
      { key: "until", label: "until", cls: "opt", sort: (t) => t.expires ? Date.parse(t.expires) : Infinity },
      { key: "by", label: "by", cls: "opt--mid", sort: (t) => t.by },
      actionsCol(),
    ], (t) => el("tr", { key: t.id },
        el("td", { class: "fill-wide" }, el("span", { class: "clip", title: clean(t.id) }, clean(t.name))),
        el("td", { class: "nowrap" }, clean(t.role)),
        el("td", { class: "meta opt nowrap" }, t.expires ? stamp(t.expires) + (t.expired ? " (expired)" : "") : "until taken back"),
        el("td", { class: "meta opt--mid nowrap" }, el("span", { class: "clip clip--short", title: clean(t.by || "") }, clean(t.by || ""))),
        el("td", { class: "nowrap" }, sureButton("take back", () => doing(removal("token:" + t.id, "api/tokens/" + encodeURIComponent(t.id)),
          "Token " + clean(t.name) + " taken back: it no longer works."), "token:" + t.id))), { label: "Token pages" }));
  }

  const urlHost = (u) => { try { return new URL(u).host; } catch { return String(u || ""); } };

  // The MCP clients people allowed (dashboard.mcp): an admin sees all of
  // them, everyone else their own, and takes them back here.
  function renderMCP(rep) {
    $("mcp-block").hidden = !rep.enabled;
    if (!rep.enabled) return;
    $("mcp-meta").textContent = "Apps allowed to use tempeh at " + clean(rep.url) + ": they read" +
      (rep.write ? ", and act where the person ticked it" : "") + ". Taken back, a client stops at once.";
    const list = (rep.grants || []).filter((g) => !isGone("mcp:" + g.id));
    if (!list.length) {
      empty($("mcp-grants"), "No MCP client allowed.", "Add " + clean(rep.url) + " as a connector in Claude or another MCP client; you allow it on a page of this dashboard.");
      return;
    }
    const others = list.some((g) => g.user !== list[0].user);
    full($("mcp-grants"), grid("mcp-grants", list, [
      { key: "client", label: "client", sort: (g) => g.client },
      others ? { key: "for", label: "for", sort: (g) => g.user } : null,
      { key: "may", label: "may", sort: (g) => g.role },
      { key: "renewed", label: "last renewed", cls: "opt", sort: (g) => Date.parse(g.refreshed) },
      { key: "until", label: "until", cls: "opt--mid", sort: (g) => Date.parse(g.expires) },
      actionsCol(),
    ], (g) => el("tr", { key: g.id },
        el("td", { class: "fill-wide" }, el("span", { class: "clip", title: clean(g.client_id) + (g.redirect_host ? ", back to " + clean(g.redirect_host) : "") },
          clean(g.client)), el("span", { class: "meta" }, " " + (g.registered ? "registered" : clean(urlHost(g.client_id))))),
        others ? el("td", { class: "nowrap" }, el("span", { class: "clip clip--short", title: clean(g.user) }, clean(g.user))) : null,
        el("td", { class: "nowrap" }, g.role === "none" ? "nothing (no role)" : g.role === "operator" ? "read, act" : "read"),
        el("td", { class: "meta opt nowrap" }, stamp(g.refreshed)),
        el("td", { class: "meta opt--mid nowrap" }, stamp(g.expires)),
        el("td", { class: "nowrap" }, sureButton("take back", () => doing(removal("mcp:" + g.id, "api/mcp/grants/" + encodeURIComponent(g.id)),
          clean(g.client) + " taken back: it can no longer use tempeh."), "mcp:" + g.id))), { label: "MCP client pages" }));
  }

  // The trace of a decision as text, fetched once it is shown so that a
  // click can copy it at once.
  const traces = new Map();
  function traceText(id) {
    if (!traces.has(id)) {
      traces.set(id, fetch("api/events/" + encodeURIComponent(id) + "/trace", { cache: "no-store" })
        .then((r) => (r.ok ? r.text() : Promise.reject(new Error(r.status === 404 ? "the decision is no longer in memory" : r.status + " " + r.statusText))))
        .catch((err) => { traces.delete(id); throw err; }));
      if (traces.size > 50) traces.delete(traces.keys().next().value);
    }
    return traces.get(id);
  }

  // ---- tops ------------------------------------------------------------------

  const TOPS = [
    ["blocked_clients", "Blocked clients", "ip"],
    ["blocked_paths", "Blocked paths", "path"],
    ["rules", "Rules that matched", "rule"],
    ["networks", "Networks (ASN)", "asn"],
    ["hosts", "Hosts", "host"],
    ["clients", "Busiest clients", "ip"],
    ["paths", "Busiest paths", "path"],
    ["ja4", "JA4 fingerprints", "q"],
    ["ai_clients", "AI bots and agents", "bot"],
    ["mcp_calls", "MCP calls", "mcp"],
  ];

  // A network comes as 24940 or as its name, "AS24940 Hetzner Online GmbH".
  const asnOf = (v) => String(v).replace(/^AS/, "").split(" ")[0];

  // A bot as the lists name it: "GPTBot (verified)", "(not verified)",
  // "(unverifiable)"; "(unverified)" is how older stats named both of the
  // last two. A name without one is the bot alone.
  const VERIFIED_NAME = { yes: "verified", no: "not verified", unverifiable: "unverifiable" };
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
    for (const k of FILTERS) state[k] = "";
    setFilter(kind, value);
    $("q").value = state.q;
    showFiltered();
  }

  // The decisions a query finds, and no other filter.
  function filterQuery(q) {
    for (const k of FILTERS) state[k] = "";
    state.q = q;
    $("q").value = state.q;
    showFiltered();
  }

  // An API's decisions: one operation, or what its document lacks.
  function filterByAPI(name, op) {
    for (const k of FILTERS) state[k] = "";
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
    return clean(key);
  }

  function topList(dim, title, kind, rows, pick = filterBy) {
    const max = Math.max(1, ...rows.map((r) => r.count));
    let body;
    if (rows.length) {
      body = el("table", {}, el("tbody", {}, rows.map((r) => {
        const meter = el("span", { class: dim.startsWith("blocked") ? "meter meter--block" : "meter", "aria-hidden": "true" });
        meter.style.transform = "scaleX(" + (r.count / max).toFixed(3) + ")";
        const label = topLabel(dim, r.key);
        // A host without stats of its own cannot be picked.
        const linked = kind && (dim !== "hosts" || (state.knownHosts || []).includes(r.key));
        return el("tr", { key: dim + ":" + r.key },
          el("td", {}, linked
            ? el("button", { type: "button", class: "link clip", title: clean(r.key), onclick: () => pick(kind, r.key) }, label)
            : el("span", { class: "clip", title: clean(r.key) }, label), meter),
          el("td", { class: "num" }, fmt(r.count)));
      })));
    } else if (dim === "countries") {
      body = el("p", { class: "meta" }, "No countries yet. Set geoip.header (CF-IPCountry behind Cloudflare) or geoip.database in tempeh.yaml.");
    } else if (dim === "networks") {
      body = el("p", { class: "meta" }, "No networks yet. Set geoip.asn_database in tempeh.yaml; tempeh geoip sync downloads it.");
    } else {
      body = el("p", { class: "meta" }, "Nothing in this window.");
    }
    return el("div", { class: "top", key: dim }, el("h3", {}, title), body);
  }

  // With a kind a row picks its decisions on a click; "other" cannot.
  function mix(title, rows, total, name, kind = null, pick = filterBy) {
    const shown = rows.slice(0, 5);
    const rest = total - shown.reduce((a, r) => a + r.count, 0);
    if (rest > 0) shown.push({ key: "other", count: rest, other: true });
    const tone = (r, i) => "w-" + (r.key === "block" ? "4xx" : /^[45](xx|\d\d)$/.test(r.key) ? r.key[0] + "xx" : i); // errors keep their colour wherever they rank
    const bar = el("div", { class: "mix", role: "img", "aria-label": title + ": " + shown.map((r) => clean(name(r.key)) + " " + pct(r.count, total)).join(", ") },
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
            ? el("button", { type: "button", class: "link clip", title: "Show these decisions", onclick: () => pick(kind, r.key) }, clean(name(r.key)))
            : clean(name(r.key)))),
        el("td", { class: "num" }, fmt(r.count)),
        el("td", { class: "num meta" }, pct(r.count, total))))))]
        : el("p", { class: "meta" }, "Nothing in this window."));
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
    say(hide ? clean(name) + " hidden in this browser. “show hidden” brings it back." : clean(name) + " shown again.");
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
      chevron(folds.showHidden), folds.showHidden ? "hide the hidden again" : "show hidden (" + fmt(hidden) + ")") : null;
    if (!rows.length) {
      empty($("refused"), hidden ? "Only hidden names were refused." : "No name refused in the last 24 hours.",
        "A name not in hosts gets 421; if one of yours does, it shows up here.", toggleHidden);
      return;
    }
    const names = rows.filter((r) => !hiddenHosts.has(r.key)).map((r) => r.key);
    const line = "hosts: [" + [...servedList(), ...names].map((h) => /^[a-z0-9.-]+$/.test(h) ? h : JSON.stringify(h)).join(", ") + "]";
    full($("refused"),
      grid("refused", rows, [
        { key: "name", label: "name", sort: (r) => r.key },
        { key: "requests", label: "requests", cls: "num", sort: (r) => r.count },
        actionsCol(),
      ], (r) => {
        const off = hiddenHosts.has(r.key);
        return el("tr", { key: "m:" + r.key, class: off ? "is-hidden" : null },
          el("td", {}, hostCell(r.key)),
          el("td", { class: "num" }, fmt(r.count)),
          el("td", { class: "nowrap wrap-narrow" }, el("span", { class: "acts" },
            allowed.admin && !off ? el("button", { type: "button", class: "link", onclick: () => serveNames([r.key]) }, "serve") : null,
            el("button", { type: "button", class: "link", onclick: () => setHidden(r.key, !off) }, off ? "show" : "hide"))));
      }, { cls: "compact", size: 10, label: "Refused name pages" }),
      el("p", { class: "meta refused-help" }, "If one is yours, serve it", allowed.admin ? " here or add it to " : " by adding it to ", el("code", {}, "hosts"),
        " in tempeh.yaml; the rest are guesses, which you can hide."),
      toggleHidden,
      el("button", { type: "button", class: "link fold", "aria-expanded": String(!!folds.hostsLine), onclick: () => toggleFold("hostsLine", again) },
        chevron(folds.hostsLine), "hosts: line for tempeh.yaml", el("span", { class: "wide-only" }, ", with the names not hidden")),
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
    $("hosts-meta").textContent = rep.any ? "any name is served: hosts is empty" : fmt(n) + (n === 1 ? " name" : " names") + " served, others get 421";
    // With nothing listed there is nothing to find: the field is only for serving.
    $("hosts-form").hidden = rep.any && !allowed.admin;
    const q = rep.any ? "" : $("hosts-name").value.trim().toLowerCase();
    if (rep.any) {
      $("hosts-found").textContent = "";
      empty($("hosts-list"), "Every name is served.", allowed.admin
        ? "Add the first, and only the names listed are served from then on. The names served lately are added with it."
        : "Set hosts in tempeh.yaml, or turn on dashboard.actions to add them here.");
      return;
    }
    const via = rep.via || {};
    const rows = [
      ...(rep.config || []).map((name) => ({ name, from: "tempeh.yaml" })),
      ...(rep.added || []).map((e) => ({ name: e.name, from: "added" + (e.by ? " by " + e.by : "") + (e.added ? ", " + since(e.added) : ""), added: true })),
    ];
    // A name typed finds the names that hold it, and the *.domain that serves it.
    const found = q ? rows.filter((r) => {
      const h = r.name.toLowerCase();
      return h.includes(q) || h.startsWith("*.") && q.endsWith(h.slice(1));
    }) : rows;
    $("hosts-found").textContent = q && found.length ? fmt(found.length) + " of " + fmt(rows.length) + " match" : ""; // none: the list says so
    if (!found.length) {
      empty($("hosts-list"), "No name served matches “" + clean(q) + "”.", allowed.admin ? "serve adds it, if it is yours." : "");
      return;
    }
    full($("hosts-list"), grid("hosts", found, [
      { key: "name", label: "name", sort: (r) => r.name },
      { key: "goes", label: "goes to", sort: (r) => via[r.name] || "" },
      { key: "from", label: "from", cls: "opt", sort: (r) => r.from },
      allowed.admin ? actionsCol() : null,
    ], (r) => el("tr", { key: r.name },
        el("td", {}, hostCell(r.name)),
        el("td", {}, via[r.name]
          ? el("span", { class: "clip wrap-url goes goes--ext", title: "A route of its own: " + clean(via[r.name]) }, "→ " + clean(via[r.name]))
          : el("span", { class: "goes", title: clean(rep.main || "") }, "local proxy")),
        el("td", { class: "meta opt" }, clean(r.from)),
        allowed.admin ? el("td", { class: "nowrap" }, r.added || writesConfig()
          ? sureButton("stop serving", () => doing(removal("host:" + r.name, "api/hosts/" + encodeURIComponent(r.name)), "No longer serving " + clean(r.name) + "."), "host:" + r.name)
          : el("span", { class: "meta", title: "Change it in tempeh.yaml" }, "fixed")) : null), { size: 10, label: "Host pages" }));
  }

  // Where hosts go: routes of their own, from tempeh.yaml (fixed) or added
  // here, and the main upstream, the local reverse proxy, for the rest.
  // A host name that breaks only after its dots, never inside a label.
  const hostCell = (name) => el("code", { class: "host-name" },
    clean(name).split(".").flatMap((part, i, all) => (i < all.length - 1 ? [part + ".", el("wbr")] : [part])));

  const VERIFY = { "": "must be valid", full: "must be valid", ignore_expiry: "may have expired", off: "not checked" };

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
    const siteName = d.site.startsWith("*.") ? "the name the visitor asked for" : d.site || "the site";
    const opts = $("route-send").options;
    opts[0].textContent = d.site && !d.site.startsWith("*.") ? d.site : "the site’s name";
    opts[1].textContent = d.name || "its own name";
    const says = $("route-says");
    says.classList.remove("flag-note");
    if (!d.site || !d.url) {
      says.textContent = "A route sends one site to a server elsewhere. Its visitors only ever see tempeh: the server’s address stays out of their browser.";
      return;
    }
    if (d.name === d.site || (d.site.startsWith("*.") && d.name.endsWith(d.site.slice(1)))) {
      says.classList.add("flag-note");
      says.textContent = "That is the site itself: once its DNS points here, tempeh would call itself. Give the server’s address, or another of its names.";
      return;
    }
    const asked = d.send === "upstream" ? d.name : siteName;
    const cert = d.sni ? siteName : d.name;
    const check = { "": "a valid certificate", ignore_expiry: "a certificate, expired or not,", off: "any certificate" }[$("route-verify").value];
    says.textContent = "Visitors to " + (d.site.startsWith("*.") ? "any name under " + d.site.slice(2) : d.site) + " reach " + d.name + (d.url.port ? ":" + d.url.port : "") +
      (d.https ? " over HTTPS. It is asked for " + asked + " and has to show " + check + ($("route-verify").value === "off" ? "." : " for " + cert + ".")
        : " over plain HTTP, unencrypted: keep that to a private network. It is asked for " + asked + ".");
  }
  // What a route of a host's list takes, under the host: its order, name
  // and conditions. A host with one route and no conditions shows none.
  function routePicks(r) {
    const parts = [];
    if (r.path) parts.push("path " + r.path + (r.strip_prefix ? ", taken off" : ""));
    if (r.methods && r.methods.length) parts.push(r.methods.join(", "));
    if (r.when) parts.push("when " + r.when);
    if (r.timeouts) parts.push("timeouts: " + r.timeouts);
    if (r.balance) parts.push(r.balance);
    if (!parts.length && !(r.order > 1) && !r.name) return null;
    const head = (r.order ? r.order + ". " : "") + (r.name ? r.name + ": " : "");
    return el("div", { class: "meta" }, el("span", { class: "clip", title: clean(head + parts.join(" · ")) },
      clean(head + (parts.length ? parts.join(" · ") : "everything else"))));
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
      ? "Hosts, routes, backends, bot rules, rule modes and pages changed here are written into " + clean(c.path) + ", the version before kept in the data directory."
      : "Changes made here stay in the data directory: " + clean(c.why || "tempeh.yaml is not written") + ". What tempeh.yaml sets is changed there.";
  }

  function renderUpstreams(rep) {
    $("upstreams-meta").textContent = "hosts without a route go to " + clean(rep.main || "the main upstream");
    renderBackends(rep);
    $("route-edit-start").hidden = !allowed.admin;
    const rows = [
      ...(rep.config || []).map((r) => ({ ...r, from: "tempeh.yaml" })),
      ...(rep.added || []).map((r) => ({ ...r, from: "added" + (r.by ? " by " + r.by : "") + (r.added ? ", " + since(r.added) : ""), added: true })),
    ];
    if (!rows.length) {
      empty($("upstreams"), "No routes: every host goes to the local proxy.", allowed.admin
        ? "" : "Add routes in tempeh.yaml, or turn on dashboard.actions to add them here.");
      return;
    }
    full($("upstreams"), grid("upstreams", rows, [
      { key: "site", label: "site", sort: (r) => r.host },
      { key: "server", label: "server", sort: (r) => (r.backend ? r.backend + " " : "") + r.upstream },
      { key: "asked", label: "asked for", cls: "opt", sort: (r) => r.send_host || "" },
      { key: "certificate", label: "certificate", cls: "opt" },
      { key: "from", label: "from", cls: "opt", sort: (r) => r.from },
      allowed.admin ? actionsCol() : null,
    ], (r) => el("tr", { key: r.host + " " + (r.order || 0) },
        el("td", {}, hostCell(r.host), routePicks(r)),
        el("td", {}, r.backend ? el("span", { class: "meta" }, "backend " + clean(r.backend) + ": ") : null,
          el("span", { class: "clip wrap-url", title: clean(r.upstream) }, clean(r.upstream))),
        el("td", { class: "meta opt" }, r.send_host === "upstream" ? "its own name" : r.send_host ? clean(r.send_host) : "the site’s name"),
        el("td", { class: "meta opt" }, (r.upstream || "").startsWith("https:")
          ? (VERIFY[r.tls_verify || ""] || clean(r.tls_verify)) + (r.tls_verify === "off" ? "" : r.sni_from_host ? ", for the site" : ", for the server")
          : "plain http"),
        el("td", { class: "meta opt" }, clean(r.from)),
        allowed.admin ? el("td", { class: "nowrap" }, !r.added && (r.order || 1) === 1 ? el("button", { type: "button", class: "link", onclick: () => openRoutes(r.host) }, "edit") : null, " ", r.added || writesConfig() && (r.order || 1) === 1
          ? sureButton(r.added || !several(rep.config, r.host) ? "remove" : "remove all " + several(rep.config, r.host),
            () => doing(removal("route:" + r.host, "api/routes/" + encodeURIComponent(r.host)), "Routes for " + clean(r.host) + " removed."), "route:" + r.host)
          : writesConfig() ? null : el("span", { class: "meta", title: "Change it in tempeh.yaml" }, "fixed")) : null), { label: "Route pages" }));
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
      field("servers, one a line", el("textarea", { class: "input input--area", rows: "3", spellcheck: "false", placeholder: "http://10.0.0.11:8080\nhttp://10.0.0.12:8080 weight=3\nhttp://10.0.0.13:8080 backup",
        oninput: (ev) => { doc.upstream = parseAddrs(ev.target.value, shown); } }, addrLines(shown)),
      shown.some((a) => a.secret) ? "a URL shown without its password or query keeps them while its line stays as it is" : null),
      el("div", { class: "field-row" },
        field("ask the servers for", choose(doc.host === "upstream" ? "upstream" : doc.host ? "other" : "", [["", "the site’s name"], ["upstream", "their own name"], ["other", "another name…"]],
          (v) => { doc._otherHost = v === "other"; doc.host = v === "other" ? (doc.host && doc.host !== "upstream" ? doc.host : "") : v; renderEditors(); }, "host")),
        doc.host && doc.host !== "upstream" || doc._otherHost ? field("name", textIn(doc.host, (v) => { doc.host = v; })) : null,
        field("certificate", choose(doc.tls_verify, [["", "as upstream_tls_verify"], ["full", "must be valid"], ["ignore_expiry", "may have expired"], ["off", "is not checked"]], (v) => { doc.tls_verify = v; }, "tls_verify"))),
      el("details", { class: "route-more" }, el("summary", {}, "health check, timeouts, balancing"),
        el("div", { class: "field-row" },
          field("health check path", textIn(doc.health.path, (v) => { doc.health.path = v; }, { placeholder: "/healthz" })),
          field("every", textIn(doc.health.interval, (v) => { doc.health.interval = v; }, { placeholder: "5s", class: "input input--short" }))),
        el("div", { class: "field-row" },
          connect ? field("connect within", textIn(doc.timeout.connect, (v) => { doc.timeout.connect = v; }, { placeholder: "30s", class: "input input--short" })) : null,
          field("answer within", textIn(doc.timeout.response, (v) => { doc.timeout.response = v; }, { placeholder: "60s", class: "input input--short" }))),
        el("div", { class: "field-row" },
          field("spread by", choose(doc.balance.method, [["", "turns, by weight"], ["least_conn", "fewest in flight"]], (v) => { doc.balance.method = v; }, "balance")),
          field("keep a visitor on one server", choose(doc.balance.sticky, [["", "no"], ["cookie", "by a cookie"], ["client", "by the client’s address"]], (v) => { doc.balance.sticky = v; }, "sticky")),
          field("slow start", textIn(doc.balance.slow_start, (v) => { doc.balance.slow_start = v; }, { placeholder: "30s", class: "input input--short" })))),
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
      el("legend", {}, "route " + (i + 1), rt.name ? " · " + clean(rt.name) : ""),
      el("div", { class: "field-row" },
        field("name (req.backend)", textIn(rt.name, (v) => { rt.name = v; }, { placeholder: "api", class: "input input--short" })),
        field("path", textIn(rt.path, (v) => { rt.path = v; }, { placeholder: "/api (empty: all)" })),
        field("methods", textIn((rt.methods || []).join(", "), (v) => { rt.methods = v.split(/[\s,]+/).filter(Boolean); }, { placeholder: "GET, POST (empty: all)" }))),
      field("when (a condition in CEL, optional)", el("textarea", { class: "input input--area", rows: "2", spellcheck: "false", placeholder: "\"x-beta\" in req.headers",
        oninput: (ev) => { rt.when = ev.target.value; } }, rt.when || "")),
      el("label", { class: "check" }, el("input", { type: "checkbox", checked: !!rt.strip_prefix, onchange: (ev) => { rt.strip_prefix = ev.target.checked; } }),
        " take the path off before it goes on (/api/orders reaches it as /orders)"),
      field("goes to", choose(own ? "" : rt.backend, [["", "servers of its own"], ...routing.backends.map((b) => [b, "backend " + b])], (v) => {
        rt.backend = v;
        if (v) {
          // What belongs to the backend goes from the route.
          delete rt.upstream; delete rt.host; delete rt.tls_verify; delete rt.sni_from_host; delete rt.health; delete rt.balance;
          if (rt.timeout) delete rt.timeout.connect;
        }
        renderEditors();
      }, "goes to")),
      own ? upstreamFields(rt, true) : el("div", { class: "field-row" },
        field("answer within", textIn((rt.timeout || {}).response, (v) => { (rt.timeout ||= {}).response = v; }, { placeholder: "the backend’s", class: "input input--short" }))),
      el("div", { class: "field-row route-card__acts" },
        el("button", { type: "button", class: "link", disabled: i === 0, onclick: () => move(-1) }, "up"),
        el("button", { type: "button", class: "link", disabled: i === list.length - 1, onclick: () => move(1) }, "down"),
        el("button", { type: "button", class: "link", disabled: list.length === 1, onclick: () => { list.splice(i, 1); renderEditors(); } }, "remove this route")));
  }

  // Which of the recent requests for the site the draft sends elsewhere.
  function movesView(m) {
    if (!m || !m.seen) return el("p", { class: "meta" }, "No recent request for this site in memory to try the draft on.");
    if (!m.moved) return el("p", { class: "meta" }, "Of the last " + fmt(m.seen) + " requests for this site, none would go elsewhere.");
    return el("details", { open: true }, el("summary", {}, fmt(m.moved) + " of the last " + fmt(m.seen) + " requests would go elsewhere" +
        (m.to_none ? ", " + fmt(m.to_none) + " to no route (404)" : "") + (m.ambiguous ? ", " + fmt(m.ambiguous) + " refused" : "")),
      el("div", { class: "table-wrap" }, el("table", { class: "compact" },
        el("thead", {}, el("tr", {}, el("th", { scope: "col" }, "request"), el("th", { scope: "col" }, "now"), el("th", { scope: "col" }, "with the draft"))),
        el("tbody", {}, (m.samples || []).map((s, i) => el("tr", { key: "m" + i },
          el("td", {}, el("span", { class: "clip wrap-url" }, clean(s.method + " " + s.path))),
          el("td", { class: "meta" }, clean(s.from)), el("td", {}, mark(/404|refused/.test(s.to) ? "warn" : "off", clean(s.to)))))))),
      m.errors ? el("p", { class: "meta" }, fmt(m.errors) + " of them made a condition fail to evaluate.") : null);
  }

  // Earlier versions of what the editor holds, from tempeh.yaml's config
  // history, loaded when the fold is opened: one taken becomes the draft,
  // checked and saved as any other.
  function versionsView(path, take, summary) {
    const list = el("div", { class: "route-versions" }, el("p", { class: "meta" }, "…"));
    return el("details", { class: "route-more", ontoggle: (ev) => {
      if (!ev.target.open) return;
      api(path).then((vs) => {
        if (!vs.length) { list.replaceChildren(el("p", { class: "meta" }, "No earlier version kept.")); return; }
        list.replaceChildren(el("ul", { class: "route-warnings" }, vs.map((v) => el("li", {},
          el("span", { class: "meta" }, "before " + whenShort(v.at) + ": "), clean(summary(v)), " ",
          el("button", { type: "button", class: "link", onclick: () => { take(v); renderEditors(); say("Taken as the draft: check it, then save."); } }, "take as draft")))));
      }).catch((err) => list.replaceChildren(mark("bad", clean(err.message))));
    } }, el("summary", {}, "earlier versions"), list);
  }

  // The route tester: a request, as pasted, tried now and on the draft.
  function testerView(list) {
    const req = routing.tryReq ||= { method: "GET", path: "/", headers: "", client_ip: "", country: "" };
    const out = el("p", { class: "meta", role: "status", "aria-live": "polite" });
    const tried = (t) => !t ? "the main upstream" : t.ambiguous ? "refused (" + clean(t.ambiguous) + " as sent or decoded)"
      : t.too_large ? "refused (too large for the condition of route " + clean(t.too_large) + ")"
      : t.index < 0 ? "no route (404)" : "route " + (t.index + 1) + (t.name ? " (" + clean(t.name) + ")" : "");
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
        out.replaceChildren("Now: ", tried(r.out.now), " · with the draft: ", el("strong", {}, tried(r.out.draft)),
          (r.out.draft.errors || []).length ? el("span", { class: "meta" }, " (" + clean(r.out.draft.errors.join("; ")) + ")") : null);
      });
    };
    return el("details", { class: "route-more" }, el("summary", {}, "try a request"),
      el("form", { class: "field-row", novalidate: true, onsubmit: run },
        field("method", choose(req.method, ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"].map((m) => [m, m]), (v) => { req.method = v; }, "method")),
        field("path", textIn(req.path, (v) => { req.path = v; }, { placeholder: "/api/orders?x=1" })),
        field("client", textIn(req.client_ip, (v) => { req.client_ip = v; }, { placeholder: "203.0.113.7", class: "input input--short" })),
        field("country", textIn(req.country, (v) => { req.country = v; }, { placeholder: "AT", class: "input input--short" })),
        el("button", { type: "submit", class: "btn" }, "try")),
      field("headers, one a line", el("textarea", { class: "input input--area", rows: "2", spellcheck: "false", placeholder: "X-Beta: 1",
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
      p.diff ? el("details", { open: true }, el("summary", {}, "what changes in tempeh.yaml"), pre(p.diff)) : p.changed === false && !p.error ? el("p", { class: "meta" }, "Nothing changes.") : null,
      p.yaml ? el("details", { open: p.writes === false }, el("summary", {}, p.writes === false ? "paste this into tempeh.yaml, then reload" : "the YAML"),
        pre(p.yaml), el("button", { type: "button", class: "link", onclick: () => navigator.clipboard && navigator.clipboard.writeText(p.yaml).then(() => say("Copied.")) }, "copy")) : null);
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
      say(c.ok ? "Saved, and confirmed through the new route." : "Saved, but the page could not confirm it through the new route: it is undone within a minute.", !c.ok);
    } else {
      say("The routes of " + clean(routing.host) + " are saved.");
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
      const behind = ws.filter((w) => w.same === false).map((w) => w.name || "unnamed");
      if (behind.length && tries > 1) { watchWorkers(tries - 1); return; }
      if (known.length < ws.length) {
        say("In force here; " + fmt(ws.length - known.length) + " of " + fmt(ws.length) + " workers do not say which routes they run with (without cluster.redis, or an older tempeh).");
      } else if (behind.length) {
        say("In force on " + fmt(ws.length - behind.length) + " of " + fmt(ws.length) + " workers; not yet on " + clean(behind.join(", ")) + ": see the audit log for why.", true);
      } else {
        say("In force on all " + fmt(ws.length) + " workers.");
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
        el("div", { class: "head" }, el("h3", {}, "Routes of " + clean(routing.host)),
          el("p", { class: "meta" }, routing.writes ? "the first route whose path, methods and condition hold takes a request" : "tempeh.yaml is not written here (" + clean(routing.why || "") + "): a check gives the YAML to paste")),
        list.map((rt, i) => routeCard(rt, i, list)),
        testerView(list),
        versionsView("api/routes/" + encodeURIComponent(routing.host) + "/versions", (v) => {
          routing.routes = v.routes.length ? structuredClone(v.routes) : [{ upstream: [] }];
          routing.from = v.name;
        }, (v) => !v.exists ? "no routes" : v.routes.length + (v.routes.length === 1 ? " route" : " routes") + ": " +
          v.routes.map((r) => (r.path || "/") + " → " + (r.backend || (r.upstream || []).map((a) => a.url).join(", "))).join("; ")),
        routing.askConfirm || routing.protectedHost ? field("the dashboard is opened under this site: type " + routing.host + " to confirm",
          textIn(routing.confirm, (v) => { routing.confirm = v; }, { class: "input input--short" }), "the page then confirms the change through the new route; if it cannot, the change is undone within a minute") : null,
        el("div", { class: "field-row" },
          el("button", { type: "button", class: "link", disabled: list.length >= 100, onclick: () => { list.push({ upstream: [] }); renderEditors(); } }, "add a route"),
          el("button", { type: "button", class: "btn", onclick: () => doing(async () => {
            const r = await send("POST", "api/routes/" + encodeURIComponent(routing.host) + "/plan", JSON.stringify({ routes: tidy(list), version: routing.version, from: routing.from || "" }));
            planView(r.ok ? r.out : { error: r.out.error || r.status + "" }, said);
          }) }, "check"),
          routing.writes ? el("button", { type: "button", class: "btn", onclick: () => doing(() => saveRoutes(said)) }, "save") : null,
          el("button", { type: "button", class: "link", onclick: () => { routing.host = null; renderEditors(); } }, "close")),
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
        el("div", { class: "head" }, el("h3", {}, "Backend " + clean(routing.backend)),
          el("p", { class: "meta" }, routing.usedBy.length ? "routes of " + clean(routing.usedBy.join(", ")) + " name it" : "no route names it yet")),
        el("fieldset", { class: "route-card" }, upstreamFields(doc, true)),
        versionsView(path + "/versions", (v) => {
          routing.backendDoc = v.exists ? structuredClone(v.backend) : { upstream: [] };
          routing.backendFrom = v.name;
        }, (v) => !v.exists ? "not there" : (v.backend.upstream || []).map((a) => a.url).join(", ")),
        routing.backendConfirm ? field("the dashboard’s own site goes to this backend: type " + routing.backend + " to confirm",
          textIn(routing.backendTyped, (v) => { routing.backendTyped = v; }, { class: "input input--short" }), "the page then confirms the change through the new servers; if it cannot, the change is undone within a minute") : null,
        el("div", { class: "field-row" },
          el("button", { type: "button", class: "btn", onclick: () => doing(async () => {
            const r = await send("POST", path + "/plan", JSON.stringify({ backend: tidy(doc), version: routing.backendVersion, from: routing.backendFrom || "" }));
            planView(r.ok ? r.out : { error: r.out.error || r.status + "" }, said);
          }) }, "check"),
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
              if (!c.ok) say("Saved, but the page could not confirm it through the new servers: it is undone within a minute.", true);
            }
            routing.backendConfirm = false;
            routing.backendTyped = "";
            say("Backend " + clean(routing.backend) + " is saved.");
            routing.backend = null;
            renderEditors();
            await refresh();
            watchWorkers();
          }) }, "save") : null,
          routing.backendWrites && routing.backendExists && !routing.usedBy.length ? sureButton("remove the backend", () => doing(async () => {
            const r = await send("DELETE", path + "?version=" + encodeURIComponent(routing.backendVersion));
            if (!r.ok) { planView({ error: r.out.error || r.status + "" }, said); return; }
            say("Backend " + clean(routing.backend) + " removed.");
            routing.backend = null;
            renderEditors();
            await refresh();
          }), "backend:" + routing.backend) : null,
          el("button", { type: "button", class: "link", onclick: () => { routing.backend = null; renderEditors(); } }, "close")),
        said);
    }
  }

  function renderBackends(rep) {
    const list = rep.backends || [];
    routing.backends = list.map((b) => b.name);
    $("backends-block").hidden = !allowed.admin && !list.length;
    $("backend-new").hidden = !allowed.admin;
    $("backends-meta").textContent = list.length ? fmt(list.length) + (list.length === 1 ? " backend" : " backends") : "";
    if (!list.length) {
      empty($("backends"), "No backends.", allowed.admin ? "Set one up below, then let routes name it." : "");
      return;
    }
    full($("backends"), el("div", { class: "table-wrap" }, el("table", { class: "compact" },
      el("thead", {}, el("tr", {}, el("th", { scope: "col" }, "backend"), el("th", { scope: "col" }, "servers"), el("th", { scope: "col", class: "opt" }, "health check"),
        allowed.admin ? el("th", { scope: "col" }, el("span", { class: "visually-hidden" }, "Edit")) : null)),
      el("tbody", {}, list.map((b) => el("tr", { key: b.name },
        el("td", {}, clean(b.name)),
        el("td", {}, el("span", { class: "clip wrap-url", title: clean(b.upstream) }, clean(b.upstream))),
        el("td", { class: "meta opt" }, b.health ? clean(b.health) : "none"),
        allowed.admin ? el("td", { class: "nowrap" }, el("button", { type: "button", class: "link", onclick: () => openBackend(b.name) }, "edit")) : null))))));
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
        $("hosts-warning").textContent = "From then on only these are served, every other name gets 421: " + all.join(", ") + ". Press serve again to do it.";
        return Promise.resolve();
      }
      names = all;
    }
    serving.pending = null;
    $("hosts-warning").hidden = true;
    for (const n of names) gone.delete("host:" + n);
    return doing(() => write("POST", "api/hosts", JSON.stringify({ names })), "Serving " + clean(names.join(", ")) + ".");
  }

  // The world map (worldmap.js, loaded once it is needed): each country's
  // requests in the window, a click shows its decisions.
  let mapUpdate = null, mapLoading = null;
  let mapList = [];
  function renderMap(stats) {
    const list = mapList = stats.countries || [];
    $("map-meta").textContent = list.length
      ? fmt(list.length) + (list.length === 1 ? " country, " : " countries, ") + (state.window === "all" ? "all days" : "last " + state.window)
      : "";
    // One host over every day has no countries: the days keep them for all hosts only.
    const hostAll = !!state.host && state.window === "all";
    $("map-host-all").hidden = !hostAll;
    $("map-empty").hidden = hostAll || list.length > 0 || !((stats.totals || {}).requests);
    $("map-all").hidden = !list.length;
    renderMapSide(list, hostAll);
    if ($("map-all").open) renderMapTable();
    const show = () => {
      const { unplaced } = mapUpdate(list, state.window + " " + state.host);
      $("map-unplaced").hidden = !unplaced.length;
      $("map-unplaced").replaceChildren(...(unplaced.length ? ["Not on the map: ",
        ...unplaced.flatMap((u, i) => [i ? ", " : "", countryName(u.key) + " " + fmt(u.count)]), "."] : []));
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
      full($("map-side"), el("p", { class: "meta" }, hostAll ? "One host keeps its countries for the minutes it keeps." : "No country " + inWindow() + "."));
      return;
    }
    const max = rows[0].count;
    full($("map-side"), el("table", {}, el("tbody", {}, rows.map((c) => {
      const meter = el("span", { class: "meter", "aria-hidden": "true" });
      meter.style.transform = "scaleX(" + (c.count / max).toFixed(3) + ")";
      return el("tr", { key: c.key },
        el("td", {}, el("button", { type: "button", class: "link clip", title: "Show its decisions", onclick: () => filterBy("country", c.key) }, country(c.key, true)), meter),
        el("td", { class: "num" }, fmt(c.count)),
        el("td", { class: "num meta" }, all ? (Math.round((100 * c.count) / all) || "<1") + "%" : ""));
    }))));
  }
  {
    const side = $("map-side");
    const ink = (ev) => { const tr = ev.target.closest && ev.target.closest("tr[data-key]"); if (mapUpdate) mapUpdate.highlight(tr ? tr.dataset.key : ""); };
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
      { key: "country", label: "country", sort: (c) => countryName(c.key) },
      { key: "requests", label: "requests", cls: "num", sort: (c) => c.count },
      { key: "share", label: "share", cls: "num", sort: (c) => c.count },
    ], (c) => el("tr", { key: c.key },
      el("td", {}, el("button", { type: "button", class: "link", title: "Show its decisions", onclick: () => filterBy("country", c.key) }, country(c.key, true))),
      el("td", { class: "num" }, fmt(c.count)),
      el("td", { class: "num meta" }, all ? (Math.round((100 * c.count) / all) || "<1") + "%" : "")), { cls: "worldmap__table", label: "Country pages" }));
  }
  $("map-all").addEventListener("toggle", () => { if ($("map-all").open) renderMapTable(); });

  function renderTops(stats) {
    state.lastStats = stats;
    $("top-window").textContent = state.window === "all" ? "all days" : "last " + state.window;
    const top = stats.top || {};
    const total = (stats.totals || {}).requests || 0;
    if (!total) {
      empty($("tops"), "No requests " + inWindow() + ".", "Top clients, paths and rules fill in as traffic arrives.");
      return;
    }
    if (state.window === "all" && state.host) {
      empty($("tops"), "One host's top lists cover the last 24 hours.", "Pick 24h for this host, or all hosts for every day.");
      return;
    }
    const lists = TOPS.filter(([dim]) => (dim !== "ja4" || (top.ja4 || []).length) && (dim !== "hosts" || (!state.host && (top.hosts || []).length)) &&
      (dim !== "ai_clients" || (top.ai_clients || []).length) && (dim !== "mcp_calls" || (top.mcp_calls || []).length))
      .map(([dim, title, kind]) => topList(dim, title, kind, top[dim] || []));
    const sum = (rows) => (rows || []).reduce((a, r) => a + r.count, 0);
    if (!state.host) state.seenHosts = (top.hosts || []).map((r) => r.key);
    glide($("tops"), () => full($("tops"), lists,
      mix("Clients by category", stats.categories || [], sum(stats.categories), (k) => k || "unknown", "category"),
      mix("Responses", stats.statuses || [], sum(stats.statuses), statusName, "status")));
  }

  // ---- bots ------------------------------------------------------------------

  const BOT_CATEGORIES = {
    search_engine: ["Search engines", "Googlebot, Bingbot and the like: they bring visitors."],
    ai_crawler: ["AI crawlers", "Collect pages to train AI models."],
    ai_assistant: ["AI assistants", "Fetch a page a person asked an AI about, or for AI search."],
    ai_agent: ["AI agents", "Browsers an AI drives for a person, known by their signature."],
    seo: ["SEO crawlers", "Map links and rankings for marketing tools."],
    monitoring: ["Monitoring", "Uptime checks."],
    tool: ["Tools", "HTTP libraries, command-line clients and headless browsers."],
    scanner: ["Scanners", "Look for vulnerabilities to exploit."],
  };
  const BOT_ACTIONS = [["", "rules decide"], ["allow", "allow verified"], ["verified", "verified only"], ["challenge", "challenge"], ["block", "block"]];
  const BOT_DOES = {
    "": "the rules decide", allow: "verified ones are allowed, the rules judge the others",
    verified: "verified ones are allowed, the others blocked", challenge: "all are challenged", block: "all are blocked",
  };
  const BANDS = { "0-19": "0–19, people", "20-39": "20–39", "40-59": "40–59, unsure", "60-79": "60–79", "80-100": "80–100, bots" };
  const bots = { rep: null, stats: null };
  const catName = (cat) => (BOT_CATEGORIES[cat] || [cat || "unknown"])[0];

  // What happens to each category, the bots that came and how the clients
  // score. The rules come with every refresh; the lists only while the page
  // is shown.
  function renderBots() {
    const rep = bots.rep, st = bots.stats || {};
    const rules = new Map((rep.rules || []).map((r) => [r.category, r]));
    const counts = new Map((st.categories || []).map((r) => [r.key, r.count]));
    const total = (st.totals || {}).requests || 0;
    const named = rep.categories.reduce((a, c) => a + (counts.get(c) || 0), 0);
    $("bots-meta").textContent = bots.stats ? fmt(named) + " of " + fmt(total) + " requests " + inWindow() + " named a bot" : "";
    const pick = (cat) => {
      const now = (rules.get(cat) || {}).action || "";
      if (!allowed.admin) return BOT_ACTIONS.find(([v]) => v === now)[1];
      return el("select", { class: "select select--row", "aria-label": "What happens to " + catName(cat).toLowerCase(),
        onchange: (ev) => {
          const to = ev.target.value, path = "api/bots/" + encodeURIComponent(cat);
          doing(() => (to ? write("PUT", path, JSON.stringify({ action: to })) : write("DELETE", path)), catName(cat) + ": " + BOT_DOES[to] + ".");
        } },
      BOT_ACTIONS.map(([v, label]) => el("option", { value: v, selected: v === now }, label)));
    };
    const actionLabel = (cat) => BOT_ACTIONS.find(([v]) => v === ((rules.get(cat) || {}).action || ""))[1];
    full($("bot-rules"), grid("bot-rules", rep.categories, [
      { key: "category", label: "category", sort: catName },
      { key: "requests", label: "requests", cls: "num opt--tiny", sort: (cat) => bots.stats ? counts.get(cat) || 0 : null },
      { key: "happens", label: "what happens", sort: actionLabel },
      { key: "set", label: "set", cls: "opt", sort: (cat) => (rules.get(cat) || {}).added ? Date.parse(rules.get(cat).added) : null },
    ], (cat) => {
      const r = rules.get(cat), desc = (BOT_CATEGORIES[cat] || [])[1] || "";
      return el("tr", { key: cat },
        el("td", { class: "bot-cat" }, el("span", {}, catName(cat)), el("span", { class: "meta" }, desc)),
        el("td", { class: "num opt--tiny" }, bots.stats ? fmt(counts.get(cat) || 0) : ""),
        el("td", {}, pick(cat)),
        el("td", { class: "meta opt nowrap" }, r ? clean((r.by ? r.by + ", " : "") + since(r.added)) : ""));
    }, { cls: "compact bots-table", label: "Category pages" }));
    renderBotDirectory();
    renderBotScore();
  }

  // The bots that named themselves, with how many of their requests were
  // confirmed. Many unconfirmed ones under a name that can be checked are
  // others borrowing it.
  function renderBotDirectory() {
    const known = new Map((bots.rep.catalog || []).map((b) => [b.name, b]));
    $("bot-dir-meta").textContent = "tempeh knows " + fmt(known.size) + " bots by name";
    if (!bots.stats) return;
    if (state.window === "all" && state.host) {
      empty($("bot-dir"), "One host’s lists cover the last 24 hours.", "Pick 24h for this host, or all hosts for every day.");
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
      empty($("bot-dir"), "No bot " + inWindow() + ".", "Bots that name themselves in the user-agent show here, with whether the claim was confirmed.");
      return;
    }
    const op = (r) => (known.get(r.name) || {}).operator || "", cat = (r) => (known.get(r.name) || {}).category;
    full($("bot-dir"), grid("bots", rows, [
      { key: "bot", label: "bot", sort: (r) => r.name },
      { key: "operator", label: "operator", cls: "opt", sort: op },
      { key: "category", label: "category", cls: "opt", sort: (r) => cat(r) ? catName(cat(r)) : "" },
      { key: "verified", label: "verified", cls: "num", title: "Requests whose claim was confirmed", sort: (r) => r.checkable ? r.verified : null },
      { key: "unverified", label: "not verified", cls: "num", sort: (r) => r.unverified,
        title: "Requests whose claim was not confirmed: an impostor where the operator documents a check; where it documents none, tempeh cannot tell" },
    ], (r) => {
      const b = known.get(r.name) || {};
      return el("tr", { key: r.name },
        el("td", { class: "fill-wide" }, el("button", { type: "button", class: "link clip", title: "Show this bot’s decisions", onclick: () => filterBy("bot", r.name) }, clean(r.name))),
        el("td", { class: "meta opt" }, clean(b.operator || "–")),
        el("td", { class: "meta opt nowrap" }, b.category ? catName(b.category) : "–"),
        r.checkable
          ? el("td", { class: "num" }, fmt(r.verified))
          : el("td", { class: "num meta", title: "The operator documents no way to check this bot" }, "no check"),
        el("td", { class: "num" }, fmt(r.unverified)));
    }, { cls: "compact", label: "Bot pages" }));
  }

  function renderBotScore() {
    const st = bots.stats;
    if (!st) return;
    const order = Object.keys(BANDS);
    const bands = ((st.top || {}).bot_scores || []).slice().sort((a, b) => order.indexOf(a.key) - order.indexOf(b.key));
    const sum = (rows) => (rows || []).reduce((a, r) => a + r.count, 0);
    if (!sum(bands)) {
      empty($("bot-score"), "No requests " + inWindow() + ".", "Each request gets a score as it arrives.");
      return;
    }
    full($("bot-score"),
      mix("Requests by bot score", bands, sum(bands), (k) => BANDS[k] || k),
      mix("Requests by category", st.categories || [], sum(st.categories), catName, "category"));
  }

  // ---- what a filter adds up to -----------------------------------------------

  const FOCUS = [
    ["paths", "Busiest paths", "path"],
    ["blocked_paths", "Blocked paths", "path"],
    ["rules", "Rules that matched", "rule"],
    ["hosts", "Hosts", "host"],
    ["clients", "Clients", "ip"],
    ["networks", "Networks", "asn"],
    ["countries", "Countries", "country"],
    ["user_agents", "User agents", null],
    ["ja4", "JA4 fingerprints", "q"],
  ];
  // With a single value these say who it is, not what it did: they go in a
  // line above the lists, and a click there leaves the filter for that value,
  // from one client to its whole network.
  const WHO = new Set(["hosts", "clients", "networks", "countries", "user_agents", "ja4"]);

  const backTo = (t) => {
    const d = new Date(t);
    return d.toDateString() === new Date().toDateString() ? clock(t) : d.toLocaleDateString([], { day: "numeric", month: "short" }) + " " + clock(t);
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
    const counted = (n, what) => (n > 1 ? fmt(n) + " " + what : "");
    $("focus-meta").textContent = [
      fmt(rep.events) + (rep.events === 1 ? " decision" : " decisions") + " in memory, back to " + backTo(rep.from),
      counted(distinct.paths, "paths"),
      counted(distinct.clients, "clients"),
      rep.response_bytes ? size(rep.response_bytes) + " sent" : "",
    ].filter(Boolean).join(" · ");
    const pinned = { clients: state.ip, countries: state.country, paths: state.path, blocked_paths: state.path };
    const shown = FOCUS.filter(([dim]) => !pinned[dim] && (top[dim] || []).length);
    const single = ([dim]) => WHO.has(dim) && top[dim].length === 1;
    morph($("focus-who"), shown.filter(single).map(([dim, , kind]) => el("span", { key: dim }, whoLink(dim, kind, top[dim][0].key))));
    $("focus-who").hidden = !shown.some(single);
    const total = (rows) => (rows || []).reduce((a, r) => a + r.count, 0);
    glide($("focus-lists"), () => full($("focus-lists"),
      shown.filter((f) => !single(f)).map(([dim, title, kind]) => topList(dim, title, kind, top[dim], narrow)),
      mix("Decisions", rep.actions || [], total(rep.actions), (k) => k),
      total(rep.statuses) ? mix("Responses", rep.statuses, total(rep.statuses), statusName, state.status ? null : "status", narrow) : null));
  }

  async function loadFocus() {
    const gen = ++state.focusGen;
    if (!filtered()) {
      $("focus").hidden = true;
      return;
    }
    const p = new URLSearchParams();
    filterParams(p);
    if (state.host) p.set("host", state.host);
    try {
      const { body } = await fetchJSON("api/events/summary?" + p);
      if (gen === state.focusGen) renderFocus(body);
    } catch (err) {
      if (gen !== state.focusGen) return;
      if (/^q: /.test(err.message)) { $("focus").hidden = true; return; }
      $("focus").hidden = false;
      stale($("focus-lists"), "api/events/summary", err);
    }
  }

  // ---- hosts -----------------------------------------------------------------

  // The picker lists the hosts that have stats of their own, busiest first,
  // and what went to hosts without. Its options are updated in place: an open
  // list stays open, and while it has focus its rows keep their order.
  function renderHosts(rep) {
    const counts = new Map(Object.entries(rep.host_requests || {}));
    const hosts = [...new Set([...(rep.hosts || []), ...(state.host ? [state.host] : [])])]
      .sort((a, b) => (counts.get(b) || 0) - (counts.get(a) || 0) || a.localeCompare(b));
    const pick = $("host");
    if (document.activeElement === pick) {
      const was = state.knownHosts || [], rank = (h) => was.includes(h) ? was.indexOf(h) : was.length;
      hosts.sort((a, b) => rank(a) - rank(b));
    }
    state.knownHosts = hosts;
    renderPageHosts();
    $("host-pick").hidden = hosts.length === 0;
    const other = ((rep.totals || {}).requests || 0) - [...counts.values()].reduce((a, n) => a + n, 0);
    morph(pick, [
      el("option", { key: ":all", value: "" }, "all hosts"),
      ...hosts.map((h) => el("option", { key: h, value: h }, clean(h) + " (" + fmt(counts.get(h)) + ")")),
      other > 0 ? el("option", { key: ":other", disabled: true, title: "Hosts without stats of their own: see stats.hosts and stats.max_hosts" }, "other hosts (" + fmt(other) + ")") : null,
    ].filter(Boolean));
    pick.value = state.host;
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

  // ---- swarms ----------------------------------------------------------------

  const share = (x) => Math.round((x || 0) * 100) + "%";

  // Live counters of the worker serving this page: the swarms of the last
  // minute with the most clients. A single client is not a swarm.
  function renderSwarms(rep) {
    $("swarms-meta").textContent = "last minute on " + (rep.node ? "worker " + clean(rep.node) : "this worker") +
      ", " + fmt(rep.tracked) + " tracked";
    const rows = (rep.swarms || []).filter((s) => s.ips_1m > 1);
    if (!rows.length) {
      empty($("swarms"), "No swarm with more than one client in the last minute.",
        "Requests whose clients look alike (same handshake, headers and browser) are grouped per host. Rules see swarm.ips_1m, swarm.spread, swarm.cookieless, swarm.returning and swarm.refererless.");
      return;
    }
    full($("swarms"), grid("swarms", rows, [
      { key: "swarm", label: "swarm", sort: (s) => s.family || "" },
      state.host ? null : { key: "host", label: "host", cls: "opt", sort: (s) => s.host },
      { key: "clients", label: "clients", cls: "num", sort: (s) => s.ips_1m },
      { key: "requests", label: "requests", cls: "num opt opt--narrow", sort: (s) => s.rate_1m },
      { key: "per", label: "per client", cls: "num opt opt--mid", sort: (s) => s.per_ip || 0 },
      { key: "spread", label: "spread", cls: "num opt", title: "Distinct paths per request: near 100% for a crawl", sort: (s) => s.spread || 0 },
      { key: "cookieless", label: "no cookie", cls: "num opt", sort: (s) => s.cookieless || 0 },
      { key: "returning", label: "returning", cls: "num opt opt--mid", title: "Requests with the visitor cookie tempeh gave that client", sort: (s) => s.returning || 0 },
      { key: "refererless", label: "no referer", cls: "num opt opt--mid", sort: (s) => s.refererless || 0 },
      { key: "cleared", label: "cleared", cls: "num opt opt--mid", sort: (s) => s.cleared || 0 },
      { key: "refused", label: "refused", cls: "num opt", title: "Requests tempeh blocked or challenged in the last minute", sort: (s) => s.blocked || 0 },
      { key: "penalty", label: "penalty", cls: "num opt opt--narrow", title: "What its clients earned, decaying like a client's penalty", sort: (s) => s.penalty || 0 },
      allowed.enabled ? actionsCol() : null,
    ], (s) => el("tr", { key: s.id + "@" + s.host },
        el("td", { class: "nowrap" }, el("button", { type: "button", class: "link", title: clean(s.ua || ""), onclick: () => filterBy("q", s.id) }, s.id),
          el("span", { class: "meta clip" }, clean(s.family || "unknown")),
          s.ban ? el("span", { class: "meta act-block", title: "ban " + s.ban }, "banned") : null),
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
        allowed.enabled ? el("td", { class: "nowrap" }, s.ban ? null : sureButton("ban 1h", () => banValue("swarm", s.id + "@" + s.host, "1h", "from the swarms table"), "swarm:" + s.id + "@" + s.host)) : null), { size: 10, label: "Swarm pages" }),
      el("p", { class: "meta" }, el("code", {}, "tempeh ctl ban <swarm>@<host> -ttl 1h"), " blocks a swarm on its host, without ", el("code", {}, "@<host>"), " on every host. People who share its fingerprint are blocked too."));
  }

  // What the worker serving this page learned about its upstream: the routes
  // that take it longest compared with the host's typical request.
  const ms = (v) => (v < 10 ? v.toFixed(1) : Math.round(v)) + " ms";
  function renderRoutes(rep) {
    $("routes-meta").textContent = "learned on " + (rep.node ? "worker " + clean(rep.node) : "this worker") + ", cost 1 is a typical request";
    const learned = rep.routes || [];
    const rows = learned.filter((r) => r.cost >= 2);
    if (!rows.length) {
      empty($("routes"), learned.length ? "No route costs twice a typical request or more." : "Nothing learned yet.",
        "A host needs 50 answers and a route 20 before tempeh says what they cost. costs.routes in tempeh.yaml sets fixed costs.");
      return;
    }
    full($("routes"), grid("costs", rows, [
      { key: "route", label: "route", sort: (r) => r.route },
      state.host ? null : { key: "host", label: "host", cls: "opt", sort: (r) => r.host },
      { key: "cost", label: "cost", cls: "num", sort: (r) => r.cost },
      { key: "typical", label: "typical", cls: "num", sort: (r) => r.ms },
      { key: "host-typical", label: "host typical", cls: "num opt", sort: (r) => r.host_ms },
      { key: "answers", label: "answers", cls: "num opt", sort: (r) => r.requests },
    ], (r) => el("tr", { key: r.host + r.route },
        el("td", {}, el("button", { type: "button", class: "link clip", title: "Show this route's decisions", onclick: () => filterBy("q", r.route) }, clean(r.route))),
        state.host ? null : el("td", { class: "opt" }, el("span", { class: "clip" }, clean(r.host))),
        el("td", { class: "num" }, fmt(r.cost)),
        el("td", { class: "num nowrap" }, ms(r.ms)),
        el("td", { class: "num nowrap opt" }, ms(r.host_ms)),
        el("td", { class: "num opt" }, fmt(r.requests))), { size: 10, label: "Route cost pages" }));
  }

  // ---- APIs ------------------------------------------------------------------

  // The APIs of openapi.apis: their documents, and the endpoints learned
  // from their traffic, the ones a document lacks first.
  async function renderAPIs(list, gen) {
    const learned = await Promise.allSettled(list.map((a) => api("api/openapi/endpoints?api=" + encodeURIComponent(a.name))));
    if (gen !== state.gen) return;
    const missing = list.reduce((n, a) => n + (a.undocumented || 0), 0);
    $("apis-meta").textContent = list.length ? fmt(list.length) + (list.length === 1 ? " API" : " APIs") +
      (missing ? ", " + fmt(missing) + " endpoints in use that a document lacks" : "") : "";
    if (!list.length) {
      empty($("apis"), "No APIs.", "openapi.apis in tempeh.yaml names them; tempeh finds each one's OpenAPI document on the upstream.");
      return;
    }
    full($("apis"), ...list.map((a, i) => {
      const res = learned[i], eps = res.status === "fulfilled" ? res.value || [] : null;
      const doc = a.source === "none" ? "No document: tempeh only learns its endpoints." :
        a.loaded ? "Document from " + a.from + (a.title ? ": " + a.title + (a.version ? " " + a.version : "") : "") +
          ", OpenAPI " + a.openapi + ", " + fmt(a.operations) + " operations, loaded " + since(a.loaded_at) + "." :
        "Document not loaded yet; the first request to the API asks for it.";
      const checks = (a.host + (a.path || a.base || "")) + (a.path || a.base ? "" : "/");
      const learnedLine = fmt(a.learned) + " endpoints learned" + (a.source !== "none" && a.undocumented ? ", " + fmt(a.undocumented) + " not in the document" : "") +
        (a.dropped ? ", " + fmt(a.dropped) + " requests beyond the 1000 endpoints one API learns" : "");
      let body;
      if (eps === null) {
        body = el("p", { class: "meta" }, "Could not read the endpoints: " + clean(res.reason.message));
      } else if (!eps.length) {
        body = el("p", { class: "meta" }, "Nothing learned yet: only requests the upstream answered with 2xx or 3xx count.");
      } else {
        const rows = eps.slice().sort((x, y) => Number(x.in_document) - Number(y.in_document));
        body = grid("api:" + a.name, rows, [
          { key: "endpoint", label: "endpoint", sort: (e) => e.path + " " + e.method },
          a.source === "none" ? null : { key: "document", label: "document", sort: (e) => Number(e.in_document) },
          { key: "calls", label: "calls", cls: "num", sort: (e) => e.calls },
          { key: "answers", label: "answers", cls: "opt" },
          { key: "sends", label: "sends", cls: "opt" },
          { key: "last", label: "last", cls: "opt nowrap", first: -1, sort: (e) => Date.parse(e.last) },
        ], (e) => el("tr", { key: e.method + " " + e.path },
            el("td", { class: "fill-wide" }, el("button", { type: "button", class: "link clip",
              title: clean(e.method + " " + e.path) + (e.operation ? " (" + clean(e.operation) + ")" : "") + ": " + (e.in_document ? "show its decisions" : "show the decisions its document lacks"),
              onclick: () => filterByAPI(a.name, a.source === "none" ? "" : e.in_document && e.operation ? e.operation : "unknown") }, clean(e.method + " " + e.path))),
            a.source === "none" ? null : el("td", { class: e.in_document ? "meta" : "flag-note" }, e.in_document ? "in it" : "not in it"),
            el("td", { class: "num" }, fmt(e.calls)),
            el("td", { class: "opt meta nowrap" }, Object.entries(e.statuses || {}).map(([k, n]) => k + " " + fmt(n)).join(", ")),
            el("td", { class: "opt meta" }, el("span", { class: "clip" }, clean([
              e.query && e.query.length ? "?" + e.query.join(", ") : "",
              e.fields && e.fields.length ? "{" + e.fields.join(", ") + "}" : e.types && e.types.length ? e.types.join(", ") : "",
            ].filter(Boolean).join(" ")))),
            el("td", { class: "opt meta nowrap" }, since(e.last))), { cls: "compact", label: "Endpoint pages" });
      }
      return el("div", { class: "api", key: a.name },
        el("h3", {}, clean(a.name)),
        el("p", { class: "meta" }, clean("Checks " + checks + ". " + doc)),
        a.error ? el("p", { class: "flag-note" }, clean("The last fetch failed: " + a.error)) : null,
        el("p", { class: "meta" }, learnedLine + ". ",
          a.learned ? el("a", { href: "api/openapi/draft?api=" + encodeURIComponent(a.name), download: "" }, "Download the draft") : null),
        a.source !== "none" && a.undocumented ? el("p", { class: "meta" },
          "Paths the document is not about, such as the API's own documentation pages, can be left unchecked: unchecked in its entry of openapi.apis.") : null,
        body);
    }));
  }

  // ---- changes ---------------------------------------------------------------

  // What the signed-in user may change; the server decides, this only says
  // what to offer. A change carries the header the server asks for.
  // enabled: changes an operator may make; admin: those only an admin may.
  const allowed = { enabled: false, admin: false, user: "", role: "", auth: "", share: false };

  async function write(method, path, body, type) {
    const headers = { "Tempeh-Action": "1", Accept: "application/json" };
    if (body != null) headers["Content-Type"] = type || "application/json";
    const r = await fetch(path, { method, headers, cache: "no-store", body });
    signedOut(r);
    let out = null;
    try { out = await r.json(); } catch { /* 204, or not JSON */ }
    if (!r.ok) throw new Error((out && out.error) || r.status + " " + r.statusText);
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
    const wait = () => { clearTimeout(timer); timer = setTimeout(drop, failed ? 9000 : 5000); };
    const t = el("div", { class: "toast" + (failed ? " toast--failed" : ""), role: failed ? "alert" : null,
      onmouseenter: () => clearTimeout(timer), onmouseleave: wait },
    el("p", {}, text),
    el("button", { type: "button", class: "toast__close", "aria-label": "Close", onclick: drop }, "×"));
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
    const b = el("button", { type: "button", class: "link", "data-sure": key, "data-label": label }, live() ? "sure?" : label);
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
      t.textContent = "sure?";
      clearTimeout(asking.timer);
      asking.timer = setTimeout(settle, 4000);
    };
    return b;
  }
  // settle puts back the label of a button that asked and is no longer asked.
  function settle() {
    for (const b of document.querySelectorAll("[data-sure]")) {
      if (b.textContent === "sure?" && !(asking.key === b.dataset.sure && asking.until > Date.now())) b.textContent = b.dataset.label;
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
    return doing(() => write("POST", "api/bans", JSON.stringify({ kind, value, ttl, reason: reason + (allowed.user ? ", " + allowed.user : "") })), "Banned " + clean(value) + ".");
  }

  function clientAction(ip, what, done) {
    return doing(() => write("POST", "api/clients/" + encodeURIComponent(ip) + "/" + what), done);
  }

  async function reloadRules() {
    await doing(async () => {
      const r = await write("POST", "api/reload");
      const bad = (r.errors || []).length + (r.sigma_failed || []).length;
      reloaded = "Reloaded " + fmt(r.policies) + " policy rules and " + fmt(r.sigma) + " Sigma rules" + (bad ? ", " + fmt(bad) + " failed; see the log." : ".");
      if ((r.restart || []).length) reloaded += " Changed, but only a restart takes it up: " + clean(r.restart.join(", ")) + ".";
      if ((r.warnings || []).length) reloaded += " Check: " + clean(r.warnings.join("; "));
    }, () => reloaded);
  }
  let reloaded = "";

  async function syncSigma() {
    const b = $("do-sync");
    b.disabled = true;
    await doing(async () => {
      const r = await write("POST", "api/sigma/sync");
      reloaded = r.changed ? "Fetched Sigma rules: " + fmt((r.new || []).length) + " new, in " + (r.new_mode || "their own mode") + ", " + fmt((r.removed || []).length) + " removed." : "The Sigma rules are current.";
      if ((r.refused || []).length) reloaded += " " + fmt(r.refused.length) + " left out: their id is a local rule's (" + clean(r.refused.slice(0, 5).join(", ")) + (r.refused.length > 5 ? ", …" : "") + ").";
    }, () => reloaded);
    b.disabled = false;
  }

  function banKind(v) {
    if (/\/\d+$/.test(v)) return "cidr";
    if (/^[\d.]+$/.test(v) || v.includes(":")) return "ip";
    return "ja4";
  }

  const hostName = (h) => h === "*" ? "all hosts" : clean(h);

  // A bypass in effect is the loudest thing on the page.
  // The protection button's outline and its menu say what is in effect: a
  // challenge for everyone anywhere outranks a bypass.
  function renderGuardState(list) {
    const attack = list.find((b) => b.mode === "attack"), bypass = list.find((b) => b.mode !== "attack");
    const st = attack ? "attack" : bypass ? "bypass" : "enforcing";
    const b = attack || bypass;
    const text = !b ? "Enforcing on all hosts."
      : (attack ? "Challenging everyone on " : "Not enforcing on ") + hostName(b.host) + " until " + clock(b.until).slice(0, 5) +
        (list.length > 1 ? ", and " + (list.length - 1) + " more" : "") + ".";
    $("guard").dataset.state = st;
    const label = "Protection: " + (st === "attack" ? "challenging everyone" : st === "bypass" ? "not enforcing" : "enforcing");
    $("guard-button").setAttribute("aria-label", label);
    $("guard-button").title = label;
    $("guard-state").textContent = text;
  }

  function renderBypass(list) {
    renderGuardState(list);
    const alarm = $("alarm");
    alarm.hidden = !list.length;
    morph(alarm, list.map((b) => {
      const attack = b.mode === "attack", name = b.host === "*" ? "all" : b.host;
      return el("div", { key: b.host, class: "alarm__row" + (attack ? " alarm__row--attack" : "") },
        el("p", {}, (attack ? "Challenging everyone on " : "Not enforcing on ") + hostName(b.host) + " until " + clock(b.until).slice(0, 5) + (b.by ? ", set by " + clean(b.by) : "") + (b.reason ? ": " + clean(b.reason) : "") + "."),
        allowed.enabled ? el("button", { type: "button", class: "btn", onclick: () => doing(() => write("DELETE", "api/bypass/" + encodeURIComponent(name)), "Back to normal on " + hostName(b.host) + ".") }, attack ? "stop challenging" : "enforce again")
          : el("code", {}, "tempeh ctl " + (attack ? "attack" : "bypass") + " off " + clean(name)));
    }));
  }

  function renderGuard() {
    const pick = $("guard-host");
    morph(pick, [el("option", { key: ":all", value: "all" }, "all hosts"),
      ...(state.knownHosts || []).map((h) => el("option", { key: h, value: h }, clean(h)))]);
    if (state.host && !pick.dataset.touched) pick.value = state.host;
  }

  let guardMode = "";

  function pickGuard(mode) {
    guardMode = mode;
    for (const b of document.querySelectorAll("[data-guard]")) b.setAttribute("aria-pressed", String(b.dataset.guard === mode));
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
    $("logins-meta").textContent = rep ? (state.window === "all" ? "all days" : "last " + state.window) : "last " + live;
    const accounts = (top.login_accounts || []).slice(0, 3);
    const n = (l) => rep ? tries.get(l.endpoint) || 0 : l.attempts, f = (l) => rep ? failed.get(l.endpoint) || 0 : l.failures;
    // Each figure a filter: the endpoint's attempts, its failed ones, an
    // account's (the decisions page, every action).
    const only = (q, label, title) => el("button", { type: "button", class: "link", title, onclick: () => filterQuery(q) }, label);
    const at = (l) => "login:" + quoteQ(l.endpoint);
    full($("logins"), grid("logins", list, [
      { key: "endpoint", label: "endpoint", sort: (l) => l.endpoint },
      { key: "tries", label: "tries", cls: "num", sort: n },
      { key: "failed", label: "failed", cls: "num", sort: f },
      { key: "share", label: "share", cls: "num opt", sort: (l) => n(l) ? f(l) / n(l) : 0 },
      { key: "accounts", label: "accounts " + live, cls: "num opt", sort: (l) => l.accounts,
        title: "Different accounts in the last " + live + " (login.window, what the rules judge by), counted up to 256" },
    ], (l) => [el("tr", { key: l.endpoint, class: "has-sub" },
      el("td", {}, only(at(l), el("span", { class: "clip" }, clean(l.endpoint)), "Show the logins at " + l.endpoint)),
      el("td", { class: "num" }, n(l) ? only(at(l), fmt(n(l)), "Show these logins") : "0"),
      el("td", { class: "num" }, f(l) ? only(at(l) + " AND login_failed:true", fmt(f(l)), "Show the failed ones") : "0"),
      el("td", { class: "num opt" }, pct(f(l), n(l))), el("td", { class: "num opt" }, fmt(l.accounts))),
      // How it is set up, across the row: what the counts rest on.
      // Said as its setup, so a quiet endpoint's line is not taken for logins.
      el("tr", { key: l.endpoint + ":how", class: "sub-row" }, el("td", { colspan: 5, class: "meta" },
        n(l) ? "" : "No logins here in " + (rep && state.window === "all" ? "all the days kept" : "the " + $("logins-meta").textContent) + ". ",
        "Set up as: " + loginSetup(l)))],
    { size: 10, label: "Login pages" }),
      accounts.length ? el("p", { class: "meta acts" }, "Most failed accounts:",
        accounts.map((kv) => only("login_account:" + quoteQ(kv.key) + " AND login_failed:true", clean(kv.key) + " (" + fmt(kv.count) + ")",
          "Show this account's failed logins"))) : null);
  }

  // An endpoint's setup in a sentence: its method and identity provider,
  // the field that names the account, what tells a failed login, and the
  // places at the upstream.
  function loginSetup(l) {
    const parts = [clean(l.method || "POST") + (l.idp ? " to " + clean(l.idp) : "")];
    parts.push(l.account ? "the account in " + clean(l.account) : "no account field: it counts tries and failures only");
    if (l.failure) parts.push("failed: " + clean(l.failure));
    if (l.concurrency) parts.push(fmt(l.busy || 0) + " of " + fmt(l.concurrency) + " at the upstream now");
    return parts.join("; ") + ".";
  }

  function startBypass(choice) {
    let ttl = choice;
    if (choice === "tomorrow") {
      const end = new Date();
      end.setHours(24, 0, 0, 0);
      ttl = Math.max(Math.round((end - Date.now()) / 60000), 1) + "m0s";
    }
    $("guard").open = false;
    return doing(() => write("POST", "api/bypass", JSON.stringify({ host: $("guard-host").value, mode: guardMode, ttl })), "");
  }

  function renderBlocklist(rep) {
    const rows = (rep && rep.entries || []).filter((e) => e.source === "reputation");
    if (!rows.length) {
      full($("blocklist"));
      return;
    }
    full($("blocklist"),
      el("h3", { class: "trace-head" }, "Dropped in the kernel, for their reputation"),
      grid("blocklist", rows, [
        { key: "prefix", label: "prefix", sort: (e) => e.prefix },
        { key: "reason", label: "reason", cls: "opt", sort: (e) => e.reason || "" },
        { key: "expires", label: "expires", sort: (e) => e.expires ? Date.parse(e.expires) : Infinity },
        actionsCol(),
      ], (e) => el("tr", { key: e.prefix },
        el("td", {}, clean(e.prefix)),
        el("td", { class: "opt" }, clean(e.reason || "")),
        el("td", { class: "nowrap" }, e.expires ? relative(e.expires) : "never"),
        el("td", {}, sureButton("unblock", () => doing(removal("block:" + e.prefix, "api/blocklist?prefix=" + encodeURIComponent(e.prefix)), "Unblocked " + clean(e.prefix) + "."), "block:" + e.prefix))),
      { label: "Kernel block pages" }));
  }

  // ---- rules -----------------------------------------------------------------

  const ruling = { all: [], added: new Map(), uploaded: new Set(), q: "" };
  const MODES = ["enforce", "shadow", "off"];

  function renderRules() {
    const q = ruling.q.toLowerCase();
    const mine = (r) => +(ruling.added.has(r.id) || ruling.uploaded.has(r.id)); // what was added comes first, or it is lost on a later page
    // An added rule that does not load is in no list of loaded rules: shown
    // here, first, with why, so it can be fixed or deleted.
    const failed = [...ruling.added.values()].filter((p) => !p.loaded && !isGone("rule:" + p.id))
      .map((p) => ({ id: p.id, title: p.title, source: "policy", mode: "not loaded", hits: 0, failed: p.error || "not loaded yet" }));
    const list = ruling.all.concat(failed).filter((r) => !q || (r.id + " " + (r.title || "") + " " + r.mode + " " + r.source).toLowerCase().includes(q))
      .sort((a, b) => (!!b.failed - !!a.failed) || (mine(b) - mine(a)) || (b.hits - a.hits) || a.id.localeCompare(b.id));
    $("rules-meta").textContent = fmt(ruling.all.length) + " loaded, " + fmt(ruling.all.filter((r) => r.mode === "shadow").length) + " in shadow" +
      (failed.length ? ", " + fmt(failed.length) + " not loaded" : "") + ". Hits count every worker's, since the rule was added.";
    if (!list.length) {
      empty($("rules"), "No rule matches.", "Rules come from the policy files, the Sigma sources and what was added below.");
      return;
    }
    const mode = (r) => r.failed ? el("span", { class: "rule-failed" }, "not loaded")
      : allowed.enabled
      ? el("select", { class: "select select--row", "aria-label": "Mode of " + clean(r.id),
        onchange: (ev) => doing(() => write("PATCH", "api/rules/" + encodeURIComponent(r.id), JSON.stringify({ mode: ev.target.value })), clean(r.id) + " is now in " + ev.target.value + ".") },
      MODES.map((m) => el("option", { value: m, selected: m === r.mode }, m)))
      : r.mode;
    const remove = (r) => {
      if (!allowed.admin) return null;
      const kind = ruling.added.has(r.id) ? "policies" : ruling.uploaded.has(r.id) ? "sigma" : "";
      if (!kind) return null;
      const path = "api/" + kind + "/" + encodeURIComponent(r.id);
      return el("span", { class: "acts" },
        el("button", { type: "button", class: "link", onclick: () => editRule(r) }, "edit"),
        sureButton("delete", () => doing(removal("rule:" + r.id, path), "Deleted " + clean(r.id) + "."), "rule:" + r.id));
    };
    full($("rules"), grid("rules", list, [
      { key: "rule", label: "rule", sort: (r) => r.title || r.id },
      { key: "source", label: "source", cls: "opt", sort: (r) => r.source },
      { key: "does", label: "does", cls: "opt", sort: (r) => r.failed ? "" : effect(r) },
      { key: "mode", label: "mode", sort: (r) => r.mode },
      { key: "hits", label: "hits", cls: "num opt", title: "Every worker's since the rule was added, kept across restarts and rollouts (in Redis with a cluster, else next to the bans); a deleted rule starts over", sort: (r) => r.hits },
      actionsCol(),
    ], (r) => el("tr", { key: r.id },
          el("td", { class: "fill-wide" }, el("button", { type: "button", class: "link clip rule-title", title: "Load into Test a rule: " + clean(r.title || r.id), onclick: () => loadRule(r) }, clean(r.title || r.id)),
            r.title ? el("span", { class: "meta clip wide-only" }, clean(r.id)) : null,
            r.failed ? el("span", { class: "meta rule-failed" }, clean(r.failed))
              : el("span", { class: "meta clip narrow-only" }, effect(r) + " · " + fmt(r.hits) + (r.hits === 1 ? " hit" : " hits"))),
          el("td", { class: "opt nowrap" }, clean(r.source)),
          el("td", { class: "opt nowrap" }, r.failed ? "" : effect(r)),
          el("td", {}, mode(r)),
          el("td", { class: "num opt" }, fmt(r.hits)),
          el("td", { class: "nowrap wrap-narrow" }, remove(r))), { cls: "compact", label: "Rule pages" }));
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
      say("Loaded " + clean(r.id) + " from " + clean(src.file) + ". Changes here change nothing until you add the rule.");
      showTester();
      $("test-rule").focus({ preventScroll: true });
    } catch (err) {
      say("Could not load " + clean(r.id) + ": " + clean(err.message), true);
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
        say("Could not load " + clean(id) + ": " + clean(err.message), true);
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
    $("test-add").textContent = same ? "save in shadow" : "add in shadow";
    if (!ed) return;
    const mode = MODES.includes(ed.mode) ? ", in " + ed.mode : ", which does not load";
    note.replaceChildren(...(same
      ? ["Editing ", el("code", {}, clean(ed.id)), mode + ". save puts it in its place and keeps its mode; save in shadow sets it to shadow."]
      : ["The id is no longer ", el("code", {}, clean(ed.id)), ": add makes a new rule, and the one edited stays."]),
    " ", el("button", { type: "button", class: "link", onclick: () => { tester.editing = null; renderEditing(); } }, "stop editing"));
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
      ? "Added " + clean(st.id) + " as a new rule, in " + clean(st.mode) + "; " + clean(ed.id) + " stays as it was."
      : "Saved " + clean(ed.id) + " in its place" + (st && st.mode ? ", in " + clean(st.mode) : "") + ".");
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
      over ? "Saved " + clean(ed.id) + " in its place, in shadow." : "Added in shadow. It shows what it would do; switch it to enforce under Rules.");
  }

  // ---- bans and status -------------------------------------------------------

  function renderBans() {
    const bans = state.bans.filter((b) => !isGone("ban:" + b.id));
    if (!bans.length) {
      empty($("bans"), "No active bans.", "tempeh ctl ban <ip|cidr|ja4|swarm> -ttl 1h -reason \"...\" adds one.");
      return;
    }
    full($("bans"), grid("bans", bans, [
      { key: "kind", label: "kind", sort: (b) => b.kind },
      { key: "value", label: "value", sort: (b) => b.value },
      { key: "reason", label: "reason", cls: "opt", sort: (b) => b.reason || "" },
      { key: "hits", label: "hits", cls: "num", sort: (b) => b.hits },
      { key: "created", label: "created", cls: "opt", first: -1, sort: (b) => Date.parse(b.created) },
      { key: "expires", label: "expires", sort: (b) => b.expires ? Date.parse(b.expires) : Infinity },
      allowed.enabled ? actionsCol() : null,
    ], (b) => el("tr", { key: b.kind + ":" + b.value },
          el("td", { class: "nowrap" }, b.kind),
          el("td", { class: "fill" }, b.kind === "ip" ? el("button", { type: "button", class: "link clip", title: clean(b.value), onclick: () => filterBy("ip", b.value) }, clean(b.value))
            : b.kind === "swarm" ? el("button", { type: "button", class: "link clip", title: "Show the decisions of " + clean(b.value), onclick: () => filterBy("q", b.value.split("@")[0]) }, clean(b.value))
            : el("span", { class: "clip", title: clean(b.value) }, clean(b.value))),
          el("td", { class: "opt" }, clean(b.reason || "")),
          el("td", { class: "num" }, fmt(b.hits)),
          el("td", { class: "opt nowrap" }, el("time", { datetime: b.created }, relative(b.created))),
          el("td", { class: "nowrap" }, b.expires ? el("time", { datetime: b.expires, title: stamp(b.expires) }, relative(b.expires)) : "never"),
          allowed.enabled ? el("td", {}, sureButton("unban", () => doing(removal("ban:" + b.id, "api/bans/" + encodeURIComponent(b.id)), "Unbanned " + clean(b.value) + "."), "ban:" + b.id)) : null), { label: "Ban pages" }));
  }

  // A state as a dot and its word: ok, warn, bad or off. The dot repeats
  // the word in colour; the word is always there.
  const mark = (kind, ...word) => el("span", { class: "mark mark--" + kind }, el("span", { class: "dot", "aria-hidden": "true" }), el("span", {}, word));
  const versionName = (v) => /^\d/.test(v || "") ? "v" + v : clean(v || "");

  function renderStatus(s) {
    const nodes = s.nodes || [];
    // With workers, each says its version and uptime in the workers table.
    $("version").textContent = nodes.length ? "" : versionName(s.version);
    $("uptime").textContent = nodes.length ? "" : "up " + s.uptime;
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
      item("rules loaded", fmt(total), rules.length ? el("span", { class: "fact__sub" }, rules.map(([k, n]) => k + " " + n).join(", ")) : null),
      item("thresholds", (s.thresholds.challenge ? "challenge at " + s.thresholds.challenge + ", " : "") +
        "tarpit at " + s.thresholds.tarpit + ", block at " + s.thresholds.block),
      item(s.node ? "tracked clients on " + clean(s.node) : "tracked clients", fmt(s.tracked_clients)),
      item("active bans", fmt(s.bans)),
      s.events_dropped ? item("events dropped", mark("warn", fmt(s.events_dropped))) : null,
      item("client addresses", s.privacy ? clean(s.privacy) : "kept as they are", s.privacy ? null : el("span", { class: "fact__sub" }, "privacy.addresses: keep")),
      item("hosts served", hosts.length
        ? el("button", { type: "button", class: "link", title: "The names, under hosts", onclick: () => setSec("hosts") }, fmt(hosts.length) + (hosts.length === 1 ? " name" : " names"))
        : "any name (hosts is empty)"));
    $("do-sync").hidden = !s.sigma_sync;
    renderWorkers(nodes, s.cluster, s.version);
    renderChecks(s);
    renderAddresses(s.upstreams || [], s.node);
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
      ? [!cl.up ? mark("bad", "Redis unreachable") : behind ? mark("warn", "sync behind") : mark("ok", "Redis connected"),
        el("span", { class: "meta" }, [cl.every ? "sync every " + cl.every : "", cl.synced ? "synced " + relative(cl.synced) : "not synced yet"].filter(Boolean).join(", ") +
          (cl.up ? "" : "; this worker goes on with its own state"))]
      : [mark("ok", "shared through the data directory"), cl.every ? el("span", { class: "meta" }, "sync every " + cl.every) : null]).filter(Boolean));
    full($("workers"), grid("workers", nodes, [
      { key: "worker", label: "worker", sort: (n) => n.name || "" },
      { key: "state", label: "state", sort: (n) => n.up === true ? 0 : n.up === false ? 2 : 1 },
      { key: "version", label: "version", sort: (n) => n.version || "" },
      { key: "started", label: "started", cls: "opt", first: -1, sort: (n) => n.started ? Date.parse(n.started) : null },
      { key: "last", label: [el("span", { class: "wide-only" }, "last "), redis ? "heartbeat" : "decision"], first: -1,
        sort: (n) => n.self ? Infinity : n.last_event ? Date.parse(n.last_event) : null },
    ], (n) => {
        const differs = n.version && mine && n.version !== mine;
        return el("tr", { key: n.name || "-" },
          el("td", { class: "nowrap" }, n.self ? el("strong", {}, clean(n.name || "unnamed")) : clean(n.name || "unnamed"),
            n.self ? el("span", { class: "meta wide-only" }, " this page") : null),
          el("td", { class: "nowrap" }, n.up === true ? mark("ok", "running") : n.up === false ? mark("bad", "stopped") : mark("off", "unknown")),
          el("td", { class: "nowrap" + (differs ? " ver--differs" : ""), title: differs ? "This page's worker runs " + versionName(mine) : null },
            n.version ? [versionName(n.version), differs ? el("span", { class: "meta" }, " differs") : null] : el("span", { class: "meta" }, "unknown")),
          el("td", { class: "opt nowrap meta" }, n.started ? el("time", { datetime: n.started, title: stamp(n.started) }, relative(n.started)) : ""),
          // A clock a little ahead of this one's would say "in 0s".
          el("td", { class: "nowrap meta" }, n.self ? "now" : n.last_event ? el("time", { datetime: n.last_event, title: stamp(n.last_event) },
            Date.parse(n.last_event) > Date.now() ? "now" : relative(n.last_event)) : "never"));
    }, { cls: "compact", label: "Worker pages" }));
  }

  // Rules and lists tempeh fetches or ships to: whether each is fine, what
  // it holds, and how fresh.
  function renderChecks(s) {
    const rows = [];
    const row = (what, state, detail, when) => rows.push({ what, state, detail, when });
    const age = (t, word) => t ? el("time", { datetime: t, title: stamp(t) }, (word ? word + " " : "") + relative(t)) : "";
    if (s.sigma_sync) {
      const g = s.sigma_sync;
      row("Sigma rules (SigmaHQ)", g.error ? mark("bad", "failed") : mark("ok", "current"), fmt(g.rules) + " rules" + (g.error ? ": " + clean(g.error) : ""), age(g.checked, "checked"));
    }
    for (const f of s.feeds || []) {
      row("list " + clean(f.name), f.error ? mark(f.entries ? "warn" : "bad", f.entries ? "stale" : "failed") : mark("ok", "loaded"),
        fmt(f.entries) + " entries" + (f.error ? ": " + clean(f.error) : ""), age(f.updated));
    }
    if (s.bot_lists) {
      const b = s.bot_lists, failed = b.failed || [];
      row("bot address lists", failed.length ? mark(b.loaded ? "warn" : "bad", b.loaded ? "partly" : "failed") : mark("ok", "loaded"),
        fmt(b.loaded) + " of " + fmt(b.sources) + " lists" + (failed.length ? ": " + clean(failed.join("; ")) : ""), age(b.updated));
    }
    if (s.networks) row("networks (ASN)", mark("ok", "loaded"), clean(s.networks), "");
    for (const o of s.log_outputs || []) {
      const st = o.state === "up" ? mark("ok", "up") : o.state === "down" ? mark("bad", "down") : mark("off", "waiting");
      row("log output " + clean(o.name), st, clean(o.type) + (o.spooled ? ", " + fmt(o.spooled) + " waiting in the spool" : "") +
        (o.state === "down" && o.last_error ? ": " + clean(o.last_error) : ""), "");
    }
    // The lookups turned on: their fields join the query's list while each
    // looks addresses up, and leave it when it does not (off, or off for
    // pseudonymized addresses).
    looked.defs = new Map((s.lookups || []).map((l) => [l.id, l]));
    looked.rows = (s.lookups || []).flatMap((l) => [[l.key, "", "found or not_found: whether " + l.title + " knew the address", "lookup:" + l.id]]
      .concat((l.fields || []).map((f) => [f.key, "", (f.note || f.type) + " (" + l.title + ")", "lookup:" + l.id])));
    for (const l of s.lookups || []) optIn["lookup:" + l.id] = !!l.on;
    const sig = JSON.stringify([looked.rows, (s.lookups || []).map((l) => !!l.on)]);
    if (sig !== looked.sig) {
      looked.sig = sig;
      renderQueryHelp();
    }
    for (const l of s.lookups || []) {
      row(l.title, l.off_why ? mark("warn", "off") : !l.on ? mark("off", "off") : l.full ? mark("warn", "limit reached") : mark("ok", "on"),
        l.off_why ? clean(l.off_why) : fmt(l.lookups_today) + " of " + fmt(l.daily_limit) + " lookups today", age(l.last_lookup, "last"));
    }
    if (s.history || s.history_off) {
      row("older decisions", s.history ? mark("ok", "on") : mark("warn", "off"), s.history ? "read back from " + clean(s.history) : clean(s.history_off), "");
    }
    $("checks-head").hidden = !rows.length;
    if (!rows.length) {
      $("checks").replaceChildren();
      return;
    }
    // The state and the age are elements: they sort by their words and their time.
    const words = (n) => n && n.textContent ? n.textContent : String(n || "");
    full($("checks"), grid("checks", rows, [
      { key: "what", label: "what", sort: (r) => r.what },
      { key: "state", label: "state", sort: (r) => words(r.state) },
      { key: "holds", label: "holds", cls: "opt", sort: (r) => r.detail },
      { key: "when", label: "when", first: -1, sort: (r) => r.when && r.when.getAttribute ? Date.parse(r.when.getAttribute("datetime")) : null },
    ], (r) => {
      const copy = (n) => n instanceof Node ? n.cloneNode(true) : n; // a row drawn again (a sort, a page) takes its own copy
      return el("tr", { key: r.what },
        el("td", { class: "nowrap wrap-narrow" }, r.what), el("td", { class: "nowrap" }, copy(r.state)),
        el("td", { class: "opt meta checks__detail" }, r.detail), el("td", { class: "nowrap meta" }, copy(r.when)));
    }, { cls: "compact", label: "Check pages" }));
  }

  // Where requests go: each address of the main upstream and of the routes,
  // and whether this worker sends it requests.
  function renderAddresses(list, node) {
    $("addresses-head").hidden = !list.length;
    $("addresses-head").textContent = "Upstream addresses" + (node ? " as worker " + clean(node) + " sees them" : "");
    if (!list.length) {
      $("addresses").replaceChildren();
      return;
    }
    const group = (u) => (u.backend ? "b:" + u.backend : (u.host || "") + " " + (u.route || ""));
    const pool = (u) => list.filter((x) => group(x) === group(u)).length > 1;
    const forCell = (u) => u.backend ? "backend " + clean(u.backend)
      : u.host ? [hostCell(u.host), u.route ? " (" + clean(u.route) + ")" : ""] : el("span", { class: "meta" }, "every other host");
    full($("addresses"), grid("addresses", list, [
      { key: "for", label: "for", cls: "opt", sort: (u) => u.backend ? "backend " + u.backend : u.host ? u.host + " " + (u.route || "") : "" },
      { key: "address", label: "address", sort: (u) => u.url },
      { key: "weight", label: "weight", cls: "opt", sort: (u) => u.backup ? -1 : u.weight },
      { key: "health", label: "health check", cls: "opt", sort: (u) => !u.checked ? null : u.healthy ? 0 : 1 },
      { key: "state", label: "state", sort: (u) => u.held ? 1 : u.up ? 0 : 2 },
      allowed.enabled ? actionsCol() : null,
    ], (u) => el("tr", { key: group(u) + " " + u.url },
        el("td", { class: "opt nowrap" }, forCell(u)),
        // On a phone the "for" column goes, and says itself under the address.
        el("td", { class: "fill-wide" }, el("span", { class: "clip mono url-breaks", title: clean(u.url) }, urlParts(u.url)),
          el("span", { class: "narrow-only meta" }, forCell(u))),
        el("td", { class: "opt meta nowrap" }, u.backup ? "backup" : pool(u) ? String(u.weight) : ""),
        el("td", { class: "opt nowrap" }, !u.checked ? el("span", { class: "meta" }, "none") : u.healthy ? mark("ok", "passes") : mark("bad", "fails")),
        el("td", { class: "addr-state" }, mark(u.held ? "warn" : u.up ? "ok" : "bad", addressState(u))),
        allowed.enabled ? el("td", { class: "nowrap wrap-narrow" }, addressActions(u)) : null), { cls: "compact", label: "Address pages" }));
  }

  // An address that may break after its / . and :, never inside a name.
  const urlParts = (s) => clean(s).replace(/(:\/\/|[/.]|:(?!\/))/g, "$1\u0000").split("\u0000").filter(Boolean)
    .flatMap((p, i, all) => (i < all.length - 1 ? [p, el("wbr")] : [p]));

  // What an address does now: in use (warming up, with requests in flight),
  // drained or draining, in maintenance, or left out and why.
  function addressState(u) {
    const flight = u.in_flight ? ", " + fmt(u.in_flight) + " in flight" : "";
    if (u.held) {
      const h = u.held;
      const what = h.state === "drain" ? (u.in_flight ? "draining" + flight : "drained") : "in maintenance" + flight;
      const meta = [h.by ? "by " + h.by : "", since(h.since), h.until ? "until " + relative(h.until) : "", h.reason].filter(Boolean).join(", ");
      return [what, meta ? el("span", { class: "meta" }, " (" + clean(meta) + ")") : null];
    }
    if (!u.up) {
      return ["left out", u.why || u.until ? el("span", { class: "meta" }, " (" + clean([u.why, u.until ? "tried again " + relative(u.until) : ""].filter(Boolean).join(", ")) + ")") : null];
    }
    return "in use" + (u.warming ? ", warming up (" + u.warming + "%)" : "") + flight;
  }

  // Drain, maintenance and ready for an address, on every worker and in
  // every upstream that has it.
  function addressActions(u) {
    const a = u.address;
    if (!a) return null;
    if (u.held) {
      return el("span", { class: "acts acts--roomy" }, u.held.state === "drain" ? sureButton("maintenance", () => holdServer(a, "maintenance"), "srv:m:" + a) : null,
        sureButton("ready", () => holdServer(a, "ready"), "srv:r:" + a));
    }
    // Wrapped onto two lines on a phone: far enough apart that one's hit
    // area does not lie over the other's.
    return el("span", { class: "acts acts--roomy" }, sureButton("drain", () => holdServer(a, "drain"), "srv:d:" + a),
      sureButton("maintenance", () => holdServer(a, "maintenance"), "srv:m:" + a));
  }

  // The last address of an upstream that takes new requests is held only
  // when asked again: the answer says what it would leave, a second press
  // within 15 seconds does it.
  const forcing = new Map();
  async function holdServer(address, state) {
    const key = address + " " + state, force = (forcing.get(key) || 0) > Date.now();
    forcing.delete(key);
    const done = { drain: "drained: it takes no new requests but those of visitors stuck to it.", maintenance: "is in maintenance: it takes no requests.", ready: "takes requests again." }[state];
    try {
      await write("POST", "api/servers", JSON.stringify({ address, state, force,
        reason: "from the dashboard" + (allowed.user ? ", " + allowed.user : "") }));
    } catch (err) {
      if (/send force/i.test(err.message)) {
        forcing.set(key, Date.now() + 15000);
        say(clean(err.message.replace(/Send force to hold it anyway\.?$/i, "Press it again within 15 seconds to do it anyway.")), true);
        return false;
      }
      say(clean(err.message), true);
      return false;
    }
    say(clean(address) + " " + done);
    await refresh();
    return true;
  }

  // ---- integrations: alerts ---------------------------------------------------

  // Where alerts go and which. The server, the destinations and the key are
  // secrets: the page never gets them back, only whether they are set and
  // where from. An empty field keeps what is set; "take out" removes what
  // the dashboard set.
  const alerting = { rep: null, take: new Set(), editing: false };
  const FROM = { env: "set by the environment", dashboard: "set here", "tempeh.yaml": "set in tempeh.yaml" };
  const ENV = { server: "TEMPEH_APPRISE_URL", dests: "TEMPEH_APPRISE_URLS" };

  function renderAlerts(rep) {
    alerting.rep = rep;
    const failing = rep.last_failure && (!rep.last_sent || Date.parse(rep.last_failure.at) > Date.parse(rep.last_sent));
    // The state alone: the server is in the form below.
    $("alerts-state").replaceChildren(!rep.on ? mark("off", "off: no Apprise server")
      : failing ? mark("bad", "the last delivery failed") : mark("ok", "on"));
    const item = (k, ...v) => el("div", {}, el("dt", {}, k), el("dd", {}, v));
    full($("alerts-facts"),
      item("sent", fmt(rep.sent), rep.last_sent ? el("span", { class: "fact__sub" }, "last " + relative(rep.last_sent)) : null),
      item("failed", fmt(rep.failed), rep.last_failure ? el("span", { class: "fact__sub" }, clean(rep.last_failure.err)) : null),
      rep.dropped ? item("dropped", mark("warn", fmt(rep.dropped))) : null,
      item("to", rep.key_set ? "the server's configuration" + (rep.tag ? ", tag " + clean(rep.tag) : "")
        : rep.destinations ? fmt(rep.destinations) + (rep.destinations === 1 ? " destination" : " destinations") : "the server's own destinations"));
    // The form shows what is set, unless someone is typing in it.
    if (alerting.editing) return;
    const secret = (id, set, from, what, envName) => {
      const input = $("alerts-" + id), clear = $("alerts-" + id + "-clear"), note = $("alerts-" + id + "-note");
      const byEnv = from === "env";
      input.disabled = byEnv;
      input.value = "";
      if (id === "server") input.placeholder = set ? clean(rep.server) : "http://apprise:8000";
      if (id === "dests") input.placeholder = set ? what + ", kept secret: type to replace" : "ntfy://ntfy.sh/my-topic\ndiscord://webhook_id/webhook_token";
      if (id === "key") input.placeholder = set ? "set, kept secret: type to replace" : "none";
      clear.hidden = from !== "dashboard";
      if (note) note.textContent = byEnv ? "Set by " + envName + ": change it there." : set ? FROM[from] || "" : "";
    };
    secret("server", rep.on, rep.server_from, "", ENV.server);
    secret("dests", rep.destinations > 0, rep.destinations_from, fmt(rep.destinations) + (rep.destinations === 1 ? " destination" : " destinations"), ENV.dests);
    secret("key", rep.key_set, rep.key_from, "", "");
    $("alerts-tag").value = rep.tag || "";
    $("alerts-events").replaceChildren(...rep.kinds.map((k) => el("label", { class: "alerts-event" },
      el("input", { type: "checkbox", value: k.kind, checked: rep.events.includes(k.kind) }),
      el("span", {}, k.kind.replace("_", " ")), el("span", { class: "meta" }, clean(k.means)))));
    const batch = $("alerts-batch");
    if (![...batch.options].some((o) => o.value === rep.batch)) batch.append(el("option", { value: rep.batch }, rep.batch));
    batch.value = rep.batch;
    $("alerts-attack").value = rep.attack_blocks_per_min;
    // Events, tag, batch and threshold live in tempeh.yaml.
    for (const n of [$("alerts-tag"), batch, $("alerts-attack"), ...$("alerts-events").querySelectorAll("input")]) n.disabled = !rep.writes;
    $("alerts-file-note").hidden = rep.writes;
    $("alerts-file-note").textContent = rep.writes ? "" : "tempeh.yaml is not written here (" + clean(rep.why || "") + "): which events, the tag, the gathering and the threshold are set there, under notify.";
    $("alerts-test").disabled = !rep.on;
    alerting.take.clear();
  }

  // Typing in the form keeps a refresh from writing over it.
  $("alerts-form").addEventListener("input", () => { alerting.editing = true; });
  for (const id of ["server", "dests", "key"]) {
    $("alerts-" + id + "-clear").addEventListener("click", () => {
      alerting.take.add(id);
      $("alerts-" + id).value = "";
      $("alerts-" + id).placeholder = "taken out when you save";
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
    }, "Alerts saved.");
  });
  $("alerts-test").addEventListener("click", async () => {
    const b = $("alerts-test");
    b.disabled = true;
    try {
      renderAlerts(await write("POST", "api/notify/test"));
      say("Test sent: Apprise took it. Check the destinations.");
    } catch (err) {
      say("The test did not go through: " + clean(err.message), true);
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
    const link = d && d.page && /^[0-9a-f.:]+$/i.test(ip || "") ? [" ", outLink(d.page.replace("{ip}", encodeURIComponent(ip)), "at " + d.title)] : null;
    if (!l.found) return el("span", { class: "acts" }, mark("off", "knows nothing of the address"), link);
    const parts = [];
    for (const f of (d && d.fields) || Object.keys(l.values || {}).map((name) => ({ name }))) {
      let v = (l.values || {})[f.name];
      if (v == null || v === "" || (Array.isArray(v) && !v.length)) continue;
      if (Array.isArray(v)) v = v.slice(0, 8).join(", ") + (v.length > 8 ? " +" + (v.length - 8) + " more" : "");
      const text = clean(f.name + " " + (v === true ? "yes" : v === false ? "no" : String(v)));
      const filterable = f.key && (f.type === "bool" || f.type === "int" || f.type === "count" || f.type === "float" || (f.type === "string" && f.enum && f.enum.length));
      parts.push(parts.length ? ", " : null, filterable
        ? el("button", { type: "button", class: "link", title: "Show decisions with this answer", onclick: () => filterQuery(f.key + ":" + quoteQ(String(l.values[f.name]))) }, text)
        : text);
    }
    return el("span", { class: "acts" }, parts.length ? parts : "found, nothing more to say", link);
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
  function lookupState(l) {
    if (l.off_why) return mark("warn", "off: " + l.off_why);
    if (!l.enabled) return mark("off", "off");
    if (l.paused_until) return mark("warn", "on, " + l.title + "'s allowance used up until " + whenShort(l.paused_until));
    if (l.full) return mark("warn", "on, today's lookups used up");
    if (l.last_failure && (!l.last_lookup || Date.parse(l.last_failure.at) > Date.parse(l.last_lookup))) return mark("bad", "the last lookup failed");
    return mark("ok", "on");
  }

  function lookupFacts(l) {
    const item = (k, ...v) => el("div", {}, el("dt", {}, k), el("dd", {}, v));
    return [
      item("today", fmt(l.lookups_today || 0) + " of " + fmt(l.daily_limit), el("span", { class: "fact__sub" }, "lookups, all workers together with Redis")),
      l.allowance ? item("left at " + l.title, fmt(l.allowance.remaining) + " of " + fmt(l.allowance.limit), el("span", { class: "fact__sub" }, "until " + whenShort(l.allowance.reset))) : null,
      item("known", fmt(l.cached || 0), el("span", { class: "fact__sub" }, "addresses, for " + shortDuration(l.cache))),
      l.waiting ? item("waiting", fmt(l.waiting)) : null,
      l.skipped ? item("spared", fmt(l.skipped), el("span", { class: "fact__sub" }, "suspicious clients not looked up: the answer would change nothing")) : null,
      item("last", l.last_lookup ? relative(l.last_lookup) : "none yet", l.last_failure ? el("span", { class: "fact__sub" }, clean(l.last_failure.err)) : null),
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
    $("lookups-meta").textContent = list.length ? fmt(list.filter((l) => l.on).length) + " of " + fmt(list.length) + " on" : "";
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
      empty(box, "No service has a lookup.", "A definition in integrations.dir may add one.");
      return;
    }
    full(box, ...list.map((l) => {
      const enabled = el("input", { type: "checkbox", checked: l.enabled, disabled: !rep.writes });
      const limit = el("input", { class: "input input--short", type: "number", min: "0", max: "1000000", step: "1", inputmode: "numeric", value: String(l.daily_limit), disabled: !rep.writes, "aria-label": "lookups a day" });
      const score = el("input", { class: "input input--short", type: "number", min: "0", max: "1000", step: "1", inputmode: "numeric", value: String(l.min_score), disabled: !rep.writes, "aria-label": "or from a score of" });
      const cache = el("select", { class: "select", disabled: !rep.writes, "aria-label": "keep an answer" },
        [["6h0m0s", "6 hours"], ["24h0m0s", "1 day"], ["168h0m0s", "1 week"]].concat([["6h0m0s", "24h0m0s", "168h0m0s"].includes(l.cache) ? [] : [[l.cache, shortDuration(l.cache)]]])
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
        }, l.title + "'s lookups are saved.");
      };
      const ip = el("input", { class: "input input--short", type: "text", autocomplete: "off", spellcheck: "false", placeholder: "203.0.113.7", "aria-label": "an address to check" });
      const said = lookingUp.said.get(l.id);
      const out = el("span", { class: "meta", role: "status", "aria-live": "polite" }, said ? said() : null);
      const tell = (build) => {
        lookingUp.said.set(l.id, build);
        out.replaceChildren(...[build()].flat(Infinity).filter(Boolean));
      };
      const check = async (ev) => {
        ev.preventDefault();
        out.textContent = "asking…";
        try {
          const r = await write("POST", "api/lookups/" + encodeURIComponent(l.id) + "/check", JSON.stringify({ ip: ip.value.trim() }));
          const vals = Object.entries(r.values || {}).map(([k, v]) => k + " " + (Array.isArray(v) ? "[" + v.join(", ") + "]" : String(v)));
          tell(() => [r.found ? clean(vals.join(", ")) : "nothing known of " + clean(r.ip),
            l.page ? [" ", outLink(l.page.replace("{ip}", encodeURIComponent(r.ip)), "at " + l.title)] : null]);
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
        el("aside", { class: "int-side", "aria-label": "What " + l.title + " said" }, el("dl", { class: "facts facts--grid", id: "lk-facts-" + l.id }, lookupFacts(l))),
        el("div", { class: "int-main" },
        el("form", { class: "alerts-form", novalidate: true, onsubmit: save, oninput: edited },
          el("label", { class: "alerts-event" }, enabled, el("span", {}, "look suspicious clients up"),
            el("span", { class: "meta" }, l.needs_key && !l.key_set ? ["needs " + l.title + "'s key: set it under ", keysLink(), ". "] : null,
              "Their addresses go to " + l.title + (l.ipv4_only ? " (IPv4 ones only)." : "."))),
          el("div", { class: "field-row alerts-pair" },
            el("span", { class: "field" }, el("span", { class: "field__label" }, "lookups a day"), limit),
            el("span", { class: "field" }, el("span", { class: "field__label" }, "or from a score of"), score),
            el("span", { class: "field" }, el("span", { class: "field__label" }, "keep an answer"), cache)),
          rep.writes ? el("div", { class: "field-row" }, el("button", { type: "submit", class: "btn" }, "save"))
            : el("p", { class: "meta" }, "tempeh.yaml is not written here (" + clean(rep.why || "") + "): set lookups." + clean(l.id) + " there.")),
        el("p", { class: "meta" }, "Rules read ", el("code", {}, "client.lookups." + l.id + ".known"), ", ",
          ...l.fields.flatMap((f, i) => [i ? ", " : "", el("code", { title: f.type + (f.note ? ": " + f.note : "") }, f.name)])),
        el("form", { class: "field-row gn-check", novalidate: true, onsubmit: check },
          el("span", { class: "field__label" }, "check an address now"), ip, el("button", { type: "submit", class: "btn" }, "check"), out))));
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
    // A list line holds a word or two: the block's head says the rest.
    const brief = (t) => /needs .*key/i.test(t) ? "needs a key" : /used up/.test(t) ? "used up" : /^paused/.test(t) ? "paused" : t.split(/[:,]/)[0];
    const short = (n) => {
      if (n.nodeType !== 1 || !n.classList.contains("mark")) return n;
      const words = n.lastElementChild;
      if (words) words.textContent = brief(words.textContent);
      return n;
    };
    const said = (id) => [...$(id).childNodes].map((n) => short(n.cloneNode(true)));
    add("alerts", "Alerts", "alerts-block", said("alerts-state"));
    for (const l of lookingUp.now.values()) add("lookup:" + l.id, l.title, "lookups-block", [short(lookupState(l))]);
    // Reports go to AbuseIPDB: with its lookup they share its page.
    if (!reportsWithLookup()) add("reports", "Reports to AbuseIPDB", "reports-block", said("reports-state"));
    add("keys", "Service keys", "keys-block", [$("keys-meta").textContent]);
    add("feeds", "Address lists", "feeds-block", [$("feeds-meta").textContent.split(",")[0]]);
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
      ? el("li", { key: "label:lookups", class: "int-list__label" }, "lookups") : null;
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
    }, "service keys");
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
  // outcomes. Saving sends only what changed; while someone is in the form
  // (or changed it and did not save), a refresh renews only the figures.
  const reporting = { editing: false, rep: null };

  function reportState(r) {
    if (r.off_why) return mark("warn", "off: " + r.off_why);
    if (!r.enabled) return mark("off", "off");
    const st = r.status || {};
    if (st.paused_until) return mark("warn", "paused until " + whenShort(st.paused_until));
    if (st.full) return mark("warn", "today's reports used up");
    return r.dry_run ? mark("warn", "dry run: nothing sent") : mark("ok", "reporting");
  }

  function reportFacts(r) {
    const st = r.status || {}, item = (k, ...v) => el("div", {}, el("dt", {}, k), el("dd", {}, v));
    return [
      item(r.dry_run ? "would have reported today" : "reported today", fmt(st.today || 0) + " of " + fmt(r.daily_limit)),
      item("since this worker started", fmt(st.reported || 0) + " reported, " + fmt(st.skipped || 0) + " left out, " + fmt(st.failed || 0) + " failed"),
      item("per address", "once in " + shortDuration(r.cooldown)),
    ];
  }

  const RESULT_MARK = { reported: "ok", dry_run: "warn", skipped: "off", failed: "bad" };

  function renderReports(r) {
    reporting.rep = r;
    $("reports-state").replaceChildren(reportState(r));
    const box = $("reports");
    if (reporting.editing || box.contains(document.activeElement)) {
      const f = $("rp-facts");
      if (f) f.replaceChildren(...reportFacts(r));
      return;
    }
    const enabled = el("input", { type: "checkbox", checked: r.enabled, disabled: !r.writes });
    const dry = el("input", { type: "checkbox", checked: r.dry_run, disabled: !r.writes });
    const limit = el("input", { class: "input input--short", type: "number", min: "0", max: "50000", step: "1", inputmode: "numeric", value: String(r.daily_limit), disabled: !r.writes, "aria-label": "reports a day" });
    const changes = () => {
      const cur = reporting.rep || r, body = {};
      if (enabled.checked !== cur.enabled) body.enabled = enabled.checked;
      if (dry.checked !== cur.dry_run) body.dry_run = dry.checked;
      if (limit.value !== "" && +limit.value !== cur.daily_limit) body.daily_limit = +limit.value;
      return body;
    };
    const save = (ev) => {
      ev.preventDefault();
      const body = changes();
      doing(async () => {
        await write("PUT", "api/reports/abuseipdb", JSON.stringify(body));
        reporting.editing = false;
      }, body.dry_run === false ? "Reports to AbuseIPDB are sent from now on." : "Reporting saved.");
    };
    const rules = r.rules || [];
    const recent = (r.status || {}).recent || [];
    full(box,
      el("div", { class: "int-cols" },
      el("aside", { class: "int-side", "aria-label": "What reporting did" }, el("dl", { class: "facts facts--grid", id: "rp-facts" }, reportFacts(r))),
      el("div", { class: "int-main" },
      el("form", { class: "alerts-form", novalidate: true, onsubmit: save, oninput: () => { reporting.editing = Object.keys(changes()).length > 0; } },
        el("label", { class: "alerts-event" }, enabled, el("span", {}, "report enforced blocks for an attack"),
          el("span", { class: "meta" }, "Needs AbuseIPDB's key under service keys: the same one its lookups take.")),
        el("label", { class: "alerts-event" }, dry, el("span", {}, "dry run"),
          el("span", { class: "meta" }, "Decide as for a report, check the address, count it, and send nothing: watch what it would report first.")),
        el("div", { class: "field-row alerts-pair" },
          el("span", { class: "field" }, el("span", { class: "field__label" }, "reports a day"), limit)),
        r.writes ? el("div", { class: "field-row" }, el("button", { type: "submit", class: "btn" }, "save"))
          : el("p", { class: "meta" }, "tempeh.yaml is not written here (" + clean(r.why || "") + "): set reports.abuseipdb there.")),
      el("p", { class: "meta" }, "A report says: ", el("q", {}, clean(r.comment || ""))))),
      el("h3", {}, "Rules it reports"),
      rules.length ? el("div", { class: "table-wrap" }, el("table", { class: "compact" },
        el("thead", {}, el("tr", {}, el("th", { scope: "col" }, "rule"), el("th", { scope: "col" }, "as"), el("th", { scope: "col", class: "opt" }, "from"))),
        el("tbody", {}, rules.map((x) => el("tr", { key: x.id },
          el("td", {}, clean(x.id), x.title ? el("span", { class: "fact__sub" }, clean(x.title)) : null,
            x.mode !== "enforce" || x.action !== "block" ? el("span", { class: "fact__sub" }, mark("off", x.mode !== "enforce" ? "in " + x.mode + ": reported once enforced" : "does not block: not reported")) : null),
          el("td", {}, clean((x.categories || []).join(", "))),
          el("td", { class: "opt meta" }, clean(x.from)))))))
        : el("p", { class: "meta" }, "No rule says what to report its block as: give a rule report: [web_app_attack], or map rules under reports.abuseipdb.rules."),
      el("h3", {}, "Latest"),
      recent.length ? el("div", { class: "table-wrap" }, el("table", { class: "compact" },
        el("thead", {}, el("tr", {}, el("th", { scope: "col" }, "when"), el("th", { scope: "col" }, "address"), el("th", { scope: "col" }, "rule"),
          el("th", { scope: "col" }, "result"), el("th", { scope: "col", class: "opt" }, "detail"))),
        el("tbody", {}, recent.slice(0, 25).map((o) => el("tr", { key: o.at + o.ip },
          el("td", { class: "nowrap" }, relative(o.at)),
          el("td", {}, el("button", { type: "button", class: "link clip", title: "Show this client's decisions", onclick: () => filterBy("ip", o.ip) }, clean(o.ip))),
          el("td", {}, clean(o.rule), el("span", { class: "fact__sub" }, clean((o.categories || []).join(", ")))),
          el("td", { class: "nowrap" }, mark(RESULT_MARK[o.result] || "off", clean(o.result.replace("_", " ")) + (o.score ? ", score " + o.score : ""))),
          el("td", { class: "opt meta" }, clean(o.detail || "")))))))
        : el("p", { class: "meta" }, "Nothing yet."));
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
    pick.replaceChildren(...groups, el("option", { value: "" }, "your own"));
    pick.value = [...pick.options].some((o) => o.value === was && !o.disabled) ? was : ([...pick.options].find((o) => !o.disabled) || {}).value || "";
    // The form is filled in anew only when the choice changed, or on the
    // first load: a refresh keeps what someone is typing.
    if (!feeding.loaded || pick.value !== was) feedPreset();
    feeding.loaded = true;
    renderKeys(rep);
  }

  function keyState(k) {
    if (!k.set) return mark("off", "none");
    return k.from === "env" ? mark("ok", "set by " + k.env) : mark("ok", "set here");
  }

  function renderKeys(rep) {
    const keyed = (rep.services || []).filter((s) => s.key);
    $("keys-meta").textContent = keyed.length ? fmt(keyed.filter((s) => s.key.set).length) + " of " + fmt(keyed.length) + " set" : "";
    if (!keyed.length) {
      empty($("keys"), "No service takes a key.", "A definition in integrations.dir may add one.");
      return;
    }
    const row = (s) => {
      const input = el("input", { class: "input input--wide", type: "password", autocomplete: "off", spellcheck: "false", maxlength: "512",
        placeholder: s.key.set ? "set, kept secret: type to replace" : "the key", "aria-label": s.title + "'s key", disabled: s.key.from === "env" || !rep.secrets });
      const save = (value) => doing(() => write("PUT", "api/services/" + encodeURIComponent(s.id) + "/key", JSON.stringify({ key: value })),
        value ? s.title + "'s key is set; its lists are fetched again." : s.title + "'s key is taken out.");
      const form = el("form", { class: "field-row key-form", novalidate: true, onsubmit: (ev) => { ev.preventDefault(); if (input.value.trim()) save(input.value.trim()); } },
        input, el("button", { type: "submit", class: "btn", disabled: input.disabled }, "save"),
        s.key.from === "dashboard" ? sureButton("take out", () => save(""), "key:" + s.id) : null);
      return el("tr", { key: s.id },
        el("td", {}, s.site ? outLink(s.site, s.title) : clean(s.title), s.license ? el("span", { class: "fact__sub" }, clean(s.license)) : null),
        el("td", { class: "nowrap" }, keyState(s.key)),
        el("td", { class: "opt meta" }, (s.key.hosts || []).map(clean).join(", ")),
        el("td", {}, form, s.key.get ? el("span", { class: "fact__sub" }, outLink(s.key.get, "get a key")) : null));
    };
    full($("keys"), el("div", { class: "table-wrap" }, el("table", { class: "compact" },
      el("thead", {}, el("tr", {}, el("th", { scope: "col" }, "service"), el("th", { scope: "col" }, "key"),
        el("th", { scope: "col", class: "opt" }, "goes to"), el("th", { scope: "col" }, el("span", { class: "visually-hidden" }, "Set it")))),
      el("tbody", {}, keyed.map(row)))));
  }

  function renderFeeds(rep) {
    const lists = (rep.lists || []).filter((f) => !isGone("feed:" + f.name));
    feeding.names = lists.map((f) => f.name);
    const may = allowed.admin && rep.writes;
    $("feed-form").hidden = !may;
    $("feeds-note").hidden = !allowed.admin || rep.writes;
    $("feeds-note").textContent = rep.writes ? "" : "tempeh.yaml is not written here (" + clean(rep.why || "") + "): change feeds.lists there and reload.";
    $("feeds-meta").textContent = lists.length ? fmt(lists.length) + (lists.length === 1 ? " list" : " lists") + (rep.every ? ", fetched every " + shortDuration(rep.every) : "") : "";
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
      empty($("feeds"), "No address lists.", may ? "Add the Tor exits or Spamhaus DROP above, or a list of your own." : "feeds.lists in tempeh.yaml names them.");
      return;
    }
    const listState = (f) => f.error ? mark(f.entries ? "warn" : "bad", f.entries ? "stale" : "failed") : f.entries ? mark("ok", "loaded") : mark("off", "not fetched yet");
    full($("feeds"), grid("feeds", lists, [
      { key: "name", label: "name", sort: (f) => f.name },
      { key: "state", label: "state", sort: (f) => f.error ? (f.entries ? 1 : 2) : f.entries ? 0 : 3 },
      { key: "entries", label: "entries", cls: "num opt", sort: (f) => f.entries || 0 },
      { key: "updated", label: "updated", cls: "opt", first: -1, sort: (f) => f.updated ? Date.parse(f.updated) : null },
      { key: "from", label: "from", cls: "opt", sort: (f) => f.url || f.file || "" },
      may ? actionsCol() : null,
    ], (f) => [el("tr", { key: f.name, class: f.error ? "has-sub" : null },
        el("td", { class: "nowrap" }, el("code", {}, clean(f.name))),
        el("td", { class: "nowrap" }, listState(f)),
        el("td", { class: "num opt" }, f.entries ? fmt(f.entries) : ""),
        el("td", { class: "opt nowrap meta" }, f.updated ? el("time", { datetime: f.updated, title: stamp(f.updated) }, relative(f.updated)) : ""),
        el("td", { class: "opt meta" }, f.url ? (f.secret || f.url.includes("{key}") ? el("span", { class: "url-breaks" }, clean(f.url)) : outLink(f.url, f.url, true)) : clean(f.file || ""),
          f.key ? el("span", { class: "fact__sub" }, "with the " + clean((feeding.services.get(f.key) || { title: f.key }).title) + " key") : null,
          f.preset ? el("span", { class: "fact__sub" }, "from " + clean(f.preset)) : null,
          f.secret ? el("span", { class: "fact__sub" }, "its token kept secret") : null),
        may ? el("td", { class: "nowrap" }, sureButton("remove", () => doing(removal("feed:" + f.name, "api/feeds/" + encodeURIComponent(f.name)),
          "Removed the list " + clean(f.name) + "."), "feed:" + f.name)) : null),
      // Why it failed, across the row: an error is longer than any column.
      f.error ? el("tr", { key: f.name + ":why", class: "sub-row" }, el("td", { colspan: may ? 6 : 5, class: "meta" }, clean(f.error))) : null], { cls: "compact", label: "List pages" }));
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
    $("feed-url").placeholder = l && l.own ? "your list's link from " + s.title : "https://lists.example.com/drop.txt";
    const about = [];
    if (l && l.note) about.push(l.note);
    if (s && s.license) about.push(s.license);
    if (l && l.keyed && s.key && !s.key.set) about.push(l.own ? "a link that does not sign itself in needs " + s.title + "'s key, under service keys" : "needs " + s.title + "'s key: set it under service keys first");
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
        say("Give your list's link from " + clean(p.service.title) + ".", true);
        return;
      }
      gone.delete("feed:" + p.list.name);
      const body = p.list.own ? { preset: ref, url } : { preset: ref };
      doing(() => write("POST", "api/feeds", JSON.stringify(body)), "Added the list " + clean(p.list.name) + "; it is fetched now.").then((ok) => {
        if (ok) feedPreset();
      });
      return;
    }
    if (!name || !url) {
      say(name ? "Give the address the list comes from: https:// only." : "Name the list: lowercase letters, digits, - and _.", true);
      return;
    }
    gone.delete("feed:" + name);
    doing(() => write("POST", "api/feeds", JSON.stringify({ name, url })), "Added the list " + clean(name) + "; it is fetched now.").then((ok) => {
      if (ok) feedPreset();
    });
  });

  // Where this worker keeps each kind of state: files, Redis, memory.
  const WHERE = { file: "files", redis: "Redis", memory: "memory only", "memory+redis": "memory, shared through Redis",
    "file+redis": "files and Redis", "none+redis": "Redis", none: "nowhere" };
  function renderStorage(list) {
    $("storage-head").hidden = !list.length; // the fold around it
    if (!list.length) {
      $("storage").replaceChildren();
      return;
    }
    full($("storage"), grid("storage", list, [
      { key: "what", label: "what", sort: (x) => x.what },
      { key: "where", label: "where", sort: (x) => WHERE[x.where] || x.where },
      { key: "path", label: "path or key", cls: "opt", sort: (x) => x.detail || "" },
    ], (x) => el("tr", { key: x.what },
        el("td", {}, clean(x.what)),
        el("td", { class: "nowrap wrap-narrow" + (x.where === "memory" ? " flag-note" : "") }, WHERE[x.where] || clean(x.where),
          x.note ? el("span", { class: "meta" }, " (" + clean(x.note) + ")") : null),
        // whole, wrapping between the paths: they are what an admin looks for here
        el("td", { class: "opt meta paths" }, clean(x.detail || ""))), { cls: "compact", label: "Storage pages" }));
  }

  const plural = (n, one, many) => fmt(n) + " " + (n === 1 ? one : many);

  // The request body as tempeh inspected it, in one line.
  function bodySummary(b) {
    const parts = [b.type, b.length === -1 ? "no Content-Length" : plural(b.length || 0, "byte", "bytes")];
    if (b.field_count) {
      const names = (b.fields || []).slice(0, 8);
      parts.push(plural(b.field_count, "field", "fields") + (names.length ? " (" + names.join(", ") + (b.field_count > names.length ? ", ..." : "") + ")" : ""));
    }
    if (b.files) parts.push(plural(b.files, "file", "files"));
    if (b.depth) parts.push("nesting " + b.depth);
    if (b.part_headers) parts.push(plural(b.part_headers, "header line", "header lines") + " in a part");
    if (!b.complete) parts.push("not inspected to the end");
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
    $("test-hint").textContent = tester.against === "request" ? "the rule is optional: without one, see what the loaded rules do" : "";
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
        empty($("test-result"), "Paste a request to test.", "Request line, headers, a blank line, then the body, for example from an advisory's proof of concept.");
        return;
      }
    } else {
      payload.since = $("test-since").value;
      if (!payload.rule.trim()) {
        empty($("test-result"), "Paste a rule to test.", "A Sigma rule or a CEL policy rule, the way you would upload or add it.");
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
      m.phase === "response" ? "after the response" : null].filter(Boolean).join(" · ")));
  }

  function trafficResult(res) {
    const inMemory = res.source === "memory";
    const workers = (res.samples || []).some((m) => m.node);
    const when = (t) => inMemory ? clock(t) : new Date(t).toLocaleString([], { month: "2-digit", day: "2-digit", hour: "2-digit", minute: "2-digit", hour12: false });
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
      const shown = open.has(m.id);
      const why = m.reads && m.reads.length;
      return [el("tr", { key: m.id, class: "pick" + (why || shown ? " has-sub" : "") + (shown ? " is-open" : ""), onclick: (ev) => { if (!ev.target.closest("button, a")) toggle(m); } },
        el("td", { class: "nowrap num", title: stamp(m.time) },
          el("button", { type: "button", class: "link tester__open", "data-match": m.id, "aria-expanded": String(shown),
            "aria-label": (shown ? "Close " : "Open ") + "the request of " + clock(m.time), onclick: () => toggle(m) }, when(m.time))),
        workers ? el("td", { class: "opt" }, clean(m.node || "")) : null,
        el("td", { class: "opt" }, el("span", { class: "clip clip--client", title: clean(m.client_ip) }, clean(m.client_ip))),
        el("td", { class: "req" }, el("span", { class: "clip", title: clean(m.method + " " + m.host + m.uri) }, clean(m.method + " " + m.uri))),
        el("td", { class: "opt nowrap num", title: m.status ? statusName(m.status) : null }, m.status ? String(m.status) : ""), // the code: the name would push "was" out of a half-width box
        el("td", { class: "nowrap act-" + m.recorded_action }, m.recorded_action)),
      // Why it matched, across the row: the values are longer than a column.
      why ? el("tr", { key: m.id + ":why", class: "sub-row tester__why" + (shown ? " has-sub is-open" : ""), onclick: (ev) => { if (!ev.target.closest("button, a")) toggle(m); } },
        el("td", { colspan: cols }, readsLine(m.reads))) : null,
      shown ? el("tr", { key: m.id + ":request", class: "sub-row tester__request-row" }, el("td", { colspan: cols },
        requestView(m.request, m.reads, false),
        inMemory ? el("p", { class: "meta" }, el("button", { type: "button", class: "link", onclick: () => { setPage("decisions", false); selectEvent(m.id); $("h-decisions").scrollIntoView({ block: "start" }); } },
          "Its trace beside the decisions")) : null)) : null];
    };
    return el("div", { class: "well" },
      el("p", { class: "verdict" }, fmt(res.matched) + " of " + fmt(res.checked) + " requests match"),
      ruleLine(res.rule),
      warningsOf(res.warnings),
      el("p", { class: "meta" }, inMemory ? "From the requests in memory."
        : "From the event logs of every worker, " + $("test-since").selectedOptions[0].textContent.replace(/^[^:]*:\s*/, "") + "."),
      res.partial ? el("p", { class: "flag-note" }, "Only part of the logs could be read; the counts are a lower bound.") : null,
      samples.length ? [
        el("h3", { class: "trace-head" }, samples.length < res.matched ? "The newest " + samples.length : "Matching requests"),
        el("div", { class: "tester__matches" }, grid("matches", samples, [
          { key: "time", label: "time", first: -1, sort: (m) => Date.parse(m.time) },
          workers ? { key: "worker", label: "worker", cls: "opt", sort: (m) => m.node || "" } : null,
          { key: "client", label: "client", cls: "opt", sort: (m) => m.client_ip },
          { key: "request", label: "request", sort: (m) => m.method + " " + m.uri },
          { key: "status", label: "status", cls: "opt", sort: (m) => m.status || null },
          { key: "was", label: "was", sort: (m) => m.recorded_action },
        ], row, { label: "Match pages" })),
        el("p", { class: "meta" }, "Marked in each: what the rule read of it. Open one for the whole request" + (inMemory ? ", and from there its trace." : ".")),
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
    return ws.map((w) => el("p", { class: "flag-note" }, "The condition " + clean(w) + "."));
  }

  // A recorded request, opened in place: the line, what the rule read
  // (marked), then the headers, a header the rule read marked too, and
  // what tempeh knew of the client.
  function requestView(r, reads, listReads = true) {
    if (!r) return el("p", { class: "meta" }, "The request was not kept.");
    const c = r.client || {};
    const readHeaders = new Set((reads || []).map((x) => (x.name.match(/^req\.headers\["(.+)"\]$/) || [])[1]).filter(Boolean));
    const facts = [["request", clean(r.method + " " + (r.scheme || "http") + "://" + (r.host || "") + uri(r) + "  " + (r.proto || ""))]];
    if (listReads && reads && reads.length) facts.push(["the rule read", readsLine(reads)]); // a match lists them in its row above already
    const hs = Object.keys(r.headers || {}).sort();
    if (hs.length) {
      facts.push(["headers", el("span", { class: "headers" }, hs.map((k) => el("span", { class: "header" + (readHeaders.has(k) ? " is-read" : "") },
        el("span", { class: "read__name" }, clean(k) + ":"), " ", readHeaders.has(k) ? el("mark", { class: "read__value" }, clean(r.headers[k])) : clean(r.headers[k]))))]);
    }
    if (r.body && r.body.type) facts.push(["body", clean(bodySummary(r.body))]);
    const where = [c.country ? country(c.country, true) : null, c.asn ? "AS" + c.asn + (c.as_org ? " " + c.as_org : "") : null].filter(Boolean);
    if (where.length) facts.push(["from", clean(where.join(", "))]);
    facts.push(["client", clean(r.client_ip + ", " + (c.category || "unknown") + (c.bot ? ", bot " + c.bot + (c.bot_verified ? " (verified)" : "") : ""))]);
    if (r.tls && r.tls.present) facts.push(["tls", clean("ja4 " + (r.tls.ja4 || "none") + (r.tls.sni ? ", sni " + r.tls.sni : ""))]);
    if (r.mcp && r.mcp.endpoint) facts.push(["mcp", clean(r.mcp.endpoint + ", " + r.mcp.kind + (r.mcp.methods && r.mcp.methods.length ? ", " + r.mcp.methods.join(" ") : ""))]);
    if (r.login && r.login.attempt) facts.push(["login", clean(r.login.endpoint + (r.login.failed ? ", failed" : ""))]);
    return el("dl", { class: "trace tester__request" }, facts.map(([k, v]) => [el("dt", {}, k), el("dd", {}, v)]));
  }

  function probeResult(p, withRule, warnings) {
    const r = p.request, d = p.decision;
    let verdict = null;
    if (withRule) {
      verdict = p.needs_status
        ? el("p", { class: "verdict" }, "The rule depends on the response status; enter one.")
        : el("p", { class: "verdict" }, "The rule ", el("span", { class: p.matched ? "act-block" : "act-allow" }, p.matched ? "matches" : "does not match"), ".");
    }
    const facts = [
      ["request", clean(r.method + " " + (r.scheme || "http") + "://" + (r.host || "") + uri(r) + "  " + r.proto)],
      ["client", clean((r.client || {}).category + ((r.client || {}).ua_family ? ", " + r.client.ua_family : ""))],
    ];
    if (withRule && p.reads && p.reads.length) facts.splice(1, 0, ["the rule read", readsLine(p.reads)]);
    if (r.body && r.body.type) facts.push(["body", clean(bodySummary(r.body))]);
    const would = ["With the loaded rules, tempeh would ", el("span", { class: "act-" + d.action }, d.action), " it, score " + d.score + "."];
    return el("div", { class: "well" },
      verdict,
      warningsOf(warnings),
      el("p", { class: withRule ? "" : "verdict" }, would),
      d.reason ? el("p", { class: "meta" }, "Reason: " + clean(d.reason)) : null,
      el("dl", { class: "trace" }, facts.map(([k, v]) => [el("dt", {}, k), el("dd", {}, v)])),
      matchTable("Loaded rules and limits that match", d.matches),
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
    empty($("test-result"), "Test a rule before you load it.",
      "Against the requests in memory, the event logs of up to a week, or one request you paste, such as an advisory's proof of concept. Ctrl+Enter runs it.");
    $("test-form").addEventListener("keydown", (ev) => {
      if (ev.key === "Enter" && (ev.ctrlKey || ev.metaKey)) runTest(ev);
    });
  }

  // ---- pages -----------------------------------------------------------------

  // The editor changes nothing: it renders drafts in the preview frame
  // (tempeh checks them like the configuration) and writes the YAML for
  // tempeh.yaml.
  const PAGE_COLORS = [["background", "background"], ["text", "text"], ["muted", "secondary text"],
    ["line", "progress track"], ["accent", "accent and links"], ["error", "error"]];
  // Each text with the pages it is on, as the preview's tabs name them (an
  // error page by its status), so the editor shows the texts of the page in
  // the preview.
  const ERRORS = ["error:404", "error:403", "error:400", "error:500", "error:503"];
  const PAGE_TEXTS = [
    ["title", "challenge: heading", 1, 200, ["challenge"]],
    ["message", "challenge: message (a blank line starts a paragraph)", 3, 2000, ["challenge"]],
    ["blocked_title", "blocked: heading", 1, 200, ["blocked"]],
    ["blocked_message", "blocked: message", 3, 2000, ["blocked"]],
    ["reference", "label of the request id", 1, 50, ["challenge", "blocked", ...ERRORS]],
    ["noscript", "challenge: JavaScript is off", 2, 500, ["challenge"]],
    ["no_cookies", "challenge: the cookie did not stick", 2, 500, ["challenge"]],
    ["failed", "challenge: the browser could not be verified", 2, 500, ["challenge"]],
    ["unreachable", "challenge: the answer could not be sent", 2, 500, ["challenge"]],
    ["not_found_title", "error 404, 410: heading", 1, 200, ["error:404"]],
    ["not_found_message", "error 404, 410: message", 3, 2000, ["error:404"]],
    ["denied_title", "error 403: heading", 1, 200, ["error:403"]],
    ["denied_message", "error 403: message", 3, 2000, ["error:403"]],
    ["unavailable_title", "error 502, 503, 504: heading", 1, 200, ["error:503"]],
    ["unavailable_message", "error 502, 503, 504: message", 3, 2000, ["error:503"]],
    ["server_error_title", "other 5xx errors: heading", 1, 200, ["error:500"]],
    ["server_error_message", "other 5xx errors: message", 3, 2000, ["error:500"]],
    ["error_title", "other 4xx errors: heading", 1, 200, ["error:400"]],
    ["error_message", "other 4xx errors: message", 3, 2000, ["error:400"]],
    ["home", "4xx errors: link to the start page", 1, 100, ["error:404", "error:403", "error:400"]],
    ["share_title", "shared link: heading", 1, 200, ["share"]],
    ["share_message", "shared link: message", 3, 2000, ["share"]],
    ["share_button", "shared link: the button that opens the report", 1, 50, ["share"]],
    ["share_gone_title", "shared link no longer valid: heading", 1, 200, ["gone"]],
    ["share_gone_message", "shared link no longer valid: message", 3, 2000, ["gone"]],
  ];
  const MAX_LINKS = 8;
  const pages = { host: "", rep: null, draft: null, page: "challenge", status: "404", scheme: "light", lang: "", timer: 0 };

  // #abc and #AABBCC are #aabbcc, the only form a color input takes.
  const hex6 = (c) => /^#[0-9a-f]{3}$/i.test(c) ? ("#" + c.slice(1).split("").map((x) => x + x).join("")).toLowerCase() : String(c || "").toLowerCase();

  function draftOf(theme) {
    return {
      site_name: theme.site_name || "", lang: theme.lang, font: theme.font, translate: theme.translate !== false,
      light: Object.fromEntries(PAGE_COLORS.map(([k]) => [k, hex6(theme.light[k])])),
      dark: Object.fromEntries(PAGE_COLORS.map(([k]) => [k, hex6(theme.dark[k])])),
      texts: { ...theme.texts },
      links: (theme.links || []).map((l) => ({ text: l.text, url: l.url })),
    };
  }

  // Links left empty are not links yet.
  const sent = () => ({ ...pages.draft, links: pages.draft.links.filter((l) => l.text.trim() || l.url.trim()) });

  // The YAML for what the draft changes against what it starts from: the
  // defaults for all hosts, the settings for all hosts for one host.
  function pagesYAML() {
    const d = sent(), base = draftOf(pages.rep.base), q = JSON.stringify, out = [];
    for (const k of ["site_name", "lang", "font", "translate"]) if (d[k] !== base[k]) out.push(k + ": " + q(d[k]));
    for (const scheme of ["light", "dark"]) {
      const changed = PAGE_COLORS.filter(([k]) => d[scheme][k] !== base[scheme][k]);
      if (changed.length) out.push(scheme + ":", ...changed.map(([k]) => "  " + k + ": " + q(d[scheme][k])));
    }
    const texts = PAGE_TEXTS.filter(([k]) => d.texts[k] !== base.texts[k]);
    if (texts.length) out.push("texts:", ...texts.map(([k]) => "  " + k + ": " + q(d.texts[k])));
    if (q(d.links) !== q(base.links)) {
      if (!d.links.length) out.push("links: []");
      else out.push("links:", ...d.links.flatMap((l) => ["  - text: " + q(l.text), "    url: " + q(l.url)]));
    }
    if (!pages.host) return out.length ? "pages:\n" + out.map((l) => "  " + l).join("\n") : "# Nothing differs from the defaults.";
    return "pages:\n  hosts:\n    " + q(pages.host) + ":" + (out.length ? "\n" + out.map((l) => "      " + l).join("\n") : " {}");
  }

  function pagesHint() {
    const r = pages.rep;
    if (!pages.host) return r.hosts.length ? "Hosts with an entry of their own keep it." : "";
    if (r.override === pages.host) return "Replaces the entry for " + clean(pages.host) + " in pages.hosts.";
    if (r.override) return clean(r.override) + " applies to this host now; an entry of its own takes its place here.";
    return "Starts from the settings for all hosts.";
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
      ? el("textarea", { id, class: "textarea", rows, maxlength: max, spellcheck: "true" })
      : el("input", { id, class: "input", type: "text", maxlength: max, autocomplete: "off" }), get, set);
    const font = bind(el("select", { id: "pf-font", class: "select" }, ["sans", "serif", "mono"].map((f) => el("option", { value: f }, f))),
      () => d.font, (v) => { d.font = v; });
    const translate = bind(el("select", { id: "pf-translate", class: "select" },
      el("option", { value: "true" }, "to the visitor's language"), el("option", { value: "false" }, "no, always the language above")),
      () => String(d.translate), (v) => { d.translate = v === "true"; });
    const colors = el("table", { class: "pages__colors" },
      el("thead", {}, el("tr", {}, el("th", { scope: "col" }, "color"), el("th", { scope: "col" }, "light"), el("th", { scope: "col" }, "dark"))),
      el("tbody", {}, PAGE_COLORS.map(([k, label]) => el("tr", {}, el("th", { scope: "row" }, label),
        ["light", "dark"].map((s) => el("td", {}, bind(el("input", { type: "color", class: "pages__color", "aria-label": label + ", " + s }),
          () => d[s][k], (v) => { d[s][k] = v; })))))));
    const links = el("div", { class: "pages__links" });
    const renderLinks = () => {
      links.replaceChildren(...d.links.map((l, i) => el("div", { class: "field-row" },
        bind(el("input", { class: "input", type: "text", maxlength: 100, placeholder: "Contact", "aria-label": "link " + (i + 1) + " text" }),
          () => l.text, (v) => { l.text = v; }),
        bind(el("input", { class: "input", type: "url", maxlength: 2000, placeholder: "mailto:help@example.com", "aria-label": "link " + (i + 1) + " address" }),
          () => l.url, (v) => { l.url = v; }),
        el("button", { type: "button", class: "link", onclick: () => { d.links.splice(i, 1); renderLinks(); previewPages(); } }, "remove"))),
      d.links.length < MAX_LINKS ? el("button", { type: "button", class: "btn", onclick: () => { d.links.push({ text: "", url: "" }); renderLinks(); } }, "add a link") : null);
    };
    renderLinks();
    // The texts of the page in the preview first, then what all pages share.
    const texts = PAGE_TEXTS.map(([k, label, rows, max, on]) => {
      const f = pageField(label, text("pf-" + k, () => d.texts[k], (v) => { d.texts[k] = v; }, max, rows));
      f.dataset.on = on.join(" ");
      return f;
    });
    $("pages-fields").replaceChildren(
      el("fieldset", { class: "pages__group" },
        el("legend", { class: "pages__legend", id: "pages-texts-head" }, "texts"),
        ...texts,
        el("p", { class: "meta", id: "pages-no-texts", hidden: "" }, "The report has no texts to change: it shows the shared decision, in English.")),
      el("fieldset", { class: "pages__group" },
        el("legend", { class: "pages__legend" }, "on every page"),
        el("div", { class: "field-row" },
          pageField("site name", text("pf-site", () => d.site_name, (v) => { d.site_name = v; }, 100, 1)),
          pageField("language", text("pf-lang", () => d.lang, (v) => { d.lang = v; }, 35, 1)),
          pageField("font", font)),
        pageField("translate", translate),
        el("p", { class: "meta" }, "Texts left as they are come in tempeh's translations; texts you change stay as written. Your own translations: pages.translations in tempeh.yaml."),
        el("p", { class: "meta" }, r.logo === "none" ? "No logo (pages.logo: none). Logos are files: set pages.logo in tempeh.yaml (PNG, JPEG, GIF, WebP or SVG, up to 64 KB)."
          : r.logo ? ["Logo: ", el("code", {}, clean(r.logo)), ". Logos are files: set pages.logo in tempeh.yaml; none shows no logo."]
          : "tempeh's logo. Your own is a file: set pages.logo in tempeh.yaml (PNG, JPEG, GIF, WebP or SVG, up to 64 KB); none shows no logo."),
        colors,
        el("div", { class: "field" }, el("span", { class: "field__label" }, "links at the foot (http, https or mailto)"), links)));
    showPageTexts();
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
    if (head && tab) head.textContent = "texts: " + (pages.page === "error" ? $("pages-status").selectedOptions[0].textContent : tab.textContent);
  }

  function renderPageHosts() {
    if (!pages.rep) return;
    const hosts = [...new Set([...pages.rep.hosts, ...(state.knownHosts || []), ...(pages.host ? [pages.host] : [])])];
    morph($("pages-host"), [el("option", { key: ":all", value: "" }, "all hosts"),
      ...hosts.map((h) => el("option", { key: h, value: h }, clean(h) + (pages.rep.hosts.includes(h) ? " (own entry)" : "")))]);
    $("pages-host").value = pages.host;
  }

  async function loadPages(host) {
    try {
      const rep = await api("api/pages" + (host ? "?host=" + encodeURIComponent(host) : ""));
      pages.host = host;
      pages.rep = rep;
      pages.draft = draftOf(rep.theme);
      if (!rep.languages.includes(pages.lang)) pages.lang = "";
      $("pages-lang").replaceChildren(el("option", { value: "" }, "in the language above"),
        ...rep.languages.map((l) => el("option", { value: l, selected: l === pages.lang }, "a visitor asking for " + clean(l))));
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
        copy.textContent = "copied";
      } catch {
        copy.textContent = "copy failed";
      }
      setTimeout(() => { copy.textContent = "copy"; }, 1400);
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
        $("pages-hint").textContent = "Written into tempeh.yaml, the version before kept.";
      } catch (err) {
        $("pages-hint").textContent = "Not saved: " + clean(err.message);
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
    for (const scheme of ["light", "dark"]) {
      const changed = PAGE_COLORS.filter(([k]) => d[scheme][k] !== base[scheme][k]);
      if (changed.length) out[scheme] = Object.fromEntries(changed.map(([k]) => [k, d[scheme][k]]));
    }
    const texts = PAGE_TEXTS.filter(([k]) => d.texts[k] !== base.texts[k]);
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

  const AUDIT_EMPTY_WINDOW = { "1h": "the last hour", "24h": "the last 24 hours", "7d": "the last 7 days", "30d": "the last 30 days", "90d": "the last 90 days" };

  function renderAudit(page) {
    const a = auditing, entries = page.entries || [];
    renderAuditTabs();
    auditPicker($("audit-actor"), page.actors || [], a.actor, "everyone");
    auditPicker($("audit-action"), page.actions || [], a.action, "every action");
    $("audit-meta").textContent = page.source === "cluster" ? "from every worker" : "from the workers on this host";
    const filteredAudit = a.kind || a.actor || a.action || a.q;
    // The note speaks only when it has more to say than the tabs: what a
    // filter found, or why the shared stream was not read.
    $("audit-note").classList.toggle("is-error", !!page.error);
    $("audit-note").textContent = page.error
      ? "The shared stream did not answer (" + clean(page.error) + "): these are this host's records only."
      : filteredAudit && entries.length ? fmt(page.total) + (page.total === 1 ? " record matches." : " records match.") : "";
    if (!entries.length) {
      if (filteredAudit) {
        empty($("audit"), "No record matches.", "Other filters, or a longer window, may find it.",
          el("div", { class: "state__acts" }, el("button", { type: "button", class: "btn", onclick: () => {
            auditFilter((x) => { x.kind = ""; x.actor = ""; x.action = ""; x.q = ""; });
            $("audit-q").value = "";
          } }, "clear the filters")));
      } else {
        empty($("audit"), "Nothing in " + AUDIT_EMPTY_WINDOW[a.window] + ".", "Changes, sign-ins and refused requests show up here as they happen.");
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
          when.toLocaleDateString("en", { month: "short", day: "numeric" }) + " " + clock(when))),
        el("td", { class: "audit__who" }, el("span", { class: "badge badge--" + e.actor_type }, e.actor_type),
          e.actor !== e.actor_type ? [" ", el("span", { class: "audit__actor" }, clean(e.actor))] : null),
        el("td", { class: "nowrap audit__status" }, el("span", { class: "pill pill--" + e.outcome, title: e.outcome }, clean(status))),
        el("td", { class: "audit__what" }, el("code", {}, clean(what)), detail ? el("span", { class: "audit__detail meta" }, clean(detail)) : null),
        workers ? el("td", { class: "nowrap opt" }, clean(e.node || "")) : null,
        el("td", { class: "nowrap audit__toggle" }, el("button", {
          type: "button", class: "link", "aria-expanded": String(open), "aria-controls": more,
          onclick: (ev) => {
            if (a.open.has(e.id)) a.open.delete(e.id); else a.open.add(e.id);
            const on = a.open.has(e.id);
            ev.currentTarget.setAttribute("aria-expanded", String(on));
            ev.currentTarget.textContent = on ? "hide" : "details";
            $(more).hidden = !on;
          },
        }, open ? "hide" : "details")));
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
        el("caption", { class: "visually-hidden" }, "Audit records, newest first"),
        el("thead", {}, el("tr", {},
          el("th", { scope: "col" }, "time"), el("th", { scope: "col" }, "who"), el("th", { scope: "col" }, "status"),
          el("th", { scope: "col" }, "what"), workers ? el("th", { scope: "col", class: "opt" }, "worker") : null,
          el("th", { scope: "col" }, el("span", { class: "visually-hidden" }, "details")))),
        el("tbody", {}, rows))),
      // Fewer than the smallest page needs no pager; another page size starts at the newest again.
      newer || older || page.total > SIZES[0] ? pager("Audit pages", from, to, page.total, newer, older,
        sizePick("audit", AUDIT_PAGE, () => { a.offset = 0; a.until = ""; loadAudit(); })) : null);
  }

  async function refresh() {
    clearTimeout(state.timer);
    const gen = ++state.gen;
    state.ledgerGen++; state.focusGen++; // a quick refresh in flight is for what was shown before
    const statsSeq = ++state.statsSeq;
    state.stale = "";
    const statsPath = "api/stats?window=" + state.window + "&top=10";
    const [status, stats, rules, bans, overall, swarms, costs, bypassing, added, uploaded, blocked, logins, served, upstreams, botRules, botStats, refusedStats, shared, tokenList, apiList, feedList, alertRep, mcpRep, serviceRep, lookupRep, reportRep] = await Promise.allSettled([
      api("api/status"),
      api(statsPath + (state.host ? "&host=" + encodeURIComponent(state.host) : "")),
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
      state.page === "settings" && state.sec === "access" ? api("api/mcp/grants") : null,
      allowed.admin && state.page === "settings" && state.sec === "integrations" ? api("api/services") : null,
      allowed.admin && state.page === "settings" && state.sec === "integrations" ? api("api/lookups") : null,
      allowed.admin && state.page === "settings" && state.sec === "integrations" ? api("api/reports") : null,
    ]);
    if (gen !== state.gen) return; // another host or window took over
    const all = state.host ? overall : stats;
    if (all.status === "fulfilled" && all.value) renderHosts(all.value);
    if (rules.status === "fulfilled") {
      state.rules = new Map((rules.value || []).map((r) => [r.id, r.title || r.id]));
      ruling.all = (rules.value || []).filter((r) => !isGone("rule:" + r.id));
      ruling.added = new Map((added.status === "fulfilled" && added.value || []).map((p) => [p.id, p]));
      ruling.uploaded = new Set((uploaded.status === "fulfilled" && uploaded.value || []).map((s) => s.id));
      renderRules();
      if (added.status === "fulfilled" && uploaded.status === "fulfilled") syncEditing(); // a list that failed to come says nothing of what was deleted
    }
    if (bypassing.status === "fulfilled") renderBypass(bypassing.value || []);
    if (logins.status === "fulfilled") renderLogins(logins.value || [], stats.status === "fulfilled" ? stats.value : null);
    if (refusedStats.status === "fulfilled" && refusedStats.value) refusing.rows = (refusedStats.value.top || {}).misdirected_hosts || [];
    if (served.status === "fulfilled" && served.value) renderHostList(trimGone(served.value, "added", (e) => "host:" + e.name));
    if (upstreams.status === "fulfilled" && upstreams.value) renderUpstreams(trimGone(upstreams.value, "added", (e) => "route:" + e.host));
    $("shares-block").hidden = !(allowed.enabled && allowed.share);
    if (shared.status === "fulfilled" && shared.value) renderShares(shared.value.filter((s) => !isGone("share:" + s.id)));
    $("tokens-block").hidden = !allowed.admin;
    renderSections();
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
    else if (state.page === "settings" && state.sec === "access") $("mcp-block").hidden = true;
    if (apiList.status === "fulfilled" && apiList.value) {
      $("apis-tab").hidden = !apiList.value.length && state.page !== "apis";
      if (state.page === "apis") await renderAPIs(apiList.value, gen);
    }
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
    if (stats.status === "fulfilled") {
      if (statsSeq > state.statsShown) { // not over newer figures a quick refresh drew
        state.statsShown = statsSeq;
        renderCharts(stats.value);
        renderTotals(true);
        renderTops(stats.value);
        renderMap(stats.value);
      }
      renderSaved(stats.value, all.status === "fulfilled" && all.value ? all.value.lifetime : null);
    } else {
      for (const id of ["totals", "charts", "tops", "saved-figures", "saved-chart", "worldmap"]) stale($(id), "api/stats", stats.reason);
    }
    if (swarms.status === "fulfilled") {
      renderSwarms(swarms.value);
    } else if (/disabled/.test(swarms.reason.message)) {
      $("swarms-meta").textContent = "";
      empty($("swarms"), "Swarms are off.", "swarms.enabled in tempeh.yaml groups clients that look alike.");
    } else {
      stale($("swarms"), "api/swarms", swarms.reason);
    }
    if (costs.status === "fulfilled") {
      renderRoutes(costs.value);
    } else if (/off/.test(costs.reason.message)) {
      $("routes-meta").textContent = "";
      empty($("routes"), "Cost learning is off.", "costs.learn in tempeh.yaml measures what each route costs the upstream.");
    } else {
      stale($("routes"), "api/costs", costs.reason);
    }
    if (bans.status === "fulfilled") {
      state.bans = bans.value || [];
      renderBans();
    } else {
      stale($("bans"), "api/bans", bans.reason);
    }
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
    $("updated").textContent = state.stale ? (state.fresh ? "not updated since " + clock(state.fresh) : "could not update")
      : (streaming ? "live, updated " : "updated ") + clock(state.fresh);
    $("updated").title = state.stale ? clean(state.stale) : streaming ? "Decisions, their figures and changes show as they come; the rest of the page every 15 seconds" : "";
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
      group ? el("span", { class: "where__group" }, group.dataset.group) : null,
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

  // Pages are parts of this one: everything keeps loading, the tabs pick
  // what shows.
  function setPage(page, top = true) {
    if (!PAGES.includes(page)) return;
    state.page = page;
    syncURL();
    renderTabs();
    requestAnimationFrame(fitColumns); // the table was laid out hidden
    if (top) window.scrollTo({ top: 0 });
    if (page === "bots" || page === "settings" || page === "apis") refresh(); // their lists are only fetched while shown
    if (page === "audit") {
      pending($("audit"), 8);
      loadAudit();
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
    if (top) window.scrollTo({ top: 0 });
    if (sec === "hosts" || sec === "access" || sec === "integrations") refresh();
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
    menuButton.title = open ? "Close the menu" : "Open the menu";
  }
  menuButton.addEventListener("click", () => openMenu(!side.hasAttribute("data-open")));
  document.addEventListener("keydown", (ev) => {
    if (ev.key === "Escape" && side.hasAttribute("data-open")) { openMenu(false); menuButton.focus(); }
  });
  side.addEventListener("focusout", (ev) => {
    // Tab out of it; a click on its own text (focus going nowhere) keeps it open
    if (side.hasAttribute("data-open") && ev.relatedTarget instanceof Node && !side.contains(ev.relatedTarget)) openMenu(false);
  });
  document.addEventListener("pointerdown", (ev) => {
    if (side.hasAttribute("data-open") && !side.contains(ev.target)) openMenu(false);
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
    for (const a of side.querySelectorAll(".side__item")) {
      const name = a.querySelector(".side__text").textContent.trim();
      if (!("desc" in a.dataset)) a.dataset.desc = a.title === name ? "" : a.title; // docs' title is its name
      const desc = a.dataset.desc;
      const title = folded ? name + (desc ? ": " + desc : "") : desc;
      if (title) a.title = title; else a.removeAttribute("title");
    }
  }
  // The flags at the sidebar's foot: the one shown pressed, another draws the page again in its language.
  for (const b of side.querySelectorAll(".side__flag")) {
    b.setAttribute("aria-pressed", String(b.dataset.lang === I18N.lang));
    b.addEventListener("click", () => { if (b.dataset.lang !== I18N.lang) I18N.setLang(b.dataset.lang); });
  }
  showFold();
  fold.addEventListener("click", () => {
    const folded = root.dataset.side !== "folded";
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
  $("host").addEventListener("change", (ev) => pickHost(ev.target.value));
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
  auditPicker($("audit-actor"), [], auditing.actor, "everyone");
  auditPicker($("audit-action"), [], auditing.action, "every action");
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
    for (const c of [traffic, saved]) if (c.target && !c.box.contains(ev.target)) moveCursor(c, null);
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
    live.title = state.live ? "Pause live updates" : "Resume live updates";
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
    if (u.textContent.startsWith("live, ")) { u.textContent = u.textContent.slice(6); u.title = ""; }
  }

  for (const b of document.querySelectorAll("[data-bypass]")) b.addEventListener("click", () => startBypass(b.dataset.bypass));
  for (const b of document.querySelectorAll("[data-guard]")) b.addEventListener("click", () => pickGuard(b.dataset.guard));
  $("guard-host").addEventListener("change", (ev) => { ev.target.dataset.touched = "1"; });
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
      say(d.site ? "The server is an address or a URL: 203.0.113.10, origin.example.net or https://origin.example.net:8443." : "Name the site first.", true);
      return;
    }
    const upstream = d.url.origin + (d.url.pathname === "/" ? "" : d.url.pathname);
    gone.delete("route:" + d.site);
    doing(() => write("POST", "api/routes", JSON.stringify({ host: d.site, upstream, send_host: d.send, sni_from_host: d.sni,
      tls_verify: d.https ? $("route-verify").value : "" })),
    "Route for " + clean(d.site) + " to " + clean(upstream) + " added.").then((ok) => {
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
      box.replaceChildren(el("p", { class: "meta" }, "Token " + clean(made.name) + " (" + clean(made.role) + "). Keep it now: it is not shown again. ", copyButton(made.token)),
        el("pre", { class: "quick__yaml" }, el("code", {}, clean(made.token))));
      box.hidden = false;
      $("token-name").value = "";
    }, "Made a token for " + clean(name) + ".");
  });

  $("ban-form").addEventListener("submit", (ev) => {
    ev.preventDefault();
    const value = $("ban-value").value.trim();
    if (!value) return;
    banValue(banKind(value), value, $("ban-ttl").value, "from the dashboard").then(() => { $("ban-value").value = ""; });
  });

  // The columns menu closes on a click elsewhere and on Escape.
  document.addEventListener("click", (ev) => {
    const m = $("ledger-cols");
    if (m.open && !m.contains(ev.target)) m.open = false;
  });
  document.addEventListener("keydown", (ev) => {
    const m = $("ledger-cols");
    if (ev.key === "Escape" && m.open) {
      m.open = false;
      m.querySelector("summary").focus();
    }
  });

  async function start() {
    renderColChooser();
    try {
      Object.assign(allowed, await api("api/actions"));
      // An address of its own, or docs/: the documentation tempeh serves.
      if (allowed.docs === "docs/" || ["https:", "http:"].some((s) => String(allowed.docs || "").startsWith(s + "//"))) {
        $("docs-link").href = allowed.docs;
        $("docs-link").hidden = false;
      }
    } catch { /* an older server: read only */ }
    $("guard").hidden = !allowed.enabled;
    $("ban-form").hidden = !allowed.enabled;
    // One field finds a name served and, for admins, serves a new one.
    $("hosts-add").hidden = !allowed.admin;
    $("hosts-label").textContent = allowed.admin ? "find or serve" : "find";
    $("hosts-name").placeholder = allowed.admin ? "shop.example.com or *.example.com" : "a name served";
    $("route-form").hidden = !allowed.admin;
    $("test-add").hidden = !allowed.admin;
    $("admin").hidden = !allowed.admin;
    $("audit-tab").hidden = !allowed.audit;
    renderConfigNote();
    if (state.page === "audit" && !allowed.audit) setPage("overview", false);
    else if (state.page === "audit") {
      pending($("audit"), 8);
      loadAudit();
    }
    const who = allowed.user ? clean(allowed.user) + (allowed.role ? " (" + allowed.role + ")" : "") : "";
    const note = allowed.enabled ? "Every change made here goes to the audit log" + (who ? ", as " + who : "") + ". "
      : allowed.auth === "oidc" ? "Signed in as " + who + ": read-only. " : null;
    if (note) {
      $("foot-note").replaceChildren(note, allowed.auth === "oidc"
        ? el("button", { type: "button", class: "link", onclick: () => write("POST", "auth/logout").then(() => location.assign("auth/signed-out"), (e) => say(e.message, true)) }, "sign out")
        : "");
    }
    refresh();
    openStream();
  }

  renderTabs();
  initTester();
  initPages();
  loadingAll();
  start();
})();
