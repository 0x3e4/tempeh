// tempeh dashboard: reads the read-only endpoints under api/ and renders
// them. Every value that came from a request (paths, hosts, user agents,
// reasons) is attacker-controlled, so text only ever goes in through
// textContent, after clean() has made control and bidi characters visible.
"use strict";

(() => {
  const WINDOWS = ["1h", "6h", "24h"];
  const ACTIONS = ["block", "tarpit", "shadow", "all"];
  const REFRESH_MS = 15000;
  const SVG_NS = "http://www.w3.org/2000/svg";

  const q = new URLSearchParams(location.search);
  const state = {
    window: WINDOWS.includes(q.get("window")) ? q.get("window") : "1h",
    action: ACTIONS.includes(q.get("action")) ? q.get("action") : "block",
    ip: q.get("ip") || "",
    rule: q.get("rule") || "",
    event: q.get("event") || "",
    live: true,
    timer: 0,
    events: [],
    rules: new Map(), // id -> title
    stats: null,
  };

  // ---- helpers -------------------------------------------------------------

  const $ = (id) => document.getElementById(id);

  function el(tag, attrs, ...kids) {
    const n = document.createElement(tag);
    for (const [k, v] of Object.entries(attrs || {})) {
      if (v == null || v === false) continue;
      if (k === "class") n.className = v;
      else if (k.startsWith("on")) n.addEventListener(k.slice(2), v);
      else n.setAttribute(k, v === true ? "" : v);
    }
    for (const kid of kids.flat(Infinity)) {
      if (kid == null || kid === false) continue;
      n.append(kid instanceof Node ? kid : String(kid));
    }
    return n;
  }

  function svg(tag, attrs, ...kids) {
    const n = document.createElementNS(SVG_NS, tag);
    for (const [k, v] of Object.entries(attrs || {})) n.setAttribute(k, v);
    for (const kid of kids.flat(Infinity)) if (kid != null) n.append(kid instanceof Node ? kid : String(kid));
    return n;
  }

  // Shows control, zero-width and bidi characters as escapes instead of
  // letting them reorder or hide text (like clean() in tempeh ctl).
  const unsafe = /[\u0000-\u001f\u007f-\u009f\u00ad\u061c\u200b-\u200f\u2028-\u202e\u2060-\u2064\u2066-\u2069\ufeff]/g;
  function clean(s) {
    return String(s ?? "").replace(unsafe, (c) => {
      const h = c.charCodeAt(0).toString(16);
      return c.charCodeAt(0) < 0x100 ? "\\x" + h.padStart(2, "0") : "\\u" + h.padStart(4, "0");
    });
  }

  const nf = new Intl.NumberFormat();
  const fmt = (n) => nf.format(n || 0);
  function pct(part, whole) {
    if (!whole || !part) return "0%";
    const p = (part / whole) * 100;
    if (p > 0 && p < 0.1) return "under 0.1%";
    return (p < 10 ? p.toFixed(1) : p.toFixed(0)) + "%";
  }
  const clock = (t) => new Date(t).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit", hour12: false });
  const stamp = (t) => new Date(t).toLocaleString([], { dateStyle: "medium", timeStyle: "medium", hour12: false });

  function relative(t) {
    const s = Math.round((new Date(t).getTime() - Date.now()) / 1000);
    const a = Math.abs(s);
    const v = a < 90 ? a + "s" : a < 5400 ? Math.round(a / 60) + "m" : a < 172800 ? Math.round(a / 3600) + "h" : Math.round(a / 86400) + "d";
    return s >= 0 ? "in " + v : v + " ago";
  }

  // Go duration ("1m0s", "6m0s", "1h30m0s") to minutes.
  function minutes(d) {
    const h = /(\d+)h/.exec(d || ""), m = /(\d+)m/.exec(d || "");
    return (h ? +h[1] * 60 : 0) + (m ? +m[1] : 0) || 1;
  }

  const uri = (r) => (r.path || "/") + (r.query ? "?" + r.query : "");

  async function api(path) {
    const r = await fetch(path, { headers: { Accept: "application/json" }, cache: "no-store" });
    let body = null;
    try { body = await r.json(); } catch { /* not JSON */ }
    if (!r.ok) throw new Error((body && body.error) || r.status + " " + r.statusText);
    return body;
  }

  // ---- URL state -------------------------------------------------------------

  function syncURL() {
    const p = new URLSearchParams();
    if (state.window !== "1h") p.set("window", state.window);
    if (state.action !== "block") p.set("action", state.action);
    if (state.ip) p.set("ip", state.ip);
    if (state.rule) p.set("rule", state.rule);
    if (state.event) p.set("event", state.event);
    const s = p.toString();
    history.replaceState(null, "", s ? "?" + s : location.pathname);
  }

  // ---- region states ---------------------------------------------------------

  function skeleton(node, rows, kind) {
    node.replaceChildren(el("div", { class: "skeleton" + (kind ? " skeleton--" + kind : ""), "aria-hidden": "true" },
      Array.from({ length: rows }, () => el("span"))));
    node.setAttribute("aria-busy", "true");
  }

  function failed(node, what, err) {
    node.removeAttribute("aria-busy");
    node.replaceChildren(el("div", { class: "state state--error" },
      el("p", { class: "state__title" }, "Could not load ", el("code", {}, what), ": ", clean(err.message)),
      el("p", { class: "meta" }, state.live ? "Trying again with the next refresh." : "Resume live updates to try again.")));
  }

  function empty(node, title, hint) {
    node.removeAttribute("aria-busy");
    node.replaceChildren(el("div", { class: "state state--empty" },
      el("p", { class: "state__title" }, title), hint ? el("p", { class: "meta" }, hint) : null));
  }

  function full(node, ...content) {
    node.removeAttribute("aria-busy");
    node.replaceChildren(...content.flat(Infinity).filter(Boolean));
  }

  // ---- totals ----------------------------------------------------------------

  function renderTotals(stats) {
    const t = stats.totals || {};
    const req = t.requests || 0;
    const cell = (value, note) => el("div", {}, el("p", { class: "figure num" }, value), el("p", { class: "figure__note" }, note));
    full($("totals"),
      cell(fmt(req), "# requests in the last " + state.window),
      cell(fmt(t.block), "# blocked, " + pct(t.block, req)),
      cell(fmt(t.tarpit), "# tarpitted, " + pct(t.tarpit, req)),
      cell(fmt(t.shadow_block), "# shadow rules would have blocked"));
  }

  // ---- charts ----------------------------------------------------------------

  function niceStep(max, lines) {
    const raw = max / lines;
    const mag = Math.pow(10, Math.floor(Math.log10(raw)));
    for (const m of [1, 2, 2.5, 5, 10]) if (m * mag >= raw) return m * mag;
    return 10 * mag;
  }

  function lineChart(series, points, label) {
    const box = el("div", { class: "chart__plot" });
    const draw = () => {
      const w = Math.max(box.clientWidth, 240), h = box.clientHeight || 168;
      const padL = 44, padR = 4, padT = 6, padB = 22;
      const peak = Math.max(1, ...points.flatMap((p) => series.map((s) => p[s.key] || 0)));
      const step = niceStep(peak, 3);
      const top = Math.max(step * Math.ceil(peak / step), step);
      const x = (i) => padL + (points.length < 2 ? 0 : (i / (points.length - 1)) * (w - padL - padR));
      const y = (v) => padT + (1 - v / top) * (h - padT - padB);
      const parts = [];
      for (let v = 0; v <= top + step / 2; v += step) {
        parts.push(svg("line", { class: "grid-line", x1: padL, x2: w - padR, y1: y(v), y2: y(v) }));
        parts.push(svg("text", { class: "axis", x: padL - 8, y: y(v) + 4, "text-anchor": "end" }, fmt(v)));
      }
      if (points.length) {
        const ticks = points.length > 2 ? [0, Math.floor((points.length - 1) / 2), points.length - 1] : [0];
        ticks.forEach((i, n) => parts.push(svg("text", {
          class: "axis", x: x(i), y: h - 4, "text-anchor": n === 0 ? "start" : n === ticks.length - 1 ? "end" : "middle",
        }, clock(points[i].time).slice(0, 5))));
      }
      for (const s of series) {
        const d = points.map((p, i) => (i ? "L" : "M") + x(i).toFixed(1) + " " + y(p[s.key] || 0).toFixed(1)).join(" ");
        parts.push(svg("path", { class: "series s-" + s.key.replace("_block", ""), d }));
      }
      const totals = series.map((s) => s.name + " " + fmt(points.reduce((a, p) => a + (p[s.key] || 0), 0))).join(", ");
      box.replaceChildren(svg("svg", { role: "img", "aria-label": label + ": " + totals + ", peak " + fmt(peak) + " per step" }, parts));
    };
    requestAnimationFrame(draw);
    const ro = new ResizeObserver(() => draw());
    ro.observe(box);
    chartObservers.push(ro);
    return box;
  }

  let chartObservers = [];

  function renderCharts(stats) {
    for (const ro of chartObservers) ro.disconnect();
    chartObservers = [];
    const points = stats.series || [];
    const per = minutes(stats.step);
    $("step").textContent = per === 1 ? "per minute" : "per " + per + " minutes";
    if (!points.some((p) => p.requests)) {
      empty($("charts"), "No requests in the last " + state.window + ".",
        "Point a site at tempeh, or pick a longer window. Stats cover the last stats.retention (24h by default).");
      return;
    }
    const chart = (title, series) => el("figure", { class: "chart" },
      el("figcaption", {}, series.map((s) => el("span", { class: "key" }, el("span", { class: "swatch w-" + s.key.replace("_block", ""), "aria-hidden": "true" }), s.name))),
      lineChart(series, points, title));
    full($("charts"),
      chart("Requests", [{ key: "requests", name: "requests" }]),
      chart("Blocked, tarpitted and shadow blocks", [
        { key: "block", name: "blocked" },
        { key: "tarpit", name: "tarpitted" },
        { key: "shadow_block", name: "shadow blocks" },
      ]));
  }

  // ---- ledger ----------------------------------------------------------------

  const ACTION_EMPTY = {
    block: ["Nothing blocked recently.", "Blocked requests show up here with the rule that blocked them."],
    tarpit: ["Nothing tarpitted recently.", "Requests scoring between the tarpit and block thresholds show up here."],
    shadow: ["No shadow decisions recently.", "Requests that shadow-mode rules would have handled differently show up here."],
    all: ["No decisions recorded yet.", "Every request tempeh handles shows up here, newest first."],
  };

  function eventsPath() {
    const p = new URLSearchParams({ limit: "100" });
    if (state.action !== "all") p.set("action", state.action);
    if (state.ip) p.set("ip", state.ip);
    if (state.rule) p.set("rule", state.rule);
    return "api/events?" + p;
  }

  function renderScope() {
    const scope = $("scope");
    const parts = [];
    if (state.ip) parts.push(["client", state.ip, () => { state.ip = ""; }]);
    if (state.rule) parts.push(["rule", state.rules.get(state.rule) || state.rule, () => { state.rule = ""; }]);
    scope.hidden = parts.length === 0;
    scope.replaceChildren(...parts.map(([kind, value, clear]) => el("span", {},
      kind + " ", el("code", {}, clean(value)), " ",
      el("button", { type: "button", class: "link", onclick: () => { clear(); syncURL(); renderScope(); loadEvents(); } }, "clear"))));
  }

  function renderLedger() {
    const list = state.events;
    if (!list.length) {
      const [title, hint] = ACTION_EMPTY[state.action];
      empty($("ledger"), state.ip || state.rule ? "No matching decisions." : title,
        state.ip || state.rule ? "The filter only searches the decisions still in memory." : hint);
      return;
    }
    const rows = list.map((e) => {
      const r = e.request, d = e.decision;
      const select = () => selectEvent(e.request.id);
      return el("tr", { "aria-current": r.id === state.event ? "true" : null, onclick: select },
        el("td", { class: "nowrap num" }, clock(r.time)),
        el("td", { class: "act-" + d.action }, d.action, d.shadow_action !== d.action ? el("span", { class: "meta" }, " / " + d.shadow_action) : null),
        el("td", { class: "num opt" }, String(d.score)),
        el("td", {}, el("span", { class: "clip clip--client", title: clean(r.client_ip) }, clean(r.client_ip))),
        el("td", { class: "req" }, el("button", { type: "button", class: "link clip", title: clean(r.method + " " + r.host + uri(r)),
          onclick: (ev) => { ev.stopPropagation(); select(); } }, clean(r.method + " " + uri(r)))),
        el("td", { class: "opt opt--wide" }, el("span", { class: "clip clip--short", title: clean(d.reason) }, clean(d.reason))));
    });
    full($("ledger"), el("div", { class: "table-wrap" }, el("table", {},
      el("thead", {}, el("tr", {},
        el("th", { scope: "col" }, "time"), el("th", { scope: "col" }, "action"), el("th", { scope: "col", class: "num opt" }, "score"),
        el("th", { scope: "col" }, "client"), el("th", { scope: "col" }, "request"), el("th", { scope: "col", class: "opt opt--wide" }, "reason"))),
      el("tbody", {}, rows))));
  }

  async function loadEvents() {
    try {
      state.events = await api(eventsPath()) || [];
      renderLedger();
      if (!state.event && state.events.length) state.event = state.events[0].request.id;
      renderWhy();
    } catch (err) {
      failed($("ledger"), "api/events", err);
      if ($("why").getAttribute("aria-busy")) empty($("why"), "No decision to explain yet.", "The trace appears once decisions load.");
    }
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
    const node = $("why");
    if (!state.event) {
      empty(node, "Pick a decision to see why.", "Every rule that matched, the points it added and what the client had been doing.");
      return;
    }
    let e = state.events.find((x) => x.request.id === state.event);
    if (!e) {
      try {
        e = await api("api/events/" + encodeURIComponent(state.event));
      } catch (err) {
        failed(node, "api/events/" + state.event, err);
        return;
      }
    }
    full(node, trace(e));
  }

  function matchTable(title, ms) {
    if (!ms || !ms.length) return null;
    return [
      el("h3", { class: "trace-head" }, title),
      el("div", { class: "table-wrap" }, el("table", {},
        el("thead", {}, el("tr", {}, el("th", { scope: "col" }, "effect"), el("th", { scope: "col" }, "mode"),
          el("th", { scope: "col" }, "source"), el("th", { scope: "col" }, "rule"))),
        el("tbody", {}, ms.map((m) => el("tr", {},
          el("td", { class: "effect" }, m.action === "score" ? "+" + m.score : m.action),
          el("td", { class: "nowrap" }, m.mode),
          el("td", { class: "nowrap" }, m.source),
          el("td", {}, clean(m.title || m.rule), m.title ? el("span", { class: "meta" }, " " + clean(m.rule)) : null)))))),
    ];
  }

  function trace(e) {
    const r = e.request, d = e.decision, c = r.client || {};
    const facts = [
      ["request", clean(r.method + " " + (r.scheme || "http") + "://" + r.host + uri(r) + "  " + r.proto)],
      ["time", stamp(r.time)],
      ["client", clean(r.client_ip)],
      ["category", clean(c.category + (c.ua_family ? ", " + c.ua_family : "") + (c.bot ? ", bot " + c.bot + (c.bot_verified ? " (verified)" : " (unverified)") : ""))],
      ["user-agent", clean(JSON.stringify((r.headers || {})["user-agent"] || ""))],
    ];
    if (r.tls && r.tls.present) {
      facts.push(["tls", clean("ja4 " + (r.tls.ja4 || "none") + ", alpn " + (r.tls.alpn || "none") + (r.tls.sni ? ", sni " + r.tls.sni : ""))]);
    }
    facts.push(["behaviour", c.rate_1m + " requests, " + c.not_found_1m + " not found, " + c.errors_1m + " errors, " +
      c.distinct_paths_1m + " paths in the last minute; penalty " + (c.penalty || 0).toFixed(1)]);

    const verdict = el("p", { class: "verdict" }, el("span", { class: "act-" + d.action }, d.action), ", score " + d.score,
      d.reason ? ", reason " + clean(d.reason) : "");
    const shadow = d.shadow_action !== d.action || d.shadow_score !== d.score
      ? el("p", { class: "meta" }, "With shadow rules enforced: " + d.shadow_action + ", score " + d.shadow_score + ".")
      : null;

    return el("div", { class: "well" },
      el("p", { class: "prompt" }, el("span", { class: "prompt__sign", "aria-hidden": "true" }, "$ "), "tempeh ctl why ", el("span", { class: "prompt__arg" }, clean(r.id))),
      el("dl", { class: "trace" }, facts.map(([k, v]) => [el("dt", {}, k), el("dd", {}, v)])),
      c.ua_tls_mismatch ? el("p", { class: "flag" }, "The user-agent claims a browser the TLS handshake does not match.") : null,
      verdict, shadow,
      matchTable("Matched rules", d.matches),
      matchTable("Matched after the response, added to the client's reputation", e.response_matches),
      (d.errors || []).map((x) => el("p", { class: "meta" }, "Rule error: " + clean(x))),
      el("dl", { class: "trace" },
        el("dt", {}, "response"), el("dd", {}, r.status ? String(r.status) : "none"),
        el("dt", {}, "handled in"), el("dd", {}, (e.duration_ms || 0).toFixed(2) + " ms")));
  }

  // ---- tops ------------------------------------------------------------------

  const TOPS = [
    ["blocked_clients", "Blocked clients", "ip"],
    ["blocked_paths", "Blocked paths", null],
    ["rules", "Rules that matched", "rule"],
    ["clients", "Busiest clients", "ip"],
    ["paths", "Busiest paths", null],
    ["ja4", "JA4 fingerprints", null],
  ];

  function filterBy(kind, value) {
    if (kind === "ip") { state.ip = value; state.rule = ""; }
    if (kind === "rule") { state.rule = value; state.ip = ""; }
    state.action = "all";
    state.event = "";
    syncURL();
    renderTabs();
    renderScope();
    loadEvents();
    $("h-decisions").scrollIntoView({ block: "start" });
  }

  function topList(dim, title, kind, rows) {
    const max = Math.max(1, ...rows.map((r) => r.count));
    return el("div", { class: "top" },
      el("h3", {}, title),
      rows.length ? el("table", {}, el("tbody", {}, rows.map((r) => {
        const label = dim === "rules" ? state.rules.get(r.key) || r.key : r.key;
        const meter = el("span", { class: "meter", "aria-hidden": "true" });
        meter.style.transform = "scaleX(" + (r.count / max).toFixed(3) + ")";
        return el("tr", {},
          el("td", {}, kind
            ? el("button", { type: "button", class: "link clip", title: clean(r.key), onclick: () => filterBy(kind, r.key) }, clean(label))
            : el("span", { class: "clip", title: clean(r.key) }, clean(label)), meter),
          el("td", { class: "num" }, fmt(r.count)));
      }))) : el("p", { class: "meta" }, "Nothing in this window."));
  }

  function mix(title, rows, total, name) {
    const shown = rows.slice(0, 5);
    const rest = total - shown.reduce((a, r) => a + r.count, 0);
    if (rest > 0) shown.push({ key: "other", count: rest });
    const bar = el("div", { class: "mix", role: "img", "aria-label": title + ": " + shown.map((r) => clean(name(r.key)) + " " + pct(r.count, total)).join(", ") },
      shown.map((r, i) => {
        const seg = el("span", { class: "w-" + i });
        seg.style.flexGrow = String(r.count);
        return seg;
      }));
    return el("div", { class: "top" },
      el("h3", {}, title),
      total ? [bar, el("table", {}, el("tbody", {}, shown.map((r, i) => el("tr", {},
        el("td", {}, el("span", { class: "key" }, el("span", { class: "swatch swatch--block w-" + i, "aria-hidden": "true" }), clean(name(r.key)))),
        el("td", { class: "num" }, fmt(r.count)),
        el("td", { class: "num meta" }, pct(r.count, total))))))]
        : el("p", { class: "meta" }, "Nothing in this window."));
  }

  function renderTops(stats) {
    $("top-window").textContent = "last " + state.window;
    const top = stats.top || {};
    const total = (stats.totals || {}).requests || 0;
    const lists = TOPS.filter(([dim]) => dim !== "ja4" || (top.ja4 || []).length)
      .map(([dim, title, kind]) => topList(dim, title, kind, top[dim] || []));
    if (!total) {
      empty($("tops"), "No requests in the last " + state.window + ".", "Top clients, paths and rules fill in as traffic arrives.");
      return;
    }
    const sum = (rows) => (rows || []).reduce((a, r) => a + r.count, 0);
    full($("tops"), lists,
      mix("Clients by category", stats.categories || [], sum(stats.categories), (k) => k || "unknown"),
      mix("Responses", stats.statuses || [], sum(stats.statuses), (k) => k));
  }

  // ---- bans and status -------------------------------------------------------

  function renderBans(bans) {
    if (!bans.length) {
      empty($("bans"), "No active bans.", "tempeh ctl ban <ip|cidr|ja4> -ttl 1h -reason \"...\" adds one.");
      return;
    }
    full($("bans"), el("div", { class: "table-wrap" }, el("table", {},
      el("thead", {}, el("tr", {}, el("th", { scope: "col" }, "kind"), el("th", { scope: "col" }, "value"),
        el("th", { scope: "col", class: "opt" }, "reason"), el("th", { scope: "col", class: "num" }, "hits"),
        el("th", { scope: "col", class: "opt" }, "created"), el("th", { scope: "col" }, "expires"))),
      el("tbody", {}, bans.map((b) => el("tr", {},
        el("td", {}, b.kind),
        el("td", {}, b.kind === "ja4" ? clean(b.value) : el("button", { type: "button", class: "link", onclick: () => filterBy("ip", b.value) }, clean(b.value))),
        el("td", { class: "opt" }, clean(b.reason || "")),
        el("td", { class: "num" }, fmt(b.hits)),
        el("td", { class: "opt nowrap" }, el("time", { datetime: b.created }, relative(b.created))),
        el("td", { class: "nowrap" }, b.expires ? el("time", { datetime: b.expires, title: stamp(b.expires) }, relative(b.expires)) : "never")))))));
  }

  function renderStatus(s) {
    $("uptime").textContent = "up " + s.uptime;
    const rules = Object.entries(s.rules || {}).sort();
    const total = rules.reduce((a, [, n]) => a + n, 0);
    const item = (k, v) => el("div", {}, el("dt", {}, k), el("dd", {}, v));
    full($("status"),
      item("rules loaded", fmt(total) + (rules.length ? " (" + rules.map(([k, n]) => k + " " + n).join(", ") + ")" : "")),
      item("thresholds", "tarpit at " + s.thresholds.tarpit + ", block at " + s.thresholds.block),
      item("tracked clients", fmt(s.tracked_clients)),
      item("active bans", fmt(s.bans)),
      s.events_dropped ? item("events dropped", fmt(s.events_dropped)) : null);
  }

  // ---- refresh loop ----------------------------------------------------------

  async function refresh() {
    clearTimeout(state.timer);
    const [status, stats, rules, bans] = await Promise.allSettled([
      api("api/status"),
      api("api/stats?window=" + state.window + "&top=10"),
      api("api/rules"),
      api("api/bans"),
    ]);
    if (rules.status === "fulfilled") state.rules = new Map((rules.value || []).map((r) => [r.id, r.title || r.id]));
    if (status.status === "fulfilled") renderStatus(status.value);
    if (stats.status === "fulfilled") {
      state.stats = stats.value;
      renderTotals(stats.value);
      renderCharts(stats.value);
      renderTops(stats.value);
    } else {
      for (const id of ["totals", "charts", "tops"]) failed($(id), "api/stats", stats.reason);
    }
    if (bans.status === "fulfilled") renderBans(bans.value || []);
    else failed($("bans"), "api/bans", bans.reason);
    renderScope();
    await loadEvents();
    $("updated").textContent = "updated " + clock(Date.now());
    schedule();
  }

  function schedule() {
    clearTimeout(state.timer);
    if (state.live && !document.hidden) state.timer = setTimeout(refresh, REFRESH_MS);
  }

  function renderTabs() {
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
    $("totals").replaceChildren(...Array.from({ length: 4 }, () => {
      const c = el("div");
      skeleton(c, 1, "figure");
      return c;
    }));
    skeleton($("charts"), 1, "plot");
    skeleton($("ledger"), 8);
    skeleton($("why"), 6);
    skeleton($("tops"), 6);
    skeleton($("bans"), 2);
  }

  // ---- wiring ----------------------------------------------------------------

  for (const a of document.querySelectorAll("[data-window]")) {
    a.addEventListener("click", (ev) => {
      ev.preventDefault();
      if (state.window === a.dataset.window) return;
      state.window = a.dataset.window;
      syncURL();
      renderTabs();
      skeleton($("charts"), 1, "plot");
      skeleton($("tops"), 6);
      refresh();
    });
  }
  for (const b of document.querySelectorAll("[data-action]")) {
    b.addEventListener("click", () => {
      if (state.action === b.dataset.action) return;
      state.action = b.dataset.action;
      state.event = "";
      syncURL();
      renderTabs();
      skeleton($("ledger"), 8);
      loadEvents();
    });
  }
  const live = $("live");
  live.hidden = false;
  live.addEventListener("click", () => {
    state.live = !state.live;
    live.setAttribute("aria-pressed", String(state.live));
    live.textContent = state.live ? "pause" : "resume";
    if (state.live) refresh();
    else clearTimeout(state.timer);
  });
  document.addEventListener("visibilitychange", () => {
    if (!document.hidden && state.live) refresh();
    else clearTimeout(state.timer);
  });

  renderTabs();
  loadingAll();
  refresh();
})();
