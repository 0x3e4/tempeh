// tempeh dashboard: reads the read-only endpoints under api/ and renders
// them. Every value that came from a request (paths, hosts, user agents,
// reasons) is attacker-controlled, so text only ever goes in through
// textContent, after clean() has made control and bidi characters visible.
"use strict";

(() => {
  const WINDOWS = ["1h", "6h", "24h"];
  const ACTIONS = ["block", "tarpit", "challenge", "shadow", "all"];
  const REFRESH_MS = 15000;
  const PAGE = 25;
  const BAN_PAGE = 20;
  const SVG_NS = "http://www.w3.org/2000/svg";

  const q = new URLSearchParams(location.search);
  const state = {
    window: WINDOWS.includes(q.get("window")) ? q.get("window") : "1h",
    action: ACTIONS.includes(q.get("action")) ? q.get("action") : "block",
    ip: q.get("ip") || "",
    rule: q.get("rule") || "",
    country: /^[A-Z0-9]{2}$/.test(q.get("country") || "") ? q.get("country") : "",
    host: q.get("host") || "", // one host: stats, charts and decisions for it only
    q: (q.get("q") || "").slice(0, 200), // text search over decisions
    event: q.get("event") || "",
    before: q.get("before") || "", // cursor: the page starts after this request id
    cursors: [], // the cursors of the newer pages, to go back
    offset: 0,
    total: 0,
    banPage: 0,
    bans: [],
    live: true,
    timer: 0,
    events: [],
    rules: new Map(), // id -> title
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

  // ---- countries -------------------------------------------------------------

  let regions = null;
  try { regions = new Intl.DisplayNames(["en"], { type: "region" }); } catch { /* old browser */ }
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
    let body = null;
    try { body = await r.json(); } catch { /* not JSON */ }
    if (!r.ok) throw new Error((body && body.error) || r.status + " " + r.statusText);
    return { body, headers: r.headers };
  }
  const api = async (path) => (await fetchJSON(path)).body;

  // ---- URL state -------------------------------------------------------------

  function syncURL() {
    const p = new URLSearchParams();
    if (state.window !== "1h") p.set("window", state.window);
    if (state.host) p.set("host", state.host);
    if (state.action !== "block") p.set("action", state.action);
    if (state.ip) p.set("ip", state.ip);
    if (state.rule) p.set("rule", state.rule);
    if (state.country) p.set("country", state.country);
    if (state.q) p.set("q", state.q);
    if (state.before) p.set("before", state.before);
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

  function empty(node, title, hint, action) {
    node.removeAttribute("aria-busy");
    node.replaceChildren(el("div", { class: "state state--empty" },
      el("p", { class: "state__title" }, title), hint ? el("p", { class: "meta" }, hint) : null, action || null));
  }

  function full(node, ...content) {
    node.removeAttribute("aria-busy");
    node.replaceChildren(...content.flat(Infinity).filter(Boolean));
  }

  // A pager: where the page sits and buttons to the newer and older pages.
  function pager(label, from, to, total, newer, older) {
    return el("nav", { class: "pager", "aria-label": label },
      el("p", { class: "meta num" }, total ? fmt(from) + " to " + fmt(to) + " of " + fmt(total) : ""),
      el("div", { class: "pager__buttons" },
        el("button", { type: "button", class: "btn", disabled: !newer, onclick: newer || null }, "newer"),
        el("button", { type: "button", class: "btn", disabled: !older, onclick: older || null }, "older")));
  }

  // ---- totals ----------------------------------------------------------------

  function renderTotals(stats) {
    const t = stats.totals || {};
    const req = t.requests || 0;
    const cell = (value, note) => el("div", {}, el("p", { class: "figure num" }, value), el("p", { class: "figure__note" }, note));
    // Challenges get a figure once they are in use.
    const challenges = state.challenges || t.challenge > 0;
    $("totals").dataset.n = challenges ? "5" : "4";
    full($("totals"),
      cell(fmt(req), "# requests" + (state.host ? " to " + state.host : "") + " in the last " + state.window),
      cell(fmt(t.block), "# blocked, " + pct(t.block, req)),
      cell(fmt(t.tarpit), "# tarpitted, " + pct(t.tarpit, req)),
      challenges ? cell(fmt(t.challenge), "# challenged, " + pct(t.challenge, req)) : null,
      cell(fmt(t.shadow_block), "# shadow rules would have blocked"));
  }

  // ---- charts ----------------------------------------------------------------

  function niceStep(max, lines) {
    const raw = max / lines;
    const mag = Math.pow(10, Math.floor(Math.log10(raw)));
    for (const m of [1, 2, 2.5, 5, 10]) if (m * mag >= raw) return m * mag;
    return 10 * mag;
  }

  let chartObservers = [];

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
      chart("Blocked, tarpitted, challenged and shadow blocks", [
        { key: "block", name: "blocked" },
        { key: "tarpit", name: "tarpitted" },
        state.challenges || points.some((p) => p.challenge) ? { key: "challenge", name: "challenged" } : null,
        { key: "shadow_block", name: "shadow blocks" },
      ].filter(Boolean)));
  }

  // ---- ledger ----------------------------------------------------------------

  const ACTION_EMPTY = {
    block: ["Nothing blocked recently.", "Blocked requests show up here with the rule that blocked them."],
    tarpit: ["Nothing tarpitted recently.", "Requests scoring between the tarpit and block thresholds show up here."],
    challenge: ["Nobody challenged recently.", "Requests from clients without a solved challenge show up here, when they score at least thresholds.challenge or match a rule with action: challenge."],
    shadow: ["No shadow decisions recently.", "Requests that shadow-mode rules would have handled differently show up here."],
    all: ["No decisions recorded yet.", "Every request tempeh handles shows up here, newest first."],
  };

  const filtered = () => state.ip || state.rule || state.country || state.q;

  function eventsPath() {
    const p = new URLSearchParams({ limit: String(PAGE) });
    if (state.action !== "all") p.set("action", state.action);
    if (state.ip) p.set("ip", state.ip);
    if (state.rule) p.set("rule", state.rule);
    if (state.country) p.set("country", state.country);
    if (state.host) p.set("host", state.host);
    if (state.q) p.set("q", state.q);
    if (state.before) p.set("before", state.before);
    return "api/events?" + p;
  }

  function resetPaging() {
    state.before = "";
    state.cursors = [];
  }

  function renderScope() {
    const scope = $("scope");
    const parts = [];
    if (state.ip) parts.push(["client", clean(state.ip), () => { state.ip = ""; }]);
    if (state.rule) parts.push(["rule", clean(state.rules.get(state.rule) || state.rule), () => { state.rule = ""; }]);
    if (state.country) parts.push(["country", country(state.country, true), () => { state.country = ""; }]);
    scope.hidden = parts.length === 0;
    scope.replaceChildren(...parts.map(([kind, value, clear]) => el("span", { class: "scope__item" },
      kind + " ", el("code", {}, value), " ",
      el("button", {
        type: "button", class: "link",
        onclick: () => { clear(); resetPaging(); state.event = ""; syncURL(); renderScope(); loadEvents(); },
      }, "clear"))));
  }

  function renderLedger() {
    const list = state.events;
    if (!list.length) {
      if (state.before) {
        empty($("ledger"), "This page is no longer in memory.", "Newer decisions pushed it out of the ring buffer.",
          el("button", { type: "button", class: "btn", onclick: () => { resetPaging(); syncURL(); loadEvents(); } }, "back to the newest"));
        return;
      }
      const [title, hint] = ACTION_EMPTY[state.action];
      empty($("ledger"), state.q ? "No decisions match “" + clean(state.q) + "”." : filtered() ? "No matching decisions." : title,
        filtered() ? "The filter only searches the decisions still in memory." : hint);
      return;
    }
    const rows = list.map((e) => {
      const r = e.request, d = e.decision;
      const select = () => selectEvent(e.request.id);
      return el("tr", { "aria-current": r.id === state.event ? "true" : null, onclick: select },
        el("td", { class: "nowrap num opt" }, clock(r.time)),
        el("td", { class: "act-" + d.action }, d.action, d.shadow_action !== d.action ? el("span", { class: "meta" }, " / " + d.shadow_action) : null),
        el("td", { class: "num opt" }, String(d.score)),
        el("td", {}, el("span", { class: "client" }, flag((r.client || {}).country),
          el("span", { class: "clip clip--client", title: clean(r.client_ip) }, clean(r.client_ip)))),
        el("td", { class: "req" }, el("button", { type: "button", class: "link clip", title: clean(r.method + " " + r.host + uri(r)),
          onclick: (ev) => { ev.stopPropagation(); select(); } }, clean(r.method + " " + (state.host ? "" : r.host) + uri(r)))),
        el("td", { class: "opt opt--wide" }, el("span", { class: "clip clip--short", title: clean(d.reason) }, clean(d.reason))));
    });
    const from = state.offset + 1, to = state.offset + list.length;
    full($("ledger"),
      el("div", { class: "table-wrap" }, el("table", {},
        el("thead", {}, el("tr", {},
          el("th", { scope: "col", class: "opt" }, "time"), el("th", { scope: "col" }, "action"), el("th", { scope: "col", class: "num opt" }, "score"),
          el("th", { scope: "col" }, "client"), el("th", { scope: "col" }, "request"), el("th", { scope: "col", class: "opt opt--wide" }, "reason"))),
        el("tbody", {}, rows))),
      pager("Decision pages", from, to, state.total,
        state.before ? () => { state.before = state.cursors.pop() || ""; afterPage(); } : null,
        to < state.total ? () => { state.cursors.push(state.before); state.before = list[list.length - 1].request.id; afterPage(); } : null));
  }

  function afterPage() {
    state.event = "";
    syncURL();
    skeleton($("ledger"), 8);
    loadEvents().then(() => $("h-decisions").scrollIntoView({ block: "start" }));
  }

  async function loadEvents() {
    try {
      const { body, headers } = await fetchJSON(eventsPath());
      state.events = body || [];
      state.total = +headers.get("X-Total-Count") || state.events.length;
      state.offset = +headers.get("X-Offset") || 0;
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
        el("thead", {}, el("tr", {}, el("th", { scope: "col" }, "effect"), el("th", { scope: "col", class: "opt" }, "mode"),
          el("th", { scope: "col", class: "opt" }, "source"), el("th", { scope: "col" }, "rule"))),
        el("tbody", {}, ms.map((m) => el("tr", {},
          el("td", { class: "effect" }, m.action === "score" ? "+" + m.score : m.action),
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
      ["client", el("button", { type: "button", class: "link", title: "Show this client's decisions", onclick: () => filterBy("ip", r.client_ip) }, clean(r.client_ip))],
    ];
    if (c.country) {
      facts.push(["country", el("button", { type: "button", class: "link", title: "Show decisions from this country", onclick: () => filterBy("country", c.country) }, country(c.country, true))]);
    }
    facts.push(
      ["category", clean(c.category + (c.ua_family ? ", " + c.ua_family : "") + (c.bot ? ", bot " + c.bot + (c.bot_verified ? " (verified)" : " (unverified)") : ""))],
      ["user-agent", clean(JSON.stringify((r.headers || {})["user-agent"] || ""))]);
    if (c.operator) {
      facts.push(["operator", clean(c.operator + (c.ai_purpose ? ", " + c.ai_purpose : "") +
        (c.verified_by ? ", verified by " + c.verified_by.replace("_", " ") + (c.signature_agent ? " from " + c.signature_agent : "") : "") +
        (c.operator_rate_1m ? ", " + c.operator_rate_1m + " requests to this host in the last minute" : ""))]);
    }
    if (r.tls && r.tls.present) {
      facts.push(["tls", clean("ja4 " + (r.tls.ja4 || "none") + ", alpn " + (r.tls.alpn || "none") + (r.tls.sni ? ", sni " + r.tls.sni : "") +
        (r.tls.rtt_ms ? ", round trip " + r.tls.rtt_ms + " ms" : ""))]);
    }
    if (r.tcp && r.tcp.present) {
      facts.push(["tcp", clean(r.tcp.fingerprint + ", " + (r.tcp.os || "unknown stack") + ", ttl " + r.tcp.ttl + " (" + r.tcp.hops + " hops)" +
        (r.tcp.rtt_ms ? ", round trip " + r.tcp.rtt_ms + " ms" : "") + (c.rtt_gap_ms ? ", " + c.rtt_gap_ms + " ms more to the TLS end" : ""))]);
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
    if (r.swarm && r.swarm.id) {
      const s = r.swarm;
      facts.push(["swarm", el("span", {}, el("button", { type: "button", class: "link", title: "Show this swarm's decisions", onclick: () => filterBy("q", s.id) }, s.id),
        ", " + fmt(s.rate_1m) + " requests from " + fmt(s.ips_1m) + " clients in the last minute; spread " + share(s.spread) +
        ", " + share(s.cookieless) + " without cookie, " + share(s.returning) + " returning, " + share(s.refererless) + " without referer, " + share(s.blocked) + " refused" +
        (s.cost_1m ? ", cost " + fmt(s.cost_1m) : ""))]);
    }
    if (r.cost) {
      facts.push(["cost", clean(r.cost + " expected" + (r.cost_spent ? ", " + r.cost_spent + " spent" : "") +
        (r.route ? " (route " + r.route + ")" : "") + "; " + fmt(c.cost_1m) + " for this client in the last minute")]);
    }
    facts.push(["behaviour", c.rate_1m + " requests, " + c.not_found_1m + " not found, " + c.errors_1m + " errors, " +
      c.distinct_paths_1m + " paths in the last minute; penalty " + (c.penalty || 0).toFixed(1)]);

    const verdict = el("p", { class: "verdict" }, el("span", { class: "act-" + d.action }, d.action), ", score " + d.score,
      d.reason ? ", reason " + clean(d.reason) : "");
    const shadow = d.shadow_action !== d.action || d.shadow_score !== d.score
      ? el("p", { class: "meta" }, "With shadow rules enforced: " + d.shadow_action + ", score " + d.shadow_score + ".")
      : null;

    return el("div", { class: "well" },
      el("div", { class: "prompt" },
        el("p", {}, el("span", { class: "prompt__sign", "aria-hidden": "true" }, "$ "), "tempeh ctl why ", el("span", { class: "prompt__arg" }, clean(r.id))),
        copyButton(r.id)),
      el("dl", { class: "trace" }, facts.map(([k, v]) => [el("dt", {}, k), el("dd", {}, v)])),
      c.ua_tls_mismatch ? el("p", { class: "flag-note" }, "The user-agent claims a browser the TLS handshake does not match.") : null,
      c.browser_gaps && c.browser_gaps.length ? el("p", { class: "flag-note" }, "The user-agent claims a browser, but the request lacks what it always sends: " + clean(c.browser_gaps.join(", ")) + ".") : null,
      c.ua_os_mismatch ? el("p", { class: "flag-note" }, "The user-agent names another operating system than the TCP stack the connection came from.") : null,
      c.early_retries_1m ? el("p", { class: "flag-note" }, c.early_retries_1m + " requests in the last minute came before Retry-After had passed.") : null,
      verdict, shadow,
      matchTable("Matched rules", d.matches),
      matchTable("Matched after the response, added to the client's reputation", e.response_matches),
      (d.errors || []).map((x) => el("p", { class: "meta" }, "Rule error: " + clean(x))),
      el("dl", { class: "trace" },
        el("dt", {}, "response"), el("dd", {}, r.status ? String(r.status) : "none"),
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

  // ---- tops ------------------------------------------------------------------

  const TOPS = [
    ["blocked_clients", "Blocked clients", "ip"],
    ["blocked_paths", "Blocked paths", null],
    ["rules", "Rules that matched", "rule"],
    ["countries", "Countries", "country"],
    ["hosts", "Hosts", "host"],
    ["clients", "Busiest clients", "ip"],
    ["paths", "Busiest paths", null],
    ["ja4", "JA4 fingerprints", null],
    ["ai_clients", "AI bots and agents", "q"],
    ["mcp_calls", "MCP calls", null],
  ];

  function filterBy(kind, value) {
    if (kind === "host") {
      pickHost(value);
      return;
    }
    state.ip = kind === "ip" ? value : "";
    state.rule = kind === "rule" ? value : "";
    state.country = kind === "country" ? value : "";
    // An AI client is found by its name: "GPTBot (verified)" searches "GPTBot".
    state.q = kind === "q" ? value.replace(/ \((un)?verified\)$/, "").toLowerCase() : "";
    $("q").value = state.q;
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

  function topList(dim, title, kind, rows) {
    const max = Math.max(1, ...rows.map((r) => r.count));
    let body;
    if (rows.length) {
      body = el("table", {}, el("tbody", {}, rows.map((r) => {
        const meter = el("span", { class: "meter", "aria-hidden": "true" });
        meter.style.transform = "scaleX(" + (r.count / max).toFixed(3) + ")";
        const label = topLabel(dim, r.key);
        return el("tr", {},
          el("td", {}, kind
            ? el("button", { type: "button", class: "link clip", title: clean(r.key), onclick: () => filterBy(kind, r.key) }, label)
            : el("span", { class: "clip", title: clean(r.key) }, label), meter),
          el("td", { class: "num" }, fmt(r.count)));
      })));
    } else if (dim === "countries") {
      body = el("p", { class: "meta" }, "No countries yet. Set geoip.header (CF-IPCountry behind Cloudflare) or geoip.database in tempeh.yaml.");
    } else {
      body = el("p", { class: "meta" }, "Nothing in this window.");
    }
    return el("div", { class: "top" }, el("h3", {}, title), body);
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
    if (!total) {
      empty($("tops"), "No requests in the last " + state.window + ".", "Top clients, paths and rules fill in as traffic arrives.");
      return;
    }
    const lists = TOPS.filter(([dim]) => (dim !== "ja4" || (top.ja4 || []).length) && (dim !== "hosts" || (!state.host && (top.hosts || []).length)) &&
      (dim !== "ai_clients" || (top.ai_clients || []).length) && (dim !== "mcp_calls" || (top.mcp_calls || []).length))
      .map(([dim, title, kind]) => topList(dim, title, kind, top[dim] || []));
    const sum = (rows) => (rows || []).reduce((a, r) => a + r.count, 0);
    full($("tops"), lists,
      mix("Clients by category", stats.categories || [], sum(stats.categories), (k) => k || "unknown"),
      mix("Responses", stats.statuses || [], sum(stats.statuses), (k) => k));
  }

  // ---- hosts -----------------------------------------------------------------

  // The picker lists the hosts that have stats of their own, busiest first.
  function renderHosts(rep) {
    const counts = new Map((rep.top && rep.top.hosts || []).map((r) => [r.key, r.count]));
    const hosts = [...new Set([...(rep.hosts || []), ...(state.host ? [state.host] : [])])]
      .sort((a, b) => (counts.get(b) || 0) - (counts.get(a) || 0) || a.localeCompare(b));
    state.knownHosts = hosts;
    renderPageHosts();
    $("host-pick").hidden = hosts.length === 0;
    $("host").replaceChildren(
      el("option", { value: "" }, "all hosts"),
      ...hosts.map((h) => el("option", { value: h, selected: h === state.host }, clean(h) + (counts.has(h) ? " (" + fmt(counts.get(h)) + ")" : ""))));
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
    const rows = (rep.swarms || []).filter((s) => s.ips_1m > 1).slice(0, 15);
    if (!rows.length) {
      empty($("swarms"), "No swarm with more than one client in the last minute.",
        "Requests whose clients look alike (same handshake, headers and browser) are grouped per host. Rules see swarm.ips_1m, swarm.spread, swarm.cookieless, swarm.returning and swarm.refererless.");
      return;
    }
    full($("swarms"), el("div", { class: "table-wrap" }, el("table", {},
      el("thead", {}, el("tr", {},
        el("th", { scope: "col" }, "swarm"),
        state.host ? null : el("th", { scope: "col", class: "opt" }, "host"),
        el("th", { scope: "col", class: "num" }, "clients"),
        el("th", { scope: "col", class: "num opt" }, "requests"),
        el("th", { scope: "col", class: "num opt" }, "per client"),
        el("th", { scope: "col", class: "num", title: "Distinct paths per request: near 100% for a crawl" }, "spread"),
        el("th", { scope: "col", class: "num opt" }, "no cookie"),
        el("th", { scope: "col", class: "num opt", title: "Requests with the visitor cookie tempeh gave that client" }, "returning"),
        el("th", { scope: "col", class: "num opt" }, "no referer"),
        el("th", { scope: "col", class: "num opt" }, "cleared"),
        el("th", { scope: "col", class: "num opt", title: "Requests tempeh blocked or challenged in the last minute" }, "refused"),
        el("th", { scope: "col", class: "num opt", title: "What its clients earned, decaying like a client's penalty" }, "penalty"))),
      el("tbody", {}, rows.map((s) => el("tr", {},
        el("td", { class: "nowrap" }, el("button", { type: "button", class: "link", title: clean(s.ua || ""), onclick: () => filterBy("q", s.id) }, s.id),
          el("span", { class: "meta clip" }, clean(s.family || "unknown")),
          s.ban ? el("span", { class: "meta act-block", title: "ban " + s.ban }, "banned") : null),
        state.host ? null : el("td", { class: "opt" }, el("span", { class: "clip" }, clean(s.host))),
        el("td", { class: "num" }, fmt(s.ips_1m)),
        el("td", { class: "num opt" }, fmt(s.rate_1m)),
        el("td", { class: "num opt" }, (s.per_ip || 0).toFixed(1)),
        el("td", { class: "num" }, share(s.spread)),
        el("td", { class: "num opt" }, share(s.cookieless)),
        el("td", { class: "num opt" }, share(s.returning)),
        el("td", { class: "num opt" }, share(s.refererless)),
        el("td", { class: "num opt" }, share(s.cleared)),
        el("td", { class: "num opt" }, share(s.blocked)),
        el("td", { class: "num opt" }, fmt(Math.round(s.penalty || 0)))))))),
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
    full($("routes"), el("div", { class: "table-wrap" }, el("table", {},
      el("thead", {}, el("tr", {},
        el("th", { scope: "col" }, "route"),
        state.host ? null : el("th", { scope: "col", class: "opt" }, "host"),
        el("th", { scope: "col", class: "num" }, "cost"),
        el("th", { scope: "col", class: "num" }, "typical"),
        el("th", { scope: "col", class: "num opt" }, "host typical"),
        el("th", { scope: "col", class: "num opt" }, "answers"))),
      el("tbody", {}, rows.map((r) => el("tr", {},
        el("td", {}, el("button", { type: "button", class: "link clip", title: "Show this route's decisions", onclick: () => filterBy("q", r.route) }, clean(r.route))),
        state.host ? null : el("td", { class: "opt" }, el("span", { class: "clip" }, clean(r.host))),
        el("td", { class: "num" }, fmt(r.cost)),
        el("td", { class: "num nowrap" }, ms(r.ms)),
        el("td", { class: "num nowrap opt" }, ms(r.host_ms)),
        el("td", { class: "num opt" }, fmt(r.requests))))))));
  }

  // ---- bans and status -------------------------------------------------------

  function renderBans() {
    const bans = state.bans;
    if (!bans.length) {
      empty($("bans"), "No active bans.", "tempeh ctl ban <ip|cidr|ja4|swarm> -ttl 1h -reason \"...\" adds one.");
      return;
    }
    const pages = Math.ceil(bans.length / BAN_PAGE);
    state.banPage = Math.min(state.banPage, pages - 1);
    const start = state.banPage * BAN_PAGE;
    const shown = bans.slice(start, start + BAN_PAGE);
    const go = (n) => () => { state.banPage = n; renderBans(); };
    full($("bans"),
      el("div", { class: "table-wrap" }, el("table", {},
        el("thead", {}, el("tr", {}, el("th", { scope: "col" }, "kind"), el("th", { scope: "col" }, "value"),
          el("th", { scope: "col", class: "opt" }, "reason"), el("th", { scope: "col", class: "num" }, "hits"),
          el("th", { scope: "col", class: "opt" }, "created"), el("th", { scope: "col" }, "expires"))),
        el("tbody", {}, shown.map((b) => el("tr", {},
          el("td", {}, b.kind),
          el("td", {}, b.kind === "ip" ? el("button", { type: "button", class: "link", onclick: () => filterBy("ip", b.value) }, clean(b.value))
            : b.kind === "swarm" ? el("button", { type: "button", class: "link", title: "Show this swarm's decisions", onclick: () => filterBy("q", b.value.split("@")[0]) }, clean(b.value)) : clean(b.value)),
          el("td", { class: "opt" }, clean(b.reason || "")),
          el("td", { class: "num" }, fmt(b.hits)),
          el("td", { class: "opt nowrap" }, el("time", { datetime: b.created }, relative(b.created))),
          el("td", { class: "nowrap" }, b.expires ? el("time", { datetime: b.expires, title: stamp(b.expires) }, relative(b.expires)) : "never")))))),
      pages > 1 ? pager("Ban pages", start + 1, start + shown.length, bans.length,
        state.banPage > 0 ? go(state.banPage - 1) : null,
        state.banPage < pages - 1 ? go(state.banPage + 1) : null) : null);
  }

  function renderStatus(s) {
    $("uptime").textContent = "up " + s.uptime + (s.node ? " on worker " + clean(s.node) : "");
    state.challenges = s.thresholds.challenge > 0 || (s.counters && s.counters.challenged > 0);
    const rules = Object.entries(s.rules || {}).sort();
    const total = rules.reduce((a, [, n]) => a + n, 0);
    const item = (k, v) => el("div", {}, el("dt", {}, k), el("dd", {}, v));
    full($("status"),
      item("rules loaded", fmt(total) + (rules.length ? " (" + rules.map(([k, n]) => k + " " + n).join(", ") + ")" : "")),
      item("thresholds", (s.thresholds.challenge ? "challenge at " + s.thresholds.challenge + ", " : "") +
        "tarpit at " + s.thresholds.tarpit + ", block at " + s.thresholds.block),
      s.nodes ? item("workers", s.nodes.map(worker).join(", ")) : null,
      item(s.node ? "tracked clients on " + clean(s.node) : "tracked clients", fmt(s.tracked_clients)),
      item("active bans", fmt(s.bans)),
      s.events_dropped ? item("events dropped", fmt(s.events_dropped)) : null);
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
  function worker(n) {
    const name = n.name ? clean(n.name) : "unnamed";
    if (n.self) return name + " (this page)";
    if (n.up === true) return name + " (running)";
    if (n.up === false) return name + " (stopped, last decision " + relative(n.last_event) + ")";
    return name;
  }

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
  const tester = { kind: "sigma", against: "traffic", busy: false, drafts: { sigma: "", policy: "" }, request: "" };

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
      full($("test-result"), body.probe ? probeResult(body.probe, !!payload.rule.trim()) : trafficResult(body));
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
    return el("p", { class: "meta" }, clean([m.id, m.title, m.level, m.action === "score" ? "+" + m.score : m.action,
      m.phase === "response" ? "after the response" : null].filter(Boolean).join(" · ")));
  }

  function trafficResult(res) {
    const inMemory = res.source === "memory";
    const workers = (res.samples || []).some((m) => m.node);
    const when = (t) => inMemory ? clock(t) : new Date(t).toLocaleString([], { month: "2-digit", day: "2-digit", hour: "2-digit", minute: "2-digit", hour12: false });
    const rows = (res.samples || []).map((m) => el("tr", inMemory ? { class: "pick", onclick: () => { selectEvent(m.id); $("h-decisions").scrollIntoView({ block: "start" }); } } : {},
      el("td", { class: "nowrap num", title: stamp(m.time) }, when(m.time)),
      workers ? el("td", { class: "opt" }, clean(m.node || "")) : null,
      el("td", { class: "opt" }, el("span", { class: "clip clip--client", title: clean(m.client_ip) }, clean(m.client_ip))),
      el("td", { class: "req" }, el("span", { class: "clip", title: clean(m.method + " " + m.host + m.uri) }, clean(m.method + " " + m.uri))),
      el("td", { class: "num opt" }, m.status ? String(m.status) : ""),
      el("td", { class: "nowrap act-" + m.recorded_action }, m.recorded_action)));
    return el("div", { class: "well" },
      el("p", { class: "verdict" }, fmt(res.matched) + " of " + fmt(res.checked) + " requests match"),
      ruleLine(res.rule),
      el("p", { class: "meta" }, inMemory ? "From the requests in memory."
        : "From the event logs of every worker, " + $("test-since").selectedOptions[0].textContent.replace("logs: ", "") + "."),
      res.partial ? el("p", { class: "flag-note" }, "Only part of the logs could be read; the counts are a lower bound.") : null,
      rows.length ? [
        el("h3", { class: "trace-head" }, rows.length < res.matched ? "The newest " + rows.length : "Matching requests"),
        el("div", { class: "table-wrap tester__matches" }, el("table", {},
          el("thead", {}, el("tr", {}, el("th", { scope: "col" }, "time"), workers ? el("th", { scope: "col", class: "opt" }, "worker") : null,
            el("th", { scope: "col", class: "opt" }, "client"), el("th", { scope: "col" }, "request"), el("th", { scope: "col", class: "num opt" }, "status"),
            el("th", { scope: "col" }, "was"))),
          el("tbody", {}, rows))),
        inMemory ? el("p", { class: "meta" }, "Pick one to see its trace beside the decisions.") : null,
      ] : null,
      el("p", { class: "meta tester__note" }, clean(res.note)));
  }

  function probeResult(p, withRule) {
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
    if (r.body && r.body.type) facts.push(["body", clean(bodySummary(r.body))]);
    const would = ["With the loaded rules, tempeh would ", el("span", { class: "act-" + d.action }, d.action), " it, score " + d.score + "."];
    return el("div", { class: "well" },
      verdict,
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
    $("test-form").addEventListener("submit", runTest);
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
  const PAGE_TEXTS = [
    ["title", "challenge: heading", 1, 200],
    ["message", "challenge: message (a blank line starts a paragraph)", 3, 2000],
    ["blocked_title", "blocked: heading", 1, 200],
    ["blocked_message", "blocked: message", 3, 2000],
    ["reference", "label of the request id", 1, 50],
    ["noscript", "challenge: JavaScript is off", 2, 500],
    ["no_cookies", "challenge: the cookie did not stick", 2, 500],
    ["failed", "challenge: the browser could not be verified", 2, 500],
    ["unreachable", "challenge: the answer could not be sent", 2, 500],
    ["not_found_title", "error 404, 410: heading", 1, 200],
    ["not_found_message", "error 404, 410: message", 3, 2000],
    ["denied_title", "error 403: heading", 1, 200],
    ["denied_message", "error 403: message", 3, 2000],
    ["unavailable_title", "error 502, 503, 504: heading", 1, 200],
    ["unavailable_message", "error 502, 503, 504: message", 3, 2000],
    ["server_error_title", "other 5xx errors: heading", 1, 200],
    ["server_error_message", "other 5xx errors: message", 3, 2000],
    ["error_title", "other 4xx errors: heading", 1, 200],
    ["error_message", "other 4xx errors: message", 3, 2000],
    ["home", "4xx errors: link to the start page", 1, 100],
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
    $("pages-fields").replaceChildren(
      el("div", { class: "field-row" },
        pageField("site name", text("pf-site", () => d.site_name, (v) => { d.site_name = v; }, 100, 1)),
        pageField("language", text("pf-lang", () => d.lang, (v) => { d.lang = v; }, 35, 1)),
        pageField("font", font)),
      pageField("translate", translate),
      el("p", { class: "meta" }, "Texts left as they are come in tempeh's translations; texts you change stay as written. Your own translations: pages.translations in tempeh.yaml."),
      el("p", { class: "meta" }, r.logo ? ["Logo: ", el("code", {}, clean(r.logo)), ". Logos are files: set pages.logo in tempeh.yaml."]
        : "No logo. Logos are files: set pages.logo in tempeh.yaml (PNG, JPEG, GIF, WebP or SVG, up to 64 KB)."),
      colors,
      ...PAGE_TEXTS.map(([k, label, rows, max]) => pageField(label, text("pf-" + k, () => d.texts[k], (v) => { d.texts[k] = v; }, max, rows))),
      el("div", { class: "field" }, el("span", { class: "field__label" }, "links at the foot (http, https or mailto)"), links));
  }

  function renderPageHosts() {
    if (!pages.rep) return;
    const hosts = [...new Set([...pages.rep.hosts, ...(state.knownHosts || []), ...(pages.host ? [pages.host] : [])])];
    $("pages-host").replaceChildren(el("option", { value: "" }, "all hosts"),
      ...hosts.map((h) => el("option", { value: h, selected: h === pages.host }, clean(h) + (pages.rep.hosts.includes(h) ? " (own entry)" : ""))));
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
    $("pages-status").addEventListener("change", (ev) => { pages.status = ev.target.value; previewPages(); });
    for (const b of document.querySelectorAll("[data-page]")) {
      b.addEventListener("click", () => {
        pages.page = b.dataset.page;
        for (const x of document.querySelectorAll("[data-page]")) x.setAttribute("aria-pressed", String(x === b));
        $("pages-status").hidden = pages.page !== "error";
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
    skeleton($("pages-fields"), 6);
    loadPages("");
  }

  // ---- refresh loop ----------------------------------------------------------

  async function refresh() {
    clearTimeout(state.timer);
    const statsPath = "api/stats?window=" + state.window + "&top=10";
    const [status, stats, rules, bans, overall, swarms, costs] = await Promise.allSettled([
      api("api/status"),
      api(statsPath + (state.host ? "&host=" + encodeURIComponent(state.host) : "")),
      api("api/rules"),
      api("api/bans"),
      state.host ? api(statsPath) : null, // for the host picker
      api("api/swarms?top=50" + (state.host ? "&host=" + encodeURIComponent(state.host) : "")),
      api("api/costs?top=15" + (state.host ? "&host=" + encodeURIComponent(state.host) : "")),
    ]);
    const all = state.host ? overall : stats;
    if (all.status === "fulfilled" && all.value) renderHosts(all.value);
    if (rules.status === "fulfilled") state.rules = new Map((rules.value || []).map((r) => [r.id, r.title || r.id]));
    if (status.status === "fulfilled") renderStatus(status.value);
    if (stats.status === "fulfilled") {
      renderTotals(stats.value);
      renderCharts(stats.value);
      renderTops(stats.value);
    } else {
      for (const id of ["totals", "charts", "tops"]) failed($(id), "api/stats", stats.reason);
    }
    if (swarms.status === "fulfilled") {
      renderSwarms(swarms.value);
    } else if (/disabled/.test(swarms.reason.message)) {
      $("swarms-meta").textContent = "";
      empty($("swarms"), "Swarms are off.", "swarms.enabled in tempeh.yaml groups clients that look alike.");
    } else {
      failed($("swarms"), "api/swarms", swarms.reason);
    }
    if (costs.status === "fulfilled") {
      renderRoutes(costs.value);
    } else if (/off/.test(costs.reason.message)) {
      $("routes-meta").textContent = "";
      empty($("routes"), "Cost learning is off.", "costs.learn in tempeh.yaml measures what each route costs the upstream.");
    } else {
      failed($("routes"), "api/costs", costs.reason);
    }
    if (bans.status === "fulfilled") {
      state.bans = bans.value || [];
      renderBans();
    } else {
      failed($("bans"), "api/bans", bans.reason);
    }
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
    skeleton($("swarms"), 3);
    skeleton($("routes"), 3);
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
      resetPaging();
      syncURL();
      renderTabs();
      skeleton($("ledger"), 8);
      loadEvents();
    });
  }
  $("host").addEventListener("change", (ev) => pickHost(ev.target.value));
  const search = $("q");
  search.value = state.q;
  let typing = 0;
  search.addEventListener("input", () => {
    clearTimeout(typing);
    typing = setTimeout(() => {
      const v = search.value.trim().slice(0, 200);
      if (v === state.q) return;
      state.q = v;
      state.event = "";
      resetPaging();
      syncURL();
      skeleton($("ledger"), 8);
      loadEvents();
    }, 300);
  });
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
  initTester();
  initPages();
  loadingAll();
  refresh();
})();
