// The overview's world map: the world in dots (map.js), each country's
// dots in a step of one hue by the requests it sent in the window, on a
// log scale; a hover names the country and its count, a click shows its
// decisions. It zooms (the buttons, the wheel, a pinch) from the
// world to 8 times, where finer grids (world-1.js, world-05.js) load as
// they are needed, and a drag moves it. Countries whose count grew since
// the last update pulse once, from the real difference; nothing moves with
// prefers-reduced-motion, and nothing is drawn while nothing changes. The
// table under it (app.js) holds every count as text, for keyboards and
// screen readers.
import { COLS, ROWS, land } from "./map.js";
import { CODES, OWNER, SPOTS } from "./countries.js";

// tr is a text in the page's language (i18n.js, loaded before this module).
const tr = (self.tempehI18n && self.tempehI18n.t) || ((s, v) => (v ? s.replace(/\{(\w+)\}/g, (m, k) => (k in v ? String(v[k]) : m)) : s));
const LOC = (self.tempehI18n && self.tempehI18n.locale) || "en"; // numbers and dates in the language shown
const STEPS = 5; // --map-1 .. --map-5; --map-0 is a country with none
const MAX_ZOOM = 8;
const still = matchMedia("(prefers-reduced-motion: reduce)");

// A grid of the world: cols by rows cells over the same extent, owner the
// country index of each (0: the sea), lands the cells that are someone's,
// spots the countries too small for a cell, at their label point.
function grid(cols, rows, owner, spots) {
  const lands = [];
  const cellsOf = new Map();
  for (let i = 0; i < owner.length; i++) {
    const k = owner[i];
    if (!k) continue;
    lands.push(i);
    if (!cellsOf.has(k)) cellsOf.set(k, []);
    cellsOf.get(k).push(i);
  }
  return { cols, rows, owner, lands: Int32Array.from(lands), cellsOf, spots: new Map(spots.map(([code, c, r]) => [CODES.indexOf(code), [c, r]])) };
}

function baseGrid() {
  const owner = new Uint8Array(COLS * ROWS);
  const own = Uint8Array.from(atob(OWNER), (c) => c.charCodeAt(0));
  land().forEach(([c, r], i) => { owner[r * COLS + c] = own[i]; });
  return grid(COLS, ROWS, owner, SPOTS);
}

// fineGrid decodes a finer grid's runs: varint pairs of country and length.
function fineGrid(m) {
  const bytes = Uint8Array.from(atob(m.RUNS), (c) => c.charCodeAt(0));
  const owner = new Uint8Array(m.COLS * m.ROWS);
  let at = 0, i = 0;
  const varint = () => {
    let v = 0, shift = 0, b;
    do { b = bytes[i++]; v += (b & 0x7f) * 2 ** shift; shift += 7; } while (b & 0x80);
    return v;
  };
  while (i < bytes.length && at < owner.length) {
    const k = varint(), n = varint();
    if (k) owner.fill(k, at, Math.min(owner.length, at + n));
    at += n;
  }
  return grid(m.COLS, m.ROWS, owner, m.SPOTS);
}

// worldMap draws into box (an empty element) and returns update(counts,
// key) to give it the countries' counts: [{key, count}].
export function worldMap(box, { name, flag, pick }) {
  const css = getComputedStyle(document.documentElement);
  const token = (n) => css.getPropertyValue(n).trim();
  const ink = { steps: Array.from({ length: STEPS + 1 }, (_, i) => token(`--map-${i}`)), hot: token("--color-ink"), pulse: token("--color-accent") };

  // The grids by zoom: the world's own below 2 times, 1 degree to 4, half a
  // degree past it; a finer one loads once it is first needed.
  const grids = [baseGrid(), null, null];
  const loading = [null, null, null], failed = [0, 0, 0];
  const sources = [null, "./world-1.js", "./world-05.js"];
  // The grid is the finest whose cells stay at least FINEST pixels on the
  // screen: the larger the map (maximized, a wide screen), the finer from
  // the start, and zooming in makes the dots larger until the next grid
  // takes over. By zoom alone, every doubling met a grid twice as fine and
  // the dots never changed.
  const FINEST = 2.4, colsOf = [COLS, 360, 720]; // 2.4: a maximized map has the finest at the whole world, and each zoom grows its dots
  function gridFor(zoom) {
    const want = (W * zoom) / colsOf[2] >= FINEST ? 2 : (W * zoom) / colsOf[1] >= FINEST ? 1 : 0;
    for (let g = want; g > 0; g--) {
      if (grids[g]) return grids[g];
      // One load at a time; after a failure, again in 30 s, not on every hover.
      if (!loading[g] && Date.now() >= (failed[g] || 0)) loading[g] = import(sources[g]).then((m) => { grids[g] = fineGrid(m); draw(); }).catch(() => { loading[g] = null; failed[g] = Date.now() + 30000; });
    }
    return grids[0];
  }

  const stage = document.createElement("div");
  stage.className = "worldmap__stage";
  stage.setAttribute("role", "img");
  const base = document.createElement("canvas");
  const live = document.createElement("canvas");
  const tip = document.createElement("div");
  tip.className = "worldmap__tip";
  tip.hidden = true;
  stage.append(base, live, tip);
  const zoomIn = button(tr("Zoom in"), "M7.25 3h1.5v4.25H13v1.5H8.75V13h-1.5V8.75H3v-1.5h4.25z");
  const zoomOut = button(tr("Zoom out"), "M3 7.25h10v1.5H3z");
  // The whole world as a globe; the four corners are the maximize's, as
  // everywhere else.
  // drawn in lines: the outline, one meridian and the equator across.
  const whole = button(tr("The whole world"), "M8 2.25a5.75 5.75 0 1 0 0 11.5A5.75 5.75 0 0 0 8 2.25zM8 2.25C6.4 3.7 5.6 5.8 5.6 8s.8 4.3 2.4 5.75C9.6 12.3 10.4 10.2 10.4 8S9.6 3.7 8 2.25zM2.25 8h11.5", true);
  const WIDE = "M2 2h4v1.5H3.5V6H2zm8 0h4v4h-1.5V3.5H10zM2 10h1.5v2.5H6V14H2zm10.5 0H14v4h-4v-1.5h2.5z";
  const NARROW = "M4.5 2H6v4H2V4.5h2.5zM10 2h1.5v2.5H14V6h-4zM2 10h4v4H4.5v-2.5H2zm8 0h4v1.5h-2.5V14H10z";
  const wide = button(tr("The map alone, over everything"), WIDE);
  wide.classList.add("worldmap__wide");
  const controls = document.createElement("div");
  controls.className = "worldmap__zoom";
  controls.append(zoomIn, zoomOut, whole, wide);
  // Maximized, the map is all there is: it leaves the page for a layer
  // over everything, as large as the window lets it be, the rest of the
  // page inert behind it. Escape or the corners bring it back to its place.
  const home = document.createComment("the world map's place");
  let overlaid = false;
  function overlay(on) {
    if (on === overlaid) return;
    overlaid = on;
    if (on) {
      box.before(home);
      document.body.append(box);
      for (const n of document.body.children) if (n !== box && n.tagName !== "SCRIPT") n.inert = true;
      box.classList.add("worldmap--overlay");
      box.setAttribute("role", "dialog");
      box.setAttribute("aria-modal", "true");
      box.setAttribute("aria-label", tr("The world map"));
      document.documentElement.classList.add("has-overlay");
    } else {
      for (const n of document.body.children) n.inert = false;
      home.replaceWith(box);
      box.classList.remove("worldmap--overlay");
      for (const a of ["role", "aria-modal", "aria-label"]) box.removeAttribute(a);
      document.documentElement.classList.remove("has-overlay");
    }
    wide.setAttribute("aria-pressed", String(on));
    const label = on ? tr("Back to the page") : tr("The map alone, over everything");
    wide.setAttribute("aria-label", label);
    wide.title = label;
    wide.querySelector("path").setAttribute("d", on ? NARROW : WIDE);
    layout();
    wide.focus({ preventScroll: true }); // moving the node took the focus
  }
  wide.addEventListener("click", () => overlay(!overlaid));
  document.addEventListener("keydown", (ev) => { if (overlaid && ev.key === "Escape") { ev.preventDefault(); overlay(false); } });
  const legend = document.createElement("div");
  legend.className = "worldmap__legend";
  box.replaceChildren(stage, controls, legend);

  let W = 0, H = 0, dpr = 1;
  let zoom = 1, vx = 0, vy = 0; // the view: its zoom, and its top left in the world's own pixels
  let counts = new Map(), prev = null, max = 0, total = 0, hover = 0, shown = 0, scope = "";
  const pulses = [];
  let frame = 0;

  // step is the shade of a count: 0 for none, else 1 to STEPS on a log scale up to the most.
  const step = (n) => n <= 0 || !max ? 0 : Math.min(STEPS, Math.max(1, Math.ceil((STEPS * Math.log1p(n)) / Math.log1p(max))));
  // A point of the world (its own pixels, at zoom 1) on the screen, and back.
  const sx = (x) => (x - vx) * zoom, sy = (y) => (y - vy) * zoom;
  const wx = (x) => vx + x / zoom, wy = (y) => vy + y / zoom;

  function button(label, path, lines) {
    const b = document.createElement("button");
    b.type = "button";
    b.className = "btn btn--icon";
    b.setAttribute("aria-label", label);
    b.title = label;
    const s = document.createElementNS("http://www.w3.org/2000/svg", "svg");
    s.setAttribute("class", "icon"); s.setAttribute("viewBox", "0 0 16 16"); s.setAttribute("width", "16"); s.setAttribute("height", "16");
    s.setAttribute("aria-hidden", "true"); s.setAttribute("focusable", "false");
    const p = document.createElementNS("http://www.w3.org/2000/svg", "path");
    p.setAttribute("d", path);
    p.setAttribute("fill-rule", "evenodd"); // rings and outlines keep their holes
    if (lines) p.setAttribute("class", "icon__line");
    s.append(p);
    b.append(s);
    return b;
  }

  function layout() {
    let w = box.clientWidth;
    if (!w) return false; // hidden: the next size change lays it out
    if (overlaid) {
      // Over everything: as wide as the window, unless its height says
      // less; the controls and the legend keep their room.
      const cs = getComputedStyle(box);
      const free = box.clientHeight - parseFloat(cs.paddingTop) - parseFloat(cs.paddingBottom) - legend.offsetHeight - 16;
      w = Math.min(w - parseFloat(cs.paddingLeft) - parseFloat(cs.paddingRight), Math.floor((free * COLS) / ROWS));
      stage.style.width = w + "px";
    } else {
      stage.style.width = "";
    }
    if (W) { vx *= w / W; vy *= w / W; } // the same place, at the new size
    W = w; H = Math.round((ROWS * W) / COLS); dpr = Math.min(devicePixelRatio || 1, 2);
    for (const c of [base, live]) {
      c.width = Math.round(W * dpr); c.height = Math.round(H * dpr);
      c.style.height = H + "px";
    }
    clampView();
    draw();
    return true;
  }

  function clampView() {
    vx = Math.min(Math.max(0, vx), W - W / zoom);
    vy = Math.min(Math.max(0, vy), H - H / zoom);
    box.classList.toggle("is-zoomed", zoom > 1);
    zoomIn.setAttribute("aria-disabled", String(zoom >= MAX_ZOOM));
    for (const b of [zoomOut, whole]) b.setAttribute("aria-disabled", String(zoom <= 1));
  }

  // draw paints every dot in view in its country's step; the hovered country in ink.
  function draw() {
    if (!W) return;
    const g = base.getContext("2d");
    g.setTransform(dpr, 0, 0, dpr, 0, 0);
    g.clearRect(0, 0, W, H);
    const grid = gridFor(zoom);
    const p1 = W / grid.cols, p = p1 * zoom; // a cell: in the world's own pixels, on the screen
    const s = Math.max(1.5, p * 0.42);
    for (const i of grid.lands) {
      const x = sx(((i % grid.cols) + 0.5) * p1), y = sy((((i / grid.cols) | 0) + 0.5) * p1);
      if (x < -s || x > W + s || y < -s || y > H + s) continue;
      const k = grid.owner[i];
      g.fillStyle = k === hover ? ink.hot : ink.steps[step(counts.get(k) || 0)];
      g.fillRect(x - s / 2, y - s / 2, s, s);
    }
    for (const [k, [c, r]] of grid.spots) { // the small ones: a round dot where they are
      const n = counts.get(k) || 0;
      if (!n && k !== hover) continue;
      g.fillStyle = k === hover ? ink.hot : ink.steps[step(n)];
      g.beginPath(); g.arc(sx(c * p1), sy(r * p1), Math.max(2, p * 0.32), 0, 2 * Math.PI); g.fill();
    }
  }

  // firstOf is the smallest whole count drawn in step i, or 0 when none is:
  // the legend says what the shading does, taken from step() itself.
  function firstOf(i) {
    let n = Math.max(1, Math.floor(Math.expm1(((i - 1) / STEPS) * Math.log1p(max))));
    while (n > 1 && step(n - 1) >= i) n--;
    while (n <= max && step(n) < i) n++;
    return n <= max && step(n) === i ? n : 0;
  }

  // The legend: the steps, fewer to more, with the counts they start at; how to zoom.
  function drawLegend() {
    const items = [];
    for (let i = 1; max && i <= STEPS; i++) {
      const start = firstOf(i);
      if (!start) continue; // no whole count falls in it (few requests)
      const sw = document.createElement("span");
      sw.className = "worldmap__step";
      sw.style.setProperty("--step", `var(--map-${i})`);
      const lab = document.createElement("span");
      lab.className = "worldmap__from";
      lab.textContent = start.toLocaleString(LOC);
      const it = document.createElement("span");
      it.className = "worldmap__item";
      it.append(sw, lab);
      items.push(it);
    }
    const head = document.createElement("span");
    head.textContent = tr("requests, at least");
    const how = document.createElement("span");
    how.className = "worldmap__how";
    how.textContent = tr("the wheel or two fingers zoom, a drag moves");
    legend.replaceChildren(...(items.length ? [head, ...items] : []), how);
  }

  // countryAt finds the country under a point of the screen: the nearest
  // spot with requests if the point is on its drawn dot (a few px more), or
  // near it over the sea; else the cell's country. A spot never takes a
  // click from the land of its neighbour.
  function countryAt(x, y) {
    const grid = gridFor(zoom), p1 = W / grid.cols, p = p1 * zoom;
    const c = Math.floor(wx(x) / p1), r = Math.floor(wy(y) / p1);
    const own = c >= 0 && c < grid.cols && r >= 0 && r < grid.rows ? grid.owner[r * grid.cols + c] : 0;
    const reach = own ? Math.max(2, p * 0.32) + 3 : Math.max(8, p * 0.9);
    let best = 0, near = Infinity;
    for (const [k, [sc, sr]] of grid.spots) {
      if (!(counts.get(k) || 0)) continue;
      const d = Math.hypot(x - sx(sc * p1), y - sy(sr * p1));
      if (d <= reach && d < near) { best = k; near = d; }
    }
    return best || own;
  }

  // showTip names the country under the pointer: its count first, then its
  // flag and name. It is made again only when what it says changes; a move
  // only moves it.
  let said = "";
  function showTip(k, x, y) {
    if (!k) { tip.hidden = true; said = ""; return; }
    const code = CODES[k], n = counts.get(k) || 0;
    const now = `${k} ${n} ${total} ${touch}`;
    if (now !== said || tip.hidden) {
      said = now;
      const v = document.createElement("strong");
      v.textContent = n ? n.toLocaleString(LOC) + (total ? ` (${Math.round((100 * n) / total) || "<1"}%)` : "") : tr("no requests");
      const l = document.createElement("span");
      l.className = "worldmap__name";
      l.append(...[flag ? flag(code) : null, name(code) + " " + code].filter(Boolean));
      const more = touch && n ? document.createElement("span") : null;
      if (more) { more.className = "worldmap__hint"; more.textContent = tr("tap again for its decisions"); }
      tip.replaceChildren(...[v, l, more].filter(Boolean));
    }
    tip.hidden = false;
    const tw = tip.offsetWidth, th = tip.offsetHeight;
    tip.style.transform = `translate(${Math.max(0, Math.min(x + 12, W - tw))}px, ${Math.max(0, y - th - 12)}px)`;
  }

  // zoomTo sets the zoom, keeping the point (x, y) of the screen where it is.
  function zoomTo(z, x = W / 2, y = H / 2) {
    z = Math.min(MAX_ZOOM, Math.max(1, z));
    if (z === zoom) return;
    const px = wx(x), py = wy(y);
    zoom = z; vx = px - x / zoom; vy = py - y / zoom;
    moved();
  }
  function panBy(dx, dy) { // in screen pixels
    vx -= dx / zoom; vy -= dy / zoom;
    moved();
  }
  // moved redraws a view that changed: no country stays named or inked.
  function moved() {
    clampView();
    tip.hidden = true; shown = 0; hover = 0;
    draw();
    if (!frame && pulses.length) frame = requestAnimationFrame(tick);
    else if (!pulses.length) live.getContext("2d").clearRect(0, 0, live.width, live.height);
  }
  // The buttons say they are off with aria-disabled, and keep the focus.
  const off = (b) => b.getAttribute("aria-disabled") === "true";
  zoomIn.addEventListener("click", () => { if (!off(zoomIn)) zoomTo(zoom * 2); });
  zoomOut.addEventListener("click", () => { if (!off(zoomOut)) zoomTo(zoom / 2); });
  whole.addEventListener("click", () => { if (!off(whole)) zoomTo(1); });
  controls.addEventListener("keydown", (ev) => { // arrows move a zoomed map
    const d = { ArrowLeft: [1, 0], ArrowRight: [-1, 0], ArrowUp: [0, 1], ArrowDown: [0, -1] }[ev.key];
    if (!d || zoom <= 1) return;
    ev.preventDefault();
    panBy(d[0] * W * 0.1, d[1] * H * 0.1);
  });
  // The wheel zooms where the pointer is (a trackpad's pinch comes as the
  // wheel with ctrl). Out at the whole world, or in at the closest, it lets
  // the page scroll on, so the map never holds the page.
  live.addEventListener("wheel", (ev) => {
    const dy = ev.deltaY * (ev.deltaMode === 1 ? 16 : ev.deltaMode === 2 ? H : 1); // lines and pages as pixels
    if (!dy || (dy > 0 && zoom <= 1) || (dy < 0 && zoom >= MAX_ZOOM)) return;
    ev.preventDefault();
    const b = live.getBoundingClientRect();
    zoomTo(zoom * Math.exp(-dy * (ev.ctrlKey ? 0.01 : 0.002)), ev.clientX - b.left, ev.clientY - b.top);
  }, { passive: false });
  // Safari's own pinch would zoom the page instead of the map.
  for (const t of ["gesturestart", "gesturechange"]) stage.addEventListener(t, (ev) => ev.preventDefault());

  // Pointers: one drags a zoomed map once it moved a few pixels from where
  // it pressed, two pinch it with the world point between them held under
  // them; a press that did not drag is a click. Every pointer is captured,
  // so one released off the map still ends. A finger shows no hover: its
  // first tap names the country, a second on the same one shows its
  // decisions.
  const down = new Map(); // pointer id -> {start, last}
  let touch = false, dragged = false, pinch = null;
  const local = (ev) => { const b = live.getBoundingClientRect(); return [ev.clientX - b.left, ev.clientY - b.top]; };
  // repinch starts a pinch from the two pointers down now, or ends it.
  function repinch() {
    if (down.size !== 2) { pinch = null; return; }
    const [a, b] = [...down.values()].map((p) => p.last);
    const mid = [(a[0] + b[0]) / 2, (a[1] + b[1]) / 2];
    pinch = { dist: Math.hypot(a[0] - b[0], a[1] - b[1]) || 1, zoom, at: [wx(mid[0]), wy(mid[1])] };
  }
  live.addEventListener("pointerdown", (ev) => {
    touch = ev.pointerType === "touch" || ev.pointerType === "pen";
    const p = local(ev);
    down.set(ev.pointerId, { start: p, last: p, screenY: ev.clientY, startScreenY: ev.clientY });
    dragged = false;
    live.setPointerCapture(ev.pointerId);
    repinch();
  });
  live.addEventListener("pointermove", (ev) => {
    if (ev.pointerType === "mouse") touch = false;
    const [x, y] = local(ev);
    const p = down.get(ev.pointerId);
    if (p && ev.pointerType === "mouse" && !ev.buttons) { down.delete(ev.pointerId); repinch(); } // its release went elsewhere
    else if (p) {
      const last = p.last;
      p.last = [x, y];
      if (down.size === 2 && pinch) {
        const [a, b] = [...down.values()].map((q) => q.last);
        const mid = [(a[0] + b[0]) / 2, (a[1] + b[1]) / 2];
        zoom = Math.min(MAX_ZOOM, Math.max(1, pinch.zoom * (Math.hypot(a[0] - b[0], a[1] - b[1]) / pinch.dist)));
        vx = pinch.at[0] - mid[0] / zoom; vy = pinch.at[1] - mid[1] / zoom; // the point stays between the fingers
        dragged = true;
        moved();
        return;
      }
      // The map takes every touch, so a pinch is its own from the first
      // finger; one finger at the whole world still scrolls the page.
      if (down.size === 1 && zoom <= 1 && touch) {
        const by = p.screenY - ev.clientY;
        p.screenY = ev.clientY;
        // measured on the screen: the map moves with the page
        if (dragged || Math.abs(ev.clientY - p.startScreenY) > 8) { dragged = true; tip.hidden = true; window.scrollBy(0, by); }
        return;
      }
      if (down.size === 1 && zoom > 1 && (dragged || Math.hypot(x - p.start[0], y - p.start[1]) > (touch ? 8 : 4))) {
        dragged = true;
        panBy(x - last[0], y - last[1]);
        return;
      }
    }
    if (touch || dragged) return;
    const k = countryAt(x, y);
    live.style.cursor = zoom > 1 ? (k && counts.get(k) ? "pointer" : "grab") : k && counts.get(k) ? "pointer" : "";
    if (k !== hover) { hover = k; draw(); }
    showTip(k, x, y);
  });
  const up = (ev) => {
    down.delete(ev.pointerId);
    repinch();
  };
  live.addEventListener("pointerup", up);
  live.addEventListener("pointercancel", up);
  live.addEventListener("lostpointercapture", up);
  live.addEventListener("pointerleave", (ev) => { if (ev.pointerType !== "mouse" || down.size) return; hover = 0; shown = 0; tip.hidden = true; draw(); });
  live.addEventListener("click", (ev) => {
    if (dragged) { dragged = false; return; } // the end of a drag or a pinch
    const [x, y] = local(ev);
    const k = countryAt(x, y);
    if (touch && k !== shown) {
      shown = k; hover = k; draw(); showTip(k, x, y);
      return;
    }
    if (k && counts.get(k)) pick(CODES[k]);
  });

  // pulse rings a dot of each country that sent more since the last update,
  // spread over the time until the next one (as long as the last gap, ten
  // seconds at most: live updates come every second, the full refresh
  // every fifteen); a few at most per country, and none for a country
  // whose rings are still to come, so a busy one does not crowd out a new
  // one. A pulse keeps its place in the world while the map zooms and moves.
  let lastPulse = 0;
  function pulse(grew) {
    if (still.matches || !W) return;
    const now = performance.now(), grid = gridFor(zoom), p1 = W / grid.cols;
    const spread = lastPulse ? Math.min(10000, Math.max(300, now - lastPulse)) : 10000;
    lastPulse = now;
    const waiting = new Set(pulses.filter((q) => q.t0 > now).map((q) => q.k));
    for (const [k, d] of grew) {
      const cells = grid.cellsOf.get(k);
      const spot = grid.spots.get(k);
      if ((!cells && !spot) || waiting.has(k)) continue;
      const n = Math.min(3, 1 + Math.floor(Math.log10(d)));
      for (let i = 0; i < n && pulses.length < 60; i++) {
        const c = cells ? cells[Math.floor(Math.random() * cells.length)] : -1;
        const x = cells ? ((c % grid.cols) + 0.5) * p1 : spot[0] * p1, y = cells ? (((c / grid.cols) | 0) + 0.5) * p1 : spot[1] * p1;
        pulses.push({ k, x: x / W, y: y / W, t0: now + Math.random() * spread }); // as fractions of the width: a resize keeps them
      }
    }
    if (pulses.length && !frame) frame = requestAnimationFrame(tick);
  }

  function tick(now) {
    frame = 0;
    const g = live.getContext("2d");
    g.setTransform(dpr, 0, 0, dpr, 0, 0);
    g.clearRect(0, 0, W, H);
    g.strokeStyle = ink.pulse;
    g.lineWidth = 1.25;
    const p = (W / COLS) * zoom;
    for (let i = pulses.length - 1; i >= 0; i--) {
      const q = (now - pulses[i].t0) / 1400;
      if (q >= 1) { pulses.splice(i, 1); continue; }
      if (q < 0) continue;
      const x = sx(pulses[i].x * W), y = sy(pulses[i].y * W), rad = Math.min(p, 24) * (0.5 + q * 2.2);
      g.globalAlpha = 1 - q;
      g.strokeRect(x - rad, y - rad, rad * 2, rad * 2);
    }
    g.globalAlpha = 1;
    if (pulses.length && !document.hidden) frame = requestAnimationFrame(tick);
  }
  document.addEventListener("visibilitychange", () => {
    if (!document.hidden && pulses.length && !frame) frame = requestAnimationFrame(tick);
  });

  new ResizeObserver(() => { if (box.clientWidth !== W) layout(); }).observe(box);
  clampView();

  // update takes the countries' counts; key names what they are of (the
  // window and host), so a change of either redraws without a pulse. A
  // share is of every request with a country, those the map cannot place
  // (Tor, a code it does not know) included; it returns those.
  const update = function (list, key) {
    const next = new Map(), unplaced = [];
    let all = 0;
    for (const { key: code, count } of list || []) {
      all += count;
      const k = CODES.indexOf(code);
      if (k > 0) next.set(k, count);
      else unplaced.push({ key: code, count });
    }
    const grew = [];
    if (prev && key === scope) for (const [k, n] of next) if (n > (prev.get(k) || 0)) grew.push([k, n - (prev.get(k) || 0)]);
    scope = key;
    prev = next;
    counts = next;
    max = Math.max(0, ...next.values());
    total = all;
    const top = [...next].sort((a, b) => b[1] - a[1]).slice(0, 5).map(([k, n]) => `${name(CODES[k])} ${n.toLocaleString(LOC)}`);
    stage.setAttribute("aria-label", top.length ? tr("Requests by country, most first: {list}", { list: top.join(", ") }) : tr("No requests with a country yet"));
    if (!W) layout(); else draw();
    drawLegend();
    pulse(grew);
    return { unplaced };
  };
  // highlight inks a country, as a hover on the map does: for the list
  // beside it (app.js); none takes it off.
  update.highlight = (code) => {
    const k = code ? CODES.indexOf(code) : 0;
    if (k < 0 || k === hover) return;
    hover = k;
    draw();
  };
  return update;
}
