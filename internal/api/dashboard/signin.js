// The sign-in's picture: the world in dots, and requests flying in to the
// panel from all over it, most let through, some refused at its edge. It
// is an illustration made up here in the browser: the page has no data
// before someone signs in, and an attacker would learn nothing from it.
// It stands still with prefers-reduced-motion, rests while the tab is
// hidden, and draws at most 30 frames a second, under twenty curves each.
// Where it would not fit beside the panel, or its caption would cover the
// panel, there is no picture and no caption.
import { COLS, ROWS, land } from "./map.js";

const panel = document.querySelector(".auth__panel");
const still = matchMedia("(prefers-reduced-motion: reduce)");
if (panel && document.createElement("canvas").getContext) start();

function start() {
  const css = getComputedStyle(document.documentElement);
  const token = (name) => css.getPropertyValue(name).trim();
  const ink = { dot: token("--glyph-1"), hot: token("--color-accent"), bad: token("--color-error") };

  const wrap = document.createElement("div");
  wrap.className = "auth__map";
  wrap.setAttribute("aria-hidden", "true");
  const base = document.createElement("canvas");
  const live = document.createElement("canvas");
  wrap.append(base, live);
  const note = document.createElement("p");
  note.className = "auth__caption";
  note.textContent = document.body.dataset.caption || "An illustration, not live traffic."; // in the page's language (auth.go)
  note.setAttribute("aria-hidden", "true"); // it qualifies the picture, which is hidden from screen readers too
  document.body.prepend(wrap);
  document.body.append(note);

  const cells = land();
  let W = 0, H = 0, dpr = 1, pitch = 1, ox = 0, oy = 0, box = null, spots = [], shown = false, narrow = false;
  let sized = "", drawn = "";
  const flights = [];
  let last = 0, next = 0, frame = 0;

  // layout places the map. Wide, it fits the window's width (never finer
  // than 6px a dot), centred behind the panel, and the dots under the
  // panel are left out. Narrow (a phone), the whole world sits in the band
  // between the panel's foot and the caption, and requests fly up to the
  // panel from there; without room for it, the picture and caption go.
  // The canvases are made again only when the window's size changes; a
  // scroll moves the flights with the panel instead.
  function layout() {
    const de = document.documentElement; // the box the fixed canvases fill: no scrollbar in it
    W = de.clientWidth; H = de.clientHeight; dpr = Math.min(devicePixelRatio || 1, 2);
    const r = panel.getBoundingClientRect();
    const was = box;
    box = { l: r.left, t: r.top, r: r.right, b: r.bottom };
    note.hidden = false;
    const n = note.getBoundingClientRect();
    const wasNarrow = narrow;
    narrow = W < 640;
    if (narrow) {
      pitch = W / COLS;
      ox = 0;
      const top = box.b + 24, bottom = n.top - 16;
      oy = top + (bottom - top - ROWS * pitch) / 2;
      shown = bottom - top >= ROWS * pitch;
    } else {
      pitch = Math.max(W / COLS, 6);
      ox = (W - COLS * pitch) / 2;
      oy = (H - ROWS * pitch) / 2;
      shown = true;
    }
    if (n.top < box.b && n.bottom > box.t && n.left < box.r && n.right > box.l) shown = false;
    wrap.hidden = note.hidden = !shown;
    wrap.classList.toggle("is-band", narrow);
    spots = [];
    if (!shown) { flights.length = 0; return; }

    const size = `${W}x${H}x${dpr}`;
    if (size !== sized || narrow !== wasNarrow) {
      sized = size; drawn = "";
      flights.length = 0;
      for (const c of [base, live]) {
        c.width = Math.round(W * dpr); c.height = Math.round(H * dpr);
      }
    } else if (was) {
      // Scrolled: the panel moved, and on a phone the map with it.
      const dx = box.l - was.l, dy = box.t - was.t;
      for (const f of flights) {
        f.x1 += dx; f.y1 += dy;
        if (narrow) { f.x0 += dx; f.y0 += dy; f.cx += dx; f.cy += dy; } else { f.cx += dx / 2; f.cy += dy / 2; }
      }
    }
    const s = Math.max(1, pitch * 0.26);
    const map = `${pitch} ${ox} ${oy}`;
    const g = map === drawn ? null : base.getContext("2d");
    if (g) {
      drawn = map;
      g.setTransform(dpr, 0, 0, dpr, 0, 0);
      g.clearRect(0, 0, W, H);
      g.fillStyle = ink.dot;
    }
    for (const [col, row] of cells) {
      const x = ox + (col + 0.5) * pitch, y = oy + (row + 0.5) * pitch;
      if (x < 0 || x > W || y < 0 || y > H) continue;
      if (g) g.fillRect(x - s / 2, y - s / 2, s, s);
      if (x < box.l - 24 || x > box.r + 24 || y < box.t - 24 || y > box.b + 24) spots.push([x, y]);
    }
    if (still.matches) drawStill();
  }

  // seeded is a small fixed-seed random source (mulberry32): the still
  // picture is the same every time it is drawn, so it never flickers.
  function seeded(seed) {
    return () => {
      seed = (seed + 0x6d2b79f5) | 0;
      let t = Math.imul(seed ^ (seed >>> 15), 1 | seed);
      t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
      return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
    };
  }

  // launch sends one request from a land dot to the nearest point of the
  // panel's edge, along a curve; about one in four is refused there.
  function launch(now, rnd = Math.random) {
    if (!spots.length) return null;
    const [x0, y0] = spots[Math.floor(rnd() * spots.length)];
    const x1 = Math.min(Math.max(x0, box.l), box.r), y1 = Math.min(Math.max(y0, box.t), box.b);
    const dx = x1 - x0, dy = y1 - y0, len = Math.hypot(dx, dy) || 1;
    const bend = (rnd() < 0.5 ? -1 : 1) * len * (0.12 + rnd() * 0.14);
    const f = {
      x0, y0, x1, y1, cx: (x0 + x1) / 2 - (dy / len) * bend, cy: (y0 + y1) / 2 + (dx / len) * bend,
      t0: now, dur: 900 + len * 1.4, bad: rnd() < 0.28,
    };
    flights.push(f);
    return f;
  }

  const at = (f, t) => {
    const u = 1 - t;
    return [u * u * f.x0 + 2 * u * t * f.cx + t * t * f.x1, u * u * f.y0 + 2 * u * t * f.cy + t * t * f.y1];
  };

  // trail draws a flight from tail to head, fading toward its start.
  function trail(g, f, head, alpha) {
    const tail = Math.max(0, head - 0.35), steps = 10;
    let [px, py] = at(f, tail);
    for (let i = 1; i <= steps; i++) {
      const t = tail + ((head - tail) * i) / steps;
      const [x, y] = at(f, t);
      g.globalAlpha = alpha * (i / steps);
      g.beginPath(); g.moveTo(px, py); g.lineTo(x, y); g.stroke();
      px = x; py = y;
    }
  }

  // A request let through is drawn quieter than one refused, which turns
  // red halfway and flares at the edge: the red one is the brighter mark.
  const LET = 0.55, REFUSED = 1;

  function draw(now) {
    const g = live.getContext("2d");
    g.setTransform(dpr, 0, 0, dpr, 0, 0);
    g.clearRect(0, 0, W, H);
    g.lineWidth = 1.5;
    for (let i = flights.length - 1; i >= 0; i--) {
      const f = flights[i];
      const p = (now - f.t0) / f.dur;
      if (p >= 1.6) { flights.splice(i, 1); continue; }
      const color = f.bad && p > 0.5 ? ink.bad : ink.hot;
      const alpha = f.bad ? REFUSED : LET;
      g.strokeStyle = color; g.fillStyle = color;
      if (p < 1) {
        trail(g, f, 1 - (1 - p) * (1 - p), alpha);
        if (p < 0.4) { // the dot it left from lights up
          g.globalAlpha = alpha * (1 - p / 0.4);
          g.fillRect(f.x0 - 2, f.y0 - 2, 4, 4);
        }
      } else { // at the edge: let through fades, refused flares
        const q = (p - 1) / 0.6;
        g.globalAlpha = alpha * (1 - q);
        const r = f.bad ? 3 + q * 7 : 2 + q * 3;
        g.strokeRect(f.x1 - r, f.y1 - r, r * 2, r * 2);
      }
    }
    g.globalAlpha = 1;
  }

  // drawStill is the picture without motion: requests arriving at the
  // panel's edge, the refused ones red with their mark there.
  function drawStill() {
    const g = live.getContext("2d");
    g.setTransform(dpr, 0, 0, dpr, 0, 0);
    g.clearRect(0, 0, W, H);
    g.lineWidth = 1.5;
    const rnd = seeded(7);
    for (let i = 0; i < 9; i++) {
      const f = launch(0, rnd);
      if (!f) break;
      if (i < 3) f.bad = true;
      g.strokeStyle = f.bad ? ink.bad : ink.hot;
      trail(g, f, 1, f.bad ? REFUSED : LET);
      if (f.bad) {
        g.globalAlpha = REFUSED;
        g.strokeRect(f.x1 - 5, f.y1 - 5, 10, 10);
      }
    }
    flights.length = 0;
    g.globalAlpha = 1;
  }

  function tick(now) {
    frame = requestAnimationFrame(tick);
    if (now - last < 33) return;
    last = now;
    if (now >= next && flights.length < 18) {
      launch(now);
      next = now + 140 + Math.random() * 420;
    }
    draw(now);
  }

  function run() {
    cancelAnimationFrame(frame);
    if (!shown || still.matches || document.hidden) return;
    frame = requestAnimationFrame(tick);
  }

  // The window or the panel changing size (a font arriving, the keyboard
  // opening) or the page scrolling lays it out again, once a frame at most.
  let pending = 0;
  const again = () => {
    cancelAnimationFrame(pending);
    pending = requestAnimationFrame(() => { layout(); run(); });
  };
  addEventListener("resize", again);
  addEventListener("scroll", again, { passive: true });
  if (window.ResizeObserver) new ResizeObserver(again).observe(panel);
  document.addEventListener("visibilitychange", run);
  still.addEventListener("change", again);
  layout();
  run();
  requestAnimationFrame(() => wrap.classList.add("is-shown"));
}
