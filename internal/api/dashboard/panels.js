// The overview's panels in the order each viewer puts them. A panel moves
// by its grip. Dragged (a mouse or a finger), its heading lifts off as a
// card that follows the pointer, and the panels make room as it passes
// them: the page shows the order it will have, the held panel faded in its
// coming place, the others gliding aside; let go, the card settles into
// that place. The page scrolls at the window's edge. From the keyboard it
// is the way sortable lists do it: space or enter lifts it, the arrows
// move it, space or enter puts it down, escape puts it back. Each step is
// said to screen readers. With reduced motion nothing glides; the order
// still shows as it changes. The order is this browser's own
// (localStorage), and a button under the panels puts the first order back.
// tr is a text in the page's language (i18n.js, loaded before this module).
const tr = (self.tempehI18n && self.tempehI18n.t) || ((s, v) => (v ? s.replace(/\{(\w+)\}/g, (m, k) => (k in v ? String(v[k]) : m)) : s));
const KEY = "tempeh-overview-panels";
const box = document.getElementById("panels");
if (box) arrange(box);

function arrange(box) {
  const note = document.getElementById("panels-note");
  const said = document.getElementById("panels-said");
  const still = matchMedia("(prefers-reduced-motion: reduce)");
  const all = () => [...box.querySelectorAll(":scope > [data-panel]")];
  const shown = () => all().filter((p) => !p.hidden);
  const first = all().map((p) => p.dataset.panel);
  const order = () => all().map((p) => p.dataset.panel);
  const same = (a, b) => a.length === b.length && a.every((v, i) => v === b[i]);
  const title = (p) => (p.querySelector("h2") || {}).textContent || p.dataset.panel;
  const say = (text) => { said.textContent = ""; requestAnimationFrame(() => { said.textContent = text; }); };
  const where = (p) => tr("{n} of {total}", { n: shown().indexOf(p) + 1, total: shown().length });

  function read() {
    try {
      const v = JSON.parse(localStorage.getItem(KEY) || "null");
      return Array.isArray(v) ? v.filter((n) => typeof n === "string" && first.includes(n)) : null;
    } catch { return null; } // no storage (a private window): the first order
  }
  function save() {
    const now = order();
    try {
      if (same(now, first)) localStorage.removeItem(KEY);
      else localStorage.setItem(KEY, JSON.stringify(now));
    } catch { /* it holds for this visit */ }
    note.hidden = same(now, first);
  }
  // apply puts the panels in the saved order; a panel the saved order does
  // not know (a newer tempeh's) keeps its first place.
  function apply(saved) {
    const names = [...saved];
    first.forEach((n, i) => { if (!names.includes(n)) names.splice(Math.min(i, names.length), 0, n); });
    const by = new Map(all().map((p) => [p.dataset.panel, p]));
    for (const n of names) box.insertBefore(by.get(n), note);
    note.hidden = same(order(), first);
  }

  // shift moves panels in the page and lets each glide from where it was
  // to where it lands (FLIP): positions read before, the move, then each
  // panel set back by the difference and let go. Layout positions
  // (offsetTop), so a panel still gliding counts where it will be.
  function shift(move) {
    const panels = shown();
    const before = new Map(panels.map((q) => [q, q.offsetTop]));
    move();
    if (still.matches) return;
    for (const q of panels) {
      const dy = before.get(q) - q.offsetTop;
      if (!dy) continue;
      q.classList.remove("is-gliding");
      q.style.transform = `translateY(${dy}px)`;
    }
    void box.offsetHeight; // the set-back is drawn before the glide starts
    for (const q of panels) {
      if (!q.style.transform) continue;
      q.classList.add("is-gliding");
      q.style.transform = "";
    }
  }
  box.addEventListener("transitionend", (ev) => {
    if (ev.propertyName === "transform" && ev.target.parentElement === box) ev.target.classList.remove("is-gliding");
  });

  // The grips.
  for (const p of all()) {
    const head = p.querySelector(".head");
    if (!head) continue;
    const grip = document.createElement("button");
    grip.type = "button";
    grip.className = "btn btn--icon panel-grip";
    grip.setAttribute("aria-label", tr("Move {panel}", { panel: title(p).trim() }));
    grip.setAttribute("aria-pressed", "false");
    grip.title = tr("Drag to move, or space and the arrow keys");
    grip.innerHTML = '<svg class="icon" viewBox="0 0 16 16" width="16" height="16" aria-hidden="true" focusable="false"><path d="M5 3h2v2H5zm4 0h2v2H9zM5 7h2v2H5zm4 0h2v2H9zm-4 4h2v2H5zm4 0h2v2H9z"/></svg>';
    head.prepend(grip);
    grip.addEventListener("pointerdown", (ev) => drag(ev, p, grip));
    grip.addEventListener("keydown", (ev) => key(ev, p, grip));
    grip.addEventListener("blur", () => { if (lifted && lifted.p === p && !shifting) drop(); }); // tabbing away puts it down
  }
  const saved = read();
  if (saved) apply(saved);
  document.getElementById("panels-reset").addEventListener("click", () => {
    shift(() => apply(first));
    save();
    say(tr("The panels are back in their first order."));
    (all()[0].querySelector(".panel-grip") || document.body).focus();
  });

  // ---- the keyboard ----
  let lifted = null; // {p, grip, before: the order when it was lifted}
  let shifting = false; // moving the node blurs its grip for a moment: not a drop
  function key(ev, p, grip) {
    const k = ev.key;
    if (k === " " || k === "Enter") {
      ev.preventDefault();
      if (lifted) drop();
      else {
        lifted = { p, grip, before: order() };
        p.classList.add("is-lifted");
        grip.setAttribute("aria-pressed", "true");
        say(tr("{panel} lifted, {place}. The arrow keys move it, space puts it down, escape puts it back.", { panel: title(p), place: where(p) }));
      }
    } else if (lifted && lifted.p === p && (k === "ArrowUp" || k === "ArrowDown")) {
      ev.preventDefault();
      const list = shown(), i = list.indexOf(p);
      const to = k === "ArrowUp" ? list[i - 1] : list[i + 1];
      if (!to) { say(k === "ArrowUp" ? tr("{panel} is already first.", { panel: title(p) }) : tr("{panel} is already last.", { panel: title(p) })); return; }
      shifting = true;
      shift(() => box.insertBefore(p, k === "ArrowUp" ? to : to.nextElementSibling));
      grip.focus({ preventScroll: true }); // a moved node loses the focus
      shifting = false;
      p.scrollIntoView({ block: "nearest", behavior: still.matches ? "auto" : "smooth" });
      say(tr("{panel}, {place}.", { panel: title(p), place: where(p) }));
    } else if (lifted && lifted.p === p && k === "Escape") {
      ev.preventDefault();
      shifting = true;
      shift(() => apply(lifted.before));
      grip.focus({ preventScroll: true });
      shifting = false;
      say(tr("{panel} put back, {place}.", { panel: title(p), place: where(p) }));
      end();
    }
  }
  function drop() {
    const { p } = lifted;
    save();
    say(tr("{panel} put down, {place}.", { panel: title(p), place: where(p) }));
    end();
  }
  function end() {
    if (!lifted) return;
    lifted.p.classList.remove("is-lifted");
    lifted.grip.setAttribute("aria-pressed", "false");
    lifted = null;
  }

  // ---- the pointer ----
  function drag(ev, p, grip) {
    if (ev.button !== 0 || lifted) return;
    ev.preventDefault(); // no text selection, no focus jump
    // The window hears the pointer, not the grip: the panel moves in the
    // page as it is dragged, and a moved node loses its pointer capture.
    const id = ev.pointerId;
    const startY = ev.clientY;
    const before = order();
    let y = ev.clientY, moving = false, frame = 0, card = null, grab = 0, pad = { l: 0, t: 0, r: 0 };

    // The card: the panel's heading, as it looks, on its own background,
    // held where it was taken. Only a picture: hidden from screen readers
    // and out of reach of the keyboard.
    function lift() {
      const head = p.querySelector(".head");
      const r = head.getBoundingClientRect();
      grab = startY - r.top;
      card = document.createElement("div");
      card.className = "panels__card";
      card.setAttribute("aria-hidden", "true");
      card.inert = true;
      const copy = head.cloneNode(true);
      for (const n of [copy, ...copy.querySelectorAll("[id]")]) n.removeAttribute("id");
      card.append(copy);
      document.body.append(card);
      // The card's padding goes around the copy, so the copy sits on the
      // heading itself, from the lift to the settle: no jump, no double.
      const cs = getComputedStyle(card);
      pad = { l: parseFloat(cs.paddingLeft) + parseFloat(cs.borderLeftWidth), t: parseFloat(cs.paddingTop) + parseFloat(cs.borderTopWidth),
        r: parseFloat(cs.paddingRight) + parseFloat(cs.borderRightWidth) };
      card.style.left = r.left - pad.l + "px";
      card.style.width = r.width + pad.l + pad.r + "px";
      grab += pad.t;
      follow();
      requestAnimationFrame(() => card && card.classList.add("is-up")); // it rises a little as it is taken
    }
    function follow() {
      if (card) card.style.transform = `translate3d(0, ${y - grab}px, 0)`;
    }
    // The held panel goes before the first other panel whose middle is
    // below the pointer: compared in the panels' own layout (offsetTop),
    // so one gliding counts where it lands, and moving the held panel
    // only moves the others away from the pointer, never back under it.
    function place() {
      const at = y - box.getBoundingClientRect().top;
      const others = shown().filter((q) => q !== p);
      const target = others.find((q) => at < q.offsetTop + q.offsetHeight / 2) || note;
      if (p.nextElementSibling === target || target === p) return;
      shift(() => box.insertBefore(p, target));
    }
    // At the window's edge the page scrolls, faster the nearer.
    function scroll() {
      frame = requestAnimationFrame(scroll);
      const edge = 72, h = innerHeight;
      const by = y < edge ? -(edge - y) / 3 : y > h - edge ? (y - (h - edge)) / 3 : 0;
      if (by) { window.scrollBy(0, by); place(); }
    }
    const move = (e) => {
      if (e.pointerId !== id) return;
      y = e.clientY;
      if (!moving && Math.abs(y - startY) < 6) return;
      if (!moving) {
        moving = true;
        p.classList.add("is-held");
        box.classList.add("is-arranging");
        lift();
        frame = requestAnimationFrame(scroll);
      }
      follow();
      place();
    };
    const esc = (e) => { if (e.key === "Escape") { e.preventDefault(); stop({ type: "pointercancel" }); } }; // a drag can be called off
    document.addEventListener("keydown", esc);
    const stop = (e) => {
      if (e.pointerId !== undefined && e.pointerId !== id) return;
      document.removeEventListener("keydown", esc);
      removeEventListener("pointermove", move);
      removeEventListener("pointerup", stop);
      removeEventListener("pointercancel", stop);
      cancelAnimationFrame(frame);
      box.classList.remove("is-arranging");
      if (!moving) return;
      if (e.type === "pointercancel") shift(() => apply(before)); // called off: everything glides back
      settle();
      if (e.type !== "pointercancel" && !same(before, order())) {
        save();
        say(tr("{panel} moved, {place}.", { panel: title(p), place: where(p) }));
      }
    };
    // The card glides into the held panel's heading, then gives way to it.
    function settle() {
      const c = card;
      card = null;
      p.classList.remove("is-held"); // it fades back in as the card fades into it
      const done = () => c.remove();
      if (!c || still.matches) { if (c) done(); return; }
      // Where its heading lands: a panel still gliding is drawn short of
      // its place by its transform, which is taken off. A heading that
      // landed out of view (under the bar, past the window) is scrolled to
      // first, and the card goes where it is then.
      const head = p.querySelector(".head");
      const t = getComputedStyle(p).transform;
      const off = t && t !== "none" ? new DOMMatrixReadOnly(t).m42 : 0;
      const bar = document.querySelector(".topbar");
      const barBottom = bar ? bar.getBoundingClientRect().bottom : 0;
      let r = head.getBoundingClientRect();
      if (r.top - off < barBottom || r.bottom - off > innerHeight) {
        head.scrollIntoView({ block: "nearest" });
        r = head.getBoundingClientRect();
      }
      c.classList.remove("is-up");
      c.classList.add("is-settling");
      c.style.transform = `translate3d(0, ${r.top - off - pad.t}px, 0)`;
      let gone = false;
      const finish = () => { if (!gone) { gone = true; done(); } };
      c.addEventListener("transitionend", finish, { once: true });
      setTimeout(finish, 400); // no transition ran (the same spot): it goes anyway
    }
    addEventListener("pointermove", move);
    addEventListener("pointerup", stop);
    addEventListener("pointercancel", stop);
  }
}
