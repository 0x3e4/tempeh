// The overview's panels in the order each viewer puts them. A panel moves
// by its grip: dragged (a mouse or a finger), with a line where it will go
// and the page scrolling at the window's edge; or from the keyboard, the
// way sortable lists do it: space or enter lifts it, the arrows move it,
// space or enter puts it down, escape puts it back. Each step is said to
// screen readers. The order is this browser's own (localStorage), and a
// button under the panels puts the first order back.
const KEY = "tempeh-overview-panels";
const box = document.getElementById("panels");
if (box) arrange(box);

function arrange(box) {
  const note = document.getElementById("panels-note");
  const said = document.getElementById("panels-said");
  const all = () => [...box.querySelectorAll(":scope > [data-panel]")];
  const shown = () => all().filter((p) => !p.hidden);
  const first = all().map((p) => p.dataset.panel);
  const order = () => all().map((p) => p.dataset.panel);
  const same = (a, b) => a.length === b.length && a.every((v, i) => v === b[i]);
  const title = (p) => (p.querySelector("h2") || {}).textContent || p.dataset.panel;
  const say = (text) => { said.textContent = ""; requestAnimationFrame(() => { said.textContent = text; }); };
  const where = (p) => `${shown().indexOf(p) + 1} of ${shown().length}`;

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

  // The grips.
  for (const p of all()) {
    const head = p.querySelector(".head");
    if (!head) continue;
    const grip = document.createElement("button");
    grip.type = "button";
    grip.className = "btn btn--icon panel-grip";
    grip.setAttribute("aria-label", "Move " + title(p).trim());
    grip.setAttribute("aria-pressed", "false");
    grip.title = "Drag to move, or space and the arrow keys";
    grip.innerHTML = '<svg class="icon" viewBox="0 0 16 16" width="16" height="16" aria-hidden="true" focusable="false"><path d="M5 3h2v2H5zm4 0h2v2H9zM5 7h2v2H5zm4 0h2v2H9zm-4 4h2v2H5zm4 0h2v2H9z"/></svg>';
    head.prepend(grip);
    grip.addEventListener("pointerdown", (ev) => drag(ev, p, grip));
    grip.addEventListener("keydown", (ev) => key(ev, p, grip));
    grip.addEventListener("blur", () => { if (lifted && lifted.p === p && !shifting) drop(); }); // tabbing away puts it down
  }
  const saved = read();
  if (saved) apply(saved);
  document.getElementById("panels-reset").addEventListener("click", () => {
    apply(first);
    save();
    say("The panels are back in their first order.");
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
        say(`${title(p)} lifted, ${where(p)}. The arrow keys move it, space puts it down, escape puts it back.`);
      }
    } else if (lifted && lifted.p === p && (k === "ArrowUp" || k === "ArrowDown")) {
      ev.preventDefault();
      const list = shown(), i = list.indexOf(p);
      const to = k === "ArrowUp" ? list[i - 1] : list[i + 1];
      if (!to) { say(`${title(p)} is already ${k === "ArrowUp" ? "first" : "last"}.`); return; }
      shifting = true;
      box.insertBefore(p, k === "ArrowUp" ? to : to.nextElementSibling);
      grip.focus({ preventScroll: true }); // a moved node loses the focus
      shifting = false;
      p.scrollIntoView({ block: "nearest" });
      say(`${title(p)}, ${where(p)}.`);
    } else if (lifted && lifted.p === p && k === "Escape") {
      ev.preventDefault();
      shifting = true;
      apply(lifted.before);
      grip.focus({ preventScroll: true });
      shifting = false;
      say(`${title(p)} put back, ${where(p)}.`);
      end();
    }
  }
  function drop() {
    const { p } = lifted;
    save();
    say(`${title(p)} put down, ${where(p)}.`);
    end();
  }
  function end() {
    if (!lifted) return;
    lifted.p.classList.remove("is-lifted");
    lifted.grip.setAttribute("aria-pressed", "false");
    lifted = null;
  }

  // ---- the pointer ----
  const line = document.createElement("div");
  line.className = "panels__drop";
  line.hidden = true;
  box.append(line);
  function drag(ev, p, grip) {
    if (ev.button !== 0 || lifted) return;
    ev.preventDefault(); // no text selection, no focus jump
    grip.setPointerCapture(ev.pointerId);
    const startY = ev.clientY;
    let y = ev.clientY, moving = false, target = null, frame = 0;
    // target is the panel p goes before (null: the end), from the pointer
    // against the other panels' middles.
    function place() {
      const others = shown().filter((q) => q !== p);
      target = others.find((q) => { const r = q.getBoundingClientRect(); return y < r.top + r.height / 2; }) || null;
      const b = box.getBoundingClientRect();
      // In the middle of the gap between the panel before the place and the one after it.
      const i = target ? others.indexOf(target) : others.length;
      const above = others[i - 1] ? others[i - 1].getBoundingClientRect().bottom : null;
      const below = target ? target.getBoundingClientRect().top : null;
      const top = above !== null && below !== null ? (above + below) / 2 : below !== null ? below - 12 : above !== null ? above + 24 : b.top;
      line.style.transform = `translateY(${top - b.top}px)`;
    }
    // At the window's edge the page scrolls, faster the nearer.
    function scroll() {
      frame = requestAnimationFrame(scroll);
      const edge = 72, h = innerHeight;
      const by = y < edge ? -(edge - y) / 3 : y > h - edge ? (y - (h - edge)) / 3 : 0;
      if (by) { window.scrollBy(0, by); place(); }
    }
    const move = (e) => {
      y = e.clientY;
      if (!moving && Math.abs(y - startY) < 6) return;
      if (!moving) {
        moving = true;
        p.classList.add("is-lifted");
        box.classList.add("is-arranging");
        line.hidden = false;
        frame = requestAnimationFrame(scroll);
      }
      place();
    };
    const esc = (e) => { if (e.key === "Escape") { e.preventDefault(); stop({ type: "pointercancel" }); } }; // a drag can be called off
    document.addEventListener("keydown", esc);
    const stop = (e) => {
      document.removeEventListener("keydown", esc);
      grip.removeEventListener("pointermove", move);
      grip.removeEventListener("pointerup", stop);
      grip.removeEventListener("pointercancel", stop);
      cancelAnimationFrame(frame);
      line.hidden = true;
      p.classList.remove("is-lifted");
      box.classList.remove("is-arranging");
      if (!moving || e.type === "pointercancel") return;
      const before = order();
      box.insertBefore(p, target || note);
      if (!same(before, order())) {
        save();
        say(`${title(p)} moved, ${where(p)}.`);
      }
    };
    grip.addEventListener("pointermove", move);
    grip.addEventListener("pointerup", stop);
    grip.addEventListener("pointercancel", stop);
  }
}
