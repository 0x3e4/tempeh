// Draws the diagrams (```mermaid in docs/*.md, a div.diagram here) with the
// mermaid served next to this file, in the site's colours, and opens every
// diagram and screenshot larger on a click. Nothing loads from elsewhere.
(() => {
  const colours = {
    background: "transparent",
    fontFamily: '"Martian Mono", ui-monospace, monospace',
    fontSize: "14px",
    primaryColor: "#221f1b",       // nodes
    primaryTextColor: "#ebe7df",
    primaryBorderColor: "#c99a5b",
    secondaryColor: "#2b2823",
    tertiaryColor: "#151310",
    lineColor: "#877f73",
    textColor: "#c2bdb2",
    clusterBkg: "#151310",         // tempeh's box and the other groups
    clusterBorder: "#5f5343",
    edgeLabelBackground: "#151310",
    titleColor: "#ebe7df",
  };

  function zoomable(el, label) {
    el.classList.add("zoomable");
    el.tabIndex = 0;
    el.setAttribute("role", "button");
    el.setAttribute("aria-label", label);
    el.addEventListener("click", () => open(el));
    el.addEventListener("keydown", e => {
      if (e.key === "Enter" || e.key === " ") { e.preventDefault(); open(el); }
    });
  }

  let dialog;
  function open(el) {
    if (!dialog || !dialog.isConnected) {
      dialog = document.createElement("dialog");
      dialog.className = "zoom";
      dialog.setAttribute("aria-label", "Enlarged view; Escape or a click closes it");
      dialog.addEventListener("click", () => dialog.close());
      dialog.addEventListener("close", () => { dialog.replaceChildren(); });
      document.body.append(dialog);
    }
    let copy;
    if (el.tagName === "IMG") {
      copy = new Image();
      copy.src = el.currentSrc || el.src;
      copy.alt = el.alt;
    } else {
      copy = el.querySelector("svg").cloneNode(true);
      copy.removeAttribute("style"); // mermaid caps its width
      copy.removeAttribute("width");
      copy.removeAttribute("height");
    }
    dialog.replaceChildren(copy);
    dialog.showModal();
  }

  async function draw() {
    const diagrams = [...document.querySelectorAll("div.diagram")];
    if (diagrams.length && window.mermaid) {
      mermaid.initialize({ startOnLoad: false, theme: "base", themeVariables: colours, securityLevel: "strict" });
      for (const [i, el] of diagrams.entries()) {
        try {
          const { svg } = await mermaid.render("diagram-" + i, el.textContent);
          el.innerHTML = svg;
          zoomable(el, "Enlarge the diagram");
        } catch (err) {
          el.classList.add("diagram--failed"); // the source stays readable
          console.error("diagram", i, err);
        }
      }
    }
    for (const img of document.querySelectorAll('.md-content img:not([src$="logo.svg"])')) {
      if (!img.closest("a")) zoomable(img, "Enlarge: " + (img.alt || "image"));
    }
  }

  // With navigation.instant, Material swaps pages without a load: document$
  // says when one is there.
  if (window.document$) document$.subscribe(draw);
  else if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", draw);
  else draw();
})();
