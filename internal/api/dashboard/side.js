// Runs before the page is drawn: a sidebar folded in this browser starts
// folded, without a frame of it open first. app.js keeps it after that.
try {
  if (localStorage.getItem("tempeh-side") === "folded") document.documentElement.dataset.side = "folded";
} catch { /* private window: open */ }
