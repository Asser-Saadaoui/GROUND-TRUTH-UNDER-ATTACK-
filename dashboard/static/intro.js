// Intro loader: a full-screen panel with the name rising letter by letter and a counter running to 100,
// then five strips lift away in turn to uncover the dashboard. Plays once per browser session (the inline
// script in <head> marks later pages "intro-seen" before they paint), never with prefers-reduced-motion,
// and a click or key press skips it. Without JavaScript the panel is never shown.
// Loaded without defer from <head>, so the gate below runs before the first paint.
(() => {
  const root = document.documentElement;
  let seen = matchMedia("(prefers-reduced-motion: reduce)").matches;
  try { seen = seen || !!sessionStorage.getItem("gt-intro"); sessionStorage.setItem("gt-intro", "1"); } catch (e) { /* plays each time */ }
  if (seen) return;
  root.classList.add("intro-play");
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", play, { once: true });
  else play();

  function play() {
  const el = document.getElementById("intro");
  if (!el) { root.classList.remove("intro-play"); return; }

  const num = document.getElementById("intro-num");
  const bar = document.getElementById("intro-bar");
  const MIN = 1500;                                   // the count never finishes faster than this
  const start = performance.now();
  let loaded = document.readyState === "complete";
  let shown = 0, done = false;
  window.addEventListener("load", () => { loaded = true; }, { once: true });
  root.classList.add("intro-on");
  requestAnimationFrame(() => el.classList.add("go"));

  const ease = (t) => 1 - Math.pow(1 - t, 3);
  function tick(now) {
    if (done) return;
    const t = Math.min(1, (now - start) / MIN);
    let target = Math.round(ease(t) * 100);
    if (!loaded) target = Math.min(target, 92);       // hold short of 100 until the page has loaded
    shown += Math.max(target > shown ? 1 : 0, Math.round((target - shown) * 0.25));
    shown = Math.min(shown, target);
    num.textContent = String(shown).padStart(3, "0");
    bar.style.transform = `scaleX(${shown / 100})`;
    if (shown >= 100) { finish(); return; }
    requestAnimationFrame(tick);
  }
  requestAnimationFrame(tick);

  function finish() {
    if (done) return;
    done = true;
    num.textContent = "100";
    bar.style.transform = "scaleX(1)";
    el.classList.add("out");
    root.classList.remove("intro-on");
    root.classList.add("intro-reveal");
    setTimeout(() => { el.remove(); root.classList.remove("intro-reveal"); }, 1600);
  }
  const skip = () => { if (!done) finish(); };
  el.addEventListener("click", skip);
  window.addEventListener("keydown", skip, { once: true });
  }
})();
