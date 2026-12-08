// Progressive enhancement for the Layer 4 dashboard: every page works without this file.
// Polls a cheap change token and, only when the audit log changed, swaps the page content in place
// (no full reload, scroll position kept). A Live/Paused toggle is remembered per browser.
(() => {
  // "/" focuses the sensor search in the top bar (when not typing elsewhere).
  document.addEventListener("keydown", (ev) => {
    const tag = (document.activeElement && document.activeElement.tagName) || "";
    if (ev.key !== "/" || ev.ctrlKey || ev.metaKey || ev.altKey || /INPUT|TEXTAREA|SELECT/.test(tag)) return;
    const search = document.querySelector(".search input");
    if (search) { ev.preventDefault(); search.focus(); }
  });
  // Top bar: slides away while scrolling down and comes back as soon as the page is scrolled up a little
  // (or the search gets keyboard focus). Over the light sheet it switches to a solid background.
  const bar = document.querySelector(".topbar");
  if (bar) {
    let lastY = window.scrollY;
    let climbed = 0;
    const update = () => {
      const y = window.scrollY;
      const dy = y - lastY;
      lastY = y;
      bar.classList.toggle("floating", y > 12);
      if (y < 80) { bar.classList.remove("tucked"); climbed = 0; return; }
      if (dy > 0) {
        climbed = 0;
        if (!bar.contains(document.activeElement)) bar.classList.add("tucked");
      } else if (dy < 0) {
        climbed -= dy;
        if (climbed > 8) bar.classList.remove("tucked");
      }
    };
    window.addEventListener("scroll", update, { passive: true });
    bar.addEventListener("focusin", () => bar.classList.remove("tucked"));
    update();
  }

  const body = document.body;
  if (!body.hasAttribute("data-live")) return;
  const toggle = document.getElementById("live-toggle");
  const age = document.getElementById("live-age");
  let version = body.dataset.version;
  let paused = localStorage.getItem("l4-paused") === "1";
  let checked = Date.now();

  const show = () => {
    toggle.textContent = paused ? "Paused" : "Live";
    toggle.classList.toggle("paused", paused);
    toggle.setAttribute("aria-pressed", String(!paused));
  };
  toggle.hidden = false;
  show();
  toggle.addEventListener("click", () => {
    paused = !paused;
    localStorage.setItem("l4-paused", paused ? "1" : "0");
    show();
    if (!paused) poll();
  });

  const editing = () => {
    const active = document.activeElement;
    if (active && active.closest("main form")) return true;
    return [...document.querySelectorAll("main input, main textarea, main select")]
      .some((el) => el.tagName === "SELECT" ? [...el.options].some((o) => o.selected !== o.defaultSelected)
                                            : el.value !== el.defaultValue);
  };

  async function poll() {
    if (paused || document.hidden) return;
    try {
      const res = await fetch("/api/state-version", { cache: "no-store" });
      if (!res.ok) return;
      const next = String((await res.json()).version);
      checked = Date.now();
      if (next === version || editing()) return;
      const html = await (await fetch(location.href, { cache: "no-store" })).text();
      const doc = new DOMParser().parseFromString(html, "text/html");
      const main = doc.querySelector("main");
      const pill = doc.getElementById("chain-pill");
      document.dispatchEvent(new CustomEvent("l4:before-swap"));      // motion.js remembers the shown numbers
      if (main) document.querySelector("main").replaceWith(main);
      if (pill) document.getElementById("chain-pill").replaceWith(pill);
      const side = doc.getElementById("side");
      if (side && document.getElementById("side")) document.getElementById("side").replaceWith(side);
      document.dispatchEvent(new CustomEvent("l4:swapped"));          // motion.js rolls them to the new values
      version = next;
      body.classList.add("updated");
      setTimeout(() => body.classList.remove("updated"), 1200);
    } catch (_) {
      // offline or server restarting: try again on the next interval
    }
  }

  setInterval(poll, 10000);
  setInterval(() => {
    const s = Math.round((Date.now() - checked) / 1000);
    age.textContent = paused ? "" : `checked ${s}s ago`;
  }, 1000);
})();
