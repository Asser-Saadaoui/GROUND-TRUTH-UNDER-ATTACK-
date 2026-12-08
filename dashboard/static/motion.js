// Motion for the Layer 4 dashboard. Progressive enhancement: every page reads the same without this file,
// and nothing here changes data or behaviour. Honours prefers-reduced-motion.
//   - Reveal on scroll: cards below the fold fade and rise into place as they enter the viewport.
//   - Rolling numbers: KPI and stat values roll digit by digit to their value (and from the old value to the
//     new one when live.js swaps in fresh content).
//   - Gliding highlight: segmented controls and chip groups get a pill that slides to the hovered option.
//   - Map intro (/map): the dotted world zooms into Austria, then the pins drop onto Feldbach and Vienna.
(() => {
  const reduce = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  const root = document.documentElement;
  root.classList.add("motion");
  if (reduce) root.classList.add("still");

  // ------------------------------------------------------------------------------- reveal on scroll
  const REVEAL = [".card-x", ".kpi", ".action", ".panel", ".chart", ".cards > .card", ".table-wrap",
                  ".release-grid > *", ".atlas", ".tile", ".chart-block", ".tabs-block", ".pillars"].join(",");
  const seen = new IntersectionObserver((entries) => {
    let i = 0;
    entries.forEach((en) => {
      if (!en.isIntersecting) return;
      const el = en.target;
      el.style.transitionDelay = `${Math.min(i++, 5) * 70}ms`;        // stagger what enters together
      el.classList.add("in");
      seen.unobserve(el);
      rollWithin(el);
    });
  }, { rootMargin: "0px 0px -8% 0px", threshold: 0.08 });

  function reveal(scope, instant) {
    scope.querySelectorAll(REVEAL).forEach((el) => {
      if (el.closest(".reveal") && el.closest(".reveal") !== el) return;        // the outer card animates
      const box = el.getBoundingClientRect();
      // Above the fold the CSS entrance animation already plays (no flash before this script runs).
      if (instant || reduce || box.top < window.innerHeight * 0.92) { rollWithin(el, instant); return; }
      el.classList.add("reveal");
      seen.observe(el);
    });
  }

  // ------------------------------------------------------------------------------- rolling numbers
  const NUMBERS = ".kpi-value > b, .gauge-value > b, .mini > b, .card .value, .atlas-facts b, .stat-value, " +
                  ".tile-stat > b, .tile-metrics b";
  const last = new Map();              // "selector index" -> previous text, for live swaps
  const DIGITS = "0123456789";

  function strip() {
    const s = document.createElement("span");
    s.className = "roll-strip";
    for (const d of DIGITS) { const n = document.createElement("span"); n.textContent = d; s.append(n); }
    return s;
  }

  // Wrap each digit of a value in a column 0-9; the column slides to the digit. Text stays readable to
  // assistive tech through aria-label, the columns are aria-hidden.
  function prepare(el, from) {
    const text = el.textContent.trim();
    if (!/\d/.test(text) || el.dataset.rolled === text || text.length > 14) return null;
    el.dataset.rolled = text;
    el.setAttribute("aria-label", text);
    const old = (from || "").replace(/[^\d]/g, "");
    const digitsTotal = text.replace(/[^\d]/g, "").length;
    el.textContent = "";
    el.classList.add("roll");
    let k = 0;
    const cols = [];
    for (const ch of text) {
      if (DIGITS.includes(ch)) {
        const col = document.createElement("span");
        col.className = "roll-col";
        col.setAttribute("aria-hidden", "true");
        const s = strip();
        col.append(s);
        el.append(col);
        // start from the old digit at the same place from the right, else from 0
        const start = old.length ? Number(old[old.length - (digitsTotal - k)] || 0) : 0;
        s.style.transform = `translateY(${-start * 10}%)`;
        cols.push({ s, d: Number(ch), pos: digitsTotal - k });
        k += 1;
      } else {
        const t = document.createElement("span");
        t.className = "roll-sep";
        t.setAttribute("aria-hidden", "true");
        t.textContent = ch;
        el.append(t);
      }
    }
    return cols;
  }

  function roll(el, instant) {
    if (el.dataset.rolledDone) return;
    const cols = prepare(el, el.dataset.from);
    if (!cols) return;
    el.dataset.rolledDone = "1";
    const go = () => cols.forEach(({ s, d, pos }) => {
      s.style.transitionDelay = `${(pos - 1) * 55}ms`;
      s.style.transform = `translateY(${-d * 10}%)`;
    });
    if (instant && !el.dataset.from) { cols.forEach(({ s }) => (s.style.transition = "none")); go(); return; }
    requestAnimationFrame(() => requestAnimationFrame(go));
  }

  function rollWithin(scope, instant) {
    if (reduce) return;
    if (scope.matches && scope.matches(NUMBERS)) roll(scope, instant);
    scope.querySelectorAll(NUMBERS).forEach((el) => roll(el, instant));
  }

  function remember() {
    document.querySelectorAll(NUMBERS).forEach((el, i) => last.set(i, el.getAttribute("aria-label") || el.textContent.trim()));
  }

  // ------------------------------------------------------------------------------- gliding highlight
  function glide(scope) {
    scope.querySelectorAll(".seg-group, .chips").forEach((group) => {
      if (group.querySelector(":scope > .glider")) return;
      const items = [...group.querySelectorAll(":scope > a, :scope > button")];
      const active = () => group.querySelector(":scope > .on, :scope > .active");
      if (!items.length) return;
      const g = document.createElement("span");
      g.className = "glider";
      g.setAttribute("aria-hidden", "true");
      group.prepend(g);
      group.classList.add("has-glider");
      const to = (item, animate = true) => {
        if (!item) { g.style.opacity = "0"; return; }
        if (!animate) g.style.transition = "none";
        g.style.opacity = "1";
        g.style.width = `${item.offsetWidth}px`;
        g.style.transform = `translateX(${item.offsetLeft - 2}px)`;
        items.forEach((x) => x.classList.toggle("glide-on", x === item));
        if (!animate) { g.offsetWidth; g.style.transition = ""; }      // eslint-disable-line no-unused-expressions
      };
      to(active(), false);
      items.forEach((it) => {
        it.addEventListener("mouseenter", () => to(it));
        it.addEventListener("focus", () => to(it));
      });
      group.addEventListener("mouseleave", () => to(active()));
      group.addEventListener("focusout", () => to(active()));
      window.addEventListener("resize", () => to(active(), false));
    });
  }

  // ------------------------------------------------------------------------------- tabs
  // Overview tabs switch in place (the links still work without JavaScript) and an underline slides
  // to the chosen tab. The choice survives live.js swapping the page content.
  let chosenTab = null;
  function tabs(scope) {
    scope.querySelectorAll(".tabs").forEach((bar) => {
      const block = bar.closest(".tabs-block");
      const links = [...bar.querySelectorAll("[data-tab]")];
      if (!block || !links.length) return;
      const line = document.createElement("span");
      line.className = "tab-underline";
      bar.append(line);
      bar.classList.add("glides");
      const place = (a, animate) => {
        if (!animate) line.style.transition = "none";
        line.style.width = `${a.offsetWidth}px`;
        line.style.transform = `translateX(${a.offsetLeft}px)`;
        if (!animate) { void line.offsetWidth; line.style.transition = ""; }
      };
      const show = (key, animate = true) => {
        const a = links.find((x) => x.dataset.tab === key) || links[0];
        links.forEach((x) => { x.classList.toggle("on", x === a); x.setAttribute("aria-selected", String(x === a)); });
        block.querySelectorAll("[data-panel]").forEach((p) => { p.hidden = p.dataset.panel !== a.dataset.tab; });
        place(a, animate);
      };
      show(chosenTab || (links.find((x) => x.classList.contains("on")) || links[0]).dataset.tab, false);
      links.forEach((a) => a.addEventListener("click", (ev) => {
        ev.preventDefault();
        chosenTab = a.dataset.tab;
        show(chosenTab);
        history.replaceState(null, "", `?${new URLSearchParams({ ...Object.fromEntries(new URLSearchParams(location.search)), tab: chosenTab })}#tabs`);
      }));
      window.addEventListener("resize", () => show(chosenTab || links.find((x) => x.classList.contains("on")).dataset.tab, false));
    });
  }

  // ------------------------------------------------------------------------------- map intro
  function atlas() {
    const stage = document.querySelector("[data-atlas]");
    if (!stage) return;
    const drop = () => {
      stage.classList.remove("dropped");
      void stage.offsetWidth;                                        // restart the pin animation
      stage.classList.add("dropped");
    };
    if (reduce) { stage.classList.add("zoomed", "dropped"); return; }
    const start = () => {
      stage.classList.add("zoomed");
      setTimeout(drop, 2300);                                        // after the zoom settles
    };
    new IntersectionObserver((entries, obs) => {
      if (entries.some((en) => en.isIntersecting)) { obs.disconnect(); setTimeout(start, 350); }
    }, { threshold: 0.45 }).observe(stage);
    stage.addEventListener("mouseenter", () => { if (stage.classList.contains("dropped")) drop(); });
    const replay = stage.parentElement.querySelector("[data-replay]");
    if (replay) {
      replay.addEventListener("click", () => {
        stage.classList.remove("zoomed", "dropped");
        setTimeout(start, 500);
      });
    }
    document.querySelectorAll("[data-fly]").forEach((a) => a.addEventListener("click", (ev) => {
      const target = document.getElementById("map");
      if (!target) return;
      ev.preventDefault();
      target.scrollIntoView({ behavior: "smooth", block: "center" });
      document.dispatchEvent(new CustomEvent("l4:fly"));
    }));
  }

  // ------------------------------------------------------------------------------- boot
  function init(scope, instant) {
    reveal(scope, instant);
    glide(scope);
    tabs(scope);
  }
  init(document, false);
  atlas();

  // live.js swaps <main> when the audit log grows: no entrance again, but numbers roll from the old values.
  document.addEventListener("l4:before-swap", remember);
  document.addEventListener("l4:swapped", () => {
    const main = document.querySelector("main");
    if (!main) return;
    main.querySelectorAll(NUMBERS).forEach((el, i) => { if (last.has(i)) el.dataset.from = last.get(i); });
    init(main, true);
  });
})();
