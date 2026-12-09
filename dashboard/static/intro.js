// Landing screen: HAWKEYE in dots over falling binary; the dots tilt with the pointer, and pressing the
// name scatters them and opens the dashboard. Once per browser session (or on demand with ?intro=1), and
// never without JavaScript. Loaded without defer from <head>, so the gate below runs before the first paint.
(() => {
  const root = document.documentElement;
  // ?intro=1 forces the landing screen: it ignores the once-per-session flag.
  const force = new URLSearchParams(location.search).get("intro") === "1";
  let seen = false;
  try { seen = seen || !!sessionStorage.getItem("hk-intro"); sessionStorage.setItem("hk-intro", "1"); } catch (e) { /* plays each time */ }
  if (seen && !force) return;
  root.classList.add("intro-play", "intro-on");
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", play, { once: true });
  else play();

  // 7-by-9 dot letters; the second letter is the logo's beacon (two arcs over a diamond with a hole).
  const WORD = ["H", "*", "W", "K", "E", "Y", "E"];
  const LETTERS = {
    H: ["1100011", "1100011", "1100011", "1100011", "1111111", "1100011", "1100011", "1100011", "1100011"],
    "*": ["0111110", "1000001", "0011100", "0100010", "0001000", "0011100", "0110110", "0011100", "0001000"],
    W: ["1100011", "1100011", "1100011", "1100011", "1101011", "1101011", "1111111", "1110111", "1100011"],
    K: ["1100011", "1100110", "1101100", "1111000", "1110000", "1111000", "1101100", "1100110", "1100011"],
    E: ["1111111", "1100000", "1100000", "1100000", "1111110", "1100000", "1100000", "1100000", "1111111"],
    Y: ["1100011", "1100011", "0110110", "0111110", "0011100", "0011100", "0011100", "0011100", "0011100"],
  };

  function rain(box) {
    for (let c = 0; c < 28; c++) {
      const col = document.createElement("div");
      col.className = "intro-col";
      col.style.cssText = `left:${(c / 28) * 100}%;animation-duration:${9 + (c * 11) % 12}s;animation-delay:${-((c * 13) % 20)}s`;
      col.textContent = Array.from({ length: 12 + (c * 7) % 17 }, (_, r) => ((c + r * 3) % 2 ? "0" : "1")).join("\n");
      box.append(col);
    }
  }

  function dots(box) {
    const mid = (WORD.length * 8 - 2) / 2;
    WORD.forEach((ch, li) => {
      const letter = document.createElement("span");
      letter.className = "intro-letter";
      let k = 0;
      LETTERS[ch].forEach((row, ri) => [...row].forEach((lit, ci) => {
        if (lit !== "1") return;
        const x = (li * 8 + ci - mid) / mid, y = (ri - 4) / 4, a = Math.atan2(y, x);
        const d = 145 + ((li * 31 + ri * 13 + ci * 7) % 90);
        const dot = document.createElement("span");
        dot.className = "intro-dot";
        dot.style.cssText = `grid-area:${ri + 1}/${ci + 1};--ax:${Math.abs(x).toFixed(2)};--ay:${Math.abs(y).toFixed(2)};`
          + `--z:${((li - 3) * 1.5 + (ri - 4) * 0.5).toFixed(1)}px;--sx:${(Math.cos(a) * d).toFixed(0)}px;`
          + `--sy:${(Math.sin(a) * d).toFixed(0)}px;--sz:${(Math.sin(a + li) * d * 0.55).toFixed(0)}px;--k:${k++ % 13}`;
        letter.append(dot);
      }));
      box.append(letter);
    });
  }

  function play() {
    const el = document.getElementById("intro");
    if (!el) { root.classList.remove("intro-play", "intro-on"); return; }
    const button = el.querySelector(".intro-launch");
    const logo = el.querySelector(".intro-logo");
    rain(el.querySelector(".intro-rain"));
    dots(logo);
    requestAnimationFrame(() => el.classList.add("go"));

    // pointer position within the button, -1..1; CSS eases the dots towards it
    button.addEventListener("pointermove", (ev) => {
      const b = button.getBoundingClientRect();
      logo.style.setProperty("--px", (((ev.clientX - b.left) / b.width - 0.5) * 2).toFixed(3));
      logo.style.setProperty("--py", (((ev.clientY - b.top) / b.height - 0.5) * 2).toFixed(3));
    });
    button.addEventListener("pointerleave", () => { logo.style.setProperty("--px", 0); logo.style.setProperty("--py", 0); });

    let done = false;
    function close(wait) {
      if (done) return;
      done = true;
      setTimeout(() => {
        el.classList.add("out");
        root.classList.remove("intro-on");
        root.classList.add("intro-reveal");
        setTimeout(() => { el.remove(); root.classList.remove("intro-play", "intro-reveal"); }, 500);
      }, wait);
    }
    button.addEventListener("click", () => {
      if (done) return;
      el.classList.add("scatter");
      button.disabled = true;
      document.getElementById("intro-prompt").textContent = "Connecting to network…";
      close(0);
    });
    window.addEventListener("keydown", (ev) => { if (ev.key === "Escape") close(0); });
  }
})();
