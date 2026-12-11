// Refreshes the live part of the attack lab (stats, attacks, events) every 2 s; the launch form is never touched.
(() => {
  const live = document.getElementById("live");
  if (!live) return;
  async function tick() {
    if (document.hidden) return;
    try {
      const res = await fetch("/live", { cache: "no-store" });
      if (!res.ok) return;
      const html = await res.text();
      if (html !== live.innerHTML) {
        const feed = live.querySelector(".feed");
        const scroll = feed ? feed.scrollTop : 0;
        live.innerHTML = html;
        const next = live.querySelector(".feed");
        if (next) next.scrollTop = scroll;
      }
    } catch (_) { /* lab restarting: try again */ }
  }
  setInterval(tick, 2000);
})();
