// Layer 4 sensor map: Leaflet + OpenStreetMap tiles (optional), one block per sensor coloured by trust state.
// Data: GeoJSON from /api/map (dashboard/app.py, core/response/geo.py). Sensor ids come from untrusted
// messages, so they only ever reach the DOM through textContent / encodeURIComponent, never as HTML.
(() => {
  const el = document.getElementById("map");
  if (!el || !window.L) return;
  const STATES = ["trusted", "suspicious", "quarantined", "nodata"];
  // "nodata": a monitored grid sensor Layer 4 has not decided on yet; an unknown state counts as the worst.
  const stateOf = (p) => (STATES.includes(p.state) ? p.state : "quarantined");
  const label = (p) => (p.state === "nodata" ? "no data" : p.state || "unknown");
  const fmt = (v, d = 2) => (typeof v === "number" ? v.toFixed(d) : "–");
  const $ = (id) => document.getElementById(id);
  const node = (tag, cls, text) => {
    const n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text !== undefined) n.textContent = text;
    return n;
  };

  // ------------------------------------------------------------------------------------------ map
  const map = L.map(el, { zoomControl: true, zoomSnap: 0.25, wheelPxPerZoomLevel: 90 });
  // Leaflet creates a layer's SVG element only once the map has a view, and build() needs those elements.
  map.setView([46.93, 15.9], 11);           // WegenerNet Feldbach region until the data arrives
  const bases = {};
  if (el.dataset.tiles) {
    bases["OpenStreetMap"] = L.tileLayer(el.dataset.tiles, {
      maxZoom: 19, attribution: el.dataset.attribution || "", crossOrigin: true,
    }).addTo(map);
  }
  bases["No basemap"] = L.layerGroup();
  if (!el.dataset.tiles) bases["No basemap"].addTo(map);
  const blocks = L.featureGroup().addTo(map);
  const pins = L.featureGroup().addTo(map);
  const stations = L.featureGroup();
  L.control.layers(bases, { "Grid blocks": blocks, "Sensor sites": pins, "Weather stations": stations },
                   { collapsed: true }).addTo(map);
  L.control.scale({ imperial: false }).addTo(map);

  const items = new Map();          // sensor_id -> { poly, pin, li, props }
  const hidden = new Set();          // states switched off in the filter
  let query = "";                    // sensor id filter from the search box
  let selected = null;
  let fitted = false;
  let version = null;
  let network = null;                // bounds of the monitored grid, once loaded
  const AUSTRIA = [47.6, 13.3];
  const still = false;   // animations always play, whatever the OS motion setting
  // "Fly to the network" (intro card): from Austria down to the grid, the way the intro card zooms in.
  function fly() {
    if (!network) return;
    if (still) { map.fitBounds(network, { padding: [24, 24], animate: false }); return; }
    map.flyToBounds(network, { padding: [24, 24], duration: 2.4, easeLinearity: 0.2 });
  }
  document.addEventListener("l4:fly", () => {
    if (!network) return;
    if (el.dataset.tiles && !still) {
      map.setView(AUSTRIA, 7, { animate: false });
      setTimeout(fly, 700);                       // after the page has scrolled to the map
    } else {
      fly();
    }
  });

  // ------------------------------------------------------------------------------------------ details
  function tip(p) {
    const box = node("div", `map-tip ${stateOf(p)}`);
    box.append(node("strong", "mono", p.sensor_id), " ", node("span", `badge ${stateOf(p)}`, label(p)));
    box.append(node("div", "", p.state === "nodata"
      ? `monitored grid cell · ${p.block_m >= 1000 ? p.block_m / 1000 + " km" : p.block_m + " m"} block · no Layer 4 decision yet`
      : `trust ${fmt(p.trust_score)} · alerts ${p.alert_count_short}/${p.alert_count_long}` +
        ` · L1 failures ${p.provenance_failures_recent}`));
    return box;
  }

  // The pinned card sits on the side of the map away from its sensor, so it never hides the block it describes.
  function placeCard() {
    const it = selected && items.get(selected);
    if (!it) return;
    const x = map.latLngToContainerPoint(it.pin.getLatLng()).x;
    $("map-detail").classList.toggle("right", x <= map.getSize().x / 2 + 1);
  }

  function showDetail(p) {
    const box = $("map-detail");
    box.replaceChildren();
    // Floating card over the map: a click-through preview while hovering, clickable once pinned.
    box.classList.toggle("pinned", Boolean(p));
    if (!p) return;
    placeCard();
    const close = node("button", "card-close", "×");
    close.type = "button";
    close.title = "Unpin";
    close.setAttribute("aria-label", "unpin this sensor");
    close.addEventListener("click", () => select(p.sensor_id, false));
    box.append(close);
    const head = node("div", "why-head");
    const where = (facts) => {
      const add = (k, v) => facts.append(node("dt", "", k), node("dd", "", v));
      add("cell", `y ${p.cell[0]} · x ${p.cell[1]}`);
      add("block", `${p.block_cells} × ${p.block_cells} cells (${p.block_m >= 1000 ? p.block_m / 1000 + " km" : p.block_m + " m"})`);
      add("UTM 33N", `${p.utm[0].toFixed(0)} E · ${p.utm[1].toFixed(0)} N`);
      add("lon / lat", `${p.site[0].toFixed(5)} · ${p.site[1].toFixed(5)}`);
      add("network", p.network ? "monitored station" : "outside the monitored grid");
    };
    if (p.state === "nodata") {
      head.append(node("span", "mono", p.sensor_id), node("span", "badge nodata", "no data"));
      const facts = node("dl", "map-facts");
      where(facts);
      box.append(head, facts, node("p", "explain",
        "Part of the monitored grid, but the audit log has no Layer 4 decision for it yet: its readings have not " +
        "reached Layer 4 (no Layer 1 verdict and no Layer 3 score)."));
      return;
    }
    const link = node("a", "mono", p.sensor_id);
    link.href = "/sensors/" + encodeURIComponent(p.sensor_id);
    head.append(link, node("span", `badge ${stateOf(p)}`, label(p)));
    if (p.cause) head.append(node("span", "muted", p.cause));
    const bar = node("span", "bar");
    const fill = node("span");
    fill.style.width = `${Math.max(0, Math.min(1, p.trust_score || 0)) * 100}%`;
    bar.append(fill);
    const facts = node("dl", "map-facts");
    const add = (k, v) => facts.append(node("dt", "", k), node("dd", "", v));
    add("trust", "");
    facts.lastChild.append(bar, ` ${fmt(p.trust_score)}`);
    add("alerted ticks", `${p.alert_count_short} (6 h) · ${p.alert_count_long} (12 h)`);
    add("L1 failures", `${p.provenance_failures_recent} (2 h)`);
    add("category", p.category || "–");
    add("actions", (p.actions || []).join(", ") || "none");
    where(facts);
    add("last decision", String(p.ts || "").replace("T", " ").slice(0, 16) + " UTC");
    box.append(head, facts, node("p", "explain", p.explanation || ""));
    const open = node("a", "button", "Open sensor page →");
    open.href = link.href;
    box.append(open);
  }

  // ------------------------------------------------------------------------------------------ hover / select
  function highlight(id, on) {
    const it = items.get(id);
    if (!it) return;
    it.poly.getElement()?.classList.toggle("hover", on);
    it.pin.getElement()?.classList.toggle("hover", on);
    it.li.classList.toggle("hover", on);
    // Hover previews with the tooltip only; the full card belongs to the pinned (clicked) sensor.
    if (on && it.props.state !== "nodata") it.poly.bringToFront();
  }

  function select(id, fly) {
    if (selected && items.get(selected)) {
      const prev = items.get(selected);
      prev.poly.getElement()?.classList.remove("selected");
      prev.pin.getElement()?.classList.remove("selected");
      prev.li.classList.remove("selected");
    }
    selected = selected === id && !fly ? null : id;
    const it = selected && items.get(selected);
    if (it) {
      it.poly.getElement()?.classList.add("selected");
      it.pin.getElement()?.classList.add("selected");
      it.li.classList.add("selected");
      if (it.props.state !== "nodata") it.poly.bringToFront();
      if (fly) map.flyToBounds(it.poly.getBounds().pad(2), { maxZoom: 15, duration: 0.7 });
      history.replaceState(null, "", "#" + encodeURIComponent(id));
      it.li.scrollIntoView({ block: "nearest", behavior: "smooth" });
    } else {
      history.replaceState(null, "", location.pathname);
    }
    showDetail(it ? it.props : null);
  }

  // The block's tooltip follows the mouse over the block; from the site pin or the side list it opens
  // anchored on the site, so the same card appears wherever the sensor is hovered.
  const siteTip = (id, on) => {
    const it = items.get(id);
    if (!it) return;
    if (on) it.poly.openTooltip(it.pin.getLatLng());
    else it.poly.closeTooltip();
  };

  const wire = (layer, id, anchored) => {
    layer.on("mouseover", () => { highlight(id, true); if (anchored) siteTip(id, true); });
    layer.on("mouseout", () => { highlight(id, false); if (anchored) siteTip(id, false); });
    layer.on("click", () => select(id, false));
  };

  // ------------------------------------------------------------------------------------------ build / update
  function applyState(it) {
    const s = stateOf(it.props);
    const off = hidden.has(s) || (query && !it.props.sensor_id.toLowerCase().includes(query));
    const poly = it.poly.getElement();
    if (poly) {
      STATES.forEach((x) => poly.classList.toggle(x, x === s));
      poly.classList.toggle("off", off);
    }
    const pin = it.pin.getElement();
    if (pin) {
      pin.classList.toggle("off", off);
      pin.querySelector(".pin").className = `pin ${s}`;
    }
    it.li.hidden = off;
    it.li.querySelector(".swatch").className = `swatch ${s}`;
    it.li.querySelector(".trust").textContent = s === "nodata" ? "–" : fmt(it.props.trust_score);
    it.poly.setTooltipContent(tip(it.props));
  }

  function build(features) {
    blocks.clearLayers();
    pins.clearLayers();
    items.clear();
    const list = $("map-list");
    list.replaceChildren();
    const order = { quarantined: 0, suspicious: 1, trusted: 2, nodata: 3 };
    const sorted = [...features].sort((a, b) =>
      order[stateOf(a.properties)] - order[stateOf(b.properties)] ||
      (a.properties.trust_score ?? 0) - (b.properties.trust_score ?? 0) ||
      a.properties.sensor_id.localeCompare(b.properties.sensor_id));
    const made = sorted.map((f) => {
      const p = f.properties;
      const id = p.sensor_id;
      const poly = L.geoJSON(f, { style: { className: "blk", weight: 1 } }).getLayers()[0];
      poly.bindTooltip(tip(p), { sticky: true, direction: "top", offset: [0, -8], className: "map-tooltip" });
      const pin = L.marker([p.site[1], p.site[0]], {
        icon: L.divIcon({ className: "pin-icon", html: '<span class="pin"><i></i></span>', iconSize: [16, 16], iconAnchor: [8, 8] }),
        keyboard: false, riseOnHover: true,
      });
      const li = node("li");
      const btn = node("button", "map-item");
      btn.type = "button";
      btn.append(node("i", "swatch"), node("span", "mono id", id), node("span", "trust num"));
      li.append(btn);
      list.append(li);
      const it = { poly, pin, li, props: p };
      items.set(id, it);
      wire(poly, id, false);
      wire(pin, id, true);
      const listHover = (on) => { highlight(id, on); if (!it.li.hidden) siteTip(id, on); };
      btn.addEventListener("mouseenter", () => listHover(true));
      btn.addEventListener("mouseleave", () => listHover(false));
      btn.addEventListener("focus", () => listHover(true));
      btn.addEventListener("blur", () => listHover(false));
      btn.addEventListener("click", () => select(id, true));
      return it;
    });
    [...made].reverse().forEach((it) => { blocks.addLayer(it.poly); pins.addLayer(it.pin); });   // worst on top
    made.forEach((it, i) => {
      const elPoly = it.poly.getElement();
      if (elPoly) elPoly.style.animationDelay = `${Math.min((made.length - i) * 6, 900)}ms`;   // staggered fade-in
      applyState(it);
    });
  }

  function counts() {
    const c = { trusted: 0, suspicious: 0, quarantined: 0, nodata: 0 };
    items.forEach((it) => { c[stateOf(it.props)] += 1; });
    STATES.forEach((s) => { const n = document.querySelector(`[data-count="${s}"]`); if (n) n.textContent = c[s]; });
  }

  async function load() {
    const res = await fetch(el.dataset.geo, { cache: "no-store" });
    if (!res.ok) throw new Error(res.statusText);
    const geo = await res.json();
    if (!fitted && geo.features.length) {
      const bounds = L.geoJSON(geo).getBounds();
      network = bounds;
      // With a basemap the first view is Austria, and the map flies down to the network once it is on
      // screen (the intro card above zooms from the world to Austria first). Without a basemap, or with
      // reduced motion or a sensor in the URL, it simply fits the network.
      if (el.dataset.tiles && !still && !location.hash) {
        map.setView(AUSTRIA, 7, { animate: false });
        new IntersectionObserver((entries, obs) => {
          if (entries.some((en) => en.isIntersecting)) { obs.disconnect(); setTimeout(fly, 250); }
        }, { threshold: 0.5 }).observe(el);
      } else {
        map.fitBounds(bounds, { padding: [24, 24], animate: false });
      }
    }
    const ids = geo.features.map((f) => f.properties.sensor_id).sort().join("|");
    const same = ids === [...items.keys()].sort().join("|");
    if (same) {
      geo.features.forEach((f) => { const it = items.get(f.properties.sensor_id); it.props = f.properties; applyState(it); });
    } else {
      build(geo.features);
    }
    counts();
    const meta = geo.properties || {};
    const km = (meta.block_m || 0) / 1000;
    $("map-scale").textContent = geo.features.length
      ? `Each block: ${km >= 1 ? km.toFixed(1) + " km" : meta.block_m + " m"} square = ` +
        `${meta.block_cells} × ${meta.block_cells} WegenerNet cells of ${meta.cell_m} m (UTM 33N).` +
        (meta.outside_network ? ` ${meta.outside_network} decided sensor(s) outside the monitored grid are drawn ` +
                                "as their own cells (e.g. the 3 × 3 demo grid)." : "")
      : "No sensor with a grid-cell id to place on the map.";
    $("map-unlocated").textContent = (meta.unlocated || []).length
      ? `Not on the map (id is not a grid cell): ${meta.unlocated.join(", ")}` : "";
    if (!fitted && blocks.getLayers().length) {
      fitted = true;
      const want = decodeURIComponent(location.hash.slice(1));
      if (want && items.has(want)) setTimeout(() => select(want, true), 400);
    }
    if (selected && items.get(selected)) showDetail(items.get(selected).props);
    $("map-status").textContent = `updated ${new Date().toLocaleTimeString()}`;
  }

  // ------------------------------------------------------------------------------------------ filters / live
  document.querySelectorAll("[data-filter]").forEach((box) => {
    box.addEventListener("change", () => {
      box.checked ? hidden.delete(box.dataset.filter) : hidden.add(box.dataset.filter);
      items.forEach(applyState);
    });
  });
  $("map-search").addEventListener("input", (ev) => {
    query = ev.target.value.trim().toLowerCase();
    items.forEach(applyState);
  });

  async function loadStations() {
    const note = $("map-stations");
    try {
      const geo = await (await fetch("/api/stations", { cache: "no-store" })).json();
      const meta = geo.properties || {};
      if (!meta.available) {
        note.textContent = `Weather stations: not shown, ${meta.path} not found (it comes with the WegenerNet download).`;
        return;
      }
      geo.features.forEach((f) => {
        const p = f.properties;
        const [lon, lat] = f.geometry.coordinates;
        const m = L.marker([lat, lon], {
          icon: L.divIcon({ className: "station-icon", html: `<span class="station${p.active ? "" : " inactive"}"></span>`,
                            iconSize: [12, 12], iconAnchor: [6, 6] }),
          keyboard: false, riseOnHover: true,
        });
        const box = node("div", "map-tip station-tip");
        box.append(node("strong", "", `Station ${p.station}`), " ",
                   node("span", "muted", p.active ? "active" : "not active now"));
        box.append(node("div", "", `${p.alt_m != null ? Math.round(p.alt_m) + " m a.s.l. · " : ""}` +
                                   `${lat.toFixed(5)}, ${lon.toFixed(5)}`));
        m.bindTooltip(box, { direction: "top", offset: [0, -6], className: "map-tooltip" });
        stations.addLayer(m);
      });
      stations.addTo(map);
      const active = geo.features.filter((f) => f.properties.active).length;
      note.textContent = `Weather stations: ${geo.features.length} (${active} active now), shown as ◆ — physical ` +
                         "WegenerNet stations, for reference; Layer 4 decides per grid cell.";
    } catch (_) {
      note.textContent = "";
    }
  }
  loadStations();

  map.on("moveend zoomend", placeCard);
  map.on("click", (ev) => { if (ev.originalEvent.target === el || ev.originalEvent.target.classList.contains("leaflet-tile")) select(null, false); });

  async function poll() {
    if (document.hidden) return;
    try {
      const res = await fetch("/api/state-version", { cache: "no-store" });
      const next = String((await res.json()).version);
      if (next !== version) { version = next; await load(); }
    } catch (_) { /* server restarting: retry next interval */ }
  }
  showDetail(null);
  poll();
  setInterval(poll, 10000);
})();
