"""Figures of the Phase 2 report, drawn at their printed width (python -m docs.report.make_report_figures).

Results come from reports/; the timeline and the attack map also need data/ and the frozen detector,
the four-layer figure needs the demo audit log (python -m scripts.demo_end_to_end).
"""
import json
import sqlite3
import sys
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(ROOT))
DET = ROOT / "reports" / "detection"
BLUE, LIGHT, GREY, RED, ORANGE, GREEN = "#257de0", "#a9c8f0", "#999999", "#d64545", "#f47230", "#00b894"
BAR, INK, INK2, GRID = "#c4c4c4", "#191919", "#666666", "#e3e3e3"
COL, WIDE = 3.5, 7.16
plt.rcParams.update({"font.size": 7.5, "font.family": "DejaVu Sans", "axes.edgecolor": GRID, "axes.labelcolor": INK2,
                     "xtick.color": INK2, "ytick.color": INK2, "text.color": INK, "legend.fontsize": 7,
                     "legend.frameon": False, "axes.titlesize": 7.5, "axes.titleweight": "bold",
                     "axes.titlelocation": "left", "pdf.fonttype": 42})
FAMILY = {"cycle_shaped": "cycle-shaped", "invalid_range": "out of range", "intermittent_offset": "intermittent offset",
          "multi_offset": "multi-station offset", "network_bias": "network-wide bias", "rain_inject": "rain injected",
          "rain_scale": "rain scaled", "rain_suppress": "rain suppressed", "realistic_replace": "realistic replay"}


def clean(ax, axis="y"):
    ax.grid(axis=axis, color=GRID, linewidth=.6)
    ax.set_axisbelow(True)
    for side in ("top", "right"):
        ax.spines[side].set_visible(False)
    ax.tick_params(length=0)


def pct(ax, axis="x"):
    (ax.xaxis if axis == "x" else ax.yaxis).set_major_formatter(matplotlib.ticker.PercentFormatter(1.0, decimals=0))


def baselines():
    """Our detector against standard detection on the 2024 test (README style, column width)."""
    fam = pd.read_csv(DET / "test_by_family.csv")
    fam["caught"] = fam.event_recall * fam.events
    caught = fam.groupby("policy").caught.sum() / fam.groupby("policy").events.sum()
    var = pd.read_csv(DET / "test_by_variable.csv").query("variable == 'all'").set_index("policy")
    order = ["isolation forest", "unsupervised", "selected"]
    names = {"selected": "Our detector", "unsupervised": "Statistical thresholds", "isolation forest": "Isolation Forest"}
    panels = [(caught, "Attacks caught", "pct", 1.3, None),
              (var.f1, "Point F1, all variables", "f1", 1.0, None),
              (var.false_episodes_per_stream_day, "False alarms per stream-day (budget 0.05)", "fa", .1, .05)]
    fig, axes = plt.subplots(3, 1, figsize=(COL, 3.0))
    for ax, (values, title, kind, xmax, budget) in zip(axes, panels):
        vals = [float(values[o]) for o in order]
        ax.barh(range(3), vals, height=.66, color=[BLUE if o == "selected" else BAR for o in order])
        best = float(values["selected"])
        for i, (o, v) in enumerate(zip(order, vals)):
            text = f"{v:.0%}" if kind == "pct" else (f"{v:.2f}" if kind == "f1" else f"{v:.3f}")
            if kind == "f1" and o != "selected" and v > 0:
                text += f"  (ours {best / v:.1f}× higher)" if best / v < 10 else f"  (ours {best / v:.0f}× higher)"
            ax.text(v + xmax * .015, i, text, va="center", fontsize=6.5, color=INK,
                    fontweight="bold" if o == "selected" else "normal")
        if budget:
            ax.axvline(budget, color=INK2, ls="--", lw=.8)
        ax.set_yticks(range(3), [names[o] for o in order], fontsize=6.5)
        for t, o in zip(ax.get_yticklabels(), order):
            t.set_color(INK if o == "selected" else INK2)
            t.set_fontweight("bold" if o == "selected" else "normal")
        ax.set_xlim(0, xmax)
        ax.set_xticks([])
        ax.set_title(title, fontsize=7)
        clean(ax, "x")
        ax.grid(False)
        ax.spines["bottom"].set_visible(False)
    fig.tight_layout(h_pad=.6)
    return fig


def families():
    """Attacks detected per family on the 2024 test (README style)."""
    fam = pd.read_csv(DET / "test_by_family.csv").query("policy == 'selected'").sort_values("event_recall")
    fig, ax = plt.subplots(figsize=(COL, 3.1))
    y = np.arange(len(fam))
    ax.barh(y, fam.event_recall, height=.62, color=BLUE)
    for i, (r, d) in enumerate(zip(fam.event_recall, fam.median_delay_minutes)):
        delay = "at onset" if d == 0 else f"{d:g} min"
        ax.text(r + .015, i, f"{r:.0%} · {delay}", va="center", fontsize=6, color=INK2)
    ax.set_yticks(y, [FAMILY.get(f, f) for f in fam.family], fontsize=6.5)
    ax.set_xlim(0, 1.42)
    ax.set_xticks([0, .25, .5, .75, 1])
    pct(ax)
    ax.set_xlabel("attacks with an alert while they run (label: median delay)")
    ax.set_title(f"Layer 3: attacks detected, 2024 test ({int(fam.events.sum())})", fontsize=7.5)
    clean(ax, "x")
    fig.tight_layout()
    return fig


def layer4_response():
    """Share of attacked stations suspicious / quarantined during the attack, per family (README style)."""
    l4 = json.loads((ROOT / "reports" / "layer4-thresholds.json").read_text())
    fam = pd.DataFrame(l4["test_2024_by_family"]).sort_values("quarantined_share")
    fig, ax = plt.subplots(figsize=(COL, 3.4))
    y = np.arange(len(fam))
    h = .38
    ax.barh(y + h / 2, fam.suspicious_share, h * .92, color=ORANGE, label="marked suspicious")
    ax.barh(y - h / 2, fam.quarantined_share, h * .92, color=BLUE, label="quarantined")
    for i, (q, m) in enumerate(zip(fam.quarantined_share, fam.median_minutes_to_quarantine)):
        if q > 0 and pd.notna(m):
            ax.text(q + .01, i - h / 2, f"{m:g} min", va="center", fontsize=5.5, color=INK2)
    ax.set_yticks(y, [FAMILY.get(f, f) for f in fam.family], fontsize=6.5)
    ax.set_xlim(0, 1.12)
    pct(ax)
    ax.set_xlabel("attacked stations during the attack (label: median time to quarantine)", fontsize=6.5)
    t = l4["test_2024"]
    ax.set_title(f"Layer 4: response, 2024 test ({t['events_quarantined_share']:.0%} quarantined)", fontsize=7.5)
    ax.legend(loc="upper center", bbox_to_anchor=(.42, -.13), ncol=2, fontsize=6)
    clean(ax, "x")
    fig.tight_layout()
    return fig


def station_map():
    """The 155 stations on the WegenerNet grid (README style, column width)."""
    st = pd.read_csv(ROOT / "config" / "stations.csv")
    x0, y0 = st.easting_m.min(), st.northing_m.min()
    fig, ax = plt.subplots(figsize=(COL, 2.55))
    for e, n in zip(st.easting_m, st.northing_m):
        ax.add_patch(plt.Rectangle(((e - x0 - 750) / 1000, (n - y0 - 750) / 1000), 1.5, 1.5,
                                   facecolor="#cce3fd", edgecolor="white", linewidth=.8))
    ax.scatter((st.easting_m - x0) / 1000, (st.northing_m - y0) / 1000, s=4, color=BLUE, zorder=3)
    ax.set_aspect("equal")
    ax.autoscale_view()
    ax.set_xlabel("km east")
    ax.set_ylabel("km north")
    ax.set_title(f"The {len(st)} monitored stations: WegenerNet, Feldbach (Austria)")
    clean(ax, "both")
    ax.grid(False)
    fig.tight_layout()
    return fig


def attack_examples():
    """One station of eight injected attacks in validation-01 (README style)."""
    from core.detection.attacks import generate, inject
    from core.detection.common import load_config
    from core.detection.data import load_episode
    from core.detection.features import cfg_warmup
    from core.detection.stages import load_ref
    cfg = load_config()
    ref, warm = load_ref(), cfg_warmup(cfg)
    ep = load_episode("validation", 1, cfg)
    seed = cfg["attacks"]["seeds"]["validation"] + 1
    specs = generate(ep.values, ep.starts, ref.xy, ref, cfg, np.random.default_rng(seed), "dev", warm,
                     episode_key=ep.key)
    inj = inject(ep.values, ep.starts, specs, ref, cfg, seed)
    show = ["offset", "drift", "spike", "multi_offset", "network_bias", "realistic_replace", "flatline", "rain_inject"]
    units = {0: "T (°C)", 1: "RH (%)", 2: "rain (mm)"}
    fig, axes = plt.subplots(4, 2, figsize=(COL, 4.9))
    for ax, fam in zip(axes.ravel(), show):
        e = next(x for x in inj.events if x["family"] == fam)
        v, a, b = e["variables"][0], e["start"], e["end"]
        s = e["sites"][int(np.argmax(inj.changed[a:b, e["sites"], v].sum(axis=0)))]
        lo, hi = max(0, a - 72), min(len(ep.starts), min(b, a + 576) + 72)
        hours = (np.arange(lo, hi) - a) * 5 / 60
        ax.axvspan(0, (b - a) * 5 / 60, color=BLUE, alpha=.08, lw=0)
        ax.plot(hours, ep.values[lo:hi, s, v], color=GREY, lw=1.1, label="true")
        ax.plot(hours, inj.observed[lo:hi, s, v], color=BLUE, lw=1.1, label="attacked")
        size = "" if e.get("amplitude") is None else f", {e['amplitude']:g} {('°C', '%', 'mm/h')[v]}"
        size = f", {e['days_back']} d earlier" if fam == "realistic_replace" else size
        ax.set_title(f"{FAMILY.get(fam, fam)}{size}", fontsize=6.5)
        ax.set_xlabel("hours from onset", fontsize=6)
        ax.set_ylabel(units[v], fontsize=6)
        ax.tick_params(labelsize=5.5)
        clean(ax, "both")
    axes[0, 0].legend(loc="lower left", fontsize=5.5)
    fig.tight_layout(h_pad=.3, w_pad=.5)
    return fig


def tradeoff():
    ev = pd.read_csv(DET / "evasion.csv")
    cells = [("offset", "one station", BLUE, "o"), ("drift", "one station, 6-h ramp", ORANGE, "s"),
             ("patch_3km", "all stations within 3 km", GREEN, "^"), ("patch_6km", "all stations within 6 km", "#7b5cc4", "D"),
             ("network_bias", "all 155 stations", GREY, "v")]
    fig, (a, b) = plt.subplots(1, 2, figsize=(COL, 1.9), sharex=True)
    for name, label, c, m in cells:
        d = ev[(ev.attack == name) & (ev.variable == "T")].sort_values("amplitude")
        a.plot(d.amplitude, d.event_recall, color=c, marker=m, ms=2.5, lw=1, label=label)
        b.plot(d.amplitude, d.point_recall, color=c, marker=m, ms=2.5, lw=1)
        b.plot(d.amplitude, d.chance_point_rate, color=c, lw=.6, ls=":")
    a.set_title("Attacks caught")
    b.set_title("Attacked values flagged")
    for ax in (a, b):
        ax.set_xscale("log")
        ax.set_xticks([.25, .5, 1, 2, 4], ["0.25", "0.5", "1", "2", "4"])
        ax.minorticks_off()
        ax.set_ylim(0, 1.03)
        ax.yaxis.set_major_formatter(matplotlib.ticker.PercentFormatter(1.0, decimals=0))
        ax.set_xlabel("shift held for 6 h (°C)")
        clean(ax, "both")
    fig.legend(*a.get_legend_handles_labels(), loc="lower center", ncol=3, fontsize=5.8, handlelength=1.4,
               columnspacing=.8)
    fig.tight_layout(w_pad=1.2, rect=(0, .17, 1, 1))
    return fig


def story():
    """One spoofed station of the end-to-end demo through the four layers (demo audit log)."""
    from scripts.demo_end_to_end import KELVIN, SPOOF_KELVIN, SPOOF_TICKS, SPOOFED
    db = ROOT / "local" / "demo-audit-log.sqlite3"
    con = sqlite3.connect(f"file:{db}?mode=ro", uri=True)
    rows = [json.loads(p) for (p,) in con.execute(
        "select payload from audit_log where kind='trust_decision' and sensor_id=? order by seq", (SPOOFED,))]
    t = np.arange(len(rows)) * 5 / 60
    e = [r["evidence"][0] for r in rows]
    raw = np.array([x["raw_value"] - KELVIN for x in e])
    rel = np.array([np.nan if x["released_value"] is None else x["released_value"] - KELVIN for x in e])
    attacked = np.isin(np.arange(len(rows)), list(SPOOF_TICKS))
    truth = raw - SPOOF_KELVIN * attacked
    p = np.array([x["p_value"] if x["p_value"] is not None else np.nan for x in e])
    alert = np.array([x["alert"] for x in e])
    alpha = e[0]["alpha"]
    valid = np.array([x["provenance_status"] == "valid" for x in e])
    state = np.array([{"trusted": 0, "suspicious": 1, "quarantined": 2}[r["state"]] for r in rows])
    on, off = SPOOF_TICKS.start * 5 / 60, SPOOF_TICKS.stop * 5 / 60

    fig, axes = plt.subplots(4, 1, figsize=(COL, 3.25), sharex=True,
                             gridspec_kw={"height_ratios": [2.4, .32, 1.35, .32]})
    ax = axes[0]
    ax.axvspan(on, off, color=BLUE, alpha=.07, lw=0)
    ax.plot(t, truth, color=GREY, lw=1.2, label="true")
    ax.plot(t, raw, color=RED, lw=1, label="received (signed by the sensor)")
    ax.plot(t, rel, color=BLUE, lw=1.2, ls="--", label="released by Layer 4")
    ax.set_ylabel("T (°C)")
    ax.set_title("Spoofed sensor: +2 °C added before signing")
    ax.legend(loc="upper left", fontsize=6, handlelength=1.6)
    clean(ax, "both")
    ax = axes[1]
    ax.fill_between(t, 0, 1, where=valid, color=GREEN, step="mid", lw=0)
    ax.set_yticks([.5], ["L1"])
    ax.text(t[-1] / 2, .5, "signature valid on every reading", ha="center", va="center", fontsize=6, color="white",
            fontweight="bold")
    ax = axes[2]
    ax.plot(t, -np.log10(np.clip(p, 1e-7, 1)), color=BLUE, lw=1)
    ax.axhline(-np.log10(alpha), color=INK2, ls="--", lw=.7)
    ax.text(t[-1] - .1, -np.log10(alpha) + .25, f"α = {alpha:g}", fontsize=6, color=INK2, ha="right")
    hit = np.flatnonzero(alert)
    ax.scatter(t[hit], np.full(len(hit), .25), marker="|", s=18, color=RED, lw=.8)
    ax.set_ylabel("L3  −log₁₀ p")
    clean(ax, "both")
    ax = axes[3]
    colors = {0: GREEN, 1: ORANGE, 2: RED}
    for s, c in colors.items():
        ax.fill_between(t, 0, 1, where=state == s, color=c, step="mid", lw=0)
    first = {s: t[np.argmax(state == s)] for s in (1, 2) if (state == s).any()}
    for s, name in ((1, "susp."), (2, "quarantined")):
        if s in first:
            ax.text(first[s] + .1, .5, name, va="center", fontsize=6, color="white", fontweight="bold")
    ax.text(.1, .5, "trusted", va="center", fontsize=6, color="white", fontweight="bold")
    ax.set_yticks([.5], ["L4"])
    ax.set_xlabel("hours (5 March 2024, UTC)")
    for ax in (axes[1], axes[3]):
        ax.set_ylim(0, 1)
        for side in ("top", "right", "left", "bottom"):
            ax.spines[side].set_visible(False)
        ax.tick_params(length=0)
        ax.axvspan(on, off, fill=False, lw=0)
    axes[-1].set_xlim(t[0], t[-1])
    fig.tight_layout(h_pad=.3)
    return fig


def _detector_inputs(split, key):
    from core.detection.common import REPORTS, SHORT, WORK, load_config, read_json, season_of
    from core.detection.stages import load_tails, p_values_for, rolling_for
    sel = read_json(REPORTS / "selection.json")["selected"]
    names = sorted({sel[v]["model"] for v in SHORT} | {"unsupervised"})
    d = np.load(WORK / split / f"{key}.npz")
    pv = p_values_for({m: d[f"attacked|{m}"] for m in names}, load_tails(), season_of(d["months"].astype(int)),
                      rolling=rolling_for(key, load_config(), models=set(names)))
    return sel, d, pv, read_json(WORK / split / f"{key}_events.json")


def attack_map():
    """A 3 °C patch on every station within 3 km (2024 test): what the attacker changed, what the detector sees."""
    from core.detection import decision
    from core.detection.stages import load_ref
    ref = load_ref()
    sel, d, pv, events = _detector_inputs("test", "test-11")
    e = next(x for x in events if x["family"] == "multi_offset")
    pol = sel["T"]
    pvv = {k: a[..., 0] for k, a in pv.items()}
    p = decision.combined_p(pol, pvv)
    alert = decision.alerts(pol, pvv)
    t = e["start"] + 12
    xy = (np.asarray(ref.xy) - np.asarray(ref.xy).min(0)) / 1000
    sites = np.asarray(e["sites"])
    shift = np.zeros(len(xy))
    shift[sites] = e["amplitude"]
    centre = xy[sites].mean(0)
    fig, (a, b) = plt.subplots(1, 2, figsize=(COL, 2.0))
    s1 = a.scatter(xy[:, 0], xy[:, 1], c=shift, cmap="Reds", vmin=0, vmax=e["amplitude"] * 1.15, s=11, marker="s",
                   edgecolors="none")
    a.set_title(f"Attack: +{e['amplitude']:g} °C, {len(sites)} stations", fontsize=6.5)
    score = -np.log10(np.clip(p[t], 1e-7, 1))
    s2 = b.scatter(xy[:, 0], xy[:, 1], c=score, cmap="Blues", vmin=0, vmax=6, s=11, marker="s", edgecolors="none")
    hit = alert[t]
    b.scatter(xy[hit, 0], xy[hit, 1], s=22, facecolors="none", edgecolors=RED, linewidths=.7)
    b.set_title(f"Detector, 1 h later: {int(hit[sites].sum())}/{len(sites)}", fontsize=6.5)
    for ax, sc, label in ((a, s1, "°C"), (b, s2, "−log₁₀ p")):
        ax.add_patch(plt.Circle(centre, e["radius_m"] / 1000, fill=False, ls="--", lw=.7, color=INK2))
        ax.set_aspect("equal")
        ax.set_xticks([])
        ax.set_yticks([])
        for side in ax.spines.values():
            side.set_visible(False)
        cb = fig.colorbar(sc, ax=ax, fraction=.035, pad=.02)
        cb.ax.tick_params(labelsize=5.5, length=0)
        cb.outline.set_visible(False)
        cb.set_label(label, fontsize=5.5, labelpad=1)
    a.plot([0, 5], [-1.2, -1.2], color=INK, lw=1)
    a.text(2.5, -2.4, "5 km", ha="center", fontsize=6)
    fig.tight_layout(w_pad=1.2)
    return fig


def timeline():
    """Three 2023 validation attacks: true and attacked value, and the selected rule's -log10 p."""
    from core.detection import decision
    from core.detection.attacks import generate, inject
    from core.detection.common import load_config
    from core.detection.data import load_episode
    from core.detection.features import cfg_warmup
    from core.detection.stages import load_ref
    cfg = load_config()
    ref, warm = load_ref(), cfg_warmup(cfg)
    ep = load_episode("validation", 1, cfg)
    seed = cfg["attacks"]["seeds"]["validation"] + 1
    specs = generate(ep.values, ep.starts, ref.xy, ref, cfg, np.random.default_rng(seed), "dev", warm,
                     episode_key=ep.key)
    inj = inject(ep.values, ep.starts, specs, ref, cfg, seed)
    sel, d, pv, events = _detector_inputs("validation", ep.key)
    fig, axes = plt.subplots(2, 3, figsize=(7.16, 2.3), sharex="col", gridspec_kw={"height_ratios": [1.2, 1]})
    for col, fam in enumerate(["offset", "drift", "multi_offset"]):
        e = next(x for x in events if x["family"] == fam)
        v, s = e["variables"][0], e["sites"][len(e["sites"]) // 2]
        pol = sel["T"]
        pvv = {k: a[..., v] for k, a in pv.items()}
        alert = decision.alerts(pol, pvv, d["attacked|network"][:, v])[:, s]
        p = decision.combined_p(pol, pvv)[:, s]
        a0, b0 = e["start"], e["end"]
        lo, hi = max(warm, a0 - 72), min(len(ep.starts), min(b0, a0 + 576) + 72)
        h = (np.arange(lo, hi) - a0) * 5 / 60
        ax = axes[0, col]
        ax.axvspan(0, (b0 - a0) * 5 / 60, color=BLUE, alpha=.07, lw=0)
        ax.plot(h, ep.values[lo:hi, s, v], color=GREY, lw=1.1, label="true")
        ax.plot(h, inj.observed[lo:hi, s, v], color=BLUE, lw=1.1, label="attacked")
        ax.set_title(f"{FAMILY.get(fam, fam)}, {e['amplitude']:g} °C")
        ax.set_ylabel("T (°C)")
        clean(ax, "both")
        ax = axes[1, col]
        ax.plot(h, -np.log10(np.clip(p[lo:hi], 1e-9, 1)), color=BLUE, lw=.9)
        ax.axhline(-np.log10(pol["alpha"]), color=INK2, ls="--", lw=.7)
        ax.text(h[0], -np.log10(pol["alpha"]) + .2, f"α = {pol['alpha']:g}", fontsize=6, color=INK2)
        hit = np.flatnonzero(alert[lo:hi])
        ax.scatter(h[hit], np.full(len(hit), .25), marker="|", s=25, color=RED, lw=.8, label="alert")
        ax.set_ylabel("−log₁₀ p")
        ax.set_xlabel("hours from onset")
        clean(ax, "both")
    axes[0, 0].legend(loc="lower left", fontsize=6)
    axes[1, 0].legend(loc="upper left", fontsize=6)
    fig.tight_layout(h_pad=.4, w_pad=.8)
    return fig


def main():
    only = set(sys.argv[1:])
    for name, make in [("fig_baselines", baselines), ("fig_families", families), ("fig_layer4", layer4_response),
                       ("fig_stations", station_map), ("fig_attacks", attack_examples), ("fig_tradeoff", tradeoff),
                       ("fig_story", story), ("fig_attack_map", attack_map), ("fig_timeline", timeline)]:
        if only and name not in only:
            continue
        fig = make()
        fig.savefig(HERE / f"{name}.pdf", bbox_inches="tight", pad_inches=.02)
        plt.close(fig)
        print("wrote", HERE / f"{name}.pdf")


if __name__ == "__main__":
    main()
