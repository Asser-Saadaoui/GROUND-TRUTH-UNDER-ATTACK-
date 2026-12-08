"""Figures for the README, drawn from the measured results in ``reports/`` (no data needed).

    python -m scripts.make_readme_figures        # -> docs/figures/*.png

Detector results: ``reports/detection/test_by_family.csv`` and ``test_by_variable.csv`` (2024 test, rule frozen
on 2023). Layer 4: ``reports/layer4-thresholds.json``. Stations: ``config/stations.csv``. Two figures are copied
from the executed notebook ``notebooks/03_detector_training.ipynb`` (attack examples, detection timeline).
"""
import base64
import json

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import pandas as pd

from core.utils import ROOT

OUT = ROOT / "docs" / "figures"
DET = ROOT / "reports" / "detection"
BLUE, ORANGE, AQUA, YELLOW = "#257de0", "#f47230", "#00b894", "#f2a600"
INK, INK2, GRID = "#191919", "#666666", "#e3e3e3"
plt.rcParams.update({"font.family": "DejaVu Sans", "font.size": 10, "axes.edgecolor": GRID, "axes.labelcolor": INK2,
                     "xtick.color": INK2, "ytick.color": INK2, "text.color": INK, "axes.titlesize": 11,
                     "axes.titleweight": "bold", "axes.titlelocation": "left", "figure.facecolor": "white",
                     "savefig.facecolor": "white", "savefig.dpi": 160, "legend.frameon": False})
FAMILY = {"cycle_shaped": "cycle-shaped", "invalid_range": "out of range", "intermittent_offset": "intermittent offset",
          "multi_offset": "multi-station offset", "network_bias": "network-wide bias", "rain_inject": "rain injected",
          "rain_scale": "rain scaled", "rain_suppress": "rain suppressed", "realistic_replace": "realistic replay"}
VARIABLE = {"T": "Temperature", "RH": "Humidity", "Precip": "Precipitation", "all": "All variables"}


def clean(ax, axis="x"):
    ax.grid(axis=axis, color=GRID, linewidth=0.8)
    ax.set_axisbelow(True)
    for side in ("top", "right"):
        ax.spines[side].set_visible(False)
    ax.tick_params(length=0)


def pct(ax, axis="x"):
    fmt = matplotlib.ticker.PercentFormatter(1.0, decimals=0)
    (ax.xaxis if axis == "x" else ax.yaxis).set_major_formatter(fmt)


def detection_by_family():
    fam = pd.read_csv(DET / "test_by_family.csv").query("policy == 'selected'").sort_values("event_recall")
    names = [FAMILY.get(f, f.replace("_", " ")) for f in fam.family]
    fig, ax = plt.subplots(figsize=(8.2, 6.2))
    y = range(len(fam))
    ax.barh(y, fam.event_recall, height=0.62, color=BLUE)
    for i, (r, d) in enumerate(zip(fam.event_recall, fam.median_delay_minutes)):
        delay = "first alert at onset" if d == 0 else f"median delay {d:g} min"
        ax.text(r + 0.01, i, f"{r:.0%}  ·  {delay}", va="center", fontsize=8.5, color=INK2)
    ax.set_yticks(list(y), names)
    ax.set_xlim(0, 1.42)
    ax.set_xticks([0, 0.25, 0.5, 0.75, 1])
    pct(ax)
    ax.set_xlabel("attacks with at least one alert while they run")
    ax.set_title(f"Layer 3: attacks detected on the 2024 test, by family ({int(fam.events.sum())} attacks)")
    clean(ax)
    return fig


def detector_vs_baselines():
    var = pd.read_csv(DET / "test_by_variable.csv")
    policies = [("selected", "Selected detector", BLUE),
                ("selected without network check", "Without network check", ORANGE),
                ("unsupervised", "Unsupervised only", AQUA),
                ("isolation forest", "Isolation forest", YELLOW)]
    variables = ["T", "RH", "Precip", "all"]
    fig, (a, b) = plt.subplots(1, 2, figsize=(11, 4.2), gridspec_kw={"width_ratios": [1.35, 1]})
    w = 0.2
    for k, (key, label, color) in enumerate(policies):
        rows = var[var.policy == key].set_index("variable")
        xs = [i + (k - 1.5) * w for i in range(len(variables))]
        a.bar(xs, [rows.loc[v, "f1"] for v in variables], w * 0.9, color=color, label=label)
        b.bar(xs, [rows.loc[v, "false_episodes_per_stream_day"] for v in variables], w * 0.9, color=color)
    sel = var[var.policy == "selected"].set_index("variable")
    for i, v in enumerate(variables):
        a.text(i - 1.5 * w, sel.loc[v, "f1"] + 0.015, f"{sel.loc[v, 'f1']:.2f}", ha="center", fontsize=8, color=INK)
    for ax in (a, b):
        ax.set_xticks(range(len(variables)), [VARIABLE[v] for v in variables])
        clean(ax, "y")
    a.set_ylim(0, 1)
    a.set_ylabel("point F1")
    a.set_title("Detection quality (2024 test)")
    a.legend(loc="upper left", fontsize=8.5)
    b.axhline(0.05, color=INK2, linewidth=1, linestyle=(0, (4, 3)))
    b.text(-0.45, 0.051, "budget 0.05", ha="left", va="bottom", fontsize=8, color=INK2)
    b.set_ylabel("false alarm episodes per station-variable-day")
    b.set_title("False alarms (lower is better)")
    fig.tight_layout(w_pad=2.5)
    return fig


def layer4_response():
    l4 = json.loads((ROOT / "reports" / "layer4-thresholds.json").read_text())
    fam = pd.DataFrame(l4["test_2024_by_family"]).sort_values("quarantined_share")
    names = [FAMILY.get(f, f.replace("_", " ")) for f in fam.family]
    fig, ax = plt.subplots(figsize=(8.2, 6.2))
    y = list(range(len(fam)))
    h = 0.38
    ax.barh([i + h / 2 for i in y], fam.suspicious_share, h * 0.92, color=ORANGE, label="marked suspicious")
    ax.barh([i - h / 2 for i in y], fam.quarantined_share, h * 0.92, color=BLUE, label="quarantined")
    for i, (q, m) in enumerate(zip(fam.quarantined_share, fam.median_minutes_to_quarantine)):
        if q > 0 and pd.notna(m):
            ax.text(q + 0.01, i - h / 2, f"{m:g} min", va="center", fontsize=8, color=INK2)
    ax.set_yticks(y, names)
    ax.set_xlim(0, 1.12)
    pct(ax)
    ax.set_xlabel("share of attacked stations, while the attack runs (label: median time to quarantine)")
    t = l4["test_2024"]
    ax.set_title(f"Layer 4: trust response on the 2024 test ({t['events_quarantined_share']:.0%} quarantined, "
                 f"{t['false_quarantines_per_station_month']:.2f} false / station-month)")
    ax.legend(loc="lower right", fontsize=9)
    clean(ax)
    return fig


def station_map():
    st = pd.read_csv(ROOT / "config" / "stations.csv")
    x0, y0 = st.easting_m.min(), st.northing_m.min()
    fig, ax = plt.subplots(figsize=(7.4, 5.6))
    for e, n in zip(st.easting_m, st.northing_m):
        ax.add_patch(plt.Rectangle(((e - x0 - 750) / 1000, (n - y0 - 750) / 1000), 1.5, 1.5,
                                   facecolor="#cce3fd", edgecolor="white", linewidth=1.2))
    ax.scatter((st.easting_m - x0) / 1000, (st.northing_m - y0) / 1000, s=14, color=BLUE, zorder=3)
    ax.set_aspect("equal")
    ax.autoscale_view()
    ax.set_xlabel("km east")
    ax.set_ylabel("km north")
    ax.set_title(f"The {len(st)} monitored stations: WegenerNet, Feldbach region (Austria)")
    ax.text(0, -0.13, "Each point is one station on the 100 m WegenerNet grid, sampled every 1.5 km; "
            "the shaded square is the block it stands for.", transform=ax.transAxes, fontsize=8.5, color=INK2)
    clean(ax, "both")
    ax.grid(False)
    return fig


def notebook_figures():
    nb = json.loads((ROOT / "notebooks" / "03_detector_training.ipynb").read_text())
    found = {}
    for cell in nb["cells"]:
        src = "".join(cell.get("source", ""))
        for out in cell.get("outputs", []):
            png = out.get("data", {}).get("image/png")
            if not png:
                continue
            if src.lstrip().startswith("show = [") and "attack-examples.png" not in found:
                found["attack-examples.png"] = png
            elif src.lstrip().startswith("tails = stages.load_tails()") and "detection-timeline.png" not in found:
                found["detection-timeline.png"] = png
    for name, png in found.items():
        (OUT / name).write_bytes(base64.b64decode(png))
        print("wrote", OUT / name)


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    for name, make in [("detection-by-family.png", detection_by_family),
                       ("detector-vs-baselines.png", detector_vs_baselines),
                       ("layer4-response.png", layer4_response),
                       ("station-map.png", station_map)]:
        fig = make()
        fig.savefig(OUT / name, bbox_inches="tight")
        plt.close(fig)
        print("wrote", OUT / name)
    notebook_figures()


if __name__ == "__main__":
    main()
