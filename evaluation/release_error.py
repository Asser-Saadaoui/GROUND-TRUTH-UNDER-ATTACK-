"""How much of the attackers' error reaches the released stream on the 2024 test (Layer 4 release rule).

    python -m evaluation.release_error     # -> reports/layer4-release-error.json
"""
from __future__ import annotations

import json

import numpy as np

from core.response.trust import TrustPolicy
from core.utils import ROOT, write_json
from evaluation.layer4_thresholds import counts, states

NAMES = ("T", "RH", "rain")


def released(observed, alert, state, network, nn, min_neighbors):
    """(T, S, 3) released values (NaN = withheld) and (T, S, 3) codes 0 raw, 1 imputed, 2 withheld."""
    trusted = (state == 0)[..., None]
    usable = np.isfinite(observed) & ~alert & trusted
    peer_ok = usable[:, nn, :]
    peer_val = np.where(peer_ok, observed[:, nn, :], np.nan)
    n_ok = peer_ok.sum(2)
    with np.errstate(all="ignore"):
        imputed = np.nanmedian(peer_val, axis=2)
    imputed[n_ok < min_neighbors] = np.nan
    raw = usable
    out = np.where(raw, observed, imputed)
    out[np.broadcast_to(network[:, None, :], out.shape)] = np.nan
    code = np.where(raw, 0, np.where(np.isfinite(imputed), 1, 2))
    code[np.broadcast_to(network[:, None, :], code.shape)] = 2
    return out, code


def main():
    from core.detection import decision
    from core.detection.attacks import generate, inject
    from core.detection.common import REPORTS, SHORT, WORK, load_config, read_json, season_of
    from core.detection.data import episode_plan, load_episode
    from core.detection.features import cfg_warmup
    from core.detection.stages import load_ref, load_tails, p_values_for, rolling_for

    cfg = load_config()
    warm = cfg_warmup(cfg)
    ref, tails = load_ref(), load_tails()
    selected = read_json(REPORTS / "selection.json")["selected"]
    names = sorted({selected[v]["model"] for v in SHORT} | {"unsupervised"})
    pol = TrustPolicy(**{k: v for k, v in read_json(ROOT / "reports" / "layer4-thresholds.json")["policy"].items()
                         if k in TrustPolicy.__dataclass_fields__})
    acc = {(v, g): {"injected": 0.0, "reaching": 0.0, "points": 0, "raw": 0, "imputed": 0, "withheld": 0,
               "imputed_abs_error": 0.0, "nominal_points": 0, "nominal_not_raw": 0, "nominal_imputed_error": 0.0,
               "nominal_imputed": 0} for v in NAMES for g in ("all", "station")}
    for b, _, _ in episode_plan("test", cfg):
        ep = load_episode("test", b, cfg)
        seed = cfg["attacks"]["seeds"]["test"] + b
        specs = generate(ep.values, ep.starts, ref.xy, ref, cfg, np.random.default_rng(seed), "test", warm,
                         episode_key=ep.key)
        inj = inject(ep.values, ep.starts, specs, ref, cfg, seed)
        with np.load(WORK / "test" / f"{ep.key}.npz") as d:
            assert np.array_equal(d["changed"], inj.changed), f"{ep.key}: attacks not reproduced"
            seasons = season_of(d["months"].astype(int))
            rolling = rolling_for(ep.key, cfg, models=set(names))
            for replay, values in (("nominal", ep.values), ("attacked", inj.observed)):
                pv = p_values_for({m: d[f"{replay}|{m}"] for m in names}, tails, seasons, rolling=rolling)
                net = d[f"{replay}|network"]
                alert = np.zeros(d[f"{replay}|eligible"].shape, bool)
                scored = np.zeros_like(alert)
                network = np.zeros((len(net), 3), bool)
                for v in range(3):
                    p = selected[SHORT[v]]
                    pvv = {k: a[..., v] for k, a in pv.items()}
                    alert[..., v] = decision.alerts(p, pvv)
                    scored[..., v] = np.isfinite(decision.combined_p(p, pvv))
                    if p.get("network_threshold") is not None:
                        network[:, v] = np.isfinite(net[:, v]) & (net[:, v] >= p["network_threshold"])
                alert &= scored
                st = states(counts(alert.any(-1), scored.any(-1), pol.short_window),
                            counts(alert.any(-1), scored.any(-1), pol.long_window), pol)
                out, code = released(values, alert, st, network, ref.nn, pol.min_neighbors)
                bias = np.array([e["family"] == "network_bias" for e in inj.events] + [False])
                for v, name in enumerate(NAMES):
                    for g in ("all", "station"):
                        a = acc[(name, g)]
                        if replay == "attacked":
                            m = inj.changed[warm:, :, v]
                            if g == "station":
                                m = m & ~bias[inj.event_map[warm:, :, v]]
                            truth = ep.values[warm:, :, v][m]
                            a["injected"] += float(np.abs(values[warm:, :, v][m] - truth).sum())
                            rel, c = out[warm:, :, v][m], code[warm:, :, v][m]
                            a["reaching"] += float(np.nansum(np.abs(rel - truth)))
                            a["points"] += int(m.sum())
                            a["raw"] += int((c == 0).sum())
                            a["imputed"] += int((c == 1).sum())
                            a["withheld"] += int((c == 2).sum())
                            a["imputed_abs_error"] += float(np.abs(rel[c == 1] - truth[c == 1]).sum())
                        else:
                            m = np.isfinite(values[warm:, :, v])
                            c = code[warm:, :, v][m]
                            a["nominal_points"] += int(m.sum())
                            a["nominal_not_raw"] += int((c != 0).sum())
                            imp = c == 1
                            a["nominal_imputed"] += int(imp.sum())
                            a["nominal_imputed_error"] += float(np.abs(out[warm:, :, v][m][imp] - values[warm:, :, v][m][imp]).sum())
        print(f"{ep.key} done", flush=True)
    report = {}
    for (name, g), a in acc.items():
        report[name if g == "all" else f"{name}, without network-wide bias"] = {
            "attacked_points": a["points"],
            "mean_injected_abs_error": a["injected"] / a["points"],
            "mean_released_abs_error": a["reaching"] / a["points"],
            "share_of_injected_error_removed": 1 - a["reaching"] / a["injected"],
            "attacked_points_released_raw": a["raw"] / a["points"],
            "attacked_points_imputed": a["imputed"] / a["points"],
            "attacked_points_withheld": a["withheld"] / a["points"],
            "imputation_abs_error_on_attacked_points": a["imputed_abs_error"] / max(a["imputed"], 1),
            "nominal_points_not_released_raw": a["nominal_not_raw"] / a["nominal_points"],
            "imputation_abs_error_on_nominal_points": a["nominal_imputed_error"] / max(a["nominal_imputed"], 1)}
    write_json(ROOT / "reports" / "layer4-release-error.json", {
        "data": "2024 test, 26 episodes, frozen detector rule and chosen Layer 4 rule; error = |released - true|, "
                "withheld values release nothing", "by_variable": report})
    print(json.dumps(report, indent=1))


if __name__ == "__main__":
    main()
