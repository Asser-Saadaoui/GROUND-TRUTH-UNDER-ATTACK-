"""Alarm rules: from p-values to alerts.

- direct:  alert when p <= alpha
- hybrid:  alert at once when p <= alpha / 10 (very strong evidence), otherwise
           only when p <= alpha at this step AND at one of the 2 previous steps
           (2 of the last 3). Short spikes with strong evidence are not lost,
           weak isolated blips need confirmation. Never back-dates an alert.
- union:   alert when the supervised model OR the unsupervised ensemble alerts;
           the unsupervised part uses a strict alpha so it only adds the cases
           the trees did not learn (safety net for unseen attack types).
- network: alert EVERY station of the variable when the external
           network check (core.detection.network_check) reaches its threshold. One score per
           time step, no confirmation.
"""
from __future__ import annotations

import numpy as np


def confirm(p, alpha, mode):
    """p: (T, S) p-values (NaN = no score). Returns boolean alerts (T, S)."""
    p = np.asarray(p, dtype=np.float64)
    hit = np.isfinite(p) & (p <= alpha)
    if mode == "direct":
        return hit
    if mode != "hybrid":
        raise ValueError(mode)
    strong = np.isfinite(p) & (p <= alpha / 10.0)
    prev1 = np.zeros_like(hit)
    prev2 = np.zeros_like(hit)
    prev1[1:] = hit[:-1]
    prev2[2:] = hit[:-2]
    return strong | (hit & (prev1 | prev2))


def alerts(policy, p_by_model, network=None):
    """policy: dict(model, mode, alpha, confirmation[, unsup_alpha][, network_threshold]).

    p_by_model: {(model, mode): (T, S) p-values}. model None = no station detector
    (used to report the network check alone). network: (T,) network-check score.
    """
    if policy.get("model") is None:
        shape = next(iter(p_by_model.values())).shape
        main = np.zeros(shape, dtype=bool)
    else:
        main = confirm(p_by_model[(policy["model"], policy["mode"])], policy["alpha"], policy["confirmation"])
    if policy.get("unsup_alpha") is not None:
        extra = confirm(p_by_model[("unsupervised", policy["mode"])], policy["unsup_alpha"], policy["confirmation"])
        main = main | extra
    thr = policy.get("network_threshold")
    if thr is not None and network is not None:
        net = np.asarray(network, dtype=np.float64)
        main = main | (np.isfinite(net) & (net >= thr))[:, None]
    return main


def combined_p(policy, p_by_model):
    """A single score for ranking metrics (average precision): the smaller p."""
    if policy.get("model") is None:
        return np.full(next(iter(p_by_model.values())).shape, np.nan)
    p = p_by_model[(policy["model"], policy["mode"])]
    if policy.get("unsup_alpha") is not None:
        q = p_by_model[("unsupervised", policy["mode"])]
        # put the unsupervised p on the main alpha scale before taking the minimum
        p = np.fmin(p, q * (policy["alpha"] / policy["unsup_alpha"]))
    return p
