"""Tests for the Layer 3 detector (core/detection).

The first group needs nothing but numpy. The second group uses the cached
WegenerNet data and the fitted reference in data/processed/detection; those
tests are skipped when the artifacts are not there yet.
"""
import numpy as np
import pandas as pd
import pytest

from core.detection import decision, metrics, ops
from core.detection.calibration import Tails
from core.detection.common import WORK, load_config, season_of, steps
from core.detection.data import episode_plan, split_table


# ------------------------------------------------------------------ no data
def test_windows_are_written_in_minutes():
    cfg = load_config()
    assert cfg["step_minutes"] == 5
    assert steps(cfg, cfg["warmup_minutes"]) == 288
    assert steps(cfg, cfg["episode_days"] * 1440) == 4032
    assert steps(cfg, cfg["features"]["short_minutes"]) == 12
    assert steps(cfg, cfg["features"]["long_minutes"]) == 288


def test_splits_are_disjoint_and_alternate():
    cfg = load_config()
    tab = split_table(cfg)
    days = {}
    for r in tab.itertuples():
        for d in pd.date_range(r[3], pd.Timestamp(r[4]) - pd.Timedelta(days=1)):
            assert d not in days, f"{d} in {days.get(d)} and {r.split}"
            days[d] = r.split
    assert [b for b, _, _ in episode_plan("calibration", cfg)] == list(range(0, 26, 2))
    assert [b for b, _, _ in episode_plan("validation", cfg)] == list(range(1, 26, 2))
    assert tab[tab.split == "train"]["from"].str.startswith("2022").all()
    assert tab[tab.split == "test"]["from"].str.startswith("2024").all()
    for split in ("calibration", "validation"):
        months = {pd.Timestamp(x).month for x in tab[tab.split == split]["from"]}
        assert len(months) >= 11, f"{split} must cover the whole year"


def test_season_of_month():
    np.testing.assert_array_equal(season_of([12, 1, 2, 3, 6, 9, 11]), [0, 0, 0, 1, 2, 3, 3])


def _random_cov(S, seed=0):
    rng = np.random.default_rng(seed)
    xy = rng.uniform(0, 10, (S, 2))
    d = np.linalg.norm(xy[:, None] - xy[None], axis=-1)
    return np.exp(-d / 4.0) + 0.05 * np.eye(S)


def test_kriging_loo_matches_explicit_ordinary_kriging_and_excludes_target():
    S = 14
    sigma = _random_cov(S)
    Q = ops.ok_precision(sigma)
    rng = np.random.default_rng(1)
    z = rng.normal(size=(3, S)) + 5.0
    r = ops.kriging_loo(z, Q, sigma)
    for i in (0, 7):
        o = np.delete(np.arange(S), i)
        A = np.block([[sigma[np.ix_(o, o)], np.ones((S - 1, 1))], [np.ones((1, S - 1)), np.zeros((1, 1))]])
        w = np.linalg.solve(A, np.r_[sigma[o, i], 1.0])[:-1]
        np.testing.assert_allclose(r[:, i], z[:, i] - z[:, o] @ w, atol=1e-9)
    # an offset on station i moves its own residual by exactly the offset
    z2 = z.copy()
    z2[:, 4] += 2.5
    r2 = ops.kriging_loo(z2, Q, sigma)
    np.testing.assert_allclose(r2[:, 4] - r[:, 4], 2.5, atol=1e-9)


def test_kriging_with_missing_station_uses_the_available_subset():
    S = 14
    sigma = _random_cov(S, 3)
    Q = ops.ok_precision(sigma)
    z = np.random.default_rng(2).normal(size=(2, S))
    z[0, 5] = np.nan
    r = ops.kriging_loo(z, Q, sigma)
    keep = np.flatnonzero(np.isfinite(z[0]))
    sub = ops.kriging_loo(z[:1, keep], ops.ok_precision(sigma[np.ix_(keep, keep)]), sigma[np.ix_(keep, keep)])
    np.testing.assert_allclose(r[0, keep], sub[0], atol=1e-9)
    assert np.isnan(r[0, 5])


def test_robust_kriging_predicts_every_station_without_the_outliers():
    S = 14
    sigma = _random_cov(S, 5)
    Q = ops.ok_precision(sigma)
    z = np.random.default_rng(4).normal(size=(2, S))
    z[0, [3, 8]] += [40.0, -25.0]                      # two gross outliers in row 0
    out = np.zeros_like(z, dtype=bool)
    out[0, [3, 8]] = True
    r = ops.kriging_loo(z, Q, sigma)
    rob, z_clean = ops.kriging_robust(z, r, out, Q, sigma)
    K = np.setdiff1d(np.arange(S), [3, 8])
    QK = ops.ok_precision(sigma[np.ix_(K, K)])
    sub = (z[0, K] @ QK) / np.diag(QK)                 # explicit kriging on the clean stations only
    np.testing.assert_allclose(rob[0, K], sub * np.sqrt(np.diag(QK) / np.diag(Q)[K]), atol=1e-9)
    for j in (3, 8):                                    # each outlier predicted from the clean stations only
        Kj = np.sort(np.r_[K, j])
        Qj = ops.ok_precision(sigma[np.ix_(Kj, Kj)])
        pos = int(np.flatnonzero(Kj == j)[0])
        e = (z[0, Kj] @ Qj)[pos] / Qj[pos, pos]
        np.testing.assert_allclose(rob[0, j], e * np.sqrt(Qj[pos, pos] / Q[j, j]), atol=1e-9)
        np.testing.assert_allclose(z_clean[0, j], z[0, j] - e, atol=1e-9)
    np.testing.assert_allclose(rob[1], r[1])           # rows without outliers are untouched
    np.testing.assert_allclose(z_clean[0, K], z[0, K])


def test_neighbour_stat_skips_missing_neighbours():
    a = np.array([[1.0, 2.0, 3.0, 4.0, 5.0], [1.0, np.nan, 3.0, 4.0, 5.0], [np.nan, np.nan, np.nan, 4.0, 5.0]])
    nn = np.array([[1, 2, 3, 4]] * 5)
    np.testing.assert_array_equal(ops.neighbour_stat(a[:1], nn), np.median(a[:1, nn], axis=2))
    assert ops.neighbour_stat(a, nn)[1, 0] == 4.0
    assert np.isnan(ops.neighbour_stat(a, nn)[2, 0])        # 2 of 4 neighbours: below min_count


def test_disc_scan_survives_a_missing_station():
    S = 15
    sigma = _random_cov(S, 3)
    Q = ops.ok_precision(sigma)
    members = [np.arange(0, 5), np.arange(5, 10), np.arange(10, 15), np.arange(3, 8)]
    station_discs = [np.asarray([d for d, m in enumerate(members) if s in m]) for s in range(S)]
    M = np.zeros((len(members), S))
    for d, m in enumerate(members):
        M[d, m] = 1.0
    W = (Q @ M.T) / np.sqrt(np.einsum("ij,jk,ik->i", M, Q, M))
    sd = np.ones(len(members))
    z = np.random.default_rng(4).multivariate_normal(np.zeros(S), sigma, size=2)
    full = ops.disc_scan(z, W, sd, members, station_discs, sigma)
    stat = np.abs(z @ W)
    np.testing.assert_allclose(full[:, 12], stat[:, 2])
    z[1, 0] = np.nan
    scan = ops.disc_scan(z, W, sd, members, station_discs, sigma)
    np.testing.assert_allclose(scan[0], full[0])
    assert np.isfinite(scan[1]).all()
    keep = np.arange(1, S)
    Qm = ops.ok_precision(sigma[np.ix_(keep, keep)])
    m2 = M[2, keep]
    expected = abs(z[1, keep] @ (Qm @ m2) / np.sqrt(m2 @ Qm @ m2))
    np.testing.assert_allclose(scan[1, 12], expected)


def test_unchanged_run_counts_previous_equal_steps_and_resets_on_exclusion():
    x = np.array([1, 1, 1, 2, 2, np.nan, 3, 3], dtype=float)[:, None]
    np.testing.assert_array_equal(ops.unchanged_run(x, 0.0)[:, 0], [0, 1, 2, 0, 1, np.nan, 0, 1])
    ex = np.zeros_like(x, dtype=bool)
    ex[2] = True
    assert ops.unchanged_run(x, 0.0, exclude=ex)[2, 0] == 0


def test_empirical_p_values_with_ties_and_seasonal_fallback():
    t = Tails(min_group=3)
    t.fit("m", 0, [1, 1, 2, 3, 10, 11, 12], seasons=[0, 0, 0, 0, 2, 2, 1])
    np.testing.assert_allclose(t.p_values("m", 0, [0, 1, 3, 4, 100], 0, "pooled"),
                               [1.0, 1.0, 5 / 8, 4 / 8, 1 / 8])
    # season 0 has 4 values -> its own tail; season 1 has 1 value -> falls back to pooled
    np.testing.assert_allclose(t.p_values("m", 0, [2.0], 0, "seasonal"), [3 / 5])
    np.testing.assert_allclose(t.p_values("m", 0, [2.0], 1, "seasonal"), [6 / 8])
    assert np.isnan(t.p_values("m", 0, [np.nan], 0, "pooled")[0])


def test_hybrid_confirmation_is_causal():
    a = 1e-3
    p = np.array([0.5, 5e-4, 0.5, 5e-4, 5e-4, 5e-5, 0.5])[:, None]
    np.testing.assert_array_equal(decision.confirm(p, a, "direct")[:, 0], [0, 1, 0, 1, 1, 1, 0])
    # step 3 is confirmed by step 1 (2 of last 3); step 5 alerts at once (p <= alpha/10)
    np.testing.assert_array_equal(decision.confirm(p, a, "hybrid")[:, 0], [0, 0, 0, 1, 1, 1, 0])
    # changing the future never changes the past
    q = p.copy()
    q[4:] = 0.9
    np.testing.assert_array_equal(decision.confirm(q, a, "hybrid")[:4], decision.confirm(p, a, "hybrid")[:4])


def test_false_episodes_count_run_starts():
    alert = np.array([0, 1, 1, 0, 1, 0, 0, 1], dtype=bool)[:, None]
    el = np.ones_like(alert)
    c = metrics.false_episodes(alert, el)
    assert c["false_episodes"] == 3 and c["false_points"] == 4
    s = metrics.summarize(c)
    assert s["false_episodes_per_stream_day"] == pytest.approx(3 / (8 / 288))


def test_truncated_tails_keep_every_decision_up_to_the_kept_fraction():
    rng = np.random.default_rng(0)
    cal = rng.normal(size=50000)
    full = Tails(10)
    full.fit("m", 0, cal, np.zeros(len(cal), dtype=int))
    small = Tails(10)
    small.fit("m", 0, cal, np.zeros(len(cal), dtype=int))
    small.compact(0.01)
    assert len(small.sorted[("m", 0, -1)]) == 500 and small.n[("m", 0, -1)] == 50000
    s = np.r_[rng.normal(size=20000), rng.normal(3, 1, size=2000), cal[:100]]
    p_full = full.p_values("m", 0, s, 0, "pooled")
    p_small = small.p_values("m", 0, s, 0, "pooled")
    exact = p_full <= 0.01
    np.testing.assert_allclose(p_small[exact], p_full[exact])
    assert (p_small <= p_full + 1e-15).all()                   # lower bound above the fraction
    for alpha in (1e-4, 1e-3, 3e-3, 1e-2):
        np.testing.assert_array_equal(p_small <= alpha, p_full <= alpha)


def test_tails_save_load_keep_the_full_count_and_float32_ties(tmp_path):
    t = Tails(10)
    t.fit("m", 1, np.arange(1000.0), np.zeros(1000, dtype=int))
    t.fit("other", 1, np.arange(10.0), np.zeros(10, dtype=int))
    t.compact(0.05)
    t.save(tmp_path / "t.npz")
    back = Tails.load(tmp_path / "t.npz", models={"m"})
    assert set(m for m, _, _ in back.sorted) == {"m"}
    assert back.n[("m", 1, -1)] == 1000
    np.testing.assert_allclose(back.p_values("m", 1, np.array([995.0]), 0, "pooled"), [(1 + 5) / 1001])
    t = Tails(0)
    t.fit("m", 0, np.array([0.1, 0.2, 0.7]), np.zeros(3, int))
    t.save(tmp_path / "ties.npz")
    back = Tails.load(tmp_path / "ties.npz")
    # 0.7 as float64 lies just above its float32 copy; it must still count as a tie
    np.testing.assert_allclose(back.p_values("m", 0, np.array([0.7]), 0, "pooled"), [2 / 4])


def test_rolling_tails_use_the_two_blocks_before(tmp_path, monkeypatch):
    from core.detection import calibration
    monkeypatch.setattr(calibration, "BANK", tmp_path)
    cfg = {"calibration": {"rolling_days": 28}, "episode_days": 14}
    el = np.ones((4, 2, 3), dtype=bool)
    for day, level in (("2023-01-01", 0.0), ("2023-01-15", 1.0), ("2023-01-29", 2.0), ("2023-02-12", 3.0)):
        calibration.bank_put(day, {"m": np.full((4, 2, 3), level, np.float32)}, el, stride=2)
    t = calibration.rolling_tails("2023-02-12", cfg)
    np.testing.assert_array_equal(np.unique(t.sorted[("m", 0, -1)]), [1.0, 2.0])   # blocks 2 and 3, not 1 or 4
    assert len(t.sorted[("m", 0, -1)]) == 2 * 2 * 2                                # stride 2 kept 2 of 4 steps
    with pytest.raises(FileNotFoundError):
        calibration.rolling_tails("2023-01-15", cfg)                                # only one block before it
    with pytest.raises(FileNotFoundError):
        calibration.rolling_tails("2023-04-01", cfg)                                # a gap: last block too old


def test_rolling_bank_keeps_missed_attacks_and_false_alarms(tmp_path, monkeypatch):
    from core.detection import calibration, stages
    monkeypatch.setattr(calibration, "BANK", tmp_path)
    prior = Tails(0)
    prior.sorted.update({("m", v, -1): np.arange(1000.0) for v in range(3)})
    monkeypatch.setattr(stages, "rolling_for", lambda key, cfg, models=None: prior)
    raw = np.full((2, 4, 3), 10.0)
    raw[:, :2] = 5000.0                      # stations 0 and 1 alert (p = 1/1001)
    raw[:, 2] = 20.0                         # station 2 is attacked but does not alert
    changed = np.zeros((2, 4, 3), bool)
    changed[:, [0, 2]] = True
    stages.bank_operational("validation-01", "2023-01-15", {"m": raw}, np.ones_like(changed), changed,
                            {"calibration": {"time_stride": 1}})
    banked = np.load(tmp_path / "2023-01-15.npz")["m|0"]
    np.testing.assert_array_equal(np.sort(banked), [10.0, 10.0, 20.0, 20.0, 5000.0, 5000.0])


def test_network_alarm_flags_every_station_of_the_variable():
    p = {("m", "pooled"): np.full((5, 4), 0.5)}
    pol = {"model": "m", "mode": "pooled", "confirmation": "direct", "alpha": 0.01, "network_threshold": 4.0}
    net = np.array([0.0, 5.0, np.nan, 4.0, 3.9])
    a = decision.alerts(pol, p, net)
    np.testing.assert_array_equal(a.all(axis=1), [False, True, False, True, False])
    assert not decision.alerts({**pol, "network_threshold": None}, p, net).any()
    only = decision.alerts({"model": None, "alpha": 0.0, "confirmation": "direct", "network_threshold": 4.0}, p, net)
    np.testing.assert_array_equal(only, a)
    assert np.isnan(decision.combined_p({"model": None}, p)).all()


def test_network_check_finds_a_network_bias_and_is_causal(monkeypatch):
    from core.detection import network_check as network
    rng = np.random.default_rng(3)
    T, S = 288 * 20, 30
    starts = (np.datetime64("2022-03-01T00:00") + np.arange(T) * np.timedelta64(5, "m")).astype("datetime64[ns]")
    stamps = pd.date_range("2022-02-28", periods=T // 2 + 400, freq="10min")
    weather = np.cumsum(rng.normal(0, 0.05, len(stamps)))
    geo = {v: pd.DataFrame({k: weather * (1 + 3 * v) + rng.normal(0, 0.1, len(stamps)) + k for k in range(5)}, index=stamps)
           for v in (0, 1)}
    monkeypatch.setattr(network, "_GEO", geo)
    g = pd.Series(weather, index=stamps).reindex(pd.DatetimeIndex(starts) + pd.Timedelta(minutes=5), method="ffill").to_numpy()
    values = np.zeros((T, S, 3))
    for v in (0, 1):
        values[..., v] = (g * (1 + 3 * v) + 2.0)[:, None] + rng.normal(0, 0.2, (T, S))
    cfg = {"step_minutes": 5, "network_check": {"window_minutes": [60, 360, 1440], "baseline_days": 28}}
    nc = network.NetworkCheck.fit(starts, values, cfg)
    base = {0: 0.0, 1: 0.0}
    clean = nc.scores(starts, values, base)
    assert np.isnan(clean[:, 2]).all()
    attacked = values.copy()
    a, b = 288 * 10, 288 * 11
    attacked[a:b, :, 0] += 1.0                                  # all stations together: a network bias
    sc = nc.scores(starts, attacked, base)
    assert np.nanmax(clean[288:, 0]) < 4.0 < np.nanmin(sc[a + 12:b, 0])
    np.testing.assert_allclose(sc[:a, 0], clean[:a, 0])         # nothing before the attack changes
    np.testing.assert_allclose(sc[:, 1], clean[:, 1])           # RH untouched
    local = values.copy()
    local[a:b, :3, 0] += 5.0                                    # 3 of 30 stations: the median barely moves
    assert np.nanmax(nc.scores(starts, local, base)[a:b, 0]) < np.nanmax(sc[a:b, 0]) / 3


# ------------------------------------------------------------- needs data
needs_ref = pytest.mark.skipif(not (WORK / "reference.joblib").exists(), reason="run `python -m core.detection.stages reference` first")


@pytest.fixture(scope="module")
def ref_and_episode():
    import joblib
    from core.detection.data import load_episode
    cfg = load_config()
    ref = joblib.load(WORK / "reference.joblib")
    ep = load_episode("validation", 1, cfg)
    return cfg, ref, ep


@needs_ref
def test_features_are_causal(ref_and_episode):
    from core.detection.features import build
    cfg, ref, ep = ref_and_episode
    n, cut = 700, 520
    v = ep.values[:n].copy()
    a = build(v, ep.flags[:n], ep.starts[:n], ref, cfg)
    v[cut:] += 7.0                       # change only the future
    b = build(v, ep.flags[:n], ep.starts[:n], ref, cfg)
    np.testing.assert_array_equal(np.isfinite(a.X[:cut]), np.isfinite(b.X[:cut]))
    np.testing.assert_allclose(a.X[:cut], b.X[:cut], atol=1e-4, equal_nan=True)
    assert not np.allclose(a.X[cut], b.X[cut], equal_nan=True)


@needs_ref
def test_injection_labels_match_the_data(ref_and_episode):
    from core.detection.attacks import generate, inject
    from core.detection.features import cfg_warmup
    cfg, ref, ep = ref_and_episode
    rng = np.random.default_rng(5)
    specs = generate(ep.values, ep.starts, ref.xy, ref, cfg, rng, "dev", cfg_warmup(cfg), episode_key="t")
    inj = inject(ep.values, ep.starts, specs, ref, cfg, 5)
    nominal = ep.values
    diff = np.isfinite(nominal) & (inj.observed != nominal)
    np.testing.assert_array_equal(inj.changed, diff)
    assert not (np.isfinite(nominal) & ~np.isfinite(inj.observed)).any(), "an attack created a missing value"
    assert (inj.attempted | ~inj.changed).all(), "changed outside an attempted region"
    assert (inj.event_map[inj.attempted] >= 0).all()
    assert inj.attempted[:cfg_warmup(cfg)].sum() == 0, "attack inside the warmup"
    fams = {e["family"] for e in inj.events}
    assert {"offset", "network_bias", "multi_offset", "rain_inject"} <= fams
    rh = inj.observed[..., 1][inj.changed[..., 1]]
    bad = [e for e in inj.events if e["family"] == "invalid_range"]
    assert rh.max() > 100 if bad else rh.max() <= 100


needs_models = pytest.mark.skipif(not (WORK / "stages" / "select.json").exists(), reason="run the pipeline up to `select` first")


@needs_models
def test_live_scorer_matches_batch_on_the_newest_rows():
    from core.detection.live import LiveScorer
    from core.detection.features import build
    from core.detection.data import load_episode
    from core.detection.models import raw_scores
    cfg = load_config()
    scorer = LiveScorer.from_disk(cfg)
    ep = load_episode("validation", 1, cfg)
    scorer.recalibrate(ep.starts[0])
    T = scorer.size + 4
    outs = [scorer.push(ep.starts[t], ep.values[t], ep.flags[t]) for t in range(T)]
    assert all(o is None for o in outs[:scorer.size - 1])
    fs = build(ep.values[:T], ep.flags[:T], ep.starts[:T], scorer.ref, cfg)
    for t in range(scorer.size - 1, T):
        np.testing.assert_allclose(outs[t]["features"], fs.X[t], atol=2e-3, equal_nan=True)
    raw = raw_scores(fs, scorer.models, cfg, which=tuple(scorer.needed))
    assert all(np.isfinite(r[T - 1]).mean() > 0.95 for r in raw.values())
