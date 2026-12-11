"""results.py chapter export (the results-chapter tables and figures): merge
weights against the module's rules, the live-log parser, the cell gain and
the table cell format."""
import math

import numpy as np

import results as R


def _vecs(rng, n=4):
    return rng.normal(size=8), {"p%d" % i: rng.normal(size=8) for i in range(n)}


def test_merge_weights_follow_the_module_rules():
    rng = np.random.default_rng(1)
    own, peers = _vecs(rng)
    for rule in ("average", "trust_weighted", "distance_weighted", "proximity"):
        w = R.ch_merge_weights(rule, own, peers, {"p0": 0.2, "p1": 5.0})
        assert math.isclose(sum(w.values()), 1.0, abs_tol=1e-12)
        assert set(w) == {"own", "p0", "p1", "p2", "p3"}
    assert R.ch_merge_weights("average", own, peers, {}) == {c: 0.2 for c in
                                                              ("own", "p0", "p1", "p2", "p3")}
    w = R.ch_merge_weights("trust_weighted", own, peers, {"p0": 0.2, "p1": 5.0})
    # own 1, trust clamped to [0, 1], no verdict = 1, normalised
    assert math.isclose(w["own"], 1 / 4.2) and math.isclose(w["p0"], 0.2 / 4.2)
    assert math.isclose(w["p1"], 1 / 4.2) and math.isclose(w["p2"], 1 / 4.2)
    w = R.ch_merge_weights("distance_weighted", own, peers, {})
    assert w["own"] == 0.5
    d = {p: np.linalg.norm(v - own) for p, v in peers.items()}
    assert math.isclose(w["p3"], 0.5 * d["p3"] / sum(d.values()))
    w = R.ch_merge_weights("proximity", own, peers, {})
    assert w["own"] == max(w.values())  # distance 0 to itself: the largest kernel


def test_no_peers_keeps_own():
    own = np.ones(3)
    assert R.ch_merge_weights("distance_weighted", own, {}, {}) == {"own": 1.0}
    assert R.ch_merge_weights("average", own, {}, {}) == {"own": 1.0}


def test_sender_pid():
    assert R.ch_sender_pid("slips-3") == "s3"
    assert R.ch_sender_pid("slips-strong-3") == "slips-strong-3"
    assert R.ch_sender_pid("slips-weak") == "slips-weak"


def test_live_line_parses():
    line = ("window_7 | live seen 2013 predicted 2013 no_model 0 no_features 0 bad_msg 0 | "
            "compared 2010 matched 2010 MISMATCH 0 | gen_race 3 no_live 0 pruned 0")
    m = R.CH_LIVE_RE.match(line)
    got = dict(zip(R.CH_LIVE_KEYS, map(int, m.groups()[1:])))
    assert got["seen"] == 2013 and got["compared"] == 2010 and got["gen_race"] == 3


def test_cells_gain_is_the_mean_paired_difference():
    keep = {"r1": ("small", "rlh", "avg", "us", 1), "r2": ("small", "rlh", "avg", "us", 1)}
    mk = lambda v: {m: v for m in R.THESIS_METRICS}  # noqa: E731
    vals = {("r1", "weak", "local", "all"): mk(0.2), ("r1", "weak", "merged", "all"): mk(0.5),
            ("r2", "weak", "local", "all"): mk(0.4), ("r2", "weak", "merged", "all"): mk(0.6)}
    c = R.ch_cells(vals, keep)[(keep["r1"], "weak", "all")]
    assert math.isclose(c["gain"]["MCC"], 0.25) and math.isclose(c["local"]["MCC"], 0.3)
    assert len(c["runs"]) == 2


def test_tmmm_is_top_aligned_and_handles_missing():
    assert R.ch_tmmm((None, None, None)) == "--"
    s = R.ch_tmmm((0.5, -0.25, 0.75), 2, True)
    assert s.startswith("\\begin{tabular}[t]") and "$-0.25$" in s


