"""blocking_analysis.py: the paired time-to-block test with censoring, Holm across
the cells, and the false-block counts."""
import json
import math

import pytest
from scipy.stats import wilcoxon

import blocking_analysis as B


def _ttb(cell, arm, rep, peer, ip, t, attack_s=5400.0):
    censored = t == "" or t > attack_s
    return dict(cell=cell, arm=arm, rep=rep, peer=peer, ip=ip, ttb_s=t, censored=int(censored),
                ttb_cens_s=attack_s if censored else t)


def test_attack_seconds_from_manifest(tmp_path):
    (tmp_path / "manifest").mkdir()
    (tmp_path / "manifest" / "experiment.json").write_text(
        json.dumps({"experiment_def": {"attack_minutes": 90}}))
    assert B.attack_seconds(str(tmp_path)) == 5400.0
    assert B.attack_seconds(str(tmp_path / "missing")) == B.DEFAULT_ATTACK_S


def test_model_of_cell():
    assert B.model_of("blocking-large-rlhr-trust-nb-lr0p015-hd-gd-fc-ac-blk-selfwl") == "rlhr"
    assert B.model_of("blocking-large-rlh-trust-nb-lr0p05-hd-gd-fc-ac-blk-selfwl") == "rlh"
    assert B.model_of("blocking-large-llh-dist-us-lr0p01-hd-gd-fc-ac-blk-selfwl") == "llh"


def test_censored_pairs_kept_and_both_censored_drop_out():
    cell = "c-rlh-x"
    rows, d = [], []
    for i in range(10):                      # 10 pairs, with-arm 5 s faster
        rows += [_ttb(cell, "noev", 1, "p%d" % i, "a", 60.0 + i),
                 _ttb(cell, "ev", 1, "p%d" % i, "a", 55.0 + i)]
        d.append(-5.0)
    rows += [_ttb(cell, "noev", 2, "q", "a", ""), _ttb(cell, "ev", 2, "q", "a", 100.0)]
    d.append(100.0 - 5400.0)                 # never blocked without: censored at 5400 s
    rows += [_ttb(cell, "noev", 2, "r", "a", ""), _ttb(cell, "ev", 2, "r", "a", "")]
    d.append(0.0)                            # never blocked in either arm: difference 0
    rows += [_ttb(cell, "noev", 2, "s", "a", 7000.0), _ttb(cell, "ev", 2, "s", "a", 50.0)]
    d.append(50.0 - 5400.0)                  # blocked after the attack period: censored
    t = B.paired_tests(rows)[0]
    assert t["pairs"] == 13 and t["unpaired"] == 0
    assert (t["censored_with"], t["censored_without"], t["censored_both"]) == (1, 3, 1)
    assert (t["faster"], t["slower"], t["equal"]) == (12, 0, 1)
    assert t["p"] == pytest.approx(wilcoxon([x for x in d if x]).pvalue)
    assert t["rank_biserial_r"] == pytest.approx(-1.0)


def test_holm_across_cells_and_unpaired():
    rows = []
    for k, cell in enumerate(("c-rlh-x", "c-llh-x", "c-rlhr-x")):
        for i in range(9):
            rows += [_ttb(cell, "noev", 1, "p%d" % i, "a", 60.0),
                     _ttb(cell, "ev", 1, "p%d" % i, "a", 60.0 + (k + 1) * (i + 1))]
    rows.append(_ttb("c-rlhr-x", "ev", 3, "p0", "a", 70.0))   # its noev run is missing
    tests = B.paired_tests(rows)
    assert len(tests) == 3
    by = {t["model"]: t for t in tests}
    assert by["rlhr"]["unpaired"] == 1 and by["rlh"]["unpaired"] == 0
    ps = sorted(t["p"] for t in tests)
    assert min(t["p_holm"] for t in tests) == pytest.approx(min(1.0, 3 * ps[0]))
    for t in tests:
        assert t["holm_family_size"] == 3 and t["alpha"] == 0.01
        assert t["significant"] == int(t["p_holm"] < 0.01)


def test_few_pairs_not_tested():
    rows = []
    for i in range(7):
        rows += [_ttb("c-rlh-x", "noev", 1, "p%d" % i, "a", 60.0),
                 _ttb("c-rlh-x", "ev", 1, "p%d" % i, "a", 61.0 + i)]
    t = B.paired_tests(rows)[0]
    assert math.isnan(t["p"]) and t["significant"] == "" and t["holm_family_size"] == 0


def test_false_blocks_by_target_and_phase():
    blocks = [dict(cell="c-rlh-x", arm="ev", role="router", before_attack=0, false_block=1),
              dict(cell="c-rlh-x", arm="ev", role="router", before_attack=0, false_block=1),
              dict(cell="c-rlh-x", arm="ev", role="service", before_attack=1, false_block=1),
              dict(cell="c-rlh-x", arm="noev", role="peer", before_attack=0, false_block=1),
              dict(cell="c-rlh-x", arm="ev", role="attacker", before_attack=0, false_block=0)]
    c = B.false_block_counts(blocks)
    assert c[("rlh", "ev")][("router", "during")] == 2
    assert c[("rlh", "ev")][("service", "before")] == 1
    assert c[("rlh", "noev")][("peer", "during")] == 1
    assert sum(c[("rlh", "ev")].values()) == 3
