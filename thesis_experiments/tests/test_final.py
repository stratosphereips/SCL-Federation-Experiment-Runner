"""results.py final export: undefined values missing, the paired cell
aggregation (mean difference = mean merged - mean local), the general Friedman
test, the label recomputation against the module's trained labels, and the
shape of the main LaTeX files (bare tabular, run-count comment)."""
import glob
import math
import os

import pytest
from scipy.stats import chi2, friedmanchisquare

import results as R

FINAL = os.path.join(R.HERE, "results", "grid", "thesis", "final")
LARGE_NB = "grid-large-rlhr-trust-nb-lr0p015-hd-gd-fc-ac-r1"


def nan(x):
    return x != x


def test_fin_metrics_undefined_is_missing():
    m = R.fin_metrics(0, 0, 50, 10)          # no malicious prediction
    assert nan(m["MCC"]) and nan(m["P"]) and m["R"] == 0.0 and m["F1"] == 0.0
    m = R.fin_metrics(0, 3, 50, 0)           # no malicious flow
    assert nan(m["MCC"]) and nan(m["R"]) and nan(m["FNR"]) and m["FPR"] > 0
    m = R.fin_metrics(5, 1, 50, 2)
    assert all(not nan(v) for v in m.values())
    assert R.metrics(0, 0, 50, 10)["MCC"] == 0.0  # the old exports keep 0


def test_nanmean():
    assert R.nanmean([1.0, float("nan"), 3.0]) == 2.0
    assert nan(R.nanmean([float("nan")]))


def test_cells_pair_defined_values_so_the_difference_identity_holds():
    keep = {"r1": ("large", "rlh", "avg", "us", 1), "r2": ("large", "rlh", "avg", "us", 1),
            "r3": ("large", "rlh", "prox", "us", 1)}
    mk = lambda v: {m: v for m in R.THESIS_METRICS}  # noqa: E731
    vals = {("r1", "weak", "local", "attack"): mk(float("nan")),  # local undefined
            ("r1", "weak", "merged", "attack"): mk(0.9),
            ("r2", "weak", "local", "attack"): mk(0.2),
            ("r2", "weak", "merged", "attack"): mk(0.6),
            ("r3", "weak", "local", "attack"): mk(0.5),
            ("r3", "weak", "merged", "attack"): mk(0.4)}
    cells = R.fin_cells(vals, keep)
    c = cells[(keep["r1"], "weak", "attack")]
    assert c["missing"]["MCC"] == 1 and math.isclose(c["merged"]["MCC"], 0.6)  # r1 dropped
    a = R.fin_agg(cells, "weak", "attack", "MCC")
    assert a["n"] == 2 and math.isclose(a["diff"], a["b"] - a["a"])
    assert (a["improved"], a["unchanged"], a["worse"]) == (1, 0, 1)


def test_friedman_matches_scipy_for_three_levels_and_sign_test_for_two():
    blocks = [[0.1, 0.4, 0.3], [0.2, 0.5, 0.1], [0.3, 0.3, 0.6], [0.0, 0.2, 0.1],
              [0.5, 0.9, 0.7]]
    stat, p, w, n = R.fin_friedman(blocks)
    ref = friedmanchisquare(*zip(*blocks))
    assert math.isclose(stat, ref.statistic, rel_tol=1e-9) and math.isclose(p, ref.pvalue)
    assert n == 5 and math.isclose(w, stat / (n * 2))
    two = [[0.1, 0.3], [0.2, 0.5], [0.4, 0.1], [0.0, 0.2], [0.3, 0.6], [0.2, 0.7]]
    stat, p, w, n = R.fin_friedman(two)
    pos = sum(b[1] > b[0] for b in two)
    sign_chi2 = (2 * pos - len(two)) ** 2 / len(two)   # sign test, chi-square form
    assert math.isclose(stat, sign_chi2) and math.isclose(p, chi2.sf(sign_chi2, 1))


@pytest.mark.skipif(not os.path.isdir(os.path.join(R.HERE, "experiments", "grid", "runs",
                                                   LARGE_NB)), reason="no grid run")
def test_recomputed_labels_equal_the_trained_labels():
    R.configure("grid")
    scan = R.fin_label_scan(LARGE_NB)
    assert len(scan) == 7
    for d in scan.values():
        agree, n = d["label_agree"]
        assert n > 1000 and agree == n
        ok, cal = d["calibration"]
        assert ok / cal > 0.95


@pytest.mark.skipif(not os.path.isdir(os.path.join(FINAL, "main")), reason="no final export")
def test_main_tables_are_bare_tabulars_with_the_run_count():
    files = sorted(glob.glob(os.path.join(FINAL, "main", "R*.tex")))
    assert {os.path.basename(f) for f in files} >= {"R%d.tex" % i for i in range(1, 7)}
    for f in files:
        s = open(f).read()
        assert "\\begin{tabular}" in s and "\\caption" not in s and "\\label" not in s
        assert "\\begin{table}" not in s and "analysed runs in" in s
        assert os.path.isfile(f[:-4] + ".csv")
