"""results.py against the thesis methodology: alpha 0.01, not-tested subsets
(n <= 7), the RQ3 role test, the ARP-only scope and the RQ2 helpers."""
import json
import math
import os
import sqlite3
import statistics

import pytest
from scipy.stats import wilcoxon

import results as R

GRID_DB = os.path.join(R.HERE, "results", "grid", "results.sqlite")


# -- 1. significance level ------------------------------------------------------
def test_alpha_is_001():
    assert R.ALPHA == 0.01


def test_tests_csv_has_raw_holm_and_flag():
    for col in ("p", "p_holm", "alpha", "significant", "status", "holm_family_size"):
        assert col in R.TESTS_CSV_HEAD
    row = dict(family="f", quantity="gain", role="weak", wset="attack", metric="MCC", axis="",
               label="x", n=10, n_pos=9, n_zero=0, n_neg=1, median=0.1, mean=0.1, effect=0.9,
               effect_name="r", statistic=float("nan"), status="tested", p=0.002,
               holm_family=1, holm_family_size=3, detail="")
    head = R.TESTS_CSV_HEAD
    for p_holm, flag in ((0.0099, 1), (0.01, 0), (0.03, 0)):
        out = dict(zip(head, R.tests_csv_row(dict(row, p_holm=p_holm))))
        assert out["significant"] == flag
        assert out["alpha"] == "0.01"
        assert out["p"] == "0.002"


def test_tex_star_only_below_alpha():
    assert R.tex_stars(0.0099) == "$^{*}$"
    assert R.tex_stars(0.011) == ""
    assert R.tex_stars(0.04) == ""          # was * at alpha 0.05
    assert R.tex_stars(float("nan")) == ""


# -- 2. too few non-zero differences ----------------------------------------------
def test_min_testable_follows_from_alpha():
    # all 7 differences positive: the smallest two-sided exact p is 2 / 2**7
    assert wilcoxon([1, 2, 3, 4, 5, 6, 7]).pvalue == pytest.approx(2 / 2 ** 7)
    assert 2 / 2 ** 7 >= R.ALPHA > 2 / 2 ** 8
    assert R.MIN_TESTABLE == 8
    assert R.NOT_TESTED == "not tested (n ≤ 7)"


def test_seven_nonzero_not_tested_eight_tested():
    seven = [0.1, 0.2, 0.3, 0.4, 0.5, 0.6, -0.05, 0.0, 0.0]   # 7 non-zero, 2 zero
    t = R.wilcoxon_test(seven)
    assert math.isnan(t["p"]) and t["status"] == R.NOT_TESTED
    assert (t["n"], t["n_pos"], t["n_zero"], t["n_neg"]) == (9, 6, 2, 1)
    assert t["median"] == statistics.median(seven)
    t8 = R.wilcoxon_test(seven + [0.7])
    assert t8["status"] == "tested" and not math.isnan(t8["p"])


def test_not_tested_rows_leave_the_holm_family():
    # gain_level within topology: small has 7 cells (not tested), the others 10
    cells = {}
    for i, topo in enumerate(["small"] * 7 + ["medium"] * 10 + ["large"] * 10):
        c = (topo, "rlh", "avg", "us", i % 2)
        c = c[:2] + ("m%d" % i,) + c[3:]     # unique cells
        cells[(c, "weak", "attack", "MCC")] = ([0.5], [0.5 + 0.01 * (i + 1)])
    rows = [r for r in R.thesis_tests(cells) if r["family"] == "gain_level"
            and r["wset"] == "attack" and r["metric"] == "MCC"]
    by = {r["label"]: r for r in rows}
    assert by["small"]["status"] == R.NOT_TESTED and math.isnan(by["small"]["p_holm"])
    # one Holm family = every setting of the role, window set and metric:
    # medium, large, RLH, undersample, fine-tune on (14 cells), off (13); small out
    assert len({r["holm_family"] for r in rows}) == 1
    tested = [r for r in rows if r["status"] == "tested"]
    assert sorted(r["label"] for r in tested) == sorted(
        ["medium", "large", "RLH", "undersample", "fine-tune on", "fine-tune off"])
    for r in rows:
        assert r["holm_family_size"] == len(tested) == 6
    p = sorted(r["p"] for r in tested)
    assert min(r["p_holm"] for r in tested) == pytest.approx(min(1.0, 6 * p[0]))


def test_tex_not_tested_shows_counts_and_dagger():
    t = dict(R.wilcoxon_test([0.1, 0.2, 0.0, -0.1]), metric="MCC", p_holm=float("nan"))
    s = R.tex_test(t)
    assert "(2/1/1)" in s and "dagger" in s


# -- 3. RQ3: weak gain - strong gain ------------------------------------------------
def _role_cells(n_cells, model="rlh"):
    cells = {}
    for i in range(n_cells):
        c = ("large", model, "m%d" % i, "nb", 1)
        for ws in R.THESIS_WSETS:
            for m in R.THESIS_METRICS:
                cells[(c, "weak", ws, m)] = ([0.4], [0.4 + 0.02 * (i + 1)])
                cells[(c, "strong", ws, m)] = ([0.8], [0.8 + 0.001 * (i % 3) - 0.001])
    return cells


def test_role_pair_matches_direct_wilcoxon_and_holm_per_model():
    cells = _role_cells(10)
    cells.update(_role_cells(9, "llh"))
    rows = [r for r in R.thesis_tests(cells) if r["family"] == "role_pair"]
    assert {r["label"] for r in rows} == {"rlh", "llh"}
    n_tests = len(R.THESIS_METRICS) * len(R.THESIS_WSETS)
    for model, n in (("rlh", 10), ("llh", 9)):
        fam = [r for r in rows if r["label"] == model]
        assert len(fam) == n_tests and all(r["holm_family_size"] == n_tests for r in fam)
        assert len({r["holm_family"] for r in fam}) == 1
        d = [0.02 * (i + 1) - (0.001 * (i % 3) - 0.001) for i in range(n)]
        r = fam[0]
        assert r["n"] == n and r["median"] == pytest.approx(statistics.median(d))
        assert r["p"] == pytest.approx(wilcoxon(d).pvalue)
        assert r["effect"] == pytest.approx(1.0)      # weak gains more in every cell
    assert {r["holm_family"] for r in rows if r["label"] == "rlh"} != \
        {r["holm_family"] for r in rows if r["label"] == "llh"}


@pytest.mark.skipif(not os.path.isfile(GRID_DB), reason="no grid database")
def test_role_pair_reproduces_the_throwaway_numbers():
    """RLH, MCC over attack windows: raw p 5.723e-08 (conn) and 1.933e-04 (all),
    as computed before the test moved into results.py (Holm over the three
    models then: 1.7e-7 and 5.8e-4)."""
    R.configure("grid")
    con = sqlite3.connect("file:%s?mode=ro" % R.DB, uri=True)
    for scope, p_raw, n in (("conn", 5.723e-08, 40), ("all", 1.933e-04, 40)):
        vals, keep, _, _ = R.thesis_values(con, scope, R.STATS_EXCLUDE["grid"])
        t = [r for r in R.thesis_tests(R.thesis_cells(vals, keep)) if r["family"] == "role_pair"
             and r["label"] == "rlh" and r["wset"] == "attack" and r["metric"] == "MCC"][0]
        assert t["n"] == n and t["p"] == pytest.approx(p_raw, rel=1e-3)
        assert min(1.0, 3 * t["p"]) == pytest.approx({"conn": 1.717e-07, "all": 5.8e-04}[scope],
                                                    rel=2e-3)


@pytest.mark.skipif(not os.path.isfile(GRID_DB), reason="no grid database")
def test_family_sizes_equal_tests_run_on_the_grid():
    R.configure("grid")
    con = sqlite3.connect("file:%s?mode=ro" % R.DB, uri=True)
    vals, keep, _, _ = R.thesis_values(con, "conn", R.STATS_EXCLUDE["grid"])
    tests = R.thesis_tests(R.thesis_cells(vals, keep))
    fam = {}
    for t in tests:
        fam.setdefault(t["holm_family"], []).append(t)
    for rows in fam.values():
        run = sum(1 for t in rows if t["p"] == t["p"])
        assert all(t["holm_family_size"] == run for t in rows)
        assert all(t["status"] == "tested" or t["p"] != t["p"] for t in rows)
        # no tested Wilcoxon row has fewer than MIN_TESTABLE non-zero differences
        for t in rows:
            if t["effect_name"] == "rank-biserial r" and t["status"] == "tested":
                assert t["n_pos"] + t["n_neg"] >= R.MIN_TESTABLE


# -- 5. ARP-only scope ------------------------------------------------------------------
def _mem_db(rows):
    con = sqlite3.connect(":memory:")
    con.executescript(R.SCHEMA)
    con.executemany("INSERT INTO window_counts VALUES (?,?,?,?,?,?,?,?,?,?,?,?)", rows)
    return con


def test_arp_view_is_all_minus_conn():
    con = _mem_db([("r", "p", "local", "all", 3, 1, 10, 20, 8, 1, 19, 2),
                   ("r", "p", "local", "conn", 3, 1, 4, 15, 3, 1, 14, 1)])
    assert R.arp_view(con) == 0
    got = con.execute("SELECT gt_mal, gt_ben, tp, fp, tn, fn FROM %s" % R.ARP_VIEW).fetchone()
    assert got == (6, 5, 5, 0, 5, 1)


def test_arp_view_flags_inconsistent_streams():
    con = _mem_db([("r", "p", "local", "all", 3, 1, 1, 20, 0, 1, 19, 1),
                   ("r", "p", "local", "conn", 3, 1, 4, 15, 3, 1, 14, 1)])
    assert R.arp_view(con) == 1


# -- 6. RQ2 helpers -----------------------------------------------------------------------
def test_label_counts_per_kind(tmp_path):
    out = tmp_path / "output"
    (out / "databases").mkdir(parents=True)
    (out / "federated_network_module").mkdir()
    db = sqlite3.connect(str(out / "databases" / "flows.sqlite"))
    db.executescript("CREATE TABLE flows (uid TEXT); CREATE TABLE altflows (uid TEXT, flow_type TEXT);")
    db.executemany("INSERT INTO flows VALUES (?)", [("c1",), ("c2",), ("c3",)])
    db.executemany("INSERT INTO altflows VALUES (?,?)", [("a1", "arp"), ("a2", "arp")])
    db.commit()
    db.close()
    att = {"10.0.0.66"}
    lines = [("c1", "10.0.0.66", "10.0.0.2", 1),   # conn tp
             ("c2", "10.0.0.2", "10.0.0.66", 0),   # conn fn
             ("c3", "10.0.0.2", "10.0.0.3", 1),    # conn fp
             ("a1", "10.0.0.66", "10.0.0.9", 1),   # arp tp
             ("a2", "10.0.0.5", "10.0.0.9", 0)]    # arp tn
    with open(out / "federated_network_module" / "trained_labels.jsonl", "w") as fh:
        for uid, s, d, lab in lines:
            fh.write(json.dumps({"uid": uid, "saddr": s, "daddr": d, "label": lab}) + "\n")
    c = R.label_counts(str(out), att)
    assert c["conn"] == [1, 1, 0, 1] and c["arp"] == [1, 0, 1, 0]
    assert c["all"] == [2, 1, 1, 1] and c["other"] == [0, 0, 0, 0]


def test_delay_values_shares_and_flips():
    row = {"lag_windows_hist": {"0": 80, "1": 15, "2": 4, "3": 1}, "latency_median_s": 12.0,
           "latency_p90_s": 300.0, "latency_p99_s": 650.0, "flip_pct_of_alerted_k1": 5.0,
           "flip_pct_of_alerted_k2": 1.0, "flip_pct_k1": 2.0, "flip_pct_k2": 0.4}
    v = R.delay_values(row)
    assert (v["lag0_pct"], v["lag1_pct"], v["lag2plus_pct"]) == (80.0, 15.0, 5.0)
    assert v["latency_p99_s"] == 650.0 and v["flip_k2_pct_alerted"] == 1.0
    assert R.delay_values({"lag_windows_hist": {}, "latency_median_s": None}) is None


def test_med_range():
    assert R.med_range([3, None, 1, 2]) == (2, 1, 3)
    assert R.med_range([None]) == (None, None, None)


# -- run tables ----------------------------------------------------------------------
def test_started_of_env_id():
    assert R.started_of("20261122130752-4120fb") == "2026-11-22 13:07"
    assert R.started_of("") == ""


def test_every_grid_exclusion_has_a_reason():
    for pattern in R.STATS_EXCLUDE["grid"]:
        assert R.EXCLUDE_REASONS.get(pattern)


def test_run_settings_reads_module_section_and_experiment_def(tmp_path):
    peer = tmp_path / "scl-x-slips-1" / "output" / "metadata"
    peer.mkdir(parents=True)
    (peer / "slips_p2p.yaml").write_text(
        "federated_network_module:\n  learning_rate: 0.05\n  model_store_path: x\n")
    (tmp_path / "manifest").mkdir()
    (tmp_path / "manifest" / "experiment.json").write_text(json.dumps(
        {"topology_id": "large", "experiment_def": {"attack_minutes": 90, "aracne": False}}))
    s = R.run_settings(str(tmp_path))
    assert s == {"learning_rate": 0.05, "attack_minutes": 90, "topology_id": "large"}


def test_analysed_rows_only_analysed_sorted_by_cell_then_repeat():
    def row(topo, model, merge, bal, ft, rep, status="analysed", arm=""):
        return dict(topology=topo, model=model, merge=merge, bal=bal, finetune=ft,
                    repeat=rep, status=status, arm=arm)
    rows = [row("large", "rlh", "avg", "us", 1, 1), row("small", "rlh", "prox", "us", 1, 2),
            row("small", "rlh", "prox", "us", 1, 1), row("small", "rlh", "trust", "us", 1, 1,
                                                          status="excluded"),
            row("small", "rlh", "avg", "us", 1, 1, status="superseded")]
    got = [(x["topology"], x["merge"], x["repeat"]) for x in R.analysed_rows(rows)]
    assert got == [("small", "prox", 1), ("small", "prox", 2), ("large", "avg", 1)]
    b = [row("large", "rlh", "trust", "nb", 1, 1, arm="ev"),
         row("large", "rlh", "trust", "nb", 1, 1, arm="noev")]
    assert [x["arm"] for x in R.analysed_rows(b, blocking=True)] == ["noev", "ev"]


def test_intended_grid_design():
    runs = R.intended_runs()
    names = [r["name"] for r in runs]
    assert len(names) == len(set(names)) == 140          # 120 cells + 20 extra repeats
    assert max(r["cell_no"] for r in runs) == 120
    assert not any(r["topology"] == "small" and r["merge"] in ("trust", "dist") for r in runs)
    per_model = {m: sum(1 for r in runs if r["model"] == m) for m, _ in R.GRID_MODELS}
    assert per_model == {"rlh": 52, "llh": 44, "rlhr": 44}
    assert R.grid_run_name("small", "rlhr", 0.015, "prox", "us", 1, 1) == \
        "grid-small-rlhr-prox-us-lr0p015-hd-gd-fc-ac-r1"
    assert R.grid_run_name("medium", "llh", 0.01, "dist", "nb", 0, 1) == \
        "grid-medium-llh-dist-nb-lr0p01-hd-gd-noft-r1"


def test_intended_blocking_design():
    runs = R.intended_blocking_runs()
    names = [r["name"] for r in runs]
    assert len(names) == len(set(names)) == 18          # 3 cells x 2 arms x r1-r3
    assert sorted(r["launch_no"] for r in runs) == list(range(1, 19))
    assert {r["topology"] for r in runs} == {"large"} and {r["finetune"] for r in runs} == {1}
    assert R.blocking_run_name("rlhr", 0.015, "trust", "nb", "noev", 3) == \
        "blocking-large-rlhr-trust-nb-lr0p015-hd-gd-fc-ac-blk-selfwl-noev-r3"
    # blocking.sh: r1 ev first, r2 noev first (arm order alternates per repeat)
    first = {r["launch_no"]: (r["model"], r["arm"], r["repeat"]) for r in runs}
    assert [first[i] for i in (1, 2, 7, 8)] == [("rlh", "ev", 1), ("rlh", "noev", 1),
                                                ("rlh", "noev", 2), ("rlh", "ev", 2)]
    # every recorded blocking run is an intended one and ran in the planned order
    path = os.path.join(R.HERE, "experiments", "blocking", "results.jsonl")
    if not os.path.exists(path):
        pytest.skip("no blocking records")
    with open(path) as fh:
        recs = [json.loads(line) for line in fh if line.strip()]
    plan = {r["name"]: r["launch_no"] for r in runs}
    assert {r["name"] for r in recs} <= set(plan)
    started = sorted((r["env_id"], plan[r["name"]]) for r in recs)
    assert [n for _, n in started] == sorted(n for _, n in started)
