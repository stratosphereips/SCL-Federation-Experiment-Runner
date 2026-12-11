"""results.py chapter export (the results-chapter tables and figures): merge
weights against the module's rules and its saved vectors, the window alignment
the per-window figures rely on, the per-window label counts, the live-log
parser, the brief / full row identity, and the false-block evidence trace."""
import csv
import glob
import json
import math
import os
import re

import numpy as np
import pytest

import results as R

GRID_RUNS = os.path.join(R.HERE, "experiments", "grid", "runs")
CHAPTER = os.path.join(R.HERE, "results", "grid", "thesis", "chapter", "tables")
LARGE = "grid-large-rlhr-trust-nb-lr0p015-hd-gd-fc-ac-r1"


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


@pytest.mark.skipif(not os.path.isdir(os.path.join(GRID_RUNS, LARGE)), reason="no grid run")
def test_recomputed_weights_reproduce_a_trust_merge():
    """weights/merge_*.npz + merging_data.log trust: the module's weights
    rebuild the saved merged vector (linear rules: residual ~ 0)."""
    R.configure("grid")
    scan = R.ch_merge_scan(LARGE, "trust_weighted")
    res = [m["residual"] for merges in scan.values() for m in merges]
    assert res and max(res) < 1e-4
    some = next(m for merges in scan.values() for m in merges if m["trust"])
    assert set(some["trust"]) <= set(some["w"])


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


@pytest.mark.skipif(not os.path.isdir(os.path.join(GRID_RUNS, LARGE)), reason="no grid run")
def test_label_windows_sum_to_totals_and_align_with_the_model_streams():
    """label_counts' per-window counts add up to its totals, and the arrival
    window indexes the same flows as the local test stream (FE1's axis)."""
    R.configure("grid")
    peer = os.path.join(GRID_RUNS, LARGE, "scl-topology-large-network1-slips-weak", "output")
    att = R.run_attackers(os.path.join(GRID_RUNS, LARGE))
    win = {}
    tot = R.label_counts(peer, att, win)
    for k in ("conn", "arp", "all"):
        s = [sum(c[i] for key, c in win.items() if key.startswith(k + ":")) for i in range(4)]
        assert s == tot[k]
    # nb run: every flow is trained, so the arrival-window counts equal the
    # local test stream's flows of the same window index
    flows_by_arrival = {int(k.split(":")[1]): sum(c) for k, c in win.items()
                        if k.startswith("all:") and k.split(":")[1] not in ("None", "")}
    with open(os.path.join(peer, "federated_network_module", "local_test.log")) as fh:
        txt = fh.read()
    checked = 0
    for m in re.finditer(r"New local model \(window_(\d+)\) ---\n\s+flows=(\d+)", txt):
        w, n = int(m.group(1)), int(m.group(2))
        if w in flows_by_arrival:
            assert flows_by_arrival[w] == n, (w, n, flows_by_arrival[w])
            checked += 1
    assert checked >= 15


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


@pytest.mark.skipif(not os.path.isfile(os.path.join(CHAPTER, "TE1_brief.csv")),
                    reason="no chapter export")
def test_brief_and_full_have_the_same_rows():
    for tid, n in (("TE1", 3), ("TD1", 4), ("TH2", 3), ("TC1", 2), ("TC2", 3), ("TH1", 2)):
        rows = []
        for v in ("brief", "full"):
            with open(os.path.join(CHAPTER, "%s_%s.csv" % (tid, v))) as fh:
                rows.append([r[:n] for r in csv.reader(fh)][1:])
        assert rows[0] == rows[1] and rows[0], tid


@pytest.mark.skipif(not glob.glob(os.path.join(R.HERE, "experiments", "blocking", "runs",
                                               "*-ev-r1")), reason="no blocking run")
def test_false_block_evidence_is_router_arp():
    """The alert behind a router block in an ev run: its module evidence names
    the router's ARP to the blocking peer itself (TI2, blocking README)."""
    import blocking_analysis as B
    blocks, _, _, _ = B.analyse_run(os.path.join(
        R.HERE, "experiments", "blocking", "runs",
        "blocking-large-rlh-trust-nb-lr0p05-hd-gd-fc-ac-blk-selfwl-ev-r1"))
    fb = [b for b in blocks if b["false_block"]]
    assert fb and all(b["role"] == "router" for b in fb)
    for b in fb:
        arp = b["module_arp_request_to_peer"] + b["module_arp_reply_to_peer"]
        assert b["module_flows"] > 0 and arp / b["module_flows"] > 0.9
        assert b["module_conn"] == 0
