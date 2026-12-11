"""sofar_test.jsonl: models re-scored on ALL traffic so far at each training
close (training flows included, optimistic) - parser, overall_score()["sofar"]
and the per-peer ``sofar_local_vs_merged`` chart. Synthetic fixtures only."""
import json
import os
import sys

import matplotlib.pyplot as plt
import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import visualizer as V  # noqa: E402

PNG = b"\x89PNG\r\n\x1a\n"
# overall_score() top-level keys before the sofar block existed
EXISTING_KEYS = {
    "peers", "weak_peers", "min_samples", "avg_delta_tail", "avg_delta_mcc_tail",
    "avg_delta_last", "avg_delta_mean", "fleet_micro_local", "fleet_micro_merged",
    "fleet_micro_delta_f1", "avg_abs_f1_local", "avg_abs_f1_merged",
    "avg_abs_delta_f1", "peers_better", "peers_worse", "peers_even",
    "peers_total", "scope", "conn",
}


def row(window, model, scope, tp, fp, tn, fn):
    """One contract row; flows / gt_* follow from the confusion."""
    return {"window": window, "model": model, "scope": scope,
            "flows": tp + fp + tn + fn, "gt_mal": tp + fn, "gt_ben": tn + fp,
            "tp": tp, "fp": fp, "tn": tn, "fn": fn}


def fed_dir(root, exp, peer):
    d = os.path.join(root, exp, peer, "slips_output", "federated_network_module")
    os.makedirs(d, exist_ok=True)
    return d


def write_sofar(root, exp, peer, rows, tail=""):
    """rows: dicts (dumped as JSON lines) or raw str/bytes lines."""
    path = os.path.join(fed_dir(root, exp, peer), V.SOFAR_FILE)
    with open(path, "wb") as fh:
        for r in rows:
            if isinstance(r, bytes):
                fh.write(r + b"\n")
            elif isinstance(r, str):
                fh.write(r.encode() + b"\n")
            else:
                fh.write(json.dumps(r).encode() + b"\n")
        fh.write(tail.encode())
    return path


def honest_streams(root, exp, peer):
    """Minimal local_test.log / merged_test.log pair (one window_2 span)."""
    d = fed_dir(root, exp, peer)

    def span(tp, fp, tn, fn):
        tot = tp + fp + tn + fn
        return ("--- New local model (window_2) ---\n"
                f"  flows={tot} | GT(Mal/Ben): {tp + fn}/{tn + fp} | "
                f"Pred(Mal/Ben): {tp + fp}/{tn + fn} | TP/FP/TN/FN: {tp}/{fp}/{tn}/{fn} | "
                f"Acc={(tp + tn) / tot:.4f}\n")
    with open(os.path.join(d, "local_test.log"), "w") as fh:
        fh.write(span(30, 5, 60, 5))
    with open(os.path.join(d, "merged_test.log"), "w") as fh:
        fh.write(span(32, 3, 62, 3))


# slips-1: merged first at w3; w4 has local only on "all" (final all = w3)
# but local + merged on "conn" (final conn = w4).
# slips-2: "all" only, merged at w2, local only at w3 (final all = w2).
# slips-3: no file.
S1 = [row(2, "local", "all", 8, 2, 80, 10), row(2, "local", "conn", 4, 2, 30, 4),
      row(3, "local", "all", 20, 5, 160, 15), row(3, "merged", "all", 30, 3, 162, 5),
      row(3, "local", "conn", 8, 4, 60, 8), row(3, "merged", "conn", 12, 2, 62, 4),
      row(4, "local", "all", 30, 6, 250, 14),
      row(4, "local", "conn", 10, 5, 100, 5), row(4, "merged", "conn", 14, 1, 104, 1)]
S2 = [row(2, "local", "all", 5, 0, 45, 0), row(2, "merged", "all", 4, 1, 44, 1),
      "garbage that is not json",
      row(3, "local", "all", 9, 1, 85, 5)]


def fleet_fixture(root):
    write_sofar(root, "sf", "slips-1", S1)
    write_sofar(root, "sf", "slips-2", S2, tail='{"window": 4, "model": "lo')
    fed_dir(root, "sf", "slips-3")
    return V.Visualizer("sf", ["slips-1", "slips-2", "slips-3"], root)


# --------------------------------------------------------------------------- #
# parser
# --------------------------------------------------------------------------- #
def test_parse_sofar_keeps_good_rows_and_skips_bad_lines(tmp_path):
    good = row(2, "local", "all", 8, 2, 80, 10)
    no_counts = {"window": 5, "model": "merged", "scope": "conn",
                 "tp": 1, "fp": 2, "tn": 3, "fn": 4}  # flows / gt_* derived
    path = write_sofar(str(tmp_path), "p", "slips-1", [
        good,
        "",
        "not json at all",
        '{"window": 3, "model": "merged", "scope": "all", "tp": 1',  # half-written
        {k: v for k, v in good.items() if k != "tp"},                 # missing count
        {**good, "fp": -1},                                           # negative
        {**good, "tn": True},                                         # bool
        {**good, "fn": 2.5},                                          # fractional
        {**good, "model": ""},                                        # empty model
        {**good, "scope": 7},                                         # non-str scope
        '{"window": 2, "model": "local", "scope": "all", "tp": Infinity,'
        ' "fp": 0, "tn": 0, "fn": 0}',
        "[1, 2, 3]",                                                  # not an object
        b'{"window": 2, "model": "\xff\xfe"}',                        # bad utf-8
        row(3, "model5", "all", 1, 1, 1, 1),                          # unknown, kept
        row(3, "model7", "arp", 2, 0, 2, 0),                          # unknown, kept
        no_counts,
    ], tail='{"window": 9, "model": "local", "sco')                   # partial tail
    p = V.FederatedMetricsParser(os.path.dirname(os.path.dirname(path)))
    rows = p.parse_sofar()
    assert [(r["window"], r["model"], r["scope"]) for r in rows] == [
        (2, "local", "all"), (3, "model5", "all"), (3, "model7", "arp"),
        (5, "merged", "conn")]
    assert rows[0] == good
    assert rows[3]["flows"] == 10 and rows[3]["gt_mal"] == 5 and rows[3]["gt_ben"] == 5


def test_parse_sofar_missing_or_empty_file(tmp_path):
    fed = tmp_path / "federated_network_module"
    fed.mkdir()
    p = V.FederatedMetricsParser(tmp_path)
    assert p.parse_sofar() == []
    (fed / V.SOFAR_FILE).write_text("")
    assert p.parse_sofar() == []


# --------------------------------------------------------------------------- #
# overall_score()["sofar"]
# --------------------------------------------------------------------------- #
def test_overall_score_sofar_exact_values(tmp_path):
    viz = fleet_fixture(str(tmp_path))
    o = viz.overall_score({"slips-1": "weak"})
    sf = o["sofar"]
    assert sf["note"] == ("all traffic so far at each training close — includes "
                          "the models' own training flows (optimistic)")
    assert sf["file"] == "sofar_test.jsonl"
    assert sf["models"] == ["local", "merged"] and sf["scopes"] == ["all", "conn"]
    assert [p["peer"] for p in sf["peers"]] == ["slips-1", "slips-2"]
    assert sf["peers_missing"] == ["slips-3"]
    by = {p["peer"]: p for p in sf["peers"]}
    assert by["slips-1"]["variant"] == "weak" and by["slips-2"]["variant"] is None
    assert set(by["slips-2"]["scopes"]) == {"all"}

    # series: every logged window per model, full rate pack incl. counts
    s1 = by["slips-1"]["scopes"]["all"]
    assert [x["window"] for x in s1["series"]["local"]] == [2, 3, 4]
    assert [x["window"] for x in s1["series"]["merged"]] == [3]
    w2 = s1["series"]["local"][0]
    assert (w2["flows"], w2["gt_mal"], w2["gt_ben"]) == (100, 18, 82)
    assert (w2["tp"], w2["fp"], w2["tn"], w2["fn"]) == (8, 2, 80, 10)
    assert w2["acc"] == 0.88 and w2["fnr"] == 10 / 18 and w2["fpr"] == 2 / 82
    assert w2["f1"] == V._f1(8, 2, 10) and w2["mcc"] == V._mcc(8, 2, 80, 10)
    assert w2["undef"] == []

    # final = last window where BOTH local and merged exist (w3 on all, w4 on conn)
    fa = s1["final"]
    assert fa["window"] == 3
    assert (fa["local"]["tp"], fa["merged"]["tp"]) == (20, 30)
    assert fa["delta"]["mcc"] == V._mcc(30, 3, 162, 5) - V._mcc(20, 5, 160, 15)
    assert fa["delta"]["f1"] == V._f1(30, 3, 5) - V._f1(20, 5, 15)
    assert fa["delta"]["acc"] == 192 / 200 - 180 / 200
    assert fa["delta"]["fnr"] == 5 / 35 - 15 / 35
    assert fa["delta"]["fpr"] == 3 / 165 - 5 / 165
    assert fa["extra_models"] == {}
    fc = by["slips-1"]["scopes"]["conn"]["final"]
    assert fc["window"] == 4 and fc["merged"]["fn"] == 1
    assert by["slips-2"]["scopes"]["all"]["final"]["window"] == 2

    # fleet: sum confusions over peers, each at its own final window
    fl = sf["fleet"]["all"]
    assert fl["peers"] == ["slips-1", "slips-2"]
    assert fl["windows"] == {"slips-1": 3, "slips-2": 2}
    loc, mer = fl["local"], fl["merged"]
    assert (loc["tp"], loc["fp"], loc["tn"], loc["fn"]) == (25, 5, 205, 15)
    assert (mer["tp"], mer["fp"], mer["tn"], mer["fn"]) == (34, 4, 206, 6)
    assert (loc["flows"], loc["gt_mal"], loc["gt_ben"]) == (250, 40, 210)
    assert loc["acc"] == 0.92 and mer["acc"] == 0.96
    assert loc["fnr"] == 0.375 and mer["fnr"] == 0.15
    assert loc["f1"] == pytest.approx(50 / 70) and mer["f1"] == pytest.approx(68 / 78)
    assert loc["mcc"] == V._mcc(25, 5, 205, 15) and mer["mcc"] == V._mcc(34, 4, 206, 6)
    assert fl["delta"] == {"acc": 0.96 - 0.92, "f1": pytest.approx(68 / 78 - 50 / 70),
                           "mcc": mer["mcc"] - loc["mcc"],
                           "fpr": 4 / 210 - 5 / 210, "fnr": 0.15 - 0.375}
    # conn: only slips-1 logged it
    fc = sf["fleet"]["conn"]
    assert fc["peers"] == ["slips-1"] and fc["windows"] == {"slips-1": 4}
    assert fc["delta"]["mcc"] == V._mcc(14, 1, 104, 1) - V._mcc(10, 5, 100, 5)
    json.dumps(o)  # overall_score.json stays serializable


def test_sofar_repeated_row_keeps_the_last(tmp_path):
    write_sofar(str(tmp_path), "sf", "slips-1", [
        row(2, "local", "all", 1, 1, 1, 1), row(2, "merged", "all", 2, 0, 2, 0),
        row(2, "local", "all", 3, 0, 3, 0)])
    viz = V.Visualizer("sf", ["slips-1"], str(tmp_path))
    sf = viz.overall_score()["sofar"]
    local = sf["peers"][0]["scopes"]["all"]["series"]["local"]
    assert len(local) == 1 and local[0]["tp"] == 3


def test_sofar_before_first_merge_has_no_final(tmp_path):
    write_sofar(str(tmp_path), "sf", "slips-1", [
        row(2, "local", "all", 1, 1, 1, 1), row(3, "local", "all", 2, 1, 2, 1)])
    viz = V.Visualizer("sf", ["slips-1"], str(tmp_path))
    sf = viz.overall_score()["sofar"]
    assert sf is not None and sf["models"] == ["local"]
    assert sf["peers"][0]["scopes"]["all"]["final"] is None
    assert sf["fleet"] == {"all": None}


def test_sofar_none_without_files(tmp_path):
    honest_streams(str(tmp_path), "ns", "slips-1")
    fed_dir(str(tmp_path), "ns", "slips-2")
    viz = V.Visualizer("ns", ["slips-1", "slips-2"], str(tmp_path))
    o = viz.overall_score()
    assert o["sofar"] is None
    assert set(o) == EXISTING_KEYS | {"sofar"}
    # a file with nothing parseable counts as no file
    write_sofar(str(tmp_path), "ns", "slips-1", ["junk", '{"window": 1'])
    assert viz.overall_score()["sofar"] is None


def test_sofar_leaves_existing_keys_unchanged(tmp_path):
    root = str(tmp_path)
    for peer in ("slips-1", "slips-2"):
        honest_streams(root, "ek", peer)
    viz = V.Visualizer("ek", ["slips-1", "slips-2"], root)
    before = viz.overall_score({"slips-2": "weak"})
    write_sofar(root, "ek", "slips-1", S1)
    after = viz.overall_score({"slips-2": "weak"})
    assert before["sofar"] is None and after["sofar"] is not None
    assert set(after) == set(before) == EXISTING_KEYS | {"sofar"}
    strip = lambda o: json.dumps({k: v for k, v in o.items() if k != "sofar"},  # noqa: E731
                                 sort_keys=True)
    assert strip(before) == strip(after)
    assert after["peers"][0]["spans"] == 1  # the honest streams still score


def test_sofar_extra_models_are_kept_generically(tmp_path):
    root = str(tmp_path)
    write_sofar(root, "mx", "slips-1", [
        row(2, "local", "all", 8, 2, 80, 10), row(2, "model5", "all", 5, 10, 72, 13),
        row(3, "local", "all", 20, 5, 160, 15), row(3, "merged", "all", 30, 3, 162, 5),
        row(3, "model5", "all", 10, 20, 145, 25), row(3, "model7", "all", 1, 0, 1, 0)])
    write_sofar(root, "mx", "slips-2", [
        row(2, "local", "all", 5, 0, 45, 0), row(2, "merged", "all", 4, 1, 44, 1),
        row(2, "model5", "all", 3, 3, 42, 2)])
    viz = V.Visualizer("mx", ["slips-1", "slips-2"], root)
    sf = viz.overall_score()["sofar"]
    assert sf["models"] == ["local", "merged", "model5", "model7"]
    p1 = sf["peers"][0]["scopes"]["all"]
    assert list(p1["series"]) == ["local", "merged", "model5", "model7"]
    f = p1["final"]
    assert f["window"] == 3 and set(f) == {"window", "local", "merged", "delta", "extra_models"}
    assert set(f["extra_models"]) == {"model5", "model7"}
    assert f["extra_models"]["model5"]["tp"] == 10 and f["extra_models"]["model7"]["acc"] == 1.0
    # fleet: model5 logged at every pooled peer's final window -> pooled too;
    # model7 only on slips-1 -> left out (one population per comparison)
    fl = sf["fleet"]["all"]
    m5 = fl["extra_models"]["model5"]
    assert set(fl["extra_models"]) == {"model5"}
    assert (m5["tp"], m5["fp"], m5["tn"], m5["fn"]) == (13, 23, 187, 27)
    json.dumps(sf)
    # the chart draws every model: local solid, merged dashed, others dash-dot
    fig = viz._plot_sofar_local_vs_merged("slips-1")
    try:
        mcc_ax = next(ax for ax in fig.axes if ax.get_title() == "MCC · all flows")
        styles = {ln.get_label(): ln.get_linestyle() for ln in mcc_ax.get_lines()
                  if not ln.get_label().startswith("_")}
        assert styles == {"local": "-", "merged": "--", "model5": "-.", "model7": "-."}
    finally:
        plt.close(fig)


# --------------------------------------------------------------------------- #
# chart
# --------------------------------------------------------------------------- #
def test_sofar_chart_is_registered():
    assert "sofar_local_vs_merged" in V.PEER_CHARTS
    assert "sofar_local_vs_merged" not in V.JOINT_CHARTS
    assert V.CHART_TYPES == V.JOINT_CHARTS + V.PEER_CHARTS


def test_sofar_chart_renders_with_data(tmp_path):
    viz = fleet_fixture(str(tmp_path))
    fig = viz._plot_sofar_local_vs_merged("slips-1")
    try:
        assert fig._suptitle.get_text() == (
            "sf · local vs merged on all traffic so far · slips-1")
        titles = {ax.get_title() for ax in fig.axes}
        assert {"Accuracy · all flows", "F1 · all flows", "MCC · all flows",
                "FPR · all flows", "FNR · all flows", "MCC · conn only"} <= titles
        acc_ax = next(ax for ax in fig.axes if ax.get_title() == "Accuracy · all flows")
        assert [t.get_text() for t in acc_ax.get_xticklabels()] == ["w2", "w3", "w4"]
        local = next(ln for ln in acc_ax.get_lines() if ln.get_label() == "local")
        assert list(local.get_xdata()) == [2, 3, 4]
        assert list(local.get_ydata()) == [0.88, 0.9, 280 / 300]
        legend = [t.get_text() for t in fig.legends[-1].get_texts()]
        assert legend[-1] == "evaluated on every flow so far, incl. training flows (optimistic)"
    finally:
        plt.close(fig)
    png = viz.chart("sofar_local_vs_merged", peer="slips-1")
    assert png[:8] == PNG and len(png) > 4000
    # slips-2 has no conn rows: still renders (conn cell explains the gap)
    assert viz.chart("sofar_local_vs_merged", peer="slips-2")[:8] == PNG


def test_sofar_chart_gated_without_file_and_cache_follows_the_file(tmp_path):
    root = str(tmp_path)
    honest_streams(root, "g", "slips-1")
    viz = V.Visualizer("g", ["slips-1"], root)
    fig = viz._plot_sofar_local_vs_merged("slips-1")
    try:
        assert fig.axes[0].get_title() == "g · local vs merged on all traffic so far · slips-1"
        assert "no sofar_test.jsonl rows yet for slips-1" in fig.axes[0].texts[0].get_text()
    finally:
        plt.close(fig)
    gated = viz.chart("sofar_local_vs_merged", peer="slips-1")
    assert gated[:8] == PNG
    # the render cache is keyed on the file too: rows appear -> real chart
    write_sofar(root, "g", "slips-1", [row(2, "local", "all", 8, 2, 80, 10),
                                       row(2, "merged", "all", 9, 1, 81, 9)])
    real = V.Visualizer("g", ["slips-1"], root).chart("sofar_local_vs_merged", peer="slips-1")
    assert real[:8] == PNG and real != gated


@pytest.mark.parametrize("peer", ["slips-1", "nobody"])
def test_sofar_chart_unknown_or_first_peer_fallback(tmp_path, peer):
    viz = fleet_fixture(str(tmp_path))
    png = viz.chart("sofar_local_vs_merged", peer=peer)  # unknown -> first peer
    assert png[:8] == PNG
