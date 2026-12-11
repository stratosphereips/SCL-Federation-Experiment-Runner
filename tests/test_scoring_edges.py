"""Edge cases of the honest dual-stream scoring and its charts that
tests/test_visualizer.py does not reach.

Scope: overall_score/_overall_scope (span pairing by window label with
missing/empty windows, malformed and >12000-line test logs, tail-N pooling
boundary, one-sided benign spans, zero-span peers in the fleet aggregates,
the conn-only scope), the rate math (rates_mark undefined flags, MCC
symmetry, zero-division convention) and the local-vs-merged charts
(x-alignment by window label, conn MCC panel, PNG rendering of sparse
streams, chart cache invalidation).
"""
import math
import os
import re
import sys

import matplotlib.pyplot as plt
import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import visualizer as V  # noqa: E402

PNG = b"\x89PNG\r\n\x1a\n"
approx = pytest.approx


def _row(tp, fp, tn, fn):
    """One cumulative testing line exactly as the FL module writes it."""
    total = tp + fp + tn + fn
    acc = (tp + tn) / total if total else 0.0
    return (f"  flows={total} | GT(Mal/Ben): {tp + fn}/{fp + tn} | "
            f"Pred(Mal/Ben): {tp + fp}/{tn + fn} | "
            f"TP/FP/TN/FN: {tp}/{fp}/{tn}/{fn} | Acc={acc:.4f}")


def _span(window, *confs):
    """Model-version span: header + cumulative (tp, fp, tn, fn) rows."""
    return "\n".join([f"--- New local model ({window}) ---"]
                     + [_row(*c) for c in confs]) + "\n"


def _stream(spans):
    """{window: final confusion} -> one-row-per-span stream text."""
    return "".join(_span(w, c) for w, c in spans.items())


def _f1(c):
    tp, fp, _tn, fn = c
    return V._f1(tp, fp, fn)


def _viz(tmp_path, peers, extra_peers=(), exp="edge"):
    """Write {peer: {log name: text | bytes}} in the experiments-root layout
    (<root>/<exp>/<peer>/slips_output/federated_network_module/) and return
    a Visualizer over those peers (+ ``extra_peers`` with no output at all)."""
    for peer, files in peers.items():
        fd = tmp_path / exp / peer / "slips_output" / "federated_network_module"
        fd.mkdir(parents=True)
        for name, content in files.items():
            if isinstance(content, bytes):
                (fd / name).write_bytes(content)
            else:
                (fd / name).write_text(content)
    return V.Visualizer(exp, list(peers) + list(extra_peers), str(tmp_path))


def _conf(pack):
    return (pack["tp"], pack["fp"], pack["tn"], pack["fn"])


# --------------------------------------------------------------------------- #
# reading the test logs                                                       #
# --------------------------------------------------------------------------- #
def test_scoring_keeps_first_span_of_a_test_log_over_12000_lines(tmp_path):
    """A 1 h run writes >12000 testing lines; the bounded read used to drop
    the first model-version span from the score."""
    n = 12_100
    big = _span("window_2", *[(1, 0, k, 0) for k in range(n)])
    viz = _viz(tmp_path, {"p": {
        "local_test.log": big + _span("window_3", (4, 1, 5, 0)),
        "merged_test.log": (_span("window_2", (1, 1, n - 2, 0))
                            + _span("window_3", (3, 0, 6, 1)))}})
    p = viz.overall_score(min_samples=10 ** 9)["peers"][0]
    assert [w["window"] for w in p["windows"]] == ["window_2", "window_3"]
    assert p["windows"][0]["local"]["f1"] == 1.0
    assert p["tail_flows"] == n + 10
    assert _conf(p["accum_local"]) == (1 + 4, 0 + 1, (n - 1) + 5, 0)


def test_test_logs_ignore_the_byte_tail_bound_other_logs_keep_it(tmp_path):
    fed = tmp_path / "federated_network_module"
    fed.mkdir()
    (fed / "local_test.log").write_text(
        _span("window_2", *[(1, 0, k, 0) for k in range(300)])
        + _span("window_3", (1, 0, 0, 0)))
    line = "2026-09-08 12:00:00.000 | ALERT | alert_x\n"
    (fed / "training_network.log").write_text(line * 300)
    parser = V.FederatedMetricsParser(tmp_path, tail_bytes=2048)
    assert (fed / "local_test.log").stat().st_size > 10 * 2048
    spans = parser.parse_local_test()
    assert [s["window_num"] for s in spans] == [2, 3]
    assert len(spans[0]["flows"]) == 300 and spans[0]["flows"][0]["flows"] == 1
    # timeline stays tail-bounded: last 2 KB, first (partial) line dropped
    events = parser.parse_timeline()
    assert len(events) == 2048 // len(line) - (0 if 2048 % len(line) else 1)


def test_non_test_logs_keep_only_the_last_12000_lines(tmp_path):
    fed = tmp_path / "federated_network_module"
    fed.mkdir()
    (fed / "merging_data.log").write_text(
        "".join(f"line {k}\n" for k in range(12_050)))
    parser = V.FederatedMetricsParser(tmp_path)
    tail = parser._read_last("merging_data.log")
    assert len(tail) == 12_000 and tail[0] == "line 50" and tail[-1] == "line 12049"
    assert len(parser._read_last("merging_data.log", full=True)) == 12_050


def test_parse_test_skips_garbage_torn_and_undecodable_lines(tmp_path):
    local = (b"--- New local model (window_3) ---\n"
             + _row(2, 1, 6, 1).encode() + b"\n"
             + b"Traceback (most recent call last): boom\n"
             + b"\xff\xfe\x00 binary junk\n"
             + _row(4, 2, 12, 2).encode() + b"\r\n"
             + b"   \n"
             + b"  flows=30 | GT(Mal/Ben): 9/2")          # torn write at EOF
    viz = _viz(tmp_path, {"p": {
        "local_test.log": local,
        "merged_test.log": _span("window_3", (5, 1, 13, 1))}})
    spans = viz.parsers["p"].parse_local_test()
    assert len(spans) == 1
    assert [f["flows"] for f in spans[0]["flows"]] == [10, 20]
    w = viz.overall_score()["peers"][0]["windows"]
    assert [x["window"] for x in w] == ["window_3"]
    assert w[0]["local"]["f1"] == approx(V._f1(4, 2, 2))


@pytest.mark.parametrize("content", [None, "", _row(5, 0, 5, 0) + "\n"],
                         ids=["missing", "empty", "headerless-only"])
def test_unscorable_local_stream_yields_no_spans(tmp_path, content):
    files = {"merged_test.log": _span("window_2", (5, 1, 4, 0))}
    if content is not None:
        files["local_test.log"] = content
    viz = _viz(tmp_path, {"p": files})
    assert viz.parsers["p"].parse_local_test() == []
    o = viz.overall_score()
    p = o["peers"][0]
    assert p["spans"] == 0 and p["windows"] == []
    assert p["tail_local"] is None and p["delta_tail"] is None
    assert o["avg_delta_tail"] is None and o["peers_total"] == 1
    assert _conf(o["fleet_micro_merged"]) == (0, 0, 0, 0)
    assert o["conn"] is None


# --------------------------------------------------------------------------- #
# span pairing                                                                #
# --------------------------------------------------------------------------- #
def test_pairing_keeps_only_windows_present_in_both_streams(tmp_path):
    loc = {"window_2": (5, 1, 40, 2), "window_3": (6, 2, 30, 4),
           "window_5": (9, 0, 20, 1)}
    mer = {"window_3": (8, 1, 31, 2), "window_4": (1, 1, 1, 1),
           "window_5": (7, 3, 17, 3)}
    viz = _viz(tmp_path, {"p": {"local_test.log": _stream(loc),
                                "merged_test.log": _stream(mer)}})
    p = viz.overall_score()["peers"][0]
    assert [w["window"] for w in p["windows"]] == ["window_3", "window_5"]
    for w in p["windows"]:
        assert w["local"]["f1"] == approx(_f1(loc[w["window"]]))
        assert w["merged"]["f1"] == approx(_f1(mer[w["window"]]))
    assert _conf(p["accum_local"]) == (6 + 9, 2 + 0, 30 + 20, 4 + 1)
    assert _conf(p["accum_merged"]) == (8 + 7, 1 + 3, 31 + 17, 2 + 3)
    assert p["last_window"] == "window_5"


def test_header_without_rows_is_not_a_span(tmp_path):
    """Model replaced before any flow was tested: the empty local span must
    not pair with (and pool) the merged span of the same window."""
    viz = _viz(tmp_path, {"p": {
        "local_test.log": _span("window_3") + _span("window_4", (3, 1, 10, 1)),
        "merged_test.log": (_span("window_3", (2, 6, 5, 2))
                            + _span("window_4", (4, 0, 11, 0)))}})
    p = viz.overall_score()["peers"][0]
    assert [w["window"] for w in p["windows"]] == ["window_4"]
    assert p["spans"] == 1 and p["spans_excluded_benign"] == 0
    assert p["fp_merged"] == 0 and _conf(p["accum_merged"]) == (4, 0, 11, 0)


@pytest.mark.parametrize("flagged", ["local", "merged"])
def test_benign_span_with_fps_on_one_side_only_is_kept(tmp_path, flagged):
    """Exclusion needs BOTH sides perfect-benign; one model's false positives
    on a benign window must stay visible in the score."""
    clean, noisy = (0, 0, 40, 0), (0, 3, 37, 0)
    loc, mer = (noisy, clean) if flagged == "local" else (clean, noisy)
    viz = _viz(tmp_path, {"p": {
        "local_test.log": _span("window_2", loc) + _span("window_3", (5, 1, 30, 2)),
        "merged_test.log": _span("window_2", mer) + _span("window_3", (6, 0, 31, 1))}})
    p = viz.overall_score()["peers"][0]
    assert p["spans"] == 2 and p["spans_excluded_benign"] == 0
    assert [w["window"] for w in p["windows"]] == ["window_2", "window_3"]
    assert (p["fp_local"], p["fp_merged"]) == (loc[1] + 1, mer[1] + 0)
    w2 = p["windows"][0]
    assert w2[flagged]["fpr"] == approx(3 / 40)
    assert w2["local"]["f1"] == 0.0 and w2["merged"]["f1"] == 0.0


# --------------------------------------------------------------------------- #
# tail-N headline                                                             #
# --------------------------------------------------------------------------- #
# (window, local final confusion, merged final confusion); 400/600/500 flows
TAIL_SPANS = [("window_2", (100, 20, 260, 20), (110, 10, 270, 10)),
              ("window_3", (150, 50, 350, 50), (180, 30, 370, 20)),
              ("window_4", (200, 25, 225, 50), (210, 40, 210, 40))]


@pytest.mark.parametrize("min_samples, n_spans, flows, first", [
    (500, 1, 500, "window_4"),       # newest span alone reaches it exactly
    (501, 2, 1100, "window_3"),
    (1100, 2, 1100, "window_3"),
    (1101, 3, 1500, "window_2"),
    (10 ** 6, 3, 1500, "window_2"),  # short run: pool everything there is
])
def test_tail_pool_stops_exactly_at_min_samples(tmp_path, min_samples, n_spans,
                                                flows, first):
    viz = _viz(tmp_path, {"p": {
        "local_test.log": "".join(_span(w, lc) for w, lc, _ in TAIL_SPANS),
        "merged_test.log": "".join(_span(w, mc) for w, _, mc in TAIL_SPANS)}})
    p = viz.overall_score(min_samples=min_samples)["peers"][0]
    tail = TAIL_SPANS[-n_spans:]
    L = tuple(sum(s[1][j] for s in tail) for j in range(4))
    M = tuple(sum(s[2][j] for s in tail) for j in range(4))
    assert (p["tail_spans"], p["tail_flows"], p["tail_window_first"]) == (
        n_spans, flows, first)
    assert _conf(p["tail_local"]) == L and _conf(p["tail_merged"]) == M
    assert p["f1_local_tail"] == approx(_f1(L))
    assert p["delta_tail"] == approx(_f1(M) - _f1(L))
    assert p["delta_mcc_tail"] == approx(V._mcc(*M) - V._mcc(*L))
    assert p["spans"] == 3  # the tail never shrinks the support series


def test_benign_tail_with_one_sided_fps_still_gets_a_verdict(tmp_path):
    """Attack early, then a long benign monitor phase: the local model stays
    silent, the merged model raises false positives, and the >=1000-flow tail
    pool holds only those benign windows. Each of those spans is kept as a
    pair (F1 0.0 vs 0.0, "never hidden"), so the tail must be scored too."""
    viz = _viz(tmp_path, {"p": {
        "local_test.log": (_span("window_2", (40, 5, 50, 5))
                           + _span("window_3", (0, 0, 600, 0))
                           + _span("window_4", (0, 0, 600, 0))),
        "merged_test.log": (_span("window_2", (42, 5, 50, 3))
                            + _span("window_3", (0, 3, 597, 0))
                            + _span("window_4", (0, 1, 599, 0)))}})
    o = viz.overall_score()
    p = o["peers"][0]
    assert p["spans"] == 3 and p["tail_spans"] == 2
    assert p["delta_mcc_tail"] is not None       # MCC average counts the peer
    assert p["delta_tail"] is not None           # ... the F1 headline must too
    assert o["peers_better"] + o["peers_worse"] + o["peers_even"] == 1
    assert o["avg_delta_tail"] is not None


# --------------------------------------------------------------------------- #
# cross-peer aggregates                                                       #
# --------------------------------------------------------------------------- #
def test_fleet_aggregates_skip_peers_without_paired_spans(tmp_path):
    a_loc, a_mer = (30, 10, 50, 10), (35, 5, 55, 5)
    even = (20, 4, 30, 6)
    viz = _viz(tmp_path, {
        "slips-1": {"local_test.log": _span("window_2", a_loc),
                    "merged_test.log": _span("window_2", a_mer)},
        # never merged: local stream only
        "slips-2": {"local_test.log": _span("window_2", (9, 9, 9, 9))},
        # only perfect-benign paired spans
        "slips-3": {"local_test.log": _span("window_2", (0, 0, 70, 0)),
                    "merged_test.log": _span("window_2", (0, 0, 70, 0))},
        # merged identical to local
        "slips-5": {"local_test.log": _span("window_4", even),
                    "merged_test.log": _span("window_4", even)},
    }, extra_peers=["slips-4"])  # no output dir at all
    o = viz.overall_score()
    by = {p["peer"]: p for p in o["peers"]}
    assert o["peers_total"] == 5
    assert {k: by[k]["spans"] for k in by} == {
        "slips-1": 1, "slips-2": 0, "slips-3": 0, "slips-4": 0, "slips-5": 1}
    assert by["slips-3"]["spans_excluded_benign"] == 1
    for k in ("slips-2", "slips-3", "slips-4"):
        assert by[k]["delta_tail"] is None and by[k]["accum_local"] is None
    # verdicts only for peers with spans
    assert (o["peers_better"], o["peers_worse"], o["peers_even"]) == (1, 0, 1)
    assert o["avg_delta_tail"] == approx((_f1(a_mer) - _f1(a_loc)) / 2)
    # macro of absolute F1 is not dragged towards 0 by empty peers
    assert o["avg_abs_f1_local"] == approx((_f1(a_loc) + _f1(even)) / 2)
    assert o["avg_abs_f1_merged"] == approx((_f1(a_mer) + _f1(even)) / 2)
    # fleet micro pools paired spans only (slips-2's local-only span is out)
    assert _conf(o["fleet_micro_local"]) == tuple(a + e for a, e in zip(a_loc, even))
    assert _conf(o["fleet_micro_merged"]) == tuple(a + e for a, e in zip(a_mer, even))


# --------------------------------------------------------------------------- #
# conn-only scope                                                             #
# --------------------------------------------------------------------------- #
def test_conn_scope_reported_when_only_one_peer_logged_it(tmp_path):
    allf = {"local_test.log": _span("window_2", (90, 10, 0, 0)),
            "merged_test.log": _span("window_2", (85, 5, 5, 5))}
    viz = _viz(tmp_path, {
        "slips-1": {**allf,
                    "local_test_conn.log": _span("window_2", (8, 2, 20, 2)),
                    "merged_test_conn.log": _span("window_2", (9, 1, 21, 1))},
        "slips-2": dict(allf),  # recorded before the conn twins existed
    })
    o = viz.overall_score()
    c = o["conn"]
    assert o["scope"] == "all" and c is not None and c["scope"] == "conn"
    assert c["peers_total"] == 2
    assert {p["peer"]: p["spans"] for p in c["peers"]} == {"slips-1": 1, "slips-2": 0}
    assert _conf(c["fleet_micro_local"]) == (8, 2, 20, 2)
    assert c["avg_delta_mcc_tail"] == approx(V._mcc(9, 1, 21, 1) - V._mcc(8, 2, 20, 2))
    assert (c["peers_better"], c["peers_worse"], c["peers_even"]) == (1, 0, 0)
    # the all-flows scope still pools both peers' all-flow streams
    assert _conf(o["fleet_micro_local"]) == (180, 20, 0, 0)


def test_perfect_benign_exclusion_is_judged_per_scope(tmp_path):
    """ARP-scan flows make window_2 malicious in the all-flows scope while
    its conn twin is perfectly benign on both models."""
    viz = _viz(tmp_path, {"p": {
        "local_test.log": _span("window_2", (50, 0, 30, 0)) + _span("window_3", (40, 2, 20, 1)),
        "merged_test.log": _span("window_2", (48, 0, 30, 2)) + _span("window_3", (41, 1, 21, 0)),
        "local_test_conn.log": _span("window_2", (0, 0, 30, 0)) + _span("window_3", (2, 2, 20, 1)),
        "merged_test_conn.log": _span("window_2", (0, 0, 30, 0)) + _span("window_3", (3, 1, 21, 0)),
    }})
    o = viz.overall_score()
    p, c = o["peers"][0], o["conn"]["peers"][0]
    assert (p["spans"], p["spans_excluded_benign"]) == (2, 0)
    assert (c["spans"], c["spans_excluded_benign"]) == (1, 1)
    assert [w["window"] for w in c["windows"]] == ["window_3"]
    assert c["f1_local_tail"] == approx(V._f1(2, 2, 1))
    assert c["f1_merged_tail"] == approx(V._f1(3, 1, 0))
    assert p["f1_local_tail"] == approx(V._f1(90, 2, 1))


def test_conn_scope_none_when_conn_twin_has_no_merged_side(tmp_path):
    """The local conn twin has a scorable span but merged_test_conn.log is
    absent: nothing pairs, so no conn scope is fabricated from local-only
    spans, while the all-flows scope (both sides logged) is still scored."""
    viz = _viz(tmp_path, {"p": {
        "local_test.log": _span("window_2", (5, 1, 9, 1)),
        "merged_test.log": _span("window_2", (6, 0, 10, 0)),
        "local_test_conn.log": _span("window_2", (2, 1, 9, 1)),
    }})
    # the conn twin itself is readable: None below is not a parse failure
    assert len(viz.parsers["p"]._parse_test("local_test_conn.log")) == 1
    o = viz.overall_score()
    assert o["conn"] is None
    assert o["peers"][0]["spans"] == 1


# --------------------------------------------------------------------------- #
# rate math                                                                   #
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("conf, undef", [
    ((0, 3, 7, 0), {"tpr", "recall", "fnr", "f1", "mcc"}),
    ((4, 0, 0, 2), {"tnr", "fpr", "mcc"}),
    ((0, 0, 6, 4), {"precision", "f1", "mcc"}),
    ((5, 3, 0, 0), {"mcc"}),
    ((0, 0, 0, 0), {"tpr", "recall", "fnr", "tnr", "fpr", "precision", "f1", "mcc"}),
    ((0, 2, 3, 4), set()),
], ids=["no-malicious-gt", "no-benign-gt", "nothing-flagged", "all-flagged",
        "empty", "all-wrong-but-defined"])
def test_rates_mark_flags_exactly_the_zero_denominators(conf, undef):
    values, got = V.rates_mark(*conf)
    assert got == undef
    for k in undef:
        assert values[k] == 0.0  # zero_division=0: a default, never a gap


@pytest.mark.parametrize("tp, fp, tn, fn", [
    (50, 10, 39, 1), (3, 17, 2, 9), (12, 5, 30, 8)])
def test_mcc_class_swap_symmetry_and_inversion_sign(tp, fp, tn, fn):
    m = V._mcc(tp, fp, tn, fn)
    assert -1.0 <= m <= 1.0 and m != 0.0
    # relabelling which class is "positive" leaves MCC unchanged ...
    assert V._mcc(tn, fn, tp, fp) == approx(m)
    # ... inverting every prediction flips its sign
    assert V._mcc(fn, tn, fp, tp) == approx(-m)


def test_rates_single_cell_confusions_score_the_errors_made():
    """Only-FN / only-FP streams: the rate of the error actually made is 1.0,
    every zero-denominator rate is the 0.0 default (never None), and the key
    set is exactly the metric vocabulary the charts index (minus acc)."""
    assert set(V.rates(0, 0, 0, 0)) == set(V.METRIC_STYLE) - {"acc"}
    only_fn = V.rates(0, 0, 0, 7)
    assert (only_fn["fnr"], only_fn["fpr"], only_fn["tnr"], only_fn["f1"]) == (1.0, 0.0, 0.0, 0.0)
    only_fp = V.rates(0, 7, 0, 0)
    assert (only_fp["fpr"], only_fp["fnr"], only_fp["tpr"], only_fp["precision"]) == (1.0, 0.0, 0.0, 0.0)


# --------------------------------------------------------------------------- #
# charts                                                                      #
# --------------------------------------------------------------------------- #
# Lookups go by meaning (metric / stream / window number), not by exact
# title, legend or tick wording, so a cosmetic rename of chart text does not
# fail these behaviour checks.
def _panels(fig, metric, conn=False):
    """Visible small-multiples whose title names ``metric``; ``conn`` picks
    the conn-flows-only twin."""
    return [ax for ax in fig.axes if ax.get_visible()
            and metric.lower() in ax.get_title().lower()
            and ("conn" in ax.get_title().lower()) is conn]


def _line(ax, *tokens):
    """The one labelled series whose legend label holds all ``tokens``."""
    hits = [ln for ln in ax.get_lines()
            if not ln.get_label().startswith("_")
            and all(t.lower() in ln.get_label().lower() for t in tokens)]
    assert len(hits) == 1, [ln.get_label() for ln in ax.get_lines()]
    return hits[0]


def _wnum(text):
    """Window number of a tick label ('window_10' -> 10)."""
    return int(re.search(r"(\d+)\D*$", text).group(1))


def _points(ax, kind):
    """{window number: y} of the ``kind`` (local/merged) series in a panel."""
    ticks = {round(x): _wnum(t.get_text())
             for x, t in zip(ax.get_xticks(), ax.get_xticklabels())}
    line = _line(ax, kind)
    return {ticks[round(x)]: y for x, y in zip(line.get_xdata(), line.get_ydata())}


def _by_num(spans, fn):
    return {_wnum(w): fn(c) for w, c in spans.items()}


def test_windows_chart_places_points_by_window_label(tmp_path):
    """Merged starts at window_9, local only at window_10; two-digit windows
    sort numerically and local/merged of one window share one x."""
    loc = {"window_10": (5, 1, 10, 4), "window_11": (8, 2, 12, 0)}
    mer = {"window_9": (1, 0, 9, 3), "window_10": (6, 3, 8, 3),
           "window_11": (7, 1, 13, 1)}
    viz = _viz(tmp_path, {"p": {"local_test.log": _stream(loc),
                                "merged_test.log": _stream(mer)}})
    fig = viz._plot_local_vs_merged_windows("p")
    try:
        (ax,) = _panels(fig, "f1")
        assert [_wnum(t.get_text()) for t in ax.get_xticklabels()] == [9, 10, 11]
        assert _points(ax, "local") == approx(_by_num(loc, _f1))
        assert _points(ax, "merged") == approx(_by_num(mer, _f1))
    finally:
        plt.close(fig)


@pytest.mark.parametrize("with_conn", [False, True], ids=["no-conn", "conn"])
def test_windows_chart_conn_mcc_panel_only_when_conn_logged(tmp_path, with_conn):
    files = {"local_test.log": _span("window_2", (90, 10, 0, 0)),
             "merged_test.log": _span("window_2", (80, 5, 5, 10))}
    if with_conn:
        files["local_test_conn.log"] = _span("window_2", (8, 2, 20, 2))
        files["merged_test_conn.log"] = _span("window_2", (9, 1, 21, 1))
    viz = _viz(tmp_path, {"p": files})
    fig = viz._plot_local_vs_merged_windows("p")
    try:
        (mcc_all,) = _panels(fig, "mcc")
        conn = _panels(fig, "mcc", conn=True)
        assert len(conn) == (1 if with_conn else 0)
        # all-flows MCC: constant "malicious" predictor sits at exactly 0
        assert _points(mcc_all, "local") == {2: 0.0}
        assert _points(mcc_all, "merged") == approx({2: V._mcc(80, 5, 5, 10)})
        if with_conn:
            assert _points(conn[0], "local") == approx({2: V._mcc(8, 2, 20, 2)})
            assert _points(conn[0], "merged") == approx({2: V._mcc(9, 1, 21, 1)})
    finally:
        plt.close(fig)


def _finite(xs):
    return [x for x in xs if not math.isnan(x)]


def test_running_chart_keeps_one_sided_versions_and_aligns_shared_ones(tmp_path):
    """Pre-merge window_2 exists only in the local stream: it keeps its own
    x range (0-20 flows, shaded "local model only"), and window_3 starts at
    the same x (20) for both streams, so local and merged of one version
    share x."""
    viz = _viz(tmp_path, {"p": {
        "local_test.log": (_span("window_2", (2, 0, 8, 0), (5, 1, 13, 1))
                           + _span("window_3", (1, 0, 9, 0), (3, 1, 15, 1))),
        "merged_test.log": _span("window_3", (1, 1, 8, 0), (2, 2, 14, 2))}})
    fig = viz._plot_local_vs_merged("p")
    try:
        (ax,) = _panels(fig, "f1")
        loc, mer = _line(ax, "f1", "local"), _line(ax, "f1", "merged")
        assert _finite(loc.get_xdata()) == [10, 20, 30, 40]
        assert _finite(mer.get_xdata()) == [30, 40]
        assert _finite(loc.get_ydata()) == approx(
            [V._f1(2, 0, 0), V._f1(5, 1, 1), V._f1(1, 0, 0), V._f1(3, 1, 1)])
        assert _finite(mer.get_ydata()) == approx([V._f1(1, 1, 0), V._f1(2, 2, 2)])
        # the line breaks between versions (no ramp from w2's end into w3)
        assert any(math.isnan(x) for x in loc.get_xdata())
        # accuracy sits next to MCC (added, not replaced)
        assert _panels(fig, "accuracy") and _panels(fig, "mcc")
    finally:
        plt.close(fig)


def test_headerless_local_rows_are_recovered_from_the_other_stream(tmp_path):
    """Real layout (byz-30m): the local stream writes a version's rows
    without its header - leading rows before the first header (slips-2/3)
    or rows glued onto the previous span after the flows counter restarted
    (slips-1). Each such segment takes the one version the merged stream
    has there; overall_score's reading of the same logs is unchanged."""
    local = (_row(1, 0, 3, 0) + "\n" + _row(2, 0, 6, 0) + "\n"        # w2, headerless
             + _span("window_3", (0, 0, 5, 0), (0, 1, 9, 0))
             + _row(1, 1, 1, 1) + "\n" + _row(3, 1, 3, 1) + "\n"      # w4, counter reset
             + _span("window_5", (4, 0, 4, 0)))
    merged = (_span("window_2", (2, 1, 5, 0)) + _span("window_4", (2, 2, 2, 2))
              + _span("window_5", (3, 1, 3, 1)))
    viz = _viz(tmp_path, {"p": {"local_test.log": local, "merged_test.log": merged}})
    streams = viz._version_streams(viz.parsers["p"])
    assert sorted(streams["local"]) == [2, 3, 4, 5]
    assert streams["local"][2][-1]["tp"] == 2 and streams["local"][2][-1]["flows"] == 8
    assert streams["local"][3][-1]["fp"] == 1 and len(streams["local"][3]) == 2
    assert streams["local"][4][-1]["flows"] == 8 and streams["local"][4][-1]["tp"] == 3
    fig = viz._plot_local_vs_merged_windows("p")
    try:
        (ax,) = _panels(fig, "f1")
        assert _points(ax, "local") == approx(
            {2: V._f1(2, 0, 0), 3: V._f1(0, 1, 0), 4: V._f1(3, 1, 1), 5: V._f1(4, 0, 0)})
    finally:
        plt.close(fig)
    # overall_score keeps its own (header-only) reading: w2 rows dropped,
    # w4 rows glued onto w3 -> only w5 pairs
    assert [w["window"] for w in viz.overall_score()["peers"][0]["windows"]] == ["window_5"]


def test_ambiguous_headerless_rows_are_left_out(tmp_path):
    """Two merged versions fit the gap: the segment is not guessed."""
    local = _row(1, 0, 1, 0) + "\n" + _span("window_4", (1, 0, 1, 0))
    merged = _span("window_2", (1, 0, 1, 0)) + _span("window_3", (1, 0, 1, 0))
    viz = _viz(tmp_path, {"p": {"local_test.log": local, "merged_test.log": merged}})
    assert sorted(viz._version_streams(viz.parsers["p"])["local"]) == [4]


RENDER_CASES = {
    "local-only": {"local_test.log": _span("window_2", (3, 1, 5, 1))},
    "merged-only": {"merged_test.log": _span("window_2", (3, 1, 5, 1))},
    "single-all-zero-span": {"local_test.log": _span("window_2", (0, 0, 0, 0)),
                             "merged_test.log": _span("window_2", (0, 0, 0, 0))},
    "disjoint-windows": {"local_test.log": _span("window_2", (3, 1, 5, 1)),
                         "merged_test.log": _span("window_3", (4, 0, 6, 0))},
    "headers-only": {"local_test.log": _span("window_2"),
                     "merged_test.log": _span("window_2")},
}


@pytest.mark.parametrize("case", sorted(RENDER_CASES))
def test_local_vs_merged_charts_render_on_unpairable_streams(tmp_path, case):
    viz = _viz(tmp_path, {"slips-1": RENDER_CASES[case]})
    for name in ("local_vs_merged", "local_vs_merged_windows",
                 "fleet_local_vs_merged"):
        png = viz.chart(name, peer="slips-1")
        assert png[:8] == PNG, (case, name)
    # none of these layouts yields a scored local-vs-merged pair
    assert viz.overall_score()["peers"][0]["spans"] == 0


def test_chart_cache_hit_until_a_log_grows(tmp_path):
    viz = _viz(tmp_path, {"slips-1": {
        "local_test.log": _span("window_2", (3, 1, 5, 1)),
        "merged_test.log": _span("window_2", (4, 0, 6, 0))}})
    first = viz.chart("local_vs_merged", peer="slips-1")
    assert viz.chart("local_vs_merged", peer="slips-1") is first
    fd = tmp_path / "edge" / "slips-1" / "slips_output" / "federated_network_module"
    for name, conf in (("local_test.log", (1, 5, 3, 1)),
                       ("merged_test.log", (2, 0, 8, 0))):
        with open(fd / name, "a") as fh:
            fh.write(_span("window_3", conf))
    fresh = viz.chart("local_vs_merged", peer="slips-1")
    assert fresh[:8] == PNG and fresh != first


def test_fleet_chart_compares_local_and_merged_of_the_same_window(tmp_path):
    """Real layout (e.g. bal1 runs): window_2 is trained before any peer model
    arrived, so it exists in the local stream only; the merged stream starts
    at window_3. Wherever both fleet curves have a value, the two values must
    belong to the same window (as overall_score and the per-peer charts do)."""
    loc = {"window_2": (10, 10, 70, 10), "window_3": (40, 5, 50, 5),
           "window_4": (20, 20, 40, 20)}
    mer = {"window_3": (45, 2, 53, 0), "window_4": (30, 6, 54, 10)}
    viz = _viz(tmp_path, {"slips-1": {"local_test.log": _stream(loc),
                                      "merged_test.log": _stream(mer)}})
    fig = viz._plot_fleet_local_vs_merged()
    try:
        (ax,) = _panels(fig, "f1")
        ly = _line(ax, "fleet", "local").get_ydata()
        my = _line(ax, "fleet", "merged").get_ydata()
        both = [(lv, mv) for lv, mv in zip(ly, my)
                if not (math.isnan(lv) or math.isnan(mv))]
        assert len(both) == 2
        for (lv, mv), w in zip(both, ("window_3", "window_4")):
            assert (lv, mv) == approx((_f1(loc[w]), _f1(mer[w]))), w
    finally:
        plt.close(fig)


def test_peers_are_ordered_naturally(tmp_path):
    viz = V.Visualizer("edge", ["slips-2", "slips-10", "slips-1"], str(tmp_path))
    assert viz.peers == ["slips-1", "slips-2", "slips-10"]
