"""Unit checks for visualizer parsers + rates math + chart smoke rendering.

Runnable both ways:
  python tests/test_visualizer.py          (plain assert script, no deps)
  pytest tests/test_visualizer.py -q       (pytest harness)
"""
import os
import sys
import tempfile

import numpy as np

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import visualizer as V  # noqa: E402


def _mkparser(dirpath, files):
    """Build a FederatedMetricsParser with the given `{name: content}` siblings
    under a temporary federated_network_module/ dir."""
    fed = os.path.join(dirpath, "federated_network_module")
    os.makedirs(fed)
    for name, content in files.items():
        path = os.path.join(fed, name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        if isinstance(content, bytes):
            with open(path, "wb") as fh:
                fh.write(content)
        else:
            with open(path, "w") as fh:
                fh.write(content)
    return V.FederatedMetricsParser(dirpath)


def test_rates_math():
    r = V.rates(tp=50, fp=10, tn=39, fn=1)
    assert abs(r["tpr"] - 50 / 51) < 1e-9
    assert abs(r["recall"] - 50 / 51) < 1e-9
    assert abs(r["tnr"] - 39 / 49) < 1e-9
    assert abs(r["fpr"] - 10 / 49) < 1e-9
    assert abs(r["fnr"] - 1 / 51) < 1e-9
    assert abs(r["precision"] - 50 / 60) < 1e-9
    assert r["f1"] is not None and 0 < r["f1"] < 1
    z = V.rates(tp=0, fp=0, tn=100, fn=0)  # benign-only
    # zero_division=0 convention: denominators of 0 -> 0.0, never gaps
    assert z["tpr"] == 0.0 and z["tnr"] == 1.0 and z["fpr"] == 0.0
    assert z["f1"] == 0.0 and z["fnr"] == 0.0 and z["recall"] == 0.0


def test_parse_comp_windowed_headered():
    with tempfile.TemporaryDirectory() as d:
        p = _mkparser(d, {"comp_test_gt.log":
            "--- window_2 | 0 alerts. 0 mal connected, 37 benign, 37 total ---\n"
            "  pred vs GT: 37 samples | Mal/Ben: 0/37 vs 0/37 | TP/FP/TN/FN: 0/0/37/0 | Acc: 1.0000\n"
            "--- window_3 | 129 alerts. 388 mal, 738 benign, 1126 total ---\n"
            "  pred vs GT: 1126 samples | Mal/Ben: 48/1078 vs 0/1126 | TP/FP/TN/FN: 0/48/1078/0 | Acc: 0.9578\n"})
        e = p.parse_comp_windowed("comp_test_gt.log", "using GT")
        assert len(e) == 2, f"expected 2 entries, got {len(e)}"
        assert e[0]["window_num"] == 2 and e[1]["window_num"] == 3
        w2, w3 = e
        assert (w2["tp"], w2["fp"], w2["tn"], w2["fn"]) == (0, 0, 37, 0)
        assert w2["tnr"] == 1.0 and w2["fpr"] == 0.0
        assert (w3["tp"], w3["fp"], w3["tn"], w3["fn"]) == (0, 48, 1078, 0)
        assert abs(w3["fpr"] - 48 / 1126) < 1e-9
        assert abs(w3["acc"] - 0.9578) < 1e-9
        assert w3["f1"] == 0.0            # tp=0 with 48 fp -> zero by convention
        assert w3["fnr"] == 0.0           # TP+FN=0 -> zero_division=0 convention


def test_parse_comp_windowed_bare_rows():
    with tempfile.TemporaryDirectory() as d:
        p = _mkparser(d, {"comp_merged_test_gt.log":
            "  pred vs GT: 1137 samples | Mal/Ben: 48/1089 vs 0/1137 | TP/FP/TN/FN: 0/48/1089/0 | Acc: 0.9578\n"
            "  pred vs GT: 1140 samples | Mal/Ben: 0/1140 vs 0/1140 | TP/FP/TN/FN: 0/0/1140/0 | Acc: 1.0000\n"})
        e = p.parse_comp_windowed("comp_merged_test_gt.log", "merged — using GT")
        assert len(e) == 2
        assert e[0]["window_num"] == 1 and e[1]["window_num"] == 2
        assert e[0]["fp"] == 48 and e[0]["acc"] == 0.9578


def test_parse_merging_data():
    with tempfile.TemporaryDirectory() as d:
        p = _mkparser(d, {"merging_data.log":
            "--- merge_1 | 2 peers ---\n"
            "  peer=slips-2 | L2_dist=11.421645 | L2_norm=0.178463 | n_params=4096\n"
            "  peer=slips-3 | L2_dist=5.742918 | L2_norm=0.089733 | n_params=4096\n"
            "  merged_vs_own | L2_dist=3.397659 | L2_norm=0.053088 | differs=True\n"})
        m = p.parse_merging_data()
        assert len(m) == 1
        e = m[0]
        assert e["merge_num"] == 1 and len(e["peers"]) == 2
        assert e["peers"][0]["peer"] == "slips-2"
        assert abs(e["peers"][0]["l2_dist"] - 11.421645) < 1e-6
        assert abs(e["peers"][0]["l2_norm"] - 0.178463) < 1e-6
        assert e["peers"][0]["n_params"] == 4096
        assert e["merged_vs_own"]["l2_dist"] == 3.397659
        assert abs(e["merged_vs_own"]["l2_norm"] - 0.053088) < 1e-6
        assert e["merged_vs_own"]["differs"] is True


def test_parse_merging_data_finetune_line():
    """The FL module's per-merge fine-tune line (d700943c7+); undone can be
    negative or nan, older logs have none."""
    line = ("  finetune | gap_before={} | gap_after={} | undone={} | local_moved=0.5"
            " | merged_moved=0.7 | fc_trained={} | n_params=4146\n")
    with tempfile.TemporaryDirectory() as d:
        p = _mkparser(d, {"merging_data.log":
            "--- merge_1 | 1 peers ---\n"
            "  merged_vs_own | L2_dist=2.0 | L2_norm=0.03 | differs=True\n"
            + line.format("2.000000", "0.500000", "0.7500", "True")
            + "--- merge_2 | 1 peers ---\n"
            + line.format("2.000000", "2.400000", "-0.2000", "False")
            + "--- merge_3 | 1 peers ---\n"
            + line.format("0.000000", "0.000000", "nan", "True")
            + "--- merge_4 | 1 peers ---\n"
            "  merged_vs_own | L2_dist=2.0 | L2_norm=0.03 | differs=True\n"})
        m = p.parse_merging_data()
        assert [e["merge_num"] for e in m] == [1, 2, 3, 4]
        ft = m[0]["finetune"]
        assert ft["gap_before"] == 2.0 and ft["gap_after"] == 0.5
        assert ft["undone"] == 0.75 and ft["fc_trained"] is True
        assert ft["local_moved"] == 0.5 and ft["merged_moved"] == 0.7
        assert m[0]["merged_vs_own"]["l2_dist"] == 2.0
        assert m[1]["finetune"]["undone"] == -0.2
        assert m[1]["finetune"]["fc_trained"] is False
        assert np.isnan(m[2]["finetune"]["undone"])
        assert m[3]["finetune"] is None


def test_finetune_undo_plots_the_share_per_model_version():
    import matplotlib.pyplot as plt
    with tempfile.TemporaryDirectory() as root:
        mdata = ("--- merge_1 | 1 peers ---\n"
                 "  finetune | gap_before=2.0 | gap_after=1.0 | undone=0.5000 | local_moved=0.1"
                 " | merged_moved=0.2 | fc_trained=True | n_params=4146\n"
                 "--- merge_2 | 1 peers ---\n"
                 "  finetune | gap_before=2.0 | gap_after=0.4 | undone=0.8000 | local_moved=0.1"
                 " | merged_moved=0.2 | fc_trained=True | n_params=4146\n"
                 "--- merge_3 | 1 peers ---\n"
                 "  finetune | gap_before=0.0 | gap_after=0.0 | undone=nan | local_moved=0.0"
                 " | merged_moved=0.0 | fc_trained=True | n_params=4146\n")
        timeline = ("2026-09-08 12:00:00.000 | TRAIN_START | window_4 buffer=40 mal=5 ben=35 epochs=2\n"
                    "2026-09-08 12:00:02.000 | MERGE_START | merge_1 peers=1 (slips-2)\n"
                    "2026-09-08 12:05:00.000 | TRAIN_START | window_5 buffer=40 mal=5 ben=35 epochs=2\n"
                    "2026-09-08 12:05:02.000 | MERGE_START | merge_2 peers=1 (slips-2)\n")
        for peer in ("slips-1", "slips-2"):
            _mkparser(os.path.join(root, "ft", peer, "slips_output"),
                      {"merging_data.log": mdata, "training_network.log": timeline})
        viz = V.Visualizer("ft", ["slips-1", "slips-2"], root)
        fig = viz._plot_finetune_undo()
        try:
            ax = fig.axes[0]
            data = [ln for ln in ax.get_lines() if ln.get_marker() == "o"]
            assert len(data) == 1
            assert list(data[0].get_ydata()) == [0.5, 0.8]   # nan merge dropped
            assert "fc1 + head" in ax.get_title(loc="left")
        finally:
            plt.close(fig)
        assert "finetune_undo" in V.JOINT_CHARTS
        png = viz.chart("finetune_undo")
        assert png and png[:4] == b"\x89PNG"


def test_parse_merged_train_batches():
    """Regression: merged batch regex must capture all four confusion counts."""
    with tempfile.TemporaryDirectory() as d:
        p = _mkparser(d, {"merged_train.log":
            "--- merge_1 | 2 peers: slips-3,slips-2 + own ---\n"
            "  epoch 1/5 | loss=0.0478 | acc=1.0000\n"
            "  epoch 5/5 | loss=0.0334 | acc=1.0000\n"
            "  batch 911 (Mal:110 Ben:801) | loss=2.1329 | acc=0.8793 | TP/FP/TN/FN: 0/0/801/110\n"})
        e = p.parse_merged_train()
        assert len(e) == 1
        ev = e[0]
        assert ev["window_type"] == "merge" and ev["window_num"] == 1
        assert ev["num_peers"] == 2 and len(ev["epochs"]) == 2
        assert (ev["tp"], ev["fp"], ev["tn"], ev["fn"]) == (0, 0, 801, 110)
        assert abs(ev["final_loss"] - 2.1329) < 1e-6


def test_parse_merged_test_same_format_as_local():
    with tempfile.TemporaryDirectory() as d:
        content = (
            "--- New local model (window_4) ---\n"
            "  flows=1 | GT(Mal/Ben): 0/1 | Pred(Mal/Ben): 0/1 | TP/FP/TN/FN: 0/0/1/0 | Acc=1.0000\n"
            "  flows=2 | GT(Mal/Ben): 1/1 | Pred(Mal/Ben): 0/2 | TP/FP/TN/FN: 0/0/2/0 | Acc=1.0000\n")
        p = _mkparser(d, {"merged_test.log": content})
        models = p.parse_merged_test()
        assert len(models) == 1
        m = models[0]
        assert m["window_type"] == "window" and m["window_num"] == 4
        assert len(m["flows"]) == 2 and m["flows"][1]["gt_mal"] == 1


def test_parse_label_summary():
    with tempfile.TemporaryDirectory() as d:
        p = _mkparser(d, {"local_train.log":
            "--- window_2 | 0 mal, 37 ben ---\n"
            "  epoch 1/15 | loss=0.1 | acc=1.0\n"
            "  batch 37 (Mal:0 Ben:37) | loss=0.05 | acc=1.0 | TP/FP/TN/FN: 0/0/37/0\n"
            "--- window_3 | 388 mal, 738 ben ---\n"
            "  batch 1126 (Mal:388 Ben:738) | loss=0.7 | acc=0.66 | TP/FP/TN/FN: 25/15/723/363\n"})
        e = p.parse_label_summary()
        assert len(e) == 2
        assert e[0]["batch_mal"] == 0 and e[0]["batch_ben"] == 37
        assert e[1]["batch_mal"] == 388 and e[1]["batch_ben"] == 738


def test_weight_snapshots_and_vectors():
    with tempfile.TemporaryDirectory() as d:
        import io
        def npz_bytes(**vecs):
            buf = io.BytesIO()
            np.savez(buf, **vecs)
            return buf.getvalue()
        own = np.arange(16, dtype=np.float32)
        p = _mkparser(d, {
            "weights/merge_0002.npz": npz_bytes(own=own + 1, merged=own + 2,
                                               peer_slips_2=own + 3,
                                               own_bias=np.zeros(4, dtype=np.float32)),
            "weights/merge_0010.npz": npz_bytes(own=own + 10, merged=own + 20),
        })
        snaps = p.weight_snapshots()
        assert [n for n, _ in snaps] == [2, 10]
        v = p.load_vectors(snaps[0][1])
        assert set(v) == {"own", "merged", "peer_slips_2"}  # biases filtered out
        assert float(np.linalg.norm(v["peer_slips_2"] - v["own"])) > 0
        # magnitude/cosine derivable downstream (per user: no norms printed)
        na = np.linalg.norm(v["own"]); nb = np.linalg.norm(v["peer_slips_2"])
        cos = float(np.dot(v["own"], v["peer_slips_2"]) / (na * nb))
        assert 0 < cos <= 1.0


def test_chart_smoke_on_synthetic_logs():
    """Every chart type renders a real PNG (or a gated explanation PNG) from a
    minimal-but-complete synthetic dataset."""
    with tempfile.TemporaryDirectory() as root:
        exp = os.path.join(root, "syn")
        train = (
            "--- window_2 | 5 mal, 35 ben ---\n"
            "  epoch 1/2 | loss=0.5 | acc=0.8\n"
            "  epoch 2/2 | loss=0.3 | acc=1.0\n"
            "  batch 40 (Mal:5 Ben:35) | loss=0.3 | acc=1.0 | TP/FP/TN/FN: 5/1/34/0\n"
            "--- window_3 | 8 mal, 30 ben ---\n"
            "  epoch 1/2 | loss=0.4 | acc=0.9\n"
            "  epoch 2/2 | loss=0.2 | acc=1.0\n"
            "  batch 38 (Mal:8 Ben:30) | loss=0.2 | acc=1.0 | TP/FP/TN/FN: 8/0/30/0\n")
        merged = (
            "--- merge_1 | 1 peers: slips-2 + own ---\n"
            "  epoch 1/2 | loss=0.2 | acc=1.0\n"
            "  batch 40 (Mal:5 Ben:35) | loss=0.2 | acc=1.0 | TP/FP/TN/FN: 5/0/35/0\n"
            "--- merge_2 | 1 peers: slips-2 + own ---\n"
            "  epoch 1/2 | loss=0.15 | acc=1.0\n"
            "  batch 38 (Mal:8 Ben:30) | loss=0.15 | acc=1.0 | TP/FP/TN/FN: 8/0/30/0\n")
        comp = ("  pred vs GT: 40 samples | Mal/Ben: 6/34 vs 5/35 | TP/FP/TN/FN: 5/1/34/0 | Acc: 0.9750\n"
                "  pred vs GT: 38 samples | Mal/Ben: 8/30 vs 8/30 | TP/FP/TN/FN: 8/0/30/0 | Acc: 1.0000\n")
        test = ("--- New local model (window_2) ---\n"
                "  flows=1 | GT(Mal/Ben): 1/0 | Pred(Mal/Ben): 1/0 | TP/FP/TN/FN: 1/0/0/0 | Acc=1.0000\n"
                "  flows=2 | GT(Mal/Ben): 1/1 | Pred(Mal/Ben): 1/1 | TP/FP/TN/FN: 1/0/1/0 | Acc=1.0000\n")
        mdata = ("--- merge_1 | 1 peers ---\n"
                 "  peer=slips-2 | L2_dist=5.1 | L2_norm=0.08 | n_params=4096\n"
                 "  merged_vs_own | L2_dist=2.5 | L2_norm=0.04 | differs=True\n"
                 "--- merge_2 | 1 peers ---\n"
                 "  peer=slips-2 | L2_dist=3.9 | L2_norm=0.06 | n_params=4096\n"
                 "  merged_vs_own | L2_dist=1.9 | L2_norm=0.03 | differs=True\n")
        timeline = ("2026-09-08 12:00:00.000 | TRAIN_START | window_2 buffer=40 mal=5 ben=35 epochs=2\n"
                    "2026-09-08 12:00:01.000 | TRAIN_DONE | window_2 samples=40\n"
                    "2026-09-08 12:00:02.000 | MERGE_START | merge_1 peers=1 (slips-2)\n"
                    "2026-09-08 12:05:00.000 | ALERT | alert_1\n")
        files = {
            "local_train.log": train, "local_head_train.log": train,
            "merged_train.log": merged,
            "comp_test_gt.log": comp, "comp_test_inferred.log": comp,
            "comp_merged_test_gt.log": comp, "comp_merged_inferred_gt.log": comp,
            "comp_inferred_gt.log": comp.replace("pred vs GT", "inferred vs GT"),
            "local_test.log": test, "merged_test.log": test,
            "merging_data.log": mdata, "training_network.log": timeline,
            "alert_uids.jsonl": ('{"window": 1, "alert_count": 0, "evidence_count": 0, "uids": []}\n'
                                 '{"window": 2, "alert_count": 3, "evidence_count": 9, "uids": ["a"]}\n'),
        }
        for peer in ("slips-1", "slips-2"):
            base = os.path.join(exp, peer, "slips_output")
            _mkparser(base, files)
        viz = V.Visualizer("syn", ["slips-1", "slips-2"], root)
        assert viz.exists()
        for name in V.JOINT_CHARTS:
            png = viz.chart(name)
            assert png and png[:4] == b"\x89PNG" and len(png) > 4000, name
        for name in V.PEER_CHARTS:
            for peer in ("slips-1", "slips-2"):
                png = viz.chart(name, peer)
                assert png and png[:4] == b"\x89PNG" and len(png) > 4000, (name, peer)
        s = viz.summary()
        assert set(s["peers"]) == {"slips-1", "slips-2"}
        for peer in s["peers"].values():
            assert peer["trains"] == 2 and peer["merges"] == 2
            assert peer["metrics"]["local_gt"]["f1"] == 1.0
        # title convention on a representative chart
        fig = viz._plot_joint_metrics()
        title = getattr(fig, "_suptitle", None) or fig.axes[0].title
        txt = title.get_text()
        import matplotlib.pyplot as plt
        plt.close(fig)
        assert txt.startswith("syn · "), txt
        assert "using GT" not in txt, txt


def _stream_marked(marker_w, rows):
    """Span text block: a marker line + cumulative flow rows."""
    def rowline(tp, fp, tn, fn, gt_m, gt_b, pr_m, pr_b):
        total = tp + fp + tn + fn
        acc = (tp + tn) / total if total else 0.0
        return (f"  flows={total} | GT(Mal/Ben): {gt_m}/{gt_b} | "
                f"Pred(Mal/Ben): {pr_m}/{pr_b} | TP/FP/TN/FN: {tp}/{fp}/{tn}/{fn} | "
                f"Acc={acc:.4f}")
    out = [f"--- New local model (window_{marker_w}) ---"]
    out += [rowline(*r) for r in rows]
    return "\n".join(out)


def _score_fixture(dirpath, peer_streams):
    """experiments-root layout: <dir>/<exp>/<peer>/slips_output/federated.../
    local_test.log + merged_test.log"""
    base = os.path.join(dirpath, "ovr")
    for peer, (local_rows, merged_rows) in peer_streams.items():
        fd = os.path.join(base, peer, "slips_output", "federated_network_module")
        os.makedirs(fd)
        with open(os.path.join(fd, "local_test.log"), "w") as fh:
            fh.write(local_rows)
        with open(os.path.join(fd, "merged_test.log"), "w") as fh:
            fh.write(merged_rows)
    return base


def test_overall_score_pairs_spans_and_counts_f1():
    with tempfile.TemporaryDirectory() as d:
        base = _score_fixture(d, {
            "weak-1": (
                # local spans: s0 decent, s1 perfect-benign, s2 weak
                _stream_marked(2, [(40, 5, 50, 5, 45, 50, 45, 50)]) + "\n" +
                _stream_marked(3, [(0, 0, 50, 0, 0, 50, 0, 50)]) + "\n" +
                _stream_marked(4, [(10, 20, 30, 40, 50, 50, 30, 70)]),
                # merged mirrors: better on both included spans
                _stream_marked(2, [(42, 5, 50, 3, 45, 50, 47, 48)]) + "\n" +
                _stream_marked(3, [(0, 0, 50, 0, 0, 50, 0, 50)]) + "\n" +
                _stream_marked(4, [(20, 8, 42, 30, 50, 50, 28, 72)]),
            ),
            "strong-1": (
                _stream_marked(2, [(30, 5, 60, 5, 35, 60, 35, 60)]),
                _stream_marked(2, [(25, 8, 62, 10, 35, 60, 30, 65)]),
            ),
        })
        viz = V.Visualizer("ovr", ["strong-1", "weak-1"], os.path.dirname(base))
        o = viz.overall_score({"weak-1": "weak", "strong-1": "strong"})
    assert o["peers_total"] == 2
    by = {p["peer"]: p for p in o["peers"]}
    w = by["weak-1"]
    assert w["variant"] == "weak"
    assert o["weak_peers"] == ["weak-1"]
    # perfect-benign paired span excluded, the other two included
    assert w["spans"] == 2 and w["spans_excluded_benign"] == 1
    f1 = V._f1
    # last pair delta = F1(20,8,30) - F1(10,20,40)
    exp_last = f1(20, 8, 30) - f1(10, 20, 40)
    assert abs(w["f1_local_last"] - f1(10, 20, 40)) < 1e-9
    assert abs(w["f1_merged_last"] - f1(20, 8, 30)) < 1e-9
    assert abs(w["delta_last"] - exp_last) < 1e-9
    # mean of the two included pairs
    exp_mean = ((f1(42, 5, 3) + f1(20, 8, 30)) / 2) - ((f1(40, 5, 5) + f1(10, 20, 40)) / 2)
    assert abs(w["delta_mean"] - exp_mean) < 1e-9
    # micro-all: all included confusions pooled per side
    assert abs(w["f1_local_micro_all"] - f1(40 + 10, 5 + 20, 5 + 40)) < 1e-9
    assert abs(w["f1_merged_micro_all"] - f1(42 + 20, 5 + 8, 3 + 30)) < 1e-9
    assert w["fp_local"] == 5 + 20 and w["fp_merged"] == 5 + 8
    s = by["strong-1"]
    assert s["spans"] == 1 and s["delta_last"] == f1(25, 8, 10) - f1(30, 5, 5)
    # mixed verdicts: only final deltas count for better/worse/even
    assert o["peers_better"] == 1 and o["peers_worse"] == 1 and o["peers_even"] == 0
    assert o["avg_delta_last"] is not None


def test_overall_score_benign_rules():
    with tempfile.TemporaryDirectory() as d:
        base = _score_fixture(d, {
            "p1": (
                # s0: both perfect benign -> excluded; s1: benign with FPs on both -> kept at F1=0
                _stream_marked(2, [(0, 0, 40, 0, 0, 40, 0, 40)]) + "\n" +
                _stream_marked(3, [(0, 3, 37, 0, 0, 40, 3, 37)]) + "\n" +
                _stream_marked(4, [(5, 1, 40, 5, 10, 40, 6, 44)]),
                _stream_marked(2, [(0, 0, 40, 0, 0, 40, 0, 40)]) + "\n" +
                _stream_marked(3, [(0, 4, 36, 0, 0, 40, 4, 36)]) + "\n" +
                _stream_marked(4, [(7, 2, 41, 3, 10, 40, 9, 41)]),
            ),
        })
        viz = V.Visualizer("ovr", ["p1"], os.path.dirname(base))
        o = viz.overall_score({})
    p = o["peers"][0]
    assert p["spans"] == 2 and p["spans_excluded_benign"] == 1
    # the FP-benign span stays in the mean as F1=0.0 (never hidden)
    assert p["f1_local_mean"] == (0.0 + V._f1(5, 1, 5)) / 2
    # FPs of ALL included spans are summed (FP-benign span FPs stay visible)
    assert p["fp_local"] == 3 + 1 and p["fp_merged"] == 4 + 2
    # final headline is the last INCLUDED pair (window_4), not the FP span
    assert abs((p["f1_merged_last"] - V._f1(7, 2, 3))) < 1e-9
    assert p["last_window"] == "window_4"


def test_overall_score_windows_accum_and_fleet():
    """New keys: per-TW honest series, accumulated full-rate micro, and the
    cross-peer fleet-micro + mean-of-absolute-F1 aggregates."""
    with tempfile.TemporaryDirectory() as d:
        base = _score_fixture(d, {
            "weak-1": (
                _stream_marked(2, [(40, 5, 50, 5, 45, 50, 45, 50)]) + "\n" +
                _stream_marked(3, [(0, 0, 50, 0, 0, 50, 0, 50)]) + "\n" +
                _stream_marked(4, [(10, 20, 30, 40, 50, 50, 30, 70)]),
                _stream_marked(2, [(42, 5, 50, 3, 45, 50, 47, 48)]) + "\n" +
                _stream_marked(3, [(0, 0, 50, 0, 0, 50, 0, 50)]) + "\n" +
                _stream_marked(4, [(20, 8, 42, 30, 50, 50, 28, 72)]),
            ),
            "strong-1": (
                _stream_marked(2, [(30, 5, 60, 5, 35, 60, 35, 60)]),
                _stream_marked(2, [(25, 8, 62, 10, 35, 60, 30, 65)]),
            ),
        })
        viz = V.Visualizer("ovr", ["strong-1", "weak-1"], os.path.dirname(base))
        o = viz.overall_score({"weak-1": "weak", "strong-1": "strong"})
    f1 = V._f1
    by = {p["peer"]: p for p in o["peers"]}
    w = by["weak-1"]
    # per-TW honest series: the 2 included windows, per-side F1 + full metrics
    assert [x["window"] for x in w["windows"]] == ["window_2", "window_4"]
    assert abs(w["windows"][0]["local"]["f1"] - f1(40, 5, 5)) < 1e-9
    assert abs(w["windows"][0]["merged"]["f1"] - f1(42, 5, 3)) < 1e-9
    for side in ("local", "merged"):
        assert {"acc", "f1", "precision", "recall", "fpr", "fnr"} <= set(w["windows"][0][side])
    # accumulated (micro over all included spans), full rates
    assert (w["accum_local"]["tp"], w["accum_local"]["fp"], w["accum_local"]["fn"]) == (50, 25, 45)
    assert abs(w["accum_local"]["f1"] - f1(50, 25, 45)) < 1e-9
    assert abs(w["accum_merged"]["f1"] - f1(62, 13, 33)) < 1e-9
    assert abs(w["accum_delta_f1"] - (f1(62, 13, 33) - f1(50, 25, 45))) < 1e-9
    # consistency with the pre-existing micro-all F1
    assert abs(w["accum_local"]["f1"] - w["f1_local_micro_all"]) < 1e-12
    # cross-peer fleet MICRO: pool ALL peers' included spans
    assert (o["fleet_micro_local"]["tp"], o["fleet_micro_local"]["fp"],
            o["fleet_micro_local"]["fn"]) == (80, 30, 50)
    assert abs(o["fleet_micro_local"]["f1"] - f1(80, 30, 50)) < 1e-9
    assert abs(o["fleet_micro_merged"]["f1"] - f1(87, 21, 43)) < 1e-9
    assert abs(o["fleet_micro_delta_f1"] - (f1(87, 21, 43) - f1(80, 30, 50))) < 1e-9
    # cross-peer MACRO of ABSOLUTE per-peer F1 (mean of accum F1, not deltas)
    exp_abs_l = (f1(50, 25, 45) + f1(30, 5, 5)) / 2
    exp_abs_m = (f1(62, 13, 33) + f1(25, 8, 10)) / 2
    assert abs(o["avg_abs_f1_local"] - exp_abs_l) < 1e-9
    assert abs(o["avg_abs_f1_merged"] - exp_abs_m) < 1e-9
    assert abs(o["avg_abs_delta_f1"] - (exp_abs_m - exp_abs_l)) < 1e-9


def test_new_local_vs_merged_charts_render():
    import matplotlib.pyplot as plt
    with tempfile.TemporaryDirectory() as d:
        base = _score_fixture(d, {
            "slips-3": (
                _stream_marked(2, [(40, 5, 50, 5, 45, 50, 45, 50)]) + "\n" +
                _stream_marked(3, [(10, 20, 30, 40, 50, 50, 30, 70)]),
                _stream_marked(2, [(42, 5, 50, 3, 45, 50, 47, 48)]) + "\n" +
                _stream_marked(3, [(20, 8, 42, 30, 50, 50, 28, 72)]),
            ),
            "slips-1": (
                _stream_marked(2, [(30, 5, 60, 5, 35, 60, 35, 60)]),
                _stream_marked(2, [(25, 8, 62, 10, 35, 60, 30, 65)]),
            ),
        })
        viz = V.Visualizer("ovr", ["slips-1", "slips-3"], os.path.dirname(base))
        fig = viz._plot_local_vs_merged_windows("slips-3")
        assert fig is not None and len(fig.axes) >= 6
        txt = (getattr(fig, "_suptitle", None) or fig.axes[0].title).get_text()
        assert txt.startswith("ovr · "), txt
        plt.close(fig)
        fj = viz._plot_fleet_local_vs_merged()
        assert fj is not None and fj.axes
        plt.close(fj)
        # both render to PNG bytes through the public chart() entrypoint
        png = viz.chart("local_vs_merged_windows", peer="slips-3")
        assert png and png[:8] == b"\x89PNG\r\n\x1a\n"
        pj = viz.chart("fleet_local_vs_merged")
        assert pj and pj[:8] == b"\x89PNG\r\n\x1a\n"



def test_removed_duplicate_charts_are_gone_from_the_registry():
    """testing_evolution / merged_testing_evolution live on in
    local_vs_merged, cumulative_gt_labels in cumulative_labels."""
    for gone in ("testing_evolution", "merged_testing_evolution",
                 "cumulative_gt_labels"):
        assert gone not in V.CHART_TYPES, gone
    assert "cumulative_labels" in V.JOINT_CHARTS
    assert "local_vs_merged" in V.PEER_CHARTS and "merged_training" in V.JOINT_CHARTS
    assert V.CHART_TYPES == V.JOINT_CHARTS + V.PEER_CHARTS
    assert len(set(V.CHART_TYPES)) == len(V.CHART_TYPES)
    # MCC is added next to accuracy, never instead of it
    assert {"acc", "mcc"} <= set(V.DETECTION_METRICS)


def _timeline_fixture(root, peers):
    """peers = {peer: (training_network.log, alert_uids.jsonl, slips.log)}"""
    for peer, (net, counts, slips) in peers.items():
        base = os.path.join(root, "tl", peer, "slips_output")
        _mkparser(base, {"training_network.log": net, "alert_uids.jsonl": counts})
        if slips is not None:
            with open(os.path.join(base, "slips.log"), "w") as fh:
                fh.write(slips)
    return V.Visualizer("tl", list(peers), root)


def _alert_texts(ax):
    return {t.get_gid(): (t.xy[0], t.get_text()) for t in ax.texts
            if (t.get_gid() or "").startswith("alerts-w")}


def test_timeline_alert_counts_sit_at_logged_close_times():
    """Alert counts go on the training lane at the close's LOGGED time:
    TRAIN_START of that window, else slips.log's close line - irregular
    gaps prove it is not a position index - on one origin for the joint
    and the per-peer timelines; a close without any timestamp is not
    drawn (footnote instead)."""
    import matplotlib.pyplot as plt

    def row(w, n):
        return f'{{"window": {w}, "alert_count": {n}, "evidence_count": 1, "uids": ["x"]}}\n'
    a_net = ("2026-09-08 12:05:00.000 | TRAIN_START | window_2 buffer=4 mal=1 ben=3 epochs=2\n"
             "2026-09-08 12:05:01.000 | TRAIN_DONE | window_2 samples=4\n"
             "2026-09-08 12:12:30.000 | TRAIN_START | window_3 buffer=4 mal=1 ben=3 epochs=2\n"
             "2026-09-08 12:12:30.500 | MERGE_START | merge_1 peers=1 (b)\n")
    a_slips = ("2026/09/08 12:00:00.000000 [federated_network_module] Training window 1 closed, preparing batch\n"
               "2026/09/08 12:04:59.900000 [federated_network_module] Training window 2 closed, preparing batch\n")
    b_net = "2026-09-08 12:07:00.000 | TRAIN_START | window_2 buffer=4 mal=1 ben=3 epochs=2\n"
    with tempfile.TemporaryDirectory() as root:
        viz = _timeline_fixture(root, {
            "a": (a_net, row(1, 0) + row(2, 4) + row(3, 7) + row(4, 2), a_slips),
            "b": (b_net, row(2, 5), None)})
        closes = viz._window_closes("a", viz.parsers["a"].parse_timeline())
        assert [(c["window_num"], c["trained"]) for c in closes] == \
            [(1, False), (2, True), (3, True), (4, False)]
        assert closes[3]["timestamp"] is None          # no log has close 4
        fig = viz._plot_timeline()
        try:
            ax_a, ax_b = [ax for ax in fig.axes if ax.get_title(loc="left") in ("a", "b")]
            # origin = first logged close (a's window 1 at 12:00:00)
            assert _alert_texts(ax_a) == {"alerts-w1": (0.0, "0"), "alerts-w2": (5.0, "4"),
                                          "alerts-w3": (12.5, "7")}
            assert _alert_texts(ax_b) == {"alerts-w2": (7.0, "5")}
            assert any("not shown" in t.get_text() for t in ax_a.texts)
            assert "first window close" in ax_b.get_xlabel()
            joint_xlim = ax_a.get_xlim()
        finally:
            plt.close(fig)
        for peer, ax_joint in (("a", ax_a), ("b", ax_b)):
            pf = viz._plot_peer_timeline(peer)
            try:
                assert _alert_texts(pf.axes[0]) == _alert_texts(ax_joint)
                assert pf.axes[0].get_xlim() == joint_xlim
            finally:
                plt.close(pf)
        png = viz.chart("timeline")
        assert png[:4] == b"\x89PNG"


def test_timeline_anchor_is_converted_to_the_utc_log_clock():
    """The experiment anchor may carry any UTC offset; the containers log
    in UTC, so 14:00+02:00 is 12:00 on the log clock."""
    from datetime import datetime, timedelta, timezone
    import matplotlib.pyplot as plt
    net = "2026-09-08 12:05:00.000 | TRAIN_START | window_2 buffer=4 mal=1 ben=3 epochs=2\n"
    with tempfile.TemporaryDirectory() as root:
        _timeline_fixture(root, {"a": (net, '{"window": 2, "alert_count": 1}\n', None)})
        anchor = datetime(2026, 9, 8, 14, 0, tzinfo=timezone(timedelta(hours=2)))
        viz = V.Visualizer("tl", ["a"], root, anchor=anchor)
        fig = viz._plot_timeline()
        try:
            ax = fig.axes[0]
            assert _alert_texts(ax) == {"alerts-w2": (5.0, "1")}
            assert "experiment start" in ax.get_xlabel()
        finally:
            plt.close(fig)


def test_cumulative_labels_merges_labeled_and_gt():
    """One chart: per peer solid = labeled, dotted = GT (same flows, from
    comp_inferred_gt), malicious and benign panels; the trained-after-
    undersampling line only where the batch is smaller than the labels."""
    import matplotlib.pyplot as plt
    comp = ("--- window_2 | 1 alerts ---\n"
            "  inferred vs GT: 10 samples | Mal/Ben: 3/7 vs 4/6 | TP/FP/TN/FN: 3/0/6/1 | Acc: 0.9000\n"
            "--- window_3 | 1 alerts ---\n"
            "  inferred vs GT: 10 samples | Mal/Ben: 5/5 vs 5/5 | TP/FP/TN/FN: 5/0/5/0 | Acc: 1.0000\n")
    train_same = ("--- window_2 | 3 mal, 7 ben ---\n"
                  "  batch 10 (Mal:3 Ben:7) | loss=0.3 | acc=0.9 | TP/FP/TN/FN: 3/0/7/0\n"
                  "--- window_3 | 5 mal, 5 ben ---\n"
                  "  batch 10 (Mal:5 Ben:5) | loss=0.3 | acc=0.9 | TP/FP/TN/FN: 5/0/5/0\n")
    train_under = train_same.replace("(Mal:3 Ben:7)", "(Mal:3 Ben:3)")
    with tempfile.TemporaryDirectory() as root:
        for peer, train in (("slips-1", train_same), ("slips-2", train_under)):
            _mkparser(os.path.join(root, "cl", peer, "slips_output"),
                      {"comp_inferred_gt.log": comp, "local_train.log": train})
        viz = V.Visualizer("cl", ["slips-1", "slips-2"], root)
        fig = viz._plot_cumulative_labels()
        try:
            mal, ben = [ax for ax in fig.axes if ax.get_title() in ("malicious", "benign")]
            lines = {ln.get_label(): ln for ln in mal.get_lines()}
            assert list(lines["slips-1 labeled"].get_ydata()) == [3, 8]
            assert list(lines["slips-1 GT"].get_ydata()) == [4, 9]
            assert lines["slips-1 labeled"].get_linestyle() == "-"
            assert lines["slips-1 GT"].get_linestyle() == ":"
            assert "slips-1 trained" not in lines and "slips-2 trained" in lines
            ben_lines = {ln.get_label(): ln for ln in ben.get_lines()}
            assert list(ben_lines["slips-2 trained"].get_ydata()) == [3, 8]
            assert list(ben_lines["slips-2 GT"].get_ydata()) == [6, 11]
            assert "labeled vs GT" in fig._suptitle.get_text()
        finally:
            plt.close(fig)


def test_local_training_is_per_window_end_values_one_line_per_peer():
    import matplotlib.pyplot as plt
    train = ("--- window_2 | 2 mal, 8 ben ---\n"
             "  epoch 1/2 | loss=0.5 | acc=0.8\n"
             "  batch 10 (Mal:2 Ben:8) | loss=0.40 | acc=0.9 | TP/FP/TN/FN: 1/0/8/1\n"
             "--- window_4 | 5 mal, 5 ben ---\n"
             "  batch 10 (Mal:5 Ben:5) | loss=0.20 | acc=1.0 | TP/FP/TN/FN: 5/0/5/0\n")
    with tempfile.TemporaryDirectory() as root:
        for peer in ("slips-1", "slips-2"):
            _mkparser(os.path.join(root, "lt", peer, "slips_output"),
                      {"local_train.log": train})
        viz = V.Visualizer("lt", ["slips-1", "slips-2"], root)
        fig = viz._plot_local_training()
        try:
            titles = {ax.get_title(): ax for ax in fig.axes if ax.get_title()}
            assert {"Accuracy", "F1", "MCC", "FPR", "FNR", "final loss"} <= set(titles)
            f1 = [ln for ln in titles["F1"].get_lines() if not ln.get_label().startswith("_")]
            assert sorted(ln.get_label() for ln in f1) == ["slips-1", "slips-2"]
            assert list(f1[0].get_xdata()) == [2, 4]
            assert list(f1[0].get_ydata()) == [V._f1(1, 0, 1), 1.0]
            loss = [ln for ln in titles["final loss"].get_lines()
                    if ln.get_label() == "slips-1"][0]
            assert list(loss.get_ydata()) == [0.40, 0.20]
        finally:
            plt.close(fig)

if __name__ == "__main__":
    fns = [f for f in globals() if f.startswith("test_")]
    ok = 0
    for name in fns:
        try:
            globals()[name]()
            print(f"PASS {name}")
            ok += 1
        except AssertionError as exc:
            print(f"FAIL {name}: {exc}")
            raise
    print(f"\n{ok}/{len(fns)} passed")


def test_mcc_math_and_constant_predictor():
    tp, fp, tn, fn = 50, 10, 39, 1
    exp = (tp * tn - fp * fn) / ((tp + fp) * (tp + fn) * (tn + fp) * (tn + fn)) ** 0.5
    assert abs(V.rates(tp, fp, tn, fn)["mcc"] - exp) < 1e-12
    # a model that predicts everything malicious on a malicious-majority
    # stream: high F1, MCC exactly 0 and flagged undefined (never a measurement)
    r, undef = V.rates_mark(tp=950, fp=50, tn=0, fn=0)
    assert r["f1"] > 0.97 and r["mcc"] == 0.0 and "mcc" in undef
    assert r["fpr"] == 1.0 and r["fnr"] == 0.0
    # perfect separation -> 1, perfectly inverted -> -1
    assert V.rates(10, 0, 10, 0)["mcc"] == 1.0
    assert V.rates(0, 10, 0, 10)["mcc"] == -1.0
    assert V.rates(None, None, None, None)["mcc"] is None


def _write_conn(base, peer, local_rows, merged_rows):
    fd = os.path.join(base, peer, "slips_output", "federated_network_module")
    with open(os.path.join(fd, "local_test_conn.log"), "w") as fh:
        fh.write(local_rows)
    with open(os.path.join(fd, "merged_test_conn.log"), "w") as fh:
        fh.write(merged_rows)


def test_overall_score_conn_scope_and_tail_mcc():
    """All-flows vs conn-only scope: an all-malicious model scores F1 ~0.95 on
    the ARP-heavy all-flows stream but MCC 0; the conn scope is scored with
    the same rules from *_test_conn.log."""
    with tempfile.TemporaryDirectory() as d:
        base = _score_fixture(d, {
            "weak-1": (
                # local: constant "malicious" over 950 mal / 50 ben
                _stream_marked(2, [(950, 50, 0, 0, 950, 50, 1000, 0)]),
                # merged: separates a little better
                _stream_marked(2, [(940, 20, 30, 10, 950, 50, 960, 40)]),
            ),
        })
        viz = V.Visualizer("ovr", ["weak-1"], os.path.dirname(base))
        no_conn = viz.overall_score({"weak-1": "weak"})
        assert no_conn["scope"] == "all" and no_conn["conn"] is None
        _write_conn(base, "weak-1",
                    _stream_marked(2, [(90, 50, 0, 0, 90, 50, 140, 0)]),
                    _stream_marked(2, [(80, 10, 40, 10, 90, 50, 90, 50)]))
        o = viz.overall_score({"weak-1": "weak"})
    f1, mcc = V._f1, V._mcc
    w = o["peers"][0]
    assert abs(w["tail_local"]["f1"] - f1(950, 50, 0)) < 1e-12
    assert w["tail_local"]["mcc"] == 0.0 and w["tail_local"]["fpr"] == 1.0
    assert abs(w["tail_merged"]["mcc"] - mcc(940, 20, 30, 10)) < 1e-12
    assert abs(w["delta_mcc_tail"] - mcc(940, 20, 30, 10)) < 1e-12
    assert abs(w["tail_merged"]["fnr"] - 10 / 950) < 1e-12
    assert abs(o["avg_delta_mcc_tail"] - w["delta_mcc_tail"]) < 1e-12
    assert abs(w["accum_delta_mcc"] - w["delta_mcc_tail"]) < 1e-12  # one span
    # the conn scope: same rules, its own streams
    c = o["conn"]
    assert c["scope"] == "conn" and c["peers"][0]["peer"] == "weak-1"
    cw = c["peers"][0]
    assert abs(cw["f1_local_tail"] - f1(90, 50, 0)) < 1e-12
    assert cw["tail_local"]["mcc"] == 0.0
    assert abs(cw["tail_merged"]["mcc"] - mcc(80, 10, 40, 10)) < 1e-12
    assert abs(c["fleet_micro_merged"]["mcc"] - mcc(80, 10, 40, 10)) < 1e-12


def test_overall_score_pairs_spans_by_window_not_position():
    """Real layout (byz-30m): merged_test.log has a window_2 span, the local
    stream's first header is window_3. Spans must pair by window label;
    positional pairing compared local window_N with merged window_N-1."""
    with tempfile.TemporaryDirectory() as d:
        base = _score_fixture(d, {
            "s2": (
                # local: headerless window_2 lines (dropped), then 3 and 4
                "  flows=5 | GT(Mal/Ben): 5/0 | Pred(Mal/Ben): 5/0 | "
                "TP/FP/TN/FN: 5/0/0/0 | Acc=1.0000\n" +
                _stream_marked(3, [(30, 5, 60, 5, 35, 65, 35, 65)]) + "\n" +
                _stream_marked(4, [(10, 20, 30, 40, 50, 50, 30, 70)]),
                _stream_marked(2, [(1, 1, 1, 1, 2, 2, 2, 2)]) + "\n" +
                _stream_marked(3, [(32, 3, 62, 3, 35, 65, 35, 65)]) + "\n" +
                _stream_marked(4, [(20, 8, 42, 30, 50, 50, 28, 72)]),
            ),
        })
        viz = V.Visualizer("ovr", ["s2"], os.path.dirname(base))
        o = viz.overall_score({})
        fig = viz._plot_local_vs_merged_windows("s2")
        import matplotlib.pyplot as plt
        plt.close(fig)
    f1 = V._f1
    p = o["peers"][0]
    assert [w["window"] for w in p["windows"]] == ["window_3", "window_4"]
    assert abs(p["windows"][0]["merged"]["f1"] - f1(32, 3, 3)) < 1e-12
    assert abs(p["delta_last"] - (f1(20, 8, 30) - f1(10, 20, 40))) < 1e-12
