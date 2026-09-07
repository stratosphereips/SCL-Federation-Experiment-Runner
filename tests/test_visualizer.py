"""Unit checks for visualizer parsers + rates math.

Runnable both ways:
  python tests/test_visualizer.py          (plain assert script, no deps)
  pytest tests/test_visualizer.py -q       (pytest harness)
"""
import os
import sys
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import visualizer as V  # noqa: E402


def _mkparser(dirpath, files):
    """Build a FederatedMetricsParser with the given `{name: content}` siblings
    under a temporary federated_network_module/ dir."""
    fed = os.path.join(dirpath, "federated_network_module")
    os.makedirs(fed)
    for name, content in files.items():
        with open(os.path.join(fed, name), "w") as fh:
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
    z = V.rates(tp=0, fp=0, tn=100, fn=0)  # benign-only: confusion sums fine
    assert z["tpr"] is None and z["tnr"] == 1.0 and z["fpr"] == 0.0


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


def test_parse_comp_windowed_bare_rows():
    with tempfile.TemporaryDirectory() as d:
        p = _mkparser(d, {"comp_merged_test_gt.log":
            "  pred vs GT: 1137 samples | Mal/Ben: 48/1089 vs 0/1137 | TP/FP/TN/FN: 0/48/1089/0 | Acc: 0.9578\n"
            "  pred vs GT: 1140 samples | Mal/Ben: 0/1140 vs 0/1140 | TP/FP/TN/FN: 0/0/1140/0 | Acc: 1.0000\n"})
        e = p.parse_comp_windowed("comp_merged_test_gt.log", "merged — using GT")
        assert len(e) == 2
        assert e[0]["window_num"] == 1 and e[1]["window_num"] == 2
        assert e[0]["fp"] == 48 and e[0]["acc"] == 0.9578


def test_parse_merging_data_optional_norms():
    with tempfile.TemporaryDirectory() as d:
        p = _mkparser(d, {"merging_data.log":
            "--- merge_1 | 2 peers ---\n"
            "  peer=slips-2 | L2_dist=11.421645 | L2_norm=0.178463 | n_params=4096\n"
            "  peer=slips-3 | L2_dist=5.742918 | L2_norm=0.089733 | n_params=4096 | own_norm=64.0 | recv_norm=32.0\n"
            "  merged_vs_own | L2_dist=3.397659 | L2_norm=0.053088 | differs=True\n"})
        m = p.parse_merging_data()
        assert len(m) == 1
        e = m[0]
        assert e["merge_num"] == 1 and len(e["peers"]) == 2
        assert e["peers"][0]["peer"] == "slips-2"
        assert abs(e["peers"][0]["l2_dist"] - 11.421645) < 1e-6
        assert abs(e["peers"][0]["l2_norm"] - 0.178463) < 1e-6
        assert e["peers"][0]["own_norm"] is None
        assert e["peers"][1]["own_norm"] == 64.0 and e["peers"][1]["recv_norm"] == 32.0
        assert e["merged_vs_own"]["l2_dist"] == 3.397659
        # cosine constructable only when both norms present
        rec = e["peers"][1]
        cos = 1.0 - (rec["l2_dist"] ** 2) / (rec["own_norm"] ** 2 + rec["recv_norm"] ** 2)
        assert cos > 0.99  # 64/32 vs dist 5.74 -> very similar vectors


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
