"""Visualizer for the Experiment Runner plugin.

Reads the real-time, host-mounted SLIPS federation logs
(EXPERIMENTS_ROOT/<experiment>/<peer>/slips_output/output/federated_network_module/)
and renders PNG bytes served by the plugin API so the SCL UI can show them live.

Plot suite follows the original CLI script
(thesis_project/scripts/visualize_federated_metrics.py): per-peer metric
*series* (training batches as bars), per-peer and joint figures, window
labels on ticks. Weight-vector plots are fed by per-merge fc1 vector dumps
(weights/merge_XXXX.npz written by the FL module).

One vocabulary everywhere (titles "<run> · <subject>[ · <peer>]"):
  * window "w<N>"        = the FL module's 5-min training window N
  * model version "wN"   = the model trained at window N; "local" = the peer's
    own model, "merged" = after merging with peers (head fine-tuned)
  * scopes               = "all flows" (conn + ARP) and "conn only"
  * detection            = model predictions vs GT (Acc, F1, MCC, FPR, FNR);
    label quality        = labels vs GT (precision and recall)
  * labeled malicious / labeled benign = the module's labels (alert ->
    evidence -> flow uids); GT malicious / GT benign = ground truth
  * x-axes say what they count: window, model version, epoch, flows tested,
    minutes.
  * "all traffic so far" = sofar_test.jsonl: at each training close the
    models are re-scored on every flow ingested so far, their own training
    flows included (optimistic; the honest score stays the online streams).
"""

import json
import math
import re
from collections import deque
from datetime import datetime, timezone
from io import BytesIO
from pathlib import Path

import numpy as np
import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
from matplotlib.lines import Line2D  # noqa: E402
from matplotlib.patches import Patch  # noqa: E402

DPI = 150
TAIL_BYTES = 4 * 1024 * 1024  # read at most the last ~4MB of each log

# --------------------------------------------------------------------------- #
# Chart registry                                                              #
# --------------------------------------------------------------------------- #
# Joint charts: all peers in one figure. Peer charts: one figure per peer,
# requested with ?peer=<name> (falls back to the first peer).
JOINT_CHARTS = [
    "timeline",
    "joint_metrics",
    "fleet_local_vs_merged",
    "local_training",
    "merged_training",
    "cumulative_labels",
    "cumulative_accuracy",
    "merging_distances",
    "finetune_undo",
    "weights_magnitude",
    "weights_correlation",
    "weights_pca",
]
PEER_CHARTS = [
    "peer_timeline",
    "peer_metrics",
    "local_vs_merged",
    "local_vs_merged_windows",
    "sofar_local_vs_merged",
    "label_quality",
    "batch_summary",
]
CHART_TYPES = JOINT_CHARTS + PEER_CHARTS

# ------------------------------------------------------------------- #
# Shared visual vocabulary (colourblind-safe, distinct per peer)        #
# ------------------------------------------------------------------- #
PEER_PALETTE = ["#0072B2", "#D55E00", "#009E73", "#CC79A7",
                "#56B4E9", "#E69F00", "#4B91E2", "#B2AA67"]
# one style per metric across the whole suite
METRIC_STYLE = {
    "acc":       {"label": "Accuracy",  "color": "#2ca02c", "ls": "-",  "mk": "o"},
    "f1":        {"label": "F1",        "color": "#1f77b4", "ls": "--", "mk": "s"},
    "fpr":       {"label": "FPR",       "color": "#ff7f0e", "ls": ":",  "mk": "^"},
    "fnr":       {"label": "FNR",       "color": "#d62728", "ls": "-.", "mk": "d"},
    "precision": {"label": "Precision", "color": "#9467bd", "ls": "-",  "mk": "P"},
    "recall":    {"label": "Recall",    "color": "#8c564b", "ls": "--", "mk": "v"},
    "tpr":       {"label": "TPR",       "color": "#17becf", "ls": "-",  "mk": "x"},
    "tnr":       {"label": "TNR",       "color": "#7f7f0f", "ls": "-.", "mk": "+"},
    "mcc":       {"label": "MCC",       "color": "#000000", "ls": "-",  "mk": "*"},
}
# detection = model predictions vs GT. Accuracy stays next to MCC (MCC is
# added, never a replacement); TPR/TNR are 1-FNR / 1-FPR, so the charts read
# exactly these five (+ MCC on conn only where the module logged it).
DETECTION_METRICS = ["acc", "f1", "mcc", "fpr", "fnr"]
JOINT_METRICS = DETECTION_METRICS
PEER_METRICS = DETECTION_METRICS
# 2x3 small multiples of the local-vs-merged charts: (row, col, metric, scope)
LVM_CELLS = [(0, 0, "acc", "all"), (0, 1, "f1", "all"), (0, 2, "mcc", "all"),
             (1, 0, "fpr", "all"), (1, 1, "fnr", "all"), (1, 2, "mcc", "conn")]
# flow scopes -> (local stream log, merged stream log)
TEST_SCOPES = {"all": ("local_test.log", "merged_test.log"),
               "conn": ("local_test_conn.log", "merged_test_conn.log")}
ALERT_COLOR = "#8b0000"

# comp_* window-close logs behind summary()["metrics"] (keys are API, kept).
# What the FL module really writes per finalized window: comp_test_gt =
# test-time predictions vs GT of whichever model served (local before the
# first merge, merged after), comp_test_inferred = the same predictions vs
# labels, comp_merged_test_gt = the comp_test_gt rows of the merged period,
# comp_merged_inferred_gt = labels vs GT (label quality) of the merged period.
COMBOS = [
    ("local_gt", "predictions vs GT", "#1f77b4", "comp_test_gt.log"),
    ("local_train_labels", "predictions vs labels", "#17becf", "comp_test_inferred.log"),
    ("merged_gt", "merged-period predictions vs GT", "#2ca02c", "comp_merged_test_gt.log"),
    ("merged_train_labels", "merged-period labels vs GT", "#7fd97f",
     "comp_merged_inferred_gt.log"),
]
COMBO_META = {k: {"label": lbl, "color": c, "file": f} for k, lbl, c, f in COMBOS}
# summary() exposes this subset per combo (kept in sync with the UI rows)
RATIOS = [("tpr", "TPR"), ("tnr", "TNR"), ("precision", "Precision"),
          ("recall", "Recall"), ("fpr", "FPR"), ("fnr", "FNR")]

# training-stage colors of merged_training (stitched epochs)
STAGE_COLORS = {"local": "#1f77b4", "head": "#ff7f0e", "merged": "#2ca02c"}

# lower y bound for every [0,1] score axis: a few ticks below 0 so values
# sitting at exactly 0.0 are not hidden behind the plot edge / x ticks.
SCORE_YLIM = (-0.045, 1.15)
MCC_YLIM = (-1.05, 1.05)
SIGNED_YLIM = (-1.05, 1.12)   # [0,1] rates and MCC on one axis

# local vs merged stream style, shared by every local-vs-merged chart
STREAM_STYLE = {"local": {"color": "#1f77b4", "ls": "-", "mk": "o"},
                "merged": {"color": "#d62728", "ls": "--", "mk": "s"}}
NEUTRAL = "#666666"
LOCAL_SERVING = "#e9e9e9"     # background of windows scored by the local model

# sofar_test.jsonl: one row per (training close, model, scope) - at the close
# of window N the close's local model and (if it merged at that close) the
# merged model re-scored on ALL flows ingested so far in the run ("all" =
# conn + ARP, "conn" = conn only). Training flows included, so optimistic by
# design: it complements, never replaces, the honest online streams above.
SOFAR_FILE = "sofar_test.jsonl"
SOFAR_SCOPES = ("all", "conn")
SOFAR_NOTE = ("all traffic so far at each training close — includes the "
              "models' own training flows (optimistic)")
SOFAR_FOOTNOTE = "evaluated on every flow so far, incl. training flows (optimistic)"
# known models first, then any other model name the module logs, shown
# generically
SOFAR_MODEL_ORDER = ("local", "merged")
SOFAR_STYLE = {**STREAM_STYLE}
SOFAR_EXTRA_COLORS = ["#009E73", "#CC79A7", "#E69F00", "#56B4E9"]


def _natural_key(name):
    """slips-2 before slips-10 (digit runs compare as numbers)."""
    return [int(t) if t.isdigit() else t for t in re.split(r"(\d+)", str(name))]


def rates(tp, fp, tn, fn):
    """Full rate suite from a confusion tuple.

    Undefined-division convention: sklearn's ``zero_division=0`` — a metric
    whose denominator is zero (e.g. FNR with no malicious ground truth) is
    reported as 0.0, not as a gap. Chosen because unbroken series read far
    better and 0.0 matches the default scikit-learn reporting.
    """
    if tp is None:
        return {k: None for k in METRIC_STYLE if k != "acc"}
    out = {}
    out["tpr"] = (tp / (tp + fn)) if (tp + fn) else 0.0
    out["tnr"] = (tn / (tn + fp)) if (tn + fp) else 0.0
    out["precision"] = (tp / (tp + fp)) if (tp + fp) else 0.0
    out["recall"] = out["tpr"]
    out["fpr"] = (fp / (fp + tn)) if (fp + tn) else 0.0
    out["fnr"] = (fn / (fn + tp)) if (fn + tp) else 0.0
    out["f1"] = _f1(tp, fp, fn)
    out["mcc"] = _mcc(tp, fp, tn, fn)
    return out


def _mcc(tp, fp, tn, fn):
    """Matthews correlation coefficient in [-1, 1]; 0.0 when undefined (any
    confusion marginal is empty - e.g. a constant predictor), the sklearn
    convention. Unlike malicious-class F1 it cannot be inflated by predicting
    everything malicious on a malicious-majority stream."""
    if tp is None:
        return None
    denom = (tp + fp) * (tp + fn) * (tn + fp) * (tn + fn)
    return ((tp * tn - fp * fn) / denom ** 0.5) if denom else 0.0


def _f1(tp, fp, fn):
    """F1 with the zero_division=0 convention (undefined -> 0.0)."""
    if tp is None:
        return None
    prec = (tp / (tp + fp)) if (tp + fp) else 0.0
    rec = (tp / (tp + fn)) if (tp + fn) else 0.0
    return (2 * prec * rec / (prec + rec)) if (prec + rec) else 0.0


def rates_mark(tp, fp, tn, fn):
    """``rates()`` plus the set of metrics whose denominator was zero
    (reported as 0 by the convention, but rendered visibly as hollow
    markers / ``0.00*`` so defaults never masquerade as measurements)."""
    values = rates(tp, fp, tn, fn)
    if tp is None:
        return values, set()
    undef = set()
    if (tp + fn) == 0:
        undef |= {"tpr", "recall", "fnr"}
    if (tn + fp) == 0:
        undef |= {"tnr", "fpr"}
    if (tp + fp) == 0:
        undef.add("precision")
    if (tp + fn) == 0 or (tp + fp) == 0:
        undef.add("f1")
    if 0 in ((tp + fp), (tp + fn), (tn + fp), (tn + fn)):
        undef.add("mcc")
    return values, undef


def _count(value):
    """Non-negative integer count from a JSON value (ints, integral floats,
    numeric strings); bools, fractions, negatives, NaN/Infinity and anything
    else raise (ValueError/TypeError/OverflowError)."""
    if isinstance(value, bool):
        raise TypeError("a bool is not a count")
    n = int(value)
    if n < 0 or (isinstance(value, float) and n != value):
        raise ValueError(f"not a count: {value!r}")
    return n


def _sofar_model_key(name):
    """local, merged, then any other model name (natural order)."""
    known = SOFAR_MODEL_ORDER.index(name) if name in SOFAR_MODEL_ORDER else len(SOFAR_MODEL_ORDER)
    return (known, _natural_key(name))


def _sofar_scope_key(name):
    """all, conn, then any other scope name."""
    return (SOFAR_SCOPES.index(name) if name in SOFAR_SCOPES else len(SOFAR_SCOPES), name)


def _sofar_pack(row):
    """Full rate pack of one sofar confusion (counts kept): rates() + Acc,
    plus the metrics whose denominator was zero (``undef``)."""
    tp, fp, tn, fn = row["tp"], row["fp"], row["tn"], row["fn"]
    r, undef = rates_mark(tp, fp, tn, fn)
    tot = tp + fp + tn + fn
    r["acc"] = (tp + tn) / tot if tot else 0.0
    return {"flows": row["flows"], "gt_mal": row["gt_mal"], "gt_ben": row["gt_ben"],
            "tp": tp, "fp": fp, "tn": tn, "fn": fn, **r, "undef": sorted(undef)}


def _sofar_delta(base, other):
    """``other - base`` for Acc, F1, MCC, FPR, FNR; None if a side is missing."""
    if not base or not other:
        return None
    return {k: other[k] - base[k] for k in DETECTION_METRICS}


def _sofar_final(at):
    """Final comparison from the packs of one close (or one fleet pool):
    local, merged, merged-local deltas; any other model under
    ``extra_models``."""
    local, merged = at.get("local"), at.get("merged")
    return {
        "local": local,
        "merged": merged,
        "delta": _sofar_delta(local, merged),
        "extra_models": {m: at[m] for m in sorted(at, key=_sofar_model_key)
                         if m not in SOFAR_MODEL_ORDER},
    }


def _vec_tag(name):
    """Same sanitization the FL module applies to peer ids in npz keys."""
    return "".join(ch if ch.isalnum() or ch in "-_" else "_" for ch in str(name))


# --------------------------------------------------------------------------- #
# tail-aware parser (ported from thesis scripts/visualize_federated_metrics.py)
# --------------------------------------------------------------------------- #
class FederatedMetricsParser:
    def __init__(self, base_path, tail_bytes=TAIL_BYTES):
        self.base_path = Path(base_path)
        self.federated_path = self.base_path / "federated_network_module"
        self.tail_bytes = tail_bytes

    def _read_last(self, filename, full=False):
        """Return non-empty stripped lines of a federated log, tail-bounded
        (last TAIL_BYTES / 12000 lines) unless ``full``. Scoring logs are read
        in full: the module writes one test line per flow, so a 1 h run
        already exceeds 12000 lines and the bound silently dropped the first
        model-version spans."""
        path = self.federated_path / filename
        if not path.is_file() or path.stat().st_size == 0:
            return []
        size = path.stat().st_size
        with open(path, "rb") as fh:
            if size > self.tail_bytes and not full:
                fh.seek(size - self.tail_bytes)
                fh.readline()  # drop the first partial line
            data = fh.read()
        lines = deque(maxlen=None if full else 12000)
        for line in data.decode("utf-8", errors="replace").splitlines():
            line = line.strip()
            if line:
                lines.append(line)
        return list(lines)

    # ---- timeline ------------------------------------------------------ #
    def parse_timeline(self):
        events = []
        ts_re = re.compile(r"(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}\.\d+)\s+\|\s+")
        win_re = re.compile(r"TRAIN_START\s+\|\s+(\w+)_(\d+)\s+")
        for line in self._read_last("training_network.log"):
            m = ts_re.match(line)
            if not m:
                continue
            try:
                ts = datetime.strptime(m.group(1), "%Y-%m-%d %H:%M:%S.%f")
            except ValueError:
                continue
            rest = line[m.end():]
            if rest.startswith("ALERT"):
                events.append({"timestamp": ts, "event_type": "alert"})
            elif rest.startswith("TRAIN_START"):
                w = win_re.match(rest)
                events.append({
                    "timestamp": ts, "event_type": "train",
                    "window_type": w.group(1) if w else "window",
                    "window_num": int(w.group(2)) if w else 0,
                })
            elif rest.startswith("MERGE_START"):
                events.append({"timestamp": ts, "event_type": "merge"})
            elif rest.startswith("MODEL_SENT"):
                events.append({"timestamp": ts, "event_type": "model_sent"})
        return events

    def parse_merge_windows(self):
        """{merge number: window number}. MERGE_START follows the
        TRAIN_START of the window it merges, so merge k belongs to the model
        version trained right before it (peers differ: merge_1 is w2 on one
        peer and w3 on another that trained w2 before any peer model came)."""
        out, last_win = {}, None
        train_re = re.compile(r"TRAIN_START\s+\|\s+[A-Za-z]+_(\d+)")
        merge_re = re.compile(r"MERGE_START\s+\|\s+merge_(\d+)")
        for line in self._read_last("training_network.log", full=True):
            t = train_re.search(line)
            if t:
                last_win = int(t.group(1))
                continue
            m = merge_re.search(line)
            if m and last_win is not None:
                out.setdefault(int(m.group(1)), last_win)
        return out

    # ---- training logs ------------------------------------------------- #
    def _parse_train(self, filename):
        events = []
        header_re = re.compile(
            r"---\s+(\w+)_(\d+)\s+\|\s+(\d+)\s+mal\s*(?:\(\s*(\d+)\s+evidence\s*\))?,?\s*(\d+)\s+ben\s+---")
        epoch_re = re.compile(r"epoch\s+(\d+)/(\d+)\s+\|\s+loss=([\d.]+)\s+\|\s+acc=([\d.]+)")
        batch_re = re.compile(
            r"batch\s+(\d+)\s+\(Mal:(\d+)\s+Ben:(\d+)\)\s+\|\s+loss=([\d.]+)\s+\|"
            r"\s+acc=([\d.]+)\s+\|\s+TP/FP/TN/FN:\s+(\d+)/(\d+)/(\d+)/(\d+)")
        current = None
        epochs = []
        for line in self._read_last(filename):
            h = header_re.match(line)
            if h:
                if current is not None and (current["final_loss"] is not None or epochs):
                    current["epochs"] = epochs
                    events.append(current)
                current = {
                    "window_type": h.group(1), "window_num": int(h.group(2)),
                    "mal": int(h.group(3)), "ben": int(h.group(5)),
                    "epochs": [], "final_loss": None, "final_acc": None,
                    "tp": None, "fp": None, "tn": None, "fn": None,
                }
                epochs = []
                continue
            e = epoch_re.match(line)
            if e and current is not None:
                epochs.append({"epoch": int(e.group(1)), "loss": float(e.group(3)),
                               "acc": float(e.group(4))})
                continue
            b = batch_re.match(line)
            if b and current is not None:
                current["final_loss"] = float(b.group(4))
                current["final_acc"] = float(b.group(5))
                current["tp"] = int(b.group(6))
                current["fp"] = int(b.group(7))
                current["tn"] = int(b.group(8))
                current["fn"] = int(b.group(9))
        if current is not None and (current["final_loss"] is not None or epochs):
            current["epochs"] = epochs
            events.append(current)
        return events

    def parse_local_train(self):
        return self._parse_train("local_train.log")

    def parse_local_head_train(self):
        return self._parse_train("local_head_train.log")

    def parse_merged_train(self):
        return self._parse_merge_style_train("merged_train.log")

    def _parse_merge_style_train(self, filename):
        events = []
        header_re = re.compile(
            r"---\s+merge_(\d+)\s+\|\s+(\d+)\s+peers:\s+([\w,-]+)\s+\+\s+own\s+---")
        epoch_re = re.compile(r"epoch\s+(\d+)/(\d+)\s+\|\s+loss=([\d.]+)\s+\|\s+acc=([\d.]+)")
        batch_re = re.compile(
            r"batch\s+(\d+)\s+\(Mal:(\d+)\s+Ben:(\d+)\)\s+\|\s+loss=([\d.]+)\s+\|"
            r"\s+acc=([\d.]+)\s+\|\s+TP/FP/TN/FN:\s+(\d+)/(\d+)/(\d+)/(\d+)")
        current = None
        epochs = []
        for line in self._read_last(filename):
            h = header_re.match(line)
            if h:
                if current is not None and (current["final_loss"] is not None or epochs):
                    current["epochs"] = epochs
                    events.append(current)
                current = {
                    "window_type": "merge", "window_num": int(h.group(1)),
                    "num_peers": int(h.group(2)), "epochs": [],
                    "final_loss": None, "final_acc": None,
                    "tp": None, "fp": None, "tn": None, "fn": None,
                }
                epochs = []
                continue
            e = epoch_re.match(line)
            if e and current is not None:
                epochs.append({"epoch": int(e.group(1)), "loss": float(e.group(3)),
                               "acc": float(e.group(4))})
                continue
            b = batch_re.match(line)
            if b and current is not None:
                current["final_loss"] = float(b.group(4))
                current["final_acc"] = float(b.group(5))
                current["tp"] = int(b.group(6))
                current["fp"] = int(b.group(7))
                current["tn"] = int(b.group(8))
                current["fn"] = int(b.group(9))
        if current is not None and (current["final_loss"] is not None or epochs):
            current["epochs"] = epochs
            events.append(current)
        return events

    def parse_label_summary(self):
        entries = []
        header_re = re.compile(
            r"---\s+(\w+)_(\d+)\s+\|\s+(\d+)\s+mal\s*(?:\(\s*(\d+)\s+evidence\s*\))?,?\s*(\d+)\s+ben\s+---")
        batch_re = re.compile(r"batch\s+(\d+)\s+\(Mal:(\d+)\s+Ben:(\d+)\)")
        current = None
        for line in self._read_last("local_train.log"):
            h = header_re.match(line)
            if h:
                if current is not None and current["batch_total"] is not None:
                    entries.append(current)
                current = {"window_type": h.group(1), "window_num": int(h.group(2)),
                           "total_mal": int(h.group(3)), "total_ben": int(h.group(5)),
                           "batch_total": None, "batch_mal": None, "batch_ben": None}
                continue
            b = batch_re.match(line)
            if b and current is not None:
                current["batch_total"] = int(b.group(1))
                current["batch_mal"] = int(b.group(2))
                current["batch_ben"] = int(b.group(3))
        if current is not None and current["batch_total"] is not None:
            entries.append(current)
        return entries

    # ---- test logs (local + merged share the exact format) ------------- #
    def _parse_test(self, filename):
        events = []
        header_re = re.compile(r"---\s+New local model\s+\((\w+)_(\d+)\)\s+---")
        flow_re = re.compile(
            r"flows=(\d+)\s+\|\s+GT\(Mal/Ben\):\s+(\d+)/(\d+)\s+\|\s+Pred\(Mal/Ben\):\s+(\d+)/(\d+)\s+\|"
            r"\s+TP/FP/TN/FN:\s+(\d+)/(\d+)/(\d+)/(\d+)\s+\|\s+Acc=([\d.]+)")
        current = None
        flows = []
        for line in self._read_last(filename, full=True):
            h = header_re.match(line)
            if h:
                if current is not None:
                    current["flows"] = flows
                    events.append(current)
                current = {"window_type": h.group(1), "window_num": int(h.group(2)),
                           "flows": []}
                flows = []
                continue
            fl = flow_re.match(line)
            if fl and current is not None:
                flows.append({
                    "flows": int(fl.group(1)), "gt_mal": int(fl.group(2)),
                    "gt_ben": int(fl.group(3)), "pred_mal": int(fl.group(4)),
                    "pred_ben": int(fl.group(5)), "tp": int(fl.group(6)),
                    "fp": int(fl.group(7)), "tn": int(fl.group(8)),
                    "fn": int(fl.group(9)), "acc": float(fl.group(10)),
                })
        if current is not None:
            current["flows"] = flows
            events.append(current)
        return events

    def parse_local_test(self):
        return self._parse_test("local_test.log")

    def parse_merged_test(self):
        return self._parse_test("merged_test.log")

    def parse_test_segments(self, filename):
        """Chart-side reading of a testing log: ``_parse_test`` (which
        overall_score keeps using) plus the rows it cannot place. The local
        stream sometimes writes a model version's rows without the "New
        local model" header (first dual-stream span): rows before the first
        header are dropped there, and rows after an earlier header are glued
        onto it although the cumulative flows counter restarted. Here a
        counter restart opens a new segment and leading rows are kept; both
        come back with ``window_num`` None (resolved by the caller)."""
        header_re = re.compile(r"---\s+New local model\s+\((\w+)_(\d+)\)\s+---")
        flow_re = re.compile(
            r"flows=(\d+)\s+\|\s+GT\(Mal/Ben\):\s+(\d+)/(\d+)\s+\|\s+Pred\(Mal/Ben\):\s+(\d+)/(\d+)\s+\|"
            r"\s+TP/FP/TN/FN:\s+(\d+)/(\d+)/(\d+)/(\d+)\s+\|\s+Acc=([\d.]+)")
        segs = []
        cur = None
        for line in self._read_last(filename, full=True):
            h = header_re.match(line)
            if h:
                cur = {"window_type": h.group(1), "window_num": int(h.group(2)),
                       "flows": []}
                segs.append(cur)
                continue
            fl = flow_re.match(line)
            if not fl:
                continue
            row = {"flows": int(fl.group(1)), "gt_mal": int(fl.group(2)),
                   "gt_ben": int(fl.group(3)), "pred_mal": int(fl.group(4)),
                   "pred_ben": int(fl.group(5)), "tp": int(fl.group(6)),
                   "fp": int(fl.group(7)), "tn": int(fl.group(8)),
                   "fn": int(fl.group(9)), "acc": float(fl.group(10))}
            if cur is None or (cur["flows"] and row["flows"] < cur["flows"][-1]["flows"]):
                cur = {"window_type": "window", "window_num": None, "flows": []}
                segs.append(cur)
            cur["flows"].append(row)
        return segs

    # ---- window closes -------------------------------------------------- #
    def parse_alert_counts(self):
        """{window number: alert_count} from alert_uids.jsonl - one row per
        window close: the alerts created since the previous close. Read in
        full (rows carry uid lists, so only the leading keys are parsed)."""
        path = self.federated_path / "alert_uids.jsonl"
        out = {}
        if not path.is_file():
            return out
        lead_re = re.compile(rb'"window":\s*(\d+),\s*"alert_count":\s*(\d+)')
        with open(path, "rb") as fh:
            for line in fh:
                m = lead_re.search(line[:256])
                if m:
                    out[int(m.group(1))] = int(m.group(2))
                    continue
                try:
                    row = json.loads(line)
                    out[int(row["window"])] = int(row["alert_count"])
                except (ValueError, KeyError, TypeError):
                    continue
        return out

    # ---- all traffic so far (sofar_test.jsonl) -------------------------- #
    def parse_sofar(self):
        """Rows of sofar_test.jsonl in file order: {window, model, scope,
        flows, gt_mal, gt_ben, tp, fp, tn, fn} - one per (training close,
        model, scope), the model scored on every flow ingested so far at the
        close of window N (its training flows included). Read in full; blank,
        malformed or half-written lines and rows with a missing, negative or
        fractional count are skipped. Unknown model / scope names are kept
        (callers decide what to show); flows / gt_mal / gt_ben fall back to
        the confusion sums when absent."""
        path = self.federated_path / SOFAR_FILE
        rows = []
        if not path.is_file():
            return rows
        with open(path, "rb") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    row = json.loads(line)
                    model, scope = row["model"], row["scope"]
                    if not (isinstance(model, str) and model
                            and isinstance(scope, str) and scope):
                        continue
                    rec = {"window": _count(row["window"]), "model": model,
                           "scope": scope}
                    for k in ("tp", "fp", "tn", "fn"):
                        rec[k] = _count(row[k])
                    rec["gt_mal"] = (_count(row["gt_mal"]) if "gt_mal" in row
                                     else rec["tp"] + rec["fn"])
                    rec["gt_ben"] = (_count(row["gt_ben"]) if "gt_ben" in row
                                     else rec["tn"] + rec["fp"])
                    rec["flows"] = (_count(row["flows"]) if "flows" in row
                                    else rec["gt_mal"] + rec["gt_ben"])
                except (ValueError, KeyError, TypeError, OverflowError):
                    continue
                rows.append(rec)
        return rows

    def parse_close_times(self, windows):
        """{window: timestamp} of the given window closes, from slips.log
        ("[federated_network_module] Training window N closed"): the
        timestamped record of closes that trained nothing (ring warm-up,
        empty window), so they have no TRAIN_START. Same container clock as
        training_network.log. Stops once every requested close is found."""
        wanted = {int(w) for w in windows}
        path = self.base_path / "slips.log"
        out = {}
        if not wanted or not path.is_file():
            return out
        close_re = re.compile(
            rb"^(\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2}\.\d+) \[federated_network_module\]"
            rb" Training window (\d+) closed")
        with open(path, "rb") as fh:
            for line in fh:
                if b"Training window" not in line:
                    continue
                m = close_re.match(line)
                if not m:
                    continue
                w = int(m.group(2))
                if w in wanted and w not in out:
                    try:
                        out[w] = datetime.strptime(m.group(1).decode(),
                                                   "%Y/%m/%d %H:%M:%S.%f")
                    except ValueError:
                        continue
                    if len(out) == len(wanted):
                        break
        return out

    # ---- merging data -------------------------------------------------- #
    def parse_merging_data(self):
        data = []
        header_re = re.compile(r"---\s+merge_(\d+)\s+\|\s+(\d+)\s+peers\s+---")

        def num(pat, line):
            m = re.search(pat, line)
            return float(m.group(1)) if m else None

        def word(pat, line):
            m = re.search(pat, line)
            return m.group(1) if m else None

        current = None
        for line in self._read_last("merging_data.log"):
            h = header_re.match(line)
            if h:
                if current is not None:
                    data.append(current)
                current = {"merge_num": int(h.group(1)), "num_peers": int(h.group(2)),
                           "peers": [], "merged_vs_own": None, "finetune": None}
                continue
            if line.lstrip().startswith("finetune |") and current is not None:
                current["finetune"] = {
                    key: num(rf"{key}=(-?[\d.]+|nan)", line)
                    for key in ("gap_before", "gap_after", "undone",
                                "local_moved", "merged_moved")
                }
                # fc_trained=; FL builds before the rename logged shared_trained=
                current["finetune"]["fc_trained"] = (
                    word(r"(?:fc|shared)_trained=(\w+)", line) == "True")
                continue
            name = word(r"peer=([\w-]+)", line)
            if name and current is not None:
                current["peers"].append({
                    "peer": name,
                    "l2_dist": num(r"L2_dist=([\d.]+)", line),
                    "l2_norm": num(r"L2_norm=([\d.]+)", line),
                    "n_params": num(r"n_params=(\d+)", line),
                })
                continue
            if "merged_vs_own" in line and current is not None:
                current["merged_vs_own"] = {
                    "l2_dist": num(r"L2_dist=([\d.]+)", line),
                    "l2_norm": num(r"L2_norm=([\d.]+)", line),
                    "differs": (word(r"differs=(\w+)", line) == "True"),
                }
        if current is not None:
            data.append(current)
        return data

    # ---- comparison logs ----------------------------------------------- #
    def parse_comp_windowed(self, filename, vs_label):
        """Parse comp_* logs into windows with TP/FP/TN/FN + full rate suite.

        Two real formats exist in the wild:
          - headered:   '--- window_3 | ... ---\n  pred vs GT: 1126 samples | ...'
          - bare rows:  '  inferred vs GT: 1137 samples | ...' (merged comp logs)
        """
        header_re = re.compile(r"---\s+(\w+)_(\d+)\s+\|")
        data_re = re.compile(
            r"^[\s\w()]*?\w[^:]*:\s+(\d+)\s+samples\s+\|\s+Mal/Ben:\s+(\d+)/(\d+)"
            r"\s+vs\s+(\d+)/(\d+)\s+\|\s+TP/FP/TN/FN:\s+(\d+)/(\d+)/(\d+)/(\d+)\s+\|\s+Acc:\s+([\d.]+)")
        entries = []
        cur = {"window_type": "window", "window_num": 0}
        concrete = 0
        for line in self._read_last(filename):
            h = header_re.match(line)
            if h:
                cur = {"window_type": h.group(1), "window_num": int(h.group(2))}
                continue
            m = data_re.match(line)
            if not m:
                continue
            concrete += 1
            e = dict(cur)
            if e["window_num"] == 0:
                e["window_num"] = concrete
            tp, fp, tn, fn = (int(m.group(6)), int(m.group(7)),
                              int(m.group(8)), int(m.group(9)))
            values, undef = rates_mark(tp, fp, tn, fn)
            e.update(vs=vs_label, n=int(m.group(1)),
                     pred_mal=int(m.group(2)), pred_ben=int(m.group(3)),
                     truth_mal=int(m.group(4)), truth_ben=int(m.group(5)),
                     tp=tp, fp=fp, tn=tn, fn=fn,
                     acc=float(m.group(10)),
                     _undef=undef,
                     **values)
            entries.append(e)
        return entries

    # ---- per-merge weight snapshots (written by patched FL module) ----- #
    def weight_snapshots(self):
        """Sorted [(merge_num, npz_path)] of flat fc1 vector dumps."""
        wdir = self.federated_path / "weights"
        out = []
        if not wdir.is_dir():
            return out
        for p in sorted(wdir.glob("merge_*.npz")):
            m = re.match(r"merge_(\d+)\.npz$", p.name)
            if m:
                out.append((int(m.group(1)), p))
        return out

    def load_vectors(self, npz_path):
        """Load one snapshot -> {'own': v, 'merged': v, 'peer_<tag>': v, ...}."""
        try:
            with np.load(npz_path) as z:
                return {k: z[k] for k in z.files
                        if not k.endswith("_bias") and z[k].ndim == 1}
        except Exception:
            return {}


# --------------------------------------------------------------------------- #
# Visualizer: summary + PNG rendering
# --------------------------------------------------------------------------- #
# Process-level render cache (see module docstring of the pre-rewrite file):
# Visualizer instances are rebuilt per request; the cache lives at module
# scope, keyed by (experiment dir, peers, chart, peer) and validated against a
# signature of the input log files (name, mtime, size).
_CHART_CACHE = {}
_CHART_CACHE_MAX = 128


def _logs_signature(parsers, peers):
    """Cheap fingerprint of all federated logs + weight snapshots per peer."""
    sig = []
    for peer in peers:
        fed = parsers[peer].federated_path
        try:
            for f in sorted(fed.glob("*.log")):
                st = f.stat()
                sig.append((peer, f.name, st.st_mtime_ns, st.st_size))
            for name in ("alert_uids.jsonl", SOFAR_FILE):
                jl = fed / name
                if jl.is_file():
                    st = jl.stat()
                    sig.append((peer, jl.name, st.st_mtime_ns, st.st_size))
            wdir = fed / "weights"
            if wdir.is_dir():
                for f in sorted(wdir.glob("*.npz")):
                    st = f.stat()
                    sig.append((peer, f.name, st.st_mtime_ns, st.st_size))
        except OSError:
            continue
    return tuple(sig)


class Visualizer:
    def __init__(self, experiment, peers, experiments_root, events=None, anchor=None):
        self.experiment = experiment
        # deterministic peer order everywhere (rows, legends, colors):
        # slips-1, slips-2, ..., slips-10 — natural order, not container
        # iteration order and not plain string order (slips-10 < slips-2).
        self.peers = sorted(peers, key=_natural_key) if peers else []
        self.experiments_root = Path(experiments_root)
        self.base = self.experiments_root / experiment
        self.events = list(events or [])
        self.anchor = anchor
        self.parsers = {}
        for peer in self.peers:
            self.parsers[peer] = FederatedMetricsParser(self._peer_output_dir(peer))

    def _peer_output_dir(self, peer):
        """Locate a peer's SLIPS output dir holding federated_network_module."""
        slips_output = self.base / peer / "slips_output"
        for candidate in (slips_output / "output", slips_output):
            if (candidate / "federated_network_module").is_dir():
                return candidate
        return slips_output

    def _ev_elapsed(self, ev):
        """Minutes between the experiment anchor and a lifecycle event."""
        if not self.anchor:
            return None
        try:
            ts = datetime.fromisoformat(ev.get("ts", ""))
        except (ValueError, TypeError):
            return None
        if ts.tzinfo is None and self.anchor and self.anchor.tzinfo is not None:
            ts = ts.replace(tzinfo=timezone.utc)
        return (ts - self.anchor).total_seconds() / 60.0

    def exists(self):
        return any(self.base.joinpath(p, "slips_output").is_dir() for p in self.peers)

    # ---- shared helpers ------------------------------------------------- #
    @staticmethod
    def _label(wt, wn):
        """One window vocabulary across the suite: "w<N>" = window N, or
        model version wN (the model trained at window N). A bare merge
        counter only shows where no window is known for it."""
        if wt == "merge":
            return f"merge {wn}"
        return f"w{wn}"

    def _title(self, what, *parts):
        """"<run> · <subject>" plus " · <peer>" (or another short qualifier)."""
        return " · ".join([self.experiment, what, *[p for p in parts if p]])

    @staticmethod
    def _window_ticks(ax, nums, fontsize=8.5, max_labels=16):
        """x ticks at the given window numbers, labelled "w<N>" (thinned to
        every k-th window on long runs)."""
        nums = sorted({int(n) for n in nums})
        if not nums:
            return
        step = max(1, -(-len(nums) // max_labels))
        shown = nums[::step]
        ax.set_xticks(shown)
        ax.set_xticklabels([f"w{n}" for n in shown], fontsize=fontsize)

    def _merge_versions(self, peer):
        """merge number -> model version (window number) for ``peer``.
        Merges missing from training_network.log (tail cut, older logs) are
        extrapolated from the nearest known merge; None if nothing is known."""
        parser = self.parsers.get(peer)
        known = parser.parse_merge_windows() if parser else {}

        def conv(mn):
            if mn in known:
                return known[mn]
            if known:
                k = min(known, key=lambda m: abs(m - mn))
                return known[k] + (mn - k)
            return None
        return conv

    @staticmethod
    def _undef_handle(label="hollow = undefined"):
        return Line2D([], [], marker="o", linestyle="none", color=NEUTRAL,
                      markerfacecolor="none", markeredgewidth=1.3,
                      markersize=7, label=label)

    @staticmethod
    def _metric_handle(metric, **kw):
        st = METRIC_STYLE[metric]
        opts = {"color": st["color"], "linestyle": st["ls"], "marker": st["mk"],
                "linewidth": 2.0, "markersize": 6, "label": st["label"]}
        opts.update(kw)
        return Line2D([], [], **opts)

    @staticmethod
    def _stream_handle(kind, label=None, marker=True, style=None):
        st = style or STREAM_STYLE[kind]
        return Line2D([], [], color=st["color"], linestyle=st["ls"],
                      marker=(st["mk"] if marker else None), linewidth=2.0,
                      markersize=6, label=label or kind)

    @staticmethod
    def _top_legend(ax, handles, ncols=None, fontsize=9):
        """Legend above the top-right corner of ``ax`` (row titles sit
        top-left), inside the constrained layout, never over data."""
        if not handles:
            return
        ax.legend(handles=handles, loc="lower right", bbox_to_anchor=(1.0, 1.0),
                  ncols=ncols or len(handles), frameon=False, fontsize=fontsize,
                  borderaxespad=0.3, handlelength=2.2, columnspacing=1.4)

    @staticmethod
    def _bottom_legend(fig, handles, ncols=None, fontsize=9.5):
        """Figure legend centred below all panels (constrained layout)."""
        if not handles:
            return
        fig.legend(handles=handles, loc="outside lower center",
                   ncols=ncols or len(handles), frameon=False,
                   fontsize=fontsize, handlelength=2.4, columnspacing=1.6)

    def _suptitle(self, fig, what, *parts):
        fig.suptitle(self._title(what, *parts), fontsize=14.5, fontweight="bold")

    @staticmethod
    def _series(ax, xs, ys, metric, label=None, color=None, ls=None, lw=2.0,
                ms=4.5, undef=None, mk=None, gaps=False, zorder=3):
        """Metric line in the shared vocabulary; None values are skipped.
        ``undef`` (bool per point) renders hollow markers for points whose
        value is the zero-filling of a zero denominator — visible defaults.
        ``gaps`` breaks the line at those points instead of joining them
        (no fake ramps into an undefined window)."""
        st = METRIC_STYLE[metric]
        arr = np.array([np.nan if v is None else v for v in ys], dtype=float)
        mask = ~np.isnan(arr)
        if not mask.any():
            return
        xs_arr = np.array(xs, dtype=float)
        und = (np.array(undef, dtype=bool) if undef is not None and len(undef)
               else np.zeros(len(arr), dtype=bool))
        marker = st["mk"] if mk is None else mk
        c = color or st["color"]
        if gaps:
            line_x, line_y = xs_arr, np.where(und, np.nan, arr)
            filled = [k for k in range(len(arr)) if mask[k] and not und[k]]
        else:
            line_x, line_y = xs_arr[mask], arr[mask]
            filled = [k for k, u in enumerate(und[mask]) if not u]
        # filled markers only where the value is a measurement, so the
        # hollow ones below really read as hollow
        ax.plot(line_x, line_y, linestyle=(ls or st["ls"]), marker=marker,
                color=c, linewidth=lw, markersize=ms, markevery=filled,
                label=label or st["label"], zorder=zorder)
        um = mask & und
        if um.any():
            ax.plot(xs_arr[um], arr[um], marker=(marker or "o"), linestyle="none",
                    color=c, markerfacecolor="none", markeredgewidth=1.3,
                    markersize=max(ms, 3) + 2, zorder=zorder + 1)

    @staticmethod
    def _flow_line(ax, xs, ys, undef, color, ls, label, lw=1.5):
        """Dense per-flow series: no markers; undefined points are gaps."""
        arr = np.array([np.nan if v is None else v for v in ys], dtype=float)
        if undef is not None and len(undef):
            arr[np.array(undef, dtype=bool)] = np.nan
        ax.plot(np.asarray(xs, dtype=float), arr, linestyle=ls, color=color,
                linewidth=lw, label=label, zorder=3)

    @staticmethod
    def _resolve_segments(segs, other):
        """{window: rows} of one testing stream. A headerless segment (see
        ``parse_test_segments``) takes the one model version that the OTHER
        stream has between this stream's neighbouring headers and this
        stream lacks; ambiguous or unmatched segments are left out (never
        guessed). First occurrence of a window wins."""
        own = {s["window_num"] for s in segs if s["window_num"] is not None}
        theirs = {s["window_num"] for s in other
                  if s["window_num"] is not None and s["flows"]}
        labels = [s["window_num"] for s in segs]
        gaps = {}
        for i, s in enumerate(segs):
            if s["window_num"] is not None or not s["flows"]:
                continue
            prev = next((w for w in reversed(labels[:i]) if w is not None), -math.inf)
            nxt = next((w for w in labels[i + 1:] if w is not None), math.inf)
            gaps.setdefault((prev, nxt), []).append(i)
        resolved = list(labels)
        for (prev, nxt), idx in gaps.items():
            cands = [w for w in theirs if prev < w < nxt and w not in own]
            if len(idx) == 1 and len(cands) == 1:
                resolved[idx[0]] = cands[0]
        out = {}
        for s, w in zip(segs, resolved):
            if w is not None and s["flows"]:
                out.setdefault(w, s["flows"])
        return out

    def _version_streams(self, parser, scope="all"):
        """{"local": {window: rows}, "merged": {window: rows}} of one flow
        scope, every model version either stream tested (headerless local
        rows recovered where unambiguous)."""
        local_file, merged_file = TEST_SCOPES[scope]
        segs = {"local": parser.parse_test_segments(local_file),
                "merged": parser.parse_test_segments(merged_file)}
        return {"local": self._resolve_segments(segs["local"], segs["merged"]),
                "merged": self._resolve_segments(segs["merged"], segs["local"])}

    @staticmethod
    def _running_layout(streams):
        """Version-aligned flows axis: each model version gets one x range
        (as wide as the longer of its two streams), so the local and merged
        running scores of one version share x and a version tested by one
        stream only still has its place. -> (windows, {window: x start},
        x end)."""
        wins = sorted(set(streams["local"]) | set(streams["merged"]))
        starts, x = {}, 0
        for w in wins:
            starts[w] = x
            x += max(rows[-1]["flows"] for rows in
                     (streams["local"].get(w), streams["merged"].get(w)) if rows)
        return wins, starts, x

    @staticmethod
    def _running_series(rows_by_window, starts):
        """One stream on the version-aligned axis -> (xs, metrics, undefs).
        Each point is the running score of the current model version (the
        module's cumulative line, reset at every version); a NaN point
        breaks the line between versions."""
        xs, undefs = [], []
        mets = {k: [] for k in DETECTION_METRICS}
        for w in sorted(rows_by_window):
            for f in rows_by_window[w]:
                xs.append(starts[w] + f["flows"])
                r, undef = rates_mark(f["tp"], f["fp"], f["tn"], f["fn"])
                r["acc"] = f["acc"]
                for k in mets:
                    mets[k].append(r[k])
                undefs.append({k: (k in undef) for k in mets})
            xs.append(np.nan)
            for k in mets:
                mets[k].append(None)
            undefs.append({k: False for k in mets})
        return xs, mets, undefs

    def _phase_lines(self, ax, legend_once):
        """Attack start/end markers only (the user-facing phases): one red
        'attack start' line at the attack phase (static attacker + aracne go
        live together), one red dashed 'attack end' where the monitor phase
        begins. Baseline/attack/monotony-of-phases and archive/freeze noise
        stay out of the legend."""
        for ev in self.events:
            minutes = self._ev_elapsed(ev)
            if minutes is None or minutes < 0:
                continue
            et, msg = ev.get("type"), (ev.get("msg") or "")
            if et == "phase" and msg == "attack":
                key, ls, lbl = "attack-start", "-", "attack start"
            elif et == "phase" and msg == "monitor":
                key, ls, lbl = "attack-end", "--", "attack end (monitor)"
            else:
                continue
            label = None
            if key not in legend_once:
                legend_once.add(key)
                label = lbl
            ax.axvline(minutes, color="#d62728", linestyle=ls, linewidth=1.8,
                       alpha=0.9, label=label)

    def summary(self):
        out = {"experiment": self.experiment, "base": str(self.base),
               "charts": CHART_TYPES, "joint_charts": JOINT_CHARTS,
               "peer_charts": PEER_CHARTS, "log_dir_exists": self.exists(),
               "events": self.events, "peers": {}}
        for peer, parser in self.parsers.items():
            timeline = parser.parse_timeline()
            local = parser.parse_local_train()
            merged = parser.parse_merged_train()
            labels = parser.parse_label_summary()
            last = local[-1] if local else {}
            p = {
                "alerts": sum(1 for e in timeline if e["event_type"] == "alert"),
                "trains": len(local),
                "merges": len(merged),
                "windows": [self._label(e["window_type"], e["window_num"]) for e in local],
                "last_loss": last.get("final_loss"),
                "last_acc": last.get("final_acc"),
                "last_tp": last.get("tp"), "last_fp": last.get("fp"),
                "last_tn": last.get("tn"), "last_fn": last.get("fn"),
                "cumulative_mal": sum(e.get("batch_mal") or 0 for e in labels),
                "cumulative_ben": sum(e.get("batch_ben") or 0 for e in labels),
            }
            last_tp, last_fp, last_tn, last_fn = (p["last_tp"], p["last_fp"],
                                                  p["last_tn"], p["last_fn"])
            p["last_f1"] = _f1(last_tp, last_fp, last_fn)
            p["last_fpr"] = ((last_fp / (last_fp + last_tn))
                             if last_fp is not None and (last_fp + last_tn) else None)
            total = (last_tp or 0) + (last_fp or 0) + (last_tn or 0) + (last_fn or 0)
            p["last_accuracy"] = ((p["last_tp"] + p["last_tn"]) / total
                                  if last_tp is not None and total else None)
            cum_tp = sum(e.get("tp") or 0 for e in local)
            cum_fp = sum(e.get("fp") or 0 for e in local)
            cum_tn = sum(e.get("tn") or 0 for e in local)
            cum_fn = sum(e.get("fn") or 0 for e in local)
            p["cum_tp"], p["cum_fp"], p["cum_tn"], p["cum_fn"] = cum_tp, cum_fp, cum_tn, cum_fn
            p["cumulative_f1"] = _f1(cum_tp, cum_fp, cum_fn)
            p["cumulative_fpr"] = (cum_fp / (cum_fp + cum_tn)) if (cum_fp + cum_tn) else None
            cum_total = cum_tp + cum_fp + cum_tn + cum_fn
            p["cumulative_acc"] = (cum_tp + cum_tn) / cum_total if cum_total else None
            # THE headline: cumulative performance of the merged model vs GT
            # over every evaluation window so far (summed confusion counts).
            p["merged_gt"] = None
            merged_entries = parser.parse_comp_windowed(
                "comp_merged_test_gt.log", "merged-period predictions vs GT")
            if merged_entries:
                tp = sum(e["tp"] for e in merged_entries)
                fp = sum(e["fp"] for e in merged_entries)
                tn = sum(e["tn"] for e in merged_entries)
                fn = sum(e["fn"] for e in merged_entries)
                total = tp + fp + tn + fn
                mg_values, mg_undef = rates_mark(tp, fp, tn, fn)
                mg = {"tp": tp, "fp": fp, "tn": tn, "fn": fn,
                      "windows": len(merged_entries),
                      "acc": (tp + tn) / total if total else None,
                      "undef": sorted(mg_undef),
                      **mg_values}
                mg["balanced_acc"] = ((mg["tpr"] or 0.0) + (mg["tnr"] or 0.0)) / 2
                p["merged_gt"] = mg
            # latest-window rates per model-type x label-source (comp_* logs)
            p["metrics"] = {}
            for combo, meta in COMBO_META.items():
                entries = parser.parse_comp_windowed(meta["file"], meta["label"])
                if entries:
                    last_e = entries[-1]
                    m = {rk: last_e.get(rk) for rk, _ in RATIOS}
                    m["acc"] = last_e.get("acc")
                    m["f1"] = last_e.get("f1")
                    m["undef"] = sorted(last_e.get("_undef", ()))
                    p["metrics"][combo] = m
            p["weight_snapshots"] = len(parser.weight_snapshots())
            out["peers"][peer] = p
        return out

    def overall_score(self, variant_map=None, min_samples=1000):
        """Per-peer local-vs-merged overall score from the dual testing
        streams (local_test.log / merged_test.log), both model states taken
        *after their head fine-tuning* — the honest paired comparison, unlike
        the comp_* window-close evals which mirror one model's predictions.

        Rules (agreed):
          - Each model-version span yields one confusion tuple = the last
            cumulative line of the span.
          - Perfect-benign spans (no malicious GT, nothing predicted) are
            excluded from F1 means but counted; benign spans where the model
            flagged flows fake nothing: F1 stays 0.0 (never hidden).
          - Headline = TAIL-N pooled micro: newest paired spans backwards
            until min_samples evaluated flows are pooled (drift-safe; sparse
            final windows reach back only as needed). Verdicts (better/worse
            /even) and the headline aggregate use the tail delta.
          - Support = final span, macro mean over spans, last-3 micro,
            micro over all spans, train-label cross-check (current model vs
            its training labels) + label quality (labels vs GT).
          - Aggregation across peers is macro (each peer weighs equally).

        Two flow scopes are scored with the same rules: ``all`` = every tested
        flow, conn + ARP (local_test.log / merged_test.log; the top-level
        keys, unchanged) and ``conn`` = conn flows only (*_test_conn.log; the
        ``conn`` key, None for runs recorded before the module wrote them).
        Under the static attacker ARP-scan flows dominate ``all``, so a model
        predicting everything malicious still scores a high F1 there; MCC (0
        for any constant predictor), FPR and FNR sit next to F1 for that reason
        (``tail_local``/``tail_merged`` packs, ``delta_mcc_tail``).

        ``sofar`` is a separate block from sofar_test.jsonl (see
        ``_sofar_score``): local vs merged re-scored on ALL traffic so far at
        each training close, training flows included - optimistic, so it
        never feeds the honest-stream keys above. None when no peer has rows.
        """
        out = self._overall_scope("local_test.log", "merged_test.log",
                                  variant_map, min_samples)
        conn = self._overall_scope("local_test_conn.log", "merged_test_conn.log",
                                   variant_map, min_samples)
        out["scope"] = "all"
        out["conn"] = conn if any(p["spans"] for p in conn["peers"]) else None
        if out["conn"] is not None:
            out["conn"]["scope"] = "conn"
        try:
            out["sofar"] = self._sofar_score(variant_map)
        except Exception:  # noqa: BLE001 - the optional block never costs the honest score
            out["sofar"] = None
        return out

    def _sofar_rows(self, parser):
        """{scope: {model: {window: row}}} of one peer's sofar_test.jsonl
        (a repeated (window, model, scope) keeps its last row)."""
        out = {}
        for r in parser.parse_sofar() if parser else []:
            out.setdefault(r["scope"], {}).setdefault(r["model"], {})[r["window"]] = r
        return out

    def _sofar_score(self, variant_map=None):
        """overall_score()["sofar"]: every model re-scored on all traffic so
        far at each training close (sofar_test.jsonl), per peer and scope.

          - ``peers[].scopes[scope].series[model]`` = [{window, flows, gt_mal,
            gt_ben, tp, fp, tn, fn, acc, f1, mcc, fpr, fnr, tpr, tnr,
            precision, recall, undef}] in window order, every model logged.
          - ``peers[].scopes[scope].final`` = the LAST window where both local
            and merged were scored: {window, local, merged, delta (merged -
            local: acc/f1/mcc/fpr/fnr), extra_models}; None before the first
            merge.
          - ``fleet[scope]`` = confusions summed over peers, each at its own
            final window ({peers, windows: {peer: N}} + the same comparison
            keys); other models are pooled only when every pooled peer logged
            them at its final window (one population per comparison).
        Peers without rows are listed in ``peers_missing``; None if no peer
        has any row."""
        variant_map = variant_map or {}
        peers_out, missing = [], []
        models_seen, scopes_seen = set(), set()
        fleet_rows = {}   # scope -> {"windows": {peer: N}, "rows": {model: {peer: row}}}
        for peer in self.peers:
            by_scope = self._sofar_rows(self.parsers.get(peer))
            if not by_scope:
                missing.append(peer)
                continue
            scopes_out = {}
            for scope in sorted(by_scope, key=_sofar_scope_key):
                models = by_scope[scope]
                models_seen.update(models)
                scopes_seen.add(scope)
                series = {m: [{"window": w, **_sofar_pack(models[m][w])}
                              for w in sorted(models[m])]
                          for m in sorted(models, key=_sofar_model_key)}
                both = set(models.get("local", {})) & set(models.get("merged", {}))
                final = None
                if both:
                    w = max(both)
                    at = {m: rows[w] for m, rows in models.items() if w in rows}
                    final = {"window": w,
                             **_sofar_final({m: _sofar_pack(r) for m, r in at.items()})}
                    acc = fleet_rows.setdefault(scope, {"windows": {}, "rows": {}})
                    acc["windows"][peer] = w
                    for m, r in at.items():
                        acc["rows"].setdefault(m, {})[peer] = r
                scopes_out[scope] = {"series": series, "final": final}
            peers_out.append({"peer": peer, "variant": variant_map.get(peer),
                              "scopes": scopes_out})
        if not peers_out:
            return None

        def summed(rows):
            keys = ("flows", "gt_mal", "gt_ben", "tp", "fp", "tn", "fn")
            return {k: sum(r[k] for r in rows) for k in keys}

        fleet = {}
        for scope in sorted(scopes_seen, key=_sofar_scope_key):
            acc = fleet_rows.get(scope)
            if not acc:
                fleet[scope] = None
                continue
            pooled_peers = set(acc["windows"])
            at = {m: _sofar_pack(summed(per_peer.values()))
                  for m, per_peer in acc["rows"].items()
                  if set(per_peer) == pooled_peers}
            fleet[scope] = {"peers": sorted(pooled_peers, key=_natural_key),
                            "windows": {p: acc["windows"][p]
                                        for p in sorted(pooled_peers, key=_natural_key)},
                            **_sofar_final(at)}
        return {
            "note": SOFAR_NOTE,
            "file": SOFAR_FILE,
            "models": sorted(models_seen, key=_sofar_model_key),
            "scopes": sorted(scopes_seen, key=_sofar_scope_key),
            "peers": peers_out,
            "peers_missing": missing,
            "fleet": fleet,
        }

    def _overall_scope(self, local_file, merged_file, variant_map, min_samples):
        """overall_score() for one pair of honest-stream logs (one flow scope)."""
        variant_map = variant_map or {}

        def span_tuple(span):
            flows = span.get("flows") or []
            if not flows:
                return None
            last = flows[-1]
            return {
                "tp": last["tp"], "fp": last["fp"], "tn": last["tn"],
                "fn": last["fn"], "acc": last["acc"],
                "gt_mal": last["gt_mal"], "gt_ben": last["gt_ben"],
                "pred_mal": last["pred_mal"], "pred_ben": last["pred_ben"],
                "window": f"{span['window_type']}_{span['window_num']}",
            }

        def f1_of(t):
            if t is None:
                return None
            return _f1(t["tp"], t["fp"], t["fn"])

        def is_perfect_benign(t):
            return (t is not None and t["gt_mal"] == 0 and t["pred_mal"] == 0
                    and t["tp"] + t["fp"] + t["fn"] == 0)

        def metric_pack(t):
            r = rates(t["tp"], t["fp"], t["tn"], t["fn"])
            r["acc"] = t["acc"]
            return r

        peers_out = []
        deltas_tail, deltas_last, deltas_mean = [], [], []
        deltas_tail_mcc = []
        n_better = n_worse = n_even = 0
        # cross-peer accumulators: fleet-pooled confusion (micro) + the list
        # of per-peer accumulated F1s (for a mean of ABSOLUTE per-peer F1).
        fleet = {"local": [0, 0, 0, 0], "merged": [0, 0, 0, 0]}
        abs_f1_local, abs_f1_merged = [], []
        for peer in self.peers:
            parser = self.parsers.get(peer)
            if parser is None:
                continue
            local_s = [span_tuple(s) for s in parser._parse_test(local_file)]
            merged_s = [span_tuple(s) for s in parser._parse_test(merged_file)]
            local_s = [s for s in local_s if s]
            merged_s = [s for s in merged_s if s]
            # Pair the two streams by model-version WINDOW label, never by
            # position: either stream can have leading spans the other lacks
            # (a pre-merge local-only version, or a merged span whose local
            # header was never written because the local stream's first rows
            # are headerless), so positional pairing compared different
            # model versions.
            merged_by_window = {}
            for m in merged_s:
                merged_by_window.setdefault(m["window"], m)
            aligned = [(l, merged_by_window[l["window"]]) for l in local_s
                       if l["window"] in merged_by_window]
            local_s = [l for l, _ in aligned]
            merged_s = [m for _, m in aligned]
            pairs, excluded = [], 0
            for i in range(min(len(local_s), len(merged_s))):
                l, m = local_s[i], merged_s[i]
                if is_perfect_benign(l) and is_perfect_benign(m):
                    excluded += 1
                    continue
                f1l, f1m = f1_of(l), f1_of(m)
                pairs.append({"i": i, "window": l["window"],
                              "f1_local": f1l, "f1_merged": f1m,
                              "delta": (f1m - f1l) if f1l is not None and f1m is not None else None})
            included = [p for p in pairs if p["delta"] is not None]
            mean_l = (sum(p["f1_local"] for p in included) / len(included)) if included else None
            mean_m = (sum(p["f1_merged"] for p in included) / len(included)) if included else None
            mean_d = (mean_m - mean_l) if mean_l is not None and mean_m is not None else None
            last_pair = included[-1] if included else None
            used_idx = {p["i"] for p in included}
            fp_l = sum(local_s[i]["fp"] for i in used_idx)
            fp_m = sum(merged_s[i]["fp"] for i in used_idx)

            def micro_f1(spans, source):
                """Pooled F1 of the given spans; None only when there are no
                spans. A pool with tp+fp+fn == 0 (one side silent on benign
                windows) is 0.0 by the zero_division convention, like every
                per-span F1, so such a peer still gets a verdict."""
                if not spans:
                    return None
                s = [source[p["i"]] for p in spans]
                tp = sum(t["tp"] for t in s)
                fp = sum(t["fp"] for t in s)
                fn = sum(t["fn"] for t in s)
                return _f1(tp, fp, fn)

            def pooled(spans, source):
                """Pooled confusion of the given spans + the full rate suite
                (F1, MCC, FPR, FNR, ...); None when there are no spans."""
                if not spans:
                    return None
                tp = sum(source[p["i"]]["tp"] for p in spans)
                fp = sum(source[p["i"]]["fp"] for p in spans)
                tn = sum(source[p["i"]]["tn"] for p in spans)
                fn = sum(source[p["i"]]["fn"] for p in spans)
                tot = tp + fp + tn + fn
                r = rates(tp, fp, tn, fn)
                r["acc"] = (tp + tn) / tot if tot else 0.0
                return {"tp": tp, "fp": fp, "tn": tn, "fn": fn, **r}

            def span_flows(t):
                return t["gt_mal"] + t["gt_ben"]

            # Tail-N headline: pool NEWEST spans backwards until the pool has
            # >= min_samples evaluated flows (tail-biased, not whole-run).
            tail, tail_total = [], 0
            for p in reversed(included):
                tail.append(p)
                tail_total += span_flows(local_s[p["i"]])
                if tail_total >= min_samples:
                    break
            tail_l_f1 = micro_f1(tail, local_s)
            tail_m_f1 = micro_f1(tail, merged_s)
            tail_d = ((tail_m_f1 - tail_l_f1)
                      if tail_l_f1 is not None and tail_m_f1 is not None else None)
            tail_local = pooled(tail, local_s)
            tail_merged = pooled(tail, merged_s)
            tail_d_mcc = (tail_merged["mcc"] - tail_local["mcc"]
                          if tail_local and tail_merged else None)
            last3 = included[-3:]
            all_f1_l = micro_f1(included, local_s)
            all_f1_m = micro_f1(included, merged_s)
            l3_f1_l = micro_f1(last3, local_s)
            l3_f1_m = micro_f1(last3, merged_s)

            def comp_totals(filename):
                """Sum confusion entries of a comp window-close log."""
                tot = {"tp": 0, "fp": 0, "tn": 0, "fn": 0, "n": 0}
                for e in parser.parse_comp_windowed(filename, ""):
                    tot["tp"] += e["tp"]
                    tot["fp"] += e["fp"]
                    tot["tn"] += e["tn"]
                    tot["fn"] += e["fn"]
                    tot["n"] += 1
                return tot if tot["n"] else None

            labels_eval = comp_totals("comp_test_inferred.log")
            labels_gt = comp_totals("comp_inferred_gt.log")

            # per-model-version honest pair: each included span -> its final
            # cumulative confusion = one point, full metric suite both sides
            windows = [
                {"i": p["i"], "window": p["window"],
                 "local": metric_pack(local_s[p["i"]]),
                 "merged": metric_pack(merged_s[p["i"]])}
                for p in included
            ]

            # accumulated/complete (micro over ALL included spans), full rates
            accum_local = pooled(included, local_s)
            accum_merged = pooled(included, merged_s)
            accum_delta_f1 = (
                accum_merged["f1"] - accum_local["f1"]
                if accum_local and accum_merged
                and accum_local["f1"] is not None
                and accum_merged["f1"] is not None
                else None
            )
            accum_delta_mcc = (accum_merged["mcc"] - accum_local["mcc"]
                               if accum_local and accum_merged else None)
            # feed the cross-peer aggregates
            for p in included:
                for side, src in (("local", local_s), ("merged", merged_s)):
                    fleet[side][0] += src[p["i"]]["tp"]
                    fleet[side][1] += src[p["i"]]["fp"]
                    fleet[side][2] += src[p["i"]]["tn"]
                    fleet[side][3] += src[p["i"]]["fn"]
            if accum_local and accum_local["f1"] is not None:
                abs_f1_local.append(accum_local["f1"])
            if accum_merged and accum_merged["f1"] is not None:
                abs_f1_merged.append(accum_merged["f1"])

            ent = {
                "peer": peer,
                "variant": variant_map.get(peer),
                "spans": len(included),
                "spans_excluded_benign": excluded,
                # headline: tail-N pooled micro (last windows, drift-safe)
                "tail_spans": len(tail),
                "tail_flows": tail_total,
                "tail_window_first": (tail[-1]["window"] if tail else None),
                "f1_local_tail": tail_l_f1,
                "f1_merged_tail": tail_m_f1,
                "delta_tail": tail_d,
                # same tail pool, full rate suite (MCC/FPR/FNR next to F1)
                "tail_local": tail_local,
                "tail_merged": tail_merged,
                "delta_mcc_tail": tail_d_mcc,
                "f1_local_mean": mean_l,
                "f1_merged_mean": mean_m,
                "delta_mean": mean_d,
                "f1_local_last": last_pair["f1_local"] if last_pair else None,
                "f1_merged_last": last_pair["f1_merged"] if last_pair else None,
                "delta_last": last_pair["delta"] if last_pair else None,
                "last_window": last_pair["window"] if last_pair else None,
                "f1_local_last3": l3_f1_l,
                "f1_merged_last3": l3_f1_m,
                "delta_last3": (l3_f1_m - l3_f1_l) if l3_f1_l is not None and l3_f1_m is not None else None,
                "f1_local_micro_all": all_f1_l,
                "f1_merged_micro_all": all_f1_m,
                "delta_micro_all": ((all_f1_m - all_f1_l)
                                    if all_f1_l is not None and all_f1_m is not None else None),
                # per-TW honest-pair series (all metrics, local & merged) +
                # accumulated/complete micro over all spans (all metrics)
                "windows": windows,
                "accum_local": accum_local,
                "accum_merged": accum_merged,
                "accum_delta_f1": accum_delta_f1,
                "accum_delta_mcc": accum_delta_mcc,
                # train-label cross-check: current (post-merge) model vs its
                # training labels, and label quality vs GT
                "f1_vs_trainlabels": (_f1(labels_eval["tp"], labels_eval["fp"], labels_eval["fn"])
                                      if labels_eval else None),
                "f1_labelquality": (_f1(labels_gt["tp"], labels_gt["fp"], labels_gt["fn"])
                                    if labels_gt else None),
                "trainlabels_entries": (labels_eval["n"] if labels_eval else 0),
                "fp_local": fp_l,
                "fp_merged": fp_m,
                "series_delta": [{"i": p["i"], "window": p["window"], "d": p["delta"]}
                                for p in included],
            }
            peers_out.append(ent)
            if tail_d_mcc is not None:
                deltas_tail_mcc.append(tail_d_mcc)
            if tail_d is not None:
                deltas_tail.append(tail_d)
                if tail_d > 1e-9:
                    n_better += 1
                elif tail_d < -1e-9:
                    n_worse += 1
                else:
                    n_even += 1
            if last_pair:
                deltas_last.append(last_pair["delta"])
            if mean_d is not None:
                deltas_mean.append(mean_d)

        def fleet_pack(c):
            tp, fp, tn, fn = c
            tot = tp + fp + tn + fn
            r = rates(tp, fp, tn, fn)
            r["acc"] = (tp + tn) / tot if tot else 0.0
            return {"tp": tp, "fp": fp, "tn": tn, "fn": fn, **r}

        fleet_local = fleet_pack(fleet["local"])
        fleet_merged = fleet_pack(fleet["merged"])
        fleet_delta_f1 = (
            fleet_merged["f1"] - fleet_local["f1"]
            if fleet_local["f1"] is not None and fleet_merged["f1"] is not None
            else None
        )
        mean_abs_l = (sum(abs_f1_local) / len(abs_f1_local)) if abs_f1_local else None
        mean_abs_m = (sum(abs_f1_merged) / len(abs_f1_merged)) if abs_f1_merged else None

        return {
            "peers": peers_out,
            "weak_peers": [p["peer"] for p in peers_out if p.get("variant") == "weak"],
            "min_samples": min_samples,
            # headline aggregate = macro mean of per-peer tail-delta F1s
            "avg_delta_tail": (sum(deltas_tail) / len(deltas_tail)) if deltas_tail else None,
            "avg_delta_mcc_tail": ((sum(deltas_tail_mcc) / len(deltas_tail_mcc))
                                   if deltas_tail_mcc else None),
            # support aggregates
            "avg_delta_last": (sum(deltas_last) / len(deltas_last)) if deltas_last else None,
            "avg_delta_mean": (sum(deltas_mean) / len(deltas_mean)) if deltas_mean else None,
            # cross-peer MICRO: fleet-pooled confusion over all peers' spans
            # (one fleet-level F1 each side) + MACRO of absolute per-peer F1
            # (mean of each peer's accumulated F1, not of the deltas)
            "fleet_micro_local": fleet_local,
            "fleet_micro_merged": fleet_merged,
            "fleet_micro_delta_f1": fleet_delta_f1,
            "avg_abs_f1_local": mean_abs_l,
            "avg_abs_f1_merged": mean_abs_m,
            "avg_abs_delta_f1": ((mean_abs_m - mean_abs_l)
                                 if mean_abs_l is not None and mean_abs_m is not None else None),
            "peers_better": n_better,
            "peers_worse": n_worse,
            "peers_even": n_even,
            "peers_total": len(peers_out),
        }

    # ---- rendering plumbing --------------------------------------------- #
    def _render(self, axes_fig):
        fig = axes_fig[0] if isinstance(axes_fig, tuple) else axes_fig
        buf = BytesIO()
        fig.savefig(buf, format="png", dpi=DPI, bbox_inches="tight")
        plt.close(fig)
        buf.seek(0)
        return buf.getvalue()

    def _save(self, fig):
        return self._render(fig)

    _PLACEHOLDER_CACHE = {}

    def placeholder_png(self, title, lines):
        """Small calm 'waiting' PNG so the UI never sees blank whites or 404s
        before the first training window exists."""
        key = (title, tuple(lines))
        if key in Visualizer._PLACEHOLDER_CACHE:
            return Visualizer._PLACEHOLDER_CACHE[key]
        fig, ax = plt.subplots(figsize=(11, 3.0), dpi=DPI)
        ax.text(0.5, 0.6, title, ha="center", va="center", fontsize=13,
                color="#5a6172", transform=ax.transAxes)
        ax.text(0.5, 0.35, "\n".join(lines), ha="center", va="center",
                fontsize=9.5, color="#8a93ad", transform=ax.transAxes)
        ax.set_xticks([]); ax.set_yticks([])
        for s in ax.spines.values():
            s.set_color("#d7dbe8")
        fig.tight_layout()
        out = self._render(fig)
        Visualizer._PLACEHOLDER_CACHE[key] = out
        return out

    def _gated_fig(self, title, note_lines):
        """Real figure (not a placeholder) explaining missing telemetry."""
        fig, ax = plt.subplots(figsize=(11, 4.2))
        ax.text(0.5, 0.55, "\n".join(note_lines), ha="center", va="center",
                fontsize=11, color="#5a6172", transform=ax.transAxes)
        ax.set_xticks([]); ax.set_yticks([])
        ax.set_title(title, fontsize=14, fontweight="bold")
        fig.tight_layout()
        return fig

    def chart(self, name, peer=None):
        """PNG bytes for a named chart; peer charts take ?peer=<name>."""
        if not self.exists():
            return self.placeholder_png(
                "waiting for telemetry…",
                ["logs: base=" + str(self.base),
                 "charts appear once the peers write their first window"])
        if name in PEER_CHARTS:
            target = peer if peer in self.parsers else (
                self.peers[0] if self.peers else None)
            sig = _logs_signature(self.parsers, [target] if target else [])
            key = (str(self.base), name, target)
            hit = _CHART_CACHE.get(key)
            if hit and hit[0] == sig:
                return hit[1]
            png = self._render(self._peer_chart(name, target))
        else:
            sig = _logs_signature(self.parsers, self.peers)
            key = (str(self.base), tuple(sorted(self.peers)), name)
            hit = _CHART_CACHE.get(key)
            if hit and hit[0] == sig:
                return hit[1]
            png = self._render(self._joint_chart(name))
        if png is not None:
            if len(_CHART_CACHE) >= _CHART_CACHE_MAX:
                _CHART_CACHE.pop(next(iter(_CHART_CACHE)))
            _CHART_CACHE[key] = (sig, png)
        return png

    def _joint_chart(self, name):
        return {
            "timeline": self._plot_timeline,
            "joint_metrics": self._plot_joint_metrics,
            "fleet_local_vs_merged": self._plot_fleet_local_vs_merged,
            "local_training": self._plot_local_training,
            "merged_training": self._plot_training_merged_rounds,
            "cumulative_labels": self._plot_cumulative_labels,
            "cumulative_accuracy": self._plot_cumulative_accuracy,
            "merging_distances": self._plot_merging_distances,
            "finetune_undo": self._plot_finetune_undo,
            "weights_magnitude": self._plot_weights_magnitude,
            "weights_correlation": self._plot_weights_correlation,
            "weights_pca": self._plot_weights_pca,
        }[name]()

    def _peer_chart(self, name, peer):
        return {
            "peer_timeline": self._plot_peer_timeline,
            "peer_metrics": self._plot_peer_metrics,
            "local_vs_merged": self._plot_local_vs_merged,
            "local_vs_merged_windows": self._plot_local_vs_merged_windows,
            "sofar_local_vs_merged": self._plot_sofar_local_vs_merged,
            "label_quality": self._plot_label_quality,
            "batch_summary": self._plot_batch_summary,
        }[name](peer)

    # ---- JOINT charts ---------------------------------------------------- #
    def _window_closes(self, peer, events):
        """Window closes of one peer: [{window_num, alerts, timestamp,
        trained}] for every row of alert_uids.jsonl. The timestamp is a
        logged wall-clock time, never a position: the window's TRAIN_START
        in training_network.log (training starts at its close, same window
        counter), else slips.log's "Training window N closed" line for
        closes that trained nothing; None when neither log has it."""
        parser = self.parsers.get(peer)
        counts = parser.parse_alert_counts() if parser else {}
        if not counts:
            return []
        trained = {}
        for e in events:
            if e["event_type"] == "train":
                trained.setdefault(e["window_num"], e["timestamp"])
        missing = [w for w in counts if w not in trained]
        logged = parser.parse_close_times(missing) if missing else {}
        return [{"window_num": w, "alerts": counts[w], "trained": w in trained,
                 "timestamp": trained.get(w) or logged.get(w)}
                for w in sorted(counts)]

    def _timeline_data(self):
        """Events and window closes of every peer + the ONE time origin
        shared by the joint and the per-peer timelines."""
        events = {p: self.parsers[p].parse_timeline() for p in self.peers}
        closes = {p: self._window_closes(p, events[p]) for p in self.peers}
        start, xlabel = self._timeline_origin(events, closes)
        return events, closes, start, xlabel

    def _timeline_origin(self, per_peer, closes=None):
        """ONE time origin for every timeline (joint and per peer) and the
        phase lines: the experiment anchor when known (converted to UTC, the
        containers' log clock), else the first window close of any peer
        (a TRAIN_START is logged at its window's close)."""
        if self.anchor:
            a = self.anchor
            if a.tzinfo is not None:
                a = a.astimezone(timezone.utc).replace(tzinfo=None)
            return a, "minutes since experiment start"
        stamps = [e["timestamp"] for evs in per_peer.values() for e in evs
                  if e["event_type"] in ("train", "merge")]
        stamps += [c["timestamp"] for cs in (closes or {}).values() for c in cs
                   if c["timestamp"] is not None]
        stamps = stamps or [e["timestamp"] for evs in per_peer.values() for e in evs]
        return (min(stamps) if stamps else None), "minutes since first window close"

    @staticmethod
    def _timeline_xlim(ax, per_peer, start, closes=None):
        """Same x range on the joint and the per-peer timelines."""
        stamps = [e["timestamp"] for evs in per_peer.values() for e in evs]
        stamps += [c["timestamp"] for cs in (closes or {}).values() for c in cs
                   if c["timestamp"] is not None]
        mins = [(t - start).total_seconds() / 60.0 for t in stamps]
        if mins:
            lo, hi = min(0.0, min(mins)), max(mins)
            pad = max(0.5, 0.03 * (hi - lo))
            ax.set_xlim(lo - pad, hi + pad)

    def _timeline_lanes(self, ax, events, start, legend_once, big=False,
                        closes=()):
        """Lanes: merge (0), training (1), alert (2, only when the log has
        ALERT lines - the current module writes none, and an empty lane
        would read as 'no alerts'). Training dots carry their window above
        and the alerts counted at that window close below; closes that
        trained nothing get a small hollow dot. Returns whether any alert
        count was drawn."""
        def mins(t):
            return (t - start).total_seconds() / 60.0

        lanes = ["merge", "training"]
        if any(e["event_type"] == "alert" for e in events):
            lanes.append("alert")
        y = {name: i for i, name in enumerate(lanes)}
        for name in lanes:
            ax.axhline(y[name], color="#c8c8c8", linewidth=1.2, zorder=1)

        def once(key, text):
            if key in legend_once:
                return None
            legend_once.add(key)
            return text

        tr = [e for e in events if e["event_type"] == "train"]
        mg = [e for e in events if e["event_type"] == "merge"]
        al = [e for e in events if e["event_type"] == "alert"]
        s = 1.4 if big else 1.0
        fs = 7.5 * (1.1 if big else 1.0)
        if tr:
            ax.scatter([mins(e["timestamp"]) for e in tr], [y["training"]] * len(tr),
                       s=60 * s, c="gold", marker="o", edgecolors="black",
                       linewidths=0.8, zorder=5, label=once("tr", "training"))
            for e in tr:
                ax.annotate(self._label(e.get("window_type", "window"),
                                        e.get("window_num", 0)),
                            (mins(e["timestamp"]), y["training"]),
                            textcoords="offset points", xytext=(0, 8 * s),
                            ha="center", va="bottom", fontsize=fs)
        timed = [c for c in closes if c["timestamp"] is not None]
        idle = [c for c in timed if not c["trained"]]
        if idle:
            ax.scatter([mins(c["timestamp"]) for c in idle], [y["training"]] * len(idle),
                       s=26 * s, facecolors="white", edgecolors="#8a8a8a",
                       linewidths=1.0, zorder=4,
                       label=once("idle", "window close, no training"))
            for c in idle:
                ax.annotate(f"w{c['window_num']}", (mins(c["timestamp"]), y["training"]),
                            textcoords="offset points", xytext=(0, 8 * s),
                            ha="center", va="bottom", fontsize=fs, color="#8a8a8a")
        for c in timed:
            ax.annotate(str(c["alerts"]), (mins(c["timestamp"]), y["training"]),
                        textcoords="offset points", xytext=(0, -7.5 * s),
                        ha="center", va="top", fontsize=fs, zorder=6,
                        color=ALERT_COLOR if c["alerts"] else "#a0a0a0",
                        fontweight="bold" if c["alerts"] else "normal",
                        gid=f"alerts-w{c['window_num']}")
        if mg:
            ax.scatter([mins(e["timestamp"]) for e in mg], [y["merge"]] * len(mg),
                       s=55 * s, c="#00b7c7", marker="X", edgecolors="black",
                       linewidths=0.7, zorder=5, label=once("mg", "merge"))
        if al:
            ax.scatter([mins(e["timestamp"]) for e in al], [y["alert"]] * len(al),
                       s=70 * s, c="darkred", marker="v", edgecolors="black",
                       linewidths=0.7, zorder=5, label=once("al", "alert"))
        untimed = len(closes) - len(timed)
        if untimed:
            ax.text(0.998, 0.03, f"{untimed} window close{'s' if untimed > 1 else ''}"
                    " without a logged timestamp not shown", transform=ax.transAxes,
                    ha="right", va="bottom", fontsize=7.5, color="#8a8a8a")
        self._phase_lines(ax, legend_once)
        ax.set_yticks(range(len(lanes)))
        ax.set_yticklabels(lanes, fontsize=9)
        ax.set_ylim(-0.6, len(lanes) - 0.25)
        ax.grid(True, alpha=0.3, axis="x")
        return bool(timed)

    @staticmethod
    def _alert_count_handle():
        return Line2D([], [], linestyle="none", marker="$n$", color=ALERT_COLOR,
                      markersize=8, label="alerts at window close")

    def _plot_timeline(self):
        """All peers (rows): training and merge lanes per peer on one shared
        wall-clock axis, window labels on the training dots, the alerts
        counted at each window close under them, attack phase lines."""
        per_peer, closes, start, xlabel = self._timeline_data()
        if not any(per_peer.values()) and not any(closes.values()):
            return self._gated_fig(self._title("training and merge timeline"),
                                   ["no timeline events yet"])
        rows = max(1, len(self.peers))
        fig, axes = plt.subplots(rows, 1, figsize=(14, 1.2 + 1.85 * rows),
                                 sharex=True, squeeze=False, layout="constrained")
        legend_once, counted = set(), False
        for pi, peer in enumerate(self.peers):
            ax = axes[pi][0]
            counted |= self._timeline_lanes(ax, per_peer[peer], start, legend_once,
                                            closes=closes[peer])
            ax.set_title(peer, fontsize=10.5, loc="left")
        self._timeline_xlim(axes[-1][0], per_peer, start, closes)
        axes[-1][0].set_xlabel(xlabel, fontsize=11)
        handles = [h for ax in axes[:, 0]
                   for h, lbl in zip(*ax.get_legend_handles_labels()) if lbl]
        if counted:
            handles.append(self._alert_count_handle())
        self._top_legend(axes[0][0], handles)
        self._suptitle(fig, "training and merge timeline")
        return fig

    def _window_close_rows(self, parser):
        """comp_test_gt rows: at each window's finalize, the test-time
        predictions on that window's flows vs GT, made by whichever model was
        serving. Returns (rows, window numbers scored by the local model).

        comp_merged_test_gt repeats exactly the rows written while the merged
        model served, so they are a suffix of comp_test_gt; the rows before
        it were scored by the local model (before the first merge). The set
        is empty when that cannot be established."""
        rows = parser.parse_comp_windowed("comp_test_gt.log", "vs GT")
        merged = parser.parse_comp_windowed("comp_merged_test_gt.log", "vs GT")
        if not rows:
            return merged, set()
        k = len(rows) - len(merged)
        has_merged_log = (parser.federated_path / "comp_merged_test_gt.log").is_file()
        if k < 0 or not has_merged_log:
            return rows, set()

        def conf(e):
            return (e["n"], e["tp"], e["fp"], e["tn"], e["fn"])
        if any(conf(a) != conf(b) for a, b in zip(rows[k:], merged)):
            return rows, set()
        return rows, {e["window_num"] for e in rows[:k]}

    def _detection_axes(self, ax, rows, local_served, wins):
        """One window-close panel: Acc/F1/MCC/FPR/FNR vs window, local-model
        windows shaded."""
        xs = [e["window_num"] for e in rows]
        wins.update(xs)
        for w in sorted(local_served):
            ax.axvspan(w - 0.5, w + 0.5, color=LOCAL_SERVING, zorder=0, linewidth=0)
        for metric in DETECTION_METRICS:
            self._series(ax, xs, [e.get(metric) for e in rows], metric,
                         lw=2.0, ms=4.5,
                         undef=[(metric in e.get("_undef", ())) for e in rows])
        ax.axhline(0, color="#999999", linewidth=0.8, zorder=1)
        ax.set_ylim(*SIGNED_YLIM)
        ax.grid(True, alpha=0.3)

    def _detection_handles(self, any_local):
        handles = [self._metric_handle(m) for m in DETECTION_METRICS]
        if any_local:
            handles += [Patch(facecolor=LOCAL_SERVING, edgecolor="#bbbbbb",
                              label="local model"),
                        Patch(facecolor="white", edgecolor="#bbbbbb",
                              label="merged model")]
        return handles + [self._undef_handle()]

    def _plot_joint_metrics(self):
        """Detection per finalized window, one row per peer: the window-close
        predictions vs GT (Acc, F1, MCC, FPR, FNR) of whichever model served,
        windows scored by the local model (before the first merge) shaded."""
        n = max(1, len(self.peers))
        fig, axes = plt.subplots(n, 1, figsize=(13, 1.4 + 2.8 * n),
                                 squeeze=False, sharex=True, layout="constrained")
        kept, any_local, wins = False, False, set()
        for row, peer in enumerate(self.peers):
            ax = axes[row][0]
            rows, local_served = self._window_close_rows(self.parsers[peer])
            if not rows:
                ax.set_title(f"{peer} · no data", fontsize=10.5, loc="left")
                continue
            kept = True
            any_local = any_local or bool(local_served)
            self._detection_axes(ax, rows, local_served, wins)
            ax.set_title(peer, fontsize=11, loc="left")
            ax.set_ylabel("score", fontsize=10)
        if not kept:
            plt.close(fig)
            return self._gated_fig(
                self._title("detection per window"),
                ["no comp_test_gt rows yet: first finalized window pending"])
        self._window_ticks(axes[-1][0], wins)
        axes[-1][0].set_xlabel("window", fontsize=11)
        self._top_legend(axes[0][0], self._detection_handles(any_local))
        self._suptitle(fig, "detection per window")
        return fig

    def _peer_window_grid(self, series, cells, ylabel, note_cell=None):
        """2x3 small multiples, one line per peer (colour = peer), x =
        window. ``series`` = [(peer index, peer, xs, {key: values},
        {key: undefined flags})]; ``cells`` = 5 or 6 keys (a metric of
        METRIC_STYLE or "loss"); the 6th cell holds ``note_cell`` text when
        only 5 are given. Returns (fig, window numbers)."""
        fig, axes = plt.subplots(2, 3, figsize=(17, 8.2), sharex=True,
                                 layout="constrained")
        wins = set()
        for _, _, xs, _, _ in series:
            wins.update(xs)
        for k, ax in enumerate(axes.flat):
            if k >= len(cells):
                ax.axis("off")
                if note_cell:
                    ax.text(0.5, 0.5, note_cell, ha="center", va="center",
                            transform=ax.transAxes, fontsize=10.5, color="#666666")
                continue
            key = cells[k]
            for i, _peer, xs, vals, undefs in series:
                color = PEER_PALETTE[i % len(PEER_PALETTE)]
                metric = key if key in METRIC_STYLE else "acc"
                self._series(ax, xs, vals[key], metric, label=_peer, color=color,
                             ls="-", mk="o", lw=2.0, ms=4.5, undef=undefs.get(key))
            if key == "loss":
                ax.set_title("final loss", fontsize=12)
                ax.set_ylim(bottom=0)
            else:
                ax.set_title(METRIC_STYLE[key]["label"], fontsize=12)
                if key == "mcc":
                    ax.set_ylim(*MCC_YLIM)
                    ax.axhline(0, color="#999999", linewidth=0.8, zorder=1)
                else:
                    ax.set_ylim(*SCORE_YLIM)
            ax.grid(True, alpha=0.3)
            if k % 3 == 0:
                ax.set_ylabel(ylabel, fontsize=10.5)
            if k >= 3 or k + 3 >= len(cells):
                ax.set_xlabel("window", fontsize=10.5)
                ax.tick_params(labelbottom=True)
            self._window_ticks(ax, wins)
        handles = [Line2D([], [], color=PEER_PALETTE[i % len(PEER_PALETTE)],
                          marker="o", linewidth=2, label=peer)
                   for i, peer, _, _, _ in series]
        handles.append(self._undef_handle())
        if len(cells) < 6 and not note_cell:
            axes.flat[5].legend(handles=handles, loc="center", frameon=False,
                                fontsize=12, handlelength=3)
        else:
            self._bottom_legend(fig, handles)
        return fig, wins

    def _plot_local_training(self):
        """End of each local training, one line per peer: the final batch
        line of local_train.log = the freshly trained local model (full
        training, before the head fine-tune) on its own batch vs labels -
        Acc, F1, MCC, FPR, FNR - and the final loss, per window."""
        series = []
        for i, peer in enumerate(self.peers):
            ev = [e for e in self.parsers[peer].parse_local_train()
                  if e["tp"] is not None]
            if not ev:
                continue
            xs = [e["window_num"] for e in ev]
            vals = {k: [] for k in (*DETECTION_METRICS, "loss")}
            undefs = {k: [] for k in DETECTION_METRICS}
            for e in ev:
                r, undef = rates_mark(e["tp"], e["fp"], e["tn"], e["fn"])
                r["acc"] = e["final_acc"]
                for k in DETECTION_METRICS:
                    vals[k].append(r[k])
                    undefs[k].append(k in undef)
                vals["loss"].append(e["final_loss"])
            series.append((i, peer, xs, vals, undefs))
        if not series:
            return self._gated_fig(self._title("local training per window"),
                                   ["no completed training runs yet"])
        fig, _ = self._peer_window_grid(series, [*DETECTION_METRICS, "loss"],
                                        "end of training, vs labels")
        self._suptitle(fig, "local training per window")
        return fig

    def _plot_training_merged_rounds(self):
        """The suite's epoch-level view (stitched per window): per peer
        (rows), every window's slot holds the full local run (epochs 1..15),
        then the head fine-tune of BOTH models in the same x range (16..20):
        local head and merged head. Slots are keyed by window
        (merges mapped to the model version they merge), so a window lines up
        across rows; run-end markers = local head batch F1/FPR/FNR vs labels,
        diamond = merged final loss."""
        present = [p for p in self.peers if p in self.parsers]
        if not present:
            return plt.subplots()[0]
        c_full, c_head, c_merged = (STAGE_COLORS["local"], STAGE_COLORS["head"],
                                    STAGE_COLORS["merged"])
        data = {}
        for peer in present:
            parser = self.parsers[peer]

            def ok(e):
                return e.get("final_loss") is not None and e.get("epochs")
            fulls = {e["window_num"]: e for e in parser.parse_local_train() if ok(e)}
            heads = {e["window_num"]: e for e in parser.parse_local_head_train() if ok(e)}
            conv = self._merge_versions(peer)
            merges = {}
            for e in parser.parse_merged_train():
                if ok(e):
                    w = conv(e["window_num"])
                    merges.setdefault(e["window_num"] if w is None else w, e)
            if merges:
                data[peer] = (fulls, heads, merges)
        if not data:
            return self._gated_fig(self._title("training epochs, local vs merged"),
                                   ["no federated merges completed yet"])
        wins = sorted({w for f, h, m in data.values() for w in (*f, *h, *m)})
        nfull = max([len(e["epochs"]) for f, _, _ in data.values() for e in f.values()] or [1])
        nhead = max([len(e["epochs"]) for _, h, m in data.values()
                     for e in (*h.values(), *m.values())] or [1])
        pitch = nfull + nhead + 2
        w0 = wins[0]

        def base(w):
            return (w - w0) * pitch

        n = len(present)
        fig, axes = plt.subplots(n, 1, figsize=(15, 1.4 + 3.1 * n),
                                 squeeze=False, sharex=True, layout="constrained")
        for row, peer in enumerate(present):
            axm = axes[row][0]
            if peer not in data:
                axm.set_title(f"{peer} · no merges yet", fontsize=10, loc="left")
                continue
            axl = axm.twinx()
            fulls, heads, merges = data[peer]
            for w in sorted(set(fulls) | set(heads) | set(merges)):
                b = base(w)
                end_x = b + nfull + nhead - 1
                if w in fulls:
                    ep = fulls[w]["epochs"]
                    xs = [b + j for j in range(len(ep))]
                    axm.plot(xs, [q["acc"] for q in ep], "o-", color=c_full,
                             linewidth=1.5, markersize=3, zorder=3)
                    axl.plot(xs, [q["loss"] for q in ep], "--", color=c_full,
                             linewidth=1.0, alpha=0.5)
                if w in heads:
                    he = heads[w]
                    xs = [b + nfull + j for j in range(len(he["epochs"]))]
                    axm.plot(xs, [q["acc"] for q in he["epochs"]], "s-",
                             color=c_head, linewidth=1.8, markersize=4, zorder=4)
                    axl.plot(xs, [q["loss"] for q in he["epochs"]], "--",
                             color=c_head, linewidth=1.0, alpha=0.5)
                    vals, undef = rates_mark(he["tp"], he["fp"], he["tn"], he["fn"])
                    for metric in ("f1", "fpr", "fnr"):
                        if vals.get(metric) is None:
                            continue
                        st = METRIC_STYLE[metric]
                        axm.plot(end_x + 0.6, vals[metric], st["mk"], color=st["color"],
                                 markersize=7, markeredgewidth=1.3,
                                 markeredgecolor="black", zorder=6,
                                 markerfacecolor=("none" if metric in undef
                                                  else st["color"]))
                if w in merges:
                    me = merges[w]
                    xs = [b + nfull + j for j in range(len(me["epochs"]))]
                    axm.plot(xs, [q["acc"] for q in me["epochs"]], "D-",
                             color=c_merged, linewidth=2.0, markersize=4.5,
                             markerfacecolor="none", zorder=5)
                    axl.plot(xs, [q["loss"] for q in me["epochs"]], "--",
                             color=c_merged, linewidth=1.1, alpha=0.6)
                    axl.plot(xs[-1], me["final_loss"], "D", color=c_merged,
                             markersize=7.5, markeredgecolor="black",
                             markeredgewidth=0.7, zorder=6)
            for w in wins[1:]:
                axm.axvline(base(w) - 1.5, color="#bbbbbb", linestyle=":", linewidth=1.0)
            axm.set_title(peer, fontsize=11, loc="left")
            axm.set_ylim(*SCORE_YLIM)
            axl.set_ylim(bottom=0)
            axm.set_ylabel("score vs labels", fontsize=10)
            axl.set_ylabel("loss", fontsize=10)
            axm.grid(True, alpha=0.25)
        last = axes[-1][0]
        last.set_xticks([base(w) + (nfull + nhead - 1) / 2 for w in wins])
        last.set_xticklabels([f"w{w}" for w in wins], fontsize=9.5)
        last.set_xlim(-1.5, base(wins[-1]) + nfull + nhead + 1)
        last.set_xlabel(f"epoch (1–{nfull} local, {nfull + 1}–{nfull + nhead} "
                        "head fine-tune)", fontsize=11)
        handles = [Line2D([], [], color=c_full, marker="o", markersize=3.5, label="local, full"),
                   Line2D([], [], color=c_head, marker="s", markersize=4.5, label="local, head"),
                   Line2D([], [], color=c_merged, marker="D", markersize=4.5,
                          markerfacecolor="none", linewidth=2.0, label="merged, head"),
                   Line2D([], [], color=NEUTRAL, linestyle="--", label="loss"),
                   Line2D([], [], color=c_merged, marker="D", linestyle="none",
                          markeredgecolor="black", label="merged final loss")]
        handles += [self._metric_handle(m, linestyle="none", markeredgecolor="black",
                                        markersize=7, label=f"local head {METRIC_STYLE[m]['label']}")
                    for m in ("f1", "fpr", "fnr")]
        handles.append(self._undef_handle())
        self._top_legend(axes[0][0], handles, ncols=5)
        self._suptitle(fig, "training epochs, local vs merged")
        return fig

    def _plot_cumulative_labels(self):
        """Labeled vs GT, cumulative per window, colour = peer: the flows of
        each finalized window counted by their label (solid) and by GT
        (dotted), both from that window's comp_inferred_gt row (labels vs
        GT of the same flows). Malicious left, benign right (own y scale).
        Where undersampling trained fewer flows than were labeled, the
        trained counts (local_train.log batch line) add a dash-dot line."""
        fig, axes = plt.subplots(1, 2, figsize=(15, 5.8), sharex=True,
                                 layout="constrained")
        kept, wins, handles, any_trained = False, set(), [], False
        for i, peer in enumerate(self.peers):
            parser = self.parsers[peer]
            rows = parser.parse_comp_windowed("comp_inferred_gt.log", "labels vs GT")
            batches = {e["window_num"]: e for e in parser.parse_label_summary()}
            if not rows and not batches:
                continue
            kept = True
            color = PEER_PALETTE[i % len(PEER_PALETTE)]
            handles.append(Line2D([], [], color=color, linewidth=2.5, label=peer))
            bx = sorted(batches)
            trained = {"mal": [batches[w]["batch_mal"] or 0 for w in bx],
                       "ben": [batches[w]["batch_ben"] or 0 for w in bx]}
            if rows:
                xs = [e["window_num"] for e in rows]
                labeled = {"mal": [e["pred_mal"] for e in rows],
                           "ben": [e["pred_ben"] for e in rows]}
                gt = {"mal": [e["truth_mal"] for e in rows],
                      "ben": [e["truth_ben"] for e in rows]}
                by_w = {e["window_num"]: e for e in rows}
                undersampled = any(
                    w in by_w and ((batches[w]["batch_mal"], batches[w]["batch_ben"])
                                   != (by_w[w]["pred_mal"], by_w[w]["pred_ben"]))
                    for w in bx)
            else:  # runs without comp_inferred_gt: the trained batch only
                xs, labeled, gt, undersampled = bx, trained, None, False
            wins.update(xs)
            for ax, cls in zip(axes, ("mal", "ben")):
                ax.plot(xs, np.cumsum(labeled[cls]), "-", color=color, linewidth=2.0,
                        marker="o", markersize=4, zorder=3, label=f"{peer} labeled")
                if gt is not None:
                    ax.plot(xs, np.cumsum(gt[cls]), ":", color=color, linewidth=2.6,
                            zorder=4, label=f"{peer} GT")
                if undersampled:
                    ax.plot(bx, np.cumsum(trained[cls]), "-.", color=color,
                            linewidth=1.3, alpha=0.75, zorder=2,
                            label=f"{peer} trained")
            any_trained |= undersampled
        if not kept:
            plt.close(fig)
            return self._gated_fig(self._title("labeled vs GT, cumulative"),
                                   ["no labeled windows yet"])
        for ax, title in zip(axes, ("malicious", "benign")):
            ax.set_title(title, fontsize=12)
            ax.set_xlabel("window", fontsize=11)
            ax.set_ylim(bottom=0)
            ax.grid(True, alpha=0.3)
            self._window_ticks(ax, wins)
        axes[0].set_ylabel("flows of finalized windows, cumulative", fontsize=11)
        handles += [Line2D([], [], color=NEUTRAL, linestyle="-", marker="o",
                           markersize=4, linewidth=2.0, label="labeled"),
                    Line2D([], [], color=NEUTRAL, linestyle=":", linewidth=2.6,
                           label="GT")]
        if any_trained:
            handles.append(Line2D([], [], color=NEUTRAL, linestyle="-.", linewidth=1.3,
                                  label="trained (after undersampling)"))
        self._bottom_legend(fig, handles)
        self._suptitle(fig, "labeled vs GT, cumulative", "all flows")
        return fig

    def _paired_spans(self, parser, scope="all"):
        """[(window number, local conf, merged conf)] for the model versions
        tested by BOTH streams of one flow scope - paired by window label,
        never by list position (either stream can have leading spans the
        other lacks), headerless local rows recovered as in
        ``_version_streams``. Pairs where both sides are perfect-benign
        (tp+fp+fn == 0) are dropped, as overall_score does."""
        streams = self._version_streams(parser, scope)

        def final(rows):
            last = rows[-1]
            return (last["tp"], last["fp"], last["tn"], last["fn"])
        loc = {w: final(r) for w, r in streams["local"].items()}
        mer = {w: final(r) for w, r in streams["merged"].items()}

        def silent(c):
            return c[0] + c[1] + c[3] == 0
        return [(w, loc[w], mer[w]) for w in sorted(loc)
                if w in mer and not (silent(loc[w]) and silent(mer[w]))]

    def _local_merged_grid(self, data, ylabel, label_prefix="", kinds=("local", "merged"),
                           styles=STREAM_STYLE, xlabel="model version",
                           conn_note="no conn-only test logs\nin this run", note=None):
        """2x3 small multiples shared by the per-version local-vs-merged
        charts: Acc, F1, MCC · all flows / FPR, FNR · all flows, MCC · conn
        only. ``data[scope][kind]`` = [(window number, rates, undefined
        set)]; ``kinds`` are drawn in order with ``styles[kind]``; ``note``
        closes the legend row as a text-only (italic) entry."""
        fig, axes = plt.subplots(2, 3, figsize=(17, 8.4), layout="constrained")
        for r, c, metric, scope in LVM_CELLS:
            ax = axes[r][c]
            series = data.get(scope) or {}
            if not any(series.get(kind) for kind in kinds):
                ax.axis("off")
                if scope == "conn":
                    ax.text(0.5, 0.5, conn_note,
                            ha="center", va="center", transform=ax.transAxes,
                            fontsize=10.5, color="#888888")
                continue
            wins = set()
            for kind in kinds:
                pts = series.get(kind) or []
                if not pts:
                    continue
                st = styles[kind]
                wins.update(w for w, _, _ in pts)
                self._series(ax, [w for w, _, _ in pts],
                             [rr.get(metric) for _, rr, _ in pts], metric,
                             label=f"{label_prefix}{kind}", color=st["color"],
                             ls=st["ls"], mk=st["mk"], lw=2.0, ms=5,
                             undef=[(metric in u) for _, _, u in pts])
            self._window_ticks(ax, wins)
            scope_name = "conn only" if scope == "conn" else "all flows"
            ax.set_title(f"{METRIC_STYLE[metric]['label']} · {scope_name}", fontsize=12)
            if metric == "mcc":
                ax.set_ylim(*MCC_YLIM)
                ax.axhline(0, color="#999999", linewidth=0.8, zorder=1)
            else:
                ax.set_ylim(*SCORE_YLIM)
            ax.grid(True, alpha=0.3)
            ax.set_xlabel(xlabel, fontsize=10.5)
            if c == 0:
                ax.set_ylabel(ylabel, fontsize=10.5)
        handles = [self._stream_handle(k, f"{label_prefix}{k}", style=styles[k])
                   for k in kinds] + [self._undef_handle()]
        if note:
            handles.append(Line2D([], [], linestyle="none", label=note))
        self._bottom_legend(fig, handles, fontsize=11)
        if note:
            fig.legends[-1].get_texts()[-1].set_style("italic")
        return fig

    def _plot_fleet_local_vs_merged(self):
        """Cross-peer local vs merged per model version: each peer's paired
        spans (window label) pooled over peers per window (fleet micro) -
        Acc/F1/MCC/FPR/FNR on all flows, MCC on conn only."""
        data = {}
        for scope in TEST_SCOPES:
            pooled = {}
            for peer in self.peers:
                parser = self.parsers.get(peer)
                if parser is None:
                    continue
                for w, lc, mc in self._paired_spans(parser, scope):
                    acc = pooled.setdefault(w, {"local": [0, 0, 0, 0],
                                                "merged": [0, 0, 0, 0]})
                    for side, conf in (("local", lc), ("merged", mc)):
                        for j in range(4):
                            acc[side][j] += conf[j]
            data[scope] = {kind: [] for kind in ("local", "merged")}
            for w in sorted(pooled):
                for kind in ("local", "merged"):
                    tp, fp, tn, fn = pooled[w][kind]
                    r, undef = rates_mark(tp, fp, tn, fn)
                    tot = tp + fp + tn + fn
                    r["acc"] = (tp + tn) / tot if tot else 0.0
                    data[scope][kind].append((w, r, undef))
        if not data["all"]["local"] and not data["conn"]["local"]:
            return self._gated_fig(
                self._title("fleet local vs merged per model version"),
                ["no model version tested by both streams on any peer yet"])
        fig = self._local_merged_grid(data, "pooled over peers", label_prefix="fleet ")
        self._suptitle(fig, "fleet local vs merged per model version")
        return fig

    def _plot_cumulative_accuracy(self):
        """Local model vs its training labels at the end of each training
        run, confusion accumulated over windows: Acc, F1, MCC, FPR, FNR per
        peer."""
        series = []
        for i, peer in enumerate(self.peers):
            events = [e for e in self.parsers[peer].parse_local_train()
                      if e["tp"] is not None]
            if not events:
                continue
            ct = cf = ctn = cfn = 0
            xs = []
            vals = {m: [] for m in DETECTION_METRICS}
            undefs = {m: [] for m in DETECTION_METRICS}
            for e in events:
                ct += e["tp"]; cf += e["fp"]; ctn += e["tn"]; cfn += e["fn"]
                r, undef = rates_mark(ct, cf, ctn, cfn)
                tot = ct + cf + ctn + cfn
                r["acc"] = (ct + ctn) / tot if tot else 0.0
                xs.append(e["window_num"])
                for m in vals:
                    vals[m].append(r[m])
                    undefs[m].append(m in undef)
            series.append((i, peer, xs, vals, undefs))
        if not series:
            return self._gated_fig(self._title("local model vs labels, cumulative"),
                                   ["no finished training batches yet"])
        fig, _ = self._peer_window_grid(series, DETECTION_METRICS,
                                        "vs labels, cumulative")
        self._suptitle(fig, "local model vs labels, cumulative")
        return fig

    def _plot_merging_distances(self):
        """Per peer (rows): L2 distance of the fc1 layer between the peer's
        local model and each received peer local model, and its merged
        model, per model version (merge mapped to the window it merges)."""
        present = [p for p in self.peers if p in self.parsers]
        if not present:
            return plt.subplots()[0]
        target_color = {p: PEER_PALETTE[i % len(PEER_PALETTE)]
                        for i, p in enumerate(self.peers)}
        n = len(present)
        fig, axes = plt.subplots(n, 1, figsize=(14, 1.3 + 2.8 * n),
                                 squeeze=False, sharex=True, layout="constrained")
        kept_any, wins, labels_seen = False, set(), set()
        for row, host in enumerate(present):
            ax = axes[row][0]
            merges = self.parsers[host].parse_merging_data()
            if not merges:
                ax.set_title(f"from {host} · no merges yet", fontsize=10, loc="left")
                continue
            kept_any = True
            conv = self._merge_versions(host)

            def ver(mn):
                w = conv(mn)
                return mn if w is None else w
            for target in self.peers:
                if target == host:
                    continue
                xs, ys = [], []
                for m in merges:
                    rec = next((pt for pt in m["peers"] if pt["peer"] == target), None)
                    if rec is not None and rec.get("l2_dist") is not None:
                        xs.append(ver(m["merge_num"]))
                        ys.append(rec["l2_dist"])
                if ys:
                    ax.plot(xs, ys, "-", color=target_color[target], linewidth=2.0,
                            marker="o", markersize=4, zorder=3)
                    wins.update(xs)
                    labels_seen.add(target)
            mvo = [(ver(m["merge_num"]), m["merged_vs_own"]["l2_dist"])
                   for m in merges if m.get("merged_vs_own")
                   and m["merged_vs_own"].get("l2_dist") is not None]
            if mvo:
                ax.plot([x for x, _ in mvo], [y for _, y in mvo], "-", color="#333333",
                        linewidth=2.2, marker="s", markersize=4.5, zorder=4)
                wins.update(x for x, _ in mvo)
                labels_seen.add("merged")
            ax.set_title(f"from {host}", fontsize=11, loc="left")
            ax.set_ylabel("L2 distance (fc1)", fontsize=10)
            ax.set_ylim(bottom=0)
            ax.grid(True, alpha=0.25)
        if not kept_any:
            plt.close(fig)
            return self._gated_fig(self._title("fc1 distance from local"),
                                   ["no merges logged yet"])
        self._window_ticks(axes[-1][0], wins)
        axes[-1][0].set_xlabel("model version", fontsize=11)
        handles = [Line2D([], [], color=target_color[p], marker="o", linewidth=2,
                          label=f"{p} local") for p in self.peers if p in labels_seen]
        if "merged" in labels_seen:
            handles.append(Line2D([], [], color="#333333", marker="s", linewidth=2.2,
                                  label="merged"))
        self._top_legend(axes[0][0], handles)
        self._suptitle(fig, "fc1 distance from local")
        return fig

    def _plot_finetune_undo(self):
        """Per peer (rows): share of the merge the two fine-tunes undo, per
        model version, from merging_data.log's "finetune" lines: 1 - (merged
        vs local after the fine-tunes) / (merged vs own model where they
        start), over all trainable weights."""
        present = [p for p in self.peers if p in self.parsers]
        rows = {p: [m for m in self.parsers[p].parse_merging_data()
                    if m.get("finetune")
                    and m["finetune"].get("undone") is not None
                    and np.isfinite(m["finetune"]["undone"])]
                for p in present}
        if not any(rows.values()):
            return self._gated_fig(self._title("fine-tune undo"),
                                   ["no fine-tune lines in merging_data.log",
                                    "(FL module without the fine-tune undo log)"])
        color = {p: PEER_PALETTE[i % len(PEER_PALETTE)]
                 for i, p in enumerate(self.peers)}
        n = len(present)
        fig, axes = plt.subplots(n, 1, figsize=(14, 1.3 + 2.8 * n),
                                 squeeze=False, sharex=True, layout="constrained")
        wins = set()
        for row, host in enumerate(present):
            ax = axes[row][0]
            ax.axhline(1.0, color="#999999", linewidth=1.0, linestyle="--", zorder=1)
            ax.axhline(0.0, color="#999999", linewidth=1.0, linestyle=":", zorder=1)
            merges = rows[host]
            if not merges:
                ax.set_title(f"{host} · no fine-tune lines", fontsize=10, loc="left")
                continue
            conv = self._merge_versions(host)
            xs = []
            for m in merges:
                w = conv(m["merge_num"])
                xs.append(m["merge_num"] if w is None else w)
            ys = [m["finetune"]["undone"] for m in merges]
            ax.plot(xs, ys, "-", color=color[host], linewidth=2.0, marker="o",
                    markersize=4, zorder=3)
            wins.update(xs)
            trained = any(m["finetune"].get("fc_trained") for m in merges)
            ax.set_title(f"{host} · fine-tune {'fc1 + head' if trained else 'head only'}",
                         fontsize=11, loc="left")
            ax.set_ylabel("share undone", fontsize=10)
            ax.set_ylim(min(-0.1, min(ys) - 0.05), max(1.1, max(ys) + 0.05))
            ax.grid(True, alpha=0.25)
        self._window_ticks(axes[-1][0], wins)
        axes[-1][0].set_xlabel("model version", fontsize=11)
        self._top_legend(axes[0][0], [
            Line2D([], [], color="#999999", linestyle="--",
                   label="1 = fine-tunes end on the same model"),
            Line2D([], [], color="#999999", linestyle=":",
                   label="0 = as far apart as the merge put them"),
        ])
        self._suptitle(fig, "fine-tune undo (1 = same model, 0 = merge kept)")
        return fig

    def _plot_weights_magnitude(self):
        """‖fc1‖₂ of each peer's local and merged model per model version,
        from the per-merge vector dumps. Colour = peer, line = model."""
        fig, ax = plt.subplots(figsize=(13, 6), layout="constrained")
        kept, wins, handles = False, set(), []
        for i, peer in enumerate(self.peers):
            snaps = self.parsers[peer].weight_snapshots()
            if not snaps:
                continue
            color = PEER_PALETTE[i % len(PEER_PALETTE)]
            conv = self._merge_versions(peer)
            mo, mm = [], []
            for mn, path in snaps:
                v = self.parsers[peer].load_vectors(path)
                x = conv(mn)
                x = mn if x is None else x
                if "own" in v:
                    mo.append((x, np.linalg.norm(v["own"])))
                if "merged" in v:
                    mm.append((x, np.linalg.norm(v["merged"])))
            if not (mo or mm):
                continue
            kept = True
            for series, ls, mk in ((mo, "-", "o"), (mm, "--", "s")):
                if series:
                    ax.plot([s[0] for s in series], [s[1] for s in series], ls,
                            color=color, linewidth=2, marker=mk, markersize=4.5,
                            zorder=3)
                    wins.update(s[0] for s in series)
            handles.append(Line2D([], [], color=color, linewidth=2.5, label=peer))
        if not kept:
            plt.close(fig)
            return self._gated_fig(
                self._title("fc1 weight norm"),
                ["needs per-merge weight vectors (patched FL module).",
                 "this plot activates automatically in runs that write",
                 "federated_network_module/weights/merge_XXXX.npz"])
        handles += [Line2D([], [], color=NEUTRAL, linestyle="-", marker="o",
                           label="local"),
                    Line2D([], [], color=NEUTRAL, linestyle="--", marker="s",
                           label="merged")]
        self._window_ticks(ax, wins)
        ax.set_xlabel("model version", fontsize=11)
        ax.set_ylabel("‖fc1‖₂", fontsize=11)
        ax.grid(True, alpha=0.3)
        self._top_legend(ax, handles)
        self._suptitle(fig, "fc1 weight norm")
        return fig

    def _plot_weights_correlation(self):
        """Pairwise cosine similarity of the peers' latest local fc1 vectors
        (lower triangle only: the matrix is symmetric, the diagonal is 1)."""
        latest = {}
        for peer in self.peers:
            snaps = self.parsers[peer].weight_snapshots()
            if not snaps:
                continue
            v = self.parsers[peer].load_vectors(snaps[-1][1])
            if "own" in v:
                w = self._merge_versions(peer)(snaps[-1][0])
                latest[peer] = (w, snaps[-1][0], v["own"])
        if len(latest) < 2:
            return self._gated_fig(
                self._title("fc1 cosine similarity"),
                ["needs per-merge weight vectors from at least 2 peers",
                 "(patched FL module writes weights/merge_XXXX.npz)"])
        peers = sorted(latest, key=_natural_key)
        rows, cols = peers[1:], peers[:-1]
        mat = np.full((len(rows), len(cols)), np.nan)
        for i, a in enumerate(rows):
            for j, b in enumerate(cols):
                if peers.index(b) >= peers.index(a):
                    continue
                va, vb = latest[a][2], latest[b][2]
                if va.size != vb.size:
                    continue
                na, nb = np.linalg.norm(va), np.linalg.norm(vb)
                mat[i, j] = float(np.dot(va, vb) / (na * nb)) if na and nb else 0.0
        fig, ax = plt.subplots(figsize=(1.9 * len(cols) + 3.2, 1.6 * len(rows) + 2.0),
                               layout="constrained")
        cmap = plt.get_cmap("Greens").copy()
        cmap.set_bad("white")
        im = ax.imshow(np.ma.masked_invalid(mat), cmap=cmap, vmin=0.0, vmax=1.0)
        ax.set_xticks(range(len(cols)))
        ax.set_yticks(range(len(rows)))
        ax.set_xticklabels(cols, fontsize=10)
        ax.set_yticklabels(rows, fontsize=10)
        for spine in ax.spines.values():
            spine.set_visible(False)
        for i in range(len(rows)):
            for j in range(len(cols)):
                if np.isnan(mat[i, j]):
                    continue
                val = mat[i, j]
                ax.text(j, i, f"{val:.3f}", ha="center", va="center",
                        fontsize=11, fontweight="bold",
                        color="white" if val > 0.6 else "black")
        cb = fig.colorbar(im, ax=ax, shrink=0.85)
        cb.set_label("cosine similarity", fontsize=10)
        known = all(w is not None for w, _, _ in latest.values())
        vers = [(w if known else mn) for w, mn, _ in latest.values()]
        lo, hi = min(vers), max(vers)
        if known:
            span = f"w{lo}" if lo == hi else f"w{lo}–w{hi}"
        else:
            span = f"merge {lo}" if lo == hi else f"merge {lo}–{hi}"
        self._suptitle(fig, "fc1 cosine similarity", span)
        return fig

    def _plot_weights_pca(self):
        """3D PCA of each peer's fc1 trajectory over model versions: local
        path (blues) and merged path (reds), points labelled w<N>, a thin
        connector from each local version to its merged version. The PCA
        basis is fitted per peer (panels are not comparable)."""
        present = [p for p in self.peers
                   if self.parsers[p].weight_snapshots()]
        if not present:
            return self._gated_fig(
                self._title("fc1 trajectory PCA"),
                ["needs per-merge weight vectors (patched FL module).",
                 "this plot activates automatically in runs that write",
                 "federated_network_module/weights/merge_XXXX.npz"])
        n = len(present)
        fig = plt.figure(figsize=(6.6 * n, 7.4))
        legend_once = set()

        def _once(key, text):
            if key in legend_once:
                return None
            legend_once.add(key)
            return text

        for col, peer in enumerate(present):
            ax = fig.add_subplot(1, n, col + 1, projection="3d")
            conv = self._merge_versions(peer)
            snaps = self.parsers[peer].weight_snapshots()
            own_pts, merged_pts = [], []
            for mn, path in snaps:
                v = self.parsers[peer].load_vectors(path)
                if "own" not in v:
                    continue
                w = conv(mn)
                tag = f"w{w}" if w is not None else f"merge {mn}"
                own_pts.append((mn, tag, v["own"]))
                if v.get("merged") is not None:
                    merged_pts.append((mn, tag, v["merged"]))
            if len(own_pts) < 2:
                ax.set_title(f"{peer} · fewer than 2 snapshots", fontsize=11)
                continue
            # PCA basis from the paths themselves only — no zero vector, no
            # foreign (received) peers in the basis.
            stack = np.vstack([p[2] for p in own_pts] + [p[2] for p in merged_pts])
            mean = stack.mean(axis=0)
            _, sv, vt = np.linalg.svd(stack - mean, full_matrices=False)
            comps = vt[:3]
            explained = (sv ** 2) / max(float((sv ** 2).sum()), 1e-12)
            # deterministic orientation: the local trajectory runs toward +axis
            t_vec = own_pts[-1][2] - own_pts[0][2]
            for c in range(comps.shape[0]):
                if np.dot(comps[c], t_vec) < 0:
                    comps[c] = -comps[c]

            def _proj(vec):
                return (vec - mean) @ comps.T

            mns = np.array([mn for mn, _, _ in own_pts], dtype=float)
            lo, hi = mns.min(), mns.max()
            # start the colour ramps at a visible shade, not near-white
            norm = plt.Normalize(lo - 0.45 * max(hi - lo, 1.0), hi if hi > lo else lo + 1)
            pts = np.array([_proj(vec) for _, _, vec in own_pts])
            ax.plot(pts[:, 0], pts[:, 1], pts[:, 2], color="#43618c",
                    linewidth=1.2, alpha=0.55, zorder=2)
            ax.scatter(pts[:, 0], pts[:, 1], pts[:, 2], c=mns, cmap="Blues",
                       norm=norm, s=46, depthshade=False, zorder=3)
            ax.scatter(*pts[0], marker="o", s=130, facecolors="none",
                       edgecolors="#1f4e79", linewidths=2.2, depthshade=False,
                       label=_once("ls", "local, first"), zorder=4)
            ax.scatter(*pts[-1], marker="*", s=240, c="#1f4e79",
                       edgecolors="black", linewidths=0.8, depthshade=False,
                       label=_once("le", "local, last"), zorder=4)
            for (_, tag, _), p in zip(own_pts, pts):
                ax.text(p[0], p[1], p[2], f" {tag}", fontsize=8, color="#1f4e79")
            if merged_pts:
                mpt = np.array([_proj(vec) for _, _, vec in merged_pts])
                mmns = np.array([mn for mn, _, _ in merged_pts], dtype=float)
                ax.plot(mpt[:, 0], mpt[:, 1], mpt[:, 2], color="#a01818",
                        linewidth=1.2, alpha=0.55, zorder=2)
                ax.scatter(mpt[:, 0], mpt[:, 1], mpt[:, 2], c=mmns, cmap="Reds",
                           norm=norm, s=46, marker="s", depthshade=False, zorder=3)
                ax.scatter(*mpt[0], marker="s", s=130, facecolors="none",
                           edgecolors="#8b0000", linewidths=2.2, depthshade=False,
                           label=_once("ms", "merged, first"), zorder=4)
                ax.scatter(*mpt[-1], marker="*", s=240, c="#8b0000",
                           edgecolors="black", linewidths=0.8, depthshade=False,
                           label=_once("me", "merged, last"), zorder=4)
                own_at = {mn: p for (mn, _, _), p in zip(own_pts, pts)}
                for (mn, _, _), mp in zip(merged_pts, mpt):
                    if mn in own_at:
                        lp = own_at[mn]
                        ax.plot([lp[0], mp[0]], [lp[1], mp[1]], [lp[2], mp[2]],
                                color="#999999", linewidth=0.9, linestyle=":",
                                label=_once("lm", "local → merged"), zorder=1)
            for k, setter in enumerate((ax.set_xlabel, ax.set_ylabel, ax.set_zlabel)):
                if k < len(explained):
                    setter(f"PC{k + 1} · {explained[k]:.0%}", fontsize=9, labelpad=4)
            ax.set_title(peer, fontsize=12)
        handles = [h for ax in fig.axes
                   for h, lbl in zip(*ax.get_legend_handles_labels()) if lbl]
        if handles:
            fig.legend(handles=handles, loc="lower center", ncols=len(handles),
                       fontsize=11, frameon=False, bbox_to_anchor=(0.5, 0.0))
        self._suptitle(fig, "fc1 trajectory PCA, per-peer basis")
        fig.tight_layout(rect=(0, 0.06, 0.96, 0.95))
        return fig

    # ---- PER-PEER charts ------------------------------------------------- #
    def _plot_peer_timeline(self, peer):
        """One peer's row of the joint timeline, larger: training and merge
        lanes plus the alerts counted at each window close, on the same
        time origin and x range as the joint timeline."""
        if peer not in self.parsers:
            return plt.subplots()[0]
        per_peer, closes, start, xlabel = self._timeline_data()
        if not per_peer[peer] and not closes[peer]:
            return self._gated_fig(self._title("training and merge timeline", peer),
                                   ["no timeline events yet for " + peer])
        fig, ax = plt.subplots(figsize=(14, 3.5), layout="constrained")
        counted = self._timeline_lanes(ax, per_peer[peer], start, set(), big=True,
                                       closes=closes[peer])
        self._timeline_xlim(ax, per_peer, start, closes)
        ax.set_xlabel(xlabel, fontsize=11)
        handles = [h for h, lbl in zip(*ax.get_legend_handles_labels()) if lbl]
        if counted:
            handles.append(self._alert_count_handle())
        self._top_legend(ax, handles)
        self._suptitle(fig, "training and merge timeline", peer)
        return fig

    def _plot_peer_metrics(self, peer):
        """Window-close scores of one peer: the test-time predictions on each
        finalized window's flows vs GT (detection) and vs the labels the
        window was trained with; windows scored by the local model (before
        the first merge) shaded."""
        if peer not in self.parsers:
            return plt.subplots()[0]
        parser = self.parsers[peer]
        gt_rows, local_served = self._window_close_rows(parser)
        lab_rows = parser.parse_comp_windowed("comp_test_inferred.log", "vs labels")
        if not gt_rows and not lab_rows:
            return self._gated_fig(
                self._title("predictions vs GT and labels", peer),
                ["no comp_* rows yet: first finalized window pending"])
        fig, axes = plt.subplots(1, 2, figsize=(15.5, 5.6), sharex=True,
                                 sharey=True, layout="constrained")
        wins = set()
        for ax, rows, title in ((axes[0], gt_rows, "vs GT"),
                                (axes[1], lab_rows, "vs labels")):
            if not rows:
                ax.set_title(f"{title} · no data", fontsize=12)
                continue
            self._detection_axes(ax, rows, local_served, wins)
            ax.set_title(title, fontsize=12)
            ax.set_xlabel("window", fontsize=11)
        for ax in axes:
            self._window_ticks(ax, wins)
        axes[0].set_ylabel("score", fontsize=11)
        self._bottom_legend(fig, self._detection_handles(bool(local_served)))
        self._suptitle(fig, "predictions vs GT and labels", peer)
        return fig

    @staticmethod
    def _version_marks(ax, spans, x_last, labels=True):
        """Dotted vertical at each model-version change; "w<N>" over each
        version's span on a top axis (labels too close together skipped)."""
        for k, (x0, _) in enumerate(spans):
            if k:
                ax.axvline(x0, color="#888888", linestyle=":", linewidth=1.1, zorder=1)
        if not (labels and spans):
            return
        ends = [x for x, _ in spans[1:]] + [x_last]
        centres = [((a + b) / 2, lbl) for (a, lbl), b in zip(spans, ends)]
        min_gap = 0.025 * max(x_last, 1)
        shown, last = [], None
        for x, lbl in centres:
            if last is None or x - last >= min_gap:
                shown.append((x, lbl))
                last = x
        sec = ax.secondary_xaxis("top")
        sec.set_xticks([x for x, _ in shown])
        sec.set_xticklabels([lbl for _, lbl in shown], fontsize=8, color="dimgray")
        sec.tick_params(length=0, pad=1.5)

    @staticmethod
    def _gap_handle():
        return Line2D([], [], linestyle="none", label="gap = undefined")

    def _running_scopes(self, parser):
        """Per flow scope with tested flows: the version-aligned layout and
        both streams' running series, plus the x ranges of versions only the
        local model was tested on (before the first merge)."""
        out = {}
        for scope in TEST_SCOPES:
            streams = self._version_streams(parser, scope)
            if not (streams["local"] or streams["merged"]):
                continue
            wins, starts, x_end = self._running_layout(streams)
            series = {kind: self._running_series(streams[kind], starts)
                      for kind in ("local", "merged") if streams[kind]}
            local_only = [(starts[w], starts[w] + streams["local"][w][-1]["flows"])
                          for w in wins
                          if w in streams["local"] and w not in streams["merged"]]
            out[scope] = {"wins": wins, "starts": starts, "x_end": x_end,
                          "series": series, "local_only": local_only}
        return out

    def _plot_local_vs_merged(self, peer):
        """Local vs merged model on the peer's own traffic: the running
        score since each model version started, over flows tested, on one
        version-aligned axis (the local and merged lines of a version share
        x). Every version of either stream is shown: versions tested by the
        local model only (before the first merge) are shaded. Acc, F1, MCC,
        FPR, FNR on all flows; MCC on conn only when the module logged it."""
        if peer not in self.parsers:
            return plt.subplots()[0]
        scopes = self._running_scopes(self.parsers[peer])
        if "all" not in scopes:
            return self._gated_fig(
                self._title("local vs merged, running score", peer),
                ["no tested flows yet for " + peer])
        fig, axes = plt.subplots(2, 3, figsize=(18, 8.8), layout="constrained")
        for r, c, metric, scope in LVM_CELLS:
            ax = axes[r][c]
            if scope != "conn" and (r, c) != (1, 0):
                ax.sharex(axes[1][0])
            sc = scopes.get(scope)
            if sc is None:
                ax.axis("off")
                ax.text(0.5, 0.5, "no conn-only test logs\nin this run",
                        ha="center", va="center", transform=ax.transAxes,
                        fontsize=10.5, color="#888888")
                continue
            for a, b in sc["local_only"]:
                ax.axvspan(a, b, color=LOCAL_SERVING, zorder=0, linewidth=0)
            for kind in ("local", "merged"):
                if kind not in sc["series"]:
                    continue
                xs, mets, undefs = sc["series"][kind]
                st = STREAM_STYLE[kind]
                self._flow_line(ax, xs, mets[metric], [u[metric] for u in undefs],
                                st["color"], st["ls"],
                                f"{METRIC_STYLE[metric]['label']} {kind}")
            self._version_marks(ax, [(sc["starts"][w], f"w{w}") for w in sc["wins"]],
                                sc["x_end"], labels=(r == 0 or scope == "conn"))
            scope_name = "conn only" if scope == "conn" else "all flows"
            ax.set_title(f"{METRIC_STYLE[metric]['label']} · {scope_name}", fontsize=12)
            if metric == "mcc":
                ax.set_ylim(*MCC_YLIM)
                ax.axhline(0, color="#999999", linewidth=0.8, zorder=1)
            else:
                ax.set_ylim(*SCORE_YLIM)
            ax.set_xlim(0, max(sc["x_end"] * 1.01, 1))
            ax.grid(True, alpha=0.3)
            if r == 1 or c == 2:
                ax.set_xlabel("conn flows tested" if scope == "conn" else "flows tested",
                              fontsize=10.5)
            else:
                ax.tick_params(labelbottom=False)
            if c == 0:
                ax.set_ylabel("score since version start", fontsize=10.5)
        handles = [self._stream_handle("local", marker=False),
                   self._stream_handle("merged", marker=False),
                   Line2D([], [], color="#888888", linestyle=":", label="version change")]
        if any(sc["local_only"] for sc in scopes.values()):
            handles.append(Patch(facecolor=LOCAL_SERVING, edgecolor="#bbbbbb",
                                 label="local model only"))
        handles.append(self._gap_handle())
        self._bottom_legend(fig, handles, fontsize=10.5)
        self._suptitle(fig, "local vs merged, running score", peer)
        return fig

    @staticmethod
    def _span_points(rows_by_window):
        """Each model version -> (window number, full rate pack, undefined
        metrics) from its FINAL cumulative line = that version's confusion
        on the flows it was tested on."""
        pts = []
        for w in sorted(rows_by_window):
            last = rows_by_window[w][-1]
            r, undef = rates_mark(last["tp"], last["fp"], last["tn"], last["fn"])
            r["acc"] = last["acc"]
            pts.append((w, r, undef))
        return pts

    def _plot_local_vs_merged_windows(self, peer):
        """Per-model-version local vs merged for one peer: each version
        contributes one point per stream (its final cumulative confusion =
        the end of that version's line in `local_vs_merged`). Acc, F1, MCC,
        FPR, FNR on all flows plus MCC on conn only (when the module wrote
        *_test_conn.log); local and merged of one version share one x."""
        if peer not in self.parsers:
            return plt.subplots()[0]
        parser = self.parsers[peer]
        data = {}
        for scope in TEST_SCOPES:
            streams = self._version_streams(parser, scope)
            data[scope] = {kind: self._span_points(streams[kind])
                           for kind in ("local", "merged")}
        if not data["all"]["local"] and not data["all"]["merged"]:
            return self._gated_fig(
                self._title("local vs merged per model version", peer),
                ["no tested model versions yet for " + peer])
        fig = self._local_merged_grid(data, "score")
        self._suptitle(fig, "local vs merged per model version", peer)
        return fig

    @staticmethod
    def _sofar_styles(models):
        """Line style per model: local solid, merged dashed, any other
        model dash-dot in a fixed colour order."""
        styles, extra = {}, 0
        for m in models:
            if m in SOFAR_STYLE:
                styles[m] = SOFAR_STYLE[m]
            else:
                styles[m] = {"color": SOFAR_EXTRA_COLORS[extra % len(SOFAR_EXTRA_COLORS)],
                             "ls": "-.", "mk": "v"}
                extra += 1
        return styles

    def _plot_sofar_local_vs_merged(self, peer):
        """Local vs merged (+ any other logged model) re-scored at
        every training close on ALL flows ingested so far
        (sofar_test.jsonl): one point per close and model, x = window. The
        models' own training flows are included, so this is optimistic by
        design; the honest per-window score stays in local_vs_merged(_windows).
        Acc, F1, MCC, FPR, FNR on all flows + MCC on conn only."""
        if peer not in self.parsers:
            return plt.subplots()[0]
        what = "local vs merged on all traffic so far"
        by_scope = self._sofar_rows(self.parsers[peer])
        if not any(by_scope.get(s) for s in SOFAR_SCOPES):
            return self._gated_fig(
                self._title(what, peer),
                [f"no {SOFAR_FILE} rows yet for {peer}",
                 "(written at each training close by FL module builds that re-score"
                 " the models on all traffic so far)"])
        models = sorted({m for s in SOFAR_SCOPES for m in (by_scope.get(s) or {})},
                        key=_sofar_model_key)
        data = {}
        for scope in SOFAR_SCOPES:
            data[scope] = {}
            for m, rows in (by_scope.get(scope) or {}).items():
                pts = []
                for w in sorted(rows):
                    pack = _sofar_pack(rows[w])
                    pts.append((w, pack, set(pack["undef"])))
                data[scope][m] = pts
        fig = self._local_merged_grid(data, "score on traffic so far", kinds=models,
                                      styles=self._sofar_styles(models), xlabel="window",
                                      conn_note=f"no conn-only rows\nin {SOFAR_FILE}",
                                      note=SOFAR_FOOTNOTE)
        self._suptitle(fig, what, peer)
        return fig

    def _plot_label_quality(self, peer):
        """Label quality = labels vs GT of each trained window: precision
        and recall per window (thin) and cumulative (thick)."""
        if peer not in self.parsers:
            return plt.subplots()[0]
        entries = self.parsers[peer].parse_comp_windowed("comp_inferred_gt.log",
                                                         "labels vs GT")
        if not entries:
            return self._gated_fig(self._title("label quality", peer),
                                   ["no labels-vs-GT rows yet for " + peer])
        xs = [e["window_num"] for e in entries]
        fig, ax = plt.subplots(figsize=(14, 5.8), layout="constrained")
        ct = cf = ctn = cfn = 0
        cum = {"precision": [], "recall": []}
        cum_undef = {"precision": [], "recall": []}
        for e in entries:
            ct += e["tp"]; cf += e["fp"]; ctn += e["tn"]; cfn += e["fn"]
            r, undef = rates_mark(ct, cf, ctn, cfn)
            for k in cum:
                cum[k].append(r[k])
                cum_undef[k].append(k in undef)
        for metric in ("precision", "recall"):
            self._series(ax, xs, [e.get(metric) for e in entries], metric,
                         ls=":", lw=1.4, ms=5.5, gaps=True,
                         undef=[(metric in e.get("_undef", ())) for e in entries])
            self._series(ax, xs, cum[metric], metric, ls="-", lw=3.2, ms=0, mk="",
                         gaps=True, undef=cum_undef[metric], zorder=4)
        self._window_ticks(ax, xs)
        ax.set_xlabel("window", fontsize=11)
        ax.set_ylabel("precision / recall", fontsize=11)
        ax.set_ylim(*SCORE_YLIM)
        ax.grid(True, alpha=0.3)
        handles = [Line2D([], [], color=METRIC_STYLE["precision"]["color"],
                          linewidth=3, label="precision"),
                   Line2D([], [], color=METRIC_STYLE["recall"]["color"],
                          linewidth=3, label="recall"),
                   Line2D([], [], color=NEUTRAL, linestyle=":", linewidth=1.4,
                          marker="o", markersize=4, label="per window"),
                   Line2D([], [], color=NEUTRAL, linewidth=3.2, label="cumulative"),
                   self._undef_handle()]
        self._top_legend(ax, handles)
        self._suptitle(fig, "label quality", peer)
        return fig

    def _plot_batch_summary(self, peer):
        """Per window: the trained batch as stacked bars (labeled malicious
        at the bottom, share annotated) with final train loss and train
        accuracy (vs the batch's own labels) on twin axes."""
        if peer not in self.parsers:
            return plt.subplots()[0]
        events = self.parsers[peer].parse_local_train()
        valid = [e for e in events if e["final_loss"] is not None]
        if not valid:
            return self._gated_fig(self._title("training batch per window", peer),
                                   ["no finished training runs yet for " + peer])
        xs = [e["window_num"] for e in valid]
        losses = [e["final_loss"] for e in valid]
        accs = [e["final_acc"] for e in valid]
        mal = [(e["tp"] or 0) + (e["fn"] or 0) for e in valid]
        ben = [(e["tn"] or 0) + (e["fp"] or 0) for e in valid]
        c_mal, c_ben, c_loss, c_acc = "#d62728", "#2ca02c", "#6a3d9a", "#ff7f0e"
        fig, ax1 = plt.subplots(figsize=(15, 6.2), layout="constrained")
        ax2 = ax1.twinx()
        ax3 = ax1.twinx()
        ax3.spines["right"].set_position(("axes", 1.07))
        ax1.bar(xs, mal, width=0.6, color=c_mal, alpha=0.85, zorder=3)
        ax1.bar(xs, ben, width=0.6, bottom=mal, color=c_ben, alpha=0.5, zorder=3)
        top = max([m + b for m, b in zip(mal, ben)] or [1])
        for x, m, b in zip(xs, mal, ben):
            if m + b:
                # on the topmost twin axis, so the loss/accuracy markers
                # never cover the share label
                ax3.annotate(f"{100.0 * m / (m + b):.0f}%", (x, m + b),
                             xycoords=ax1.transData, textcoords="offset points",
                             xytext=(0, 3), ha="center", va="bottom", fontsize=8.5,
                             color="#8b0000", zorder=10,
                             bbox=dict(boxstyle="round,pad=0.12", fc="white",
                                       ec="none", alpha=0.8))
        ax2.plot(xs, losses, "D-", color=c_loss, linewidth=2.2, markersize=7,
                 markeredgecolor="black", markeredgewidth=0.7, zorder=4)
        ax3.plot(xs, accs, "o-", color=c_acc, linewidth=2.2, markersize=7,
                 markeredgecolor="black", markeredgewidth=0.7, zorder=4)
        ax1.set_ylim(0, top * 1.12)
        ax2.set_ylim(0, max(losses or [1]) * 1.15 or 1)
        ax3.set_ylim(*SCORE_YLIM)
        self._window_ticks(ax1, xs, fontsize=9.5)
        ax1.set_xlabel("window", fontsize=11)
        ax1.set_ylabel("trained flows", fontsize=11)
        ax2.set_ylabel("train loss", fontsize=11, color=c_loss)
        ax3.set_ylabel("train accuracy", fontsize=11, color=c_acc)
        ax2.tick_params(axis="y", labelcolor=c_loss)
        ax3.tick_params(axis="y", labelcolor=c_acc)
        ax2.spines["right"].set_color(c_loss)
        ax3.spines["right"].set_color(c_acc)
        ax1.grid(True, alpha=0.3, axis="y")
        handles = [Patch(facecolor=c_mal, alpha=0.85, label="labeled malicious"),
                   Patch(facecolor=c_ben, alpha=0.5, label="labeled benign"),
                   Line2D([], [], linestyle="none", label="% = labeled malicious share"),
                   Line2D([], [], color=c_loss, marker="D", markeredgecolor="black",
                          linewidth=2.2, label="train loss"),
                   Line2D([], [], color=c_acc, marker="o", markeredgecolor="black",
                          linewidth=2.2, label="train accuracy")]
        self._bottom_legend(fig, handles)
        self._suptitle(fig, "training batch per window", peer)
        return fig
