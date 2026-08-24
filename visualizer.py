"""Visualizer for the Experiment Runner plugin.

Centralizes SLIPS federation experiment visuals by reading the real-time,
host-mounted logs (EXPERIMENTS_ROOT/<experiment>/<peer>/slips_output/output/
federated_network_module/) and rendering the same plots the original CLI script
(thesis scripts/visualize_federated_metrics.py) produced — but live, and as
PNG bytes served by the plugin API so the SCL UI can show them in real time.

Reading is tail-bounded (last N lines per file), so it works on the growing
live logs without loading everything and keeps re-rendering cheap.
"""

import re
from collections import deque
from datetime import datetime
from io import BytesIO
from pathlib import Path

import numpy as np
import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

DPI = 150
TAIL_BYTES = 4 * 1024 * 1024  # read at most the last ~4MB of each log

CHART_TYPES = [
    "timeline",
    "local_training",
    "merged_training",
    "cumulative_labels",
    "cumulative_accuracy",
]


# --------------------------------------------------------------------------- #
# tail-aware parser (ported from thesis scripts/visualize_federated_metrics.py)
# --------------------------------------------------------------------------- #
class FederatedMetricsParser:
    def __init__(self, base_path, tail_bytes=TAIL_BYTES):
        self.base_path = Path(base_path)
        self.federated_path = self.base_path / "federated_network_module"
        self.tail_bytes = tail_bytes

    def _read_last(self, filename):
        """Return non-empty last lines of a federated log, tail-bounded."""
        path = self.federated_path / filename
        if not path.is_file() or path.stat().st_size == 0:
            return []
        size = path.stat().st_size
        with open(path, "rb") as fh:
            if size > self.tail_bytes:
                fh.seek(size - self.tail_bytes)
                # drop the first partial line
                fh.readline()
            data = fh.read()
        lines = deque(maxlen=12000)
        for line in data.decode("utf-8", errors="replace").splitlines():
            lines.append(line)
        return list(lines)

    def parse_timeline(self):
        events = []
        ts_re = re.compile(r"(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}\.\d+)\s+\|\s+")
        win_re = re.compile(r"TRAIN_START\s+\|\s+(\w+)_(\d+)\s+")
        for line in self._read_last("training_network.log"):
            m = ts_re.match(line.strip())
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

    def parse_merged_train(self):
        # Reuse header/train regexes; merge windows use "merge_N | N peers: ...".
        events = []
        header_re = re.compile(
            r"---\s+merge_(\d+)\s+\|\s+(\d+)\s+peers:\s+([\w,-]+)\s+\+\s+own\s+---")
        epoch_re = re.compile(r"epoch\s+(\d+)/(\d+)\s+\|\s+loss=([\d.]+)\s+\|\s+acc=([\d.]+)")
        batch_re = re.compile(
            r"batch\s+(\d+)\s+\(Mal:(\d+)\s+Ben:(\d+)\)\s+\|\s+loss=([\d.]+)\s+\|"
            r"\s+acc=([\d.]+)\s+\|\s+TP/FP/TN/FN:\s+(\d+)/(\d+)/(\d+)/(\d+)")
        current = None
        epochs = []
        for line in self._read_last("merged_train.log"):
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


# --------------------------------------------------------------------------- #
# Visualizer: summary + PNG rendering
# --------------------------------------------------------------------------- #
class Visualizer:
    def __init__(self, experiment, peers, experiments_root):
        self.experiment = experiment
        self.peers = list(peers) if peers else []
        self.experiments_root = Path(experiments_root)
        self.base = self.experiments_root / experiment
        self.parsers = {}
        for peer in self.peers:
            peer_base = self.base / peer / "slips_output" / "output"
            self.parsers[peer] = FederatedMetricsParser(peer_base)

    def exists(self):
        return any(self.base.joinpath(p, "slips_output").is_dir() for p in self.peers)

    @staticmethod
    def _f1(tp, fp, fn):
        if tp is None:
            return None
        denom_p, denom_r = tp + fp, tp + fn
        if denom_p == 0 or denom_r == 0:
            return None
        prec, rec = tp / denom_p, tp / denom_r
        return 2 * prec * rec / (prec + rec) if (prec + rec) else None

    @staticmethod
    def _fpr(fp, tn):
        if fp is None:
            return None
        denom = fp + tn
        return (fp / denom) if denom else None

    @staticmethod
    def _acc(tp, fp, tn, fn):
        if tp is None:
            return None
        total = tp + fp + tn + fn
        return (tp + tn) / total if total else None

    @staticmethod
    def _label(wt, wn):
        if wt == "merge":
            return f"M {wn}"
        return f"W{wn}"

    def summary(self):
        out = {"experiment": self.experiment, "base": str(self.base),
               "charts": CHART_TYPES, "log_dir_exists": self.exists(), "peers": {}}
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
            p["last_f1"] = self._f1(p["last_tp"], p["last_fp"], p["last_fn"])
            p["last_fpr"] = self._fpr(p["last_fp"], p["last_tn"])
            p["last_accuracy"] = self._acc(p["last_tp"], p["last_fp"], p["last_tn"], p["last_fn"])
            out["peers"][peer] = p
        return out

    # ---- rendering helpers ------------------------------------------------ #
    def _render(self, axes_fig):
        fig = axes_fig[0] if isinstance(axes_fig, tuple) else axes_fig
        buf = BytesIO()
        fig.savefig(buf, format="png", dpi=DPI, bbox_inches="tight")
        plt.close(fig)
        buf.seek(0)
        return buf.getvalue()

    def chart(self, name, peer=None):
        """Return PNG bytes for a named chart, or None if there's no data."""
        if not self.exists():
            return None
        peers = [peer] if peer in self.parsers else self.peers
        if name == "timeline":
            return self._render(self._plot_timeline())
        if name == "local_training":
            return self._render(self._plot_train(peers, "local"))
        if name == "merged_training":
            return self._render(self._plot_train(peers, "merged"))
        if name == "cumulative_labels":
            return self._render(self._plot_cumulative_labels(peers))
        if name == "cumulative_accuracy":
            return self._render(self._plot_cumulative_accuracy(peers))
        return None

    def _plot_timeline(self):
        rows = len(self.peers)
        fig, axes = plt.subplots(rows, 1, figsize=(14, 2.8 * max(1, rows)), sharex=True)
        if rows == 1:
            axes = [axes]
        all_events = []
        for pi, peer in enumerate(self.peers):
            for e in self.parsers[peer].parse_timeline():
                e["slip_id"] = pi
                all_events.append(e)
        if not all_events:
            plt.close(fig)
            return fig
        start = min(e["timestamp"] for e in all_events)
        for pi, ax in enumerate(axes):
            ev = [e for e in all_events if e["slip_id"] == pi]
            tr = [e for e in ev if e["event_type"] == "train"]
            mg = [e for e in ev if e["event_type"] == "merge"]
            al = [e for e in ev if e["event_type"] == "alert"]
            ax.axhline(1, color="black", linewidth=2.5)
            ax.axhline(0, color="black", linewidth=2.5)
            if al:
                ax.scatter([(e["timestamp"] - start).total_seconds() / 60 for e in al],
                           [1] * len(al), s=90, c="darkred", marker="v",
                           label="Alert", edgecolors="black")
            if tr:
                ax.scatter([(e["timestamp"] - start).total_seconds() / 60 for e in tr],
                           [0] * len(tr), s=60, c="gold", marker="o",
                           label="Train", edgecolors="black")
            if mg:
                ax.scatter([(e["timestamp"] - start).total_seconds() / 60 for e in mg],
                           [0] * len(mg), s=45, c="cyan", marker="X",
                           label="Merge", edgecolors="black")
            for e in tr:
                ax.annotate(self._label(e.get("window_type", "window"), e.get("window_num", 0)),
                            ((e["timestamp"] - start).total_seconds() / 60, 0),
                            textcoords="offset points", xytext=(0, 18),
                            ha="center", fontsize=7, rotation=45)
            ax.set_ylabel(f"slips-{pi+1}", fontsize=9)
            ax.set_yticks([0, 1]); ax.set_yticklabels(["T/M", "A"], fontsize=7)
            ax.set_ylim(-0.5, 1.8)
            ax.grid(True, alpha=0.3, axis="x")
        axes[0].legend(loc="upper left", fontsize=7)
        axes[-1].set_xlabel("Time (minutes from experiment start)", fontsize=11)
        fig.suptitle(f"Training Timeline — {self.experiment}", fontsize=13, fontweight="bold")
        fig.tight_layout(rect=(0, 0, 1, 0.96))
        return fig

    def _plot_train(self, peers, kind):
        fig, axm = plt.subplots(figsize=(14, 8))
        axl = axm.twinx()
        colors = ["tab:red", "tab:blue", "tab:green"]
        kept = False
        for i, peer in enumerate(peers):
            ev = self.parsers[peer].parse_merged_train() if kind == "merged" else \
                self.parsers[peer].parse_local_train()
            valid = [e for e in ev if e["final_loss"] is not None and e["epochs"]]
            if not valid:
                continue
            kept = True
            x = 0
            for e in valid:
                ep = e["epochs"]
                xs = list(range(x, x + len(ep)))
                ls = [q["loss"] for q in ep]
                ac = [q["acc"] for q in ep]
                axl.plot(xs, ls, "o-", color=colors[i % 3], linewidth=1.2, markersize=3)
                axm.plot(xs, ac, "o-", color=colors[i % 3], linewidth=1.2, markersize=3,
                         label=f"{peer} acc" if True else "")
                x += len(ep)
            axm.scatter([], [], color=colors[i % 3], label=peer)
        if not kept:
            plt.close(fig)
            return fig
        axm.set_ylabel("Accuracy", fontsize=11)
        axl.set_ylabel("Loss", fontsize=11, color="tab:red")
        axm.set_xlabel("Epoch (concatenated across windows)")
        axm.legend(loc="upper right", fontsize=8)
        axm.set_title(f"{'Merged' if kind == 'merged' else 'Local'} Training — Loss & Accuracy — "
                      f"{self.experiment}")
        axm.set_ylim(0, 1.15)
        fig.tight_layout()
        return fig

    def _plot_cumulative_labels(self, peers):
        if not self.parsers:
            return plt.subplots()[0]
        fig, ax = plt.subplots(figsize=(12, 6))
        kept = False
        colors = ["tab:red", "tab:green", "tab:blue"]
        for i, peer in enumerate(peers):
            entries = self.parsers[peer].parse_label_summary()
            if not entries:
                continue
            kept = True
            n = len(entries)
            x = np.arange(n)
            cum_mal = np.cumsum([e["batch_mal"] or 0 for e in entries])
            cum_ben = np.cumsum([e["batch_ben"] or 0 for e in entries])
            ax.plot(x, cum_mal, "o-", color=colors[i % 3], linewidth=2, label=f"{peer} malicious")
            ax.plot(x, cum_ben, "s", color=colors[i % 3], linewidth=2,
                    linestyle="--", label=f"{peer} benign")
        if not kept:
            plt.close(fig)
            return fig
        ax.set_xlabel("Training window")
        ax.set_ylabel("Cumulative labels")
        ax.set_title(f"Cumulative Training Labels — {self.experiment}")
        ax.legend(loc="upper left", fontsize=8)
        ax.grid(True, alpha=0.3)
        fig.tight_layout()
        return fig

    def _plot_cumulative_accuracy(self, peers):
        if not self.parsers:
            return plt.subplots()[0]
        fig, ax = plt.subplots(figsize=(12, 6))
        colors = ["tab:green", "tab:blue", "tab:orange"]
        kept = False
        for i, peer in enumerate(peers):
            events = self.parsers[peer].parse_local_train()
            batches = [{"tp": e["tp"], "fp": e["fp"], "tn": e["tn"], "fn": e["fn"]}
                       for e in events if e["tp"] is not None]
            if not batches:
                continue
            kept = True
            cum_tp = cum_fp = cum_tn = cum_fn = 0
            xs, accs, f1s = [], [], []
            for b in batches:
                cum_tp += b["tp"]; cum_fp += b["fp"]; cum_tn += b["tn"]; cum_fn += b["fn"]
                total = cum_tp + cum_fp + cum_tn + cum_fn
                if total:
                    accs.append((cum_tp + cum_tn) / total)
                    f1s.append(self._f1(cum_tp, cum_fp, cum_fn) or 0)
                xs.append(len(xs) + 1)
            ax.plot(xs, accs, "o-", color=colors[i % 3], linewidth=2, label=f"{peer} accuracy")
            ax.plot(xs, f1s, "s--", color=colors[i % 3], linewidth=1.5, alpha=0.7,
                    label=f"{peer} F1")
        if not kept:
            plt.close(fig)
            return fig
        ax.set_xlabel("Training window")
        ax.set_ylabel("Cumulative score")
        ax.set_title(f"Cumulative Accuracy / F1 (local) — {self.experiment}")
        ax.set_ylim(0, 1.15)
        ax.legend(loc="lower left", fontsize=8)
        ax.grid(True, alpha=0.3)
        fig.tight_layout()
        return fig
