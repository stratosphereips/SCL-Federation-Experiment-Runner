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
from datetime import datetime, timezone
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
    "combined_training",
    "testing_evolution",
    "cumulative_labels",
    "cumulative_accuracy",
    "merging_distances",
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
            # SLIPS indents per-window epoch/batch lines by two spaces; the
            # header regexes are anchored with ^ via re.match, so strip.
            lines.append(line.strip())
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

    def parse_local_head_train(self):
        return self._parse_train("local_head_train.log")

    def parse_local_test(self):
        events = []
        header_re = re.compile(r"---\s+New local model\s+\((\w+)_(\d+)\)\s+---")
        flow_re = re.compile(
            r"flows=(\d+)\s+\|\s+GT\(Mal/Ben\):\s+(\d+)/(\d+)\s+\|\s+Pred\(Mal/Ben\):\s+(\d+)/(\d+)\s+\|"
            r"\s+TP/FP/TN/FN:\s+(\d+)/(\d+)/(\d+)/(\d+)\s+\|\s+Acc=([\d.]+)")
        current = None
        flows = []
        for line in self._read_last("local_test.log"):
            h = header_re.match(line)
            if h:
                if current is not None:
                    current["flows"] = flows
                    events.append(current)
                current = {"window_type": h.group(1), "window_num": int(h.group(2)), "flows": []}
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

    def parse_merging_data(self):
        data = []
        header_re = re.compile(r"---\s+merge_(\d+)\s+\|\s+(\d+)\s+peers\s+---")
        peer_re = re.compile(r"peer=([\w-]+)\s+\|\s+L2_dist=([\d.]+)\s+\|\s+L2_norm=([\d.]+)")
        current = None
        for line in self._read_last("merging_data.log"):
            h = header_re.match(line)
            if h:
                if current is not None:
                    data.append(current)
                current = {"merge_num": int(h.group(1)), "num_peers": int(h.group(2)), "peers": []}
                continue
            p = peer_re.match(line)
            if p and current is not None:
                current["peers"].append({"peer": p.group(1), "l2_dist": float(p.group(2))})
        if current is not None:
            data.append(current)
        return data


# --------------------------------------------------------------------------- #
# Visualizer: summary + PNG rendering
# --------------------------------------------------------------------------- #
# Process-level render cache. Visualizer instances are rebuilt per request, so
# the cache lives at module scope, keyed by (experiment dir, peers, chart,
# peer) and validated against a signature of the input log files (name, mtime,
# size). When no log changed, the previous PNG is served with zero re-render —
# this is what makes ~5s UI polling cheap.
_CHART_CACHE = {}
_CHART_CACHE_MAX = 128


def _logs_signature(parsers, peers):
    """Cheap fingerprint of all federated logs used as chart inputs."""
    sig = []
    for peer in peers:
        fed = parsers[peer].federated_path
        try:
            for f in sorted(fed.glob("*.log")):
                st = f.stat()
                sig.append((peer, f.name, st.st_mtime_ns, st.st_size))
        except OSError:
            continue
    return tuple(sig)


class Visualizer:
    def __init__(self, experiment, peers, experiments_root, events=None, anchor=None):
        self.experiment = experiment
        self.peers = list(peers) if peers else []
        self.experiments_root = Path(experiments_root)
        self.base = self.experiments_root / experiment
        self.events = list(events or [])
        self.anchor = anchor
        self.parsers = {}
        for peer in self.peers:
            self.parsers[peer] = FederatedMetricsParser(self._peer_output_dir(peer))

    def _peer_output_dir(self, peer):
        """Locate a peer's SLIPS output dir holding federated_network_module.

        The runtime bind-mounts each peer's /var/log/slips_output (SLIPS' -o
        dir) to EXPERIMENTS_ROOT/<experiment>/<peer>/slips_output, so the
        federated logs live at <peer>/slips_output/federated_network_module.
        The original CLI layout nested an extra output/ segment; accept both.
        """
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

    @staticmethod
    def _f1(tp, fp, fn):
        if tp is None:
            return None
        # No positive samples at all (tp=fp=fn=0, e.g. fully-benign window):
        # F1 is genuinely undefined -> None (UI shows '-').
        # tp=0 with any of fp/fn > 0: the model detected nothing / predicted
        # only-positives -> F1 is a real 0.0, not undefined.
        if (tp + fp + fn) == 0:
            return None
        if tp == 0:
            return 0.0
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
               "charts": CHART_TYPES, "log_dir_exists": self.exists(),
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
            p["last_f1"] = self._f1(p["last_tp"], p["last_fp"], p["last_fn"])
            p["last_fpr"] = self._fpr(p["last_fp"], p["last_tn"])
            p["last_accuracy"] = self._acc(p["last_tp"], p["last_fp"], p["last_tn"], p["last_fn"])
            # Cumulative scores over ALL windows (matches the cumulative charts);
            # last_f1 is None when the newest window is purely benign, which is
            # why F1 shows '-' mid/late-run — the cumulative is the steady view.
            cum_tp = sum(e.get("tp") or 0 for e in local)
            cum_fp = sum(e.get("fp") or 0 for e in local)
            cum_tn = sum(e.get("tn") or 0 for e in local)
            cum_fn = sum(e.get("fn") or 0 for e in local)
            p["cum_tp"], p["cum_fp"], p["cum_tn"], p["cum_fn"] = cum_tp, cum_fp, cum_tn, cum_fn
            p["cumulative_f1"] = self._f1(cum_tp, cum_fp, cum_fn)
            p["cumulative_fpr"] = self._fpr(cum_fp, cum_tn)
            p["cumulative_acc"] = self._acc(cum_tp, cum_fp, cum_tn, cum_fn)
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
        """Return PNG bytes for a named chart, or None if there's no data.

        Cached by input-log signature; unchanged logs reuse the same PNG.
        """
        if not self.exists():
            return None
        peers = [peer] if peer in self.parsers else self.peers
        sig = _logs_signature(self.parsers, peers)
        key = (str(self.base), tuple(sorted(peers)), name, peer)
        hit = _CHART_CACHE.get(key)
        if hit and hit[0] == sig:
            return hit[1]
        png = None
        if name == "timeline":
            png = self._render(self._plot_timeline())
        elif name == "local_training":
            png = self._render(self._plot_train(peers, "local"))
        elif name == "merged_training":
            png = self._render(self._plot_train(peers, "merged"))
        elif name == "combined_training":
            png = self._render(self._plot_combined_training(peers))
        elif name == "testing_evolution":
            png = self._render(self._plot_testing_evolution(peers[0] if peers else None))
        elif name == "cumulative_labels":
            png = self._render(self._plot_cumulative_labels(peers))
        elif name == "cumulative_accuracy":
            png = self._render(self._plot_cumulative_accuracy(peers))
        elif name == "merging_distances":
            png = self._render(self._plot_merging_distances(peers[0] if peers else None))
        if png is not None:
            if len(_CHART_CACHE) >= _CHART_CACHE_MAX:
                _CHART_CACHE.pop(next(iter(_CHART_CACHE)))
            _CHART_CACHE[key] = (sig, png)
        return png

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
        seen = set()
        for ev in self.events:
            m = self._ev_elapsed(ev)
            if m is None or m < 0:
                continue
            et = ev.get("type")
            color = {"device_start": "darkgreen", "aracne_start": "tab:blue",
                     "aracne_restart": "red", "phase": "darkorange"}.get(et, "gray")
            ls = "--" if et == "phase" else ":"
            for ax in axes:
                ax.axvline(m, color=color, linestyle=ls, linewidth=1.2, alpha=0.8)
            key = et if et != "phase" else f"phase-{ev.get('msg')}"
            if key not in seen:
                seen.add(key)
                axes[0].axvline(m, color=color, linestyle=ls, linewidth=1.2, alpha=0.8,
                                label=ev.get("msg") or et)
        axes[0].legend(loc="upper left", fontsize=7)
        axes[-1].set_xlabel("Time (minutes from experiment start)", fontsize=11)
        fig.suptitle(f"Training Timeline — {self.experiment}", fontsize=13, fontweight="bold")
        fig.tight_layout(rect=(0, 0, 1, 0.96))
        return fig

    def _plot_train(self, peers, kind):
        """All peers in one figure, OG style: epoch curves concatenate across
        windows, a diamond marks each window's final batch, light separators at
        window boundaries. Line style separates the metrics, color the peers.
        Legend is deduplicated (one entry per peer + style)."""
        fig, axm = plt.subplots(figsize=(14, 8))
        axl = axm.twinx()
        palette = ["tab:blue", "tab:red", "tab:green", "tab:purple", "tab:brown"]
        kept = False
        acc_legend_done = False
        batch_legend_done = False
        sep_done = False
        for i, peer in enumerate(peers):
            ev = self.parsers[peer].parse_merged_train() if kind == "merged" else \
                self.parsers[peer].parse_local_train()
            valid = [e for e in ev if e["final_loss"] is not None and e["epochs"]]
            if not valid:
                continue
            kept = True
            color = palette[i % len(palette)]
            x = 0
            for w, e in enumerate(valid):
                ep = e["epochs"]
                xs = list(range(x, x + len(ep)))
                axm.plot(xs, [q["acc"] for q in ep], "-o", color=color, linewidth=1.4,
                         markersize=3, label=f"{peer} acc" if not acc_legend_done else None)
                acc_legend_done = True
                axl.plot(xs, [q["loss"] for q in ep], "--", color=color, linewidth=1.0,
                         alpha=0.55, label=None)
                # batch/end-of-window diamond (final loss + acc for the window)
                bx = x + len(ep) - 1
                if e.get("final_loss") is not None:
                    axl.plot([xs[-1] + 0.0, bx], [ep[-1]["loss"], e["final_loss"]],
                             "--", color=color, linewidth=1.0, alpha=0.55)
                    axl.plot(bx, e["final_loss"], "D", color=color, markersize=7,
                             markeredgecolor="black", markeredgewidth=0.6,
                             label="window end" if not batch_legend_done else None)
                    batch_legend_done = True
                if w > 0 and not sep_done:
                    axm.axvline(x - 0.5, color="gray", linestyle=":", linewidth=1.0,
                                alpha=0.7, label="window boundary")
                    sep_done = True
                elif w > 0:
                    axm.axvline(x - 0.5, color="gray", linestyle=":", linewidth=1.0,
                                alpha=0.7, label=None)
                x += len(ep)
        if not kept:
            plt.close(fig)
            return fig
        axm.set_ylabel("Accuracy", fontsize=11)
        axl.set_ylabel("Loss (dashed, darker diamond = window end)", fontsize=10)
        axm.set_xlabel("Epoch (window sequence, concatenated)")
        h1, l1 = axm.get_legend_handles_labels()
        h2, l2 = axl.get_legend_handles_labels()
        axm.legend(h1 + h2, l1 + l2, loc="upper right", fontsize=8, ncols=2)
        axm.set_title(f"{'Merged (federated)' if kind == 'merged' else 'Local'} Training — "
                      f"Accuracy & Loss by window — {self.experiment}")
        axm.set_ylim(0, 1.15)
        axl.set_ylim(bottom=0)
        axm.grid(True, alpha=0.25)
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

    def _plot_combined_training(self, peers):
        """One subplot per peer, all stages OVERLAID on the same epoch axis
        (not concatenated). One legend entry per training stage:
        local full (blue), local head fine-tune (orange), merged head (green).
        All iterations of a stage are drawn thin/faint; the newest one is bold.
        Loss curves of the latest iteration go on the twin axis (dotted)."""
        present = [p for p in peers if p in self.parsers]
        if not present:
            return plt.subplots()[0]
        n = len(present)
        fig, axes = plt.subplots(n, 1, figsize=(14, max(5, 3.4 * n)), squeeze=False)
        kinds = [
            ("local full (15 ep)", "parse_local_train", "tab:blue", "o"),
            ("local head fine-tune", "parse_local_head_train", "tab:orange", "s"),
            ("merged head (federated)", "parse_merged_train", "tab:green", "D"),
        ]
        kept_any = False
        for row, peer in enumerate(present):
            axm = axes[row][0]
            axl = axm.twinx()
            parser = self.parsers[peer]
            for label, method, color, mk in kinds:
                ev = getattr(parser, method)()
                valid = [e for e in ev if e.get("final_loss") is not None and e.get("epochs")]
                if not valid:
                    continue
                kept_any = True
                # ghost iterations of this stage (all except the newest window)
                for e in valid[:-1]:
                    ep = e["epochs"]
                    xs = list(range(1, len(ep) + 1))
                    axm.plot(xs, [q["acc"] for q in ep], "-", color=color,
                             linewidth=0.7, alpha=0.25, marker=mk, markersize=2)
                # newest iteration: bold + legend (once per stage overall)
                e = valid[-1]
                ep = e["epochs"]
                xs = list(range(1, len(ep) + 1))
                axm.plot(xs, [q["acc"] for q in ep], "-", color=color, linewidth=2.0,
                         marker=mk, markersize=4.5,
                         label=label if row == 0 else None)
                axl.plot(xs, [q["loss"] for q in ep], ":", color=color, linewidth=1.2,
                         alpha=0.6)
                if e.get("final_loss") is not None:
                    axl.plot(xs[-1], e["final_loss"], mk, color=color, markersize=7,
                             markeredgecolor="black", markeredgewidth=0.6)
            axm.set_ylim(0, 1.15)
            axl.set_ylim(bottom=0)
            axm.set_ylabel("Accuracy", fontsize=10)
            axl.set_ylabel("Loss (latest, dotted)", fontsize=9, alpha=0.6)
            axm.set_title(f"{peer}", fontsize=10, loc="left")
            axm.grid(True, alpha=0.25)
            axm.set_xlim(left=0)
            if row == n - 1:
                axm.set_xlabel("Epoch", fontsize=10)
        if not kept_any:
            plt.close(fig)
            return fig
        handles, labels = axes[0][0].get_legend_handles_labels()
        if handles:
            axes[0][0].legend(handles, labels, loc="upper right", fontsize=9)
        fig.suptitle("Training stages overlaid (all iterations faint, newest bold) — "
                     + self.experiment, fontsize=12, y=0.995)
        fig.tight_layout()
        return fig

    def _plot_testing_evolution(self, peer):
        if not peer or peer not in self.parsers:
            return plt.subplots()[0]
        p = self.parsers[peer]
        models = p.parse_local_test()
        fig, ax = plt.subplots(figsize=(13, 6))
        all_x, all_acc, all_f1 = [], [], []
        offset = 0
        kept = False
        for m in models:
            flows = m["flows"]
            if not flows:
                continue
            for f in flows:
                all_x.append(f["flows"] + offset)
                all_acc.append(f["acc"])
                all_f1.append(self._f1(f["tp"], f["fp"], f["fn"]) or np.nan)
            offset = all_x[-1]
            kept = True
        if not kept:
            plt.close(fig)
            return fig
        from numpy import array
        x = array(all_x)
        for vals, style, color, label in [
            (all_acc, "o-", "tab:green", "Accuracy"),
            (all_f1, "s--", "tab:blue", "F1"),
        ]:
            arr = array([np.nan if v is None else v for v in vals])
            mask = ~np.isnan(arr)
            if mask.any():
                ax.plot(x[mask], arr[mask], style, color=color, linewidth=2,
                        markersize=4, label=label)
        ax.set_xlabel("Cumulative Flows Tested")
        ax.set_ylabel("Score")
        ax.set_title(f"Local Testing Evolution — {peer} / {self.experiment}")
        ax.set_ylim(0, 1.15)
        ax.legend(loc="lower left", fontsize=8)
        ax.grid(True, alpha=0.3)
        fig.tight_layout()
        return fig

    def _plot_merging_distances(self, peer):
        if not peer or peer not in self.parsers:
            return plt.subplots()[0]
        merges = self.parsers[peer].parse_merging_data()
        fig, ax = plt.subplots(figsize=(13, 6))
        unique = []
        colors = ["#FF6B6B", "#4ECDC4", "#45B7D1"]
        entries = [(m["merge_num"], pt["peer"], pt["l2_dist"])
                   for m in merges for pt in m["peers"]]
        if not entries:
            plt.close(fig)
            return fig
        for pt in entries:
            if pt[1] not in unique:
                unique.append(pt[1])
        peer_colors = {p: colors[i % len(colors)] for i, p in enumerate(unique)}
        for p in unique:
            xs = [e[0] for e in entries if e[1] == p]
            ys = [e[2] for e in entries if e[1] == p]
            ax.scatter(xs, ys, c=peer_colors[p], s=70, edgecolors="black",
                       linewidths=0.8, label=f"Peer: {p}")
            if len(xs) >= 2:
                k = np.polyfit(xs, ys, 1)
                ax.plot([min(xs) - .5, max(xs) + .5], np.polyval(k, [min(xs) - .5, max(xs) + .5]),
                        color=peer_colors[p], linestyle="--", linewidth=1.5, alpha=0.7)
        ax.set_xlabel("Merge number")
        ax.set_ylabel("L2 distance")
        ax.set_title(f"Peer L2 Distances During Merging — {peer} / {self.experiment}")
        ax.legend(loc="upper left", fontsize=8)
        ax.grid(True, alpha=0.3)
        fig.tight_layout()
        return fig
