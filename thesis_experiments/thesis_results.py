#!/usr/bin/env python3
"""Thesis results: the fixed set of LaTeX tables and PDF figures of the results
spec, regenerated from the raw run data (grid runs 1-140, blocking B1-B18).

    python3 thesis_results.py            -> results/thesis/{tables,figures,data,README.md}

Data (spec section 2): all flows (conn flows and ARP records), all windows of a
run as one set. Per run and lineage the per-window confusion counts are summed
over the windows and over the peers of the pooling level (all peers: every peer;
role: the peers of one role), then each metric is computed once. Local and
merged are compared on the windows both lineages scored; the Slips alerts are
scored on the same flows. A cell's value is the mean of its runs' defined
values. The ground-truth-trained model (RLH+LReLU runs) is not used.

Statistics (section 3): Wilcoxon signed-rank (two-sided, zero_method="wilcox")
and Friedman (tie-corrected, complete matched blocks), alpha = 0.01; no test on
7 or fewer cells. Holm (v8) adjusts the Wilcoxon tests against 0 within each
family (the rows of one setting block, within one metric); the All-cells rows
and the levels-differ tests are single tests.

Deterministic: every iteration is sorted; scans are cached per run and
collected copy (runner env id) in results/thesis/.cache/.
"""
import csv
import glob
import json
import math
import os
import re
import shutil
import sqlite3
import statistics
import sys
import tempfile
from collections import Counter, defaultdict

import numpy as np
from scipy import stats

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import results as R  # noqa: E402

SCRIPT = "thesis_results.py"
OUT = os.path.join(HERE, "results", "thesis")
TAB, FIG, DATA, CACHE = (os.path.join(OUT, d) for d in ("tables", "figures", "data", ".cache"))
RUN_IDS = os.path.join(HERE, "run_ids_proposed.csv")
BLK_DIR = os.path.join(HERE, "experiments", "blocking")
ALPHA = 0.01
MIN_TEST_N = 8  # no test on 7 or fewer cells / blocks

TOPOS = ("small", "medium", "large")
ROLES = ("strong", "middle", "weak")
MODELS = ("rlh", "llh", "rlhr")
MERGES = ("avg", "prox", "dist", "trust")
BALS = ("us", "nb")
FTS = (1, 0)
NAME = {"rlh": "RLH", "llh": "LLH", "rlhr": "RLH+LReLU", "avg": "average", "prox": "proximity",
        "dist": "distance", "trust": "trust", "us": "undersampling", "nb": "none",
        1: "on", 0: "off", "noev": "silent", "ev": "emitting"}
CSV_MODEL = {"RLH": "rlh", "LLH": "llh", "RLH+LReLU": "rlhr"}
CSV_RULE = {"average": "avg", "proximity": "prox", "distance": "dist", "trust": "trust"}
LR = {"rlh": 0.05, "llh": 0.01, "rlhr": 0.015}
METRICS = ("MCC", "F1", "P", "R", "FPR", "FNR")
METRIC_TEX = {"MCC": "MCC", "F1": "F$_1$", "P": "precision", "R": "recall", "FPR": "FPR",
              "FNR": "FNR"}
LOWER_BETTER = {"FPR", "FNR"}
LEVEL_NAME = {"network": "all peers"}  # the pooling level of all peers of a run
LEVELS = ("network",) + ("strong", "middle", "weak")

# Okabe-Ito, one mapping for every figure
OI = {"black": "#000000", "orange": "#E69F00", "sky": "#56B4E9", "green": "#009E73",
      "yellow": "#F0E442", "blue": "#0072B2", "vermillion": "#D55E00", "purple": "#CC79A7"}
ROLE_COLOR = {"strong": OI["blue"], "middle": OI["orange"], "weak": OI["vermillion"]}
LINEAGE_COLOR = {"local": OI["sky"], "merged": OI["green"]}
MODEL_COLOR = {"rlh": OI["black"], "llh": OI["yellow"], "rlhr": OI["purple"]}
BENIGN_COLOR, MALICIOUS_COLOR = OI["sky"], OI["vermillion"]
INK, INK2, GRIDC = "#000000", "#555555", "#DDDDDD"
WIDTH_IN = 15.5 / 2.54  # \linewidth


# ============================================================ formatting ==
def isnum(x):
    return x is not None and isinstance(x, (int, float)) and x == x and not math.isinf(x)


def num(x, nd=3):
    if not isnum(x):
        return "–"
    s = "%.*f" % (nd, abs(x))
    if float(s) == 0.0:
        return s
    return ("$-$" if x < 0 else "") + s


def pm(m, s, nd=3):
    if not isnum(m):
        return "–"
    return "%s $\\pm$ %s" % (num(m, nd), num(s, nd) if isnum(s) else "–")


def ci(lo, hi, nd=3):
    return "–" if not isnum(lo) else "[%s, %s]" % (num(lo, nd), num(hi, nd))


def pfmt(p):
    if not isnum(p):
        return "–"
    if p < 0.001:
        return "$<$\\,0.001"
    return "%#.3g" % p if p < 0.9995 else "1.00"


def ints(*xs):
    return "/".join(str(x) for x in xs)


def thin(x):
    return "{:,.0f}".format(x).replace(",", "\\,")


# ================================================================ metrics ==
def metrics(tp, fp, tn, fn):
    """Every metric of one pooled matrix; undefined -> NaN."""
    nan = float("nan")
    den = (tp + fp) * (tp + fn) * (tn + fp) * (tn + fn)
    return {"MCC": (tp * tn - fp * fn) / math.sqrt(den) if den else nan,
            "F1": 2 * tp / (2 * tp + fp + fn) if 2 * tp + fp + fn else nan,
            "P": tp / (tp + fp) if tp + fp else nan,
            "R": tp / (tp + fn) if tp + fn else nan,
            "FPR": fp / (fp + tn) if fp + tn else nan,
            "FNR": fn / (tp + fn) if tp + fn else nan}


def mean_def(xs):
    v = [x for x in xs if isnum(x)]
    return statistics.mean(v) if v else float("nan")


def summary(xs):
    v = [x for x in xs if isnum(x)]
    n = len(v)
    out = {"n": n, "mean": float("nan"), "sd": float("nan"), "median": float("nan"),
           "ci90": (float("nan"),) * 2, "ci99": (float("nan"),) * 2}
    if not n:
        return out
    out["mean"], out["median"] = statistics.mean(v), statistics.median(v)
    if n > 1:
        sd = statistics.stdev(v)
        out["sd"] = sd
        for key, q in (("ci90", 0.95), ("ci99", 0.995)):
            h = stats.t.ppf(q, n - 1) * sd / math.sqrt(n)
            out[key] = (out["mean"] - h, out["mean"] + h)
    return out


def bew(diffs, lower_better=False):
    """better / equal / worse counts of merged against local (or arm against arm)."""
    v = [d for d in diffs if isnum(d)]
    s = -1 if lower_better else 1
    return (sum(1 for d in v if s * d > 0), sum(1 for d in v if d == 0),
            sum(1 for d in v if s * d < 0))


def wilcoxon(diffs):
    """Two-sided Wilcoxon signed-rank of the differences against 0 (zeros dropped)."""
    v = [d for d in diffs if isnum(d)]
    if len(v) < MIN_TEST_N or not any(d != 0 for d in v):
        return float("nan")
    return float(stats.wilcoxon(v, zero_method="wilcox", alternative="two-sided").pvalue)


def friedman(blocks):
    """Friedman (tie-corrected) on complete blocks [[level values], ...]."""
    b = [x for x in blocks if all(isnum(y) for y in x)]
    if len(b) < MIN_TEST_N or len(b[0]) < 3:
        return float("nan"), len(b)
    a = np.array(b)
    return float(stats.friedmanchisquare(*[a[:, j] for j in range(a.shape[1])]).pvalue), len(b)


def holm(ps):
    """Holm step-down within one family; untested rows (NaN) stay NaN and do
    not count in m."""
    idx = [i for i, p in enumerate(ps) if isnum(p)]
    order = sorted(idx, key=lambda i: ps[i])
    out, run = [float("nan")] * len(ps), 0.0
    for k, i in enumerate(order):
        run = max(run, min(1.0, (len(order) - k) * ps[i]))
        out[i] = run
    return out


def holm_selftest():
    got = holm([0.01, 0.04, 0.03])
    assert all(math.isclose(a, b) for a, b in zip(got, [0.03, 0.06, 0.06])), got
    return "Holm self-test passed: p = [0.01, 0.04, 0.03] gives %s." % [round(x, 6) for x in got]


PVALS = []  # data/pvalues.csv: one line per test in every table
PNAME = {"MCC": "MCC", "F1": "F1", "P": "precision", "R": "recall", "FPR": "FPR", "FNR": "FNR"}


def plain(t):
    return t.replace("$\\times$", "x").replace("$", "")


def pval_row(table, metric, family, row, n, test, m, p_raw, p_holm=None):
    """One line of data/pvalues.csv (tested rows only)."""
    if not isnum(p_raw):
        return
    used = p_holm if p_holm is not None else p_raw
    PVALS.append([table, metric, plain(family), plain(row), n, test, m, "%.6g" % p_raw,
                  "%.6g" % p_holm if p_holm is not None else "",
                  "yes" if used <= ALPHA else "no"])


# ================================================================ LaTeX ==
STYLE = "\\footnotesize\\setlength{\\tabcolsep}{3pt}\\renewcommand{\\arraystretch}{1.15}"


def ncols(colspec):
    return sum(1 for ch in colspec if ch in "lrcp")


def grp(n, text):
    """A full-width group row (v6): the setting in italics, the levels below it
    indented with \\quad."""
    return "\\multicolumn{%d}{|l|}{%s} \\\\" % (n, text)


def tex_rows(rows):
    return [r if isinstance(r, str) else " & ".join(r) + r" \\" for r in rows]


def tabular(colspec, head, rows, title=None):
    """One boxed tabular (v6): vertical lines between all columns, \\hline
    between header, groups and body; optional panel title above the box."""
    n = ncols(colspec)
    out = ["\\begin{tabular}{%s}" % colspec]
    if title:
        out.append("\\multicolumn{%d}{l}{%s} \\\\" % (n, title))
    out += ["\\hline"] + head + ["\\hline"] + tex_rows(rows)
    if out[-1] != "\\hline":
        out.append("\\hline")
    return out + ["\\end{tabular}"]


def caption_cmd(label, title, legend, short):
    return "\\caption[%s]{\\textbf{%s} %s}\\label{tab:%s}" % (short, title, legend, label)


def write_v6(label, title, legend, panels, short, split=False):
    """One \\input-ready file in the v6 style: \\footnotesize, tabcolsep 3pt,
    arraystretch 1.15, a bold title and one legend sentence as the caption.
    panels: [(panel title or None, colspec, head lines, rows)], stacked; rows
    are lists of cells or ready lines (group rows, \\hline). split: every panel
    after the first in a float of its own, headed "Table N (continued)" (for
    tables taller than a page)."""
    lines = ["%% generated by %s; do not edit by hand" % SCRIPT, "\\begin{table}[tbp]",
             "\\centering", STYLE, caption_cmd(label, title, legend, short)]
    for k, (ptitle, colspec, head, rows) in enumerate(panels):
        if k and split:
            lines += ["\\end{table}", "", "\\begin{table}[tbp]", "\\centering", STYLE,
                      "\\emph{Table~\\ref{tab:%s} (continued)}" % label, "", "\\smallskip", ""]
        elif k:
            lines += ["", "\\medskip", ""]
        lines += tabular(colspec, head, rows, ptitle)
    lines.append("\\end{table}")
    with open(os.path.join(TAB, label + ".tex"), "w") as fh:
        fh.write("\n".join(lines) + "\n")
    INDEX.append(("tables/%s.tex" % label, "tab:" + label))


def grouped(groups, n):
    """Rows of [(group label, [rows])]: each group a full-width italic row with
    its levels indented below it (\\quad label), \\hline after each group."""
    out = []
    for g, rows in groups:
        if not rows:
            continue
        out.append(grp(n, "\\textit{%s}" % g))
        out += [["\\quad " + r[0]] + list(r[1:]) for r in rows]
        out.append("\\hline")
    return out


def stack(*parts, align="c", v="c"):
    """A header cell on several lines; v: "b" for the first of two header rows
    (its last line on the row's baseline), "t" for the second (its first line
    there), "c" centred."""
    return "\\begin{tabular}[%s]{@{}%s@{}}%s\\end{tabular}" % (v, align, "\\\\".join(parts))


INDEX = []          # (file, label) of everything written
README_ROWS = []    # (file, purpose, inputs)
NOTES = []          # README notes


# ================================================================== runs ==
def grid_ids():
    """[(id, cell, repeat, name)] from run_ids_proposed.csv."""
    out = []
    with open(RUN_IDS) as fh:
        for r in csv.DictReader(fh):
            m = CSV_MODEL[r["model"]]
            g = CSV_RULE[r["rule"]]
            b = "us" if r["balancing"] == "undersampling" else "nb"
            f = 1 if r["finetuning"] == "on" else 0
            name = R.grid_run_name(r["topology"], m, LR[m], g, b, f, int(r["repeat"]))
            out.append((int(r["id"]), (r["topology"], m, g, b, f), int(r["repeat"]), name))
    return out


def blocking_ids():
    """[(B-id, model, merge, bal, arm, repeat, name, run dir)], per model in
    execution order (runner env id)."""
    rows = [json.loads(l) for l in open(os.path.join(BLK_DIR, "results.jsonl")) if l.strip()]
    rows = [r for r in rows if r.get("status") == "finished"]
    out, k = [], 0
    for m in MODELS:
        mine = sorted((r for r in rows if "-%s-" % m in r["name"]), key=lambda r: r["env_id"])
        for r in mine:
            k += 1
            mm = re.match(r"blocking-(\w+)-(\w+)-(\w+)-(\w+)-lr.*-(noev|ev)-r(\d+)$", r["name"])
            out.append(("B%d" % k, mm[2], mm[3], mm[4], mm[5], int(mm[6]), r["name"],
                        os.path.join(BLK_DIR, "runs", r["name"]), mm[1]))
    return out


# ============================================================ grid values ==
def load_counts(con, scope="all"):
    """{run: {peer: {source: {window: (tp, fp, tn, fn)}}}} of one flow scope
    (all = conn flows and ARP records; conn = conn flows only)."""
    out = defaultdict(lambda: defaultdict(lambda: defaultdict(dict)))
    for run, peer, src, w, tp, fp, tn, fn in con.execute(
            "SELECT run, peer, source, window, tp, fp, tn, fn FROM window_counts "
            "WHERE scope = ? AND source IN ('local', 'merged', 'slips') "
            "ORDER BY run, peer, source, window", (scope,)):
        out[run][peer][src][w] = (tp, fp, tn, fn)
    return out


ALIGN = Counter()  # label windows found / missing for the compared model windows


def pooled_alerts(counts, run, peers):
    """The Slips alert labels scored on the flows the local and merged lineages
    are compared on: the label stream's window w + 1 holds exactly the flows
    of model window w (labels are finalized one window after a flow arrives;
    the ground-truth counts agree in every window)."""
    s = [0, 0, 0, 0]
    for p in peers:
        lo = counts[run][p].get("local", {})
        me = counts[run][p].get("merged", {})
        lab = counts[run][p].get("slips", {})
        for w in sorted(lo):
            if w not in me:
                continue
            if (w + 1) not in lab:
                ALIGN["missing"] += 1
                continue
            ALIGN["found"] += 1
            for i in range(4):
                s[i] += lab[w + 1][i]
    return tuple(s)


def run_values(con, keep):
    """{(run, level): {...}} with level 'network' (all peers) or a role: the
    local and merged metrics (windows both lineages scored), the Slips alerts
    on the same flows, the alert labels over all windows, the raw matrices and
    the connection-only matrices of local and merged."""
    counts = load_counts(con, "all")
    conn = load_counts(con, "conn")
    roles = defaultdict(dict)
    for run, peer, var in con.execute("SELECT run, peer, variant FROM peers ORDER BY run, peer"):
        roles[run][peer] = var
    vals = {}
    for run in sorted(keep):
        levels = [("network", sorted(roles[run]))] + [
            (r, sorted(p for p, v in roles[run].items() if v == r)) for r in ROLES]
        for lvl, peers in levels:
            if not peers:
                continue
            lo, me = pooled(counts, run, peers, "local", "merged")
            al = pooled_alerts(counts, run, peers)
            lab, _ = pooled(counts, run, peers, "slips")
            clo, cme = pooled(conn, run, peers, "local", "merged")
            vals[(run, lvl)] = {"peers": len(peers), "local": metrics(*lo),
                                "merged": metrics(*me), "alerts": metrics(*al),
                                "label": metrics(*lab), "m_local": lo, "m_merged": me,
                                "m_alerts": al, "m_label": lab, "c_local": clo, "c_merged": cme}
    return vals


def cell_values(vals, ids):
    """{(cell, level): {key: cell value}}: means over the cell's runs of the
    defined run values (repeats averaged)."""
    runs_of = defaultdict(list)
    for i, cell, rep, name in ids:
        runs_of[cell].append(name)
    out = {}
    for cell, names in sorted(runs_of.items()):
        for lvl in LEVELS:
            rv = [vals[(n, lvl)] for n in names if (n, lvl) in vals]
            if not rv:
                continue
            d = {"runs": len(rv)}
            for m in METRICS:
                d["local_" + m] = mean_def(v["local"][m] for v in rv)
                d["merged_" + m] = mean_def(v["merged"][m] for v in rv)
                d["diff_" + m] = mean_def(v["merged"][m] - v["local"][m] for v in rv)
                d["alerts_" + m] = mean_def(v["alerts"][m] for v in rv)
                d["label_" + m] = mean_def(v["label"][m] for v in rv)
            d["undef_diff_MCC"] = sum(1 for v in rv
                                      if not isnum(v["merged"]["MCC"] - v["local"]["MCC"]))
            out[(cell, lvl)] = d
    return out


UNDEF_CATS = ("local only", "merged only", "both")


def undefined_mcc(vals, ids):
    """Runs whose pooled MCC is undefined (a margin of the confusion matrix is
    0: one class predicted for every flow, or no flow of a class), split by
    lineage. Returns ({level: [local only, merged only, both]}, one row per
    undefined lineage: run ID, level, cell, lineage, the class it predicts for
    every flow, the reason, TP, FP, TN, FN)."""
    id_of = {n: (i, c) for i, c, _, n in ids}
    cnt = {lvl: [0, 0, 0] for lvl in LEVELS}
    rows = []
    for (run, lvl), v in sorted(vals.items(), key=lambda kv: (id_of[kv[0][0]][0],
                                                              LEVELS.index(kv[0][1]))):
        lu, mu = not isnum(v["local"]["MCC"]), not isnum(v["merged"]["MCC"])
        cat = "both" if lu and mu else "local only" if lu else "merged only" if mu else "none"
        if cat == "none":
            continue
        cnt[lvl][UNDEF_CATS.index(cat)] += 1
        i, c = id_of[run]
        for lin, und in (("local", lu), ("merged", mu)):
            if not und:
                continue
            tp, fp, tn, fn = v["m_" + lin]
            pred = "benign" if tp + fp == 0 else "malicious" if tn + fn == 0 else ""
            reason = ("predicts every flow %s" % pred if pred else
                      "no malicious flow" if tp + fn == 0 else "no benign flow")
            if pred == "malicious":
                NOTES.append("Undefined MCC: run %d (%s) %s lineage predicts EVERY flow "
                             "malicious (the thesis text assumes benign)" % (i, lvl, lin))
            rows.append([i, LEVEL_NAME.get(lvl, lvl), "%s/%s/%s/%s/FT %s" % (
                c[0], NAME[c[1]], NAME[c[2]], NAME[c[3]], NAME[c[4]]), lin, pred, reason,
                tp, fp, tn, fn])
    return cnt, rows


def undef_text(cnt, levels):
    return ("Runs with an undefined MCC (local only / merged only / both): %s." % "; ".join(
        "%s %s" % (LEVEL_NAME.get(l, l), "/".join(str(x) for x in cnt[l])) for l in levels))


def pooled(counts, run, peers, a, b=None):
    """Matrix of lineage a summed over its windows (common with lineage b when
    given) and over the peers; with b also b's matrix on the same windows."""
    sa, sb = [0, 0, 0, 0], [0, 0, 0, 0]
    for p in peers:
        da = counts[run][p].get(a, {})
        db = counts[run][p].get(b, {}) if b else None
        for w in sorted(da):
            if b and w not in db:
                continue
            for i in range(4):
                sa[i] += da[w][i]
                if b:
                    sb[i] += db[w][i]
    return tuple(sa), (tuple(sb) if b else None)




# ================================================================ scans ==
def cached(kind, run, run_dir, compute):
    d = os.path.join(CACHE, kind)
    os.makedirs(d, exist_ok=True)
    path = os.path.join(d, run + ".json")
    env = R.read_env_id(run_dir)
    if os.path.isfile(path):
        got = json.load(open(path))
        if got.get("env_id") == env:
            return got["data"]
    data = compute()
    with open(path, "w") as fh:
        json.dump({"env_id": env, "data": data}, fh)
    return data


def outcome(lag):
    """Window of a trained flow's first alert: 0 its own (or earlier), 1 the
    next one, 2 later (a flip at K = 1: trained as benign)."""
    return 0 if lag <= 0 else 1 if lag == 1 else 2







def delay_scan(run):
    """Per peer (DB peer id), over its TRAINED flows (deferral_eval.eval_peer):
    flips at K = 1 and the trained flow count, the outcome of every alerted
    trained flow {outcome: count}, and its alert delay jointly with the outcome
    {"outcome|delay s (0.1 s)": count}."""
    import deferral_eval
    out = {}
    with tempfile.TemporaryDirectory(prefix="thesis-defer-") as tmp:
        for pid, po in R.ch_peer_outs(run):
            fl = os.path.join(po, "federated_network_module")
            if not all(os.path.isfile(os.path.join(fl, f))
                       for f in ("trained_labels.jsonl", "alert_uids.jsonl")):
                continue
            pd = os.path.join(tmp, pid)
            os.makedirs(pd)
            os.symlink(os.path.abspath(po), os.path.join(pd, "slips_output"))
            row, (lags, _, lat, timed) = deferral_eval.eval_peer(pd, set())
            row["lag_windows_hist"] = {str(k): v for k, v in row["lag_windows_hist"].items()}
            out[pid] = {"row": {k: row.get(k) for k in ("flips_k1", "trained_flows",
                                                       "lag_windows_hist")},
                        "outcome": dict(sorted(Counter(str(outcome(x)) for x in lags).items())),
                        "timed": dict(sorted(Counter("%d|%.1f" % (outcome(g), x)
                                                     for g, x in timed).items()))}
    return out


def delay_pools(ids, dscan, roles_of, bal=None):
    """Per (topology, role) over the runs (only those of balancing `bal`,
    "nb" or "us", when given): pooled delay counter, outcome counts, joint (outcome, delay)
    counter, and the per-run flip shares (% of the role's trained flows)."""
    pool = defaultdict(lambda: {"delay": Counter(), "outcome": Counter(), "timed": Counter(),
                                "flip_runs": [], "runs": 0})
    for i, cell, rep, name in ids:
        if name not in dscan or (bal and cell[3] != bal):
            continue
        per_run = defaultdict(lambda: [0, 0])
        for pid, d in sorted(dscan[name].items()):
            role = roles_of.get((name, pid))
            if not role:
                continue
            p = pool[(cell[0], role)]
            p["outcome"].update(d["outcome"])
            for key, v in d["timed"].items():
                p["timed"][key] += v
                p["delay"][key.split("|")[1]] += v
            per_run[role][0] += d["row"].get("flips_k1") or 0
            per_run[role][1] += d["row"].get("trained_flows") or 0
        for role, (fl, tr) in per_run.items():
            pool[(cell[0], role)]["flip_runs"].append(100.0 * fl / tr if tr else float("nan"))
            pool[(cell[0], role)]["runs"] += 1
    return pool

def sofar_scan(run):
    return {pid: R.ch_sofar_last(po) for pid, po in R.ch_peer_outs(run)}


def wmedian(counter):
    """Median of {value: count}."""
    items = sorted((float(k), v) for k, v in counter.items())
    n = sum(v for _, v in items)
    if not n:
        return float("nan")
    lo_i, hi_i = (n - 1) // 2, n // 2
    acc, lo, hi = 0, None, None
    for x, v in items:
        if lo is None and acc + v > lo_i:
            lo = x
        if hi is None and acc + v > hi_i:
            hi = x
            break
        acc += v
    return (lo + hi) / 2.0


# ================================================================ tables ==
def diff_cols(xs, lower_better=False):
    s = summary(xs)
    b, e, w = bew(xs, lower_better)
    p = wilcoxon(xs)
    return s, (b, e, w), p


def r0_noise(vals, ids):
    rep_cells = []
    by = defaultdict(list)
    for i, cell, rep, name in ids:
        by[cell].append((i, name))
    for cell, runs in sorted(by.items(), key=lambda kv: kv[1][0][0]):
        if len(runs) > 1:
            rep_cells.append((cell, runs))
    per, csvr = {"network": [], "weak": []}, []
    und = {lvl: [0, 0, 0] for lvl in ("network", "weak")}
    for cell, runs in rep_cells:
        t, m, g, b, f = cell
        assert b == "us", cell
        for lvl in und:
            for _, n in runs:
                v = vals.get((n, lvl))
                if v:
                    lu, mu = not isnum(v["local"]["MCC"]), not isnum(v["merged"]["MCC"])
                    if lu or mu:
                        und[lvl][2 if lu and mu else 0 if lu else 1] += 1
        cols = ["%d--%d" % (runs[0][0], runs[-1][0]), NAME[m], NAME[g], NAME[f],
                str(len(runs))]
        if any(und[lvl][2] or und[lvl][0] or und[lvl][1] for lvl in und):
            NOTES.append("res-noise: repeats with an undefined MCC (local only / merged only / "
                         "both): %s; they are left out of mean, SD and range" % "; ".join(
                             "%s %s" % (LEVEL_NAME.get(l, l), "/".join(map(str, und[l])))
                             for l in und))
            und = {lvl: [0, 0, 0] for lvl in und}
        for lvl in ("network", "weak"):
            d = [vals[(n, lvl)]["merged"]["MCC"] - vals[(n, lvl)]["local"]["MCC"]
                 for _, n in runs if (n, lvl) in vals]
            dd = [x for x in d if isnum(x)]
            s = summary(dd)
            per[lvl].append(cols + [pm(s["mean"], s["sd"]), ci(min(dd), max(dd)) if dd else "–"])
            csvr.append([runs[0][0], runs[-1][0], m, g, b, f, len(runs), lvl] + [
                "%.6f" % x if isnum(x) else "" for x in d])
    head = [" & ".join(["Run IDs", "Model", "Merge rule", "Fine-tuning", "Repeats",
                        "Mean $\\pm$ SD", "Range [min, max]"]) + r" \\"]
    write_v6("res-noise", "MCC difference of the repeated cells.",
             "Per repeated cell (small topology, undersampling), the difference merged $-$ local "
             "of each repeat, mean $\\pm$ SD and range over the repeats; (a) all peers, (b) the "
             "weak peer.", [("\\textbf{(a)} All peers", "|l|l|l|l|r|r|r|", head, per["network"]),
                            ("\\textbf{(b)} Weak peer", "|l|l|l|l|r|r|r|", head, per["weak"])],
             short="Repeated cells")
    README_ROWS.append(("tables/res-noise.tex", "R0: how much identical runs differ (7 repeated "
                        "cells, MCC difference per repeat)", "results.sqlite (grid)"))
    README_ROWS.append(("figures/grid-FD1.pdf", "FD1 next to R0: each repeat's MCC difference "
                        "per repeated cell next to all cells' values; all peers, strong, weak",
                        "results.sqlite (grid)"))
    return csvr


def matched_p(cells, factor, levels, lvl_of, metric="MCC"):
    """p across the levels of one setting on matched cells (spec 3) and the
    number of matched sets."""
    idx = {"topology": 0, "model": 1, "merge": 2, "bal": 3, "ft": 4}[factor]
    restrict = {"topology": lambda c: c[2] in ("avg", "prox"),
                "merge": lambda c: c[0] in ("medium", "large")}.get(factor, lambda c: True)
    blocks = defaultdict(dict)
    for (cell, lvl), d in cells.items():
        if lvl != lvl_of or not restrict(cell):
            continue
        key = cell[:idx] + cell[idx + 1:]
        blocks[key][cell[idx]] = d["diff_" + metric]
    full = [[b[l] for l in levels] for k, b in sorted(blocks.items()) if all(l in b for l in levels)]
    if len(levels) == 2:
        d = [a - b for a, b in full if isnum(a) and isnum(b)]
        return wilcoxon(d), len(d)
    return friedman(full)


def role_matched_p(cells, metric="MCC"):
    blocks = defaultdict(dict)
    for (cell, lvl), d in cells.items():
        if lvl in ROLES and cell[0] in ("medium", "large"):
            blocks[cell][lvl] = d["diff_" + metric]
    full = [[b[r] for r in ROLES] for c, b in sorted(blocks.items()) if all(r in b for r in ROLES)]
    return friedman(full)


ROLE_TOPO = "Peer role $\\times$ topology"


def setting_rows():
    """R1 row specs: (block, label, level, predicate). Role and peer role x
    topology rows use role values, all others all-peers values."""
    rows = [("All", "All cells", "network", lambda c: True)]
    rows += [("Peer role", r, r, lambda c: True) for r in ROLES]
    rows += [(ROLE_TOPO, "%s, %s" % (t, r), r, lambda c, t=t: c[0] == t)
             for t in TOPOS for r in ROLES]
    rows += [("Topology", t, "network", lambda c, t=t: c[0] == t) for t in TOPOS]
    rows += [("Model", NAME[m], "network", lambda c, m=m: c[1] == m) for m in MODELS]
    rows += [("Merge rule", NAME[g], "network", lambda c, g=g: c[2] == g) for g in MERGES]
    rows += [("Class balancing", NAME[b], "network", lambda c, b=b: c[3] == b) for b in BALS]
    rows += [("Fine-tuning", NAME[f], "network", lambda c, f=f: c[4] == f) for f in FTS]
    return rows


def settings_raw(cells, blocks=None, metric="MCC"):
    """R1 values of one metric on a cells dict (keys local_<m>, merged_<m>,
    diff_<m>): one dict per row with cells (rows without any cell, e.g. small x
    middle, are left out) and the across-level test of each setting
    {block: (p, matched sets)}; the peer role x topology block has none."""
    specs = [x for x in setting_rows() if not blocks or x[0] in blocks]
    tests = {"Peer role": lambda: role_matched_p(cells, metric),
             "Topology": lambda: matched_p(cells, "topology", TOPOS, "network", metric),
             "Model": lambda: matched_p(cells, "model", MODELS, "network", metric),
             "Merge rule": lambda: matched_p(cells, "merge", MERGES, "network", metric),
             "Class balancing": lambda: matched_p(cells, "bal", BALS, "network", metric),
             "Fine-tuning": lambda: matched_p(cells, "ft", FTS, "network", metric)}
    across = {b: f() for b, f in tests.items() if any(x[0] == b for x in specs)}
    raw = []
    for block, label, lvl, pred in specs:
        ds = [d for (c, l), d in sorted(cells.items()) if l == lvl and pred(c)]
        if not ds:
            continue
        s, bw, p = diff_cols([d["diff_" + metric] for d in ds], metric in LOWER_BETTER)
        raw.append(dict(block=block, label=label, lvl=lvl, s=s, bw=bw, p=p, cells=len(ds),
                        lo=summary(d["local_" + metric] for d in ds),
                        me=summary(d["merged_" + metric] for d in ds)))
    return raw, across


def across_text(p, sets):
    """'levels differ: p = ... (n matched sets)' of a group row (a single test,
    not adjusted)."""
    if not isnum(p):
        return "levels differ: no test (%d matched sets)" % sets
    return "levels differ: %s (%d matched sets)" % (
        "$p <$\\,0.001" if p < 0.001 else "$p$ = " + pfmt(p), sets)


def all_roles_positive(cells):
    """The cells in which the MCC difference of every role is positive (small
    cells: strong and weak). Returns ([(cell, {role: diff})], number of cells)."""
    out, tot = [], 0
    for cell in sorted({c for (c, l) in cells if l == "network"}):
        rs = {r: cells[(cell, r)]["diff_MCC"] for r in ROLES if (cell, r) in cells}
        tot += 1
        if all(isnum(x) and x > 0 for x in rs.values()):
            out.append((cell, rs))
    return out, tot


BEW_HEAD = (stack("Merged vs", "local", v="b"), stack("better/equal/", "worse", v="t"))
SETTING_TITLE = {"MCC": "MCC", "F1": "F$_1$", "R": "Recall", "FPR": "FPR"}
SETTING_LABEL = {"MCC": "res-settings", "F1": "res-settings-f1", "R": "res-settings-recall",
                 "FPR": "res-settings-fpr"}


def r1_settings(cells, metric="MCC"):
    """R1 (MCC: res-settings, results chapter) and its F1 / recall / FPR
    versions (v7, appendix): one code path, the metric a parameter. Panel (a)
    local and merged, panel (b) the difference with its tests; the across-level
    test on each setting's group row. Returns the raw rows (consistency check
    against the role tables)."""
    label, mt, low = SETTING_LABEL[metric], SETTING_TITLE[metric], metric in LOWER_BETTER
    mlow = METRIC_TEX[metric]
    raw, across = settings_raw(cells, metric=metric)
    order = [b for k, b in enumerate(r["block"] for r in raw)
             if b not in [x["block"] for x in raw[:k]]]
    for b in order:  # v8: Holm within each setting block; All cells is a single test
        rs = [r for r in raw if r["block"] == b]
        adj = holm([r["p"] for r in rs]) if b != "All" else [None] * len(rs)
        m = sum(1 for r in rs if isnum(r["p"])) if b != "All" else 1
        for r, ph in zip(rs, adj):
            r["p_holm"], r["m"] = (ph if isnum(ph) else None) if b != "All" else None, m
            r["family"] = b if b != "All" else "single"
            r["p_used"] = r["p_holm"] if r["p_holm"] is not None else r["p"]
            pval_row(label, PNAME[metric], r["family"], r["label"], r["s"]["n"], "Wilcoxon",
                     m, r["p"], r["p_holm"])
        if b in across:
            pval_row(label, PNAME[metric], "single", "%s: levels differ" % b, across[b][1],
                     "Friedman" if len(rs) > 2 else "Wilcoxon", 1, across[b][0])
    pa, pb = [], []
    for b in order:
        rs = [r for r in raw if r["block"] == b]
        if b != "All":
            pa.append(grp(4, "\\textit{%s}" % b))
            pb.append(grp(7, "\\textit{%s}" % b + (" \\quad " + across_text(*across[b])
                                                   if b in across else "")))
        for r in rs:
            s, lab = r["s"], (r["label"] if b == "All" else "\\quad " + r["label"])
            pa.append([lab, str(s["n"]), pm(r["lo"]["mean"], r["lo"]["sd"]),
                       pm(r["me"]["mean"], r["me"]["sd"])])
            pb.append([lab, pm(s["mean"], s["sd"]), num(s["median"]), ci(*s["ci90"]),
                       ci(*s["ci99"]), ints(*r["bw"]), pfmt(r["p_used"])])
        pa.append("\\hline")
        pb.append("\\hline")
    head_a = [" & ".join(["Setting / level", "Cells", "Local " + mlow, "Merged " + mlow]) + r" \\"]
    head_b = [" & ".join(["", "\\multicolumn{4}{c|}{Difference, merged $-$ local}",
                          BEW_HEAD[0], "\\multicolumn{1}{c|}{Test $\\neq 0$}"]) + r" \\",
              " & ".join(["Setting / level", "Mean $\\pm$ SD", "Median", "90\\% CI", "99\\% CI",
                          BEW_HEAD[1], "$p$"]) + r" \\"]
    legend = ("(a) Local and merged model, mean $\\pm$ SD over cells. (b) Their difference%s. "
              "$p$: Wilcoxon signed-rank test; levels differ: Friedman test (Wilcoxon for two "
              "levels) on matched cells; $p$ is Holm-adjusted within each block of rows, the "
              "All-cells row and the levels-differ tests are single tests."
              % ("; lower is better" if low else ""))
    write_v6(label, "%s per setting." % mt, legend, [
        ("\\textbf{(a)} %s of the local and the merged model" % mt, "|l|r|r|r|", head_a, pa),
        ("\\textbf{(b)} %s difference" % mt, "|l|r|r|r|r|c|r|", head_b, pb)],
        short="%s per setting" % mt, split=True)
    README_INFO["tables/%s.tex" % label] = (
        ("R1" if metric == "MCC" else "R1 for %s (v7)" % metric) +
        ": local and merged %s (panel a) and the difference with its tests (panel b) per "
        "setting, incl. peer role x topology; group rows carry the across-level test and its "
        "matched sets%s" % (metric, " (main table; role rows answer RQ3)" if metric == "MCC"
                            else "; lower is better" if low else ""), "results.sqlite (grid)")
    return raw


def same(a, b):
    """Equal, with NaN equal to NaN (tuples elementwise)."""
    if isinstance(a, tuple):
        return len(a) == len(b) and all(same(x, y) for x, y in zip(a, b))
    if isinstance(a, float) and isinstance(b, float) and a != a and b != b:
        return True
    return a == b


CHECKS = []  # README lines of the consistency checks
TEXT_FACTS = []  # README: what v6 took out of the captions, for the thesis text


def check_r1_r4(r1, r4):
    """v7: the All row of every per-setting table equals the metric's row of
    res-network, its peer-role rows those of res-weak / -strong / -middle
    (cells, local, merged, difference, better/equal/worse, p)."""
    k = 0
    for m, raw in sorted(r1.items()):
        for r in raw:
            if r["block"] not in ("All", "Peer role"):
                continue
            t = r4[r["lvl"]][m]
            for part in ("s", "lo", "me"):
                for key in ("n", "mean", "sd", "median", "ci90", "ci99"):
                    assert same(r[part][key], t[part][key]), (m, r["label"], part, key)
            assert r["cells"] == t["cells"] and r["bw"] == t["bw"] and same(r["p"], t["p"]), (
                m, r["label"])
            assert same(r["p_used"], t["p_used"]), (m, r["label"], r["p_used"], t["p_used"])
            k += 1
    assert k == 4 * len(r1), k
    return ("Consistency check passed: in res-settings and the F1 / recall / FPR per-setting "
            "tables, the All-cells row equals the metric's row of res-network and the peer-role "
            "rows those of res-weak / -strong / -middle (%d rows: cells, local, merged, "
            "difference, better/equal/worse, raw p and the printed (Holm-adjusted) p)." % k)


def r3a_labels(cells, vals):
    """R3a: quality of the Slips alert labels per topology and role (role values
    per cell, repeats averaged): label recall; label precision and FPR as
    panels unless they are 1 and 0 in every run."""
    fp_any = sum(v["m_label"][1] for v in vals.values())
    no_tp = sum(1 for v in vals.values() if v["m_label"][0] == 0)
    perfect = fp_any == 0 and no_tp == 0
    ms = ["R"] if perfect else ["R", "P", "FPR"]
    names = {"R": "Label recall", "P": "Label precision", "FPR": "Label FPR"}
    groups = {m: [] for m in ms}
    csvr = []
    for t in TOPOS:
        per = {m: [] for m in ms}
        for role in ROLES:
            cs = [d for (c, l), d in sorted(cells.items()) if l == role and c[0] == t]
            if not cs:
                continue
            crow = [t, role, len(cs)]
            for m in ms:
                s = summary(d["label_" + m] for d in cs)
                per[m].append([role, str(s["n"]), pm(s["mean"], s["sd"]), num(s["median"]),
                               ci(*s["ci90"]), ci(*s["ci99"])])
                crow += [m, s["n"], s["mean"], s["sd"], s["median"], *s["ci90"], *s["ci99"]]
            csvr.append(crow)
        for m in ms:
            groups[m].append((t, per[m]))
    head = lambda m: [" & ".join(["", "", "\\multicolumn{4}{c|}{%s}" % names[m]]) + r" \\",  # noqa: E731
                      " & ".join(["Topology / peer role", "Cells", "Mean $\\pm$ SD", "Median",
                                  "90\\% CI", "99\\% CI"]) + r" \\"]
    if not perfect:
        NOTES.append("R3a: label precision / FPR are not 1 / 0 in every run (%d false-positive "
                     "labels, %d run values without a true positive): added as panels."
                     % (fp_any, no_tp))
    legend = ("Recall of each peer role's alert labels against the ground truth, mean $\\pm$ SD, "
              "median and confidence intervals of the mean over cells." if perfect else
              "Recall, precision and FPR (lower is better) of each peer role's alert labels "
              "against the ground truth, mean $\\pm$ SD, median and confidence intervals of the "
              "mean over cells.")
    panels = [(None if perfect else "\\textbf{(%s)} %s" % ("abc"[k], names[m]), "|l|r|r|r|r|r|",
               head(m), grouped(groups[m], 6)) for k, m in enumerate(ms)]
    write_v6("res-labels", "Quality of the Slips alert labels.", legend, panels,
             short="Label quality")
    README_INFO["tables/res-labels.tex"] = (
        "R3a: recall of the Slips alert labels per topology and role (label precision 1 and "
        "FPR 0 in every run: state it in the text)" if perfect else
        "R3a: recall, precision and FPR of the Slips alert labels per topology and role",
        "results.sqlite (grid)")
    return csvr, perfect


def r3b_delay(ids, dscan, roles_of):
    """R3b: label delay (pooled over the alerted trained flows of a group's
    runs) and flips (per cell, repeats averaged), per topology and role, for
    the cells without class balancing and with undersampling."""
    flip_run = {}
    for i, cell, rep, name in ids:
        acc = defaultdict(lambda: [0, 0])
        for pid, d in sorted(dscan.get(name, {}).items()):
            role = roles_of.get((name, pid))
            if role:
                acc[role][0] += d["row"].get("flips_k1") or 0
                acc[role][1] += d["row"].get("trained_flows") or 0
        for role, (f, tr) in acc.items():
            flip_run[(name, role)] = 100.0 * f / tr if tr else float("nan")
    runs_of = defaultdict(list)
    for i, cell, rep, name in ids:
        runs_of[cell].append(name)
    pools = {b: delay_pools(ids, dscan, roles_of, bal=b) for b in BALS}
    groups, csvr = [], []
    for t in TOPOS:
        rows = []
        for role in ROLES:
            if not any((t, role) in pools[b] for b in BALS):
                continue
            r, crow = [role], [t, role]
            for b in ("nb", "us"):  # no class balancing (main) first, as in the header
                fl = [mean_def(flip_run.get((n, role), float("nan")) for n in runs_of[c])
                      for c in sorted(runs_of) if c[0] == t and c[3] == b]
                fl = [x for x in fl if isnum(x)]
                fs = summary(fl)
                p = pools[b].get((t, role))
                ds = wstats(p["delay"]) if p else wstats(Counter())
                r += [str(fs["n"]), num(ds["median"], 1), num(ds["p90"], 1),
                      pm(fs["mean"], fs["sd"], 1), num(fs["median"], 1)]
                crow += [b, fs["n"], ds["n"], ds["median"], ds["p90"], fs["mean"], fs["sd"],
                         fs["median"]]
                LABEL_DELAY.append([t, role, NAME[b], fs["n"], p["runs"] if p else 0, ds["n"],
                                    len(p["delay"]) if p else 0, ds["median"], ds["p90"],
                                    ds["mean"], ds["p99"], fs["mean"], fs["sd"], fs["median"]])
            rows.append(r)
            csvr.append(crow)
            pn, pu = pools["nb"].get((t, role)), pools["us"].get((t, role))
            if pn and pu and r[2:4] == r[7:9]:  # same printed delay median and P90
                dn, du = wstats(pn["delay"]), wstats(pu["delay"])
                DELAY_SAME.append(
                    "%s %s: delay median %s s and P90 %s s print the same in both groups, but "
                    "the pooled delays are %s: no class balancing %d runs, %s alerted trained "
                    "flows, %d distinct delays, mean %.1f s, P99 %.1f s; undersampling %d "
                    "other runs, %s flows, %d distinct delays, mean %.1f s, P99 %.1f s; flips "
                    "%s %% vs %s %%. The row is computed, not copied." % (
                        t, role, r[2], r[3], "IDENTICAL" if pn["delay"] == pu["delay"] else
                        "different", pn["runs"], format(dn["n"], ","), len(pn["delay"]),
                        dn["mean"], dn["p99"], pu["runs"], format(du["n"], ","),
                        len(pu["delay"]), du["mean"], du["p99"], txt(r[4]), txt(r[9])))
        groups.append((t, rows))
    head = [" & ".join(["", "\\multicolumn{5}{c|}{No class balancing}",
                        "\\multicolumn{5}{c|}{Undersampling}"]) + r" \\",
            " & ".join(["Topology /", "", "\\multicolumn{2}{c|}{Delay (s)}",
                        "\\multicolumn{2}{c|}{Flips (\\%)}", "",
                        "\\multicolumn{2}{c|}{Delay (s)}", "\\multicolumn{2}{c|}{Flips (\\%)}"])
            + r" \\",
            " & ".join(["peer role"] + ["Cells", "Median", "90\\%",
                                                   "Mean $\\pm$ SD", "Median"] * 2) + r" \\"]
    legend = ("Delay: time from the end of a trained flow to the first alert naming it, median "
              "and the time within which 90\\% of the alerted trained flows are named, over the "
              "group's runs; flips: trained flows labelled benign and named by an alert only "
              "after training ($K = 1$), in \\% of the role's trained flows, mean $\\pm$ SD and "
              "median over cells.")
    write_v6("res-label-delay", "Label delay and flips.", legend,
             [(None, "|l|r|r|r|r|r|r|r|r|r|r|", head, grouped(groups, 11))],
             short="Label delay and flips")
    README_INFO["tables/res-label-delay.tex"] = (
        "R3b: label delay (median, P90 over the alerted trained flows) and flips (% of trained "
        "flows, mean +- SD and median over cells) per topology and role; no class balancing / "
        "undersampling", "deferral_eval on every run (trained flows)")
    return csvr


WHO = {"weak": ("the weak peer", "Its", "its"), "strong": ("the strong peers", "Their", "their"),
       "middle": ("the middle peers", "Their", "their"),
       "network": ("the whole network", "All peers'", "their")}


def role_holm(cells, r1):
    """v8: the adjusted p of every role-table row. MCC, F1, recall and FPR take
    the Peer role family of the matching per-setting table; precision is
    adjusted over its three role tests; FNR (= 1 - recall) prints recall's.
    Returns {role: {metric: (p_holm, m)}}."""
    out = {r: {} for r in ROLES}
    for m, raw in r1.items():
        for r in raw:
            if r["block"] == "Peer role":
                out[r["lvl"]][m] = (r["p_holm"], r["m"])
    pp = [diff_cols([d["diff_P"] for (c, l), d in sorted(cells.items()) if l == r])[2]
          for r in ROLES]
    adj, m = holm(pp), sum(1 for x in pp if isnum(x))
    for r, ph in zip(ROLES, adj):
        out[r]["P"] = (ph if isnum(ph) else None, m)
        out[r]["FNR"] = out[r]["R"]
    return out


def r4_role(cells, role, label, n_expected, adj=None):
    """All metrics of one role, or of all peers (role "network"), in two
    panels: (a) Slips alerts, local, merged; (b) the difference and its test.
    adj: {metric: (Holm p, m)} of the role (v8); all-peers rows are single
    tests. Returns {metric: raw values} (consistency check against R1)."""
    raw, out = [], {}
    ds = [d for (c, l), d in sorted(cells.items()) if l == role]
    assert len(ds) == n_expected, (role, len(ds))
    for m in METRICS:
        al = summary(d["alerts_" + m] for d in ds)
        lo = summary(d["local_" + m] for d in ds)
        me = summary(d["merged_" + m] for d in ds)
        s, bw, p = diff_cols([d["diff_" + m] for d in ds], m in LOWER_BETTER)
        ph, k = adj[m] if adj else (None, 1)
        used = ph if ph is not None else p
        raw.append((m, al, lo, me, s, bw, used))
        out[m] = dict(s=s, bw=bw, p=p, p_used=used, lo=lo, me=me, cells=len(ds))
        pval_row(label, PNAME[m], "Peer role" if adj else "single",
                 LEVEL_NAME.get(role, role) + (" (recall's test)" if adj and m == "FNR" else ""),
                 s["n"], "Wilcoxon", k, p, ph)
    if adj and not math.isclose(out["FNR"]["p"], out["R"]["p"], rel_tol=1e-9):
        NOTES.append("%s: the FNR test's raw p (%.6g) differs from recall's (%.6g); the table "
                     "prints recall's adjusted p" % (label, out["FNR"]["p"], out["R"]["p"]))
    pa, pb = [], []
    for m, al, lo, me, s, bw, used in raw:
        pa.append([METRIC_TEX[m], str(s["n"]), pm(al["mean"], al["sd"]), pm(lo["mean"], lo["sd"]),
                   pm(me["mean"], me["sd"])])
        pb.append([METRIC_TEX[m], pm(s["mean"], s["sd"]), num(s["median"]), ci(*s["ci90"]),
                   ci(*s["ci99"]), ints(*bw), pfmt(used)])
    head_a = [" & ".join(["Metric", "Cells", "Slips alerts", "Local model", "Merged model"])
              + r" \\"]
    head_b = [" & ".join(["", "\\multicolumn{4}{c|}{Difference, merged $-$ local}",
                          BEW_HEAD[0], "\\multicolumn{1}{c|}{Test $\\neq 0$}"]) + r" \\",
              " & ".join(["Metric", "Mean $\\pm$ SD", "Median", "90\\% CI", "99\\% CI",
                          BEW_HEAD[1], "$p$"]) + r" \\"]
    who, Its, its = WHO[role]
    legend = ("(a) %s Slips alert labels scored as a detector, and %s local and merged model, "
              "mean $\\pm$ SD over cells. (b) Difference merged $-$ local; for FPR and FNR, "
              "lower is better. $p$: Wilcoxon signed-rank test, %s." % (
                  Its, its, "Holm-adjusted over the three peer roles as in the per-setting "
                  "tables (FNR $= 1 -$ recall has recall's $p$)" if adj else
                  "single tests, not adjusted"))
    write_v6(label, "All metrics of %s." % who, legend, [
        ("\\textbf{(a)} Values", "|l|r|r|r|r|", head_a, pa),
        ("\\textbf{(b)} Difference", "|l|r|r|r|r|c|r|", head_b, pb)],
        short="All metrics, %s" % who.replace("the ", ""))
    README_INFO["tables/%s.tex" % label] = (
        "R4: all metrics of %s: Slips alerts, local, merged (panel a), difference (panel b)"
        % ("all peers (whole network, n = %d)" % n_expected if role == "network"
           else "the %s role" % role), "results.sqlite (grid)")
    return out


def wquantile(counter, p):
    """Lower quantile of {value: count}: the smallest value with at least p of
    the counts at or below it."""
    items = sorted((float(k), v) for k, v in counter.items() if v)
    need, acc = math.ceil(p * sum(v for _, v in items)), 0
    for x, v in items:
        acc += v
        if acc >= need:
            return x
    return items[-1][0] if items else float("nan")


def wstats(counter):
    """median, mean, SD, P90, P99 of {value: count} (lower quantiles: P90 = the
    smallest value with at least 90 % of the flows at or below it)."""
    items = sorted((float(k), v) for k, v in counter.items() if v)
    n = sum(v for _, v in items)
    if not n:
        return dict(n=0, median=float("nan"), mean=float("nan"), sd=float("nan"),
                    p90=float("nan"), p99=float("nan"))
    mean = sum(x * v for x, v in items) / n
    var = sum(v * (x - mean) ** 2 for x, v in items) / (n - 1) if n > 1 else float("nan")
    return dict(n=n, median=wmedian(counter), mean=mean, sd=math.sqrt(var) if var == var else var,
                p90=wquantile(counter, 0.90), p99=wquantile(counter, 0.99))


def qstats(xs):
    """median, mean, SD, P90, P99 of plain values (P90/P99: numpy 'lower')."""
    v = sorted(x for x in xs if isnum(x))
    if not v:
        return dict(n=0, median=float("nan"), mean=float("nan"), sd=float("nan"),
                    p90=float("nan"), p99=float("nan"))
    return dict(n=len(v), median=statistics.median(v), mean=statistics.mean(v),
                sd=statistics.stdev(v) if len(v) > 1 else float("nan"),
                p90=float(np.percentile(v, 90, method="inverted_cdf")),
                p99=float(np.percentile(v, 99, method="inverted_cdf")))




def flip_latency_figure(ids, dscan, roles_of, bal, fname):
    """One figure, trained flows pooled per topology (rows) over the runs
    without class balancing (bal "nb") or with undersampling (bal "us"): the window of the first
    alert per role (left), and per role the alert delay histogram split by that
    window (right three panels, linear time in 10 s bins, x range per topology),
    each in % of the role's alerted trained flows."""
    plt = plt_setup()
    from matplotlib.patches import Patch
    from matplotlib.ticker import MaxNLocator, PercentFormatter
    pool = delay_pools(ids, dscan, roles_of, bal=bal)
    cols = (OI["blue"], OI["sky"], OI["vermillion"])
    names = ("on time: own window", "late: next window", "flip: later, trained as benign")
    bin_s = 10.0
    # portrait text width, wide and short panels
    fig, axes = plt.subplots(3, 4, figsize=(WIDTH_IN, WIDTH_IN * 0.64),
                             gridspec_kw={"width_ratios": [0.78, 1.2, 1.2, 1.2]})
    hists, edges, ymax, beyond = {}, {}, defaultdict(float), {}
    for t in TOPOS:
        # the x axis ends at the topology's 99.9th percentile, rounded up to a minute;
        # the few later flows are counted in the panel, not drawn
        tail = Counter()
        for r in ROLES:
            for k, v in (pool[(t, r)]["timed"].items() if pool.get((t, r)) else ()):
                tail[float(k.split("|")[1])] += v
        top = wquantile(tail, 0.999) if tail else 60.0
        edges[t] = np.arange(0.0, math.ceil(top / 60.0) * 60.0 + bin_s / 2, bin_s)
        for role in ROLES:
            p = pool.get((t, role))
            if not p or not p["runs"]:
                continue
            tot = float(sum(p["timed"].values()))
            hs = []
            for k in range(3):
                xs, ws = [], []
                for key, v in p["timed"].items():
                    o, x = key.split("|")
                    if int(o) == k:
                        xs.append(max(float(x), 0.0))
                        ws.append(v)
                hs.append(np.histogram(xs, bins=edges[t], weights=ws)[0] / tot * 100
                          if xs else np.zeros(len(edges[t]) - 1))
            hists[(t, role)] = hs
            beyond[(t, role)] = sum(v for key, v in p["timed"].items()
                                    if float(key.split("|")[1]) >= edges[t][-1])
            ymax[t] = max(ymax[t], float(np.sum(hs, axis=0).max()))
    handles = [Patch(color=cols[k], label=names[k]) for k in range(3)]
    legend_done = False
    for i, t in enumerate(TOPOS):
        ax = axes[i][0]
        rs = [r for r in ROLES if pool.get((t, r)) and pool[(t, r)]["runs"]]
        for y, r in enumerate(rs):
            c = pool[(t, r)]["outcome"]
            n = float(sum(c.values()))
            left = 0.0
            for k in range(3):
                w = 100.0 * c.get(str(k), 0) / n
                if w:
                    ax.barh(y, w, left=left, height=0.6, color=cols[k], edgecolor="white", lw=0.8)
                    if k == 0 and w >= 14:
                        ax.text(left + 2, y, "%.0f%%" % w, va="center", fontsize=7,
                                color="white")
                left += w
            ax.text(101.5, y, "%.1f%%" % (100.0 * c.get("2", 0) / n), va="center", fontsize=7)
        ax.set_xlim(0, 100)
        ax.set_ylim(2.5, -0.5)
        ax.set_yticks(range(len(rs)), rs)
        ax.set_ylabel(t, fontsize=9.5, fontweight="bold")
        ax.set_xticks([0, 50, 100], ["0", "50", "100"], fontsize=7.5)
        if i == 0:
            ax.set_title("First-alert window", fontsize=8.5)
        if i == 2:
            ax.set_xlabel("alerted trained flows (%)")
        mins = edges[t] / 60.0
        for j, r in enumerate(ROLES):
            ax = axes[i][j + 1]
            if i == 0:
                ax.set_title(r, fontsize=8.5)
            if (t, r) not in hists:
                ax.axis("off")
                if not legend_done:  # the stacked legend fills the empty panel
                    ax.legend(handles=handles, loc="center", frameon=False, fontsize=7.5,
                              handlelength=1.4, borderaxespad=0)
                    legend_done = True
                continue
            bottom = np.zeros(len(mins) - 1)
            for k in range(3):
                ax.bar(mins[:-1], hists[(t, r)][k], width=np.diff(mins), bottom=bottom,
                       align="edge", color=cols[k], lw=0)
                bottom += hists[(t, r)][k]
            ax.set_xlim(0, mins[-1])
            if beyond[(t, r)]:
                ax.text(0.98, 0.97, "%d flow%s\nafter %d min" % (
                    beyond[(t, r)], "s" if beyond[(t, r)] > 1 else "", round(mins[-1])),
                    transform=ax.transAxes, ha="right", va="top", fontsize=6.5, color=INK2)
            ax.set_ylim(0, ymax[t] * 1.05)
            ax.xaxis.set_major_locator(MaxNLocator(nbins=5, integer=True))
            ax.yaxis.set_major_locator(MaxNLocator(nbins=4))
            ax.yaxis.set_major_formatter(PercentFormatter(decimals=0))
            ax.tick_params(labelsize=7.5)
            if j > 0:
                ax.set_yticklabels([])
            if i == 2 and j == 1:  # one label, centred under the three delay columns
                ax.set_xlabel("alert delay: flow end to first alert [min]")
    if not legend_done:
        fig.legend(handles=handles, loc="lower center", ncol=3, frameon=False,
                   bbox_to_anchor=(0.5, -0.04))
    fig.suptitle("Flow alert latency in Slips peers" + ("" if bal == "nb" else
                                                        " (undersampling runs)"), fontsize=10)
    fig.tight_layout(h_pad=1.0, w_pad=0.6)
    savefig(fig, fname, "Label delay: window of the first alert per role and the alert delay "
            "per role (linear, 10 s bins, x axis up to the topology's 99.9th percentile rounded "
            "up to a minute, later flows counted in the panel), per topology (rows); trained "
            "flows of %s pooled; %% of the role's alerted trained flows; y scale shared within "
            "a topology" % ("the runs without class balancing" if bal == "nb" else
                            "the undersampling runs"), "deferral_eval on every run")
    plt.close(fig)


def r2_blocking(bids):
    sys.path.insert(0, BLK_DIR)
    import blocking_analysis as B
    ttb, blocks = [], []
    for bid, model, merge, bal, arm, rep, name, d, topo in bids:
        b, t, _, _ = B.analyse_run(d)
        att = B.attack_seconds(d)
        for x in t:
            x["model"] = model
        for x in b:
            x["model"], x["bid"] = model, bid
            tr = float(x["t_rel_attack_s"])
            x["phase"] = "before" if tr < 0 else "during" if tr <= att else "after"
        ttb += t
        blocks += b
    after = sum(1 for b in blocks if b["false_block"] and b["phase"] == "after")
    rows_a, rows_b, csvr = [], [], []
    for model in MODELS + ("all",):
        sel = [r for r in ttb if model == "all" or r["model"] == model]
        key = lambda r: (r["model"], r["rep"], r["peer"], r["ip"])  # noqa: E731
        silent = {key(r): r for r in sel if r["arm"] == "noev"}
        pairs = [(r, silent[key(r)]) for r in sel if r["arm"] == "ev" and key(r) in silent]
        pairs.sort(key=lambda pr: key(pr[0]))
        s_min = [b["ttb_cens_s"] / 60.0 for _, b in pairs]
        e_min = [a["ttb_cens_s"] / 60.0 for a, _ in pairs]
        d = [a["ttb_cens_s"] / 60.0 - b["ttb_cens_s"] / 60.0 for a, b in pairs]
        f, eq, sl = sum(1 for x in d if x < 0), sum(1 for x in d if x == 0), sum(1 for x in d if x > 0)
        p = wilcoxon(d)
        nb_s, nb_e = sum(b["censored"] for _, b in pairs), sum(a["censored"] for a, _ in pairs)
        fb = Counter((b["arm"], b["phase"]) for b in blocks if b["false_block"] and
                     (model == "all" or b["model"] == model))
        rows_a.append([NAME.get(model, "All models"), str(len(pairs)),
                       "%.1f" % statistics.median(s_min), "%.1f" % statistics.median(e_min),
                       num(statistics.median(d), 1), ints(f, eq, sl), pfmt(p)])
        rows_b.append([NAME.get(model, "All models"), str(nb_s), str(nb_e),
                       ints(fb[("noev", "before")], fb[("noev", "during")]),
                       ints(fb[("ev", "before")], fb[("ev", "during")])])
        csvr.append([model, len(pairs), statistics.median(s_min), statistics.median(e_min),
                     statistics.median(d), f, eq, sl, p, nb_s, nb_e] + [
            fb[(a, ph)] for a in ("noev", "ev") for ph in ("before", "during", "after")])
    ps = [c[8] for c in csvr[:3]]  # v8: Holm over the three models; all is a single test
    adj = holm(ps)
    for k, c in enumerate(csvr):
        ph = (adj[k] if isnum(adj[k]) else None) if k < 3 else None
        rows_a[k][-1] = pfmt(ph if ph is not None else c[8])
        pval_row("res-blocking", "time to block", "Model" if k < 3 else "single",
                 rows_a[k][0], c[1], "Wilcoxon", sum(1 for x in ps if isnum(x)) if k < 3 else 1,
                 c[8], ph)
    rows_a.insert(3, "\\hline")
    rows_b.insert(3, "\\hline")
    head_a = [" & ".join(["", "", "\\multicolumn{2}{c|}{Median (min)}",
                          stack("Difference,", "emitting $-$ silent", v="b"), "Emitting vs silent",
                          "Test $\\neq 0$"]) + r" \\",
              " & ".join(["Model", "Pairs", "Silent", "Emitting", "Median (min)",
                          "faster/equal/slower", "$p$"]) + r" \\"]
    head_b = [" & ".join(["", "\\multicolumn{2}{c|}{Never blocked}",
                          "\\multicolumn{2}{c|}{False blocks, before/during}"]) + r" \\",
              " & ".join(["Model", "Silent", "Emitting", "Silent", "Emitting"]) + r" \\"]
    legend = ("(a) Time from the attack start until a peer first blocks an attacker, per pair of "
              "the same cell, repeat, peer and attacker with the module silent and emitting "
              "evidence (an attacker never blocked counts as blocked at the end of the 90-minute "
              "attack): median per arm and of the paired differences; $p$: Wilcoxon signed-rank "
              "test, Holm-adjusted over the three models, `All models' is a single test. (b) Pairs without a block within the attack, and false blocks summed over "
              "the runs of an arm, before/during the attack.")
    if after:
        legend += " %d false blocks after the attack period are not counted." % after
        NOTES.append("R2: %d false blocks after the attack period (not in the table; in "
                     "data/false_blocks.csv)" % after)
    write_v6("res-blocking", "Time to block an attacker.", legend,
             [("\\textbf{(a)} Time to block", "|l|r|r|r|r|c|r|", head_a, rows_a),
              ("\\textbf{(b)} Attackers never blocked and false blocks", "|l|r|r|r|r|", head_b,
               rows_b)], short="Blocking")
    write_false_blocks(blocks)
    r2_false_blocks(bids, blocks)
    README_ROWS.append(("tables/res-blocking.tex", "R2: time to block, silent vs emitting arm, "
                        "never blocked and false blocks (before/during the attack)",
                        "experiments/blocking/runs (blocking_analysis.analyse_run)"))
    return csvr, blocks, ttb


TARGET_TYPE = {"peer": "peer", "router": "router", "service": "service host",
               "external": "Internet"}
BLOCK_EVIDENCE = {"alert, module evidence only": "module evidence only",
                  "alert incl. module evidence": "module and other Slips evidence",
                  "alert, SLIPS evidence only": "other Slips evidence only",
                  "P2P blame": "P2P blame (no local alert)", "unattributed": "unattributed"}


def write_false_blocks(blocks):
    """data/false_blocks.csv: every first block of a non-attacker address, with
    the target type and the evidence of the alert behind the block (the latest
    local alert on the address within 120 s before it)."""
    fb = sorted((b for b in blocks if b["false_block"]),
                key=lambda b: (int(b["bid"][1:]), b["peer"], float(b["t_rel_attack_s"])))
    write_csv(os.path.join(DATA, "false_blocks.csv"),
              ["id", "model", "arm", "repeat", "peer", "peer_role", "blocked_ip", "target_host",
               "target_type", "t_rel_attack_s", "phase", "evidence", "alert_module_evidence",
               "alert_other_evidence", "alert_to_block_s"],
              [[b["bid"], b["model"], NAME[b["arm"]], b["rep"], b["peer"], b["variant"], b["ip"],
                b["host"], TARGET_TYPE.get(b["role"], b["role"]), b["t_rel_attack_s"],
                b["phase"], BLOCK_EVIDENCE.get(b["source"], b["source"]),
                b["alert_module_evidence"], b["alert_other_types"], b["trigger_to_block_s"]]
               for b in fb])
    README_INFO["data/false_blocks.csv"] = (
        "blocking: every false block (first block of a non-attacker address): run ID, peer, "
        "address, target type (peer / router / service host / Internet), time from the attack "
        "start, before/during, evidence of the alert behind the block (module evidence count, "
        "other Slips evidence types)", "experiments/blocking/runs")


def r2_false_blocks(bids, blocks):
    """res-false-blocks (v5): one row per emitting run (all of them, also those
    without a false block) and one summary row for the silent arm."""
    fb = [b for b in blocks if b["false_block"]]
    ph_ok = all(b["phase"] in ("before", "during") for b in fb)

    def cols(sel):
        t = [float(b["t_rel_attack_s"]) / 60.0 for b in sel]
        ty = Counter(TARGET_TYPE.get(b["role"], b["role"]) for b in sel)
        return [str(len(sel)), str(len({(b["bid"], b["ip"]) for b in sel})),
                str(sum(1 for b in sel if b["phase"] == "before")),
                str(sum(1 for b in sel if b["phase"] == "during"))] + [
            str(ty[k]) for k in ("peer", "router", "service host", "Internet")] + [
            num(min(t), 1) if t else "–"]
    rows, silent = [], []
    for bid, model, merge, bal, arm, rep, name, d, topo in bids:
        if arm == "ev":
            rows.append([bid, NAME[model]] + cols([b for b in fb if b["bid"] == bid]))
        else:
            silent.append(bid)
    assert len(rows) == 9 and len(silent) == 9, (len(rows), len(silent))
    rows += ["\\hline", ["\\multicolumn{2}{|l|}{Silent arm, %d runs}" % len(silent)]
             + cols([b for b in fb if b["bid"] in silent])]
    src = Counter(BLOCK_EVIDENCE.get(b["source"], b["source"]) for b in fb)
    with_mod = src["module evidence only"] + src["module and other Slips evidence"]
    other = src["other Slips evidence only"]
    rest = len(fb) - with_mod - other
    lead = ("All %d false blocks follow" % len(fb) if fb and with_mod == len(fb) else
            "%d of the %d false blocks follow" % (with_mod, len(fb)))
    cause = ("%s an alert that contains the module's evidence; %s an alert with other Slips "
             "evidence only%s." % (lead, "none follows" if not other else "%d follow" % other,
                                   "" if not rest else "; %d have no local alert before them (%s)"
                                   % (rest, ", ".join(
                                       "%s %d" % (k, v) for k, v in sorted(src.items())
                                       if k not in ("module evidence only",
                                                    "module and other Slips evidence",
                                                    "other Slips evidence only")))))
    if not ph_ok:
        NOTES.append("res-false-blocks: some false blocks fall after the attack period; the "
                     "before/during columns do not add up to the false blocks")
    head = [" & ".join(["", "", "", "", "\\multicolumn{2}{c|}{Attack}",
                        "\\multicolumn{4}{c|}{Blocked target}", ""]) + r" \\",
            " & ".join(["Run", "Model", stack("False", "blocks"), stack("Distinct", "addresses"),
                        "Before", "During", "Peer", "Router", stack("Service", "host"),
                        "Internet", stack("First false", "block (min)")]) + r" \\"]
    legend = ("A false block is the first block of an address that is not an attacker, by one "
              "peer; per emitting run, the false blocks, the distinct addresses blocked, the "
              "false blocks before and during the attack and by target, and the time of the "
              "first false block in minutes from the attack start (negative: before it). " + cause)
    write_v6("res-false-blocks", "False blocks of the blocking experiment.", legend,
             [(None, "|l|l|r|r|r|r|r|r|r|r|r|", head, rows)], short="False blocks")
    README_INFO["tables/res-false-blocks.tex"] = (
        "R2b: false blocks per emitting run (B-ID) and the silent arm: count, distinct "
        "addresses, before/during the attack, target type, first false block (min)",
        "experiments/blocking/runs (blocking_analysis.analyse_run)")


def app_runs(ids, bids):
    by = defaultdict(list)
    for i, cell, rep, name in ids:
        by[cell].append(i)
    rows = []
    for t in TOPOS:
        if rows:
            rows.append("\\hline")
        for m in MODELS:
            for g in MERGES:
                ent = [by.get((t, m, g, bal, f), []) for bal in BALS for f in FTS]
                if not any(ent):
                    continue
                rows.append([t, NAME[m], NAME[g]] + [
                    "–" if not e else str(e[0]) if len(e) == 1 else "%d--%d" % (e[0], e[-1])
                    for e in ent])
    assert sum(1 for r in rows if not isinstance(r, str)) == 30, "app-runs: expected 30 rows"
    head = [" & ".join(["", "", "", "\\multicolumn{2}{c|}{Undersampling}",
                        "\\multicolumn{2}{c|}{No class balancing}"]) + r" \\",
            " & ".join(["Topology", "Model", "Merge rule"] + [
                "Fine-tuning on", "Fine-tuning off"] * 2) + r" \\"]
    write_v6("app-runs", "Grid runs by ID.",
             "Each row is one topology, model and merge rule, each column one class balancing "
             "and fine-tuning setting; an entry is the run ID of the cell, or the range of IDs "
             "of its repeats.", [(None, "|l|l|l|r|r|r|r|", head, rows)], short="Grid runs by ID")
    assert {b[8] for b in bids} == {"large"}, "blocking runs outside the large topology"
    rows = []
    for bid, model, merge, bal, arm, rep, name, d, topo in bids:
        if rows and rows[-1][1] != NAME[model]:
            rows.append("\\hline")
        rows.append([bid, NAME[model], NAME[merge], NAME[bal], NAME[arm], str(rep)])
    head = [" & ".join(["Run", "Model", "Merge rule", "Class balancing", "Module evidence",
                        "Repeat"]) + r" \\"]
    write_v6("app-blocking-runs", "Blocking runs by ID.",
             "Each row is one run, per model in execution order (the two arms of a repeat ran "
             "back to back); module evidence silent: the federated module emits no evidence, "
             "emitting: it does; all runs use the large topology with fine-tuning on.",
             [(None, "|l|l|l|l|l|r|", head, rows)], short="Blocking runs by ID")
    README_ROWS.append(("tables/app-runs.tex", "Appendix: grid run IDs 1-140 as a 30-row "
                        "matrix (topology x model x merge rule; balancing x fine-tuning "
                        "columns; no run names)", "run_ids_proposed.csv"))
    README_ROWS.append(("tables/app-blocking-runs.tex", "Appendix: blocking run IDs B1-B18 -> "
                        "setting and arm (no run names)", "experiments/blocking/results.jsonl"))


def tb1_traffic(ids, sofar, roles_of):
    per = defaultdict(list)
    for i, cell, rep, name in ids:
        for pid, d in sorted(sofar.get(name, {}).items()):
            role = roles_of.get((name, pid))
            if d and role:
                c, cm = d["conn"]
                a, am = d["all"]
                per[(cell[0], role)].append((c, cm, a - c, am - cm))
    groups = []
    for t in TOPOS:
        rows = []
        for role in ROLES:
            v = per.get((t, role))
            if not v:
                continue
            sc, sa = sum(x[0] for x in v), sum(x[2] for x in v)
            mc, ma = sum(x[1] for x in v), sum(x[3] for x in v)
            cs = summary([float(x[0]) for x in v])
            ars = summary([float(x[2]) for x in v])
            rows.append([role, str(len(v)),
                         "%s $\\pm$ %s" % (thin(cs["mean"]), thin(cs["sd"])),
                         "%s $\\pm$ %s" % (thin(ars["mean"]), thin(ars["sd"])),
                         "%.1f" % (100.0 * mc / sc), "%.1f" % (100.0 * ma / sa),
                         "%.1f" % (100.0 * (mc + ma) / (sc + sa))])
        groups.append((t, rows))
    head = [" & ".join(["", "", "", "", "\\multicolumn{3}{c|}{Malicious (\\%)}"]) + r" \\",
            " & ".join(["Topology / peer role", "Peer runs", "Connection flows", "ARP records",
                        "Connection", "ARP", "All"]) + r" \\"]
    write_v6("grid-TB1", "Traffic per peer and run.",
             "Connection flows and ARP records the federated module read per peer and run, "
             "mean $\\pm$ SD over the peer runs, and the malicious share pooled over the peer "
             "runs (ground truth: the source or destination is an attacker address).",
             [(None, "|l|r|r|r|r|r|r|", head, grouped(groups, 7))],
             short="Traffic per peer and run")
    README_ROWS.append(("tables/grid-TB1.tex", "Setup chapter TB1: traffic per peer and run "
                        "(regenerated on all grid runs)", "sofar_test.jsonl of every peer"))
    return per


# =============================================================== figures ==
def plt_setup():
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    plt.rcParams.update({"pdf.fonttype": 42, "ps.fonttype": 42, "font.size": 9,
                         "axes.titlesize": 9.5, "axes.labelsize": 9, "xtick.labelsize": 8,
                         "ytick.labelsize": 8, "legend.fontsize": 8, "axes.edgecolor": INK2,
                         "axes.linewidth": 0.6, "axes.spines.top": False,
                         "axes.spines.right": False, "font.family": "DejaVu Sans",
                         "svg.fonttype": "none", "savefig.bbox": "tight",
                         "savefig.pad_inches": 0.02})
    return plt


def savefig(fig, name, purpose, inputs):
    fig.savefig(os.path.join(FIG, name), metadata={"CreationDate": None, "ModDate": None})
    INDEX.append(("figures/" + name, ""))
    README_ROWS.append(("figures/" + name, purpose, inputs))


def heat_tiles(cells, lvl, t):
    """{(merge, model): (median, min, max, n)} of the cells' MCC differences
    of one topology and pooling level; a tile = the 4 cells of one merge rule
    x model (balancing x fine-tuning), repeats averaged within a cell."""
    out = {}
    for g in MERGES:
        for m in MODELS:
            v = [d["diff_MCC"] for (c, l), d in cells.items()
                 if l == lvl and c[:3] == (t, m, g)]
            v = [x for x in v if isnum(x)]
            if v:
                out[(g, m)] = (statistics.median(v), min(v), max(v), len(v))
    return out


def heat_panel(ax, tiles, norm, cmap, lim, show_y):
    rows = [g for g in MERGES if any((g, m) in tiles for m in MODELS)]
    z = np.full((len(rows), len(MODELS)), np.nan)
    for i, g in enumerate(rows):
        for j, m in enumerate(MODELS):
            if (g, m) in tiles:
                z[i, j] = tiles[(g, m)][0]
    im = ax.imshow(z, cmap=cmap, norm=norm, aspect="auto")
    for i, g in enumerate(rows):
        for j, m in enumerate(MODELS):
            tl = tiles.get((g, m))
            if not tl:
                continue
            dark = abs(tl[0]) > 0.6 * lim
            ax.text(j, i, "%.3f\n[%.2f, %.2f]" % tl[:3], ha="center", va="center",
                    fontsize=5.6, color="white" if dark else INK, linespacing=1.15)
    ax.set_xticks(range(len(MODELS)), [NAME[m] for m in MODELS], fontsize=7)
    ax.set_yticks(range(len(rows)), [NAME[g] for g in rows] if show_y else [], fontsize=7.5)
    ax.xaxis.tick_top()
    ax.tick_params(length=0)
    for s in ax.spines.values():
        s.set_visible(False)
    return im


def f1_heatmap(cells):
    """Two heatmaps of the median MCC difference (merged - local): per peer
    role (3 x 3 panels: topology x role, each merge rule x model) and for all
    peers (one block: topology x merge rule rows, model columns); one
    symmetric colour scale."""
    plt = plt_setup()
    from matplotlib.colors import TwoSlopeNorm
    allv = [tl[0] for lvl in LEVELS for t in TOPOS for tl in heat_tiles(cells, lvl, t).values()]
    lim = math.ceil(max(abs(x) for x in allv) * 20) / 20.0
    norm = TwoSlopeNorm(vcenter=0.0, vmin=-lim, vmax=lim)
    cmap = plt.get_cmap("RdBu")
    cb_label = "Median of 4 runs, [min, max]"
    nrows = {t: len([g for g in MERGES if any((c[0], c[2]) == (t, g) for (c, l) in cells)])
             for t in TOPOS}
    # per role: rows topology, columns role
    fig, axes = plt.subplots(3, 3, figsize=(WIDTH_IN, WIDTH_IN * 1.2),
                             gridspec_kw={"height_ratios": [nrows[t] for t in TOPOS]})
    im = None
    for i, t in enumerate(TOPOS):
        for j, r in enumerate(ROLES):
            ax = axes[i][j]
            tiles = heat_tiles(cells, r, t)
            if i == 0:
                ax.set_title(r, fontsize=9.5, pad=14)
            if not tiles:
                ax.axis("off")
                ax.text(0.5, 0.5, "no %s peer" % r, ha="center", va="center",
                        transform=ax.transAxes, fontsize=8, color=INK2)
                continue
            im = heat_panel(ax, tiles, norm, cmap, lim, show_y=(j == 0))
            if j == 0:
                ax.set_ylabel(t, fontsize=9.5, fontweight="bold", labelpad=4)
    fig.suptitle("MCC difference per peer role", fontsize=10, y=0.995)
    fig.subplots_adjust(left=0.14, right=0.98, top=0.9, bottom=0.09, wspace=0.12, hspace=0.3)
    cax = fig.add_axes([0.2, 0.05, 0.72, 0.012])
    cb = fig.colorbar(im, cax=cax, orientation="horizontal")
    cb.set_label(cb_label, fontsize=7.5)
    cb.outline.set_visible(False)
    savefig(fig, "res-heatmap.pdf", "F1 (fig:res-heatmap): median MCC difference per merge "
            "rule x model, panels topology (rows) x role (columns); tile = median of its 4 "
            "cells (balancing x fine-tuning), [min, max] of the 4 cell values (colour bar: "
            "'Median of 4 runs'; a repeated small cell counts as one run, the mean of its "
            "repeats)",
            "results.sqlite (grid)")
    plt.close(fig)
    # all peers: one block, rows topology x merge rule, columns model
    rows = [(t, g) for t in TOPOS for g in MERGES
            if any((g, m) in heat_tiles(cells, "network", t) for m in MODELS)]
    fig, ax = plt.subplots(figsize=(WIDTH_IN * 0.7, WIDTH_IN * 0.95))
    z = np.full((len(rows), len(MODELS)), np.nan)
    tiles = {t: heat_tiles(cells, "network", t) for t in TOPOS}
    for i, (t, g) in enumerate(rows):
        for j, m in enumerate(MODELS):
            tl = tiles[t].get((g, m))
            if tl:
                z[i, j] = tl[0]
                ax.text(j, i, "%.3f\n[%.2f, %.2f]" % tl[:3], ha="center", va="center",
                        fontsize=7, color="white" if abs(tl[0]) > 0.6 * lim else INK,
                        linespacing=1.15)
    im = ax.imshow(z, cmap=cmap, norm=norm, aspect="auto")
    ax.set_xticks(range(len(MODELS)), [NAME[m] for m in MODELS], fontsize=8)
    ax.set_yticks(range(len(rows)), ["%s %s" % (t, NAME[g]) for t, g in rows], fontsize=8)
    ax.xaxis.tick_top()
    ax.tick_params(length=0)
    for sp in ax.spines.values():
        sp.set_visible(False)
    for i in range(1, len(rows)):
        if rows[i][0] != rows[i - 1][0]:
            ax.axhline(i - 0.5, color="white", lw=2.5)
    ax.set_title("MCC difference, all peers", fontsize=10, pad=18)
    cb = fig.colorbar(im, ax=ax, orientation="horizontal", fraction=0.035, pad=0.03)
    cb.set_label(cb_label, fontsize=7.5)
    cb.ax.tick_params(labelsize=7)
    cb.outline.set_visible(False)
    savefig(fig, "res-heatmap-all.pdf", "F1b (fig:res-heatmap-all): median MCC difference "
            "of the all-peers values, one block: rows topology x merge rule, columns model; "
            "tile = median of its 4 cells, [min, max] of the 4 cell values (a repeated small "
            "cell = the mean of its repeats)",
            "results.sqlite (grid)")
    plt.close(fig)
    return lim


def representative(ids, sofar, roles_of, topo):
    """The run whose strong peer read the median number of flows of its topology."""
    cand = []
    for i, cell, rep, name in ids:
        if cell[0] != topo:
            continue
        strong = sorted(p for p, d in sofar.get(name, {}).items()
                        if d and roles_of.get((name, p)) == "strong")
        if strong:
            cand.append((sofar[name][strong[0]]["all"][0], i, name, strong[0]))
    med = statistics.median(c[0] for c in cand)
    return min(cand, key=lambda c: (abs(c[0] - med), c[1]))


def fb1_figure(ids, sofar, roles_of):
    plt = plt_setup()
    picks = {t: representative(ids, sofar, roles_of, t) for t in TOPOS}
    fig, axes = plt.subplots(2, 3, figsize=(WIDTH_IN, WIDTH_IN * 0.58), sharex="col")
    for j, t in enumerate(TOPOS):
        _, rid, run, pid = picks[t]
        po = dict(R.ch_peer_outs(run))[pid]
        flows = R.ch_flow_times(po, R.run_attackers(os.path.join(R.RUNS, run)))
        t0 = min(x[0] for x in flows if x[2])
        lo = math.floor((min(x[0] for x in flows) - t0) / 300.0)
        hi = math.ceil((max(x[0] for x in flows) - t0) / 300.0)
        for i, kind in enumerate(("conn", "arp")):
            ben, mal = defaultdict(int), defaultdict(int)
            for ts, k, m in flows:
                if k == kind:
                    (mal if m else ben)[math.floor((ts - t0) / 300.0)] += 1
            xs = list(range(lo, hi))
            mid = [5 * b + 2.5 for b in xs]
            ax = axes[i][j]
            ax.bar(mid, [ben[b] for b in xs], width=4.4, color=BENIGN_COLOR, label="benign")
            ax.bar(mid, [mal[b] for b in xs], width=4.4, bottom=[ben[b] for b in xs],
                   color=MALICIOUS_COLOR, label="malicious")
            ax.axvline(0, color=INK, lw=0.9, ls="--", label="attack start")
            ax.set_xticks([x for x in range(-30, 121, 30) if 5 * lo <= x <= 5 * hi])
            if i == 0:
                ax.set_title("%s (run %d)" % (t, rid))
            if j == 0:
                ax.set_ylabel(("conn flows" if kind == "conn" else "ARP records") + "\nper 5 min")
    h, lab = axes[0][0].get_legend_handles_labels()
    fig.suptitle("Benign and malicious traffic seen by the strong peer", fontsize=10, y=0.995)
    fig.legend(h, lab, loc="upper center", ncol=3, bbox_to_anchor=(0.5, 0.96), frameon=False)
    fig.supxlabel("minutes since the attack start", fontsize=9)
    fig.tight_layout(rect=(0, 0, 1, 0.93))
    savefig(fig, "grid-FB1.pdf", "Setup chapter FB1: benign and malicious flows per 5 min of a "
            "representative run per topology (strong peer; runs %s)" % ", ".join(
                "%s %d" % (t, picks[t][1]) for t in TOPOS), "flows.sqlite of the strong peer")
    plt.close(fig)
    return picks




def fd1_figure(vals, ids):
    """Each repeat's MCC difference per repeated cell, next to all cells' values."""
    plt = plt_setup()
    by = defaultdict(list)
    for i, cell, rep, name in ids:
        by[cell].append((i, name))
    rep_cells = [(c, r) for c, r in sorted(by.items(), key=lambda kv: kv[1][0][0]) if len(r) > 1]
    cellv = defaultdict(list)
    for cell, runs in by.items():
        for lvl in ("network", "strong", "weak"):
            d = [vals[(n, lvl)]["merged"]["MCC"] - vals[(n, lvl)]["local"]["MCC"]
                 for _, n in runs if (n, lvl) in vals]
            d = [x for x in d if isnum(x)]
            if d:
                cellv[lvl].append(statistics.mean(d))
    fig, axes = plt.subplots(1, 3, figsize=(WIDTH_IN, WIDTH_IN * 0.42), sharey=True)
    colors = {"network": INK, "strong": ROLE_COLOR["strong"], "weak": ROLE_COLOR["weak"]}
    label = {"network": "all peers", "strong": "strong", "weak": "weak"}
    for ax, lvl in zip(axes, ("network", "strong", "weak")):
        for i, (cell, runs) in enumerate(rep_cells):
            g = [vals[(n, lvl)]["merged"]["MCC"] - vals[(n, lvl)]["local"]["MCC"]
                 for _, n in runs if (n, lvl) in vals]
            g = [x for x in g if isnum(x)]
            off = [(k - (len(g) - 1) / 2.0) * 0.09 for k in range(len(g))]
            ax.scatter([i + o for o in off], g, s=12, color=colors[lvl], zorder=3,
                       edgecolor="white", lw=0.4)
            if g:
                ax.plot([i - 0.25, i + 0.25], [statistics.mean(g)] * 2, color=INK, lw=0.9)
        allg = sorted(cellv[lvl])
        x0 = len(rep_cells) + 0.6
        off = [((k * 7919) % 100 / 100.0 - 0.5) * 0.5 for k in range(len(allg))]
        ax.scatter([x0 + o for o in off], allg, s=5, color=INK2, alpha=0.5, lw=0)
        if len(allg) > 1:
            q = statistics.quantiles(allg, n=4)
            ax.plot([x0 - 0.3, x0 + 0.3], [statistics.median(allg)] * 2, color=INK, lw=0.9)
            ax.add_patch(plt.Rectangle((x0 - 0.3, q[0]), 0.6, q[2] - q[0], fill=False,
                                       edgecolor=INK, lw=0.5))
        ax.axhline(0, color=INK2, lw=0.5)
        ax.set_xticks(list(range(len(rep_cells))) + [x0],
                      ["%d–%d" % (r[0][0], r[-1][0]) for _, r in rep_cells] + ["all\ncells"],
                      fontsize=7, rotation=90)
        ax.set_title(label[lvl])
    axes[0].set_ylabel("MCC difference\n(merged $-$ local)")
    fig.suptitle("MCC difference across repeats of a cell", fontsize=10)
    fig.supxlabel("repeated cell (its run IDs) and all 120 cells", fontsize=9)
    fig.tight_layout()
    savefig(fig, "grid-FD1.pdf", "Repeat variation: each repeat's MCC difference per repeated "
            "cell (runs by ID) next to all cells' values; all peers, strong, weak",
            "results.sqlite (grid)")
    plt.close(fig)



def runs_scatter_figure(vals, ids):
    """The MCC difference of every run, per topology and role (role values):
    one dot per run (jittered), median line and interquartile box per group,
    coloured by role."""
    plt = plt_setup()
    groups = [(t, r) for t in TOPOS for r in ROLES if t != "small" or r != "middle"]
    fig, ax = plt.subplots(figsize=(WIDTH_IN, WIDTH_IN * 0.5))
    xs, undefined = [], 0
    x, prev = 0.0, None
    for t, r in groups:
        if prev is not None and t != prev:
            x += 0.6
        prev = t
        d = [vals[(n, r)]["merged"]["MCC"] - vals[(n, r)]["local"]["MCC"]
             for i, cell, rep, n in ids if cell[0] == t and (n, r) in vals]
        undefined += sum(1 for v in d if not isnum(v))
        d = [v for v in d if isnum(v)]
        off = [((k * 7919) % 100 / 100.0 - 0.5) * 0.55 for k in range(len(d))]
        ax.scatter([x + o for o in off], d, s=9, color=ROLE_COLOR[r], alpha=0.75, lw=0,
                   zorder=3)
        if len(d) > 1:
            q = statistics.quantiles(d, n=4)
            ax.add_patch(plt.Rectangle((x - 0.36, q[0]), 0.72, q[2] - q[0], fill=False,
                                       edgecolor=INK, lw=0.6, zorder=4))
            ax.plot([x - 0.36, x + 0.36], [statistics.median(d)] * 2, color=INK, lw=1.1,
                    zorder=4)
        xs.append((x, t, r, len(d)))
        x += 1.0
    ax.axhline(0, color=INK2, lw=0.6, zorder=1)
    ax.set_xticks([p for p, _, _, _ in xs], ["%s\n(%d)" % (r, n) for _, _, r, n in xs])
    for t in TOPOS:
        ps = [p for p, tt, _, _ in xs if tt == t]
        ax.text(statistics.mean(ps), -0.2, t, transform=ax.get_xaxis_transform(),
                ha="center", va="top", fontsize=9, fontweight="bold")
    ax.set_xlim(xs[0][0] - 0.6, xs[-1][0] + 0.6)
    ax.set_ylabel("MCC difference\n(merged $-$ local)")
    ax.set_title("Scatterplot of the MCC difference of every run", fontsize=10)
    fig.subplots_adjust(bottom=0.27)
    savefig(fig, "res-runs-scatter.pdf", "MCC difference (merged - local) of every grid run "
            "per topology and role (role values; one dot per run, number of runs under each "
            "role; median and interquartile box); %d run values without a defined MCC left out"
            % undefined, "results.sqlite (grid)")
    plt.close(fig)

# ================================================================== main ==
def write_csv(path, head, rows):
    import gzip
    import io
    if path.endswith(".gz"):  # mtime 0: the same content gives the same bytes
        fh = io.TextIOWrapper(gzip.GzipFile(path, "wb", mtime=0), newline="")
    else:
        fh = open(path, "w", newline="")
    with fh:
        w = csv.writer(fh)
        w.writerow(head)
        for r in rows:
            w.writerow(["%.6f" % x if isinstance(x, float) and x == x else
                        ("" if isinstance(x, float) else x) for x in r])


def export_dead_units(ids, roles_of):
    """dead_units.jsonl of every peer (logged from Slips 59bcdd470 on: the
    RLH+LReLU runs): hidden ReLU units positive on none of a window's flows,
    per window and model (local; merged in the windows it served). Returns
    (runs that log them, the rows)."""
    rows = []
    for i, cell, rep, name in ids:
        for pid, po in R.ch_peer_outs(name):
            path = os.path.join(po, "federated_network_module", "dead_units.jsonl")
            if not os.path.isfile(path):
                continue
            for line in open(path):
                if not line.strip():
                    continue
                d = json.loads(line)
                rows.append([i, roles_of.get((name, pid), ""), pid, d.get("window"),
                             d.get("model"), d.get("flows"), d.get("units"), d.get("dead"),
                             ";".join("%s/%s" % (x.get("dead"), x.get("units"))
                                      for x in d.get("layers") or [])])
    write_csv(os.path.join(DATA, "dead_units.csv"),
              ["id", "role", "peer", "window", "model", "flows", "units", "dead",
               "dead_per_layer"], rows)
    return len({r[0] for r in rows}), rows


def merge_windows(po):
    """{merge index: window} from the module's timeline (training_network.log):
    a merge starts right after the TRAIN_START of its window."""
    path = os.path.join(po, "federated_network_module", "training_network.log")
    out, w = {}, None
    if not os.path.isfile(path):
        return out
    for line in open(path):
        parts = line.rstrip("\n").split(" | ")
        if len(parts) < 3:
            continue
        if parts[1] == "TRAIN_START":
            m = re.match(r"window_(\d+)", parts[2])
            w = int(m.group(1)) if m else w
        elif parts[1] == "MERGE_START":
            m = re.match(r"merge_(\d+)", parts[2])
            if m:
                out[int(m.group(1))] = w
    return out


def export_trust(ids, roles_of):
    """data/trust_weights.csv: per trust run, peer and merge (window), the trust
    weight the peer gave every other peer (merging_data.log) and how many of
    them are below 1. Returns (runs, [(topology, run ID, [(sender role,
    weight)]) per merge])."""
    rows, dup, merged = [], 0, []
    for i, cell, rep, name in ids:
        if cell[2] != "trust":
            continue
        for pid, po in R.ch_peer_outs(name):
            path = os.path.join(po, "federated_network_module", "merging_data.log")
            if not os.path.isfile(path):
                continue
            win = merge_windows(po)
            dup += len(win) - len(set(win.values()))
            merges = defaultdict(list)
            k = None
            for line in open(path):
                m = re.match(r"--- merge_(\d+) \|", line)
                if m:
                    k = int(m.group(1))
                    continue
                m = re.match(r"\s+peer=(\S+) \|.*\| trust=([0-9.]+)", line)
                if m and k is not None:
                    merges[k].append((R.ch_sender_pid(m.group(1)), m.group(2)))
            for k, ws in sorted(merges.items()):
                ws.sort()
                # the logged 4-decimal value without trailing zeros (lossless); a
                # sender's role is its own role column in its rows as receiver
                rows.append([i, roles_of.get((name, pid), ""), pid, win.get(k, ""), k, len(ws),
                             ";".join("%s=%s" % (s, t.rstrip("0").rstrip(".") or "0")
                                      for s, t in ws),
                             sum(1 for _, t in ws if float(t) < 1.0)])
                merged.append((cell[0], i, [(roles_of.get((name, s), ""), float(t))
                                            for s, t in ws]))
    if dup:
        NOTES.append("trust_weights.csv: %d merges share a window with another merge of the "
                     "same peer (window from the preceding TRAIN_START)" % dup)
    write_csv(os.path.join(DATA, "trust_weights.csv"),
              ["id", "role", "peer", "window", "merge", "peers", "trust_weights",
               "weights_below_1"], rows)
    return len({r[0] for r in rows}), merged


def conn_cells(vals, ids):
    """Cell values of every local and merged metric and their difference on
    connection flows only (windows both lineages scored; repeats averaged)."""
    runs_of = defaultdict(list)
    for i, cell, rep, name in ids:
        runs_of[cell].append(name)
    out = {}
    for cell, names in sorted(runs_of.items()):
        for lvl in LEVELS:
            rv = [vals[(n, lvl)] for n in names if (n, lvl) in vals]
            if not rv:
                continue
            d = {}
            for m in METRICS:
                lo = [metrics(*v["c_local"])[m] for v in rv]
                me = [metrics(*v["c_merged"])[m] for v in rv]
                d["local_" + m], d["merged_" + m] = mean_def(lo), mean_def(me)
                d["diff_" + m] = mean_def(b - a for a, b in zip(lo, me))
            out[(cell, lvl)] = d
    return out


def export_conn_summary(vals, ids):
    """data/conn_only_summary.csv: the R1 All-cells and peer-role rows on
    connection flows only."""
    raw, across = settings_raw(conn_cells(vals, ids), blocks=("All", "Peer role"))
    rows = []
    for r in raw:
        s, pa = r["s"], across.get(r["block"])
        rows.append([r["label"], LEVEL_NAME.get(r["lvl"], r["lvl"]), s["n"], r["lo"]["mean"],
                     r["lo"]["sd"], r["me"]["mean"], r["me"]["sd"], s["mean"], s["sd"],
                     s["median"], *s["ci90"], *s["ci99"], *r["bw"], r["p"],
                     pa[0] if pa else "", pa[1] if pa else ""])
    write_csv(os.path.join(DATA, "conn_only_summary.csv"),
              ["row", "level", "n", "local_MCC_mean", "local_MCC_sd", "merged_MCC_mean",
               "merged_MCC_sd", "diff_mean", "diff_sd", "diff_median", "ci90_lo", "ci90_hi",
               "ci99_lo", "ci99_hi", "better", "equal", "worse", "p", "role_across_p",
               "role_across_sets"], rows)


def export_all_roles_positive(cells, ids):
    """data/all_roles_positive.csv (the cells in which every role's MCC
    difference is positive, with run IDs) and _by_level.csv (their count per
    level of each setting)."""
    pos, tot = all_roles_positive(cells)
    by = defaultdict(list)
    for i, cell, rep, name in ids:
        by[cell].append(i)
    idtxt = lambda c: (str(by[c][0]) if len(by[c]) == 1  # noqa: E731
                       else "%d-%d" % (by[c][0], by[c][-1]))
    write_csv(os.path.join(DATA, "all_roles_positive.csv"),
              ["cell", "topology", "model", "merge_rule", "class_balancing", "fine_tuning",
               "strong_diff_MCC", "middle_diff_MCC", "weak_diff_MCC"],
              [[idtxt(c)] + [NAME.get(x, x) for x in c] + [d.get(r, float("nan"))
                                                          for r in ROLES] for c, d in pos])
    allc = sorted({c for (c, l) in cells if l == "network"})
    posc = {c for c, _ in pos}
    rows = []
    for setting, k, levels in (("topology", 0, TOPOS), ("model", 1, MODELS),
                               ("merge rule", 2, MERGES), ("class balancing", 3, BALS),
                               ("fine-tuning", 4, FTS)):
        for lv in levels:
            cs = [c for c in allc if c[k] == lv]
            rows.append([setting, NAME.get(lv, lv), len(cs), sum(1 for c in cs if c in posc)])
    write_csv(os.path.join(DATA, "all_roles_positive_by_level.csv"),
              ["setting", "level", "cells", "all_roles_positive"], rows)
    by_set = defaultdict(list)
    for setting, lv, n, k in rows:
        by_set[setting].append("%s %d of %d" % (lv, k, n))
    POS_LEVELS[:] = ["%s: %s" % (st, ", ".join(v)) for st, v in by_set.items()]
    return len(pos), tot


POS_LEVELS = []  # README: the all-roles-positive cells per level of each setting


# ======================================================= discussion (v9) ==
# Post hoc and descriptive only: no tests, no thesis tables; data/ + README.
DISC = defaultdict(list)  # README "Discussion (v9)": {topic: [lines]}
LABEL_DELAY = []  # data/label_delay.csv rows (r3b_delay)
DELAY_SAME = []   # README: res-label-delay rows whose printed delay is the same in both groups


def pct(a, b):
    return 100.0 * a / b if b else float("nan")


def txt(t):
    """A table cell as README text."""
    return plain(t).replace("\\pm", "±")


def fp_record_types(vals, ids):
    """data/fp_record_types.csv: the models' false positives split into ARP
    records and connection flows (ARP = all - conn), summed over the grid runs
    on the windows both lineages scored (as in every table), per pooling level
    and topology, local and merged; with the benign records of each type (the
    records a false positive can come from) and the FPR per type."""
    topo_of = {n: c[0] for _, c, _, n in ids}
    acc = defaultdict(lambda: [0] * 5)  # runs, FP all, FP conn, benign all, benign conn
    for (run, lvl), v in sorted(vals.items()):
        for lin in ("local", "merged"):
            _, fp, tn, _ = v["m_" + lin]
            _, cfp, ctn, _ = v["c_" + lin]
            for t in ("all", topo_of[run]):
                a = acc[(lvl, t, lin)]
                for k, x in enumerate((1, fp, cfp, fp + tn, cfp + ctn)):
                    a[k] += x
    rows = []
    for lvl in LEVELS:
        for t in ("all",) + TOPOS:
            for lin in ("local", "merged"):
                if (lvl, t, lin) not in acc:
                    continue
                n, fa, fc, ba, bc = acc[(lvl, t, lin)]
                farp, barp = fa - fc, ba - bc
                assert farp >= 0 and barp >= 0, (lvl, t, lin)
                rows.append([LEVEL_NAME.get(lvl, lvl), "all" if t == "all" else t, lin, n, fa,
                             farp, fc, pct(farp, fa), pct(fc, fa), ba, barp, bc, pct(barp, ba),
                             farp / barp if barp else float("nan"),
                             fc / bc if bc else float("nan")])
    write_csv(os.path.join(DATA, "fp_record_types.csv"),
              ["level", "topology", "lineage", "runs", "fp", "fp_arp", "fp_conn", "fp_arp_pct",
               "fp_conn_pct", "benign", "benign_arp", "benign_conn", "benign_arp_pct", "fpr_arp",
               "fpr_conn"], rows)
    for r in rows:
        if r[1] != "all":
            continue
        DISC["fp_types"].append(
            "%s, %s: %s false positives, %.1f %% ARP records and %.1f %% connection flows "
            "(benign records: %.1f %% ARP); FPR on ARP %.3f, on connection flows %.3f (%d runs)."
            % (r[0], r[2], format(r[4], ","), r[7], r[8], r[12], r[13], r[14], r[3]))
    return rows


def conn_res_network(vals, ids, cells):
    """data/conn_only_by_level.csv: the res-network summary on connection flows
    only (MCC, recall, FPR; all peers and each role): local and merged mean +-
    SD over cells, the difference (mean +- SD, median), better/equal/worse;
    no test. The all-flows values of the same cells are given alongside."""
    cc = conn_cells(vals, ids)
    rows = []
    for lvl in LEVELS:
        for m in ("MCC", "R", "FPR"):
            out = []
            for src in (cc, cells):
                ds = [d for (c, l), d in sorted(src.items()) if l == lvl]
                lo = summary(d["local_" + m] for d in ds)
                me = summary(d["merged_" + m] for d in ds)
                s = summary(d["diff_" + m] for d in ds)
                bw = bew([d["diff_" + m] for d in ds], m in LOWER_BETTER)
                out.append((s["n"], lo, me, s, bw))
            (n, lo, me, s, bw), (an, alo, ame, asum, abw) = out
            rows.append([LEVEL_NAME.get(lvl, lvl), PNAME[m], n, lo["mean"], lo["sd"], me["mean"],
                         me["sd"], s["mean"], s["sd"], s["median"], *bw, an, alo["mean"],
                         ame["mean"], asum["median"], *abw])
            DISC["conn"].append(
                "%s, %s on connection flows: local %s, merged %s, median difference %s, "
                "better/equal/worse %s (%d cells); all flows: local %s, merged %s, median "
                "difference %s, %s." % (
                    LEVEL_NAME.get(lvl, lvl), PNAME[m], txt(pm(lo["mean"], lo["sd"])),
                    txt(pm(me["mean"], me["sd"])), txt(num(s["median"])), "/".join(
                        str(x) for x in bw), n, txt(num(alo["mean"])), txt(num(ame["mean"])),
                    txt(num(asum["median"])), "/".join(str(x) for x in abw)))
    write_csv(os.path.join(DATA, "conn_only_by_level.csv"),
              ["level", "metric", "cells", "local_mean", "local_sd", "merged_mean", "merged_sd",
               "diff_mean", "diff_sd", "diff_median", "better", "equal", "worse",
               "allflows_cells", "allflows_local_mean", "allflows_merged_mean",
               "allflows_diff_median", "allflows_better", "allflows_equal", "allflows_worse"],
              rows)


def addr_group(ip, roles):
    """Group of an address in a blocking run: router, peer, service host,
    attacker, Internet (a global address outside the topology) or other
    (multicast, broadcast, link-local, unspecified)."""
    import ipaddress
    role = roles.get(ip, ("",))[0]
    if role:
        return {"service": "service host"}.get(role, role)
    try:
        return "Internet" if ipaddress.ip_address(ip).is_global else "other"
    except ValueError:
        return "other"


MODEV_Q = ("SELECT e.profile_ip, a.flow, f.flow FROM evidence e JOIN evidence_flows ef "
           "ON ef.evidence_id = e.evidence_id LEFT JOIN altflows a ON a.uid = ef.uid "
           "LEFT JOIN flows f ON f.uid = ef.uid WHERE e.evidence_type = ? "
           "ORDER BY e.evidence_time, e.evidence_id, ef.uid")


def evidence_scan(run_dir):
    """Every piece of the module's evidence (FEDERATED_NETWORK_MALICIOUS_FLOW)
    in one emitting blocking run, with the record it names, per peer variant:
    {"variant|source group|record type|truth": count} (truth: the source or
    destination is an attacker address) and, accused = router,
    {"variant|record type|ARP operation": count}; plus how often the accused
    address is not the record's source."""
    sys.path.insert(0, BLK_DIR)
    import blocking_analysis as B
    roles = B.roles_of(run_dir)
    att = {ip for ip, (r, _) in roles.items() if r == "attacker"}
    by_src, router, other_src = Counter(), Counter(), 0
    for pdir in sorted(glob.glob(os.path.join(run_dir, B.PEER_DIR + "*"))):
        variant = pdir.split(B.PEER_DIR, 1)[1].split("-")[0]
        db = os.path.join(pdir, "output", "databases", "flows.sqlite")
        con = sqlite3.connect("file:%s?mode=ro" % db, uri=True)
        for ip, af, ff in con.execute(MODEV_Q, (B.MODULE_EVIDENCE,)):
            j = json.loads(af or ff) if (af or ff) else {}
            rec = {"arp": "ARP", "conn": "connection"}.get(j.get("type_"), j.get("type_")
                                                            or "missing")
            s, d = j.get("saddr"), j.get("daddr")
            other_src += int(bool(j) and s != ip)
            truth = "malicious" if (s in att or d in att) else "benign"
            by_src["%s|%s|%s|%s" % (variant, addr_group(s or ip, roles), rec, truth)] += 1
            if roles.get(ip, ("",))[0] == "router":
                router["%s|%s|%s" % (variant, rec, j.get("operation", "") if rec == "ARP"
                                     else "")] += 1
        con.close()
    return {"by_src": dict(sorted(by_src.items())), "router": dict(sorted(router.items())),
            "accused_not_source": other_src}


def module_evidence(bids):
    """data/module_evidence_router.csv (per emitting run and peer role: the
    module's evidence against the router by record type) and
    data/module_evidence_by_source.csv (all its evidence, by peer role, source
    group, record type and truth, summed over the emitting runs)."""
    ev = [b for b in bids if b[4] == "ev"]
    scans = {b[0]: cached("modev", b[6], b[7], lambda d=b[7]: evidence_scan(d)) for b in ev}
    rrows, src = [], Counter()
    for bid, model, *_ in ev:
        sc = scans[bid]
        assert sc["accused_not_source"] == 0, (bid, sc["accused_not_source"])
        per = defaultdict(Counter)
        for k, v in sc["router"].items():
            var, rec, op = k.split("|")
            per[var][rec if rec != "ARP" else "ARP " + (op or "other")] += v
        for var in ROLES:
            c = per.get(var, Counter())
            arp = sum(v for k, v in c.items() if k.startswith("ARP"))
            rrows.append([bid, NAME[model], var, sum(c.values()), arp, c["ARP request"],
                          c["ARP reply"], arp - c["ARP request"] - c["ARP reply"],
                          c["connection"], sum(v for k, v in c.items()
                                               if not k.startswith("ARP") and k != "connection")])
        for k, v in sc["by_src"].items():
            src[tuple(k.split("|"))] += v
    write_csv(os.path.join(DATA, "module_evidence_router.csv"),
              ["id", "model", "role", "evidence", "arp", "arp_request", "arp_reply",
               "arp_other", "connection", "other_record"], rrows)
    groups = ("router", "peer", "service host", "Internet", "other", "attacker")
    srows = [[var, g, rec, truth, src[(var, g, rec, truth)]]
             for var in ROLES for g in groups for rec in ("ARP", "connection")
             for truth in ("benign", "malicious") if src[(var, g, rec, truth)]]
    extra = sorted(k for k in src if k[1] not in groups or k[2] not in ("ARP", "connection"))
    srows += [list(k) + [src[k]] for k in extra]
    write_csv(os.path.join(DATA, "module_evidence_by_source.csv"),
              ["role", "source_group", "record", "truth", "evidence"], srows)
    tot = Counter()
    for r in rrows:
        for k, x in zip(("ev", "arp", "req", "rep", "oth", "conn", "rest"), r[3:]):
            tot[k] += x
    DISC["router"].append(
        "In the %d emitting runs the module's evidence against the router is %s pieces, each "
        "naming one record: %s ARP records (%s requests, %s replies, %s other) and %s connection "
        "flows%s." % (len(ev), format(tot["ev"], ","), format(tot["arp"], ","),
                      format(tot["req"], ","), format(tot["rep"], ","), format(tot["oth"], ","),
                      format(tot["conn"], ","), "" if not tot["rest"] else
                      " (%d other records)" % tot["rest"]))
    for var in ROLES:
        sel = [r for r in rrows if r[2] == var]
        DISC["router"].append("%s peers: %s pieces (%s ARP, %s connection), %d-%d per run." % (
            var, format(sum(r[3] for r in sel), ","), format(sum(r[4] for r in sel), ","),
            format(sum(r[8] for r in sel), ","), min(r[3] for r in sel), max(r[3] for r in sel)))
    for var in ROLES + ("all",):
        ben = Counter()
        for (v, g, rec, truth), n in src.items():
            if truth == "benign" and (var == "all" or v == var):
                ben[(g, rec)] += n
        nb = sum(ben.values())
        parts = []
        for g in groups[:-1]:
            k = ben[(g, "ARP")] + ben[(g, "connection")]
            if k or g != "other":
                parts.append("%s %s (%.1f %%; ARP %s, connection %s)" % (
                    g, format(k, ","), pct(k, nb), format(ben[(g, "ARP")], ","),
                    format(ben[(g, "connection")], ",")))
        mal = sum(n for (v, g, rec, truth), n in src.items()
                  if truth == "malicious" and (var == "all" or v == var))
        DISC["fp_source"].append(
            "%s: %s false-positive pieces of evidence by source: %s; and %s true-positive pieces."
            % ("all peers" if var == "all" else var + " peers", format(nb, ","),
               "; ".join(parts), format(mal, ",")))
    return len(ev)


def trust_summary(merges):
    """data/trust_weights_summary.csv: per topology (and sender role) of the
    trust-rule grid runs: merges, weights, min / median / mean / max, the
    merges with a weight below 1 and the weights below 1."""
    rows = []
    for t in TOPOS:
        sel = [m for m in merges if m[0] == t]
        if not sel:
            continue
        for sr in ("all",) + ROLES:
            ms = [[w for r, w in ws if sr == "all" or r == sr] for _, _, ws in sel]
            ms = [x for x in ms if x]
            ws = [w for x in ms for w in x]
            if not ws:
                continue
            below = sum(1 for x in ms if any(w < 1.0 for w in x))
            rows.append([t, sr, len({i for _, i, _ in sel}), len(ms), len(ws), min(ws),
                         statistics.median(ws), statistics.mean(ws), max(ws), below,
                         pct(below, len(ms)), sum(1 for w in ws if w < 1.0),
                         pct(sum(1 for w in ws if w < 1.0), len(ws)),
                         sum(1 for w in ws if w == 1.0)])
            if sr == "all":
                DISC["trust"].append(
                    "%s: %d runs, %s merges, %s weights; minimum %.2f, median %.2f, mean %.3f, "
                    "maximum %.2f; merges with a weight below 1: %s (%.1f %%); weights below 1: "
                    "%s (%.1f %%), equal to 1: %d." % (
                        t, rows[-1][2], format(len(ms), ","), format(len(ws), ","), min(ws),
                        statistics.median(ws), statistics.mean(ws), max(ws), format(below, ","),
                        rows[-1][10], format(rows[-1][11], ","), rows[-1][12], rows[-1][13]))
            else:
                DISC["trust"].append(
                    "%s, weights given to the %s peers: minimum %.2f, median %.2f, mean %.3f "
                    "(%s weights)." % (t, sr, min(ws), statistics.median(ws),
                                       statistics.mean(ws), format(len(ws), ",")))
    write_csv(os.path.join(DATA, "trust_weights_summary.csv"),
              ["topology", "sender_role", "runs", "merges", "weights", "min", "median", "mean",
               "max", "merges_with_weight_below_1", "merges_below_1_pct", "weights_below_1",
               "weights_below_1_pct", "weights_equal_1"], rows)


def collapsed_lineages(undef_rows, ids, counts, roles_of, dead_rows):
    """data/collapsed_lineages.csv: per lineage with an undefined MCC
    (data/undefined_mcc.csv), its scored windows, the windows in which it
    calls any flow malicious, the window from which it calls every flow
    benign (to the end), the first window with a malicious flow, and the dead
    hidden units (dead_units.jsonl, RLH+LReLU runs only) in that window, the
    one before, and the windows around the attack start; with the median of
    the other lineages of the same peers in the same windows for comparison."""
    name_of = {i: n for i, _, _, n in ids}
    cell_of = {i: c for i, c, _, _ in ids}
    dead = defaultdict(lambda: [0, 0])  # (id, role, lineage, window) -> [dead, units]
    for i, role, pid, w, model, flows, units, d, _ in dead_rows:
        x = dead[(i, role, model, w)]
        x[0] += d or 0
        x[1] += units or 0
    undef = {(r[0], r[1], r[3]) for r in undef_rows}
    rows = []
    for i, lvl, cell, lin, *_ in undef_rows:
        run = name_of[i]
        role = {v: k for k, v in LEVEL_NAME.items()}.get(lvl, lvl)
        peers = sorted(p for (r, p), v in roles_of.items() if r == run
                       and (role == "network" or v == role))
        win = defaultdict(lambda: [0, 0])  # window -> [predicted malicious, GT malicious]
        for p in peers:
            for w, (tp, fp, tn, fn) in counts[run][p].get(lin, {}).items():
                win[w][0] += tp + fp
                win[w][1] += tp + fn
        ws = sorted(win)
        malw = [w for w in ws if win[w][0]]
        start = ws[0] if not malw else next((w for w in ws if w > malw[-1]), None)
        attack = next((w for w in ws if win[w][1]), None)
        logged = any(k[0] == i for k in dead)

        def du(w, i=i, lvl=lvl, lin=lin, logged=logged):
            if not logged or w is None:
                return "not logged"
            x = dead.get((i, lvl, lin, w))
            return "%d/%d" % tuple(x) if x else "not logged"

        def others(w, i=i, lvl=lvl):
            xs = [dead[(j, lvl, m, w)][0] for j in sorted(name_of) for m in ("local", "merged")
                  if cell_of[j][:1] == cell_of[i][:1] and cell_of[j][1] == "rlhr"
                  and (j, lvl, m) not in undef and (j, lvl, m, w) in dead]
            return statistics.median(xs) if xs else float("nan")

        rows.append([i, cell, lvl, lin, "%d-%d" % (ws[0], ws[-1]), len(ws), len(malw),
                     start if start is not None else "", attack if attack is not None else "",
                     du(start), du(start - 1 if start is not None else None),
                     du(attack - 1 if attack is not None else None), du(attack),
                     others(start) if logged else float("nan"),
                     others(attack) if logged else float("nan")])
    write_csv(os.path.join(DATA, "collapsed_lineages.csv"),
              ["id", "cell", "level", "lineage", "windows_scored", "n_windows",
               "windows_predicting_malicious", "all_benign_from_window", "first_attack_window",
               "dead_units_at_start", "dead_units_window_before_start",
               "dead_units_window_before_attack", "dead_units_attack_window",
               "others_median_dead_at_start", "others_median_dead_attack_window"], rows)
    never = [r for r in rows if r[6] == 0]
    DISC["collapsed"].append(
        "%d of %d lineages (%d runs) call a flow malicious in none of their scored windows "
        "(windows %s): they call every flow benign from their first scored window (%s) to "
        "the end, i.e. they never switch on after the benign baseline; the attack's first "
        "malicious flows arrive in window %s." % (
            len(never), len(rows), len({r[0] for r in rows}),
            ", ".join(sorted({r[4] for r in never})) or "-",
            ", ".join(sorted({str(r[7]) for r in never})) or "-",
            ", ".join(sorted({str(r[8]) for r in rows}))))
    late = [r for r in rows if r[6]]
    for r in late:
        DISC["collapsed"].append("Run %d %s: calls flows malicious in %d windows, every flow "
                                 "benign from window %s." % (r[0], r[3], r[6], r[7]))
    logged = [r for r in rows if r[9] != "not logged"]
    if logged:
        DISC["collapsed"].append(
            "Dead hidden units (logged only by the RLH+LReLU runs: %d of the %d lineages; %s "
            "not logged): at the all-benign start window %s, in the window before: %s%s. Around the attack start (window before / first attack "
            "window): %s. The other RLH+LReLU lineages of the same role and topology (which "
            "do switch on): median %s dead at the start window and %s in the first attack "
            "window." % (
                len(logged), len(rows), ", ".join("%d %s" % (r[0], r[3]) for r in rows
                                                  if r[9] == "not logged"),
                ", ".join("%d %s %s" % (r[0], r[3], r[9]) for r in logged),
                "; ".join(sorted({r[10] for r in logged})),
                " (the start window is the lineage's first scored window)" if all(
                    str(r[7]) == r[4].split("-")[0] for r in logged) else "",
                ", ".join("%d %s %s / %s" % (r[0], r[3], r[11], r[12]) for r in logged),
                num(logged[0][13], 1), num(logged[0][14], 1)))
    return rows


README_INFO = {}  # file -> (purpose, inputs)


LABELS_PERFECT = [None]  # r3a_labels result (csv rows, labels perfect)
UNDEF_CLASS = [""]  # README sentence on the class the undefined lineages predict


POS_N = [0]


def holm_changes():
    """Tests whose verdict at 0.01 changes under Holm, once per test (a role
    row appears in its per-setting table and in its role table)."""
    seen = {}
    for table, metric, family, row, n, test, m, p_raw, p_holm, sig in PVALS:
        if not p_holm or float(p_raw) > ALPHA or float(p_holm) <= ALPHA:
            continue
        key = (metric, family, row.replace(" (recall's test)", ""))
        seen.setdefault(key, [p_raw, p_holm, m, []])[3].append(table)
    return ["%s, %s block, %s: p = %s raw, %s Holm (m = %d); %s" % (
        k[0], k[1], k[2], "%.3g" % float(v[0]), "%.3g" % float(v[1]), v[2], ", ".join(v[3]))
        for k, v in seen.items()]


def discussion_lines():
    """README section 'Discussion (v9)': post hoc, descriptive, no tests."""
    sec = [
        ("False positives of the models: ARP records and connection flows",
         "Grid runs, the windows both lineages scored (as in every table), all false positives "
         "of the level's peers summed over the runs; ARP = all records - connection flows "
         "(data/fp_record_types.csv, also per topology).", "fp_types"),
        ("False positives by source address",
         "Not available for the grid: the module logs no per-flow prediction there, only "
         "per-window confusion counts (local_test.log, merged_test.log, sofar_test.jsonl; "
         "trained_labels.jsonl holds the training labels, not predictions), so the grid's "
         "false positives cannot be split by address without replaying the models offline. "
         "The closest record is the 9 emitting blocking runs (large topology, one cell per "
         "model): there the module turns each flow its serving model (merged once a merge "
         "exists) calls malicious into a piece of evidence naming that flow (per window it "
         "follows the scored merged predictions within a few per cent; live_consistency.log). "
         "Benign-labelled evidence (neither address an attacker) = a false positive of that "
         "model, by the flow's source address (always the accused address); "
         "data/module_evidence_by_source.csv. This is the blocking cells' serving model, not the "
         "grid's local and merged lineages.", "fp_source"),
        ("Connection flows only: the res-network summary",
         "Cells of the grid on connection flows only (windows both lineages scored), local and "
         "merged mean +- SD over cells, median difference merged - local, better/equal/worse "
         "(FPR: lower is better); no test; the all-flows values of the same table alongside "
         "(data/conn_only_by_level.csv).", "conn"),
        ("The module's evidence against the router (emitting blocking runs)",
         "Every piece of FEDERATED_NETWORK_MALICIOUS_FLOW evidence whose accused address is the "
         "router, by the record it names (data/module_evidence_router.csv: per run and role).",
         "router"),
        ("Trust weights (trust-rule grid runs)",
         "The module logs every trust weight a peer gives each sender at a merge "
         "(merging_data.log, 'trust='; data/trust_weights.csv); summary per topology and sender "
         "role in data/trust_weights_summary.csv. The small topology has no trust-rule runs.",
         "trust"),
        ("Collapsed lineages (data/undefined_mcc.csv)",
         "Per lineage the windows it scored, the windows in which it calls any flow malicious "
         "and the dead hidden units (data/collapsed_lineages.csv).", "collapsed")]
    out = ["", "## Discussion (v9: post hoc, descriptive, no tests)", "",
           "Numbers for the discussion chapter; nothing here is a thesis table or a test."]
    for title, intro, key in sec:
        out += ["", "### " + title, "", intro, ""] + ["- " + t for t in DISC[key]]
    out += ["", "### Check: res-label-delay rows printed the same in both groups", "",
            "data/label_delay.csv holds every res-label-delay value with the pooled flow "
            "count, the mean and P99 of the delay.", ""] + (
        ["- " + t for t in DELAY_SAME] if DELAY_SAME else ["- none"])
    return out


def write_readme(keep, ids, missing, outside, picks, lim, undef, blk_n):
    for f, purpose, inputs in README_ROWS:
        README_INFO.setdefault(f, (purpose, inputs))
    sections = [
        ("Results chapter, in this order", [
            ("R3a", "tables/res-labels.tex", "tab:res-labels"),
            ("R3b", "tables/res-label-delay.tex", "tab:res-label-delay"),
            ("R0", "tables/res-noise.tex", "tab:res-noise"),
            ("FD1", "figures/grid-FD1.pdf", "fig:res-noise"),
            ("R1", "tables/res-settings.tex", "tab:res-settings"),
            ("F1", "figures/res-heatmap.pdf", "fig:res-heatmap"),
            ("F1b", "figures/res-heatmap-all.pdf", "fig:res-heatmap-all"),
            ("R4", "tables/res-weak.tex", "tab:res-weak"),
            ("R2", "tables/res-blocking.tex", "tab:res-blocking"),
            ("R2b", "tables/res-false-blocks.tex", "tab:res-false-blocks")]),
        ("Methodology chapter", [
            ("", "figures/flip_latency_nb.pdf", "fig:flips")]),
        ("Setup chapter", [
            ("TB1", "tables/grid-TB1.tex", "tab:grid-TB1"),
            ("FB1", "figures/grid-FB1.pdf", "")]),
        ("Appendix", [
            ("R4", "tables/res-strong.tex", "tab:res-strong"),
            ("R4", "tables/res-middle.tex", "tab:res-middle"),
            ("R4", "tables/res-network.tex", "tab:res-network"),
            ("R1", "tables/res-settings-f1.tex", "tab:res-settings-f1"),
            ("R1", "tables/res-settings-recall.tex", "tab:res-settings-recall"),
            ("R1", "tables/res-settings-fpr.tex", "tab:res-settings-fpr"),
            ("", "tables/app-runs.tex", "tab:app-runs"),
            ("", "tables/app-blocking-runs.tex", "tab:app-blocking-runs")]),
        ("Not in the thesis (kept for later)", [
            ("", "figures/flip_latency_us.pdf", ""),
            ("", "figures/res-runs-scatter.pdf", "")]),
        ("Data (intermediate values, not for the thesis text)", [
            ("", "data/" + f, "") for f in (
                "runs.csv", "cells.csv", "mcc_local_merged.csv", "undefined_mcc.csv",
                "conn_matrices.csv", "conn_only_summary.csv", "all_roles_positive.csv",
                "all_roles_positive_by_level.csv", "dead_units.csv", "trust_weights.csv",
                "pvalues.csv", "blocking_pairs.csv", "false_blocks.csv", "run_ids.csv")]),
        ("Discussion data (v9: post hoc, descriptive, no tests; see 'Discussion (v9)')", [
            ("", "data/" + f, "") for f in (
                "fp_record_types.csv", "conn_only_by_level.csv", "module_evidence_by_source.csv",
                "module_evidence_router.csv", "trust_weights_summary.csv",
                "collapsed_lineages.csv", "label_delay.csv")])]
    status = ["%d of %d grid runs in results.sqlite, %d blocking runs" % (len(keep), len(ids),
                                                                          blk_n)]
    if missing:
        status.append("MISSING (not in results.sqlite): " + ", ".join(
            "%d (%s)" % (i, n) for i, n in missing))
    lines = ["# Thesis results", "",
             "Generated by `python3 %s` (deterministic; scans cached in `.cache/`)." % SCRIPT,
             "", "Status: " + "; ".join(status) + "."]
    listed = set()
    for title, items in sections:
        lines += ["", "## " + title, "", "| | file | thesis label | content | inputs |",
                  "|---|---|---|---|---|"]
        for tag, f, lab in items:
            purpose, inputs = README_INFO.get(f, ("(not generated)", ""))
            lines.append("| %s | %s | %s | %s | %s |" % (tag, f, lab, purpose, inputs))
            listed.add(f)
    other = sorted(set(README_INFO) - listed)
    if other:
        lines += ["", "## Other outputs", ""] + ["- %s: %s" % (f, README_INFO[f][0]) for f in other]
    lines += ["", "## Conventions", "",
              "- All flows (conn + ARP), all windows. Local and merged are pooled over the "
              "windows both lineages scored (the merged lineage starts after the first merge). "
              "Slips alerts (R4) are the alert labels on exactly these flows: the label stream's "
              "window w + 1 holds the flows of model window w (%d windows matched, %d missing)."
              % (ALIGN["found"], ALIGN["missing"]),
              "- All-peers value: all peers of a run pooled; role value: the peers of one role "
              "pooled; every metric computed once from the pooled confusion matrix.",
              "- MCC is computed in this script from the pooled counts (no scikit-learn, whose "
              "matthews_corrcoef returns 0): undefined (NaN) when a margin of the matrix is 0. "
              "An undefined run value is dropped (for the lineage and for the difference); a "
              "cell is the mean of its runs' defined values and is dropped when none is "
              "defined. " + undef_text(undef, LEVELS) + " Per-run detail: "
              "data/undefined_mcc.csv. " + UNDEF_CLASS[0] + " A local-only case is a run "
              "whose local lineage does so while the merged one does not.",
              "- " + " ".join(CHECKS),
              "- Tests: Wilcoxon signed-rank (two-sided, zero_method=wilcox) and Friedman "
              "(tie-corrected, complete matched blocks), SciPy %s; no test on <= 7 cells. "
              "Holm (v8, always on): a family is the rows of one setting block within one "
              "metric (per-setting tables, each corrected on its own); the role tables print the "
              "Peer role family's adjusted p (precision: Holm over its three role tests; FNR: "
              "recall's); res-blocking: Holm over the three models. Not adjusted: the All-cells "
              "rows, res-network, the levels-differ tests and the blocking 'All models' row. A "
              "result is significant if the p used is <= 0.01. Exact p-values in "
              "data/pvalues.csv." % (__import__("scipy").__version__),
              "- Label delay and flips (R3b, flip_latency_{nb,us}.pdf): the trained flows "
              "(deferral_eval). Undersampling drops flows before their labels are recorded, so "
              "the cells without class balancing and with undersampling are reported apart.",
              "- The ground-truth-trained model logged by the RLH+LReLU runs is not used; those "
              "runs count as normal grid runs.",
              "- FB1 representative runs (strong peer read the median number of flows of its "
              "topology): %s." % ", ".join("%s %d" % (t, picks[t][1]) for t in TOPOS),
              "- Heatmap colour limits: +-%.2f (symmetric, all panels)." % lim,
              "- Palette (Okabe-Ito): roles strong %s, middle %s, weak %s; lineages local %s, "
              "merged %s; models RLH %s, LLH %s, RLH+LReLU %s." % (
                  ROLE_COLOR["strong"], ROLE_COLOR["middle"], ROLE_COLOR["weak"],
                  LINEAGE_COLOR["local"], LINEAGE_COLOR["merged"],
                  MODEL_COLOR["rlh"], MODEL_COLOR["llh"], MODEL_COLOR["rlhr"]),
              "- Runs outside the design (in results.sqlite, not used): " + (
                  ", ".join(outside) if outside else "none") + "."]
    lines += ["", "## Changes to the earlier figures", "",
              "- FB1 (grid-FB1.pdf): colour (Okabe-Ito), runs by ID in the panel titles.",
              "- FD1 (grid-FD1.pdf): MCC difference on all flows and all windows (was: last 5 "
              "windows, conn), all peers / strong / weak panels, repeated cells by run ID, "
              "title and x label.",
              "- Label delay: flip_latency_nb.pdf (thesis) and flip_latency_us.pdf (later) "
              "replace FC1 and the single-run flip-latency figure: the per-run layout, trained "
              "flows pooled per topology (rows) and role, y axes in % of the role's alerted "
              "trained flows, colour; no 5 / 10 min lines.",
              "- Removed: FE1 (per-window metric), FG1 (replaced by F1), all attack-window, "
              "last-5 and conn-only variants, the ground-truth-trained model.",
              "- v4 (portrait only, no pdflscape): res-settings, res-weak / -strong / -middle "
              "and the new res-network are two stacked panels in one table; app-runs is a "
              "30-row matrix (topology x model x merge rule; balancing x fine-tuning columns); "
              "the label-delay figures are 15.5 cm wide. The heatmaps (F1, F1b) are unchanged.",
              "- v5: res-settings has a peer role x topology block (role values, Wilcoxon per "
              "row, no across-level test); new res-false-blocks (one row per emitting run and "
              "the silent arm). The heatmaps are unchanged (v4 heatmap items skipped).",
              "- v6 (every table): vertical lines and \\hline (no booktabs rules), "
              "\\footnotesize, tabcolsep 3pt, arraystretch 1.15; group rows instead of blank "
              "cells; plain column names with group headers; captions are a bold title and one "
              "legend sentence (what left the captions: see 'For the thesis text'). res-settings and its F1 / recall / FPR versions "
              "are taller than a page: panel (b) is a second float headed 'Table N "
              "(continued)'.",
              "- v7: res-settings-f1 / -recall / -fpr (appendix): res-settings for F1, recall "
              "and FPR from the same code path (FPR: lower is better, also in "
              "better/equal/worse).",
              "- v8: Holm within each family (see Conventions); the Test column prints the "
              "adjusted p in family rows and the plain p in single tests; data/pvalues.csv; "
              "all_roles_positive.csv columns cell, topology, model, merge rule, class "
              "balancing, fine-tuning, MCC difference per role.",
              "- v9: discussion data only (post hoc, descriptive, no tests, no new thesis tables): "
              "false positives by record type, connection-only res-network summary, the "
              "module's evidence by source and against the router, trust weights, the "
              "collapsed lineages and the res-label-delay check; data/ files and the "
              "'Discussion (v9)' section below."]
    lines += ["", "## For the thesis text (no longer in the captions, v6)", ""] + [
        "- " + t for t in TEXT_FACTS]
    lines += ["", "## All roles positive: the cells per level", "",
              "Of the %d cells in which every role's MCC difference is positive "
              "(data/all_roles_positive.csv), per level of each setting (of all cells with that "
              "level):" % POS_N[0], ""] + ["- " + t for t in POS_LEVELS]
    changed = holm_changes()
    lines += ["", "## Verdicts that change under Holm (v8)", "",
              "Tests with raw p <= 0.01 but Holm-adjusted p > 0.01: the thesis text has to "
              "change at these places (%d)." % len(changed), ""]
    lines += ["- " + t for t in changed] if changed else ["- none"]
    lines += discussion_lines()
    if NOTES:
        lines += ["", "## Notes", ""] + ["- " + n for n in NOTES]
    with open(os.path.join(OUT, "README.md"), "w") as fh:
        fh.write("\n".join(lines) + "\n")


def main():
    for d in (TAB, FIG, DATA, CACHE):
        os.makedirs(d, exist_ok=True)
    for d in (TAB, FIG, DATA):
        for f in os.listdir(d):
            os.remove(os.path.join(d, f))
    R.configure("grid")
    ids = grid_ids()
    bids = blocking_ids()
    snap = R.ch_snapshot()
    try:
        con = sqlite3.connect(snap)
        in_db = {r[0] for r in con.execute("SELECT name FROM runs")}
        names = {n for _, _, _, n in ids}
        missing = [(i, n) for i, _, _, n in ids if n not in in_db]
        outside = sorted(in_db - names)
        # a run in the DB whose folder was moved aside (superseded, rerun pending) is missing
        gone = sorted(n for n in names & in_db if not os.path.isdir(os.path.join(R.RUNS, n)))
        keep = sorted((names & in_db) - set(gone))
        missing += [(i, n) for i, _, _, n in ids if n in gone]
        missing.sort()
        vals = run_values(con, keep)
        counts_all = load_counts(con, "all")
        roles_of = {(r, p): v for r, p, v in con.execute("SELECT run, peer, variant FROM peers")}
        con.close()
    finally:
        os.remove(snap)
    have = [x for x in ids if x[3] in keep]
    cells = cell_values(vals, have)
    undef, undef_rows = undefined_mcc(vals, have)
    UNDEF_CLASS[0] = (
        "Every lineage with an undefined MCC predicts every flow benign (TP = FP = 0), so its "
        "precision is undefined too." if all(r[4] == "benign" for r in undef_rows) else
        "NOT every undefined lineage predicts every flow benign: see data/undefined_mcc.csv.")
    # scans (cached per collected copy)
    sofar = {n: cached("sofar", n, os.path.join(R.RUNS, n), lambda n=n: sofar_scan(n))
             for _, _, _, n in have}
    dscan = {n: cached("delay2", n, os.path.join(R.RUNS, n), lambda n=n: delay_scan(n))
             for _, c, _, n in have}
    # tables, in results-chapter order
    LABELS_PERFECT[0] = r3a_labels(cells, vals)
    r3b_delay(have, dscan, roles_of)
    r0_noise(vals, have)
    r1 = {m: r1_settings(cells, m) for m in ("MCC", "F1", "R", "FPR")}
    radj = role_holm(cells, r1)
    r4 = {"weak": r4_role(cells, "weak", "res-weak", 120, radj["weak"]),
          "strong": r4_role(cells, "strong", "res-strong", 120, radj["strong"]),
          "middle": r4_role(cells, "middle", "res-middle", 96, radj["middle"]),
          "network": r4_role(cells, "network", "res-network", 120)}
    CHECKS.append(holm_selftest())
    CHECKS.append(check_r1_r4(r1, r4))
    _, _, ttb = r2_blocking(bids)
    app_runs(ids, bids)
    tb1_traffic(have, sofar, roles_of)
    # figures
    fd1_figure(vals, have)
    lim = f1_heatmap(cells)
    flip_latency_figure(have, dscan, roles_of, "nb", "flip_latency_nb.pdf")
    flip_latency_figure(have, dscan, roles_of, "us", "flip_latency_us.pdf")
    picks = fb1_figure(have, sofar, roles_of)
    runs_scatter_figure(vals, have)
    # data
    id_of = {n: i for i, _, _, n in ids}
    order = sorted(vals, key=lambda k: (id_of[k[0]], LEVELS.index(k[1])))
    write_csv(os.path.join(DATA, "runs.csv"),
              ["id", "level", "peers"] + ["%s_%s" % (s, m) for s in ("local", "merged", "alerts",
                                                                     "label") for m in METRICS],
              [[id_of[r], LEVEL_NAME.get(l, l), vals[(r, l)]["peers"]]
               + [vals[(r, l)][s][m] for s in ("local", "merged", "alerts", "label")
                  for m in METRICS] for r, l in order])
    write_csv(os.path.join(DATA, "mcc_local_merged.csv"), ["id", "level", "local_MCC",
                                                           "merged_MCC"],
              [[id_of[r], LEVEL_NAME.get(l, l), vals[(r, l)]["local"]["MCC"],
                vals[(r, l)]["merged"]["MCC"]] for r, l in order])
    write_csv(os.path.join(DATA, "undefined_mcc.csv"),
              ["id", "level", "cell", "lineage", "predicts_every_flow", "reason", "tp", "fp",
               "tn", "fn"], undef_rows)
    write_csv(os.path.join(DATA, "conn_matrices.csv"),
              ["id", "level", "lineage", "tp", "fp", "tn", "fn"],
              [[id_of[r], LEVEL_NAME.get(l, l), lin, *vals[(r, l)]["c_" + lin]]
               for r, l in order for lin in ("local", "merged")])
    cr = []
    keys = ["%s_%s" % (s, m) for s in ("local", "merged", "diff", "alerts", "label")
            for m in METRICS]
    for (cell, lvl), d in sorted(cells.items()):
        cr.append(list(cell) + [LEVEL_NAME.get(lvl, lvl), d["runs"]]
                  + [d.get(k, float("nan")) for k in keys])
    write_csv(os.path.join(DATA, "cells.csv"),
              ["topology", "model", "merge", "balancing", "finetune", "level", "runs"] + keys, cr)
    n_dead, dead_rows = export_dead_units(have, roles_of)
    n_trust, trust_merges = export_trust(have, roles_of)
    export_conn_summary(vals, have)
    # discussion (v9): post hoc, descriptive, no tests
    fp_record_types(vals, have)
    conn_res_network(vals, have, cells)
    n_emit = module_evidence(bids)
    trust_summary(trust_merges)
    collapsed_lineages(undef_rows, have, counts_all, roles_of, dead_rows)
    write_csv(os.path.join(DATA, "label_delay.csv"),
              ["topology", "role", "class_balancing", "cells", "runs", "alerted_trained_flows",
               "distinct_delays", "delay_median_s", "delay_p90_s", "delay_mean_s",
               "delay_p99_s", "flips_mean_pct", "flips_sd", "flips_median"], LABEL_DELAY)
    n_pos, n_cells = export_all_roles_positive(cells, have)
    POS_N[0] = n_pos
    write_csv(os.path.join(DATA, "pvalues.csv"),
              ["table", "metric", "family", "row", "cells", "test", "m", "p_raw", "p_holm",
               "significant"], PVALS)
    _, label_perfect = LABELS_PERFECT[0]
    TEXT_FACTS.extend([
        "Undefined MCC: " + undef_text(undef, LEVELS) + " " + UNDEF_CLASS[0] + " Cells without "
        "a defined MCC are left out of the MCC rows; the Cells column gives n per row.",
        "res-settings: in %d of %d cells the MCC difference is positive for every role (small "
        "cells: strong and weak); data/all_roles_positive.csv." % (n_pos, n_cells),
        "res-weak / -strong / -middle / -network: a Slips alert label is final only at the next "
        "window close, so the Slips-alerts column uses alerts that arrive up to one window after "
        "the flow; the models score each flow before any label for it exists. The Slips alerts "
        "are not tested.",
        ("res-labels: the alert labels never mark a benign flow malicious: label precision is 1 "
         "and label FPR 0 in every run." if label_perfect else
         "res-labels: label precision and FPR are not 1 and 0 in every run (panels b, c)."),
        "res-label-delay: with undersampling the module trains, and so records, only the kept "
        "flows of a window, which changes the share of benign-labelled trained flows; the two "
        "groups therefore differ.",
        "Unit of every grid table: the experiment cell, repeats averaged; all flows, all "
        "windows; role values pool the peers of one role, all-peers values all peers of a run."])
    bid_of = {b[6]: b[0] for b in bids}
    write_csv(os.path.join(DATA, "blocking_pairs.csv"),
              ["id", "model", "arm", "repeat", "peer", "role", "attacker", "ttb_s", "censored",
               "ttb_censored_s"],
              [[bid_of[r["run"]], r["model"], NAME[r["arm"]], r["rep"], r["peer"],
                r["variant"], r["attacker"], r["ttb_s"], r["censored"], r["ttb_cens_s"]]
               for r in sorted(ttb, key=lambda r: (int(bid_of[r["run"]][1:]), r["peer"],
                                                   r["attacker"]))])
    write_csv(os.path.join(DATA, "run_ids.csv"), ["id", "topology", "model", "merge", "balancing",
                                                   "finetune", "repeat", "run_name"],
              [[i, *c, r, n] for i, c, r, n in ids] +
              [[b[0], b[8], b[1], b[2], b[3], 1, b[5], b[6]] for b in bids])
    for f, p in (
            ("runs.csv", "per run (ID) and pooling level: every metric of the local, merged, "
             "Slips-alerts (same flows) and label (all windows) streams"),
            ("cells.csv", "per cell and pooling level: cell values (repeats averaged)"),
            ("mcc_local_merged.csv", "per run and pooling level: local and merged MCC (for a "
             "merged-against-local plot)"),
            ("undefined_mcc.csv", "every lineage with an undefined MCC: run ID, pooling level, "
             "cell, lineage, the class it predicts for every flow, TP, FP, TN, FN (%d lineages; "
             "%s)" % (len(undef_rows), "all predict every flow benign" if all(
                 r[4] == "benign" for r in undef_rows) else "NOT all benign: see Notes")),
            ("conn_matrices.csv", "per run, pooling level and lineage: connection-only "
             "confusion matrix (windows both lineages scored)"),
            ("dead_units.csv", "dead hidden units per window, local and merged model (logged "
             "by %d runs: the RLH+LReLU image)" % n_dead),
            ("trust_weights.csv", "per trust run, peer and merge (with its window): the trust "
             "weight given to every other peer and the count below 1 (%d runs)" % n_trust),
            ("conn_only_summary.csv", "R1 All-cells and peer-role rows on connection flows only "
             "(local, merged, difference, tests; role across-levels p and matched sets)"),
            ("all_roles_positive.csv", "the %d of %d cells in which every role's MCC difference "
             "is positive: cell (run IDs), topology, model, merge rule, class balancing, "
             "fine-tuning, MCC difference per role" % (n_pos, n_cells)),
            ("pvalues.csv", "one line per test in every table (%d): table, metric, family "
             "(setting block, or single), row, cells (pairs for blocking), test, m, raw p, Holm "
             "p (empty for single tests), significant (p used <= 0.01)" % len(PVALS)),
            ("all_roles_positive_by_level.csv", "per level of each setting: cells and cells with "
             "every role positive"),
            ("blocking_pairs.csv", "blocking: every (run, peer, attacker) with the peer's role, "
             "time to block, censoring"),
            ("run_ids.csv", "run ID -> setting and run name (grid 1-140, blocking B1-B18)"),
            ("fp_record_types.csv", "v9: false positives of local and merged by record type "
             "(ARP, connection) per level and topology, with the benign records and FPR per "
             "type (grid, windows both lineages scored)"),
            ("conn_only_by_level.csv", "v9: res-network summary (MCC, recall, FPR) on "
             "connection flows only, all peers and each role, no test; all-flows alongside"),
            ("module_evidence_by_source.csv", "v9: the module's evidence in the %d emitting "
             "blocking runs by peer role, source group, record type and truth" % n_emit),
            ("module_evidence_router.csv", "v9: the module's evidence against the router per "
             "emitting blocking run and role, by record type (ARP request / reply / other, "
             "connection)"),
            ("trust_weights_summary.csv", "v9: trust weights of the trust-rule grid runs per "
             "topology and sender role: min / median / mean / max, merges and weights below 1"),
            ("collapsed_lineages.csv", "v9: every undefined-MCC lineage: windows scored, "
             "windows calling any flow malicious, all-benign start window, attack start, dead "
             "hidden units (RLH+LReLU runs)"),
            ("label_delay.csv", "v9: every res-label-delay value with the pooled flow count, "
             "distinct delays, delay mean and P99")):
        README_INFO["data/" + f] = (p, "results.sqlite / run folders")
    write_readme(keep, ids, missing, outside, picks, lim, undef, len(bids))
    print("thesis results: %d grid runs (%d missing), %d blocking runs -> %s"
          % (len(keep), len(missing), len(bids), OUT))
    for i, n in missing:
        print("  missing grid run %d: %s" % (i, n))


if __name__ == "__main__":
    main()
