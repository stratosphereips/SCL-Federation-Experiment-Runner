#!/usr/bin/env python3
"""Core-sweep results: one counts-only database, one report, two copies.

    python3 results.py update                 ingest + report
    python3 results.py update --backup DIR    ... and mirror the sweep to DIR
    python3 results.py fromcounts --sweep grid    rebuild results.sqlite from counts/ (git)
    python3 results.py report                 rebuild the report from the DB
    python3 results.py update --sweep varsweep    any sweep (default coresweep)
    python3 results.py stats --sweep grid     significance tests -> STATS.md
    python3 results.py thesis --sweep grid    LaTeX tables + long CSVs -> thesis/
    python3 results.py thesis --sweep grid --scope all|arp   other flow scopes (arp:
                                              descriptive, no tests)
    python3 results.py rq2 --sweep grid       RQ2 + label-delay descriptives -> thesis/rq2/
    python3 results.py runs --sweep grid      every run, settings, repeats -> thesis/runs/

Source of truth: results/coresweep/results.sqlite, built from the collected
run folders (experiments/coresweep/runs/<name>/). It stores raw per-window
counts only, never metrics:

  runs           one row per run (config, env id, original name)
  peers          run, peer, variant
  window_counts  run x peer x source x scope x window -> TP/FP/TN/FN, ground
                 truth malicious/benign, position from the end of the stream
                   source: slips  = labels from SLIPS's own alerts vs ground
                                    truth (no learning; comp_inferred_gt.log)
                           local  = the peer's own model (local_test*.log)
                           merged = the federated model (merged_test*.log)
                   scope:  all (conn + ARP) | conn (models only)

Every metric is computed in one place, metrics(): sum the counts over a
window set, then F1 / precision / recall / MCC. Window sets: attack (windows
with malicious ground truth), last5 (the last 5 windows of each stream), all
(benign baseline included; appendix only).

Outputs in results/coresweep/ (tracked in git): RESULTS.md, metrics_peer.csv,
metrics_run.csv, metrics_topology.csv, runs.csv, peers.csv and counts/<run>.csv
(the database as text). Each run folder also gets metrics.md. `update` never
commits or pushes anything: committing the outputs is left to the user. With
`--backup DIR` it also mirrors experiments/<sweep> + results/<sweep> to DIR.

`fromcounts` rebuilds results.sqlite from the counts/<run>.csv files alone
(see db_from_counts), so the analysis runs without the collected run folders.

Idempotent and locked, so the sweep hook and the watcher can both call it.

`stats` (separate from `update`, needs scipy) tests from the same database
whether federation helps and in which settings: merged - local per peer role,
Wilcoxon signed-rank tests, Holm-adjusted. It writes STATS.md, stats_tests.csv
and stats_cells.csv into results/<sweep>/.

`thesis` (separate from `update`, needs scipy) writes the same analysed design
for the thesis into results/<sweep>/thesis/<scope>/: LaTeX tables (booktabs,
longtable) and long CSVs, six metrics (MCC, F1, P, R, FPR, FNR) x three window
sets, the variance across repeats, and Friedman + pairwise Wilcoxon tests of
every design axis on the merged model, the local model and the gain.
"""
import argparse
import csv
import fcntl
import fnmatch
import glob
import hashlib
import json
import math
import os
import re
import sqlite3
import statistics
import subprocess
from collections import defaultdict

HERE = os.path.dirname(os.path.abspath(__file__))
SCHEMA_VERSION = 8  # bump when the tables change; the DB is rebuilt from the runs


def configure(sweep):
    """Point every path at one sweep: experiments/<sweep>/ -> results/<sweep>/."""
    global SWEEP_NAME, SWEEP, RUNS, RESULTS_JSONL, OUT, DB
    SWEEP_NAME = sweep
    SWEEP = os.path.join(HERE, "experiments", sweep)
    RUNS = os.path.join(SWEEP, "runs")
    RESULTS_JSONL = os.path.join(SWEEP, "results.jsonl")
    OUT = os.path.join(HERE, "results", sweep)
    DB = os.path.join(OUT, "results.sqlite")


configure("coresweep")
LAST_N = 5
ARROW_EPS = 0.02

TOPO_ORDER = {"small": 0, "medium": 1, "large": 2}
VARIANT_ORDER = {"strong": 0, "middle": 1, "weak": 2}
SOURCES = ("slips", "local", "merged")
STREAMS = [  # (source, scope, log file)
    ("slips", "all", "comp_inferred_gt.log"),
    ("local", "all", "local_test.log"),
    ("merged", "all", "merged_test.log"),
    ("local", "conn", "local_test_conn.log"),
    ("merged", "conn", "merged_test_conn.log"),
    # gt_baseline (SLIPS 939c66990): the ground-truth model trained on the side
    ("gt", "all", "gt_test.log"),
    ("gt", "conn", "gt_test_conn.log"),
]
WSETS = [  # (key, SQL filter, title, description)
    ("attack", "w.gt_mal > 0", "ATTACK WINDOWS",
     "windows that contain malicious ground-truth traffic"),
    ("last%d" % LAST_N, "w.pos_from_end <= %d" % LAST_N, "LAST %d WINDOWS" % LAST_N,
     "the last %d windows of each stream (converged models)" % LAST_N),
    ("all", "1", "ALL WINDOWS",
     "every window; the benign baseline only adds true negatives"),
]
HEAD_WSETS = WSETS[:2]

SCHEMA = """
CREATE TABLE IF NOT EXISTS runs(
  name TEXT PRIMARY KEY, orig_name TEXT, env_id TEXT, topology TEXT,
  model TEXT, model_class TEXT, merge TEXT, merge_rule TEXT,
  bal TEXT, balancing TEXT, finetune INTEGER, duration_min REAL,
  repeat INTEGER, run_seed INTEGER, lr REAL, merge_head INTEGER,
  finetune_fc_layers INTEGER, finetune_adam TEXT, local_epochs INTEGER,
  scaler TEXT, signature TEXT);
CREATE TABLE IF NOT EXISTS peers(
  run TEXT, peer TEXT, variant TEXT, PRIMARY KEY(run, peer));
CREATE TABLE IF NOT EXISTS window_counts(
  run TEXT, peer TEXT, source TEXT, scope TEXT, window INTEGER,
  pos_from_end INTEGER, gt_mal INTEGER, gt_ben INTEGER,
  tp INTEGER, fp INTEGER, tn INTEGER, fn INTEGER,
  PRIMARY KEY(run, peer, source, scope, window));
"""

WIN_RE = re.compile(r"window_(\d+)")
CM_RE = re.compile(r"TP/FP/TN/FN:\s*(\d+)/(\d+)/(\d+)/(\d+)")
TEST_GT_RE = re.compile(r"GT\(Mal/Ben\):\s*(\d+)/(\d+)")
SLIPS_GT_RE = re.compile(r"Mal/Ben:\s*\d+/\d+\s+vs\s+(\d+)/(\d+)")


# ---------------------------------------------------------------- metrics --
def metrics(tp, fp, tn, fn):
    """F1, precision P, recall R and MCC from pooled confusion counts, plus the
    false positive rate FPR = FP / (FP + TN) and the false negative rate FNR =
    FN / (FN + TP) (0 when undefined, like P and R)."""
    p = tp / (tp + fp) if (tp + fp) else 0.0
    r = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = 2 * tp / (2 * tp + fp + fn) if (2 * tp + fp + fn) else 0.0
    den = math.sqrt((tp + fp) * (tp + fn) * (tn + fp) * (tn + fn))
    mcc = (tp * tn - fp * fn) / den if den else 0.0
    fpr = fp / (fp + tn) if (fp + tn) else 0.0
    fnr = fn / (fn + tp) if (fn + tp) else 0.0
    return {"F1": f1, "P": p, "R": r, "MCC": mcc, "FPR": fpr, "FNR": fnr}


# ----------------------------------------------------------------- ingest --
def canonical(name):
    """Run names use the merge label 'avg' ('fedavg' until 2026-10-21)."""
    return name.replace("-fedavg-", "-avg-")


def parse_name(name):
    """<prefix>-<topo>-<model>-<merge>-<bal>[-lr<x>][-hd][-sc|-gs|-gd][-fc][-ac|-noft][-r<k>]
    -> fields; the learning rate x ('.' written 'p', e.g. lr0p03) and repeat k
    are None when absent; merge_head is 1 with -hd (peers also share and merge
    the head), finetune_fc_layers 1 with -fc (the fine-tunes also train fc1);
    without a tag (every older run) both are 0. finetune_adam is 'copy' with
    -ac (the fine-tunes start from copies of the local training Adam state),
    finetune 0 with -noft (no fine-tune); both None without the tag.
    scaler is 'shared' with -sc (peers also share their scaler), 'global' with
    -gs (the first global scaler, captures 008/010/011), 'datasets' with -gd
    (the global scaler fit on security-datasets-for-testing), None without a
    tag."""
    parts = canonical(name).split("-")
    keys = ("topology", "model", "merge", "bal")
    out = {k: (parts[i + 1] if len(parts) > i + 1 else "?") for i, k in enumerate(keys)}
    out["repeat"], out["lr"], out["merge_head"], out["finetune_fc_layers"] = None, None, 0, 0
    out["finetune"], out["finetune_adam"], out["scaler"] = None, None, None
    for tag in parts[5:]:
        if tag == "hd":
            out["merge_head"] = 1
        elif tag == "sc":
            out["scaler"] = "shared"
        elif tag == "gs":
            out["scaler"] = "global"
        elif tag == "gd":
            out["scaler"] = "datasets"
        elif tag == "fc":
            out["finetune_fc_layers"] = 1
        elif tag == "ac":
            out["finetune_adam"] = "copy"
        elif tag == "noft":
            out["finetune"] = 0
        elif tag[:1] == "r" and tag[1:].isdigit():
            out["repeat"] = int(tag[1:])
        elif tag[:2] == "lr":
            try:
                out["lr"] = float(tag[2:].replace("p", "."))
            except ValueError:
                pass
    return out


def parse_stream(path, source):
    """{window: (gt_mal, gt_ben, tp, fp, tn, fn)} from one FL log."""
    out = {}
    if not os.path.isfile(path):
        return out
    gt_re = SLIPS_GT_RE if source == "slips" else TEST_GT_RE
    cur = None
    with open(path) as fh:
        for line in fh:
            if line.startswith("---"):
                m = WIN_RE.search(line)
                cur = int(m.group(1)) if m else None
                continue
            if cur is None:
                continue
            cm, gt = CM_RE.search(line), gt_re.search(line)
            if cm and gt:
                out[cur] = (int(gt.group(1)), int(gt.group(2))) + tuple(
                    int(x) for x in cm.groups())
                cur = None
    return out


def variant_map(run_dir):
    """host id -> variant from the run's manifest topology (base hosts only:
    repeated peers are expanded at deploy time and matched in peer_of)."""
    path = os.path.join(run_dir, "manifest", "topology.json")
    if not os.path.isfile(path):
        return {}
    with open(path) as fh:
        t = json.load(fh)
    t = t.get("topology", t)
    out = {}
    for net in t.get("networks", []):
        for h in net.get("hosts", []):
            v = (h.get("profile") or {}).get("slips_variant")
            if v and v != "none":
                out[h["id"]] = v
    return out


def peer_of(container, vmap):
    """(peer id, variant) for a container; repeats get '-2', '-3' suffixes."""
    for hid in sorted(vmap, key=len, reverse=True):
        m = re.search(r"-%s(-\d+)?$" % re.escape(hid), container)
        if m:
            return hid + (m.group(1) or ""), vmap[hid]
    return None, None


def peer_dirs(run_dir):
    out = []
    for c in sorted(os.listdir(run_dir)):
        fdir = os.path.join(run_dir, c, "output", "federated_network_module")
        if os.path.isdir(fdir):
            out.append((c, fdir))
    return out


def read_env_id(run_dir):
    path = os.path.join(run_dir, "description.md")
    if os.path.isfile(path):
        with open(path) as fh:
            for line in fh:
                if line.startswith("- env_id:"):
                    return line.split(":", 1)[1].strip()
    return ""


def load_rows():
    rows = {}
    if os.path.isfile(RESULTS_JSONL):
        with open(RESULTS_JSONL) as fh:
            for line in fh:
                if line.strip():
                    r = json.loads(line)
                    if r.get("status") == "finished":
                        rows[r["name"]] = r
    return rows


def run_signature(run_dir, row):
    h = hashlib.sha1(json.dumps(row, sort_keys=True).encode())
    files = [os.path.join(run_dir, "manifest", "topology.json")]
    for _, fdir in peer_dirs(run_dir):
        files += [os.path.join(fdir, f) for _, _, f in STREAMS]
    for p in files:
        if os.path.isfile(p):
            st = os.stat(p)
            h.update(("%s:%d:%d" % (p, st.st_size, int(st.st_mtime))).encode())
    return h.hexdigest()


def delete_run(con, name):
    for table, col in (("runs", "name"), ("peers", "run"), ("window_counts", "run")):
        con.execute("DELETE FROM %s WHERE %s = ?" % (table, col), (name,))


def insert_run(con, name, run_dir, row, sig):
    meta = parse_name(name)
    orig = row.get("orig_name") or (row.get("name") if row.get("name") != name else None)
    lr = row.get("learning_rate")
    con.execute("INSERT INTO runs VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", (
        name, orig, row.get("env_id") or read_env_id(run_dir), meta["topology"],
        meta["model"], row.get("model"), meta["merge"], row.get("merge"),
        meta["bal"], row.get("balancing"),
        int(bool(row["finetune"])) if "finetune" in row else meta["finetune"],
        row.get("duration_min"), meta["repeat"], row.get("run_seed"),
        float(lr) if lr is not None else meta["lr"],
        int(bool(row.get("merge_head")) or meta["merge_head"]),
        int(bool(row.get("finetune_fc_layers")) or meta["finetune_fc_layers"]),
        # every run before the option used an empty (fresh) fine-tune state
        row.get("finetune_adam") or meta["finetune_adam"] or "fresh",
        row.get("local_training_epochs"),
        # every run before the option fit its own scaler per peer (local)
        row.get("scaler") or ("shared" if row.get("merge_scaler") else None)
        or meta["scaler"] or "local", sig))
    vmap = variant_map(run_dir)
    for container, fdir in peer_dirs(run_dir):
        peer, variant = peer_of(container, vmap)
        if not variant:
            print("WARNING %s: cannot map container %s to a variant" % (name, container))
            continue
        con.execute("INSERT INTO peers VALUES (?,?,?)", (name, peer, variant))
        for source, scope, fname in STREAMS:
            stream = parse_stream(os.path.join(fdir, fname), source)
            wins = sorted(stream)
            for i, w in enumerate(wins):
                con.execute("INSERT INTO window_counts VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                            (name, peer, source, scope, w, len(wins) - i) + stream[w])


def ingest(con):
    """Mirror runs/ into the DB: new or changed runs are (re)loaded, runs whose
    folder is gone are dropped. A folder counts only once collect_runs.py has
    written its description.md (i.e. the copy is complete)."""
    rows = load_rows()
    present = {}
    if os.path.isdir(RUNS):
        for d in sorted(os.listdir(RUNS)):
            rd = os.path.join(RUNS, d)
            if os.path.isfile(os.path.join(rd, "description.md")):
                if canonical(d) not in present or d == canonical(d):
                    present[canonical(d)] = (d, rd)
    known = dict(con.execute("SELECT name, signature FROM runs"))
    dropped = [n for n in known if n not in present]
    for n in dropped:
        delete_run(con, n)
    changed = 0
    for name, (folder, rd) in present.items():
        row = rows.get(folder) or rows.get(name) or {}
        sig = run_signature(rd, row)
        if known.get(name) != sig:
            delete_run(con, name)
            insert_run(con, name, rd, row, sig)
            changed += 1
    con.commit()
    return changed, len(dropped), len(present)


# ------------------------------------------------------------- aggregates --
def pooled(con, where, keys, table="window_counts"):
    """{key tuple: [n_windows, gt_mal, gt_ben, tp, fp, tn, fn]} for a window
    set, grouped by `keys` (columns of the joined view). `table`: the window
    counts (window_counts, or the ARP-only view of arp_view)."""
    sql = ("SELECT %s, COUNT(*), SUM(gt_mal), SUM(gt_ben), SUM(tp), SUM(fp), "
           "SUM(tn), SUM(fn) FROM %s w JOIN peers p "
           "ON p.run = w.run AND p.peer = w.peer JOIN runs r ON r.name = w.run "
           "WHERE %s GROUP BY %s" % (", ".join(keys), table, where, ", ".join(keys)))
    out = {}
    for rec in con.execute(sql):
        out[tuple(rec[:len(keys)])] = list(rec[len(keys):])
    return out


CFG_COLS = ("topology, model, merge, bal, lr, merge_head, finetune_fc_layers, finetune,"
            " finetune_adam, scaler")


def cfg_key(topology, model, merge, bal, lr, hd, fc, ft, adam, scaler):
    """One config's identity (the same across its repeats). Without a fine-tune
    (finetune 0) the fine-tune settings (fc layers, Adam state) do not apply.
    The scaler comes last, so the earlier positions keep their meaning."""
    on = ft is None or bool(ft)
    return (topology, model, merge, bal, lr, int(hd or 0), int(fc or 0) if on else 0,
            1 if on else 0, (adam or "fresh") if on else "", scaler or "local")


def cfg_tags(key):
    """The run-name tags of a config: [-lr<x>][-hd][-sc|-gs|-gd] + [-fc][-ac] or
    -noft."""
    lr, hd, fc, ft, adam, scaler = key[4:]
    return (("-lr%g" % lr if lr is not None else "") + ("-hd" if hd else "")
            + {"shared": "-sc", "global": "-gs", "datasets": "-gd"}.get(scaler, "")
            + ((("-fc" if fc else "") + ("-ac" if adam == "copy" else "")) if ft
               else "-noft"))


def cfg_label(key):
    return "%s-%s-%s-%s" % key[:4] + cfg_tags(key)


def cfg_sort(key):
    """topology, model, merge, balancing, lr, merge_head, fine-tune on before
    off, fc layers, Adam state, scaler."""
    return (TOPO_ORDER.get(key[0], 9),) + key[1:4] + (key[4] or 0, key[5], -key[7],
                                                      key[6], key[8], key[9])


def run_cfgs(con):
    """{run: (config key, repeat)}."""
    return {r[0]: (cfg_key(*r[1:11]), r[11]) for r in con.execute(
        "SELECT name, %s, repeat FROM runs" % CFG_COLS)}


def run_order(con):
    cfgs = run_cfgs(con)
    return sorted(cfgs, key=lambda r: cfg_sort(cfgs[r][0]) + (cfgs[r][1] or 0,))


def expected_runs(con):
    """Planned (runs.tsv) plus present runs, by canonical name."""
    names = {r[0] for r in con.execute("SELECT name FROM runs")}
    tsv = os.path.join(SWEEP, "runs.tsv")
    if os.path.isfile(tsv):
        with open(tsv) as fh:
            for rec in csv.DictReader(fh, delimiter="\t"):
                if rec.get("name"):
                    names.add(canonical(rec["name"]))
    return len(names)


def msd(vals, signed=False):
    """'mean ± sample sd' of a list of floats."""
    m = sum(vals) / len(vals)
    sd = statistics.stdev(vals) if len(vals) > 1 else 0.0
    return ("%+.3f ± %.3f" if signed else "%.3f ± %.3f") % (m, sd)


def cv(vals):
    """Coefficient of variation, sd / |mean| ('-' when undefined)."""
    m = sum(vals) / len(vals)
    if len(vals) < 2 or abs(m) < 1e-9:
        return "-"
    return "%.2f" % (statistics.stdev(vals) / abs(m))


def short(run):
    return run[len("coresweep-"):] if run.startswith("coresweep-") else run


def f3(x):
    return "%.3f" % x


def lm(a, b):
    if a is None or b is None:
        return "-"
    d = b - a
    return "%.3f → %.3f %s" % (a, b, "↑" if d > ARROW_EPS else ("↓" if d < -ARROW_EPS else "="))


def support(c):
    return "{:,} / {:,}".format(c[1], c[2]) if c else "-"


def compute(con):
    """All aggregates for the report and the CSVs, per window set."""
    res = {}
    for key, where, _, _ in WSETS:
        peer = pooled(con, where, ["w.run", "w.peer", "p.variant", "w.source", "w.scope"])
        micro, macro_acc = {}, {}
        for (run, _, _, source, scope), c in peer.items():
            m = micro.setdefault((run, source, scope), [0] * 7)
            for i in range(7):
                m[i] += c[i]
            if c[3] + c[4] + c[5] + c[6]:
                macro_acc.setdefault((run, source, scope), []).append(metrics(*c[3:]))
        macro = {k: {mk: sum(v[mk] for v in vals) / len(vals) for mk in ("F1", "P", "R", "MCC")}
                 for k, vals in macro_acc.items()}
        topo = pooled(con, where, ["r.topology", "p.variant", "w.source", "w.scope"])
        per_run_variant = pooled(con, where,
                                 ["r.topology", "p.variant", "w.source", "w.scope", "w.run"])
        res[key] = {"peer": peer, "micro": micro, "macro": macro, "topo": topo,
                    "run_variant": per_run_variant}
    return res


# ----------------------------------------------------------------- report --
def md_table(head, rows):
    out = ["| " + " | ".join(head) + " |", "|" + "---|" * len(head)]
    out += ["| " + " | ".join(r) + " |" for r in rows]
    return "\n".join(out)


def thick(title):
    return "\n---\n\n# ████ %s ████\n" % title


def wset_head(title, desc):
    return "\n## ▶ %s — %s\n" % (title, desc)


def model_table(order, counts_of, metric_of, extra=None, with_slips=True):
    """Rows of run | [extra] | support | per metric: SLIPS, local -> merged."""
    head = ["run"] + ([extra[0]] if extra else []) + ["malicious / benign"]
    for mk in ("F1", "P", "R", "MCC"):
        if with_slips:
            head.append(mk + " SLIPS")
        head.append(mk + " local → merged")
    rows = []
    for run in order:
        m = {s: metric_of(run, s) for s in SOURCES}
        if m["local"] is None and m["merged"] is None:
            continue
        r = [short(run)] + ([extra[1](run)] if extra else []) + [support(counts_of(run))]
        for mk in ("F1", "P", "R", "MCC"):
            if with_slips:
                r.append(f3(m["slips"][mk]) if m["slips"] else "-")
            r.append(lm(m["local"][mk] if m["local"] else None,
                        m["merged"][mk] if m["merged"] else None))
        rows.append(r)
    return md_table(head, rows)


MERGE_ORDER = {"avg": 0, "prox": 1, "trust": 2, "dist": 3}
BAL_ORDER = {"us": 0, "wt": 1, "nb": 2}


def overview_lines(con, res):
    """Compact views, one run per config (the run without a repeat index; a
    repeat set of that config is in the variance section): federation-effect
    tally, the weak peer's precision/recall trade-off, and MCC pivots (rows
    topology-model plus the other name tags, columns merge-balancing)."""
    cfgs = run_cfgs(con)
    by_key = {}
    for run, (key, rep) in sorted(cfgs.items(), key=lambda kv: (kv[1][1] is not None,
                                                                kv[1][1] or 0, kv[0])):
        by_key.setdefault(key, run)
    meta = {run: key for key, run in by_key.items()}
    # (topology, model, merge, bal, tags) -> run
    by_cfg = {k[:4] + (cfg_tags(k),): run for k, run in by_key.items()}
    weak_peer = dict(con.execute("SELECT run, peer FROM peers WHERE variant = 'weak'"))
    topos = sorted({m[0] for m in meta.values()}, key=lambda t: TOPO_ORDER.get(t, 9))
    models = sorted({m[1] for m in meta.values()}, reverse=True)
    combos = sorted({k[2:4] for k in meta.values()},
                    key=lambda c: (MERGE_ORDER.get(c[0], 9), BAL_ORDER.get(c[1], 9), c))
    # the other name tags (fine-tune, lr, ...), in config order
    tag_sets = []
    for k in sorted(meta.values(), key=lambda k: cfg_sort(("",) * 4 + k[4:])):
        if cfg_tags(k) not in tag_sets:
            tag_sets.append(cfg_tags(k))
    many_tags = len(tag_sets) > 1
    last_key = HEAD_WSETS[1][0]

    def counts(key, who, run, source):
        if not run:
            return None
        if who == "weak":
            return res[key]["peer"].get((run, weak_peer.get(run), "weak", source, "all"))
        return res[key]["micro"].get((run, source, "all"))

    L = [thick("0. Overview"),
         "Compact views over all runs, in MCC unless stated; the per-run tables below "
         "add F1, precision and recall."]

    L.append(wset_head("FEDERATION EFFECT", "merged vs local MCC, one count per peer per run"))
    L.append("better / equal / worse = merged above / within / below local by %.2f; mean Δ = "
             "mean(merged − local). Large has 3 strong and 3 middle peers per run." % ARROW_EPS)
    rows = []
    for t in topos:
        for tg in (tag_sets if many_tags else [None]):
            for v in sorted(VARIANT_ORDER, key=VARIANT_ORDER.get):
                tal, dlt, n = [], [], 0
                for key, _, _, _ in HEAD_WSETS:
                    pairs = {}
                    for (run, peer, variant, s, sc), c in res[key]["peer"].items():
                        if (sc == "all" and variant == v and s != "slips" and run in meta
                                and meta[run][0] == t
                                and (tg is None or cfg_tags(meta[run]) == tg)):
                            pairs.setdefault((run, peer), {})[s] = metrics(*c[3:])["MCC"]
                    d = [p["merged"] - p["local"] for p in pairs.values() if len(p) == 2]
                    n = len(d)
                    tal.append("%d / %d / %d" % (sum(x > ARROW_EPS for x in d),
                                                 sum(abs(x) <= ARROW_EPS for x in d),
                                                 sum(x < -ARROW_EPS for x in d)) if d else "-")
                    dlt.append("%+.3f" % (sum(d) / len(d)) if d else "-")
                if n:
                    rows.append([t] + ([tg] if many_tags else []) + [v, str(n)] + tal + dlt)
    L.append(md_table(["topology"] + (["tags"] if many_tags else []) + ["variant", "peers"] +
                      ["%s: better / equal / worse" % k for k, _, _, _ in HEAD_WSETS] +
                      ["%s: mean Δ" % k for k, _, _, _ in HEAD_WSETS], rows))

    def row_runs(t, m, tg):
        return [by_cfg.get((t, m) + cb + (tg,)) for cb in combos]

    full = all(all(rr) for rr in (row_runs(t, m, tg) for t in topos for m in models
                                  for tg in tag_sets) if any(rr))
    L.append(wset_head("WEAK PEER, %s" % HEAD_WSETS[1][2],
                       "precision / recall / F1 / MCC, mean over the %s merge × balancing runs"
                       % (len(combos) if full else "row's")))
    rows = []
    for t in topos:
        for m in models:
            for tg in tag_sets:
                runs_row = row_runs(t, m, tg)
                if not any(runs_row):
                    continue
                r = [t, m] + ([tg] if many_tags else [])
                for s in SOURCES:
                    vals = [metrics(*c[3:]) for c in (counts(last_key, "weak", run, s)
                                                      for run in runs_row) if c]
                    r.append(" / ".join("%.2f" % (sum(x[k] for x in vals) / len(vals))
                                        for k in ("P", "R", "F1", "MCC")) if vals else "-")
                rows.append(r)
    L.append(md_table(["topology", "model"] + (["tags"] if many_tags else []) +
                      ["SLIPS", "local", "merged"], rows))

    for who, label in (("weak", "WEAK PEER"), ("micro", "ALL PEERS (MICRO)")):
        for key, _, wtitle, _ in HEAD_WSETS:
            L.append(wset_head("%s MCC, %s" % (label, wtitle),
                               "rows topology-model%s, columns merge-balancing, cells local → "
                               "merged" % ("-tags" if many_tags else "")))
            rows = []
            for t in topos:
                for m in models:
                    for tg in tag_sets:
                        runs_row = row_runs(t, m, tg)
                        if not any(runs_row):
                            continue
                        sl, cells = [], []
                        for run in runs_row:
                            mc = {s: (metrics(*counts(key, who, run, s)[3:])["MCC"]
                                      if counts(key, who, run, s) else None) for s in SOURCES}
                            if mc["slips"] is not None:
                                sl.append(mc["slips"])
                            cells.append(lm(mc["local"], mc["merged"]))
                        rows.append(["%s-%s%s" % (t, m, tg),
                                     "%.2f" % (sum(sl) / len(sl)) if sl else "-"] + cells)
            L.append(md_table(["topology-model" + ("-tags" if many_tags else ""),
                               "SLIPS (mean)"] + ["%s-%s" % cb for cb in combos], rows))
    return L


def repeats_lines(con, res, title="0. Variance across repeats", multi_only=False):
    """Variance across repeats of one config (runs named ...-r<k>, plus the
    config's run without a repeat index): per window set, mean ± sd, min–max
    and CV over the repeats, per variant and source, and the same for merged −
    local MCC. multi_only: only the configs that ran more than once."""
    groups = {}
    for run, (key, _rep) in run_cfgs(con).items():
        groups.setdefault(key, []).append(run)
    if multi_only:
        groups = {k: v for k, v in groups.items() if len(v) > 1}
    order = sorted(groups, key=cfg_sort)
    L = [thick(title),
         "Each config ran several times from the same model init with a different "
         "`run_seed` (per-peer window offsets and undersampling draw). Per run, a "
         "variant's instances are pooled first (large has strong ×3, middle ×3); then "
         "mean ± sample sd, min–max and CV = sd / |mean| are taken over the repeats. "
         "**n** = repeats."]
    for key, _, wtitle, wdesc in HEAD_WSETS:
        per = {}  # (run, variant | 'all peers', source) -> counts
        for (run, _peer, variant, s, sc), c in res[key]["peer"].items():
            if sc != "all":
                continue
            acc = per.setdefault((run, variant, s), [0] * 7)
            for i in range(7):
                acc[i] += c[i]
        for (run, s, sc), c in res[key]["micro"].items():
            if sc == "all":
                per[(run, "all peers", s)] = c

        def variants(runs):
            vs = {v for (r, v, _s) in per if r in runs and v != "all peers"}
            return sorted(vs, key=lambda v: VARIANT_ORDER.get(v, 9)) + ["all peers"]
        L.append(wset_head(wtitle, wdesc))
        rows, drows = [], []
        for g in order:
            runs = groups[g]
            cfg = cfg_label(g)
            for v in variants(runs):
                for s in SOURCES:
                    vals = [metrics(*per[(r, v, s)][3:]) for r in runs if (r, v, s) in per]
                    if not vals:
                        continue
                    mcc = [x["MCC"] for x in vals]
                    rows.append([cfg, v, s, str(len(vals))] +
                                [msd([x[k] for x in vals]) for k in ("F1", "P", "R", "MCC")] +
                                ["%.3f – %.3f" % (min(mcc), max(mcc)), cv(mcc)])
                d = [metrics(*per[(r, v, "merged")][3:])["MCC"] -
                     metrics(*per[(r, v, "local")][3:])["MCC"]
                     for r in runs if (r, v, "merged") in per and (r, v, "local") in per]
                if d:
                    drows.append([cfg, v, str(len(d)), msd(d, signed=True),
                                  "%+.3f – %+.3f" % (min(d), max(d)),
                                  "%d / %d / %d" % (sum(x > ARROW_EPS for x in d),
                                                    sum(abs(x) <= ARROW_EPS for x in d),
                                                    sum(x < -ARROW_EPS for x in d))])
        L.append(md_table(["config", "variant", "source", "n", "F1", "P", "R", "MCC",
                           "MCC min – max", "MCC CV"], rows))
        L.append("\n**Merged − local MCC across repeats** (better / worse = beyond ±%.2f)\n"
                 % ARROW_EPS)
        L.append(md_table(["config", "variant", "n", "Δ MCC mean ± sd", "Δ min – max",
                           "better / equal / worse"], drows))
    return L


def write_report(con, res):
    order = run_order(con)
    n_runs = len(order)
    peers_of = dict(con.execute("SELECT run, COUNT(*) FROM peers GROUP BY run"))
    weak_peer = dict(con.execute("SELECT run, peer FROM peers WHERE variant = 'weak'"))
    L = ["# %s results" % SWEEP_NAME, "",
         "Generated by `results.py` from `results.sqlite` (raw per-window counts) — "
         "do not edit by hand. **%d of %d runs** ingested." % (n_runs, expected_runs(con)), "",
         "- **Sources:** **SLIPS** = the labels SLIPS's own alerts give each flow, "
         "compared with ground truth (no learning; the models train on these labels). "
         "**local** = the peer's own model. **merged** = the federated model.",
         "- **Window sets:** **attack** = %s; **last %d** = %s. All windows (the benign "
         "baseline only adds true negatives, which inflates MCC) and conn-only results "
         "are in the appendix." % (WSETS[0][3], LAST_N, WSETS[1][3]),
         "- **Pooling:** per-window TP/FP/TN/FN are summed over the window set, then F1, "
         "precision P, recall R and MCC. *malicious / benign* = the ground-truth flows "
         "behind the numbers (local stream).",
         "- **Cells** `a → b` = local → merged; ↑ / ↓ = merged better / worse by more "
         "than %.2f." % ARROW_EPS]
    if con.execute("SELECT COUNT(*) FROM runs WHERE merge_head = 1").fetchone()[0]:
        L.append("- **-hd** = merge_head on: peers also share their head and the merge rule "
                 "merges it; otherwise the same config as the row without -hd.")
    if con.execute("SELECT COUNT(*) FROM runs WHERE finetune_fc_layers = 1").fetchone()[0]:
        L.append("- **-fc** = finetune_fc_layers on: the fine-tune after the merge point trains "
                 "fc1 + head on local and merged, each from its own Adam state (empty, or "
                 "with -ac a copy of the local training state); otherwise the "
                 "same config as the row without -fc (head-only fine-tune).")
    if con.execute("SELECT COUNT(*) FROM runs WHERE finetune_adam = 'copy'").fetchone()[0]:
        L.append("- **-ac** = merge_finetune_adam copy: right after local training each "
                 "fine-tune (local and merged) starts from its own copy of the training Adam "
                 "state; otherwise from an empty state.")
    if con.execute("SELECT COUNT(*) FROM runs WHERE finetune = 0").fetchone()[0]:
        L.append("- **-noft** = no fine-tune (finetune_head off): the merged model is the merge "
                 "rule's output as it is, and the local model trains local_training_epochs "
                 "(%s) per window instead of 15 + 5; otherwise the same config as the row "
                 "with the fine-tune." % ", ".join(str(e) for (e,) in con.execute(
                     "SELECT DISTINCT local_epochs FROM runs WHERE finetune = 0"
                     " AND local_epochs IS NOT NULL ORDER BY 1")))
    if con.execute("SELECT COUNT(*) FROM runs WHERE scaler = 'shared'").fetchone()[0]:
        L.append("- **-sc** = scaler shared (merge_scaler): peers also send their scaler mean / "
                 "variance and the merged model is trained and scored with them pooled by the "
                 "merge rule's weights (the local model keeps its own scaler); otherwise the "
                 "same config as the row without -sc (each peer fits its own scaler).")
    if con.execute("SELECT COUNT(*) FROM runs WHERE scaler = 'global'").fetchone()[0]:
        L.append("- **-gs** = scaler global (global_scaler, SLIPS 67ed1e0a6): every model, "
                 "local and merged, scales with the first pretrained scaler (19,635 conn flows "
                 "of captures 008/010/011; never fit); otherwise the same config as the row "
                 "without -gs.")
    if con.execute("SELECT COUNT(*) FROM runs WHERE scaler = 'datasets'").fetchone()[0]:
        L.append("- **-gd** = scaler global fit on the published security-datasets-for-testing "
                 "(global_scaler, SLIPS 49799f70a: 707,212 conn flows of 34 Zeek conn logs; "
                 "never fit during the run): every model, local and merged, scales with it; "
                 "otherwise the same config as the row without -gd.")
    if con.execute("SELECT COUNT(*) FROM runs WHERE merge = 'dist'").fetchone()[0]:
        L.append("- **dist** = distance_weighted merge: own model at 1/2, the peers split "
                 "the other 1/2 in proportion to their distance to own (one peer = average).")
    if con.execute("SELECT COUNT(*) FROM runs WHERE bal = 'nb'").fetchone()[0]:
        L.append("- **nb** = balancing none: plain loss on the window as it is.")

    # one run per config -> overview; a config run several times (-r<k>) ->
    # variance across its repeats (only those configs when there is an overview)
    has_plain = con.execute(
        "SELECT COUNT(*) FROM runs WHERE repeat IS NULL").fetchone()[0] > 0
    has_repeats = con.execute(
        "SELECT COUNT(*) FROM runs WHERE repeat IS NOT NULL").fetchone()[0] > 0
    if has_plain or not has_repeats:
        L += overview_lines(con, res)
    if has_repeats:
        L += (repeats_lines(con, res, "0b. Variance across repeats", multi_only=True)
              if has_plain else repeats_lines(con, res))

    # 1. SLIPS vs ground truth, by topology x variant
    L.append(thick("1. SLIPS vs ground truth (no learning)"))
    L.append("Pooled over every run of a topology: the learning settings (model, merge, "
             "balancing) do not affect SLIPS, so each run is one more sample of the same "
             "detector. *MCC range* = lowest–highest MCC of a single run.")
    for key, _, title, desc in HEAD_WSETS:
        L.append(wset_head(title, desc))
        rows = []
        topo = res[key]["topo"]
        for (t, v, s, sc) in sorted(topo, key=lambda k: (TOPO_ORDER.get(k[0], 9),
                                                            VARIANT_ORDER.get(k[1], 9))):
            if s != "slips" or sc != "all":
                continue
            c = topo[(t, v, s, sc)]
            m = metrics(*c[3:])
            per_run = [metrics(*cc[3:])["MCC"] for (tt, vv, ss, scc, _), cc
                       in res[key]["run_variant"].items()
                       if (tt, vv, ss, scc) == (t, v, s, sc)]
            n_r = len(per_run)
            rows.append([t, v, str(n_r), support(c), f3(m["F1"]), f3(m["P"]), f3(m["R"]),
                         f3(m["MCC"]), "%.3f – %.3f" % (min(per_run), max(per_run))])
        L.append(md_table(["topology", "variant", "runs", "malicious / benign", "F1", "P",
                           "R", "MCC", "MCC range"], rows))

    def weak_counts(key, scope):
        idx = {(r, p, s, sc): c for (r, p, _, s, sc), c in res[key]["peer"].items()}
        return lambda run, src: idx.get((run, weak_peer.get(run), src, scope))

    # 2. weak peer
    L.append(thick("2. Weak peer — SLIPS vs local vs merged"))
    L.append("The weak peer (one per topology) is where federation should help most.")
    for key, _, title, desc in HEAD_WSETS:
        get = weak_counts(key, "all")
        L.append(wset_head(title, desc))
        L.append(model_table(order, lambda run: get(run, "local"),
                             lambda run, s: metrics(*get(run, s)[3:]) if get(run, s) else None))

    # 3. / 4. all peers
    for sec, title_s, agg in (("3", "All peers — micro (traffic-weighted)", "micro"),
                              ("4", "All peers — macro (mean over peers)", "macro")):
        L.append(thick("%s. %s" % (sec, title_s)))
        L.append("Micro sums every peer's counts, so peers with more traffic count more. "
                 "Macro averages the per-peer metrics, so every peer counts the same "
                 "(large has strong ×3, middle ×3, weak ×1).")
        for key, _, title, desc in HEAD_WSETS:
            micro, macro = res[key]["micro"], res[key]["macro"]
            L.append(wset_head(title, desc))

            def metric_of(run, s, micro=micro, macro=macro):
                if agg == "micro":
                    c = micro.get((run, s, "all"))
                    return metrics(*c[3:]) if c else None
                return macro.get((run, s, "all"))
            L.append(model_table(order, lambda run, micro=micro: micro.get((run, "local", "all")),
                                 metric_of, extra=("peers", lambda run: str(peers_of.get(run, "")))))

    L += gt_lines(res, order)

    # appendix
    L.append(thick("Appendix A — all windows"))
    L.append("Includes the benign baseline: it only adds true negatives, so F1, P and R "
             "equal the attack windows and MCC is inflated.")
    key = "all"
    get = weak_counts(key, "all")
    L.append(wset_head("WEAK PEER, ALL WINDOWS", "every window"))
    L.append(model_table(order, lambda run: get(run, "local"),
                         lambda run, s: metrics(*get(run, s)[3:]) if get(run, s) else None))
    micro = res[key]["micro"]
    L.append(wset_head("ALL PEERS (MICRO), ALL WINDOWS", "every window"))
    L.append(model_table(order, lambda run: micro.get((run, "local", "all")),
                         lambda run, s: metrics(*micro[(run, s, "all")][3:])
                         if (run, s, "all") in micro else None,
                         extra=("peers", lambda run: str(peers_of.get(run, "")))))
    L.append(thick("Appendix B — conn flows only"))
    L.append("Conn flows only (no ARP). No SLIPS column: SLIPS labels are logged for all "
             "traffic together.")
    for key, _, title, desc in HEAD_WSETS:
        get = weak_counts(key, "conn")
        micro = res[key]["micro"]
        L.append(wset_head("WEAK PEER, " + title, desc))
        L.append(model_table(order, lambda run: get(run, "local"),
                             lambda run, s: metrics(*get(run, s)[3:]) if get(run, s) else None,
                             with_slips=False))
        L.append(wset_head("ALL PEERS (MICRO), " + title, desc))
        L.append(model_table(order, lambda run, micro=micro: micro.get((run, "local", "conn")),
                             lambda run, s, micro=micro: metrics(*micro[(run, s, "conn")][3:])
                             if (run, s, "conn") in micro else None,
                             extra=("peers", lambda run: str(peers_of.get(run, ""))),
                             with_slips=False))
    with open(os.path.join(OUT, "RESULTS.md"), "w") as fh:
        fh.write("\n".join(L).rstrip("\n") + "\n")


def gt_lines(res, order):
    """Report section 5: the ground-truth baseline next to the labels and the
    local -> merged models, per run and peer role (role peers pooled); empty
    when no run has gt_baseline."""
    def fx(x):
        return "-" if x is None else f3(x)

    have = {k[0] for k in res["attack"]["peer"] if k[3] == "gt"}
    if not have:
        return []
    L = [thick("5. Ground-truth baseline (gt_baseline)"),
         "Each peer also trains a model of the same class and training at every "
         "close on that window's flows labeled with the simulated ground truth (no "
         "label delay), scored before it trains; never sent or merged. It shows what "
         "the model learns from perfect labels. MCC; *labels* = SLIPS's alert labels "
         "vs ground truth (all flows only). Runs without gt_baseline are not listed."]
    for key, _, title, desc in HEAD_WSETS:
        L.append(wset_head(title, desc))
        pool = {}
        for (run, _, variant, s, sc), c in res[key]["peer"].items():
            if run in have:
                acc = pool.setdefault((run, variant, s, sc), [0] * 7)
                for i in range(7):
                    acc[i] += c[i]

        def mcc(run, v, s, sc):
            c = pool.get((run, v, s, sc))
            return metrics(*c[3:])["MCC"] if c else None
        rows = []
        for run in order:
            if run not in have:
                continue
            for v in sorted({k[1] for k in pool if k[0] == run},
                            key=lambda x: VARIANT_ORDER.get(x, 9)):
                rows.append([short(run), v, fx(mcc(run, v, "slips", "all")),
                             lm(mcc(run, v, "local", "all"), mcc(run, v, "merged", "all")),
                             fx(mcc(run, v, "gt", "all")),
                             lm(mcc(run, v, "local", "conn"), mcc(run, v, "merged", "conn")),
                             fx(mcc(run, v, "gt", "conn"))])
        L.append(md_table(["run", "role", "labels (all)", "local → merged (all)", "gt (all)",
                           "local → merged (conn)", "gt (conn)"], rows))
    return L


def write_run_metrics(con, res):
    """runs/<folder>/metrics.md: per peer, every source, every window set."""
    folders = {canonical(d): d for d in os.listdir(RUNS)} if os.path.isdir(RUNS) else {}
    for run in run_order(con):
        if run not in folders:
            continue
        peers = sorted(con.execute("SELECT peer, variant FROM peers WHERE run = ?", (run,)),
                       key=lambda p: (VARIANT_ORDER.get(p[1], 9), p[0]))
        L = ["# Metrics - " + run, "",
             "Generated by `results.py` (pooled per-window counts). SLIPS = labels from "
             "SLIPS's own alerts vs ground truth; local / merged = the models. "
             "malicious / benign = ground-truth flows in that stream."]
        if any(k[0] == run and k[3] == "gt" for k in res["attack"]["peer"]):
            L[-1] += (" gt = the ground-truth baseline (gt_baseline): same model and "
                      "training, ground-truth labels at every close, never merged.")
        for scope, label in (("all", "all traffic"), ("conn", "conn flows only")):
            for key, _, title, desc in WSETS:
                L.append("\n## %s (%s) — %s\n" % (title, label, desc))
                rows = []
                for peer, variant in peers:
                    for s in SOURCES + ("gt",):
                        c = res[key]["peer"].get((run, peer, variant, s, scope))
                        if not c:
                            continue
                        m = metrics(*c[3:])
                        rows.append([peer, variant, s, support(c), f3(m["F1"]), f3(m["P"]),
                                     f3(m["R"]), f3(m["MCC"]), str(c[0])])
                L.append(md_table(["peer", "variant", "source", "malicious / benign", "F1",
                                   "P", "R", "MCC", "windows"], rows))
        with open(os.path.join(RUNS, folders[run], "metrics.md"), "w") as fh:
            fh.write("\n".join(L).rstrip("\n") + "\n")


def write_csv(path, header, rows):
    with open(path, "w", newline="") as fh:
        w = csv.writer(fh, lineterminator="\n")
        w.writerow(header)
        w.writerows(rows)


def write_csvs(con, res):
    meta = {r[0]: r for r in con.execute(
        "SELECT name, topology, model, merge, bal, lr, merge_head, finetune_fc_layers,"
        " finetune, finetune_adam, scaler FROM runs")}
    mcols = ["F1", "P", "R", "MCC"]
    peer_rows, run_rows, topo_rows = [], [], []
    for key, _, _, _ in WSETS:
        for (run, peer, variant, s, sc), c in res[key]["peer"].items():
            m = metrics(*c[3:])
            peer_rows.append(list(meta[run]) + [peer, variant, s, sc, key] + c +
                             ["%.4f" % m[k] for k in mcols])
        for (run, s, sc), c in res[key]["micro"].items():
            m = metrics(*c[3:])
            mac = res[key]["macro"].get((run, s, sc))
            run_rows.append(list(meta[run]) + [s, sc, key] + c +
                            ["%.4f" % m[k] for k in mcols] +
                            ["%.4f" % mac[k] if mac else "" for k in mcols])
        for (t, v, s, sc), c in res[key]["topo"].items():
            m = metrics(*c[3:])
            topo_rows.append([t, v, s, sc, key] + c + ["%.4f" % m[k] for k in mcols])
    cnt = ["windows", "gt_mal", "gt_ben", "tp", "fp", "tn", "fn"]
    base = ["run", "topology", "model", "merge", "bal", "lr", "merge_head",
            "finetune_fc_layers", "finetune", "finetune_adam", "scaler"]
    write_csv(os.path.join(OUT, "metrics_peer.csv"),
              base + ["peer", "variant", "source", "scope", "window_set"] + cnt + mcols,
              sorted(peer_rows))
    write_csv(os.path.join(OUT, "metrics_run.csv"),
              base + ["source", "scope", "window_set"] + cnt +
              ["micro_" + k for k in mcols] + ["macro_" + k for k in mcols], sorted(run_rows))
    write_csv(os.path.join(OUT, "metrics_topology.csv"),
              ["topology", "variant", "source", "scope", "window_set"] + cnt + mcols,
              sorted(topo_rows))
    # the database as text (one counts file per run keeps each file small)
    write_csv(os.path.join(OUT, "runs.csv"),
              ["name", "orig_name", "env_id", "topology", "model", "model_class", "merge",
               "merge_rule", "bal", "balancing", "finetune", "duration_min", "repeat",
               "run_seed", "lr", "merge_head", "finetune_fc_layers", "finetune_adam",
               "local_epochs", "scaler"],
              list(con.execute("SELECT name, orig_name, env_id, topology, model, model_class,"
                               " merge, merge_rule, bal, balancing, finetune, duration_min,"
                               " repeat, run_seed, lr, merge_head, finetune_fc_layers,"
                               " finetune_adam, local_epochs, scaler FROM runs"
                               " ORDER BY name")))
    write_csv(os.path.join(OUT, "peers.csv"), ["run", "peer", "variant"],
              list(con.execute("SELECT run, peer, variant FROM peers ORDER BY run, peer")))
    cdir = os.path.join(OUT, "counts")
    os.makedirs(cdir, exist_ok=True)
    names = [r[0] for r in con.execute("SELECT name FROM runs")]
    for f in os.listdir(cdir):
        if f[:-4] not in names:
            os.remove(os.path.join(cdir, f))
    for name in names:
        write_csv(os.path.join(cdir, name + ".csv"),
                  ["peer", "source", "scope", "window", "pos_from_end", "gt_mal", "gt_ben",
                   "tp", "fp", "tn", "fn"],
                  list(con.execute("SELECT peer, source, scope, window, pos_from_end, gt_mal,"
                                   " gt_ben, tp, fp, tn, fn FROM window_counts WHERE run = ?"
                                   " ORDER BY peer, source, scope, window", (name,))))


def report(con):
    res = compute(con)
    write_report(con, res)
    write_run_metrics(con, res)
    write_csvs(con, res)


# ------------------------------------------------------------------ stats --
# Does federation help, and in which settings? Each peer role (weak, middle,
# strong) is tested on its own and never pooled: the peers of one run share
# the run, so they are not independent observations.
STATS_ROLES = ("weak", "middle", "strong")
STATS_AXES = ("topology", "model", "merge", "bal", "finetune")
STATS_COMBOS = [("MCC", "attack"), ("MCC", "last%d" % LAST_N),
                ("F1", "attack"), ("F1", "last%d" % LAST_N)]
STATS_LEVELS = [  # (axis, value, label): is the gain non-zero within this setting?
    ("topology", "small", "small"), ("topology", "medium", "medium"),
    ("topology", "large", "large"),
    ("model", "rlh", "RLH"), ("model", "llh", "LLH"), ("model", "rlhr", "RLHR"),
    ("bal", "us", "undersample"), ("bal", "nb", "no balancing"),
    ("finetune", 1, "fine-tune on"), ("finetune", 0, "fine-tune off"),
    ("merge", "avg", "avg"), ("merge", "prox", "prox"),
    ("merge", "trust", "trust"), ("merge", "dist", "dist"),
]
STATS_CONTRASTS = [  # (axis, A, B, label): does A change the gain against B?
    ("topology", "medium", "small", "medium − small"),
    ("topology", "large", "small", "large − small"),
    ("topology", "large", "medium", "large − medium"),
    ("model", "llh", "rlh", "LLH − RLH"),
    # RLHR − RLH: the ReLU on the projection and LeakyReLU(0.2) after fc1 differ
    ("model", "rlhr", "rlh", "RLHR − RLH"),
    ("model", "rlhr", "llh", "RLHR − LLH"),
    ("bal", "us", "nb", "undersample − none"),
    ("finetune", 1, 0, "fine-tune on − off"),
    ("merge", "avg", "prox", "avg − prox"),
    ("merge", "trust", "prox", "trust − prox"),
    ("merge", "dist", "prox", "dist − prox"),
]
STATS_MERGES = ("avg", "prox", "trust", "dist")
STATS_EXCLUDE = {  # runs outside the analysed design, per sweep (fnmatch on the name)
    # LLH at lr 0.05: its fc2 ReLUs die in the first attack window. The grid runs
    # LLH at lr 0.01 (decision 2026-11-07); the two lr 0.05 runs are evidence only.
    # Small trust: with one peer the trust weight stayed 1.0 in every merge
    # (no evidence on the other peer), i.e. a plain average; run, not analysed
    # (decision 2026-11-18), like small dist, which is never run.
    # rlhr at lr 0.05: the 6 runs of SLIPS 71a80d930 put the LeakyReLU after
    # fc1, not on the projection (decision 2026-11-19); superseded, kept aside
    # in experiments/grid/superseded/. The rlhr grid runs at lr 0.015.
    "grid": ["*-llh-*-lr0p05-*", "grid-small-*-trust-*", "*-rlhr-*-lr0p05-*"],
}
# Significance level, applied to the Holm-adjusted p-values (thesis methodology).
ALPHA = 0.01
# A two-sided exact Wilcoxon signed-rank test on n non-zero differences cannot
# give p below 2 / 2**n (every difference with the same sign): 0.0156 at n = 7,
# 0.0078 at n = 8. Subsets with fewer non-zero differences than MIN_TESTABLE
# are described (median, cells, improving / unchanged / worsening) but not
# tested, and they stay out of the Holm family sizes.
MIN_TESTABLE = next(n for n in range(1, 64) if 2.0 / 2 ** n < ALPHA)
NOT_TESTED = "not tested (n ≤ %d)" % (MIN_TESTABLE - 1)


def holm(ps):
    """Holm-Bonferroni adjusted p-values. NaN entries (no test) do not count."""
    idx = sorted((i for i, p in enumerate(ps) if p == p), key=lambda i: ps[i])
    out, running = [float("nan")] * len(ps), 0.0
    for rank, i in enumerate(idx):
        running = max(running, min(1.0, (len(idx) - rank) * ps[i]))
        out[i] = running
    return out


def signed_rank(diffs):
    """(n, n > 0, median, p) of paired differences. p: two-sided Wilcoxon
    signed-rank test of a zero median. Zero differences (|d| <= 1e-9, float
    noise included) carry no sign and are dropped; scipy uses the exact null
    distribution for small samples. p is NaN (not tested) with fewer than
    MIN_TESTABLE non-zero differences: such a test cannot reach p < ALPHA."""
    from scipy.stats import wilcoxon
    if not diffs:
        return 0, 0, float("nan"), float("nan")
    nonzero = [d for d in diffs if abs(d) > 1e-9]
    p = float(wilcoxon(nonzero).pvalue) if len(nonzero) >= MIN_TESTABLE else float("nan")
    return len(diffs), sum(d > 1e-9 for d in diffs), statistics.median(diffs), p


def stats_cells(con, scope, exclude):
    """Per (metric, window set): {(cell, role): (local, merged, runs)}.

    A cell is one combination of STATS_AXES. A run gives one value per role:
    the metric of each of the role's peers (counts pooled over the window
    set), averaged over those peers (large has 3 strong and 3 middle).
    Repeats of a cell are averaged, so every cell counts once. Every other
    setting must be fixed per cell; mixed cells abort (see --exclude)."""
    axes = {r[0]: tuple(r[1:]) for r in con.execute(
        "SELECT name, %s FROM runs" % ", ".join(STATS_AXES))}
    cfgs = run_cfgs(con)
    excluded = sorted(r for r in axes if any(fnmatch.fnmatchcase(r, p) for p in exclude))
    keep = set(axes) - set(excluded)
    per_cell = defaultdict(set)
    for r in keep:
        per_cell[axes[r]].add(cfgs[r][0])
    mixed = {c: ks for c, ks in per_cell.items() if len(ks) > 1}
    if mixed:
        raise SystemExit("stats: cells mix configurations, exclude runs with --exclude:\n" +
                         "\n".join("  %s: %s" % ("-".join(map(str, c)), ", ".join(
                             sorted(cfg_label(k) for k in ks))) for c, ks in mixed.items()))
    model_lr = defaultdict(set)
    for r in keep:
        model_lr[axes[r][1]].add(cfgs[r][0][4])
    wsql = {k: w for k, w, _, _ in WSETS}
    values = {}
    for metric, ws in STATS_COMBOS:
        peer = pooled(con, "%s AND w.scope = '%s' AND w.source IN ('local', 'merged')"
                      % (wsql[ws], scope), ["w.run", "p.variant", "w.peer", "w.source"])
        per_run = defaultdict(list)
        for (run, role, _, source), c in peer.items():
            if run in keep:
                per_run[(run, role, source)].append(metrics(*c[3:])[metric])
        reps = defaultdict(list)
        for (run, role, source), local in per_run.items():
            merged = per_run.get((run, role, "merged"))
            if source == "local" and merged:
                reps[(axes[run], role)].append((statistics.mean(local), statistics.mean(merged)))
        values[(metric, ws)] = {k: (statistics.mean(a for a, _ in v),
                                    statistics.mean(b for _, b in v), len(v))
                                for k, v in reps.items()}
    return values, excluded, len(keep), dict(model_lr)


def stats_tests(values):
    """Every test for one (metric, window set), per role. Gain = merged - local.
      overall    gain over all cells (one test per role, nothing to adjust)
      levels     gain within each setting (STATS_LEVELS), Holm over the table
      contrasts  gain(A) - gain(B) over matched cells, i.e. cells equal in every
                 other axis (STATS_CONTRASTS), Holm over the table
      friedman   the four merge rules at once, blocks = cells with all four
    Rows: (label, n, n > 0, median, p, p_holm)."""
    from scipy.stats import friedmanchisquare
    out = {"overall": {}, "levels": {}, "contrasts": {}, "friedman": {}}
    for role in STATS_ROLES:
        gain = {c: m - l for (c, r), (l, m, _) in values.items() if r == role}
        n, up, med, p = signed_rank(list(gain.values()))
        out["overall"][role] = ("all cells", n, up, med, p, p)
        for key, specs in (("levels", STATS_LEVELS), ("contrasts", STATS_CONTRASTS)):
            rows = []
            for spec in specs:
                i = STATS_AXES.index(spec[0])
                if key == "levels":
                    diffs = [g for c, g in gain.items() if c[i] == spec[1]]
                else:
                    diffs = [g - gain[c[:i] + (spec[2],) + c[i + 1:]] for c, g in gain.items()
                             if c[i] == spec[1] and c[:i] + (spec[2],) + c[i + 1:] in gain]
                rows.append((spec[-1],) + signed_rank(diffs))
            out[key][role] = [r + (h,) for r, h in zip(rows, holm([r[4] for r in rows]))]
        mi = STATS_AXES.index("merge")
        blocks = defaultdict(dict)
        for c, g in gain.items():
            blocks[c[:mi] + c[mi + 1:]][c[mi]] = g
        full = [b for b in blocks.values() if all(m in b for m in STATS_MERGES)]
        cols = [[b[m] for b in full] for m in STATS_MERGES]
        p = float(friedmanchisquare(*cols).pvalue) if len(full) >= 2 else float("nan")
        out["friedman"][role] = (len(full), [statistics.median(x) if x else float("nan")
                                             for x in cols], p)
    return out


def fmt_p(p):
    if p != p:
        return "n/a"
    return "<0.001" if p < 0.001 else ("%.3f" % p if p < 0.01 else "%.2f" % p)


def write_stats(con, scope="conn", exclude=()):
    """STATS.md, stats_tests.csv and stats_cells.csv for the configured sweep."""
    values, excluded, n_runs, model_lr = stats_cells(con, scope, exclude)
    tests = {c: stats_tests(values[c]) for c in STATS_COMBOS}
    combos = ["%s %s" % c for c in STATS_COMBOS]
    head = values[STATS_COMBOS[0]]
    n_cells = len({c for c, _ in head})
    lr_of = {m: ", ".join("%g" % x for x in sorted(v) if x is not None) for m, v in model_lr.items()}

    def label(text):
        for model, name in (("rlhr", "RLHR"), ("rlh", "RLH"), ("llh", "LLH")):
            if lr_of.get(model):  # whole word: RLH must not match inside RLHR
                text = re.sub(r"\b%s\b" % name, "%s (lr %s)" % (name, lr_of[model]), text)
        return text

    def cell(row):
        _, n, up, med, p, ph = row
        if not n:
            return "–"
        if p != p:
            return "%+.2f · %d/%d · %s" % (med, up, n, NOT_TESTED)
        return "%+.2f · %d/%d · p %s · Holm %s%s" % (med, up, n, fmt_p(p), fmt_p(ph),
                                                      " ✓" if ph < ALPHA else "")

    L = ["# %s: does federation help?" % SWEEP_NAME, "",
         "Generated by `python3 results.py stats --sweep %s` from results.sqlite: "
         "%d runs → %d cells, %s flows. Not part of `update`; rerun it after new runs."
         % (SWEEP_NAME, n_runs, n_cells, scope), ""]
    if excluded:
        L += ["Excluded (outside the analysed design, `STATS_EXCLUDE` / `--exclude` %s): %s."
              % (", ".join("`%s`" % p for p in exclude), ", ".join(excluded)), ""]
    L += ["**Method.**",
          "- **Gain** = merged − local metric of the same peer in the same run.",
          "- **Unit = cell** (one combination of topology, model, merge rule, balancing and "
          "fine-tune). A run gives one value per peer role; the role's peers in that run are "
          "averaged (large: 3 strong, 3 middle). The repeats of a cell are averaged, so every "
          "cell counts once.",
          "- **Weak, middle and strong are tested separately, never pooled.** Small has no "
          "middle peer.",
          "- **Test: Wilcoxon signed-rank, two-sided.** Paired, no normality assumption, "
          "robust to single extreme cells, and it uses the size of each gain, not only its "
          "sign. p = the chance of gains this one-sided if federation did nothing. Zero "
          "differences are dropped.",
          "- **Settings compared by matched pairs:** cells equal in every other setting; the "
          "test runs on the difference of their gains. Four merge rules at once: Friedman test.",
          "- **Holm correction** per table, role and metric: sort the p-values, multiply the "
          "smallest by the number of tests in the table, the next by one less, and so on "
          "(never decreasing). ✓ = Holm-adjusted p < %g, i.e. at most a %g%% chance of any "
          "false ✓ in that table." % (ALPHA, 100 * ALPHA),
          "- **Small n caps p:** the smallest possible two-sided p is 2 / 2^n with n non-zero "
          "differences (0.0156 with 7, 0.0078 with 8). With n ≤ %d the subset is %s: median "
          "and counts only, no p, and it is left out of the Holm family."
          % (MIN_TESTABLE - 1, NOT_TESTED),
          "- **Metrics:** MCC uses all four counts; F1 is the malicious class and ignores "
          "correctly passed benign flows, so it rewards flagging more. **Windows:** attack = "
          "every window with malicious ground truth; last%d = the last %d windows (converged "
          "models). Counts are pooled over the windows, then the metric is computed."
          % (LAST_N, LAST_N), ""]

    L += ["## 1. Does federation help? (all cells)", "",
          "median gain · cells improved / cells · p (one test per role, no adjustment)", ""]
    rows = []
    for role in STATS_ROLES:
        r = [tests[c]["overall"][role] for c in STATS_COMBOS]
        if any(x[1] for x in r):
            rows.append([role] + [("%+.2f · %d/%d · p %s" % (x[3], x[2], x[1], fmt_p(x[4]))
                                   if x[4] == x[4] else "%+.2f · %d/%d · %s"
                                   % (x[3], x[2], x[1], NOT_TESTED))
                                  if x[1] else "–" for x in r])
    L += [md_table(["peer"] + combos, rows), ""]

    for key, title, what in (
            ("levels", "## 2. In which settings does it help?",
             "median gain · cells improved / cells · p · Holm-adjusted p"),
            ("contrasts", "## 3. Does a setting change the gain? (matched pairs, A − B)",
             "median difference in gain · pairs where A gains more / pairs · p · "
             "Holm-adjusted p")):
        L += [title, "", what, ""]
        for role in STATS_ROLES:
            rows = []
            for j in range(len(tests[STATS_COMBOS[0]][key][role])):
                r = [tests[c][key][role][j] for c in STATS_COMBOS]
                if any(x[1] for x in r):
                    rows.append([label(r[0][0])] + [cell(x) for x in r])
            if rows:
                L += ["### %s" % role, "", md_table(["setting" if key == "levels" else "A − B"]
                                                    + combos, rows), ""]

    L += ["## 4. All four merge rules at once (Friedman)", "",
          "blocks = cells that ran all four rules; median gain per rule", ""]
    rows = []
    for c in STATS_COMBOS:
        for role in STATS_ROLES:
            nb, meds, p = tests[c]["friedman"][role]
            if nb:
                rows.append(["%s %s" % c, role, str(nb)] + ["%+.2f" % m for m in meds] + [fmt_p(p)])
    L += [md_table(["metric", "peer", "blocks"] + list(STATS_MERGES) + ["p"], rows), ""]

    order = lambda c: (TOPO_ORDER.get(c[0], 9), c[1], MERGE_ORDER.get(c[2], 9),
                       BAL_ORDER.get(c[3], 9), -c[4])
    L += ["## 5. Per cell (%s %s)" % STATS_COMBOS[0], "",
          "local → merged (gain); runs = repeats averaged. All metrics: stats_cells.csv.", ""]
    rows = []
    for c in sorted({c for c, _ in head}, key=order):
        cols = []
        for role in STATS_ROLES:
            v = head.get((c, role))
            cols.append("%.2f → %.2f (%+.2f)" % (v[0], v[1], v[1] - v[0]) if v else "–")
        runs = max(head[(c, r)][2] for r in STATS_ROLES if (c, r) in head)
        rows.append([c[0], c[1].upper(), c[2], c[3], "on" if c[4] else "off", str(runs)] + cols)
    L += [md_table(["topology", "model", "merge", "balancing", "fine-tune", "runs"]
                   + list(STATS_ROLES), rows), ""]
    with open(os.path.join(OUT, "STATS.md"), "w") as fh:
        fh.write("\n".join(L))

    trows, crows = [], []
    for c in STATS_COMBOS:
        for key in ("overall", "levels", "contrasts"):
            for role in STATS_ROLES:
                rs = tests[c][key][role]
                for r in ([rs] if key == "overall" else rs):
                    if r[1]:
                        trows.append([c[0], c[1], role, key, label(r[0]), r[1], r[2],
                                      "%.4f" % r[3], "%.6f" % r[4], "%.6f" % r[5]])
        for (cl, role), (lo, me, n) in sorted(values[c].items(), key=lambda x: (order(x[0][0]), x[0][1])):
            crows.append([c[0], c[1]] + list(cl) + [role, n, "%.4f" % lo, "%.4f" % me,
                                                     "%.4f" % (me - lo)])
    write_csv(os.path.join(OUT, "stats_tests.csv"),
              ["metric", "window_set", "role", "test", "label", "n", "n_positive", "median",
               "p", "p_holm"], trows)
    write_csv(os.path.join(OUT, "stats_cells.csv"),
              ["metric", "window_set"] + list(STATS_AXES) + ["role", "runs", "local", "merged",
                                                             "gain"], crows)
    return "stats: %d runs, %d cells, %d excluded -> %s" % (n_runs, n_cells, len(excluded),
                                                           os.path.join(OUT, "STATS.md"))


# ----------------------------------------------------------------- thesis --
# `results.py thesis --sweep grid`: the analysed design (STATS_EXCLUDE applied)
# as LaTeX tables and long CSV files for the thesis, written to
# results/<sweep>/thesis/<scope>/. The same cells and the same tests as
# `stats` (Wilcoxon signed-rank, Holm), extended to six metrics, three window
# sets, and every design axis: Friedman over the multi-level axes plus
# pairwise matched-pair Wilcoxon tests, on the merged model, the local model
# and the gain. Not part of `update`; rerun it by hand.
THESIS_METRICS = ("MCC", "F1", "P", "R", "FPR", "FNR")
THESIS_LOWER = ("FPR", "FNR")  # lower is better
THESIS_WSETS = ("attack", "last%d" % LAST_N, "all")
THESIS_QUANTITIES = ("merged", "gain", "local")
THESIS_OMNIBUS = [  # (axis, levels): Friedman over cells matched in every other axis
    ("topology", ("small", "medium", "large")),
    ("model", ("rlh", "llh", "rlhr")),
    ("merge", STATS_MERGES),
]
THESIS_PAIRS = [  # (axis, A, B): A - B over cells matched in every other axis
    ("topology", "medium", "small"), ("topology", "large", "small"),
    ("topology", "large", "medium"),
    ("model", "llh", "rlh"), ("model", "rlhr", "rlh"), ("model", "rlhr", "llh"),
    ("merge", "avg", "prox"), ("merge", "trust", "prox"), ("merge", "dist", "prox"),
    ("merge", "trust", "avg"), ("merge", "dist", "avg"), ("merge", "dist", "trust"),
    ("bal", "us", "nb"),
    ("finetune", 1, 0),
]
THESIS_MAIN_METRICS = ("MCC", "F1")  # main-text tables (per-cell grid, axis summary)
TEX_DECIMALS = {"FPR": 3}  # FPR is small; every other metric prints 2 decimals
MODEL_ORDER = {"rlh": 0, "llh": 1, "rlhr": 2}
# LaTeX wording; edit here, then rerun `thesis`
TEX_AXIS = {"topology": "Topology", "model": "Model", "merge": "Merge rule",
            "bal": "Balancing", "finetune": "Fine-tune"}
TEX_LEVEL = {
    ("topology", "small"): "small", ("topology", "medium"): "medium",
    ("topology", "large"): "large",
    ("model", "rlh"): "RLH", ("model", "llh"): "LLH", ("model", "rlhr"): "RLHR",
    ("merge", "avg"): "avg", ("merge", "prox"): "prox", ("merge", "trust"): "trust",
    ("merge", "dist"): "dist",
    ("bal", "us"): "under", ("bal", "nb"): "none",
    ("finetune", 1): "on", ("finetune", 0): "off",
}
TEX_METRIC = {"MCC": "MCC", "F1": "F$_1$", "P": "Prec.", "R": "Rec.",
              "FPR": "FPR", "FNR": "FNR"}
TEX_WSET = {"attack": "attack windows", "last%d" % LAST_N: "last %d windows" % LAST_N,
            "all": "all windows"}
TEX_WSET_SHORT = {"attack": "attack", "last%d" % LAST_N: "last %d" % LAST_N, "all": "all"}
TEX_QUANTITY = {"merged": "the merged model", "local": "the local model",
                "gain": "the federation gain (merged $-$ local)"}
TEX_LEGEND = ("Merge rules: avg = average, prox = proximity, trust = trust-weighted, "
              "dist = distance-weighted. Balancing: under = undersampling, none = no "
              "balancing. FT = fine-tune after the merge.")


ARP_VIEW = "window_counts_arp"


def arp_view(con):
    """Create (once per connection, TEMP: the DB file is not changed) the
    ARP-only window counts: the all-flows stream (conn + ARP) minus the
    conn-only stream of the same run, peer, source and window. Attack windows
    are then the windows with malicious ARP records. Returns the number of
    rows with a negative count (0 when the two streams are consistent)."""
    con.execute(
        "CREATE TEMP VIEW IF NOT EXISTS %s AS SELECT a.run AS run, a.peer AS peer, "
        "a.source AS source, 'arp' AS scope, a.window AS window, "
        "a.pos_from_end AS pos_from_end, a.gt_mal - c.gt_mal AS gt_mal, "
        "a.gt_ben - c.gt_ben AS gt_ben, a.tp - c.tp AS tp, a.fp - c.fp AS fp, "
        "a.tn - c.tn AS tn, a.fn - c.fn AS fn FROM window_counts a JOIN window_counts c "
        "ON c.run = a.run AND c.peer = a.peer AND c.source = a.source "
        "AND c.window = a.window AND c.scope = 'conn' WHERE a.scope = 'all'" % ARP_VIEW)
    return con.execute(
        "SELECT COUNT(*) FROM %s WHERE MIN(gt_mal, gt_ben, tp, fp, tn, fn) < 0" % ARP_VIEW
    ).fetchone()[0]


def fin_metrics(tp, fp, tn, fn):
    """metrics() with undefined values missing (NaN) instead of 0: precision
    without a malicious prediction, recall / FNR without a malicious flow, FPR
    without a benign flow, F1 with no malicious flow and no malicious
    prediction, MCC when any margin is 0 (the final-tables convention)."""
    nan = float("nan")
    m = metrics(tp, fp, tn, fn)
    if tp + fp == 0:
        m["P"] = nan
    if tp + fn == 0:
        m["R"] = m["FNR"] = nan
    if fp + tn == 0:
        m["FPR"] = nan
    if 2 * tp + fp + fn == 0:
        m["F1"] = nan
    if (tp + fp) * (tp + fn) * (tn + fp) * (tn + fn) == 0:
        m["MCC"] = nan
    return m


def nanmean(vals):
    """Mean of the defined values; NaN when none is defined."""
    v = [x for x in vals if x is not None and x == x]
    return statistics.mean(v) if v else float("nan")


def thesis_values(con, scope, exclude, sources=("local", "merged"), nan_undefined=False):
    """Every THESIS_METRICS metric of the local and the merged model, per run,
    peer role and window set: {(run, role, source, wset): {metric: value}}.
    As in stats_cells: counts pooled over the window set per peer, then the
    metric per peer, then the mean over the role's peers in the run (large: 3
    strong, 3 middle). Also returns {run: cell} for the analysed runs (cell =
    the STATS_AXES values), the excluded runs and {model: learning rates}.
    Mixed cells abort, as in stats. Local and merged are scored on the same
    windows (a window counts only when both models have it): in some peers the
    merged stream starts one window later, so the local stream has a few
    extra benign baseline windows, which would add true negatives to local in
    the all-windows set (attack and last5 windows are the same for both).
    scope: conn, all, or arp (all minus conn, see arp_view). sources: the two
    model streams to pair (default local and merged; ("local", "gt") pairs the
    ground-truth baseline with the local model)."""
    table = "window_counts"
    if scope == "arp":
        bad = arp_view(con)
        if bad:
            raise SystemExit("thesis: %d ARP window rows have negative counts (all < conn)"
                             % bad)
        table = ARP_VIEW
    axes = {r[0]: tuple(r[1:]) for r in con.execute(
        "SELECT name, %s FROM runs" % ", ".join(STATS_AXES))}
    cfgs = run_cfgs(con)
    excluded = sorted(r for r in axes if any(fnmatch.fnmatchcase(r, p) for p in exclude))
    keep = {r: c for r, c in axes.items() if r not in excluded}
    per_cell = defaultdict(set)
    for r, c in keep.items():
        per_cell[c].add(cfgs[r][0])
    mixed = {c: ks for c, ks in per_cell.items() if len(ks) > 1}
    if mixed:
        raise SystemExit("thesis: cells mix configurations, exclude runs with --exclude:\n" +
                         "\n".join("  %s: %s" % ("-".join(map(str, c)), ", ".join(
                             sorted(cfg_label(k) for k in ks))) for c, ks in mixed.items()))
    model_lr = defaultdict(set)
    for r, c in keep.items():
        model_lr[c[1]].add(cfgs[r][0][4])
    wsql = {k: w for k, w, _, _ in WSETS}
    vals = {}
    a, b = sources
    for ws in THESIS_WSETS:
        peer = pooled(con, "%s AND w.scope = '%s' AND w.source IN ('%s', '%s') AND "
                      "EXISTS (SELECT 1 FROM %s o WHERE o.run = w.run AND "
                      "o.peer = w.peer AND o.scope = w.scope AND o.window = w.window AND "
                      "o.source = CASE w.source WHEN '%s' THEN '%s' ELSE '%s' END)"
                      % (wsql[ws], scope, a, b, table, a, b, a),
                      ["w.run", "p.variant", "w.peer", "w.source"], table)
        acc = defaultdict(list)
        mfn = fin_metrics if nan_undefined else metrics
        for (run, role, _, source), c in sorted(peer.items()):
            if run in keep:
                acc[(run, role, source)].append(mfn(*c[3:]))
        for (run, role, source), ms in acc.items():
            # nan_undefined: a role's value = mean over its peers with a defined value
            vals[(run, role, source, ws)] = {
                m: (nanmean(x[m] for x in ms) if nan_undefined
                    else statistics.mean(x[m] for x in ms)) for m in THESIS_METRICS}
    return vals, keep, excluded, dict(model_lr)


def thesis_cells(vals, keep):
    """{(cell, role, wset, metric): (local values, merged values)} over the
    cell's runs (repeats) that have both models; one value per run."""
    out = {}
    for (run, role, source, ws) in sorted(vals):
        merged = vals.get((run, role, "merged", ws))
        if source != "local" or merged is None:
            continue
        local = vals[(run, role, source, ws)]
        for m in THESIS_METRICS:
            lo, me = out.setdefault((keep[run], role, ws, m), ([], []))
            lo.append(local[m])
            me.append(merged[m])
    return out


def cell_sort(c):
    return (TOPO_ORDER.get(c[0], 9), MODEL_ORDER.get(c[1], 9), MERGE_ORDER.get(c[2], 9),
            BAL_ORDER.get(c[3], 9), -c[4])


def wilcoxon_test(diffs):
    """Wilcoxon signed-rank on paired differences (signed_rank) plus the
    matched-pairs rank-biserial correlation r = (R+ - R-) / (R+ + R-) over the
    non-zero differences (-1..1; +1 = every difference positive). With fewer
    than MIN_TESTABLE non-zero differences: status NOT_TESTED, p NaN (left out
    of Holm); median and the counts n_pos / n_zero / n_neg still describe it."""
    from scipy.stats import rankdata
    n, up, med, p = signed_rank(diffs)
    nz = [d for d in diffs if abs(d) > 1e-9]
    r = float("nan")
    if nz:
        ranks = rankdata([abs(d) for d in nz])
        rp = sum(x for x, d in zip(ranks, nz) if d > 0)
        rm = sum(x for x, d in zip(ranks, nz) if d < 0)
        r = (rp - rm) / (rp + rm)
    return {"n": n, "n_pos": up, "n_zero": len(diffs) - len(nz),
            "n_neg": sum(d < -1e-9 for d in diffs), "median": med,
            "mean": statistics.mean(diffs) if diffs else float("nan"), "effect": r,
            "effect_name": "rank-biserial r", "statistic": float("nan"), "p": p,
            "status": "tested" if p == p else NOT_TESTED}


def friedman_test(columns):
    """Friedman test over complete blocks (columns[j][i] = level j in block i)
    plus Kendall's W = chi2 / (n (k - 1)) (0 = no agreement, 1 = the same
    order in every block) and each level's mean rank (higher = larger value)."""
    import warnings
    from scipy.stats import friedmanchisquare, rankdata
    k, n = len(columns), len(columns[0]) if columns else 0
    out = {"n": n, "n_pos": float("nan"), "n_zero": float("nan"), "n_neg": float("nan"),
           "median": float("nan"),
           "mean": float("nan"), "effect": float("nan"), "effect_name": "Kendall W",
           "statistic": float("nan"), "p": float("nan"), "ranks": [float("nan")] * k,
           "medians": [statistics.median(c) if c else float("nan") for c in columns],
           "status": "not tested (Friedman undefined)"}
    if k < 3 or n < 2:
        return out
    ranks = [rankdata([columns[j][i] for j in range(k)]) for i in range(n)]
    out["ranks"] = [statistics.mean(r[j] for r in ranks) for j in range(k)]
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        try:
            chi2, p = friedmanchisquare(*columns)
        except (ValueError, ZeroDivisionError):
            return out
    if chi2 == chi2:
        out.update(statistic=float(chi2), p=float(p), effect=float(chi2) / (n * (k - 1)),
                   status="tested")
    return out


def thesis_tests(cells):
    """Every test, as a list of dicts (one per row of tests.csv).

    family gain_overall   gain over all cells, per role; Holm over the
                          THESIS_METRICS x THESIS_WSETS tests of a role
           gain_level     gain within one setting (STATS_LEVELS); Holm over the
                          settings, per role, window set and metric (as stats)
           axis_friedman  one axis, all its levels, cells matched in every other
                          axis (complete blocks only); Holm over the axes
           axis_pair      A - B over every matched pair of cells; Holm over all
                          THESIS_PAIRS
           role_pair      (RQ3) weak gain - strong gain per cell, per model;
                          Holm over the THESIS_METRICS x THESIS_WSETS tests of a
                          model (as gain_overall per role)
    The axis families run on the merged model, the local model and the gain
    (quantity); each Holm family is per quantity, role, window set and metric.
    Every row gets p_holm and holm_family (an id) and holm_family_size (the
    tests actually run in it; NOT_TESTED rows have p NaN and do not count)."""
    value = {}  # (quantity, role, wset, metric) -> {cell: value}
    for (cell, role, ws, m), (lo, me) in cells.items():
        l, g = statistics.mean(lo), statistics.mean(me)
        for q, v in (("local", l), ("merged", g), ("gain", g - l)):
            value.setdefault((q, role, ws, m), {})[cell] = v
    rows = []
    families = [0]

    def add(family, q, role, ws, m, axis, label, res, detail=""):
        rows.append(dict(res, family=family, quantity=q, role=role, wset=ws, metric=m,
                         axis=axis, label=label, detail=detail))

    def holm_over(sel):
        adj = holm([r["p"] for r in sel])
        size = sum(1 for r in sel if r["p"] == r["p"])
        families[0] += 1
        for r, a in zip(sel, adj):
            r["p_holm"] = a
            r["holm_family"] = families[0]
            r["holm_family_size"] = size

    for role in STATS_ROLES:
        fam = []
        for ws in THESIS_WSETS:
            for m in THESIS_METRICS:
                gain = value.get(("gain", role, ws, m), {})
                if not gain:
                    continue
                add("gain_overall", "gain", role, ws, m, "", "all cells",
                    wilcoxon_test([gain[c] for c in sorted(gain, key=cell_sort)]))
                fam.append(rows[-1])
                lev = []
                for axis, level, label in STATS_LEVELS:
                    i = STATS_AXES.index(axis)
                    d = [gain[c] for c in sorted(gain, key=cell_sort) if c[i] == level]
                    if d:
                        add("gain_level", "gain", role, ws, m, axis, label, wilcoxon_test(d),
                            str(level))
                        lev.append(rows[-1])
                holm_over(lev)
        holm_over(fam)

    for (q, role, ws, m), data in sorted(value.items()):
        omni, pairs = [], []
        for axis, levels in THESIS_OMNIBUS:
            i = STATS_AXES.index(axis)
            blocks = defaultdict(dict)
            for c, v in data.items():
                blocks[c[:i] + c[i + 1:]][c[i]] = v
            present = [lv for lv in levels if any(lv in b for b in blocks.values())]
            if len(present) < 3:
                continue
            full = [blocks[b] for b in sorted(blocks, key=str)
                    if all(lv in blocks[b] for lv in present)]
            if len(full) < 2:
                continue
            res = friedman_test([[b[lv] for b in full] for lv in present])
            detail = "; ".join("%s: mean rank %.2f, median %.4f" % (lv, rk, md) for lv, rk, md
                               in zip(present, res.pop("ranks"), res.pop("medians")))
            add("axis_friedman", q, role, ws, m, axis, "%s (Friedman)" % axis, res, detail)
            omni.append(rows[-1])
        for axis, a, b in THESIS_PAIRS:
            i = STATS_AXES.index(axis)
            d = [v - data[c[:i] + (b,) + c[i + 1:]] for c, v in sorted(
                data.items(), key=lambda kv: cell_sort(kv[0]))
                if c[i] == a and c[:i] + (b,) + c[i + 1:] in data]
            if d:
                add("axis_pair", q, role, ws, m, axis, "%s - %s" % (a, b), wilcoxon_test(d),
                    "%s|%s" % (a, b))
                pairs.append(rows[-1])
        holm_over(omni)
        holm_over(pairs)

    # RQ3: does the weak peer gain more than the strong one? Per cell, weak gain
    # - strong gain (cells with both roles), per model; Holm per model.
    models = sorted({c[1] for (q, _, _, _), data in value.items() if q == "gain"
                     for c in data}, key=lambda x: MODEL_ORDER.get(x, 9))
    for model in models:
        fam = []
        for ws in THESIS_WSETS:
            for m in THESIS_METRICS:
                gw = value.get(("gain", "weak", ws, m), {})
                gs = value.get(("gain", "strong", ws, m), {})
                cs = sorted((c for c in gw if c in gs and c[1] == model), key=cell_sort)
                if not cs:
                    continue
                add("role_pair", "gain", "weak - strong", ws, m, "model", model,
                    wilcoxon_test([gw[c] - gs[c] for c in cs]),
                    "median gain weak %.4f, strong %.4f" % (
                        statistics.median(gw[c] for c in cs),
                        statistics.median(gs[c] for c in cs)))
                fam.append(rows[-1])
        holm_over(fam)
    return rows


# ------------------------------------------------------------- LaTeX bits --
def tex_esc(s):
    return re.sub(r"([&%$#_{}])", r"\\\1", str(s))


def tex_num(x, signed=False, nd=2):
    """'$+0.12$' / '0.62'; '--' when undefined. Never prints -0.00."""
    if x is None or x != x:
        return "--"
    x = round(x, nd) + 0.0
    if x == 0:
        x = 0.0
    if signed:
        return "$%+.*f$" % (nd, x)
    return "$%.*f$" % (nd, x) if x < 0 else "%.*f" % (nd, x)


def tex_m(x, metric, signed=False):
    """tex_num with the metric's decimals (TEX_DECIMALS)."""
    return tex_num(x, signed, TEX_DECIMALS.get(metric, 2))


def tex_test(t):
    """'median (n_pos) mark' of one Wilcoxon test row; a NOT_TESTED row shows
    'median (n_pos/n_zero/n_neg)' and the dagger; '--' without a test."""
    if not t:
        return "--"
    if t.get("status", "tested") != "tested":
        return "%s\\,(%d/%d/%d)%s" % (tex_m(t["median"], t["metric"], True), t["n_pos"],
                                      t["n_zero"], t["n_neg"], tex_mark(t))
    return "%s\\,(%d)%s" % (tex_m(t["median"], t["metric"], True), t["n_pos"], tex_mark(t))


def tex_stars(p):
    """'$^{*}$' when the Holm-adjusted p is below ALPHA (significant), else ''."""
    if p is None or p != p or p >= ALPHA:
        return ""
    return "$^{*}$"


def tex_mark(t):
    """A test row's mark: $^{*}$ significant at ALPHA, $^{\\dagger}$ not tested."""
    if not t:
        return ""
    if t.get("status", "tested") != "tested":
        return "$^{\\dagger}$"
    return tex_stars(t.get("p_holm"))


TEX_MARKS = ("$^{*}$: significant, Holm-adjusted $p < %g$. $^{\\dagger}$: not tested, at "
             "most %d non-zero differences (a two-sided exact test cannot reach $p < %g$); "
             "in parentheses the counts higher / unchanged / lower."
             % (ALPHA, MIN_TESTABLE - 1, ALPHA))


def tex_level(axis, value):
    return TEX_LEVEL.get((axis, value), tex_esc(value))


def tex_blank_repeats(rows, ncols):
    """Blank the leading descriptor cells that repeat the row above (like
    merged cells); a rule string passes through and starts a new group."""
    prev, out = None, []
    for r in rows:
        if isinstance(r, str):
            out.append(r)
            prev = None
            continue
        new = list(r)
        if prev is not None:
            for j in range(ncols):
                if r[j] != prev[j]:
                    break
                new[j] = ""
        prev = r
        out.append(new)
    return out


def tex_file(path, lines):
    with open(path, "w") as fh:
        fh.write("\n".join(lines).rstrip("\n") + "\n")


def tex_header(scope, packages):
    cmd = ("{1} --sweep {0}" if scope in ("rq2", "runs", "chapter") else
           "thesis --sweep {0} --scope {1}").format(SWEEP_NAME, scope)
    return ["% Generated by `python3 results.py {0}` from "
            "results.sqlite; do not edit, rerun.".format(cmd),
            "%% Needs \\usepackage{%s}" % ",".join(packages)]


def tex_rows(rows):
    return [r if isinstance(r, str) else " & ".join(r) + r" \\" for r in rows]


def tex_longtable(path, scope, colspec, head, rows, caption, short, label, landscape=False,
                  size="\\footnotesize", ncols=None):
    """A booktabs longtable; head = header lines (without rules)."""
    L = tex_header(scope, ["booktabs", "longtable"] + (["pdflscape"] if landscape else []))
    L += tex_longtable_lines(colspec, head, rows, caption, short, label, landscape, size,
                             ncols)
    tex_file(path, L)


def tex_longtable_lines(colspec, head, rows, caption, short, label, landscape=False,
                        size="\\footnotesize", ncols=None):
    """The lines of one booktabs longtable (without the file header), so that
    one .tex file can hold several tables."""
    n = ncols or len(re.findall(r"[lrcp]", re.sub(r"\{[^}]*\}", "", colspec)))
    L = []
    if landscape:
        L.append("\\begin{landscape}")
    L += ["\\begingroup%s" % size, "\\setlength{\\tabcolsep}{3pt}",
          "\\setlength{\\LTcapwidth}{\\linewidth}",
          "\\begin{longtable}{%s}" % colspec,
          "\\caption[%s]{%s}\\label{%s}\\\\" % (short, caption, label),
          "\\toprule"] + head + ["\\midrule", "\\endfirsthead",
                                 "\\multicolumn{%d}{l}{\\emph{Table \\thetable{} continued}}\\\\"
                                 % n, "\\toprule"] + head + [
        "\\midrule", "\\endhead",
        "\\midrule", "\\multicolumn{%d}{r}{\\emph{continued on the next page}}\\\\" % n,
        "\\endfoot", "\\bottomrule", "\\endlastfoot"]
    L += tex_rows(rows)
    L += ["\\end{longtable}", "\\endgroup"]
    if landscape:
        L.append("\\end{landscape}")
    return L


def tex_float(path, scope, colspec, head, rows, caption, short, label, size="\\footnotesize"):
    """A booktabs table float (short tables)."""
    L = tex_header(scope, ["booktabs"])
    L += ["\\begin{table}[htbp]", "\\centering", size, "\\setlength{\\tabcolsep}{3pt}",
          "\\caption[%s]{%s}\\label{%s}" % (short, caption, label),
          "\\begin{tabular}{%s}" % colspec, "\\toprule"] + head + ["\\midrule"]
    L += tex_rows(rows)
    L += ["\\bottomrule", "\\end{tabular}", "\\end{table}"]
    tex_file(path, L)


def metric_head(first, per_metric=None, metrics_=THESIS_METRICS):
    """Header lines: first[0] + one column per metric, or (per_metric = the
    sub-column names) two lines, metric names spanning their sub-columns over
    first[1] + the sub-column names."""
    def name(m):
        return TEX_METRIC[m] + ("$\\downarrow$" if m in THESIS_LOWER else "")
    if not per_metric:
        return [" & ".join(list(first[0]) + [name(m) for m in metrics_]) + r" \\"]
    k, rules, col = len(per_metric), [], len(first[0]) + 1
    top = list(first[0])
    for m in metrics_:
        top.append("\\multicolumn{%d}{c}{%s}" % (k, name(m)))
        rules.append("\\cmidrule(lr){%d-%d}" % (col, col + k - 1))
        col += k
    return [" & ".join(top) + r" \\ " + " ".join(rules),
            " & ".join(list(first[1]) + list(per_metric) * len(metrics_)) + r" \\"]


# ---------------------------------------------------------------- tables --
TESTS_CSV_HEAD = ["family", "quantity", "role", "window_set", "metric", "axis", "label", "n",
                  "n_pos", "n_zero", "n_neg", "median", "mean", "effect", "effect_name",
                  "statistic", "status", "p", "p_holm", "alpha", "significant",
                  "holm_family", "holm_family_size", "detail"]


def fx(x):
    return "" if x != x else ("%.6g" % x if isinstance(x, float) else str(x))


def tests_csv_row(t):
    """One tests.csv row. significant: 1 / 0 = Holm-adjusted p below ALPHA or
    not; empty when not tested (status says why, p and p_holm are empty)."""
    tested = t["p"] == t["p"]
    return [t["family"], t["quantity"], t["role"], t["wset"], t["metric"], t["axis"],
            t["label"], t["n"], fx(t["n_pos"]), fx(t["n_zero"]), fx(t["n_neg"]),
            fx(t["median"]), fx(t["mean"]), fx(t["effect"]), t["effect_name"],
            fx(t["statistic"]), t["status"], fx(t["p"]), fx(t["p_holm"]), "%g" % ALPHA,
            (1 if t["p_holm"] < ALPHA else 0) if tested else "",
            t["holm_family"], t["holm_family_size"], t["detail"]]


def write_long_csvs(con, out, scope, vals, keep, cells, lr_of):
    """runs_long.csv (one value per run, role, window set, source, metric) and
    cells_long.csv (per cell: repeat means and SDs of local, merged, gain)."""
    rep_of = {r[0]: r[1:] for r in con.execute("SELECT name, repeat, run_seed FROM runs")}
    rrows = []
    for (run, role, source, ws), mv in sorted(vals.items()):
        c, rep = keep[run], rep_of[run]
        for m in THESIS_METRICS:
            rrows.append([run, rep[0] if rep[0] is not None else "", rep[1] or ""] + list(c)
                         + [role, scope, ws, source, m, "%.6f" % mv[m]])
    write_csv(os.path.join(out, "runs_long.csv"),
              ["run", "repeat", "run_seed"] + list(STATS_AXES)
              + ["role", "scope", "window_set", "source", "metric", "value"], rrows)
    crows = []
    for (c, role, ws, m), (lo, me) in sorted(cells.items(), key=lambda kv: (
            cell_sort(kv[0][0]), VARIANT_ORDER.get(kv[0][1], 9), kv[0][2], kv[0][3])):
        ga = [b - a for a, b in zip(lo, me)]
        sd = (lambda v: "%.6f" % statistics.stdev(v) if len(v) > 1 else "")
        crows.append(list(c) + [lr_of.get(c[1], ""), role, scope, ws, m, len(lo),
                                "%.6f" % statistics.mean(lo), "%.6f" % statistics.mean(me),
                                "%.6f" % statistics.mean(ga), sd(lo), sd(me), sd(ga)])
    write_csv(os.path.join(out, "cells_long.csv"),
              list(STATS_AXES) + ["lr", "role", "scope", "window_set", "metric", "runs",
                                  "local", "merged", "gain", "local_sd", "merged_sd",
                                  "gain_sd"], crows)


def write_thesis(con, scope="conn", exclude=()):
    """LaTeX tables + long CSVs for the thesis in results/<sweep>/thesis/<scope>/
    (scope arp: descriptive only, write_thesis_descriptive)."""
    if scope == "arp":
        return write_thesis_descriptive(con, scope, exclude)
    vals, keep, excluded, model_lr = thesis_values(con, scope, exclude)
    cells = thesis_cells(vals, keep)
    tests = thesis_tests(cells)
    out = os.path.join(OUT, "thesis", scope)
    tex = os.path.join(out, "tex")
    os.makedirs(tex, exist_ok=True)
    for f in os.listdir(tex):  # generated folder: no stale tables from an earlier design
        if f.endswith(".tex"):
            os.remove(os.path.join(tex, f))
    lr_of = {m: ", ".join("%g" % x for x in sorted(v) if x is not None)
             for m, v in model_lr.items()}
    models_txt = ", ".join("%s (lr %s)" % (TEX_LEVEL[("model", m)], lr_of[m])
                           for m in sorted(lr_of, key=lambda m: MODEL_ORDER.get(m, 9)))
    cell_list = sorted({c for c, _, _, _ in cells}, key=cell_sort)
    roles_of = defaultdict(set)
    for c, role, _, _ in cells:
        roles_of[c].add(role)
    runs_of = defaultdict(list)
    for r, c in keep.items():
        runs_of[c].append(r)
    flows = ("conn flows (the flows the models score)" if scope == "conn"
             else "all flows (conn + ARP)")
    common = ("Scored on %s. Per peer, the confusion counts are summed over the window set, "
              "then the metric is computed; a run's value for a role is the mean over its "
              "peers of that role (large: 3 strong, 3 middle)." % flows)
    lower = ("FPR and FNR ($\\downarrow$): lower is better, so a negative difference is an "
             "improvement.")
    stars = TEX_MARKS
    written = []

    def ref(name):
        written.append(name)
        return os.path.join(tex, name)

    # -- long CSVs --------------------------------------------------------
    write_long_csvs(con, out, scope, vals, keep, cells, lr_of)
    write_csv(os.path.join(out, "tests.csv"), TESTS_CSV_HEAD, [tests_csv_row(t) for t in tests])
    T = {(t["family"], t["quantity"], t["role"], t["wset"], t["metric"], t["label"]): t
         for t in tests}

    # -- 1. federation gain over all cells (main text) ------------------------
    rows = []
    for ws in THESIS_WSETS:
        if rows:
            rows.append("\\midrule")
        for role in STATS_ROLES:
            ts = [T.get(("gain_overall", "gain", role, ws, m, "all cells"))
                  for m in THESIS_METRICS]
            if not any(ts):
                continue
            n = max(t["n"] for t in ts if t)
            rows.append([TEX_WSET_SHORT[ws], role, str(n)] + [tex_test(t) for t in ts])
    tex_float(ref("gain_overall.tex"), scope, "ll r" + "r" * len(THESIS_METRICS),
              metric_head([["Windows", "Peer", "$n$"]]), tex_blank_repeats(rows, 1),
              "Does federation help? Median gain (merged $-$ local metric of the same peer) "
              "over the $n$ grid cells; in parentheses the cells where the merged model scores "
              "higher. Wilcoxon signed-rank test against zero, two-sided; Holm over the tested "
              "ones of the %d tests of a peer role. A cell = one combination of topology, model, merge rule, "
              "balancing and fine-tune; its repeats are averaged. %s %s %s Models: %s."
              % (len(THESIS_METRICS) * len(THESIS_WSETS), common, lower, stars, models_txt),
              "Federation gain over all grid cells", "tab:%s-gain-overall" % SWEEP_NAME)

    # -- 1b. RQ3: weak gain - strong gain per cell, per model -------------------
    rows = []
    for ws in THESIS_WSETS:
        block = []
        for model in sorted(MODEL_ORDER, key=MODEL_ORDER.get):
            ts = [T.get(("role_pair", "gain", "weak - strong", ws, m, model))
                  for m in THESIS_METRICS]
            if not any(ts):
                continue
            n = max(t["n"] for t in ts if t)
            block.append([TEX_WSET_SHORT[ws], tex_level("model", model), str(n)]
                         + [tex_test(t) for t in ts])
        if block:
            if rows:
                rows.append("\\midrule")
            rows += block
    if rows:
        tex_float(ref("role_gain.tex"), scope, "ll r" + "r" * len(THESIS_METRICS),
                  metric_head([["Windows", "Model", "$n$"]]), tex_blank_repeats(rows, 1),
                  "Does the weak peer gain more than the strong peer? Per cell, the weak "
                  "peer's gain minus the strong peer's gain (gain = merged $-$ local); median "
                  "over the $n$ cells that have both roles; in parentheses the cells where the "
                  "weak peer gains more. Wilcoxon signed-rank test against zero (equal gains), "
                  "two-sided; Holm over the tested ones of the %d tests of a model. %s %s %s"
                  % (len(THESIS_METRICS) * len(THESIS_WSETS), common, lower, stars),
                  "Weak versus strong peer gain", "tab:%s-role-gain" % SWEEP_NAME)

    def subhead(role, axis):
        """A row naming the setting over its rows (appendix tables)."""
        return [role, "\\multicolumn{%d}{l}{\\emph{%s}}" % (2 + len(THESIS_METRICS),
                                                           TEX_AXIS[axis])]

    # -- 2. gain within each setting (appendix, one per window set) ------------
    for ws in THESIS_WSETS:
        rows = []
        for role in STATS_ROLES:
            block, last_axis = [], None
            for axis, level, label in STATS_LEVELS:
                ts = [T.get(("gain_level", "gain", role, ws, m, label)) for m in THESIS_METRICS]
                if not any(ts):
                    continue
                n = max(t["n"] for t in ts if t)
                if axis != last_axis:
                    block.append(subhead(role, axis))
                    last_axis = axis
                block.append([role, tex_level(axis, level), str(n)] + [tex_test(t) for t in ts])
            if block:
                if rows:
                    rows.append("\\midrule")
                rows += block
        tex_longtable(ref("gain_levels_%s.tex" % ws), scope, "ll r" + "r" * len(THESIS_METRICS),
                      metric_head([["Peer", "Cells with", "$n$"]]),
                      tex_blank_repeats(rows, 1),
                      "Federation gain within each setting, %s. Median gain (merged $-$ local) "
                      "over the $n$ cells with that setting; in parentheses the cells where "
                      "the merged model scores higher. Wilcoxon signed-rank test against zero; "
                      "Holm over the settings of a peer role and metric. %s %s %s Models: %s. "
                      "%s" % (TEX_WSET[ws], common, lower, stars, models_txt, TEX_LEGEND),
                      "Federation gain per setting, %s" % TEX_WSET[ws],
                      "tab:%s-gain-levels-%s" % (SWEEP_NAME, ws), size="\\scriptsize")

    # -- 3. effect of each design axis (appendix, quantity x window set) -------
    def comparisons(axis):
        """(label in tests, family, LaTeX name, name without the setting) of an
        axis: Friedman, then the pairs."""
        out = [("%s (Friedman)" % axis, "axis_friedman", "%s: Friedman $W$" % TEX_AXIS[axis],
                "Friedman $W$")]
        for ax, a, b in THESIS_PAIRS:
            if ax == axis:
                pair = "%s $-$ %s" % (tex_level(axis, a), tex_level(axis, b))
                out.append(("%s - %s" % (a, b), "axis_pair", "%s: %s" % (TEX_AXIS[axis], pair),
                            pair))
        return out

    def friedman_cell(t):
        return "%s%s" % (tex_num(t["effect"]), tex_mark(t)) if t else "--"

    for q in THESIS_QUANTITIES:
        for ws in THESIS_WSETS:
            rows = []
            for role in STATS_ROLES:
                block = []
                for axis in STATS_AXES:
                    sub = []
                    for label, fam, _, short in comparisons(axis):
                        ts = [T.get((fam, q, role, ws, m, label)) for m in THESIS_METRICS]
                        if not any(ts):
                            continue
                        n = max(t["n"] for t in ts if t)
                        vals_ = [friedman_cell(t) if fam == "axis_friedman" else tex_test(t)
                                 for t in ts]
                        sub.append([role, short, str(n)] + vals_)
                    if sub:
                        block += [subhead(role, axis)] + sub
                if block:
                    if rows:
                        rows.append("\\midrule")
                    rows += block
            what = TEX_QUANTITY[q]
            tex_longtable(
                ref("axes_%s_%s.tex" % (q, ws)), scope, "ll r" + "r" * len(THESIS_METRICS),
                metric_head([["Peer", "Comparison", "$n$"]]),
                tex_blank_repeats(rows, 1),
                "Effect of each design setting on %s, %s. $A - B$ rows: median of the "
                "difference between two cells that differ only in this setting, over the $n$ "
                "such pairs; in parentheses the pairs where $A$ is higher; Wilcoxon "
                "signed-rank test, Holm over the comparisons of a peer role and metric (up to %d). "
                "Friedman rows: all levels of the setting at once over the $n$ blocks of "
                "cells that have every level (Kendall's $W$: 0 = no consistent order, 1 = the "
                "same order in every block); Holm over the Friedman tests of a peer role and "
                "metric. %s %s %s Models: %s. %s"
                % (what, TEX_WSET[ws], len(THESIS_PAIRS), common, lower, stars, models_txt,
                   TEX_LEGEND),
                "Effect of the design settings on %s, %s" % (what, TEX_WSET[ws]),
                "tab:%s-axes-%s-%s" % (SWEEP_NAME, q, ws), size="\\scriptsize")

    # main text: one metric and window set, the merged model and the gain, roles
    # side by side
    for m in THESIS_MAIN_METRICS:
        for ws in THESIS_WSETS:
            rows = []
            for axis in STATS_AXES:
                block = []
                for label, fam, name, _ in comparisons(axis):
                    r, found = [name], False
                    for role in STATS_ROLES:
                        tq = [T.get((fam, q, role, ws, m, label)) for q in ("merged", "gain")]
                        if not any(tq):
                            r += ["", "--", "--"]
                            continue
                        found = True
                        r.append(str(max(t["n"] for t in tq if t)))
                        r += [friedman_cell(t) if fam == "axis_friedman" else
                              ("%s%s" % (tex_m(t["median"], m, True), tex_mark(t))
                               if t else "--") for t in tq]
                    if found:
                        block.append(r)
                if block:
                    if rows:
                        rows.append("\\addlinespace")
                    rows += block
            head = [" & ".join([""] + ["\\multicolumn{3}{c}{%s}" % role for role in STATS_ROLES])
                    + r" \\ " + " ".join("\\cmidrule(lr){%d-%d}" % (2 + 3 * i, 4 + 3 * i)
                                          for i in range(len(STATS_ROLES))),
                    " & ".join(["Comparison"] + ["$n$", "Merged", "Gain"] * len(STATS_ROLES))
                    + r" \\"]
            tex_float(
                ref("axes_summary_%s_%s.tex" % (m, ws)), scope,
                "l" + " rrr" * len(STATS_ROLES), head, rows,
                "Effect of each design setting on %s, %s, per peer role: on the merged model "
                "(Merged) and on the federation gain (merged $-$ local, Gain). $A - B$ rows: "
                "median difference over the $n$ pairs of cells that differ only in this "
                "setting, Wilcoxon signed-rank test, Holm over the comparisons of a peer role "
                "(up to %d). Friedman rows: Kendall's $W$ over the $n$ blocks of cells that "
                "have every level, Holm over the Friedman tests of a peer role. All metrics: "
                "Tables~\\ref{tab:%s-axes-merged-%s} and~\\ref{tab:%s-axes-gain-%s}. %s %s %s "
                "Models: %s. %s"
                % (TEX_METRIC[m], TEX_WSET[ws], len(THESIS_PAIRS), SWEEP_NAME, ws, SWEEP_NAME,
                   ws, common, lower if m in THESIS_LOWER else "", stars, models_txt,
                   TEX_LEGEND),
                "Effect of the design settings, %s, %s" % (TEX_METRIC[m], TEX_WSET[ws]),
                "tab:%s-axes-summary-%s-%s" % (SWEEP_NAME, m.lower(), ws))

    # -- 4. per-cell results ------------------------------------------------------
    def cell_desc(c):
        return [tex_level("topology", c[0]), tex_level("model", c[1]), tex_level("merge", c[2]),
                tex_level("bal", c[3]), tex_level("finetune", c[4])]

    def mean_of(c, role, ws, m, src):
        v = cells.get((c, role, ws, m))
        if not v:
            return None
        lo, me = statistics.mean(v[0]), statistics.mean(v[1])
        return {"local": lo, "merged": me, "gain": me - lo}[src]

    desc_head = ["Topology", "Model", "Merge", "Bal.", "FT"]
    # main text: one metric, the three roles side by side
    for m in THESIS_MAIN_METRICS:
        for ws in THESIS_WSETS:
            rows, last_topo = [], None
            for c in cell_list:
                if last_topo is not None and c[0] != last_topo:
                    rows.append("\\midrule")
                last_topo = c[0]
                r = cell_desc(c) + [str(len(runs_of[c]))]
                for role in STATS_ROLES:
                    r += [tex_m(mean_of(c, role, ws, m, "local"), m),
                          tex_m(mean_of(c, role, ws, m, "merged"), m),
                          tex_m(mean_of(c, role, ws, m, "gain"), m, True)]
                rows.append(r)
            head = [" & ".join([""] * 6 + ["\\multicolumn{3}{c}{%s}" % role
                                           for role in STATS_ROLES]) + r" \\ "
                    + " ".join("\\cmidrule(lr){%d-%d}" % (7 + 3 * i, 9 + 3 * i)
                               for i in range(len(STATS_ROLES))),
                    " & ".join(desc_head + ["Runs"] + ["L", "M", "$\\Delta$"] * len(STATS_ROLES))
                    + r" \\"]
            tex_longtable(
                ref("grid_%s_%s.tex" % (m, ws), ), scope, "lllll r" + " rrr" * len(STATS_ROLES),
                head, tex_blank_repeats(rows, 4),
                "%s of every grid cell, %s: L = local model, M = merged model, $\\Delta$ = "
                "M $-$ L, per peer role. Runs = repeats averaged in the cell. %s %s %s"
                % (TEX_METRIC[m], TEX_WSET[ws], common, "Models: %s." % models_txt, TEX_LEGEND),
                "%s per grid cell, %s" % (TEX_METRIC[m], TEX_WSET[ws]),
                "tab:%s-cells-%s-%s" % (SWEEP_NAME, m.lower(), ws))
    # appendix: every metric, one row per cell and role
    for ws in THESIS_WSETS:
        rows, last_topo = [], None
        for c in cell_list:
            if last_topo is not None and c[0] != last_topo:
                rows.append("\\midrule")
            last_topo = c[0]
            for role in sorted(roles_of[c], key=lambda v: VARIANT_ORDER.get(v, 9)):
                r = cell_desc(c) + [role, str(len(runs_of[c]))]
                for m in THESIS_METRICS:
                    r += [tex_m(mean_of(c, role, ws, m, "local"), m),
                          tex_m(mean_of(c, role, ws, m, "merged"), m)]
                rows.append(r)
        tex_longtable(
            ref("grid_all_metrics_%s.tex" % ws), scope,
            "lllll l r" + " rr" * len(THESIS_METRICS),
            metric_head([[""] * 7, desc_head + ["Peer", "Runs"]], ["L", "M"]),
            tex_blank_repeats(rows, 5),
            "Every metric of every grid cell and peer role, %s: L = local model, M = merged "
            "model. Runs = repeats averaged in the cell. %s Precision is 0 when nothing is "
            "flagged. %s Models: %s. %s"
            % (TEX_WSET[ws], common, lower, models_txt, TEX_LEGEND),
            "All metrics per grid cell, %s" % TEX_WSET[ws],
            "tab:%s-cells-all-%s" % (SWEEP_NAME, ws), landscape=True, size="\\scriptsize")

    # -- 5. variance across repeats ----------------------------------------------
    multi = [c for c in cell_list if len(runs_of[c]) > 1]
    for m in THESIS_METRICS:
        nd = TEX_DECIMALS.get(m, 2)
        rows = []
        for c in multi:
            if rows:
                rows.append("\\midrule")
            for role in sorted(roles_of[c], key=lambda v: VARIANT_ORDER.get(v, 9)):
                for ws in THESIS_WSETS:
                    v = cells.get((c, role, ws, m))
                    if not v:
                        continue
                    lo, me = v
                    ga = [b - a for a, b in zip(lo, me)]

                    def msd_(x, signed=False):
                        s = statistics.stdev(x) if len(x) > 1 else 0.0
                        return "$%s \\pm %.*f$" % (tex_num(statistics.mean(x), signed, nd).strip("$"),
                                                   nd, s)
                    rows.append(cell_desc(c) + [role, TEX_WSET[ws].replace(" windows", ""),
                                                str(len(lo)), msd_(lo), msd_(me),
                                                msd_(ga, True),
                                                "$[%s, %s]$" % (tex_num(min(ga), True, nd).strip("$"),
                                                                tex_num(max(ga), True, nd).strip("$"))])
        if not rows:
            continue
        tex_float(
            ref("repeats_%s.tex" % m), scope, "lllll ll r rrrr",
            [" & ".join(desc_head + ["Peer", "Windows", "$n$", "Local", "Merged",
                                     "$\\Delta$", "$\\Delta$ range"]) + r" \\"],
            tex_blank_repeats(rows, 7),
            "Variance across repeats: the configurations run $n$ times with different run "
            "seeds (per-peer window offsets and the undersampling draw), same model init. "
            "%s, mean $\\pm$ sample standard deviation over the repeats; $\\Delta$ = merged "
            "$-$ local per run. %s %s Models: %s. %s"
            % (TEX_METRIC[m], common, lower if m in THESIS_LOWER else "", models_txt,
               TEX_LEGEND),
            "%s across repeats" % TEX_METRIC[m], "tab:%s-repeats-%s" % (SWEEP_NAME, m.lower()),
            size="\\footnotesize" if nd <= 2 else "\\scriptsize")

    # -- preview document + README ------------------------------------------------
    tex_file(os.path.join(tex, "preview.tex"), [
        "% Compile with pdflatex preview.tex (twice); shows every generated table.",
        "\\documentclass[a4paper,11pt]{article}",
        "\\usepackage[margin=2cm]{geometry}",
        "\\usepackage{booktabs,longtable,pdflscape}",
        "\\begin{document}", "\\listoftables", "\\clearpage"] +
        ["\\section*{%s}\n\\input{%s}\n\\clearpage" % (tex_esc(f), f[:-4]) for f in written] +
        ["\\end{document}"])
    return write_thesis_readme(out, scope, written, excluded, keep, cells, tests, models_txt,
                               exclude, multi, runs_of)


def write_thesis_readme(out, scope, written, excluded, keep, cells, tests, models_txt,
                        exclude, multi, runs_of):
    n_cells = len({c for c, _, _, _ in cells})
    L = ["# %s: thesis tables (%s flows)" % (SWEEP_NAME, scope), "",
         "Generated by `python3 results.py thesis --sweep %s --scope %s` from "
         "results.sqlite: %d runs -> %d cells. Not part of `update`; rerun it after new runs "
         "(it overwrites this folder)." % (SWEEP_NAME, scope, len(keep), n_cells), ""]
    if excluded:
        L += ["Excluded (outside the analysed design, `STATS_EXCLUDE` / `--exclude` %s): %s."
              % (", ".join("`%s`" % p for p in exclude), ", ".join(excluded)), ""]
    L += ["## Method", "",
          "- **Metrics:** MCC, F1, precision, recall, FPR = FP / (FP + TN), FNR = FN / (FN + "
          "TP) = 1 - recall; all from `metrics()`. Precision (and F1) are 0 when nothing is "
          "flagged. FPR and FNR: lower is better.",
          "- **Window sets:** attack = every window with malicious ground truth; last%d = the "
          "last %d windows of each stream (converged models); all = every window (the benign "
          "baseline adds true negatives and the early false positives)." % (LAST_N, LAST_N),
          "- **Pooling:** per peer, TP/FP/TN/FN are summed over the window set, then the "
          "metric; a run's value for a role = mean over its peers of that role (large: 3 "
          "strong, 3 middle).",
          "- **Same windows for local and merged:** a window counts only when both models "
          "have it. In some peers the merged stream starts one window later, so local loses "
          "a few early benign baseline windows in the all-windows set (no false positives in "
          "them, only true negatives); attack and last%d windows are identical for both, so "
          "those numbers equal RESULTS.md / STATS.md." % LAST_N,
          "- **Unit = cell** (topology x model x merge x balancing x fine-tune). Repeats of "
          "a cell are averaged, so every cell counts once. Peer roles are never pooled.",
          "- **Gain** = merged - local of the same peer and run.",
          "- **gain_overall:** Wilcoxon signed-rank of the cell gains against 0, per role; "
          "Holm over the %d metric x window-set tests of a role."
          % (len(THESIS_METRICS) * len(THESIS_WSETS)),
          "- **gain_level:** the same within one setting (cells with that setting); Holm over "
          "the settings, per role, window set and metric (as `stats`).",
          "- **axis_pair:** A - B over pairs of cells equal in every other setting; Wilcoxon "
          "signed-rank; effect = matched-pairs rank-biserial r (+1 = A higher in every pair). "
          "Holm over the comparisons (up to %d; middle has no small topology) per quantity, "
          "role, window set and metric." % len(THESIS_PAIRS),
          "- **axis_friedman:** all levels of topology / model / merge rule at once, over the "
          "blocks (cells equal in the other settings) that have every level; effect = "
          "Kendall's W = chi2 / (n (k - 1)); detail = mean rank (higher = larger value) and "
          "median per level. Holm over the Friedman tests per quantity, role, window set and "
          "metric. The pairwise tests use every matched pair, so they can have more pairs "
          "than the Friedman test has blocks.",
          "- **Quantities** for the axis tests: merged (the federated model's level), local "
          "(the peer's own model), gain (merged - local).",
          "- **role_pair (RQ3):** per cell, weak gain - strong gain (cells with both roles), "
          "per model; Wilcoxon signed-rank against 0 (equal gains), two-sided; Holm over the "
          "%d metric x window-set tests of a model." % (len(THESIS_METRICS) * len(THESIS_WSETS)),
          "- **Significance:** alpha = %g on the Holm-adjusted p (`significant` = 1 / 0 in "
          "tests.csv; LaTeX: * = significant)." % ALPHA,
          "- **Not tested:** a Wilcoxon subset with fewer than %d non-zero differences cannot "
          "reach p < %g two-sided (smallest p = 2 / 2^n), so it is `%s`: median, n and the "
          "counts n_pos / n_zero / n_neg only, p empty, left out of the Holm family "
          "(`holm_family_size` counts only the tests run; LaTeX: dagger, counts higher / "
          "unchanged / lower in parentheses)." % (MIN_TESTABLE, ALPHA, NOT_TESTED),
          "- Models: %s." % re.sub(r"[$\\]", "", models_txt), ""]
    if multi:
        L += ["**Repeated cells** (variance table): " + "; ".join(
            "%s (%d runs)" % ("-".join(str(x) for x in c), len(runs_of[c])) for c in multi), ""]
    L += ["## Files", "",
          "| file | what |", "|---|---|",
          "| runs_long.csv | one value per run, role, window set, source (local / merged) and "
          "metric (role peers averaged) |",
          "| cells_long.csv | per cell, role, window set, metric: runs, local, merged, gain "
          "(repeat means) and their SDs across repeats |",
          "| tests.csv | every test: family, quantity, role, window set, metric, label, n, "
          "n_pos / n_zero / n_neg, median, mean, effect, statistic, status, p (raw), p_holm, "
          "alpha, significant, holm_family, holm_family_size, detail |"]
    what = {"gain_overall": "main text: does federation help (median gain, cells improved, "
                            "Holm stars), 6 metrics x 3 window sets x 3 roles",
            "role_gain": "RQ3: weak gain - strong gain per cell, per model and window set",
            "gain_levels": "appendix: gain within each setting, one table per window set",
            "axes": "appendix: Friedman + pairwise effect of each setting on <quantity>, one "
                    "table per quantity and window set",
            "axes_summary": "main text: effect of each setting on the merged model and the "
                            "gain, one metric and window set, roles side by side",
            "grid_MCC": "main text: MCC per cell, roles side by side (local, merged, delta)",
            "grid_F1": "main text option: F1 per cell, roles side by side",
            "grid_all": "appendix (landscape): all 6 metrics per cell and role, local / merged",
            "repeats": "variance across repeats, one table per metric (MCC for the main text)"}
    for f in written:
        key = next((k for k in sorted(what, key=len, reverse=True) if f.startswith(k)), "")
        L.append("| tex/%s | %s |" % (f, what.get(key, "")))
    L += ["| tex/preview.tex | `pdflatex preview.tex` shows every table |", "",
          "Each .tex file is a complete table (`\\input{}` it). Preamble: "
          "`\\usepackage{booktabs,longtable,pdflscape}`. Wording (level names, metric names) "
          "is in results.py `TEX_*`.", ""]
    with open(os.path.join(out, "README.md"), "w") as fh:
        fh.write("\n".join(L))
    return "thesis: %d runs, %d cells, %d excluded, %d tests, %d tables -> %s" % (
        len(keep), n_cells, len(excluded), len(tests), len(written), out)


def write_thesis_descriptive(con, scope="arp", exclude=()):
    """ARP records alone (arp_view), for completeness: the descriptive metrics,
    no tests, in results/<sweep>/thesis/<scope>/: runs_long.csv and
    cells_long.csv (as in the conn and all exports), summary.csv (per model,
    role, window set and metric: median and range over the cells of local,
    merged and gain), tex/summary_<window set>.tex and README.md."""
    vals, keep, excluded, model_lr = thesis_values(con, scope, exclude)
    cells = thesis_cells(vals, keep)
    out = os.path.join(OUT, "thesis", scope)
    tex = os.path.join(out, "tex")
    os.makedirs(tex, exist_ok=True)
    for f in os.listdir(tex):
        if f.endswith(".tex"):
            os.remove(os.path.join(tex, f))
    lr_of = {m: ", ".join("%g" % x for x in sorted(v) if x is not None)
             for m, v in model_lr.items()}
    write_long_csvs(con, out, scope, vals, keep, cells, lr_of)
    group = defaultdict(list)  # (model, role, ws, metric) -> [(local, merged)] per cell
    for (c, role, ws, m), (lo, me) in cells.items():
        group[(c[1], role, ws, m)].append((statistics.mean(lo), statistics.mean(me)))
    order = (lambda k: (MODEL_ORDER.get(k[0], 9), VARIANT_ORDER.get(k[1], 9),
                        THESIS_WSETS.index(k[2]), THESIS_METRICS.index(k[3])))
    srows, med = [], {}
    for k in sorted(group, key=order):
        lo = [a for a, _ in group[k]]
        me = [b for _, b in group[k]]
        ga = [b - a for a, b in group[k]]
        med[k] = (statistics.median(lo), statistics.median(me))
        srows.append(list(k) + [len(lo)] + ["%.6f" % f(v) for v in (lo, me, ga)
                                            for f in (statistics.median, min, max)])
    write_csv(os.path.join(out, "summary.csv"),
              ["model", "role", "window_set", "metric", "cells"]
              + ["%s_%s" % (q, s) for q in ("local", "merged", "gain")
                 for s in ("median", "min", "max")], srows)
    written = []
    for ws in THESIS_WSETS:
        rows = []
        for model in sorted(MODEL_ORDER, key=MODEL_ORDER.get):
            for role in STATS_ROLES:
                if (model, role, ws, "MCC") not in med:
                    continue
                r = [tex_level("model", model), role,
                     str(len(group[(model, role, ws, "MCC")]))]
                for m in THESIS_METRICS:
                    r += [tex_m(med[(model, role, ws, m)][0], m),
                          tex_m(med[(model, role, ws, m)][1], m)]
                rows.append(r)
        if not rows:
            continue
        name = "summary_%s.tex" % ws
        written.append(name)
        tex_float(os.path.join(tex, name), scope, "ll r" + " rr" * len(THESIS_METRICS),
                  metric_head([[""] * 3, ["Model", "Peer", "Cells"]], ["L", "M"]),
                  tex_blank_repeats(rows, 1),
                  "ARP records alone (for completeness), %s: median over the cells of the "
                  "local (L) and merged (M) model, per model and peer role; no tests. Counts "
                  "= all-flows stream minus the conn stream of the same peer and window; attack "
                  "windows = windows with malicious ARP records. Per peer, the counts are "
                  "summed over the window set, then the metric; a run's value for a role is "
                  "the mean over its peers; repeats are averaged per cell." % TEX_WSET[ws],
                  "ARP records alone, %s" % TEX_WSET[ws],
                  "tab:%s-arp-%s" % (SWEEP_NAME, ws), size="\\scriptsize")
    L = ["# %s: ARP records alone (descriptive, no tests)" % SWEEP_NAME, "",
         "Generated by `python3 results.py thesis --sweep %s --scope arp` from results.sqlite: "
         "%d runs -> %d cells." % (SWEEP_NAME, len(keep), len({c for c, _, _, _ in cells})), "",
         "- **Counts:** per run, peer, model stream and window, the all-flows counts (conn + "
         "ARP) minus the conn-only counts (`arp_view`); every difference is >= 0.",
         "- **Window sets:** attack = windows with malicious ARP records; last%d and all as "
         "in the other scopes." % LAST_N,
         "- **Pooling and cells:** as in the conn and all exports (counts summed per peer over "
         "the window set, mean over the role's peers, repeats averaged per cell).",
         "- **No tests** in this scope.", "",
         "| file | what |", "|---|---|",
         "| runs_long.csv | one value per run, role, window set, source and metric |",
         "| cells_long.csv | per cell, role, window set, metric: repeat means and SDs |",
         "| summary.csv | per model, role, window set, metric: median / min / max over the "
         "cells of local, merged and gain |"] + [
        "| tex/%s | median local and merged per model and role |" % f for f in written] + [""]
    if excluded:
        L += ["Excluded: %s." % ", ".join(excluded), ""]
    with open(os.path.join(out, "README.md"), "w") as fh:
        fh.write("\n".join(L))
    return "thesis (%s, descriptive): %d runs, %d tables -> %s" % (scope, len(keep),
                                                                    len(written), out)


# -------------------------------------------------------------------- RQ2 --
# `results.py rq2 --sweep grid`: descriptive outputs for RQ2 and the label
# delays, per topology and peer role, as median and range over the analysed
# runs, in results/<sweep>/thesis/rq2/. No tests.
RQ2_KINDS = ("conn", "all", "arp")
LQ_METRICS = ("P", "R", "F1", "MCC")


def run_attackers(run_dir):
    """Attacker IPs of a collected run (ip_assignment.json); the runner gives
    the module the same list (simulated_attackers.txt) as its ground truth."""
    with open(os.path.join(run_dir, "ip_assignment.json")) as fh:
        ipa = json.load(fh)
    return {ip for c, nets in ipa.items() if "attacker" in c
            for n, ip in (nets or {}).items() if n != "playground-net"}


def label_counts(peer_out, attackers, windows=None):
    """The alert labels of one peer against the ground truth: {kind: [tp, fp,
    tn, fn]} for kind conn, arp, all (and other, which should stay 0). Every
    trained flow (federated_network_module/trained_labels.jsonl, label 1 =
    malicious) against the module's ground truth: malicious iff its source or
    destination is an attacker IP. Kind from databases/flows.sqlite: conn = in
    the flows table, arp = in altflows with flow_type arp. windows: a dict to
    also fill with the counts per (kind, arrival window), key "kind:window"
    (the arrival window is the window the model streams index the flow by)."""
    db = sqlite3.connect("file:%s?mode=ro" % os.path.join(peer_out, "databases",
                                                          "flows.sqlite"), uri=True)
    try:
        conn = {u for (u,) in db.execute("SELECT uid FROM flows")}
        arp = {u for (u,) in db.execute("SELECT uid FROM altflows WHERE flow_type = 'arp'")}
    finally:
        db.close()
    out = {k: [0, 0, 0, 0] for k in RQ2_KINDS + ("other",)}
    with open(os.path.join(peer_out, "federated_network_module", "trained_labels.jsonl")) as fh:
        for line in fh:
            if not line.strip():
                continue
            r = json.loads(line)
            lab = bool(r.get("label"))
            gt = r.get("saddr") in attackers or r.get("daddr") in attackers
            i = 0 if lab and gt else 1 if lab else 3 if gt else 2
            uid = r.get("uid") or r.get("flow_id")
            kind = "conn" if uid in conn else "arp" if uid in arp else "other"
            out[kind][i] += 1
            out["all"][i] += 1
            if windows is not None:
                for k in (kind, "all"):
                    windows.setdefault("%s:%s" % (k, r.get("arrival_window")), [0, 0, 0, 0])[i] += 1
    return out


def flip_latency_peers(run):
    """{peer id: flip_latency row} of experiments/<run>/flip_latency.json
    (deferral_eval.py), peer ids as in the DB; {} without the file."""
    path = os.path.join(HERE, "experiments", run, "flip_latency.json")
    if not os.path.isfile(path):
        return {}
    with open(path) as fh:
        peers = json.load(fh).get("peers") or {}
    vmap = variant_map(os.path.join(RUNS, run))
    out = {}
    for name, row in peers.items():
        pid = peer_of("x-" + re.sub(r"^slips-(\d+)$", r"s\1", name), vmap)[0]
        out[pid or name] = row
    return out


def delay_values(row):
    """One peer's label-delay values from its flip_latency row (None when it has
    no alerted flow): latency median / p90 / p99 in s, the % of alerted trained
    flows first named at lag 0, 1 and >= 2 windows, flips % at K = 1 and K = 2
    (of the alerted, and of all trained flows)."""
    hist = {int(k): v for k, v in (row.get("lag_windows_hist") or {}).items()}
    n = sum(hist.values())
    if not n or row.get("latency_median_s") is None:
        return None
    return {"latency_median_s": row["latency_median_s"], "latency_p90_s": row["latency_p90_s"],
            "latency_p99_s": row["latency_p99_s"],
            "lag0_pct": 100.0 * hist.get(0, 0) / n, "lag1_pct": 100.0 * hist.get(1, 0) / n,
            "lag2plus_pct": 100.0 * sum(v for k, v in hist.items() if k >= 2) / n,
            "flip_k1_pct_alerted": row.get("flip_pct_of_alerted_k1"),
            "flip_k2_pct_alerted": row.get("flip_pct_of_alerted_k2"),
            "flip_k1_pct_trained": row.get("flip_pct_k1"),
            "flip_k2_pct_trained": row.get("flip_pct_k2")}


DELAY_KEYS = ("latency_median_s", "latency_p90_s", "latency_p99_s", "lag0_pct", "lag1_pct",
              "lag2plus_pct", "flip_k1_pct_alerted", "flip_k2_pct_alerted",
              "flip_k1_pct_trained", "flip_k2_pct_trained")


def med_range(vals):
    """(median, min, max) of the non-None values; (None,) * 3 when empty."""
    v = [x for x in vals if x is not None]
    return (statistics.median(v), min(v), max(v)) if v else (None, None, None)


def fmt_range(t, nd=2):
    return "–" if t[0] is None else "%.*f [%.*f, %.*f]" % (nd, t[0], nd, t[1], nd, t[2])


def write_rq2(con, exclude=()):
    """RQ2 descriptives (label quality, models against their labels, the
    ground-truth baseline gap) and the label delays, per topology and peer
    role: median [min, max] over the analysed runs. A run's value for a role
    is the mean over its peers of that role, as everywhere else."""
    vals, keep, excluded, _ = thesis_values(con, "conn", exclude)
    runs = sorted(keep)
    topo = {r: keep[r][0] for r in runs}
    roles = {(r, p): v for r, p, v in con.execute("SELECT run, peer, variant FROM peers")}
    out = os.path.join(OUT, "thesis", "rq2")
    tex = os.path.join(out, "tex")
    os.makedirs(tex, exist_ok=True)
    for f in os.listdir(tex):
        if f.endswith(".tex"):
            os.remove(os.path.join(tex, f))
    notes, written = [], []

    def by_role(per_peer, run):
        """{role: [peer values]} of one run."""
        acc = defaultdict(list)
        for pid, v in per_peer.items():
            role = roles.get((run, pid))
            if role and v is not None:
                acc[role].append(v)
        return acc

    def group_key(k):
        return (TOPO_ORDER.get(k[0], 9), VARIANT_ORDER.get(k[1], 9)) + tuple(str(x) for x in k[2:])

    # -- 1. label quality ---------------------------------------------------------
    # trained_labels.jsonl holds the flows actually trained: after undersampling
    # in `us` runs, i.e. not every labelled flow. Per flow kind, the labels are
    # therefore read from the no-balancing runs only (there they equal the
    # module's own counts, checked below); the labels do not depend on the cell
    # (the module emits no evidence). Every run's all-flows labels before
    # undersampling are the module's counts (DB source slips): labels_all_db.
    db_slips = {(r, p): c for (r, p), c in pooled(
        con, "w.source = 'slips' AND w.scope = 'all'", ["w.run", "w.peer"]).items()}
    labels_all_db = {}
    for run in runs:
        acc = defaultdict(list)
        for (r, pid), c in db_slips.items():
            if r == run and roles.get((r, pid)):
                acc[roles[(r, pid)]].append(metrics(*c[3:]))
        for role, ms in acc.items():
            labels_all_db[(run, role)] = {q: statistics.mean(m[q] for m in ms) for q in LQ_METRICS}
    lq_peer, lq_run, mismatch, other = [], {}, 0, 0
    pooled_lq = defaultdict(lambda: [0, 0, 0, 0])  # (topology, role, flows) -> counts
    for run in runs:
        if keep[run][STATS_AXES.index("bal")] != "nb":
            continue
        rd = os.path.join(RUNS, run)
        att = run_attackers(rd)
        vmap = variant_map(rd)
        per_kind = {k: {} for k in RQ2_KINDS}
        for container, _ in peer_dirs(rd):
            pid = peer_of(container, vmap)[0]
            if not pid:
                continue
            cnt = label_counts(os.path.join(rd, container, "output"), att)
            other += sum(cnt["other"])
            ref_ = db_slips.get((run, pid))
            if ref_ is not None and list(ref_[3:]) != cnt["all"]:
                mismatch += 1
            for k in RQ2_KINDS:
                m = metrics(*cnt[k])
                per_kind[k][pid] = m
                if roles.get((run, pid)):
                    acc_ = pooled_lq[(topo[run], roles[(run, pid)], k)]
                    for i in range(4):
                        acc_[i] += cnt[k][i]
                lq_peer.append([run] + list(keep[run]) + [roles.get((run, pid), ""), pid, k]
                               + cnt[k] + ["%.6f" % m["P"], "%.6f" % m["R"]])
        for k in RQ2_KINDS:
            for role, ms in by_role(per_kind[k], run).items():
                lq_run[(run, role, k)] = {q: statistics.mean(m[q] for m in ms) for q in LQ_METRICS}
    write_csv(os.path.join(out, "label_quality_peers.csv"),
              ["run"] + list(STATS_AXES) + ["role", "peer", "flows", "tp", "fp", "tn", "fn",
                                            "precision", "recall"], lq_peer)
    if mismatch:
        notes.append("label counts differ from the module's comp_inferred_gt.log for %d peers"
                     % mismatch)
    if other:
        notes.append("%d trained flows are neither conn nor ARP" % other)
    groups = defaultdict(list)
    for (run, role, k), v in lq_run.items():
        groups[(topo[run], role, k)].append(v)
    lq_rows = []
    for g in sorted(groups, key=group_key):
        p, r = med_range([v["P"] for v in groups[g]]), med_range([v["R"] for v in groups[g]])
        lq_rows.append(list(g) + [len(groups[g])] + ["%.6f" % x for x in p + r])
    write_csv(os.path.join(out, "label_quality.csv"),
              ["topology", "role", "flows", "runs", "precision_median", "precision_min",
               "precision_max", "recall_median", "recall_min", "recall_max"], lq_rows)
    # F1 and MCC of the labels: mean, SD and variance over the runs (a run's
    # value for a role = mean over its peers) and the pooled value (counts
    # summed over the runs and the role's peers); no-balancing runs, plus all
    # flows over every run from the module's own counts (flows "all, every run")
    every = defaultdict(list)
    pooled_every = defaultdict(lambda: [0, 0, 0, 0])
    for (run, role), v in labels_all_db.items():
        every[(topo[run], role, "all, every run")].append(v)
    for (r, pid), c in db_slips.items():
        if r in topo and roles.get((r, pid)):
            acc_ = pooled_every[(topo[r], roles[(r, pid)], "all, every run")]
            for i in range(4):
                acc_[i] += c[3 + i]
    lq_stats = {}
    for g, vs in list(groups.items()) + list(every.items()):
        pc = (pooled_lq if g[2] in RQ2_KINDS else pooled_every)[g]
        pm = metrics(*pc)
        st = {}
        for q in ("F1", "MCC"):
            x = [v[q] for v in vs]
            st[q] = (statistics.mean(x), statistics.stdev(x) if len(x) > 1 else 0.0,
                     statistics.variance(x) if len(x) > 1 else 0.0, pm[q])
        lq_stats[g] = (len(vs), st, pc)
    write_csv(os.path.join(out, "label_quality_f1_mcc.csv"),
              ["topology", "role", "flows", "runs"] + ["%s_%s" % (q, s_) for q in ("F1", "MCC")
                                                       for s_ in ("mean", "sd", "var", "pooled")]
              + ["pooled_tp", "pooled_fp", "pooled_tn", "pooled_fn"],
              [list(g) + [lq_stats[g][0]] + ["%.6f" % x for q in ("F1", "MCC")
                                              for x in lq_stats[g][1][q]] + lq_stats[g][2]
               for g in sorted(lq_stats, key=group_key)])

    # -- 2. models against their own labels (recall, all windows) -----------------
    mv_cells, mv_rows = [], []
    summary = defaultdict(list)
    for k in RQ2_KINDS:
        # labels before undersampling: all flows = the module's counts (every
        # cell); conn / ARP alone = per-flow counts (no-balancing cells only)
        lab = labels_all_db if k == "all" else {(r, role): v for (r, role, kk), v
                                                 in lq_run.items() if kk == k}
        sv = vals if k == "conn" else thesis_values(con, k, exclude)[0]
        per_cell = defaultdict(lambda: defaultdict(list))
        for (run, role, source, ws), mv in sv.items():
            if ws != "all" or (run, role) not in lab:
                continue
            per_cell[(keep[run], role, source)]["model"].append(mv["R"])
            per_cell[(keep[run], role, source)]["labels"].append(lab[(run, role)]["R"])
        for (c, role, source), d in sorted(per_cell.items(), key=lambda kv: (
                cell_sort(kv[0][0]), VARIANT_ORDER.get(kv[0][1], 9), kv[0][2])):
            mr, lr_ = statistics.mean(d["model"]), statistics.mean(d["labels"])
            mv_cells.append(list(c) + [role, k, source, len(d["model"]), "%.6f" % mr,
                                       "%.6f" % lr_, "%.6f" % (mr - lr_)])
            summary[(c[0], role, k, source)].append(mr - lr_)
    for g in sorted(summary, key=group_key):
        d = summary[g]
        mv_rows.append(list(g) + [len(d), sum(x > 1e-9 for x in d), sum(abs(x) <= 1e-9 for x in d),
                                  sum(x < -1e-9 for x in d), "%.6f" % statistics.median(d)])
    write_csv(os.path.join(out, "model_vs_labels_cells.csv"),
              list(STATS_AXES) + ["role", "flows", "source", "runs", "model_recall",
                                  "label_recall", "model_minus_labels"], mv_cells)
    write_csv(os.path.join(out, "model_vs_labels.csv"),
              ["topology", "role", "flows", "source", "cells", "cells_model_higher",
               "cells_equal", "cells_model_lower", "median_model_minus_labels"], mv_rows)

    # -- 3. ground-truth baseline (RLH+LReLU runs) --------------------------------
    gt_runs, gt_groups = [], defaultdict(list)
    for k in RQ2_KINDS:
        gv = thesis_values(con, k, exclude, sources=("local", "gt"))[0]
        for (run, role, source, ws), mv in sorted(gv.items()):
            g = gv.get((run, role, "gt", ws))
            if source != "local" or g is None:
                continue
            row = {q: (mv[q], g[q], mv[q] - g[q]) for q in ("MCC", "R")}
            gt_runs.append([run] + list(keep[run]) + [role, k, ws]
                           + ["%.6f" % x for q in ("MCC", "R") for x in row[q]])
            gt_groups[(topo[run], role, k, ws)].append(row)
    gt_rows = []
    for g in sorted(gt_groups, key=group_key):
        rs = gt_groups[g]
        gt_rows.append(list(g) + [len(rs)] + ["%.6f" % x for q in ("MCC", "R") for i in range(3)
                                              for x in med_range([r[q][i] for r in rs])])
    write_csv(os.path.join(out, "gt_baseline_runs.csv"),
              ["run"] + list(STATS_AXES) + ["role", "flows", "window_set", "local_MCC", "gt_MCC",
                                            "local_minus_gt_MCC", "local_R", "gt_R",
                                            "local_minus_gt_R"], gt_runs)
    write_csv(os.path.join(out, "gt_baseline.csv"),
              ["topology", "role", "flows", "window_set", "runs"]
              + ["%s_%s_%s" % (q, w, s) for q in ("MCC", "R") for w in ("local", "gt",
                                                                       "local_minus_gt")
                 for s in ("median", "min", "max")], gt_rows)

    # -- 4. label delay (deferral_eval.py's flip_latency.json) -------------------
    dl_runs, dl_groups, missing = [], defaultdict(list), []
    for run in runs:
        fl = flip_latency_peers(run)
        if not fl:
            missing.append(run)
            continue
        for role, ds in by_role({p: delay_values(r) for p, r in fl.items()}, run).items():
            v = {q: (statistics.mean(d[q] for d in ds if d[q] is not None)
                     if any(d[q] is not None for d in ds) else None) for q in DELAY_KEYS}
            dl_runs.append([run, topo[run], role, len(ds)]
                           + ["" if v[q] is None else "%.4f" % v[q] for q in DELAY_KEYS])
            dl_groups[(topo[run], role)].append(v)
    if missing:
        notes.append("no flip_latency.json for %d runs: %s" % (len(missing), ", ".join(missing)))
    dl_rows = []
    for g in sorted(dl_groups, key=group_key):
        dl_rows.append(list(g) + [len(dl_groups[g])] + [
            "" if x is None else "%.4f" % x for q in DELAY_KEYS
            for x in med_range([v[q] for v in dl_groups[g]])])
    write_csv(os.path.join(out, "label_delay_runs.csv"),
              ["run", "topology", "role", "peers"] + list(DELAY_KEYS), dl_runs)
    write_csv(os.path.join(out, "label_delay.csv"),
              ["topology", "role", "runs"] + ["%s_%s" % (q, s) for q in DELAY_KEYS
                                              for s in ("median", "min", "max")], dl_rows)

    # -- LaTeX + README -----------------------------------------------------------
    def table(name, head, rows, caption, short):
        written.append(name)
        n = len(head[0].split(" & "))
        tex_float(os.path.join(tex, name), "rq2", "ll" + "r" * (n - 2), head, rows, caption,
                  short, "tab:%s-rq2-%s" % (SWEEP_NAME, name[:-4].replace("_", "-")),
                  size="\\scriptsize")

    def tr(t, nd=2):
        return "--" if t[0] is None else "%.*f [%.*f, %.*f]" % (nd, t[0], nd, t[1], nd, t[2])

    lq = {(g[0], g[1], g[2]): groups[g] for g in groups}
    rows = []
    for t_, role in sorted({(g[0], g[1]) for g in groups}, key=group_key):
        r = [t_, role]
        for k in RQ2_KINDS:
            gs = lq.get((t_, role, k), [])
            r += [tr(med_range([v["P"] for v in gs])), tr(med_range([v["R"] for v in gs]))]
        rows.append(r)
    table("label_quality.tex",
          [" & ".join(["", ""] + ["\\multicolumn{2}{c}{%s}" % k for k in
                                  ("conn flows", "all flows", "ARP records")]) + r" \\",
           " & ".join(["Topology", "Peer"] + ["Prec.", "Rec."] * 3) + r" \\"],
          tex_blank_repeats(rows, 1),
          "Quality of the alert labels: precision and recall of the labels the module "
          "trained on, against the ground truth (a flow is malicious when its source or "
          "destination is an attacker), over every labelled flow of a run; median [min, max] "
          "over the analysed runs without balancing (undersampling runs record only the "
          "flows kept); a run's value for a role is the mean over its peers.",
          "Quality of the alert labels")
    rows = []
    for t_, role in sorted({(g[0], g[1]) for g in lq_stats}, key=group_key):
        r = [t_, role, str(lq_stats.get((t_, role, "conn"), (0,))[0])]
        for k in RQ2_KINDS:
            st = lq_stats.get((t_, role, k))
            for q in ("F1", "MCC"):
                r.append("--" if not st else "$%.2f \\pm %.2f$" % st[1][q][:2])
        rows.append(r)
    table("label_quality_f1_mcc.tex",
          [" & ".join(["", "", ""] + ["\\multicolumn{2}{c}{%s}" % k for k in
                                      ("conn flows", "all flows", "ARP records")]) + r" \\",
           " & ".join(["Topology", "Peer", "Runs"] + ["F$_1$", "MCC"] * 3) + r" \\"],
          tex_blank_repeats(rows, 1),
          "Are the training labels worthwhile? F$_1$ and MCC of the alert labels the module "
          "trains on, against the ground truth (a flow is malicious when its source or "
          "destination is an attacker), over every labelled flow of a run: mean $\\pm$ "
          "standard deviation over the runs without balancing (undersampling runs record only "
          "the flows kept); a run's value for a role is the mean over its peers. Variances, "
          "the values pooled over all runs, and all flows over every run (the module's own "
          "counts): label\\_quality\\_f1\\_mcc.csv.",
          "F$_1$ and MCC of the training labels")
    rows = []
    for g in sorted(summary, key=group_key):
        if g[2] != "conn":
            continue
        d = summary[g]
        rows.append([g[0], g[1], g[3], str(len(d)), str(sum(x > 1e-9 for x in d)),
                     tex_num(statistics.median(d), True)])
    table("model_vs_labels.tex",
          [" & ".join(["Topology", "Peer", "Model", "Cells", "Higher", "Median diff."]) + r" \\"],
          tex_blank_repeats(rows, 1),
          "Do the models recall more than their own labels? Per cell, the recall of the local "
          "or merged model (conn flows, all windows) minus the recall of the alert labels it "
          "trained on (conn flows, whole run, before undersampling; cells without "
          "balancing); Higher = cells where the model's recall is higher; median difference "
          "over the cells. Other flow scopes: model\\_vs\\_labels.csv.",
          "Model recall against label recall")
    rows = []
    for g in sorted(gt_groups, key=group_key):
        if g[2] != "conn":
            continue
        rs = gt_groups[g]
        rows.append([g[0], g[1], TEX_WSET_SHORT[g[3]], str(len(rs))]
                    + [tr(med_range([r[q][i] for r in rs])) for q in ("MCC", "R")
                       for i in (0, 1, 2)])
    if rows:
        table("gt_baseline.tex",
              [" & ".join(["", "", "", ""] + ["\\multicolumn{3}{c}{%s}" % q
                                              for q in ("MCC", "Recall")]) + r" \\",
               " & ".join(["Topology", "Peer", "Windows", "Runs"]
                          + ["Local", "GT", "Local $-$ GT"] * 2) + r" \\"],
              tex_blank_repeats(rows, 2),
              "Ground-truth baseline (RLHR runs): the local model against a model of the same "
              "class trained on the same flows with ground-truth labels, conn flows; median "
              "[min, max] over the runs; a run's value for a role is the mean over its peers.",
              "Local model against the ground-truth baseline")
    rows = []
    for g in sorted(dl_groups, key=group_key):
        vs = dl_groups[g]
        rows.append([g[0], g[1], str(len(vs))]
                    + [tr(med_range([v[q] for v in vs]), 0 if q.endswith("_s") else 1)
                       for q in ("latency_median_s", "latency_p90_s", "latency_p99_s", "lag0_pct",
                                 "lag1_pct", "lag2plus_pct", "flip_k1_pct_alerted",
                                 "flip_k2_pct_alerted")])
    table("label_delay.tex",
          [" & ".join(["Topology", "Peer", "Runs", "Median (s)", "p90 (s)", "p99 (s)",
                       "Lag 0 (\\%)", "Lag 1 (\\%)", "Later (\\%)", "Flip $K{=}1$ (\\%)",
                       "Flip $K{=}2$ (\\%)"]) + r" \\"],
          tex_blank_repeats(rows, 1),
          "Label delay: time from a flow's end to the first alert that names it (median, "
          "p90, p99 per peer), the share of the alerted trained flows first named in their "
          "own window (lag 0), the next one (lag 1) or later, and the flips (alerted flows "
          "already trained as benign) at $K = 1$ and $K = 2$, as \\%% of the alerted trained "
          "flows; median [min, max] over the analysed runs; a run's value for a role is the "
          "mean over its peers.", "Label delay")

    L = ["# %s: RQ2 and label delays (descriptive, no tests)" % SWEEP_NAME, "",
         "Generated by `python3 results.py rq2 --sweep %s`: %d analysed runs. Every summary "
         "is per topology and peer role: median [min, max] over the runs; a run's value for "
         "a role is the mean over its peers of that role." % (SWEEP_NAME, len(runs)), ""]
    if notes:
        L += ["**Notes:** " + "; ".join(notes) + ".", ""]
    else:
        L += ["**Checks:** in every no-balancing run, the per-flow label counts of every "
              "peer equal the module's comp_inferred_gt.log (DB source slips); every trained "
              "flow is conn or ARP; every run has a flip_latency.json.", ""]
    L += ["## Definitions", "",
          "- **Label quality:** the alert labels of every trained flow "
          "(trained_labels.jsonl) against the ground truth (malicious iff source or "
          "destination is an attacker IP, as in the module), whole run; flows = conn, all "
          "(conn + ARP) or arp. **No-balancing runs only:** in undersampling runs "
          "trained_labels.jsonl holds only the flows kept after undersampling. The labels "
          "do not depend on the cell (the module emits no evidence in the grid).",
          "- **Model against labels:** per cell, the recall of the local / merged model "
          "(window set all; the positives are in the attack windows) minus the recall of the "
          "labels of the same peers before undersampling; cells = repeats averaged. All "
          "flows: every cell (the module's own label counts); conn and ARP alone: "
          "no-balancing cells only (per-flow counts).",
          "- **Ground-truth baseline:** RLHR runs only (gt_baseline); local and gt scored on "
          "the same windows; local_minus_gt < 0 = the alert labels cost the local model.",
          "- **Label delay:** from deferral_eval.py (experiments/<run>/flip_latency.json): "
          "latency = flow end to the first alert naming it, per peer median / p90 / p99; lag "
          "= windows between the flow's window and its first alert (% of the alerted trained "
          "flows); flips at K = 1 / 2 = alerted flows trained as benign with K windows of "
          "label delay (% of the alerted and of all trained flows).", "",
          "## Label quality", "",
          md_table(["topology", "role", "flows", "runs", "precision", "recall"],
                   [[g[0], g[1], g[2], str(len(groups[g])),
                     fmt_range(med_range([v["P"] for v in groups[g]])),
                     fmt_range(med_range([v["R"] for v in groups[g]]))]
                    for g in sorted(groups, key=group_key)]), "",
          "## Training labels: F1 and MCC", "",
          "mean ± SD [variance] over the runs; pooled = counts summed over the runs and the "
          "role's peers. conn / all / arp: no-balancing runs; 'all, every run': every analysed "
          "run, from the module's own label counts (before undersampling).", "",
          md_table(["topology", "role", "flows", "runs", "F1", "F1 pooled", "MCC", "MCC pooled"],
                   [[g[0], g[1], g[2], str(lq_stats[g][0])]
                    + [x for q in ("F1", "MCC") for x in (
                        "%.3f ± %.3f [%.4f]" % lq_stats[g][1][q][:3],
                        "%.3f" % lq_stats[g][1][q][3])]
                    for g in sorted(lq_stats, key=group_key)]), "",
          "## Model against labels (recall)", "",
          md_table(["topology", "role", "flows", "model", "cells", "model higher", "equal",
                    "model lower", "median model - labels"],
                   [list(map(str, r[:8])) + ["%+.3f" % float(r[8])] for r in mv_rows]), "",
          "## Ground-truth baseline (RLHR)", "",
          md_table(["topology", "role", "flows", "windows", "runs", "MCC local", "MCC gt",
                    "MCC local - gt", "R local", "R gt", "R local - gt"],
                   [[g[0], g[1], g[2], g[3], str(len(gt_groups[g]))]
                    + [fmt_range(med_range([r[q][i] for r in gt_groups[g]]))
                       for q in ("MCC", "R") for i in (0, 1, 2)]
                    for g in sorted(gt_groups, key=group_key)]), "",
          "## Label delay", "",
          md_table(["topology", "role", "runs"] + list(DELAY_KEYS),
                   [[g[0], g[1], str(len(dl_groups[g]))]
                    + [fmt_range(med_range([v[q] for v in dl_groups[g]]),
                                 0 if q.endswith("_s") else 1) for q in DELAY_KEYS]
                    for g in sorted(dl_groups, key=group_key)]), "",
          "## Files", "", "| file | what |", "|---|---|",
          "| label_quality_peers.csv / label_quality.csv | per peer counts; summary |",
          "| label_quality_f1_mcc.csv | F1 and MCC of the labels: mean, SD, variance, pooled |",
          "| model_vs_labels_cells.csv / model_vs_labels.csv | per cell; summary |",
          "| gt_baseline_runs.csv / gt_baseline.csv | per run (RLHR); summary |",
          "| label_delay_runs.csv / label_delay.csv | per run and role; summary |"] + [
        "| tex/%s | LaTeX table |" % f for f in written] + [""]
    with open(os.path.join(out, "README.md"), "w") as fh:
        fh.write("\n".join(L))
    return "rq2: %d runs, %d tables%s -> %s" % (len(runs), len(written),
                                                 " (notes: %s)" % "; ".join(notes) if notes
                                                 else "", out)


# ------------------------------------------------------------- run tables --
# `results.py runs --sweep <sweep>`: every run of a sweep (results.jsonl, the
# superseded records included) with its runner ID, start, SLIPS commit and
# status; the settings (constant in the effective config of every analysed
# run, or varied); the repeated cells. results/<sweep>/thesis/runs/.
EXCLUDE_REASONS = {
    "*-llh-*-lr0p05-*": "LLH at lr 0.05: its fc2 ReLUs die in the first attack window",
    "grid-small-*-trust-*": "small trust: one peer, the trust weight stays 1 (plain average)",
    "*-rlhr-*-lr0p05-*": "RLHR at lr 0.05: old model form",
}
STATUS_REASONS = {
    "superseded-leakyfc1": "superseded: old RLHR form (LeakyReLU after fc1), lr 0.05",
    "superseded-deadpeer": "superseded: one strong peer received no flows after window 1; "
                           "rerun under the same name",
    "superseded-pinged": "superseded: an operator check pinged the lab host from an attacker "
                         "container during the baseline (parallel-lane setup); rerun under "
                         "the same name",
}
SETTING_SKIP = ("model_load_path", "model_store_path", "preprocess_load_path",
                "preprocess_store_path", "log_suffix", "create_performance_metrics_log_files",
                "test_log_batch_size", "mode", "validate_on_train", "validation_percentage",
                "training_batch_size", "train_from_scratch", "fl_preset", "aracne",
                "aracne_delay", "action_limit", "profiles", "freeze_on_finish",
                "collect_on_finish", "archive_on_finish", "plots_on_finish", "stop_on_finish",
                "remove_on_finish", "slips_yaml_overrides", "fl_model_class", "fl_merge_rule",
                "fl_balancing", "fl_finetune", "slips_alert_threshold")
SETTING_LABELS = {  # (order, label) of the settings shown in the tables
    "topology_id": (0, "topology"),
    "model_class": (1, "model class"),
    "learning_rate": (2, "learning rate"),
    "merge_rule": (3, "merge rule"),
    "balancing": (4, "class balancing of the training batch"),
    "finetune_head": (5, "fine-tune after local training and after the merge"),
    "local_training_epochs": (6, "local training epochs per window (full-batch Adam steps)"),
    "merge_finetune_epochs": (7, "fine-tune epochs"),
    "finetune_fc_layers": (8, "fine-tune also trains the fc layers (not only the head)"),
    "merge_finetune_adam": (9, "fine-tune Adam state (copy of the local training state)"),
    "merge_head": (10, "share and merge the classifier head"),
    "global_scaler": (11, "pretrained global scaler (security-datasets-for-testing)"),
    "time_window_width": (12, "module window (s)"),
    "min_training_samples": (13, "minimum flows to train (else carried over)"),
    "seed": (14, "model initialisation seed (shared by every peer)"),
    "run_seed": (15, "run seed (peer window offsets, undersampling draw)"),
    "gt_baseline": (16, "ground-truth baseline model trained on the side"),
    "emit_evidence": (17, "module emits SLIPS evidence"),
    "emit_evidence_scope": (18, "flows the evidence is emitted for"),
    "slips_blocking": (19, "SLIPS blocking (-p)"),
    "peer_whitelist": (20, "peer whitelist"),
    "baseline_minutes": (21, "benign baseline (min)"),
    "attack_minutes": (22, "attack phase (min)"),
    "monitor_minutes": (23, "monitoring after the attack (min)"),
}
VALUE_LABELS = {  # config values as the thesis names them
    "random_projection_mlp": "RLH (random_projection_mlp)",
    "simple_mlp": "LLH (simple_mlp)",
    "random_projection_relu_mlp": "RLHR (random_projection_relu_mlp)",
    "average": "avg", "proximity": "prox", "trust_weighted": "trust",
    "distance_weighted": "dist", "undersample": "undersampling",
    "True": "yes", "False": "no",
}
SETTING_DEFAULTS = [  # (label, value): module defaults no run config sets
    ("label delay K (windows until a cell is finalized and trained)", "1 (module default)"),
]


def started_of(env_id):
    """'YYYY-MM-DD HH:MM' (UTC) from a runner env id 'YYYYMMDDHHMMSS-xxxxxx'."""
    m = re.match(r"(\d{4})(\d\d)(\d\d)(\d\d)(\d\d)", env_id or "")
    return "%s-%s-%s %s:%s" % m.groups() if m else ""


def run_settings(run_dir):
    """{key: value} of one run: the module section of the first peer's
    effective config (output/metadata/slips_p2p.yaml) plus the runner's
    experiment_def and topology id (manifest/experiment.json)."""
    import yaml
    out = {}
    for c in sorted(os.listdir(run_dir)) if os.path.isdir(run_dir) else []:
        f = os.path.join(run_dir, c, "output", "metadata", "slips_p2p.yaml")
        if os.path.isfile(f):
            with open(f) as fh:
                out.update((yaml.safe_load(fh) or {}).get("federated_network_module") or {})
            break
    man = os.path.join(run_dir, "manifest", "experiment.json")
    if os.path.isfile(man):
        with open(man) as fh:
            m = json.load(fh)
        out.update(m.get("experiment_def") or {})
        out["topology_id"] = m.get("topology_id")
    return {k: v for k, v in out.items() if k not in SETTING_SKIP}


# The intended grid design, the reference every run is checked against:
# model (learning rate) x topology x merge rule x balancing x fine-tune, r1
# per cell (small: avg and prox only; trust and dist reduce to a plain average
# with one peer), plus the extra repeats of a few small cells.
GRID_MODELS = (("rlh", 0.05), ("llh", 0.01), ("rlhr", 0.015))
GRID_MERGES = {"small": ("avg", "prox"), "medium": STATS_MERGES, "large": STATS_MERGES}
GRID_REPEATS = {  # (model, topology, merge, bal, finetune) -> (repeats beyond r1, purpose)
    ("rlh", "small", "prox", "us", 1): ((2, 3, 4, 5), "variance anchor"),
    ("rlh", "small", "prox", "us", 0): ((2, 3, 4, 5), "variance anchor"),
    ("rlh", "small", "avg", "us", 1): ((2, 3, 4, 5), "noise set (1:1 merge weights)"),
    ("llh", "small", "prox", "us", 1): ((2, 3), "variance anchor"),
    ("llh", "small", "prox", "us", 0): ((2, 3), "variance anchor"),
    ("rlhr", "small", "prox", "us", 1): ((2, 3), "variance anchor"),
    ("rlhr", "small", "prox", "us", 0): ((2, 3), "variance anchor"),
}


def grid_run_name(topology, model, lr, merge, bal, finetune, repeat):
    """The grid run name of one intended run (as sweep_core names it)."""
    return "grid-%s-%s-%s-%s-lr%s-hd-gd-%s-r%d" % (
        topology, model, merge, bal, ("%g" % lr).replace(".", "p"),
        "fc-ac" if finetune else "noft", repeat)


def intended_runs():
    """Every intended grid run, in cell order: dicts with cell_no, the cell's
    settings, repeat, purpose and name."""
    out, cell_no = [], 0
    cells = [(t, m, lr, g, b, f) for t in ("small", "medium", "large") for m, lr in GRID_MODELS
             for g in GRID_MERGES[t] for b in ("us", "nb") for f in (1, 0)]
    cells.sort(key=lambda c: cell_sort((c[0], c[1], c[3], c[4], c[5])))
    for t, m, lr, g, b, f in cells:
        cell_no += 1
        extra, why = GRID_REPEATS.get((m, t, g, b, f), ((), ""))
        for rep in (1,) + tuple(extra):
            out.append(dict(cell_no=cell_no, topology=t, model=m, lr=lr, merge=g, bal=b,
                            finetune=f, repeat=rep,
                            purpose="grid cell" if rep == 1 else why,
                            name=grid_run_name(t, m, lr, g, b, f, rep)))
    return out


# The intended blocking design (experiments/blocking/blocking.sh): one grid
# setting per model (large topology, fine-tune on, as in the grid; rlhr with
# the gt side baseline as in its grid runs), repeats r1-r3, each repeat run
# twice back to back, module evidence off (noev) and on (ev). Launch order:
# repeats outermost, then the cells in this order, the arm order alternating
# per repeat (odd: ev first, even: noev first).
BLOCKING_CELLS = (("rlh", 0.05, "trust", "nb"), ("llh", 0.01, "dist", "us"),
                  ("rlhr", 0.015, "trust", "nb"))
BLOCKING_REPEATS = (1, 2, 3)


def blocking_run_name(model, lr, merge, bal, arm, repeat):
    """The blocking run name of one intended run (as sweep_core names it)."""
    return "blocking-large-%s-%s-%s-lr%s-hd-gd-fc-ac-blk-selfwl-%s-r%d" % (
        model, merge, bal, ("%g" % lr).replace(".", "p"), arm, repeat)


def intended_blocking_runs():
    """Every intended blocking run in cell order (model, noev before ev,
    repeat), as dicts like intended_runs' plus arm and launch_no (the run's
    planned position in blocking.sh's launch order)."""
    launch = {}
    for rep in BLOCKING_REPEATS:
        for m, _, _, _ in BLOCKING_CELLS:
            for arm in (("ev", "noev") if rep % 2 else ("noev", "ev")):
                launch[(m, arm, rep)] = len(launch) + 1
    out = []
    for cell_no, (m, lr, g, b) in enumerate(BLOCKING_CELLS, 1):
        for arm in ("noev", "ev"):
            for rep in BLOCKING_REPEATS:
                out.append(dict(cell_no=cell_no, topology="large", model=m, lr=lr, merge=g,
                                bal=b, finetune=1, arm=arm, repeat=rep,
                                launch_no=launch[(m, arm, rep)],
                                name=blocking_run_name(m, lr, g, b, arm, rep)))
    return out


def analysed_rows(rows, blocking=False):
    """The analysed runs of write_run_tables' rows, sorted by cell (topology,
    model, merge, balancing, fine-tune; blocking: then noev before ev) and
    repeat."""
    return sorted((x for x in rows if x["status"] == "analysed"), key=lambda x: (
        cell_sort((x["topology"], x["model"], x["merge"], x["bal"], x["finetune"]))
        + (({"noev": 0}.get(x["arm"], 1),) if blocking else ()) + (x["repeat"] or 0,)))


def write_run_tables(con, exclude=()):
    """runs.csv / tex/runs.tex (every run), settings.csv / tex/settings.tex
    (fixed vs varied over the analysed runs), repeats.csv / tex/repeats.tex
    (cells run more than once) for the configured sweep."""
    recs = []
    with open(RESULTS_JSONL) as fh:
        for line in fh:
            if line.strip():
                recs.append(json.loads(line))
    in_db = {r[0] for r in con.execute("SELECT name FROM runs")}
    blocking = SWEEP_NAME == "blocking"
    out = os.path.join(OUT, "thesis", "runs")
    tex = os.path.join(out, "tex")
    os.makedirs(tex, exist_ok=True)
    for f in os.listdir(tex):
        if f.endswith(".tex"):
            os.remove(os.path.join(tex, f))
    rows = []
    for r in recs:
        name, st = canonical(r["name"]), r.get("status", "")
        f = parse_name(name)
        if st in STATUS_REASONS:
            status, reason = "superseded", STATUS_REASONS[st]
        elif st != "finished":
            status, reason = st or "unknown", ""
        else:
            hit = next((p for p in exclude if fnmatch.fnmatchcase(name, p)), None)
            status = ("excluded" if hit else "analysed") if name in in_db else "not ingested"
            reason = EXCLUDE_REASONS.get(hit, "") if hit else ""
        arm = (re.search(r"-(ev|evc|noev)-r\d+$", name) or [None, ""])[1]
        rows.append(dict(name=name, runner_id=r.get("env_id", ""),
                         started=started_of(r.get("env_id")),
                         slips_commit=(r.get("slips_commit") or "")[:9], topology=f["topology"],
                         model=f["model"], merge=f["merge"], bal=f["bal"],
                         finetune=0 if f["finetune"] == 0 else 1, lr=f["lr"],
                         repeat=f["repeat"], run_seed=r.get("run_seed", ""), arm=arm,
                         status=status, reason=reason, duration_min=r.get("duration_min", "")))
    rows.sort(key=lambda x: (x["started"], x["name"]))
    cols = ["name", "runner_id", "started", "slips_commit", "topology", "model", "merge", "bal",
            "finetune", "lr", "repeat", "run_seed"] + (["arm"] if blocking else []) + [
        "status", "reason", "duration_min"]
    write_csv(os.path.join(out, "runs.csv"), cols, [[x[c] for c in cols] for x in rows])
    written = []
    key = ("Run names: %s-$\\langle$topology$\\rangle$-$\\langle$model$\\rangle$-"
           "$\\langle$merge rule$\\rangle$-$\\langle$balancing: us = undersampling, nb = none"
           "$\\rangle$-lr$\\langle$rate, p = decimal point$\\rangle$-hd (head shared)-gd (global "
           "scaler)-fc-ac (fine-tune of the fc layers and the head, Adam state copied) or noft (no "
           "fine-tune)%s-r$\\langle$repeat$\\rangle$. Runner ID = the experiment runner's "
           "environment id; start in UTC; SLIPS = the commit of the peer image."
           % (SWEEP_NAME, "-blk-selfwl (SLIPS blocking on, each peer whitelists only its own IP)"
              "-ev / noev (module evidence on / off)" if blocking else ""))
    if blocking:
        brows = sorted(rows, key=lambda x: (MODEL_ORDER.get(x["model"], 9), x["repeat"] or 0,
                                            {"noev": 0}.get(x["arm"], 1)))
        trows = [[tex_level("model", x["model"]), str(x["repeat"]), x["arm"],
                  "\\texttt{%s}" % tex_esc(x["name"]), "\\texttt{%s}" % x["runner_id"],
                  x["started"], "\\texttt{%s}" % x["slips_commit"], x["status"]] for x in brows]
        written.append("runs.tex")
        tex_longtable(os.path.join(tex, "runs.tex"), "runs", "lrl llll l",
                      [" & ".join(["Model", "Rep.", "Arm", "Run", "Runner ID", "Start (UTC)",
                                   "SLIPS", "Status"]) + r" \\"],
                      tex_blank_repeats(trows, 2),
                      "Every blocking run: each cell (model, merge rule, balancing as in the "
                      "grid) runs three times, each repeat once without (noev) and once with "
                      "(ev) the module's evidence, in the large topology. %s" % key,
                      "Blocking runs", "tab:%s-runs" % SWEEP_NAME, landscape=True,
                      size="\\scriptsize")
    else:
        trows = [["\\texttt{%s}" % tex_esc(x["name"]), "\\texttt{%s}" % x["runner_id"],
                  x["started"], "\\texttt{%s}" % x["slips_commit"],
                  x["status"] + (" (%s)" % tex_esc(x["reason"]) if x["reason"] else "")]
                 for x in rows]
        written.append("runs.tex")
        tex_longtable(os.path.join(tex, "runs.tex"), "runs", "llll p{6.5cm}",
                      [" & ".join(["Run", "Runner ID", "Start (UTC)", "SLIPS", "Status"])
                       + r" \\"], trows,
                      "Every %s run in start order, the excluded and superseded runs "
                      "included. %s" % (SWEEP_NAME, key),
                      "Every %s run" % SWEEP_NAME, "tab:%s-runs" % SWEEP_NAME, landscape=True,
                      size="\\scriptsize")

    # -- the analysed runs with their settings ------------------------------------
    arows = analysed_rows(rows, blocking)
    acols = ["topology", "model", "lr", "merge", "bal", "finetune"] + (
        ["arm"] if blocking else []) + ["repeat", "run_seed", "name", "runner_id", "started",
                                       "slips_commit"]
    write_csv(os.path.join(out, "analysed.csv"), acols, [[x[c] for c in acols] for x in arows])
    trows, last = [], None
    for x in arows:
        if last is not None and x["topology"] != last:
            trows.append("\\midrule")
        last = x["topology"]
        trows.append([tex_level("topology", x["topology"]), tex_level("model", x["model"]),
                      "%g" % x["lr"], tex_level("merge", x["merge"]), tex_level("bal", x["bal"]),
                      tex_level("finetune", x["finetune"])]
                     + ([x["arm"]] if blocking else [])
                     + [str(x["repeat"]), "\\texttt{%s}" % x["runner_id"], x["started"][:10],
                        "\\texttt{%s}" % x["slips_commit"]])
    n_desc = 7 if blocking else 6
    written.append("analysed.tex")
    n_cells = len({tuple(x[c] for c in acols[:n_desc]) for x in arows})
    tex_longtable(
        os.path.join(tex, "analysed.tex"), "runs", "l" * n_desc + " r lll",
        [" & ".join(["Topology", "Model", "lr", "Merge", "Bal.", "FT"]
                    + (["Arm"] if blocking else []) + ["Rep.", "Runner ID", "Date", "SLIPS"])
         + r" \\"],
        tex_blank_repeats(trows, n_desc),
        "The %d %s runs used in the analysis (%d %s), one row per run: the settings that vary "
        "between runs (every other setting is the same in every run, Table~\\ref{tab:%s-"
        "settings}), the repeat, the experiment runner's ID and start date (UTC), and the "
        "SLIPS commit of the peer image. %s%s Run names and the excluded and superseded "
        "runs: Table~\\ref{tab:%s-runs}."
        % (len(arows), SWEEP_NAME, n_cells, "cells and arms" if blocking else "cells",
           SWEEP_NAME, TEX_LEGEND, " Arm: noev = the module emits no evidence, ev = it emits "
           "evidence for every flow its merged model flags." if blocking else "", SWEEP_NAME),
        "Analysed %s runs" % SWEEP_NAME, "tab:%s-analysed" % SWEEP_NAME, size="\\scriptsize")

    # -- settings over the analysed runs ----------------------------------------
    used = [x["name"] for x in rows if x["status"] == "analysed"]
    per_key = defaultdict(lambda: defaultdict(int))
    for name in used:
        for k, v in run_settings(os.path.join(RUNS, name)).items():
            per_key[k][json.dumps(v) if isinstance(v, (dict, list)) else str(v)] += 1
    srows = []
    for k in sorted(per_key, key=lambda k: (SETTING_LABELS.get(k, (99,))[0], k)):
        vals_ = per_key[k]
        missing = len(used) - sum(vals_.values())
        kind = "fixed" if len(vals_) == 1 and not missing else "varied"
        txt = ", ".join("%s (%d runs)" % (VALUE_LABELS.get(v, v), n)
                        for v, n in sorted(vals_.items()))
        if kind == "fixed":
            txt = VALUE_LABELS.get(next(iter(vals_)), next(iter(vals_)))
        elif missing:
            txt += ", not set (%d runs)" % missing
        srows.append([k, SETTING_LABELS.get(k, (99, k))[1], kind, txt])
    commits = defaultdict(int)
    for x in rows:
        if x["status"] == "analysed":
            commits[x["slips_commit"]] += 1
    srows.append(["slips_commit", "SLIPS commit of the peer image",
                  "fixed" if len(commits) == 1 else "varied",
                  ", ".join("%s (%d runs)" % (c, n) for c, n in sorted(commits.items()))
                  if len(commits) > 1 else next(iter(commits), "")])
    srows += [["", label, "default", value] for label, value in SETTING_DEFAULTS]
    write_csv(os.path.join(out, "settings.csv"), ["key", "setting", "kind", "value"], srows)
    shown = [r for r in srows if r[0] in SETTING_LABELS or r[0] in ("slips_commit", "")]
    trows = []
    for kind in ("varied", "fixed", "default"):
        sub = [[r[1], tex_esc(r[3])] for r in shown if r[2] == kind]
        if sub:
            if trows:
                trows.append("\\midrule")
            trows.append(["\\multicolumn{2}{l}{\\emph{%s}}" % {
                "varied": "Varied", "fixed": "The same in every run",
                "default": "Module defaults (not set in the configuration)"}[kind]])
            trows += sub
    written.append("settings.tex")
    tex_longtable(os.path.join(tex, "settings.tex"), "runs", "p{7cm} p{8cm}",
                  [" & ".join(["Setting", "Value (runs)"]) + r" \\"], trows,
                  "Settings of the %d analysed %s runs, read from each run's effective "
                  "configuration (the module section of a peer's slips\\_p2p.yaml) and the "
                  "runner's experiment definition." % (len(used), SWEEP_NAME),
                  "Settings of the %s runs" % SWEEP_NAME, "tab:%s-settings" % SWEEP_NAME,
                  size="\\footnotesize")

    # -- repeated cells -------------------------------------------------------------
    cells = defaultdict(list)
    for x in rows:
        if x["status"] == "analysed":
            arm = (x["arm"],) if blocking else ()
            cells[(x["topology"], x["model"], x["merge"], x["bal"], x["finetune"]) + arm].append(x)
    rep_rows = []
    for c in sorted(cells, key=lambda c: cell_sort(c[:5]) + tuple(c[5:])):
        xs = sorted(cells[c], key=lambda x: x["repeat"] or 0)
        if len(xs) > 1:
            rep_rows.append(list(c) + [len(xs), " ".join(str(x["repeat"]) for x in xs),
                                       " ".join(str(x["run_seed"]) for x in xs)])
    write_csv(os.path.join(out, "repeats.csv"),
              ["topology", "model", "merge", "bal", "finetune"] + (["arm"] if blocking else [])
              + ["runs", "repeats", "run_seeds"], rep_rows)
    if rep_rows:
        written.append("repeats.tex")
        trows = [[tex_level("topology", r[0]), tex_level("model", r[1]), tex_level("merge", r[2]),
                  tex_level("bal", r[3]), tex_level("finetune", r[4])]
                 + ([r[5]] if blocking else []) + [str(r[-3]), r[-2], r[-1]] for r in rep_rows]
        n_desc = 6 if blocking else 5
        tex_float(os.path.join(tex, "repeats.tex"), "runs",
                  "l" * n_desc + " rll",
                  [" & ".join(["Topology", "Model", "Merge", "Bal.", "FT"]
                              + (["Arm"] if blocking else []) + ["Runs", "Repeats",
                                                                  "Run seeds"]) + r" \\"],
                  tex_blank_repeats(trows, 4),
                  "Cells run more than once (%s): repeats differ only in the run seed (the "
                  "peers' window offsets and the undersampling draw); the model "
                  "initialisation is the same. Every other analysed cell ran once. %s"
                  % (SWEEP_NAME, TEX_LEGEND), "Repeated %s cells" % SWEEP_NAME,
                  "tab:%s-repeats" % SWEEP_NAME)
    # -- the intended design (grid, blocking): every planned run and its status -------
    check = ""
    plan = (intended_runs() if SWEEP_NAME == "grid"
            else intended_blocking_runs() if blocking else None)
    if plan is not None:
        by_name = {}
        for x in rows:  # the latest record of a name wins (a rerun replaces a superseded run)
            if x["status"] != "superseded" or x["name"] not in by_name:
                by_name[x["name"]] = x
        icols = (["cell_no", "topology", "model", "lr", "merge", "bal", "finetune"]
                 + (["arm", "repeat", "launch_no"] if blocking else ["repeat", "purpose"])
                 + ["name"])
        irows = []
        for i, r in enumerate(plan, 1):
            x = by_name.get(r["name"])
            irows.append([i] + ["%g" % r[c] if c == "lr" else r[c] for c in icols]
                         + [x["status"] if x else "pending", x["runner_id"] if x else "",
                            x["started"] if x else ""])
        write_csv(os.path.join(out, "intended.csv"),
                  ["run_no"] + icols + ["status", "runner_id", "started"], irows)
        names = {r["name"] for r in plan}
        stray = sorted(x["name"] for x in rows if x["status"] == "analysed" and x["name"] not in names)
        cnt = defaultdict(int)
        for r in irows:
            cnt[r[-3]] += 1
        order = ""
        if blocking:  # did the runs start in the planned launch order?
            ran = sorted((by_name[r["name"]]["started"], r["launch_no"]) for r in plan
                         if r["name"] in by_name)
            order = "; launch order %s" % (
                "as planned" if [n for _, n in ran] == sorted(n for _, n in ran)
                else "NOT AS PLANNED")
        check = "; intended %d runs in %d cells (%s)%s%s" % (
            len(irows), max(r["cell_no"] for r in plan),
            ", ".join("%s %d" % kv for kv in sorted(cnt.items())), order,
            "; ANALYSED BUT NOT INTENDED: " + ", ".join(stray) if stray else "")
    st = defaultdict(int)
    for x in rows:
        st[x["status"]] += 1
    return "runs: %d records (%s), %d settings, %d repeated cells%s -> %s" % (
        len(rows), ", ".join("%s %d" % kv for kv in sorted(st.items())), len(srows),
        len(rep_rows), check, out)


# ---------------------------------------------------------------- chapter --
# Tables and figures of the results chapter (the writer's request list of
# 2026-11-24) in results/<sweep>/thesis/chapter/: tables/<id>_brief and
# <id>_full (.csv + .tex; one-form tables: <id>.csv + .tex), figures/<id>.pdf
# and README.md (index, answers, method notes, the snapshot). Every number
# comes from ONE snapshot of results.sqlite (copied under the results lock,
# so a run the chain adds meanwhile cannot split the outputs) plus the
# collected runs. Cell numbers are intended_runs()' cell_no everywhere.
CH_LAST = "last%d" % LAST_N
CH_WSETS = THESIS_WSETS
CH_BRIEF_METRICS = ("P", "R", "F1", "MCC", "FPR")
CH_ROLES = ("strong", "middle", "weak")
CH_TOPOS = ("small", "medium", "large")
CH_MODELS = ("rlh", "llh", "rlhr")
# fixed colours (validated with the dataviz palette checks, white surface, all
# pairs): roles violet / yellow / red, model sources blue / orange / aqua, the
# labels a dashed neutral line. Yellow and aqua are below 3:1 on white, so
# every figure labels its series directly as well.
CH_ROLE_COLOR = {"strong": "#6250d6", "middle": "#eda100", "weak": "#e34948"}
CH_SOURCE_COLOR = {"local": "#2a78d6", "merged": "#eb6834", "gt": "#1baf7a",
                   "labels": "#52514e"}
CH_SOURCE_NAME = {"local": "local", "merged": "merged", "gt": "ground-truth model",
                  "labels": "labels"}
CH_BENIGN, CH_MALICIOUS = "#c9c7bf", "#6e6c66"
CH_LAG_COLOR = ("#b4b2a9", "#7d7b74", "#3d3c39")  # lag 0 / 1 / >= 2 windows (ordinal)
CH_INK, CH_INK2, CH_GRID = "#0b0b0b", "#52514e", "#e1e0d9"
# attack-cycle length per topology: sweep + scan + 45 s hydra per SSH host +
# 60 s pause (attacker script; experiment-setup notes, 2026-11-24)
CH_CYCLE_S = {"small": 201, "medium": 347, "large": 615}
CH_LAT_EDGES = [10 ** (k / 20.0) for k in range(-40, 101)]  # 0.01 s .. 1e5 s
CH_TEX_PKGS = ["booktabs", "longtable", "pdflscape"]
CH_FACTORS = ("model", "merge", "topology", "bal", "finetune")
CH_LEVELS = {"model": CH_MODELS, "merge": STATS_MERGES, "topology": CH_TOPOS,
             "bal": ("us", "nb"), "finetune": (1, 0)}
CH_RULE = {"average": "avg", "proximity": "prox", "trust_weighted": "trust",
           "distance_weighted": "dist"}
CH_LIVE_RE = re.compile(
    r"window_(\d+) \| live seen (\d+) predicted (\d+) no_model (\d+) no_features (\d+) "
    r"bad_msg (\d+) \| compared (\d+) matched (\d+) MISMATCH (\d+) \| gen_race (\d+) "
    r"no_live (\d+) pruned (\d+)")
CH_LIVE_KEYS = ("seen", "predicted", "no_model", "no_features", "bad_msg", "compared",
                "matched", "mismatched", "gen_race", "no_live", "pruned")


def ch_snapshot():
    """Copy results.sqlite to a temporary file while holding the results lock
    (the chain's update waits only for the copy) and return its path."""
    import tempfile
    fd, path = tempfile.mkstemp(prefix="results-snapshot-", suffix=".sqlite")
    os.close(fd)
    with open(os.path.join(OUT, ".lock"), "w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        src, dst = sqlite3.connect(DB), sqlite3.connect(path)
        try:
            src.backup(dst)
        finally:
            src.close()
            dst.close()
    return path


def ch_cache(ch, kind, run, compute):
    """compute() once per run and collected copy (keyed by the runner's env id),
    cached as JSON in chapter/cache/<kind>/<run>.json."""
    d = os.path.join(ch["dir"], "cache", kind)
    os.makedirs(d, exist_ok=True)
    path = os.path.join(d, run + ".json")
    env = read_env_id(os.path.join(RUNS, run))
    if os.path.isfile(path):
        with open(path) as fh:
            got = json.load(fh)
        if got.get("env_id") == env:
            return got["data"]
    data = compute()
    with open(path, "w") as fh:
        json.dump({"env_id": env, "data": data}, fh)
    return data


def ch_peer_outs(run):
    """[(peer id as in the DB, the peer's collected output dir)] of a run."""
    rd = os.path.join(RUNS, run)
    vmap = variant_map(rd)
    out = []
    for container, _ in peer_dirs(rd):
        pid = peer_of(container, vmap)[0]
        if pid:
            out.append((pid, os.path.join(rd, container, "output")))
    return sorted(out)


def ch_sender_pid(sender):
    """A merge sender's P2P name (merging_data.log, weights/*.npz) as a DB
    peer id: medium slips-<n> -> s<n>; small / large names are the same."""
    return re.sub(r"^slips-(\d+)$", r"s\1", sender)


def ch_cell_numbers():
    return {(r["topology"], r["model"], r["merge"], r["bal"], r["finetune"]): r["cell_no"]
            for r in intended_runs()}


def ch_cell_label(c):
    return "%s %s %s %s FT %s" % (c[0], TEX_LEVEL[("model", c[1])], c[2],
                                  TEX_LEVEL[("bal", c[3])], "on" if c[4] else "off")


def ch_mmm(vals):
    """(median, min, max) of the defined values; (None,) * 3 when none."""
    v = [x for x in vals if x is not None and x == x]
    return (statistics.median(v), min(v), max(v)) if v else (None, None, None)


def ch_msd(vals):
    """(mean, SD, min, max, n) of the defined values."""
    v = [x for x in vals if x is not None and x == x]
    if not v:
        return (None, None, None, None, 0)
    return (statistics.mean(v), statistics.stdev(v) if len(v) > 1 else 0.0, min(v), max(v),
            len(v))


def ch_x(x, nd=6):
    """A CSV number ('' when undefined)."""
    if x is None or x != x:
        return ""
    return ("%.*f" % (nd, x)) if isinstance(x, float) else str(x)


def ch_t(x, nd=2, signed=False):
    return tex_num(x, signed, nd)


def ch_tmmm(t, nd=2, signed=False):
    """median over [min, max] in one table cell."""
    if t[0] is None:
        return "--"
    # top-aligned: the median sits on the row's baseline (level with the row
    # labels), the range below it
    return "\\begin{tabular}[t]{@{}c@{}}%s\\\\{\\tiny[%s, %s]}\\end{tabular}" % (
        tex_num(t[0], signed, nd), tex_num(t[1], signed, nd), tex_num(t[2], signed, nd))


def ch_tmsd(t, nd=2, signed=False):
    """mean $\\pm$ SD (t = ch_msd tuple)."""
    if t[0] is None:
        return "--"
    return "%s{\\tiny$\\pm$%.*f}" % (tex_num(t[0], signed, nd), nd, t[1])


def ch_dec(metric):
    return TEX_DECIMALS.get(metric, 2)


def ch_table(ch, tid, variant, csv_head, csv_rows, tex_blocks, what):
    """tables/<tid>[_<variant>].csv + .tex; tex_blocks: the lines of each table
    (one .tex file can hold several, e.g. one per window set)."""
    base = tid + ("_%s" % variant if variant else "")
    write_csv(os.path.join(ch["dir"], "tables", base + ".csv"), csv_head, csv_rows)
    L = tex_header("chapter", CH_TEX_PKGS)
    for b in tex_blocks:
        L += b + [""]
    tex_file(os.path.join(ch["dir"], "tables", base + ".tex"), L)
    ch["index"].append((base, what))


def ch_lt(ch, tid, variant, colspec, head, rows, caption, short, landscape=False,
          size="\\scriptsize", suffix=""):
    """The lines of one chapter longtable, label tab:<sweep>-<tid>-<variant>."""
    label = "tab:%s-%s%s%s" % (SWEEP_NAME, tid, "-" + variant if variant else "", suffix)
    return tex_longtable_lines(colspec, head, rows, caption + " " + ch["stamp"], short,
                               label, landscape, size)


def ch_plt():
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    plt.rcParams.update({
        "font.size": 8, "axes.titlesize": 8.5, "axes.labelsize": 8, "legend.fontsize": 7,
        "xtick.labelsize": 7, "ytick.labelsize": 7, "pdf.fonttype": 42, "ps.fonttype": 42,
        "axes.edgecolor": CH_INK2, "axes.linewidth": 0.6, "xtick.color": CH_INK2,
        "ytick.color": CH_INK2, "axes.labelcolor": CH_INK, "text.color": CH_INK,
        "axes.grid": True, "grid.color": CH_GRID, "grid.linewidth": 0.5,
        "axes.axisbelow": True, "axes.spines.top": False, "axes.spines.right": False,
        "legend.frameon": False, "lines.linewidth": 1.5, "figure.dpi": 150})
    return plt


def ch_savefig(ch, fig, fid, what):
    path = os.path.join(ch["dir"], "figures", fid + ".pdf")
    fig.savefig(path, bbox_inches="tight")
    import matplotlib.pyplot as plt
    plt.close(fig)
    ch["index"].append((fid, what))


# -- A. counts and consistency --------------------------------------------------
def ch_counts(ch, keep, roles):
    """TA1: intended and analysed runs and cells per topology and model, peers
    per run and peer-runs per role."""
    i_runs, i_cells = defaultdict(int), defaultdict(set)
    for r in intended_runs():
        i_runs[(r["topology"], r["model"])] += 1
        i_cells[(r["topology"], r["model"])].add(r["cell_no"])
    a_runs, a_cells, pr = defaultdict(int), defaultdict(set), defaultdict(int)
    for run, c in keep.items():
        a_runs[(c[0], c[1])] += 1
        a_cells[(c[0], c[1])].add(c)
    per_run = {}
    for (run, pid), role in roles.items():
        if run in keep:
            pr[(keep[run][0], keep[run][1], role)] += 1
            per_run.setdefault((keep[run][0], role), set()).add(pid)
    csv_rows, trows = [], []
    for t in CH_TOPOS + ("all",):
        for m in CH_MODELS + ("all",):
            if t == "all" and m != "all":
                continue
            ts = CH_TOPOS if t == "all" else (t,)
            ms = CH_MODELS if m == "all" else (m,)
            ir = sum(i_runs[(a, b)] for a in ts for b in ms)
            ic = sum(len(i_cells[(a, b)]) for a in ts for b in ms)
            ar = sum(a_runs[(a, b)] for a in ts for b in ms)
            ac = sum(len(a_cells[(a, b)]) for a in ts for b in ms)
            peers = [len(per_run.get((t, role), ())) if t != "all" else "" for role in CH_ROLES]
            prs = [sum(pr[(a, b, role)] for a in ts for b in ms) for role in CH_ROLES]
            csv_rows.append([t, m, ir, ar, ir - ar, ic, ac] + peers + prs)
            label = [t if (m == "rlh" or t == "all") else "",
                     "all" if m == "all" else TEX_LEVEL[("model", m)]]
            trows.append(label + [str(x) for x in (ir, ar, ir - ar, ic, ac)]
                         + [str(x) for x in peers] + [str(x) for x in prs])
            if m == "all":
                trows.append("\\midrule")
    head = ["topology", "model", "runs_intended", "runs_analysed", "runs_pending",
            "cells_intended", "cells_analysed", "peers_per_run_strong", "peers_per_run_middle",
            "peers_per_run_weak", "peer_runs_strong", "peer_runs_middle", "peer_runs_weak"]
    th = [" & ".join(["", "", "\\multicolumn{3}{c}{Runs}", "\\multicolumn{2}{c}{Cells}",
                      "\\multicolumn{3}{c}{Peers per run}",
                      "\\multicolumn{3}{c}{Peer-runs}"]) + r" \\ \cmidrule(lr){3-5} "
          r"\cmidrule(lr){6-7} \cmidrule(lr){8-10} \cmidrule(lr){11-13}",
          " & ".join(["Topology", "Model", "int.", "anal.", "pend.", "int.", "anal.", "S", "M",
                      "W", "S", "M", "W"]) + r" \\"]
    block = ch_lt(ch, "TA1", "", "ll rrr rr rrr rrr", th, trows[:-1],
                  "Runs and cells of the grid: intended (the design, Table~\\ref{tab:grid-runs}) "
                  "and analysed, per topology and model; peers per run and peer-runs per role "
                  "(S = strong, M = middle, W = weak). A cell is one combination of topology, "
                  "model, merge rule, balancing and fine-tune; repeats of a cell are averaged.",
                  "Runs and cells", size="\\footnotesize")
    ch_table(ch, "TA1", "", head, csv_rows, [block], "A: runs and cells per topology, model "
             "and role")


def ch_windows(ch, con, keep):
    """TA2: scored windows per peer and run, baseline and attack windows."""
    rows = con.execute(
        "SELECT w.run, w.peer, w.scope, w.window, w.gt_mal, w.pos_from_end FROM window_counts w "
        "WHERE w.source = 'local' AND w.scope IN ('conn', 'all') AND EXISTS (SELECT 1 FROM "
        "window_counts o WHERE o.run = w.run AND o.peer = w.peer AND o.scope = w.scope AND "
        "o.window = w.window AND o.source = 'merged')").fetchall()
    per = defaultdict(list)
    for run, peer, scope, win, mal, pfe in rows:
        if run in keep:
            per[(run, peer, scope)].append((win, mal, pfe))
    agg = defaultdict(lambda: defaultdict(list))
    for (run, peer, scope), ws in per.items():
        if scope != "all":
            continue
        conn = per.get((run, peer, "conn"), [])
        first = min((w for w, mal, _ in ws if mal > 0), default=None)
        a = agg[keep[run][0]]
        a["scored"].append(len(ws))
        a["baseline"].append(sum(1 for w, _, _ in ws if first is None or w < first))
        a["attack_all"].append(sum(1 for _, mal, _ in ws if mal > 0))
        a["attack_conn"].append(sum(1 for _, mal, _ in conn if mal > 0))
        a["last_attack_conn"].append(sum(1 for _, mal, pfe in conn if mal > 0 and pfe <= LAST_N))
    keys = ("scored", "baseline", "attack_all", "attack_conn", "last_attack_conn")
    csv_rows, trows = [], []
    for t in CH_TOPOS:
        a = agg.get(t)
        if not a:
            continue
        st = [ch_mmm(a[k]) for k in keys]
        csv_rows.append([t, len(a["scored"])] + [ch_x(float(x), 1) for s in st for x in s])
        trows.append([t, str(len(a["scored"]))] + [ch_tmmm(s, 0) for s in st])
    head = ["topology", "peer_runs"] + ["%s_%s" % (k, s) for k in keys
                                        for s in ("median", "min", "max")]
    th = [" & ".join(["Topology", "Peer-runs", "Scored", "Baseline", "Attack (all)",
                      "Attack (conn)", "Attack in last %d (conn)" % LAST_N]) + r" \\"]
    block = ch_lt(ch, "TA2", "", "lr rrrrr", th, trows,
                  "Windows per peer and run (5~min each), median [min, max] over the peer-runs: "
                  "scored = windows both the local and the merged model are scored on; baseline "
                  "= scored windows before the first window with malicious flows; attack = "
                  "scored windows with malicious flows (all flows, or conn flows only); the last "
                  "%d windows with malicious conn flows." % LAST_N, "Windows per peer and run",
                  size="\\footnotesize")
    ch_table(ch, "TA2", "", head, csv_rows, [block], "A: scored, baseline and attack windows "
             "per peer and run")


def ch_live(ch, keep):
    """TA3: live_consistency.log summed per model: live (as flows arrive) merged
    predictions against the same flows' end-of-window merged predictions."""
    acc = defaultdict(lambda: defaultdict(int))
    for run in sorted(keep):
        def scan(run=run):
            out = {}
            for pid, po in ch_peer_outs(run):
                path = os.path.join(po, "federated_network_module", "live_consistency.log")
                if not os.path.isfile(path):
                    continue
                c = dict.fromkeys(CH_LIVE_KEYS, 0)
                c["closes"] = c["detail_lines"] = 0
                with open(path, errors="replace") as fh:
                    for line in fh:
                        m = CH_LIVE_RE.match(line)
                        if m:
                            c["closes"] += 1
                            for k, v in zip(CH_LIVE_KEYS, m.groups()[1:]):
                                c[k] += int(v)
                        elif line.startswith("MISMATCH"):
                            c["detail_lines"] += 1
                out[pid] = c
            return out
        for pid, c in ch_cache(ch, "live", run, scan).items():
            for model in (keep[run][1], "all"):
                a = acc[model]
                a["peer_runs"] += 1
                for k, v in c.items():
                    a[k] += v
    keys = ("peer_runs", "closes", "seen", "predicted", "no_model", "compared", "matched",
            "mismatched", "gen_race", "no_live", "pruned", "detail_lines")
    csv_rows, trows = [], []
    for m in CH_MODELS + ("all",):
        a = acc.get(m)
        if not a:
            continue
        agree = 100.0 * a["matched"] / a["compared"] if a["compared"] else None
        csv_rows.append([m] + [a[k] for k in keys] + [ch_x(agree, 4)])
        trows.append(["all" if m == "all" else TEX_LEVEL[("model", m)]]
                     + ["{:,}".format(a[k]).replace(",", "\\,") for k in
                        ("peer_runs", "seen", "compared", "matched", "mismatched", "gen_race",
                         "no_live")] + ["--" if agree is None else "%.2f" % agree])
    tot = acc.get("all", {})
    if tot.get("compared"):
        ch["live_agree"] = "%.4f %% (%d mismatches over %d compared flows)" % (
            100.0 * tot["matched"] / tot["compared"], tot["mismatched"], tot["compared"])
    th = [" & ".join(["Model", "Peer-runs", "Live", "Compared", "Matched", "Mismatched",
                      "Gen.\\ race", "Not live", "Agreement (\\%)"]) + r" \\"]
    block = ch_lt(ch, "TA3", "", "l rrrrrrr r", th, trows,
                  "Live against end-of-window predictions (live\\_consistency.log), summed over "
                  "the peers of every analysed run: live = flows the merged model predicted as "
                  "they arrived; compared = those whose prediction at the window close came from "
                  "the same model generation; gen.\\ race = a training happened in between (not "
                  "compared); not live = flows scored at the close but never seen live. "
                  "Agreement = matched / compared.", "Live against end-of-window predictions",
                  size="\\footnotesize")
    ch_table(ch, "TA3", "", ["model"] + list(keys) + ["agreement_pct"], csv_rows, [block],
             "A: live against end-of-window predictions per model")


# -- B. traffic -----------------------------------------------------------------
def ch_sofar_last(po):
    """Every flow the module read in the run, from the last local row of
    sofar_test.jsonl (it scores the models on all flows read so far):
    {"conn": [flows, malicious], "all": [flows, malicious], "window": w}."""
    path = os.path.join(po, "federated_network_module", "sofar_test.jsonl")
    if not os.path.isfile(path):
        return None
    last = {}
    with open(path) as fh:
        for line in fh:
            if not line.strip():
                continue
            r = json.loads(line)
            if r.get("model") == "local" and (r["scope"] not in last
                                              or r["window"] >= last[r["scope"]][0]):
                last[r["scope"]] = (r["window"], r["flows"], r["gt_mal"])
    if "all" not in last or "conn" not in last:
        return None
    return {"conn": list(last["conn"][1:]), "all": list(last["all"][1:]),
            "window": last["all"][0]}


def ch_sofar(ch, keep):
    return {run: ch_cache(ch, "sofar", run, lambda run=run: {
        pid: ch_sofar_last(po) for pid, po in ch_peer_outs(run)}) for run in sorted(keep)}


def ch_traffic(ch, keep, roles, sofar):
    """TB1: conn flows and ARP records per peer and run, and the malicious share
    of each and of all flows, per topology and role."""
    per = defaultdict(list)
    for run, peers in sofar.items():
        for pid, d in peers.items():
            role = roles.get((run, pid))
            if d and role:
                c, cm = d["conn"]
                a, am = d["all"]
                per[(keep[run][0], role)].append((c, cm, a - c, am - cm))
    csv_rows, trows = [], []
    for t in CH_TOPOS:
        for role in CH_ROLES:
            v = per.get((t, role))
            if not v:
                continue
            cs, ars = ch_msd([float(x[0]) for x in v]), ch_msd([float(x[2]) for x in v])
            sc, sa = sum(x[0] for x in v), sum(x[2] for x in v)
            mc, ma = sum(x[1] for x in v), sum(x[3] for x in v)
            pc, pa, pl = (100.0 * mc / sc if sc else None, 100.0 * ma / sa if sa else None,
                          100.0 * (mc + ma) / (sc + sa) if sc + sa else None)
            share_c = ch_mmm([100.0 * x[1] / x[0] for x in v if x[0]])
            share_a = ch_mmm([100.0 * x[3] / x[2] for x in v if x[2]])
            csv_rows.append([t, role, len(v)] + [ch_x(x, 1) for x in cs[:4] + ars[:4]]
                            + [ch_x(x, 2) for x in (pc, pa, pl) + share_c + share_a])
            trows.append([t if role == "strong" else "", role, str(len(v)),
                          "%s{\\tiny$\\pm$%s}" % ("{:,.0f}".format(cs[0]).replace(",", "\\,"),
                                                  "{:,.0f}".format(cs[1]).replace(",", "\\,")),
                          "%s{\\tiny$\\pm$%s}" % ("{:,.0f}".format(ars[0]).replace(",", "\\,"),
                                                  "{:,.0f}".format(ars[1]).replace(",", "\\,")),
                          "%.1f" % pc, "%.1f" % pa, "%.1f" % pl])
        trows.append("\\midrule")
    head = ["topology", "role", "peer_runs", "conn_mean", "conn_sd", "conn_min", "conn_max",
            "arp_mean", "arp_sd", "arp_min", "arp_max", "malicious_pct_conn",
            "malicious_pct_arp", "malicious_pct_all", "conn_share_median", "conn_share_min",
            "conn_share_max", "arp_share_median", "arp_share_min", "arp_share_max"]
    th = [" & ".join(["", "", "", "", "", "\\multicolumn{3}{c}{Malicious (\\%)}"])
          + r" \\ \cmidrule(lr){6-8}",
          " & ".join(["Topology", "Role", "Peer-runs", "Conn flows", "ARP records", "conn",
                      "ARP", "all"]) + r" \\"]
    block = ch_lt(ch, "TB1", "", "ll r rr rrr", th, tex_blank_repeats(trows[:-1], 1),
                  "Traffic per peer and run: every conn flow and ARP record the FL module read "
                  "(mean $\\pm$ SD over the peer-runs; the last row of sofar\\_test.jsonl), and "
                  "the malicious share (ground truth: the source or destination is an attacker "
                  "IP), pooled over the peer-runs.", "Traffic per peer and run",
                  size="\\footnotesize")
    ch_table(ch, "TB1", "", head, csv_rows, [block], "B: traffic per peer and run (conn, ARP, "
             "malicious shares)")


def ch_flow_times(po, attackers):
    """[(start time, 'conn' | 'arp', malicious)] of every flow in the peer's
    flows.sqlite (conn: table flows; ARP: altflows of flow_type arp)."""
    db = sqlite3.connect("file:%s?mode=ro" % os.path.join(po, "databases", "flows.sqlite"),
                         uri=True)
    out = []
    try:
        for kind, sql in (("conn", "SELECT flow FROM flows"),
                          ("arp", "SELECT flow FROM altflows WHERE flow_type = 'arp'")):
            for (f,) in db.execute(sql):
                try:
                    d = json.loads(f)
                    t = float(d.get("starttime"))
                except (TypeError, ValueError):
                    continue
                out.append((t, kind, d.get("saddr") in attackers or d.get("daddr") in attackers))
    finally:
        db.close()
    return out


def ch_traffic_figure(ch, keep, roles, sofar):
    """FB1: benign and malicious flows per 5 min over a representative run per
    topology (its strong peer; the run whose strong peer read the median number
    of flows), conn and ARP separately, attack start = first attacker flow."""
    plt = ch_plt()
    pick = {}
    for t in CH_TOPOS:
        cand = []
        for run, peers in sofar.items():
            if keep[run][0] != t:
                continue
            strong = sorted(p for p in peers if roles.get((run, p)) == "strong" and peers[p])
            if strong:
                cand.append((peers[strong[0]]["all"][0], run, strong[0]))
        if cand:
            med = statistics.median(x[0] for x in cand)
            pick[t] = min(cand, key=lambda x: (abs(x[0] - med), x[1]))
    if not pick:
        return
    fig, axes = plt.subplots(2, len(pick), figsize=(6.3, 3.6), sharex="col", squeeze=False)
    notes = []
    for j, t in enumerate(t for t in CH_TOPOS if t in pick):
        _, run, pid = pick[t]
        po = dict(ch_peer_outs(run))[pid]
        flows = ch_flow_times(po, run_attackers(os.path.join(RUNS, run)))
        t0 = min(x[0] for x in flows if x[2])
        lo = math.floor((min(x[0] for x in flows) - t0) / 300.0)
        hi = math.ceil((max(x[0] for x in flows) - t0) / 300.0)
        for i, kind in enumerate(("conn", "arp")):
            ben, mal = defaultdict(int), defaultdict(int)
            for ts, k, m in flows:
                if k == kind:
                    b = math.floor((ts - t0) / 300.0)
                    (mal if m else ben)[b] += 1
            xs = list(range(lo, hi))
            mid = [5 * b + 2.5 for b in xs]
            ax = axes[i][j]
            ax.bar(mid, [ben[b] for b in xs], width=4.4, color=CH_BENIGN, label="benign")
            ax.bar(mid, [mal[b] for b in xs], width=4.4, bottom=[ben[b] for b in xs],
                   color=CH_MALICIOUS, label="malicious")
            ax.axvline(0, color=CH_INK, lw=0.8, ls="--", label="attack start")
            ax.set_xticks([x for x in range(-30, 121, 30) if 5 * lo <= x <= 5 * hi])
            if i == 0:
                ax.set_title(t)
            ax.set_ylabel(("conn flows" if kind == "conn" else "ARP records") + " / 5 min"
                          if j == 0 else "")
            ax.grid(axis="x", visible=False)
            if i == 1:
                ax.set_xlabel("minutes since the attack start")
        notes.append("%s: %s, peer %s" % (t, run, pid))
    h, lab = axes[0][0].get_legend_handles_labels()
    fig.legend(h, lab, loc="upper center", ncol=3, bbox_to_anchor=(0.5, 1.04))
    fig.tight_layout()
    ch_savefig(ch, fig, "FB1", "B: benign and malicious flows per 5 min, representative "
               "runs (%s)" % "; ".join(notes))


# -- C. labels ------------------------------------------------------------------
def ch_label_scan(run):
    """Per peer of a run: the alert labels of the trained flows against the
    ground truth (label_counts), whole run per kind and per arrival window."""
    att = run_attackers(os.path.join(RUNS, run))
    out = {}
    for pid, po in ch_peer_outs(run):
        win = {}
        out[pid] = {"total": label_counts(po, att, win), "window": win}
    return out


def ch_delay_scan(run):
    """deferral_eval.eval_peer on every peer's COLLECTED copy (a temporary tree
    links each output dir as <peer>/slips_output, the layout eval_peer reads):
    per peer its row and the histogram of the alert latencies over
    CH_LAT_EDGES (bin 0: below 0.01 s; bin i: edges[i-1] <= x < edges[i])."""
    import bisect
    import tempfile
    import deferral_eval
    out = {}
    with tempfile.TemporaryDirectory(prefix="chapter-defer-") as tmp:
        for pid, po in ch_peer_outs(run):
            fl = os.path.join(po, "federated_network_module")
            if not all(os.path.isfile(os.path.join(fl, f))
                       for f in ("trained_labels.jsonl", "alert_uids.jsonl")):
                continue
            pd = os.path.join(tmp, pid)
            os.makedirs(pd)
            os.symlink(os.path.abspath(po), os.path.join(pd, "slips_output"))
            row, (_, _, lat, _) = deferral_eval.eval_peer(pd, set())
            hist = [0] * (len(CH_LAT_EDGES) + 1)
            for x in lat:
                hist[bisect.bisect_right(CH_LAT_EDGES, x)] += 1
            row["lag_windows_hist"] = {str(k): v for k, v in row["lag_windows_hist"].items()}
            out[pid] = {"row": row, "lat_hist": hist}
    return out


def ch_role_means(per_peer, run, roles):
    """{role: {key: mean over the role's peers}} of {pid: {key: value}}."""
    acc = defaultdict(list)
    for pid, v in per_peer.items():
        role = roles.get((run, pid))
        if role and v is not None:
            acc[role].append(v)
    return {role: {k: statistics.mean(x[k] for x in vs if x.get(k) is not None)
                   for k in vs[0] if any(x.get(k) is not None for x in vs)}
            for role, vs in acc.items()}


def ch_labels(ch, con, keep, roles, lscan):
    """TC1 brief (conn) / full (conn, ARP, all; plus all flows of every run):
    precision, recall, F1, MCC of the alert labels against the ground truth,
    per topology and role, median [min, max] over the runs."""
    vals = defaultdict(list)  # (topology, role, flows) -> [run values]
    for run, peers in lscan.items():
        for k in RQ2_KINDS:
            per = {pid: metrics(*d["total"][k]) for pid, d in peers.items()}
            for role, v in ch_role_means(per, run, roles).items():
                vals[(keep[run][0], role, k)].append(v)
    db = pooled(con, "w.source = 'slips' AND w.scope = 'all'", ["w.run", "w.peer"])
    per_run = defaultdict(dict)
    for (run, pid), c in db.items():
        if run in keep:
            per_run[run][pid] = metrics(*c[3:])
    for run, per in per_run.items():
        for role, v in ch_role_means(per, run, roles).items():
            vals[(keep[run][0], role, "every")].append(v)
    groups = (("conn", "conn flows"), ("arp", "ARP records"), ("all", "all flows"),
              ("every", "all flows, every run"))
    rowkeys = [(t, r) for t in CH_TOPOS for r in CH_ROLES if vals.get((t, r, "conn"))]
    for variant, gs in (("brief", groups[:1]), ("full", groups)):
        csv_rows = []
        for t, r in rowkeys:
            row = [t, r]
            for g, _ in gs:
                v = vals.get((t, r, g), [])
                row.append(len(v))
                for q in LQ_METRICS:
                    row += [ch_x(x) for x in ch_mmm([x[q] for x in v])]
            csv_rows.append(row)
        head = ["topology", "role"] + ["%s_%s" % (g, s) for g, _ in gs for s in
                                       ["runs"] + ["%s_%s" % (q, a) for q in LQ_METRICS
                                                   for a in ("median", "min", "max")]]
        blocks = []
        for g, gname in gs:
            trows = []
            for t, r in rowkeys:
                v = vals.get((t, r, g), [])
                trows.append([t, r, str(len(v))] + [ch_tmmm(ch_mmm([x[q] for x in v]))
                                                    for q in LQ_METRICS])
            th = [" & ".join(["Topology", "Role", "Runs"] + [TEX_METRIC[q] for q in LQ_METRICS])
                  + r" \\"]
            src = ("the no-balancing runs (in undersampling runs the trained-flow log holds "
                   "only the kept flows)" if g != "every" else
                   "every analysed run (the module's own counts before undersampling, "
                   "comp\\_inferred\\_gt.log)")
            blocks.append(ch_lt(ch, "TC1", variant, "ll r rrrr", th,
                                tex_blank_repeats(trows, 1),
                                "Alert labels against the ground truth, %s: precision, recall, "
                                "F$_1$ and MCC over the whole run, median [min, max] over %s; a "
                                "run's value for a role is the mean over its peers of that role."
                                % (gname, src), "Label quality (%s)" % gname,
                                suffix="-" + g if variant == "full" else ""))
        ch_table(ch, "TC1", variant, head, csv_rows, blocks,
                 "C: label quality per topology and role (%s)"
                 % ("conn flows" if variant == "brief" else "conn, ARP, all flows"))
    return vals


def ch_delays(ch, keep, roles, dscan):
    """TC2 brief / full: label delay, lag shares and flips per topology and role
    (no-balancing runs: in undersampling runs the trained flows are a sample);
    TC3: alerts per peer and run (every run)."""
    vals, alerts, us = defaultdict(list), defaultdict(list), defaultdict(list)
    for run, peers in dscan.items():
        per = {pid: delay_values(d["row"]) for pid, d in peers.items()}
        for role, v in ch_role_means(per, run, roles).items():
            (vals if keep[run][3] == "nb" else us)[(keep[run][0], role)].append(v)
        for role, v in ch_role_means({p: {"alerts": d["row"]["alerts"]} for p, d in peers.items()},
                                     run, roles).items():
            alerts[(keep[run][0], role)].append(v["alerts"])
    ch["delay_us_nb"] = (vals, us)
    rowkeys = [(t, r) for t in CH_TOPOS for r in CH_ROLES if vals.get((t, r))]
    brief_keys = ("latency_median_s", "latency_p90_s", "latency_p99_s", "lag0_pct", "lag1_pct",
                  "lag2plus_pct", "flip_k1_pct_trained", "flip_k2_pct_trained")
    for variant, keys in (("brief", brief_keys), ("full", DELAY_KEYS)):
        csv_rows, trows = [], []
        for t, r in rowkeys:
            v = vals[(t, r)]
            st = [ch_mmm([x.get(k) for x in v]) for k in keys]
            csv_rows.append([t, r, len(v)] + [ch_x(x, 3) for s in st for x in s])
            fmt = [ch_t(s[0], 0 if k.startswith("latency") else 1) if variant == "brief" else
                   ch_tmmm(s, 0 if k.startswith("latency") else 1) for k, s in zip(keys, st)]
            trows.append([t, r, str(len(v))] + fmt)
        names = {"latency_median_s": "median", "latency_p90_s": "p90", "latency_p99_s": "p99",
                 "lag0_pct": "0", "lag1_pct": "1", "lag2plus_pct": "$\\geq$2",
                 "flip_k1_pct_trained": "K=1", "flip_k2_pct_trained": "K=2",
                 "flip_k1_pct_alerted": "K=1", "flip_k2_pct_alerted": "K=2"}
        groups = [("Latency (s)", 3), ("Lag (\\% of alerted)", 3)]
        if variant == "full":
            groups += [("Flips (\\% of alerted)", 2), ("Flips (\\% of trained)", 2)]
        else:
            groups += [("Flips (\\% of trained)", 2)]
        col, top, rules = 4, ["", "", ""], []
        for g, n in groups:
            top.append("\\multicolumn{%d}{c}{%s}" % (n, g))
            rules.append("\\cmidrule(lr){%d-%d}" % (col, col + n - 1))
            col += n
        th = [" & ".join(top) + r" \\ " + " ".join(rules),
              " & ".join(["Topology", "Role", "Runs"] + [names[k] for k in keys]) + r" \\"]
        block = ch_lt(ch, "TC2", variant, "ll r " + "r" * len(keys), th,
                      tex_blank_repeats(trows, 1),
                      "Label delay per topology and role, %s over the no-balancing runs (a "
                      "run's value for a role is the mean over its peers). Latency = first alert "
                      "naming a trained flow minus the flow's end; lag = windows between the "
                      "flow's window and that alert (share of the alerted trained flows); flips "
                      "at K = alerted flows the module would have trained as benign with a label "
                      "delay of K windows (the runs used K = 1)."
                      % ("median" if variant == "brief" else "median [min, max]"),
                      "Label delay", landscape=variant == "full")
        ch_table(ch, "TC2", variant, ["topology", "role", "runs"] + [
            "%s_%s" % (k, s) for k in keys for s in ("median", "min", "max")], csv_rows, [block],
            "C: label delay, lag shares and flips per topology and role")
    csv_rows, trows = [], []
    for t in CH_TOPOS:
        for r in CH_ROLES:
            v = alerts.get((t, r))
            if v:
                s, m = ch_mmm(v), ch_msd(v)
                csv_rows.append([t, r, len(v)] + [ch_x(x, 2) for x in s + m[:2]])
                trows.append([t, r, str(len(v)), ch_tmmm(s, 0), ch_tmsd(m, 0)])
    block = ch_lt(ch, "TC3", "", "ll r rr",
                  [" & ".join(["Topology", "Role", "Runs", "Median [min, max]",
                               "Mean $\\pm$ SD"]) + r" \\"], tex_blank_repeats(trows, 1),
                  "Alerts per peer and run (alerts.json), every analysed run; a run's value for "
                  "a role is the mean over its peers of that role.", "Alerts per peer",
                  size="\\footnotesize")
    ch_table(ch, "TC3", "", ["topology", "role", "runs", "median", "min", "max", "mean", "sd"],
             csv_rows, [block], "C: alerts per peer and run")


def ch_delay_figure(ch, keep, roles, dscan):
    """FC1: per topology (column) the lag shares per role (stacked, %), the
    cumulative alert latency per role (log axis; 5 min, 10 min and the attack
    cycle marked) and the flips at K = 1 and K = 2 per role (% of the trained
    flows); no-balancing runs, counts pooled over runs and peers."""
    plt = ch_plt()
    lag, hist, flips = defaultdict(lambda: [0, 0, 0]), {}, defaultdict(lambda: [0, 0, 0])
    for run, peers in dscan.items():
        if keep[run][3] != "nb":
            continue
        for pid, d in peers.items():
            role = roles.get((run, pid))
            if not role:
                continue
            key = (keep[run][0], role)
            for k, v in d["row"]["lag_windows_hist"].items():
                lag[key][min(max(int(k), 0), 2)] += v
            h = hist.setdefault(key, [0] * len(d["lat_hist"]))
            for i, v in enumerate(d["lat_hist"]):
                h[i] += v
            f = flips[key]
            f[0] += d["row"].get("flips_k1", 0)
            f[1] += d["row"].get("flips_k2", 0)
            f[2] += d["row"].get("trained_total", 0)
    topos = [t for t in CH_TOPOS if any(k[0] == t for k in lag)]
    if not topos:
        return
    fig, axes = plt.subplots(3, len(topos), figsize=(6.3, 6.6), squeeze=False)
    for j, t in enumerate(topos):
        rs = [r for r in CH_ROLES if (t, r) in lag]
        ax = axes[0][j]
        bottom = [0.0] * len(rs)
        for i, name in enumerate(("lag 0", "lag 1", "lag $\\geq$2")):
            share = [100.0 * lag[(t, r)][i] / max(1, sum(lag[(t, r)])) for r in rs]
            ax.bar(range(len(rs)), share, bottom=bottom, color=CH_LAG_COLOR[i], width=0.6,
                   label=name, edgecolor="white", linewidth=0.8)
            bottom = [b + s for b, s in zip(bottom, share)]
        ax.set_xticks(range(len(rs)))
        ax.set_xticklabels(rs)
        ax.set_ylim(0, 100)
        ax.set_title(t)
        ax.grid(axis="x", visible=False)
        if j == 0:
            ax.set_ylabel("alerted trained flows (%)")
        ax = axes[1][j]
        for r in rs:
            h = hist[(t, r)]
            tot = float(sum(h))
            cum, ys = 0, []
            for v in h[:-1]:
                cum += v
                ys.append(100.0 * cum / tot if tot else float("nan"))
            ax.step(CH_LAT_EDGES, ys, where="post", color=CH_ROLE_COLOR[r], label=r)
        ax.set_xscale("log")
        ax.set_xlim(1, 1e4)
        ax.set_ylim(0, 100)
        for x, ls, name in ((300, ":", "5 min"), (600, "--", "10 min"),
                            (CH_CYCLE_S[t], "-.", "attack cycle")):
            ax.axvline(x, color=CH_INK2, lw=0.8, ls=ls, label=name)
        if j == 0:
            ax.set_ylabel("alerted flows named by (%)")
        ax.set_xlabel("alert latency (s)")
        ax = axes[2][j]
        top = 0.0
        for i, r in enumerate(rs):
            f = flips[(t, r)]
            for k, (val, alpha) in enumerate(((f[0], 1.0), (f[1], 0.45))):
                y = 100.0 * val / max(1, f[2])
                top = max(top, y)
                ax.bar(i + (k - 0.5) * 0.34, y, width=0.32, color=CH_ROLE_COLOR[r],
                       alpha=alpha, label=("K = 1" if k == 0 else "K = 2") if i == 0 else None)
        ax.set_ylim(0, top * 1.15 if top > 0 else 1.0)
        if top == 0:
            ax.text(0.5, 0.5, "no flips", ha="center", va="center", transform=ax.transAxes,
                    fontsize=7, color=CH_INK2)
        ax.set_xticks(range(len(rs)))
        ax.set_xticklabels(rs)
        ax.grid(axis="x", visible=False)
        if j == 0:
            ax.set_ylabel("flips (% of trained flows)")
    for i in range(3):
        h, lab = axes[i][len(topos) - 1].get_legend_handles_labels()
        axes[i][len(topos) - 1].legend(h, lab, loc="center left", bbox_to_anchor=(1.02, 0.5),
                                       fontsize=6.5)
    fig.tight_layout()
    ch_savefig(ch, fig, "FC1", "C: label delay: lag shares, cumulative alert latency and "
               "flips per role and topology (no-balancing runs)")


# -- shared: cell values ----------------------------------------------------------
def ch_cells(vals, keep, a="local", b="merged"):
    """{(cell, role, wset): {"runs": [(run, a metrics, b metrics)], a: {metric:
    repeat mean}, b: {...}, "gain": {metric: mean of b - a}}} from
    thesis_values (one value per run and role)."""
    acc = defaultdict(list)
    for (run, role, src, ws), mv in vals.items():
        vb = vals.get((run, role, b, ws)) if src == a else None
        if vb is not None:
            acc[(keep[run], role, ws)].append((run, mv, vb))
    out = {}
    for k, lst in acc.items():
        lst.sort(key=lambda x: x[0])
        out[k] = {"runs": lst,
                  a: {m: statistics.mean(x[1][m] for x in lst) for m in THESIS_METRICS},
                  b: {m: statistics.mean(x[2][m] for x in lst) for m in THESIS_METRICS},
                  "gain": {m: statistics.mean(x[2][m] - x[1][m] for x in lst)
                           for m in THESIS_METRICS}}
    return out


def ch_metric_head(metrics_, subs, first, first_cols):
    """Two header lines: the metric names spanning their sub-columns."""
    top, rules, col = [""] * first_cols, [], first_cols + 1
    for m in metrics_:
        top.append("\\multicolumn{%d}{c}{%s}" % (len(subs), TEX_METRIC[m] + (
            "$\\downarrow$" if m in THESIS_LOWER else "")))
        rules.append("\\cmidrule(lr){%d-%d}" % (col, col + len(subs) - 1))
        col += len(subs)
    return [" & ".join(top) + r" \\ " + " ".join(rules),
            " & ".join(first + list(subs) * len(metrics_)) + r" \\"]


def ch_result_tables(ch, tid, rowkeys, rowlabel, first_head, values, a, b, what, caption,
                     short, full_only=False, scope_note="conn flows"):
    """The standard brief / full pair of a results table. values(rowkey, ws,
    quantity, metric) -> a (median, min, max) or (mean, SD, ...) tuple
    (quantity a, b or gain); rowlabel(rowkey) -> the descriptor cells. Brief:
    the last 5 windows, precision, recall, F1, MCC and FPR of a and b plus the
    gain in MCC. Full: one table per window set, all six metrics of a, b and
    the gain. CSVs: the same rows, every statistic."""
    stat = ch["stat"]  # "mmm" (median [min, max]) or "msd" (mean +- SD)
    fmt_t = ch_tmmm if stat == "mmm" else ch_tmsd
    sub_names = ("median", "min", "max") if stat == "mmm" else ("mean", "sd", "min", "max",
                                                                 "n")
    names = {"local": "loc.", "merged": "mer.", "gt": "GT", "gain": "$\\Delta$"}
    variants = ([] if full_only else ["brief"]) + ["full"]
    for variant in variants:
        wsets = (CH_LAST,) if variant == "brief" else CH_WSETS
        cols = ([(q, m) for m in CH_BRIEF_METRICS for q in (a, b)] + [("gain", "MCC")]
                if variant == "brief" else
                [(q, m) for m in THESIS_METRICS for q in (a, b, "gain")])
        csv_head = list(first_head) + ["%s_%s_%s_%s" % (ws, m, q, s) for ws in wsets
                                       for q, m in cols for s in sub_names]
        csv_rows = []
        for rk in rowkeys:
            row = list(rowlabel(rk, csv=True))
            for ws in wsets:
                for q, m in cols:
                    t = values(rk, ws, q, m)
                    row += [ch_x(x) if i < len(t) - 1 or stat == "mmm" else str(x)
                            for i, x in enumerate(t)]
            csv_rows.append(row)
        blocks = []
        # full: each window set in two tables (MCC, F1, precision | recall, FPR,
        # FNR), the same rows, so that 9 value columns fit a landscape page
        parts = ([(None, cols)] if variant == "brief" else
                 [(k, [(q, m) for q, m in cols if m in ms]) for k, ms in
                  (("a", THESIS_METRICS[:3]), ("b", THESIS_METRICS[3:]))])
        for ws in wsets:
            for part, pcols in parts:
                trows = [list(rowlabel(rk)) + [fmt_t(values(rk, ws, q, m), ch_dec(m),
                                                     signed=(q == "gain")) for q, m in pcols]
                         for rk in rowkeys]
                nfirst = len(trows[0]) - len(pcols) if trows else len(first_head)
                if variant == "brief":
                    th = ch_metric_head(CH_BRIEF_METRICS, [names[a], names[b]],
                                        list(first_head[:nfirst]), nfirst)
                    th[0] = th[0].replace(r" \\ ", " & $\\Delta$" + r" \\ ", 1)
                    th[1] = th[1].replace(r" \\", " & MCC" + r" \\")
                else:
                    th = ch_metric_head([m for m in THESIS_METRICS if any(
                        mm == m for _, mm in pcols)], [names[a], names[b], names["gain"]],
                        list(first_head[:nfirst]), nfirst)
                blocks.append(ch_lt(
                    ch, tid, variant, "l" * nfirst + " " + "r" * len(pcols), th,
                    tex_blank_repeats(trows, max(1, nfirst - 1)),
                    "%s %s, %s; %s." % (caption, scope_note, TEX_WSET[ws],
                                        "median [min, max]" if stat == "mmm" else
                                        "mean $\\pm$ SD") + (
                        " $\\Delta$ = %s $-$ %s." % (names[b].rstrip("."), names[a].rstrip("."))
                        if b != "gt" else " $\\Delta$ = GT $-$ local.")
                    + (" Part %d of 2 (metrics)." % (1 if part == "a" else 2) if part else ""),
                    "%s (%s%s)" % (short, TEX_WSET_SHORT[ws], ", part %s" % (
                        1 if part == "a" else 2) if part else ""),
                    landscape=True, size="\\scriptsize",
                    suffix=("-%s-%s" % (ws, part)) if part else ""))
        ch_table(ch, tid, variant, csv_head, csv_rows, blocks, what)


# -- D. variation between runs ----------------------------------------------------
def ch_repeats(ch, cells, cno):
    """TD1 brief / full: per repeated cell and role, mean, SD and range over the
    repeats of local, merged and the gain (conn flows)."""
    rep = sorted({(c, role) for (c, role, ws), d in cells.items() if len(d["runs"]) > 1},
                 key=lambda x: (cell_sort(x[0]), VARIANT_ORDER.get(x[1], 9)))
    if not rep:
        return rep

    def values(rk, ws, q, m):
        d = cells.get((rk[0], rk[1], ws))
        if not d:
            return (None, None, None, None, 0)
        i = {"local": 1, "merged": 2}.get(q)
        v = ([x[i][m] for x in d["runs"]] if i else
             [x[2][m] - x[1][m] for x in d["runs"]])
        return ch_msd(v)

    def rowlabel(rk, csv=False):
        n = len(cells[(rk[0], rk[1], CH_LAST)]["runs"])
        if csv:
            return [cno.get(rk[0], ""), ch_cell_label(rk[0]), rk[1], n]
        return [str(cno.get(rk[0], "")), ch_cell_label(rk[0]), rk[1], str(n)]
    ch["stat"] = "msd"
    ch_result_tables(ch, "TD1", rep, rowlabel, ["Cell", "Setting", "Role", "Runs"], values,
                     "local", "merged", "D: repeated cells, mean / SD / range over repeats",
                     "Repeated cells: local and merged model and the gain over the repeats "
                     "(range in the CSV),", "Repeated cells")
    return rep


def ch_one_run(ch, cells, rep, cno):
    """TD2 brief / full: is one run enough? Per role, the SD of the gain between
    repeats against the median |gain| over all cells and the median |difference
    in gain| between the levels of each factor (matched cells)."""
    roles_rep = [r for r in CH_ROLES if any(x[1] == r for x in rep)]
    rows_b, rows_f = [], []
    for role in roles_rep:
        for ws in CH_WSETS:
            for m in THESIS_METRICS:
                sds = [statistics.stdev([x[2][m] - x[1][m] for x in
                                         cells[(c, r, ws)]["runs"]])
                       for c, r in rep if r == role and (c, r, ws) in cells]
                gains = {c: d["gain"][m] for (c, r, w), d in cells.items()
                         if r == role and w == ws}
                small = [abs(v) for c, v in gains.items() if c[0] == "small"]
                fac = []
                for f in CH_FACTORS:
                    i = STATS_AXES.index(f)
                    diffs = [abs(gains[c] - gains[c2]) for c in gains for c2 in gains
                             if c[i] != c2[i] and c[:i] + c[i + 1:] == c2[:i] + c2[i + 1:]
                             and CH_LEVELS[f].index(c[i]) < CH_LEVELS[f].index(c2[i])]
                    fac.append((statistics.median(diffs) if diffs else None, len(diffs)))
                med_abs = statistics.median(abs(v) for v in gains.values()) if gains else None
                row = [role, ws, m, len(sds), ch_x(statistics.median(sds) if sds else None),
                       ch_x(max(sds) if sds else None), len(gains), ch_x(med_abs), len(small),
                       ch_x(statistics.median(small) if small else None)]
                for v, n in fac:
                    row += [ch_x(v), n]
                rows_f.append(row)
                if ws == CH_LAST and m == "MCC":
                    rows_b.append(row)
    head = ["role", "window_set", "metric", "repeated_cells", "repeat_sd_median",
            "repeat_sd_max", "cells", "median_abs_gain", "small_cells",
            "median_abs_gain_small"] + [x for f in CH_FACTORS for x in
                                        ("median_abs_diff_%s" % f, "pairs_%s" % f)]
    for variant, rows in (("brief", rows_b), ("full", rows_f)):
        trows = []
        for r in rows:
            fmtd = lambda s: "--" if s == "" else "%.3f" % float(s)
            trows.append(([r[0]] if variant == "brief" else
                          [r[0], TEX_WSET_SHORT[r[1]], TEX_METRIC[r[2]]])
                         + [str(r[3]), "%s [%s]" % (fmtd(r[4]), fmtd(r[5])), fmtd(r[7]),
                            fmtd(r[9])] + [fmtd(r[10 + 2 * k]) for k in range(len(CH_FACTORS))])
        nd = 1 if variant == "brief" else 3
        top = [""] * (nd + 4) + ["\\multicolumn{%d}{c}{Median $|$difference in gain$|$ "
                                 "between levels of}" % len(CH_FACTORS)]
        th = [" & ".join(top) + r" \\ \cmidrule(lr){%d-%d}" % (nd + 5, nd + 4 + len(CH_FACTORS)),
              " & ".join((["Role"] if variant == "brief" else ["Role", "Windows", "Metric"])
                         + ["Rep.\\ cells", "Repeat SD (median [max])", "Med.\\ $|$gain$|$",
                            "small"] + [TEX_AXIS[f].lower() for f in CH_FACTORS]) + r" \\"]
        block = ch_lt(ch, "TD2", variant, "l" * nd + " r rrr" + " r" * len(CH_FACTORS), th,
                      tex_blank_repeats(trows, nd - 1) if nd > 1 else trows,
                      "Is one run enough? Per role: the standard deviation of the gain between "
                      "the repeats of a cell (median and maximum over the repeated cells, all "
                      "small) against the median absolute gain over all cells (and over the "
                      "small cells) and the median absolute difference in gain between two "
                      "levels of a factor over cells equal in every other setting; conn flows%s."
                      % (", the gain in MCC over the last %d windows" % LAST_N
                         if variant == "brief" else ""), "Repeat variation against effects",
                      landscape=variant == "full", size="\\scriptsize")
        ch_table(ch, "TD2", variant, head, rows, [block],
                 "D: is one run enough (repeat SD against gains and factor differences)")


def ch_repeat_figure(ch, cells, rep, cno):
    """FD1: per repeated cell, the repeats' gain in MCC (last 5 windows, conn)
    as points with their mean, next to every cell's gain of the role."""
    plt = ch_plt()
    roles_rep = [r for r in CH_ROLES if any(x[1] == r for x in rep)]
    if not roles_rep:
        return
    fig, axes = plt.subplots(1, len(roles_rep), figsize=(6.3, 3.0), sharey=True, squeeze=False)
    for j, role in enumerate(roles_rep):
        ax = axes[0][j]
        cs = [c for c, r in rep if r == role]
        for i, c in enumerate(cs):
            g = [x[2]["MCC"] - x[1]["MCC"] for x in cells[(c, role, CH_LAST)]["runs"]]
            off = [(k - (len(g) - 1) / 2.0) * 0.09 for k in range(len(g))]
            ax.scatter([i + o for o in off], g, s=14, color=CH_ROLE_COLOR[role], zorder=3,
                       edgecolor="white", linewidth=0.5)
            ax.plot([i - 0.25, i + 0.25], [statistics.mean(g)] * 2, color=CH_INK, lw=1)
        allg = sorted(d["gain"]["MCC"] for (c, r, w), d in cells.items()
                      if r == role and w == CH_LAST)
        x0 = len(cs) + 0.6
        off = [((k * 7919) % 100 / 100.0 - 0.5) * 0.5 for k in range(len(allg))]
        ax.scatter([x0 + o for o in off], allg, s=6, color=CH_INK2, alpha=0.5, zorder=2,
                   linewidth=0)
        q = statistics.quantiles(allg, n=4) if len(allg) > 1 else allg * 3
        ax.plot([x0 - 0.3, x0 + 0.3], [statistics.median(allg)] * 2, color=CH_INK, lw=1)
        ax.add_patch(plt.Rectangle((x0 - 0.3, q[0]), 0.6, q[2] - q[0], fill=False,
                                   edgecolor=CH_INK, lw=0.6))
        ax.axhline(0, color=CH_INK2, lw=0.6)
        ax.set_xticks(list(range(len(cs))) + [x0])
        ax.set_xticklabels(["%s\n%s %s\n%s FT %s" % (
            cno.get(c, ""), TEX_LEVEL[("model", c[1])], c[2], c[3], "on" if c[4] else "off")
            for c in cs] + ["all\ncells"], fontsize=6)
        ax.set_title(role)
        ax.grid(axis="x", visible=False)
        if j == 0:
            ax.set_ylabel("gain in MCC, last %d windows" % LAST_N)
    fig.tight_layout()
    ch_savefig(ch, fig, "FD1", "D: gain of each repeat per repeated cell against all cells' "
               "gains (MCC, last 5 windows, conn)")


# -- E. the weak peer ---------------------------------------------------------------
def ch_weak(ch, cells_conn, cells_all, keep):
    """TE1 brief / full (conn) and TE2 full (all flows): the weak peer's local,
    merged and gain per topology and model, median [min, max] over cells."""
    ch["stat"] = "mmm"
    for tid, cells, full_only, note in (("TE1", cells_conn, False, "conn flows"),
                                        ("TE2", cells_all, True, "all flows")):
        rowkeys = [(t, m) for t in CH_TOPOS for m in CH_MODELS
                   if any(c[0] == t and c[1] == m and r == "weak" for (c, r, w) in cells)]

        def values(rk, ws, q, m, cells=cells):
            return ch_mmm([d[q][m] for (c, r, w), d in cells.items()
                           if r == "weak" and w == ws and c[0] == rk[0] and c[1] == rk[1]])

        def rowlabel(rk, csv=False, cells=cells):
            n = len({c for (c, r, w) in cells if r == "weak" and c[0] == rk[0]
                     and c[1] == rk[1]})
            return ([rk[0], rk[1], n] if csv else
                    [rk[0], TEX_LEVEL[("model", rk[1])], str(n)])
        ch_result_tables(ch, tid, rowkeys, rowlabel, ["Topology", "Model", "Cells"], values,
                         "local", "merged", "E: weak peer per topology and model (%s)" % note,
                         "Weak peer: local and merged model and the gain per topology and "
                         "model, over the cells,", "Weak peer", full_only=full_only,
                         scope_note=note)


def ch_weak_figure(ch, con, keep, roles, lscan):
    """FE1_<topology>: the weak peer's MCC per window (conn flows) over the run,
    windows counted from the first attack window, median over the cells and
    the interquartile band, local against merged, plus the ground-truth model
    (RLHR cells) and the alert labels (no-balancing runs, per arrival window)."""
    plt = ch_plt()
    rows = con.execute(
        "SELECT w.run, w.peer, w.source, w.scope, w.window, w.gt_mal, w.tp, w.fp, w.tn, w.fn "
        "FROM window_counts w JOIN peers p ON p.run = w.run AND p.peer = w.peer "
        "WHERE p.variant = 'weak' AND w.source IN ('local', 'merged', 'gt')").fetchall()
    first = {}
    for run, peer, src, scope, win, mal, *_ in rows:
        if src == "local" and scope == "all" and mal > 0 and run in keep:
            first[(run, peer)] = min(first.get((run, peer), win), win)
    per_cell = defaultdict(lambda: defaultdict(list))  # (cell, src) -> x -> [run values]
    for run, peer, src, scope, win, mal, tp, fp, tn, fn in rows:
        if scope != "conn" or (run, peer) not in first:
            continue
        mcc = metrics(tp, fp, tn, fn)["MCC"] if mal > 0 else float("nan")
        per_cell[(keep[run], src)][win - first[(run, peer)]].append(mcc)
    lab = defaultdict(list)  # (topology, x) -> run values
    for run, peers in lscan.items():
        for pid, d in peers.items():
            if roles.get((run, pid)) != "weak" or (run, pid) not in first:
                continue
            for key, c in d["window"].items():
                kind, w = key.split(":")
                if kind == "conn" and w not in ("None", ""):
                    v = metrics(*c)["MCC"] if c[0] + c[3] > 0 else float("nan")
                    lab[(keep[run][0], int(w) - first[(run, pid)])].append(v)
    for t in CH_TOPOS:
        series = {}
        for src in ("local", "merged", "gt"):
            byx = defaultdict(list)
            for (c, s), xs in per_cell.items():
                if c[0] == t and s == src:
                    for x, v in xs.items():
                        v = [y for y in v if y == y]
                        if v:
                            byx[x].append(statistics.mean(v))
            pts = sorted((x, vs) for x, vs in byx.items() if len(vs) >= 3)
            if pts:
                series[src] = pts
        lp = sorted((x, [y for y in v if y == y]) for (tt, x), v in lab.items() if tt == t)
        lp = [(x, v) for x, v in lp if len(v) >= 3]
        if lp:
            series["labels"] = lp
        if "local" not in series:
            continue
        fig, ax = plt.subplots(figsize=(6.3, 3.0))
        lo = min(min(x for x, _ in s) for s in series.values())
        hi = max(max(x for x, _ in s) for s in series.values())
        ends = []  # (y, x, name): line-end labels, spread apart below
        for src in ("local", "merged", "gt", "labels"):
            if src not in series:
                continue
            got = dict(series[src])
            xs = list(range(min(got), max(got) + 1))  # NaN where undefined: the line breaks
            med = [statistics.median(got[x]) if x in got else float("nan") for x in xs]
            q = [statistics.quantiles(got[x], n=4) if x in got else [float("nan")] * 3
                 for x in xs]
            col = CH_SOURCE_COLOR[src]
            ncell = max(len(v) for v in got.values())
            name = "%s (%d %s)" % (CH_SOURCE_NAME[src], ncell,
                                   "no-balancing runs" if src == "labels" else "cells")
            if src == "labels":
                ax.plot(xs, med, color=col, ls="--", lw=1.2, marker="o", ms=2.5, label=name)
            else:
                ax.fill_between(xs, [a[0] for a in q], [a[2] for a in q], color=col,
                                alpha=0.15, linewidth=0)
                ax.plot(xs, med, color=col, marker="o", ms=2.5, label=name)
            last = max(x for x in xs if med[x - xs[0]] == med[x - xs[0]])
            ends.append([med[last - xs[0]], last, CH_SOURCE_NAME[src]])
        ends.sort()
        for i in range(1, len(ends)):
            ends[i][0] = max(ends[i][0], ends[i - 1][0] + 0.07)
        for y, x, name in ends:
            ax.text(x + 0.3, y, name, color=CH_INK, fontsize=6.5, va="center")
        ax.axvline(-0.5, color=CH_INK, lw=0.8, ls="--")
        ax.text(-0.4, 1.02, "attack start", fontsize=6.5, va="bottom")
        ax.set_ylim(-0.2, 1.05)
        ax.set_xlabel("windows (5 min) since the first attack window")
        ax.set_ylabel("weak peer MCC (conn)")
        ax.set_title("%s topology" % t)
        ax.legend(loc="upper center", bbox_to_anchor=(0.5, -0.2), ncol=2, fontsize=6.5)
        ax.set_xlim(min(lo, -1) - 0.5, hi + 3.5)
        fig.tight_layout()
        ch_savefig(ch, fig, "FE1_%s" % t, "E: weak peer MCC per window, %s (median and IQR "
                   "over cells; labels and the ground-truth model)" % t)


# -- F. all roles -------------------------------------------------------------------
def ch_tp(p):
    """A p-value for LaTeX ('--' when not tested)."""
    if p is None or p != p:
        return "--"
    return "$<$0.001" if p < 0.001 else ("%.3f" % p if p < 0.01 else "%.2f" % p)


def ch_sig(t):
    return "" if t["p"] != t["p"] else (1 if t["p_holm"] < ALPHA else 0)


def ch_better(m, v):
    """Is a gain v an improvement (FPR, FNR: lower is better)?"""
    return v < -1e-9 if m in THESIS_LOWER else v > 1e-9


def ch_order(t):
    return (CH_WSETS.index(t["wset"]), THESIS_METRICS.index(t["metric"]))


def ch_gain_tests(ch, tests):
    """TF1 (gain_overall per role) and TF2 (role_pair per model), brief (MCC and
    F1, last 5 windows) and full (every metric and window set); conn flows."""
    for tid, fam, key, what in (
            ("TF1", "gain_overall", lambda t: VARIANT_ORDER.get(t["role"], 9),
             "F: does federation help, per role (gain_overall)"),
            ("TF2", "role_pair", lambda t: MODEL_ORDER.get(t["label"], 9),
             "F: RQ3, weak gain - strong gain per model (role_pair)")):
        rows = sorted((t for t in tests if t["family"] == fam),
                      key=lambda t: (key(t),) + ch_order(t))
        for variant in ("brief", "full"):
            sel = [t for t in rows if variant == "full" or (
                t["wset"] == CH_LAST and t["metric"] in ("MCC", "F1"))]
            if variant == "brief":
                sel.sort(key=lambda t: (key(t), ("MCC", "F1").index(t["metric"])))
            csv_rows, trows = [], []
            for t in sel:
                if fam == "gain_overall":
                    imp = ((t["n_neg"], t["n_zero"], t["n_pos"]) if t["metric"] in THESIS_LOWER
                           else (t["n_pos"], t["n_zero"], t["n_neg"]))
                    lead = [t["role"]]
                    extra = []
                else:
                    imp = (t["n_pos"], t["n_zero"], t["n_neg"])
                    lead = [t["label"]]
                    m_ = re.search(r"weak (\S+), strong (\S+)", t["detail"])
                    extra = [float(m_.group(1)), float(m_.group(2))] if m_ else [None, None]
                csv_rows.append(lead + [t["wset"], t["metric"], t["n"]] + [ch_x(x) for x in extra]
                                + [ch_x(t["median"])] + list(imp)
                                + [ch_x(t["effect"]), ch_x(t["p"]), ch_x(t["p_holm"]),
                                   ch_sig(t), t["status"]])
                d = ch_dec(t["metric"])
                trows.append(([lead[0] if fam == "gain_overall" else TEX_LEVEL[("model",
                                                                                lead[0])]]
                              + ([] if variant == "brief" else [TEX_WSET_SHORT[t["wset"]]])
                              + [TEX_METRIC[t["metric"]] + ("$\\downarrow$" if t["metric"]
                                                            in THESIS_LOWER else ""),
                                 str(t["n"])]
                              + [ch_t(x, d, True) for x in extra]
                              + [ch_t(t["median"], d, True), "%d / %d / %d" % imp,
                                 ch_t(t["effect"], 2, True), ch_tp(t["p"]), ch_tp(t["p_holm"]),
                                 tex_mark(t)]))
            lead_name = "role" if fam == "gain_overall" else "model"
            head = [lead_name, "window_set", "metric", "cells"] + (
                ["median_gain_weak", "median_gain_strong", "median_diff"]
                if fam == "role_pair" else ["median_gain"]) + (
                ["improve", "equal", "worse"] if fam == "gain_overall" else
                ["weak_higher", "equal", "weak_lower"]) + [
                "rank_biserial_r", "p", "p_holm", "significant", "status"]
            nd = 2 if variant == "brief" else 3
            th = [" & ".join([lead_name.capitalize()] + ([] if variant == "brief" else
                                                         ["Windows"])
                             + ["Metric", "Cells"]
                             + (["Weak", "Strong", "Median diff."] if fam == "role_pair"
                                else ["Median gain"])
                             + (["Impr./equal/worse"] if fam == "gain_overall" else
                                ["Weak higher/equal/lower"])
                             + ["$r$", "$p$", "Holm $p$", ""]) + r" \\"]
            cap = ("Does federation help? Per role, the gain (merged $-$ local) of every cell "
                   "against 0: Wilcoxon signed-rank, two-sided, Holm over the %d metric $\\times$"
                   " window-set tests of a role; improve = merged better (for FPR and FNR: "
                   "lower); $r$ = matched-pairs rank-biserial correlation of the gain (+1 = "
                   "merged higher in every cell)." % (len(THESIS_METRICS) * len(CH_WSETS))
                   if fam == "gain_overall" else
                   "RQ3: does the weak peer gain more than the strong one? Per model, per cell "
                   "the weak peer's gain minus the strong peer's gain, Wilcoxon signed-rank "
                   "against 0, two-sided, Holm over the %d metric $\\times$ window-set tests of "
                   "a model; weak / strong = median gain of the role over the same cells."
                   % (len(THESIS_METRICS) * len(CH_WSETS)))
            block = ch_lt(ch, tid, variant, "l" * nd + " r " + "r" * (
                3 if fam == "role_pair" else 1) + " c rrrl", th,
                tex_blank_repeats(trows, nd - 1),
                cap + " Conn flows%s. %s" % (", the last %d windows" % LAST_N
                                             if variant == "brief" else "", TEX_MARKS),
                "Federation gain per role" if fam == "gain_overall" else
                "Weak against strong gain", size="\\scriptsize")
            ch_table(ch, tid, variant, head, csv_rows, [block], what)


def ch_all_roles(ch, cells, cno):
    """TF3 brief (MCC, last 5) / full (every metric and window set): per model
    and topology, the cells in which every role's gain is an improvement."""
    out_b, out_f = [], []
    for ws in CH_WSETS:
        for m in THESIS_METRICS:
            for model in CH_MODELS:
                for t in CH_TOPOS:
                    cs = sorted({c for (c, r, w) in cells if w == ws and c[0] == t
                                 and c[1] == model}, key=cell_sort)
                    if not cs:
                        continue
                    good = [c for c in cs if all(ch_better(m, cells[(c, r, ws)]["gain"][m])
                                                 for r in CH_ROLES if (c, r, ws) in cells)]
                    row = [model, t, ws, m, len(cs), len(good),
                           " ".join(str(cno.get(c, "")) for c in good)]
                    out_f.append(row)
                    if ws == CH_LAST and m == "MCC":
                        out_b.append(row)
    for variant, rows in (("brief", out_b), ("full", out_f)):
        trows = [[TEX_LEVEL[("model", r[0])], r[1]] + ([] if variant == "brief" else
                                                       [TEX_WSET_SHORT[r[2]], TEX_METRIC[r[3]]])
                 + ["%d / %d" % (r[5], r[4]), r[6] or "--"] for r in rows]
        nd = 2 if variant == "brief" else 4
        block = ch_lt(ch, "TF3", variant, "l" * nd + " r p{8cm}",
                      [" & ".join(["Model", "Topology"] + ([] if variant == "brief" else
                                                           ["Windows", "Metric"])
                                  + ["Cells", "Cell numbers"]) + r" \\"],
                      tex_blank_repeats(trows, nd - 1),
                      "Cells in which every role improves with federation (the merged model "
                      "better than the local one for each role of the cell; FPR, FNR: lower), "
                      "per model and topology%s; conn flows; cell numbers as in "
                      "Table~\\ref{tab:grid-runs}." % (
                          ", MCC over the last %d windows" % LAST_N if variant == "brief"
                          else ""), "Cells where every role gains", size="\\footnotesize")
        ch_table(ch, "TF3", variant, ["model", "topology", "window_set", "metric", "cells",
                                      "cells_every_role_improves", "cell_numbers"], rows,
                 [block], "F: cells in which every role's gain is an improvement")


# -- G. settings --------------------------------------------------------------------
def ch_factors(ch, cells, tests):
    """TG1 brief (MCC, last 5) / full: per role, factor and level the median
    merged value and the median gain over the level's cells, with the factor's
    test (Friedman + Kendall's W for model, merge rule, topology; Wilcoxon +
    rank-biserial r for balancing and fine-tune); TG2 full: every pairwise test."""
    test = {}
    for t in tests:
        if t["family"] == "axis_friedman" or (t["family"] == "axis_pair"
                                              and t["axis"] in ("bal", "finetune")):
            test[(t["quantity"], t["role"], t["wset"], t["metric"], t["axis"])] = t
    rows_f = []
    for role in CH_ROLES:
        for ws in CH_WSETS:
            for m in THESIS_METRICS:
                for f in CH_FACTORS:
                    i = STATS_AXES.index(f)
                    tm = test.get(("merged", role, ws, m, f))
                    tg = test.get(("gain", role, ws, m, f))
                    for lv in CH_LEVELS[f]:
                        sel = [d for (c, r, w), d in cells.items()
                               if r == role and w == ws and c[i] == lv]
                        if not sel:
                            continue
                        row = [role, ws, m, f, lv, len(sel),
                               ch_x(statistics.median(d["merged"][m] for d in sel)),
                               ch_x(statistics.median(d["gain"][m] for d in sel))]
                        for t in (tm, tg):
                            row += ([t["family"].replace("axis_", ""), t["n"], ch_x(t["effect"]),
                                     t["effect_name"], ch_x(t["p"]), ch_x(t["p_holm"]), ch_sig(t)]
                                    if t else [""] * 7)
                        rows_f.append(row)
    head = ["role", "window_set", "metric", "factor", "level", "cells", "median_merged",
            "median_gain"] + ["%s_%s" % (q, s) for q in ("merged", "gain") for s in (
                "test", "n", "effect", "effect_name", "p", "p_holm", "significant")]
    rows_b = [r for r in rows_f if r[1] == CH_LAST and r[2] == "MCC"]
    for variant, rows in (("brief", rows_b), ("full", rows_f)):
        trows, prev = [], None
        for r in rows:
            lead = [r[0]] + ([] if variant == "brief" else [TEX_WSET_SHORT[r[1]],
                                                           TEX_METRIC[r[2]]])
            first = (r[0], r[1], r[2], r[3]) != prev
            prev = (r[0], r[1], r[2], r[3])
            d = ch_dec(r[2])

            def tcell(k):
                if not first or not r[8 + 7 * k]:
                    return ["", ""]
                eff = "W" if r[11 + 7 * k] == "Kendall W" else "r"
                return ["%s = %s" % (eff, ch_t(float(r[10 + 7 * k]), 2, eff == "r"))
                        if r[10 + 7 * k] != "" else "--",
                        ch_tp(float(r[12 + 7 * k]) if r[12 + 7 * k] != "" else None)
                        + ("$^{*}$" if r[14 + 7 * k] == 1 else "")]
            trows.append(lead + [TEX_AXIS[r[3]] if first else "", tex_level(r[3], r[4]),
                                 str(r[5]), ch_t(float(r[6]), d), ch_t(float(r[7]), d, True)]
                         + tcell(0) + tcell(1))
        nd = 1 if variant == "brief" else 3
        th = [" & ".join([""] * (nd + 5) + ["\\multicolumn{2}{c}{Merged}",
                                            "\\multicolumn{2}{c}{Gain}"])
              + r" \\ \cmidrule(lr){%d-%d} \cmidrule(lr){%d-%d}" % (nd + 6, nd + 7, nd + 8,
                                                                  nd + 9),
              " & ".join((["Role"] if variant == "brief" else ["Role", "Windows", "Metric"])
                         + ["Factor", "Level", "Cells", "Merged", "Gain", "Effect",
                            "Holm $p$", "Effect", "Holm $p$"]) + r" \\"]
        block = ch_lt(ch, "TG1", variant, "l" * nd + " ll r rr lr lr", th,
                      tex_blank_repeats(trows, nd),
                      "Effect of each setting, per role%s: the median merged value and the "
                      "median gain over the cells of each level, and the factor's test on the "
                      "merged model and on the gain: Friedman over cells equal in every other "
                      "setting (Kendall's $W$) for model, merge rule and topology (topology: "
                      "average and proximity cells, the merge rules small has); Wilcoxon "
                      "signed-rank (under $-$ none, on $-$ off; rank-biserial $r$) for balancing "
                      "and fine-tune. Holm as in the thesis tests. Conn flows. %s" % (
                          ", MCC over the last %d windows" % LAST_N if variant == "brief"
                          else "", TEX_MARKS), "Effect of the settings",
                      landscape=variant == "full", size="\\scriptsize")
        ch_table(ch, "TG1", variant, head, rows, [block],
                 "G: effect of each factor per role (median merged and gain per level, tests)")
    pairs = sorted((t for t in tests if t["family"] == "axis_pair"),
                   key=lambda t: (THESIS_QUANTITIES.index(t["quantity"]),
                                  VARIANT_ORDER.get(t["role"], 9)) + ch_order(t)
                   + (STATS_AXES.index(t["axis"]), t["label"]))
    csv_rows = [[t["quantity"], t["role"], t["wset"], t["metric"], t["axis"], t["label"],
                 t["n"], ch_x(t["median"]), t["n_pos"], t["n_zero"], t["n_neg"],
                 ch_x(t["effect"]), ch_x(t["p"]), ch_x(t["p_holm"]), ch_sig(t), t["status"]]
                for t in pairs]
    trows = [[t["quantity"], t["role"], TEX_WSET_SHORT[t["wset"]], TEX_METRIC[t["metric"]],
              TEX_AXIS[t["axis"]], tex_esc(t["label"].replace("us", "under").replace(
                  "nb", "none")), str(t["n"]), ch_t(t["median"], ch_dec(t["metric"]), True),
              "%d/%d/%d" % (t["n_pos"], t["n_zero"], t["n_neg"]), ch_t(t["effect"], 2, True),
              ch_tp(t["p"]), ch_tp(t["p_holm"]), tex_mark(t)]
             for t in pairs if t["quantity"] in ("merged", "gain")
             and t["metric"] in THESIS_MAIN_METRICS]
    block = ch_lt(ch, "TG2", "full", "lllll l r rrr rrl",
                  [" & ".join(["Quantity", "Role", "Windows", "Metric", "Factor", "A $-$ B",
                               "Pairs", "Median", "+/0/$-$", "$r$", "$p$", "Holm $p$", ""])
                   + r" \\"], tex_blank_repeats(trows, 5),
                  "Pairwise comparisons of the levels of each setting: A $-$ B over cells equal "
                  "in every other setting, Wilcoxon signed-rank, two-sided, Holm over the "
                  "comparisons per quantity, role, window set and metric. LaTeX: the merged "
                  "model and the gain, MCC and F$_1$; the CSV has every quantity (local too) "
                  "and metric. Conn flows. %s" % TEX_MARKS, "Pairwise setting comparisons",
                  size="\\scriptsize")
    ch_table(ch, "TG2", "full", ["quantity", "role", "window_set", "metric", "factor",
                                 "a_minus_b", "pairs", "median", "n_pos", "n_zero", "n_neg",
                                 "rank_biserial_r", "p", "p_holm", "significant", "status"],
             csv_rows, [block], "G: every pairwise setting comparison")


def ch_heatmap(ch, cells):
    """FG1: median gain in MCC (last 5 windows, conn) per model x merge rule,
    one panel per topology, one row per role; diverging scale around 0."""
    from matplotlib.colors import LinearSegmentedColormap
    plt = ch_plt()
    cmap = LinearSegmentedColormap.from_list("gain", ["#e34948", "#f0efec", "#2a78d6"])
    grid = {}
    for role in CH_ROLES:
        for t in CH_TOPOS:
            for mi, model in enumerate(CH_MODELS):
                for gi, g in enumerate(STATS_MERGES):
                    v = [d["gain"]["MCC"] for (c, r, w), d in cells.items()
                         if r == role and w == CH_LAST and c[0] == t and c[1] == model
                         and c[2] == g]
                    if v:
                        grid[(role, t, mi, gi)] = (statistics.median(v), len(v))
    if not grid:
        return
    vmax = max(abs(v[0]) for v in grid.values()) or 1.0
    fig, axes = plt.subplots(len(CH_ROLES), len(CH_TOPOS), figsize=(6.3, 6.0), squeeze=False)
    im = None
    for i, role in enumerate(CH_ROLES):
        for j, t in enumerate(CH_TOPOS):
            ax = axes[i][j]
            mat = [[grid.get((role, t, mi, gi), (float("nan"), 0))[0]
                    for gi in range(len(STATS_MERGES))] for mi in range(len(CH_MODELS))]
            ax.grid(False)
            if not any(v == v for row in mat for v in row):
                ax.axis("off")
                ax.text(0.5, 0.5, "no %s peer" % role, ha="center", va="center",
                        transform=ax.transAxes, fontsize=7, color=CH_INK2)
                continue
            im = ax.imshow(mat, cmap=cmap, vmin=-vmax, vmax=vmax, aspect="auto")
            for mi in range(len(CH_MODELS)):
                for gi in range(len(STATS_MERGES)):
                    v = mat[mi][gi]
                    ax.text(gi, mi, "%+.2f" % v if v == v else "--", ha="center",
                            va="center", fontsize=6.5, color=CH_INK)
            ax.set_xticks(range(len(STATS_MERGES)))
            ax.set_xticklabels(STATS_MERGES)
            ax.set_yticks(range(len(CH_MODELS)))
            ax.set_yticklabels([TEX_LEVEL[("model", m)] for m in CH_MODELS])
            ax.spines[:].set_visible(False)
            ax.tick_params(length=0)
            if i == 0:
                ax.set_title(t)
            if j == 0:
                ax.set_ylabel(role)
    fig.tight_layout(rect=(0, 0, 0.92, 1))
    if im is not None:
        cax = fig.add_axes((0.93, 0.25, 0.015, 0.5))
        cb = fig.colorbar(im, cax=cax)
        cb.set_label("median gain in MCC, last %d windows" % LAST_N, fontsize=7)
        cb.outline.set_visible(False)
    ch_savefig(ch, fig, "FG1", "G: median gain in MCC per model x merge rule, per topology "
               "and role (median over balancing x fine-tune cells)")


def ch_merge_weights(rule, own, peers, trust):
    """The module's merge weights (federated_network_module.weights_<rule>) over
    the flat shared vectors: {"own": w, sender: w}. proximity: the module merges
    per tensor; this is its one-flat-vector form (the module's own summary)."""
    import numpy as np
    if rule == "average" or not peers:
        n = 1 + len(peers)
        return {c: 1.0 / n for c in ["own"] + list(peers)}
    if rule == "trust_weighted":
        w = {"own": 1.0}
        for p in peers:
            w[p] = max(0.0, min(1.0, float(trust.get(p, 1.0))))
        s = sum(w.values())
        return {c: v / s for c, v in w.items()}
    if rule == "distance_weighted":
        d = {p: float(np.linalg.norm(v - own)) for p, v in peers.items()}
        s = sum(d.values())
        if s <= 1e-12:
            n = 1 + len(peers)
            return {c: 1.0 / n for c in ["own"] + list(peers)}
        return dict({"own": 0.5}, **{p: 0.5 * x / s for p, x in d.items()})
    if rule == "proximity":
        vecs = dict({"own": own}, **peers)
        ids = list(vecs)
        pd_ = [float(np.linalg.norm(vecs[a] - vecs[b])) for i, a in enumerate(ids)
               for b in ids[i + 1:]]
        sigma = float(np.median(pd_)) if pd_ else 0.0
        if sigma <= 1e-12:
            return {c: 1.0 / len(ids) for c in ids}
        k = {c: math.exp(-float(np.linalg.norm(vecs[c] - own)) ** 2 / (2 * sigma * sigma))
             for c in ids}
        s = sum(k.values())
        return {c: v / s for c, v in k.items()}
    raise ValueError(rule)


MERGE_BLOCK_RE = re.compile(r"--- merge_(\d+) \|")
MERGE_TRUST_RE = re.compile(r"peer=(\S+) \|.*\| trust=([\d.]+)")


def ch_merge_scan(run, rule):
    """Per peer and merge: the merge weights recomputed from weights/merge_*.npz
    (own, merged and every sender's flat shared vector) with the module's rule,
    the trust the merge used (merging_data.log) and the relative residual
    |merged - sum w v| / |merged - own| (0 = the weights reproduce the merge)."""
    import numpy as np
    out = {}
    for pid, po in ch_peer_outs(run):
        fl = os.path.join(po, "federated_network_module")
        trust, cur = {}, None
        path = os.path.join(fl, "merging_data.log")
        if os.path.isfile(path):
            with open(path, errors="replace") as fh:
                for line in fh:
                    m = MERGE_BLOCK_RE.match(line)
                    if m:
                        cur = int(m.group(1))
                        trust[cur] = {}
                        continue
                    m = MERGE_TRUST_RE.search(line)
                    if m and cur is not None:
                        trust[cur][m.group(1)] = float(m.group(2))
        merges = []
        wdir = os.path.join(fl, "weights")
        for f in sorted(os.listdir(wdir)) if os.path.isdir(wdir) else []:
            m = re.match(r"merge_(\d+)\.npz$", f)
            if not m:
                continue
            z = np.load(os.path.join(wdir, f))
            own, merged = z["own"].astype(np.float64), z["merged"].astype(np.float64)
            peers = {k[5:]: z[k].astype(np.float64) for k in z.files if k.startswith("peer_")}
            k = int(m.group(1))
            w = ch_merge_weights(rule, own, peers, trust.get(k, {}))
            rec = w["own"] * own + sum(w[p] * v for p, v in peers.items())
            den = float(np.linalg.norm(merged - own))
            merges.append({"merge": k, "w": w, "trust": trust.get(k, {}),
                           "residual": float(np.linalg.norm(merged - rec)) / den
                           if den > 1e-12 else 0.0})
        out[pid] = merges
    return out


def ch_merge_tables(ch, keep, roles, mscan):
    """TG3: median merge coefficient of the own model and of one sender of each
    role, and the summed share of each sender role, per topology, merge rule and
    receiving role; TG4: the trust the trust-weighted merges used, per receiving
    and sending role."""
    coef = defaultdict(lambda: defaultdict(list))
    tr = defaultdict(list)
    resid = defaultdict(list)
    for run, peers in mscan.items():
        t, g = keep[run][0], keep[run][2]
        for pid, merges in peers.items():
            rr = roles.get((run, pid))
            if not rr:
                continue
            for mg in merges:
                key = (t, g, rr)
                coef[key]["own"].append(mg["w"]["own"])
                share = defaultdict(float)
                for s, w in mg["w"].items():
                    if s == "own":
                        continue
                    sr = roles.get((run, ch_sender_pid(s)), "?")
                    coef[key]["one_" + sr].append(w)
                    share[sr] += w
                for sr, w in share.items():
                    coef[key]["sum_" + sr].append(w)
                coef[key]["n_senders"].append(len(mg["w"]) - 1)
                resid[g].append(mg["residual"])
                if g == "trust":
                    for s, v in mg["trust"].items():
                        tr[(t, rr, roles.get((run, ch_sender_pid(s)), "?"))].append(v)
    ch["merge_residual"] = {g: ch_mmm(v) for g, v in resid.items()}
    cols = ["own"] + ["one_" + r for r in CH_ROLES] + ["sum_" + r for r in CH_ROLES]
    csv_rows, trows = [], []
    for t in CH_TOPOS:
        for g in STATS_MERGES:
            for rr in CH_ROLES:
                d = coef.get((t, g, rr))
                if not d:
                    continue
                st = [ch_mmm(d.get(c, [])) for c in cols]
                csv_rows.append([t, g, rr, len(d["own"]),
                                 ch_x(statistics.median(d["n_senders"]), 1)]
                                + [ch_x(x, 4) for s in st for x in s])
                trows.append([t, g, rr, str(len(d["own"])),
                              "%g" % statistics.median(d["n_senders"])]
                             + [ch_t(s[0], 2) for s in st])
            if any(k[0] == t and k[1] == g for k in coef):
                trows.append("\\midrule")
    th = [" & ".join([""] * 6 + ["\\multicolumn{3}{c}{One sender of role}",
                                 "\\multicolumn{3}{c}{All senders of role}"])
          + r" \\ \cmidrule(lr){7-9} \cmidrule(lr){10-12}",
          " & ".join(["Topology", "Merge", "Receiver", "Merges", "Senders", "Own"]
                     + ["S", "M", "W"] * 2) + r" \\"]
    block = ch_lt(ch, "TG3", "", "lll rr r rrr rrr", th,
                  tex_blank_repeats([r for r in trows[:-1]], 2),
                  "Merge coefficients, median over the merges of every analysed run: the "
                  "weight of the receiver's own model, of one sender of each role, and the "
                  "summed weight of all senders of a role (S = strong, M = middle, W = weak), "
                  "recomputed with the module's rule from the shared vectors each merge saved "
                  "(weights/merge\\_*.npz; trust: the trust in merging\\_data.log). Proximity "
                  "merges per tensor; its coefficients here are the module's one-vector form.",
                  "Merge coefficients", size="\\scriptsize")
    ch_table(ch, "TG3", "", ["topology", "merge", "receiver_role", "merges",
                             "senders_median"] + ["%s_%s" % (c, s) for c in cols
                                                  for s in ("median", "min", "max")],
             csv_rows, [block], "G: merge coefficients of the own model and each sender role")
    csv_rows, trows = [], []
    for t in CH_TOPOS:
        for rr in CH_ROLES:
            for sr in CH_ROLES:
                v = tr.get((t, rr, sr))
                if v:
                    s = ch_mmm(v)
                    csv_rows.append([t, rr, sr, len(v)] + [ch_x(x, 4) for x in s])
                    trows.append([t, rr, sr, str(len(v)), ch_tmmm(s)])
    block = ch_lt(ch, "TG4", "", "lll r r",
                  [" & ".join(["Topology", "Receiver", "Sender", "Merges", "Trust"]) + r" \\"],
                  tex_blank_repeats(trows, 2),
                  "Trust a receiving peer gave a sending peer in the trust-weighted merges "
                  "(merging\\_data.log: the clamped P2P trust the merge weights by), median "
                  "[min, max] over the merges.", "Trust between roles", size="\\footnotesize")
    ch_table(ch, "TG4", "", ["topology", "receiver_role", "sender_role", "merges", "median",
                             "min", "max"], csv_rows, [block],
             "G: trust per pair of roles in the trust-weighted merges")


# -- H. models against labels ----------------------------------------------------------
def ch_models_vs_labels(ch, con, keep, roles, lscan, cells_by_scope):
    """TH1 brief (conn) / full (conn, ARP, all): per topology and role, the share
    of cells whose local / merged recall exceeds the recall of their labels, the
    median difference and the models' precision and FPR; whole run."""
    lab = defaultdict(dict)  # flows -> (run, role) -> recall
    for run, peers in lscan.items():
        for k in ("conn", "arp"):
            per = {pid: metrics(*d["total"][k]) for pid, d in peers.items()}
            for role, v in ch_role_means(per, run, roles).items():
                lab[k][(run, role)] = v["R"]
    db = pooled(con, "w.source = 'slips' AND w.scope = 'all'", ["w.run", "w.peer"])
    per_run = defaultdict(dict)
    for (run, pid), c in db.items():
        if run in keep:
            per_run[run][pid] = metrics(*c[3:])
    for run, per in per_run.items():
        for role, v in ch_role_means(per, run, roles).items():
            lab["all"][(run, role)] = v["R"]
    res = defaultdict(lambda: defaultdict(list))  # (t, role, flows, src) -> key -> values
    for flows in ("conn", "arp", "all"):
        for (c, role, ws), d in cells_by_scope[flows].items():
            if ws != "all":
                continue
            labs = [lab[flows].get((run, role)) for run, _, _ in d["runs"]]
            labs = [x for x in labs if x is not None]
            if not labs:
                continue
            lr_ = statistics.mean(labs)
            for src in ("local", "merged"):
                r = res[(c[0], role, flows, src)]
                r["diff"].append(d[src]["R"] - lr_)
                r["P"].append(d[src]["P"])
                r["FPR"].append(d[src]["FPR"])
    rowkeys = [(t, r) for t in CH_TOPOS for r in CH_ROLES if (t, r, "conn", "local") in res]
    for variant, fl in (("brief", ("conn",)), ("full", ("conn", "arp", "all"))):
        csv_rows, blocks = [], []
        for t, r in rowkeys:
            row = [t, r]
            for flows in fl:
                for src in ("local", "merged"):
                    d = res.get((t, r, flows, src), {})
                    df = d.get("diff", [])
                    row += [len(df), ch_x(100.0 * sum(x > 1e-9 for x in df) / len(df)
                                          if df else None, 1)]
                    row += [ch_x(x) for x in (ch_mmm(df) + ch_mmm(d.get("P", []))[:1]
                                              + ch_mmm(d.get("FPR", []))[:1])]
            csv_rows.append(row)
        for flows in fl:
            trows = []
            for t, r in rowkeys:
                cellsrow = [t, r]
                for src in ("local", "merged"):
                    d = res.get((t, r, flows, src), {})
                    df = d.get("diff", [])
                    cellsrow += [str(len(df)),
                                 "%.0f" % (100.0 * sum(x > 1e-9 for x in df) / len(df))
                                 if df else "--",
                                 ch_t(statistics.median(df), 2, True) if df else "--",
                                 ch_t(ch_mmm(d.get("P", []))[0]),
                                 ch_t(ch_mmm(d.get("FPR", []))[0], 3)]
                trows.append(cellsrow)
            th = [" & ".join(["", "", "\\multicolumn{5}{c}{Local}",
                              "\\multicolumn{5}{c}{Merged}"])
                  + r" \\ \cmidrule(lr){3-7} \cmidrule(lr){8-12}",
                  " & ".join(["Topology", "Role"] + ["Cells", "R $>$ labels (\\%)",
                                                     "$\\Delta$R", "Prec.", "FPR"] * 2)
                  + r" \\"]
            note = ("no-balancing cells (per-flow labels)" if flows != "all" else
                    "every cell (the module's own label counts)")
            blocks.append(ch_lt(ch, "TH1", variant, "ll rrrrr rrrrr", th,
                                tex_blank_repeats(trows, 1),
                                "Models against their own training labels, %s, whole run: the "
                                "share of cells in which the model's recall exceeds the recall "
                                "of the peer's alert labels, the median difference in recall "
                                "(model $-$ labels) and the models' median precision and FPR; "
                                "%s." % ({"conn": "conn flows", "arp": "ARP records",
                                          "all": "all flows"}[flows], note),
                                "Models against labels (%s)" % flows, size="\\scriptsize",
                                suffix="-" + flows if variant == "full" else ""))
        ch_table(ch, "TH1", variant, ["topology", "role"] + [
            "%s_%s_%s" % (f, s, x) for f in fl for s in ("local", "merged") for x in (
                "cells", "pct_recall_above_labels", "recall_diff_median", "recall_diff_min",
                "recall_diff_max", "precision_median", "fpr_median")], csv_rows, blocks,
            "H: models against their labels (recall, precision, FPR)")


def ch_gt_baseline(ch, cells_gt_conn, cells_gt_all):
    """TH2 brief / full (conn) and TH3 full (all flows): the local model against
    the ground-truth model (RLHR, gt_baseline) per topology and role."""
    ch["stat"] = "mmm"
    for tid, cells, full_only, note in (("TH2", cells_gt_conn, False, "conn flows"),
                                        ("TH3", cells_gt_all, True, "all flows")):
        rowkeys = [(t, r) for t in CH_TOPOS for r in CH_ROLES
                   if any(c[0] == t and rr == r for (c, rr, w) in cells)]

        def values(rk, ws, q, m, cells=cells):
            return ch_mmm([d[q][m] for (c, r, w), d in cells.items()
                           if r == rk[1] and w == ws and c[0] == rk[0]])

        def rowlabel(rk, csv=False, cells=cells):
            n = len({c for (c, r, w) in cells if r == rk[1] and c[0] == rk[0]})
            return [rk[0], rk[1], n] if csv else [rk[0], rk[1], str(n)]
        ch_result_tables(ch, tid, rowkeys, rowlabel, ["Topology", "Role", "Cells"], values,
                         "local", "gt", "H: local against the ground-truth model (%s)" % note,
                         "Ground-truth baseline (RLHR): the local model (alert labels) and the "
                         "same model trained on ground-truth labels, over the cells,",
                         "Ground-truth baseline", full_only=full_only, scope_note=note)


# -- README -------------------------------------------------------------------------
def ch_readme(ch, keep, excluded, lab_vals):
    """chapter/README.md: snapshot, index, answers to the request list, notes."""
    n_int = len(intended_runs())
    pending = n_int - len(keep)
    L = ["# %s: results-chapter tables and figures" % SWEEP_NAME, "",
         "Generated by `python3 results.py chapter --sweep %s`. Do not edit; rerun." % SWEEP_NAME,
         "",
         "## Snapshot", "",
         "- **%d analysed runs in %d cells** (intended: %d runs in 120 cells; %d not run "
         "yet). Every table and figure here comes from ONE copy of results.sqlite taken "
         "under the results lock, so all of them count the same runs." % (
             len(keep), ch["cells"], n_int, pending),
         "- Excluded (outside the design): %s." % (", ".join(excluded) or "none"),
         "- Earlier exports were written at different moments while the RLHR runs were "
         "landing: thesis/conn, all, arp and rq2 from 113 runs (before the first two "
         "medium RLHR runs), thesis/runs and the inventory's traffic query from 115 (medium "
         "34 peer-runs per role), the inventory's run counts from 116 (after the third "
         "medium RLHR run: medium 35). The final regeneration rewrites every export from "
         "the 140 runs.", "",
         "## Conventions", "",
         "- Brief = the last %d windows; precision, recall, F1, MCC, FPR of the two models "
         "plus the gain in MCC. Full = every window set (attack, last %d, all) and all six "
         "metrics; one LaTeX table per window set in the full .tex, with the brief's rows. "
         "Test tables (TF, TG) and TD2: the full version adds one row per window set and "
         "metric; the brief rows keep their labels." % (LAST_N, LAST_N),
         "- Cells: topology x model x merge rule x balancing x fine-tune; cell numbers = "
         "`cell_no` of thesis/runs/intended.csv. Repeats of a cell are averaged; a run's "
         "value for a role is the mean over its peers of that role (large: 3 strong, 3 "
         "middle, 1 weak).",
         "- Conn flows unless a table says otherwise. Gain = merged - local; ground-truth "
         "baseline: Delta = GT model - local.",
         "- Colours (every figure): roles strong #6250d6, middle #eda100, weak #e34948; "
         "sources local #2a78d6, merged #eb6834, ground-truth model #1baf7a, labels #52514e "
         "(dashed); benign / malicious traffic light / dark grey; lag 0 / 1 / >=2 grey "
         "ramp. Validated for colour-vision deficiency (all pairs) on white.", "",
         "## Files", "", "| file | content |", "|---|---|"]
    for base, what in ch["index"]:
        kind = "figures/%s.pdf" % base if base.startswith("F") else "tables/%s.csv/.tex" % base
        L.append("| %s | %s |" % (kind, what))
    vals_nb, vals_us = ch.get("delay_us_nb", ({}, {}))

    def med_of(d, key):
        v = [x.get(key) for vs in d.values() for x in vs if x.get(key) is not None]
        return statistics.median(v) if v else float("nan")
    every = [statistics.median(x["MCC"] for x in v) for (t, r, k), v in lab_vals.items()
             if k == "every"]
    nb_all = [statistics.median(x["MCC"] for x in v) for (t, r, k), v in lab_vals.items()
              if k == "all"]
    L += ["", "## Answers", "",
          "- **sofar_test.jsonl** (A): at every training close, the local and the merged "
          "model are scored on EVERY flow the module has read so far (raw features, "
          "ground truth), all flows and conn flows separately; one row per model and "
          "scope with flows, gt_mal, gt_ben, tp, fp, tn, fn. It includes the flows the "
          "models trained on (optimistic by design) and is not used for any metric here; "
          "its last row gives each peer's total traffic (TB1).",
          "- **live_consistency.log** (A, TA3): a flow's merged-model prediction made live "
          "(as it arrives) against its end-of-window prediction by the same model "
          "generation. Agreement is %s in every analysed run; a mismatch would be a "
          "module bug and is logged with the flow." % ch.get("live_agree", "see TA3"),
          "- **Label quality from comp_inferred_gt.log** (C): only for ALL flows. The log "
          "has per window the label-vs-ground-truth counts of every flow, without the "
          "conn / ARP split, so TC1's 'all flows, every run' uses every analysed run. Per "
          "flow kind the labels come from trained_labels.jsonl, which in undersampling runs "
          "holds only the kept flows: conn and ARP use the no-balancing runs. The labels do "
          "not depend on the cell (the module emits no evidence in the grid), so these runs "
          "are a fair sample: median label MCC over the topology x role rows, all flows, "
          "no-balancing runs %.3f against every run %.3f." % (
              statistics.median(nb_all) if nb_all else float("nan"),
              statistics.median(every) if every else float("nan")),
          "- **Label delay from no-balancing runs** (C, TC2, FC1): the delay analysis follows "
          "the trained flows, and undersampling drops benign-labelled flows, among them "
          "the later flips, so undersampling runs under-count flips. Median flips at K = 1 "
          "(%% of trained flows): no-balancing %.2f, undersampling %.2f; median lag-0 "
          "share: %.1f against %.1f." % (
              med_of(vals_nb, "flip_k1_pct_trained"), med_of(vals_us, "flip_k1_pct_trained"),
              med_of(vals_nb, "lag0_pct"), med_of(vals_us, "lag0_pct")),
          "- **Extra repeats of medium and large cells** (D, optional): not run (decided "
          "2026-11-24: no new runs after the RLHR completion runs). Repeat variation is "
          "therefore measured in the small topology only (TD1, TD2, FD1).",
          "- **Merge coefficients** (G, TG3): recomputed with the module's rule from the "
          "vectors each merge saved. Relative residual |merged - sum w v| / |merged - own|, "
          "median [min, max] per rule: %s (0 = the weights reproduce the merge; proximity "
          "merges per tensor, its coefficients are the one-vector form)." % "; ".join(
              "%s %s" % (g, fmt_range(ch["merge_residual"][g], 4))
              for g in STATS_MERGES if g in ch.get("merge_residual", {})),
          "", "## Method notes", "",
          "- Window indices: the model streams (local, merged, ground-truth model) index a "
          "flow by the window it arrived in; comp_inferred_gt.log indexes the same flows one "
          "window later (labels finalized K = 1 window after). Per-window label curves "
          "(FE1) use trained_labels.jsonl's arrival window, so all curves share one axis.",
          "- Attack start: FB1 = the first flow touching an attacker IP (exact per run); "
          "FE1 = windows counted from each peer's first window with malicious flows, which "
          "also removes the per-repeat window offsets (run seed). The runner's attack phase "
          "starts about 290 s (deploy) + 30 min after the run start; it falls in that window "
          "in every run that recorded its phases (blocking runs).",
          "- FB1 shows the strong peer of the run whose strong peer read the median number "
          "of flows of its topology.",
          "- FE1: MCC is undefined in windows without malicious conn flows (baseline and "
          "some attack windows); the curves leave those out. Medians need >= 3 cells (labels: "
          ">= 3 runs) at a window.",
          "- FC1: lag shares, latency curve and flips pool the counts over the no-balancing "
          "runs' peers; TC2 gives the per-run medians.",
          "- Cache: per-run scans (labels, delays, merges, live, sofar) are cached in "
          "chapter/cache/<kind>/<run>.json, keyed by the runner's env id."]
    with open(os.path.join(ch["dir"], "README.md"), "w") as fh:
        fh.write("\n".join(L) + "\n")


# -- driver -------------------------------------------------------------------------
def write_chapter(con_unused=None, exclude=()):
    """Every chapter table and figure from one snapshot of results.sqlite."""
    snap = ch_snapshot()
    try:
        con = sqlite3.connect(snap)
        vals, keep, excluded, model_lr = thesis_values(con, "conn", exclude)
        roles = {(r, p): v for r, p, v in con.execute("SELECT run, peer, variant FROM peers")
                 if r in keep}
        out = os.path.join(OUT, "thesis", "chapter")
        for sub in ("tables", "figures"):
            os.makedirs(os.path.join(out, sub), exist_ok=True)
            for f in os.listdir(os.path.join(out, sub)):
                if f.endswith((".tex", ".csv", ".pdf")):
                    os.remove(os.path.join(out, sub, f))
        n_int = len(intended_runs()) if SWEEP_NAME == "grid" else None
        stamp = "(%d analysed runs%s.)" % (len(keep), ", of %d intended" % n_int
                                           if n_int else "")
        ch = {"dir": out, "index": [], "notes": [], "stamp": stamp, "n_runs": len(keep),
              "cells": len(set(keep.values()))}
        ch_counts(ch, keep, roles)
        ch_windows(ch, con, keep)
        ch_live(ch, keep)
        sofar = ch_sofar(ch, keep)
        ch_traffic(ch, keep, roles, sofar)
        ch_traffic_figure(ch, keep, roles, sofar)
        lscan = {run: ch_cache(ch, "labels", run, lambda run=run: ch_label_scan(run))
                 for run in sorted(keep) if keep[run][3] == "nb"}
        lab_vals = ch_labels(ch, con, keep, roles, lscan)
        dscan = {run: ch_cache(ch, "delay", run, lambda run=run: ch_delay_scan(run))
                 for run in sorted(keep)}
        ch_delays(ch, keep, roles, dscan)
        ch_delay_figure(ch, keep, roles, dscan)
        cno = ch_cell_numbers()
        cells_conn = ch_cells(vals, keep)
        cells_all = ch_cells(thesis_values(con, "all", exclude)[0], keep)
        cells_arp = ch_cells(thesis_values(con, "arp", exclude)[0], keep)
        rep = ch_repeats(ch, cells_conn, cno)
        ch_one_run(ch, cells_conn, rep, cno)
        ch_repeat_figure(ch, cells_conn, rep, cno)
        ch_weak(ch, cells_conn, cells_all, keep)
        ch_weak_figure(ch, con, keep, roles, lscan)
        tests = thesis_tests(thesis_cells(vals, keep))
        ch_gain_tests(ch, tests)
        ch_all_roles(ch, cells_conn, cno)
        ch_factors(ch, cells_conn, tests)
        ch_heatmap(ch, cells_conn)
        rules = dict(con.execute("SELECT name, merge_rule FROM runs"))
        mscan = {run: ch_cache(ch, "merges", run,
                               lambda run=run: ch_merge_scan(run, rules[run]))
                 for run in sorted(keep)}
        ch_merge_tables(ch, keep, roles, mscan)
        ch_models_vs_labels(ch, con, keep, roles, lscan,
                            {"conn": cells_conn, "arp": cells_arp, "all": cells_all})
        ch_gt_baseline(ch, ch_cells(thesis_values(con, "conn", exclude, ("local", "gt"))[0],
                                    keep, "local", "gt"),
                       ch_cells(thesis_values(con, "all", exclude, ("local", "gt"))[0],
                                keep, "local", "gt"))
        ch_readme(ch, keep, excluded, lab_vals)
        con.close()
        return "chapter: %d runs, %d cells -> %s (%d tables/figures)" % (
            len(keep), ch["cells"], out, len(ch["index"]))
    finally:
        os.remove(snap)


# ------------------------------------------------------------------ final --
# The final results tables (writer's task list of 2026-11-25), in
# results/<sweep>/thesis/final/: main/R1-R6 (.tex = a bare booktabs tabular,
# the thesis supplies table/caption/label; + .csv), appendix/A-* twins and
# P-* per-run tables, discussion/C*.csv, publication/, README.md.
# Conventions: conn flows, attack windows; a peer's value = its confusion
# counts summed over the window set, metric once; a role's value in a run =
# mean over its peers; rows and tests over cells (repeats averaged); the
# statistic is the MEAN over cells; difference = merged - local, computed on
# the cells where both are defined (so mean difference = mean merged - mean
# local); undefined MCC / precision (no malicious prediction or flow) are
# missing, counted per table; median difference only next to a Wilcoxon test.
FIN_WS = "attack"
FIN_DELTAS = (0, 2, 5, 10, 20, 30, 45, 60)  # arrival estimate: s after the flow end
# runs that will be replaced (rerun under the same name): their rows are marked
FIN_RERUN = {"grid": {"grid-medium-rlhr-prox-us-lr0p015-hd-gd-fc-ac-r1"}}
FIN_MARK = "\\textsuperscript{*}"
FIN_AXIS_SHORT = {"topology": "Topology", "model": "Model", "merge": "Merge", "bal": "Bal.",
                  "finetune": "FT"}
FIN_TWINS = (("last5", CH_LAST, "conn", "last 5 windows, conn flows"),
             ("all", "all", "conn", "all windows, conn flows"),
             ("allflows", "attack", "all", "attack windows, all flows"))


def fin_label_scan(run):
    """Per peer: the alert label of EVERY conn flow recomputed by the module's
    rule (deferral_eval: alert -> evidence -> uid matches per window close in
    alert_uids.jsonl; malicious iff a citing alert reaches the module at most K
    windows after the flow's arrival window, or a retained earlier one), against
    the ground truth (attacker IP), counted per arrival window. The arrival
    window is exact for trained flows (trained_labels.jsonl) and otherwise the
    first window close >= flow end + delta, delta calibrated per peer on its
    trained flows. Also per-peer flip counts (lag > K) and validation counts."""
    import bisect
    import deferral_eval as D
    from datetime import datetime, timezone
    att = run_attackers(os.path.join(RUNS, run))
    out = {}
    for pid, po in ch_peer_outs(run):
        fl = os.path.join(po, "federated_network_module")
        need = [os.path.join(fl, f) for f in ("trained_labels.jsonl", "alert_uids.jsonl")]
        if not all(os.path.isfile(p) for p in need):
            continue
        flows = {u: f for u, f in D.load_flows(os.path.join(po, "databases",
                                                            "flows.sqlite")).items()
                 if f["kind"] == "conn"}
        closes = {}
        with open(os.path.join(po, "slips.log"), errors="replace") as fh:
            for line in fh:
                m = D.CLOSE_RE.match(line)
                if m:
                    closes[int(m.group(2))] = datetime.strptime(
                        m.group(1), "%Y/%m/%d %H:%M:%S.%f").replace(
                        tzinfo=timezone.utc).timestamp()
        if not closes:
            continue
        ws_ = sorted(closes)
        ts_ = [closes[w] for w in ws_]
        ring = D.load_ring_log(os.path.join(fl, "local_train.log"))
        k, _ = D.load_run_k(po, ring)
        retention = D.load_retention(os.path.join(po, "slips.log"))
        trained = D.load_trained(need[0])
        exact = {r["uid"]: (r["arrival_window"], r["label"]) for r in trained.values()
                 if r["uid"] and r["arrival_window"] is not None}
        alerts = D.load_alert_windows(need[1])

        def est(ready, delta):
            i = bisect.bisect_left(ts_, ready + delta)
            return ws_[i] if i < len(ws_) else None
        cal = [(f["ready"], exact[u][0]) for u, f in flows.items() if u in exact]
        best = max(FIN_DELTAS, key=lambda d: (sum(est(r, d) == a for r, a in cal), -d))
        cal_ok = sum(est(r, best) == a for r, a in cal)

        def label(uid, arrival):
            rel = [w - arrival for w in alerts.get(uid, ()) if w is not None]
            usable = [x for x in rel if x >= 1 - retention]
            lag = min(usable) if usable else None
            return (lag is not None and lag <= k), lag
        win = defaultdict(lambda: [0, 0, 0, 0])
        n_alerted = n_flip = n_exact = n_est = agree = n_cmp = 0
        for u, f in flows.items():
            if u in exact:
                arrival = exact[u][0]
                n_exact += 1
            else:
                arrival = est(f["ready"], best)
                if arrival is None:
                    continue  # never fetched before the last close
                n_est += 1
            lab, lag = label(u, arrival)
            if u in exact:
                n_cmp += 1
                agree += int(lab) == exact[u][1]
            if lag is not None:
                n_alerted += 1
                n_flip += lag > k
            gt = f["saddr"] in att or f["daddr"] in att
            win[arrival][0 if lab and gt else 1 if lab else 3 if gt else 2] += 1
        out[pid] = {"windows": {str(w): c for w, c in win.items()}, "k": k,
                    "retention": retention, "delta": best,
                    "calibration": [cal_ok, len(cal)], "label_agree": [agree, n_cmp],
                    "flows_exact": n_exact, "flows_estimated": n_est,
                    "alerted": n_alerted, "flips": n_flip,
                    "flows": n_exact + n_est}
    return out


def fin_cells(vals, keep, a="local", b="merged"):
    """{(cell, role, wset): {"n": runs, a / b / "gain": {metric: value},
    "missing": {metric: runs without a defined pair}}}: per metric, the
    repeats where both a and b are defined; the cell's a, b and gain are their
    means (so gain = b - a); NaN when no repeat has both."""
    nan = float("nan")
    acc = defaultdict(list)
    for (run, role, src, ws), mv in vals.items():
        vb = vals.get((run, role, b, ws)) if src == a else None
        if vb is not None:
            acc[(keep[run], role, ws)].append((run, mv, vb))
    out = {}
    for key, lst in acc.items():
        d = {"n": len(lst), a: {}, b: {}, "gain": {}, "missing": {}, "runs": lst}
        for m in THESIS_METRICS:
            pairs = [(x[1][m], x[2][m]) for x in lst if x[1][m] == x[1][m] and x[2][m] == x[2][m]]
            d["missing"][m] = len(lst) - len(pairs)
            if pairs:
                d[a][m] = statistics.mean(p[0] for p in pairs)
                d[b][m] = statistics.mean(p[1] for p in pairs)
                d["gain"][m] = statistics.mean(p[1] - p[0] for p in pairs)
            else:
                d[a][m] = d[b][m] = d["gain"][m] = nan
        out[key] = d
    return out


def fin_agg(cells, role, ws, m, pred=lambda c: True, a="local", b="merged"):
    """Over the cells of a role matching pred: n (cells with a defined pair),
    missing (cells without), mean a, mean b, mean difference, the differences
    (cell order) and improved / unchanged / worse (FPR, FNR: lower = better)."""
    sel = sorted(((c, d) for (c, r, w), d in cells.items() if r == role and w == ws
                  and pred(c)), key=lambda x: cell_sort(x[0]))
    ok = [(c, d) for c, d in sel if d["gain"][m] == d["gain"][m]]
    diffs = [d["gain"][m] for _, d in ok]
    better = [ch_better(m, x) for x in diffs]
    worse = [(x < -1e-9 if m not in THESIS_LOWER else x > 1e-9) for x in diffs]
    return {"n": len(ok), "missing": len(sel) - len(ok), "cells": [c for c, _ in ok],
            "a": statistics.mean(d[a][m] for _, d in ok) if ok else float("nan"),
            "b": statistics.mean(d[b][m] for _, d in ok) if ok else float("nan"),
            "diff": statistics.mean(diffs) if diffs else float("nan"),
            "median": statistics.median(diffs) if diffs else float("nan"),
            "diffs": diffs, "improved": sum(better), "worse": sum(worse),
            "unchanged": len(diffs) - sum(better) - sum(worse)}


def fin_friedman(blocks):
    """Friedman test over blocks (each a list of the k levels' values; k >= 2),
    ties corrected; with k = 2 it is the chi-square form of a sign test.
    Returns (statistic, p, Kendall's W, n blocks)."""
    from scipy.stats import chi2, rankdata
    n = len(blocks)
    k = len(blocks[0]) if blocks else 0
    if n < 2 or k < 2:
        return float("nan"), float("nan"), float("nan"), n
    rsum, ties = [0.0] * k, 0.0
    for b in blocks:
        rk = rankdata(b)
        rsum = [x + y for x, y in zip(rsum, rk)]
        cnt = defaultdict(int)
        for v in b:
            cnt[v] += 1
        ties += sum(t ** 3 - t for t in cnt.values())
    den = n * k * (k + 1) - ties / (k - 1)
    if den <= 0:
        return float("nan"), float("nan"), float("nan"), n
    stat = 12.0 * sum((r - n * (k + 1) / 2.0) ** 2 for r in rsum) / den
    return stat, float(chi2.sf(stat, k - 1)), stat / (n * (k - 1)), n


def fin_tests(cells):
    """The Wilcoxon / Friedman tests of the final tables, Holm-adjusted:
    gain[(role, ws, m)] (Holm over the 18 metric x window-set tests of a role),
    role_pair[(model, ws, m)] (weak - strong gain per cell, Holm per model over
    18), level[(role, ws, m, factor, level)] (Holm over the levels of a role,
    window set and metric), friedman[(role, ws, m, factor)] (on the gain; Holm
    over the factors of a role, window set and metric)."""
    out = {"gain": {}, "role_pair": {}, "level": {}, "friedman": {}}

    def holm_into(d, keys):
        adj = holm([d[k_]["p"] for k_ in keys])
        for k_, a_ in zip(keys, adj):
            d[k_]["p_holm"] = a_
    for role in CH_ROLES:
        keys = []
        for ws in CH_WSETS:
            for m in THESIS_METRICS:
                ag = fin_agg(cells, role, ws, m)
                if ag["n"] or ag["missing"]:
                    out["gain"][(role, ws, m)] = dict(wilcoxon_test(ag["diffs"]), agg=ag)
                    keys.append((role, ws, m))
                lk = []
                for f in CH_FACTORS:
                    i = STATS_AXES.index(f)
                    for lv in CH_LEVELS[f]:
                        a2 = fin_agg(cells, role, ws, m, lambda c, i=i, lv=lv: c[i] == lv)
                        if a2["n"] or a2["missing"]:
                            out["level"][(role, ws, m, f, lv)] = dict(wilcoxon_test(a2["diffs"]),
                                                                      agg=a2)
                            lk.append((role, ws, m, f, lv))
                holm_into(out["level"], lk)
                fk = []
                for f in CH_FACTORS:
                    i = STATS_AXES.index(f)
                    grp = defaultdict(dict)
                    for (c, r, w), d in cells.items():
                        if r == role and w == ws and d["gain"][m] == d["gain"][m]:
                            grp[c[:i] + c[i + 1:]][c[i]] = d["gain"][m]
                    lv_ = [lv for lv in CH_LEVELS[f] if any(lv in g for g in grp.values())]
                    blocks = [[g[lv] for lv in lv_] for _, g in sorted(grp.items(), key=str)
                              if all(lv in g for lv in lv_)]
                    stat, p, w_, n_ = fin_friedman(blocks) if len(lv_) >= 2 else (
                        float("nan"),) * 3 + (0,)
                    out["friedman"][(role, ws, m, f)] = {"stat": stat, "p": p, "W": w_,
                                                         "blocks": n_, "levels": lv_}
                    fk.append((role, ws, m, f))
                holm_into(out["friedman"], fk)
        holm_into(out["gain"], keys)
    for model in CH_MODELS:
        keys = []
        for ws in CH_WSETS:
            for m in THESIS_METRICS:
                gw = {c: d["gain"][m] for (c, r, w), d in cells.items()
                      if r == "weak" and w == ws and c[1] == model and d["gain"][m] == d["gain"][m]}
                gs = {c: d["gain"][m] for (c, r, w), d in cells.items()
                      if r == "strong" and w == ws and c[1] == model and d["gain"][m] == d["gain"][m]}
                cs = sorted((c for c in gw if c in gs), key=cell_sort)
                if not cs:
                    continue
                dd = [gw[c] - gs[c] for c in cs]
                out["role_pair"][(model, ws, m)] = dict(wilcoxon_test(dd), mean=statistics.mean(dd),
                                                        n_cells=len(cs))
                keys.append((model, ws, m))
        holm_into(out["role_pair"], keys)
    return out


def fin_write(fx, path, head, rows, csv_head, csv_rows, colspec, missing=None, note=""):
    """main / appendix table: <path>.tex (a bare booktabs tabular, its comment
    lines: generator, runs and cells, missing values, the marker) + <path>.csv."""
    os.makedirs(os.path.dirname(path), exist_ok=True)
    write_csv(path + ".csv", csv_head, csv_rows)
    L = ["%% Generated by `python3 results.py final --sweep %s`; do not edit, rerun." % SWEEP_NAME,
         "%% %s" % fx["stamp"]]
    if missing is not None:
        L.append("%% Missing (undefined) values in this table: %s" % missing)
    if fx["marked"]:
        L.append("%% \\textsuperscript{*}: the row will change with the pending runs (%s)."
                 % fx["pending_note"])
    if note:
        L.append("% " + note)
    L += ["% Needs \\usepackage{booktabs}", "\\begin{tabular}{%s}" % colspec, "\\toprule"]
    L += head + ["\\midrule"] + tex_rows(rows) + ["\\bottomrule", "\\end{tabular}"]
    tex_file(path + ".tex", L)
    fx["index"].append((os.path.relpath(path, fx["dir"]), note or ""))


def fin_mark(fx, label, pred):
    """label + marker when a pending (or to-be-rerun) intended run's cell
    matches pred."""
    hit = any(pred(c) for c in fx["pending_cells"])
    if hit:
        fx["marked"] += 1
    return label + (FIN_MARK if hit else "")


def fin_n(x, nd=2, signed=False):
    return tex_num(x, signed, nd) if x == x else "--"


def fin_pm(m, s, nd=2):
    return "--" if m != m else "%s{\\,$\\pm$\\,}%.*f" % (tex_num(m, False, nd), nd, s)


# -- R1 ------------------------------------------------------------------------------
def fin_r1(fx, keep, roles, lscan):
    """R1: the recomputed alert labels against the ground truth per attack
    window (windows with malicious conn flows) and peer: FNR, F1, MCC, each as
    mean, median and SD over all windows of all runs of the row."""
    per = defaultdict(lambda: defaultdict(list))
    prec, prec_exc = [], []
    for run, peers in lscan.items():
        for pid, d in peers.items():
            role = roles.get((run, pid))
            if not role:
                continue
            for w, c in d["windows"].items():
                if c[0] + c[3] == 0:
                    continue  # no malicious conn flow in this window
                mv = fin_metrics(*c)
                for q in ("FNR", "F1", "MCC"):
                    per[(keep[run][0], role)][q].append(mv[q])
                if mv["P"] == mv["P"]:
                    prec.append(mv["P"])
                    if mv["P"] < 1.0:
                        prec_exc.append((run, pid, w, mv["P"]))
    rows, csv_rows, miss = [], [], 0
    for t in CH_TOPOS:
        for r in CH_ROLES:
            v = per.get((t, r))
            if not v:
                continue
            cells_ = [str(len(v["FNR"]))]
            crow = [t, r, len(v["FNR"])]
            for q in ("FNR", "F1", "MCC"):
                x = [y for y in v[q] if y == y]
                miss += len(v[q]) - len(x)
                mu, md = statistics.mean(x), statistics.median(x)
                sd = statistics.stdev(x) if len(x) > 1 else 0.0
                cells_ += [fin_n(mu), fin_n(md), fin_n(sd)]
                crow += [ch_x(mu), ch_x(md), ch_x(sd), len(v[q]) - len(x)]
            rows.append([t if r == "strong" else "",
                         fin_mark(fx, r, lambda c, t=t: c[0] == t)] + cells_)
            csv_rows.append(crow)
        rows.append("\\midrule")
    head = [" & ".join(["", "", ""] + ["\\multicolumn{3}{c}{%s}" % q for q in
                                       ("FNR", "F$_1$", "MCC")])
            + r" \\ \cmidrule(lr){4-6} \cmidrule(lr){7-9} \cmidrule(lr){10-12}",
            " & ".join(["Topology", "Role", "Win."] + ["mean", "med.", "SD"] * 3) + r" \\"]
    fin_write(fx, os.path.join(fx["dir"], "main", "R1"), head, rows[:-1],
              ["topology", "role", "windows"] + ["%s_%s" % (q, s) for q in ("FNR", "F1", "MCC")
                                                 for s in ("mean", "median", "sd", "missing")],
              csv_rows, "ll r rrr rrr rrr", missing="%d MCC values (windows where the labels "
              "name no flow malicious)" % miss,
              note="R1: alert labels against the ground truth, per attack window and peer, "
              "conn flows, every analysed run")
    fx["r1_precision"] = (min(prec) if prec else float("nan"), len(prec), prec_exc)
    return per


# -- shared row builders --------------------------------------------------------------
def fin_value_table(fx, path, cells, role, ws, rowkeys, pred_of, label_of, metric_groups,
                    first_head, note):
    """A table of rows x (local, merged, difference) per metric group: mean over
    the row's cells (pairs defined)."""
    rows, csv_rows, miss = [], [], 0
    for rk in rowkeys:
        pred = pred_of(rk)
        aggs = [fin_agg(cells, role, ws, m, pred) for m in metric_groups]
        n = max(a["n"] + a["missing"] for a in aggs)
        miss += sum(a["missing"] for a in aggs)
        lab = label_of(rk)
        rows.append(lab[:-1] + [fin_mark(fx, lab[-1], pred)] + [str(n)]
                    + [x for a, m in zip(aggs, metric_groups) for x in (
                        fin_n(a["a"], ch_dec(m)), fin_n(a["b"], ch_dec(m)),
                        fin_n(a["diff"], ch_dec(m), True))])
        csv_rows.append(list(rk) + [n] + [x for a in aggs for x in (
            a["n"], a["missing"], ch_x(a["a"]), ch_x(a["b"]), ch_x(a["diff"]))])
    nl = len(first_head)
    top = [""] * (nl + 1) + ["\\multicolumn{3}{c}{%s}" % (TEX_METRIC[m] + (
        "$\\downarrow$" if m in THESIS_LOWER else "")) for m in metric_groups]
    rules = " ".join("\\cmidrule(lr){%d-%d}" % (nl + 2 + 3 * i, nl + 4 + 3 * i)
                     for i in range(len(metric_groups)))
    head = [" & ".join(top) + r" \\ " + rules,
            " & ".join(list(first_head) + ["Cells"] + (
                ["local", "merged", "diff."] if len(metric_groups) < 3 else
                ["loc.", "mer.", "$\\Delta$"]) * len(metric_groups)) + r" \\"]
    fin_write(fx, path, head, tex_blank_repeats(rows, max(1, nl - 1)),
              [h.lower() for h in first_head] + ["cells"] + [
                  "%s_%s" % (m, s) for m in metric_groups for s in
                  ("pairs", "missing", "local", "merged", "diff")],
              csv_rows, "l" * nl + " r" + " rrr" * len(metric_groups),
              missing="%d cell values (local or merged undefined)" % miss, note=note)


# -- R2 ------------------------------------------------------------------------------
def fin_r2(fx, cells_by, cno):
    """R2 (weak) and A-R2-strong: per repeated cell, MCC local / merged /
    difference as mean +- SD over the repeats (attack windows, conn); plus the
    text values (median |difference| per role, between factor levels)."""
    cells = cells_by[(FIN_WS, "conn")]
    fams = sorted({c for (c, r, w), d in cells.items() if w == FIN_WS and d["n"] > 1},
                  key=cell_sort)
    for role, name in (("weak", "R2"), ("strong", "A-R2-strong")):
        rows, csv_rows, miss = [], [], 0
        for c in fams:
            d = cells.get((c, role, FIN_WS))
            if not d:
                continue
            pairs = [(x[1]["MCC"], x[2]["MCC"]) for x in d["runs"]
                     if x[1]["MCC"] == x[1]["MCC"] and x[2]["MCC"] == x[2]["MCC"]]
            miss += len(d["runs"]) - len(pairs)
            st = [ch_msd([p[0] for p in pairs]), ch_msd([p[1] for p in pairs]),
                  ch_msd([p[1] - p[0] for p in pairs])]
            rows.append([fin_mark(fx, str(cno.get(c, "")), lambda cc, c=c: cc == c),
                         ch_cell_label(c).replace(c[0] + " ", ""), str(len(d["runs"]))]
                        + [fin_pm(s[0] if s[0] is not None else float("nan"), s[1] or 0.0)
                           for s in st])
            csv_rows.append([cno.get(c, ""), ch_cell_label(c), len(d["runs"]), len(pairs)]
                            + [ch_x(x) for s in st for x in s[:2]])
        head = [" & ".join(["", "", "", "\\multicolumn{3}{c}{MCC (mean $\\pm$ SD)}"])
                + r" \\ \cmidrule(lr){4-6}",
                " & ".join(["Cell", "Setting (small)", "Repeats", "local", "merged",
                            "diff."]) + r" \\"]
        fin_write(fx, os.path.join(fx["dir"], "main" if role == "weak" else "appendix", name),
                  head, rows, ["cell_no", "setting", "repeats", "pairs", "local_mean",
                               "local_sd", "merged_mean", "merged_sd", "diff_mean",
                               "diff_sd"], csv_rows, "ll r rrr",
                  missing="%d repeat values" % miss,
                  note="%s: repeated small cells, %s peer, MCC, attack windows, conn flows"
                  % (name, role))
    # text values: median |difference| per role over all cells, and between levels
    trows = []
    for role in CH_ROLES:
        g = {c: d["gain"]["MCC"] for (c, r, w), d in cells.items()
             if r == role and w == FIN_WS and d["gain"]["MCC"] == d["gain"]["MCC"]}
        row = [role, len(g), ch_x(statistics.median(abs(v) for v in g.values()) if g else None)]
        for f in CH_FACTORS:
            i = STATS_AXES.index(f)
            dd = [abs(g[c] - g[c2]) for c in g for c2 in g if c[i] != c2[i]
                  and c[:i] + c[i + 1:] == c2[:i] + c2[i + 1:]
                  and CH_LEVELS[f].index(c[i]) < CH_LEVELS[f].index(c2[i])]
            row += [ch_x(statistics.median(dd) if dd else None), len(dd)]
        sds = [statistics.stdev([x[2]["MCC"] - x[1]["MCC"] for x in cells[(c, role, FIN_WS)]["runs"]
                                 if x[1]["MCC"] == x[1]["MCC"] and x[2]["MCC"] == x[2]["MCC"]])
               for c in fams if (c, role, FIN_WS) in cells
               and len(cells[(c, role, FIN_WS)]["runs"]) > 1]
        row += [ch_x(statistics.median(sds) if sds else None)]
        trows.append(row)
    write_csv(os.path.join(fx["dir"], "main", "R2_text.csv"),
              ["role", "cells", "median_abs_diff_mcc"] + [x for f in CH_FACTORS for x in (
                  "median_abs_level_diff_%s" % f, "pairs_%s" % f)] + ["median_repeat_sd"], trows)
    fx["index"].append(("main/R2_text.csv", "R2 text: median |difference| per role, between "
                        "factor levels, median repeat SD"))


# -- R3 / R4 / R5 ----------------------------------------------------------------------
def fin_r3(fx, cells_by):
    rowkeys = [(t, m) for t in CH_TOPOS for m in CH_MODELS]

    def pred_of(rk):
        return lambda c, rk=rk: c[0] == rk[0] and c[1] == rk[1]

    def label_of(rk):
        return [rk[0] if rk[1] == "rlh" else "", TEX_LEVEL[("model", rk[1])]]
    variants = [("main", "R3", FIN_WS, "conn", "attack windows, conn flows")] + [
        ("appendix", "A-R3-%s" % s, ws, sc, d) for s, ws, sc, d in FIN_TWINS]
    for folder, name, ws, sc, desc in variants:
        cells = cells_by[(ws, sc)]
        keys = [rk for rk in rowkeys if any(c[0] == rk[0] and c[1] == rk[1] and r == "weak"
                                            for (c, r, w) in cells)]
        for suffix, groups in (("", ("MCC", "F1")), ("-RFF", ("R", "FPR", "FNR"))):
            nm = name + suffix if not suffix else (
                "A-R3-RFF" + ("" if name == "R3" else name[4:]))
            fin_value_table(fx, os.path.join(fx["dir"], folder if not suffix else "appendix",
                                             nm), cells, "weak", ws, keys, pred_of, label_of,
                            groups, ["Topology", "Model"],
                            "%s: weak peer per topology and model, %s, %s" % (
                                nm, "/".join(groups), desc))


def fin_r4(fx, cells_by, tests_by):
    variants = [("main", "R4", FIN_WS, "conn", "attack windows, conn flows")] + [
        ("appendix", "A-R4-%s" % s, ws, sc, d) for s, ws, sc, d in FIN_TWINS]
    for folder, name, ws, sc, desc in variants:
        cells, T = cells_by[(ws, sc)], tests_by[sc]
        rows, csv_rows = [], []
        for role in ("weak", "middle", "strong"):
            for m in ("MCC", "F1"):
                t = T["gain"].get((role, ws, m))
                if not t:
                    continue
                a = t["agg"]
                rows.append([role if m == "MCC" else "",
                             fin_mark(fx, TEX_METRIC[m],
                                      lambda c, role=role: role != "middle" or c[0] != "small"),
                             str(a["n"]), fin_n(a["a"]), fin_n(a["b"]),
                             fin_n(a["diff"], 2, True), fin_n(a["median"], 2, True),
                             "%d/%d/%d" % (a["improved"], a["unchanged"], a["worse"]),
                             ch_tp(t.get("p_holm")) + ("$^{*}$" if t.get("p_holm", 1) < ALPHA
                                                       else "")])
                csv_rows.append([role, m, a["n"], a["missing"], ch_x(a["a"]), ch_x(a["b"]),
                                 ch_x(a["diff"]), ch_x(a["median"]), a["improved"],
                                 a["unchanged"], a["worse"], ch_x(t["p"]),
                                 ch_x(t.get("p_holm")), t["status"]])
        rows.append("\\midrule")
        rows.append(" & ".join(["\\multicolumn{2}{l}{weak $-$ strong (MCC)}", "Cells", "", "",
                                "mean", "median", "", "$p$"]) + r" \\")
        rows.append("\\midrule")
        for model in CH_MODELS:
            t = T["role_pair"].get((model, ws, "MCC"))
            if not t:
                continue
            rows.append([fin_mark(fx, TEX_LEVEL[("model", model)],
                                  lambda c, model=model: c[1] == model), "MCC",
                         str(t["n_cells"]), "", "", fin_n(t["mean"], 2, True),
                         fin_n(t["median"], 2, True), "",
                         ch_tp(t.get("p_holm")) + ("$^{*}$" if t.get("p_holm", 1) < ALPHA
                                                   else "")])
            csv_rows.append(["weak-strong " + model, "MCC", t["n_cells"], "", "", "",
                             ch_x(t["mean"]), ch_x(t["median"]), t["n_pos"], t["n_zero"],
                             t["n_neg"], ch_x(t["p"]), ch_x(t.get("p_holm")), t["status"]])
        head = [" & ".join(["Role", "Metric", "Cells", "Local", "Merged", "Diff.",
                            "Med.\\ diff.", "$+$/$=$/$-$", "$p$"]) + r" \\"]
        fin_write(fx, os.path.join(fx["dir"], folder, name), head, rows,
                  ["row", "metric", "cells", "missing", "local", "merged", "diff",
                   "median_diff", "improved_or_weak_higher", "unchanged", "worse_or_weak_lower",
                   "p", "p_holm", "status"], csv_rows, "ll r rrrr c r",
                  missing="%d cells (MCC undefined for local or merged)" % sum(
                      int(r[3]) for r in csv_rows if str(r[3]).isdigit()),
                  note="%s: roles, %s; Wilcoxon on the cell differences, Holm over the 18 "
                  "metric x window-set tests of a role (weak - strong: of a model); "
                  "* = significant at %g" % (name, desc, ALPHA))
    # text: cells in which every role's difference is positive (MCC, attack, conn)
    cells = cells_by[(FIN_WS, "conn")]
    out = []
    for t in CH_TOPOS + ("all",):
        cs = sorted({c for (c, r, w) in cells if w == FIN_WS and (t == "all" or c[0] == t)},
                    key=cell_sort)
        good = [c for c in cs if all(cells[(c, r, FIN_WS)]["gain"]["MCC"] > 1e-9
                                     for r in CH_ROLES if (c, r, FIN_WS) in cells)]
        out.append([t, len(cs), len(good), " ".join(str(fx["cno"].get(c, "")) for c in good)])
    write_csv(os.path.join(fx["dir"], "main", "R4_text.csv"),
              ["topology", "cells", "cells_every_role_positive", "cell_numbers"], out)
    fx["index"].append(("main/R4_text.csv", "R4 text: cells in which every role's MCC "
                        "difference is positive, per topology"))


def fin_r5(fx, cells_by, tests_by):
    """R5 (weak, MCC) and the appendix variants: per factor level the mean
    local, merged, difference, median difference with the level's Wilcoxon
    (Holm over the 14 levels), and the factor's Friedman p (Holm over the 5
    factors) and W on the difference, with its number of complete blocks."""
    combos = [("main", "R5", "weak", "MCC")] + [
        ("appendix", "A-R5-%s-%s" % (role, m), role, m) for role in CH_ROLES
        for m in ("MCC", "F1", "R", "FPR") if (role, m) != ("weak", "MCC")]
    cells, T = cells_by[(FIN_WS, "conn")], tests_by["conn"]
    for folder, name, role, m in combos:
        rows, csv_rows, miss = [], [], 0
        for f in CH_FACTORS:
            fr = T["friedman"].get((role, FIN_WS, m, f), {})
            first = True
            i = STATS_AXES.index(f)
            for lv in CH_LEVELS[f]:
                t = T["level"].get((role, FIN_WS, m, f, lv))
                if not t:
                    continue
                a = t["agg"]
                miss += a["missing"]
                rows.append([FIN_AXIS_SHORT[f] if first else "",
                             fin_mark(fx, tex_level(f, lv), lambda c, i=i, lv=lv: c[i] == lv),
                             str(a["n"]), fin_n(a["a"], ch_dec(m)),
                             fin_n(a["b"], ch_dec(m)), fin_n(a["diff"], ch_dec(m), True),
                             fin_n(a["median"], ch_dec(m), True),
                             ch_tp(t.get("p_holm")) + ("$^{*}$" if t.get("p_holm", 1) < ALPHA
                                                       else ""),
                             (ch_tp(fr.get("p_holm")) + ("$^{*}$" if fr.get("p_holm", 1) < ALPHA
                                                          else "")) if first else "",
                             fin_n(fr.get("W", float("nan"))) if first else "",
                             str(fr.get("blocks", "")) if first else ""])
                csv_rows.append([f, lv, a["n"], a["missing"], ch_x(a["a"]), ch_x(a["b"]),
                                 ch_x(a["diff"]), ch_x(a["median"]), ch_x(t["p"]),
                                 ch_x(t.get("p_holm")), ch_x(fr.get("stat")), ch_x(fr.get("p")),
                                 ch_x(fr.get("p_holm")), ch_x(fr.get("W")), fr.get("blocks", "")])
                first = False
            rows.append("\\midrule")
        head = [" & ".join([""] * 7 + ["Wilc.", "\\multicolumn{3}{c}{Friedman}"])
                + r" \\ \cmidrule(lr){8-8} \cmidrule(lr){9-11}",
                " & ".join(["Factor", "Level", "Cells", "Local", "Merged", "Diff.",
                            "Med.", "$p$", "$p$", "$W$", "$n$"]) + r" \\"]
        fin_write(fx, os.path.join(fx["dir"], folder, name), head, rows[:-1],
                  ["factor", "level", "cells", "missing", "local", "merged", "diff",
                   "median_diff", "level_p", "level_p_holm", "friedman_stat", "friedman_p",
                   "friedman_p_holm", "kendall_w", "friedman_blocks"], csv_rows,
                  "ll r rrrr r rrr", missing="%d cells" % miss,
                  note="%s: settings, %s peer, %s, attack windows, conn flows; level: Wilcoxon "
                  "of the differences, Holm over the levels; factor: Friedman on the "
                  "difference over complete blocks (cells equal in the other settings), Holm "
                  "over the 5 factors (k = 2: the chi-square form of a sign test)"
                  % (name, role, m))


# -- R6 and the blocking appendix ---------------------------------------------------------
def fin_blocking(fx):
    """R6: per model and arm, time to the first block (each repeat: mean over its
    peers and attackers, censored at the attack end; then mean +- SD over the
    repeats), false blocks summed over the repeats, and in the silent row the
    paired Wilcoxon p (Holm over the models). Appendix: A-TI2 every false
    block, A-TI3 the blocking runs' models per arm and role. Returns the data
    for the discussion (C8)."""
    import glob
    import importlib
    sys_path = os.path.join(HERE, "experiments", "blocking")
    import sys
    if sys_path not in sys.path:
        sys.path.insert(0, sys_path)
    B = importlib.import_module("blocking_analysis")
    dirs = [d for d in sorted(glob.glob(os.path.join(HERE, "experiments", "blocking", "runs", "*")))
            if os.path.isfile(os.path.join(d, "events.json"))]
    blocks, ttb = [], []
    for d in dirs:
        b, t, _, _ = B.analyse_run(d)
        blocks += b
        ttb += t
    if not ttb:
        return None
    tests = {t["model"]: t for t in B.paired_tests(ttb)}
    per_rep = defaultdict(list)
    for r in ttb:
        per_rep[(B.model_of(r["cell"]), r["arm"], r["rep"])].append(r["ttb_cens_s"])
    fb = defaultdict(int)
    for b in blocks:
        if b["false_block"]:
            fb[(B.model_of(b["cell"]), b["arm"])] += 1
    rows, csv_rows = [], []
    for model in CH_MODELS:
        for arm in ("noev", "ev"):
            reps = sorted(r for (m, a, r) in per_rep if m == model and a == arm)
            if not reps:
                continue
            means = [statistics.mean(per_rep[(model, arm, r)]) for r in reps]
            mu, sd = statistics.mean(means), statistics.stdev(means) if len(means) > 1 else 0.0
            t = tests.get(model) if arm == "noev" else None
            rows.append([TEX_LEVEL[("model", model)] if arm == "noev" else "",
                         {"noev": "without", "ev": "with"}[arm], str(len(reps)),
                         "%.1f{\\,$\\pm$\\,}%.1f" % (mu, sd), str(fb[(model, arm)]),
                         (ch_tp(t["p_holm"]) + ("$^{*}$" if t["p_holm"] < ALPHA else ""))
                         if t else ""])
            csv_rows.append([model, arm, len(reps), "%.2f" % mu, "%.2f" % sd,
                             " ".join("%.2f" % x for x in means), fb[(model, arm)],
                             ch_x(t["p"]) if t else "", ch_x(t["p_holm"]) if t else "",
                             t["pairs"] if t else "", ch_x(t["median_diff_s"]) if t else ""])
    head = [" & ".join(["Model", "Module evidence", "Repeats", "Time to block (s)",
                        "False blocks", "Holm $p$"]) + r" \\"]
    fin_write(fx, os.path.join(fx["dir"], "main", "R6"), head, rows,
              ["model", "arm", "repeats", "ttb_mean_s", "ttb_sd_s", "ttb_per_repeat_s",
               "false_blocks", "p", "p_holm", "pairs", "median_paired_diff_s"], csv_rows,
              "ll r r r r", note="R6: blocking; time to the first block of an attacker, per "
              "repeat the mean over peers and attackers (censored at the 90-min attack end), "
              "then mean +- SD over the repeats; false blocks summed over the repeats; Holm p "
              "of the paired Wilcoxon (with - without, pairs = repeat x peer x attacker), "
              "in the row without module evidence")
    # A-TI2: every false block
    fbl = sorted((b for b in blocks if b["false_block"]), key=lambda b: (
        MODEL_ORDER.get(B.model_of(b["cell"]), 9), b["arm"], b["rep"], b["peer"]))
    rows = [[TEX_LEVEL[("model", B.model_of(b["cell"]))], b["arm"], str(b["rep"]), b["peer"],
             tex_esc(b["host"].split("-")[0]), "%.1f" % (float(b["t_rel_attack_s"]) / 60.0),
             "yes" if "module" in b["source"] else "no",
             "%.2f" % float(b["module_threat_share"]) if b["module_threat_share"] != "" else "--",
             str(b["module_arp_request_to_peer"]), str(b["module_arp_reply_to_peer"]),
             str(b["module_conn"])] for b in fbl]
    head = [" & ".join([""] * 8 + ["\\multicolumn{3}{c}{Module-evidence flows}"])
            + r" \\ \cmidrule(lr){9-11}",
            " & ".join(["Model", "Arm", "Rep.", "Peer", "Target", "Min.", "Mod.",
                        "Share", "req.", "rep.", "conn"]) + r" \\"]
    fin_write(fx, os.path.join(fx["dir"], "appendix", "A-TI2"), head,
              tex_blank_repeats(rows, 3),
              ["model", "arm", "rep", "peer", "target", "minutes_after_attack_start",
               "module_evidence_in_alert", "module_threat_share", "arp_request_to_peer",
               "arp_reply_to_peer", "conn"],
              [[B.model_of(b["cell"]), b["arm"], b["rep"], b["peer"], b["host"],
                "%.2f" % (float(b["t_rel_attack_s"]) / 60.0), int("module" in b["source"]),
                b["module_threat_share"], b["module_arp_request_to_peer"],
                b["module_arp_reply_to_peer"], b["module_conn"]] for b in fbl],
              "llrl l r l r rrr", note="A-TI2: every false block, the alert behind it and the "
              "flows its module evidence named (ARP sent by the target to the blocking peer)")
    # A-TI3: the blocking runs' models per arm and role (attack windows, conn)
    snap = None
    db = os.path.join(HERE, "results", "blocking", "results.sqlite")
    if os.path.isfile(db):
        import shutil
        import tempfile
        fd, snap = tempfile.mkstemp(suffix=".sqlite")
        os.close(fd)
        shutil.copyfile(db, snap)
        con = sqlite3.connect(snap)
        vals, keep, _, _ = thesis_values(con, "conn", STATS_EXCLUDE.get("blocking", []),
                                         nan_undefined=True)
        con.close()
        os.remove(snap)
        arm_of = {r: (re.search(r"-(ev|evc|noev)-r\d+$", r) or [None, ""])[1] for r in keep}
        bkeep = {r: (c[1], arm_of[r]) for r, c in keep.items()}
        bc = fin_cells(vals, bkeep)
        rows, csv_rows, miss = [], [], 0
        for model in CH_MODELS:
            for arm in ("noev", "ev"):
                for role in CH_ROLES:
                    d = bc.get(((model, arm), role, FIN_WS))
                    if not d:
                        continue
                    miss += sum(d["missing"][m] for m in ("MCC", "F1"))
                    rows.append([TEX_LEVEL[("model", model)] if (arm, role) == ("noev", "strong")
                                 else "", ("without" if arm == "noev" else "with")
                                 if role == "strong" else "", role, str(d["n"])]
                                + [fin_n(d[q][m], 2, q == "gain") for m in ("MCC", "F1")
                                   for q in ("local", "merged", "gain")])
                    csv_rows.append([model, arm, role, d["n"]] + [ch_x(d[q][m]) for m in (
                        "MCC", "F1") for q in ("local", "merged", "gain")])
        head = [" & ".join([""] * 4 + ["\\multicolumn{3}{c}{MCC}", "\\multicolumn{3}{c}{F$_1$}"])
                + r" \\ \cmidrule(lr){5-7} \cmidrule(lr){8-10}",
                " & ".join(["Model", "Module evidence", "Role", "Runs"]
                           + ["local", "merged", "diff."] * 2) + r" \\"]
        fin_write(fx, os.path.join(fx["dir"], "appendix", "A-TI3"), head, rows,
                  ["model", "arm", "role", "runs"] + ["%s_%s" % (m, q) for m in ("MCC", "F1")
                                                      for q in ("local", "merged", "diff")],
                  csv_rows, "lll r rrr rrr", missing="%d run values" % miss,
                  note="A-TI3: the blocking runs' local and merged models per arm and role, "
                  "attack windows, conn flows, mean over the 3 repeats")
    return {"blocks": blocks, "ttb": ttb, "dirs": dirs, "B": B}


# -- per-run appendix tables ---------------------------------------------------------------
def fin_per_run(fx, vals, keep, run_no):
    """P-<role>-A (MCC, F1) and P-<role>-B (recall, FPR, FNR): one row per run,
    local / merged / difference, attack windows, conn flows (a run's value for
    a role = mean over its peers of that role)."""
    for role in CH_ROLES:
        runs = sorted((r for r in keep if (r, role, "local", FIN_WS) in vals),
                      key=lambda r: (run_no.get(r, 9999), r))
        for part, groups in (("A", ("MCC", "F1")), ("B", ("R", "FPR", "FNR"))):
            rows, csv_rows, miss = [], [], 0
            for r in runs:
                lo, me = vals[(r, role, "local", FIN_WS)], vals.get((r, role, "merged", FIN_WS))
                if me is None:
                    continue
                c = keep[r]
                v = []
                for m in groups:
                    d = me[m] - lo[m] if lo[m] == lo[m] and me[m] == me[m] else float("nan")
                    miss += (lo[m] != lo[m]) + (me[m] != me[m])
                    v += [(lo[m], m, False), (me[m], m, False), (d, m, True)]
                rows.append([str(run_no.get(r, "")), c[0], TEX_LEVEL[("model", c[1])], c[2],
                             TEX_LEVEL[("bal", c[3])], "on" if c[4] else "off"]
                            + [fin_n(x, ch_dec(m), s) for x, m, s in v])
                csv_rows.append([run_no.get(r, ""), r, fx["envs"].get(r, "")] + list(c)
                                + [ch_x(x) for x, _, _ in v])
            nl = 6
            top = [""] * nl + ["\\multicolumn{3}{c}{%s}" % (TEX_METRIC[m] + (
                "$\\downarrow$" if m in THESIS_LOWER else "")) for m in groups]
            head = [" & ".join(top) + r" \\ " + " ".join(
                "\\cmidrule(lr){%d-%d}" % (nl + 1 + 3 * i, nl + 3 + 3 * i)
                for i in range(len(groups))),
                " & ".join(["Run", "Topology", "Model", "Merge", "Bal.", "FT"]
                           + ["local", "merged", "diff."] * len(groups)) + r" \\"]
            path = os.path.join(fx["dir"], "appendix", "P-%s-%s" % (role, part))
            os.makedirs(os.path.dirname(path), exist_ok=True)
            write_csv(path + ".csv", ["run_no", "run", "runner_id"] + list(STATS_AXES)
                      + ["%s_%s" % (m, q) for m in groups for q in ("local", "merged", "diff")],
                      csv_rows)
            L = ["%% Generated by `python3 results.py final --sweep %s`; do not edit, rerun."
                 % SWEEP_NAME, "%% %s" % fx["stamp"],
                 "%% Missing (undefined) values: %d" % miss,
                 "%% P-%s-%s: one row per analysed run (Run = run_no of thesis/runs/intended.csv),"
                 " %s peer%s, attack windows, conn flows. A longtable (it spans pages), no "
                 "caption." % (role, part, role, " (mean over the run's peers)"
                               if role != "weak" else ""),
                 "% Needs \\usepackage{booktabs,longtable,pdflscape}",
                 "\\begin{landscape}",
                 "\\begin{longtable}{%s}" % ("r lllll" + " rrr" * len(groups)),
                 "\\toprule"] + head + ["\\midrule", "\\endhead", "\\bottomrule", "\\endlastfoot"]
            L += tex_rows(rows) + ["\\end{longtable}", "\\end{landscape}"]
            tex_file(path + ".tex", L)
            fx["index"].append((os.path.relpath(path, fx["dir"]), "per-run %s peer, %s" % (
                role, "/".join(groups))))


# -- C. discussion material (CSV) --------------------------------------------------------------
def fin_spearman(x, y):
    from scipy.stats import spearmanr
    pts = [(a, b) for a, b in zip(x, y) if a == a and b == b]
    if len(pts) < 3:
        return float("nan"), float("nan"), len(pts)
    r = spearmanr([p[0] for p in pts], [p[1] for p in pts])
    return float(r[0]), float(r[1]), len(pts)


def fin_discussion(fx, con, keep, roles, vals_by, cells_by, lscan, mscan, blk):
    d = os.path.join(fx["dir"], "discussion")
    os.makedirs(d, exist_ok=True)
    cells = cells_by[(FIN_WS, "conn")]
    cno = fx["cno"]

    def put(name, head, rows, what):
        write_csv(os.path.join(d, name), head, rows)
        fx["index"].append(("discussion/" + name, what))
    # C1: why the large topology differs
    lab = defaultdict(lambda: defaultdict(list))  # (run, role) -> FNR windows / flips
    for run, peers in lscan.items():
        for pid, dd in peers.items():
            role = roles.get((run, pid))
            if not role:
                continue
            fnr = [fin_metrics(*c)["FNR"] for c in dd["windows"].values() if c[0] + c[3]]
            lab[(run, role)]["fnr"].append(nanmean(fnr))
            lab[(run, role)]["flip_alerted"].append(100.0 * dd["flips"] / dd["alerted"]
                                                    if dd["alerted"] else float("nan"))
            lab[(run, role)]["flip_flows"].append(100.0 * dd["flips"] / dd["flows"]
                                                  if dd["flows"] else float("nan"))
    rows = []
    for (c, role, w), dd in sorted(cells.items(), key=lambda kv: (cell_sort(kv[0][0]),
                                                                  VARIANT_ORDER[kv[0][1]])):
        if w != FIN_WS:
            continue
        runs = [x[0] for x in dd["runs"]]
        f = [nanmean(lab[(r, role)]["fnr"]) for r in runs]
        fa = [nanmean(lab[(r, role)]["flip_alerted"]) for r in runs]
        ff = [nanmean(lab[(r, role)]["flip_flows"]) for r in runs]
        rows.append([cno.get(c, ""), ch_cell_label(c), c[0], c[1], role, dd["n"],
                     ch_x(dd["gain"]["MCC"]), ch_x(nanmean(f)), ch_x(nanmean(fa)),
                     ch_x(nanmean(ff)), CH_CYCLE_S[c[0]]])
    put("C1_large_cells.csv", ["cell_no", "setting", "topology", "model", "role", "runs",
                               "diff_mcc", "label_fnr", "flip_k1_pct_of_alerted",
                               "flip_k1_pct_of_flows", "attack_cycle_s"], rows,
        "C1: per cell and role, MCC difference next to the label FNR, flips at K=1, cycle")
    cor = []
    for scope in ("all",) + CH_TOPOS:
        for role in ("all",) + CH_ROLES:
            sel = [r for r in rows if (scope == "all" or r[2] == scope)
                   and (role == "all" or r[4] == role)]
            y = [float(r[6]) if r[6] != "" else float("nan") for r in sel]
            for i, name in ((7, "label_fnr"), (8, "flip_k1_pct_of_alerted"),
                            (9, "flip_k1_pct_of_flows"), (10, "attack_cycle_s")):
                x = [float(r[i]) if r[i] != "" else float("nan") for r in sel]
                rho, p, n = fin_spearman(y, x)
                cor.append([scope, role, name, n, ch_x(rho), ch_x(p)])
    put("C1_correlations.csv", ["topology", "role", "with", "cells", "spearman_rho", "p"], cor,
        "C1: Spearman correlations of the MCC difference (within one topology the cycle is "
        "constant: undefined)")
    # C3: collapsed models (no malicious prediction in a window with malicious flows)
    dead = {}
    for run in keep:
        if keep[run][1] != "rlhr":
            continue
        for pid, po in ch_peer_outs(run):
            p = os.path.join(po, "federated_network_module", "dead_units.jsonl")
            if os.path.isfile(p):
                with open(p) as fh:
                    for line in fh:
                        if line.strip():
                            r = json.loads(line)
                            dead[(run, pid, r.get("model"), r.get("window"))] = (r.get("dead"),
                                                                                 r.get("units"))
    q = con.execute("SELECT w.run, w.peer, w.source, w.window, w.pos_from_end, w.gt_mal, "
                    "w.tp, w.fp FROM window_counts w WHERE w.scope = 'conn' AND w.source IN "
                    "('local', 'merged')").fetchall()
    first = {}
    for run, peer, src, win, pfe, mal, tp, fp in q:
        if src == "local" and mal > 0:
            first[(run, peer)] = min(first.get((run, peer), win), win)
    crow, summ = [], defaultdict(lambda: defaultdict(int))
    for run, peer, src, win, pfe, mal, tp, fp in q:
        if run not in keep or mal == 0:
            continue
        role = roles.get((run, peer))
        c = keep[run]
        k = (c[0], c[1], role, src)
        summ[k]["attack_windows"] += 1
        if tp + fp == 0:
            summ[k]["collapsed_windows"] += 1
            summ[k]["last5_collapsed"] += pfe <= LAST_N
            dd = dead.get((run, peer, src, win), ("", ""))
            crow.append([run, cno.get(c, ""), c[0], c[1], role, peer, src, win,
                         win - first.get((run, peer), win), pfe, dd[0], dd[1]])
    runs_coll = defaultdict(set)
    for r in crow:
        runs_coll[(r[2], r[3], r[4], r[6])].add(r[0])
    put("C3_collapsed_windows.csv", ["run", "cell_no", "topology", "model", "role", "peer",
                                     "source", "window", "windows_since_first_attack",
                                     "pos_from_end", "dead_units", "units"], crow,
        "C3: every attack window (conn) in which a local / merged model predicts no "
        "malicious flow (RLHR: dead hidden units then)")
    srows = [[k[0], k[1], k[2], k[3], v["attack_windows"], v["collapsed_windows"],
              v["last5_collapsed"], len(runs_coll.get(k, ()))] for k, v in sorted(
        summ.items(), key=lambda kv: (TOPO_ORDER[kv[0][0]], MODEL_ORDER[kv[0][1]],
                                      VARIANT_ORDER.get(kv[0][2], 9), kv[0][3]))]
    put("C3_collapsed_summary.csv", ["topology", "model", "role", "source", "attack_windows",
                                     "collapsed_windows", "collapsed_in_last5", "runs_with_any"],
        srows, "C3: collapsed windows per topology, model, role and model source")
    # C4: does the weak peer reach the strong one?
    rows = []
    for (c, role, w), dd in sorted(cells.items(), key=lambda kv: cell_sort(kv[0][0])):
        if role != "weak" or w != FIN_WS:
            continue
        s = cells.get((c, "strong", FIN_WS))
        if not s:
            continue
        rows.append([cno.get(c, ""), ch_cell_label(c), ch_x(dd["merged"]["R"]),
                     ch_x(s["local"]["R"]), ch_x(dd["merged"]["MCC"]), ch_x(s["local"]["MCC"]),
                     ch_x(dd["local"]["R"]), ch_x(dd["local"]["MCC"])])
    put("C4_weak_vs_strong.csv", ["cell_no", "setting", "weak_merged_recall",
                                  "strong_local_recall", "weak_merged_mcc", "strong_local_mcc",
                                  "weak_local_recall", "weak_local_mcc"], rows,
        "C4: the weak peer's merged model against the strong peer's local model, same cell")
    # C5: merge rules (coefficients, trust, trust changes during a run)
    import shutil
    import tempfile
    tmp = tempfile.mkdtemp(prefix="final-c5-")
    try:
        tch = {"dir": tmp, "index": [], "stamp": "", "notes": []}
        os.makedirs(os.path.join(tmp, "tables"))
        ch_merge_tables(tch, keep, roles, mscan)
        shutil.copyfile(os.path.join(tmp, "tables", "TG3.csv"),
                        os.path.join(d, "C5_coefficients.csv"))
        shutil.copyfile(os.path.join(tmp, "tables", "TG4.csv"), os.path.join(d, "C5_trust.csv"))
        fx["index"] += [("discussion/C5_coefficients.csv", "C5: merge coefficients (as TG3)"),
                        ("discussion/C5_trust.csv", "C5: trust per pair of roles (as TG4)")]
        fx["merge_residual"] = tch.get("merge_residual", {})
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    rows = []
    for run, peers in mscan.items():
        if keep[run][2] != "trust":
            continue
        for pid, merges in peers.items():
            seq = defaultdict(list)
            for mg in sorted(merges, key=lambda x: x["merge"]):
                for s, v in mg["trust"].items():
                    seq[s].append(v)
            for s, v in seq.items():
                ch_ = sum(1 for a, b in zip(v, v[1:]) if abs(a - b) > 1e-9)
                rows.append([run, keep[run][0], roles.get((run, pid), ""),
                             roles.get((run, ch_sender_pid(s)), ""), len(v), len(set(v)), ch_,
                             "%.4f" % v[0], "%.4f" % v[-1], "%.4f" % min(v), "%.4f" % max(v)])
    put("C5_trust_changes.csv", ["run", "topology", "receiver_role", "sender_role", "merges",
                                 "distinct_values", "changes", "first", "last", "min", "max"],
        rows, "C5: did the trust a peer gave another change during the run, and how often")
    # C6: where the strong peer loses
    rows = [[cno.get(c, ""), ch_cell_label(c), dd["n"], ch_x(dd["local"]["MCC"]),
             ch_x(dd["merged"]["MCC"]), ch_x(dd["gain"]["MCC"])]
            for (c, role, w), dd in sorted(cells.items(), key=lambda kv: kv[1]["gain"]["MCC"]
                                           if kv[1]["gain"]["MCC"] == kv[1]["gain"]["MCC"] else 9)
            if role == "strong" and w == FIN_WS and dd["gain"]["MCC"] < -1e-9]
    put("C6_strong_losses.csv", ["cell_no", "setting", "runs", "local_mcc", "merged_mcc",
                                 "diff_mcc"], rows,
        "C6: cells with a negative MCC difference for the strong peer, largest loss first")
    # C7: attack windows against the last five windows
    rows = []
    for role in CH_ROLES:
        for t in CH_TOPOS + ("all",):
            pred = (lambda c, t=t: t == "all" or c[0] == t)
            r_ = [role, t]
            for ws in ("attack", CH_LAST, "all"):
                a = fin_agg(cells, role, ws, "MCC", pred)
                r_ += [a["n"], ch_x(a["diff"])]
            if r_[2] or r_[4]:
                rows.append(r_)
    put("C7_attack_vs_last5.csv", ["role", "topology", "cells_attack", "diff_mcc_attack",
                                   "cells_last5", "diff_mcc_last5", "cells_all",
                                   "diff_mcc_all"], rows,
        "C7: mean MCC difference over the attack windows, the last 5 windows and all windows")
    # C8: blocking, what spread through P2P
    if blk:
        fin_p2p_spread(fx, d, blk)


P2P_PEER_RE = re.compile(r"Peer update or new peer (\S+) with IP: (\S+)")
P2P_REPORT_RE = re.compile(r"^(\S+ \S+) - \[The Network -> Slips\] Peer report about (\S+) "
                           r"Evaluation: (\{.*\}) from peer: (\S+)")


def fin_p2p_spread(fx, d, blk):
    """C8: in the evidence (ev) blocking runs, the P2P reports whose provenance is
    the module's evidence (sent per peer, received copies, targets), and for every
    block the P2P-report evidence in the alert behind it that came from such a
    report."""
    import ast
    from datetime import datetime, timezone
    B = blk["B"]
    sent, recv_rows, block_rows = defaultdict(set), [], []
    for rd in blk["dirs"]:
        name = os.path.basename(rd)
        if "-ev-" not in name:
            continue
        roles_ip = B.roles_of(rd)
        reports = {}  # receiver -> [(t, target, sender_ip, module?)]
        for pdir in sorted(os.listdir(rd)):
            log = os.path.join(rd, pdir, "output", "p2p_trust", "p2p_reports.log")
            if not os.path.isfile(log):
                continue
            peer = pdir.split(B.PEER_DIR, 1)[-1]
            ids, lst = {}, []
            with open(log, errors="replace") as fh:
                for line in fh:
                    m = P2P_PEER_RE.search(line)
                    if m:
                        ids[m.group(1)] = m.group(2)
                        continue
                    m = P2P_REPORT_RE.match(line)
                    if not m:
                        continue
                    try:
                        ev = ast.literal_eval(m.group(3))
                    except (ValueError, SyntaxError):
                        continue
                    prov = ev.get("provenance") or []
                    mod = [p for p in prov if p.get("evidence_type") == B.MODULE_EVIDENCE]
                    t = datetime.strptime(m.group(1), "%Y/%m/%d %H:%M:%S.%f").replace(
                        tzinfo=timezone.utc).timestamp()
                    sip = ids.get(m.group(4), m.group(4))
                    lst.append((t, m.group(2), sip, bool(mod)))
                    if mod:
                        for p in mod:
                            sent[(name, roles_ip.get(sip, ("?", sip))[1], m.group(2))].add(
                                p.get("evidence_id"))
                        recv_rows.append([name, peer, roles_ip.get(sip, ("?", sip))[1],
                                          m.group(2), roles_ip.get(m.group(2), ("external",
                                                                                m.group(2)))[0]])
            reports[peer] = lst
        t_attack = B.phases(rd)[0].get("attack")
        for b in blk["blocks"]:
            if b["run"] != name or b["t_rel_attack_s"] == "" or t_attack is None:
                continue
            # the alert behind the block: the latest local alert on the IP within
            # ATTRIB_S before it (as blocking_analysis attributes blocks)
            t_block = t_attack + float(b["t_rel_attack_s"])
            db = os.path.join(rd, B.PEER_DIR + b["peer"], "output", "databases", "flows.sqlite")
            con = sqlite3.connect("file:%s?mode=ro" % db, uri=True)
            try:
                a = con.execute("SELECT alert_id FROM alerts WHERE ip_alerted = ? AND alert_time "
                                "BETWEEN ? AND ? ORDER BY alert_time DESC LIMIT 1",
                                (b["ip"], t_block - B.ATTRIB_S, t_block + 1.0)).fetchone()
                ev = con.execute(
                    "SELECT e.evidence_time, e.description FROM alert_evidence ae JOIN evidence e "
                    "ON e.evidence_id = ae.evidence_id WHERE ae.alert_id = ? AND "
                    "e.evidence_type = 'P2P_REPORT'", (a[0],)).fetchall() if a else []
            finally:
                con.close()
            n_mod = 0
            for et, desc in ev:
                m = re.search(r"Received from P2P peer (\S+) .*report about IP (\S+?);", desc or "")
                if not m:
                    continue
                hit = [r for r in reports.get(b["peer"], []) if r[2] == m.group(1)
                       and r[1] == m.group(2) and abs(r[0] - float(et)) <= 5.0]
                n_mod += any(r[3] for r in hit)
            block_rows.append([name, b["arm"], b["rep"], b["peer"], b["host"], b["role"],
                               b["false_block"], b["t_rel_attack_s"], b["source"], len(ev),
                               n_mod])
    rows = [[k[0], k[1], k[2], len(v)] for k, v in sorted(sent.items())]
    write_csv(os.path.join(d, "C8_module_reports_sent.csv"),
              ["run", "sender", "target_ip", "module_evidence_reports"], rows)
    write_csv(os.path.join(d, "C8_module_reports_received.csv"),
              ["run", "receiver", "sender", "target_ip", "target_role"], recv_rows)
    write_csv(os.path.join(d, "C8_blocks_p2p.csv"),
              ["run", "arm", "rep", "peer", "target", "target_role", "false_block",
               "t_rel_attack_s", "source", "p2p_report_evidence_in_alert",
               "of_which_from_module_evidence"], block_rows)
    fx["index"] += [("discussion/C8_module_reports_sent.csv", "C8: P2P reports created from "
                     "module evidence, per sending peer and target"),
                    ("discussion/C8_module_reports_received.csv", "C8: every received copy "
                     "of such a report"),
                    ("discussion/C8_blocks_p2p.csv", "C8: per block, the P2P-report evidence "
                     "in the alert behind it and how much came from module evidence")]


# -- publication CSV and the change list -----------------------------------------------------
def fin_publication(fx, con, keep):
    """Every per-run, per-peer value of every metric, window set, flow scope and
    source (undefined = empty), with its confusion counts."""
    arp_view(con)
    wsql = {k: w for k, w, _, _ in WSETS}
    rows = []
    for scope, table in (("conn", "window_counts"), ("all", "window_counts"),
                         ("arp", ARP_VIEW)):
        for ws in CH_WSETS:
            got = pooled(con, "%s AND w.scope = '%s'" % (wsql[ws], scope),
                         ["w.run", "w.peer", "p.variant", "w.source"], table)
            for (run, peer, role, src), c in sorted(got.items()):
                if run not in keep:
                    continue
                m = fin_metrics(*c[3:])
                rows.append([run, fx["envs"].get(run, "")] + list(keep[run]) + [
                    peer, role, src, scope, ws, c[0]] + list(c[1:])
                    + [ch_x(m[q]) for q in THESIS_METRICS])
    path = os.path.join(fx["dir"], "publication", "per_peer_metrics.csv")
    os.makedirs(os.path.dirname(path), exist_ok=True)
    write_csv(path, ["run", "runner_id"] + list(STATS_AXES) + [
        "peer", "role", "source", "scope", "window_set", "windows", "gt_mal", "gt_ben", "tp",
        "fp", "tn", "fn"] + list(THESIS_METRICS), rows)
    fx["index"].append(("publication/per_peer_metrics.csv", "every per-run, per-peer value "
                        "(source: local / merged / gt = ground-truth model / slips = alert "
                        "labels; scope conn / all / arp; window set attack / last5 / all)"))


def fin_compare(fx, old_dir):
    """changes.md: every R1-R6 number that moved by more than 0.02 against an
    earlier snapshot, and every test whose significance changed."""
    lines = []
    for name in ("R1", "R2", "R3", "R4", "R5", "R6"):
        new_p = os.path.join(fx["dir"], "main", name + ".csv")
        old_p = os.path.join(old_dir, name + ".csv")
        if not (os.path.isfile(new_p) and os.path.isfile(old_p)):
            continue
        rd = lambda p: list(csv.reader(open(p)))  # noqa: E731
        new, old = rd(new_p), rd(old_p)
        head = new[0]
        key_n = 2  # R1 topology/role, R2 cell/setting, R3 topology/model, R4 row/metric, ...
        okeys = {tuple(r[:key_n]): r for r in old[1:]}
        for r in new[1:]:
            o = okeys.get(tuple(r[:key_n]))
            if not o:
                lines.append("- %s %s: new row" % (name, " / ".join(r[:key_n])))
                continue
            for h, a, b in zip(head, o, r):
                try:
                    fa, fb_ = float(a), float(b)
                except ValueError:
                    continue
                if h.endswith("p_holm") and (fa < ALPHA) != (fb_ < ALPHA):
                    lines.append("- %s %s %s: significance %s -> %s (Holm p %.3g -> %.3g)" % (
                        name, " / ".join(r[:key_n]), h, "yes" if fa < ALPHA else "no",
                        "yes" if fb_ < ALPHA else "no", fa, fb_))
                elif (not h.startswith(("p", "cells", "windows", "pairs", "repeats", "runs",
                                        "missing", "improved", "unchanged", "worse",
                                        "false_blocks", "friedman_blocks")) and
                      abs(fb_ - fa) > 0.02 and "_p" not in h):
                    lines.append("- %s %s %s: %.3f -> %.3f" % (name, " / ".join(r[:key_n]),
                                                              h, fa, fb_))
    with open(os.path.join(fx["dir"], "changes.md"), "w") as fh:
        fh.write("# Changes against %s\n\n" % old_dir + ("\n".join(lines) or "none") + "\n")
    return len(lines)


# -- README and driver ------------------------------------------------------------------------
def fin_readme(fx, keep, excluded, lscan):
    cal = [v["calibration"] for peers in lscan.values() for v in peers.values()]
    agr = [v["label_agree"] for peers in lscan.values() for v in peers.values()]
    n_ex = sum(v["flows_exact"] for peers in lscan.values() for v in peers.values())
    n_es = sum(v["flows_estimated"] for peers in lscan.values() for v in peers.values())
    pmin, pn, pexc = fx.get("r1_precision", (float("nan"), 0, []))
    L = ["# %s: final results tables" % SWEEP_NAME, "",
         "Generated by `python3 results.py final --sweep %s` (blocking parts from the blocking "
         "runs). Do not edit; rerun." % SWEEP_NAME, "",
         "**Snapshot:** %s Every file has this in a comment line. Excluded runs: %s." % (
             fx["stamp"], ", ".join(excluded) or "none"),
         "**Marker** \\textsuperscript{*}: the row's values will change with the pending "
         "runs (%s); %d rows marked." % (fx["pending_note"], fx["marked"]), "",
         "## Conventions", "",
         "Conn flows; attack windows (windows with malicious conn flows); a peer's value = "
         "its confusion counts summed over the window set, metric once; a role's value in a "
         "run = mean over its peers with a defined value; rows and tests over cells (repeats "
         "averaged); statistic = mean over cells; difference = merged - local over the cells "
         "where both are defined (so mean difference = mean merged - mean local); median "
         "difference only next to a Wilcoxon test; Holm-adjusted p, alpha = %g. Undefined "
         "MCC / precision / recall / FPR (no malicious prediction, no malicious or no benign "
         "flow) are missing, counted in each file's comment. LaTeX: a bare booktabs tabular "
         "(per-run tables: a landscape longtable, no caption)." % ALPHA, "",
         "Abbreviations in the headers: $p$ = Holm-adjusted p; $+$/$=$/$-$ = cells improved / "
         "unchanged / worse (for FPR and FNR lower is better); med. = median; Win. = windows; "
         "Wilc. = Wilcoxon; $n$ (R5) = complete Friedman blocks; loc. / mer. / $\\Delta$ = "
         "local / merged / difference; Bal. = balancing (under = undersampling, none); FT = "
         "fine-tune; Mod. = module evidence in the alert; req. / rep. = ARP requests / "
         "replies the target sent to the blocking peer.", "",
         "Width (checked by compiling every file on A4 with 2.5 cm margins, 16 cm text): "
         "at \\small every table fits (the per-run tables on their landscape pages); at the "
         "normal 11 pt size every main table but R5 (0.1 cm over) fits, and some appendix "
         "twins are up to 0.8 cm too wide.", "",
         "## R1 labels", "",
         "- Recomputed for EVERY conn flow of every analysed run by the module's rule "
         "(deferral_eval.eval_peer's: alert -> evidence -> uid matches per window close, "
         "alert_uids.jsonl; malicious iff a citing alert reaches the module at most K = 1 "
         "windows after the flow's arrival window, or a retained earlier alert), so "
         "independent of undersampling.",
         "- Arrival window: exact for trained flows (%d), estimated for the rest (%d) as the "
         "first window close at least delta s after the flow end, delta per peer from %s s, "
         "chosen on the peer's trained flows; the estimate matches the exact window for %.2f %% "
         "of the trained flows (pooled)." % (
             n_ex, n_es, "/".join(map(str, FIN_DELTAS)),
             100.0 * sum(c[0] for c in cal) / max(1, sum(c[1] for c in cal))),
         "- Check: on the trained flows the recomputed label equals the label the module "
         "trained with for %.3f %% (%d of %d)." % (
             100.0 * sum(a[0] for a in agr) / max(1, sum(a[1] for a in agr)),
             sum(a[0] for a in agr), sum(a[1] for a in agr)),
         "- Precision of the labels: %s over %d peer-windows%s." % (
             "1.00 in every window" if not pexc else "minimum %.3f" % pmin, pn,
             "" if not pexc else "; exceptions: " + "; ".join(
                 "%s %s window %s: %.3f" % e for e in pexc[:20])), "",
         "## Notes", "",
         "- R4: Holm over the 18 metric x window-set tests of a role (weak - strong: of a "
         "model), as in the earlier exports.",
         "- R5: level p = Wilcoxon of the cells' differences against 0, Holm over the "
         "levels; factor p = Friedman on the difference over complete blocks (cells equal "
         "in every other setting), Holm over the 5 factors; for balancing and fine-tuning "
         "(k = 2) the Friedman test is the chi-square form of a sign test. Topology blocks "
         "need all three topologies, so only average and proximity cells.",
         "- R6: per repeat the mean over its (peer, attacker) times to the first block "
         "(censored at the 90-min attack end; none is censored), then mean +- SD over the 3 "
         "repeats; the p is the paired Wilcoxon over (repeat, peer, attacker), Holm over the "
         "3 models; the pairs of one run share it, so p is optimistic.",
         "- C2 (per-flow false alarms): not produced; the grid did not record per-flow "
         "predictions.",
         "- C1: flips at K = 1 from the recomputed conn labels (every conn flow), not the "
         "trained-flow analysis.",
         "- Merge-coefficient residual per rule (C5): %s." % "; ".join(
             "%s %s" % (g, fmt_range(fx["merge_residual"][g], 4))
             for g in STATS_MERGES if g in fx.get("merge_residual", {})),
         "", "## Files", "", "| file | content |", "|---|---|"]
    L += ["| %s | %s |" % (p, w) for p, w in fx["index"]]
    with open(os.path.join(fx["dir"], "README.md"), "w") as fh:
        fh.write("\n".join(L) + "\n")


def write_final(exclude=(), compare=None):
    """The final tables from one snapshot of results.sqlite (see the section head)."""
    import shutil
    snap = ch_snapshot()
    try:
        con = sqlite3.connect(snap)
        vals_c, keep, excluded, _ = thesis_values(con, "conn", exclude, nan_undefined=True)
        vals_a = thesis_values(con, "all", exclude, nan_undefined=True)[0]
        roles = {(r, p): v for r, p, v in con.execute("SELECT run, peer, variant FROM peers")
                 if r in keep}
        envs = dict(con.execute("SELECT name, env_id FROM runs"))
        out = os.path.join(OUT, "thesis", "final")
        for sub in ("main", "appendix", "discussion", "publication"):
            os.makedirs(os.path.join(out, sub), exist_ok=True)
            for f in os.listdir(os.path.join(out, sub)):
                if f.endswith((".tex", ".csv")):
                    os.remove(os.path.join(out, sub, f))
        intended = intended_runs()
        run_no = {r["name"]: i for i, r in enumerate(intended, 1)}
        rerun = FIN_RERUN.get(SWEEP_NAME, set())
        pending = [r for r in intended if r["name"] not in keep or r["name"] in rerun]
        pend_cells = {(r["topology"], r["model"], r["merge"], r["bal"], r["finetune"])
                      for r in pending}
        cells_c = fin_cells(vals_c, keep)
        cells_a = fin_cells(vals_a, keep)
        n_cells = len({keep[r] for r in keep})
        fx = {"dir": out, "index": [], "marked": 0, "pending_cells": pend_cells,
              "cno": ch_cell_numbers(), "envs": envs,
              "stamp": "%d analysed runs in %d cells (of %d runs in %d cells intended)." % (
                  len(keep), n_cells, len(intended), len({r["cell_no"] for r in intended})),
              "pending_note": "%d runs not yet analysed or to be rerun: %s" % (
                  len(pending), ", ".join(sorted({"%s %s" % (r["topology"], r["model"])
                                                  for r in pending})))}
        cells_by = {(ws, sc): (cells_c if sc == "conn" else cells_a)
                    for ws in CH_WSETS for sc in ("conn", "all")}
        tests_by = {"conn": fin_tests(cells_c), "all": fin_tests(cells_a)}
        lscan = {run: ch_cache(fx, "fin_labels", run, lambda run=run: fin_label_scan(run))
                 for run in sorted(keep)}
        fin_r1(fx, keep, roles, lscan)
        fin_r2(fx, cells_by, fx["cno"])
        fin_r3(fx, cells_by)
        fin_r4(fx, cells_by, tests_by)
        fin_r5(fx, cells_by, tests_by)
        blk = fin_blocking(fx)
        fin_per_run(fx, vals_c, keep, run_no)
        rules = dict(con.execute("SELECT name, merge_rule FROM runs"))
        chap = {"dir": os.path.join(OUT, "thesis", "chapter")}  # share the chapter's scan cache
        mscan = {run: ch_cache(chap, "merges", run,
                               lambda run=run: ch_merge_scan(run, rules[run]))
                 for run in sorted(keep)}
        fin_discussion(fx, con, keep, roles, {"conn": vals_c, "all": vals_a}, cells_by, lscan,
                       mscan, blk)
        fin_publication(fx, con, keep)
        con.close()
        # snapshot of the main CSVs, for the change list after the last runs
        sdir = os.path.join(out, "snapshots", "%druns" % len(keep))
        os.makedirs(sdir, exist_ok=True)
        for f in os.listdir(os.path.join(out, "main")):
            if f.endswith(".csv"):
                shutil.copyfile(os.path.join(out, "main", f), os.path.join(sdir, f))
        n_changes = fin_compare(fx, compare) if compare else None
        fin_readme(fx, keep, excluded, lscan)
        return "final: %d runs, %d cells -> %s (%d files, %d marked rows%s)" % (
            len(keep), n_cells, out, len(fx["index"]), fx["marked"],
            ", %d changes against %s" % (n_changes, compare) if compare else "")
    finally:
        os.remove(snap)


# ---------------------------------------------------------------- publish --
def backup(dest):
    """Mirror experiments/<sweep> and results/<sweep> to dest (rsync)."""
    if not os.path.isdir(dest):
        return "backup: %s not available" % dest
    out = []
    for src, dst in ((SWEEP, os.path.join(dest, "experiments", SWEEP_NAME)),
                     (OUT, os.path.join(dest, "results", SWEEP_NAME))):
        os.makedirs(dst, exist_ok=True)
        r = subprocess.run(["rsync", "-a", "--exclude", "*-fedavg-*", "--exclude", ".lock",
                            src + "/", dst + "/"], capture_output=True, text=True)
        out.append("ok" if r.returncode == 0 else "FAILED " + r.stderr[-200:])
    return "backup to %s: %s" % (dest, ", ".join(out))


# Full names of the codes in run names (sweep_core.py MODELS, MERGES, BALANCING).
MODEL_CLASSES = {"rlh": "random_projection_mlp", "llh": "simple_mlp",
                 "rlhr": "random_projection_relu_mlp", "rlrlh": "random_projection_two_layer"}
MERGE_RULES = {"avg": "average", "prox": "proximity", "trust": "trust_weighted",
               "dist": "distance_weighted"}
BALANCINGS = {"us": "undersample", "wt": "weighting", "nb": "none"}
# Peer ids are the topology's host ids: slips-<variant>[-k] (small, large, the
# repeats get -2, -3) or s1-s3 (medium: strong, middle, weak).
MEDIUM_PEERS = {"s1": "strong", "s2": "middle", "s3": "weak"}


def counts_variant(peer):
    """The Slips variant of a peer id in counts/<run>.csv, or None."""
    if peer in MEDIUM_PEERS:
        return MEDIUM_PEERS[peer]
    m = re.match(r"slips-(strong|middle|weak)(-\d+)?$", peer)
    return m.group(1) if m else None


def db_from_counts(sweep, db_path):
    """Build a sweep's results.sqlite at db_path from results/<sweep>/counts/
    alone: window_counts row for row, runs from the run names (parse_name),
    peers from the peer ids (counts_variant). What only the run records held
    is filled as the grid and blocking launchers set it: finetune_fc_layers 1
    and finetune_adam 'copy' for every run (the -noft names leave the tags
    out), local_epochs 15 + 5 without fine-tuning, run_seed = repeat; env_id,
    orig_name and duration stay empty. For analysis only: `update` would drop
    every run whose run folder is missing."""
    cdir = os.path.join(HERE, "results", sweep, "counts")
    files = sorted(glob.glob(os.path.join(cdir, "*.csv")))
    if not files:
        raise FileNotFoundError("no counts in %s" % cdir)
    if os.path.exists(db_path):
        os.remove(db_path)
    con = sqlite3.connect(db_path)
    con.execute("PRAGMA user_version = %d" % SCHEMA_VERSION)
    con.executescript(SCHEMA)
    n_rows = 0
    for f in files:
        name = os.path.basename(f)[:-4]
        meta = parse_name(name)
        ft = 0 if meta["finetune"] == 0 else 1
        con.execute("INSERT INTO runs VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", (
            name, None, "", meta["topology"], meta["model"], MODEL_CLASSES.get(meta["model"]),
            meta["merge"], MERGE_RULES.get(meta["merge"]), meta["bal"],
            BALANCINGS.get(meta["bal"]), ft, None, meta["repeat"], meta["repeat"], meta["lr"],
            meta["merge_head"], 1, "copy", 15 if ft else 20, meta["scaler"] or "local",
            "counts"))
        peers = {}
        with open(f, newline="") as fh:
            for r in csv.DictReader(fh):
                peers.setdefault(r["peer"], counts_variant(r["peer"]))
                con.execute("INSERT INTO window_counts VALUES (?,?,?,?,?,?,?,?,?,?,?,?)", (
                    name, r["peer"], r["source"], r["scope"], int(r["window"]),
                    int(r["pos_from_end"]), int(r["gt_mal"]), int(r["gt_ben"]),
                    int(r["tp"]), int(r["fp"]), int(r["tn"]), int(r["fn"])))
                n_rows += 1
        unknown = sorted(p for p, v in peers.items() if not v)
        if unknown:
            raise ValueError("%s: no variant for peers %s" % (name, ", ".join(unknown)))
        con.executemany("INSERT INTO peers VALUES (?,?,?)",
                        [(name, p, v) for p, v in sorted(peers.items())])
    con.commit()
    con.close()
    return "%s: %d runs, %d window rows from %s" % (db_path, len(files), n_rows, cdir)


def connect():
    """Open the DB; tables are rebuilt from the runs when the schema changed."""
    con = sqlite3.connect(DB)
    if con.execute("PRAGMA user_version").fetchone()[0] != SCHEMA_VERSION:
        con.executescript("DROP TABLE IF EXISTS runs; DROP TABLE IF EXISTS peers; "
                          "DROP TABLE IF EXISTS window_counts;")
        con.execute("PRAGMA user_version = %d" % SCHEMA_VERSION)
    con.executescript(SCHEMA)
    return con


def update(sweep="coresweep", backup_dir=None):
    """Ingest and report one sweep; mirror it to backup_dir when given. Never
    commits or pushes. Returns a one-line summary."""
    configure(sweep)
    os.makedirs(OUT, exist_ok=True)
    with open(os.path.join(OUT, ".lock"), "w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        con = connect()
        changed, dropped, present = ingest(con)
        report(con)
        expected = expected_runs(con)
        con.close()
        msg = ["%s runs: %d of %d (changed %d, dropped %d)"
               % (SWEEP_NAME, present, expected, changed, dropped)]
        if backup_dir:
            msg.append(backup(backup_dir))
        return " | ".join(msg)


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("cmd", choices=["update", "report", "stats", "thesis", "rq2", "runs",
                                    "chapter", "final", "fromcounts"])
    ap.add_argument("--compare", metavar="DIR", help="final: list the R1-R6 changes "
                    "against an earlier snapshot (thesis/final/snapshots/<n>runs)")
    ap.add_argument("--backup", metavar="DIR",
                    help="update: also mirror experiments/<sweep> + results/<sweep> to DIR")
    ap.add_argument("--sweep", default="coresweep", help="sweep prefix (default coresweep)")
    ap.add_argument("--scope", default="conn", choices=["conn", "all", "arp"],
                    help="stats/thesis: flows to score (default conn = the models' flows; "
                    "arp = ARP records alone, thesis only, descriptive)")
    ap.add_argument("--exclude", action="append", default=[], metavar="GLOB",
                    help="stats/thesis: also exclude runs matching GLOB (adds to "
                    "STATS_EXCLUDE)")
    a = ap.parse_args()
    if a.cmd == "fromcounts":
        configure(a.sweep)
        if os.path.exists(DB):
            ap.error("%s exists; move it aside to rebuild it from counts/" % DB)
        print(db_from_counts(a.sweep, DB))
    elif a.cmd == "report":
        configure(a.sweep)
        con = connect()
        report(con)
        con.close()
        print("report rebuilt from", DB)
    elif a.cmd == "chapter":
        configure(a.sweep)
        print(write_chapter(None, STATS_EXCLUDE.get(a.sweep, []) + a.exclude))
    elif a.cmd == "final":
        configure(a.sweep)
        print(write_final(STATS_EXCLUDE.get(a.sweep, []) + a.exclude, a.compare))
    elif a.cmd in ("stats", "thesis", "rq2", "runs"):
        configure(a.sweep)
        os.makedirs(OUT, exist_ok=True)
        if a.cmd == "stats" and a.scope == "arp":
            ap.error("stats has no arp scope (use thesis --scope arp)")
        write = {"stats": write_stats, "thesis": write_thesis,
                 "rq2": lambda con, scope, exclude: write_rq2(con, exclude),
                 "runs": lambda con, scope, exclude: write_run_tables(con, exclude)}[a.cmd]
        with open(os.path.join(OUT, ".lock"), "w") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            con = connect()
            print(write(con, a.scope, STATS_EXCLUDE.get(a.sweep, []) + a.exclude))
            con.close()
    else:
        print(update(sweep=a.sweep, backup_dir=a.backup))


if __name__ == "__main__":
    main()
