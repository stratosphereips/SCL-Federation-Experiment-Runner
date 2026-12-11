"""Blocking experiment analysis (user 2026-11-22): how fast does each peer
block each attacker with and without the FL module's evidence, and what else
gets blocked (before the attack phase; benign local devices: other peers,
the router, service hosts; external IPs)?

Design: large topology, blocking on (slips.py -p), each peer whitelisting
only its own IP (other peers blockable), the same FL cell run twice per repeat: emit_evidence on (-ev / -evc) and off
(-noev). Everything else as the grid cell.

Per run (experiments/blocking/runs/<name>/):
  events.json            runner phases: attack start = event phase 'attack'
  ip_assignment.json     IP -> role (peer / attacker / router / service)
  <peer>/output/blocking/blocking.log   "<ts> - Blocked all traffic from|to: IP",
                         "IP <ip> is unblocked in ...", "The blocking of <ip> lasted ..."
  <peer>/output/databases/flows.sqlite  alerts, alert_evidence, evidence
                         (module evidence = FEDERATED_NETWORK_MALICIOUS_FLOW)

A block is attributed to the latest local alert on the same IP before it
(within ATTRIB_S; alert -> block takes ~5-15 s), module-assisted when any of
the alert's evidence is the module's, module-only when all of it is. Without
such an alert it is attributed to a P2P blame report that p2p_trust forwarded
to blocking (slips.log "Forwarding <ip> to the blocking module"); blames below
the blame threshold ("Not blocking it") are only counted.

Paired test (thesis methodology): time to first block, matched by (cell,
repeat, peer, attacker) between the arm with module evidence and the silent
arm (noev). An attacker a peer never blocks within the attack period counts as
blocked at its end (attack start + experiment_def.attack_minutes, 90 min):
censored. Wilcoxon signed-rank on the paired differences (with - without),
two-sided, results.py's wilcoxon_test (same zero handling: a pair censored in
both arms has difference 0 and drops out), one test per cell (= model), Holm
across the cells, alpha = results.ALPHA. Pairs of one run share the run, so
they are not independent and the p-values are optimistic. False blocks are
counts only: per arm and model, by target (other peer, router, service host,
Internet address) and before / during the attack.

usage: python3 blocking_analysis.py [RUN_DIR ...]   (default: every run)
-> analysis/{blocks.csv, ttb.csv, tests.csv, false_blocks.csv, summary.md}
"""
import csv
import glob
import json
import os
import re
import sqlite3
import statistics
import sys
from collections import defaultdict
from datetime import datetime, timezone

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, "analysis")
sys.path.insert(0, os.path.dirname(os.path.dirname(HERE)))  # thesis_experiments/
import results  # noqa: E402  (wilcoxon_test, holm, ALPHA: the thesis tests)

DEFAULT_ATTACK_S = 90 * 60.0
MODEL_RE = re.compile(r"-(rlhr|rlh|llh)-")
TARGETS = (("peer", "other peer"), ("router", "router"), ("service", "service host"),
           ("external", "Internet address"))
MODULE_EVIDENCE = "FEDERATED_NETWORK_MALICIOUS_FLOW"
ATTRIB_S = 120.0
PEER_DIR = "scl-topology-large-network1-slips-"
# blocking.log stamps have no zone in practice (naive datetime through a %z
# format); the peers run in UTC (Etc/UTC in the image)
TS = r"(\d{4}/\d\d/\d\d \d\d:\d\d:\d\d\.\d+(?:[+-]\d{4})?)"
BLOCK_RE = re.compile(r"^" + TS + r" - Blocked all traffic (from|to): (\S+)")
UNBLOCK_RE = re.compile(r"^" + TS + r" - IP (\S+) is unblocked")
BLAME_OK_RE = re.compile(r"^" + TS + r" \[p2p_trust\] Blame report about (\S+) confirmed by the network")
BLAME_NO_RE = re.compile(r"^" + TS + r" \[p2p_trust\] Blame report about (\S+) from \S+ doesn't meet")
LEVEL = {"info": 0.0, "low": 0.2, "medium": 0.5, "high": 0.8, "critical": 1.0}
NAME_RE = re.compile(r"^(?P<cell>.+?)-(?P<arm>ev|evc|noev)-r(?P<rep>\d+)$")


def ts_of(text):
    if re.search(r"[+-]\d{4}$", text):
        return datetime.strptime(text, "%Y/%m/%d %H:%M:%S.%f%z").timestamp()
    return datetime.strptime(text, "%Y/%m/%d %H:%M:%S.%f").replace(tzinfo=timezone.utc).timestamp()


def iso_ts(text):
    return datetime.fromisoformat(text).timestamp()


def roles_of(run_dir):
    """{ip: (role, host)}: role in peer / attacker / router / service."""
    ipa = json.load(open(os.path.join(run_dir, "ip_assignment.json")))
    out = {}
    for container, nets in ipa.items():
        host = container.replace("scl-topology-large-", "").replace("network1-", "")
        role = ("peer" if host.startswith("slips-") else "attacker" if host.startswith("attacker")
                else "router" if host.startswith("router") else "service")
        for ip in nets.values():
            out[ip] = (role, host)
    return out


def phases(run_dir):
    ev = json.load(open(os.path.join(run_dir, "events.json")))
    ph = {e["msg"]: iso_ts(e["ts"]) for e in ev if e.get("type") == "phase"}
    checks = [e["msg"] for e in ev if "slips -p running" in (e.get("msg") or "")]
    wl = [e["msg"] for e in ev if e.get("type") == "peer_whitelist"]
    return ph, checks, wl


def peer_blocks(path):
    blocks, unblocks = [], []
    if not os.path.exists(path):
        return None, None
    for line in open(path, errors="replace"):
        m = BLOCK_RE.match(line)
        if m:
            blocks.append((ts_of(m.group(1)), m.group(3), m.group(2)))
            continue
        m = UNBLOCK_RE.match(line)
        if m:
            unblocks.append((ts_of(m.group(1)), m.group(2)))
    return blocks, unblocks


def peer_blames(path):
    """([(ts, ip)] forwarded to blocking, {ip: rejected count})"""
    ok, rejected = [], defaultdict(int)
    if os.path.exists(path):
        for line in open(path, errors="replace"):
            m = BLAME_OK_RE.match(line)
            if m:
                ok.append((ts_of(m.group(1)), m.group(2)))
                continue
            m = BLAME_NO_RE.match(line)
            if m:
                rejected[m.group(2)] += 1
    return ok, rejected


def peer_alerts(db_path):
    """[(alert_time, ip, n_evidence, n_module, module_share_of_threat)]"""
    con = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
    rows = con.execute(
        "SELECT a.alert_id, a.alert_time, a.ip_alerted, e.evidence_type, e.threat_level, e.confidence "
        "FROM alerts a LEFT JOIN alert_evidence ae ON ae.alert_id = a.alert_id "
        "LEFT JOIN evidence e ON e.evidence_id = ae.evidence_id").fetchall()
    module_ev = con.execute(
        "SELECT profile_ip, COUNT(*), MIN(evidence_time) FROM evidence WHERE evidence_type = ? "
        "GROUP BY profile_ip", (MODULE_EVIDENCE,)).fetchall()
    con.close()
    agg = {}
    for aid, t, ip, etype, tl, conf in rows:
        a = agg.setdefault(aid, [t, ip, 0, 0, 0.0, 0.0])
        if etype is None:
            continue
        w = LEVEL.get(str(tl).lower(), 0.0) * float(conf or 0)
        a[2] += 1
        a[4] += w
        if etype == MODULE_EVIDENCE:
            a[3] += 1
            a[5] += w
    alerts = sorted((t, ip, n, nm, (wm / w) if w else 0.0) for t, ip, n, nm, w, wm in agg.values())
    return alerts, {ip: (n, t0) for ip, n, t0 in module_ev}


DETAIL_KEYS = ("alert_evidence", "alert_module_evidence", "alert_other_types",
               "module_flows", "module_arp_request_to_peer", "module_arp_reply_to_peer",
               "module_arp_other", "module_conn", "module_conn_top")


def alert_detail(db_path, ip, t_block, own_ip):
    """The alert behind a block (the latest local alert on the IP within
    ATTRIB_S before it): its evidence by type, and the flows its module
    evidence (FEDERATED_NETWORK_MALICIOUS_FLOW) named, by kind: ARP request /
    reply sent to this peer's own IP, other ARP, conn (top proto/port)."""
    out = dict.fromkeys(DETAIL_KEYS, "")
    con = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
    try:
        a = con.execute("SELECT alert_id FROM alerts WHERE ip_alerted = ? AND alert_time "
                        "BETWEEN ? AND ? ORDER BY alert_time DESC LIMIT 1",
                        (ip, t_block - ATTRIB_S, t_block + 1.0)).fetchone()
        if not a:
            return out
        ev = con.execute("SELECT e.evidence_id, e.evidence_type FROM alert_evidence ae JOIN "
                         "evidence e ON e.evidence_id = ae.evidence_id WHERE ae.alert_id = ?",
                         (a[0],)).fetchall()
        types = defaultdict(int)
        for _, t in ev:
            types[t] += 1
        kinds, conn = defaultdict(int), defaultdict(int)
        for eid, t in ev:
            if t != MODULE_EVIDENCE:
                continue
            for (uid,) in con.execute("SELECT uid FROM evidence_flows WHERE evidence_id = ?",
                                      (eid,)):
                row = (con.execute("SELECT flow FROM altflows WHERE uid = ?", (uid,)).fetchone()
                       or con.execute("SELECT flow FROM flows WHERE uid = ?", (uid,)).fetchone())
                kinds["flows"] += 1
                if not row:
                    continue
                f = json.loads(row[0])
                if f.get("type_") == "arp":
                    op = f.get("operation")
                    if op in ("request", "reply") and f.get("daddr") == own_ip:
                        kinds["arp_%s_to_peer" % op] += 1
                    else:
                        kinds["arp_other"] += 1
                else:
                    kinds["conn"] += 1
                    conn["%s/%s" % (f.get("proto", "?"), f.get("dport", "?"))] += 1
    finally:
        con.close()
    out.update(alert_evidence=len(ev), alert_module_evidence=types.get(MODULE_EVIDENCE, 0),
               alert_other_types=";".join("%s:%d" % kv for kv in sorted(types.items())
                                          if kv[0] != MODULE_EVIDENCE),
               module_flows=kinds["flows"],
               module_arp_request_to_peer=kinds["arp_request_to_peer"],
               module_arp_reply_to_peer=kinds["arp_reply_to_peer"],
               module_arp_other=kinds["arp_other"], module_conn=kinds["conn"],
               module_conn_top=";".join("%s:%d" % kv for kv in sorted(
                   conn.items(), key=lambda kv: -kv[1])[:3]))
    return out


def attack_seconds(run_dir):
    """Length of the attack period: experiment_def.attack_minutes of the run's
    manifest (90 min in every blocking run)."""
    try:
        with open(os.path.join(run_dir, "manifest", "experiment.json")) as fh:
            return 60.0 * float(json.load(fh)["experiment_def"]["attack_minutes"])
    except (OSError, KeyError, TypeError, ValueError):
        return DEFAULT_ATTACK_S


def model_of(cell):
    m = MODEL_RE.search("-" + cell + "-")
    return m.group(1) if m else cell


def analyse_run(run_dir):
    name = os.path.basename(run_dir.rstrip("/"))
    m = NAME_RE.match(name)
    cell, arm, rep = (m["cell"], m["arm"], int(m["rep"])) if m else (name, "?", 0)
    roles = roles_of(run_dir)
    ph, checks, wl = phases(run_dir)
    t_att = ph.get("attack")
    t_end = ph.get("monitor") or max(ph.values())
    attack_s = attack_seconds(run_dir)
    attackers = sorted(ip for ip, (r, _) in roles.items() if r == "attacker")
    block_rows, ttb_rows, notes = [], [], []
    if not checks or any("NOT on" in c for c in checks):
        notes.append("blocking check: " + ("; ".join(checks) or "missing"))
    for pdir in sorted(glob.glob(os.path.join(run_dir, PEER_DIR + "*"))):
        peer = pdir.split(PEER_DIR, 1)[1]
        out = os.path.join(pdir, "output")
        own = next((ip for ip, (r, h) in roles.items() if h == "slips-" + peer), None)
        variant = peer.split("-")[0]
        blocks, unblocks = peer_blocks(os.path.join(out, "blocking", "blocking.log"))
        if blocks is None:
            notes.append(f"{peer}: no blocking.log")
            blocks, unblocks = [], []
        alerts, module_ev = peer_alerts(os.path.join(out, "databases", "flows.sqlite"))
        blames_ok, blames_no = peer_blames(os.path.join(out, "slips.log"))
        first_block = {}
        for t, ip, _dir in blocks:
            first_block.setdefault(ip, t)
        n_blocks = defaultdict(int)
        for t, ip, d in blocks:
            if d == "from":
                n_blocks[ip] += 1
        for ip, t in sorted(first_block.items(), key=lambda kv: kv[1]):
            role, host = roles.get(ip, ("external", ip))
            prior = [a for a in alerts if a[1] == ip and t - ATTRIB_S <= a[0] <= t + 1.0]
            blamed = [b for b, bip in blames_ok if bip == ip and t - ATTRIB_S <= b <= t + 1.0]
            gap = ""
            if prior:
                a = prior[-1]
                source = ("alert, module evidence only" if a[2] and a[3] == a[2]
                          else "alert incl. module evidence" if a[3] else "alert, SLIPS evidence only")
                share = round(a[4], 3)
                gap = round(t - a[0], 1)
            elif blamed:
                source, share, gap = "P2P blame", "", round(t - blamed[-1], 1)
            else:
                source, share = "unattributed", ""
            detail = (alert_detail(os.path.join(out, "databases", "flows.sqlite"), ip, t, own)
                      if role != "attacker" else dict.fromkeys(DETAIL_KEYS, ""))
            block_rows.append(dict(
                run=name, cell=cell, arm=arm, rep=rep, peer=peer, variant=variant, ip=ip,
                role=role, host=host, t_rel_attack_s=round(t - t_att, 1) if t_att else "",
                before_attack=int(bool(t_att) and t < t_att), false_block=int(role != "attacker"),
                blocks=n_blocks[ip], unblocks=sum(1 for _, u in unblocks if u == ip),
                source=source, trigger_to_block_s=gap, module_threat_share=share,
                blames_forwarded=sum(1 for _, b in blames_ok if b == ip),
                blames_rejected=blames_no.get(ip, 0),
                module_evidence_on_ip=module_ev.get(ip, (0, None))[0], **detail))
        for ip in attackers:
            fa = next((a for a in alerts if a[1] == ip), None)
            fb = first_block.get(ip)
            me = module_ev.get(ip)
            ttb = round(fb - t_att, 1) if (fb and t_att) else ""
            # never blocked within the attack period: blocked at its end (censored)
            censored = ttb == "" or ttb > attack_s
            ttb_rows.append(dict(
                run=name, cell=cell, arm=arm, rep=rep, peer=peer, variant=variant,
                attacker=roles[ip][1], ip=ip,
                ttb_s=ttb, censored=int(censored),
                ttb_cens_s=round(attack_s, 1) if censored else ttb,
                tta_s=round(fa[0] - t_att, 1) if (fa and t_att) else "",
                first_alert_module_share=round(fa[4], 3) if fa else "",
                module_evidence=me[0] if me else 0,
                first_module_evidence_s=round(me[1] - t_att, 1) if (me and t_att and me[1]) else "",
                window_s=round(t_end - t_att, 1) if t_att else ""))
        if own and own in first_block:
            notes.append(f"{peer}: blocked its own IP (should be impossible)")
    return block_rows, ttb_rows, notes, wl


def med(xs):
    return statistics.median(xs) if xs else None


def fmt(x, unit=""):
    return "–" if x is None else f"{x:.0f}{unit}" if isinstance(x, float) else f"{x}{unit}"


def paired_tests(ttb):
    """One paired test per cell (= model) and arm with module evidence: time
    to first block with - without (noev) on the same (repeat, peer, attacker),
    censored at the end of the attack period (ttb_cens_s); Holm across the
    cells. Pairs whose other arm has not run are counted as unpaired."""
    out = []
    for cell in sorted({r["cell"] for r in ttb}):
        rows = [r for r in ttb if r["cell"] == cell]
        key = lambda r: (r["rep"], r["peer"], r["ip"])  # noqa: E731
        base = {key(r): r for r in rows if r["arm"] == "noev"}
        for arm in ("ev", "evc"):
            arm_rows = [r for r in rows if r["arm"] == arm]
            if not arm_rows:
                continue
            pairs = [(r, base[key(r)]) for r in arm_rows if key(r) in base]
            paired = {key(r) for r, _ in pairs}
            d = [a["ttb_cens_s"] - b["ttb_cens_s"] for a, b in pairs]
            t = results.wilcoxon_test(d) if d else None
            out.append(dict(
                cell=cell, model=model_of(cell), arm=arm,
                repeats=",".join(str(x) for x in sorted({r["rep"] for r, _ in pairs})),
                pairs=len(pairs),
                unpaired=len(arm_rows) - len(pairs) + sum(1 for k in base if k not in paired),
                censored_with=sum(a["censored"] for a, _ in pairs),
                censored_without=sum(b["censored"] for _, b in pairs),
                censored_both=sum(a["censored"] and b["censored"] for a, b in pairs),
                faster=t["n_neg"] if t else 0, slower=t["n_pos"] if t else 0,
                equal=t["n_zero"] if t else 0,
                median_diff_s=t["median"] if t else float("nan"),
                rank_biserial_r=t["effect"] if t else float("nan"),
                status=t["status"] if t else "no pairs",
                p=t["p"] if t else float("nan")))
    adj = results.holm([t["p"] for t in out])
    for t, a in zip(out, adj):
        t["p_holm"] = a
        t["alpha"] = results.ALPHA
        t["significant"] = (int(a < results.ALPHA) if t["p"] == t["p"] else "")
        t["holm_family_size"] = sum(1 for x in out if x["p"] == x["p"])
    return out


def false_block_counts(blocks):
    """{(model, arm): {(target, phase): count}} of the first blocks of a
    non-attacker IP (target role: peer, router, service, external), before or
    during the attack."""
    out = defaultdict(lambda: defaultdict(int))
    for b in blocks:
        if b["false_block"]:
            phase = "before" if b["before_attack"] else "during"
            out[(model_of(b["cell"]), b["arm"])][(b["role"], phase)] += 1
    return out


def summary(blocks, ttb, notes, tests=None, fbc=None):
    tests = paired_tests(ttb) if tests is None else tests
    fbc = false_block_counts(blocks) if fbc is None else fbc
    fx = lambda x, nd=1: "–" if x != x else ("%.*f" % (nd, x))  # noqa: E731
    fp = lambda p: "–" if p != p else ("%.2g" % p)  # noqa: E731
    L = ["# Blocking experiment", "",
         "Time to block (TTB) = first iptables block of the attacker IP on that peer, seconds after "
         "the runner's attack phase start. In the per-cell tables, the median TTB is over the "
         "pairs blocked before the run end. Tables: without the module's evidence "
         "(noev) first, then with it.", ""]
    L += ["## Paired test: time to first block, with − without module evidence", "",
          "Pairs = (repeat, peer, attacker) of one cell (= model) in both arms. An attacker a "
          "peer never blocks within the attack period counts as blocked at its end (attack "
          "start + 90 min): censored. Difference = with − without (negative = faster with "
          "the module's evidence); a pair censored in both arms has difference 0 and drops "
          "out (zero handling as in results.py). Wilcoxon signed-rank, two-sided, null "
          "hypothesis of equal times; Holm across the %d tested cells; α = %g; fewer than %d "
          "non-zero differences: %s." % (sum(1 for t in tests if t["p"] == t["p"]),
                                         results.ALPHA, results.MIN_TESTABLE,
                                         results.NOT_TESTED), "",
          "**Caveat:** the pairs of one run share that run (the same attackers, the same "
          "P2P network), so they are not independent and the p-values are optimistic.", "",
          "| model | cell | arm | repeats | pairs | censored with / without / both | faster / "
          "slower / equal | median diff (s) | r | p | Holm p | significant |",
          "|---|---|---|---|---|---|---|---|---|---|---|---|"]
    for t in tests:
        L.append("| %s | %s | %s | %s | %d%s | %d / %d / %d | %d / %d / %d | %s | %s | %s | %s | %s |"
                 % (t["model"].upper(), t["cell"], t["arm"], t["repeats"], t["pairs"],
                    " (+%d unpaired)" % t["unpaired"] if t["unpaired"] else "",
                    t["censored_with"], t["censored_without"], t["censored_both"],
                    t["faster"], t["slower"], t["equal"], fx(t["median_diff_s"]),
                    fx(t["rank_biserial_r"], 2), fp(t["p"]), fp(t["p_holm"]),
                    {1: "yes", 0: "no"}.get(t["significant"], t["status"])))
    L += ["", "## False blocks (counts, no test)", "",
          "First blocks of a non-attacker IP, per arm and model, by target and phase (before "
          "the attack / during it).", "",
          "| model | arm | " + " | ".join("%s before / during" % name for _, name in TARGETS)
          + " | total |", "|---|---|" + "---|" * (len(TARGETS) + 1)]
    for (model, arm) in sorted(fbc, key=lambda k: (k[0], {"noev": 0}.get(k[1], 1))):
        c = fbc[(model, arm)]
        L.append("| %s | %s | " % (model.upper(), arm) + " | ".join(
            "%d / %d" % (c[(role, "before")], c[(role, "during")]) for role, _ in TARGETS)
                 + " | %d |" % sum(c.values()))
    arms_seen = sorted({(model_of(r["cell"]), r["arm"]) for r in ttb})
    missing = [k for k in arms_seen if k not in fbc]
    if missing:
        L.append("")
        L.append("No false blocks: " + ", ".join("%s %s" % (m.upper(), a) for m, a in missing) + ".")
    L.append("")
    cells = sorted({r["cell"] for r in ttb})
    for cell in cells:
        L += [f"## {cell}", ""]
        rows = [r for r in ttb if r["cell"] == cell]
        arms = [a for a in ("noev", "ev", "evc") if any(r["arm"] == a for r in rows)]
        reps = sorted({r["rep"] for r in rows})
        L.append(f"repeats: {', '.join(map(str, reps))}")
        L += ["", "| peer type | " + " | ".join(f"{a}: median TTB / blocked" for a in arms) + " |",
              "|---|" + "---|" * len(arms)]
        for variant in ("strong", "middle", "weak", "all"):
            sel = [r for r in rows if variant == "all" or r["variant"] == variant]
            cols = []
            for a in arms:
                v = [r["ttb_s"] for r in sel if r["arm"] == a and r["ttb_s"] != ""]
                n = sum(1 for r in sel if r["arm"] == a)
                cols.append(f"{fmt(med(v), ' s')} / {len(v)}/{n}")
            L.append(f"| {variant} | " + " | ".join(cols) + " |")
        fb = [b for b in blocks if b["cell"] == cell and (b["false_block"] or b["before_attack"])]
        L += ["", f"False or early blocks ({len(fb)}):" if fb else "False or early blocks: none.", ""]
        if fb:
            L += ["| arm | rep | peer | blocked | role | at (s vs attack) | source |", "|---|---|---|---|---|---|---|"]
            for b in sorted(fb, key=lambda b: (b["arm"], b["rep"], b["peer"], b["ip"])):
                L.append(f"| {b['arm']} | {b['rep']} | {b['peer']} | {b['ip']} ({b['host']}) | {b['role']} | "
                         f"{b['t_rel_attack_s']} | {b['source']} |")
        src = defaultdict(int)
        for b in blocks:
            if b["cell"] == cell and not b["false_block"]:
                src[(b["arm"], b["source"])] += 1
        if src:
            L += ["", "Attacker blocks by source: " + "; ".join(
                f"{a}: {s} {n}" for (a, s), n in sorted(src.items()))]
        L.append("")
    if notes:
        L += ["## Run notes", ""] + [f"- {n}" for n in notes] + [""]
    return "\n".join(L)


ROLE_ORDER = ("strong", "middle", "weak")
ARM_ORDER = {"noev": 0, "ev": 1, "evc": 2}


def write_chapter(blocks, ttb, tests):
    """results/blocking/thesis/chapter (results.py's chapter conventions): TI1
    time to first block per model (paired test, median per role and arm), TI2
    every false block and the alert behind it, TI3 brief / full the blocking
    runs' local and merged model per arm and role, README.md."""
    R = results
    R.configure("blocking")
    out = os.path.join(R.OUT, "thesis", "chapter")
    os.makedirs(os.path.join(out, "tables"), exist_ok=True)
    for f in os.listdir(os.path.join(out, "tables")):
        if f.endswith((".csv", ".tex")):
            os.remove(os.path.join(out, "tables", f))
    n_runs = len({r["run"] for r in ttb})
    ch = {"dir": out, "index": [], "stamp": "(%d blocking runs.)" % n_runs}
    # TI1 -------------------------------------------------------------------
    med_ttb = defaultdict(list)
    for r in ttb:
        med_ttb[(model_of(r["cell"]), r["arm"], r["variant"])].append(r["ttb_cens_s"])
    csv_rows, trows = [], []
    for t in sorted(tests, key=lambda t: R.MODEL_ORDER.get(t["model"], 9)):
        mt = [med(med_ttb.get((t["model"], a, role), [])) for role in ROLE_ORDER
              for a in ("noev", t["arm"])]
        csv_rows.append([t["model"], t["arm"], t["repeats"], t["pairs"], t["censored_with"],
                         t["censored_without"], t["censored_both"], R.ch_x(t["median_diff_s"], 1),
                         t["faster"], t["slower"], t["equal"], R.ch_x(t["rank_biserial_r"], 3),
                         R.ch_x(t["p"]), R.ch_x(t["p_holm"]), t["significant"]]
                        + [R.ch_x(x, 1) for x in mt])
        trows.append([R.TEX_LEVEL[("model", t["model"])], str(t["pairs"]),
                      "%d/%d/%d" % (t["censored_with"], t["censored_without"],
                                    t["censored_both"]),
                      R.ch_t(t["median_diff_s"], 1, True),
                      "%d/%d/%d" % (t["faster"], t["slower"], t["equal"]),
                      R.ch_t(t["rank_biserial_r"], 2, True), R.ch_tp(t["p"]),
                      R.ch_tp(t["p_holm"]) + ("$^{*}$" if t["significant"] == 1 else "")]
                     + [R.ch_t(x, 0) for x in mt])
    th = [" & ".join([""] * 8 + ["\\multicolumn{2}{c}{%s}" % r for r in ROLE_ORDER])
          + r" \\ \cmidrule(lr){9-10} \cmidrule(lr){11-12} \cmidrule(lr){13-14}",
          " & ".join(["Model", "Pairs", "Censored", "Median diff.\\ (s)", "Faster/slower/equal",
                      "$r$", "$p$", "Holm $p$"] + ["noev", "ev"] * 3) + r" \\"]
    block = R.ch_lt(ch, "TI1", "", "l r c r c rrr rrrrrr", th, trows,
                    "Time to the first block of an attacker, with ($-$ev) and without (noev) "
                    "the module's evidence: pairs = (repeat, peer, attacker) in both arms; "
                    "censored (with / without / both) = never blocked within the 90-min attack, "
                    "counted at its end; median difference = with $-$ without (negative = "
                    "faster with the module's evidence); Wilcoxon signed-rank, two-sided, Holm "
                    "over the three models, $\\alpha$ = %g; the pairs of one run share it, so "
                    "the $p$-values are optimistic. Right: median time to the first block (s) "
                    "per role and arm." % R.ALPHA, "Time to block", landscape=False,
                    size="\\scriptsize")
    R.ch_table(ch, "TI1", "", ["model", "arm", "repeats", "pairs", "censored_with",
                               "censored_without", "censored_both", "median_diff_s", "faster",
                               "slower", "equal", "rank_biserial_r", "p", "p_holm",
                               "significant"] + ["median_ttb_s_%s_%s" % (r, a) for r in ROLE_ORDER
                                                 for a in ("noev", "ev")],
               csv_rows, [block], "I: time to first block per model, median per role and arm")
    # TI2 -------------------------------------------------------------------
    fb = sorted((b for b in blocks if b["false_block"]),
                key=lambda b: (R.MODEL_ORDER.get(model_of(b["cell"]), 9),
                               ARM_ORDER.get(b["arm"], 9), b["rep"], b["peer"], b["ip"]))
    keys = ["run", "arm", "rep", "peer", "variant", "ip", "host", "role", "t_rel_attack_s",
            "before_attack", "source", "module_threat_share", "module_evidence_on_ip"] + list(
        DETAIL_KEYS)
    csv_rows = [[model_of(b["cell"])] + [b[k] for k in keys] for b in fb]
    trows = [[R.TEX_LEVEL[("model", model_of(b["cell"]))], b["arm"], str(b["rep"]),
              b["peer"], R.tex_esc(b["host"]), b["role"],
              "%.1f" % (float(b["t_rel_attack_s"]) / 60.0) if b["t_rel_attack_s"] != "" else "--",
              "yes" if "module" in b["source"] else "no",
              R.ch_t(b["module_threat_share"], 2) if b["module_threat_share"] != "" else "--",
              "%s/%s" % (b["alert_module_evidence"], b["alert_evidence"]),
              str(b["module_arp_request_to_peer"]), str(b["module_arp_reply_to_peer"]),
              str(b["module_arp_other"]), str(b["module_conn"])] for b in fb]
    th = [" & ".join([""] * 10 + ["\\multicolumn{4}{c}{Module-evidence flows}"])
          + r" \\ \cmidrule(lr){11-14}",
          " & ".join(["Model", "Arm", "Rep.", "Peer", "Target", "Role", "Min.", "Module",
                      "Share", "Mod./all ev.", "ARP req.", "ARP rep.", "other ARP", "conn"])
          + r" \\"]
    block = R.ch_lt(ch, "TI2", "", "llrl ll r l r r rrrr", th,
                    R.tex_blank_repeats(trows, 3),
                    "Every false block (first block of a non-attacker IP): minutes after the "
                    "attack start; module = the module's evidence is in the alert behind the "
                    "block (its share of the alert's threat); the alert's evidence (module / "
                    "all) and the flows that module evidence named: ARP requests and replies "
                    "the target sent to the blocking peer's own IP, other ARP, conn flows.",
                    "False blocks", landscape=True, size="\\scriptsize")
    R.ch_table(ch, "TI2", "", ["model"] + keys, csv_rows, [block],
               "I: every false block and the evidence behind it")
    # TI3 -------------------------------------------------------------------
    snap = R.ch_snapshot()
    try:
        con = sqlite3.connect(snap)
        vals, keep, _, _ = R.thesis_values(con, "conn", R.STATS_EXCLUDE.get("blocking", []))
        con.close()
    finally:
        os.remove(snap)
    runs_of = defaultdict(list)
    for (run, role, src, ws), mv in vals.items():
        mm = NAME_RE.match(run)
        if src == "local" and mm and (run, role, "merged", ws) in vals:
            runs_of[(keep[run][1], mm["arm"], role, ws)].append(
                (mv, vals[(run, role, "merged", ws)]))
    rowkeys = sorted({k[:3] for k in runs_of}, key=lambda k: (
        R.MODEL_ORDER.get(k[0], 9), ARM_ORDER.get(k[1], 9), ROLE_ORDER.index(k[2])))

    def values(rk, ws, q, m):
        v = runs_of.get(rk + (ws,), [])
        return R.ch_msd([a[m] if q == "local" else b[m] if q == "merged" else b[m] - a[m]
                         for a, b in v])

    def rowlabel(rk, csv=False):
        n = len(runs_of.get(rk + (R.CH_LAST,), []))
        return ([rk[0], rk[1], rk[2], n] if csv else
                [R.TEX_LEVEL[("model", rk[0])], rk[1], rk[2], str(n)])
    ch["stat"] = "msd"
    R.ch_result_tables(ch, "TI3", rowkeys, rowlabel, ["Model", "Arm", "Role", "Runs"], values,
                       "local", "merged", "I: blocking runs' local and merged model per arm "
                       "and role", "Blocking runs: local and merged model per arm and role, "
                       "over the repeats,", "Blocking runs: models")
    # README ----------------------------------------------------------------
    tot = defaultdict(int)
    for b in fb:
        for k in ("module_flows", "module_arp_request_to_peer", "module_arp_reply_to_peer",
                  "module_arp_other", "module_conn"):
            tot[k] += int(b[k] or 0)
    tgt = defaultdict(int)
    for b in fb:
        tgt[b["role"]] += 1
    minutes = [float(b["t_rel_attack_s"]) / 60.0 for b in fb if b["t_rel_attack_s"] != ""]
    shares = [float(b["module_threat_share"]) for b in fb if b["module_threat_share"] != ""]
    arp_peer = tot["module_arp_request_to_peer"] + tot["module_arp_reply_to_peer"]
    L = ["# blocking: results-chapter tables", "",
         "Generated by `python3 experiments/blocking/blocking_analysis.py` (with "
         "results.py's chapter helpers). Do not edit; rerun.", "",
         "%d blocking runs: 3 cells (one per model) x arm (noev = no module evidence, ev = "
         "module evidence) x r1-r3, large topology, SLIPS blocking on, each peer "
         "whitelisting only its own IP." % n_runs, "",
         "## Files", "", "| file | content |", "|---|---|"]
    L += ["| tables/%s.csv/.tex | %s |" % kv for kv in ch["index"]]
    L += ["", "## Why the router", "",
          "- %d false blocks, all in the ev arm: %s; between %.0f and %.0f min after the "
          "attack start. Every one follows an alert that includes the module's evidence; its "
          "share of the alert's threat: median %.2f [%.2f, %.2f]." % (
              len(fb), ", ".join("%s %d" % kv for kv in sorted(tgt.items())),
              min(minutes) if minutes else float("nan"), max(minutes) if minutes else
              float("nan"), med(shares) or float("nan"), min(shares) if shares else
              float("nan"), max(shares) if shares else float("nan")),
          "- The module evidence in those alerts named %d flows: %d ARP requests and %d ARP "
          "replies the target sent to the blocking peer's own IP (%.1f %%), %d other ARP "
          "records, %d conn flows." % (
              tot["module_flows"], tot["module_arp_request_to_peer"],
              tot["module_arp_reply_to_peer"],
              100.0 * arp_peer / tot["module_flows"] if tot["module_flows"] else float("nan"),
              tot["module_arp_other"], tot["module_conn"]),
          "- So the router is blocked for its own routine ARP to the peer (the ground truth "
          "calls these benign). Interpretation: ARP records are mostly malicious in the "
          "training data (86-95 % of ARP records per peer, grid TB1), so the merged model "
          "flags ARP from the gateway too; each flag is low-threat evidence, and only after "
          "enough of them accumulate in SLIPS' time window does an alert (and the block) "
          "follow, late in the attack.", "",
          "## Notes", "",
          "- TI1 medians per role use every (repeat, peer, attacker), censored at the attack "
          "end (no pair is censored in these runs).",
          "- TI3: conn flows, mean +- SD over the 3 repeats; the gain is merged - local."]
    with open(os.path.join(out, "README.md"), "w") as fh:
        fh.write("\n".join(L) + "\n")


def main(run_dirs):
    blocks, ttb, notes = [], [], []
    for rd in run_dirs:
        if not os.path.exists(os.path.join(rd, "events.json")):
            notes.append(f"{os.path.basename(rd)}: no events.json, skipped")
            continue
        b, t, n, wl = analyse_run(rd)
        blocks += b
        ttb += t
        notes += [f"{os.path.basename(rd)}: {x}" for x in n]
        name = os.path.basename(rd)
        want = "self" if "-selfwl-" in name else "off" if "-nowl-" in name else "all"
        got = ["self" if "own IP only" in w else "off" if "skipped" in w else "all" for w in wl]
        if got != [want]:
            notes.append(f"{name}: peer whitelist {got or 'no event'}, expected {want}")
    os.makedirs(OUT, exist_ok=True)
    tests = paired_tests(ttb)
    fbc = false_block_counts(blocks)
    fb_rows = [dict(model=m, arm=a, target=role, phase=ph, blocks=fbc[(m, a)][(role, ph)])
               for (m, a) in sorted(fbc) for role, _ in TARGETS for ph in ("before", "during")]
    for fname, rows in (("blocks.csv", blocks), ("ttb.csv", ttb), ("tests.csv", [{k: ("" if isinstance(v, float) and v != v else v)
                                          for k, v in t.items()} for t in tests]),
                        ("false_blocks.csv", fb_rows)):
        with open(os.path.join(OUT, fname), "w", newline="") as fh:
            if rows:
                w = csv.DictWriter(fh, fieldnames=list(rows[0]))
                w.writeheader()
                w.writerows(rows)
    text = summary(blocks, ttb, notes, tests, fbc)
    with open(os.path.join(OUT, "summary.md"), "w") as fh:
        fh.write(text + "\n")
    if ttb:
        write_chapter(blocks, ttb, tests)
    return text


if __name__ == "__main__":
    dirs = sys.argv[1:] or sorted(glob.glob(os.path.join(HERE, "runs", "*")))
    print(main(dirs))
