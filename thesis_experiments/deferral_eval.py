#!/usr/bin/env python3
"""Flip / alert-latency evaluation (offline) for finished runs.

The module labels a flow malicious only through alerts (alert -> its
correlated evidences -> their flow uids). A flow sits in the 5-minute
training window (ring cell) it arrived in; K windows after that window's
close its label is FINALIZED (K = label_finalize_delay_windows). It then
trains once - at finalize, or later when its batch is below
min_training_samples and is carried over. An alert that cites the flow at or
before finalize is the intended labeling mechanism (lag 0 = at its own
window's close, lag 1..K = late but still in the ring). An alert that cites
it only AFTER finalize would turn an already-final benign label malicious -
that, and only that, is a FLIP (bad by methodology). A fixed latency says
nothing on its own: a flow arriving 30 s before its window closes flips with
a 40 s alert.

Per peer of /var/lib/scl-experiments/<run>/<peer>/slips_output/:
  trained : federated_network_module/trained_labels.jsonl, one row per
            trained flow (conn flows AND ARP records - the module trains
            both). This is the flip population and the percentage
            denominator, exactly as in the module's label_flips.log.
  K       : metadata/slips_p2p.yaml label_finalize_delay_windows; when the
            key is absent, the module's own logs (local_train.log
            '--- ring | pending N cells' -> N, else slips.log 'ring warm-up
            (n/K cells)'); else the module default 1. Reported as k_source.
  arrival : the ring cell (window) the flow sat in. Rows carrying
            "arrival_window" give it exactly; older rows only have
            train_window, so arrival = train_window - K, which is wrong for
            carried batches (they train later than finalize). Such results
            are marked arrival_approx; local_train.log tells how many cells
            were carried (carried_cells, trained_in_carried_batches).
  alert w : alert_uids.jsonl, the module's own record: per window close, the
            uids cited by alerts created since the previous close.
  lag     : first usable alert window - arrival, in windows. An alert that
            reached the module before the flow ("pre-flow", lag < 0) still
            labels it while its uid set is retained (R windows, slips.log
            "Alert uid retention: R windows"; R = 1 before that feature).
  flip(K) : the flow's lag > K. Reported for K = 0..4 from one run; at the
            run's own K it matches the module's online label_flips.log
            (online_flips) - except (a) flows of carried batches cited while
            they waited (flips_while_pending, only visible with exact
            arrival): the module before the pending-flip fix missed those;
            (b) flips cited after the log's last write (it is written only
            when a batch trains or at shutdown): flips_after_online_log.
  missed_alert_before_flow: every alert citing the flow expired before it
            arrived (lag < 1 - R) - it stays benign. A lost label, no flip.
  latency : first alert time (alerts.json) - flow end (start + dur), in
            seconds, for the same alerted trained flows (context only).

Output (per run, in experiments/<run>/): flip_latency.json (per-peer
results) and, with --plot, flip-latency.png; plus a per-peer text summary
on stdout.

Usage: deferral_eval.py <run> [<run2> ...] [--root DIR] [--plot]
       [--attackers 172.20.1.17,...]
"""
import argparse
import collections
import json
import os
import re
import sqlite3
import statistics
from datetime import datetime, timezone

from expdirs import experiment_dir
WINDOW_S = 300  # module training window (small window)
K_VALUES = (0, 1, 2, 3, 4)
DEFAULT_K = 1  # module default of label_finalize_delay_windows
CLOSE_RE = re.compile(
    r"^(\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2}\.\d+) \[federated_network_module\] "
    r"Training window (\d+) closed")
RETENTION_RE = re.compile(r"Alert uid retention: (\d+) windows")
K_YAML_RE = re.compile(r'\s*label_finalize_delay_windows:\s*[\'"]?(\d+)')
WARMUP_RE = re.compile(r"ring warm-up \(\d+/(\d+) cells\)")
RING_RE = re.compile(r"^--- ring \| pending (\d+) cells")
TRAIN_RE = re.compile(r"^--- \w+_(\d+) \| \d+ mal, \d+ ben ---")
ONLINE_RE = re.compile(r"@window_(\d+) \| flips: (\d+) / (\d+) \(([\d.]+)%\)")


def epoch(ts):
    return datetime.fromisoformat(ts).timestamp()


def load_window_closes(slips_log):
    """Sorted epoch times of the module's training-window closes (UTC)."""
    closes = {}
    with open(slips_log, encoding='utf8', errors='replace') as fh:
        for line in fh:
            m = CLOSE_RE.match(line)
            if m:
                t = datetime.strptime(m.group(1), '%Y/%m/%d %H:%M:%S.%f')
                closes[int(m.group(2))] = t.replace(tzinfo=timezone.utc).timestamp()
    return [closes[w] for w in sorted(closes)]


def load_retention(slips_log):
    """Alert uid retention in windows (1 for runs before the feature)."""
    with open(slips_log, encoding='utf8', errors='replace') as fh:
        for line in fh:
            m = RETENTION_RE.search(line)
            if m:
                return int(m.group(1))
    return 1


def load_ring_log(local_train_log):
    """Ring audit of local_train.log: K and carried (sub-threshold) cells.

    Every finalize writes '--- ring | pending N cells ...' (N = K once the
    ring is warm); every training batch then writes '--- window_W | m mal,
    b ben ---'. Ring lines without a batch line before the next ring line
    are finalized cells that were carried into the next batch.

    :return: {'pending': Counter of N, 'carried_into': {train window: cells
              carried into that batch}, 'tail': finalized cells never
              trained}, or None when the log has no ring lines (old format)
    """
    pending, carried_into, since_train = collections.Counter(), {}, 0
    try:
        with open(local_train_log, encoding='utf8', errors='replace') as fh:
            for line in fh:
                m = RING_RE.match(line)
                if m:
                    pending[int(m.group(1))] += 1
                    since_train += 1
                    continue
                m = TRAIN_RE.match(line)
                if m and since_train:
                    if since_train > 1:
                        carried_into[int(m.group(1))] = since_train - 1
                    since_train = 0
    except OSError:
        return None
    if not pending:
        return None
    return {'pending': pending, 'carried_into': carried_into, 'tail': since_train}


def load_run_k(peer_out, ring=None):
    """label_finalize_delay_windows the peer ran with, and where it came from.

    yaml key -> local_train.log ring lines -> slips.log warm-up -> default 1.

    :return: (K, source)
    """
    k_yaml = None
    try:
        with open(os.path.join(peer_out, 'metadata', 'slips_p2p.yaml'), encoding='utf8') as fh:
            for line in fh:
                m = K_YAML_RE.match(line)
                if m:
                    k_yaml = int(m.group(1))
                    break
    except OSError:
        pass
    k_log, log_source = None, None
    if ring:
        k_log, log_source = ring['pending'].most_common(1)[0][0], 'local_train.log ring'
    else:
        try:
            with open(os.path.join(peer_out, 'slips.log'), encoding='utf8', errors='replace') as fh:
                for line in fh:
                    m = WARMUP_RE.search(line)
                    if m:
                        k_log, log_source = int(m.group(1)), 'slips.log ring warm-up'
                        break
        except OSError:
            pass
    if k_yaml is not None:
        if k_log is not None and k_log != k_yaml:
            print(f'  WARNING {peer_out}: yaml K={k_yaml} but {log_source} K={k_log}')
        return k_yaml, 'slips_p2p.yaml'
    if k_log is not None:
        return k_log, log_source
    return DEFAULT_K, 'default'


def load_trained(path):
    """flow_id -> trained-flow record (uid, label, train/arrival window, IPs)."""
    out = {}
    with open(path, encoding='utf8') as fh:
        for line in fh:
            try:
                r = json.loads(line)
            except json.JSONDecodeError:
                continue
            fid = r.get('flow_id') or r.get('uid')
            if not fid or r.get('train_window') is None:
                continue
            arrival = r.get('arrival_window')
            out[fid] = {'uid': str(r.get('uid') or '').strip(),
                        'label': int(r.get('label', 0)),
                        'train_window': int(r['train_window']),
                        'arrival_window': int(arrival) if arrival is not None else None,
                        'saddr': str(r.get('saddr', '')),
                        'daddr': str(r.get('daddr', ''))}
    return out


def label_quality(trained, attackers):
    """Training labels (as trained, flips NOT applied) vs attacker-IP GT."""
    tp = fp = tn = fn = 0
    for r in trained.values():
        label = r['label']
        gt = r['saddr'] in attackers or r['daddr'] in attackers
        if label and gt:
            tp += 1
        elif label:
            fp += 1
        elif gt:
            fn += 1
        else:
            tn += 1
    prec = tp / (tp + fp) if tp + fp else None
    rec = tp / (tp + fn) if tp + fn else None
    f1 = 2 * prec * rec / (prec + rec) if prec and rec else 0.0
    n = tp + fp + tn + fn
    return {'tp': tp, 'fp': fp, 'tn': tn, 'fn': fn,
            'precision': round(prec, 4) if prec is not None else None,
            'recall': round(rec, 4) if rec is not None else None,
            'f1': round(f1, 4), 'accuracy': round((tp + tn) / n, 4) if n else None}


def load_alert_windows(path):
    """uid -> set of window closes at which the module matched it from alerts."""
    seen = {}
    with open(path, encoding='utf8') as fh:
        for line in fh:
            try:
                r = json.loads(line)
            except json.JSONDecodeError:
                continue
            w = r.get('window')
            for uid in r.get('uids') or []:
                if uid:
                    seen.setdefault(uid, set()).add(w)
    return seen


def load_flows(sqlite_path):
    """uid -> {'ready': start + dur, 'saddr', 'daddr', 'kind'} for every
    record the module fetches: conn flows and ARP records (altflows)."""
    flows = {}
    db = sqlite3.connect(f'file:{sqlite_path}?mode=ro', uri=True)
    try:
        for kind, query in (
                ('arp', "select uid, flow from altflows where flow_type = 'arp'"),
                ('conn', 'select uid, flow from flows')):
            try:
                rows = db.execute(query).fetchall()
            except sqlite3.Error:
                continue
            for uid, raw in rows:
                try:
                    f = json.loads(raw)
                    st = float(f.get('starttime') or 0)
                    dur = float(f.get('dur') or 0)
                except (TypeError, ValueError, json.JSONDecodeError):
                    continue
                if uid and st:  # conn last: it wins a (never seen) uid clash
                    flows[uid] = {'ready': st + max(dur, 0.0), 'kind': kind,
                                  'saddr': str(f.get('saddr', '')),
                                  'daddr': str(f.get('daddr', ''))}
    finally:
        db.close()
    return flows


def load_first_alert_per_uid(alerts_json):
    """uid -> time of the first ALERT whose correlated evidence cites it."""
    evidence_uids, alerts = {}, []
    with open(alerts_json, encoding='utf8') as fh:
        for line in fh:
            line = line.strip()
            if not line.startswith('{'):
                continue
            try:
                row = json.loads(line)
            except json.JSONDecodeError:
                continue
            if 'CorrelID' in row:
                try:
                    alerts.append((epoch(row['CreateTime']), row['CorrelID']))
                except (KeyError, TypeError, ValueError):
                    continue
            else:
                try:
                    note = json.loads(row.get('Note') or '{}')
                except json.JSONDecodeError:
                    note = {}
                uids = [u for u in note.get('uids') or [] if u]
                if row.get('ID') and uids:
                    evidence_uids[row['ID']] = uids
    first = {}
    for t, correl in alerts:
        for evidence_id in correl:
            for uid in evidence_uids.get(evidence_id, ()):
                if uid not in first or t < first[uid]:
                    first[uid] = t
    return first, len(alerts)


def load_online_flips(label_flips_log):
    """The module's last cumulative '@window_W | flips: F / T (P%)' line.

    :return: (F, T, P, W) or None; W = the close of that last write
    """
    last = None
    try:
        with open(label_flips_log, encoding='utf8', errors='replace') as fh:
            for line in fh:
                m = ONLINE_RE.search(line)
                if m:
                    last = (int(m.group(2)), int(m.group(3)), float(m.group(4)),
                            int(m.group(1)))
    except OSError:
        pass
    return last


def percentile(vals, q):
    vals = sorted(vals)
    return vals[max(0, min(len(vals) - 1, round(q / 100 * (len(vals) - 1))))]


def pct(num, den):
    return round(100.0 * num / den, 2) if den else None


def eval_peer(peer_dir, attackers):
    peer_out = os.path.join(peer_dir, 'slips_output')
    fl_dir = os.path.join(peer_out, 'federated_network_module')
    flows = load_flows(os.path.join(peer_out, 'databases', 'flows.sqlite'))
    first, n_alerts = load_first_alert_per_uid(
        os.path.join(peer_out, 'alerts', 'alerts.json'))
    closes = load_window_closes(os.path.join(peer_out, 'slips.log'))  # timestamped copy
    ring = load_ring_log(os.path.join(fl_dir, 'local_train.log'))
    run_k, k_source = load_run_k(peer_out, ring)
    retention = load_retention(os.path.join(peer_out, 'slips.log'))
    trained = load_trained(os.path.join(fl_dir, 'trained_labels.jsonl'))
    alert_window = load_alert_windows(os.path.join(fl_dir, 'alert_uids.jsonl'))
    online = load_online_flips(os.path.join(fl_dir, 'label_flips.log'))

    exact_rows = sum(1 for r in trained.values() if r['arrival_window'] is not None)
    if trained and exact_rows == len(trained):
        arrival_source = 'trained_labels.arrival_window'
    elif exact_rows:
        arrival_source = (f'mixed: arrival_window on {exact_rows}/{len(trained)} rows, '
                          'rest train_window - K')
    else:
        arrival_source = 'train_window - K (approx: carried batches train after finalize)'
    carried_into = ring['carried_into'] if ring else {}

    usable_from = 1 - retention  # earliest lag a retained pre-flow alert still labels
    flips = {k: 0 for k in K_VALUES}
    flips_conn = {k: 0 for k in K_VALUES}
    lags, expired_lags, lat, timed = [], [], [], []  # timed: (lag, latency) per lat entry
    missed_early = flips_carried = flips_pending = flips_after_log = 0
    online_last = online[3] if online else None
    alerted_uids = set()
    for r in trained.values():
        windows = alert_window.get(r['uid'])
        if not r['uid'] or not windows:
            continue
        alerted_uids.add(r['uid'])
        exact = r['arrival_window'] is not None
        arrival = r['arrival_window'] if exact else r['train_window'] - run_k
        rel = sorted(w - arrival for w in windows)
        usable = [x for x in rel if x >= usable_from]
        if not usable:  # every alert expired before the flow arrived
            missed_early += 1
            expired_lags.append(rel[-1])
            continue
        lag = usable[0]
        lags.append(lag)
        is_conn = flows.get(r['uid'], {}).get('kind') == 'conn'
        for k in K_VALUES:
            if lag > k:
                flips[k] += 1
                flips_conn[k] += is_conn
        if lag > run_k:
            flips_carried += r['train_window'] in carried_into
            # cited at a close after the module's last label_flips.log write
            flips_after_log += online_last is not None and arrival + lag > online_last
            # cited only between finalize and the (carried) batch's training
            flips_pending += exact and all(
                arrival + x <= r['train_window'] for x in rel if x > run_k)
        f, t = flows.get(r['uid']), first.get(r['uid'])
        if f is not None and t is not None:
            lat.append(max(0.0, t - f['ready']))
            timed.append((lag, lat[-1]))
    alerted = len(lags) + missed_early  # trained flows that any alert ever cites
    trained_uids = {r['uid'] for r in trained.values()}
    trained_kinds = {flows[u]['kind'] for u in trained_uids if u in flows}
    row = {
        'run_k': run_k,
        'k_source': k_source,
        'alert_retention_windows': retention,
        'arrival_source': arrival_source,
        'arrival_approx': exact_rows < len(trained),
        'flows': sum(1 for f in flows.values() if f['kind'] == 'conn'),
        'arp_records': sum(1 for f in flows.values() if f['kind'] == 'arp'),
        'trained_flows': len(trained),
        'trained_total': len(trained),  # flip_pct denominator (= module's trained)
        'trained_conn': sum(1 for r in trained.values()
                            if flows.get(r['uid'], {}).get('kind') == 'conn'),
        'alerts': n_alerts,
        'windows': len(closes),
        'alerted': alerted,
        # cited records of a kind the module trains (old modules: conn only)
        'alerted_untrained': sum(1 for u in alert_window if u not in trained_uids
                                 and flows.get(u, {}).get('kind') in trained_kinds),
        'cited_uids_not_conn': sum(1 for u in alert_window
                                   if flows.get(u, {}).get('kind') != 'conn'),
        'online_flips': online[0] if online else None,
        'online_trained': online[1] if online else None,
        'online_flip_pct': online[2] if online else None,
        'online_last_window': online_last,
        'flips_after_online_log': flips_after_log if online else None,
        'carried_cells': sum(carried_into.values()) if ring else None,
        'trained_in_carried_batches': (sum(1 for r in trained.values()
                                           if r['train_window'] in carried_into)
                                       if ring else None),
        'flips_in_carried_batches': flips_carried if ring else None,
        'flips_while_pending': flips_pending if exact_rows else None,
    }
    row['missed_alert_before_flow'] = missed_early
    for k in K_VALUES:
        labeled_k = alerted - flips[k] - missed_early  # malicious at train time
        row[f'flips_k{k}'] = flips[k]
        row[f'flips_conn_k{k}'] = flips_conn[k]
        row[f'malicious_at_train_k{k}'] = labeled_k
        # share of all TRAINED flows - same denominator as label_flips.log
        row[f'flip_pct_k{k}'] = pct(flips[k], len(trained))
        # share of the trained flows any alert cites
        row[f'flip_pct_of_alerted_k{k}'] = pct(flips[k], alerted)
        # relative to the flows that were actually labeled malicious
        row[f'flip_pct_of_malicious_k{k}'] = pct(flips[k], labeled_k)
    row['lag_windows_hist'] = dict(sorted(collections.Counter(lags + expired_lags).items()))
    if lat:
        row.update(latency_median_s=round(statistics.median(lat), 1),
                   latency_p90_s=round(percentile(lat, 90), 1),
                   latency_p99_s=round(percentile(lat, 99), 1))
    if attackers:
        row['train_label_vs_gt'] = label_quality(trained, attackers)
        gt = [u for u, f in flows.items() if f['kind'] == 'conn'
              and (f['saddr'] in attackers or f['daddr'] in attackers)]
        row['gt_malicious'] = len(gt)
        row['gt_malicious_never_alerted'] = sum(1 for u in gt if u not in first)
    return row, (lags, expired_lags, lat, timed)


# chart colors: first alert in the flow's own window = blue, in the next one =
# light blue, later (flip) = red.
C_ON_TIME, C_LATE, C_FLIP = '#2a78d6', '#86b6ef', '#e34948'
INK, INK_2, GRID, AXIS = '#0b0b0b', '#52514e', '#e1e0d9', '#c3c2b7'
ROLE_ORDER = ('strong', 'middle', 'weak')
TIME_TICKS = ((1, '1 s'), (10, '10 s'), (60, '1 min'), (600, '10 min'), (3600, '1 h'),
              (36000, '10 h'))


def peer_roles(run, peers):
    """peer dir -> role (strong / middle / weak) from the run's collected
    manifest (experiments/<sweep>/runs/<run>/manifest/topology.json); a peer
    that cannot be mapped keeps its own name."""
    try:
        import glob
        import results
        here = os.path.dirname(os.path.abspath(__file__))
        hits = glob.glob(os.path.join(here, 'experiments', '*', 'runs', run))
        vmap = results.variant_map(hits[0]) if hits else {}
    except Exception:  # noqa: BLE001 - labels only; fall back to peer names
        vmap = {}
    out = {}
    for peer in peers:
        host = re.sub(r'^slips-(\d+)$', r's\1', peer)
        out[peer] = (results.peer_of('x-' + host, vmap)[1] if vmap else None) or peer
    return out


def render(run, per_peer, out_path, roles=None):
    """Alert timing of one run's alerted trained flows. Left: the window of
    each flow's first alert, per peer role (peers pooled per role; per peer
    without roles): its own window (on time), the next one, or later (flip).
    Right: time from flow end to the first alert, all peers, as a histogram
    on log-spaced bins (values under 1 s in the first bin); each bar is split
    by the same three outcomes, since one delay can be on time, late or a flip
    depending on when in its window the flow arrived."""
    import matplotlib
    matplotlib.use('Agg')
    import matplotlib.pyplot as plt
    from matplotlib.patches import Patch
    from matplotlib.ticker import MaxNLocator, PercentFormatter
    import numpy as np
    roles = roles or {}
    groups, timed = {}, []
    for peer, (_, (lags, _, _, pairs)) in per_peer.items():
        groups.setdefault(roles.get(peer, peer), []).extend(lags)
        timed += pairs
    groups = {r: g for r, g in groups.items() if g}
    if not groups:
        return
    order = sorted(groups, key=lambda r: (ROLE_ORDER.index(r) if r in ROLE_ORDER else 9, r))
    outcome = lambda lag: 0 if lag <= 0 else 1 if lag == 1 else 2  # noqa: E731
    colors = (C_ON_TIME, C_LATE, C_FLIP)

    plt.rcParams.update({'font.size': 8, 'axes.edgecolor': AXIS, 'axes.linewidth': 0.8,
                         'axes.labelcolor': INK_2, 'xtick.color': INK_2, 'ytick.color': INK_2,
                         'xtick.major.size': 0, 'ytick.major.size': 0, 'axes.spines.top': False,
                         'axes.spines.right': False, 'pdf.fonttype': 42})
    fig_h = 2.5 + 0.3 * len(order)
    fig, (ax_l, ax_t) = plt.subplots(1, 2, figsize=(7.2, fig_h), gridspec_kw={'width_ratios': [1, 1.15]})
    fig.subplots_adjust(left=0.1 if all(r in ROLE_ORDER for r in order) else 0.14, right=0.97,
                        top=1 - 1.0 / fig_h, bottom=0.62 / fig_h, wspace=0.42)
    fig.suptitle('How quickly alerts label the flows the module trains on', x=0.5, y=1 - 0.1 / fig_h,
                 ha='center', va='top', fontsize=10, fontweight='bold', color=INK)
    fig.legend(handles=[Patch(color=C_ON_TIME, label='on time: own window'),
                        Patch(color=C_LATE, label='late: next window'),
                        Patch(color=C_FLIP, label='flip: later, trained as benign')],
               loc='upper center', bbox_to_anchor=(0.5, 1 - 0.36 / fig_h), ncol=3, frameon=False,
               fontsize=8, handlelength=1.2, columnspacing=1.8)

    # left: window of the first alert per role, % of that role's alerted trained flows
    for y, r in enumerate(order):
        n = len(groups[r])
        counts = collections.Counter(outcome(x) for x in groups[r])
        left = 0.0
        for c in range(3):
            w = 100.0 * counts[c] / n
            if w:
                ax_l.barh(y, w, left=left, height=0.5, color=colors[c], edgecolor='white', linewidth=1)
                if c < 2 and w >= 14:
                    ax_l.text(left + 1.5, y, f'{w:.0f}%', va='center', ha='left', fontsize=7,
                              color='white' if c == 0 else INK)
            left += w
        flip = 100.0 * counts[2] / n
        ax_l.text(102, y, f'{flip:.1f}%' if flip >= 0.05 else '<0.1%' if flip else '0%',
                  va='center', ha='left', fontsize=7, color=INK, clip_on=False)
    ax_l.set_xlim(0, 100)
    ax_l.set_ylim(len(order) - 0.5, -0.5)
    ax_l.set_xticks([0, 25, 50, 75, 100], ['0', '25', '50', '75', '100%'])
    ax_l.set_yticks(range(len(order)), order)
    ax_l.spines['left'].set_visible(False)
    ax_l.set_xlabel('share of alerted trained flows')
    ax_l.set_title('Window of the first alert, per peer role', loc='left', fontsize=8.5,
                   fontweight='bold', color=INK, pad=6)

    # right: delay histogram on log bins, stacked by outcome
    vals = np.array([max(x, 1.0) for _, x in timed]) if timed else np.array([1.0])
    top = max(1000.0, 10 ** np.ceil(np.log10(vals.max())))
    edges = 10 ** np.arange(0, np.log10(top) + 1e-9, 0.1)
    bottom = np.zeros(len(edges) - 1)
    for c in range(3):
        sel = np.array([max(x, 1.0) for lag, x in timed if outcome(lag) == c])
        h = np.histogram(sel, bins=edges)[0] / max(len(timed), 1) * 100 if len(sel) else bottom * 0
        ax_t.bar(edges[:-1], h, width=np.diff(edges), bottom=bottom, align='edge', color=colors[c],
                 edgecolor='white', linewidth=0.5)
        bottom += h
    ax_t.set_xscale('log')
    ax_t.set_xlim(1, top)
    ticks = [(v, t) for v, t in TIME_TICKS if v <= top]
    ax_t.set_xticks([v for v, _ in ticks], [t for _, t in ticks])
    ax_t.minorticks_off()
    ax_t.yaxis.set_major_locator(MaxNLocator(nbins=5, steps=[1, 2, 5, 10]))
    ax_t.yaxis.set_major_formatter(PercentFormatter(decimals=0))
    ax_t.yaxis.grid(True, color=GRID, lw=0.6)
    ax_t.set_axisbelow(True)
    ax_t.set_xlabel('time from flow end to its first alert (log scale)')
    ax_t.set_ylabel('share of alerted trained flows')
    ax_t.set_title('Alert delay, all peers', loc='left', fontsize=8.5, fontweight='bold',
                   color=INK, pad=6)
    fig.savefig(out_path, dpi=150, facecolor='white')
    plt.close(fig)
    print(f'  plot: {out_path}')


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument('runs', nargs='+')
    ap.add_argument('--root', default='/var/lib/scl-experiments')
    ap.add_argument('--plot', action='store_true')
    ap.add_argument('--attackers', default='',
                    help='comma-separated attacker IPs (GT side, report only)')
    args = ap.parse_args()
    attackers = {a.strip() for a in args.attackers.split(',') if a.strip()}
    for run in args.runs:
        base = os.path.join(args.root, run)
        if not os.path.isdir(base):
            print(f'{run}: no such dir under {args.root}')
            continue
        per_peer = {}
        for peer in sorted(os.listdir(base)):
            peer_dir = os.path.join(base, peer)
            if not os.path.isfile(os.path.join(peer_dir, 'slips_output', 'alerts', 'alerts.json')):
                continue
            fl_dir = os.path.join(peer_dir, 'slips_output', 'federated_network_module')
            missing = [f for f in ('trained_labels.jsonl', 'alert_uids.jsonl')
                       if not os.path.isfile(os.path.join(fl_dir, f))]
            if missing:
                print(f'{run} / {peer}: skipped, no {", ".join(missing)} '
                      '(module predates the label audit)')
                continue
            row, slack = eval_peer(peer_dir, attackers)
            per_peer[peer] = (row, slack)
            print(f'{run} / {peer}: ' + ', '.join(f'{k}={v}' for k, v in row.items()))
        if not per_peer:
            continue
        out_dir = experiment_dir(run)
        with open(os.path.join(out_dir, 'flip_latency.json'), 'w', encoding='utf8') as fh:
            json.dump({'run': run, 'window_s': WINDOW_S,
                       'peers': {p: r for p, (r, _) in per_peer.items()}}, fh, indent=1)
        print(f'  results: {os.path.join(out_dir, "flip_latency.json")}')
        if args.plot:
            render(run, per_peer, os.path.join(out_dir, 'flip-latency.png'),
                   peer_roles(run, per_peer))


if __name__ == '__main__':
    main()
