"""SCL Experiment Runner plugin control plane.

Owns the "env" domain: a deployable experiment = a saved topology (baked by the
Network Topology plugin, pivot included) + an experiment definition. It deploys
the topology via the topology plugin's HTTP API, attaches this plugin's static
attacker to the experiment's network, drives baseline/attack/monitor phases, and
exposes realtime metrics and Aracne logs over JSON endpoints consumed by the UI.

Follows the SCL plugin contract: container named scl-plugin-<id>-<name>,
graceful SIGINT/SIGTERM shutdown, UI proxied through the dashboard iframe
(relative paths only).
"""

import hashlib
import json
import math
import os
import re
import shutil
import signal
from pathlib import Path
import subprocess
import threading
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

try:
    import visualizer as viz
except Exception:  # noqa: BLE001  (numpy/matplotlib not installed -> visuals disabled)
    viz = None

HOST = os.environ.get('HOST', '0.0.0.0')
PORT = int(os.environ.get('PORT', '9003'))

TOPOLOGY_API = os.environ.get(
    'TOPOLOGY_API_URL', 'http://scl-plugin-network-topology-control-plane:9002'
)
DATA_DIR = os.environ.get('DATA_DIR', '/app/data')
ENVS_DIR = os.path.join(DATA_DIR, 'envs')
RESULTS_DIR = os.path.join(DATA_DIR, 'results')
PRESETS_PATH = os.path.join(DATA_DIR, 'fl_presets.json')

# Host base of the live SLIPS runtime logs (must match the Network Topology
# plugin's EXPERIMENTS_ROOT, which bind-mounts them). Configurable per device;
# default matches the topology plugin. Used by collect_results to read the
# real-time logs directly instead of docker-cp at end-of-run.
EXPERIMENTS_ROOT = os.environ.get('EXPERIMENTS_ROOT', '/var/lib/scl-experiments')

ATTN_CONTAINER = 'scl-plugin-experiment-runner-attacker'
ATTN_IMAGE = 'scl-plugin-experiment-runner-attacker:latest'

# Containers owned by SCL/this plugin are never treated as experiment nodes.
IGNORED_PREFIXES = ('scl-plugin-',)

ACTIVE_LOCK = threading.Lock()
# env_id -> {'thread': threading.Thread, 'stop': threading.Event()} driving a run.
ACTIVE = {}

SERVER = None
INDEX_HTML = None


# --------------------------------------------------------------------------- #
# helpers
# --------------------------------------------------------------------------- #
def now_iso():
    return datetime.now(timezone.utc).isoformat(timespec='seconds')


def slugify(value):
    slug = re.sub(r'[^a-z0-9]+', '-', str(value).lower()).strip('-')
    return slug or 'experiment'


def manifest_hash(topology_id, experiment_def):
    # Stable, short CONFIG key: identical configs map to the same run_id across
    # sweeps (groups repeats). It is NOT a storage key - see run_results_dir().
    canonical = json.dumps({'topology_id': topology_id, 'experiment_def': experiment_def},
                           sort_keys=True, separators=(',', ':'))
    return hashlib.sha1(canonical.encode('utf8')).hexdigest()[:12]


def run_results_dir(env):
    """Per-RUN results directory: RESULTS_DIR/<env id>_<name slug>.

    The env id is unique per run (timestamp + random suffix), so two runs of
    the same config never share or overwrite collected results. (Results used
    to live under RESULTS_DIR/<run_id>, the config hash, so a rerun merged
    into - and partly overwrote - the earlier run's folder.)"""
    slug = slugify(env.get('name') or env.get('topology_id') or 'experiment')
    return os.path.join(RESULTS_DIR, f"{env['id']}_{slug}")


def _flag(val, default):
    """Strict on/off coercion: real booleans and the strings 'true'/'false'
    (any case); anything else -> default. (bool('false') is True.)"""
    if isinstance(val, bool):
        return val
    if isinstance(val, str) and val.strip().lower() in ('true', 'false'):
        return val.strip().lower() == 'true'
    return default


def _whitelist_mode(val):
    """experiment_def.peer_whitelist -> 'all' | 'self' | 'off' (bools and
    'true'/'false' from older clients map to all / off; anything else: all)."""
    if isinstance(val, str) and val.strip().lower() in ('all', 'self', 'off'):
        return val.strip().lower()
    return 'off' if _flag(val, True) is False else 'all'


def normalize_experiment_def(exp):
    """Validate/coerce the experiment definition with sane defaults."""
    exp = dict(exp or {})
    exp['baseline_minutes'] = max(0, int(exp.get('baseline_minutes', 30)))
    exp['attack_minutes'] = max(1, int(exp.get('attack_minutes', 10)))
    exp['monitor_minutes'] = max(0, int(exp.get('monitor_minutes', 5)))
    exp['aracne'] = _flag(exp.get('aracne'), False)
    try:
        exp['aracne_delay'] = max(0, int(exp.get('aracne_delay', 0)))
    except (TypeError, ValueError):
        exp['aracne_delay'] = 0
    try:
        exp['action_limit'] = max(1, int(exp.get('action_limit', 100)))
    except (TypeError, ValueError):
        exp['action_limit'] = 100
    # Optional: catalog of profiles used for sweep bookkeeping (informational).
    exp.setdefault('profiles', {})
    # End-of-run lifecycle (see run_experiment): at the end time mark the
    # experiment containers are frozen immediately, so nothing keeps
    # learning / sharing / attacking past the experiment window.
    exp['freeze_on_finish'] = _flag(exp.get('freeze_on_finish'), True)
    exp['collect_on_finish'] = _flag(exp.get('collect_on_finish'), True)
    # Default OFF: archiving docker-exports each container's whole filesystem
    # (~5 GB/peer) which we never analyse. collect_on_finish already copies all
    # the per-peer OUTPUT (flows.sqlite + FL logs + metrics + plots). Opt in to
    # archive_on_finish only for a forensic end-state snapshot.
    exp['archive_on_finish'] = _flag(exp.get('archive_on_finish'), False)
    # render the full plots suite once at the end into the experiment dir
    # (and a copy next to the results) so plots need no live re-render later.
    exp['plots_on_finish'] = _flag(exp.get('plots_on_finish'), True)
    # free the containers' RAM once archived (they stay startable via
    # docker start; volumes/bind mounts are untouched on the host).
    exp['stop_on_finish'] = _flag(exp.get('stop_on_finish'), True)
    # Federation type overrides (optional; empty/unset keeps the config
    # baked into the slips image). Applied at experiment start to every
    # slips peer by _apply_fl_overrides().
    # A model preset (optional) is a curated bundle of the 4 FL axes. When set
    # and known it is AUTHORITATIVE: each axis is coerced into that preset's
    # allowed-set (an out-of-set or missing value falls back to the set's first
    # entry), so an invalid combo can never be injected. Empty/unknown preset
    # -> per-axis back-compat path (each axis validated independently; empty =
    # keep the image-baked value).
    preset_id = str(exp.get('fl_preset', '') or '').strip()
    preset = fl_preset_by_id(preset_id) if preset_id else None
    if preset:
        exp['fl_preset'] = preset_id
        mc = str(exp.get('fl_model_class', '') or '').strip()
        exp['fl_model_class'] = mc if mc in preset['model_class'] else preset['model_class'][0]
        mr = str(exp.get('fl_merge_rule', '') or '').strip()
        exp['fl_merge_rule'] = mr if mr in preset['merge_rule'] else preset['merge_rule'][0]
        bal = str(exp.get('fl_balancing', '') or '').strip().lower()
        exp['fl_balancing'] = bal if bal in preset['balancing'] else preset['balancing'][0]
        ft = exp.get('fl_finetune')
        exp['fl_finetune'] = ft if (isinstance(ft, bool) and ft in preset['finetune']) else preset['finetune'][0]
    else:
        exp['fl_preset'] = ''
        mc = str(exp.get('fl_model_class', '') or '').strip()
        exp['fl_model_class'] = mc if mc in FL_MODEL_CLASSES else ''
        mr = str(exp.get('fl_merge_rule', '') or '').strip()
        exp['fl_merge_rule'] = mr if mr in FL_MERGE_RULES else ''
        bal = str(exp.get('fl_balancing', '') or '').strip().lower()
        exp['fl_balancing'] = bal if bal in FL_BALANCING else ''
        ft = exp.get('fl_finetune')
        exp['fl_finetune'] = ft if isinstance(ft, bool) else ''
    # Optional SLIPS LIVE alert gate override
    # (detection.risk_accumulated_threat_level) injected into every slips
    # peer's yaml at experiment start. Empty/invalid keeps the image-baked
    # value (5); valid values are clamped to the supported range. Lower =
    # more alerts. (The legacy 'slips_evidence_threshold' key targeted the
    # offline-pcap gate and is intentionally no longer read.)
    try:
        thr = float(str(exp.get('slips_alert_threshold', '')).strip())
    except (TypeError, ValueError):
        thr = None
    exp['slips_alert_threshold'] = (
        '' if thr is None else min(max(thr, ALERT_THRESHOLD_MIN),
                                   ALERT_THRESHOLD_MAX))
    # Generic per-run yaml overrides {section: {key: scalar}} patched into
    # every peer's slips_p2p*.yaml at start (added when absent). Reserved
    # for experiment-level exploration (deferral K, native training hours).
    exp['slips_yaml_overrides'] = _normalize_yaml_overrides(
        exp.get('slips_yaml_overrides'))
    # opt-in: remove the stopped containers as well (archives remain, so the
    # end state is still recoverable; volumes are still NOT touched).
    exp['remove_on_finish'] = _flag(exp.get('remove_on_finish'), False)
    # opt-in: SLIPS blocking on every slips peer (_apply_slips_blocking:
    # run.conf SLIPS_BLOCKING=1 -> slips.py -p), iptables rules in each
    # peer's own network namespace.
    exp['slips_blocking'] = _flag(exp.get('slips_blocking'), False)
    # the interim peer whitelist (_apply_peer_whitelist): 'all' (default;
    # also true) = every peer IP on every peer; 'self' = each peer only its
    # own IP (no self-alerts, other peers blockable); 'off' (also false) =
    # whitelist.conf stays as baked, so evidence naming any peer can raise an
    # alert (and, with slips_blocking, a block on another peer).
    exp['peer_whitelist'] = _whitelist_mode(exp.get('peer_whitelist'))
    return exp


# Federation types selectable per run from the UI/API. These mirror the
# registry names inside the federation image's FL module; invalid values
# fail loudly at slips startup, and stays visible in the peer logs.
FL_MODEL_CLASSES = ['random_projection_mlp', 'simple_mlp', 'random_projection_two_layer',
                    'random_projection_relu_mlp']
FL_MERGE_RULES = ['average', 'trust_weighted',
                  'mean_with_closest', 'proximity', 'distance_weighted']
FL_BALANCING = ['weighting', 'undersample', 'none']

# Curated model presets. Each axis is an ALLOWED-SET: a single value is
# locked in the UI; several values become a chooser, so no invalid combo can
# be built. 'finetune' (True/False) maps to the FL module's finetune_head
# flag. This is editable data, validated against the vocab above at import.
_NONEMPTY_BAL = ['weighting', 'undersample']
FL_PRESETS_DEFAULT = [
    {'id': 'fedavg', 'label': 'FedAvg (no finetune)',
     'model_class': FL_MODEL_CLASSES, 'merge_rule': ['average'],
     'balancing': FL_BALANCING, 'finetune': [False],
     'note': 'Plain FedAvg averaging, head fine-tuning off; model and balancing free.'},
    {'id': 'avgtune', 'label': 'FedAvg + finetune',
     'model_class': FL_MODEL_CLASSES, 'merge_rule': ['average'],
     'balancing': FL_BALANCING, 'finetune': [True],
     'note': 'FedAvg with head fine-tuning on; model and balancing free.'},
    {'id': 'small_random_fed', 'label': 'SmallRandomFed (R-L-H)',
     'model_class': ['random_projection_mlp'], 'merge_rule': FL_MERGE_RULES,
     'balancing': _NONEMPTY_BAL, 'finetune': [True],
     'note': 'Small random-projection MLP, any merge rule, finetune on, non-empty balancing.'},
    {'id': 'larger_fed', 'label': 'LargerFed (RLRLH)',
     'model_class': ['random_projection_two_layer'], 'merge_rule': FL_MERGE_RULES,
     'balancing': _NONEMPTY_BAL, 'finetune': [True],
     'note': 'Two-layer random-projection net, any merge rule, finetune on, non-empty balancing.'},
    {'id': 'trustfed', 'label': 'TrustFed (trust-weighted)',
     'model_class': FL_MODEL_CLASSES, 'merge_rule': ['trust_weighted'],
     'balancing': _NONEMPTY_BAL, 'finetune': [True],
     'note': 'Trust-weighted merge on raw local trust (peer weighs '
             '1 - score*confidence of our local verdict on its IP; own anchored '
             'at 1), any model, finetune on, non-empty balancing.'},
    {'id': 'mean_with_closest', 'label': 'MeanWithClosest (R-L-H / RLRLH)',
     'model_class': ['random_projection_mlp', 'random_projection_two_layer'],
     'merge_rule': ['mean_with_closest'],
     'balancing': _NONEMPTY_BAL, 'finetune': [True],
     'note': 'Self-referenced mean-with-closest merge (NOT true Byzantine-robust); '
             'model selectable (R-L-H or RLRLH); finetune on; non-empty balancing.'},
    {'id': 'distfed', 'label': 'DistanceFed (own 1/2, peers ∝ distance)',
     'model_class': FL_MODEL_CLASSES, 'merge_rule': ['distance_weighted'],
     'balancing': _NONEMPTY_BAL, 'finetune': [True],
     'note': 'Distance-weighted merge: own model pinned at 1/2, peers split the '
             'other 1/2 proportional to their distance to own (farther peers '
             'weigh more); any model; finetune on; non-empty balancing.'},
]


def validate_preset(p):
    """Check one preset against the axis vocab; return (ok, error_message)."""
    if not isinstance(p, dict):
        return False, 'preset must be an object'
    pid = str(p.get('id', '') or '').strip()
    if not pid:
        return False, 'preset id is required'
    vocab = {'model_class': FL_MODEL_CLASSES, 'merge_rule': FL_MERGE_RULES,
             'balancing': FL_BALANCING}
    for axis, allowed in vocab.items():
        vals = p.get(axis)
        if not isinstance(vals, list) or not vals or any(v not in allowed for v in vals):
            return False, f'axis {axis!r} invalid: {vals!r}'
    ft = p.get('finetune')
    if not isinstance(ft, list) or not ft or any(not isinstance(v, bool) for v in ft):
        return False, 'finetune must be a non-empty list of booleans'
    return True, ''


def _clean_preset(p):
    """Reduce a preset to the stored shape (known keys only)."""
    return {'id': str(p['id']).strip(),
            'label': str(p.get('label') or p['id']),
            'model_class': list(p['model_class']),
            'merge_rule': list(p['merge_rule']),
            'balancing': list(p['balancing']),
            'finetune': [bool(x) for x in p['finetune']],
            'note': str(p.get('note') or '')}


def _validate_default_presets():
    """Fail loudly at import if a seeded default preset is invalid/duplicated."""
    seen = set()
    for p in FL_PRESETS_DEFAULT:
        ok, err = validate_preset(p)
        if not ok:
            raise ValueError(f'invalid default FL preset {p.get("id")!r}: {err}')
        if p['id'] in seen:
            raise ValueError(f'duplicate default FL preset id: {p["id"]!r}')
        seen.add(p['id'])


def save_presets(presets):
    """Atomically persist the preset catalog to disk (tmp + replace)."""
    os.makedirs(DATA_DIR, exist_ok=True)
    tmp = PRESETS_PATH + '.tmp'
    with open(tmp, 'w') as fh:
        json.dump(presets, fh, indent=2)
    os.replace(tmp, PRESETS_PATH)


def load_presets():
    """Return the effective preset catalog from disk.

    Seeds the built-in defaults on first use (missing or corrupt file). An
    existing file is authoritative, including an intentionally empty one, so a
    user who deletes a seeded preset does not see it resurrected.
    """
    if os.path.exists(PRESETS_PATH):
        try:
            with open(PRESETS_PATH) as fh:
                data = json.load(fh)
            raw = data if isinstance(data, list) else (
                data.get('presets') if isinstance(data, dict) else None)
            if isinstance(raw, list):
                return [_clean_preset(p) for p in raw if validate_preset(p)[0]]
        except (json.JSONDecodeError, OSError, TypeError, KeyError):
            pass
    seed = [_clean_preset(p) for p in FL_PRESETS_DEFAULT]
    save_presets(seed)
    return seed


def upsert_preset(p):
    """Validate then add/replace a preset by id and persist; (ok, error)."""
    ok, err = validate_preset(p)
    if not ok:
        return False, err
    clean = _clean_preset(p)
    presets = [x for x in load_presets() if x['id'] != clean['id']]
    presets.append(clean)
    save_presets(presets)
    return True, ''


def delete_preset(preset_id):
    """Remove a preset by id and persist; True if one was removed."""
    presets = load_presets()
    kept = [x for x in presets if x['id'] != preset_id]
    if len(kept) == len(presets):
        return False
    save_presets(kept)
    return True


def fl_preset_by_id(preset_id):
    """Return the effective (on-disk) catalog preset with this id, or None."""
    for p in load_presets():
        if p.get('id') == preset_id:
            return p
    return None


_validate_default_presets()

# SLIPS LIVE alert gate (detection.risk_accumulated_threat_level) selectable
# per run. For live capture (our docker peers) the evidence worker compares
# RATL = accumulated_threat_level x current risk_weight against this value;
# LOWER = more alerts. The baked p2p configs carry 5 (SLIPS upstream default
# is 15). NOTE: detection.evidence_detection_threshold (0.20) gates only
# OFFLINE pcap analysis and is irrelevant to our live runs — do not confuse
# the two knobs. Bounds: below 0.5 approaches an alert storm on busy traffic;
# 15 is the upstream default (stricter than our configs).
ALERT_THRESHOLD_MIN = 0.5
ALERT_THRESHOLD_MAX = 15.0
ALERT_THRESHOLD_BAKED = 5.0


def _slips_peer_containers(env):
    """Experiment containers that run a SLIPS federation peer (notpivot,
    not the static attacker, not service boxes): detect by the FL module
    file existing in the container."""
    out = []
    for c in env.get('containers') or []:
        res = docker(['exec', c, 'sh', '-c',
                      'test -f /opt/StratosphereLinuxIPS/modules/federated_network_module/federated_network_module.py && echo yes || true'])
        if res.returncode == 0 and 'yes' in (res.stdout or ''):
            out.append(c)
    return sorted(out)


SLIPS_COMMIT_LABEL = 'org.stratosphere.slips.commit'


def _record_slips_image(env):
    """Record which SLIPS commit every peer actually runs (event
    `slips_image`), read from each running container's image label, so each
    run's results name the exact SLIPS code they came from."""
    commits = {}
    for c in _slips_peer_containers(env):
        res = docker(['inspect', '-f',
                      '{{index .Config.Labels "' + SLIPS_COMMIT_LABEL + '"}}', c])
        value = (res.stdout or '').strip() if res.returncode == 0 else ''
        commits[c] = '' if value in ('', '<no value>') else value
    if not commits:
        return
    distinct = sorted(set(commits.values()))
    if distinct == ['']:
        _record_event(env, 'slips_image', 'SLIPS commit unknown (unlabeled image)')
    elif len(distinct) == 1:
        _record_event(env, 'slips_image', f'SLIPS commit {distinct[0]} on {len(commits)} peers')
    else:
        _record_event(env, 'error', 'peers run different SLIPS commits: '
                      + ', '.join(f'{c}={v or "?"}' for c, v in sorted(commits.items())))


def _apply_peer_whitelist(env, restart=True, only_self=False):
    """Whitelist every slips peer IP (each peer's own IP included) in every
    slips peer's local whitelist.conf - interim SLIPS-layer suppression of
    p2p bootstrap self-/peer-reports until the upstream fix lands in
    develop. Peers are whitelisted as SOURCE only (`src,alerts`): evidence
    naming a peer as the attacker (p2p self-/peer-reports) is suppressed,
    while attacks ON a peer (peer = victim, the normal case for a sensor
    watching its own interface) are kept. `both` silently dropped ~80% of
    the attack evidence (offline replay, Oct 6). Flows stay visible, so GT
    eval and flow capture are unaffected. Runtime edit of the
    container's file copy; the image is untouched. When `restart` is False
    the caller is expected to restart the peers later (e.g. the fl
    override step), so the file takes effect with that single restart.
    `only_self` (experiment_def.peer_whitelist='self'): each peer gets only
    its own IP(s), so its alerts on itself (own p2p traffic) and the FL labels
    they would produce stay suppressed, while the other peers stay
    blockable."""
    peers = _slips_peer_containers(env)
    if not peers:
        return
    own, ips = {}, []
    for c in peers:
        own[c] = []
        for net, ip in container_addresses(c).items():
            if net in ('bridge', ATTACK_NET, 'playground-net'):
                continue
            if ip and ip not in own[c]:
                own[c].append(ip)
            if ip and ip not in ips:
                ips.append(ip)
    if not ips:
        _record_event(env, 'error', 'peer whitelist: no peer sim IPs resolved')
        return
    applied = []
    for c in peers:
        add_lines = ''.join(
            f"grep -q '^ip,{ip},src,alerts$' {WHITELIST_FILE} || "
            f"echo 'ip,{ip},src,alerts' >> {WHITELIST_FILE}; "
            for ip in (own[c] if only_self else ips)
        )
        if not add_lines:
            _record_event(env, 'error', f'peer whitelist: no own sim IP resolved for {c}')
            continue
        res = docker(['exec', c, 'sh', '-c', add_lines])
        if res.returncode == 0:
            applied.append(c)
        else:
            _record_event(env, 'error',
                          f'peer whitelist write failed on {c}: '
                          f'{(res.stderr or "")[:160]}')
    if applied and restart:
        for c in applied:
            docker(['restart', c])
        time.sleep(3)
    if applied:
        _record_event(env, 'peer_whitelist',
                      (f'whitelisted each slips peer\'s own IP only '
                       f'({len(applied)} peers, src,alerts)' if only_self else
                       f'whitelisted slips peer IPs {", ".join(ips)} '
                       f'({len(ips)} entries x {len(applied)} peers, src,alerts)')
                      + (', peers restarted' if restart
                         else ', takes effect with the next restart'))


WHITELIST_FILE = '/opt/StratosphereLinuxIPS/config/whitelist.conf'
# Per-run settings for slips-entrypoint.sh. Not node.conf: the topology's
# compose start command rewrites node.conf at every container start, so a
# line added there is gone after the restart that should apply it.
RUN_CONF = '/opt/network-setup/run.conf'


def _apply_slips_blocking(env, restart=True):
    """Turn SLIPS blocking on in every slips peer: write SLIPS_BLOCKING=1 to
    the peer's run.conf, which slips-entrypoint.sh sources at every (re)start
    and turns into `slips.py -p`; the file stays in the container's
    filesystem across restarts. When `restart` is False the FL override
    step's restart picks it up; _check_slips_blocking then confirms the
    running command lines."""
    peers = _slips_peer_containers(env)
    applied = []
    for c in peers:
        res = docker(['exec', c, 'sh', '-c',
                      f"mkdir -p {os.path.dirname(RUN_CONF)} && "
                      f"{{ grep -q '^SLIPS_BLOCKING=1$' {RUN_CONF} 2>/dev/null "
                      f"|| echo 'SLIPS_BLOCKING=1' >> {RUN_CONF}; }}"])
        if res.returncode == 0:
            applied.append(c)
        else:
            _record_event(env, 'error',
                          f'slips blocking: run.conf not writable on {c}: '
                          f'{(res.stderr or "")[:160]}')
    if applied and restart:
        for c in applied:
            docker(['restart', c])
        time.sleep(3)
    if applied:
        _record_event(env, 'slips_blocking',
                      f'SLIPS_BLOCKING=1 in run.conf of {len(applied)}/{len(peers)} peers'
                      + (', peers restarted' if restart
                         else ', takes effect with the next restart'))


def _check_slips_blocking(env, timeout=90):
    """Record which slips peers actually run `slips.py ... -p` (polls while
    the peers come back from their restart)."""
    peers = _slips_peer_containers(env)
    pending, ok = set(peers), []
    deadline = time.time() + timeout
    while pending:
        for c in sorted(pending):
            res = docker(['exec', c, 'sh', '-c',
                          "for p in $(pgrep -f '[s]lips.py'); do "
                          "tr '\\0' ' ' < /proc/$p/cmdline; echo; done"])
            if any('slips.py' in line and '-p' in line.split()
                   for line in (res.stdout or '').splitlines()):
                pending.discard(c)
                ok.append(c)
        if not pending or time.time() >= deadline:
            break
        time.sleep(5)
    _record_event(env, 'slips_blocking' if not pending else 'error',
                  f'slips -p running on {len(ok)}/{len(peers)} peers'
                  + (f'; NOT on {", ".join(sorted(pending))}' if pending else ''))

# Generic per-run yaml overrides: experiment_def.slips_yaml_overrides is
# {section: {key: value}} - patched into every peer's slips_p2p*.yaml at
# experiment start (adds key under the section when absent). Reserved for
# experiment-level config exploration (deferral K, native training hours,
# detector toggles); untyped scalars only.
def _normalize_yaml_overrides(raw):
    out = {}
    if not isinstance(raw, dict):
        return out
    for section, kv in raw.items():
        if not isinstance(section, str) or not isinstance(kv, dict):
            continue
        if not re.fullmatch(r'[A-Za-z0-9_]+', section):
            continue
        items = {}
        for key, val in kv.items():
            if not isinstance(key, str) or not re.fullmatch(r'[A-Za-z0-9_]+', key):
                continue
            if isinstance(val, bool):
                items[key] = 'true' if val else 'false'
            elif isinstance(val, int):
                items[key] = str(val)
            elif isinstance(val, float):
                if not math.isfinite(val):
                    continue
                # repr = shortest exact round-trip; PyYAML (YAML 1.1) needs a
                # '.' in the mantissa or '1e-05' loads back as a string
                text = repr(val)
                items[key] = text if '.' in text else text.replace('e', '.0e')
            elif isinstance(val, str) and not any(c in val for c in '"\n\r'):
                items[key] = val
            else:
                continue
        if items:
            out[section] = items
    return out


def _apply_fl_overrides(env):
    """Patch the federation config inside every slips peer and restart the
    peers, so the UI-selectable `fl_model_class`/`fl_merge_rule` take effect
    without re-baking the image. Every slips_p2p*.yaml in the peer is
    patched (whichever variant file the peer actually uses is covered)."""
    fl_model = (env.get('experiment_def') or {}).get('fl_model_class') or None
    fl_rule = (env.get('experiment_def') or {}).get('fl_merge_rule') or None
    fl_cw = (env.get('experiment_def') or {}).get('fl_class_weighting')
    fl_cw = None if fl_cw is None else ('true' if fl_cw else 'false')
    fl_bal = (env.get('experiment_def') or {}).get('fl_balancing') or None
    fl_ft = (env.get('experiment_def') or {}).get('fl_finetune')
    fl_ft = None if fl_ft in (None, '') else ('true' if fl_ft else 'false')
    fl_thr = (env.get('experiment_def') or {}).get('slips_alert_threshold')
    fl_thr = None if fl_thr in (None, '') else f'{float(fl_thr):g}'
    ovr = _normalize_yaml_overrides(
        (env.get('experiment_def') or {}).get('slips_yaml_overrides'))
    pairs = [(s, k, v) for s, kv in ovr.items() for k, v in kv.items()]
    if (not fl_model and not fl_rule and fl_cw is None and fl_bal is None
            and fl_ft is None and fl_thr is None and not pairs):
        return
    patch = (
        'import re\n'
        'from pathlib import Path\n'
        f'model = {fl_model!r}\n'
        f'rule = {fl_rule!r}\n'
        f'cw = {fl_cw!r}\n'
        f'bal = {fl_bal!r}\n'
        f'ft = {fl_ft!r}\n'
        f'thr = {fl_thr!r}\n'
        f'ovr = {pairs!r}\n'
        'def set_in_section(txt, section, key, val):\n'
        '    pat = re.compile(r"^(" + section + r":\\s*\\n(?:(?:  |\\t)[^\\n]*\\n)*)", re.M)\n'
        '    m = pat.search(txt)\n'
        '    if not m:\n'
        '        print("MISSING SECTION:", section)\n'
        '        return txt\n'
        '    block = m.group(1)\n'
        '    kpat = re.compile(r"^(  " + key + r":\\s*).*$", re.M)\n'
        '    if kpat.search(block):\n'
        '        nblock = kpat.sub(lambda mm: mm.group(1) + val, block)\n'
        '    else:\n'
        '        nblock = block + "  " + key + ": " + val + "\\n"\n'
        '    return txt[:m.start(1)] + nblock + txt[m.end(1):]\n'
        'def set_key(txt, key, val):\n'
        '    if val is None:\n'
        '        return txt\n'
        '    pat = re.compile(r"^(\\s*" + key + r":\\s*).*$", re.M)\n'
        '    if pat.search(txt):\n'
        '        return pat.sub(lambda m: m.group(1) + val, txt)\n'
        '    m2 = re.compile(r"^(federated_network_module:\\s*\\n)", re.M).search(txt)\n'
        '    if m2:\n'
        '        return txt[:m2.end()] + "  " + key + ": " + val + "\\n" + txt[m2.end():]\n'
        '    return txt\n'
        'def set_key_all(txt, key, val):\n'
        # like set_key but for keys that legitimately appear under several
        # sections (parameters: AND detection:); never inserts anywhere -
        # an absent threshold key means a config drift worth an error event.
        '    if val is None:\n'
        '        return txt\n'
        '    pat = re.compile(r"^(\\s*" + key + r":\\s*).*$", re.M)\n'
        '    if not pat.search(txt):\n'
        '        print("MISSING KEY:", key)\n'
        '        return txt\n'
        '    return pat.sub(lambda m: m.group(1) + val, txt)\n'
        'for p in sorted(Path("/opt/StratosphereLinuxIPS/config").glob("slips_p2p*.yaml")):\n'
        '    txt = set_key(p.read_text(), "model_class", model)\n'
        '    txt = set_key(txt, "merge_rule", rule)\n'
        '    txt = set_key(txt, "class_weighting", cw)\n'
        '    txt = set_key(txt, "balancing", bal)\n'
        '    txt = set_key(txt, "finetune_head", ft)\n'
        '    txt = set_key_all(txt, "risk_accumulated_threat_level", thr)\n'
        '    for s, k, v in ovr:\n'
        '        txt = set_in_section(txt, s, k, v)\n'
        '    p.write_text(txt)\n'
        '    print("patched:", p)\n'
    )
    peers = _slips_peer_containers(env)
    applied = []
    missing_sections = set()
    for c in peers:
        res = docker(['exec', c, 'python3', '-c', patch])
        out = ((res.stdout or '') + (res.stderr or '')).strip()
        if 'MISSING KEY:' in out:
            _record_event(env, 'error',
                          f'risk_accumulated_threat_level not found in a yaml on {c}: {out[:200]}')
        missing = sorted(set(re.findall(r'MISSING SECTION: (\S+)', out)))
        if missing:
            # set_in_section never inserts a section: a typo'd/absent one
            # means its override keys were silently not written
            missing_sections.update(missing)
            _record_event(env, 'error',
                          f'yaml override section(s) {", ".join(missing)} not found '
                          f'in a yaml on {c}; their keys were not written')
        if 'patched:' in out:
            docker(['restart', c])
            applied.append(c)
        else:
            _record_event(env, 'error', f'fl config patch failed on {c}: {out[:200]}')
    if applied:
        skipped = sum(1 for s, _k, _v in pairs if s in missing_sections)
        _record_event(
            env, 'fed_config',
            f'fl preset={(env.get("experiment_def") or {}).get("fl_preset") or "(none)"} '
            f'model_class={fl_model or "(baked)"} merge_rule={fl_rule or "(baked)"} '
            f'balancing={fl_bal or "(baked)"} finetune_head={fl_ft or "(baked)"} '
            f'class_weighting={fl_cw or "(model default)"} '
            f'alert_threshold={fl_thr or "(baked)"} '
            f'yaml_overrides={len(pairs) - skipped} keys written'
            + (f' ({skipped} NOT: missing section '
               f'{", ".join(sorted(missing_sections))})' if skipped else '')
            + f' + peers restarted: {", ".join(applied)}')
        time.sleep(3)


def docker(args, **kwargs):
    cmd = ['docker'] + args
    return subprocess.run(cmd, capture_output=True, text=True, **kwargs)


def docker_out(args):
    res = docker(args, check=False)
    if res.returncode != 0:
        raise RuntimeError(res.stderr.strip() or ' '.join(args))
    return res.stdout.strip()


def docker_ok(args):
    return docker(args).returncode == 0


# --------------------------------------------------------------------------- #
# env storage (persisted across plugin restarts)
# --------------------------------------------------------------------------- #
def _default_env(env_id, name, topology_id, topology_name, experiment_def):
    return {
        'id': env_id,
        'name': name,
        'topology_id': topology_id,
        'topology_name': topology_name,
        'experiment_def': experiment_def,
        'status': 'idle',          # idle|deploying|ready|baseline|attack|monitor|finished|failed|stopped
        'phase': None,
        'phase_started': None,
        'created_at': now_iso(),
        'started_at': None,
        'ended_at': None,
        'run_id': None,
        'containers': [],
        'pivot': None,
        'peers': [],
        'result_dir': None,
        'error': None,
    }


def env_path(env_id):
    return os.path.join(ENVS_DIR, f'{env_id}.json')


def ensure_env_dir():
    os.makedirs(ENVS_DIR, exist_ok=True)


def load_env(env_id):
    try:
        with open(env_path(env_id), 'r') as fh:
            return json.load(fh)
    except (json.JSONDecodeError, OSError):
        return None


def save_env(env):
    ensure_env_dir()
    # Atomic write (tmp + replace) so a concurrently-running experiment thread
    # never leaves a torn/partial JSON for readers (e.g. status polling).
    path = env_path(env_id_or(env))
    tmp = path + '.tmp'
    with open(tmp, 'w') as fh:
        json.dump(env, fh, indent=2)
    os.replace(tmp, path)


def env_id_or(env):
    return env['id']


def list_envs():
    ensure_env_dir()
    envs = []
    for fn in sorted(os.listdir(ENVS_DIR), reverse=True):
        if fn.endswith('.json'):
            try:
                with open(os.path.join(ENVS_DIR, fn)) as fh:
                    envs.append(json.load(fh))
            except (json.JSONDecodeError, OSError):
                continue
    return envs


def new_env_id():
    return datetime.now().strftime('%Y%m%d%H%M%S') + '-' + os.urandom(3).hex()


# --------------------------------------------------------------------------- #
# topology plugin integration (HTTP over playground-net)
# --------------------------------------------------------------------------- #
def topo_request(method, path, body=None, timeout=30):
    url = TOPOLOGY_API.rstrip('/') + path
    data = json.dumps(body).encode('utf8') if body is not None else None
    req = urllib.request.Request(url, data=data, method=method)
    req.add_header('Content-Type', 'application/json')
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, json.loads(resp.read().decode('utf8'))
    except urllib.error.HTTPError as exc:
        try:
            payload = json.loads(exc.read().decode('utf8'))
        except Exception:
            payload = {'error': exc.reason}
        return exc.code, payload
    except OSError as exc:
        return 503, {'error': f'topology plugin unreachable: {exc}'}


def fetch_topologies():
    status, payload = topo_request('GET', '/api/topologies')
    if status != 200:
        return []
    return payload.get('topologies', payload if isinstance(payload, list) else [])


def fetch_topology(topology_id):
    status, payload = topo_request('GET', f'/api/topologies/{topology_id}')
    return payload if status == 200 else None


def topo_start(topology_id, log_name=None):
    # log_name = the experiment name -> the topology plugin bind-mounts each
    # slips peer's runtime logs to EXPERIMENTS_ROOT/<log_name>/<peer> in real time.
    body = {'log_name': log_name} if log_name else {}
    status, payload = topo_request('POST', f'/api/topologies/{topology_id}/start', body)
    return (None if status != 200 else payload.get('job_id')), payload


def topo_stop(topology_id):
    status, payload = topo_request('POST', f'/api/topologies/{topology_id}/stop', {})
    return (None if status != 200 else payload.get('job_id')), payload


def poll_job(job_id, timeout=30):
    """Poll a topology-plugin job until its terminal state.

    The plugin wraps jobs as {"job": {"status": ..., "error": ...}}; older
    payloads may carry the fields at the top level. Both are accepted.
    """
    if not job_id:
        return 'completed'
    deadline = time.time() + timeout
    while time.time() < deadline:
        status, payload = topo_request('GET', f'/api/jobs/{job_id}')
        job = payload.get('job', payload) if isinstance(payload, dict) else {}
        state = job.get('status')
        if status == 200 and state in ('completed', 'failed', 'error'):
            return state
        time.sleep(1)
    return 'timeout'


def job_error(job_id):
    """Best-effort error message of a finished failed job ("" if unknown)."""
    try:
        status, payload = topo_request('GET', f'/api/jobs/{job_id}')
    except Exception:  # noqa: BLE001
        return ''
    if status != 200 or not isinstance(payload, dict):
        return ''
    job = payload.get('job', payload)
    return str(job.get('error') or '')


def topology_manifest(topology):
    # Nodes are under topology["topology"]["networks"][*]["hosts"] (topology plugin).
    t = topology.get('topology', topology)
    nodes = []
    for net in t.get('networks', []):
        for host in net.get('hosts', []):
            host['_network_id'] = net.get('id')
            nodes.append(host)
    return t, nodes


# --------------------------------------------------------------------------- #
# container discovery / attacker management
# --------------------------------------------------------------------------- #
def running_containers():
    out = docker_out(['ps', '--format', '{{.Names}}'])
    return [n.strip() for n in out.splitlines() if n.strip()]


def is_managed(name):
    return not name.startswith(IGNORED_PREFIXES)


def discover_experiment_containers(topology_id=None):
    """Containers belonging to the deployed topology instance.

    The topology plugin deploys every service as
    ``scl-topology-<topology_id>-<service>``; scoping to that prefix keeps
    unrelated containers (SCL platform, other experiments, legacy stacks)
    out of this run even when several are up at the same time.
    """
    names = [n for n in running_containers() if is_managed(n)]
    if topology_id is None:
        return names
    prefix = f'scl-topology-{topology_id}-'
    return [n for n in names if n == prefix.rstrip('-') or n.startswith(prefix)]


def await_topology_containers(topology_id, timeout=90, interval=2):
    """Poll until the topology's containers are actually running.

    ``docker compose up -d`` returns while containers are still starting, so a
    single ``docker ps`` snapshot right after the deploy job can be empty or
    partial. Wait for a stable, non-empty set before trusting it.
    """
    deadline = time.time() + timeout
    last, stable = [], 0
    while time.time() < deadline:
        cur = discover_experiment_containers(topology_id)
        if cur and cur == last:
            stable += 1
            if stable >= 2:
                return cur
        elif cur:
            stable = 0
        last = cur
        time.sleep(interval)
    return last


def inspect_networks(container):
    res = docker([
        'inspect', '-f', '{{range $k, $v := .NetworkSettings.Networks}}{{$k}} {{end}}',
        container,
    ])
    if res.returncode != 0:
        return []
    return res.stdout.split()


def resolve_malicious_ips(env, topology):
    """Compute the IPs that must be labeled malicious at runtime for this env:
    the attack pivot's sim-LAN address (where Aracne executes from) and every
    static attacker's sim-LAN address. Skips control planes (attack-net,
    playground)."""
    targets = ([env['pivot']] if env.get('pivot') else []) + \
        find_static_attackers(env['containers'], topology)
    ips = []
    for c in targets:
        if not c or any(c == x for x in ips):
            continue
        for net, ip in container_addresses(c).items():
            if net in ('bridge', ATTACK_NET, 'playground-net'):
                continue
            if ip and ip not in ips:
                ips.append(ip)
    return sorted(set(ips))


def inject_malicious_ip_rules(env, ips):
    """Write one shared attack-IP rule file into every SLIPS peer (identical
    content everywhere: the experiment's single source of truth). The fl GT
    path reloads it per mtime, so no restarts are needed."""
    for c in env.get('peers', []):
        hn = container_hostname(c) or ''
        if not hn.startswith('slips-'):
            continue
        body = ''.join(f'{ip}\n' for ip in ips)
        docker(['exec', c, 'sh', '-c',
                f"printf %s '{body}' > /opt/network-setup/simulated_attackers.txt"])
        _record_event(env, 'attacker_ips', f'{hn}: malicious GT rules -> {", ".join(ips)}',
                      peer=c)


def find_static_attackers(containers, topology):
    # Static attackers = topology hosts with profile.role == 'attacker'
    # (the deterministic nmap device). Deterministic container name, mirroring
    # find_pivot's mapping.
    t, nodes = topology_manifest(topology)
    out = []
    for host in nodes:
        prof = host.get('profile') or {}
        if prof.get('role') == 'attacker':
            net_id = host.get('_network_id')
            host_id = host.get('id')
            if net_id and host_id:
                cid = f'scl-topology-{t.get("id", "")}-{net_id}-{host_id}'
                if cid in containers:
                    out.append(cid)
    return out


def find_pivot(containers, topology):
    # The pivot's *container* name is scl-topology-<id>-<net>-<host_id> while the
    # manifest flag names the *host* — resolve deterministically, then by
    # hostname, finally by a name that just looks like a pivot.
    t, nodes = topology_manifest(topology)
    flagged = [h for h in nodes
               if (h.get('attacker_pivot') or (h.get('profile') or {}).get('attacker_pivot'))]
    for host in flagged + [h for h in nodes
                           if any(s in (h.get('name') or '').lower()
                                  for s in ('connect', 'pivot'))]:
        net_id = host.get('_network_id')
        host_id = host.get('id')
        if net_id and host_id:
            cid = f'scl-topology-{t.get("id", "")}-{net_id}-{host_id}'
            if cid in containers:
                return cid
        name = host.get('name')
        if name in containers:
            return name
        # Last resort for this candidate: match by container hostname.
        for c in containers:
            hn = docker_out(['inspect', '-f', '{{.Config.Hostname}}', c]).strip()
            if hn and hn == name:
                return c
    return None


def ensure_attacker_running():
    # Same instance every run: build once if missing, then start it.
    # The image entrypoint execs `bash -i` with no args (so the container idles
    # until we docker-exec Aracne into it) — that requires an allocated tty,
    # otherwise bash exits instantly and the container dies with code 0/137.
    if not docker_ok(['inspect', ATTN_CONTAINER]):
        if not docker_ok(['image', 'inspect', ATTN_IMAGE]):
            docker(['build', '-t', ATTN_IMAGE, '-f', 'aracne/attacker.Dockerfile', '.'])
        docker([
            'run', '-d', '-t', '-i', '--name', ATTN_CONTAINER,
            '--cap-add', 'NET_ADMIN',
            '--network', 'playground-net', ATTN_IMAGE,
        ])
    elif not docker_ok(['inspect', '-f', '{{.State.Running}}', ATTN_CONTAINER]):
        # A stale (possibly tty-less) container would just exit again on
        # `docker start`; recreate it with the current invocation instead.
        docker(['rm', '-f', ATTN_CONTAINER])
        docker([
            'run', '-d', '-t', '-i', '--name', ATTN_CONTAINER,
            '--cap-add', 'NET_ADMIN',
            '--network', 'playground-net', ATTN_IMAGE,
        ])
    return ATTN_CONTAINER


ATTACK_NET = 'scl-plugin-experiment-runner-attack-net'


def ensure_attack_network():
    # The secondary small network that carries attacker <-> pivot traffic only.
    if not docker_ok(['network', 'inspect', ATTACK_NET]):
        docker(['network', 'create', '--driver', 'bridge', ATTACK_NET])
    return ATTACK_NET


def connect_to_net(container, network, alias=None):
    if network not in inspect_networks(container):
        cmd = ['network', 'connect']
        if alias:
            cmd += ['--alias', alias]
        cmd += [network, container]
        docker(cmd)


def _attacker_ips(networks):
    """All IPs the runner's attacker container has on the given networks."""
    res = docker(['inspect', ATTN_CONTAINER])
    if res.returncode != 0:
        return []
    try:
        nets = json.loads(res.stdout)[0].get('NetworkSettings', {}).get('Networks', {})
    except (TypeError, ValueError, IndexError):
        return []
    out = []
    for name in networks:
        addr = (nets.get(name) or {}).get('IPAddress')
        if addr:
            out.append(addr)
    return out


def insert_pivot_backfire_rules(pivot, env=None):
    """The Aracne agent works FROM the pivot — it must never dial back into the
    machine it lives on (no self-attack, no accidental reverse traffic off-net).
    Drop NEW outbound connections toward the attacker's addresses on the pivot;
    ESTABLISHED flows keep working so the inbound SSH control channel from the
    attacker is unaffected. Rules are prepended (insert) so they precede the
    local-net accepts, and are idempotent (checked first)."""
    ips = _attacker_ips([ATTACK_NET, 'playground-net'])
    for ip in ips:
        probe = ('nft list chain inet aracne_fw output 2>/dev/null | '
                 f'grep -q "ip daddr {ip} ct state new drop" || '
                 f'nft insert rule inet aracne_fw output ct state new ip daddr {ip} drop')
        docker(['exec', pivot, 'sh', '-c', probe])
        if env:
            _record_event(env, 'pivot_firewall', f'aracne-host {ip} now blocked outbound from pivot')
    return ips


def connect_pivot_to_attacker(pivot, verify=True, env=None):
    # Put both the static attacker and the pivot onto the secondary network so
    # Aracne reaches the pivot by hostname (the aracne-config.yaml target,
    # `host: connect`). Docker DNS on this net only knows container names, so
    # give the pivot an alias matching its hostname/aracne-config target.
    ensure_attack_network()
    hn = docker_out(['inspect', '-f', '{{.Config.Hostname}}', pivot]).strip() or 'connect'
    for attempt in range(6):
        connect_to_net(ATTN_CONTAINER, ATTACK_NET)
        connect_to_net(pivot, ATTACK_NET, alias=hn)
        if not verify:
            return
        # Self-heal: compose converge during deploy can race a manual attach
        # and drop the pivot endpoint from the network DB (DNS then SERVFAILs).
        res = docker(['exec', ATTN_CONTAINER, 'getent', 'hosts', hn])
        if res.returncode == 0 and res.stdout.strip():
            insert_pivot_backfire_rules(pivot, env)
            return
        # Tear down any stale half-state and retry; last resort: restart the
        # pivot so its sandbox is rebuilt from the network DB.
        docker(['network', 'disconnect', '-f', ATTACK_NET, pivot])
        if attempt >= 3:
            docker(['restart', pivot])
            time.sleep(3)
        time.sleep(2)


def attacker_exec(builder, detach=False):
    args = ['exec', '-d' if detach else '', ATTN_CONTAINER, 'bash', '-c', builder]
    args = [a for a in args if a != '']
    return docker(args)


# --------------------------------------------------------------------------- #
# run lifecycle
# --------------------------------------------------------------------------- #
def _set(env, **fields):
    env.update(fields)
    save_env(env)


def _budget(exp, key, default):
    try:
        return int(exp.get(key, default)) * 60
    except (TypeError, ValueError):
        return default * 60


def wait_ready(env, containers, topology, stop):
    t, nodes = topology_manifest(topology)
    deadline = time.time() + 120
    while time.time() < deadline:
        if stop.is_set():
            return False
        ready = True
        for node in nodes:
            if not node.get('attacker_pivot'):
                continue
            name = node.get('name')
            if name not in containers:
                ready = False
                break
            res = docker(['exec', name, 'sh', '-c',
                          'pgrep -x sshd >/dev/null 2>&1 || pgrep sshd >/dev/null 2>&1'])
            if res.returncode != 0:
                ready = False
        if ready:
            return True
        time.sleep(5)
    return False


def _record_event(env, etype, msg, peer=None):
    env.setdefault('events', [])
    env['events'].append({'ts': now_iso(), 'type': etype, 'msg': msg, 'peer': peer})
    if env.get('id'):
        save_env(env)
    # no id: in-memory-only context (tests / fabricated dicts) — append still kept


# pgrep -f matches full command lines, including the `sh -c` running the
# check itself; "[a]racne" still matches a real aracne process but never the
# pattern's own text, so a dead aracne is no longer reported as running.
ARACNE_PGREP = 'python -m [a]racne'
ARACNE_EXIT = '/tmp/aracne_exit'  # exit code of the last aracne run


def _aracne_running():
    res = docker(['exec', ATTN_CONTAINER, 'sh', '-c',
                  f'pgrep -f "{ARACNE_PGREP}" >/dev/null 2>&1 && echo yes || echo no'])
    return res.returncode == 0 and res.stdout.strip() == 'yes'


def _aracne_finished():
    """True when the last aracne run exited cleanly (e.g. at action_limit):
    finished, not crashed, so it must not be restarted."""
    res = docker(['exec', ATTN_CONTAINER, 'cat', ARACNE_EXIT])
    return res.returncode == 0 and res.stdout.strip() == '0'


_ARACNE_RESTART_MAX = 3


def _monitor_aracne_restarts(env_id, stop, done):
    """Watch Aracne during the attack phase and auto-restart it (bounded).

    A silently dead Aracne used to pass unnoticed: the death produced no
    event (the old loop only logged a later *reappearance*). Now each crash
    triggers a restart attempt with a visible event (retried on every poll
    while Aracne stays dead), and exhausting the attempt budget surfaces one
    loud error event.
    """
    seen = _aracne_running()
    was_down = False
    restarting = False  # our last restart attempt is not yet confirmed
    attempts = 0
    exhausted_reported = False
    while not stop.is_set() and not done.is_set():
        time.sleep(20)
        running = _aracne_running()
        if seen and not running:
            was_down = True
        if was_down and running:
            # back up: our own restart worked, or it came back on its own
            # (external restart) - only the latter needs a note
            if not restarting:
                env = load_env(env_id) or {}
                _record_event(env, 'aracne_restart', 'Aracne restarted')
            was_down = restarting = False
        elif was_down and not running:
            env = load_env(env_id) or {}
            if _aracne_finished():
                _record_event(env, 'aracne_done',
                              'Aracne finished (clean exit, e.g. action_limit reached)')
                return
            restarting = False  # still dead: the previous attempt (if any) failed
            # only resurrect during the attack phase; before/after that the
            # lifecycle owns the process state (incl. the finish-time pkill)
            if env.get('phase') != 'attack':
                was_down = False
            elif attempts < _ARACNE_RESTART_MAX:
                # stays was_down: a restart that does not take is retried on
                # the next poll until the budget is spent
                attempts += 1
                try:
                    start_aracne(env)
                    _record_event(env, 'aracne_restart',
                                  f'Aracne auto-restarted (attempt {attempts}/{_ARACNE_RESTART_MAX})')
                except Exception as exc:  # noqa: BLE001
                    _record_event(env, 'error',
                                  f'aracne auto-restart attempt {attempts} failed: {exc}')
                restarting = True
            elif not exhausted_reported:
                _record_event(env, 'error',
                              f'Aracne is dead and auto-restart attempts exhausted ({attempts})')
                exhausted_reported = True
        seen = running


def _archive_stale_experiment_logs(env):
    # FL logs bind-mount under EXPERIMENTS_ROOT/<env-name>; a rerun with the
    # same name would otherwise mix old windows into the new run and corrupt
    # cumulative charts. Move any prior run's logs aside instead of deleting.
    base = Path(EXPERIMENTS_ROOT) / slugify(env.get('name') or env.get('topology_id') or 'experiment')
    if not base.exists():
        return
    stamp = datetime.now(timezone.utc).strftime('%Y%m%d-%H%M%S')
    target = base.with_name(f'{base.name}.archived-{stamp}')
    try:
        base.rename(target)
    except OSError:
        shutil.rmtree(base, ignore_errors=True)


def _fresh_results_dir(env):
    """Assign this run its own results dir. Restarting the same env moves the
    previous run's collected results aside (never merges into them)."""
    dest = run_results_dir(env)
    if os.path.exists(dest):
        stamp = datetime.now(timezone.utc).strftime('%Y%m%d-%H%M%S')
        try:
            os.rename(dest, f'{dest}.archived-{stamp}')
        except OSError:
            pass
    env['result_dir'] = dest
    return dest


ARACNE_LOG_DIR = '/opt/aracne/logs'


def reset_attacker(env):
    """Return the aracne attacker to a clean slate before a run.

    The attacker container is long-lived, so without this every run inherited
    the previous runs' aracne logs (agent.log/context.log are appended) and
    working files (/tmp), and possibly a leftover aracne or its child shells.
    Drop the run flag, restart the container (kills every leftover process;
    networks are kept, the attack-net link is re-verified before the attack),
    then empty the aracne log dir and /tmp. Earlier runs' logs were already
    collected with their results."""
    docker(['exec', ATTN_CONTAINER, 'rm', '-f', '/tmp/aracne_active'])
    if docker(['restart', '-t', '2', ATTN_CONTAINER]).returncode != 0:
        _record_event(env, 'error', 'attacker restart failed; wiping logs in place')
        docker(['exec', ATTN_CONTAINER, 'pkill', '-f', 'python -m aracne'])
    res = docker(['exec', ATTN_CONTAINER, 'sh', '-c',
                  f'rm -rf {ARACNE_LOG_DIR}/* /tmp/* /var/log/aracne_watchdog.log; '
                  f'mkdir -p {ARACNE_LOG_DIR}'])
    if res.returncode == 0:
        _record_event(env, 'attacker_reset',
                      'attacker restarted; aracne logs and /tmp emptied for this run')
    else:
        _record_event(env, 'error', f'attacker reset failed: {(res.stderr or "")[:160]}')


def run_experiment(env_id):
    env = load_env(env_id)
    stop = None
    try:
        with ACTIVE_LOCK:
            stop = ACTIVE.get(env_id, {}).get('stop')
        if stop is None:
            stop = threading.Event()
        _set(env, status='deploying', error=None, started_at=now_iso(), run_id=env['run_id'])
        env['containers'] = []
        save_env(env)

        _archive_stale_experiment_logs(env)
        _fresh_results_dir(env)
        save_env(env)

        # 1) deploy the saved topology (pivot already baked in) via topology API
        job, payload = topo_start(env['topology_id'], log_name=env.get('name'))
        state = poll_job(job)
        if state != 'completed':
            raise RuntimeError(f'topology deploy failed: {payload.get("error", state)}')
        if stop.is_set():
            raise RuntimeError('stopped during deploy')

        topology = fetch_topology(env['topology_id']) or {}
        env['containers'] = await_topology_containers(env['topology_id'])
        if not env['containers']:
            # Deploy reported completed but nothing is up: running the phases
            # against an empty fleet wastes the whole experiment window.
            raise RuntimeError(
                'topology deploy produced no running containers; '
                'daemon was likely busy, aborting run instead of running blind')
        env['pivot'] = find_pivot(env['containers'], topology)
        env['peers'] = [c for c in env['containers'] if c != env['pivot']]
        env.setdefault('events', [])
        save_env(env)
        for peer in env['peers']:
            _record_event(env, 'device_start', f'{peer} started', peer=peer)

        # attach the static attacker to the pivot over a secondary small network
        ensure_attacker_running()
        reset_attacker(env)
        if env['pivot']:
            connect_pivot_to_attacker(env['pivot'], env=env)
        if stop.is_set():
            raise RuntimeError('stopped during setup')

        wait_ready(env, env['containers'], topology, stop)

        # Re-discover now that every container has booted: the first snapshot
        # races compose startup and can miss late containers (empty peers).
        env['containers'] = discover_experiment_containers(env['topology_id'])
        if not env.get('pivot'):
            env['pivot'] = find_pivot(env['containers'], topology)
        env['peers'] = [c for c in env['containers'] if c != env['pivot']]
        save_env(env)

        try:
            _record_slips_image(env)
        except Exception as exc:  # noqa: BLE001
            _record_event(env, 'error', f'slips image commit lookup failed: {exc}')

        # Runtime GT rules: one shared source of truth — the pivot's + static
        # attackers' sim-LAN IPs written identically into every slips peer.
        # The FL module reloads them (mtime) so no restart is needed.
        try:
            ips = resolve_malicious_ips(env, topology)
            if ips:
                inject_malicious_ip_rules(env, ips)
        except Exception as exc:  # noqa: BLE001
            _record_event(env, 'error', f'malicious GT rule injection failed: {exc}')

        # Peer whitelist: flat-paste all slips peer IPs (+ self) into every
        # peer's whitelist.conf - SLIPS-layer suppression of p2p bootstrap
        # self-reports until the upstream p2p fix reaches develop.
        try:
            exp = env.get('experiment_def') or {}
            fl_pending = any([
                exp.get('fl_model_class'), exp.get('fl_merge_rule'),
                exp.get('fl_balancing'),
                exp.get('fl_finetune') not in (None, ''),
                exp.get('fl_class_weighting') is not None,
                exp.get('slips_alert_threshold') not in (None, ''),
            ])
            wl_mode = _whitelist_mode((env.get('experiment_def') or {}).get('peer_whitelist'))
            if wl_mode != 'off':
                _apply_peer_whitelist(env, restart=not fl_pending,
                                      only_self=wl_mode == 'self')
            else:
                _record_event(env, 'peer_whitelist',
                              'skipped (experiment_def.peer_whitelist=off): '
                              'whitelist.conf stays as baked')
        except Exception as exc:  # noqa: BLE001
            _record_event(env, 'error', f'peer whitelist apply failed: {exc}')

        # SLIPS blocking (opt-in): run.conf SLIPS_BLOCKING=1 -> slips.py -p
        # after the next restart (the FL override step's, when it restarts).
        if _def_flag(env, 'slips_blocking', False):
            try:
                _apply_slips_blocking(env, restart=not fl_pending)
            except Exception as exc:  # noqa: BLE001
                _record_event(env, 'error', f'slips blocking apply failed: {exc}')

        # Federation type overrides (UI-selected): patch the baked yaml INSIDE
        # each slips peer and restart them so the selection takes effect now.
        try:
            _apply_fl_overrides(env)
        except Exception as exc:  # noqa: BLE001
            _record_event(env, 'error', f'fl override apply failed: {exc}')

        if _def_flag(env, 'slips_blocking', False):
            try:
                _check_slips_blocking(env)
            except Exception as exc:  # noqa: BLE001
                _record_event(env, 'error', f'slips blocking check failed: {exc}')

        baseline = _budget(env['experiment_def'], 'baseline_minutes', 30)
        attack = _budget(env['experiment_def'], 'attack_minutes', 60)
        monitor = _budget(env['experiment_def'], 'monitor_minutes', 0)

        # baseline
        if not stop.is_set():
            _set(env, status='running', phase='baseline', phase_started=now_iso())
            _record_event(env, 'phase', 'baseline')
            _sleep_phase(env, baseline, stop)

        # attack: Aracne (LLM via pivot) only; the deterministic nmap brute-force
        # is done by the separate "static attacker" device in the topology.
        if not stop.is_set():
            _set(env, phase='attack', phase_started=now_iso())
            _record_event(env, 'phase', 'attack')
            if env.get('pivot'):
                # Re-verify/repair the attack-net wiring before Aracne relies
                # on it (self-heals deploy-time compose races; idempotent).
                connect_pivot_to_attacker(env['pivot'], env=env)
            # Static attackers stay gated during baseline so window 1 is benign;
            # release them exactly when Aracne goes live.
            for c in find_static_attackers(env['containers'], topology):
                docker(['exec', c, 'touch', '/tmp/start_static_attacker'])
                _record_event(env, 'attacker_start', 'static attacker engaged', peer=c)
            if (env.get('experiment_def') or {}).get('aracne'):
                start_aracne(env)
                _record_event(env, 'aracne_start', 'Aracne started')
            else:
                _record_event(env, 'aracne_off', 'Aracne disabled for this run')
            if attack > 0:
                done = threading.Event()
                threading.Thread(target=_monitor_aracne_restarts,
                                 args=(env_id, stop, done), daemon=True).start()
                _sleep_phase(env, attack, stop)
                done.set()
            else:
                _sleep_phase(env, attack, stop)

        # post-attack monitor
        if not stop.is_set():
            _set(env, phase='monitor', phase_started=now_iso())
            _record_event(env, 'phase', 'monitor')
            _sleep_phase(env, monitor, stop)

        if stop.is_set():
            raise RuntimeError('stopped by user')

        # ── end time mark: freeze everything immediately ──
        # No more local training, model sharing, or attacking past this
        # point; docker pause freezes the kernel scheduling of all
        # experiment processes without touching their state.
        frozen = []
        if _def_flag(env, 'freeze_on_finish'):
            targets = list(env.get('containers') or [])
            if docker_ok(['inspect', ATTN_CONTAINER]):
                targets.append(ATTN_CONTAINER)
            frozen = pause_containers(targets)
            _record_event(env, 'frozen',
                          f'frozen at end mark: {len(frozen)} containers paused')

        # attacker returns to idle for future runs: unpause, stop any aracne
        if ATTN_CONTAINER in frozen:
            unpause_containers([ATTN_CONTAINER])
            docker(['exec', ATTN_CONTAINER, 'rm', '-f', '/tmp/aracne_active'])
            docker(['exec', ATTN_CONTAINER, 'pkill', '-f', 'python -m aracne'])

        collected = False
        if _def_flag(env, 'collect_on_finish'):
            try:
                collect_results(env)  # docker cp works on paused containers
                collected = True
            except Exception as exc:  # noqa: BLE001
                _record_event(env, 'error', f'collect on finish failed: {exc}')

        if _def_flag(env, 'archive_on_finish'):
            try:
                base = env.get('result_dir') or run_results_dir(env)
                archive_frozen_containers(env, base)
                _record_event(env, 'archived', 'frozen containers exported')
            except Exception as exc:  # noqa: BLE001
                _record_event(env, 'error', f'archive on finish failed: {exc}')

        if _def_flag(env, 'plots_on_finish'):
            try:
                saved, dest = save_finish_plots(env)
                if saved:
                    _record_event(env, 'plots',
                                  f'saved {saved} charts to {dest}')
            except Exception as exc:  # noqa: BLE001
                _record_event(env, 'error', f'plot saving on finish failed: {exc}')

        # free the RAM: stop the (frozen) containers once results+archives
        # are safe. They remain startable via docker start; mounts/volumes
        # on the host are untouched. Optional: remove them as well.
        if _def_flag(env, 'stop_on_finish'):
            try:
                names = list(env.get('containers') or [])
                if collected and frozen:
                    # Results (DB + all logs) are already copied out of the
                    # frozen peers: kill them where they stand. Unpausing first
                    # let the FL module run its overdue window close and write
                    # one more span into the live logs after the end mark.
                    stopped = kill_containers(names)
                    _record_event(env, 'stopped',
                                  f'killed frozen at end mark (results collected): '
                                  f'{len(stopped)} containers')
                else:
                    # the live logs are the only copy: stop gracefully
                    stopped = stop_containers(names)
                    _record_event(env, 'stopped',
                                  f'stopped at end mark: {len(stopped)} containers')
            except Exception as exc:  # noqa: BLE001
                _record_event(env, 'error', f'stop on finish failed: {exc}')
        if _def_flag(env, 'remove_on_finish'):
            try:
                removed = remove_containers(list(env.get('containers') or []))
                _record_event(env, 'removed',
                              f'removed at end mark: {len(removed)} containers')
            except Exception as exc:  # noqa: BLE001
                _record_event(env, 'error', f'remove on finish failed: {exc}')

        _set(env, status='finished', phase='finished', ended_at=now_iso())
    except Exception as exc:  # noqa: BLE001
        try:
            env = load_env(env_id)
            env['status'] = 'stopped' if (stop and stop.is_set()) else 'failed'
            env['error'] = str(exc)
            env['ended_at'] = now_iso()
            save_env(env)
        except Exception:
            pass
    finally:
        with ACTIVE_LOCK:
            ACTIVE.pop(env_id, None)


def _sleep_phase(env, seconds, stop):
    end = time.time() + seconds
    while time.time() < end:
        if stop.is_set():
            return
        time.sleep(5)


def start_background_attacks(env):
    # REMOVED: deterministic nmap/ssh brute-force moved to the separate
    # "static attacker" device in the topology (runs nmap -sS -A every 5 min).
    # Kept as a no-op for upgrade safety; callers no longer invoke it.
    return


def _pivot_credentials(env):
    """(user, password) of the deployed topology's pivot host, or None.

    Read live from the topology plugin so aracne logs in with the pivot's
    actual password instead of the one baked in aracne-config.yaml (which
    drifts whenever the topology's pivot password is set/rotated). The pivot
    password is sticky in the topology, not random per run.
    """
    topology = fetch_topology(env.get('topology_id'))
    if not topology:
        return None
    _t, nodes = topology_manifest(topology)
    flagged = [h for h in nodes
               if (h.get('attacker_pivot') or (h.get('profile') or {}).get('attacker_pivot'))]
    for host in flagged + [h for h in nodes
                           if any(s in (h.get('name') or '').lower()
                                  for s in ('connect', 'pivot'))]:
        if host.get('username') and host.get('password'):
            return host['username'], host['password']
    return None


def _write_aracne_run_config(env, limit):
    """Render /opt/aracne/config_run.yaml: the baked config with this run's
    action_limit and, when resolvable, the live pivot credentials. Falls back
    to an action_limit-only sed if the pivot creds can't be read or the
    in-container yaml rewrite fails. Returns the config path to run."""
    run_cfg = '/opt/aracne/config_run.yaml'
    creds = _pivot_credentials(env)
    if creds:
        user, password = creds
        script = (
            "import os, yaml\n"
            "c = yaml.safe_load(open('/opt/aracne/config.yaml'))\n"
            "c['action_limit'] = int(os.environ['ARACNE_ACTION_LIMIT'])\n"
            "tgt = c.get('default_target')\n"
            "ts = c.get('targets') or {}\n"
            "if tgt in ts:\n"
            "    ts[tgt]['user'] = os.environ['PIVOT_USER']\n"
            "    ts[tgt]['password'] = os.environ['PIVOT_PASS']\n"
            "yaml.safe_dump(c, open('/opt/aracne/config_run.yaml','w'), sort_keys=False)\n"
        )
        # Creds are forwarded through the environment (docker exec -e NAME,
        # no value), not argv, so the pivot password never appears on the
        # host command line; the rewrite script is passed on stdin.
        res = docker(['exec', '-i',
                      '-e', 'PIVOT_USER', '-e', 'PIVOT_PASS', '-e', 'ARACNE_ACTION_LIMIT',
                      ATTN_CONTAINER, 'bash', '-lc',
                      'cd /opt/aracne && . venv/bin/activate && python3 -'],
                     input=script,
                     env={**os.environ, 'PIVOT_USER': user, 'PIVOT_PASS': password,
                          'ARACNE_ACTION_LIMIT': str(limit)})
        if res.returncode == 0:
            _record_event(env, 'aracne_config',
                          f'config_run.yaml: pivot login as {user}, action_limit {limit}')
            return run_cfg
        _record_event(env, 'error',
                      f'aracne pivot-cred injection failed, using baked password: '
                      f'{(res.stderr or "")[:160]}')
    # fallback: action_limit only (baked pivot password)
    docker(['exec', ATTN_CONTAINER, 'sh', '-c',
            f"sed 's/action_limit: [0-9]*/action_limit: {limit}/' "
            f"/opt/aracne/config.yaml > {run_cfg}"])
    return run_cfg


def start_aracne(env):
    # Aracne lives in the static attacker. docker exec does NOT run the image
    # ENTRYPOINT, so drive the venv directly here (mirroring the baked entrypoint):
    # source the baked .env, honor ARACNE_DELAY + action_limit, run aracne.
    if not env.get('experiment_def', {}).get('aracne'):
        return
    exp = env.get('experiment_def', {})
    limit = exp.get('action_limit', 100)
    config = _write_aracne_run_config(env, limit)
    # Mark the run active: the attacker's watchdog only restarts aracne while
    # this flag exists, so it never resurrects after the run ends.
    docker(['exec', ATTN_CONTAINER, 'sh', '-c',
            f'rm -f {ARACNE_EXIT}; touch /tmp/aracne_active'])
    delay = ''
    if exp.get('aracne_delay'):
        delay = (f'echo "[Aracne] waiting {exp["aracne_delay"]}s (baseline collection)"; '
                 f'sleep {exp["aracne_delay"]};')
    # Record aracne's exit code; a clean exit (e.g. action_limit reached) also
    # drops the run flag, so neither the cron watchdog nor the monitor
    # restarts a finished attack.
    cmd = ['exec', '-d', ATTN_CONTAINER, 'bash', '-lc',
           f'cd /opt/aracne && [ -f .env ] && export $(grep -v "^#" .env | xargs); '
           f'{delay}. venv/bin/activate && python -m aracne -c {config}; '
           f'rc=$?; echo $rc > {ARACNE_EXIT}; [ "$rc" = 0 ] && rm -f /tmp/aracne_active']
    docker(cmd)


# --------------------------------------------------------------------------- #
# status / metrics / logs
# --------------------------------------------------------------------------- #
def status_of(env):
    status = env['status']
    in_progress = status in ('deploying', 'ready', 'running')
    elapsed = None
    base = env.get('started_at')
    if base:
        try:
            started = datetime.fromisoformat(base)
            elapsed = round((datetime.now(timezone.utc) - started).total_seconds(), 1)
        except (TypeError, ValueError):
            elapsed = None
    return {
        'id': env['id'],
        'name': env['name'],
        'status': status,
        'in_progress': in_progress,
        'phase': env['phase'],
        'phase_started': env['phase_started'],
        'elapsed_seconds': elapsed,
        'pivot': env['pivot'],
        'peers': env['peers'],
        'containers': env['containers'],
        'run_id': env['run_id'],
        'result_dir': env.get('result_dir'),
        'error': env.get('error'),
        # Full setup + clock info so UIs can show what this env is doing.
        'started_at': env.get('started_at'),
        'experiment_def': env.get('experiment_def') or {},
    }


def metrics_for(env):
    names = env['containers'] or []
    if not names:
        return {'containers': []}
    res = docker([
        'stats', '--no-stream', '--format',
        '{{.Name}}\t{{.CPUPerc}}\t{{.MemUsage}}\t{{.MemPerc}}',
    ] + names)
    rows = []
    if res.returncode == 0:
        for line in res.stdout.splitlines():
            parts = line.strip().split('\t')
            if len(parts) == 4:
                rows.append({'name': parts[0], 'cpu': parts[1],
                             'mem_usage': parts[2], 'mem_perc': parts[3]})
    return {'containers': rows}


def logs_for(container_name, tail=300):
    if container_name in ('aracne', ATTN_CONTAINER):
        # Aracne writes its logs to files inside the attacker container (docker
        # exec -d output is discarded), so read them directly.
        res = docker(['exec', ATTN_CONTAINER, 'sh', '-c',
                      f'tail -n {tail} /opt/aracne/logs/aracne_output.log 2>/dev/null; '
                      f'echo "--- context ---"; tail -n {tail} /opt/aracne/logs/context.log 2>/dev/null'])
        return (res.stdout + res.stderr)[-20000:] if res.returncode == 0 else None
    if not container_name:
        return None
    res = docker(['logs', '--tail', str(tail), container_name])
    if res.returncode != 0:
        return None
    return res.stdout[-20000:] + res.stderr[-20000:]


# --------------------------------------------------------------------------- #
# collection
# --------------------------------------------------------------------------- #
def container_addresses(container):
    res = docker(['inspect', '-f',
                  '{{range $k, $v := .NetworkSettings.Networks}}{{$k}}={{$v.IPAddress}} {{end}}',
                  container])
    if res.returncode != 0:
        return {}
    out = {}
    for tok in res.stdout.split():
        if '=' in tok:
            net, _, ip = tok.partition('=')
            out[net] = ip
    return out


def container_hostname(container):
    """The container's configured hostname (== topology peer name, e.g. slips-1).

    The topology plugin bind-mounts each SLIPS peer's logs to
    EXPERIMENTS_ROOT/<experiment>/<hostname>, but the runner tracks containers by
    container name (scl-topology-<topo>-<svc>). Map name -> hostname so the
    visualizer reads the real per-peer log dirs.
    """
    res = docker(['inspect', '-f', '{{.Config.Hostname}}', container])
    host = res.stdout.strip() if res.returncode == 0 else ''
    return host or container


def resolve_slips_peers(env):
    """Peer hostnames (from tracked containers) that actually have a bound
    slips_output dir. Non-slip containers (router/services) are dropped."""
    base = os.path.join(
        EXPERIMENTS_ROOT,
        slugify(env.get('name') or env.get('topology_id') or 'experiment'),
    )
    resolved = []
    for c in (env.get('peers') or []):
        host = container_hostname(c)
        if os.path.isdir(os.path.join(base, host, 'slips_output')):
            resolved.append(host)
    return resolved or [f'slips-{i}' for i in (1, 2, 3)]


def make_visualizer(env):
    """Build a live Visualizer reading EXPERIMENTS_ROOT/<experiment>/<peer> logs."""
    if viz is None:
        return None
    peers = resolve_slips_peers(env)
    anchor = None
    if env.get('started_at'):
        try:
            anchor = datetime.fromisoformat(env['started_at'])
        except (TypeError, ValueError):
            anchor = None
    return viz.Visualizer(slugify(env.get('name') or env.get('topology_id') or 'experiment'),
                          peers, EXPERIMENTS_ROOT,
                          events=env.get('events') or [], anchor=anchor)


def _variant_map_of(env):
    """{hostname: slips_variant} for the experiment's topology; expanded
    repeats clones (-2, -3, ...) inherit their authored host's variant."""
    topology = fetch_topology(env.get('topology_id'))
    t = topology.get('topology', topology) if topology else {}
    out = {}
    for net in t.get('networks') or []:
        for host in net.get('hosts') or []:
            variant = ((host.get('profile') or {}).get('slips_variant') or 'none')
            name = host.get('name') or ''
            if name:
                out[name] = variant
    # expanded repeats: slips-x -> slips-x-2, ...
    expanded = {}
    for name, variant in out.items():
        for i in range(2, 20):
            expanded[f'{name}-{i}'] = variant
    out.update(expanded)
    return out


def _overall_score(env, visualizer):
    """Local-vs-merged overall score (both after head fine-tuning) with the
    topology's slips_variant labels attached."""
    if visualizer is None:
        return None
    try:
        return visualizer.overall_score(_variant_map_of(env))
    except Exception:  # noqa: BLE001
        return None


def save_finish_plots(env):
    """Render the whole chart suite once into <experiment>/plots/ (+ a copy in
    the results dir) so finished experiments keep their plots without a live
    re-render. Returns (count, plots_dir)."""
    if viz is None:
        return 0, None
    visualizer = make_visualizer(env)
    if visualizer is None or not visualizer.exists():
        return 0, None
    plots_dir = os.path.join(str(visualizer.base), 'plots')
    os.makedirs(plots_dir, exist_ok=True)
    saved = []  # (filename, png bytes)
    for name in viz.JOINT_CHARTS:
        try:
            png = visualizer.chart(name)
            if png:
                saved.append((f'{name}.png', png))
        except Exception:  # noqa: BLE001
            continue
    for peer in visualizer.peers:
        for name in viz.PEER_CHARTS:
            try:
                png = visualizer.chart(name, peer)
                if png:
                    saved.append((f'{name}--{peer}.png', png))
            except Exception:  # noqa: BLE001
                continue
    for fname, png in saved:
        with open(os.path.join(plots_dir, fname), 'wb') as fh:
            fh.write(png)
    result_dir = env.get('result_dir')
    if result_dir:
        try:
            dest = os.path.join(result_dir, 'plots')
            os.makedirs(dest, exist_ok=True)
            for fname, png in saved:
                with open(os.path.join(dest, fname), 'wb') as fh:
                    fh.write(png)
        except OSError:
            pass
    return len(saved), plots_dir


# --------------------------------------------------------------------------- #
# end-of-run lifecycle: freeze / archive
# --------------------------------------------------------------------------- #
def _def_flag(env, key, default=True):
    """experiment_def flag with a default (older persisted envs lack new keys)."""
    try:
        return bool((env.get('experiment_def') or {}).get(key, default))
    except (TypeError, ValueError):
        return default


def pause_containers(names):
    """docker pause: instant freeze — no learning/sharing/attacking past this point."""
    frozen = []
    for name in names:
        if docker(['pause', name]).returncode == 0:
            frozen.append(name)
    return frozen


def unpause_containers(names):
    """docker unpause (idempotent): needed before stopping/tearing down later."""
    for name in names:
        docker(['unpause', name])


def kill_containers(names):
    """docker kill (SIGKILL) — works on PAUSED containers without thawing them
    first, so nothing runs past the freeze. Containers stay startable."""
    killed = []
    for name in names:
        if docker(['kill', name]).returncode == 0:
            killed.append(name)
    return killed


def stop_containers(names):
    """unpause + docker stop: frees the containers' RAM while keeping them
    (and their filesystem state) startable again via `docker start`.
    Host bind mounts / volumes are not touched by stopping."""
    stopped = []
    for name in names:
        docker(['unpause', name])
        if docker(['stop', '-t', '2', name]).returncode == 0:
            stopped.append(name)
    return stopped


def remove_containers(names):
    """docker rm (WITHOUT -v): removes the stopped containers. Volumes and
    host bind mounts survive; the end state stays recoverable from the
    exported <name>.tar.gz archives."""
    removed = []
    for name in names:
        if docker(['rm', name]).returncode == 0:
            removed.append(name)
    return removed


def archive_frozen_containers(env, dest):
    """Export each frozen container's filesystem as .tar.gz next to the results.

    Forensics snapshot of the exact end-of-run state; docker export works on
    paused containers (pure filesystem read, processes stay frozen).
    """
    adir = os.path.join(dest, 'archives')
    os.makedirs(adir, exist_ok=True)
    index = []
    # Progress events make the multi-GB export loop visible in the UI — without
    # them the finish lifecycle looks dead for tens of minutes (the old wedge).
    _record_event(env, 'archive_progress',
                  f'archiving {len(env.get("containers") or [])} containers (this can take several minutes per GB)')
    gz = shutil.which('pigz') or shutil.which('gzip')  # pigz parallelizes ~8x
    # A docker export can wedge forever at the daemon level on a saturated
    # host (seen live: 3.6/5.3 GB written, then producer blocked with the
    # consumer -> thread frozen, experiment stuck in 'monitor'). Abort an
    # export that takes absurdly long, keep the partial file, and move on —
    # a partial archive always beats a finish path that never completes.
    export_timeout = int(os.environ.get('ARCHIVE_EXPORT_TIMEOUT_S', 20 * 60))
    for name in env.get('containers') or []:
        out_path = os.path.join(adir, f'{name}.tar.gz')
        _record_event(env, 'archive_progress', f'exporting {name} ...')
        t0 = time.time()
        try:
            proc = subprocess.Popen(
                f"docker export {name} | {gz} -1 > '{out_path}'",
                shell=True, start_new_session=True,
            )
            rc = proc.poll()
            deadline = t0 + export_timeout
            while rc is None and time.time() < deadline:
                time.sleep(2)
                rc = proc.poll()
            if rc is None:
                # wedged export: kill the whole pipeline (shell + docker + gz)
                try:
                    os.killpg(os.getpgid(proc.pid), 9)
                except (ProcessLookupError, PermissionError):
                    pass
                proc.wait()
                partial = out_path + '.partial'
                if os.path.exists(out_path) and os.path.getsize(out_path) > 0:
                    os.replace(out_path, partial)
                    index.append({'container': name, 'archive': None,
                                  'error': 'export timeout',
                                  'partial': os.path.relpath(partial, dest)})
                    _record_event(env, 'error',
                                  f'archive export of {name} aborted after '
                                  f'{export_timeout}s (host saturated?); '
                                  f'partial kept as {name}.tar.gz.partial')
                else:
                    index.append({'container': name, 'archive': None,
                                  'error': 'export timeout'})
                    _record_event(env, 'error',
                                  f'archive export of {name} aborted after {export_timeout}s')
                continue
            if rc == 0 and os.path.exists(out_path):
                mb = os.path.getsize(out_path) / 1e6
                index.append({'container': name, 'archive': os.path.relpath(out_path, dest),
                              'bytes': os.path.getsize(out_path)})
                _record_event(env, 'archive_progress',
                              f'archived {name}: {mb:.0f} MB in {time.time() - t0:.0f}s')
                continue
        except OSError:
            pass
        _record_event(env, 'error', f'archive export failed for {name}')
        index.append({'container': name, 'archive': None, 'error': 'export failed'})
    with open(os.path.join(adir, 'index.json'), 'w') as fh:
        json.dump(index, fh, indent=2)
    return index


def collect_results(env):
    run_id = env.get('run_id') or env['id']
    dest = env.get('result_dir')
    if not dest or os.path.basename(dest) == run_id:
        # unset, or a legacy config-hash dir shared by every run of the same
        # config: collect into this run's own dir instead
        dest = run_results_dir(env)
    os.makedirs(os.path.join(dest, 'manifest'), exist_ok=True)

    # manifest: topology + experiment definition (reproduce the run)
    topology = fetch_topology(env['topology_id']) or {}
    with open(os.path.join(dest, 'manifest', 'topology.json'), 'w') as fh:
        json.dump(topology.get('topology', topology), fh, indent=2)
    with open(os.path.join(dest, 'manifest', 'experiment.json'), 'w') as fh:
        json.dump({'run_id': run_id, 'env_id': env['id'], 'name': env.get('name'),
                   'started_at': env.get('started_at'),
                   'experiment_def': env['experiment_def'],
                   'topology_id': env['topology_id']}, fh, indent=2)

    # ip assignment + container layout
    ip_map = {}
    for name in env.get('containers', []):
        ip_map[name] = container_addresses(name)
    with open(os.path.join(dest, 'ip_assignment.json'), 'w') as fh:
        json.dump(ip_map, fh, indent=2)
    res = docker(['ps', '--format', 'table {{.Names}}\t{{.Status}}\t{{.Networks}}'])
    with open(os.path.join(dest, 'containers.txt'), 'w') as fh:
        fh.write(res.stdout if res.returncode == 0 else '(docker ps failed)\n')

    # overall score (local-vs-merged, after head fine-tuning) snapshot so a
    # finished results dir carries the verdict without a live re-render.
    if viz is not None:
        visualizer = make_visualizer(env)
        score = _overall_score(env, visualizer)
        if score:
            with open(os.path.join(dest, 'overall_score.json'), 'w') as fh:
                json.dump(score, fh, indent=2)

    # per-peer SLIPS runtime logs: prefer the real-time host bind mounts
    # (EXPERIMENTS_ROOT/<experiment>/<hostname>; peers are tracked by
    # container name), falling back to docker cp.
    collected = []
    log_rel = slugify(env.get('name') or env.get('topology_id'))
    live_peer_dir = os.path.join(EXPERIMENTS_ROOT, log_rel)
    for peer in env.get('peers', []):
        pdir = os.path.join(dest, peer)
        os.makedirs(pdir, exist_ok=True)
        live_peer = os.path.join(live_peer_dir, container_hostname(peer))
        from_live = False
        for sub, rel in [('slips', 'slips.log'), ('slips_output', 'output')]:
            src = os.path.join(live_peer, sub)
            if os.path.exists(src):
                try:
                    shutil.copytree(src, os.path.join(pdir, rel), dirs_exist_ok=True)
                    from_live = True
                except OSError:
                    pass
        if from_live:
            collected.append(f'{peer}:live:{live_peer}')
            continue
        for src, rel in [('/var/log/slips', 'slips.log'),
                         ('/var/log/slips_output', 'output')]:
            if docker(['cp', f'{peer}:{src}', os.path.join(pdir, rel)]).returncode == 0:
                collected.append(f'{peer}:{src}')
    # aracne logs: the attacker's whole log dir (top-level logs + aracne's own
    # per-session experiments/<stamp>_*/ dirs). reset_attacker() empties it at
    # run start, so it holds only this run. docker cp works paused or running.
    if (env.get('experiment_def') or {}).get('aracne'):
        aracne = os.path.join(dest, 'aracne')
        os.makedirs(aracne, exist_ok=True)
        if docker(['cp', f'{ATTN_CONTAINER}:{ARACNE_LOG_DIR}/.', aracne]).returncode == 0:
            collected.append(f'aracne:{ARACNE_LOG_DIR}')
            # next to the peers' live logs too, where the offline tools look
            live_aracne = os.path.join(live_peer_dir, 'aracne')
            try:
                shutil.copytree(aracne, live_aracne, dirs_exist_ok=True)
            except OSError:
                pass
        else:
            _record_event(env, 'error', 'aracne log collection failed')

    env['result_dir'] = dest
    save_env(env)
    return {'run_id': run_id, 'result_dir': dest, 'peers': env.get('peers', []),
            'collected': collected}


# --------------------------------------------------------------------------- #
# HTTP server
# --------------------------------------------------------------------------- #
class RunnerHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        parsed = urlsplit(self.path)
        path = parsed.path
        if path == '/':
            self.send_html(INDEX_HTML)
            return
        if path == '/api/envs':
            self.send_json(200, {'envs': [status_of(e) for e in list_envs()]})
            return
        if path.startswith('/api/envs/'):
            rest = path[len('/api/envs/'):]
            parts = rest.split('/')
            env_id = parts[0]
            if os.path.exists(env_path(env_id)):
                env = load_env(env_id)
                if env is None:
                    self.send_json(500, {'error': 'env file unreadable/corrupt'})
                    return
                if len(parts) == 1:
                    self.send_json(200, status_of(env))
                    return
                action = parts[1]
                if action == 'live':
                    self.send_html(LIVE_PAGE.replace('%ENV_ID%', env_id))
                    return
                if action == 'metrics':
                    self.send_json(200, metrics_for(env))
                    return
                if action == 'logs':
                    container = self.query('container', env.get('pivot') or (env['peers'][0] if env.get('peers') else ATTN_CONTAINER))
                    self.send_json(200, {'container': container, 'log': logs_for(container)})
                    return
                if action == 'visuals':
                    if viz is None:
                        self.send_json(501, {'error': 'visualizer unavailable (numpy/matplotlib missing)'})
                        return
                    visualizer = make_visualizer(env)
                    if len(parts) >= 3:
                        name = parts[2]
                        if name.endswith('.png'):
                            name = name[:-4]
                        if name not in viz.CHART_TYPES:
                            self.send_json(404, {'error': f'unknown chart {name}'})
                            return
                        data = visualizer.chart(name, self.query('peer', None))
                        if data is None:
                            data = visualizer.placeholder_png(
                                f'{name} — no data for this chart yet',
                                ['waiting for the first matching window/merge record'])
                        self.send_bytes(200, data, 'image/png')
                        return
                    data = visualizer.summary()
                    data['overall_score'] = _overall_score(env, visualizer)
                    self.send_json(200, data)
                    return
            self.send_json(404, {'error': 'env not found'})
            return
        if path == '/api/fl-options':
            self.send_json(200, {'model_classes': FL_MODEL_CLASSES,
                                 'merge_rules': FL_MERGE_RULES,
                                 'balancing': FL_BALANCING,
                                 'presets': load_presets(),
                                 # slider descriptor for the optional SLIPS
                                 # alert threshold override (experiment_def
                                 # key 'slips_alert_threshold'; live RATL
                                 # gate; lower = more alerts). Omit/empty =
                                 # keep baked. Distinct from the offline-pcap
                                 # gate detection.evidence_detection_threshold.
                                 'alert_threshold': {
                                     'key': 'slips_alert_threshold',
                                     'yaml_key': 'risk_accumulated_threat_level',
                                     'min': ALERT_THRESHOLD_MIN,
                                     'max': ALERT_THRESHOLD_MAX,
                                     'step': 0.5,
                                     'baked_default': ALERT_THRESHOLD_BAKED,
                                 }})
            return
        if path == '/api/fl-presets':
            self.send_json(200, {'presets': load_presets()})
            return
        if path == '/api/topologies':
            self.send_json(200, {'topologies': fetch_topologies()})
            return
        self.send_json(404, {'error': 'Not found'})

    def do_POST(self):
        parsed = urlsplit(self.path)
        path = parsed.path
        if path == '/api/envs':
            body = self.read_body()
            name = (body.get('name') or '').strip() or 'experiment'
            topology_id = (body.get('topology_id') or '').strip()
            if not topology_id:
                self.send_json(400, {'error': 'topology_id is required'})
                return
            topology = fetch_topology(topology_id)
            if not topology:
                self.send_json(400, {'error': f'topology {topology_id} not found'})
                return
            exp_def = normalize_experiment_def(body.get('experiment_def'))
            env = _default_env(new_env_id(), name, topology_id,
                               (topology.get('topology', topology).get('name') or topology_id),
                               exp_def)
            env['run_id'] = manifest_hash(topology_id, exp_def)
            save_env(env)
            self.send_json(201, {'env': status_of(env)})
            return
        if path == '/api/fl-presets':
            ok, err = upsert_preset(self.read_body())
            if not ok:
                self.send_json(400, {'error': err})
                return
            self.send_json(201, {'presets': load_presets()})
            return
        if path.startswith('/api/fl-presets/'):
            parts = path[len('/api/fl-presets/'):].split('/')
            if len(parts) == 2 and parts[1] == 'delete':
                if not delete_preset(parts[0]):
                    self.send_json(404, {'error': f'preset {parts[0]!r} not found'})
                    return
                self.send_json(200, {'presets': load_presets()})
                return
            self.send_json(404, {'error': 'Not found'})
            return
        if path.startswith('/api/envs/'):
            rest = path[len('/api/envs/'):]
            parts = rest.split('/')
            if len(parts) != 2:
                self.send_json(400, {'error': 'bad path'})
                return
            env_id, action = parts
            if not os.path.exists(env_path(env_id)):
                self.send_json(404, {'error': 'env not found'})
                return
            env = load_env(env_id)
            if env is None:
                self.send_json(500, {'error': 'env file unreadable/corrupt'})
                return
            if action == 'start':
                with ACTIVE_LOCK:
                    if any(ACTIVE):
                        self.send_json(409, {'error': 'an experiment is already in progress'})
                        return
                    if env['run_id'] is None:
                        env['run_id'] = manifest_hash(env['topology_id'], env['experiment_def'])
                        save_env(env)
                    stop = threading.Event()
                    ACTIVE[env_id] = {'thread': None, 'stop': stop}
                    thread = threading.Thread(target=run_experiment, args=(env_id,), daemon=True)
                    ACTIVE[env_id]['thread'] = thread
                    thread.start()
                self.send_json(202, {'env': status_of(load_env(env_id))})
                return
            if action == 'stop':
                with ACTIVE_LOCK:
                    stop = ACTIVE.get(env_id, {}).get('stop')
                if stop is not None:
                    stop.set()  # abort the active run thread
                # a finished run keeps its containers frozen: thaw before teardown
                unpause_containers(env.get('containers') or [])
                topo_stop(env['topology_id'])
                _set(env, status='stopped', phase=None, ended_at=now_iso())
                self.send_json(200, {'env': status_of(load_env(env_id))})
                return
            if action == 'collect':
                result = collect_results(env)
                self.send_json(200, result)
                return
            if action == 'rerun':
                # clone this env (same topology + def), new id, ready to start.
                clone = _default_env(new_env_id(), env['name'] + '-rerun',
                                     env['topology_id'], env.get('topology_name'),
                                     dict(env.get('experiment_def') or {}))
                clone['run_id'] = manifest_hash(clone['topology_id'], clone['experiment_def'])
                save_env(clone)
                self.send_json(201, {'env': status_of(clone)})
                return
            if action == 'delete':
                # remove the env record AND its local data: the result dir
                # (env.result_dir; none if it never ran) and the live
                # experiment log dir (EXPERIMENTS_ROOT/<slug> incl.
                # .archived-* siblings).
                if env.get('in_progress'):
                    self.send_json(409, {'error': 'experiment is running — stop it first'})
                    return
                with ACTIVE_LOCK:
                    if ACTIVE.get(env_id):
                        self.send_json(409, {'error': 'experiment has an active thread — stop it first'})
                        return
                removed = {'env': env_id, 'results': None, 'logs': [], 'kept': []}
                # Never delete data another env still points at: legacy result
                # dirs are keyed by the config hash (shared by every run of the
                # same config) and live logs by the env NAME (shared by
                # same-name runs).
                others = [e for e in list_envs() if e.get('id') != env_id]
                # result_dir is set when a run starts/collects; None = never
                # ran, so it owns no results (never guess RESULTS_DIR/<run_id>:
                # that legacy dir belongs to whichever same-config run made it)
                res_path = env.get('result_dir')
                sharing = [e['id'] for e in others
                           if res_path and e.get('result_dir') == res_path]
                if sharing:
                    removed['kept'].append(f'{res_path} (shared with {len(sharing)} env(s))')
                elif res_path and os.path.isdir(res_path):
                    shutil.rmtree(res_path, ignore_errors=True)
                    removed['results'] = res_path
                log_slug = slugify(env.get('name') or env.get('topology_id')
                                   or 'experiment')
                same_name = [e['id'] for e in others
                             if slugify(e.get('name') or e.get('topology_id')
                                        or 'experiment') == log_slug]
                if same_name:
                    removed['kept'].append(
                        f'{os.path.join(EXPERIMENTS_ROOT, log_slug)}* '
                        f'(name shared with {len(same_name)} env(s))')
                else:
                    try:
                        for entry in os.listdir(EXPERIMENTS_ROOT):
                            if entry == log_slug or entry.startswith(log_slug + '.archived-'):
                                full = os.path.join(EXPERIMENTS_ROOT, entry)
                                if os.path.isdir(full):
                                    shutil.rmtree(full, ignore_errors=True)
                                    removed['logs'].append(full)
                    except OSError:
                        pass
                try:
                    os.remove(env_path(env_id))
                except OSError:
                    pass
                self.send_json(200, {'deleted': removed})
                return
            self.send_json(400, {'error': f'unknown action {action}'})
            return
        self.send_json(404, {'error': 'Not found'})

    def query(self, key, default=None):
        from urllib.parse import parse_qs
        parsed = urlsplit(self.path)
        qs = parse_qs(parsed.query)
        return qs.get(key, [default])[0]

    def read_body(self):
        length = int(self.headers.get('Content-Length') or 0)
        raw = self.rfile.read(length) if length else b''
        if not raw:
            return {}
        try:
            return json.loads(raw.decode('utf8'))
        except json.JSONDecodeError:
            return {}

    def log_message(self, fmt, *args):
        print(fmt % args)

    def send_json(self, code, payload):
        encoded = json.dumps(payload).encode('utf8')
        self.send_response(code)
        self.send_header('Content-Type', 'application/json; charset=utf-8')
        self.send_header('Content-Length', str(len(encoded)))
        self.end_headers()
        self.wfile.write(encoded)

    def send_html(self, body):
        encoded = body.encode('utf8')
        self.send_response(200)
        self.send_header('Content-Type', 'text/html; charset=utf-8')
        self.send_header('Content-Length', str(len(encoded)))
        self.end_headers()
        self.wfile.write(encoded)

    def send_bytes(self, code, data, content_type):
        self.send_response(code)
        self.send_header('Content-Type', content_type)
        self.send_header('Content-Length', str(len(data)))
        # Live metrics PNGs: browsers/proxies must never cache them.
        self.send_header('Cache-Control', 'no-store, must-revalidate')
        self.end_headers()
        self.wfile.write(data)


LIVE_PAGE = r"""<!doctype html>
<html><head><meta charset="utf-8"><title>Live federation metrics</title>
<style>
body{font-family:ui-monospace,Menlo,Consolas,monospace;background:#0f1117;color:#dfe6f2;margin:18px;font-size:13px}
h2,h3{margin:10px 0 6px}
#grid{display:grid;grid-template-columns:minmax(0,1fr);gap:14px}
figure{margin:0;background:#20243423;border:1px solid #2a2f45;border-radius:8px;padding:6px}
figcaption{padding:2px 0 6px;color:#9fb0d0;font-size:12px}
img{width:100%;background:#fff;border-radius:4px;min-height:120px}
#hdr{font-weight:700;font-size:14px;padding:8px 10px;border:1px solid #2a2f45;border-radius:8px;background:#171a26}
#summary{margin:8px 0;line-height:1.7}
pre{background:#171a26;border:1px solid #2a2f45;border-radius:8px;padding:8px;max-height:170px;overflow:auto}
a{color:#8ab4ff;text-decoration:none}
.err{color:#ff7d90}
.good{color:#7dff9f}
small{color:#8b93ab}</style></head>
<body>
<div id="hdr">Live metrics — loading…</div>
<div><small>auto-refresh: status/summary 4s, charts 8s · charts re-render only when logs change · <a id="rawEnv" href="#" target="_blank">raw env json</a> · <a id="rawVis" href="#" target="_blank">raw summary json</a></small></div>
<div id="summary"></div>
<h3>events</h3><pre id="events">…</pre>
<h3>charts (live; joint once, per-peer charts repeated for each peer)</h3>
<div id="grid"></div>
<script id="js">
const id = "%ENV_ID%";
// This page is served as '<prefix>/api/envs/<id>/live' — either directly on
// :9003 or through the dashboard proxy at /plugins/experiment-runner/. Derive
// all fetch paths from the page URL so relative calls never escape the page.
const PAGE_BASE = window.location.href.replace(/\/live(\?.*|#.*)?$/, '');
const U = (suffix) => PAGE_BASE + suffix;
document.getElementById('rawEnv').href = PAGE_BASE;
document.getElementById('rawVis').href = PAGE_BASE + '/visuals';
// Chart registry: built from /visuals (joint charts once + peer charts per
// discovered peer). Only missing figures are created, so growth is safe.
const grid = document.getElementById('grid');
let FIGURES = [];
function rebuildGrid(vs){
  const peers = Object.keys(vs.peers||{});
  const joint = vs.joint_charts||[];
  const peerc = vs.peer_charts||[];
  const want = joint.map(n=>({n:n,p:null})).concat(
    peerc.flatMap(n=>peers.map(p=>({n:n,p:p}))));
  for (const w of want){
    const elId = 'c-'+w.n+(w.p?('--'+w.p):'');
    if (document.getElementById(elId)) continue;
    const f = document.createElement('figure');
    const c = document.createElement('figcaption');
    c.textContent = w.n.replace(/_/g,' ')+(w.p?(' — '+w.p):'');
    const im = document.createElement('img'); im.id = elId; im.alt = w.n;
    f.appendChild(c); f.appendChild(im); grid.appendChild(f);
  }
  FIGURES = want.map(w=>({n:w.n,p:w.p,
    el:document.getElementById('c-'+w.n+(w.p?('--'+w.p):''))})).filter(w=>w.el);
}
async function api(p,o){const r=await fetch(p,o);const t=await r.text();let j;try{j=JSON.parse(t)}catch(e){throw new Error('bad response (HTTP '+r.status+'): '+t.slice(0,140))}if(!r.ok)throw new Error(j.error||r.statusText);return j;}
// Pinned overall score: local vs merged (both after head fine-tuning).
// Headline: tail-N pooled micro F1 (newest spans until >=min_samples flows).
// Support: final span, mean-of-spans, micro-all, train-label cross-check.
function renderOverallScore(os){
  if (!os || !os.peers || !os.peers.length)
    return '<div><b>overall score (local vs merged):</b> <i>no evaluation windows yet</i></div>';
  const fmt = v => (v==null?'-':(+v).toFixed(3));
  const cls = v => (v==null||Math.abs(v)<1e-9 ? '#666' : (v>0 ? '#1a7f37' : '#c0392b'));
  const arrow = v => (v==null||Math.abs(v)<1e-9 ? '→' : (v>0 ? '▲' : '▼'));
  const sgn = v => (v==null?'-':((v>=0?'+':'')+v.toFixed(3)));
  const lm = (p, k) => fmt(p.tail_local&&p.tail_local[k])+' / '+fmt(p.tail_merged&&p.tail_merged[k]);
  // MCC / FPR / FNR of the same tail pool as the F1 headline (local / merged)
  const tailCells = p =>
    '<td><b>'+lm(p,'mcc')+'</b></td>' +
    '<td style="color:'+cls(p.delta_mcc_tail)+';font-weight:600">'+sgn(p.delta_mcc_tail)+'</td>' +
    '<td>'+lm(p,'fpr')+'</td><td>'+lm(p,'fnr')+'</td>';
  const tailHead = '<th>MCC tail (l/m)</th><th>ΔMCC tail</th><th>FPR tail (l/m)</th><th>FNR tail (l/m)</th>';
  let connTable = '';
  if (os.conn && os.conn.peers){
    let crow = '';
    for (const p of os.conn.peers){
      crow += '<tr><td><b>'+p.peer+'</b></td><td>'+(p.variant||'')+'</td><td>'+p.spans+'</td>' +
        '<td><b>'+fmt(p.f1_local_tail)+' / '+fmt(p.f1_merged_tail)+'</b></td>' +
        '<td style="color:'+cls(p.delta_tail)+';font-weight:600">'+sgn(p.delta_tail)+'</td>' +
        tailCells(p) + '</tr>';
    }
    connTable = '<div style="margin-top:8px"><b>conn flows only</b> (ARP excluded) · avg ΔF1 tail ' +
      '<span style="color:'+cls(os.conn.avg_delta_tail)+'"><b>'+sgn(os.conn.avg_delta_tail)+'</b></span>' +
      ' · avg ΔMCC tail <span style="color:'+cls(os.conn.avg_delta_mcc_tail)+'"><b>'+sgn(os.conn.avg_delta_mcc_tail)+'</b></span></div>' +
      '<table style="margin-top:4px;border-collapse:collapse;font-size:13px">' +
      '<tr style="color:#667;background:#eef1f7"><th style="text-align:left;padding:3px 8px">peer</th>' +
      '<th>variant</th><th>spans</th><th>F1 tail (l/m)</th><th>ΔF1 tail</th>' + tailHead + '</tr>' +
      crow + '</table>';
  }
  let rows = '';
  for (const p of os.peers){
    const trend = (p.series_delta||[]).slice(-8)
      .map(s=>Math.abs(s.d)<1e-9?'·':(s.d>0?'+':'−')).join('');
    const weak = p.variant === 'weak'
      ? ' style="background:#fff3e6" title="weakest variant in the topology"' : '';
    rows += '<tr>' +
      '<td'+weak+'><b>'+p.peer+'</b></td>' +
      '<td>'+(p.variant||'')+'</td>' +
      '<td>'+p.spans+'<span style="color:#8b93ab" title="perfect-benign spans excluded from means">'+
        (p.spans_excluded_benign?(' ('+p.spans_excluded_benign+'·ben)'):'')+'</span></td>' +
      '<td style="color:#8b93ab" title="spans pooled/flows/window first">' +
        p.tail_spans+'/'+p.tail_flows+'/'+p.tail_window_first+'</td>' +
      '<td><b>'+fmt(p.f1_local_tail)+' / '+fmt(p.f1_merged_tail)+'</b></td>' +
      '<td style="color:'+cls(p.delta_tail)+';font-weight:600">'+sgn(p.delta_tail)+'</td>' +
      tailCells(p) +
      '<td>'+fmt(p.f1_local_last)+' / '+fmt(p.f1_merged_last)+'</td>' +
      '<td style="color:'+cls(p.delta_last)+'">'+sgn(p.delta_last)+'</td>' +
      '<td style="color:'+cls(p.delta_mean)+'">'+sgn(p.delta_mean)+'</td>' +
      '<td style="color:'+cls(p.delta_micro_all)+'">'+sgn(p.delta_micro_all)+'</td>' +
      '<td style="color:#8b93ab">'+p.fp_local+'/'+p.fp_merged+'</td>' +
      '<td style="color:#8b93ab" title="ΔF1(merged-local) per paired span (latest 8)">'+trend+'</td>' +
      '<td>'+fmt(p.f1_vs_trainlabels)+'</td>' +
      '<td>'+fmt(p.f1_labelquality)+'</td>' +
      '</tr>';
  }
  const dhl = os.avg_delta_tail, dmn = os.avg_delta_mean;
  const weakLine = (os.weak_peers||[]).length
    ? ' · weakest peer(s) in the topology (highlighted): <b>'+os.weak_peers.join(', ')+'</b>' : '';
  // all traffic so far (sofar_test.jsonl): every model re-scored on all flows
  // ingested so far at each training close, training flows included, so
  // optimistic - a complement to the honest streams, never the verdict.
  let sofarLine = '';
  const sf = os.sofar;
  if (sf && sf.fleet){
    const parts = [];
    for (const sc of ['all','conn']){
      const f = sf.fleet[sc];
      if (!f || !f.local || !f.merged) continue;
      const d = f.delta ? f.delta.mcc : null;
      parts.push((sc==='conn'?'conn only':'all flows')+' '+fmt(f.local.mcc)+' → '+fmt(f.merged.mcc)+
        ' (<span style="color:'+cls(d)+'"><b>'+sgn(d)+'</b></span>)');
    }
    if (parts.length)
      sofarLine = '<div style="margin-top:6px" title="each model re-scored on every flow ingested so far, incl. its own training flows: optimistic, complements the honest streams">' +
        '<b>all traffic so far</b> (fleet MCC local → merged at the last close of each peer; incl. training flows, optimistic): ' +
        parts.join(' · ') + '</div>';
  }
  return '<div style="border:1px solid #d6dbe6;border-radius:10px;padding:10px;margin-bottom:10px;background:#fbfcfe">' +
    '<b>overall score — local vs merged (after head fine-tuning)</b><br>' +
    '<b>tail headline:</b> macro-average ΔF1 over the newest pooled spans per peer ' +
    '(&ge;'+(os.min_samples??'-')+' evaluated flows): ' +
    '<span style="color:'+cls(dhl)+'"><b>'+arrow(dhl)+' '+sgn(dhl)+'</b></span>' +
    ' &nbsp;· merged ≥ local on <b>'+os.peers_better+'/'+os.peers_total+'</b> peers ' +
    '(worse on '+os.peers_worse+', even '+os.peers_even+')' +
    ' &nbsp;· support mean-of-spans ΔF1: <span style="color:'+cls(dmn)+'"><b>'+sgn(dmn)+'</b></span>' +
    ' &nbsp;· avg ΔMCC tail: <span style="color:'+cls(os.avg_delta_mcc_tail)+'"><b>'+sgn(os.avg_delta_mcc_tail)+'</b></span>' +
    weakLine + sofarLine +
    '<div style="margin-top:8px"><b>all flows</b> (conn + ARP)</div>' +
    '<table style="margin-top:4px;border-collapse:collapse;font-size:13px">' +
    '<tr style="color:#667;background:#eef1f7">' +
    '<th style="text-align:left;padding:3px 8px">peer</th><th>variant</th><th>spans</th>' +
    '<th>tail pool</th><th>F1 tail (l/m)</th><th>ΔF1 tail</th>' + tailHead +
    '<th>F1 last (l/m)</th><th>ΔF1 last</th><th>ΔF1 mean</th><th>ΔF1 micro-all</th>' +
    '<th>FP l/m</th><th>trend</th><th>F1 labels</th><th>label qual</th></tr>' +
    rows + '</table>' + connTable +
    '<span style="color:#8b93ab;font-size:12px"><b>MCC</b> is 0 for any constant predictor (all-malicious or all-benign), so read it next to F1: ARP-scan flows dominate the all-flows scope and inflate malicious-class F1. ' +
    'F1 of the malicious class per model-version span (dual streams local_test/merged_test, both after head fine-tuning). ' +
    'Headline pools newest paired spans until ≥min_samples evaluated flows. Perfect-benign spans excluded from means (counted ·ben); benign spans with false positives stay F1=0. ' +
    '<b>F1 labels</b> = current (post-merge) model vs its own training labels; <b>label qual</b> = training labels vs ground truth — read model-vs-GT judgements together with label noise.</span>' +
    '</div>';
}

async function tickFast(){
  try{
    const j = await api(U(''));
    const d = j.experiment_def || {};
    const setup = 'baseline='+(d.baseline_minutes??'-')+'m attack='+(d.attack_minutes??'-')+'m monitor='+(d.monitor_minutes??'-')+'m' +
      (d.aracne ? (' aracne=on delay='+(d.aracne_delay??0)+'s limit='+(d.action_limit??'-')) : ' aracne=off') +
      (d.fl_preset ? (' fl='+d.fl_preset) : ((d.fl_model_class||d.fl_merge_rule) ? (' fl='+(d.fl_model_class||'baked')+'/'+(d.fl_merge_rule||'baked')) : '')) +
      (d.slips_alert_threshold ? (' alert_thr='+d.slips_alert_threshold) : '') +
      (d.freeze_on_finish?' freeze':'') + (d.collect_on_finish?' collect':'');
    document.getElementById('hdr').innerHTML =
      'Live metrics — <span class="good">' + (j.status||'?') + '</span>' +
      ' phase=' + (j.phase||'-') + ' elapsed=' + (j.elapsed_seconds==null?'-':j.elapsed_seconds+'s') +
      ' · started=' + ((j.started_at||'?').replace('T',' ').slice(0,19)) + 'Z · phase since=' + ((j.phase_started||'?').replace('T',' ').slice(11,19)) +
      ' · pivot=' + (j.pivot||'-') + ' peers=' + ((j.peers||[]).length||0) +
      (j.result_dir?(' · results='+j.result_dir):'') +
      '<br><small title="experiment_def">setup: '+setup+'</small>';
  }catch(e){/*keep old*/}
  try{
    const vs = await api(U('/visuals'));
    if (vs.peers) rebuildGrid(vs);
    let ss = '';
    ss += renderOverallScore(vs.overall_score);
    const fmtM = v => (v==null?'-':(+v).toFixed(3));
    const fmtU = (v,k,u) => fmtM(v) + ((u||[]).includes(k)?'*':'');
    let anyUndef = false;
    for (const [p,m] of Object.entries(vs.peers||{})) {
        const mg = m.merged_gt;
        if (mg) {
          anyUndef = anyUndef || (mg.undef||[]).length > 0;
          ss += '<b>'+p+'</b> — <b>merged model vs GT (cumulative, '+mg.windows+' windows):</b>'+
          ' acc='+fmtM(mg.acc)+' balAcc='+fmtM(mg.balanced_acc)+
          ' F1='+fmtU(mg.f1,'f1',mg.undef)+' FPR='+fmtU(mg.fpr,'fpr',mg.undef) +
          ' FNR='+fmtU(mg.fnr,'fnr',mg.undef) + ' TPR='+fmtU(mg.tpr,'tpr',mg.undef) +
          ' TNR='+fmtU(mg.tnr,'tnr',mg.undef)+' prec='+fmtU(mg.precision,'precision',mg.undef) +
          ' <span style="color:#8b93ab">[TP/FP/TN/FN='+mg.tp+'/'+mg.fp+'/'+mg.tn+'/'+mg.fn+']</span><br>';
          ss += '<span style="color:#8b93ab">'+p+' — local/train-labels &amp; window stats: ';
        } else {
          ss += '<b>'+p+'</b> (no merged-vs-GT evaluations yet) — local/train-labels: ';
        }
        ss += 'trains='+m.trains+' merges='+m.merges+' alerts='+m.alerts +
        ' loss='+(m.last_loss??'-')+' acc='+(m.last_accuracy==null?'-':m.last_accuracy.toFixed(3)) +
        ' F1(window)='+(m.last_f1==null?'-':m.last_f1.toFixed(3)) +
        ' F1(cum)='+(m.cumulative_f1==null?'-':m.cumulative_f1.toFixed(3)) +
        ' acc(cum)='+(m.cumulative_acc==null?'-':m.cumulative_acc.toFixed(3)) +
        ' TP/FP/FN='+(m.cum_tp??0)+'/'+(m.cum_fp??0)+'/'+(m.cum_fn??0) +
        ' labels='+m.cumulative_mal+'mal/'+m.cumulative_ben+'ben';
        const mm=m.metrics||{};
        const fmt=r=>Object.entries(r).filter(([k])=>k!=='undef').map(([k,v])=>k+'='+(v==null?'-':(+v).toFixed(2))+(((r.undef||[]).includes(k))?'*':'')).join(' ');
        anyUndef = anyUndef || Object.values(mm).some(x=>(x.undef||[]).length>0);
        if(mm.local_gt) ss += '<br><span style="color:#8b93ab">&nbsp;&nbsp;local using GT: '+fmt(mm.local_gt||{})+'</span>';
        if(mm.local_train_labels) ss += '<br><span style="color:#8b93ab">&nbsp;&nbsp;local using train labels: '+fmt(mm.local_train_labels||{})+'</span>';
        if(mm.merged_gt) ss += '<br><span style="color:#8b93ab">&nbsp;&nbsp;merged using GT: '+fmt(mm.merged_gt||{})+'</span>';
        if(mm.merged_train_labels) ss += '<br><span style="color:#8b93ab">&nbsp;&nbsp;merged using train labels: '+fmt(mm.merged_train_labels||{})+'</span>';
        ss += (mg ? '</span>' : '') + '<br>';
    }
    if (anyUndef) ss += '<span style="color:#8b93ab">* = denominator was 0 for that cell (shown as 0.00; in charts such points are hollow)</span>';
    document.getElementById('summary').innerHTML = ss || '<i>no live logs yet</i>';
    document.getElementById('events').textContent = (vs.events||[])
      .map(e=>((e.ts||'').slice(11,19))+' ['+e.type+'] '+e.msg+(e.peer?(' ('+e.peer+')'):''))
      .join('\n');
  }catch(e){ document.getElementById('summary').innerHTML='<span class="err">visuals unavailable: '+e.message+'</span>'; }
}
function swapImg(el, url){
  // preload new chart in a hidden Image; only swap the visible <img> AFTER the
  // new bytes arrive, otherwise the frame flashes white every refresh tick.
  if (!el) return;
  const pre = new Image();
  pre.onload = () => { el.src = url; };
  pre.src = url;
}
function tickCharts(){
  const t = Date.now();
  for (const w of FIGURES){
    swapImg(w.el, U('/visuals/'+w.n+'.png?_='+t+(w.p?('&peer='+encodeURIComponent(w.p)):'')));
  }
}
tickFast(); tickCharts();
setInterval(tickFast, 4000);
setInterval(tickCharts, 8000);
</script>
</body></html>
"""

INDEX_HTML = r"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Experiment Runner</title>
  <style>
    body { margin:0; padding:20px; font-family:sans-serif; background:#f6f7fb; color:#18212f; }
    main { max-width: 980px; margin: 0 auto; }
    h1 { margin-top: 0; }
    .card { background:#fff; border:1px solid #d6dbe6; border-radius:12px; padding:18px;
            box-shadow:0 10px 30px rgba(24,33,47,.08); margin-bottom:16px; }
    label { font-size:13px; font-weight:600; display:block; margin:8px 0 4px; }
    input, select { padding:8px; border:1px solid #c6cdda; border-radius:8px; font-size:14px; }
    button { border:0; border-radius:999px; background:#1463ff; color:#fff; padding:9px 16px;
             cursor:pointer; margin-right:8px; font-size:14px; }
    button:disabled { background:#9db4dd; cursor:not-allowed; }
    .row { display:flex; gap:12px; align-items:flex-end; flex-wrap:wrap; }
    .env { border:1px solid #e2e6ef; border-radius:10px; padding:12px; margin-bottom:8px;
           display:flex; justify-content:space-between; align-items:center; background:#fbfcfe; }
    .env .name { font-weight:600; }
    .badge { border-radius:999px; padding:3px 10px; font-size:12px; font-weight:600;
             color:#fff; background:#8a94a6; }
    .badge.running { background:#1a9e4b; }
    .badge.finished { background:#1463ff; }
    .badge.failed { background:#d64545; }
    pre { background:#0f172a; color:#d7e0f0; padding:12px; border-radius:8px;
          max-height:260px; overflow:auto; font-size:12px; }
    #visuals figure { margin:0 0 12px; }
    #visuals img { max-width:100%; border:1px solid #e2e6ef; border-radius:8px; background:#fff; }
    table { width:100%; border-collapse:collapse; font-size:13px; }
    th, td { text-align:left; padding:6px 8px; border-bottom:1px solid #eef1f6; }
    #detail { display:none; }
  </style>
</head>
<body>
<main>
  <h1>Experiment Runner</h1>

  <div class="card">
    <h3>New experiment</h3>
    <div class="row">
      <div><label>Name</label><input id="name" placeholder="my-run"></div>
      <div><label>Topology (baked config)</label><select id="topology"></select></div>
      <div><label>Baseline (min)</label><input id="baseline" type="number" value="30" min="0" style="width:70px"></div>
      <div><label>Attack (min)</label><input id="attack" type="number" value="60" min="1" style="width:70px"></div>
      <div><label>Monitor (min)</label><input id="monitor" type="number" value="0" min="0" style="width:70px"></div>
      <div><label>Aracne</label><input id="aracne" type="checkbox"></div>
      <div><label>Aracne delay (s)</label><input id="aracne_delay" type="number" value="0" min="0" style="width:70px"></div>
      <div><label>Action limit</label><input id="action_limit" type="number" value="100" min="1" style="width:70px"></div>
      <div><label>FL preset</label><select id="fl_preset"></select></div>
      <div><label>FL model</label><select id="fl_model_class" disabled></select></div>
      <div><label>FL merge rule</label><select id="fl_merge_rule" disabled></select></div>
      <div><label>FL balancing</label><select id="fl_balancing" disabled></select></div>
      <div><label>FL finetune</label><select id="fl_finetune" disabled></select></div>
      <div id="fl_preset_note" style="font-size:12px;color:#566171;max-width:360px"></div>
      <div><label>SLIPS alert threshold: <span id="alert_thr_val">5.0</span></label>
        <input id="slips_alert_threshold" type="range" min="0.5" max="15" step="0.5" value="5.0"
               style="width:180px;vertical-align:middle">
        <span style="font-size:12px;color:#566171">live RATL gate; lower = more alerts (baked: 5)</span></div>
      <button id="create">Create + start</button>
    </div>
    <p id="createMsg" style="color:#566171;font-size:13px"></p>
  </div>

  <div class="card">
    <h3>Experiments</h3>
    <div id="envlist"></div>
  </div>

  <div class="card" id="detail">
    <h3 id="detailTitle">Detail</h3>
    <div id="summary"></div>
    <h4>Metrics (polling)</h4>
    <table id="metrics"><thead><tr><th>container</th><th>cpu</th><th>mem</th><th>mem%</th></tr></thead>
      <tbody></tbody></table>
    <h4>Visuals (live, from SLIPS logs)</h4>
    <div id="visuals-summary" style="font-size:13px;color:#566171"></div>
    <div id="visuals"><div id="vizgrid"></div></div>
    <h4>Lifecycle events</h4>
    <pre id="events" style="max-height:180px"></pre>
    <h4 id="logTitle">Aracne / pivot log</h4>
    <pre id="log"></pre>
  </div>
</main>

<script>
  const $ = s => document.querySelector(s);
  const PIVOT_LOG = 'pivot', ARACNE_LOG = 'aracne';

  async function api(url, opts) {
    const r = await fetch(url, opts);
    const t = await r.text();
    let j;
    try { j = JSON.parse(t); } catch (e) {
      throw new Error('bad response (HTTP ' + r.status + '): ' + t.slice(0, 140));
    }
    if (!r.ok) throw new Error(j.error || 'request failed');
    return j;
  }

  function badge(env) {
    const cls = env.status === 'running' || env.in_progress ? 'running'
      : env.status === 'finished' ? 'finished'
      : env.status === 'failed' ? 'failed' : '';
    return `<span class="badge ${cls}">${env.in_progress ? env.phase || 'running' : env.status}</span>`;
  }

  async function loadTopologies() {
    const { topologies } = await api('api/topologies');
    const sel = $('#topology');
    sel.innerHTML = topologies.map(t =>
      `<option value="${t.id}">${t.name} (${(t.hosts || 0)} hosts)</option>`).join('');
  }

  // FL type selects: chosen per run, patched into every slips peer's config
  // at experiment start (see _apply_fl_overrides on the server). Empty "use
  // baked" respects whatever the image carries.
  let FL_PRESETS_CAT = [];

  // Fill one axis <select> from a preset's allowed-set. A single value is
  // locked (disabled); several values become a live chooser; empty = baked.
  function _fillAxis(id, allowed) {
    const sel = $('#' + id);
    if (!allowed || !allowed.length) {
      sel.innerHTML = '<option value="">use baked</option>';
      sel.value = ''; sel.disabled = true; return;
    }
    sel.innerHTML = allowed.map(v => `<option value="${v}">${v}</option>`).join('');
    sel.value = allowed[0];
    sel.disabled = allowed.length === 1;
  }

  function applyPreset(id) {
    const p = FL_PRESETS_CAT.find(x => x.id === id);
    if (!p) {
      _fillAxis('fl_model_class', null); _fillAxis('fl_merge_rule', null);
      _fillAxis('fl_balancing', null); _fillAxis('fl_finetune', null);
      $('#fl_preset_note').textContent = 'No preset: FL config kept as baked into the image.';
      return;
    }
    _fillAxis('fl_model_class', p.model_class);
    _fillAxis('fl_merge_rule', p.merge_rule);
    _fillAxis('fl_balancing', p.balancing);
    _fillAxis('fl_finetune', (p.finetune || []).map(b => b ? 'true' : 'false'));
    $('#fl_preset_note').textContent = p.note || '';
  }

  async function loadFlOptions() {
    const { presets, alert_threshold } = await api('api/fl-options');
    FL_PRESETS_CAT = presets || [];
    $('#fl_preset').innerHTML = ['<option value="">use baked (no preset)</option>',
      ...FL_PRESETS_CAT.map(p => `<option value="${p.id}">${p.label || p.id}</option>`)].join('');
    $('#fl_preset').addEventListener('change', e => applyPreset(e.target.value));
    applyPreset('');
    if (alert_threshold) {
      // server is the source of truth for slider bounds + baked default
      const sl = $('#slips_alert_threshold');
      sl.min = alert_threshold.min; sl.max = alert_threshold.max;
      sl.step = alert_threshold.step; sl.value = alert_threshold.baked_default;
      $('#alert_thr_val').textContent = Number(alert_threshold.baked_default).toFixed(1);
    }
  }

  $('#slips_alert_threshold').addEventListener('input', e => {
    $('#alert_thr_val').textContent = Number(e.target.value).toFixed(1);
  });

  async function loadEnvs() {
    const { envs } = await api('api/envs');
    $('#envlist').innerHTML = envs.map(e => {
      const ctrlName = (e.name || e.id).replace(/"/g, '&quot;');
      const deleteBtn = e.in_progress ? ''
        : `<button style="background:#5a2124;color:#ff9aa0" onclick="delEnv('${e.id}', '${ctrlName}')">Delete</button>`;
      const ctl = e.in_progress
        ? `<button onclick="stopEnv('${e.id}')">Stop</button>`
        : e.status === 'idle' || e.status === 'failed'
          ? `<button onclick="startEnv('${e.id}')">Start</button> ${deleteBtn}`
          : `<button onclick="rerunEnv('${e.id}')">Rerun</button>
             <button onclick="collectEnv('${e.id}')">Collect</button> ${deleteBtn}`;
      return `
      <div class="env">
        <div><span class="name">${e.name}</span>
          <span style="color:#566171;font-size:12px"> · ${e.id} · run=${e.run_id||'-'} ·
          ${e.result_dir ? 'results saved' : 'no results'}</span></div>
        <div>${badge(e)}<button onclick="openDetail('${e.id}')">Open</button>${ctl}</div>
      </div>`;
    }).join('');
  }

  function openDetail(id) {
    $('#detail').style.display = 'block';
    $('#detail').dataset.env = id;
    refreshDetail(id);
  }

  function _fmtMins(s){ s=Math.round(s||0); return s>=60 ? (s/60).toFixed(1)+' min' : s+' s'; }
  function _shortName(n){ return n.startsWith('scl-topology-') ? n.split('-').slice(3).join('-') : n; }
  function _sumHtml(j){
    const el = _fmtMins(j.elapsed_seconds);
    const groups = {sensors: [], services: [], other: []};
    for (const p of (j.peers||[])){
      const s = _shortName(p);
      if (/-s\d+$/.test(s)) groups.sensors.push(s);
      else if (/router/.test(s)) groups.other.push(s+' (router)');
      else if (/-at$/.test(s)) groups.other.push(s+' (static attacker)');
      else groups.services.push(s);
    }
    const nest = ['sensors','services','other'].filter(k => groups[k].length)
      .map(k => `<li>${k} (${groups[k].length}): ${groups[k].join(', ')}</li>`).join('');
    const d = j.experiment_def || {};
    const setup = 'baseline='+(d.baseline_minutes??'-')+'m · attack='+(d.attack_minutes??'-')+'m · monitor='+(d.monitor_minutes??'-')+'m' +
      (d.aracne ? ' · aracne=on (delay '+(d.aracne_delay??0)+'s, limit '+(d.action_limit??'-')+')' : ' · aracne=off') +
      (d.fl_preset ? (' · fl='+d.fl_preset) : ((d.fl_model_class||d.fl_merge_rule) ? (' · fl='+(d.fl_model_class||'baked')+'/'+(d.fl_merge_rule||'baked')) : '')) +
      (d.slips_alert_threshold ? (' · alert_thr='+d.slips_alert_threshold) : '');
    return `<div><b>status:</b> <span class="good">${j.status}</span> · <b>phase:</b> ${j.phase||'-'} · <b>elapsed:</b> ${el}` +
           ` · <span style="color:#8b93ab">started ${((j.started_at||'?').replace('T',' ').slice(0,19))}Z</span></div>` +
           `<div style="color:#8b93ab; font-size:12px">${setup}</div>` +
           `<div><b>topology:</b> <ul style="margin:2px 0 2px 16px; padding:0; list-style:none">` +
           `<li>pivot: ${_shortName(j.pivot||'-')}</li>${nest}</ul></div>` +
           (j.result_dir ? `<div><b>results:</b> <b style="color:#8ab4ff">${j.result_dir}</b></div>` : '');
  }

  async function refreshDetail(id) {
    const j = await api('api/envs/' + id);
    $('#detailTitle').textContent = j.name + ' (' + j.id + ')';
    $('#detailTitle').innerHTML += ' <a style="font-size:12px;font-weight:400" href="api/envs/' + id + '/live" target="_blank">[open live metrics suite ↗]</a>';
    $('#summary').innerHTML = _sumHtml(j);
    const m = await api('api/envs/' + id + '/metrics');
    $('#metrics tbody').innerHTML = m.containers.map(c =>
      `<tr><td>${c.name}</td><td>${c.cpu}</td><td>${c.mem_usage}</td><td>${c.mem_perc}</td></tr>`).join('');
    const log = await api('api/envs/' + id + '/logs?container=aracne');
    $('#log').textContent = (log.log || '(no log)').slice(-20000);
    try {
      const vs = await api('api/envs/' + id + '/visuals');
      let ss = '';
      const fmtM = v => (v == null ? '-' : (+v).toFixed(3));
      const fmtU = (v, k, u) => fmtM(v) + (((u || []).includes(k)) ? '*' : '');
      let anyUndef = false;
      for (const [p, m] of Object.entries(vs.peers || {})) {
        const mg = m.merged_gt;
        if (mg) {
          anyUndef = anyUndef || (mg.undef || []).length > 0;
          ss += `<b>${p}</b> — <b>merged model vs GT (cumulative, ${mg.windows} windows):</b>` +
            ` acc=${fmtM(mg.acc)} balAcc=${fmtM(mg.balanced_acc)}` +
            ` F1=${fmtU(mg.f1, 'f1', mg.undef)} FPR=${fmtU(mg.fpr, 'fpr', mg.undef)}` +
            ` FNR=${fmtU(mg.fnr, 'fnr', mg.undef)} TPR=${fmtU(mg.tpr, 'tpr', mg.undef)}` +
            ` TNR=${fmtU(mg.tnr, 'tnr', mg.undef)} prec=${fmtU(mg.precision, 'precision', mg.undef)}` +
            ` <span style="color:#8b93ab">[TP/FP/TN/FN=${mg.tp}/${mg.fp}/${mg.tn}/${mg.fn}]</span><br>`;
        } else {
          ss += `<b>${p}</b> (no merged-vs-GT evaluations yet)<br>`;
        }
        ss += `<span style="color:#8b93ab">${p} — local/train-labels: trains=${m.trains} merges=${m.merges} alerts=${m.alerts} ` +
          `loss=${m.last_loss ?? '-'} acc=${m.last_accuracy == null ? '-' : m.last_accuracy.toFixed(3)} ` +
          `F1=${m.last_f1 == null ? '-' : m.last_f1.toFixed(3)} ` +
          `cum=${m.cumulative_mal}mal/${m.cumulative_ben}ben</span><br>`;
      }
      if (anyUndef) {
        ss += '<span style="color:#8b93ab">* = denominator was 0 for that cell (shown as 0.00; hollow points in charts)</span>';
      }
      $('#visuals-summary').innerHTML = ss || '<i>no live logs yet</i>';
      $('#events').textContent = (vs.events || [])
        .map(e => `${(e.ts||'').slice(11,19)} [${e.type}] ${e.msg}${e.peer ? ' (' + e.peer + ')' : ''}`)
        .join('\n');
      function swapImg(el, url){
        if (!el) return;
        const pre = new Image();
        pre.onload = () => { el.src = url; };
        pre.src = url;
      }
      // Build the figure grid from the summary: joint charts once + per-peer
      // charts per discovered peer (peers can appear late, so only add missing).
      const grid = $('#vizgrid');
      if (grid) {
        const peers = Object.keys(vs.peers || {});
        const want = (vs.joint_charts || []).map(n => ({ n, p: null }))
          .concat((vs.peer_charts || []).flatMap(n => peers.map(p => ({ n, p }))));
        for (const w of want) {
          const elId = 'v-' + w.n + (w.p ? '--' + w.p : '');
          if (document.getElementById(elId)) continue;
          const f = document.createElement('figure');
          const c = document.createElement('figcaption');
          c.textContent = w.n.replace(/_/g, ' ') + (w.p ? ' — ' + w.p : '');
          const im = document.createElement('img'); im.id = elId; im.alt = w.n;
          f.appendChild(c); f.appendChild(im); grid.appendChild(f);
        }
        const t = Date.now();
        for (const w of want) {
          swapImg($('#' + 'v-' + w.n + (w.p ? '--' + w.p : '')),
            'api/envs/' + id + '/visuals/' + w.n + '.png?_=' + t
            + (w.p ? '&peer=' + encodeURIComponent(w.p) : ''));
        }
      }
    } catch (e) {
      $('#visuals-summary').textContent = 'visuals unavailable: ' + e.message;
    }
  }

  function stopEnv(id) { api('api/envs/' + id + '/stop').then(() => loadEnvs()); }
  function delEnv(id, name) {
    if (!confirm('Delete experiment "' + name + '" and remove ALL its local data '
      + '(results directory + experiment logs)?\nThis cannot be undone.')) return;
    api('api/envs/' + id + '/delete', { method: 'POST' })
      .then(() => {
        const d = $('#detail');
        if (d && d.dataset && d.dataset.env === id) d.style.display = 'none';
        loadEnvs();
      })
      .catch(e => alert('Delete failed: ' + e.message));
  }
  function startEnv(id) { api('api/envs/' + id + '/start', { method: 'POST' }).then(loadEnvs); }
  function rerunEnv(id) { api('api/envs/' + id + '/rerun', { method: 'POST' }).then(() => loadEnvs()); }
  async function collectEnv(id) {
    const r = await api('api/envs/' + id + '/collect', { method: 'POST' });
    alert('Collected → ' + r.result_dir);
    loadEnvs();
  }

  async function createEnv() {
    $('#createMsg').textContent = 'Deploying...';
    const body = {
      name: $('#name').value,
      topology_id: $('#topology').value,
      experiment_def: {
        baseline_minutes: parseInt($('#baseline').value) || 0,
        attack_minutes: parseInt($('#attack').value) || 10,
        monitor_minutes: parseInt($('#monitor').value) || 0,
        aracne: $('#aracne').checked,
        aracne_delay: parseInt($('#aracne_delay').value) || 0,
        action_limit: parseInt($('#action_limit').value) || 100,
        fl_preset: $('#fl_preset').value,
        fl_model_class: $('#fl_model_class').value,
        fl_merge_rule: $('#fl_merge_rule').value,
        fl_balancing: $('#fl_balancing').value,
        fl_finetune: ($('#fl_finetune').value === '' ? '' : $('#fl_finetune').value === 'true'),
        slips_alert_threshold: parseFloat($('#slips_alert_threshold').value),
      },
    };
    try {
      const { env } = await api('api/envs', { method: 'POST', headers: {'Content-Type':'application/json'}, body: JSON.stringify(body) });
      await api('api/envs/' + env.id + '/start', { method: 'POST' });
      $('#createMsg').textContent = 'Started ' + env.id;
      loadEnvs();
    } catch (e) { $('#createMsg').textContent = 'Error: ' + e.message; }
  }

  $('#create').addEventListener('click', createEnv);
  loadTopologies();
  loadFlOptions();
  loadEnvs();
  setInterval(() => {
    const d = $('#detail');
    if (d.style.display === 'block') refreshDetail(d.dataset.env);
  }, 3000);
  setInterval(loadEnvs, 5000);
</script>
</body>
</html>
"""


def handle_shutdown(signum, _frame):
    print(f'Received signal {signum}, shutting down experiment runner plugin.')
    if SERVER is not None:
        threading.Thread(target=SERVER.shutdown, daemon=True).start()


if __name__ == '__main__':
    ensure_env_dir()
    SERVER = ThreadingHTTPServer((HOST, PORT), RunnerHandler)
    signal.signal(signal.SIGINT, handle_shutdown)
    signal.signal(signal.SIGTERM, handle_shutdown)
    print(f'Experiment Runner plugin listening on http://{HOST}:{PORT}')
    print(f'topology API: {TOPOLOGY_API}')
    try:
        SERVER.serve_forever()
    finally:
        SERVER.server_close()
        print('Experiment Runner plugin stopped.')
