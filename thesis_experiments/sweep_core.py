#!/usr/bin/env python3
"""Core thesis sweep — RAW axes (no presets), the main local-vs-merged sweep.

Fixed design (decided Oct 2026):
  - finetune ALWAYS on (no off);
  - phases 30 min baseline + 60 min attack, no monitor (90 min / run);
  - topology is an axis (small, medium, large).

Axes (Cartesian product):
  topology    : small, medium, large                               [3]
  model_class : random_projection_mlp (RLH), simple_mlp (LLH)      [2]
  merge_rule  : average (avg), proximity, trust_weighted        [3]
  balancing   : undersample, weighting                            [2]
  finetune    : True (fixed)                                      [1]
= 3 x 2 x 3 x 2 = 36 runs x ~90 min (+overhead) ~ 2.5 days.

Deliberately EXCLUDED here (still exist in the code, just not swept):
  model random_projection_two_layer (RLRLH); merge mean_with_closest and
  distance_weighted; balancing none.

Raw axes go straight to the runner (fl_preset left empty): the runner validates
each axis independently, and a post-create check flags any coercion. The merge
rules used (average/proximity/trust_weighted) exist on the current deployed
runner, so no runner redeploy is needed; trust_weighted uses the NEW raw-local-
trust semantics baked in the SLIPS image (>= f3d6d28a7).

Usage:
  sweep_core.py --plan   # enumerate -> experiments/coresweep/runs.tsv, print, no run
  sweep_core.py          # run one at a time, resumable (finished run names skip)

Env knobs (defaults are the fixed design; override only to probe):
  SWEEP_PREFIX (default coresweep), BASELINE_MIN (30), ATTACK_MIN (60),
  MONITOR_MIN (0), SLIPS_ALERT_THRESHOLD ('' = image-baked 5).
  Subset / repeats: SWEEP_TOPOLOGIES, SWEEP_MODELS, SWEEP_MERGES,
  SWEEP_BALANCING (comma lists of names or short codes, e.g. "rlh", "prox");
  SWEEP_REPEATS ("2-5" or "2,3,4,5"): run each config once per repeat k,
  named <...>-r<k>, with the FL module's run_seed=k (window offsets and
  undersampling vary per repeat, the model init does not). Repeats go
  outermost, so every topology gets repeat k before any gets k+1.
  SWEEP_LRS ("0.01,0.03,0.1"): run each config once per Adam learning rate,
  named <...>-lr<x>[-r<k>] ('.' written 'p', e.g. lr0p03: the runner and
  the flip analysis slug names), with the FL module's learning_rate=x (all
  training stages). Unset = the image default (0.01), no -lr tag.
  SWEEP_MERGE_HEAD=1: every config runs with the FL module's merge_head=true
  (peers also share their head and the merge rule merges it), named
  <...>[-lr<x>]-hd[-r<k>]. Unset = off, no -hd tag.
  SWEEP_SCALER (datasets / local / shared): the feature scaler; every run
  sends global_scaler explicitly (the image default is on since SLIPS
  9a478c17e). datasets (unset) = global_scaler=true (every model scales with
  the global scaler shipped with the module, never fit: since SLIPS 49799f70a
  fit on the published security-datasets-for-testing), named
  <...>[-lr<x>][-hd]-gd[-r<k>]. local = global_scaler=false, each peer fits
  its own (every earlier sweep), no tag. shared = global_scaler=false +
  merge_scaler=true (peers also send their scaler's mean / variance and the
  merged model gets them pooled with the merge rule's weights), named
  <...>[-lr<x>][-hd]-sc[-r<k>]. The earlier global scaler (captures
  008/010/011, -gs) is no longer in the module.
  SWEEP_FINETUNE_FC=1: every config runs with the FL module's
  finetune_fc_layers=true (the fine-tune after the merge point trains fc1 +
  head on local and merged, each from a fresh Adam state), named
  <...>[-lr<x>][-hd]-fc[-r<k>]. Unset = off, no -fc tag. The image default
  is ON, so every run sends finetune_fc_layers explicitly (false when unset).
  SWEEP_MERGES / SWEEP_BALANCING can also pick distance_weighted (dist) and
  balancing none (nb); unset they keep the fixed design above.
  SWEEP_FINETUNE ("on,off"): fine-tune axis. off = the FL module's
  finetune_head=false (no fine-tune: the merged model is the merge rule's
  output as it is) with local_training_epochs = 15 + 5 = 20, so the local
  model trains as much per window as with the fine-tune on; named
  <...>[-lr<x>][-hd]-noft[-r<k>] (no -fc / -ac: nothing is fine-tuned).
  Unset = on only (the fixed design).
  SWEEP_FINETUNE_ADAM=copy: the fine-tunes start from their own copies of the
  local training Adam state (FL merge_finetune_adam=copy), named
  <...>-fc-ac / <...>-ac. Unset = fresh (an empty state, as every earlier
  sweep); sent explicitly either way (image default copy since 589ba301c).
  SWEEP_SKIP ("*-small-*-trust-*,*-small-*-dist-*"): drop the runs whose
  name matches one of these shell patterns (e.g. merge rules that equal
  average with one peer on small).
  SWEEP_GT_BASELINE=1: every peer also trains the FL module's ground-truth
  baseline on the side (gt_baseline=true -> gt_test*.log); the local and
  merged models are unchanged, so no name tag. Unset = off (not sent).
  SWEEP_NOTE: one line written into the sweep README (appended as an
  "Added runs" entry when the README already exists, e.g. a repeat set run
  as a second invocation into the same sweep).
  Blocking experiment (2026-11-22):
  SWEEP_BLOCKING=1: every run starts SLIPS with -p on every slips peer (the
  runner's experiment_def.slips_blocking -> run.conf SLIPS_BLOCKING=1),
  named <...>-blk[-r<k>]. Unset = off (not sent).
  SWEEP_PEER_WHITELIST (self / off; 0 = off): the runner's peer whitelist
  (experiment_def.peer_whitelist): self = each peer whitelists only its own
  IP (no self-alerts, other peers blockable), named <...>-selfwl; off = none,
  named <...>-nowl. Unset = all peers on every peer (the grid), not sent.
  SWEEP_EMIT ("on,off"): the FL module's emit_evidence axis (on = SLIPS
  evidence for every flow the serving merged model calls malicious), named
  <...>-ev / -noev, innermost so the two arms of a cell run back to back;
  SWEEP_EMIT_SCOPE (all / conn, default all) = emit_evidence_scope, a conn
  scope is named -evc. Unset = not sent (module default off), no tag.
  Every run also saves the runner's events (phases, attack start, blocking
  check) to runs/<name>/events.json.

Outputs: experiments/<prefix>/{README.md, runs.tsv, results.jsonl, summary.md};
each run's offline flip analysis in experiments/<run>/ (deferral_eval.py).
"""
import fnmatch
import itertools
import json
import os
import re
import subprocess
import sys
import time
import urllib.error
import urllib.request

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, BASE_DIR)
from expdirs import experiment_dir  # noqa: E402

RUNNER = os.environ.get('RUNNER_API', 'http://127.0.0.1:9003')
PREFIX = os.environ.get('SWEEP_PREFIX', 'coresweep')
BASELINE_MIN = int(os.environ.get('BASELINE_MIN', 30))
ATTACK_MIN = int(os.environ.get('ATTACK_MIN', 60))
MONITOR_MIN = int(os.environ.get('MONITOR_MIN', 0))
THRESHOLD = os.environ.get('SLIPS_ALERT_THRESHOLD', '').strip()
LIVE_ROOT = '/var/lib/scl-experiments'
SWEEP_DIR = experiment_dir(PREFIX)
RUNS_TSV = os.path.join(SWEEP_DIR, 'runs.tsv')
RESULTS = os.path.join(SWEEP_DIR, 'results.jsonl')
SUMMARY = os.path.join(SWEEP_DIR, 'summary.md')

OVERHEAD_MIN = 15          # deploy + FL restart + freeze/collect/plots/stop
HANG_MARGIN_MIN = 30       # stop a run this long after its expected end
POLL_S = 30
START_RETRY_MIN = 30
LOCAL_EPOCHS = 15         # image default local_training_epochs
FINETUNE_EPOCHS = 5        # image default merge_finetune_epochs

# (name_in_runner, short_code). Order = sweep order (small first, fastest).
TOPOLOGIES = ['small', 'medium', 'large']
MODELS = [('random_projection_mlp', 'rlh'), ('simple_mlp', 'llh'),
          ('random_projection_relu_mlp', 'rlhr')]  # RLH + ReLU on the projection,
                                                   # LeakyReLU(0.2) after fc1
MERGES = [('average', 'avg'), ('proximity', 'prox'), ('trust_weighted', 'trust'),
          ('distance_weighted', 'dist')]
BALANCING = [('undersample', 'us'), ('weighting', 'wt'), ('none', 'nb')]


def _pick(axis, env, default=None):
    """Restrict an axis to the names / short codes listed in env (comma list);
    unset = the codes in `default` (None = the whole axis)."""
    want = {w.strip() for w in os.environ.get(env, '').split(',') if w.strip()}
    if not want and default:
        want = set(default)
    if not want:
        return axis
    keep = [a for a in axis if ({a} if isinstance(a, str) else set(a)) & want]
    if not keep:
        raise SystemExit(f'{env}={os.environ[env]!r} matches nothing in {axis}')
    return keep


def _repeats():
    """SWEEP_REPEATS: '' = no repeats; '2-5' or '2,3,4,5' = repeat indices."""
    raw = os.environ.get('SWEEP_REPEATS', '').strip()
    if not raw:
        return []
    if '-' in raw and ',' not in raw:
        lo, hi = raw.split('-')
        return list(range(int(lo), int(hi) + 1))
    return [int(x) for x in raw.split(',') if x.strip()]


def _lrs():
    """SWEEP_LRS: '' = image default; '0.01,0.03,0.1' = learning rates."""
    raw = os.environ.get('SWEEP_LRS', '').strip()
    return [float(x) for x in raw.split(',') if x.strip()]


def _finetunes():
    """SWEEP_FINETUNE: '' = on only (fixed design); 'on,off' = both."""
    raw = os.environ.get('SWEEP_FINETUNE', '').strip().lower()
    vals = [w.strip() for w in raw.split(',') if w.strip()] or ['on']
    bad = [v for v in vals if v not in ('on', 'off')]
    if bad:
        raise SystemExit(f'SWEEP_FINETUNE={raw!r}: expected on / off, got {bad}')
    return [v == 'on' for v in vals]


def _scaler():
    """SWEEP_SCALER: '' = datasets (the global scaler); local / shared."""
    raw = os.environ.get('SWEEP_SCALER', '').strip().lower() or 'datasets'
    if raw == 'global':
        raise SystemExit('SWEEP_SCALER=global: that scaler (captures 008/010/011, -gs) '
                         'was replaced in SLIPS 49799f70a; use datasets (-gd)')
    if raw not in ('local', 'shared', 'datasets'):
        raise SystemExit(f'SWEEP_SCALER={raw!r}: expected local / shared / datasets')
    return raw


def _finetune_adam():
    """SWEEP_FINETUNE_ADAM: '' = fresh (every earlier sweep); copy / fresh."""
    raw = os.environ.get('SWEEP_FINETUNE_ADAM', '').strip().lower() or 'fresh'
    if raw not in ('copy', 'fresh'):
        raise SystemExit(f'SWEEP_FINETUNE_ADAM={raw!r}: expected copy / fresh')
    return raw


TOPOLOGIES = _pick(TOPOLOGIES, 'SWEEP_TOPOLOGIES')
MODELS = _pick(MODELS, 'SWEEP_MODELS')
MERGES = _pick(MERGES, 'SWEEP_MERGES', default=('avg', 'prox', 'trust'))
BALANCING = _pick(BALANCING, 'SWEEP_BALANCING', default=('us', 'wt'))
REPEATS = _repeats()
LRS = _lrs()
MERGE_HEAD = os.environ.get('SWEEP_MERGE_HEAD', '').strip() == '1'
SCALER = _scaler()
FINETUNE_FC = os.environ.get('SWEEP_FINETUNE_FC', '').strip() == '1'
FINETUNES = _finetunes()
FINETUNE_ADAM = _finetune_adam()
GT_BASELINE = os.environ.get('SWEEP_GT_BASELINE', '').strip() == '1'
BLOCKING = os.environ.get('SWEEP_BLOCKING', '').strip() == '1'


def _peer_whitelist():
    raw = os.environ.get('SWEEP_PEER_WHITELIST', '').strip().lower()
    raw = {'0': 'off', '': 'all'}.get(raw, raw)
    if raw not in ('all', 'self', 'off'):
        raise SystemExit(f'SWEEP_PEER_WHITELIST={raw!r}: expected self / off')
    return raw


PEER_WHITELIST = _peer_whitelist()


def _emits():
    """SWEEP_EMIT: '' = not sent; 'on,off' = both arms (on first)."""
    raw = os.environ.get('SWEEP_EMIT', '').strip().lower()
    if not raw:
        return []
    vals = [v.strip() for v in raw.split(',') if v.strip()]
    bad = [v for v in vals if v not in ('on', 'off')]
    if bad:
        raise SystemExit(f'SWEEP_EMIT={raw!r}: expected on / off, got {bad}')
    return [v == 'on' for v in vals]


def _emit_scope():
    raw = os.environ.get('SWEEP_EMIT_SCOPE', '').strip().lower() or 'all'
    if raw not in ('all', 'conn'):
        raise SystemExit(f'SWEEP_EMIT_SCOPE={raw!r}: expected all / conn')
    return raw


EMITS = _emits()
EMIT_SCOPE = _emit_scope()
SKIP = [p.strip() for p in os.environ.get('SWEEP_SKIP', '').split(',') if p.strip()]
NOTE = os.environ.get('SWEEP_NOTE', '').strip()


def combos():
    """The runs in sweep order: topology, then model, merge, balancing,
    fine-tune, learning rate. With repeats, the repeat index is outermost and
    each run carries run_seed=k. Names matching SWEEP_SKIP are left out."""
    out = []
    for rep, topo, (model, ms), (merge, mg), (bal, bs), ft, lr, em in itertools.product(
            REPEATS or [None], TOPOLOGIES, MODELS, MERGES, BALANCING, FINETUNES,
            LRS or [None], EMITS or [None]):
        tags = ((f'-lr{lr:g}'.replace('.', 'p') if lr is not None else '')
                + ('-hd' if MERGE_HEAD else '')
                + {'shared': '-sc', 'datasets': '-gd'}.get(SCALER, ''))
        if ft:
            tags += (('-fc' if FINETUNE_FC else '')
                     + ('-ac' if FINETUNE_ADAM == 'copy' else ''))
        else:
            tags += '-noft'
        tags += (('-blk' if BLOCKING else '')
                 + {'all': '', 'self': '-selfwl', 'off': '-nowl'}[PEER_WHITELIST]
                 + ({True: '-ev' if EMIT_SCOPE == 'all' else '-evc', False: '-noev'}
                    .get(em, '')))
        name = (f'{PREFIX}-{topo}-{ms}-{mg}-{bs}' + tags
                + (f'-r{rep}' if rep is not None else ''))
        if any(fnmatch.fnmatchcase(name, p) for p in SKIP):
            continue
        c = {'name': name, 'topology': topo, 'model': model,
             'merge': merge, 'balancing': bal, 'finetune': ft,
             'finetune_adam': FINETUNE_ADAM}
        if not ft:
            # no fine-tune: the local model gets its epochs in local training
            c['local_training_epochs'] = LOCAL_EPOCHS + FINETUNE_EPOCHS
        if rep is not None:
            c['run_seed'] = rep
        if lr is not None:
            c['learning_rate'] = lr
        if MERGE_HEAD:
            c['merge_head'] = True
        c['scaler'] = SCALER
        c['finetune_fc_layers'] = FINETUNE_FC
        if GT_BASELINE:
            c['gt_baseline'] = True
        if em is not None:
            c['emit_evidence'] = em
            c['emit_evidence_scope'] = EMIT_SCOPE
        out.append(c)
    return out


def api(method, url, payload=None, timeout=120):
    req = urllib.request.Request(
        url, method=method,
        data=json.dumps(payload).encode() if payload is not None else None,
        headers={'Content-Type': 'application/json'})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, json.loads(resp.read() or b'{}')
    except urllib.error.HTTPError as exc:
        try:
            return exc.code, json.loads(exc.read() or b'{}')
        except ValueError:
            return exc.code, {'error': str(exc)}
    except Exception as exc:
        return 0, {'error': str(exc)}


TOPO_API = os.environ.get('TOPOLOGY_API', 'http://127.0.0.1:9002')
SWEEP_TOPOLOGIES = ('small', 'medium', 'large')


def _docker(*args):
    return subprocess.run(['docker'] + list(args), capture_output=True, text=True)


def stop_topology(topology):
    """Tear a deployed topology down through the topology plugin's own stop:
    removes its containers and network and detaches scl-hackerlab (the live
    logs under /var/lib/scl-experiments stay). Returns a note."""
    _code, job = api('POST', f'{TOPO_API}/api/topologies/{topology}/stop', {})
    job_id = (job or {}).get('job_id')
    state, deadline = None, time.time() + 180
    while job_id and time.time() < deadline:
        _code, st = api('GET', f'{TOPO_API}/api/jobs/{job_id}')
        state = ((st or {}).get('job') or st or {}).get('status')
        if state not in (None, 'queued', 'running'):
            break
        time.sleep(3)
    left = [n for n in _docker('network', 'ls', '--format', '{{.Name}}').stdout.split()
            if n.startswith(f'scl-topology-{topology}-')]
    left += [c for c in _docker('ps', '-a', '--format', '{{.Names}}').stdout.split()
             if c.startswith(f'scl-topology-{topology}-')]
    return (f'{topology} torn down' if not left else
            f'{topology} teardown INCOMPLETE (job {state}): {", ".join(left)[:150]}')


def teardown(topology):
    """After a trial: tear its topology down so the next trial deploys from
    scratch. Skipped while the runner still has an experiment in progress."""
    _code, data = api('GET', f'{RUNNER}/api/envs')
    active = [e.get('name') for e in (data or {}).get('envs', []) if e.get('in_progress')]
    if active:
        return f'teardown of {topology} skipped: {", ".join(active)} still in progress'
    return stop_topology(topology)


def free_subnet(topology):
    """Safety net before a run (each trial is normally torn down after it):
    small and large share a subnet, so stop another sweep topology that still
    holds this topology's subnet. Only scl-topology-{small,medium,large};
    never when one of its containers is running. Returns a note ('' = none).
    """
    _code, data = api('GET', f'{TOPO_API}/api/topologies/{topology}')
    t = (data or {}).get('topology', data or {})
    cidrs = {n.get('cidr') for n in t.get('networks', []) if n.get('cidr')}
    if not cidrs:
        return ''
    running = _docker('ps', '--format', '{{.Names}}').stdout.split()
    notes = []
    for net in _docker('network', 'ls', '--format', '{{.Name}}').stdout.split():
        other = net[len('scl-topology-'):].split('-')[0] if net.startswith('scl-topology-') else ''
        if other not in SWEEP_TOPOLOGIES or other == topology:
            continue
        subnets = _docker('network', 'inspect', net, '--format',
                          '{{range .IPAM.Config}}{{.Subnet}} {{end}}').stdout.split()
        if not cidrs & set(subnets):
            continue
        if any(c.startswith(f'scl-topology-{other}-') for c in running):
            notes.append(f'subnet held by RUNNING {other} containers; left alone')
            continue
        notes.append('freed subnet: ' + stop_topology(other))
    return '; '.join(notes)


def slug(name):
    return re.sub(r'[^a-z0-9]+', '-', name.lower()).strip('-')


def git_head(repo):
    res = subprocess.run(['git', '-C', repo, 'log', '-1', '--format=%h %s'],
                         capture_output=True, text=True)
    return res.stdout.strip()


def image_commit():
    res = subprocess.run(
        ['docker', 'image', 'inspect', 'federation_network-slips:latest',
         '--format', '{{index .Config.Labels "org.stratosphere.slips.commit"}}'],
        capture_output=True, text=True)
    return res.stdout.strip()[:12]


def write_runs_tsv():
    with open(RUNS_TSV, 'w') as fh:
        fh.write('idx\tname\ttopology\tmodel_class\tmerge_rule\tbalancing\t'
                 'finetune\tbaseline_min\tattack_min\trun_seed\tlearning_rate\t'
                 'merge_head\tfinetune_fc_layers\tfinetune_adam\t'
                 'local_training_epochs\tscaler\tslips_blocking\tpeer_whitelist\t'
                 'emit_evidence\n')
        for i, c in enumerate(combos(), 1):
            fh.write(f"{i}\t{c['name']}\t{c['topology']}\t{c['model']}\t"
                     f"{c['merge']}\t{c['balancing']}\t{c['finetune']}\t"
                     f"{BASELINE_MIN}\t{ATTACK_MIN}\t{c.get('run_seed', '')}\t"
                     f"{c.get('learning_rate', '')}\t{int(c.get('merge_head', False))}\t"
                     f"{int(c.get('finetune_fc_layers', False))}\t"
                     f"{c['finetune_adam']}\t"
                     f"{c.get('local_training_epochs', LOCAL_EPOCHS)}\t"
                     f"{c['scaler']}\t{int(BLOCKING)}\t{PEER_WHITELIST}\t"
                     f"{'' if c.get('emit_evidence') is None else c['emit_evidence_scope'] if c['emit_evidence'] else 'off'}\n")


def _axis_values(runs):
    counts = {}
    for c in runs:
        for axis in ('topology', 'model', 'merge', 'balancing', 'finetune'):
            counts.setdefault(axis, {}).setdefault(c[axis], 0)
            counts[axis][c[axis]] += 1
    return counts


def _finetune_line():
    if FINETUNES == [True]:
        return 'finetune ON'
    if FINETUNES == [False]:
        return (f'finetune OFF (finetune_head=false, local_training_epochs '
                f'{LOCAL_EPOCHS + FINETUNE_EPOCHS})')
    return (f'finetune ON and OFF (off: finetune_head=false, '
            f'local_training_epochs {LOCAL_EPOCHS + FINETUNE_EPOCHS})')


def write_readme():
    path = os.path.join(SWEEP_DIR, 'README.md')
    home = os.path.expanduser('~')
    runs = combos()
    counts = _axis_values(runs)
    if os.path.exists(path):
        # a later invocation into the same sweep (e.g. a repeat set): record
        # what it adds instead of rewriting the design (once: a resume of the
        # same invocation adds nothing)
        body = (f'- {len(runs)} runs: '
                + '; '.join(f'{axis} ' + ', '.join(f'{k}={v}' for k, v in vals.items())
                            for axis, vals in counts.items())
                + (f'; repeats r{REPEATS[0]}-r{REPEATS[-1]} (run_seed = repeat index)'
                   if REPEATS else '')
                + f'; fine-tune Adam {FINETUNE_ADAM}'
                + (f'; lr {", ".join(f"{x:g}" for x in LRS)}' if LRS else '')
                + (f'; skipped {", ".join(SKIP)}' if SKIP else '')
                + f'; SLIPS image commit {image_commit()}.\n'
                + (f'- Note: {NOTE}\n' if NOTE else ''))
        with open(path) as fh:
            if body in fh.read():
                return
        with open(path, 'a') as fh:
            fh.write(f'\n## Added runs ({time.strftime("%Y-%m-%d %H:%M %Z")})\n' + body)
        return
    with open(path, 'w') as fh:
        fh.write(f'# {PREFIX} — core thesis sweep (raw axes, no presets)\n\n'
                 '## Design (fixed)\n'
                 f'- {len(runs)} runs, {_finetune_line()}, {BASELINE_MIN} min baseline '
                 f'+ {ATTACK_MIN} min attack, no monitor; aracne off; archive off.\n'
                 '- Axes: ' + ' x '.join(
                     f'{axis} {{{", ".join(str(k) for k in vals)}}}'
                     for axis, vals in counts.items()) + '.\n'
                 + (f'- Skipped (shell patterns on the run name): {", ".join(SKIP)}.\n'
                    if SKIP else '')
                 + (f'- Note: {NOTE}\n' if NOTE else '')
                 + (f'- Repeats r{REPEATS[0]}-r{REPEATS[-1]}: each with the FL '
                    'run_seed = repeat index (window offsets + undersampling '
                    'vary, model init fixed).\n' if REPEATS else '')
                 + (f'- Learning rates {", ".join(f"{x:g}" for x in LRS)}: the FL '
                    'learning_rate (Adam step of local training and both head '
                    'fine-tunes; image default 0.01).\n' if LRS else '')
                 + ('- merge_head on: peers also share their head and the merge '
                    'rule merges it (image default off).\n' if MERGE_HEAD else '')
                 + ('- Scaler local (global_scaler off): each peer fits its own scaler '
                    '(image default on since SLIPS 9a478c17e).\n' if SCALER == 'local' else '')
                 + ('- Scaler shared (global_scaler off, merge_scaler on): peers also send '
                    'their scaler mean / variance; the merged model gets them pooled with '
                    'the merge rule\'s weights.\n' if SCALER == 'shared' else '')
                 + ('- Scaler datasets (global_scaler): every model scales with the '
                    'global scaler shipped with the module (fit on the published '
                    'security-datasets-for-testing), never fit (image default on since '
                    'SLIPS 9a478c17e).\n' if SCALER == 'datasets' else '')
                 + ('- finetune_fc_layers on: the fine-tune after the merge point '
                    'trains fc1 + head on local and merged.\n' if FINETUNE_FC else
                    '- finetune_fc_layers off (sent explicitly; image default on): '
                    'head-only fine-tune, fc1 frozen.\n')
                 + ('- Fine-tune Adam state (merge_finetune_adam, sent explicitly): '
                    + ('copy = each fine-tune starts from its own copy of the local '
                       'training state.\n' if FINETUNE_ADAM == 'copy' else
                       'fresh = each fine-tune starts from an empty state.\n')
                    if True in FINETUNES else '')
                 + '\n'
                 '## Per-axis run counts (for posterior comparison)\n')
        for axis in counts:
            fh.write(f'- {axis}: '
                     + ', '.join(f'{k}={v}' for k, v in counts[axis].items())
                     + '\n')
        fh.write('\n## Provenance\n'
                 f'- Started: {time.strftime("%Y-%m-%d %H:%M %Z")}\n'
                 f'- SLIPS image commit: {image_commit()}\n'
                 f'- Runner (deployed): {git_head(home + "/stratocyberlab/plugins/experiment-runner")}\n'
                 f'- Topology plugin (deployed): {git_head(home + "/stratocyberlab/plugins/network-topology")}\n'
                 f'- Alert threshold: {THRESHOLD or "image default (5)"}\n\n'
                 'Enumeration: `runs.tsv`; per-run rows: `results.jsonl`; table: '
                 '`summary.md`.\n')


# one training round; the '--- db |' / '--- ring |' headers are not trainings
TRAIN_HEADER = re.compile(r'^--- window_\S+ \| \d+ mal, \d+ ben ---')


def fl_counts(name):
    """Trainings and merges per peer from the live FL logs."""
    base = os.path.join(LIVE_ROOT, slug(name))
    out = {}
    try:
        peers = sorted(d for d in os.listdir(base)
                       if os.path.isdir(os.path.join(base, d, 'slips_output')))
    except OSError:
        return out
    for peer in peers:
        fl = os.path.join(base, peer, 'slips_output', 'federated_network_module')
        trains = merges = 0
        rule = ''
        try:
            with open(os.path.join(fl, 'merging_data.log'), errors='replace') as fh:
                for line in fh:
                    if line.startswith('--- merge_'):
                        merges += 1
                    elif line.strip().startswith('merge_rule=') and not rule:
                        rule = line.strip().split('=', 1)[1]
            with open(os.path.join(fl, 'local_train.log'), errors='replace') as fh:
                trains = sum(1 for line in fh if TRAIN_HEADER.match(line))
        except OSError:
            pass
        out[peer] = {'trains': trains, 'merges': merges, 'merge_rule': rule}
    return out


def fetch_visuals(env_id):
    """The runner's visuals payload (overall_score, events, charts)."""
    _code, data = api('GET', f'{RUNNER}/api/envs/{env_id}/visuals', timeout=300)
    return data or {}


def score_summary(env_id, data=None):
    """Per-peer tail F1/MCC local->merged in both scopes from the runner."""
    if data is None:
        data = fetch_visuals(env_id)
    score = data.get('overall_score') or {}

    def pack(sc):
        rows = {}
        for p in (sc or {}).get('peers', []):
            tl, tm = p.get('tail_local') or {}, p.get('tail_merged') or {}
            rows[p['peer']] = {
                'variant': p.get('variant'), 'spans': p.get('spans'),
                'f1_local': tl.get('f1'), 'f1_merged': tm.get('f1'),
                'mcc_local': tl.get('mcc'), 'mcc_merged': tm.get('mcc'),
                'fpr_local': tl.get('fpr'), 'fpr_merged': tm.get('fpr'),
                'fnr_local': tl.get('fnr'), 'fnr_merged': tm.get('fnr')}
        return rows
    return {'all': pack(score), 'conn': pack(score.get('conn')),
            'avg_delta_mcc_tail': score.get('avg_delta_mcc_tail'),
            'conn_avg_delta_mcc_tail': (score.get('conn') or {}).get('avg_delta_mcc_tail')}


def flip_analysis(name):
    """Offline flip / latency analysis into experiments/<run>/ (best effort)."""
    res = subprocess.run([sys.executable, os.path.join(BASE_DIR, 'deferral_eval.py'),
                          slug(name), '--plot'],
                         capture_output=True, text=True, timeout=1800)
    return 'ok' if res.returncode == 0 else f'failed: {(res.stderr or res.stdout)[-200:]}'


def fmt(v):
    return '-' if v is None else f'{v:.2f}'


def append(row):
    with open(RESULTS, 'a') as fh:
        fh.write(json.dumps(row) + '\n')
    new = not os.path.exists(SUMMARY)
    with open(SUMMARY, 'a') as fh:
        if new:
            fh.write('| run | status | min | peer (variant) | trains/merges | '
                     'F1 all l→m | MCC all l→m | F1 conn l→m | MCC conn l→m |\n'
                     '|---|---|---|---|---|---|---|---|---|\n')
        peers = sorted(row.get('fl') or {}) or ['-']
        for i, peer in enumerate(peers):
            fl = (row.get('fl') or {}).get(peer, {})
            a = (row.get('score') or {}).get('all', {}).get(peer, {})
            c = (row.get('score') or {}).get('conn', {}).get(peer, {})
            head = (f"| {row['name']} | {row['status']} | {row['duration_min']} "
                    if i == 0 else '| | | ')
            fh.write(head + f"| {peer} ({a.get('variant') or '-'}) "
                     f"| {fl.get('trains', '-')}/{fl.get('merges', '-')} "
                     f"| {fmt(a.get('f1_local'))}→{fmt(a.get('f1_merged'))} "
                     f"| {fmt(a.get('mcc_local'))}→{fmt(a.get('mcc_merged'))} "
                     f"| {fmt(c.get('f1_local'))}→{fmt(c.get('f1_merged'))} "
                     f"| {fmt(c.get('mcc_local'))}→{fmt(c.get('mcc_merged'))} |\n")
    print(f"[sweep] {row['name']} -> {row['status']} ({row['duration_min']} min) "
          f"{row.get('notes') or ''}", flush=True)


def done_names():
    done = set()
    if os.path.exists(RESULTS):
        with open(RESULTS) as fh:
            for line in fh:
                try:
                    row = json.loads(line)
                except ValueError:
                    continue
                if row.get('status') == 'finished':
                    done.add(row['name'])
    return done


def plan():
    runs = combos()
    per = BASELINE_MIN + ATTACK_MIN + MONITOR_MIN + OVERHEAD_MIN
    os.makedirs(SWEEP_DIR, exist_ok=True)
    write_runs_tsv()
    print(f'sweep {PREFIX}: {len(runs)} runs x ~{per} min '
          f'= ~{len(runs) * per / 60:.1f} h '
          f'({BASELINE_MIN} baseline + {ATTACK_MIN} attack + {MONITOR_MIN} monitor '
          f'+ {OVERHEAD_MIN} overhead); {_finetune_line()}')
    print(f'enumeration written to {RUNS_TSV}')
    for c in runs:
        print(f"  {c['name']:40} topo={c['topology']:6} model={c['model']:26} "
              f"merge={c['merge']:14} bal={c['balancing']}"
              + (f" lr={c['learning_rate']:g}" if 'learning_rate' in c else '')
              + (' merge_head' if c.get('merge_head') else '')
              + (f" scaler={c['scaler']}" if c['scaler'] != 'local' else '')
              + ((' finetune_fc' if c.get('finetune_fc_layers') else '')
                 + f" adam={c['finetune_adam']}" if c['finetune'] else
                 f" no-finetune local_epochs={c['local_training_epochs']}")
              + (' BLOCKING' if BLOCKING else '')
              + ('' if PEER_WHITELIST == 'all' else f' peer-whitelist={PEER_WHITELIST}')
              + ('' if c.get('emit_evidence') is None else
                 f" emit={c['emit_evidence_scope'] if c['emit_evidence'] else 'off'}"))
    return True


def run_one(c):
    name = c['name']
    row = {'name': name, 'topology': c['topology'], 'model': c['model'],
           'merge': c['merge'], 'balancing': c['balancing'],
           'finetune': c['finetune'], 'status': '?', 'duration_min': 0, 'notes': ''}
    if c.get('run_seed') is not None:
        row['run_seed'] = c['run_seed']
    if c.get('learning_rate') is not None:
        row['learning_rate'] = c['learning_rate']
    if c.get('merge_head'):
        row['merge_head'] = True
    row['scaler'] = c['scaler']
    row['finetune_fc_layers'] = bool(c.get('finetune_fc_layers'))
    if c.get('gt_baseline'):
        row['gt_baseline'] = True
    row['finetune_adam'] = c['finetune_adam']
    if c.get('local_training_epochs') is not None:
        row['local_training_epochs'] = c['local_training_epochs']
    if BLOCKING:
        row['slips_blocking'] = True
    if PEER_WHITELIST != 'all':
        row['peer_whitelist'] = PEER_WHITELIST
    if c.get('emit_evidence') is not None:
        row['emit_evidence'] = c['emit_evidence']
        row['emit_evidence_scope'] = c['emit_evidence_scope']
    row['slips_commit'] = image_commit()
    notes = []
    t0 = time.time()
    exp_def = {'baseline_minutes': BASELINE_MIN, 'attack_minutes': ATTACK_MIN,
               'monitor_minutes': MONITOR_MIN, 'aracne': False,
               'fl_preset': '', 'fl_model_class': c['model'],
               'fl_merge_rule': c['merge'], 'fl_balancing': c['balancing'],
               'fl_finetune': c['finetune'],
               'freeze_on_finish': True, 'collect_on_finish': True,
               'archive_on_finish': False, 'plots_on_finish': True,
               'stop_on_finish': True}
    if THRESHOLD:
        exp_def['slips_alert_threshold'] = float(THRESHOLD)
    if BLOCKING:
        exp_def['slips_blocking'] = True
    if PEER_WHITELIST != 'all':
        exp_def['peer_whitelist'] = PEER_WHITELIST
    # written into every peer's federated_network_module config section
    fl_ovr = {}
    if c.get('run_seed') is not None:
        fl_ovr['run_seed'] = int(c['run_seed'])
    if c.get('learning_rate') is not None:
        fl_ovr['learning_rate'] = float(c['learning_rate'])
    if c.get('merge_head'):
        fl_ovr['merge_head'] = True
    if c['scaler'] == 'shared':
        fl_ovr['merge_scaler'] = True
    # the image default is on (9a478c17e): always say which scaler
    fl_ovr['global_scaler'] = c['scaler'] == 'datasets'
    # the image default is on: always say which fine-tune this run uses
    fl_ovr['finetune_fc_layers'] = bool(c.get('finetune_fc_layers'))
    if c.get('gt_baseline'):
        fl_ovr['gt_baseline'] = True
    # the image default is copy (since 589ba301c): always say which state
    fl_ovr['merge_finetune_adam'] = c['finetune_adam']
    if c.get('local_training_epochs') is not None:
        fl_ovr['local_training_epochs'] = int(c['local_training_epochs'])
    if c.get('emit_evidence') is not None:
        fl_ovr['emit_evidence'] = bool(c['emit_evidence'])
        fl_ovr['emit_evidence_scope'] = c['emit_evidence_scope']
    if fl_ovr:
        exp_def['slips_yaml_overrides'] = {'federated_network_module': fl_ovr}
    freed = free_subnet(c['topology'])
    if freed:
        notes.append(freed)
        print(f'[sweep] {freed}', flush=True)
    code, data = api('POST', RUNNER + '/api/envs',
                     {'name': name, 'topology_id': c['topology'],
                      'experiment_def': exp_def})
    env = (data or {}).get('env') or {}
    env_id = env.get('id')
    if code != 201 or not env_id:
        row.update(status='create-failed', notes=str(data)[:200])
        append(row)
        return
    row['env_id'] = env_id
    resolved = env.get('experiment_def') or {}
    for axis, want in (('fl_model_class', c['model']), ('fl_merge_rule', c['merge']),
                       ('fl_balancing', c['balancing']), ('fl_finetune', c['finetune'])):
        if resolved.get(axis) != want:
            notes.append(f'runner coerced {axis}: {want!r} -> {resolved.get(axis)!r}')
    kept = ((resolved.get('slips_yaml_overrides') or {})
            .get('federated_network_module') or {})
    if str(kept.get('merge_finetune_adam')) != c['finetune_adam']:
        notes.append(f"runner dropped merge_finetune_adam: {c['finetune_adam']!r} -> "
                     f"{kept.get('merge_finetune_adam')!r}")
    for key, want in (('run_seed', c.get('run_seed')),
                      ('learning_rate', c.get('learning_rate')),
                      ('local_training_epochs', c.get('local_training_epochs'))):
        if want is not None and (kept.get(key) is None or float(kept[key]) != float(want)):
            notes.append(f'runner dropped {key}: {want!r} -> {kept.get(key)!r}')
    # the runner writes booleans as the yaml strings 'true' / 'false'
    if c.get('merge_head') and str(kept.get('merge_head')).lower() != 'true':
        notes.append(f"runner dropped merge_head: True -> {kept.get('merge_head')!r}")
    if c['scaler'] == 'shared' and str(kept.get('merge_scaler')).lower() != 'true':
        notes.append(f"runner dropped merge_scaler: True -> {kept.get('merge_scaler')!r}")
    want_gs = 'true' if c['scaler'] == 'datasets' else 'false'
    if str(kept.get('global_scaler')).lower() != want_gs:
        notes.append(f"runner dropped global_scaler: {want_gs} -> "
                     f"{kept.get('global_scaler')!r}")
    want_fc = 'true' if c.get('finetune_fc_layers') else 'false'
    if str(kept.get('finetune_fc_layers')).lower() != want_fc:
        notes.append(f"runner dropped finetune_fc_layers: {want_fc} -> "
                     f"{kept.get('finetune_fc_layers')!r}")
    lost = []
    if BLOCKING and resolved.get('slips_blocking') is not True:
        lost.append(f"slips_blocking -> {resolved.get('slips_blocking')!r}")
    if PEER_WHITELIST != 'all' and resolved.get('peer_whitelist') != PEER_WHITELIST:
        lost.append(f"peer_whitelist -> {resolved.get('peer_whitelist')!r}")
    if c.get('emit_evidence') is not None:
        want_em = 'true' if c['emit_evidence'] else 'false'
        if (str(kept.get('emit_evidence')).lower() != want_em
                or kept.get('emit_evidence_scope') != c['emit_evidence_scope']):
            lost.append(f"emit_evidence/scope -> {kept.get('emit_evidence')!r}/"
                        f"{kept.get('emit_evidence_scope')!r}")
    if lost:
        # the blocking design lives in these keys: an old runner that drops
        # them would run a different experiment under this name
        row.update(status='create-failed', notes='runner dropped ' + '; '.join(lost))
        append(row)
        raise SystemExit(f'[sweep] {name}: runner dropped ' + '; '.join(lost)
                         + ' (env created, not started)')

    deadline = time.time() + START_RETRY_MIN * 60
    while True:
        code, data = api('POST', f'{RUNNER}/api/envs/{env_id}/start', {})
        if code == 202:
            break
        if code == 409 and time.time() < deadline:
            time.sleep(30)
            continue
        row.update(status='start-failed', notes=str(data)[:200])
        append(row)
        return

    expected = BASELINE_MIN + ATTACK_MIN + MONITOR_MIN + OVERHEAD_MIN
    hang_at = time.time() + (expected + HANG_MARGIN_MIN) * 60
    st = {}
    while time.time() < hang_at:
        code, st = api('GET', f'{RUNNER}/api/envs/{env_id}')
        if code == 200 and st.get('status') in ('finished', 'failed', 'stopped'):
            break
        time.sleep(POLL_S)
    else:
        api('POST', f'{RUNNER}/api/envs/{env_id}/stop', {})
        notes.append(f'HANG: not finished {expected + HANG_MARGIN_MIN} min after start; stopped')
        time.sleep(30)
        _code, st = api('GET', f'{RUNNER}/api/envs/{env_id}')

    row['status'] = st.get('status') or 'unknown'
    row['result_dir'] = st.get('result_dir')
    if st.get('error'):
        notes.append(f"runner error: {str(st['error'])[:160]}")
    row['peers'] = st.get('peers')
    row['fl'] = fl_counts(name)
    for peer, cc in row['fl'].items():
        if cc['merges'] == 0:
            notes.append(f'{peer}: no merges')
        elif cc['merge_rule'] and cc['merge_rule'] != c['merge']:
            notes.append(f'{peer}: merged with {cc["merge_rule"]}, expected {c["merge"]}')
    vis, events = {}, None
    try:
        vis = fetch_visuals(env_id)
        events = vis.get('events')
    except Exception as exc:
        notes.append(f'visuals failed: {exc}')
    try:
        row['score'] = score_summary(env_id, vis)
    except Exception as exc:
        notes.append(f'score failed: {exc}')
    if BLOCKING:
        checks = [e.get('msg', '') for e in events or []
                  if e.get('type') == 'slips_blocking' and 'slips -p running' in e.get('msg', '')]
        errs = [e.get('msg', '') for e in events or []
                if e.get('type') == 'error' and 'slips -p running' in e.get('msg', '')]
        if errs or not checks:
            notes.append('BLOCKING CHECK: ' + ('; '.join(errs) or 'no slips -p check event'))
    if row['status'] == 'finished':
        try:
            row['flip_analysis'] = flip_analysis(name)
        except Exception as exc:
            row['flip_analysis'] = f'failed: {exc}'
    row['duration_min'] = round((time.time() - t0) / 60, 1)
    row['notes'] = ' | '.join(notes)
    append(row)
    # Collect this run into experiments/<prefix>/runs/<name>/ (sqlite + FL logs
    # + plots + overall_score.json + description/metrics). Must never break the
    # sweep, so failures are only logged.
    if row.get('status') == 'finished' and row.get('result_dir'):
        try:
            import collect_runs
            collect_runs.collect(row, force=False)
            print(f'[sweep] collected {name}', flush=True)
        except Exception as exc:
            print(f'[sweep] collect failed for {name}: {exc}', flush=True)
        # the runner's events (phases, attack start, blocking check): the
        # collected run folder has no other record of the phase times
        run_dir = os.path.join(SWEEP_DIR, 'runs', name)
        if events is not None and os.path.isdir(run_dir):
            try:
                with open(os.path.join(run_dir, 'events.json'), 'w') as fh:
                    json.dump(events, fh, indent=1)
            except OSError as exc:
                print(f'[sweep] events.json failed for {name}: {exc}', flush=True)
        # refresh the results DB + report (no commit, no push, no mirror:
        # committing the results is left to the user)
        try:
            import results
            print(f'[sweep] results: {results.update(sweep=PREFIX)}', flush=True)
        except Exception as exc:
            print(f'[sweep] results update failed: {exc}', flush=True)


def main():
    plan()
    write_readme()
    done = done_names()
    print(f'[sweep] {PREFIX}: {len(done)} runs already finished', flush=True)
    for c in combos():
        if c['name'] in done:
            continue
        print(f"[sweep] === {c['name']} ===", flush=True)
        try:
            run_one(c)
        except Exception as exc:  # never die on one run
            append({'name': c['name'], 'status': 'controller-error',
                    'duration_min': 0, 'notes': str(exc)[:300]})
        # start every trial from scratch: tear this one's topology down
        print(f"[sweep] {teardown(c['topology'])}", flush=True)
        time.sleep(30)
    print('[sweep] ALL DONE', flush=True)


if __name__ == '__main__':
    if sys.argv[1:2] == ['--plan']:
        sys.exit(0 if plan() else 1)
    main()
