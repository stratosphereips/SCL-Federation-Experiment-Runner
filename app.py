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
    # Stable, short run key: identical configs map to the same run across sweeps.
    canonical = json.dumps({'topology_id': topology_id, 'experiment_def': experiment_def},
                           sort_keys=True, separators=(',', ':'))
    return hashlib.sha1(canonical.encode('utf8')).hexdigest()[:12]


def normalize_experiment_def(exp):
    """Validate/coerce the experiment definition with sane defaults."""
    exp = dict(exp or {})
    exp['baseline_minutes'] = max(0, int(exp.get('baseline_minutes', 30)))
    exp['attack_minutes'] = max(1, int(exp.get('attack_minutes', 10)))
    exp['monitor_minutes'] = max(0, int(exp.get('monitor_minutes', 5)))
    exp['aracne'] = bool(exp.get('aracne', False))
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
    exp['freeze_on_finish'] = bool(exp.get('freeze_on_finish', True))
    exp['collect_on_finish'] = bool(exp.get('collect_on_finish', True))
    exp['archive_on_finish'] = bool(exp.get('archive_on_finish', True))
    # free the containers' RAM once archived (they stay startable via
    # docker start; volumes/bind mounts are untouched on the host).
    exp['stop_on_finish'] = bool(exp.get('stop_on_finish', True))
    # opt-in: remove the stopped containers as well (archives remain, so the
    # end state is still recoverable; volumes are still NOT touched).
    exp['remove_on_finish'] = bool(exp.get('remove_on_finish', False))
    return exp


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
    save_env(env)


def _aracne_running():
    res = docker(['exec', ATTN_CONTAINER, 'sh', '-c',
                  'pgrep -f "python -m aracne" >/dev/null 2>&1 && echo yes || echo no'])
    return res.returncode == 0 and res.stdout.strip() == 'yes'


def _monitor_aracne_restarts(env_id, stop, done):
    seen = _aracne_running()
    was_down = False
    while not stop.is_set() and not done.is_set():
        time.sleep(20)
        running = _aracne_running()
        if seen and not running:
            was_down = True
        if was_down and running:
            env = load_env(env_id) or {}
            _record_event(env, 'aracne_restart', 'Aracne restarted')
            was_down = False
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

        # 1) deploy the saved topology (pivot already baked in) via topology API
        job, payload = topo_start(env['topology_id'], log_name=env.get('name'))
        state = poll_job(job)
        if state != 'completed':
            raise RuntimeError(f'topology deploy failed: {payload.get("error", state)}')
        if stop.is_set():
            raise RuntimeError('stopped during deploy')

        topology = fetch_topology(env['topology_id']) or {}
        env['containers'] = await_topology_containers(env['topology_id'])
        env['pivot'] = find_pivot(env['containers'], topology)
        env['peers'] = [c for c in env['containers'] if c != env['pivot']]
        env.setdefault('events', [])
        save_env(env)
        for peer in env['peers']:
            _record_event(env, 'device_start', f'{peer} started', peer=peer)

        # attach the static attacker to the pivot over a secondary small network
        ensure_attacker_running()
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

        # Runtime GT rules: one shared source of truth — the pivot's + static
        # attackers' sim-LAN IPs written identically into every slips peer.
        # The FL module reloads them (mtime) so no restart is needed.
        try:
            ips = resolve_malicious_ips(env, topology)
            if ips:
                inject_malicious_ip_rules(env, ips)
        except Exception as exc:  # noqa: BLE001
            _record_event(env, 'error', f'malicious GT rule injection failed: {exc}')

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
            start_aracne(env)
            _record_event(env, 'aracne_start', 'Aracne started')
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
            docker(['exec', ATTN_CONTAINER, 'pkill', '-f', 'python -m aracne'])

        if _def_flag(env, 'collect_on_finish'):
            try:
                collect_results(env)  # docker cp works on paused containers
            except Exception as exc:  # noqa: BLE001
                _record_event(env, 'error', f'collect on finish failed: {exc}')

        if _def_flag(env, 'archive_on_finish'):
            try:
                base = env.get('result_dir') or os.path.join(
                    RESULTS_DIR, env.get('run_id') or env['id'])
                archive_frozen_containers(env, base)
                _record_event(env, 'archived', 'frozen containers exported')
            except Exception as exc:  # noqa: BLE001
                _record_event(env, 'error', f'archive on finish failed: {exc}')

        # free the RAM: stop the (frozen) containers once results+archives
        # are safe. They remain startable via docker start; mounts/volumes
        # on the host are untouched. Optional: remove them as well.
        if _def_flag(env, 'stop_on_finish'):
            try:
                stopped = stop_containers(list(env.get('containers') or []))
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


def start_aracne(env):
    # Aracne lives in the static attacker. docker exec does NOT run the image
    # ENTRYPOINT, so drive the venv directly here (mirroring the baked entrypoint):
    # source the baked .env, honor ARACNE_DELAY + action_limit, run aracne.
    if not env.get('experiment_def', {}).get('aracne'):
        return
    exp = env.get('experiment_def', {})
    config = '/opt/aracne/config.yaml'
    limit = exp.get('action_limit', 100)
    # Write a per-run config carrying the requested action_limit.
    docker(['exec', ATTN_CONTAINER, 'sh', '-c',
            f"sed 's/action_limit: [0-9]*/action_limit: {limit}/' {config} "
            '> /opt/aracne/config_run.yaml'])
    config = '/opt/aracne/config_run.yaml'
    delay = ''
    if exp.get('aracne_delay'):
        delay = (f'echo "[Aracne] waiting {exp["aracne_delay"]}s (baseline collection)"; '
                 f'sleep {exp["aracne_delay"]};')
    cmd = ['exec', '-d', ATTN_CONTAINER, 'bash', '-lc',
           f'cd /opt/aracne && [ -f .env ] && export $(grep -v "^#" .env | xargs); '
           f'{delay}. venv/bin/activate && exec python -m aracne -c {config}']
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
    for name in env.get('containers') or []:
        out_path = os.path.join(adir, f'{name}.tar.gz')
        _record_event(env, 'archive_progress', f'exporting {name} ...')
        t0 = time.time()
        try:
            proc = subprocess.Popen(
                f"docker export {name} | {gz} -1 > '{out_path}'",
                shell=True,
            )
            rc = proc.wait()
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
    dest = os.path.join(RESULTS_DIR, run_id)
    os.makedirs(os.path.join(dest, 'manifest'), exist_ok=True)

    # manifest: topology + experiment definition (reproduce the run)
    topology = fetch_topology(env['topology_id']) or {}
    with open(os.path.join(dest, 'manifest', 'topology.json'), 'w') as fh:
        json.dump(topology.get('topology', topology), fh, indent=2)
    with open(os.path.join(dest, 'manifest', 'experiment.json'), 'w') as fh:
        json.dump({'run_id': run_id, 'experiment_def': env['experiment_def'],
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

    # per-peer SLIPS runtime logs: prefer the real-time host bind mounts
    # (EXPERIMENTS_ROOT/<experiment>/<peer>), falling back to docker cp.
    collected = []
    log_rel = slugify(env.get('name') or env.get('topology_id'))
    live_peer_dir = os.path.join(EXPERIMENTS_ROOT, log_rel)
    for peer in env.get('peers', []):
        pdir = os.path.join(dest, peer)
        os.makedirs(pdir, exist_ok=True)
        live_peer = os.path.join(live_peer_dir, peer)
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
    # aracne logs from the attacker (exec when running; docker cp when paused)
    aracne = os.path.join(dest, 'aracne')
    os.makedirs(aracne, exist_ok=True)
    for name in ('aracne_output.log', 'context.log', 'agent.log'):
        out_path = os.path.join(aracne, name)
        res = docker(['exec', ATTN_CONTAINER, 'sh', '-c',
                      f'cat /opt/aracne/logs/{name} 2>/dev/null'])
        if res.returncode == 0 and res.stdout:
            with open(out_path, 'w') as fh:
                fh.write(res.stdout)
            continue
        # paused/frozen attacker: filesystem reads still work via docker cp
        docker(['cp', f'{ATTN_CONTAINER}:/opt/aracne/logs/{name}', out_path])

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
                    self.send_json(200, visualizer.summary())
                    return
            self.send_json(404, {'error': 'env not found'})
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
                # (<run_id> under RESULTS_DIR) and the live experiment log dir
                # (EXPERIMENTS_ROOT/<slug> incl. .archived-* siblings).
                if env.get('in_progress'):
                    self.send_json(409, {'error': 'experiment is running — stop it first'})
                    return
                with ACTIVE_LOCK:
                    if ACTIVE.get(env_id):
                        self.send_json(409, {'error': 'experiment has an active thread — stop it first'})
                        return
                removed = {'env': env_id, 'results': None, 'logs': []}
                run_id = env.get('run_id') or env_id
                res_path = os.path.join(RESULTS_DIR, run_id)
                if os.path.isdir(res_path):
                    shutil.rmtree(res_path, ignore_errors=True)
                    removed['results'] = res_path
                log_slug = slugify(env.get('name') or env.get('topology_id')
                                   or 'experiment')
                try:
                    for entry in os.listdir(EXPERIMENTS_ROOT):
                        if entry == log_slug or entry.startswith(log_slug + '.archived-'):
                            import shutil as _sh
                            full = os.path.join(EXPERIMENTS_ROOT, entry)
                            if os.path.isdir(full):
                                _sh.rmtree(full, ignore_errors=True)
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
#grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:14px}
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
<div><small>auto-refresh: status/summary 4s, charts 8s · charts re-render only when logs change · <a href="/api/envs/%ENV_ID%" target="_blank">raw env json</a> · <a href="/api/envs/%ENV_ID%/visuals" target="_blank">raw summary json</a></small></div>
<div id="summary"></div>
<h3>events</h3><pre id="events">…</pre>
<h3>charts (all 8, live)</h3>
<div id="grid"></div>
<script id="js">
const id = "%ENV_ID%";
const CHARTS = ["timeline","local_training","merged_training","combined_training",
  "testing_evolution","cumulative_labels","cumulative_accuracy","merging_distances",
  "peer_metrics","weights_magnitude","peer_distance_normalized"];
const grid = document.getElementById('grid');
for (const n of CHARTS) {
  const f = document.createElement('figure');
  const c = document.createElement('figcaption'); c.textContent = n.replace(/_/g,' ');
  const im = document.createElement('img'); im.id = 'c-'+n; im.alt = n;
  f.appendChild(c); f.appendChild(im); grid.appendChild(f);
}
async function api(p,o){const r=await fetch(p,o);const t=await r.text();let j;try{j=JSON.parse(t)}catch(e){throw new Error('bad response (HTTP '+r.status+'): '+t.slice(0,140))}if(!r.ok)throw new Error(j.error||r.statusText);return j;}
async function tickFast(){
  try{
    const j = await api('/api/envs/'+id);
    const d = j.experiment_def || {};
    const setup = 'baseline='+(d.baseline_minutes??'-')+'m attack='+(d.attack_minutes??'-')+'m monitor='+(d.monitor_minutes??'-')+'m' +
      (d.aracne ? (' aracne=on delay='+(d.aracne_delay??0)+'s limit='+(d.action_limit??'-')) : ' aracne=off') +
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
    const vs = await api('/api/envs/'+id+'/visuals');
    let ss = '';
    for (const [p,m] of Object.entries(vs.peers||{})) {
        ss += '<b>'+p+'</b>: trains='+m.trains+' merges='+m.merges+' alerts='+m.alerts +
        ' loss='+(m.last_loss??'-')+' acc='+(m.last_accuracy==null?'-':m.last_accuracy.toFixed(3)) +
        ' F1(window)='+(m.last_f1==null?'-':m.last_f1.toFixed(3)) +
        ' F1(cum)='+(m.cumulative_f1==null?'-':m.cumulative_f1.toFixed(3)) +
        ' acc(cum)='+(m.cumulative_acc==null?'-':m.cumulative_acc.toFixed(3)) +
        ' TP/FP/FN='+(m.cum_tp??0)+'/'+(m.cum_fp??0)+'/'+(m.cum_fn??0) +
        ' labels='+m.cumulative_mal+'mal/'+m.cumulative_ben+'ben';
        const mm=m.metrics||{};
        const fmt=r=>Object.entries(r).map(([k,v])=>k+'='+(v==null?'-':(+v).toFixed(2))).join(' ');
        if(mm.local_gt) ss += '<br><span style="color:#8b93ab">&nbsp;&nbsp;local using GT: '+fmt(mm.local_gt||{})+'</span>';
        if(mm.local_train_labels) ss += '<br><span style="color:#8b93ab">&nbsp;&nbsp;local using train labels: '+fmt(mm.local_train_labels||{})+'</span>';
        if(mm.merged_gt) ss += '<br><span style="color:#8b93ab">&nbsp;&nbsp;merged using GT: '+fmt(mm.merged_gt||{})+'</span>';
        if(mm.merged_train_labels) ss += '<br><span style="color:#8b93ab">&nbsp;&nbsp;merged using train labels: '+fmt(mm.merged_train_labels||{})+'</span>';
        ss+='<br>';
    }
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
  for (const n of CHARTS){ swapImg(document.getElementById('c-'+n), '/api/envs/'+id+'/visuals/'+n+'.png?_='+t); }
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
      <div><label>Aracne</label><input id="aracne" type="checkbox" checked></div>
      <div><label>Aracne delay (s)</label><input id="aracne_delay" type="number" value="0" min="0" style="width:70px"></div>
      <div><label>Action limit</label><input id="action_limit" type="number" value="100" min="1" style="width:70px"></div>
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
    <div id="visuals">
      <figure><img id="v-timeline" alt="timeline"></figure>
      <figure><img id="v-local_training" alt="local training"></figure>
      <figure><img id="v-merged_training" alt="merged training"></figure>
      <figure><img id="v-combined_training" alt="combined training"></figure>
      <figure><img id="v-testing_evolution" alt="testing evolution"></figure>
      <figure><img id="v-cumulative_labels" alt="cumulative labels"></figure>
      <figure><img id="v-cumulative_accuracy" alt="cumulative accuracy"></figure>
      <figure><img id="v-peer_metrics" alt="peer metrics"></figure>
      <figure><img id="v-weights_magnitude" alt="weights magnitude"></figure>
      <figure><img id="v-peer_distance_normalized" alt="peer distance normalized"></figure>
      <figure><img id="v-merging_distances" alt="merging distances"></figure>
    </div>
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
      (d.aracne ? ' · aracne=on (delay '+(d.aracne_delay??0)+'s, limit '+(d.action_limit??'-')+')' : ' · aracne=off');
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
      for (const [p, m] of Object.entries(vs.peers || {})) {
        ss += `<b>${p}</b>: trains=${m.trains} merges=${m.merges} alerts=${m.alerts} ` +
          `loss=${m.last_loss ?? '-'} acc=${m.last_accuracy == null ? '-' : m.last_accuracy.toFixed(3)} ` +
          `F1=${m.last_f1 == null ? '-' : m.last_f1.toFixed(3)} ` +
          `cum=${m.cumulative_mal}mal/${m.cumulative_ben}ben<br>`;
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
      const t = Date.now();
      ['timeline', 'local_training', 'merged_training', 'combined_training',
       'testing_evolution', 'cumulative_labels', 'cumulative_accuracy', 'merging_distances',
       'peer_metrics', 'weights_magnitude', 'peer_distance_normalized']
        .forEach(n => { swapImg($('#v-' + n), 'api/envs/' + id + '/visuals/' + n + '.png?_=' + t); });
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
