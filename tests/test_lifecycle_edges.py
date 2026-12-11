"""Runner lifecycle, storage and config edge cases not covered by
test_api.py / test_fl_presets.py.

Scope: run_experiment driven synchronously (no HTTP thread, no polling) with
every docker/topology touchpoint faked; results/log dir hygiene across
restarts; the end-of-run teardown matrix; attacker reset/monitor failure
paths; collect_results' live-mount and aracne paths; the env 'delete' action;
normalize_experiment_def / preset-catalog coercions; and the shell/python
payloads the runner injects into peers (FL yaml patch, whitelist, GT IP file),
which are EXECUTED locally against temp copies so their real effect is checked.
"""
import copy
import json
import os
import subprocess
import sys
import threading
import types
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone

import pytest
import yaml

import app

SLIPS_CFG = "/opt/StratosphereLinuxIPS/config"
GT_FILE = "/opt/network-setup/simulated_attackers.txt"
# real implementations, captured before the harness fakes them
_REAL = {name: getattr(app, name) for name in ("_apply_peer_whitelist",
                                               "_apply_fl_overrides",
                                               "_apply_slips_blocking",
                                               "_check_slips_blocking")}


def _res(rc=0, out="", err=""):
    return types.SimpleNamespace(returncode=rc, stdout=out, stderr=err)


@pytest.fixture(autouse=True)
def _store(monkeypatch, tmp_path):
    """Env records, results and the preset catalog all live in tmp."""
    data = tmp_path / "data"
    monkeypatch.setattr(app, "DATA_DIR", str(data))
    monkeypatch.setattr(app, "ENVS_DIR", str(data / "envs"))
    monkeypatch.setattr(app, "RESULTS_DIR", str(data / "results"))
    monkeypatch.setattr(app, "PRESETS_PATH", str(data / "fl_presets.json"))
    return data


def _env(name="exp", exp=None, **fields):
    exp_def = app.normalize_experiment_def(
        dict({"baseline_minutes": 0, "attack_minutes": 1, "monitor_minutes": 0},
             **(exp or {})))
    env = app._default_env(app.new_env_id(), name, "t-1", "Lab", exp_def)
    env["run_id"] = app.manifest_hash("t-1", exp_def)
    env.update(fields)
    app.save_env(env)
    return env


def _types(env_id):
    return [e["type"] for e in app.load_env(env_id).get("events") or []]


def _events(env_id, etype):
    return [e["msg"] for e in app.load_env(env_id).get("events") or []
            if e["type"] == etype]


# --------------------------------------------------------------------------- #
# synchronous run_experiment harness
# --------------------------------------------------------------------------- #
FINISH_OPS = {"pause", "unpause", "collect", "kill", "stop", "remove"}


def _harness(monkeypatch, containers=("peer1",), frozen=True, collect_ok=True,
             attacker=False):
    """Fake every external touchpoint of run_experiment; record the
    end-of-run ops in order. Phases take zero time."""
    ops = []

    def collect(env):
        ops.append(("collect", env["id"]))
        if not collect_ok:
            raise RuntimeError("disk full")

    fakes = {
        "topo_start": lambda tid, log_name=None: ("job", {}),
        "poll_job": lambda job, timeout=30: "completed",
        "fetch_topology": lambda tid: {"topology": {"id": "t-1", "name": "Lab",
                                                    "networks": []}},
        "await_topology_containers": lambda *a, **k: list(containers),
        "discover_experiment_containers": lambda topology_id=None: list(containers),
        "find_pivot": lambda c, t: None,
        "ensure_attacker_running": lambda: app.ATTN_CONTAINER,
        "reset_attacker": lambda env: ops.append(("reset", None)),
        "wait_ready": lambda *a, **k: True,
        "_record_slips_image": lambda env: None,
        "resolve_malicious_ips": lambda env, topo: [],
        "_apply_peer_whitelist": lambda env, restart=True, only_self=False: None,
        "_apply_fl_overrides": lambda env: None,
        "start_aracne": lambda env: None,
        "_budget": lambda exp, key, default: 0,
        "docker_ok": lambda args: attacker,
        "pause_containers": lambda names: ops.append(("pause", list(names)))
        or (list(names) if frozen else []),
        "unpause_containers": lambda names: ops.append(("unpause", list(names))),
        "collect_results": collect,
        "kill_containers": lambda names: ops.append(("kill", list(names))) or list(names),
        "stop_containers": lambda names: ops.append(("stop", list(names))) or list(names),
        "remove_containers": lambda names: ops.append(("remove", list(names))) or list(names),
        "save_finish_plots": lambda env: (0, None),
    }
    for attr, fake in fakes.items():
        monkeypatch.setattr(app, attr, fake)
    monkeypatch.setattr(app.time, "sleep", lambda s: None)
    return ops


def _run(env):
    app.run_experiment(env["id"])
    return app.load_env(env["id"])


def test_restart_moves_previous_results_and_live_logs_aside(monkeypatch):
    _harness(monkeypatch)
    env = _env("Rerun Me")
    dest = app.run_results_dir(env)
    os.makedirs(dest)
    with open(os.path.join(dest, "old.txt"), "w") as fh:
        fh.write("run 1")
    live = os.path.join(app.EXPERIMENTS_ROOT, "rerun-me", "slips-1")
    os.makedirs(live)
    with open(os.path.join(live, "window.log"), "w") as fh:
        fh.write("run 1 window")
    sibling = os.path.join(app.EXPERIMENTS_ROOT, "rerun-me-2")  # other experiment
    os.makedirs(sibling)

    final = _run(env)

    assert final["status"] == "finished"
    assert final["result_dir"] == dest
    assert not os.path.exists(os.path.join(dest, "old.txt"))  # never merged
    base = os.path.basename(dest)
    moved = [d for d in os.listdir(app.RESULTS_DIR) if d.startswith(base + ".archived-")]
    assert len(moved) == 1
    with open(os.path.join(app.RESULTS_DIR, moved[0], "old.txt")) as fh:
        assert fh.read() == "run 1"
    roots = sorted(os.listdir(app.EXPERIMENTS_ROOT))
    assert "rerun-me" not in roots and "rerun-me-2" in roots
    old_logs = [d for d in roots if d.startswith("rerun-me.archived-")]
    assert len(old_logs) == 1
    with open(os.path.join(app.EXPERIMENTS_ROOT, old_logs[0], "slips-1",
                           "window.log")) as fh:
        assert fh.read() == "run 1 window"


@pytest.mark.parametrize("exp,collect_ok,want,error", [
    # without a collected copy the live logs are the only copy: graceful stop
    ({"collect_on_finish": False}, True, ["pause", "stop"], None),
    ({}, False, ["pause", "collect", "stop"], "collect on finish failed: disk full"),
    # results copied out of frozen peers -> kill in place, then remove
    ({"remove_on_finish": True}, True, ["pause", "collect", "kill", "remove"], None),
    ({"stop_on_finish": False, "remove_on_finish": True}, True,
     ["pause", "collect", "remove"], None),
], ids=["collect-off", "collect-raises", "kill-then-remove", "no-stop-remove"])
def test_finish_teardown_matrix(monkeypatch, exp, collect_ok, want, error):
    ops = _harness(monkeypatch, collect_ok=collect_ok)
    env = _env("fin", exp)
    final = _run(env)
    assert final["status"] == "finished"  # a teardown hiccup never fails the run
    assert [k for k, _ in ops if k in FINISH_OPS] == want
    errors = _events(env["id"], "error")
    assert errors == ([error] if error else [])


@pytest.mark.parametrize("how,status,msg", [
    ("stop", "stopped", "stopped during deploy"),
    ("deploy", "failed", "topology deploy failed: compose exploded"),
])
def test_aborted_run_skips_finish_lifecycle(monkeypatch, how, status, msg):
    ops = _harness(monkeypatch)
    env = _env("abort")
    if how == "stop":
        stop = threading.Event()
        stop.set()
        monkeypatch.setitem(app.ACTIVE, env["id"], {"stop": stop, "thread": None})
    else:
        monkeypatch.setattr(app, "topo_start",
                            lambda tid, log_name=None: ("job", {"error": "compose exploded"}))
        monkeypatch.setattr(app, "poll_job", lambda job, timeout=30: "failed")
    final = _run(env)
    assert final["status"] == status
    assert final["error"] == msg
    assert final["ended_at"]
    # nothing frozen/collected/killed for a run that never reached its end mark
    assert [k for k, _ in ops if k in FINISH_OPS] == []
    assert env["id"] not in app.ACTIVE


def test_failing_setup_steps_are_recorded_and_run_still_finishes(monkeypatch):
    ops = _harness(monkeypatch)

    def boom(*a, **k):
        raise RuntimeError("kaboom")

    for step in ("_record_slips_image", "resolve_malicious_ips",
                 "_apply_peer_whitelist", "_apply_fl_overrides"):
        monkeypatch.setattr(app, step, boom)
    env = _env("setup")
    final = _run(env)
    assert final["status"] == "finished"
    assert ("collect", env["id"]) in ops
    errors = _events(env["id"], "error")
    for prefix in ("slips image commit lookup failed",
                   "malicious GT rule injection failed",
                   "peer whitelist apply failed", "fl override apply failed"):
        assert f"{prefix}: kaboom" in errors


@pytest.mark.parametrize("exp", [
    {},
    {"fl_preset": "fedavg"},
    {"slips_alert_threshold": 3},
    {"slips_yaml_overrides": {"federated_network_module":
                              {"label_finalize_delay_windows": 1}}},
], ids=["no-fl", "preset", "threshold-only", "yaml-only"])
def test_every_whitelisted_peer_is_restarted_after_the_write(monkeypatch, exp):
    # The whitelist defers its restart when the FL override step will restart
    # anyway; whatever the combination, each peer must restart AFTER the
    # whitelist write or the suppression never takes effect for the run.
    _harness(monkeypatch, containers=("c-slips-1", "c-slips-2", "c-router"))
    monkeypatch.setattr(app, "_apply_peer_whitelist", _REAL["_apply_peer_whitelist"])
    monkeypatch.setattr(app, "_apply_fl_overrides", _REAL["_apply_fl_overrides"])
    calls = []

    def fake_docker(args, **kw):
        calls.append(list(args))
        if args[0] == "exec" and "federated_network_module.py" in args[-1]:
            return _res(0, "yes" if "slips" in args[1] else "")
        if args[0] == "exec" and args[2] == "python3":
            return _res(0, "patched: /opt/x.yaml\n")
        return _res(0)

    monkeypatch.setattr(app, "docker", fake_docker)
    monkeypatch.setattr(app, "container_addresses",
                        lambda c: {"lan": "10.0.0." + c[-1]})
    env = _env("wl", exp)
    assert _run(env)["status"] == "finished"
    for peer in ("c-slips-1", "c-slips-2"):
        writes = [i for i, c in enumerate(calls)
                  if c[:2] == ["exec", peer] and app.WHITELIST_FILE in c[-1]]
        restarts = [i for i, c in enumerate(calls) if c == ["restart", peer]]
        assert writes and restarts and max(restarts) > max(writes), peer
    # the non-slips container is neither whitelisted nor restarted
    assert ["restart", "c-router"] not in calls
    assert not [c for c in calls
                if c[:2] == ["exec", "c-router"] and app.WHITELIST_FILE in c[-1]]


def _blocking_docker(calls, slips_cmd="python3 slips.py -c c.yaml -i eth0 -p"):
    def fake_docker(args, **kw):
        calls.append(list(args))
        if args[0] == "exec" and "federated_network_module.py" in args[-1]:
            return _res(0, "yes" if "slips" in args[1] else "")
        if args[0] == "exec" and args[2] == "python3":
            return _res(0, "patched: /opt/x.yaml\n")
        if args[0] == "exec" and "/proc/" in args[-1]:
            return _res(0, slips_cmd + "\n")
        return _res(0)
    return fake_docker


@pytest.mark.parametrize("exp", [
    {"fl_preset": "fedavg"},
    {"slips_yaml_overrides": {"federated_network_module": {"emit_evidence": True}}},
], ids=["preset", "yaml-only"])
def test_blocking_peers_restart_after_the_run_conf_write(monkeypatch, exp):
    # SLIPS reads -p only at (re)start: every slips peer must restart AFTER
    # its run.conf write, whichever step does the restart; others untouched
    _harness(monkeypatch, containers=("c-slips-1", "c-slips-2", "c-router"))
    for name in _REAL:
        monkeypatch.setattr(app, name, _REAL[name])
    calls = []
    monkeypatch.setattr(app, "docker", _blocking_docker(calls))
    monkeypatch.setattr(app, "container_addresses", lambda c: {"lan": "10.0.0." + c[-1]})
    env = _env("blk", dict(exp, slips_blocking=True))
    assert _run(env)["status"] == "finished"
    for peer in ("c-slips-1", "c-slips-2"):
        writes = [i for i, c in enumerate(calls)
                  if c[:2] == ["exec", peer] and app.RUN_CONF in c[-1]]
        restarts = [i for i, c in enumerate(calls) if c == ["restart", peer]]
        assert writes and restarts and max(restarts) > max(writes), peer
    assert not [c for c in calls if c[:2] == ["exec", "c-router"] and app.RUN_CONF in c[-1]]
    assert ["restart", "c-router"] not in calls
    assert _events(env["id"], "slips_blocking")[-1] == "slips -p running on 2/2 peers"


def test_blocking_off_by_default_and_for_old_env_records(monkeypatch):
    _harness(monkeypatch, containers=("c-slips-1",))
    for name in _REAL:
        monkeypatch.setattr(app, name, _REAL[name])
    calls = []
    monkeypatch.setattr(app, "docker", _blocking_docker(calls))
    monkeypatch.setattr(app, "container_addresses", lambda c: {"lan": "10.0.0.1"})
    env = _env("noblk")
    del env["experiment_def"]["slips_blocking"]  # persisted before the flag existed
    app.save_env(env)
    _run(env)
    assert not [c for c in calls if app.RUN_CONF in c[-1] or "/proc/" in c[-1]]
    assert "slips_blocking" not in _types(env["id"])


def test_blocking_check_reports_peers_without_p(monkeypatch):
    calls, events = [], []
    monkeypatch.setattr(app, "docker", _blocking_docker(
        calls, slips_cmd="python3 slips.py -c c.yaml -i eth0 -o /x/-p-dir"))
    monkeypatch.setattr(app, "_slips_peer_containers", lambda env: ["slips-a"])
    monkeypatch.setattr(app, "_record_event",
                        lambda env, t, m, peer=None: events.append((t, m)))
    monkeypatch.setattr(app.time, "sleep", lambda s: None)
    app._check_slips_blocking({}, timeout=0)
    assert events == [("error", "slips -p running on 0/1 peers; NOT on slips-a")]


def test_slips_blocking_payload_is_idempotent_and_leaves_node_conf_alone(monkeypatch, tmp_path):
    calls, events = [], []
    monkeypatch.setattr(app, "docker", lambda args, **kw: calls.append(list(args)) or _res(0))
    monkeypatch.setattr(app, "_slips_peer_containers", lambda env: ["slips-a"])
    monkeypatch.setattr(app, "_record_event",
                        lambda env, t, m, peer=None: events.append((t, m)))
    monkeypatch.setattr(app.time, "sleep", lambda s: None)
    app._apply_slips_blocking({}, restart=False)
    script = next(c[-1] for c in calls if c[:2] == ["exec", "slips-a"])
    # node.conf is rewritten at every container start: the flag must not
    # live there
    assert "node.conf" not in script
    setup = tmp_path / "network-setup"
    local = script.replace(os.path.dirname(app.RUN_CONF), str(setup))
    assert "/opt/" not in local  # never run against a host path
    for _ in range(2):  # re-applying must not duplicate the line
        subprocess.run(["sh", "-c", local], check=True, timeout=10)
    assert (setup / "run.conf").read_text().splitlines() == ["SLIPS_BLOCKING=1"]
    assert not [c for c in calls if c[0] == "restart"]
    assert events == [("slips_blocking", "SLIPS_BLOCKING=1 in run.conf of 1/1 peers, "
                                         "takes effect with the next restart")]


def test_peer_whitelist_off_skips_the_write(monkeypatch):
    _harness(monkeypatch, containers=("c-slips-1",))
    monkeypatch.setattr(app, "_apply_peer_whitelist", _REAL["_apply_peer_whitelist"])
    calls = []
    monkeypatch.setattr(app, "docker", _blocking_docker(calls))
    monkeypatch.setattr(app, "container_addresses", lambda c: {"lan": "10.0.0.1"})
    env = _env("nowl", {"peer_whitelist": False})
    assert _run(env)["status"] == "finished"
    assert not [c for c in calls if app.WHITELIST_FILE in c[-1]]
    assert _events(env["id"], "peer_whitelist") == [
        "skipped (experiment_def.peer_whitelist=off): whitelist.conf stays as baked"]


@pytest.mark.parametrize("raw,want", [
    (None, "all"), (True, "all"), ("true", "all"), ("ALL", "all"), (" self ", "self"),
    ("off", "off"), (False, "off"), ("FALSE", "off"), ("no", "all"), (1, "all"), ([], "all"),
], ids=repr)
def test_peer_whitelist_modes_normalise(raw, want):
    exp = {} if raw is None else {"peer_whitelist": raw}
    assert app.normalize_experiment_def(exp)["peer_whitelist"] == want


def test_peer_whitelist_self_gives_each_peer_only_its_own_ip(monkeypatch):
    _harness(monkeypatch, containers=("c-slips-1", "c-slips-2", "c-router"))
    monkeypatch.setattr(app, "_apply_peer_whitelist", _REAL["_apply_peer_whitelist"])
    calls = []
    monkeypatch.setattr(app, "docker", _blocking_docker(calls))
    monkeypatch.setattr(app, "container_addresses",
                        lambda c: {"lan": "10.0.0." + c[-1], "bridge": "172.17.0.9"})
    env = _env("selfwl", {"peer_whitelist": "self"})
    assert _run(env)["status"] == "finished"
    for peer, ip, other in (("c-slips-1", "10.0.0.1", "10.0.0.2"),
                            ("c-slips-2", "10.0.0.2", "10.0.0.1")):
        writes = [c[-1] for c in calls if c[:2] == ["exec", peer] and app.WHITELIST_FILE in c[-1]]
        assert len(writes) == 1
        assert f"ip,{ip},src,alerts" in writes[0]
        assert other not in writes[0] and "172.17.0.9" not in writes[0]
    assert _events(env["id"], "peer_whitelist") == [
        "whitelisted each slips peer's own IP only (2 peers, src,alerts), "
        "peers restarted"]


def test_finish_freezes_attacker_then_returns_it_to_idle(monkeypatch):
    ops = _harness(monkeypatch, attacker=True)
    calls = []
    monkeypatch.setattr(app, "docker", lambda args, **kw: calls.append(list(args)) or _res(0))
    env = _env("atk")
    assert _run(env)["status"] == "finished"
    assert ("pause", ["peer1", app.ATTN_CONTAINER]) in ops
    # the shared attacker is thawed (a paused attacker breaks the next run's
    # reset) and its aracne is stopped, but it is never killed with the peers
    assert ("unpause", [app.ATTN_CONTAINER]) in ops
    assert ["exec", app.ATTN_CONTAINER, "pkill", "-f", "python -m aracne"] in calls
    assert ["exec", app.ATTN_CONTAINER, "rm", "-f", "/tmp/aracne_active"] in calls
    assert ("kill", ["peer1"]) in ops


# --------------------------------------------------------------------------- #
# attacker reset + aracne monitor
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("fail,want_events,want_pkill", [
    ("restart", ["error", "attacker_reset"], True),
    ("wipe", ["error"], False),
], ids=["restart-fails", "wipe-fails"])
def test_reset_attacker_failure_paths(monkeypatch, fail, want_events, want_pkill):
    calls, events = [], []

    def fake_docker(args, **kw):
        calls.append(list(args))
        if fail == "restart" and args[0] == "restart":
            return _res(1, "", "cannot restart")
        if fail == "wipe" and args[0] == "exec" and args[2:4] == ["sh", "-c"]:
            return _res(1, "", "rm: read-only file system")
        return _res(0)

    monkeypatch.setattr(app, "docker", fake_docker)
    monkeypatch.setattr(app, "_record_event",
                        lambda env, t, m, peer=None: events.append((t, m)))
    app.reset_attacker({})
    assert [t for t, _ in events] == want_events
    pkill = ["exec", app.ATTN_CONTAINER, "pkill", "-f", "python -m aracne"]
    assert (pkill in calls) is want_pkill
    wipe = [i for i, c in enumerate(calls) if c[2:4] == ["sh", "-c"]]
    assert len(wipe) == 1  # logs are wiped even when the restart failed
    if want_pkill:
        assert calls.index(pkill) < wipe[0]
        assert "restart failed" in events[0][1]
    else:
        assert "read-only file system" in events[0][1]


def _drive_monitor(monkeypatch, alive):
    """Run _monitor_aracne_restarts over a scripted liveness sequence."""
    env = _env("mon", {"aracne": True}, phase="attack")
    seq = iter(alive)
    starts = []
    done = threading.Event()
    sleeps = [0]

    def fake_sleep(_s):
        sleeps[0] += 1
        if sleeps[0] >= len(alive) - 1:
            done.set()  # last poll of the script

    monkeypatch.setattr(app, "_aracne_running", lambda: next(seq))
    monkeypatch.setattr(app, "start_aracne", lambda e: starts.append(e["id"]))
    monkeypatch.setattr(app.time, "sleep", fake_sleep)
    app._monitor_aracne_restarts(env["id"], threading.Event(), done)
    return env, starts


def test_aracne_monitor_restarts_are_bounded_and_exhaustion_reported_once(monkeypatch):
    T, F = True, False
    # three crashes, each healed by one restart; the fourth crash finds the
    # budget spent
    env, starts = _drive_monitor(monkeypatch, [T, F, T, F, T, F, T, F, F, F])
    assert len(starts) == app._ARACNE_RESTART_MAX
    attempts = [m for m in _events(env["id"], "aracne_restart") if "auto-restarted" in m]
    assert len(attempts) == app._ARACNE_RESTART_MAX
    errors = _events(env["id"], "error")
    assert len(errors) == 1 and "exhausted" in errors[0]


def test_aracne_that_stays_dead_is_retried_then_reported(monkeypatch):
    T, F = True, False
    env, starts = _drive_monitor(monkeypatch, [T, F, F, F, F, F, F, F, F])
    assert len(starts) == app._ARACNE_RESTART_MAX
    assert any("exhausted" in m for m in _events(env["id"], "error"))


# --------------------------------------------------------------------------- #
# collect_results: aracne tree + live peer mounts
# --------------------------------------------------------------------------- #
def _collect_fakes(monkeypatch, cp_ok=True, hostnames=None):
    calls = []

    def fake_docker(args, **kw):
        calls.append(list(args))
        if args[0] == "cp" and args[1].startswith(app.ATTN_CONTAINER + ":"):
            if not cp_ok:
                return _res(1, "", "no such container")
            os.makedirs(args[2], exist_ok=True)
            with open(os.path.join(args[2], "agent.log"), "w") as fh:
                fh.write("aracne run log")
            return _res(0)
        if args[0] == "cp":
            return _res(1, "", "no such container")  # peers already gone
        if args[0] == "inspect" and "{{.Config.Hostname}}" in args:
            return _res(0, (hostnames or {}).get(args[-1], "") + "\n")
        return _res(0)

    monkeypatch.setattr(app, "docker", fake_docker)
    monkeypatch.setattr(app, "viz", None)
    monkeypatch.setattr(app, "fetch_topology", lambda tid: {"topology": {"id": tid}})
    return calls


@pytest.mark.parametrize("cp_ok", [True, False], ids=["copied", "cp-fails"])
def test_collect_aracne_tree_and_live_copy(monkeypatch, cp_ok):
    _collect_fakes(monkeypatch, cp_ok=cp_ok)
    env = _env("Atk Run", {"aracne": True})
    out = app.collect_results(env)
    live = os.path.join(app.EXPERIMENTS_ROOT, "atk-run", "aracne", "agent.log")
    stored = os.path.join(out["result_dir"], "aracne", "agent.log")
    assert os.path.isfile(stored) is cp_ok
    assert os.path.isfile(live) is cp_ok  # next to the peer logs for offline tools
    assert ("aracne:" + app.ARACNE_LOG_DIR in out["collected"]) is cp_ok
    errors = _events(env["id"], "error")
    assert errors == ([] if cp_ok else ["aracne log collection failed"])


def _seed_live_peer(slug, host):
    peer = os.path.join(app.EXPERIMENTS_ROOT, slug, host)
    os.makedirs(os.path.join(peer, "slips"))
    os.makedirs(os.path.join(peer, "slips_output"))
    with open(os.path.join(peer, "slips", "slips.log"), "w") as fh:
        fh.write("SLIPS LOG")
    with open(os.path.join(peer, "slips_output", "flows.sqlite"), "w") as fh:
        fh.write("FLOWS DB")
    return peer


def _files_with(root, content):
    hits = []
    for dirpath, _dirs, files in os.walk(root):
        for f in files:
            with open(os.path.join(dirpath, f)) as fh:
                if fh.read() == content:
                    hits.append(os.path.relpath(os.path.join(dirpath, f), root))
    return hits


def test_collect_copies_live_mount_without_docker_cp(monkeypatch):
    # container named like its hostname, so the mount lookup resolves today
    calls = _collect_fakes(monkeypatch)
    live = _seed_live_peer("live", "slips-1")
    env = _env("live", peers=["slips-1"], containers=["slips-1"])
    out = app.collect_results(env)
    assert out["collected"] == [f"slips-1:live:{live}"]
    assert _files_with(out["result_dir"], "FLOWS DB") == ["slips-1/output/flows.sqlite"]
    assert _files_with(out["result_dir"], "SLIPS LOG") == ["slips-1/slips.log/slips.log"]
    assert not [c for c in calls if c[0] == "cp"]


def test_collect_finds_live_mount_named_by_hostname(monkeypatch):
    peer = "scl-topology-t-1-fed-s1"
    _collect_fakes(monkeypatch, hostnames={peer: "slips-1"})
    _seed_live_peer("named", "slips-1")
    env = _env("named", peers=[peer], containers=[peer])
    out = app.collect_results(env)
    assert _files_with(out["result_dir"], "FLOWS DB")


# --------------------------------------------------------------------------- #
# env 'delete' action (HTTP)
# --------------------------------------------------------------------------- #
@pytest.fixture()
def post():
    srv = app.ThreadingHTTPServer(("127.0.0.1", 0), app.RunnerHandler)
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    base = f"http://127.0.0.1:{srv.server_address[1]}"

    def request(path):
        req = urllib.request.Request(base + path, data=b"{}", method="POST",
                                     headers={"Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:
                return resp.status, json.loads(resp.read())
        except urllib.error.HTTPError as exc:
            return exc.code, json.loads(exc.read())

    yield request
    srv.shutdown()
    srv.server_close()


def _touch(path, text="x"):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as fh:
        fh.write(text)


def test_delete_never_collected_env_spares_legacy_config_hash_dir(post):
    owner = _env("same")  # collected under the old layout, later re-run
    legacy = os.path.join(app.RESULTS_DIR, owner["run_id"])
    _touch(os.path.join(legacy, "manifest", "experiment.json"), "owner's run")
    owner["result_dir"] = app.run_results_dir(owner)  # the rerun's own dir
    app.save_env(owner)
    idle = _env("same-idle")  # same config -> same run_id, never started
    assert idle["run_id"] == owner["run_id"]
    assert idle["result_dir"] is None and idle["started_at"] is None
    status, out = post(f"/api/envs/{idle['id']}/delete")
    assert status == 200
    assert os.path.isdir(legacy)


def test_delete_with_missing_result_dir_only_drops_the_record(post):
    gone = _env("gone", result_dir=os.path.join(app.RESULTS_DIR, "never-created"))
    other = _env("other")
    status, out = post(f"/api/envs/{gone['id']}/delete")
    assert status == 200
    assert out["deleted"] == {"env": gone["id"], "results": None, "logs": [], "kept": []}
    assert app.load_env(gone["id"]) is None
    assert app.load_env(other["id"]) is not None


def test_delete_removes_own_log_dirs_but_not_prefix_siblings(post):
    env = _env("exp", result_dir=os.path.join(app.RESULTS_DIR, "mine"))
    _touch(os.path.join(app.RESULTS_DIR, "mine", "a.txt"))
    _env("exp-2")  # a different experiment whose slug shares the prefix
    root = app.EXPERIMENTS_ROOT
    for d in ("exp", "exp.archived-20260101-000000", "exp-2",
              "exp-2.archived-20260101-000000", "expanded"):
        _touch(os.path.join(root, d, "slips-1", "w.log"))
    status, out = post(f"/api/envs/{env['id']}/delete")
    assert status == 200
    assert out["deleted"]["results"] == os.path.join(app.RESULTS_DIR, "mine")
    assert not os.path.exists(os.path.join(app.RESULTS_DIR, "mine"))
    assert sorted(out["deleted"]["logs"]) == sorted(
        os.path.join(root, d) for d in ("exp", "exp.archived-20260101-000000"))
    assert sorted(os.listdir(root)) == ["exp-2", "exp-2.archived-20260101-000000",
                                        "expanded"]


def test_delete_keeps_logs_of_names_that_slugify_alike(post):
    a = _env("Run A")
    _env("run_a")  # different name, same log slug 'run-a'
    _touch(os.path.join(app.EXPERIMENTS_ROOT, "run-a", "slips-1", "w.log"))
    status, out = post(f"/api/envs/{a['id']}/delete")
    assert status == 200
    assert out["deleted"]["logs"] == []
    assert any("name shared with 1 env" in k for k in out["deleted"]["kept"])
    assert os.path.isdir(os.path.join(app.EXPERIMENTS_ROOT, "run-a"))


def test_delete_refused_while_run_thread_active(post, monkeypatch):
    env = _env("busy", result_dir=os.path.join(app.RESULTS_DIR, "busy"))
    _touch(os.path.join(app.RESULTS_DIR, "busy", "r.txt"))
    _touch(os.path.join(app.EXPERIMENTS_ROOT, "busy", "slips-1", "w.log"))
    monkeypatch.setitem(app.ACTIVE, env["id"], {"stop": threading.Event(), "thread": None})
    status, out = post(f"/api/envs/{env['id']}/delete")
    assert status == 409
    assert app.load_env(env["id"]) is not None
    assert os.path.isfile(os.path.join(app.RESULTS_DIR, "busy", "r.txt"))
    assert os.path.isdir(os.path.join(app.EXPERIMENTS_ROOT, "busy"))


# --------------------------------------------------------------------------- #
# normalize_experiment_def + preset catalog
# --------------------------------------------------------------------------- #
def test_normalize_numeric_coercions():
    d = app.normalize_experiment_def({"attack_minutes": 0, "monitor_minutes": -2,
                                      "action_limit": 0, "aracne_delay": None})
    assert d["attack_minutes"] == 1  # an attack phase is never skipped
    assert d["monitor_minutes"] == 0
    assert d["action_limit"] == 1
    assert d["aracne_delay"] == 0
    assert app.normalize_experiment_def({"attack_minutes": "-5"})["attack_minutes"] == 1
    assert app.normalize_experiment_def({"action_limit": "many"})["action_limit"] == 100


FLAG_DEFAULTS = {"aracne": False, "freeze_on_finish": True, "collect_on_finish": True,
                 "archive_on_finish": False, "plots_on_finish": True,
                 "stop_on_finish": True, "remove_on_finish": False,
                 "slips_blocking": False}


@pytest.mark.parametrize("raw", [True, False, "true", "FALSE", " True ", "false"])
def test_flags_accept_bools_and_true_false_strings(raw):
    want = raw if isinstance(raw, bool) else raw.strip().lower() == "true"
    d = app.normalize_experiment_def({k: raw for k in FLAG_DEFAULTS})
    assert {k: d[k] for k in FLAG_DEFAULTS} == {k: want for k in FLAG_DEFAULTS}


@pytest.mark.parametrize("raw", [None, "", "no", "0", "1", 0, 1, [], {"x": 1}],
                         ids=repr)
def test_flags_fall_back_to_default_on_anything_else(raw):
    # bool("false") / bool("no") / bool(1) used to switch e.g. aracne ON
    d = app.normalize_experiment_def({k: raw for k in FLAG_DEFAULTS})
    assert {k: d[k] for k in FLAG_DEFAULTS} == FLAG_DEFAULTS


def test_two_valued_preset_keeps_explicit_finetune_off():
    ok, err = app.upsert_preset({"id": "both", "model_class": ["simple_mlp"],
                                 "merge_rule": ["average"], "balancing": ["none"],
                                 "finetune": [True, False]})
    assert ok, err

    def ft(value):
        return app.normalize_experiment_def({"fl_preset": "both",
                                             "fl_finetune": value})["fl_finetune"]

    assert ft(False) is False  # in-set False must not collapse to the first entry
    assert ft(True) is True
    assert ft(None) is True    # missing -> first allowed
    assert ft(0) is True       # 0 == False but is not a bool
    # per-axis path: a non-bool means "keep baked", never a truthy guess
    assert app.normalize_experiment_def({"fl_finetune": "no"})["fl_finetune"] == ""


def test_stale_catalog_drops_invalid_presets_and_unknown_preset_runs_per_axis():
    keep = {"id": "keep", "model_class": ["simple_mlp"], "merge_rule": ["average"],
            "balancing": ["none"], "finetune": [True]}
    stale = dict(keep, id="robust", merge_rule=["byzantine"])
    mixed = dict(keep, id="mixed", merge_rule=["mean_with_closest", "byzantine"])
    os.makedirs(app.DATA_DIR, exist_ok=True)
    with open(app.PRESETS_PATH, "w") as fh:
        json.dump([keep, stale, "fedavg", mixed], fh)
    assert [p["id"] for p in app.load_presets()] == ["keep"]
    assert app.fl_preset_by_id("fedavg") is None  # a valid file is never reseeded
    d = app.normalize_experiment_def({"fl_preset": "robust", "fl_merge_rule": "byzantine",
                                      "fl_model_class": "simple_mlp"})
    assert (d["fl_preset"], d["fl_merge_rule"], d["fl_model_class"]) == \
        ("", "", "simple_mlp")


@pytest.mark.parametrize("content", ["{not json", '{"presets": "oops"}'],
                         ids=["corrupt", "wrong-shape"])
def test_unusable_catalog_file_is_reseeded(content):
    os.makedirs(app.DATA_DIR, exist_ok=True)
    with open(app.PRESETS_PATH, "w") as fh:
        fh.write(content)
    want = [p["id"] for p in app.FL_PRESETS_DEFAULT]
    assert [p["id"] for p in app.load_presets()] == want
    with open(app.PRESETS_PATH) as fh:
        assert [p["id"] for p in json.load(fh)] == want


# --------------------------------------------------------------------------- #
# _apply_fl_overrides: the generated patch, executed on rendered yaml
# --------------------------------------------------------------------------- #
BASE_CFG = {
    "parameters": {"time_window_width": 7200},
    "detection": {"risk_accumulated_threat_level": 5,
                  "evidence_detection_threshold": 0.2},
    "modules": {"disable": ["template", "rnn_cc_detection"]},
    "federated_network_module": {"time_window_width": 300, "train_from_scratch": True,
                                 "model_class": "random_projection_mlp",
                                 "merge_rule": "average", "finetune_head": True,
                                 "label_finalize_delay_windows": 2},
    "anomaly_detection_https": {"training_hours": 2},
}


def _render(cfg):
    # same dump as the topology plugin's render_configs.py
    return "# GENERATED\n" + yaml.safe_dump(cfg, sort_keys=False,
                                            default_flow_style=False, indent=2)


def _patch_peers(monkeypatch, tmp_path, exp, cfg=BASE_CFG, peers=("slips-a",), fail=()):
    """_apply_fl_overrides with a docker fake that runs the generated patch
    against per-peer copies of the rendered config files."""
    calls, events, dirs = [], [], {}
    for p in peers:
        d = tmp_path / "cfg" / p
        d.mkdir(parents=True)
        for f in ("slips_p2p.yaml", "slips_p2p_strong.yaml"):
            (d / f).write_text(_render(cfg))
        dirs[p] = d

    def fake_docker(args, **kw):
        calls.append(list(args))
        if args[0] == "exec" and args[2] == "python3":
            if args[1] in fail:
                return _res(126, "", "python3: not found")
            script = args[4]
            assert script.count(SLIPS_CFG) == 1
            r = subprocess.run([sys.executable, "-c",
                                script.replace(SLIPS_CFG, str(dirs[args[1]]))],
                               capture_output=True, text=True, timeout=30)
            return _res(r.returncode, r.stdout, r.stderr)
        return _res(0)

    monkeypatch.setattr(app, "docker", fake_docker)
    monkeypatch.setattr(app, "_slips_peer_containers", lambda env: list(peers))
    monkeypatch.setattr(app, "_record_event",
                        lambda env, t, m, peer=None: events.append((t, m)))
    monkeypatch.setattr(app.time, "sleep", lambda s: None)
    app._apply_fl_overrides({"experiment_def": app.normalize_experiment_def(exp)})
    texts = {p: {f.name: f.read_text() for f in sorted(d.glob("*.yaml"))}
             for p, d in dirs.items()}
    return texts, calls, events


def _with(**sections):
    cfg = copy.deepcopy(BASE_CFG)
    for section, kv in sections.items():
        cfg[section].update(kv)
    return cfg


@pytest.mark.parametrize("exp,expected", [
    ({"fl_preset": "fedavg", "fl_model_class": "simple_mlp",
      "fl_balancing": "undersample", "slips_alert_threshold": 2.5,
      "slips_yaml_overrides": {
          "federated_network_module": {"label_finalize_delay_windows": 0},
          "anomaly_detection_https": {"training_hours": 1, "x_mode": "fast"}}},
     _with(federated_network_module={"model_class": "simple_mlp",
                                     "merge_rule": "average",
                                     "balancing": "undersample",  # inserted
                                     "finetune_head": False,
                                     "label_finalize_delay_windows": 0},
           detection={"risk_accumulated_threat_level": 2.5},
           anomaly_detection_https={"training_hours": 1, "x_mode": "fast"})),
    # a single axis touches only that key; everything else stays baked
    ({"fl_model_class": "random_projection_two_layer"},
     _with(federated_network_module={"model_class": "random_projection_two_layer"})),
    # the ReLU-on-projection model reaches the peers (not coerced to default)
    ({"fl_model_class": "random_projection_relu_mlp"},
     _with(federated_network_module={"model_class": "random_projection_relu_mlp"})),
], ids=["preset+K+threshold", "model-only", "relu-model"])
def test_generated_patch_rewrites_rendered_yaml_exactly(monkeypatch, tmp_path, exp, expected):
    texts, calls, events = _patch_peers(monkeypatch, tmp_path, exp)
    for name, text in texts["slips-a"].items():
        assert yaml.safe_load(text) == expected, name
        # replaced in place, never appended as a shadowing duplicate key
        for key in ("label_finalize_delay_windows", "model_class", "finetune_head"):
            assert text.count(f"  {key}:") == 1, (name, key)
    assert ["restart", "slips-a"] in calls
    assert [t for t, _ in events] == ["fed_config"]


def test_missing_threshold_key_is_an_error_but_other_keys_still_apply(monkeypatch, tmp_path):
    cfg = copy.deepcopy(BASE_CFG)
    del cfg["detection"]["risk_accumulated_threat_level"]
    texts, calls, events = _patch_peers(
        monkeypatch, tmp_path, {"slips_alert_threshold": 3, "fl_merge_rule": "proximity"},
        cfg=cfg)
    for text in texts["slips-a"].values():
        loaded = yaml.safe_load(text)
        assert loaded["federated_network_module"]["merge_rule"] == "proximity"
        assert "risk_accumulated_threat_level" not in text  # never inserted blindly
    assert any(t == "error" and "risk_accumulated_threat_level not found" in m
               for t, m in events)
    assert ["restart", "slips-a"] in calls


def test_patch_failure_on_one_peer_is_reported_and_only_patched_peers_restart(
        monkeypatch, tmp_path):
    texts, calls, events = _patch_peers(
        monkeypatch, tmp_path, {"fl_merge_rule": "distance_weighted"},
        peers=("slips-a", "slips-b"), fail=("slips-b",))
    assert [c for c in calls if c[0] == "restart"] == [["restart", "slips-a"]]
    assert any(t == "error" and "slips-b" in m for t, m in events)
    summary = [m for t, m in events if t == "fed_config"]
    assert len(summary) == 1 and summary[0].endswith("restarted: slips-a")
    assert yaml.safe_load(texts["slips-a"]["slips_p2p.yaml"])[
        "federated_network_module"]["merge_rule"] == "distance_weighted"


def test_yaml_override_for_missing_section_is_reported(monkeypatch, tmp_path):
    _texts, _calls, events = _patch_peers(
        monkeypatch, tmp_path,
        {"slips_yaml_overrides": {"federated_netwrok_module":
                                  {"label_finalize_delay_windows": 0}}})
    assert any(t == "error" and "federated_netwrok_module" in m for t, m in events)
    summary = [m for t, m in events if t == "fed_config"]
    assert len(summary) == 1 and "yaml_overrides=0 keys written" in summary[0]


def test_yaml_override_large_int_is_written_exactly():
    out = app._normalize_yaml_overrides({"federated_network_module": {"seed": 1234567}})
    written = out["federated_network_module"]["seed"]
    # the value as the peer's yaml loader will read it back
    assert yaml.safe_load(f"seed: {written}") == {"seed": 1234567}


@pytest.mark.parametrize("val", [0.1, 1e-05, 123456.789, 1e+20, -2.5e-07, 3.0])
def test_yaml_override_float_round_trips_as_float(val):
    out = app._normalize_yaml_overrides({"s": {"k": val}})
    back = yaml.safe_load(f"k: {out['s']['k']}")["k"]
    assert isinstance(back, float) and back == val


# --------------------------------------------------------------------------- #
# peer whitelist + GT IP rules: shell payloads executed locally
# --------------------------------------------------------------------------- #
def test_peer_whitelist_is_idempotent_and_failed_peer_not_restarted(monkeypatch, tmp_path):
    calls, events = [], []

    def fake_docker(args, **kw):
        calls.append(list(args))
        if args[:2] == ["exec", "slips-b"] and app.WHITELIST_FILE in args[-1]:
            return _res(1, "", "read-only file system")
        return _res(0)

    addrs = {"slips-a": {"lan": "10.77.1.1", "bridge": "172.17.0.2"},
             "slips-b": {"lan": "10.77.1.12", app.ATTACK_NET: "192.168.99.2"}}
    monkeypatch.setattr(app, "docker", fake_docker)
    monkeypatch.setattr(app, "_slips_peer_containers", lambda env: ["slips-a", "slips-b"])
    monkeypatch.setattr(app, "container_addresses", lambda c: addrs[c])
    monkeypatch.setattr(app, "_record_event",
                        lambda env, t, m, peer=None: events.append((t, m)))
    monkeypatch.setattr(app.time, "sleep", lambda s: None)
    app._apply_peer_whitelist({"experiment_def": {}})

    script = next(c[-1] for c in calls if c[:2] == ["exec", "slips-a"])
    assert "172.17.0.2" not in script and "192.168.99.2" not in script
    wl = tmp_path / "whitelist.conf"
    wl.write_text("# header\nip,10.77.1.12,src,alerts\nip,10.77.1.123,src,alerts\n")
    local = script.replace(app.WHITELIST_FILE, str(wl))
    assert "/opt/" not in local  # never run against a host path
    for _ in range(2):  # re-applying must not duplicate entries
        subprocess.run(["sh", "-c", local], check=True, timeout=10)
    lines = wl.read_text().splitlines()
    assert lines.count("ip,10.77.1.1,src,alerts") == 1
    assert lines.count("ip,10.77.1.12,src,alerts") == 1
    assert lines[0] == "# header" and "ip,10.77.1.123,src,alerts" in lines
    assert [c for c in calls if c[0] == "restart"] == [["restart", "slips-a"]]
    assert any(t == "error" and "slips-b" in m for t, m in events)
    assert any(t == "peer_whitelist" and "x 1 peers" in m for t, m in events)


def test_gt_ip_file_is_replaced_exactly_and_only_on_slips_peers(monkeypatch, tmp_path):
    calls = []
    hosts = {"c-1": "slips-1", "c-2": "router", "c-3": ""}

    def fake_docker(args, **kw):
        calls.append(list(args))
        if args[0] == "inspect":
            return _res(0, hosts[args[-1]] + "\n")
        return _res(0)

    monkeypatch.setattr(app, "docker", fake_docker)
    monkeypatch.setattr(app, "_record_event", lambda *a, **k: None)
    app.inject_malicious_ip_rules({"peers": ["c-1", "c-2", "c-3"]},
                                  ["10.0.0.5", "fd00::5"])
    writes = [c for c in calls if c[0] == "exec"]
    assert [c[1] for c in writes] == ["c-1"]
    gt = tmp_path / "simulated_attackers.txt"
    gt.write_text("10.9.9.9\n")  # a previous run's attacker must not linger
    local = writes[0][-1].replace(GT_FILE, str(gt))
    assert "/opt/" not in local  # never run against a host path
    subprocess.run(["sh", "-c", local], check=True, timeout=10)
    assert gt.read_text() == "10.0.0.5\nfd00::5\n"


def test_resolve_malicious_ips_pivot_and_static_attackers_without_control_nets(monkeypatch):
    topology = {"topology": {"id": "t-1", "networks": [{"id": "lan", "hosts": [
        {"id": "atk", "name": "nmap", "profile": {"role": "attacker"}},
        {"id": "gone", "name": "nmap2", "profile": {"role": "attacker"}},  # not deployed
        {"id": "s1", "name": "slips-1", "profile": {}},
    ]}]}}
    addrs = {
        "pv": {"lan": "10.0.0.9", "dmz": "10.1.0.9", app.ATTACK_NET: "192.168.99.3",
               "playground-net": "172.20.0.5", "bridge": "172.17.0.2"},
        "scl-topology-t-1-lan-atk": {"lan": "10.0.0.10"},
    }
    monkeypatch.setattr(app, "container_addresses", lambda c: addrs.get(c, {"lan": "10.0.0.99"}))
    env = {"pivot": "pv", "containers": ["pv", "scl-topology-t-1-lan-atk",
                                         "scl-topology-t-1-lan-s1"]}
    # every sim-net IP of the pivot + the deployed static attacker, control
    # nets skipped; the benign host and the undeployed attacker (both would
    # resolve to 10.0.0.99) never become GT
    assert app.resolve_malicious_ips(env, topology) == ["10.0.0.10", "10.0.0.9", "10.1.0.9"]
    # no pivot: the static attackers alone still label
    assert app.resolve_malicious_ips(dict(env, pivot=None), topology) == ["10.0.0.10"]
    assert app.resolve_malicious_ips({"pivot": None, "containers": []}, topology) == []


# --------------------------------------------------------------------------- #
# status_of
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("started_at,want", [
    ("not-a-date", None),
    ("2026-01-01T00:00:00", None),  # naive: never crash the env listing
    (lambda: (datetime.now(timezone.utc) - timedelta(hours=1)).isoformat(), 3600),
], ids=["garbage", "naive", "aware"])
def test_status_elapsed_seconds(started_at, want):
    env = app._default_env("e-1", "n", "t-1", "Lab", {})
    env["started_at"] = started_at() if callable(started_at) else started_at
    elapsed = app.status_of(env)["elapsed_seconds"]
    if want is None:
        assert elapsed is None
    else:
        assert want - 1 <= elapsed < want + 60


# --------------------------------------------------------------------------- #
# aracne liveness: no self-matching pgrep; a clean exit is not restarted
# --------------------------------------------------------------------------- #
def test_aracne_liveness_check_never_matches_itself(monkeypatch):
    import re
    calls = []
    monkeypatch.setattr(app, "docker",
                        lambda args, **kw: calls.append(args) or _res(0, "no\n"))
    assert app._aracne_running() is False
    check = calls[0][-1]  # the `sh -c` string pgrep scans as its own cmdline
    pattern = re.search(r'pgrep -f "([^"]+)"', check).group(1)
    assert not re.search(pattern, check)
    assert re.search(pattern, "python -m aracne -c /opt/aracne/config_run.yaml")


def test_start_aracne_records_exit_and_drops_flag_on_clean_exit(monkeypatch):
    calls = []
    monkeypatch.setattr(app, "docker", lambda args, **kw: calls.append(args) or _res(0))
    monkeypatch.setattr(app, "_write_aracne_run_config", lambda env, limit: "/cfg.yaml")
    app.start_aracne({"id": "x", "experiment_def": {"aracne": True}})
    arm = next(c for c in calls if "/tmp/aracne_active" in c[-1] and "touch" in c[-1])
    assert f"rm -f {app.ARACNE_EXIT}" in arm[-1]  # a stale exit code never counts
    run = next(c for c in calls if c[:2] == ["exec", "-d"])[-1]
    assert "exec python" not in run  # the wrapper must outlive aracne
    assert f"echo $rc > {app.ARACNE_EXIT}" in run
    assert '[ "$rc" = 0 ] && rm -f /tmp/aracne_active' in run


def test_monitor_does_not_restart_a_cleanly_finished_aracne(monkeypatch):
    monkeypatch.setattr(app, "_aracne_finished", lambda: True)
    T, F = True, False
    env, starts = _drive_monitor(monkeypatch, [T, F, F, F, F])
    assert starts == []
    assert any("finished" in m for m in _events(env["id"], "aracne_done"))
    assert not _events(env["id"], "error")


@pytest.mark.parametrize("out,expect", [("0\n", True), ("1\n", False), ("", False)])
def test_aracne_finished_reads_the_recorded_exit_code(monkeypatch, out, expect):
    monkeypatch.setattr(app, "docker", lambda args, **kw: _res(0 if out else 1, out))
    assert app._aracne_finished() is expect


def test_attacker_cron_watchdog_cannot_match_itself():
    import re
    path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                        "aracne", "attacker-entrypoint.sh")
    text = open(path).read()
    cron = next(l for l in text.splitlines() if "/etc/cron.d/aracne-watchdog" in l
                and l.startswith("echo"))
    assert "python -m aracne" not in cron  # the cron job's own cmdline
    script = text.split("<<'WATCHDOG'", 1)[1].split("WATCHDOG", 1)[0]
    pattern = re.search(r'pgrep -f "([^"]+)"', script).group(1)
    assert not re.search(pattern, cron)
    assert re.search(pattern, "python -m aracne -c /opt/aracne/config_run.yaml")
    assert 'rm -f /tmp/aracne_active' in script
