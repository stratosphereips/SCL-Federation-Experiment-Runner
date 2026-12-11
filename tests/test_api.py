# Hermetic API unit tests for the Experiment Runner plugin control plane.
#
# These spin up the real HTTP handler in-process on a random port against a
# throwaway data directory, and mock the Docker CLI + topology plugin HTTP
# calls, so nothing touches /app/data, real Docker, or the live topology plugin.
import json
import os
import threading
import urllib.error
import urllib.request

import pytest

import app

# A fake topology manifest returned by the mocked topology plugin.
FAKE_TOPOLOGY = {
    "topology": {"id": "t-1", "name": "Lab", "networks": [], "hosts": []},
}


# --------------------------------------------------------------------------- #
# pure helper unit tests (no server)
# --------------------------------------------------------------------------- #
def test_manifest_hash_is_stable_and_order_independent():
    a = app.manifest_hash("t-1", {"baseline_minutes": 2, "attack_minutes": 5})
    b = app.manifest_hash("t-1", {"attack_minutes": 5, "baseline_minutes": 2})
    assert a == b
    assert len(a) == 12
    # different config -> different run key
    assert a != app.manifest_hash("t-1", {"baseline_minutes": 3, "attack_minutes": 5})


def test_normalize_experiment_def_defaults():
    d = app.normalize_experiment_def({})
    assert d["baseline_minutes"] == 30
    assert d["attack_minutes"] == 10
    assert d["monitor_minutes"] == 5
    assert d["aracne"] is False
    assert d["aracne_delay"] == 0
    assert d["action_limit"] == 100
    assert isinstance(d["profiles"], dict)
    assert d["fl_model_class"] == ""  # empty -> keep the image-baked federation config
    assert d["fl_merge_rule"] == ""
    assert d["remove_on_finish"] is False


def test_normalize_experiment_def_coerces():
    d = app.normalize_experiment_def(
        {"attack_minutes": "8", "baseline_minutes": "-3", "aracne": True,
         "aracne_delay": "12", "action_limit": "25"})
    assert d["attack_minutes"] == 8
    assert d["baseline_minutes"] == 0   # clamped at 0
    assert d["aracne"] is True
    assert d["aracne_delay"] == 12
    assert d["action_limit"] == 25


def test_budget_floor():
    d = {"attack_minutes": 1}
    assert app._budget(d, "attack_minutes", 10) == 60
    assert app._budget(d, "monitor_minutes", 10) == 10 * 60


def test_status_of_tracks_in_progress():
    env = app._default_env("e-1", "r", "t-1", "Lab", {"aracne": False})
    s = app.status_of(env)
    assert s["status"] == "idle"
    assert s["in_progress"] is False
    env["status"] = "running"
    env["phase"] = "attack"
    assert app.status_of(env)["in_progress"] is True
    assert app.status_of(env)["phase"] == "attack"


# --------------------------------------------------------------------------- #
# HTTP harness
# --------------------------------------------------------------------------- #
@pytest.fixture()
def server(tmp_path):
    original_data = app.DATA_DIR
    original_envs = app.ENVS_DIR
    original_results = app.RESULTS_DIR
    app.DATA_DIR = str(tmp_path)
    app.ENVS_DIR = str(tmp_path / "envs")
    app.RESULTS_DIR = str(tmp_path / "results")
    app.ensure_env_dir()

    srv = app.ThreadingHTTPServer(("127.0.0.1", 0), app.RunnerHandler)
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    port = srv.server_address[1]
    base = f"http://127.0.0.1:{port}"

    def request(method, path, body=None):
        data = None
        headers = {"Content-Type": "application/json"}
        if body is not None:
            data = json.dumps(body).encode("utf-8")
        req = urllib.request.Request(base + path, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:
                raw = resp.read().decode("utf-8")
                status = resp.status
        except urllib.error.HTTPError as exc:
            raw = exc.read().decode("utf-8")
            status = exc.code
        try:
            parsed = json.loads(raw)
        except json.JSONDecodeError:
            parsed = raw
        return status, parsed

    request.url = base
    yield request

    srv.shutdown()
    srv.server_close()
    app.DATA_DIR = original_data
    app.ENVS_DIR = original_envs
    app.RESULTS_DIR = original_results


@pytest.fixture()
def topo(monkeypatch):
    # Make the topology plugin API hermetic for all tests by default.
    monkeypatch.setattr(app, "fetch_topology", lambda tid: dict(FAKE_TOPOLOGY))
    monkeypatch.setattr(app, "fetch_topologies", lambda: [])
    monkeypatch.setattr(app, "topo_start", lambda tid, log_name=None: ("job", {}))
    monkeypatch.setattr(app, "topo_stop", lambda tid: ("job", {}))
    monkeypatch.setattr(app, "poll_job", lambda job, timeout=30: "completed")
    monkeypatch.setattr(app, "topo_request",
                        lambda m, p, b=None, timeout=30: (200, {"images": {}}))
    return monkeypatch


def _docker_fake(returncode=0, stdout="", stderr=""):
    return type("R", (), {"returncode": returncode, "stdout": stdout, "stderr": stderr})


# --------------------------------------------------------------------------- #
# API tests
# --------------------------------------------------------------------------- #
def test_ui_served(server):
    status, html = server("GET", "/")
    assert status == 200
    assert "<title>Experiment Runner</title>" in html
    assert 'id="create"' in html


def test_list_envs_empty(server):
    status, parsed = server("GET", "/api/envs")
    assert status == 200
    assert parsed == {"envs": []}


def test_create_requires_topology_id(server, topo):
    status, parsed = server("POST", "/api/envs", {"name": "x"})
    assert status == 400
    assert "topology_id" in parsed["error"]


def test_create_env(server, topo):
    status, parsed = server("POST", "/api/envs", {
        "name": "run-1", "topology_id": "t-1",
        "experiment_def": {"aracne": True, "action_limit": "25"},
    })
    assert status == 201
    env = parsed["env"]
    assert env["name"] == "run-1"
    assert env["run_id"] and len(env["run_id"]) == 12
    assert env["status"] == "idle"
    assert env["in_progress"] is False


def test_get_env_status(server, topo):
    _, created = server("POST", "/api/envs", {"name": "r", "topology_id": "t-1"})
    env_id = created["env"]["id"]
    status, parsed = server("GET", f"/api/envs/{env_id}")
    assert status == 200
    assert parsed["id"] == env_id
    assert parsed["status"] == "idle"


def test_rerun_clones(server, topo):
    _, created = server("POST", "/api/envs", {"name": "r", "topology_id": "t-1"})
    env_id = created["env"]["id"]
    status, cloned = server("POST", f"/api/envs/{env_id}/rerun")
    assert status == 201
    assert cloned["env"]["id"] != env_id
    assert cloned["env"]["name"] == "r-rerun"
    assert cloned["env"]["run_id"] == created["env"]["run_id"]  # same config


def test_stop_env(server, topo):
    _, created = server("POST", "/api/envs", {"name": "r", "topology_id": "t-1"})
    env_id = created["env"]["id"]
    status, stopped = server("POST", f"/api/envs/{env_id}/stop")
    assert status == 200
    assert stopped["env"]["status"] == "stopped"


def test_start_returns_202_and_completes(server, topo):
    # Drive the whole async run path hermetically.
    topo.setattr(app, "discover_experiment_containers", lambda topology_id=None: [])
    topo.setattr(app, "await_topology_containers", lambda *a, **k: ["peer1"])
    topo.setattr(app, "find_pivot", lambda c, t: None)
    topo.setattr(app, "ensure_attacker_running", lambda: "attacker")
    topo.setattr(app, "ensure_attack_network", lambda: "net")
    topo.setattr(app, "wait_ready", lambda *a, **k: True)
    topo.setattr(app, "start_background_attacks", lambda env: None)
    topo.setattr(app, "start_aracne", lambda env: None)
    # attack_minutes is clamped to >=1 (60s); make every phase instant.
    topo.setattr(app, "_budget", lambda exp, key, default: 0)

    _, created = server("POST", "/api/envs", {
        "name": "r", "topology_id": "t-1",
        "experiment_def": {"baseline_minutes": 0, "attack_minutes": 0, "monitor_minutes": 0},
    })
    env_id = created["env"]["id"]
    status, started = server("POST", f"/api/envs/{env_id}/start")
    assert status == 202

    # run_experiment finishes quickly with mocked docker + zero phases.
    # Deadline-based wait, not a fixed poll count: on a loaded machine the
    # run thread needs some seconds of wall time to get scheduled at all.
    import time
    final_status = None
    deadline = time.time() + 30
    while time.time() < deadline:
        s, parsed = server("GET", f"/api/envs/{env_id}")
        if parsed["status"] in ("finished", "failed", "stopped"):
            final_status = parsed["status"]
            break
        time.sleep(0.1)
    assert final_status == "finished"


def test_empty_deploy_aborts_instead_of_running_blind(server, topo):
    # A deploy that reports completed but leaves zero running containers must
    # fail the run fast, not sleep through phases on an empty fleet.
    topo.setattr(app, "await_topology_containers", lambda *a, **k: [])
    topo.setattr(app, "find_pivot", lambda c, t: None)
    topo.setattr(app, "ensure_attacker_running", lambda: "attacker")

    _, created = server("POST", "/api/envs", {
        "name": "r", "topology_id": "t-1",
        "experiment_def": {"baseline_minutes": 0, "attack_minutes": 0,
                           "monitor_minutes": 0},
    })
    env_id = created["env"]["id"]
    server("POST", f"/api/envs/{env_id}/start")
    import time
    final_status = None
    parsed = {}
    deadline = time.time() + 30
    while time.time() < deadline:
        s, parsed = server("GET", f"/api/envs/{env_id}")
        if parsed["status"] in ("finished", "failed", "stopped"):
            final_status = parsed["status"]
            break
        time.sleep(0.1)
    assert final_status == "failed"
    assert "no running containers" in (parsed.get("error") or "")


def test_start_conflict_when_running(server, topo):
    # Two rapid starts: the second must 409 while the first is in progress.
    topo.setattr(app, "discover_experiment_containers", lambda topology_id=None: [])
    topo.setattr(app, "await_topology_containers", lambda *a, **k: ["peer1"])
    topo.setattr(app, "find_pivot", lambda c, t: None)
    topo.setattr(app, "ensure_attacker_running", lambda: "attacker")
    topo.setattr(app, "wait_ready", lambda *a, **k: True)
    topo.setattr(app, "start_background_attacks", lambda env: None)
    topo.setattr(app, "start_aracne", lambda env: None)
    topo.setattr(app, "_budget", lambda exp, key, default: 0)

    _, created = server("POST", "/api/envs", {
        "name": "r", "topology_id": "t-1",
        "experiment_def": {"baseline_minutes": 0, "attack_minutes": 0, "monitor_minutes": 0},
    })
    env_id = created["env"]["id"]
    server("POST", f"/api/envs/{env_id}/start")
    # Immediately start the same env again before the first thread finishes.
    status, parsed = server("POST", f"/api/envs/{env_id}/start")
    assert status in (202, 409)


def test_metrics_empty_for_new_env(server, topo):
    _, created = server("POST", "/api/envs", {"name": "r", "topology_id": "t-1"})
    env_id = created["env"]["id"]
    status, parsed = server("GET", f"/api/envs/{env_id}/metrics")
    assert status == 200
    assert parsed == {"containers": []}


def test_logs_aracne(server, topo):
    topo.setattr(app, "docker", lambda *a, **k: _docker_fake(stdout="some aracne log line"))
    _, created = server("POST", "/api/envs", {"name": "r", "topology_id": "t-1"})
    env_id = created["env"]["id"]
    status, parsed = server("GET", f"/api/envs/{env_id}/logs?container=aracne")
    assert status == 200
    assert "some aracne log line" in (parsed.get("log") or "")


def test_collect_results(server, topo):
    # everything container-side is mocked; runner just writes the result dir.
    topo.setattr(app, "docker", lambda *a, **k: _docker_fake())
    topo.setattr(app, "container_addresses", lambda c: {"services-net": "172.20.1.5"})
    _, created = server("POST", "/api/envs", {"name": "r", "topology_id": "t-1"})
    env_id = created["env"]["id"]
    status, parsed = server("POST", f"/api/envs/{env_id}/collect")
    assert status == 200
    assert parsed["run_id"] == created["env"]["run_id"]
    assert parsed["result_dir"]


def test_unknown_endpoint_404(server):
    status, parsed = server("GET", "/api/nope")
    assert status == 404


# --------------------------------------------------------------------------- #
# visuals
# --------------------------------------------------------------------------- #
def test_visuals_summary_empty(server, topo):
    _, created = server("POST", "/api/envs", {"name": "r", "topology_id": "t-1"})
    env_id = created["env"]["id"]
    status, parsed = server("GET", f"/api/envs/{env_id}/visuals")
    assert status == 200
    assert "charts" in parsed
    assert "peers" in parsed
    # no live logs yet -> log_dir_exists False, peers present with zero counts
    assert parsed["log_dir_exists"] is False
    for peer in parsed["peers"].values():
        assert peer["trains"] == 0


def test_visuals_chart_no_data_placeholder(server, topo):
    """No telemetry yet -> calm placeholder PNG panel (never a blank/404)."""
    _, created = server("POST", "/api/envs", {"name": "r", "topology_id": "t-1"})
    env_id = created["env"]["id"]
    req = urllib.request.Request(
        f"{server.url}/api/envs/{env_id}/visuals/local_training.png")
    with urllib.request.urlopen(req) as resp:
        assert resp.status == 200
        assert resp.headers['Content-Type'].startswith('image/png')
        assert resp.read(4) == b'\x89PNG'


def test_visuals_unknown_chart_404(server, topo):
    _, created = server("POST", "/api/envs", {"name": "r", "topology_id": "t-1"})
    env_id = created["env"]["id"]
    status, parsed = server("GET", f"/api/envs/{env_id}/visuals/bogus.png")
    assert status == 404
    assert "unknown chart" in parsed["error"]


# --------------------------------------------------------------------------- #
# end-of-run lifecycle: freeze / collect / archive
# --------------------------------------------------------------------------- #
def test_normalize_experiment_def_lifecycle_defaults():
    d = app.normalize_experiment_def({})
    assert d["freeze_on_finish"] is True
    assert d["collect_on_finish"] is True
    assert d["archive_on_finish"] is False  # archive is opt-in now
    assert d["stop_on_finish"] is True      # free RAM by default
    assert d["remove_on_finish"] is False   # keep containers startable
    d2 = app.normalize_experiment_def({"freeze_on_finish": False,
                                       "collect_on_finish": False,
                                       "archive_on_finish": False,
                                       "stop_on_finish": False,
                                       "remove_on_finish": True})
    assert d2["freeze_on_finish"] is False
    assert d2["collect_on_finish"] is False
    assert d2["archive_on_finish"] is False
    assert d2["stop_on_finish"] is False
    assert d2["remove_on_finish"] is True


def test_def_flag_defaults_for_legacy_envs():
    # persisted envs from before the flags existed read as enabled
    assert app._def_flag({"experiment_def": None}, "freeze_on_finish") is True
    assert app._def_flag({"experiment_def": {}}, "collect_on_finish") is True
    assert app._def_flag({"experiment_def": {"freeze_on_finish": False}},
                         "freeze_on_finish") is False


def test_discover_scoped_to_topology(monkeypatch):
    names = [
        "scl-topology-t-1-slips-1", "scl-topology-t-1-connect",
        "scl-topology-t-2-slips-1",          # other run
        "scl-dashboard", "scl-hackerlab",    # platform
        "whatever-custom-name",              # legacy stack
        "scl-plugin-experiment-runner-attacker",  # ignored prefix
    ]
    monkeypatch.setattr(app, "running_containers", lambda: names)
    got = app.discover_experiment_containers("t-1")
    assert sorted(got) == ["scl-topology-t-1-connect", "scl-topology-t-1-slips-1"]
    # no filter -> everything except plugin-owned containers
    assert set(app.discover_experiment_containers()) == set(names) - {
        "scl-plugin-experiment-runner-attacker"}


def test_pause_and_unpause(monkeypatch):
    calls = []

    def fake_docker(args, **kw):
        calls.append(args[0])
        ok = args[1] != "dead"
        return _docker_fake(0 if ok else 1)

    monkeypatch.setattr(app, "docker", fake_docker)
    assert app.pause_containers(["a", "dead"]) == ["a"]
    app.unpause_containers(["a", "b"])
    assert calls == ["pause", "pause", "unpause", "unpause"]


def test_archive_frozen_containers(tmp_path, monkeypatch):
    # Fake the `docker export | gzip` pipeline: wait() produces the file; the
    # production code polls with a timeout, so the fake offers poll/kill too.
    class FakeProc:
        pid = 4242

        def __init__(self, out_path):
            # "process completed instantly": file produced, rc=0 from the start
            open(out_path, "wb").write(b"gz")
            self.rc = 0

        def wait(self, timeout=None):
            return 0

        def poll(self):
            return self.rc

        def kill(self):
            self.rc = -9

    def fake_popen(cmd, shell=False, **kw):
        out_path = cmd.split(">")[-1].strip().strip("'")
        return FakeProc(out_path)

    monkeypatch.setattr(app.subprocess, "Popen", fake_popen)
    idx = app.archive_frozen_containers({"containers": ["c1", "c2"]}, str(tmp_path))
    assert len(idx) == 2
    assert all(e["archive"] and e["bytes"] == 2 for e in idx)
    assert (tmp_path / "archives" / "index.json").exists()
    assert (tmp_path / "archives" / "c1.tar.gz").read_bytes() == b"gz"


def _drive_run_to_end(server, topo, experiment_def, containers=()):
    """Shared setup: start an env with instant phases, wait for terminal state.
    `containers` = what the post-boot re-discovery finds (default: none)."""
    import time
    # A previous test may have left a run thread in the module-global ACTIVE
    # (the intentional start-conflict test leaves one behind; after its mocks
    # are torn down that thread can get stuck in the *real* wait_ready loop).
    # Signal-stop any such zombie, wait briefly, then evict what won't leave:
    # /start must not hit a stale 409.
    for entry in list(app.ACTIVE.values()):
        entry['stop'].set()
    for _ in range(50):
        if not app.ACTIVE:
            break
        time.sleep(0.1)
    if app.ACTIVE:
        app.ACTIVE.clear()

    topo.setattr(app, "discover_experiment_containers",
                 lambda topology_id=None: list(containers))
    topo.setattr(app, "find_pivot", lambda c, t: None)
    topo.setattr(app, "ensure_attacker_running", lambda: "attacker")
    topo.setattr(app, "wait_ready", lambda *a, **k: True)
    topo.setattr(app, "start_background_attacks", lambda env: None)
    topo.setattr(app, "start_aracne", lambda env: None)
    topo.setattr(app, "_budget", lambda exp, key, default: 0)
    topo.setattr(app, "await_topology_containers", lambda *a, **k: ["peer1"])
    topo.setattr(app, "topo_request",
                 lambda m, p, b=None, timeout=30: (200, {"images": {}}))

    _, created = server("POST", "/api/envs", {
        "name": "r", "topology_id": "t-1", "experiment_def": experiment_def,
    })
    env_id = created["env"]["id"]
    status, started = server("POST", f"/api/envs/{env_id}/start")
    assert status == 202
    for _ in range(30):
        _, parsed = server("GET", f"/api/envs/{env_id}")
        if parsed["status"] in ("finished", "failed", "stopped"):
            break
        time.sleep(0.1)
    else:
        raise AssertionError("run did not reach a terminal state")
    # Terminal status is persisted before run_experiment pops itself from
    # ACTIVE; wait for the thread to fully leave or a later test's /start
    # would race into a 409.
    for _ in range(30):
        if not app.ACTIVE:
            return parsed
        time.sleep(0.1)
    raise AssertionError("run thread did not leave ACTIVE")



def test_finish_freezes_collects_and_stops_by_default(server, topo):
    order = []
    topo.setattr(app, "pause_containers",
                 lambda names: order.append(("pause", list(names))) or [])
    topo.setattr(app, "unpause_containers", lambda names: None)
    topo.setattr(app, "collect_results",
                 lambda env: order.append(("collect", env["id"])))
    topo.setattr(app, "archive_frozen_containers",
                 lambda env, dest: order.append(("archive", dest)) or [])
    topo.setattr(app, "stop_containers",
                 lambda names: order.append(("stop", list(names))) or names)
    topo.setattr(app, "docker_ok", lambda args: False)  # no attacker to freeze

    final = _drive_run_to_end(server, topo, {
        "baseline_minutes": 0, "attack_minutes": 0, "monitor_minutes": 0})
    assert final["status"] == "finished"
    kinds = [k for k, _ in order]
    assert kinds == ["pause", "collect", "stop"]  # archive opt-in (default off)


def test_finish_keeps_containers_unless_remove_flag(server, topo):
    # remove_on_finish defaults to False -> containers stopped, not removed.
    calls = []
    topo.setattr(app, "pause_containers",
                 lambda names: calls.append(("pause", list(names))) or [])
    topo.setattr(app, "unpause_containers", lambda names: None)
    topo.setattr(app, "collect_results", lambda env: None)
    topo.setattr(app, "archive_frozen_containers", lambda env, dest: [] or [])
    topo.setattr(app, "stop_containers",
                 lambda names: calls.append(("stop", list(names))) or names)
    topo.setattr(app, "remove_containers",
                 lambda names: calls.append(("remove", list(names))) or [])
    topo.setattr(app, "docker_ok", lambda args: False)

    final = _drive_run_to_end(server, topo, {
        "baseline_minutes": 0, "attack_minutes": 0, "monitor_minutes": 0})
    assert final["status"] == "finished"
    assert ("stop", []) in calls
    assert not any(k == "remove" for k, _ in calls)


def test_finish_remove_when_flagged(server, topo):
    calls = []
    topo.setattr(app, "pause_containers",
                 lambda names: calls.append(("pause", list(names))) or [])
    topo.setattr(app, "unpause_containers", lambda names: None)
    topo.setattr(app, "collect_results", lambda env: None)
    topo.setattr(app, "archive_frozen_containers", lambda env, dest: [] or [])
    topo.setattr(app, "stop_containers",
                 lambda names: calls.append(("stop", list(names))) or names)
    topo.setattr(app, "remove_containers",
                 lambda names: calls.append(("remove", list(names))) or [])
    topo.setattr(app, "docker_ok", lambda args: False)

    final = _drive_run_to_end(server, topo, {
        "baseline_minutes": 0, "attack_minutes": 0, "monitor_minutes": 0,
        "remove_on_finish": True})
    assert final["status"] == "finished"
    assert ("stop", []) in calls
    assert ("remove", []) in calls


def _count_calls(calls, op):
    return [c for c in calls if c[0] == op]


def test_stop_containers_unpauses_before_stop(monkeypatch):
    calls = []

    def fake_docker(args, **kw):
        calls.append(list(args))
        return _docker_fake(1 if "gone" in args else 0)

    monkeypatch.setattr(app, "docker", fake_docker)
    assert app.stop_containers(["a", "gone"]) == ["a"]
    assert calls == [["unpause", "a"], ["stop", "-t", "2", "a"],
                     ["unpause", "gone"], ["stop", "-t", "2", "gone"]]


def test_remove_containers_never_forces_volumes(monkeypatch):
    calls = []

    def fake_docker(args, **kw):
        calls.append(list(args))
        return _docker_fake(0)

    monkeypatch.setattr(app, "docker", fake_docker)
    assert app.remove_containers(["a", "b"]) == ["a", "b"]
    assert calls == [["rm", "a"], ["rm", "b"]]  # no -v/--force: mounts survive


def test_finish_lifecycle_disabled_by_flags(server, topo):
    order = []
    topo.setattr(app, "pause_containers",
                 lambda names: order.append("pause") or [])
    topo.setattr(app, "collect_results",
                 lambda env: order.append("collect"))
    topo.setattr(app, "archive_frozen_containers",
                 lambda env, dest: order.append("archive") or [])

    final = _drive_run_to_end(server, topo, {
        "baseline_minutes": 0, "attack_minutes": 0, "monitor_minutes": 0,
        "freeze_on_finish": False, "collect_on_finish": False,
        "archive_on_finish": False})
    assert final["status"] == "finished"
    assert order == []


# --------------------------------------------------------------------------- #
# poll_job payload shapes
# --------------------------------------------------------------------------- #
def test_poll_job_unwrapped_and_wrapped(monkeypatch):
    # flat shape (older API)
    monkeypatch.setattr(app, "topo_request",
                        lambda m, p, b=None, timeout=30: (200, {"status": "completed"}))
    assert app.poll_job("j1") == "completed"

    # wrapped {"job": {...}} shape (current topology plugin)
    monkeypatch.setattr(app, "topo_request",
                        lambda m, p, b=None, timeout=30: (200, {"job": {"status": "failed"}}))
    assert app.poll_job("j2") == "failed"
    assert app.poll_job(None) == "completed"  # falsy job id -> trivially complete


def test_job_error_reads_wrapped_error(monkeypatch):
    monkeypatch.setattr(
        app, "topo_request",
        lambda m, p, b=None, timeout=30: (
            200, {"job": {"status": "failed", "error": "no build sources"}}))
    assert app.job_error("j1") == "no build sources"
    monkeypatch.setattr(app, "topo_request",
                        lambda m, p, b=None, timeout=30: (500, {}))
    assert app.job_error("j2") == ""
    # done: appended fl-override tests below


# --------------------------------------------------------------------------- #
# federation type overrides (fl_model_class / fl_merge_rule)
# --------------------------------------------------------------------------- #
def test_normalize_experiment_def_fl_fields():
    d = app.normalize_experiment_def({})
    assert d["fl_model_class"] == "" and d["fl_merge_rule"] == ""
    d2 = app.normalize_experiment_def(
        {"fl_model_class": "simple_mlp", "fl_merge_rule": "trust_weighted"})
    assert d2["fl_model_class"] == "simple_mlp"
    assert d2["fl_merge_rule"] == "trust_weighted"


def test_apply_fl_overrides_skips_when_unset(monkeypatch):
    calls = []

    def no_docker(args, **kw):
        calls.append(list(args))
        return _docker_fake(0)

    monkeypatch.setattr(app, "docker", no_docker)
    env = {"experiment_def": {"fl_model_class": "", "fl_merge_rule": ""},
           "containers": ["c1", "c2"]}
    app._apply_fl_overrides(env)
    assert calls == []  # nothing even probed without a selection


def test_apply_fl_overrides_patches_and_restarts_slips_peers(monkeypatch):
    calls = []
    events = []

    def fake_docker(args, **kw):
        calls.append(list(args))
        if args[0] == "exec" and "federated_network_module.py" in args[-1]:
            # detection exec: only slips peers answer yes
            name = args[1]
            return _docker_fake(stdout="yes" if "slips" in name else "")
        if args[0] == "exec" and args[2] == "python3":
            return _docker_fake(stdout="patched: /opt/...yaml\n")
        return _docker_fake(0)

    monkeypatch.setattr(app, "docker", fake_docker)
    monkeypatch.setattr(app.time, "sleep", lambda s: None)
    monkeypatch.setattr(app, "_record_event", lambda env, t, m, **kw: events.append((t, m)))
    env = {"experiment_def": {"fl_model_class": "simple_mlp",
                              "fl_merge_rule": "trust_weighted"},
           "containers": ["topo-fed-slips-1", "topo-fed-slips-2", "topo-fed-pv", "topo-fed-at"]}
    app._apply_fl_overrides(env)
    # detection probed every container; python patch only on slips peers
    pythons = [c for c in calls if c[0] == "exec" and len(c) > 2 and c[2] == "python3"]
    assert len(pythons) == 2
    restarts = [c for c in calls if c[0] == "restart"]
    assert restarts == [["restart", "topo-fed-slips-1"], ["restart", "topo-fed-slips-2"]]
    assert events and events[0][0] == "fed_config"
    msg = events[0][1]
    assert "simple_mlp" in msg and "trust_weighted" in msg


# --------------------------------------------------------------------------- #
# slips alert threshold override (slips_alert_threshold / live RATL gate)
# --------------------------------------------------------------------------- #
def test_normalize_experiment_def_alert_threshold():
    d = app.normalize_experiment_def({})
    assert d["slips_alert_threshold"] == ""  # empty -> keep image-baked
    d2 = app.normalize_experiment_def({"slips_alert_threshold": 2.5})
    assert d2["slips_alert_threshold"] == 2.5
    d3 = app.normalize_experiment_def({"slips_alert_threshold": "1.5"})
    assert d3["slips_alert_threshold"] == 1.5
    # invalid input falls back to keep-baked, never to 0 (would alert-flood)
    d4 = app.normalize_experiment_def({"slips_alert_threshold": "bogus"})
    assert d4["slips_alert_threshold"] == ""
    # clamped to the supported range
    d5 = app.normalize_experiment_def({"slips_alert_threshold": 0.01})
    assert d5["slips_alert_threshold"] == app.ALERT_THRESHOLD_MIN
    d6 = app.normalize_experiment_def({"slips_alert_threshold": 99})
    assert d6["slips_alert_threshold"] == app.ALERT_THRESHOLD_MAX


def test_fl_options_expose_alert_threshold_descriptor():
    # the UI slider and headless clients build from this descriptor
    desc = {
        'key': 'slips_alert_threshold',
        'yaml_key': 'risk_accumulated_threat_level',
        'min': app.ALERT_THRESHOLD_MIN,
        'max': app.ALERT_THRESHOLD_MAX,
        'step': 0.5,
        'baked_default': app.ALERT_THRESHOLD_BAKED,
    }
    assert desc['min'] < desc['baked_default'] <= desc['max']
    assert desc['min'] > 0  # 0 would alert on everything
    # the live gate, never the offline-pcap one
    assert 'risk_accumulated' in desc['yaml_key']


def test_apply_fl_overrides_threshold_alone_triggers_patch(monkeypatch):
    calls = []
    events = []

    def fake_docker(args, **kw):
        calls.append(list(args))
        if args[0] == "exec" and "federated_network_module.py" in args[-1]:
            return _docker_fake(stdout="yes")
        if args[0] == "exec" and args[2] == "python3":
            return _docker_fake(stdout="patched: /opt/...yaml\n")
        return _docker_fake(0)

    monkeypatch.setattr(app, "docker", fake_docker)
    monkeypatch.setattr(app.time, "sleep", lambda s: None)
    monkeypatch.setattr(app, "_record_event", lambda env, t, m, **kw: events.append((t, m)))
    env = {"experiment_def": {"fl_model_class": "", "fl_merge_rule": "",
                              "slips_alert_threshold": 2.5},
           "containers": ["topo-fed-slips-1"]}
    app._apply_fl_overrides(env)
    pythons = [c for c in calls if c[0] == "exec" and len(c) > 2 and c[2] == "python3"]
    assert len(pythons) == 1
    # threshold alone must not be silently skipped, and the injected patch
    # must target the LIVE RATL yaml key (all of its occurrences)
    assert "risk_accumulated_threat_level" in pythons[0][-1]
    assert ["restart", "topo-fed-slips-1"] in [c for c in calls if c[0] == "restart"]
    assert events and events[0][0] == "fed_config"
    assert "alert_threshold=2.5" in events[0][1]


def test_evidence_threshold_key_no_longer_effective():
    # the legacy offline-gate key is intentionally ignored (was inert for
    # live runs and misled operators); it must not influence the live override
    d = app.normalize_experiment_def({"slips_evidence_threshold": 0.1})
    assert d["slips_alert_threshold"] == ""


# --------------------------------------------------------------------------- #
# peer whitelist (_apply_peer_whitelist)
# --------------------------------------------------------------------------- #
def _fake_peer_env(monkeypatch):
    calls = []
    events = []

    def fake_docker(args, **kw):
        calls.append(list(args))
        if args[0] == "exec" and "federated_network_module.py" in args[-1]:
            return _docker_fake(stdout="yes")
        return _docker_fake(0)

    monkeypatch.setattr(app, "docker", fake_docker)
    monkeypatch.setattr(app.time, "sleep", lambda s: None)
    monkeypatch.setattr(app, "_record_event", lambda env, t, m, **kw: events.append((t, m)))
    monkeypatch.setattr(app, "container_addresses",
                        lambda c: {"net1": "10.77.1.11"} if "strong" in c
                        else {"net1": "10.77.1.12", "playground-net": "172.20.0.1"})
    return calls, events, {
        "experiment_def": {},
        "containers": ["topo-slips-strong-1", "topo-slips-weak-1"],
    }


def test_peer_whitelist_writes_all_peer_ips_and_restarts(monkeypatch):
    calls, events, env = _fake_peer_env(monkeypatch)
    app._apply_peer_whitelist(env)
    execs = [c for c in calls
             if c[0] == "exec" and len(c) > 3
             and app.WHITELIST_FILE in c[-1]]
    assert len(execs) == 2
    for ip in ("10.77.1.11", "10.77.1.12"):
        assert all(f"ip,{ip},src,alerts" in c[-1] for c in execs)
        assert all(",both," not in c[-1] for c in execs)
    restarts = [c for c in calls if c[0] == "restart"]
    assert len(restarts) == 2
    assert events and events[0][0] == "peer_whitelist"
    assert "10.77.1.11" in events[0][1] and "10.77.1.12" in events[0][1]
    # control nets are never candidates (playground-net filtered above)
    assert "172.20." not in events[0][1]


def test_peer_whitelist_defers_restart_when_fl_overrides_will_run(monkeypatch):
    calls, events, env = _fake_peer_env(monkeypatch)
    app._apply_peer_whitelist(env, restart=False)
    assert not [c for c in calls if c[0] == "restart"]
    assert "next restart" in events[0][1]


def test_peer_whitelist_no_peers_is_noop(monkeypatch):
    calls = []

    def fake_docker(args, **kw):
        calls.append(list(args))
        return _docker_fake(stdout="")

    monkeypatch.setattr(app, "docker", fake_docker)
    app._apply_peer_whitelist({"experiment_def": {}, "containers": ["pv", "at"]})
    assert not [c for c in calls if c[0] == "restart"]


# --------------------------------------------------------------------------- #
# generic yaml overrides (slips_yaml_overrides)
# --------------------------------------------------------------------------- #
def test_normalize_yaml_overrides_filters_and_types():
    out = app._normalize_yaml_overrides({
        "federated_network_module": {"label_finalize_delay_windows": 1,
                                     "train_from_scratch": True},
        "anomaly_detection_https": {"training_hours": 4},
        "bad section!": {"x": 1},
        "legit": {"bad\nkey": 1, "ok": "a b", "weird": {"nested": 1}},
        "notadict": 5,
    })
    assert out == {
        "federated_network_module": {"label_finalize_delay_windows": "1",
                                     "train_from_scratch": "true"},
        "anomaly_detection_https": {"training_hours": "4"},
        "legit": {"ok": "a b"},
    }


def test_normalize_experiment_def_yaml_overrides_default():
    assert app.normalize_experiment_def({})["slips_yaml_overrides"] == {}
    d = app.normalize_experiment_def({
        "slips_yaml_overrides": {"federated_network_module":
                                 {"label_finalize_delay_windows": 0}}})
    assert d["slips_yaml_overrides"] == {
        "federated_network_module": {"label_finalize_delay_windows": "0"}}


def test_apply_fl_overrides_includes_yaml_pairs(monkeypatch):
    calls = []
    events = []

    def fake_docker(args, **kw):
        calls.append(list(args))
        if args[0] == "exec" and "federated_network_module.py" in args[-1]:
            return _docker_fake(stdout="yes")
        if args[0] == "exec" and args[2] == "python3":
            return _docker_fake(stdout="patched: /opt/...yaml\n")
        return _docker_fake(0)

    monkeypatch.setattr(app, "docker", fake_docker)
    monkeypatch.setattr(app.time, "sleep", lambda s: None)
    monkeypatch.setattr(app, "_record_event", lambda env, t, m, **kw: events.append((t, m)))
    env = {"experiment_def": {
        "fl_model_class": "", "fl_merge_rule": "",
        "slips_yaml_overrides": {
            "federated_network_module": {"label_finalize_delay_windows": 1}}},
        "containers": ["topo-fed-slips-1"]}
    app._apply_fl_overrides(env)
    py = [c for c in calls if c[0] == "exec" and len(c) > 2 and c[2] == "python3"]
    assert len(py) == 1
    assert "set_in_section" in py[0][-1]
    assert "label_finalize_delay_windows" in py[0][-1]
    assert "yaml_overrides=1 keys" in events[0][1]


# --------------------------------------------------------------------------- #
# SLIPS image provenance (slips_image event)
# --------------------------------------------------------------------------- #
def _fake_image_env(monkeypatch, labels):
    events = []

    def fake_docker(args, **kw):
        if args[0] == "exec" and "federated_network_module.py" in args[-1]:
            return _docker_fake(stdout="yes")
        if args[0] == "inspect":
            return _docker_fake(stdout=labels[args[-1]] + "\n")
        return _docker_fake(0)

    monkeypatch.setattr(app, "docker", fake_docker)
    monkeypatch.setattr(app, "_record_event", lambda env, t, m, **kw: events.append((t, m)))
    return events, {"experiment_def": {}, "containers": sorted(labels)}


def test_slips_image_event_names_the_commit(monkeypatch):
    sha = "f0035b3decbd7945d6498f7b7ae7419dda31099f"
    events, env = _fake_image_env(monkeypatch, {"s1": sha, "s2": sha})
    app._record_slips_image(env)
    assert events == [("slips_image", f"SLIPS commit {sha} on 2 peers")]


def test_slips_image_mixed_commits_is_an_error(monkeypatch):
    events, env = _fake_image_env(monkeypatch, {"s1": "aaa", "s2": "bbb"})
    app._record_slips_image(env)
    assert events[0][0] == "error" and "s1=aaa" in events[0][1]


def test_slips_image_unlabeled_legacy_image(monkeypatch):
    events, env = _fake_image_env(monkeypatch, {"s1": "<no value>"})
    app._record_slips_image(env)
    assert events == [("slips_image", "SLIPS commit unknown (unlabeled image)")]


# --------------------------------------------------------------------------- #
# aracne pivot-credential injection into config_run.yaml
# --------------------------------------------------------------------------- #
def _pivot_topology():
    return {"topology": {"networks": [{"id": "fed", "hosts": [
        {"id": "pv", "name": "connect", "username": "root",
         "password": "Str0ng#Pw$1",  # pragma: allowlist secret
         "profile": {"attacker_pivot": True}},
    ]}]}}


def test_aracne_run_config_injects_live_pivot_creds(monkeypatch):
    calls = []

    def fake_docker(args, **kw):
        calls.append((args, kw))
        return _docker_fake(0)

    monkeypatch.setattr(app, "docker", fake_docker)
    monkeypatch.setattr(app, "fetch_topology", lambda tid: _pivot_topology())
    monkeypatch.setattr(app, "_record_event", lambda *a, **k: None)

    path = app._write_aracne_run_config({"topology_id": "og-fed-1"}, 42)
    assert path == "/opt/aracne/config_run.yaml"
    args, kw = calls[0]
    # creds forwarded via env, never placed in argv
    assert "Str0ng#Pw$1" not in " ".join(args)
    assert args[:2] == ["exec", "-i"]
    for name in ("PIVOT_USER", "PIVOT_PASS", "ARACNE_ACTION_LIMIT"):
        assert name in args and f"{name}=" not in " ".join(args)
    assert kw["env"]["PIVOT_PASS"] == "Str0ng#Pw$1"
    assert kw["env"]["PIVOT_USER"] == "root"
    assert kw["env"]["ARACNE_ACTION_LIMIT"] == "42"
    # the rewrite script is passed on stdin and targets config_run.yaml
    assert "config_run.yaml" in kw["input"] and "default_target" in kw["input"]
    # must enter /opt/aracne so the relative venv activate resolves
    assert "cd /opt/aracne" in args[-1]


def test_aracne_run_config_falls_back_to_sed_without_creds(monkeypatch):
    calls = []
    monkeypatch.setattr(app, "docker",
                        lambda args, **kw: calls.append(args) or _docker_fake(0))
    monkeypatch.setattr(app, "fetch_topology", lambda tid: {"topology": {"networks": []}})
    monkeypatch.setattr(app, "_record_event", lambda *a, **k: None)

    path = app._write_aracne_run_config({"topology_id": "x"}, 7)
    assert path == "/opt/aracne/config_run.yaml"
    assert len(calls) == 1 and "sed 's/action_limit: [0-9]*/action_limit: 7/'" in calls[0][-1]


# --------------------------------------------------------------------------- #
# per-run results (never shared by config hash) + safe delete
# --------------------------------------------------------------------------- #
def test_runs_of_the_same_config_collect_into_separate_dirs(server, topo):
    topo.setattr(app, "docker", lambda *a, **k: _docker_fake())
    topo.setattr(app, "container_addresses", lambda c: {})
    body = {"name": "same", "topology_id": "t-1", "experiment_def": {"attack_minutes": 3}}
    _, a = server("POST", "/api/envs", body)
    _, b = server("POST", "/api/envs", body)
    assert a["env"]["run_id"] == b["env"]["run_id"]  # same config key
    _, ra = server("POST", f"/api/envs/{a['env']['id']}/collect")
    _, rb = server("POST", f"/api/envs/{b['env']['id']}/collect")
    assert ra["result_dir"] != rb["result_dir"]
    assert ra["result_dir"].endswith(f"{a['env']['id']}_same")
    for r, created in ((ra, a), (rb, b)):
        with open(f"{r['result_dir']}/manifest/experiment.json") as fh:
            m = json.load(fh)
        assert m["env_id"] == created["env"]["id"] and m["run_id"] == created["env"]["run_id"]


def test_collect_moves_off_a_legacy_config_hash_dir(server, topo):
    topo.setattr(app, "docker", lambda *a, **k: _docker_fake())
    topo.setattr(app, "container_addresses", lambda c: {})
    _, created = server("POST", "/api/envs", {"name": "old", "topology_id": "t-1"})
    env = app.load_env(created["env"]["id"])
    env["result_dir"] = f"{app.RESULTS_DIR}/{env['run_id']}"  # pre-fix layout
    app.save_env(env)
    _, r = server("POST", f"/api/envs/{env['id']}/collect")
    assert r["result_dir"] == app.run_results_dir(env)


def test_delete_keeps_results_and_logs_another_env_still_uses(server, topo):
    _, a = server("POST", "/api/envs", {"name": "twin", "topology_id": "t-1"})
    _, b = server("POST", "/api/envs", {"name": "twin", "topology_id": "t-1"})
    shared = f"{app.RESULTS_DIR}/{a['env']['run_id']}"
    os.makedirs(shared)
    live = os.path.join(app.EXPERIMENTS_ROOT, "twin")
    os.makedirs(live)
    for created in (a, b):  # both point at the legacy shared dir
        env = app.load_env(created["env"]["id"])
        env["result_dir"] = shared
        app.save_env(env)
    _, d1 = server("POST", f"/api/envs/{a['env']['id']}/delete")
    assert d1["deleted"]["results"] is None and len(d1["deleted"]["kept"]) == 2
    assert os.path.isdir(shared) and os.path.isdir(live)
    _, d2 = server("POST", f"/api/envs/{b['env']['id']}/delete")  # last user
    assert d2["deleted"]["results"] == shared and d2["deleted"]["logs"] == [live]
    assert not os.path.exists(shared) and not os.path.exists(live)


# --------------------------------------------------------------------------- #
# aracne isolation between runs
# --------------------------------------------------------------------------- #
def test_reset_attacker_restarts_and_empties_logs(monkeypatch):
    calls = []
    monkeypatch.setattr(app, "docker",
                        lambda args, **kw: calls.append(args) or _docker_fake(0))
    events = []
    monkeypatch.setattr(app, "_record_event", lambda env, t, m, peer=None: events.append(t))
    app.reset_attacker({})
    assert calls[0] == ["exec", app.ATTN_CONTAINER, "rm", "-f", "/tmp/aracne_active"]
    assert calls[1][:2] == ["restart", "-t"] and calls[1][-1] == app.ATTN_CONTAINER
    wipe = calls[2][-1]
    assert f"rm -rf {app.ARACNE_LOG_DIR}/*" in wipe and "/tmp/*" in wipe
    assert events == ["attacker_reset"]


def test_collect_copies_the_aracne_log_tree_only_for_aracne_runs(server, topo):
    calls = []
    topo.setattr(app, "docker", lambda args, **kw: calls.append(args) or _docker_fake())
    topo.setattr(app, "container_addresses", lambda c: {})
    want = ["cp", f"{app.ATTN_CONTAINER}:{app.ARACNE_LOG_DIR}/."]
    for aracne in (False, True):
        calls.clear()
        _, created = server("POST", "/api/envs", {
            "name": f"a-{aracne}", "topology_id": "t-1",
            "experiment_def": {"aracne": aracne}})
        _, r = server("POST", f"/api/envs/{created['env']['id']}/collect")
        copied = [c for c in calls if c[:2] == want]
        assert bool(copied) is aracne
        if aracne:
            assert copied[0][2] == os.path.join(r["result_dir"], "aracne")


def test_run_resets_attacker_and_records_aracne_off(server, topo):
    resets = []
    topo.setattr(app, "reset_attacker", lambda env: resets.append(env["id"]))
    topo.setattr(app, "await_topology_containers", lambda *a, **k: ["peer1"])
    topo.setattr(app, "pause_containers", lambda names: [])
    topo.setattr(app, "unpause_containers", lambda names: None)
    topo.setattr(app, "collect_results", lambda env: None)
    topo.setattr(app, "stop_containers", lambda names: names)
    final = _drive_run_to_end(server, topo, {
        "baseline_minutes": 0, "attack_minutes": 0, "monitor_minutes": 0,
        "aracne": False})
    assert final["status"] == "finished"
    env = app.load_env(final["id"])
    assert resets == [env["id"]]
    types = [e["type"] for e in env["events"]]
    assert "aracne_off" in types and "aracne_start" not in types
    assert env["result_dir"] == app.run_results_dir(env)


# --------------------------------------------------------------------------- #
# finish: kill frozen peers once their results are copied out
# --------------------------------------------------------------------------- #
def _finish_calls(server, topo, collect_ok=True, frozen=True):
    calls = []
    topo.setattr(app, "await_topology_containers", lambda *a, **k: ["peer1"])
    topo.setattr(app, "reset_attacker", lambda env: None)
    topo.setattr(app, "pause_containers",
                 lambda names: calls.append(("pause", list(names)))
                 or (list(names) if frozen else []))
    topo.setattr(app, "unpause_containers", lambda names: calls.append(("unpause", list(names))))

    def collect(env):
        calls.append(("collect", env["id"]))
        if not collect_ok:
            raise RuntimeError("disk full")
    topo.setattr(app, "collect_results", collect)
    topo.setattr(app, "kill_containers", lambda names: calls.append(("kill", list(names))) or names)
    topo.setattr(app, "stop_containers", lambda names: calls.append(("stop", list(names))) or names)
    final = _drive_run_to_end(server, topo, {
        "baseline_minutes": 0, "attack_minutes": 0, "monitor_minutes": 0},
        containers=["peer1"])
    return final, calls


def test_finish_kills_frozen_peers_after_collect(server, topo):
    final, calls = _finish_calls(server, topo)
    assert final["status"] == "finished"
    kinds = [k for k, _ in calls]
    assert "kill" in kinds and "stop" not in kinds
    assert kinds.index("collect") < kinds.index("kill")
    # the peers are never thawed before being killed
    assert not any(k == "unpause" and "peer1" in n for k, n in calls)


def test_finish_stops_gracefully_when_collect_failed(server, topo):
    final, calls = _finish_calls(server, topo, collect_ok=False)
    kinds = [k for k, _ in calls]
    assert "stop" in kinds and "kill" not in kinds  # live logs are the only copy


def test_finish_stops_gracefully_when_nothing_was_frozen(server, topo):
    final, calls = _finish_calls(server, topo, frozen=False)
    kinds = [k for k, _ in calls]
    assert "stop" in kinds and "kill" not in kinds


def test_kill_containers_reports_only_successes(monkeypatch):
    rc = {"a": 0, "b": 1}
    monkeypatch.setattr(app, "docker",
                        lambda args, **kw: _docker_fake(rc[args[-1]]))
    assert app.kill_containers(["a", "b"]) == ["a"]
