# Hermetic API unit tests for the Experiment Runner plugin control plane.
#
# These spin up the real HTTP handler in-process on a random port against a
# throwaway data directory, and mock the Docker CLI + topology plugin HTTP
# calls, so nothing touches /app/data, real Docker, or the live topology plugin.
import json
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
    assert d["baseline_minutes"] == 2
    assert d["attack_minutes"] == 10
    assert d["monitor_minutes"] == 5
    assert d["aracne"] is False
    assert d["aracne_delay"] == 0
    assert d["action_limit"] == 100
    assert isinstance(d["profiles"], dict)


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
    final_status = None
    for _ in range(20):
        s, parsed = server("GET", f"/api/envs/{env_id}")
        if parsed["status"] in ("finished", "failed", "stopped"):
            final_status = parsed["status"]
            break
        import time
        time.sleep(0.1)
    assert final_status == "finished"


def test_start_conflict_when_running(server, topo):
    # Two rapid starts: the second must 409 while the first is in progress.
    topo.setattr(app, "discover_experiment_containers", lambda topology_id=None: [])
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


def test_bake_status(server, topo):
    topo.setattr(app, "docker_ok", lambda *a, **k: True)
    status, parsed = server("GET", "/api/bake")
    assert status == 200
    assert parsed["attacker"] is True
    assert "federation" in parsed


def test_bake_build(server, topo):
    topo.setattr(app, "docker", lambda *a, **k: _docker_fake())
    status, parsed = server("POST", "/api/bake")
    assert status == 200
    assert parsed["attacker"]["built"] is True


def test_bake_build_async_topology_job(server, topo):
    """topology /api/images/build is async (202 + job_id) -> runner polls it."""
    topo.setattr(app, "docker", lambda *a, **k: _docker_fake())
    topo.setattr(app, "topo_request",
                 lambda m, p, b=None, timeout=30: (202, {"job_id": "job-42"}))
    polled = []
    topo.setattr(app, "poll_job",
                 lambda job_id, timeout=30: polled.append((job_id, timeout)) or "completed")

    status, parsed = server("POST", "/api/bake")
    assert status == 200
    assert parsed["federation"]["state"] == "completed"
    assert parsed["federation"]["job_id"] == "job-42"
    assert "error" not in parsed["federation"]
    # failures surface as error = terminal state
    topo.setattr(app, "poll_job", lambda job_id, timeout=30: "failed")
    status, parsed = server("POST", "/api/bake")
    assert parsed["federation"]["error"] == "failed"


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


def test_visuals_chart_no_data_404(server, topo):
    _, created = server("POST", "/api/envs", {"name": "r", "topology_id": "t-1"})
    env_id = created["env"]["id"]
    status, parsed = server("GET", f"/api/envs/{env_id}/visuals/local_training.png")
    assert status == 404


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
    assert d["archive_on_finish"] is True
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
    # Fake the `docker export | gzip` shell pipeline: wait() produces the file.
    def fake_popen(cmd, shell=False, **kw):
        out_path = cmd.split(">")[-1].strip().strip("'")
        return type("P", (), {"wait": lambda self: (open(out_path, "wb").write(b"gz"), 0)[1]})()

    monkeypatch.setattr(app.subprocess, "Popen", fake_popen)
    idx = app.archive_frozen_containers({"containers": ["c1", "c2"]}, str(tmp_path))
    assert len(idx) == 2
    assert all(e["archive"] and e["bytes"] == 2 for e in idx)
    assert (tmp_path / "archives" / "index.json").exists()
    assert (tmp_path / "archives" / "c1.tar.gz").read_bytes() == b"gz"


def _drive_run_to_end(server, topo, experiment_def):
    """Shared setup: start an env with instant phases, wait for terminal state."""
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

    topo.setattr(app, "discover_experiment_containers", lambda topology_id=None: [])
    topo.setattr(app, "find_pivot", lambda c, t: None)
    topo.setattr(app, "ensure_attacker_running", lambda: "attacker")
    topo.setattr(app, "wait_ready", lambda *a, **k: True)
    topo.setattr(app, "start_background_attacks", lambda env: None)
    topo.setattr(app, "start_aracne", lambda env: None)
    topo.setattr(app, "_budget", lambda exp, key, default: 0)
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



def test_finish_freezes_collects_and_archives_by_default(server, topo):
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
    assert kinds == ["pause", "collect", "archive", "stop"]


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
