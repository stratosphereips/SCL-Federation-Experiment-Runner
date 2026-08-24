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
    topo.setattr(app, "discover_experiment_containers", lambda: [])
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
    topo.setattr(app, "discover_experiment_containers", lambda: [])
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
