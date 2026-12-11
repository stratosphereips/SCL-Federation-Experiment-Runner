"""Suite-wide hermeticity: point app storage at a throwaway dir before importing app."""
import os
import tempfile

import pytest

os.environ.setdefault("DATA_DIR", tempfile.mkdtemp(prefix="er-data-"))


@pytest.fixture(autouse=True)
def _no_host_side_effects(monkeypatch, tmp_path):
    """No test may reach the host docker daemon or the host's live experiment
    logs. The run lifecycle pauses/restarts the shared aracne attacker and
    renames/deletes EXPERIMENTS_ROOT/<name> dirs; on a host with live runs an
    unmocked call would hit real containers and data. Tests that need docker
    behaviour monkeypatch app.docker (or the helper they exercise) themselves;
    the default fails like a missing container."""
    import app

    refused = type("R", (), {"returncode": 1, "stdout": "",
                             "stderr": "docker is disabled in tests"})
    monkeypatch.setattr(app, "docker", lambda *a, **k: refused)
    live = tmp_path / "live-experiments"
    live.mkdir()
    monkeypatch.setattr(app, "EXPERIMENTS_ROOT", str(live))
