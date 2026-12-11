"""Tests of the analysis scripts (results.py, experiments/blocking/blocking_analysis.py).
Pure functions on synthetic data, plus checks on the grid database, rebuilt from the
per-run counts in git (results/grid/counts/). Run from thesis_experiments/:
python3 -m pytest tests -q"""
import os
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "experiments", "blocking"))


@pytest.fixture(scope="session")
def grid_db(tmp_path_factory):
    """The grid's results.sqlite, rebuilt from results/grid/counts/ (in git)."""
    import results as R
    path = str(tmp_path_factory.mktemp("grid") / "results.sqlite")
    R.db_from_counts("grid", path)
    return path
