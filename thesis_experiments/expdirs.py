"""Per-experiment result folders: ~/thesis_experiments/experiments/<name>/.

Every run (runner env name, e.g. flip2-k0) gets one folder holding its
plots, JSON results, analysis text and sweep log; model sweeps (sw2..sw6)
get one folder per sweep prefix.
"""
import os

EXPERIMENTS_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'experiments')


def experiment_dir(name):
    """Folder for one experiment/run (created on demand)."""
    path = os.path.join(EXPERIMENTS_DIR, name)
    os.makedirs(path, exist_ok=True)
    return path
