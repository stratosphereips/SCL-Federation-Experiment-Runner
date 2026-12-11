"""Tests of the analysis scripts (results.py, experiments/blocking/blocking_analysis.py).
Pure functions on synthetic data, plus a few checks on the grid database that are
skipped when it is missing. Run from thesis_experiments/: python3 -m pytest tests -q"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "experiments", "blocking"))
