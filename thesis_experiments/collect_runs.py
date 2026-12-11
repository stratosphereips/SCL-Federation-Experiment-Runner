#!/usr/bin/env python3
"""Collect finished sweep runs into one folder per run.

For every finished run in experiments/coresweep/results.jsonl this copies the
clean collected result dir out of the runner volume (via the control-plane
container) into experiments/coresweep/runs/<name>/ and writes description.md
beside the copied output (metrics.md is written by results.py). Idempotent: a
run already collected is skipped unless --force.

Source  (runner volume): /app/data/results/<env_id>_<name>/  -> plots/,
        overall_score.json, manifest/, <container>/output/ (flows.sqlite,
        alerts/, federated_network_module/ logs, ...).
Dest    (this repo):     experiments/coresweep/runs/<name>/

Read-only against the volume; never touches the running sweep.

Usage:
    python3 collect_runs.py            # collect new finished runs
    python3 collect_runs.py --force    # re-copy everything
    python3 collect_runs.py --name coresweep-small-rlh-fedavg-us
"""
import argparse
import json
import os
import subprocess
import sys

CONTROL_PLANE = "scl-plugin-experiment-runner-control-plane"
HERE = os.path.dirname(os.path.abspath(__file__))
SWEEP_DIR = os.path.join(HERE, "experiments", "coresweep")
RESULTS = os.path.join(SWEEP_DIR, "results.jsonl")
RUNS_DIR = os.path.join(SWEEP_DIR, "runs")


def runs_dir(name):
    """Run folders live under their sweep: experiments/<prefix>/runs/."""
    return os.path.join(HERE, "experiments", name.split("-")[0], "runs")


def load_rows(path=RESULTS):
    rows = []
    with open(path) as fh:
        for line in fh:
            line = line.strip()
            if line:
                rows.append(json.loads(line))
    return rows


def docker_cp(result_dir, dest):
    os.makedirs(dest, exist_ok=True)
    src = CONTROL_PLANE + ":" + result_dir.rstrip("/") + "/."
    subprocess.run(["docker", "cp", src, dest], check=True)


def write_description(row, dest):
    fl = row.get("fl", {})
    fl_lines = []
    for peer, info in fl.items():
        fl_lines.append(
            "  - {}: trains={} merges={} rule={}".format(
                peer,
                info.get("trains"),
                info.get("merges"),
                info.get("merge_rule"),
            )
        )
    peers = "\n".join("  - " + p for p in row.get("peers", []))
    lines = [
        "# " + row["name"],
        "",
        "## Config (raw axes)",
        "- topology: " + str(row.get("topology")),
        "- model: " + str(row.get("model")),
        "- merge rule: " + str(row.get("merge")),
        "- balancing: " + str(row.get("balancing")),
        "- finetune: " + str(row.get("finetune")),
        "- duration: {} min".format(row.get("duration_min")),
        "- status: " + str(row.get("status")),
        "- env_id: " + str(row.get("env_id")),
        "- flip_analysis: " + str(row.get("flip_analysis")),
        *(["- original name (runner records + live logs): " + row["orig_name"]]
          if row.get("orig_name") else []),
        "",
        "## Peers",
        peers,
        "",
        "## FL per peer",
        "\n".join(fl_lines) if fl_lines else "  (none)",
        "",
        "## Contents of this folder",
        "- `<container>/output/databases/flows.sqlite` - the flow DB",
        "- `<container>/output/federated_network_module/` - FL logs "
        "(local_test, merged_test, *_train, merging_data, trained_labels, ...)",
        "- `<container>/output/alerts/` - SLIPS alerts",
        "- `metrics.md` - this run's metrics per peer, SLIPS / local / merged "
        "(written by results.py)",
        "- `plots/` - the runner's visualizations",
        "- `overall_score.json` - the runner's own pooled scores (superseded by metrics.md)",
        "- `manifest/` - run manifest",
        "- `flip_analysis/` - label-flip latency (flip_latency.json + plot)",
        "",
        "Copied from runner volume `" + str(row.get("result_dir")) + "`.",
        "",
    ]
    with open(os.path.join(dest, "description.md"), "w") as fh:
        fh.write("\n".join(lines))


def collect(row, force):
    name = row["name"]
    if row.get("status") != "finished":
        return "skip (status=%s)" % row.get("status")
    result_dir = row.get("result_dir")
    if not result_dir:
        return "skip (no result_dir)"
    dest = os.path.join(runs_dir(name), name)
    already = os.path.isdir(os.path.join(dest, "plots"))
    if already and not force:
        # refresh the description even when the copy is kept
        write_description(row, dest)
        return "exists (description refreshed)"
    docker_cp(result_dir, dest)
    write_description(row, dest)
    return "collected"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--force", action="store_true", help="re-copy even if present")
    ap.add_argument("--name", help="only this run name")
    ap.add_argument("--sweep", default="coresweep", help="sweep prefix (default coresweep)")
    args = ap.parse_args()
    sweep_dir = os.path.join(HERE, "experiments", args.sweep)
    os.makedirs(os.path.join(sweep_dir, "runs"), exist_ok=True)
    rows = load_rows(os.path.join(sweep_dir, "results.jsonl"))
    if args.name:
        rows = [r for r in rows if r["name"] == args.name]
    if not rows:
        print("no matching runs")
        return
    for row in rows:
        try:
            status = collect(row, args.force)
        except subprocess.CalledProcessError as exc:
            status = "ERROR docker cp: %s" % exc
        print("%-40s %s" % (row["name"], status))


if __name__ == "__main__":
    main()
