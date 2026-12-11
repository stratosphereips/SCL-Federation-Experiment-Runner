"""Fit the FL module's global scaler on Zeek conn logs, one file at a time.

Each flow goes through SLIPS's own Zeek parser (tab or JSON) and the FL
module's own _extract_flow_features, so the 18 features are exactly the ones
the module scales. StandardScaler.partial_fit then folds in one file after
another (the same result as one fit on all flows). A flow already seen in an
earlier file (same Zeek uid: labeled, unlabeled and combined copies of one
capture) is skipped. Writes the module's artifact format (features,
n_samples_seen, mean, var, scale) and a per-file manifest next to it.

Run it through fit_global_scaler.sh (inside the FL image, SLIPS code as cwd).
usage: fit_global_scaler.py OUT.json ROOT [ROOT ...]
"""

import json
import os
import sys
from dataclasses import asdict
from unittest.mock import MagicMock

import numpy as np
from sklearn.preprocessing import StandardScaler

sys.path.insert(0, os.getcwd())
from slips_files.core.input_profilers.zeek import ZeekJSON, ZeekTabs  # noqa
from modules.federated_network_module import (  # noqa
    federated_network_module as fnm,
)

CHUNK = 200_000


def conn_logs(root: str):
    """Every Zeek conn log under root, in sorted order."""
    for path, dirs, files in os.walk(root):
        dirs[:] = sorted(d for d in dirs if d != ".git")
        for name in sorted(files):
            if "conn" in name and name.endswith((".log", ".log.labeled")):
                yield os.path.join(path, name)


def parse(line: str, tabs: ZeekTabs, js: ZeekJSON):
    """One conn.log line (tab or JSON) as SLIPS's flow object, or None."""
    if line.startswith("{"):
        msg = {"type": "conn.log", "data": json.loads(line)}
        msg["interface"] = "default"
        flow, _ = js.process_line(msg)
    else:
        flow, _ = tabs.process_line({"type": "conn.log", "data": line})
    return flow or None


def fit_file(path: str, scaler, module, uids: set) -> dict:
    """Fold one file's new flows into the scaler; return its counts."""
    ZeekTabs.line_processor_cache = {}  # class-level: one #fields per file
    tabs, js = ZeekTabs(MagicMock()), ZeekJSON(MagicMock())
    counts = {"flows": 0, "duplicates": 0, "failed": 0}
    rows = []
    with open(path, errors="replace") as fh:
        for line in fh:
            if line.startswith("#") and not line.startswith("#fields"):
                continue
            try:
                flow = parse(line, tabs, js)
            except Exception:
                counts["failed"] += 1
                continue
            if flow is None:
                continue
            uid = getattr(flow, "uid", "")
            if uid and uid in uids:
                counts["duplicates"] += 1
                continue
            feats = module._extract_flow_features(asdict(flow))
            if feats is None:
                counts["failed"] += 1
                continue
            if uid:
                uids.add(uid)
            rows.append(feats)
            if len(rows) == CHUNK:
                scaler.partial_fit(np.asarray(rows, dtype=np.float64))
                counts["flows"] += len(rows)
                rows = []
    if rows:
        scaler.partial_fit(np.asarray(rows, dtype=np.float64))
        counts["flows"] += len(rows)
    return counts


def main() -> None:
    """Fit over every conn log under the roots and write the artifact."""
    out, roots = sys.argv[1], sys.argv[2:]
    module = object.__new__(fnm.FederatedNetworkModule)
    module.print = lambda *a, **k: None
    features = module._get_feature_order()
    scaler, uids, manifest = StandardScaler(), set(), []
    for root in roots:
        for path in conn_logs(root):
            counts = fit_file(path, scaler, module, uids)
            manifest.append((path, counts))
            print(f"{counts} {path}", flush=True)
    n = int(scaler.n_samples_seen_)
    used = sum(1 for _, c in manifest if c["flows"])
    # a root that is a git checkout is named by its remote @ commit
    known = os.environ.get("DATASET_SOURCES", "").split(";")
    names = [k or r for r, k in zip(roots, known + [""] * len(roots))]
    artifact = {
        "source": (
            f"{n} flows from {used} Zeek conn logs of {', '.join(names)} "
            "(repeated uids skipped), StandardScaler.partial_fit file by "
            f"file; SLIPS {os.environ.get('SLIPS_COMMIT', '?')[:9]}"
        ),
        "features": features,
        "n_samples_seen": n,
        "mean": scaler.mean_.tolist(),
        "var": scaler.var_.tolist(),
        "scale": scaler.scale_.tolist(),
    }
    with open(out, "w") as fh:
        json.dump(artifact, fh, indent=1)
        fh.write("\n")
    with open(out[: -len(".json")] + ".files.tsv", "w") as fh:
        fh.write("flows\tduplicates\tfailed\tpath\n")
        for path, c in manifest:
            fh.write(
                f"{c['flows']}\t{c['duplicates']}\t{c['failed']}\t{path}\n"
            )
    print(f"{n} flows, {used} files -> {out}")


if __name__ == "__main__":
    main()
