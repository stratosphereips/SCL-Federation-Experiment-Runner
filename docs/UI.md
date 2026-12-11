# Experiment Runner — UI Guide

The plugin UI is served through the SCL dashboard (Plugins → *Federation
Experiment Runner* → iframe) or directly at `http://127.0.0.1:9003`. It is a
single-page dashboard with three areas: **New experiment**, **Experiments**
list, and the **detail** panel.

![dashboard layout]

## 1. New experiment (top card)

| Field | Meaning |
|-------|---------|
| **Name** | experiment name; becomes the `experiment` segment on the host log path (`EXPERIMENTS_ROOT/<name>/<peer>/...`). Slugified. |
| **Topology** | dropdown of saved topologies (loaded from the Network Topology plugin). The topology already contains the SLIPS peers + Aracne pivot + optional Static attacker. |
| **Baseline (min)** | pre-attack collection window. |
| **Attack (min)** | Aracne attack window (**min 1**). During it, Aracne (if enabled) runs LLM attacks via the pivot. |
| **Monitor (min)** | post-attack window. |
| **Aracne** | enable the LLM attacker (requires a real `CESNET_API_KEY` baked into the attacker image). |
| **Aracne delay (s)** | seconds to wait after attack start before Aracne begins (let baseline/stealth settle). |
| **Action limit** | max Aracne actions per run. |

**Create + start** validates, persists the env, deploys the topology, and begins
the run. Errors are shown under the form.

## 2. Experiments list

Each row shows: name, `id`, `run_id`, whether results are saved, and a status
**badge**:

- `idle` — saved, not started
- `deploying` / `running` (with current `phase`) — **in progress**
- `finished`, `failed`, `stopped`

Per-row actions:

| Button | Action |
|--------|--------|
| **Open** | open the detail panel and start polling it (every ~3 s) |
| **Start** | begin the run (idle/failed) |
| **Stop** | abort the run + tear down the topology |
| **Rerun** | clone the env (same config, new id) — review or start again |
| **Collect** | assemble results into the per-`run_id` result dir |

Only one experiment runs at a time; starting a second returns `409`.

## 3. Detail panel

Fill-in top line: **status, phase, elapsed time, pivot, peers, result dir**.

| Section | Shows |
|---------|-------|
| **Overall score (pinned, top)** | the local-vs-merged verdict panel — see *Overall score panel* below |
| **Metrics (polling)** | per-container CPU/mem from `docker stats` |
| **Visuals (live)** | per peer: first the **merged model vs GT cumulative** row (acc/F1/FPR/FNR over all evaluation windows + TP/FP/TN/FN), then local/train-labels window stats; below it a **dynamic chart grid** (joint charts once + per-peer charts repeated for every discovered peer — peers showing up later are added on the next poll). Chart inventory: see README → *Live visuals*. |
| **Lifecycle events** | chronological log: `device_start`, `phase`, `attacker_ips` (GT rules), `attacker_start`, `aracne_start`, `aracne_restart` (auto-restarts incl. attempts), `archive_progress`, `plots`, `frozen/archived/stopped`, `error` |
| **Aracne / pivot log** | tail of the Aracne output (`?container=aracne` reads Aracne's log files inside the attacker) |

## Overall score panel (local vs merged)

Pinned at the top of the experiment's live/graphs page. Answers the two
questions the federation runs exist for: **does the merged model beat the
local one on the weakest peer, and does it beat it on average across peers?**

| Column / line | Meaning |
|---|---|
| headline strip | macro-average **ΔF1 (merged − local)** over the per-peer *tail pools* + merged ≥ local count (better/worse/even) + support mean-of-spans ΔF1 |
| per-peer rows | variant (from the topology builder; **weakest is highlighted orange**), paired spans, **tail pool** (spans pooled / flows covered / span the pool reaches back to), **F1 tail (l/m)** (bold headline), **ΔF1 tail**, F1 last (l/m), ΔF1 last, ΔF1 mean, ΔF1 micro-all, FP local/merged, ΔF1 trend `+·−` over the last 8 pairs |
| F1 labels | current (post-merge) model vs its **own training labels** — control for label noise |
| label qual | the training labels vs **ground truth** — how far the attack labels sit from injected GT |
| all traffic so far | only when the module wrote `sofar_test.jsonl`: fleet **MCC local → merged** (Δ) per scope, confusions pooled over peers at each peer's last close with both models. Scored on every flow so far, **training flows included — optimistic**, a complement to the honest columns, never the verdict (`overall_score.sofar`) |

**Metric rules (kept deliberately boring so the numbers can't lie):**

- Data source = the dual testing streams (`local_test.log` / `merged_test.log`,
  both model states evaluated **after** their head fine-tuning over the same
  flows per window). The `comp_*` window-close logs mirror one model's
  predictions and are *not* used for pairing.
-   F1 of the **malicious class**, computed per model-version span (spans are
  delimited by `New local model (window_N)` markers; a span's confusion tuple
  is its last cumulative line). Spans paired by index across the two streams.
- **Tail-N headline**: newest paired spans pooled backwards until ≥ 1000
  evaluated flows (`min_samples`). Drift-safe: never whole-run; sparse final
  windows only reach back as far as needed, and the pool size is printed.
- **Perfect-benign spans** (nothing malicious in GT, nothing predicted
  malicious) are *excluded* from F1 means and counted separately `(·ben)`;
  benign spans **with false positives stays in as F1 = 0.0** — FPs are never
  hidden.
- Tests cover the pairing, exclusions and mixed better/worse verdicts with
  exact expected values (`tests/test_visualizer.py`).

The same numbers are served machine-readable at
`GET /api/envs/<id>/visuals` under `overall_score`, and written to
`<result_dir>/overall_score.json` at collect time.

The charts are cache-busted `<img>` tags pointed at
`/api/envs/<id>/visuals/<chart>.png?_=<ms>` — the browser re-fetches a fresh
PNG every poll; the server renders it from the live tail of the mounted SLIPS
logs. "no live logs yet" means the peer's `slips_output` isn't present yet.

## Full lifecycle of a run (what the UI shows)

```
Create + start
  -> deploying  (topology deploys: slips peers, services, pivot, static attacker; GT rules injected)
  -> running / baseline   (collecting; first 5-min windows close; visuals populate)
  -> running / attack     (attacker_start + aracne_start events; red attack-start marker)
  -> running / monitor    (last windows close; label stays while FINISH steps run)
  -> finished             (freeze -> collect -> archive (timeout-guarded) -> plots saved -> docker stop)
```

Long-lived `running / monitor` state = finish steps in progress (the archives
are multi-GB; see `archive_progress` events) — not a hang, unless one export
exceeds the timeout and is reported as an `error` event instead.

On the host, SLIPS logs are being written live to
`/var/lib/scl-experiments/<experiment>/<peer>/{slips,slips_output}` the whole
time — `docker inspect`/`ls` will show them growing before Collect even runs.
