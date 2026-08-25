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
| **Bake all images** | button: builds `federation_network-*` (via the topology plugin) + the attacker image. |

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
| **Metrics (polling)** | per-container CPU/mem from `docker stats` |
| **Visuals (live)** | summary text per peer (trains, merges, alerts, last loss/acc/F1/FPR, cumulative mal/ben) followed by **8 charts** that re-render every ~3 s: `timeline` (with lifecycle overlays), `local_training`, `merged_training`, `combined_training`, `testing_evolution`, `cumulative_labels`, `cumulative_accuracy`, `merging_distances` |
| **Lifecycle events** | chronological log: `device_start` (which device came up), `phase`, `aracne_start`, `aracne_restart` |
| **Aracne / pivot log** | tail of the Aracne output (`?container=aracne` reads Aracne's log files inside the attacker) |

The charts are cache-busted `<img>` tags pointed at
`/api/envs/<id>/visuals/<chart>.png?_=<ms>` — the browser re-fetches a fresh
PNG every poll; the server renders it from the live tail of the mounted SLIPS
logs. "no live logs yet" means the peer's `slips_output` isn't present yet.

## Full lifecycle of a run (what the UI shows)

```
Create + start
  -> deploying  (topology deploys: slips peers, services, pivot, static attacker)
  -> running / baseline   (collecting; metrics fill; visuals empty)
  -> running / attack     (Aracne start event; static-attacker scans; lifecycle + timeline populate)
  -> running / monitor
  -> finished  -> Collect / Stop available
```

On the host, SLIPS logs are being written live to
`/var/lib/scl-experiments/<experiment>/<peer>/{slips,slips_output}` the whole
time — `docker inspect`/`ls` will show them growing before Collect even runs.
