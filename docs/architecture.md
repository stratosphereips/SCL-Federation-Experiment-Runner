# Experiment Runner — Architecture: metrics loop, UI, and log mounting

How live metrics/visuals are produced and how the SLIPS logs reach the host, so
the dashboard can show them in real time.

## 1. Config the plugin reads

The runner reads configuration from **environment variables** (set on the
control-plane container) plus a **per-experiment definition** (`experiment_def`).

Environment:

| Var | Meaning | Default |
|-----|---------|---------|
| `TOPOLOGY_API_URL` | hostname of the topology plugin control plane | `http://scl-plugin-network-topology-control-plane:9002` |
| `DATA_DIR` | persistent storage (envs, results) | `/app/data` |
| `EXPERIMENTS_ROOT` | host base for live SLIPS logs (must equal topology plugin's) | `/var/lib/scl-experiments` |
| `ARCHIVE_EXPORT_TIMEOUT_S` | per-container `docker export` abort limit during the finish archive | `1200` (20 min) |

Per-experiment (`experiment_def`, normalized by `normalize_experiment_def`):

| Field | Meaning |
|-------|---------|
| `baseline_minutes` | pre-attack collection (`>=0`) |
| `attack_minutes` | Aracne attack window (`>=1`) |
| `monitor_minutes` | post-attack window (`>=0`) |
| `aracne` | bool — run Aracne (LLM attacks via pivot) |
| `aracne_delay` | seconds to wait after attack start before Aracne begins |
| `action_limit` | Aracne max actions (`>=1`) |

## 2. Log mounting (real-time host logs)

- SLIPS writes its runtime logs to `/var/log/slips` (main `slips.log`) and
  `/var/log/slips_output` (its `-o` output: alerts, `federated_network_module`,
  plots).
- When the **topology plugin** deploys the topology, it bind-mounts **only those
  two dirs** per slips peer to the host:

  ```
  <EXPERIMENTS_ROOT>/<experiment>/<peer>/slips          <- /var/log/slips
  <EXPERIMENTS_ROOT>/<experiment>/<peer>/slips_output   <- /var/log/slips_output
  ```

  where `<experiment>` is the `log_name` the runner sends (`= experiment name`)
  and `<peer>` is the device hostname (`slips-1`, …). Nothing else from the
  container is mounted.
- Docker auto-creates the host dirs; because they're bind-mounts, **every write
  by SLIPS lands on the host in real time** (files grow live — no end-of-run
  `docker cp` for SLIPS).
- The **runner control plane also mounts `EXPERIMENTS_ROOT`** (`docker-compose.yml`),
  so `collect` and the `Visualizer` read those host files directly.

## 3. Metrics / visuals loop — how it works

There is **no server-side aggregation loop**. The browser drives everything by
polling stateless endpoints; each request re-reads the tail of the live log
files and renders fresh.

**Browser side (the "loop"):**
- The detail view calls `refreshDetail(envId)` every **3 s** (and the env list
  every 5 s).
- Each tick fetches, in parallel:
  - `GET /api/envs/<id>` → status, phase, elapsed
  - `GET /api/envs/<id>/metrics` → `docker stats` snapshot (CPU/mem table)
  - `GET /api/envs/<id>/visuals` → JSON summary (per-peer trains/merges/alerts,
    last loss/acc/F1/FPR, cumulative mal/ben, **lifecycle events**)
  - `GET /api/envs/<id>/logs?container=aracne` → Aracne log tail
- It then points each chart `<img>` at
  `GET /api/envs/<id>/visuals/<chart>.png?_=<timestamp>`. The `?_=` param
  **cache-busts** so the browser re-fetches a fresh PNG every tick.

**Server side (stateless render):**
- `make_visualizer(env)` builds a `Visualizer` rooted at
  `<EXPERIMENTS_ROOT>/<experiment>/<peer>/slips_output/output`.
- `Visualizer.chart(name, peer)` reads `federated_network_module/*` (logs
  **tail-bounded**, last ~4 MB; plus `weights/merge_XXXX.npz` when the
  patched FL module writes them), parses with the federated parser, renders a
  matplotlib figure, and returns PNG **bytes** from a small signature-validated
  process cache — so repeated polls are cheap but always reflect the live logs.
- Chart registry (canonical list in README → *Live visuals*): joint charts
  rendered once (`timeline`, `joint_metrics`, `fleet_local_vs_merged`,
  `local_training`, `merged_training`, `cumulative_labels`,
  `cumulative_accuracy`, `merging_distances`, `finetune_undo`,
  `weights_magnitude`,
  `weights_correlation`, `weights_pca`); peer charts repeated per peer via
  `?peer=<name>` (`peer_timeline`, `peer_metrics`, `local_vs_merged`,
  `local_vs_merged_windows`, `sofar_local_vs_merged`, `label_quality`,
  `batch_summary`). The `/visuals` JSON summary advertises both lists
  (`joint_charts`, `peer_charts`) so the pages build the `<img>` grid
  dynamically for however many peers exist.
- `sofar_test.jsonl` (read in full by `parse_sofar`, part of the render-cache
  signature): per training close, model and scope, the confusion of the model
  on all traffic so far — training flows included, so optimistic; it feeds
  `sofar_local_vs_merged` and `overall_score()["sofar"]`, next to (not instead
  of) the honest `*_test*.log` streams.

## 4. Status on devices

- The runner tracks `env.status` (`idle|deploying|running|finished|failed|stopped`),
  the current `phase`, and per-container info via `docker stats`.
- **Lifecycle events** (`device_start`, `phase`, `aracne_start`, `aracne_restart`)
  are recorded into the env by `run_experiment` (atomic writes) and shown both
  in the **Lifecycle events** panel and overlaid on the timeline chart.
- Docker `ps`/`inspect`/`stats`/`logs`/`exec` are run via the mounted
  `docker.sock`, so the plugin never needs Docker installed inside SCL.

## 5. Where this all lives

- `visualizer.py` — parser + `Visualizer` (stateless PNG render).
- `app.py` — env model, `run_experiment` (phases + events), `/api/...` endpoints,
  `make_visualizer`, `collect_results`.
- `docker-compose.yml` — mounts `docker.sock` + `EXPERIMENTS_ROOT` for the
  control plane.
- The topology plugin (`app.py`) — bind-mounts the slips logs at deploy time.
