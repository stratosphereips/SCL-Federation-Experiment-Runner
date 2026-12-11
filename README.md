# Experiment Runner — SCL plugin

Runs SLIPS federation experiments on top of the SCL **Network Topology** plugin.
It takes a **baked topology** (which already includes the connection pivot) and
drives it through baseline → attack → monitor phases, baking docker images,
attaching this plugin's **static attacker**, collecting logs, and exposing
realtime metrics in the SCL dashboard.

It is a plain SCL plugin and follows the [plugin contract][plugins-doc]
(`metadata.json`, `docker-compose.yml`, `scl-plugin-<id>-<name>` naming, graceful
SIGINT shutdown, iframe-proxied UI with relative paths).

[plugins-doc]: https://github.com/stratosphereips/stratocyberlab/blob/main/docs/plugins.md

## Documentation

- `docs/UI.md` — full dashboard UI guide (create form, env list/actions, detail + visuals/lifecycle).
- `docs/architecture.md` — metrics/visuals loop, UI wiring, and log bind-mounting.
- `docs/TESTING.md` — how to test the plugin + validate all baked dockers + a
  manual full-experiment runbook.
- `docs/FEDERATION_NOTES.md` — metrics/visuals working notes: goals, plot
  conventions, data sources, and the pending SLIPS-side change list (L1, L2, …).

## What it does

- **`env`** = one experiment: a saved topology (from the topology plugin) + an
  experiment definition (baseline / attack / monitor minutes, Aracne flags).
- Deploys the topology **via the topology plugin's HTTP API** (the pivot is part
  of the topology already — the runner does not create it).
- Owns a **static attacker** (`scl-plugin-experiment-runner-attacker`), **the
  same container every run**, built from the **predefined attacker Dockerfile**
  (kept unchanged, identical to the experiment project): it clones Aracne and
  bakes `aracne-config.yaml`, `summarizerConfig.yml` and `.env` at build time.
- Connects the attacker and the topology's pivot onto a **secondary small
  network** (`scl-plugin-experiment-runner-attack-net`), so Aracne reaches the
  pivot by hostname; the pivot stays on the topology's own network for services.
- Watches the run: **detects an experiment in progress**, streams **metrics**
  (JSON polling over `docker stats`), and tails the **Aracne / pivot log**.
- **Collects results** into a per-`env` result dir (`manifest/`,
  `ip_assignment.json`, `containers.txt`, per-peer SLIPS output, Aracne logs),
  keyed by a stable `run_id` (timestamp + manifest hash) so identical configs
  map to the same run across sweeps.
- Persists all `env`s so **old experiments can be selected and inspected** (and
  re-run / collected) later.

## Files

| File | Purpose |
|------|---------|
| `metadata.json` | Plugin metadata (`id: experiment-runner`, `ui_url` :9003) |
| `docker-compose.yml` | control plane + the static attacker container |
| `Dockerfile` | builds the control plane |
| `app.py` | HTTP API + env model + run lifecycle + metrics/logs |
| `aracne/` | the predefined attacker (Dockerfile kept unchanged + baked configs) |

## Install & start

Clone into the `plugins/` directory of a StratoCyberLab checkout, then:

```bash
cd /path/to/stratocyberlab
git clone <this-repo> plugins/experiment-runner
docker compose up -d --build   # restarts SCL; dashboard rescans plugin metadata
```

Two services come up on `playground-net`:

- `scl-plugin-experiment-runner-control-plane` (:9003, UI/API)
- `scl-plugin-experiment-runner-attacker` (static attacker, idles)

### Static IPs on `playground-net`

The federation plugins pin static addresses on `playground-net` so they stay
deterministically reachable and never race the challenge/class allocations
(the full SCL allocation table lives in `docs/development.md` of the SCL repo):

| IP            | Service                                   |
|---------------|-------------------------------------------|
| `172.20.0.11` | experiment-runner `control-plane` (:9003) |
| `172.20.0.12` | experiment-runner `attacker` (Aracne LLM) |
| `172.20.0.13` | network-topology `control-plane` (:9002)  |
| `172.20.0.14` | observability `control-plane`             |

`.11`/`.12` and `.13` are pinned in our own plugin compose files (this repo
and the network-topology repo). The observability plugin belongs to the SCL
repo, which we do not modify — its pin lives in an untracked local
`plugins/observability/docker-compose.override.yml`, keeping the SCL checkout
pristine and `git pull`-able. Federation-specific docs live here, not in SCL.

The control plane reaches the topology plugin at
`http://scl-plugin-network-topology-control-plane:9002` (override with
`TOPOLOGY_API_URL`). The dashboard proxies the plugin UI at path
`/plugins/experiment-runner/`.

## Running an experiment — step by step

What is needed, what happens, and why. The one-time setup (steps 0–1) is needed
once per machine; steps 2–8 are every run.

### 0. Prerequisites (once)

- **Baked images.** Everything runs from pre-built images so runs are fast and
  reproducible: `federation_network-slips` (+ `federation_network-attacker`,
  `federation_network-service`) and the two plugin images. Bake them via the
  **topology plugin** (its build-images flow / `build-images.sh`). The slips
  image is built topology-side from the SLIPS repo (`fl_module_jan_rebased`,
  resolved head at build time) using the branch's own `docker/Dockerfile` plus
  a thin federation layer — **no source overlays, ever**: every SLIPS/module
  change must be a commit on that branch (the legacy
  `thesis_project/slips.Dockerfile` + `slips/patches/` mechanism is retired,
  the thesis repo is legacy). **When you change the FL module or slides.yaml
  configs, re-bake** — running containers never see the change otherwise.
- **Aracne secret.** Create `.env` in **this repo root** with
  `CESNET_API_KEY=...` — the attacker Dockerfile bakes it into the image.
  Also check `aracne/aracne-config.yaml` (pivot target, planner/interpreter
  model, `summarizing: false` but the `summarizer_*` keys must stay defined).
- **A saved topology** in the Network Topology plugin that already contains:
  the SLIPS peers, the Aracne **pivot**, and (optionally) a static attacker
  node. The runner never creates or edits topologies.

### 1. Create the env (UI card or `POST /api/envs`)

Give it a name, pick the topology, set `baseline/attack/monitor` minutes and
Aracne options (`aracne`, delay, action limit). The runner normalizes the
finish flags: `freeze/collect/archive/plots/stop_on_finish=true`,
`remove_on_finish=false`. Name is slugified → log dir
`/var/lib/scl-experiments/<name>/`.

Optional per-run overrides patched into every slips peer's `slips_p2p*.yaml`
at start (no image re-bake; peers are restarted, event `fed_config`):

- `fl_model_class`, `fl_merge_rule`, `fl_class_weighting` — federation types;
  empty keeps the image-baked config. Selects in the UI card; registry served
  at `GET /api/fl-options`.
- `slips_yaml_overrides` — generic `{section: {key: scalar}}` patched into
  every peer's `slips_p2p*.yaml` at start (section-scoped replace-or-insert,
  no builder/bake changes). Reserved for experiment-level exploration:
  `federated_network_module.label_finalize_delay_windows` (K deferral),
  `anomaly_detection_https.training_hours` (SLIPS-native learn-then-detect
  baseline), detector toggles. Normalization allows identifier chars and
  scalar values only.
- `slips_alert_threshold` — the SLIPS **live** alert gate
  `detection.risk_accumulated_threat_level` (all its yaml occurrences are
  replaced). For live capture the evidence worker compares RATL =
  accumulated_threat_level × current risk weight against this value;
  **lower = more alerts** (more label volume for the FL module, more noise
  too). UI slider in the create card (descriptor also in
  `GET /api/fl-options`): range `0.5–15`, step `0.5`, baked default `5`
  (upstream default is `15`). Empty/invalid keeps the baked value.
  **Do not confuse** with `detection.evidence_detection_threshold` (0.20),
  which gates only *offline pcap analysis* and has no effect on live runs.

### 2. Start (`POST /api/envs/<id>/start`)

- The topology plugin deploys the containers and **bind-mounts each peer's
  runtime logs** to the host in real time (that mount is what powers the live
  visuals and final `collect` — no waiting for the end).
- Per peer the runner injects the **attacker-IP ground-truth rules** (event
  `attacker_ips`), so SLIPS's netflow labeler marks malicious flows and the
  `comp_*_vs_GT` metrics exist at all.
- Every slips peer IP (each peer's own included) is flat-pasted into every
  peer's `whitelist.conf` as `ip,<ip>,src,alerts` (event
  `peer_whitelist`) — SLIPS-layer suppression of p2p bootstrap self/peer
  reports until the upstream fix lands in develop. Source-only: evidence
  with a peer as the attacker is suppressed, attacks on a peer are kept
  (`both` dropped ~80% of attack evidence). Flows stay visible (GT eval +
  capture unaffected).
- An old log dir with the same name is archived aside (no window mixing).
- Status: `deploying → ready → running`. Only one experiment runs at a time
  (`409` if busy).

### 3. Baseline (N minutes)

Peers monitor benign traffic. Wall-clock **5-minute training windows** close
per peer (deterministic offset) → first local trainings + window comparisons
appear. Resume: dashboards start drawing from this point (visuals summary +
charts). Static attacker is gated off (firewall + no start file).

### 4. Attack (M minutes)

Events: `attacker_start` (static attacker begins deterministic nmap/brute
scans) + `aracne_start` (the LLM agent attacks via the pivot). Red **attack
start** line lands on every timeline. Windows now contain malicious flows →
`merged model vs GT` cumulative and per-window metrics move. If Aracne dies
the monitor thread **auto-restarts it (≤3 attempts, visible as events)**.

### 5. Monitor (K minutes, may be 0)

Nothing new is generated; the last in-flight windows close. Note the phase
label stays `monitor` while the **finish steps** below run — a long archive
on a loaded host is not a hang-up of the experiment logic itself (and each
export is timeout-guarded now).

### 6. Finish (automatic)

Freeze all containers → thaw attacker + `pkill` Aracne → **collect** results
→ **archive** each frozen container to `archives/*.tar.gz` (timeout-guarded,
partials kept) → **save the whole chart suite once** to
`<experiment>/plots/` (32 files) + a copy in the result dir → **`docker stop`**
to free the ~13 GB of container RAM (still startable later; `remove_on_finish`
optionally also removes them). Status `finished`.

### 7. After the run — where things live

| Place | Contents |
|-------|----------|
| `/var/lib/scl-experiments/<name>/` | live SLIPS logs per peer (`slips-N/`) + `plots/` (saved at finish) |
| result dir (`…/results/<env id>_<name>/`, one per run; `run_id` is only the config hash) | `manifest`, `ip_assignment.json`, `containers.txt`, per-container copies, `aracne/` logs (aracne runs; this run only), `archives/` forensic images (opt-in), `plots/`, `overall_score.json` (local-vs-merged verdict numbers, all-flows and conn-only scopes, + the optimistic all-traffic-so-far `sofar` block when the module wrote `sofar_test.jsonl`) |
| env record (`/app/data/envs/<id>.json`) | status, phases, full **event trail** (GT rules, restarts, archive progress, errors) |

### 8. Buttons afterwards

- **Rerun** — clone the env (same config, fresh id, fresh logs; old logs were
  archived aside). **Collect** — re-assemble results on demand.
- **Stop** — aborts the *live* run and tears the topology down. Do **not**
  Stop stale envs of past runs: the topology containers are *shared* across
  runs, so Stop on an old record would tear down whatever is currently using
  them (a stuck old record can be marked stopped by editing its env JSON
  instead — ask before doing it).

### SSH tunnel for remote access

The UI/API binds to `127.0.0.1:9003` only. From a laptop:

```bash
ssh -N -L 9003:127.0.0.1:9003 user@server
# then open http://127.0.0.1:9003 on the laptop (or /plugins/experiment-runner/ via the dashboard)
```

## HTTP API

Base URL (local): `http://127.0.0.1:9003`

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/envs` | list experiments (incl. status / in-progress flag) |
| `POST` | `/api/envs` | create an env from `topology_id` + `experiment_def` |
| `GET` | `/api/envs/<id>` | env status (phase, elapsed, pivot, peers) |
| `POST` | `/api/envs/<id>/start` | deploy topology, attach attacker, run phases |
| `POST` | `/api/envs/<id>/stop` | stop + abort the run, tear down |
| `POST` | `/api/envs/<id>/rerun` | clone the env (same config, new id, ready to start) |
| `POST` | `/api/envs/<id>/collect` | collect results into the per-env result dir |
| `GET` | `/api/envs/<id>/metrics` | realtime metric snapshot (JSON polling) |
| `GET` | `/api/envs/<id>/logs?container=<name>` | tail a container's log (`aracne` = Aracne files) |
| `GET` | `/api/topologies` | list topologies from the topology plugin |

Minimal headless run:

```bash
# create (bake config via topology plugin first)
curl -s -X POST http://127.0.0.1:9003/api/envs -H 'Content-Type: application/json' \
  -d '{"name":"run-1","topology_id":"<topology-id>",
       "experiment_def":{"baseline_minutes":2,"attack_minutes":10,"monitor_minutes":5}}'
# start it
curl -s -X POST http://127.0.0.1:9003/api/envs/<env-id>/start
# watch it (JSON polling)
while true; do curl -s http://127.0.0.1:9003/api/envs/<env-id>/status; sleep 3; done
# aracne / pivot log
curl -s "http://127.0.0.1:9003/api/envs/<env-id>/logs?container=<pivot>"
```

## Configuration

- `.env` → **baked into the attacker at build time** (the predefined Dockerfile
  `COPY`s it to `/opt/aracne/.env`). Set `CESNET_API_KEY=...` here before
  building the attacker. Start from `.env.example`.
- `aracne/aracne-config.yaml` → the Aracne config (pivot-only SSH target
  `connect`, baked to `/opt/aracne/config.yaml`).
- Federation images (`federation_network-*`) are built by the topology plugin
  from its own sources; each run records the SLIPS commit its peers run as a
  `slips_image` event.
- `TOPOLOGY_API_URL` → topology plugin control plane hostname.
- `EXPERIMENTS_ROOT` → host base of the live SLIPS logs (must equal the topology
  plugin's `EXPERIMENTS_ROOT`). The control plane mounts it so `collect` reads
  the real-time logs directly.

## Live runtime logs

Starting an experiment deploys the topology with `log_name=<experiment name>`,
so the **Network Topology** plugin bind-mounts each SLIPS peer's runtime logs to
the host in real time:

```
<EXPERIMENTS_ROOT>/<experiment>/<peer>/slips
<EXPERIMENTS_ROOT>/<experiment>/<peer>/slips_output
```

`collect` prefers these mounted logs (no end-of-run `docker cp` for SLIPS) and
falls back to `docker cp` if the mount isn't present.

## Live visuals

A `Visualizer` in this plugin reads the real-time mounted logs and renders the
federated-metric plots (following the thesis CLI visualizer: per-peer metric
*series*, window labels on ticks, linear-regression trend lines on
weight-similarity plots) as PNGs served by the API, so the dashboard shows
them live. Metrics use one vocabulary everywhere: per evaluation window or
cumulative flows, `acc / TPR / TNR / Precision / Recall / FPR / FNR / F1`, for
the model types `local` and `merged`, each `using GT` and
`using train labels`. Titles follow
`<run name> — <what> — <using GT|using train labels> — <extra>`.

| Endpoint | Description |
|----------|-------------|
| `GET /api/envs/<id>/visuals` | JSON summary: per-peer trains/merges/alerts, last loss/acc/F1/FPR, cumulative mal/ben labels, latest-window metric combos, **`overall_score`** (local-vs-merged verdict block) + **lifecycle events** (device start / phase / aracne start & restart) |
| `GET /api/envs/<id>/visuals/<chart>.png` | rendered chart; peer charts repeat per peer via `?peer=<name>` |

### Overall score (pinned panel)

The top of every experiment's live/graphs page shows the **overall score** —
the plain-numbers local-vs-merged verdict, computed from the dual testing
streams (`local_test.log` / `merged_test.log`, both model states after head
fine-tuning). Per peer: malicious-class F1 for the **tail-N pooled micro**
headline (newest paired spans until ≥ 1000 evaluated flows pooled,
drift-safe), final span, mean-of-spans, micro over the whole run, FPs (never
hidden), ΔF1 trend, plus the train-labels cross-check and label quality.
Perfect-benign spans are excluded from means (counted); spans with false
positives stay at F1=0. Details: `docs/UI.md` → *Overall score panel*. Saved
to `<result_dir>/overall_score.json` at collect.

Joint charts (all peers, one figure, peers in natural order; titles read
"<run> · <subject>", windows "wN"): `timeline` (training, merge and the alert
count at every window close on a wall-clock axis; attack start/end markers),
`joint_metrics` (window-close predictions vs GT: Acc, F1, MCC, FPR, FNR),
`fleet_local_vs_merged` (local vs merged per model version, pooled over
peers, all flows + MCC conn only), `local_training` (end-of-training values
per window), `merged_training` (stitched epochs: 15 full local, then 5 head
fine-tune of local and merged), `cumulative_labels` (labeled vs GT
malicious/benign, cumulative), `cumulative_accuracy` (local model vs its
labels, cumulative), `merging_distances` (fc1 distance from local),
`finetune_undo` (share of the merge the local and merged fine-tunes undo per
model version: 1 = they end on the same model, 0 = as far apart as merged),
`weights_magnitude` (fc1 norm), `weights_correlation` (peer×peer cosine of
fc1), `weights_pca` (3D PCA of the fc1 trajectory per peer).

Peer charts (one per peer): `peer_timeline`, `peer_metrics` (predictions vs
GT and vs labels), `local_vs_merged` (running score per model version, local
vs merged, version-aligned), `local_vs_merged_windows` (one point per model
version), `sofar_local_vs_merged` (local vs merged,
re-scored on all traffic so far at each training close: Acc, F1, MCC, FPR,
FNR on all flows + MCC conn only), `label_quality` (precision + recall of
labels vs GT), `batch_summary` (trained batch per window). The plot catalog
with what each chart reads is in `thesis_experiments/MANIFEST.md` on the
thesis branch.

`federated_network_module/sofar_test.jsonl` (newer FL module builds): one
JSON row per training close, model (`local`, `merged`) and
scope (`all` / `conn`) with the confusion of that model on **every flow
ingested so far** — including the flows it trained on, so it is optimistic by
design and complements (never replaces) the honest online streams above. It
feeds `sofar_local_vs_merged` and the `sofar` block of `overall_score`
(per-peer series, final local vs merged at the last close with both, fleet
pool); runs without the file simply get `sofar: null` and a gated chart.

The cosine/magnitude/PCA/correlation weight charts read per-merge flat weight
vectors (`federated_network_module/weights/merge_XXXX.npz`, written by the
patched FL module in `thesis_project/slips/patches/`); they render
automatically once the telemetry exists. The timeline legend is minimal on
purpose: red **attack start** / red dashed **attack end (monitor)** lines plus
train/merge/alert markers — baseline/attack/monitor phase noise and
archive/freeze events are dropped. Undefined metrics (denominator 0) are
reported as `0.0` (sklearn's `zero_division=0` convention) everywhere, so
series never break. The control plane needs `numpy` + `matplotlib` (already
in its `Dockerfile`).

## Attack model

Attack work is split across two device types:

- **Aracne pivot** (`attacker_pivot` node) — LLM-driven attacks; the plugin runs
  Aracne against it.
- **Static attacker** (`role: attacker` node, part of the topology) — a fresh
  `nmap -sS -A` sweep of its subnet every `ATTACK_INTERVAL` (default 60 s) plus
  an SSH brute-forcing pass per discovered host with hydra (nmap's ssh-brute
  NSE is unusable in its image — libssh2 too old — so nmap discovers and hydra
  attempts). High cadence is on purpose: labels are fed from SLIPS alerts
  which are aggregated per (profile, timewindow), so attack evidence must
  arrive every window. The old ad-hoc nmap/ssh attack loop inside the Aracne
  peer was removed.

## End-of-run lifecycle

At the **end time mark** (after the monitor phase) the run freezes the whole
experiment immediately — nothing keeps learning, sharing models, or attacking
past the experiment window:

1. **Freeze** — `docker pause` on every experiment container + the attacker.
2. **Thaw attacker** — it is `unpause`d and aracne is `pkill`ed so the static
   attack device is idle and reusable for the next run.
3. **Collect** — `collect_results` runs right away (`docker cp` works on paused
   containers; SLIPS logs prefer the live bind mounts).
4. **Archive** — every frozen container is exported to
   `<result_dir>/archives/<name>.tar.gz` (+ `index.json`) so the exact
   end-of-run filesystem is stored with the results for later forensics.
   Each export is timeout-guarded (`ARCHIVE_EXPORT_TIMEOUT_S`, default 20
   min): a wedged export is killed, the partial stream kept as
   `<name>.tar.gz.partial`, an error event recorded, and the finish path
   continues — a saturated host can no longer freeze an experiment in the
   `monitor` phase forever.
5. **Plots** — the whole chart suite (joint once + per peer) is rendered once
   into `<experiment>/plots/` with a copy in `<result_dir>/plots/`, so
   finished experiments keep their plots without any live re-render.
6. **Stop** — the containers are `docker stop`ped so their **RAM is freed**
   (`docker pause` alone keeps it allocated). They stay **startable**: for a
   later look, `docker start <name>` resumes each peer with its exact
   end-of-run state. Host bind mounts and volumes (incl. the live SLIPS logs
   under `EXPERIMENTS_ROOT`) are **never touched** — collection and later
   forensics always read the intact host-side data.

Defaults (per experiment via `experiment_def`, all boolean):
`freeze_on_finish=true`, `collect_on_finish=true`, `archive_on_finish=true`,
`plots_on_finish=true`, `stop_on_finish=true`, `remove_on_finish=false`. With
`remove_on_finish=true` the stopped containers are also `docker rm`'d
(without `-v`, so volumes persist); the compressed archives still hold the
full end-of-run filesystem and re-checks are possible by importing a
snapshot with `docker import archives/<name>.tar.gz`.

`POST /api/envs/<id>/stop` unpauses before tearing the topology down, so a
frozen run can always be dismantled cleanly.

Experiment containers are discovered strictly per run: only the deployed
topology's own containers (`scl-topology-<topology_id>-*`) are touched, never
the SCL platform or other stacks that happen to be running.

## Notes / roadmap

- The run lifecycle (deploy → ready → baseline → attack → monitor → finished)
  is implemented in `run_experiment()`. Stop aborts the running thread and asks
  the topology plugin to tear down.
- Aracne is started by exec'ing the venv directly (`start_aracne`, gated behind
  `experiment_def.aracne`), honoring `ARACNE_DELAY` + `action_limit` (a per-run
  config is written). Its log is read from
  `/opt/aracne/logs/{aracne_output,context}.log` inside the attacker. Background
  nmap/SSH attacks from the pivot are enabled and produce alerts.
- Result collection writes the layout defined in `design.md` of the topology
  plugin and `docs/scl-plugins-design.md` of the experiment project.
- Roadmap: scale validation 5 → 10 → 20 → 50 nodes; a future Battery/Sweep
  entity composing many `env`s for `experiment × topology` sweeps.
