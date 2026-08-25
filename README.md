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

## What it does- **`env`** = one experiment: a saved topology (from the topology plugin) + an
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

The control plane reaches the topology plugin at
`http://scl-plugin-network-topology-control-plane:9002` (override with
`TOPOLOGY_API_URL`). The dashboard proxies the plugin UI at path
`/plugins/experiment-runner/`.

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
| `POST` | `/api/bake` | bake federation_network-* (via topology API) + the attacker |
| `GET` | `/api/bake` | bake status (which images exist) |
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
- `FEDERATION_BUILD_SOURCES` → mount point of the topology/runner source tree for
  baking `federation_network-*` images (passed through to the topology plugin).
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
federated-metric plots (ported from the thesis CLI visualizer) as PNGs served
by the API, so the dashboard shows them live:

| Endpoint | Description |
|----------|-------------|
| `GET /api/envs/<id>/visuals` | JSON summary: per-peer trains/merges/alerts, last loss/acc/F1/FPR, cumulative mal/ben labels + **lifecycle events** (device start / phase / aracne start & restart) |
| `GET /api/envs/<id>/visuals/<chart>.png` | rendered chart (`timeline`, `local_training`, `merged_training`, `combined_training`, `testing_evolution`, `cumulative_labels`, `cumulative_accuracy`, `merging_distances`); optional `?peer=<name>` |

The timeline overlays runner-tracked **lifecycle events** (which device started,
phase changes, Aracne start + auto-restarts) so you can see the run unfold in
the UI. The control plane needs `numpy` + `matplotlib` (already in its
`Dockerfile`).

## Attack model

Attack work is split across two device types:

- **Aracne pivot** (`attacker_pivot` node) — LLM-driven attacks; the plugin runs
  Aracne against it.
- **Static attacker** (`role: attacker` node, part of the topology) — deterministic
  `nmap -sS -A` + brute-forcing over the network subnet every 5 minutes. The old
  ad-hoc nmap/ssh attack loop inside the Aracne peer was removed.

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
5. **Stop** — the containers are `docker stop`ped so their **RAM is freed**
   (`docker pause` alone keeps it allocated). They stay **startable**: for a
   later look, `docker start <name>` resumes each peer with its exact
   end-of-run state. Host bind mounts and volumes (incl. the live SLIPS logs
   under `EXPERIMENTS_ROOT`) are **never touched** — collection and later
   forensics always read the intact host-side data.

Defaults (per experiment via `experiment_def`, all boolean):
`freeze_on_finish=true`, `collect_on_finish=true`, `archive_on_finish=true`,
`stop_on_finish=true`, `remove_on_finish=false`. With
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
