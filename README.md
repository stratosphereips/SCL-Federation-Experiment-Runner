# Federation Experiment Runner

A [StratoCyberLab (SCL)](https://github.com/stratosphereips/stratocyberlab)
plugin that runs federated learning experiments between
[Slips](https://github.com/stratosphereips/StratosphereLinuxIPS) peers.

It deploys a saved lab network through the
[Network Topology plugin](https://github.com/stratosphereips/SCL-Network-Topology-Creator),
drives it through a baseline, an attack and a monitor phase, collects every
peer's output when the run ends, and shows live metrics and charts in the SCL
dashboard. The experiments of the thesis in
[`thesis_experiments/`](thesis_experiments/README.md) were run with it.

It follows the SCL [plugin contract](https://github.com/stratosphereips/stratocyberlab/blob/main/docs/plugins.md):
`metadata.json`, `docker-compose.yml`, `scl-plugin-<id>-<name>` container
names, graceful SIGINT shutdown and a UI served through the dashboard.

## Requirements

- A running SCL checkout (it provides the `playground-net` Docker network).
- The Network Topology plugin from its branch
  [`jsvobo/slips-federation-testing`](https://github.com/stratosphereips/SCL-Network-Topology-Creator/tree/jsvobo/slips-federation-testing),
  installed in the same SCL. It builds the federation images
  (`federation_network-slips`, `-service`, `-attacker`) and deploys the
  topologies. The runner is tested with this branch: install it even when the
  plugin's `main` has moved on.
- The federation Slips image built from the Slips branch
  `fl_module_jan_rebased` (see [Slips version](#slips-version)).
- A topology saved in that plugin with the Slips peers, a pivot node
  (`attacker_pivot`) and, optionally, static attacker nodes (`role: attacker`).
  The runner never creates or edits topologies.
- For Aracne (the optional LLM attacker) only: a key for an OpenAI-compatible
  LLM endpoint. The shipped config uses CESNET e-INFRA.

## Install

```bash
cd /path/to/stratocyberlab
git clone -b jsvobo/slips-federation-testing \
  https://github.com/stratosphereips/SCL-Network-Topology-Creator.git plugins/network-topology
git clone https://github.com/stratosphereips/SCL-Federation-Experiment-Runner.git plugins/experiment-runner
cp plugins/experiment-runner/.env.example plugins/experiment-runner/.env
# edit .env: set CESNET_API_KEY if you will run Aracne
docker compose up -d --build     # restarts SCL; the dashboard rescans plugins
```

`.env` must exist before the build: the attacker image copies it in. Then
build the federation images through the topology plugin (see
[Slips version](#slips-version)). The runner adds two containers on
`playground-net`:

| Container | IP | Role |
|---|---|---|
| `scl-plugin-experiment-runner-control-plane` | `172.20.0.11` | UI and HTTP API on port 9003 |
| `scl-plugin-experiment-runner-attacker` | `172.20.0.12` | Aracne host; idles between runs |

The Network Topology plugin's control plane uses `172.20.0.13`. The addresses
are pinned so the plugins never race the challenge allocations of SCL.

Open the UI from the SCL dashboard (Plugins → *Federation Experiment Runner*)
or at `http://127.0.0.1:9003`. The port is bound to localhost only; from
another machine use an SSH tunnel:

```bash
ssh -N -L 9003:127.0.0.1:9003 user@server
```

## Slips version

The Slips peers must run the federated learning module from the Slips branch
[`fl_module_jan_rebased`](https://github.com/stratosphereips/StratosphereLinuxIPS/tree/fl_module_jan_rebased).
The runner does not build Slips; the topology plugin does, from the head of
that branch unless it is given a commit:

```bash
# head of fl_module_jan_rebased (the default, SLIPS_BRANCH of the topology plugin)
curl -s -X POST http://127.0.0.1:9002/api/images/build
# or one exact commit, such as a commit from the table below
curl -s -X POST http://127.0.0.1:9002/api/images/build \
  -H 'Content-Type: application/json' \
  -d '{"slips_ref": "bcb63ba430fdc6704c41c8c5545b10dae8e2a357"}'
```

The topology plugin builds Slips from the commit's own sources, with no
patches, and labels the image with the commit
(`org.stratosphere.slips.commit`). At every start the runner reads that label
from each peer and records it as a `slips_image` event, so every run says
which Slips it ran. Peers on different commits are recorded as an `error`
event. Running containers keep their image: after a change to the Slips
branch, rebuild the image before the next run.

The thesis runs used these commits of `fl_module_jan_rebased`:

| Commit | Used for |
|---|---|
| `9a478c17e` | grid runs with the RLH and LLH models |
| `59bcdd470` | grid runs with the RLH+LReLU model |
| `bcb63ba43` | blocking runs |

The head of the branch adds only docs to `bcb63ba43`, so it runs the same
code. The launchers in `thesis_experiments/` run on whatever image is built,
like the rest of the runner. To run on the code of an earlier block, build
its commit with `slips_ref`.

## Running an experiment

1. **Create** an experiment in the UI (or `POST /api/envs`): a name, the
   topology and the experiment settings (below).
2. **Start** it. Only one experiment runs at a time; a second start returns
   `409`.
3. Watch the live charts. When the run ends, the results are in its result
   directory and the charts are saved as PNG files.

### What a run does

**Start.** The runner asks the topology plugin to deploy the topology with the
experiment name as `log_name`. The topology plugin bind-mounts each Slips
peer's logs to the host while the run goes on:

```
<EXPERIMENTS_ROOT>/<experiment>/<peer>/slips          <- /var/log/slips
<EXPERIMENTS_ROOT>/<experiment>/<peer>/slips_output   <- /var/log/slips_output
```

A log directory left by an earlier experiment with the same name is moved
aside first. Then, on every Slips peer, the runner:

- writes ground-truth rules naming the attackers' IPs, so Slips labels the
  malicious flows and the models can be scored against ground truth;
- applies the peer whitelist, the blocking switch and the FL settings of the
  run, then restarts the peers;
- records the Slips commit the peers run.

It also resets the Aracne container and connects it with the pivot over a
small network of its own (`scl-plugin-experiment-runner-attack-net`).

**Baseline** (default 30 min). Benign traffic only; the static attackers are
held back. At the end of each Slips time window the FL module of every peer
trains its model, shares it with the other peers and merges what it received.

**Attack.** The static attackers in the topology start. If enabled, Aracne
starts attacking through the pivot; if it dies it is restarted up to three
times.

**Monitor.** Nothing new is attacked; the last windows close.

**Finish.** At the end of the monitor phase the runner:

1. pauses every experiment container and the Aracne container, so nothing
   keeps learning or attacking, then stops Aracne and returns its container
   to idle;
2. copies the results out (below);
3. optionally exports each container's whole filesystem to
   `archives/<name>.tar.gz` (off by default, about 5 GB per peer; each export
   is cut off after `ARCHIVE_EXPORT_TIMEOUT_S`);
4. renders the whole chart set once into `<EXPERIMENTS_ROOT>/<experiment>/plots/`
   and copies it next to the results;
5. stops the containers to free their memory, and optionally removes them.

Host bind mounts and volumes are never deleted. The phase shown stays
`monitor` while these steps run.

Statuses: `idle` → `deploying` → `running` (phase `baseline`, `attack`,
`monitor`) → `finished`, or `failed` / `stopped`. Every step is recorded as
an event in the experiment's record and shown in the UI.

### Experiment settings

Sent as `experiment_def` when creating an experiment. Every field is optional.

| Field | Default | Meaning |
|---|---|---|
| `baseline_minutes` | 30 | baseline length (≥ 0) |
| `attack_minutes` | 10 | attack length (≥ 1) |
| `monitor_minutes` | 5 | monitor length (≥ 0) |
| `aracne` | `false` | run Aracne during the attack |
| `aracne_delay` | 0 | seconds after attack start before Aracne begins |
| `action_limit` | 100 | maximum Aracne actions |
| `fl_preset` | none | a model preset (see [docs/federation.md](docs/federation.md)); it limits the four FL fields below to the values it allows |
| `fl_model_class` | image config | `random_projection_mlp`, `simple_mlp`, `random_projection_two_layer`, `random_projection_relu_mlp` |
| `fl_merge_rule` | image config | `average`, `trust_weighted`, `mean_with_closest`, `proximity`, `distance_weighted` |
| `fl_balancing` | image config | `weighting`, `undersample`, `none` |
| `fl_finetune` | image config | fine-tune after each merge (`true` / `false`) |
| `slips_alert_threshold` | image config (5) | Slips live alert threshold `detection.risk_accumulated_threat_level`, 0.5 to 15; lower gives more alerts |
| `slips_yaml_overrides` | `{}` | `{section: {key: value}}` written into every peer's Slips config |
| `peer_whitelist` | `all` | `all`: every peer whitelists every peer's IP as a source of alerts; `self`: each peer only its own IP; `off`: the whitelist stays as built |
| `slips_blocking` | `false` | turn on Slips blocking on every peer |
| `freeze_on_finish` | `true` | pause the containers at the end |
| `collect_on_finish` | `true` | copy the results out at the end |
| `archive_on_finish` | `false` | export each container's filesystem at the end |
| `plots_on_finish` | `true` | save the chart set at the end |
| `stop_on_finish` | `true` | stop the containers at the end |
| `remove_on_finish` | `false` | also remove them |

The UI form starts at 30 / 60 / 0 minutes with Aracne off. The FL fields only
change the Slips config inside the containers, so no image rebuild is needed
as long as the image's FL module knows the value.
`GET /api/fl-options` lists the allowed values.

### Results

Each run gets its own result directory, `results/<env id>_<name>/` in the
control plane's data volume (`/app/data`, volume
`scl-plugin-experiment-runner-data`):

| Path | Contents |
|---|---|
| `manifest/experiment.json`, `manifest/topology.json` | the settings, `run_id` (a hash of the configuration, the same for repeats of one setting), env id, start time; the deployed topology |
| `ip_assignment.json`, `containers.txt` | which container had which address |
| `<peer>/output/` | the peer's Slips output: `databases/flows.sqlite` (flows, ground-truth and Slips labels, evidence, alerts) and `federated_network_module/` with every FL module log |
| `<peer>/slips.log/` | the peer's main Slips log |
| `overall_score.json` | local vs merged model scores (see [docs/UI.md](docs/UI.md)) |
| `plots/` | the chart set saved at the end |
| `aracne/` | Aracne's logs, for runs with Aracne |
| `archives/` | container filesystems, if `archive_on_finish` was on |

The live logs stay under `<EXPERIMENTS_ROOT>/<experiment>/`, and the
experiment record with its event list is `/app/data/envs/<env id>.json`.
**Collect** in the UI rebuilds the result directory at any time.

**Delete** removes the record, its result directory and its live log
directory, but keeps anything another experiment still uses. **Stop** aborts
the running experiment and tears its topology down. Do not use it on an old
finished experiment: topology containers are shared between runs, so it would
tear down whatever runs on them now.

## HTTP API

Base URL: `http://127.0.0.1:9003`

| Method | Path | Description |
|---|---|---|
| `GET` | `/api/envs` | list experiments |
| `POST` | `/api/envs` | create one: `{"name", "topology_id", "experiment_def"}` |
| `GET` | `/api/envs/<id>` | status, phase, elapsed time, containers, result dir |
| `POST` | `/api/envs/<id>/start` | start the run (`409` if another runs) |
| `POST` | `/api/envs/<id>/stop` | abort the run and tear the topology down |
| `POST` | `/api/envs/<id>/rerun` | copy the experiment with a new id, ready to start |
| `POST` | `/api/envs/<id>/collect` | rebuild the result directory |
| `POST` | `/api/envs/<id>/delete` | delete the experiment and its data (`409` while it runs) |
| `GET` | `/api/envs/<id>/metrics` | `docker stats` of its containers |
| `GET` | `/api/envs/<id>/logs?container=<name>` | tail of a container's log; `aracne` reads Aracne's log |
| `GET` | `/api/envs/<id>/visuals` | JSON summary per peer, the overall score and the events |
| `GET` | `/api/envs/<id>/visuals/<chart>.png` | one chart; per-peer charts take `?peer=<name>` |
| `GET` | `/api/envs/<id>/live` | full-page live view of all charts |
| `GET` | `/api/topologies` | saved topologies of the topology plugin |
| `GET` | `/api/fl-options` | allowed FL values, presets, alert threshold range |
| `GET` / `POST` | `/api/fl-presets` | list or add model presets |
| `POST` | `/api/fl-presets/<id>/delete` | delete a model preset |

A run without the UI:

```bash
curl -s -X POST http://127.0.0.1:9003/api/envs -H 'Content-Type: application/json' \
  -d '{"name": "run-1", "topology_id": "<topology id>",
       "experiment_def": {"baseline_minutes": 30, "attack_minutes": 60, "monitor_minutes": 0}}'
curl -s -X POST http://127.0.0.1:9003/api/envs/<env id>/start
curl -s http://127.0.0.1:9003/api/envs/<env id>        # poll until "status": "finished"
```

## Live charts

The control plane reads the bind-mounted Slips logs while the run goes on and
renders the charts on request, so the dashboard shows them live. There are
joint charts covering all peers (timeline, detection metrics, local vs merged
over the fleet, training, labels, weight distances and similarity) and charts
repeated per peer (local vs merged per model version, label quality, trained
batches). [docs/federation.md](docs/federation.md) lists every chart, what it
shows and which log it reads. A chart whose data does not exist yet shows a
note instead.

## Attackers

- **Static attackers** are nodes of the topology, built and configured by the
  topology plugin. They are held back during the baseline; the runner releases
  them at attack start.
- **Aracne** is an LLM-driven attack agent, run from this plugin's attacker
  container (built from `aracne/attacker.Dockerfile`, pinned to a fixed Aracne
  commit). It gets SSH access to the pivot only and has to discover the rest
  of the network itself; `aracne/aracne-config.yaml` holds its goal, models
  and target. The SSH password there is the lab pivot's; at run start the
  runner writes the pivot's actual credentials into the config of the run.
  The container's firewall drops all traffic to and from `147.32.0.0/16`
  (the CTU university network).

## Configuration

Environment variables of the control plane:

| Variable | Default | Meaning |
|---|---|---|
| `TOPOLOGY_API_URL` | `http://scl-plugin-network-topology-control-plane:9002` | topology plugin API |
| `DATA_DIR` | `/app/data` | experiment records, results, presets |
| `EXPERIMENTS_ROOT` | `/var/lib/scl-experiments` | live Slips logs; must be the same directory the topology plugin writes to |
| `ARCHIVE_EXPORT_TIMEOUT_S` | `1200` | time limit of one container export at the end |
| `HOST`, `PORT` | `0.0.0.0`, `9003` | listen address |

`docker-compose.yml` mounts the Docker socket (the runner manages containers
through the host's Docker) and the host directory
`${EXPERIMENTS_ROOT:-/var/lib/scl-experiments}`.

## Tests

```bash
pip install numpy matplotlib pytest
python3 -m pytest tests -q
```

The tests run the HTTP server in-process with Docker and the topology plugin
mocked; they never touch real containers or logs.
[docs/TESTING.md](docs/TESTING.md) covers testing against real Docker.
The repository has a pre-commit config with `detect-secrets`; the baseline
lists the intentional lab credentials.

## Documentation

- [docs/UI.md](docs/UI.md): the dashboard, including the overall score panel.
- [docs/federation.md](docs/federation.md): FL model presets, the chart
  catalog, metric conventions and the files the FL module writes.
- [docs/architecture.md](docs/architecture.md): how logs reach the host and
  how the live charts are produced.
- [docs/TESTING.md](docs/TESTING.md): test suites and a manual end-to-end run.
- [thesis_experiments/README.md](thesis_experiments/README.md): the thesis
  experiments and how their results are made.

## License and citation

GPL-2.0, see [LICENSE](LICENSE). To cite, see [CITATION.cff](CITATION.cff).
