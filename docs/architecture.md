# Architecture: logs, live charts and run state

How the Slips logs reach the host while a run goes on, how the live charts
are produced from them, and where the state of a run is kept. Settings and
environment variables are listed in the [README](../README.md#configuration).

## Code

- `app.py`: the HTTP API and UI, the experiment records, the run
  (`run_experiment`: setup, phases, finish), result collection
  (`collect_results`) and the overall score.
- `visualizer.py`: parsers for the FL module's logs and the `Visualizer`,
  which renders the charts as PNG.
- `aracne/`: the Aracne container (Dockerfile, entrypoint, config).
- `docker-compose.yml`: the control plane and the Aracne container; mounts
  the Docker socket and `EXPERIMENTS_ROOT` into the control plane.

## Logs on the host

Slips writes its main log to `/var/log/slips` and its output (alerts, the
`federated_network_module/` logs, its database) to `/var/log/slips_output`.
When the topology plugin deploys a topology for the runner, it bind-mounts
these two directories of every Slips peer to the host, and nothing else:

```
<EXPERIMENTS_ROOT>/<experiment>/<peer>/slips          <- /var/log/slips
<EXPERIMENTS_ROOT>/<experiment>/<peer>/slips_output   <- /var/log/slips_output
```

`<experiment>` is the `log_name` the runner sends (the experiment name) and
`<peer>` is the peer's hostname (`slips-1`, …). Because they are bind
mounts, every write by Slips is on the host at once.

The control plane mounts the same `EXPERIMENTS_ROOT`, so the visualizer and
`collect` read the host files directly. `collect` falls back to `docker cp`
when a peer's mount is missing.

## Live charts

There is no aggregation loop on the server. The browser polls, and every
request reads the current logs and answers from them.

**Browser.** The detail panel refreshes every 3 seconds (the list every 5).
Each refresh fetches the experiment's status, `docker stats` metrics, the
`/visuals` JSON summary and the Aracne log tail, then points every chart's
`<img>` at `/api/envs/<id>/visuals/<chart>.png?_=<timestamp>`; the timestamp
makes the browser fetch a fresh image. The live page (`/api/envs/<id>/live`)
does the same, its numbers every 4 seconds and its charts every 8.

**Server.** `make_visualizer(env)` builds a `Visualizer` over the peers'
`slips_output/` directories. `Visualizer.chart(name, peer)` parses the FL
module's logs, renders the chart with matplotlib and returns PNG bytes.
Logs are read from their end, at most the last 4 MB, except the scoring logs
and `sofar_test.jsonl`, which are read in full. Rendered charts are cached
under a signature of their input files (name, modification time, size), so
repeated polls are cheap and a changed log always gives a new chart.

The `/visuals` JSON lists the joint and the per-peer chart names
(`joint_charts`, `peer_charts`), so the pages build the chart grid for
however many peers there are. The charts themselves are described in
[federation.md](federation.md#charts).

## State of a run

- Each experiment is a JSON record in `$DATA_DIR/envs/<id>.json`: its
  settings, `status` (`idle`, `deploying`, `running`, `finished`, `failed`,
  `stopped`), current `phase`, containers, result directory and its list of
  events. Records are written atomically.
- A run is a thread inside the control plane. Stop sets an event the thread
  checks between and during its steps.
- `run_experiment` records every step as an event; the UI shows them as the
  event list and as markers on the timeline charts.
- The control plane runs `docker` commands (`ps`, `inspect`, `stats`, `exec`,
  `pause`, `cp`, `export`, `stop`) against the host's Docker daemon through the
  mounted socket. It only touches the deployed topology's own containers
  (`scl-topology-<topology id>-*`) and its own Aracne container, never other
  SCL containers.
