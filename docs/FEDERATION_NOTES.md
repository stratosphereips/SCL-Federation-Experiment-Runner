# Federation metrics & visuals — working notes

Structure of this endeavor: goals, invariants (what must NOT change), plot
conventions, data sources, and the pending SLIPS-side change list. Keep this
current when the plot suite or telemetry changes. Plugin canonical chart list:
`README.md` → *Live visuals*.

## Goals

1. **Faithful, readable live metrics** for federated SLIPS runs — every plot
   must answer (a) what is on the x axis, (b) what the numbers were computed
   against (GT vs train labels), (c) which model type (local / merged), (d)
   which peer — without guessing.
2. **Zero experiment slowdown from metrics.** No metric math inside SLIPS:
   the FL module only *serializes* what it already holds (confusion counts,
   weight vectors, timestamps). All computation happens in the plugin's
   `visualizer.py` (SLIPS CPU is reserved for detection + training).
3. **Same vocabulary everywhere** (charts, summaries, titles, docs).

## Invariants / minimal-change rules

- No changes to SCL core (stratocyberlab platform beyond the plugin mirror).
- FL module edits are rare, small, and additive-only (new telemetry files;
  existing log formats stay parse-compatible — the parser tolerates both
  headered and bare comp rows).
- Nothing in charts is invented: gated charts show an explicit explanation
  until their telemetry exists (weight-vector charts before the snapshot
  telemetry lands, comp charts before the first evaluation window).
- Bars only where counts are the point (label counts); everywhere else lines.

## Conventions (decided with the operator)

| Decision | Value |
|----------|-------|
| Titles | `<run name> — <what> — <using GT|using train labels> — <extra>`; "merged model" (not "federated"), no "(metrics)" |
| Undefined metrics | reported as `0.0` — sklearn `zero_division=0` convention (e.g. FNR with no malicious GT, FPR with no benign GT) **and visibly marked**: hollow chart markers + `0.00*` suffix in summaries (a `*` footnote explains) |
| GT balance readability | every evaluation-window tick carries `gt <mal>/<ben>` below the window label; the dashboard merged-vs-GT headline leads with `balAcc=((TPR+TNR)/2)` because plain accuracy is uninformative at ~99:1 imbalance |
| Window vocabulary | `training N` = full local run on window N (15 epochs); `merge N` = merge N (5 head epochs); ticks say which |
| X axes say exactly | epoch in training run / epoch offset in round / merge number / evaluation window (training point) / cumulative flows / training run / minutes |
| Peers | always sorted `slips-1, slips-2, …` (rows, legends, colors) |
| Timeline markers | red = attack start; red dashed = attack end (monitor). Baseline/attack phase noise and archive/freeze events are NOT in the legend |
| Trend lines | linear fit (`np.polyfit`) dashed annotations `↓/↑ x per merge` on weight-similarity plots |
| F1 of a window with no malicious GT | `0.0` by the convention above (was previously `None`/gap) |
| Overall score pairing | local vs merged comes from the dual streams (`local_test`/`merged_test`, both after head finetune) — `comp_merged_*` mirror one model's evals and are never used for pairing |
| Sparse/final windows | the headline is *tail-N pooled micro* (newest paired spans until ≥ 1000 evaluated flows); never whole-run (drift), never a 7-flow final span alone |
| Benign spans | perfect-benign spans excluded from F1 means (counted `·ben`); benign spans with FPs stay in as F1 = 0.0 (no hiding) |

## Data sources (who writes what)

Written by the FL module into `<slips_output>/federated_network_module/`
(host-mounted, live): `local_train.log`, `local_head_train.log`,
`merged_train.log`, `local_test.log`, `merged_test.log`, `comp_inferred_gt.log`,
`comp_test_inferred.log`, `comp_test_gt.log`, `comp_merged_inferred_gt.log`,
`comp_merged_test_gt.log`, `merging_data.log`, `training_network.log`, and
`weights/merge_XXXX.npz` (flat fc1 vectors per merge: `own`, `merged`,
`peer_<name>`). Lifecycle events (phases, `attacker_start`, `aracne_start`,
`aracne_restart`, archive progress) come from the runner's env record.

## Pending SLIPS-side changes (structured notes for later)

- ~~**L1 — test both models always.**~~ **DONE (2026-09-10).** The FL module
  now deep-copies the local weights after each full local training and, while
  merged, evaluates every flow with BOTH models; `merged_test.log` (legacy
  path) and `local_test.log` (local-only stream) both receive snapshots —
  one extra forward pass per flow when merged. Live from runs baked after
  this date.
- ~~**L2 — optional, zero-CPU: SLIPS-native detection metrics vs GT.**~~
  **RESOLVED: not needed (2026-09-10).** All metric series derive from the
  TP/FP/TN/FN tuples the comp logs already carry for both model types (local
  and merged, vs GT and vs train labels); the UI computes everything else.
  A "SLIPS-native detector vs GT" series would need flow-level detector
  verdicts (aggregates in `alerts.log` don't carry per-flow outcomes) —
  dropped unless a concrete comparison question appears.
- **L3 — cosmetic: bare comp rows.** `comp_merged_*` logs arrive without the
  `--- window_N ---` headers; the parser synthesizes window indices. If the
  module ever writes the headers there, nothing to change downstream.
- **L5 — pivot tooling incident (2026-09-10, fixed).** Aracne reconnaissance
  returned zero live hosts because the base device image
  (`scl-plugin-network-topology-ubuntu:0.1`) had **no nmap** — the agent's
  discovery command failed silently. Fixed by adding `nmap` to the base-image
  bake (both plugin sources patched + image rebuilt); router FW was
  investigated and is NOT in the way (pivot and services share one L2 /24;
  172.30.1.0/24 doesn't even exist in `og-fed-1`). Aracne goal text in
  `aracne/aracne-config.yaml` now names only the real subnet.
- **L4 — operational.** Finish archives are timeout-guarded
  (`ARCHIVE_EXPORT_TIMEOUT_S`, default 20 min, per export; partial kept as
  `.partial`). Seen live: a saturated host (load 60+, swap full) wedged a
  daemon-level `docker export` mid-file; the env label stays `monitor` while
  finish steps run — check `archive_progress` events before assuming a hang.
- ~~**L6 — overall score: which model wins?**~~ **DONE (2026-09-24).** Pinned
  panel on top of the graphs page: per-peer malicious-F1 local vs merged from
  the dual streams (L1). Headline = tail-N pooled micro (newest paired spans
  until ≥ 1000 evaluated flows, drift-safe); support = final span, mean of
  spans, micro over whole run; FP counts + perfect-benign exclusion counts;
  train-labels cross-check + label quality; weakest-variant peer highlighted
  (variants come from the topology). Served in `/visuals` JSON as
  `overall_score` and saved to `<result_dir>/overall_score.json`. Exact-value
  tests in `tests/test_visualizer.py`.
- **L7 — train-labels pairing gap.** `merged model vs train labels` is
  available (comp streams); the frozen *local-only* snapshot is never evaluated
  against inferred labels, so `local vs train labels` (post-finetune) stays at
  the window-close comp level only. If full 2×2 parity (local/merged × GT/train
  labels) is needed, the FL module should also evaluate the frozen local
  snapshot vs inferred labels into a new stream file (small, additive).

## Validation workflow (repeats after every visualizer change)

1. `python3 -m pytest tests/ -q` (runner + visualizer suites).
2. Render every chart over a real experiment dir (`visualizer.chart()` × joint
   + × peers) — must be all PNGs, plus per-peer order check.
3. Live endpoints: `GET /api/envs/<id>/visuals/{chart}.png` for a full sweep
   on the running control plane; structural audit (titles, legends, no bars).
4. If telemetry semantics changed: update module `README.md` → *Analysis
   Outputs* and this file.

## Model presets (FL axes)

The FL run is configured by four axes — `model_class`, `merge_rule`, `balancing`,
and fine-tuning (`finetune_head`, true/false). Instead of hand-setting them, the
UI exposes a single **Preset** dropdown backed by a curated catalog; selecting a
preset locks the axes it fixes and offers a chooser for the ones it leaves free.

- **Catalog**: `FL_PRESETS_DEFAULT` in `app.py`, persisted to
  `$DATA_DIR/fl_presets.json` (seeded on first use; an existing file — even empty
  — is authoritative, so deletes stick). Each axis is an allowed-set (one value =
  locked, several = chooser), so no invalid combo is selectable.
- **Endpoints**: `GET /api/fl-presets`; `POST /api/fl-presets` (add/replace,
  validated); `POST /api/fl-presets/<id>/delete`. Options feed also lists them at
  `GET /api/fl-options` under `presets` (+ `balancing`, and `mean_with_closest`
  / `proximity` / `distance_weighted` in `merge_rules`).
- **Resolution is authoritative** server-side (`normalize_experiment_def`): a
  chosen preset coerces every axis into its allowed-set, so a malformed client
  can't inject an invalid combo. The resolved 4-tuple + `fl_preset` id are stored
  on `experiment_def` (feed `run_id`) and injected into each peer's
  `slips_p2p*.yaml` by `_apply_fl_overrides`, then peers restart. The direction
  is purely **preset → settings**: there are NO code-level per-model
  restrictions (e.g. "MLP, finetune off" is expressed by picking `fedavg`,
  whose finetune axis is locked to False — never by forcing an axis based on
  the model choice).
- **Rules vocabulary**: `blending` was dropped (Oct 2026). `trust_weighted` now
  blends on RAW local trust — each peer weighs `1 − clamp01(score·confidence)`
  of our own threat verdict on its IP (`slips_reputation`; benign/unknown → 1),
  own anchored at 1. `distance_weighted` pins own at 1/2 and splits the rest
  proportional to each peer's flat-L2 distance to own. `distfed` preset = any
  model × `distance_weighted` × finetune on.
- **Propagation**: `model_class`/`merge_rule`/`balancing` are read by the image's
  FL module already, so they take effect on the next run with **no image rebuild**.
  `finetune_head` is new module code — it needs the SLIPS image rebuilt from a
  branch that carries it before the injected key has any effect.
- **Tests**: `tests/test_fl_presets.py` (resolution, add/delete/persistence,
  injection-reaches-peer).

## Artifacts saved per run

On finish the runner does: `freeze (pause)` → `collect` → `plots` → `stop`.

**One results dir per run**: `results/<env id>_<name>/` (assigned at run start; the
env id is a timestamp + random suffix). `run_id` is only the **config** hash (repeats
of one config share it) and is recorded in `manifest/experiment.json` with `env_id`,
`name`, `started_at`. Runs before Oct 13 2026 used `results/<run_id>/`, so reruns of
one config merged into and overwrote that dir; deleting an env never removes a dir
or live-log folder another env still points at.

- **`collect_on_finish` (default ON)** — docker-cp's **all per-peer output** into
  `results/<env id>_<name>/<peer>/output/`: `databases/flows.sqlite` (traffic + the
  `ground_truth_label` writeback + detection labels + evidence + alerts), every
  FL-module log (`local_test`, `merged_test`, `merged_train`, `trained_labels.jsonl`,
  `merging_data`, …), the other ML-module logs, plus `manifest/{experiment,topology}.json`
  and `overall_score.json`. This is everything analysis needs — on the order of tens of MB.
  Aracne runs also get `aracne/` = the attacker's whole log dir (`agent.log`,
  `context.log`, aracne's per-session `experiments/<stamp>_*/`), copied next to the
  peers' live logs too. The attacker is restarted and its log dir and `/tmp` emptied at
  every run start, so these logs contain that run only.
- **`freeze_on_finish` (default ON)** — a brief `docker pause` *before* collect so the
  docker-cp grabs a consistent `flows.sqlite` (no mid-write). It is **not** a saved
  artifact; it costs no disk.
- **`archive_on_finish` (default OFF)** — a `docker export` of each container's **whole
  filesystem** (~5 GB/peer), gzip'd into `results/<env id>_<name>/archives/`. We never analyse
  it, so it is **off by default**. Opt in (`archive_on_finish: true`) only for a forensic
  end-state snapshot; expect ~5 GB × peers of disk per run.

So a normal run saves the output artifacts (incl. the SLIPS sqlite), not the whole
container images.
