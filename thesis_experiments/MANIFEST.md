# MANIFEST — federated SLIPS thesis experiments

**Updated 2026-11-13.** Clean rewrite 2026-10-17; on 2026-11-13 the grid became
the only thesis evidence and every earlier sweep moved to §15 (history). This
file states the CURRENT state only: when a fact changes, change it here and bump
the date. Lives at
`SCL-Federation-Experiment-Runner/thesis_experiments/` on branch
`jsvobo/thesis-experiments`; `~/thesis_experiments` is a symlink to it.

Plain language on purpose. If a sentence needs a glossary, it is wrong.

**2026-12-07 — final state.** All thesis runs are done: 140 grid runs
(`run_ids_proposed.csv`, IDs 1-140) and 18 blocking runs (B1-B18). The thesis
tables, figures and data are `results/thesis/`, made by `thesis_results.py`
(byte-identical on rerun). `README.md` in this folder is the human entry
point: experiment design, which launcher ran which runs, how the results are
made. No new runs; do not run `results.py update` (it would regenerate and
auto-commit the old per-sweep reports).

The folder was cleaned on 2026-12-07 to what produced those results. Removed
from the tree, still in git history at `13f8b28`
(`git show 13f8b28:thesis_experiments/<path>`): `sweep_controller.py`,
`sweep_labeling_strategies.py`, `sweep_deferral_strategies.py`,
`probe_census.py`, `attacker_footprint.py`, `label_flip_check.py`,
`run_slips_unit_tests_isolated.sh`, `post_sweep.sh`, `finalize_runs.py`,
`SCRIPTS.md`, `experiments/README.md`, `experiments/blksmoke/`,
`experiments/rlhrprobe/`, `experiments/grid/r0gate/`,
`experiments/blocking/analysis/`, `results/{coresweep,fcsweep,lrsweep,nobaseline,scshare,varsweep}/`,
the reports in `results/grid/` and `results/blocking/` (`RESULTS.md`,
`STATS.md`, `metrics_*.csv`, `peers.csv`, `runs.csv`, `stats_*.csv`) and the
counts of the 10 grid runs outside the thesis set. Paths to these files below
refer to that commit. Untracked data on disk (`experiments/*/runs/`, the
SQLite databases, superseded runs) was not touched. Added: the grid launchers
`experiments/grid/{chain,full_chain,full_chain2,followups}.sh`,
`experiments/grid/hackerlab_watch.py` (parallel RLHR lanes) and `tests/`.
Sections 9-13 below are as of 2026-11-19 apart from the fixes marked
2026-12-07.

---

## 0. The question

Does merging locally-trained models across peers beat each peer's own
local-only model? The peers are SLIPS detectors of three deliberately unequal
strengths — **strong**, **middle** and **weak** (§7) — in three topologies (§2):

| topology | SLIPS peers | static attackers | service hosts |
|---|---|---|---|
| small | 1 strong + 1 weak (no middle) | 1 | none |
| medium | 1 strong, 1 middle, 1 weak | 2 | 2 (ftp; snmp + web) |
| large | 3 strong, 3 middle, 1 weak | 3 | 4 (ftp; web; snmp + web; sqlite) |

We only ever believe a number if it is honestly tied to the exact model, data
and labels we think it is. Ground truth is used to SCORE models, never to train
them; training labels come only from SLIPS's own alerts at runtime.

This is a measurement project, not a SLIPS-engineering project.

**Thesis evidence = the grid only** (§8 "The grid"): results in `results/grid/`,
raw runs in `experiments/grid/runs/`. Fixed settings of every grid run: run
prefix `grid`; SLIPS image `9a478c17e` (RLH, LLH; `59bcdd470` for RLHR);
datasets global scaler (`-gd`); head
shared (`-hd`); 30 min benign baseline + 90 min attack, 5-min windows;
fine-tune on = fc1 + head with a copied Adam state (`-fc-ac`: 15 local + 5
fine-tune epochs per window), fine-tune off = `-noft` (20 local epochs, no
fine-tune); learning rate 0.05 for RLH, 0.01 for LLH and 0.015 for RLHR (§8
"Learning rate").
**Status 2026-11-19:** the grid (94 runs, 2026-11-05 to 11-14) and 13 follow-up
runs (2026-11-16 to 11-17) are finished on `9a478c17e`: 106 runs, none failed,
every peer of every run trained (§8 "The grid"). Analysed: 80 cells from 96
runs (`STATS.md`); not analysed: the 8 small trust runs (with one peer the trust
rule merged as a plain average) and the 2 LLH runs at lr 0.05. Running since
2026-11-19 13:46: the third model RLHR (`rlhr`, 48 runs, ~4.5 days) on image
`59bcdd470` at lr 0.015; it differs from RLH only in a LeakyReLU(0.2) on the
projection and the learning rate (§8). Its first run is a gate with pass
criteria fixed before it ran (§8 "The grid"). The 6 runs of a first attempt
(LeakyReLU after fc1, image `71a80d930`) are superseded and excluded. Every
other sweep is development history (§15) and is not cited as evidence.

## 1. Rules for anyone working here

- **Ask before you change things.** Propose a plan and get a yes before any
  rebase, build, run, commit, or delete. A short probe (≤30 min) on the `small`
  topology is the accepted way to debug.
- **What you may edit:** the SLIPS branch `fl_module_jan_rebased`
  (`modules/federated_network_module/`, and for an experiment the `arp` module
  and the config yaml), the topology plugin, and the runner.
  **What you may not touch:** SLIPS core and other modules' internals (the one
  allowed core backport is listed in the branch's `CORE_FOOTPRINT.md`);
  `~/stratocyberlab` (pull only); `~/thesis_project` (frozen, nothing imports
  from it).
- **Never touch containers or data you did not create.** The live `slips`
  container uses host redis 6379 — never run unit tests against it (use the
  isolated runner, §9), never stop or flush it. `slips_before_*` is a backup —
  leave it.
- **Never restart a finished run's peers.** The FL module opens its logs in
  write mode, so a restart erases that run's live logs. Read finished runs from
  the collected results instead.
- Every claim cites a run name and the file it came from. Never report precision
  without recall, or F1 without MCC (§6). The weak peer is the headline wherever
  federation is supposed to help.
- Commit messages are plain: no model or tool attribution lines.

## 2. The stack (checked 2026-11-19)

**Code freeze (user, 2026-11-05):** no rebase or merge of SLIPS `develop` into
`fl_module_jan_rebased` until the thesis is done — every paper run uses fixed
code. Only agreed FL-module fixes and description-only commits go on the
branch (prove "description-only" by comparing the AST without docstrings).

| part | where | state |
|---|---|---|
| SLIPS (official repo `stratosphereips/StratosphereLinuxIPS`, **branches, no forks**) | `~/StratosphereLinuxIPS`, branch `fl_module_jan_rebased` | Grid code: `9a478c17e`. Since then (pushed): `891f924b6` descriptions only; `1c6a3ef3b` model class `random_projection_relu_mlp` (`rlhr`) + network tests; `939c66990` option `gt_baseline` (default off) + tests; `71a80d930` RLHR with a LeakyReLU(0.2) after fc1 (superseded); `59bcdd470` RLHR = LeakyReLU(0.2) on the projection, fc1 keeps its ReLU, + the `dead_units.jsonl` log. All of them only add code or change RLHR: RLH, LLH and the default path are unchanged (§9). The FL module lives in `modules/federated_network_module/`. Since Oct 17: sebas/fix_p2p merge (`6fd569c02`, P2P label semantics); `learning_rate`; `merge_head`; `finetune_fc_layers` (default on); `merge_finetune_adam` (default copy); `merge_scaler`; `global_scaler` (default **on** since `9a478c17e`, fit on the published security-datasets-for-testing, `49799f70a`). Earlier: SHARED trainable init across peers, two-lineage training + in-window scoring + live prediction + **no evidence emission**; `arp` gradable per peer; merge rule `distance_weighted` added, `blending` removed; `trust_weighted` reads local SLIPS reputation. |
| SLIPS peer image | `federation_network-slips:latest` | built from the branch **HEAD on GitHub** plus the federation layer; carries label `org.stratosphere.slips.commit`. Current `latest`: built from `59bcdd470` (2026-11-19 13:45). The grid's image is kept as `federation_network-slips:9a478c17e`, its attacker as `federation_network-attacker:grid-9a478c17e` (the rebuilt attacker image is identical, same ID). The per-variant configs (`slips_p2p_<variant>.yaml`, module disable lists + arp rate 1.0/0.75/0.5) are rendered from the branch's `config/slips.yaml` at build, as plain YAML (no blank lines, so the runner's per-run patching replaces keys in place); a run's effective config is saved in each peer's `slips_output/metadata/slips_p2p.yaml`. |
| topology plugin | `~/scl-network-topology-plugin`, branch `federated_module_testing_framework` | HEAD `d996284` (pushed). Per-variant config overlays, the arp-rate gradient (1.0/0.75/0.5), and the attacker (one ARP sweep per cycle, a cycle every 3–9.5 min depending on the topology size, §7). Deployed copy at `~/stratocyberlab/plugins/network-topology` fast-forwarded to `d996284` on 2026-11-05 (only `topologies/large` changed; the live topologies already matched); its control plane (built Oct 17, same code) serves `:9002`. |
| experiment runner | `~/SCL-Federation-Experiment-Runner` | Code on `develop`; thesis tooling + the `distance_weighted`/`distfed` support + `sweep_core.py` on `jsvobo/thesis-experiments` (pushed). **Deployed** (2026-11-05): the clone `~/stratocyberlab/plugins/experiment-runner` was switched from `develop` to `jsvobo/thesis-experiments` (`a637d14`, a superset of develop) and only its control plane rebuilt (`:9003`), so `distance_weighted` runs are accepted. The attacker container was not touched. 2026-11-17: the clone fast-forwarded to `71dc794` and the control plane rebuilt again, so `random_projection_relu_mlp` is accepted (before, the runner turned an unknown model class into the default model). |
| aracne | kept in the code but **out of the experiments**: topologies have no aracne pivot and the run form defaults it off. It is LLM-driven and not reproducible; the scripted static attacker is the only attack signal. |

**Topologies** (committed in the plugin under `topologies/<id>/`, seeded at
startup; checked against `manifest/topology.json` of the grid runs):
- **small** — `slips-strong`, `slips-weak` (two SLIPS peers, **no middle**),
  `attacker-1`, router. 4 containers.
- **medium** — `slips-1` strong (also serves apache), `slips-2` middle,
  `slips-3` weak (container ids `s1` / `s2` / `s3`); service hosts `ubuntu-1`
  (ftp) and `ubuntu-2` (snmp, web); `attacker-1`, `attacker-2`; router.
  8 containers.
- **large** — `slips-strong` and `slips-middle` with `repeats: 3` (their `-2` /
  `-3` copies are added at deploy), one `slips-weak`; service hosts `ftp-1`
  (ftp), `web-1` (web), `snmp-1` (snmp, web), `db-1` (sqlite);
  `attacker-1..3`; router. 15 containers.

All sizes use the same image; `SLIPS_PROFILE=<variant>` picks the baked config
at boot. Each peer gets 4 CPU / 4 GB. Large oversubscribes the 12-core host
(load ~35 during a run); checked in the core sweep against 3 peers: windows on
time, label quality unchanged, no module errors.

## 3. How to change each thing

- **FL / arp module:** edit → run the module tests isolated (§9) → commit and
  push the branch → `POST :9002/api/images/build {"slips_branch":"fl_module_jan_rebased"}`
  (no `slips_ref` — it builds the branch HEAD, so unpushed work is never built) →
  check the image label matches your commit.
- **Variant / federation config** (`federation/slips/configs/{variants,overrides}.yaml`,
  `attacker/`): commit and push the plugin → `git pull --ff-only` in the deployed
  plugin → `docker compose up -d --build control-plane` there (the control-plane
  image bakes `federation/` and `attacker/`) → rebuild the SLIPS image → verify
  the baked file, e.g.
  `docker run --rm --entrypoint sh federation_network-slips:latest -c "grep -A14 disable config/slips_p2p_weak.yaml"`.
- **Runner:** `pytest tests/ -q` (hermetic — a conftest guard blocks host docker
  and the live log dir) → commit, push → in the deployed runner `git pull
  --ff-only` + `docker compose up -d --build control-plane`, **only when no run
  is active**.
- One ARP-sweep image build (`POST :9002/api/images/build`) rebuilds **both** the
  SLIPS image (from GitHub HEAD) and the attacker image (from the plugin's baked
  `attacker/`).
- If a renamed topology leaves a stale docker network on the same subnet, deploy
  creates no containers ("daemon likely busy") — remove the orphan network and
  retry.

## 4. What one run does

The runner handles one run at a time (UI/API on `:9003`):
1. assign a results dir `results/<env id>_<name>/`; move any same-name live logs
   aside to `<name>.archived-<stamp>`;
2. deploy the topology (compose generated from the topology JSON);
3. stamp ground truth: the static attackers' sim-LAN IPs are written to every
   peer (used for scoring only, never for labels);
4. whitelist each peer as a traffic SOURCE only (as `both` it suppressed ~80% of
   attack evidence);
5. inject the FL settings and alert threshold into each peer's yaml, restart the
   peers (config is read at boot);
6. phases: **baseline → attack → monitor**;
7. finish: pause the peers → collect their output → make plots → kill the paused
   peers (kept, restartable). Full container export is off by default.

**Results** (`/app/data/results/<env id>_<name>/` in the runner volume):
`manifest/{experiment,topology}.json`, each `<peer>/output/` (including
`databases/flows.sqlite` with the `ground_truth_label` stamped on every flow,
and all FL logs), `plots/`, `overall_score.json`.
**Live logs** (while running and after, until deleted):
`/var/lib/scl-experiments/<name>/<peer>/slips_output/` — the thesis scripts read
these.

## 5. Labels and the window machine (the core — read carefully)

### Where labels come from
Labels come **only from SLIPS's own alerts**, matched to flows by exact uid.
At each window close the module reads SLIPS's `flows.sqlite`: the conn flows,
the ARP records (`altflows`, treated like flows), and the chain
`alerts → alert_evidence → evidence_flows`. **A flow is malicious if and only if
an alert's evidence names its uid; otherwise it is benign.** No IP ever labels a
flow ("the attack is in the flows, not the IPs"). Ground truth is never used
here — only to score, in §6.

### The module emits NO evidence (and why)
The FL module's `set_evidence_malicious_flow` is overridden to do nothing. If it
raised evidence, that evidence would flow into `alerts → evidence → uid` and
label the very flows the module then trains on — the model would be grading its
own homework. It would also change SLIPS's alerting while we are measuring it.
So the module scores flows but stays silent. A separate future experiment turns
emission back on (by removing the override; the base class still has it).

### One window, step by step (example: windows 10, 11, 12)
Windows are 5 minutes of wall-clock. A flow belongs to the window in which SLIPS
**stored it in the DB**, never back-dated by its start time — a long connection
is classified in the window it reached the DB, which matches the live channels.

At the close that ends window 10 (and starts window 11):
1. **Read** every flow SLIPS stored during window 10 into window 10's cell.
2. **Label** all open cells from the alerts seen so far.
3. **Score** window 10's flows — see §6. This is done *before* any training at
   this close, with the model that was live *during* window 10.
4. **Finalize and train** the cell that is now one window old — window 9's cell.
   Its flows waited the extra window (9 and 10's alerts both labeled them), so
   the labels are as complete as our deferral allows. Train on window 9's flows.

So the deferral `K = label_finalize_delay_windows = 1` means: **a flow from
window X is trained one window later, at the close of X+1, labeled by the alerts
of windows X and X+1.** The model trained at that close serves window X+2.
Equivalently: the model scoring window X was trained on window X−2's flows.

### Two model lineages
- **Local model** (`self.model`): trained on top of itself, one window at a time
  (window 9's flows improve it, window 10's improve it again, …). A merge never
  overwrites it. It is the basis for the next merge.
- **Merged model**: built at a close from a fresh copy of the local model plus
  the peers' models, using one of the merge rules (§8). It serves the next
  window — until the next close that trains (normally exactly one window) —
  and is then **thrown away**: nothing of it carries into the next window or
  back into the local model.
- **Fine-tune** (when on): the same `merge_finetune_epochs` on the same batch
  for the local and the merged model, each from its own copy of the training
  Adam state. With `finetune_fc_layers` (default) it trains fc1 + head, off
  the head only. Both start from the model after local training: the local
  from its own, the merged from the merged shared layers + the own head after
  local training (with `merge_head`: the merged head).

### Test/train isolation
A window is always scored *before* this close trains anything, by the model that
was live during that window — so no model is ever scored on data it was trained
on. A warm-up window that had no live model is never scored (with K=1 the first
~2 windows are unscored, by design). Each flow is scored once.

The scaler only **transforms** during scoring. With `global_scaler` (default
since `9a478c17e`) it is never fit; with the own scaler it is fit
(`partial_fit`) only during training. There is one feature path for every
prediction — live channel, single flow, and end-of-window batch all go
through it.

### Live vs end-of-window
The merged model also predicts each flow live as it arrives on the channel (for
future evidence-sending; not scored now). At the close, the end-of-window score
of the same flow must equal its live prediction within one model generation — a
built-in check writes a mismatch to `live_consistency.log` and counts it as an
error, never silent.

### Other label facts
- Alert→uid sets are remembered for `alert_uid_retention_windows` (≈ a SLIPS
  time window), so an alert that arrives before its flow still labels it.
- **Flip** (a bad event): a flow that was trained as benign, then an alert names
  its uid only after it was finalized. A ring hit *before* finalize is normal
  labeling, not a flip. Trained-malicious can't flip. `deferral_eval.py`
  recomputes flips offline for K = 0..4 from one run.
- Evidence with no uid (a peer "attacking another peer") still counts toward an
  alert; it just labels no flow.
- Alert economics: SLIPS time window is the default 3600 s; the live alert gate
  is `detection.risk_accumulated_threat_level` (baked 5, overridable per run as
  `slips_alert_threshold`, clamped 0.5–15). Lower = more alerts.

## 6. Metrics — exactly what we compute

Three kinds of number, kept separate. Ground truth scores all of them; it never
trains.

**The thesis headline (proposed 2026-11-13).** Per peer role (weak, middle,
strong; never pooled), on **conn flows**, over the **attack windows** (every
window with malicious ground truth): sum the per-window TP/FP/TN/FN of the
in-window predictions (#1 below), then **MCC**. The federation gain is merged −
local of the same peer in the same run. Computed by `results.py` (`metrics()`),
tested by `results.py stats` (§8 "The grid"). Secondary, always next to it and
never instead: the last 5 windows (converged models), F1 (always with MCC), all
flows (conn + ARP), all windows (the baseline only adds true negatives).

**1. In-window prediction, pooled over a window set (every thesis number).**
Once a window's model is ready (trained at the previous close), it predicts the
class of every flow of that window. `results.py` sums the per-window counts
over a window set (attack windows, the last 5 windows, or all windows) into one
confusion matrix → F1, precision, recall, MCC. This is
the real detection score because there is **no data bleed**: the model that
scored a flow is replaced before that flow is ever trained on (the flow doesn't
train anything for at least one more window). Both scopes are reported:
**all** (conn + ARP) and **conn only** (ARP scan records are ~75–85% of the
flows in the attack windows, §7, and would otherwise drown the conn signal).
**Both models score each window: the merged model is the main one, the local
model is scored alongside for comparison** (`merged_test*.log` /
`local_test*.log`; while a merged model serves, the local model is the shadow).

**2. Per-window training metrics (local and merged).**
At each training close, score the local and the merged model on the flows they
just trained on, versus the labels used. This measures fit, not generalization
(it is the model on its own batch), so it is a diagnostic plot, never the
headline (`local_train.log`, `merged_train.log`; plots `local_training`,
`merged_training`, `cumulative_accuracy`).

**3. Per-window prediction averaged over windows (secondary / post-sweep).**
Take metric #1 per window and average the per-window values across the run
(macro). This weights every 5-minute window equally regardless of how many flows
it held — useful because it stops a busy window from dominating, but it ignores
flow counts so it is less precise. Use it as a cross-check alongside the pooled
number, not instead of it. (Can be computed after the sweep from the per-window
rows; the pooled #1 and the training #2 are the ones that must always be right.)

**How to read them.** Always read F1 with MCC — a model that predicts
"malicious" for everything scored F1 0.76–0.88 with MCC ≈ 0.02 on one run. MCC is
0 for a constant predictor (`results.py` and the visualizer both use the sklearn
convention), so an MCC of exactly 0 can mean "one class for every flow": check
precision and recall (example: the known anomaly in §8 "The grid").

`visualizer.overall_score` (runner: `overall_score.json`, the UI) is a
per-run diagnostic, not a thesis number: per peer and scope, the pooled
confusion over the newest paired windows (tail, until ≥1000 flows) as F1/MCC/
FPR/FNR for local and merged, plus their deltas, plus fleet micro/macro across
peers. Spans are paired by window label, never by position.

**Side metric — "all traffic so far"** (`sofar_test.jsonl`): at each close both
models are re-scored on every flow seen so far. This includes their own training
flows, so it is optimistic and skewed — report it next to the pooled score,
never instead of it.

**Label-quality logs** (labels vs ground truth, not model vs ground truth):
`comp_inferred_gt.log` (per window, precision and recall), `trained_labels.jsonl`
(every trained flow, its label, its arrival and train windows),
`alert_uids.jsonl` (per close: alerts, evidence, cited uids).

## 7. The three peer roles (what makes them unequal) and the traffic

Source of truth: plugin `federation/slips/configs/variants.yaml`. Peers differ
**only** in which SLIPS modules are disabled and in the arp rate. Disabled on
every peer: `template`, `exporting_alerts`, `blocking`, `leak_detector`, `cyst`,
`arp_poisoner`.

| detector | strong | middle | weak | what it labels |
|---|:--:|:--:|:--:|---|
| `conn_analyzer` | ✅ | ❌ | ❌ | the only unique source of conn-flow labels (private-IP conn, reconnections, unknown port, upload) |
| `ml_linear_model` | ✅ | ✅ | ❌ | per-flow ML (conn) |
| `ml_online_model` | ✅ | ✅ | ✅ | per-flow ML (conn) |
| `network_discovery` | ✅ | ✅ | ❌ | port scans (aggregate) |
| `brute_force_detector` | ✅ | ❌ | ❌ | SSH guessing |
| `anomaly_detection_https` | ✅ | ❌ | ❌ | HTTPS anomaly |
| `arp` | 1.0 | 0.75 | 0.5 | the only source of ARP labels — **graded** (three detector capabilities), not on/off (see below) |
| `flow_alerts`, `http_analyzer`, `threat_intelligence`, p2p, … | ✅ | ✅ | ✅ | … |

**Why arp is graded, not switched off.** ARP is the only ARP-label source and
ARP scan records are ~85% of traffic. On/off would make middle equal to strong
on ARP (both ~1.0) and the overall metric would hide the gradient; off entirely
makes the weak peer a cliff (all-flows recall ~0.15), not a gradient. So the arp
module cites only a fixed fraction of a detected sweep's flows
(`arp.scan_detection_rate`, default 1.0 = normal SLIPS) — equivalent to three ARP
detectors of different capability. Evenly spaced by design: **strong 1.0, middle
0.75, weak 0.5**; ARP label recall follows the rate. (Earlier 1.0/0.7/0.4 was
dropped — at 0.4 the weak peer's labels were ~60% wrong on the dominant class,
too noisy to learn a stable detector; 0.5 keeps a clear gradient while staying
learnable.)

**SLIPS's own labels vs ground truth in the grid** (all flows, attack windows;
counts pooled over every grid run of a topology; source `slips` =
`comp_inferred_gt.log`; `results/grid/metrics_topology.csv`, 80 runs as of
2026-11-13; the recall range is over peer-runs):

| topology | role | precision | recall (range) | MCC |
|---|---|:--:|:--:|:--:|
| small | strong | 1.000 | 0.995 (0.99–1.00) | 0.975 |
| small | weak | 1.000 | 0.527 (0.52–0.54) | 0.316 |
| medium | strong | 1.000 | 0.977 (0.97–0.99) | 0.922 |
| medium | middle | 1.000 | 0.745 (0.74–0.76) | 0.554 |
| medium | weak | 1.000 | 0.513 (0.51–0.52) | 0.353 |
| large | strong | 1.000 | 0.934 (0.90–0.96) | 0.859 |
| large | middle | 1.000 | 0.685 (0.59–0.72) | 0.538 |
| large | weak | 1.000 | 0.439 (0.40–0.47) | 0.360 |

Recall follows the arp rate (1.0 / 0.75 / 0.5) because ARP records are most of
the flows, a little lower in large. Precision rounds to 1.000 everywhere: alerts
almost never name a benign flow. The SLIPS label stream has no conn-only scope,
so conn and ARP label recall are not separated here. (The older `medium-check`
measurement at the 1.0/0.7/0.4 rates is history, §15.)

**Attack intensity differs by topology.** One attacker cycle is one ARP sweep of
the whole /24 (~510 requests), a service scan of every host found, an SSH check
and up to 45 s of hydra per SSH host, then a 60 s sleep, so the cycle grows with
the number of hosts: 3.2 min (small), 5.3 (medium), 9.5 (large, 7 peers). These
cycle times were measured on the core sweep; the attacker code has not changed
since then (plugin `b2faca9`, 2026-10-17), and grid runs do not collect attacker
logs, so they were not re-measured. Measured on the grid (ground-truth flows per
peer and attack window, local stream, `results/grid/results.sqlite`, 80 runs;
ranges over the roles):

| topology | all flows: malicious / min | benign / window | malicious share | conn: malicious / min | benign / window | malicious share |
|---|---|---|---|---|---|---|
| small | 169–171 | 92–94 | 0.90 | 19–20 | 61–65 | 0.60–0.62 |
| medium | 200–213 | 157–180 | 0.85–0.86 | 23–36 | 96–123 | 0.49–0.61 |
| large | 174–176 | 204–218 | 0.80–0.81 | 20–25 | 108–137 | 0.42–0.53 |

State this when comparing topologies.

## 8. Model, merge, balancing, fine-tune

Set under `federated_network_module:` in each peer's yaml. The runner can set
them from a named **preset** (`/api/fl-presets`) or from **raw axes** (no preset
— each value validated on its own). The grid uses raw axes.

- **model_class:** `random_projection_mlp` (R-L-H: frozen random projection,
  then a trainable layer, then a head), `random_projection_relu_mlp` (R-LeakyReLU-L-H,
  SLIPS `59bcdd470`), `random_projection_two_layer` (R-L-R-L-H), `simple_mlp` (18→256→16→2, the trainable twin of R-L-H — same
  widths, nothing frozen, no projection). The frozen random projection is
  inspired by DOF-ID and by extreme learning machines (a fixed random hidden
  layer; only the layers after it train). Frozen projections are shared by seed;
  the trainable layers ALSO share one init seed across peers (classic FedAvg —
  averaging fc1 is only meaningful from a common init). All peers share one
  class. The grid runs `random_projection_mlp` (RLH) and `simple_mlp` (LLH), and
  from 2026-11-19 `random_projection_relu_mlp` (RLHR).

  **RLH's projection is linear.** Per flow RLH computes: features z-scored by
  the global scaler → `W_p x` (frozen, 256×18, no bias) → ÷ √256 = 16 → fc1
  (256→16, with bias) → **ReLU** → head (16→2). The ReLU after fc1 is the only
  one (FNM `forward`, lines 365–371). With no activation between the projection
  and fc1, everything before the ReLU is one linear map `(W₁ W_p / 16) x + b₁`;
  `W_p` has full column rank 18, so that map can be any 16×18 matrix. RLH is
  therefore a re-parameterised 18 → 16 → ReLU → 2 MLP: the projection changes the
  training dynamics and what a merge averages, not the function class. Unlike
  an extreme learning machine, the random layer has no nonlinearity. The same
  holds for `random_projection_two_layer` (ReLUs only after fc1 and lin2, FNM
  553–556). `W_p` comes from `nn.init.kaiming_normal_(mode="fan_in",
  nonlinearity="relu")` on an (18, 256) tensor, so PyTorch's fan is 256, the
  output width: entries ~ N(0, 2/256) (He's fan-out form; "relu" only sets the
  gain √2, it adds no activation), then ÷ 16 in `forward`, an effective
  N(0, 2/256²). `artifacts/random_projection.bin` is exactly this matrix for seed
  1111 (FNM 94–109, 350–356).

  **RLHR** (`random_projection_relu_mlp`, SLIPS `59bcdd470`) puts a
  LeakyReLU(0.2) on the scaled projection: `W_p x / 16` → **LeakyReLU(0.2)** →
  fc1 → **ReLU** → head, so fc1 sees 256 nonlinear random features. That
  activation is the only difference from RLH: fc1 keeps RLH's ReLU, and the
  class only overrides `forward` (same projection, initial weights, shared fc1
  and head, 4,146 shared parameters, class weighting); with slope 1 it computes
  exactly RLH (a test). It runs at lr 0.015 ("Learning rate" below). Two
  earlier forms were dropped. A plain ReLU on the projection (`1c6a3ef3b`) made
  every fc1 input ≥ 0, and at lr 0.05 all 16 fc1 units died at attack onset
  (probe `rlhrprobe-small-rlhr-prox-us-lr0p05-hd-gd-fc-ac-r1`: one class
  predicted in every window). `71a80d930` put the LeakyReLU after fc1 instead
  of on the projection (6 grid runs, superseded, "The grid"). The projection's
  pre-activations are small (std 0.024, |z| ≤ 0.16 on the probe's flows), so
  tanh would act linearly there and sigmoid would add a constant +0.5 to every
  fc1 input; abs() on the projection died at every lr from 0.05 down to 0.01
  and barely learned at 0.005. Tests check every model's layer order and
  activations against a hand-written forward pass (§9).
- **merge_rule** (five, all measure distance to **own**, not to the mean):
  - `average` — plain FedAvg over the shared layers. One peer: 50/50.
  - `trust_weighted` — own weight 1; each peer weighs `1 − clamp01(score·confidence)`
    of our own SLIPS reputation of that peer's IP (benign/unknown → 1, confidently
    malicious → 0); `merged = (own + Σ wₚ·peerₚ)/(1 + Σ wₚ)`. Weights are absolute
    per peer, never rescaled against each other. One peer: own keeps 1/(1 + w),
    50/50 only if w = 1, which is what happened in the small topology (no
    evidence ever named the other peer; see "The grid").
  - `proximity` — Gaussian-kernel blend, `wc = exp(−dc²/2σ²)`, σ = per-tensor
    median of pairwise distances (a layer's weight and bias separately);
    **closer peers weigh more**. One peer: always 62% own / 38% peer.
  - `distance_weighted` — own pinned at ½, peers split the other ½ in proportion
    to their L2 distance to own; **farther peers weigh more** (the inverse of
    proximity). One peer: exactly 50/50, the same as `average`.
  - `mean_with_closest` — a DOF-ID-style mean with the closest peer: for each
    shared tensor, average own with the single closest peer tensor (50/50). Not
    Byzantine-robust (no Krum / trimmed-mean guarantees). **Not in the grid**
    (user decision 2026-11-06).
  (`blending` was removed in Oct 2026.)
- **finetune_head** (+ `merge_finetune_epochs`, default 5): default on. On: the
  local and the merged model each fine-tune for `merge_finetune_epochs` (fc1 +
  head with `finetune_fc_layers`, else the head only). Off: 0 fine-tune epochs,
  the merged model is the merge rule's output as it is; the module does not
  change `local_training_epochs` (default 15). The grid's `-noft` cells send
  `finetune_head: false` **and** `local_training_epochs: 20`, so the local model
  trains 15 + 5 = 20 epochs per window either way.
- **Other FL keys** (code default → grid value): `learning_rate` 0.01 → **RLH
  0.05, LLH 0.01, RLHR 0.015** (Adam step of every training stage; see "Learning rate");
  `merge_head` default false → **true** (true = peers also share the head after
  local training and the rule merges it like fc1); `finetune_fc_layers` true →
  true (the fine-tunes train fc1 + head; false = head only, fc1 frozen);
  `merge_finetune_adam` copy → copy (each fine-tune starts from its own copy of
  the training Adam state; fresh = empty); `merge_scaler` false → false (true =
  peers also send scaler mean/var, the merged model gets them pooled with the
  rule's weights); `global_scaler` true → true (every model scales with
  `artifacts/global_scaler.json`, fit on the published
  security-datasets-for-testing, never fit during a run); `run_seed` unset → k
  for repeat `r<k>` (per-peer window offset + undersampling draw; model init
  stays fixed); `minibatch_size` 0 (full batch); `label_finalize_delay_windows`
  1; `min_training_samples` 30 (checked before undersampling). The grid sends
  `run_seed`, `learning_rate`, `merge_head`, `global_scaler`,
  `finetune_fc_layers`, `merge_finetune_adam` (and `local_training_epochs` for
  `-noft`, and `gt_baseline` for `rlhr`) through `slips_yaml_overrides`, and the
  fine-tune switch through the
  runner's `fl_finetune`; the rest are code defaults. A run's effective config is
  in each peer's `output/metadata/slips_p2p.yaml`.
- **gt_baseline** (SLIPS `939c66990`, default off; **on in the `rlhr` runs
  only**, user 2026-11-18): each peer also keeps a model of the same class,
  trained at every close on that window's flows labeled with the simulated
  ground truth (no label delay) and scored on them just before (`gt_test.log`,
  `gt_test_conn.log`, `gt_train.log`). Same buffer, undersampling, scaler,
  initial weights and training (local + fine-tune) as the local model, with
  its own model and Adam state; never sent, merged or used to label. It shows
  what the same model learns from perfect labels. Tests: with K = 0 and alerts
  equal to the ground truth it equals the local model weight for weight; with
  it on, every other output of a two-peer run is byte-identical (§9). Results:
  source `gt`, RESULTS.md section 5. RLH and LLH have no ground-truth baseline
  (it needs new runs; §12).
- **dead_units.jsonl** (SLIPS `59bcdd470`; logging only): per window and scored
  model (local; merged in the windows it served), the hidden ReLU units that
  were positive on none of the flows that model scored for the window, per ReLU
  layer (fc1 for the random-projection models; fc1 and fc2 for LLH). Read with
  forward hooks; predictions are unchanged (tests). Only runs from `59bcdd470`
  on (the RLHR runs) have it.
- All five merge rules were re-checked on 2026-11-05 against independent
  reference implementations (0–5 peers, head included, scaler-pooling weights):
  identical up to float rounding.
- **balancing:** `weighting` | `undersample` (50/50 per window, seeded) | `none`.
  The trained label mix is ARP-heavy and mostly malicious, so balancing mainly
  stops the model from predicting "malicious" for everything. The grid uses
  `undersample` (`us`) and `none` (`nb`).
- Peer models are kept (latest per peer); handling stale or bad peers is the
  merge rule's job.

Presets still exist (`fedavg`, `avgtune`, `small_random_fed`, `larger_fed`,
`trustfed`, `mean_with_closest`, `distfed`) but the grid does not use them.

### Learning rate (decided per model)
- **RLH: 0.05** — user decision 2026-11-04, when the grid was agreed ("0.05 and
  keep adam states"). Evidence, the lr sweep (§15; small rlh prox us, 5 repeats
  per rate): 0.05 switched both peers on one attack window earlier than 0.03
  (attack-window recall 0.81 vs 0.76) for ~0.02 lower last-5 MCC (weak local
  0.654 vs 0.672); 0.01 switched on late and the weak peer flickered in 3 of 5
  runs; 0.1 collapsed the weak peer in 2 of 5 runs. The scaler runs (§15) also
  ran at 0.05.
- **LLH: 0.01** (the SLIPS default) — user decision 2026-11-07. At 0.05 both
  early grid LLH runs (`grid-medium-llh-dist-nb-lr0p05-hd-gd-fc-ac-r1`,
  `grid-large-llh-trust-us-lr0p05-hd-gd-noft-r1`) lost the network in the first
  attack window: one window of 15–20 full-batch Adam epochs (each weight moves
  up to ~1.0) after the overconfident benign baseline pushed all 16 fc2 ReLU
  units to zero output. From then on fc1/fc2 stay unchanged, the local loss sits
  at the class-mix entropy and each window is predicted as one class: local conn
  attack MCC 0.03 (mean of the 10 peers, `results/grid/metrics_peer.csv`) vs
  0.557 for LLH at 0.01 in the core sweep (mean of 72 peer rows,
  `results/coresweep/metrics_peer.csv`).
- **RLHR: 0.015**, with the LeakyReLU slope 0.2 after the projection only (a
  slope around 0.2 is what Xu et al. 2015 support for leaky ReLUs; user
  2026-11-19). Selected on a separate run: the dead lr 0.05 probe, whose flows
  were replayed offline through the module's own training code
  (`experiments/rlhrprobe/replay/`). There were two criteria, matched to RLH in
  the same replay: single-class attack windows no more than RLH's, and no fc1
  units dying at attack onset. Rates tried at slope 0.2: 0.05, 0.04, 0.03, 0.02,
  0.015 and 0.01, on both peers' local path (alert labels, run_seed 1) and
  ground-truth path (run_seed 1–3).
  - 0.05 and 0.04: the weak peer's units die (14 and 8 of 17 attack windows
    single-class).
  - 0.03: units still die at onset.
  - 0.02: no unit dies, but the weak peer's windows 10–13 are single-class
    (two all-malicious, then two all-benign).
  - 0.015: RLH's single-class counts on every peer and path, no unit dying;
    attack-window conn MCC 0.04–0.10 below RLH, last-5 MCC equal.
  - 0.01: clean, but switches on later.

  For an appendix: `experiments/rlhrprobe/replay/summary_lrprobe.md` (every
  rate and slope, dead units per window) and
  `experiments/rlhrprobe/replay/out_preact/preact.json` (the projection's
  pre-activations).
- **The learning rates differ between models: RLH 0.05, LLH 0.01, RLHR 0.015.**
  Each model runs at its own tuned rate; the rate is part of the model here,
  not an experimental axis. The tuning effort differs, though. RLHR's rate was
  chosen with the systematic procedure above. RLH's and LLH's came from a few
  trials, not a tuning study: RLH from the lr sweep's four rates, LLH as the
  SLIPS default after its lr 0.05 runs died. The methods must say both.
  Model comparisons in the grid therefore also change the learning rate;
  comparisons within a model do not.

### The grid (the thesis runs, since 2026-11-05)

**Design.** topology {small, medium, large} × model {RLH, LLH} × merge {avg,
prox, trust, dist} × balancing {undersample `us`, none `nb`} × fine-tune {on
`-fc-ac`, off `-noft`} = 96 combinations, minus small trust and small dist =
**80 cells** (small 16, medium 32, large 32; avg and prox 24 cells each, trust
and dist 16 each). Every cell runs once (`run_seed` 1, `-r1`); three small RLH
cells run 5 times and two small LLH cells 3 times (below). The 8 small trust
cells also ran (follow-ups) but are not analysed (next paragraph). Fixed settings: §0. Run names
`grid-<topo>-<model>-<merge>-<bal>-lr<0p05|0p01>-hd-gd-<fc-ac|noft>-r<k>`.

**Small trust and small dist (not analysed).** With one peer,
`distance_weighted` is exactly 50/50 (code: own ½, the only peer ½), the same as
`average`, so small dist is never run. Small trust was first skipped on the same
assumption, then run as a follow-up (2026-11-16/17), because the trust weight w
was never 1 in the medium and large runs (`trust=` in `merging_data.log`: grid
medium 0.2–0.98, grid large 0.6–0.98) and with one peer trust keeps 1/(1 + w)
of its own model. In the small runs, however, w stayed 1.00 in every merge of 7
of the 8 runs (one peer at 0.95 in one run): no local evidence named the other
peer's IP, so the merge was the plain average. The 8 runs are kept but excluded
from the statistics (`STATS_EXCLUDE`, user 2026-11-18), like small dist. Where
the trust value comes from: the local SLIPS verdict on the peer's IP
(`trustdb.db` `slips_reputation`, fed by every local evidence naming that IP as
attacker, including evidence the peer whitelist later suppresses).

**Data problem.** In `grid-large-rlh-trust-us-lr0p05-hd-gd-fc-ac-r1` the peer
`slips-strong-3` received no flows after window 1 (0 trains, 0 merges, empty FL
logs, no `evidence` table); the other six peers merged with 5 peers, not 6.
Every other peer of every run trained at least 20 times. Rerun 2026-11-17 under
the same name (env `20261117120048-76c4da`): every peer trained (`slips-strong-3`
21 windows, 22 merges). The first run is kept in `experiments/grid/superseded/`
(run and flip folder) and on `/opt/data2`; its `results.jsonl` record has
status `superseded-deadpeer`.

**Scripts, blocks and run counts** (in `experiments/grid/`, gitignored; each
block is one `sweep_core.py` call; the chains stop if the image label is not
`9a478c17e`):

| script | ran | block | runs |
|---|---|---|---|
| `chain.sh` | 2026-11-05/06 | overnight: small rlh prox us, fine-tune on/off, r1–r3 | 6 |
| `full_chain.sh` | 2026-11-06/07 | early: medium llh dist nb (on) and large llh trust us (off), lr 0.05: dead network, excluded | 2 |
| | | A: small rlh prox us, on/off, r4–r5 | 4 |
| | | B: small rlh avg us, on, r1–r5 | 5 |
| `full_chain2.sh` | 2026-11-07 13:15 to 11-14 06:47 | `C-small-rlh`, `C-small-llh`, `C-medium-rlh`, `C-medium-llh`, `C-large-rlh`, `C-large-llh`: r1 of every cell not run yet (RLH lr 0.05, LLH lr 0.01) | 77 |
| `followups.sh` (started by hand) | 2026-11-16 12:19 to 11-17 15:09 | F1, F2: small rlh / llh trust × us / nb × on / off, r1 (not analysed); F3: small llh prox us, on / off, r2–r3; F4: rerun of the dead-peer run | 13 |
| **total** | | | **107 records, 106 runs** |

106 runs = 80 cells (r1) + 16 extra repeats (r2–r5 of three small RLH cells,
r2–r3 of two small LLH cells) + the 8 small trust runs and the 2 LLH lr 0.05
runs (both not analysed); the 107th record is the superseded dead-peer run.
`full_chain.sh`'s own block C (LLH at lr 0.05; the earlier "86 new runs" plan)
never ran: `full_chain2.sh` replaced it. Checked 2026-11-17: every peer of every
run scored 20–22 windows; all 106 runs ran on `9a478c17e` with identical SLIPS
configs apart from the grid axes; ~2 h 09 min per run.

**RLHR runs (`experiments/grid/rlhr.sh`, since 2026-11-19 13:46).** 48 runs on
`59bcdd470` at lr 0.015 with `gt_baseline` on:
- every grid cell for RLHR, 44 cells: small avg, prox and trust × us / nb × on /
  off; medium and large avg, prox, trust and dist × us / nb × on / off;
- r2–r3 of small prox us on / off.

Each run's config differs from its RLH twin in exactly `model_class`,
`learning_rate` and `gt_baseline`. That was checked on R0's live configs:
318–319 keys per peer, each compared.

**The R0 gate.** The first run (R0: small prox us on, r1) is a gate. Its
criteria were fixed before it ran (`experiments/grid/r0gate/rlhr_R0_criteria.md`)
and are checked by `r0_gate.py`; the chain stops on any failure:
1. fc1's dead count does not rise after attack onset (`dead_units.jsonl`).
2. Single-class attack windows, per peer and model, are no more than the most
   among RLH r1–r5.
3. The strong peer's merged model does not copy the weak peer. Measure: of the
   flows where the strong local model and the weak model disagree, the share
   where the merged model sides with the weak one, over the attack windows.
   - Bound: the most among RLH r1–r5, 0.107 on all flows and 0.184 on conn.
   - The lr 0.01 probe of the first RLHR form (plain ReLU on the projection),
     whose merged model drifted toward the weak peer, scores 0.553.
   - Before measuring, the strong peer's run is replayed exactly: every local
     and merged window's counts are reproduced.

**Superseded RLHR runs.** The first attempt (2026-11-18 23:51 to 11-19 12:10,
image `71a80d930`, lr 0.05) had the LeakyReLU after fc1, not on the projection.
Its 6 finished runs are R0 plus small avg us / nb on / off and prox us off.
- Folders: kept with their flip folders in `experiments/grid/superseded/`; the
  mirror copies on `/opt/data2` were moved aside likewise.
- Records: status `superseded-leakyfc1` in `results.jsonl`, and dropped from the
  results database.
- Statistics: `STATS_EXCLUDE` keeps `*-rlhr-*-lr0p05-*` out.

A 7th run of that attempt was stopped after 21 minutes and left no record.

**Repeats.** Block A gives 5 repeats of small rlh prox us (fine-tune on and
off); block B gives 5 repeats of small rlh avg us with fine-tune on (with one
peer, avg = 50/50); follow-up F3 gives r1–r3 of small llh prox us (on and off),
so every model has r1–r3 on those two cells. Descriptive only: conn MCC over the attack windows, merged −
local, mean ± sd over r1–r5 (`results/grid/metrics_peer.csv`):

| cell | weak | strong |
|---|---|---|
| small rlh prox us, on (r1–r5) | +0.072 ± 0.044 (5 of 5 > 0) | +0.001 ± 0.028 (3 of 5) |
| small rlh prox us, off (r1–r5) | +0.069 ± 0.038 (5 of 5) | −0.002 ± 0.040 (1 of 5) |
| small rlh avg us, on (r1–r5) | +0.079 ± 0.026 (5 of 5) | −0.058 ± 0.040 (0 of 5) |
| small llh prox us, on (r1–r3) | +0.004 ± 0.006 (1 of 3) | −0.002 ± 0.043 (1 of 3) |
| small llh prox us, off (r1–r3) | −0.009 ± 0.034 (2 of 3) | −0.038 ± 0.055 (1 of 3) |

Exploratory: these are repeats of single cells. The thesis tests use cells as
the unit (`STATS.md`, below), not repeats, so no p-values here. One fine-tune-on
prox run (r2) lost the weak peer's ARP call in alternating late windows; no
fine-tune-off run did.

**Known anomaly.** Large rlh prox nb, fine-tune on and off: the weak peer's
merged model predicts every flow benign (TP = FP = 0 over 1,591 malicious and
1,206 benign attack-window flows of the fine-tune-on run; its local model
catches 200 of the 1,591). No module error, every merge combined 6 peers. Not
yet explained (§12).

**Where results live.** Raw, per run: `experiments/grid/runs/<name>/`
(gitignored): `<container>/output/` per SLIPS peer (`databases/flows.sqlite`,
`federated_network_module/` logs, alerts, zeek), `plots/`, `manifest/`,
`description.md`, `metrics.md`; the flip analysis in `experiments/<name>/`
(`flip_latency.json`, `flip-latency.png`). Derived, across runs: `results/grid/`
(tracked in git): **`RESULTS.md`** (section 0 = variance across repeats; then
attack windows and last 5 windows; all windows in the appendix),
**`STATS.md`**, `metrics_{peer,run,topology}.csv`, `stats_{tests,cells}.csv`,
and the database as text (`runs.csv`, `peers.csv`, `counts/<run>.csv`). The
local `results.sqlite` (not in git) stores only raw per-window counts — run ×
peer × source × scope × window, where source is `slips` (SLIPS's alert labels vs
ground truth, no learning), `local`, `merged` or `gt` (the ground-truth
baseline, runs with `gt_baseline` only; RESULTS.md section 5) — and every metric
is computed from those counts in one function.

**One command:** `python3 results.py update --sweep grid` ingests new or changed
run folders, rewrites the report, commits + pushes `results/grid` on the current
branch, and mirrors `experiments/grid` + `results/grid` to
`/opt/data2/svobojan-fl-thesis/` (a second physical disk). `sweep_core.py` calls
it after every collected run. Never edit the generated files by hand.

**Statistics:** `python3 results.py stats --sweep grid` writes
`results/<sweep>/STATS.md` plus `stats_tests.csv` (every test) and
`stats_cells.csv` (every cell), from the same database and `metrics()`. The
question is whether federation helps and in which settings. Gain = merged −
local per peer role; weak, middle and strong are never pooled. The unit is a
cell (topology × model × merge × balancing × fine-tune); repeats are averaged,
as are a role's peers within a run. It uses Wilcoxon signed-rank tests (overall,
within each setting, and matched pairs between settings) and a Friedman test
over the four merge rules. Holm correction is applied per table × role × metric.
It covers MCC and F1 over attack and last-5 windows, on conn flows by default
(`--scope all`). It is not part of `update`: it needs scipy, so rerun it after
new runs, and the next `update` commits the files. Runs outside the analysed
design are excluded per sweep in `STATS_EXCLUDE` (grid: LLH at lr 0.05, small
trust and the superseded RLHR lr 0.05 runs) or with `--exclude GLOB`. A cell that mixes configurations aborts the
command. Current `STATS.md` (2026-11-18): 106 runs, 96 analysed, 80 cells. With
`rlhr` runs it adds the level RLHR and the contrasts RLHR − RLH (the
projection's LeakyReLU and the learning rate differ) and RLHR − LLH.

## 9. Tests

| suite | how | state |
|---|---|---|
| SLIPS FL + p2p_trust | isolated container, `tests/unit/modules/{federated_network_module,p2p_trust}/` | **483 passed** at `9a478c17e` (2026-11-05, again 2026-11-17 after the grid; incl. live scoring, lineage, merge rules, trust, scalers). **552** at `1c6a3ef3b` (+69: every model's layer order, ReLU positions and 1/16 scaling vs a hand-written forward pass; every network config key through the real `init()`; the two-peer exchange for every model; deleting the projection ReLU fails 6 of them). **564** at `939c66990` (+12: `gt_baseline` equals the local model weight for weight when alerts equal the ground truth, leaves every other output of a two-peer run byte-identical, detects an attack no alert labels; two broken variants fail them). **338** in the FL folder at `59bcdd470` (RLHR's forward: layer order, fc1 input = LeakyReLU(projection), fc1 keeps its ReLU in both models, slope 1 = RLH; `relu_alive` on every model; `dead_units.jsonl` rows per window and model; 8 broken variants all fail them); full unit suite: no new failures vs `71a80d930` |
| SLIPS arp | isolated container, `tests/unit/modules/arp/` | **46 passed** at `9a478c17e`, `1c6a3ef3b` and `939c66990` (incl. `scan_detection_rate`) |
| runner | `pytest tests/ -q` (hermetic) | **232 passed** (2026-11-17, runner `71dc794`: + the `rlhr` model class reaches every peer's yaml) |
| topology plugin | `pytest tests/ -q` | **102 passed, 2 skipped** (2026-11-13, plugin `d996284`) |

Isolated SLIPS tests: `thesis_experiments/run_slips_unit_tests_isolated.sh` (2026-12-07: removed from the tree, in history at `13f8b28`) —
never run the SLIPS test suite against host redis 6379 (the live `slips`).

Global scaler: `thesis_experiments/fit_global_scaler.sh OUT.json ROOT [ROOT ...]` —
fits the FL module's `global_scaler` artifact on every Zeek conn log under the
roots, file by file (`partial_fit`), through the FL image's own Zeek parser and
`_extract_flow_features`; repeated uids skipped; writes the artifact JSON and a
`.files.tsv` manifest. Not lab traffic (that would leak the test data).

## 10. Runbook

- **Verify an image:** `docker image inspect federation_network-slips:latest --format '{{index .Config.Labels "org.stratosphere.slips.commit"}}'`; build status `GET :9002/api/jobs/<id>`.
- **Launch one run:** `POST :9003/api/envs` with `{name, topology_id, experiment_def}` → `POST :9003/api/envs/<id>/start` → poll `GET :9003/api/envs/<id>` (status: deploying→running→finished|failed|stopped). `experiment_def` takes `baseline_minutes`, `attack_minutes`, `monitor_minutes`, `fl_model_class`, `fl_merge_rule`, `fl_balancing`, `fl_finetune`, `slips_alert_threshold`, `aracne:false`.
- **Watch a run:** UI `:9003`; live logs `/var/lib/scl-experiments/<name>/<peer>/slips_output/federated_network_module/`. A clean FL run has an empty `module_errors.log` and `live_consistency.log` with `MISMATCH 0`.
- **Scores:** `GET :9003/api/envs/<id>/visuals` or `results/<env id>_<name>/overall_score.json`.
- **Flips / latency:** `sweep_core.py` runs `deferral_eval.py` after every run → `experiments/<run>/flip_latency.json` + `flip-latency.png`; by hand: `python3 deferral_eval.py <run> --plot`.
- **Grid block** (from `thesis_experiments/`; what `experiments/grid/full_chain2.sh` runs per block; first check that the image label is `9a478c17e…`): `env SWEEP_PREFIX=grid ATTACK_MIN=90 SWEEP_MERGE_HEAD=1 SWEEP_FINETUNE_FC=1 SWEEP_FINETUNE_ADAM=copy SWEEP_MERGES=avg,prox,trust,dist SWEEP_BALANCING=us,nb SWEEP_FINETUNE=on,off SWEEP_REPEATS=1 'SWEEP_SKIP=*-small-*-trust-*,*-small-*-dist-*' SWEEP_TOPOLOGIES=<topo> SWEEP_MODELS=<rlh|llh> SWEEP_LRS=<0.05|0.01> python3 -u sweep_core.py >> experiments/grid/sweep.log 2>&1` (add `--plan` to preview; finished names skip). `rlhr` blocks (`experiments/grid/rlhr.sh`): image label `59bcdd470…`, `SWEEP_MODELS=rlhr SWEEP_LRS=0.015 SWEEP_GT_BASELINE=1 'SWEEP_SKIP=*-small-*-dist-*'`; R0's gate: `python3 experiments/grid/r0gate/r0_gate.py <R0 name>` (2026-12-07: removed from the tree, in history at `13f8b28`).
- **Grid results:** `python3 results.py update --sweep grid` (the sweep calls it after every run); `python3 results.py stats --sweep grid` → `results/grid/STATS.md` (2026-12-07: no longer tracked; results are final, see the top).
- **Watch the grid:** `experiments/grid/sweep.log` (`=== <run>` when a run starts, `<run> -> finished (` when it ends); every peer's live `module_errors.log` stays empty.
- **Delete a run safely:** `POST :9003/api/envs/<id>/delete` (removes its collected results + live logs; refuses if active; won't delete data another env shares). It leaves stopped containers — prune those separately.
- **Never** run `stratocyberlab/scripts/cleanup-all.sh` during a run.

## 11. Data kept (2026-11-19)

| what | where | size |
|---|---|---|
| grid runs, raw (thesis evidence) | `experiments/grid/runs/` (106 runs, gitignored); the superseded dead-peer run and the 6 superseded RLHR lr 0.05 runs in `experiments/grid/superseded/` | 47 GB + 1.5 GB |
| grid results, derived | `results/grid/` (in git, pushed) | 12 MB |
| grid flip analyses | `experiments/grid-*/` | |
| other experiment folders (history sweeps, probes, `flip1-k0`, `flip2-k0`, …) | `experiments/` | 26 GB |
| mirror (second physical disk) | `/opt/data2/svobojan-fl-thesis/{experiments,results}/` — grid, coresweep, varsweep, nobaseline, lrsweep, fcsweep, scshare; refreshed by `results.py update` | 55 GB |
| live logs | `/var/lib/scl-experiments/` — 81 grid, 48 coresweep, 23 lrsweep, 12 varsweep, 9 fcsweep, 5 scshare, 5 nobaseline, plus `medium-check`, `small-smoke-oct16`, `flip1-k0`, `flip2-k0` and a few probes | 58 GB |
| runner volume | `/app/data/results/<env id>_<name>/` (every run's collected copy) | |
| SLIPS images | `federation_network-slips:latest` (`59bcdd470`, 10.1 GB), the grid's `federation_network-slips:9a478c17e`, plus older `federation_network-slips-base:<commit>` images (~10 GB each) | |

The pre-grid references `medium-check`, `small-smoke-oct16`, `flip1-k0` and
`flip2-k0` are kept, but they ran on old code: history only (§15).

## 12. Open work (priority order, 2026-11-19)

- **P0 — the third model `rlhr`** (`random_projection_relu_mlp`, §8),
  **running** since 2026-11-19 13:46 on image `59bcdd470`, lr 0.015,
  `gt_baseline` on: every grid cell for RLHR (44) plus r2–r3 of small prox us
  on / off, **48 runs, ~4.5 days**, via `experiments/grid/rlhr.sh`. R0 gates
  the other 47 (§8 "The grid"). Then `results.py stats --sweep grid` (three
  models; RLHR − RLH changes the projection's activation and the learning
  rate). The thesis methods must state the per-model learning rates and the
  unequal tuning effort (§8 "Learning rate").
- **Ground-truth baseline for RLH and LLH:** not planned (user 2026-11-18:
  `rlhr` runs only for now). It needs new runs; the baseline does not depend on
  the merge rule, so one run per topology × model × balancing × fine-tune (24
  runs, ~52 h) would cover RLH and LLH.
- **P1 — large prox nb anomaly** (§8 "The grid"): read the weak peer's saved
  merged weights (`weights/merge_*.npz`) to see whether its units died or only
  the output shifted (read-only).
- **P1 — flips for the thesis** (proposed): from `deferral_eval.py` on grid runs
  (`experiments/<run>/flip_latency.json`, current code), not from `flip1-k0` /
  `flip2-k0` (old code, history).
- **P2 — macro-over-windows metric** (§6 #3): compute it from the per-window
  counts.
- **P3** — thesis write-ups; the `slips_builder0` buildx cache (77 GB) is
  reclaimable if confirmed not the live slips-dev builder.
- **After the thesis (code freeze, §2): feature scaling.** Zeek
  `orig_bytes`/`resp_bytes` are sequence-number artifacts on RST scan flows (GBs
  in 2 packets); the derived `throughput` / `avg_pkt_size` amplify them. The
  global scaler (`-gd`) fixed the scale mismatch between peers but squashes the
  lab's volume features (≤0.02 sd). Options: log1p the heavy-tailed features,
  clip, or use IP-level bytes.

Done: repeats — blocks A and B give 5 repeats each (§8 "The grid"); the
follow-up runs (2026-11-16/17: the 8 small trust cells, the LLH r2–r3 anchor,
the dead-peer rerun); the SLIPS test suites after the grid (§9). Closed: the
topology plugin's `defaultRouters()` item — re-checked 2026-11-13 at `d996284`:
it is a JavaScript function defined at `app.py:1233`, and the `escape` import is
used. Earlier closed items: §15.

## 13. Related docs

FL module: branch `fl_module_jan_rebased`,
`modules/federated_network_module/{README,GOALS,AGENTS,bugs,CORE_FOOTPRINT}.md`.
Runner: `README.md`, `docs/FEDERATION_NOTES.md`. Thesis tooling (2026-12-07): `README.md`
in this folder, `results/thesis/README.md`. Topology: plugin `README.md`, `design.md`.

## 14. Plot catalog (runner `visualizer.py`)

All plots are made per run (UI `:9003`, and into `plots/` at finish). Titles read
"<run> · <subject>" (+ " · <peer>"); windows are "wN"; local = the peer's own
model, merged = after merging + fc1 + head fine-tune (none in `-noft` cells); scopes are "all flows" (conn +
ARP) and "conn only"; detection = Acc, F1, MCC, FPR, FNR vs ground truth. Model
scores are the in-window prequential ones (§6 #1).

| name | shows | reads |
|---|---|---|
| timeline / peer_timeline | per peer: each window close on a wall-clock axis — training, merge, closes that trained nothing, alert count; attack start/end | training_network.log, alert_uids.jsonl, slips.log |
| joint_metrics / peer_metrics | per-window prediction of the serving model vs GT (and vs the labels it trained on) | comp_*_gt.log, comp_test_inferred.log |
| local_vs_merged | running in-window score since each model version started, local vs merged, version-aligned (all + conn MCC) | local_test(_conn).log, merged_test(_conn).log |
| local_vs_merged_windows | one point per model version (end of each line above) | same |
| fleet_local_vs_merged | local vs merged per model version, pooled over peers | all peers' test logs |
| sofar_local_vs_merged | local vs merged re-scored on all traffic so far (optimistic) | sofar_test.jsonl |
| local_training / merged_training | per-window training score on the trained batch (one value per window; and the epoch-by-epoch view) | local_train.log, local_head_train.log, merged_train.log |
| cumulative_labels / cumulative_accuracy | labeled vs GT cumulative; local model vs its training labels cumulative | comp_inferred_gt.log, local_train.log |
| label_quality / batch_summary | labels vs GT per window (precision, recall); the trained batch composition + loss | comp_inferred_gt.log, local_train.log |
| merging_distances / weights_magnitude / weights_correlation / weights_pca | fc1 distances, norms, cosine similarity, and PCA trajectory of local vs merged | merging_data.log, weights/merge_*.npz |
| finetune_undo | per peer: share of the merge the local and merged fine-tunes undo per model version (1 = same model, 0 = merge kept) | merging_data.log (`finetune` lines) |
| flip-latency.png (`deferral_eval.py`) | per peer: lag in windows from a flow's window to its first alert; flips if K=0..4 | trained_labels.jsonl, alert_uids.jsonl, label_flips.log |

## 15. History — not thesis evidence

Development sweeps before the grid. None is cited as thesis evidence; each
shaped a grid setting. Full text and numbers: this file before 2026-11-13 (git
history) and `results/<sweep>/RESULTS.md`.

- **Before 2026-10-17:** pretraining (built, probed, removed; only its warm-start
  scaler fix stays); two-lineage training + in-window scoring + live prediction +
  error ledger; FL evidence emission disabled (no self-labeling); the attacker
  reduced to one ARP sweep per cycle after measuring the traffic; arp labeling
  graded per peer (first 1.0/0.7/0.4, measured on `medium-check`, then
  1.0/0.75/0.5); `distance_weighted` added, `blending` removed, `trust_weighted`
  moved to local reputation; `simple_mlp` resized to 18→256→16→2; the ring drain
  at shutdown (`store_model` flushes the last K windows' scores, never trained).
- **Core sweep** (`coresweep`, 2026-10-17 → 22, 36 runs): topology × RLH/LLH ×
  avg/prox/trust × undersample/weighting, head-only fine-tune, lr 0.01, each
  peer's own scaler, 30 + 60 min. For the grid: weighting dropped (undersample
  was slightly better, mostly on merged MCC); balancing `none` and `dist` added
  as axes; large at 7 peers shown feasible; LLH learns at lr 0.01.
- **Variance sweep** (`varsweep`, 2026-10-22, 12 runs): rlh prox us × 3
  topologies × 5 repeats through `run_seed` (r1 = the core-sweep run, image
  `7416c8692`; r2–r5 on `1fd3a72d6`). For the grid: `run_seed` gives repeats;
  the spread (last-5 MCC sd up to ~0.2) came from when the models switch on after
  the benign baseline.
- **No-baseline sweep** (`nobaseline`, 2026-10-23/24, 5 runs): small rlh prox
  us, 0 + 90 min. The switch-on delay comes from the baseline, and the earlier
  weak-peer gain was partly that artifact. For the grid: keep the 30 min
  baseline with a 90 min attack and shorten the delay through the learning rate.
- **Learning-rate sweep** (`lrsweep`, 2026-10-29 → 11-03, 20 runs): small rlh
  prox us, lr 0.01 / 0.03 / 0.05 / 0.1 × 5 repeats, 30 + 90 min. For the grid:
  RLH at lr 0.05 (§8 "Learning rate").
- **Head-merge test** (2026-11-03, `lrsweep-small-rlh-prox-us-lr0p03-hd-r1..r2`):
  `merge_head` (peers also share the head); stopped after 2 runs for the code
  update. For the grid: the head is shared (`-hd`).
- **fc fine-tune switch** (`fcsweep`, 2026-11-03/04, 9 runs):
  `finetune_fc_layers` (the fine-tune trains fc1 + head instead of the head
  only), with a per-merge log of how much the fine-tunes undo the merge. For the
  grid: fine-tune on = fc1 + head with a copied Adam state (`-fc-ac`).
- **Scaler runs** (`scshare`, 2026-11-04/05, 5 runs): own, shared and two global
  scalers. For the grid: the datasets global scaler is the default everywhere
  (user, 2026-11-05) and not a sweep axis.
