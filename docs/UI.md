# UI guide

The UI opens from the SCL dashboard (Plugins → *Federation Experiment
Runner*) or at `http://127.0.0.1:9003`. It is one page with three parts: the
**New experiment** form, the **Experiments** list and the **Detail** panel.

## New experiment

| Field | Meaning |
|---|---|
| **Name** | experiment name; also the folder of its live logs, `<EXPERIMENTS_ROOT>/<name>/` (lowercased, other characters replaced by `-`) |
| **Topology** | a topology saved in the Network Topology plugin, with the Slips peers, the pivot and any static attackers |
| **Baseline / Attack / Monitor (min)** | phase lengths; the form starts at 30 / 60 / 0, attack is at least 1 |
| **Aracne** | run the LLM attacker during the attack phase (off by default; needs a real `CESNET_API_KEY` built into the attacker image) |
| **Aracne delay (s)** | seconds after attack start before Aracne begins |
| **Action limit** | maximum Aracne actions |
| **FL preset** | a model preset (see [federation.md](federation.md#model-presets)); it unlocks the FL fields it leaves open |
| **FL model / merge rule / balancing / finetune** | the FL settings of the run; empty keeps what the Slips image was built with |
| **Slips alert threshold** | slider, 0.5 to 15, default 5: Slips' live alert threshold; lower gives more alerts, and with them more training labels and more noise |

**Create + start** checks the form, saves the experiment and starts it.
Errors show under the form.

## Experiments list

Each row shows the name, the id, the `run_id` (a hash of the configuration,
the same for repeats of one setting), whether results are saved and the
status: `idle`, `deploying`, `running` with its phase, `finished`, `failed`
or `stopped`. The list refreshes every 5 seconds.

| Button | Action |
|---|---|
| **Open** | show the experiment in the detail panel |
| **Start** | start it (only one experiment runs at a time) |
| **Stop** | abort the run and tear its topology down; not for old finished experiments, whose containers may now belong to another run |
| **Rerun** | copy the experiment with a new id, ready to start |
| **Collect** | rebuild its result directory |
| **Delete** | after a confirmation, delete the experiment, its result directory and its live logs, keeping anything another experiment still uses; refused while it runs |

## Detail panel

Refreshes every 3 seconds. The top line gives the status, phase, elapsed
time, pivot, peers and result directory. The title links to the **live
metrics suite**, a full page with every chart (`/api/envs/<id>/live`).

| Section | Shows |
|---|---|
| **Overall score** | the local vs merged verdict, pinned at the top (below) |
| **Metrics** | CPU and memory per container, from `docker stats` |
| **Visuals** | per peer, the merged model vs ground truth over the whole run (accuracy, F1, FPR, FNR, TP/FP/TN/FN), then the latest window; below, the joint charts once and the per-peer charts for every peer. Peers that appear later are added on the next refresh. The charts are listed in [federation.md](federation.md#charts) |
| **Lifecycle events** | everything the run did, in order (below) |
| **Aracne / pivot log** | the tail of Aracne's output |

A chart without data yet shows a placeholder; "no live logs yet" means the
peer's `slips_output` does not exist yet.

### Lifecycle events

| Event | Meaning |
|---|---|
| `device_start` | a peer container started |
| `slips_image` | the Slips commit the peers run |
| `attacker_reset`, `aracne_config` | the Aracne container was reset and given the pivot's credentials |
| `attacker_ips` | ground-truth rules naming the attackers were written to every peer |
| `peer_whitelist`, `slips_blocking`, `fed_config` | the whitelist, blocking and FL settings of the run were applied |
| `pivot_firewall` | the pivot was blocked from connecting back to the Aracne container |
| `phase` | baseline, attack or monitor started |
| `attacker_start` | a static attacker was released |
| `aracne_start`, `aracne_restart`, `aracne_done`, `aracne_off` | Aracne started, was restarted (up to three times), ended, or is off for this run |
| `frozen`, `archive_progress`, `archived`, `plots`, `stopped`, `removed` | the finish steps |
| `error` | a step failed; the run goes on where it can |

## Overall score panel (local vs merged)

Pinned at the top of the detail panel and of the live page. It answers the
question the federation runs exist for: does the merged model beat the local
one, on the weakest peer and on average over the peers?

| Part | Meaning |
|---|---|
| headline | the mean over peers of **ΔF1 (merged − local)** on each peer's tail pool (below), how many peers have merged ≥ local, and the mean-of-spans ΔF1 |
| per-peer rows | the peer's variant from the topology (the weakest is highlighted), paired spans, the tail pool (spans pooled, flows covered, how far back it reaches), **F1 tail** local/merged, ΔF1 tail, F1 and ΔF1 of the last span, mean ΔF1, ΔF1 over the whole run, false positives local/merged, and the ΔF1 trend over the last 8 pairs |
| F1 labels | the current model vs its own training labels: a check for label noise |
| label quality | the training labels vs ground truth |
| all traffic so far | only when the FL module wrote `sofar_test.jsonl`: MCC local → merged over all peers, scored on every flow so far, training flows included. Optimistic; shown next to the verdict, never instead of it |

How the numbers are computed:

- The source is the pair of test streams `local_test.log` and
  `merged_test.log`: both models, each after its fine-tuning, scored on the
  same flows of each window. The `comp_*` logs follow one model only and are
  not used here.
- The metric is F1 of the malicious class per model version ("span"). A span
  ends at the next `New local model (window_N)` marker; its confusion counts
  are its last cumulative line. Spans are paired by order across the two
  streams.
- The headline pools the newest paired spans backwards until they cover at
  least 1000 evaluated flows. It never spans the whole run (the traffic
  drifts) and never rests on a tiny final span; the pool size is shown.
- Spans with nothing malicious in ground truth and nothing predicted
  malicious are left out of the F1 means and counted separately (`·ben`).
  Benign spans with false positives stay in with F1 = 0, so false positives
  are never hidden.
- `tests/test_visualizer.py` checks the pairing, the exclusions and mixed
  verdicts against exact expected values.

The same numbers are in `GET /api/envs/<id>/visuals` under `overall_score`
and in `<result dir>/overall_score.json`.

## A run, as the UI shows it

```
Create + start
  -> deploying          topology deployed, peers set up, ground-truth rules written
  -> running/baseline   benign traffic; the first windows close and the charts fill
  -> running/attack     attacker_start (and aracne_start); red attack-start line on the timelines
  -> running/monitor    the last windows close; stays here while the finish steps run
  -> finished           paused -> results copied -> (archived) -> charts saved -> containers stopped
```

A long `running/monitor` is the finish steps at work, not a hang. Archiving,
when it is on, writes several GB; each container export has a time limit and
reports an `error` event if it hits it.
