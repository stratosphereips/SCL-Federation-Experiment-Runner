# Thesis experiments: federated learning between Slips peers

This folder holds everything that produced the experimental results of the
thesis: the scripts that launched the 158 experiment runs, the analysis that
turns them into tables and figures, and those tables and figures
(`results/thesis/`).

Nothing else is kept here: earlier sweeps and one-off tools were removed
when the results were final.

## What an experiment is

One run deploys a lab network with the
[topology plugin](https://github.com/stratosphereips/SCL-Network-Topology-Creator) and drives
it with the experiment runner in the parent folder of this repository:

1. **Baseline, 30 min:** benign traffic only.
2. **Attack, 90 min:** static attackers repeatedly sweep the network with ARP,
   scan the live hosts and brute-force SSH.
3. **End:** the peers are frozen, their outputs are copied out, the containers
   are stopped.

Several Slips sensors ("peers") watch the network. Each runs the federated
learning module from the Slips branch `fl_module_jan_rebased`. The module
trains a small neural network on the flows the peer sees, labelled by its own
Slips alerts, sends the model to the other peers and builds a merged model
from its own and the received ones. Every peer scores both models, its own
(local) and the merged one, in every time window against the ground truth of
the lab. The thesis compares the two.

Peers differ in detection strength (which Slips detectors they run and how
sensitive those are):

| Topology | Slips peers | Attackers |
|---|---|---|
| small | 1 strong, 1 weak | 1 |
| medium | 1 strong, 1 middle, 1 weak | 2 |
| large | 3 strong, 3 middle, 1 weak | 3 |

## The two experiments

### Grid: 140 runs

Every combination of:

| Setting | Values |
|---|---|
| Topology | small, medium, large |
| Model | RLH, LLH, RLH+LReLU (below) |
| Merge rule | average, proximity, distance-weighted, trust-weighted (small: average and proximity only) |
| Class balancing | undersampling, none |
| Fine-tuning after a merge | on, off |

The models, by their name in the Slips module:

- **RLH** (`random_projection_mlp`): a fixed random projection of the 18 flow
  features, one trained hidden layer, an output head. Learning rate 0.05.
- **LLH** (`simple_mlp`): the same shape with the projection trained too.
  Learning rate 0.01.
- **RLH+LReLU** (`random_projection_relu_mlp`): RLH with a LeakyReLU after the
  projection. Learning rate 0.015.

Settings common to every grid run: peers share the head as well as the hidden
layer, every model scales its features with the global scaler shipped in the
module, and fine-tuning (when on) trains the hidden layer and the head,
starting from a copy of the optimizer state.

Seven small-topology cells were repeated (up to five times) to measure how
much two identical runs differ. `run_ids_proposed.csv` gives every grid run
its thesis ID (1-140).

### Blocking: 18 runs

Large topology, Slips blocking switched on, each peer whitelisting only its
own address. Three grid settings, each run twice back to back, once with the
federated module reporting its detections to Slips as evidence ("emitting")
and once without ("silent"), and the pair repeated three times. The question
is whether the module's evidence makes Slips block the attackers sooner, and
at what cost in wrongly blocked addresses.

### Run names

Names encode the settings, e.g. `grid-medium-rlh-prox-us-lr0p05-hd-gd-fc-ac-r1`:

| Part | Meaning |
|---|---|
| `small` / `medium` / `large` | topology |
| `rlh`, `llh`, `rlhr` | model (RLH, LLH, RLH+LReLU) |
| `avg`, `prox`, `dist`, `trust` | merge rule |
| `us`, `nb` | undersampling, no balancing |
| `lr0p05` | learning rate 0.05 |
| `hd` | head shared |
| `gd` | global scaler |
| `fc-ac` | fine-tuning on (hidden layer + head, optimizer state copied) |
| `noft` | fine-tuning off |
| `r1` | repeat number, also the module's `run_seed` |
| `blk`, `selfwl` | blocking on, own-address whitelist |
| `ev`, `noev` | emitting, silent |

## How the runs were launched

Each run was started by `sweep_core.py`, one at a time. It creates and starts
the experiment through the runner API (`RUNNER_API`, default
`http://127.0.0.1:9003`) and the topology plugin API (`TOPOLOGY_API`, default
`http://127.0.0.1:9002`), waits for it to finish, copies the run into
`experiments/<sweep>/runs/<name>/` (`collect_runs.py`) and adds its counts to
the results database (`results.py update`). It never commits or pushes:
committing new results is up to you. Settings come from `SWEEP_*`
environment variables, listed in the docstring of `sweep_core.py`; the
docstring opens with an older sweep design, the variables below it are
current.

The shell scripts below set those variables for one block of runs each, and
refuse to start when the Slips image is not the expected commit:

| Launcher | Runs | Slips image |
|---|---|---|
| `experiments/grid/chain.sh` | 6 | `9a478c17e` |
| `experiments/grid/full_chain.sh` | 9 | `9a478c17e` |
| `experiments/grid/full_chain2.sh` | 76 | `9a478c17e` |
| `experiments/grid/followups.sh` | 5 | `9a478c17e` |
| `experiments/grid/rlhr.sh` | 44 | `59bcdd470` |
| `experiments/blocking/blocking.sh` | 18 | `bcb63ba43` |

Things to know when repeating them:

- `chain.sh` builds the Slips image from the current head of
  `fl_module_jan_rebased`, which was `9a478c17e` on the day it ran. To repeat
  its runs, build `9a478c17e` explicitly (`slips_ref` in the topology plugin's
  build API) and skip its rebuild step.
- `blocking.sh` checks for `bcb63ba43`, the branch head when it ran. The
  head now has a docs-only commit on top (`6a6802fd4`, same code), so build
  `bcb63ba43` explicitly as well.
- The small and medium RLH+LReLU runs ran in parallel, on two runner
  containers (`RUNNER_API` pointed the small lane at the second one).
  `experiments/grid/hackerlab_watch.py` ran alongside: the topology plugin
  detaches the shared SSH target `scl-hackerlab` from every topology when
  any topology deploys, and the watcher re-attached it to the running one.
- One medium run (`grid-medium-rlhr-prox-us-lr0p015-hd-gd-fc-ac-r1`) was
  disturbed during its baseline and run again; the result uses the second
  run.
- The grid launchers also ran 10 runs that are not in the thesis
  (small-topology trust-weighted runs, excluded from the analysis, and two
  runs with a different learning rate). Their counts were removed from
  `results/grid/counts/`.
- Replaced runs are kept in `experiments/grid/superseded/` on the experiment
  machine and are not used: the disturbed run above, a large run in which one
  peer received no flows after its first window, and six runs of an earlier
  RLH+LReLU variant.
- `sweep_core.py` writes `experiments/<sweep>/README.md`, which ends with a
  Provenance section. Its runner and topology plugin commits come from
  `git log` in `~/stratocyberlab/plugins/experiment-runner` and
  `~/stratocyberlab/plugins/network-topology`, the absolute path of SCL on the
  thesis machine (`write_readme()` in `sweep_core.py`). If your SCL checkout
  is somewhere else, those two lines stay empty and you have to note the
  commits yourself. Nothing else uses this path: the runs and their results
  are not affected. The Slips commit is read from the image label and is always
  recorded.

The feature scaler shipped in the Slips module was fitted with
`fit_global_scaler.sh`, a wrapper that runs `fit_global_scaler.py` inside the
Slips image on the published `security-datasets-for-testing` captures.

## How the results are made

```
python3 thesis_results.py
```

regenerates `results/thesis/` in about a minute and a half (per-run scans are
cached in `results/thesis/.cache/`). Running it twice on the same inputs gives
byte-identical files.

The collected runs are not published, so it only runs where they exist, for
example to check new runs. It needs:

- the collected runs in `experiments/grid/runs/` and
  `experiments/blocking/runs/`, and the blocking run records
  `experiments/blocking/results.jsonl` (B1-B18 follow their order); none of
  them are in this repository,
- `run_ids_proposed.csv` (grid IDs 1-140). The resulting ID of every run is in
  `results/thesis/data/run_ids.csv`,
- the database `results/grid/results.sqlite`. It is not in git either; rebuild
  it from the per-window counts of every run, which are
  (`results/grid/counts/`, `results/blocking/counts/`):

  ```
  python3 results.py fromcounts --sweep grid
  ```

What the repository does hold: the per-window counts of every run, the results
in `results/thesis/`, and every script that produced them.

`results.py`, `deferral_eval.py` (label delay and label flips) and
`experiments/blocking/blocking_analysis.py` (time to block, false blocks) are
the analysis code it calls.

### What is in `results/thesis/`

- `tables/`: the LaTeX tables of the thesis.
- `figures/`: the figures, as PDF.
- `data/`: the values behind the tables and figures, as CSV.
- `README.md`: which file is which table or figure of the thesis, the
  conventions (pooling, statistical tests) and the numbers quoted in the text.

The figures:

| File | Shows |
|---|---|
| `res-heatmap.pdf` | Merged minus local MCC per merge rule and model, by topology and peer role |
| `res-heatmap-all.pdf` | The same for all peers of a run together |
| `grid-FD1.pdf` | How much repeated identical runs differ, next to all cells |
| `res-runs-scatter.pdf` | Merged minus local MCC of every run, by topology and peer role |
| `flip_latency_nb.pdf` | How long after a flow Slips raises the alert that labels it (runs without balancing) |
| `flip_latency_us.pdf` | The same for the undersampling runs |
| `grid-FB1.pdf` | Benign and malicious flows over time in one run per topology |

## Tests

```
python3 -m pytest tests -q
```

checks the analysis code on synthetic data and on the grid database, which
the tests rebuild from `results/grid/counts/`; two of those checks reproduce
exact p-values of the thesis. Nothing is skipped and no collected run is
needed.

## Other files

- `expdirs.py`: helper that locates `experiments/<name>/`.
