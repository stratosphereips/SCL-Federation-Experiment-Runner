# Federation: model presets, charts and metrics

How the runner configures the Slips FL module for a run, which charts it
draws from the module's logs, and the conventions behind the numbers.

## Model presets

An FL run is set by four values: the model class, the merge rule, the class
balancing and whether the model is fine-tuned after a merge. Instead of
setting them one by one, the UI offers a **preset**: a named set of allowed
values for each of the four. A preset with one allowed value fixes it; with
several, the UI offers a choice. A combination outside the preset cannot be
built.

| Preset | Model | Merge rule | Balancing | Fine-tune |
|---|---|---|---|---|
| `fedavg` | any | `average` | any | off |
| `avgtune` | any | `average` | any | on |
| `small_random_fed` | `random_projection_mlp` | any | `weighting`, `undersample` | on |
| `larger_fed` | `random_projection_two_layer` | any | `weighting`, `undersample` | on |
| `trustfed` | any | `trust_weighted` | `weighting`, `undersample` | on |
| `mean_with_closest` | `random_projection_mlp`, `random_projection_two_layer` | `mean_with_closest` | `weighting`, `undersample` | on |
| `distfed` | any | `distance_weighted` | `weighting`, `undersample` | on |

Merge rules, as the Slips FL module implements them. All of them measure
distance to the peer's own model, not to the mean:

- `average`: plain FedAvg over the shared layers.
- `trust_weighted`: the own model has weight 1; each other peer's model has
  `1 − clamp01(score × confidence)` of this peer's own Slips reputation of
  that peer's IP (benign or unknown gives 1, confidently malicious gives 0).
  `merged = (own + Σ wₚ·peerₚ) / (1 + Σ wₚ)`.
- `proximity`: a Gaussian-kernel blend, `w = exp(−d² / 2σ²)`, σ being the
  median of the pairwise distances per tensor; closer peers weigh more.
- `distance_weighted`: the own model keeps 1/2; the other peers share the
  other 1/2 in proportion to their L2 distance to the own model, so farther
  peers weigh more (the inverse of `proximity`).
- `mean_with_closest`: for each shared tensor, the average of the own tensor
  and the single closest peer tensor. This is not Byzantine-robust
  aggregation.

The server resolves the preset: values outside it are replaced by its first
allowed value, so a client cannot send an invalid combination. The resolved
values and the preset id are stored with the experiment (they are part of its
`run_id`) and written into every peer's `slips_p2p*.yaml` at start; the peers
then restart. No image rebuild is needed.

The preset catalog starts from `FL_PRESETS_DEFAULT` in `app.py` and is kept in
`$DATA_DIR/fl_presets.json`. Once that file exists it is used as it is, so
deleted presets stay deleted. Presets are managed with `GET`/`POST
/api/fl-presets` and `POST /api/fl-presets/<id>/delete`. Tests:
`tests/test_fl_presets.py`.

## What the FL module writes

The FL module writes into `<slips_output>/federated_network_module/`, which is
bind-mounted to the host during the run:

| File | Contents |
|---|---|
| `local_test.log`, `merged_test.log` (and `_conn` variants) | every flow scored by the local and by the merged model, both after fine-tuning; the honest, in-window scores |
| `sofar_test.jsonl` | at each training close, both models re-scored on all flows so far, training flows included |
| `comp_*.log` | at each window close, predictions of the serving model vs ground truth and vs the training labels |
| `local_train.log`, `local_head_train.log`, `merged_train.log` | training loss and scores per epoch |
| `merging_data.log` | distances between the own, received and merged models at each merge |
| `training_network.log` | the time and window of every training and merge |
| `weights/merge_XXXX.npz` | flat weight vectors of the shared hidden layer (`fc1`) at each merge: own, merged and each peer's |

The runner adds its own events (phases, attacker start, Aracne restarts) from
the experiment record. The FL module only writes what it already holds;
all metrics are computed in `visualizer.py`, so the charts cost Slips no CPU.

## Charts

All charts are drawn per run, live in the UI and once into `plots/` at the
end. Titles read `<run> · <subject>` (plus ` · <peer>`); windows are `wN`.
*Local* is the peer's own model; *merged* is the model after merging and
fine-tuning. Scopes are *all flows* and *conn only* (Zeek connection flows, without ARP).
Detection metrics are accuracy, F1, MCC, FPR and FNR against ground truth.

| Chart | Kind | Shows | Reads |
|---|---|---|---|
| `timeline` | joint | each window close on a wall-clock axis: training, merge, alert count; attack start and end | `training_network.log`, `alert_uids.jsonl`, `slips.log` |
| `peer_timeline` | per peer | the same for one peer | same |
| `joint_metrics` | joint | per window, the serving model's predictions vs ground truth | `comp_*_gt.log` |
| `peer_metrics` | per peer | the same vs ground truth and vs the training labels | `comp_*_gt.log`, `comp_test_inferred.log` |
| `fleet_local_vs_merged` | joint | local vs merged per model version, pooled over peers | all peers' `local_test*.log`, `merged_test*.log` |
| `local_vs_merged` | per peer | running score since each model version started, local vs merged | `local_test*.log`, `merged_test*.log` |
| `local_vs_merged_windows` | per peer | one point per model version | same |
| `sofar_local_vs_merged` | per peer | local vs merged on all traffic so far (optimistic) | `sofar_test.jsonl` |
| `local_training`, `merged_training` | joint | training score per window, and the epoch-by-epoch view | `local_train.log`, `local_head_train.log`, `merged_train.log` |
| `cumulative_labels` | joint | labelled vs ground-truth flows, cumulative | `comp_inferred_gt.log` |
| `cumulative_accuracy` | joint | the local model vs its own training labels, cumulative | `local_train.log` |
| `label_quality` | per peer | precision and recall of the training labels per window | `comp_inferred_gt.log` |
| `batch_summary` | per peer | the trained batch and its loss per window | `local_train.log` |
| `merging_distances` | joint | distance of the merged and received models from the own model | `merging_data.log` |
| `weights_magnitude`, `weights_correlation`, `weights_pca` | joint | norms, cosine similarity between peers and the PCA trajectory of the shared hidden layer | `weights/merge_*.npz` |
| `finetune_undo` | joint | per model version, how much of the merge the local and merged fine-tuning undo (1: they end on the same model, 0: the merge is kept) | `merging_data.log` |

## Conventions

- An undefined metric (denominator 0, for example FNR with no malicious
  flows) is reported as `0.0`, as in scikit-learn's `zero_division=0`, and
  marked: a hollow marker in charts, `0.00*` in summaries.
- Each window tick carries the ground-truth balance `gt <malicious>/<benign>`.
  The headline uses balanced accuracy, because plain accuracy says little at
  about 99:1 benign to malicious.
- `training N` is the full local training on window N; `merge N` is the N-th
  merge.
- Peers are always ordered `slips-1, slips-2, …` in rows, legends and
  colours. The palette is colour-blind safe.
- Timeline markers: solid red for attack start, dashed red for attack end.
- Lines everywhere, except bars where counts are the point (label counts).
- A chart whose data does not exist yet shows a note saying why, never an
  invented value.
- Local vs merged comparisons come only from the paired test streams
  (`local_test` / `merged_test`). The `comp_*` logs follow the serving model
  only and are never used for that comparison.

The rules of the overall score panel (pairing, pooling, benign windows) are
in [UI.md](UI.md#overall-score-panel-local-vs-merged).
