#!/bin/bash
# grid overnight (2026-11-05): rebuild the FL image from the pushed branch head
# (SLIPS 9a478c17e, global_scaler on by default), then small rlh prox us lr0.05
# with the head shared, fine-tune on (-fc-ac) vs off (-noft), r1-r3 - only if
# the image is that head and carries the datasets global scaler as default.
set -u
cd ~/SCL-Federation-Experiment-Runner/thesis_experiments
L=experiments/grid/sweep.log
head=$(git ls-remote https://github.com/stratosphereips/StratosphereLinuxIPS.git \
       refs/heads/fl_module_jan_rebased | cut -c1-40)
echo "=== $(date '+%F %T') rebuild from fl_module_jan_rebased $head" >> "$L"
job=$(curl -s -m 30 -X POST -H 'Content-Type: application/json' \
      -d '{"slips_branch":"fl_module_jan_rebased"}' \
      http://127.0.0.1:9002/api/images/build | python3 -c "import json,sys; print(json.load(sys.stdin).get('job_id',''))")
status=""
for _ in $(seq 1 240); do
    status=$(curl -s -m 10 "http://127.0.0.1:9002/api/jobs/$job" | python3 -c "import json,sys; d=json.load(sys.stdin); print((d.get('job') or d).get('status'))" 2>/dev/null)
    case "$status" in queued|running|None|"") sleep 15 ;; *) break ;; esac
done
label=$(docker image inspect federation_network-slips:latest --format '{{index .Config.Labels "org.stratosphere.slips.commit"}}')
if [ "$status" != "completed" ] || [ "$label" != "$head" ] || ! docker run --rm --entrypoint sh federation_network-slips:latest -c \
     "grep -q security-datasets-for-testing modules/federated_network_module/artifacts/global_scaler.json && grep -q '\"global_scaler\", default=True' modules/federated_network_module/federated_network_module.py && grep -q '^  global_scaler: true' config/slips.yaml"; then
    echo "=== $(date '+%F %T') STOP: build $status, image $label vs head $head, or the image lacks the datasets global scaler default; nothing started" >> "$L"
    exit 1
fi
echo "=== $(date '+%F %T') image $(echo $label | cut -c1-9): datasets global scaler, on by default" >> "$L"
env SWEEP_PREFIX=grid ATTACK_MIN=90 SWEEP_TOPOLOGIES=small SWEEP_MODELS=rlh \
    SWEEP_MERGES=prox SWEEP_BALANCING=us SWEEP_LRS=0.05 SWEEP_MERGE_HEAD=1 \
    SWEEP_FINETUNE=on,off SWEEP_FINETUNE_FC=1 SWEEP_FINETUNE_ADAM=copy \
    SWEEP_REPEATS=1-3 \
    SWEEP_NOTE="Overnight 2026-11-05/06 on SLIPS 9a478c17e: head shared (merge_head) on top of the shared representation (datasets global scaler for every model, fc1 + head fine-tune with copied Adam); fine-tune on (-fc-ac) vs off (-noft: no fine-tune, 20 local epochs); repeats r1-r3 (run_seed). -fc-ac is one change (head shared) from scshare -gd-fc-ac." \
    python3 sweep_core.py >> "$L" 2>&1
echo "=== $(date '+%F %T') grid chain done" >> "$L"
