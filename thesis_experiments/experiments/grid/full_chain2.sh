#!/bin/bash
# Replaces block C of full_chain.sh (2026-11-07, user's decision): LLH at lr 0.01,
# RLH stays at lr 0.05. At lr 0.05 the LLH fc2 layer (16 ReLU) dies in the first
# attack window (early1/early2: local loss pinned at the class-prior entropy,
# fc1/fc2 frozen from then on); the coresweep LLH ran at the SLIPS default 0.01
# and learned. The two lr 0.05 LLH runs stay in results/grid as that evidence;
# their lr 0.01 cells run here. Order as before: small, medium, large; within a
# topology RLH then LLH. Same image (9a478c17e, no rebuild), same other settings.
# Started while block B's sweep_core (pid given as $1) was still running: waits
# for it, checks that B's last run finished, then runs C.
cd "$(dirname "$0")/../.." || exit 1          # thesis_experiments/
L=experiments/grid/sweep.log
WANT=9a478c17e9fcb4cda5a9753ea5b5d1def4c948ad
BPID=$1
BLAST=grid-small-rlh-avg-us-lr0p05-hd-gd-fc-ac-r5
COMMON=(SWEEP_PREFIX=grid ATTACK_MIN=90 SWEEP_MERGE_HEAD=1
        SWEEP_FINETUNE_FC=1 SWEEP_FINETUNE_ADAM=copy
        SWEEP_MERGES=avg,prox,trust,dist SWEEP_BALANCING=us,nb SWEEP_FINETUNE=on,off
        SWEEP_REPEATS=1 "SWEEP_SKIP=*-small-*-trust-*,*-small-*-dist-*")

guard() {
    local label
    label=$(docker image inspect federation_network-slips:latest \
            --format '{{index .Config.Labels "org.stratosphere.slips.commit"}}')
    if [ "$label" != "$WANT" ]; then
        echo "=== $(date '+%F %T') STOP: image $label, want $WANT (the overnight image); block $1 not started" >> "$L"
        exit 1
    fi
}

block() {   # block NAME NOTE ENV...
    local name=$1 note=$2; shift 2
    guard "$name"
    echo "=== $(date '+%F %T') block $name" >> "$L"
    env "${COMMON[@]}" SWEEP_NOTE="$note" "$@" python3 -u sweep_core.py >> "$L" 2>&1
    local rc=$?
    if [ $rc -ne 0 ]; then
        echo "=== $(date '+%F %T') STOP: block $name exited $rc" >> "$L"
        exit $rc
    fi
}

echo "=== $(date '+%F %T') full_chain2 (block C split, LLH lr 0.01) waiting for block B (pid $BPID)" >> "$L"
while kill -0 "$BPID" 2>/dev/null; do sleep 30; done
if ! grep -q "\"$BLAST\".*finished\|$BLAST.*\"finished" experiments/grid/results.jsonl \
   && ! grep -q "$BLAST -> finished" "$L"; then
    echo "=== $(date '+%F %T') STOP: block B ended but $BLAST is not finished; block C not started" >> "$L"
    exit 1
fi

NOTE="Full grid, block C (split 2026-11-07): 3 topologies x rlh/llh x avg/prox/trust/dist x us/nb x fine-tune on/off, r1; small trust/dist skipped (= avg with one peer). RLH at lr 0.05, LLH at lr 0.01 (at 0.05 the LLH fc2 ReLU layer dies in the first attack window - see the two lr0p05 llh runs)."
for topo in small medium large; do
    block "C-$topo-rlh" "$NOTE" SWEEP_TOPOLOGIES=$topo SWEEP_MODELS=rlh SWEEP_LRS=0.05
    block "C-$topo-llh" "$NOTE" SWEEP_TOPOLOGIES=$topo SWEEP_MODELS=llh SWEEP_LRS=0.01
done

echo "=== $(date '+%F %T') full grid chain done" >> "$L"
